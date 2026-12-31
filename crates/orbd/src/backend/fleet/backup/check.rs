//! Reading a backup back (`orbd orb check-backup`), and what is known to be damaged.
//!
//! An agent does it, as no content passes through the coordinator: it reads every object the
//! backup needs and checks each chunk as a restore would. It gets the orb's key for that, so
//! it is the orb's own agent if that is there, unless an operator names another. The memory is
//! read like a disk, with its own key, as long as that is kept: without it, the orb boots.
//!
//! What a check, a restore or a new backup finds missing or damaged is remembered: the
//! backups that need it are not current any more, so the orb is backed up again, and nothing
//! is built on it. A later check that finds nothing takes that back.

use super::super::Inner;
use super::{Backups, object, objects};
use crate::coordinator::db::Db;
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use orbd_store::{crypto, manifest::Ref};
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tonic::Status;
use uuid::Uuid;

/// Checks' ids start with it: neither a task's nor a move's does.
const ID: &str = "check-";

pub(super) struct Check {
    agent: AgentId,
    scope: String,
    heard: Instant,
    done: Option<oneshot::Sender<pb::CheckReport>>,
}

impl Check {
    pub(super) fn of(&self, scope: &str) -> bool {
        self.scope == scope
    }
}

/// What a check found.
pub struct Checked {
    pub amp_orb_id: String,
    pub agent: AgentId,
    /// Of its disk, and of its memory.
    pub damaged: Vec<String>,
    pub damaged_memory: Vec<String>,
    pub bytes: u64,
}

/// `r`, the record `name`, can be read: it is not damaged, unless something it needs is.
pub(super) fn whole_again(c: &Connection, name: &str, r: &super::Record) -> Result<()> {
    let mut bad = c.prepare("SELECT 1 FROM bad_objects WHERE name = ?1")?;
    for (n, _) in r.objects() {
        if bad.exists([n])? {
            return Ok(());
        }
    }
    let sql = "UPDATE backups SET damaged_ms = NULL WHERE name = ?1 AND damaged_ms IS NOT NULL";
    if c.execute(sql, [name])? > 0 {
        tracing::info!(orb = %r.orb.id, record = name, "what was damaged in the store is whole");
    }
    Ok(())
}

/// Ends a check when nobody waits for it any more.
struct Under<'a>(&'a Backups, String);
impl Drop for Under<'_> {
    fn drop(&mut self) {
        self.0.now().checks.remove(&self.1);
    }
}

impl Backups {
    /// These objects of `orb` are missing or damaged. What no backup here needs is ignored.
    pub(super) async fn mark_bad(&self, db: &Db, orb: OrbId, names: Vec<String>) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        let records: Vec<(String, Vec<u8>)> = db
            .call(move |c| {
                let mut st = c.prepare("SELECT name, sealed FROM backups WHERE orb_id = ?1")?;
                let rows = st.query_map([orb.to_string()], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        let names: HashSet<String> = names.into_iter().collect();
        let (mut bad, mut hit) = (HashSet::new(), Vec::new());
        for (record, sealed) in records {
            let Some(r) = self.read_record(db, &record, &sealed).await? else {
                continue;
            };
            let needs: Vec<String> = r
                .objects()
                .map(|(n, _)| n)
                .filter(|n| names.contains(n))
                .collect();
            if !needs.is_empty() {
                hit.push(record);
                bad.extend(needs);
            }
        }
        if hit.is_empty() {
            return Ok(());
        }
        tracing::error!(%orb, objects = ?bad, "a backup is damaged in the store: the orb is backed up again");
        db.call(move |c| {
            let (tx, now) = (c.transaction()?, unix_ms_now() as i64);
            for n in bad {
                let sql = "INSERT OR REPLACE INTO bad_objects(name, found_ms) VALUES (?1, ?2)";
                tx.execute(sql, params![n, now])?;
            }
            for r in hit {
                let sql = "UPDATE backups SET damaged_ms = ?2 WHERE name = ?1";
                tx.execute(sql, params![r, now])?;
            }
            Ok(tx.commit()?)
        })
        .await?;
        Ok(())
    }

    /// All of `r`, a backup of `orb`, was read and is whole: it had no damage, or has none any
    /// more. `marks` are those from before that, with when they were made: later ones stay.
    async fn unmark(
        &self,
        db: &Db,
        orb: OrbId,
        r: &super::Record,
        marks: HashMap<String, i64>,
    ) -> Result<()> {
        let whole = r.objects().filter_map(|(n, _)| marks.get_key_value(&n));
        let whole: Vec<_> = whole.map(|(n, at)| (n.clone(), *at)).collect();
        let marked = db
            .call(move |c| {
                let tx = c.transaction()?;
                for (n, at) in whole {
                    let sql = "DELETE FROM bad_objects WHERE name = ?1 AND found_ms = ?2";
                    tx.execute(sql, params![n, at])?;
                }
                let sql = "SELECT name, sealed FROM backups
                           WHERE orb_id = ?1 AND damaged_ms IS NOT NULL";
                let rows = tx
                    .prepare(sql)?
                    .query_map([orb.to_string()], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(String, Vec<u8>)>>>()?;
                tx.commit()?;
                Ok(rows)
            })
            .await?;
        for (record, sealed) in marked {
            let Some(r) = self.read_record(db, &record, &sealed).await? else {
                continue;
            };
            db.call(move |c| whole_again(c, &record, &r)).await?;
        }
        Ok(())
    }

    /// Whether the store still has what the last whole backups need, by its listings: what is
    /// gone is found before it is needed.
    pub(super) async fn compare(&self, db: &Db) -> Result<()> {
        for (orb, row) in db.call(|c| super::last_backups(c)).await? {
            if row.deleted_ms.is_some() {
                continue;
            }
            let last = super::last_record(orb, true, None);
            if let Some((row, sealed)) = db.call(last).await?
                && let Some(r) = self.read_record(db, &row.name, &sealed).await?
            {
                let missing = self.lacks(db, &row.name, &r).await?;
                self.mark_bad(db, orb, missing).await?;
            }
        }
        Ok(())
    }

    /// What the store lacks of the orb as it was, by the record `name`; of its memory only if that
    /// is of use yet.
    async fn lacks(&self, db: &Db, name: &str, r: &super::Record) -> Result<Vec<String>> {
        let name = name.to_owned();
        let keeps = move |c: &mut rusqlite::Connection| {
            let mut st = c.prepare("SELECT 1 FROM memories WHERE backup = ?1")?;
            Ok(st.exists([name])?)
        };
        let mut missing = self.missing(&r.scope, r.disk()).await?;
        if let Some(m) = &r.memory
            && db.call(keeps).await?
        {
            missing.extend(self.absent(&r.scope, &m.manifest, &m.packs).await?);
        }
        Ok(missing)
    }

    /// The scope that `agent` may read for the check `id`; None: `id` is not a check's.
    pub(super) fn checking(&self, agent: &AgentId, id: &str) -> Option<Result<String, Status>> {
        id.strip_prefix(ID)?;
        let mut now = self.now();
        let check = now.checks.get_mut(id).filter(|c| c.agent == *agent);
        Some(match check {
            Some(c) => {
                c.heard = Instant::now();
                Ok(c.scope.clone())
            }
            None => Err(Status::failed_precondition("no such check is under way")),
        })
    }
}

impl Inner {
    pub(super) fn session_of(&self, agent: &AgentId) -> Option<Uuid> {
        let st = self.lock();
        let slot = st.agents.get(agent).filter(|s| !s.removed)?;
        slot.session.as_ref().map(|s| s.id)
    }

    /// The agents that are there and can use the store, `first` before the others.
    fn readers(&self, first: &AgentId) -> Vec<AgentId> {
        let st = self.lock();
        let able = st.agents.iter().filter(|(_, s)| {
            let runtimes = s.hello.iter().flat_map(|h| &h.runtimes);
            !s.removed
                && s.session.is_some()
                && runtimes.filter_map(super::super::store_host).count() > 0
        });
        let mut able: Vec<_> = able.map(|(id, _)| id.clone()).collect();
        able.sort_by_key(|id| (id != first, id.to_string()));
        able
    }

    /// Has an agent read the last whole backup of `orb`, and waits for it: `on`, or else `own`,
    /// where the orb is or was, or another if that one cannot.
    pub(super) async fn check_backup(
        &self,
        orb: OrbId,
        on: Option<AgentId>,
        own: AgentId,
    ) -> Result<Checked, Status> {
        let b = self.store_open()?;
        let failed = |e: anyhow::Error| Status::unavailable(format!("{e:#}"));
        let last = super::last_record(orb, true, None);
        let Some((row, sealed)) = self.db.call(last).await.map_err(failed)? else {
            return Err(Status::not_found("the orb has no backup"));
        };
        let r = b.read_record(&self.db, &row.name, &sealed).await;
        let Some(r) = r.map_err(failed)? else {
            return Ok(Checked {
                amp_orb_id: row.amp_orb_id,
                agent: own,
                damaged: vec![row.name],
                damaged_memory: Vec::new(),
                bytes: 0,
            });
        };
        let marks = self.db.call(|c| {
            let mut st = c.prepare("SELECT name, found_ms FROM bad_objects")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        });
        let marks = marks.await.map_err(failed)?;
        let mut damaged = b.lacks(&self.db, &row.name, &r).await.map_err(failed)?;
        let key = b.memory_key(&self.db, &row.name).await.map_err(failed)?;
        let memory = r.memory.as_ref().zip(key);
        let (mut agent, disk) = (own.clone(), &r.disk().manifest);
        let agents = match on {
            Some(on) => vec![on],
            None => self.readers(&own),
        };
        let mut report = Err(Status::unavailable(
            "no agent is connected that can use the store",
        ));
        for a in agents {
            report = self.read_back(b, &a, &r.scope, &r.key, disk).await;
            if let (Ok(d), Some((m, key))) = (&mut report, &memory)
                && d.error.is_empty()
            {
                // At once, for whoever is about to delete a copy.
                b.mark_bad(&self.db, orb, d.damaged.clone())
                    .await
                    .map_err(failed)?;
                match self.read_back(b, &a, &r.scope, key, &m.manifest).await {
                    Ok(m) => {
                        d.bytes += m.bytes;
                        d.damaged.extend(m.damaged);
                        d.error = m.error;
                    }
                    Err(e) => d.error = e.message().to_owned(),
                }
            }
            agent = a;
            // What it found counts, also if it could not read the rest.
            if report
                .as_ref()
                .is_ok_and(|r| r.error.is_empty() || !r.damaged.is_empty())
            {
                break;
            }
        }
        let report = report?;
        damaged.extend(report.damaged);
        damaged.retain(|n| object(n, &r.scope).is_some());
        damaged.sort();
        damaged.dedup();
        b.mark_bad(&self.db, orb, damaged.clone())
            .await
            .map_err(failed)?;
        // Damage that was found counts, also if the rest was not read.
        if !report.error.is_empty() && damaged.is_empty() {
            return Err(Status::unavailable(format!("{agent}: {}", report.error)));
        }
        if damaged.is_empty() {
            b.unmark(&self.db, orb, &r, marks).await.map_err(failed)?;
            let (name, now) = (row.name, unix_ms_now() as i64);
            self.db
                .call(move |c| {
                    let sql = "UPDATE backups SET checked_ms = ?2 WHERE name = ?1";
                    Ok(c.execute(sql, params![name, now])?)
                })
                .await
                .map_err(failed)?;
        }
        let of_memory: HashSet<String> = match &r.memory {
            Some(m) => objects(&r.scope, &m.manifest, &m.packs)
                .map(|(n, _)| n)
                .collect(),
            None => HashSet::new(),
        };
        let (damaged_memory, damaged) = damaged.into_iter().partition(|n| of_memory.contains(n));
        Ok(Checked {
            amp_orb_id: row.amp_orb_id,
            agent,
            damaged,
            damaged_memory,
            bytes: report.bytes,
        })
    }

    /// Has `agent` read all of `manifest`, and waits for what it says.
    async fn read_back(
        &self,
        b: &Backups,
        agent: &AgentId,
        scope: &str,
        key: &crypto::Key,
        manifest: &Ref,
    ) -> Result<pb::CheckReport, Status> {
        let failed = |e: anyhow::Error| Status::unavailable(format!("{e:#}"));
        let away = || Status::unavailable(format!("{agent} is not connected"));
        let session = self.session_of(agent).ok_or_else(away)?;
        let id = format!(
            "{ID}{}",
            hex::encode(crypto::random::<16>().map_err(failed)?)
        );
        let (tx, mut rx) = oneshot::channel();
        let check = Check {
            agent: agent.clone(),
            scope: scope.to_owned(),
            heard: Instant::now(),
            done: Some(tx),
        };
        b.now().checks.insert(id.clone(), check);
        let _under = Under(b, id.clone());
        let order = pb::CheckOrder {
            id: id.clone(),
            store: Some((&b.access(scope, key)).into()),
            manifest: serde_json::to_string(manifest).expect("serializes"),
        };
        let event = Some(pb::coordinator_event::Event::Check(order));
        self.send_to(agent, pb::CoordinatorEvent { event })
            .map_err(|_| away())?;
        loop {
            tokio::select! {
                r = &mut rx => return r.map_err(|_| Status::unavailable("the check was given up")),
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
            if self.session_of(agent) != Some(session) {
                return Err(Status::unavailable(format!(
                    "{agent} disconnected during the check"
                )));
            }
            let heard = b.now().checks.get(&id).map(|c| c.heard);
            if heard.is_none_or(|h| h.elapsed() > super::SILENT) {
                return Err(Status::unavailable(format!("{agent} does not go on")));
            }
        }
    }

    /// An agent is done with a check, or found objects damaged in a restore.
    pub(in crate::backend::fleet) async fn report_check(
        &self,
        agent: &AgentId,
        r: pb::CheckReport,
    ) -> Result<(), Status> {
        let b = self.store_open()?;
        if let Some(scope) = b.checking(agent, &r.id) {
            scope?;
            let mut now = b.now();
            let done = now.checks.get_mut(&r.id).and_then(|c| c.done.take());
            if let Some(done) = done {
                let _ = done.send(r);
            }
            return Ok(());
        }
        let (_, orb, _) = self.trip(agent, &r.id).await?;
        b.mark_bad(&self.db, orb, r.damaged)
            .await
            .map_err(super::fine)
    }
}
