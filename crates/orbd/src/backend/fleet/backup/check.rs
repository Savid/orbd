//! Reading a backup back (`orbd orb check-backup`), and what is known to be damaged.
//!
//! An agent does it, as no content passes through the coordinator: it reads every object the
//! backup needs and checks each chunk as a restore would. It gets the orb's key for that, so
//! it is the orb's own agent unless an operator names another.
//!
//! What a check, a restore or a new backup finds missing or damaged is remembered: the
//! backups that need it are not current any more, so the orb is backed up again, and nothing
//! is built on it.

use super::super::Inner;
use super::{Backups, object};
use crate::coordinator::db::Db;
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use orbd_store::crypto;
use rusqlite::params;
use std::collections::HashSet;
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
    pub damaged: Vec<String>,
    pub bytes: u64,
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
            let r = self.open_record(&record, &sealed)?;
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
                let sql = "INSERT OR IGNORE INTO bad_objects(name, found_ms) VALUES (?1, ?2)";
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

    /// Whether the store still has what the last whole backups need, by its listings: what is
    /// gone is found before it is needed.
    pub(super) async fn compare(&self, db: &Db) -> Result<()> {
        for (orb, row) in db.call(|c| super::last_backups(c)).await? {
            if row.deleted_ms.is_some() {
                continue;
            }
            let last = super::last_record(orb, true, None);
            if let Some((row, sealed)) = db.call(last).await? {
                let r = self.open_record(&row.name, &sealed)?;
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

    /// Has `agent` read the last whole backup of `orb`, and waits for it.
    pub(super) async fn check_backup(&self, orb: OrbId, agent: AgentId) -> Result<Checked, Status> {
        let b = self.store_open()?;
        let failed = |e: anyhow::Error| Status::unavailable(format!("{e:#}"));
        let last = super::last_record(orb, true, None);
        let Some((row, sealed)) = self.db.call(last).await.map_err(failed)? else {
            return Err(Status::not_found("the orb has no backup"));
        };
        let r = b.open_record(&row.name, &sealed).map_err(failed)?;
        let mut out = Checked {
            amp_orb_id: row.amp_orb_id,
            agent: agent.clone(),
            damaged: b.lacks(&self.db, &row.name, &r).await.map_err(failed)?,
            bytes: 0,
        };
        let away = || Status::unavailable(format!("{agent} is not connected"));
        let session = self.session_of(&agent).ok_or_else(away)?;
        let id = format!(
            "{ID}{}",
            hex::encode(crypto::random::<16>().map_err(failed)?)
        );
        let (tx, mut rx) = oneshot::channel();
        let check = Check {
            agent: agent.clone(),
            scope: r.scope.clone(),
            heard: Instant::now(),
            done: Some(tx),
        };
        b.now().checks.insert(id.clone(), check);
        let under = Under(b, id.clone());
        let order = pb::CheckOrder {
            id: id.clone(),
            store: Some((&b.access(&r.scope, &r.key, b.download)).into()),
            manifest: serde_json::to_string(&r.disk().manifest).expect("serializes"),
        };
        let event = Some(pb::coordinator_event::Event::Check(order));
        self.send_to(&agent, pb::CoordinatorEvent { event })
            .map_err(|_| away())?;
        let report = loop {
            tokio::select! {
                r = &mut rx => break r.map_err(|_| Status::unavailable("the check was given up"))?,
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
            if self.session_of(&agent) != Some(session) {
                return Err(Status::unavailable(format!(
                    "{agent} disconnected during the check"
                )));
            }
            let heard = b.now().checks.get(&id).map(|c| c.heard);
            if heard.is_none_or(|h| h.elapsed() > super::SILENT) {
                return Err(Status::unavailable(format!("{agent} does not go on")));
            }
        };
        drop(under);
        out.bytes = report.bytes;
        out.damaged.extend(report.damaged);
        out.damaged.retain(|n| object(n, &r.scope).is_some());
        out.damaged.sort();
        out.damaged.dedup();
        b.mark_bad(&self.db, orb, out.damaged.clone())
            .await
            .map_err(failed)?;
        // Damage that was found counts, also if the rest was not read.
        if !report.error.is_empty() && out.damaged.is_empty() {
            return Err(Status::unavailable(format!("{agent}: {}", report.error)));
        }
        if out.damaged.is_empty() {
            let (name, now) = (row.name, unix_ms_now() as i64);
            self.db
                .call(move |c| {
                    let sql = "UPDATE backups SET checked_ms = ?2 WHERE name = ?1";
                    Ok(c.execute(sql, params![name, now])?)
                })
                .await
                .map_err(failed)?;
        }
        Ok(out)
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
