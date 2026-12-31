//! Deleting from the store what nothing needs any more.
//!
//! An orb needs its last whole record and what came after that, all that these name, and its
//! newest statement of place. It needs its memory only while it is in the store as the version
//! that the memory belongs to: once it woke, that is used. A deleted orb needs nothing but its
//! record and the statement, and these for a month, so that a host that comes back with a copy is
//! not taken for its owner.
//!
//! Space is cheap here, and orbs are not:
//!
//! * Once an hour the store is listed and compared with the rows here, orb by orb. Only what no
//!   listing of a whole day ([`KEEP`]) showed to be needed is deleted, by the clock of this
//!   process alone: after a restart the day begins anew, whatever a database or a record says.
//! * With any doubt about an orb ([`super::doubt`]) nothing of it is touched, and its day begins
//!   anew. Nor is anything of one that a host is just storing, fetching or checking.
//! * A record that a listing lacks is read, and written again if it is lost. One that is not known
//!   here is read in, and until then the orb may need anything.
//! * Nor does anything go before an operator said that all hosts are back (`confirm-hosts`): the
//!   database that has the memory's keys may be lost only for now.
//! * Records go before what they name, and memory's key before the memory.
//! * It never holds up a sleep or a wake: a failure is told and tried again an hour later.

use super::super::Inner;
use super::{At, Backups, Kind, object, objects, parse_name};
use crate::coordinator::db::Db;
use crate::coordinator::store;
use crate::model::*;
use anyhow::{Context, Result};
use futures::{StreamExt, TryStreamExt};
use rusqlite::Connection;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

/// How long nothing may have needed what is deleted.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// How long the store keeps what says that an orb was deleted, before it is not needed.
const KEEP_WORD: Duration = Duration::from_secs(30 * 24 * 3600);
/// Requests at a time.
const AT_ONCE: usize = 16;
/// How many objects go before the coordinator looks after the backups again.
pub(super) const IN_A_ROW: usize = 200;

/// How often, and [`KEEP`].
fn times() -> (Duration, Duration) {
    // Seconds, `every,keep`.
    fail::fail_point!("coordinator::clear::times", |v| {
        let v = v.unwrap_or_default();
        let mut v = v.split('/').map(|n| n.parse().expect("seconds"));
        let mut next = || Duration::from_secs(v.next().expect("two numbers"));
        (next(), next())
    });
    (Duration::from_secs(3600), KEEP)
}

/// How far it is.
#[derive(Default)]
pub(super) struct Clearing {
    /// When the store was last listed.
    listed: Option<Instant>,
    /// What was listed of each orb and is still to be looked at.
    left: BTreeMap<OrbId, Vec<String>>,
    /// What no listing showed to be needed, since the one from then.
    since: HashMap<String, Instant>,
    /// What was listed of project snapshots from when on, still to be looked at.
    snapshots: Option<(Vec<String>, u64)>,
}

impl Clearing {
    /// Until the next listing.
    pub(super) fn give_up(&mut self) {
        self.left.clear();
        self.snapshots = None;
        self.listed.get_or_insert_with(Instant::now);
    }
    pub(super) fn is_done(&self) -> bool {
        self.left.is_empty() && self.snapshots.is_none()
    }
}

/// What the rows here say that the store has to keep of an orb.
struct Needs {
    /// Rows of `backups`, sealed.
    records: Vec<(String, Vec<u8>)>,
    place: Option<String>,
    /// The orb sleeps with the memory of this record.
    memory: Option<String>,
    /// When it was deleted, by the store.
    deleted_ms: Option<u64>,
}

/// None: nothing of the orb may be touched now.
fn needs(c: &Connection, orb: OrbId) -> Result<Option<Needs>> {
    if super::doubt(c, orb)?.is_some() {
        return Ok(None);
    }
    let id = orb.to_string();
    if c.prepare_cached("SELECT 1 FROM trips WHERE orb_id = ?1")?
        .exists([&id])?
    {
        return Ok(None);
    }
    let mut st = c.prepare_cached(
        "SELECT name, sealed, version FROM backups WHERE orb_id = ?1 ORDER BY seq",
    )?;
    struct Kept {
        name: String,
        sealed: Vec<u8>,
        version: Option<String>,
    }
    let row = |r: &rusqlite::Row| {
        Ok(Kept {
            name: r.get(0)?,
            sealed: r.get(1)?,
            version: r.get(2)?,
        })
    };
    let rows = st
        .query_map([&id], row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut st = c.prepare_cached("SELECT name FROM places WHERE orb_id = ?1")?;
    let place = st.query_map([&id], |r| r.get(0))?.next().transpose()?;
    // By both, as there is no doubt.
    let word = super::words(c, Some(orb))?.remove(&orb);
    let deleted_ms = word.filter(|w| w.at == At::Deleted).map(|w| w.at_ms);
    let here = store::get_orb(c, orb)?.filter(|_| deleted_ms.is_none());
    let at = here.as_ref().and_then(|o| o.location.stored());
    let memory = rows
        .iter()
        .find(|r| at.is_some_and(|v| r.version.as_ref() == Some(&v.0)))
        .map(|r| r.name.clone());
    Ok(Some(Needs {
        memory,
        records: rows.into_iter().map(|r| (r.name, r.sealed)).collect(),
        place,
        deleted_ms,
    }))
}

impl Backups {
    pub(super) async fn delete_all(&self, names: Vec<String>) -> Result<()> {
        let each = names
            .into_iter()
            .map(|n| async move { self.remote.delete(&n).await });
        let all = futures::stream::iter(each).buffer_unordered(AT_ONCE);
        let all = all.try_collect::<Vec<()>>().await;
        all.map(drop).context("clearing the store")
    }

    /// Which of the objects `listed` of `orb` nothing needs, records first.
    async fn unneeded(
        &self,
        db: &Db,
        orb: OrbId,
        listed: &[String],
        n: &Needs,
    ) -> Result<Vec<String>> {
        let scope = format!("orb-{orb}");
        let since = n.deleted_ms.map(|t| unix_ms_now().saturating_sub(t));
        let word_is_old = since.is_some_and(|s| s > KEEP_WORD.as_millis() as u64);
        let mut keep = HashSet::new();
        for (name, sealed) in &n.records {
            if word_is_old {
                continue;
            }
            keep.insert(name.clone());
            if since.is_some() {
                continue;
            }
            let Some(r) = self.read_record(db, name, sealed).await? else {
                return Ok(Vec::new()); // it may need anything
            };
            keep.extend(r.disk().objects(&r.scope).map(|(n, _)| n));
            if let Some(m) = r
                .memory
                .as_ref()
                .filter(|_| n.memory.as_ref() == Some(name))
            {
                keep.extend(objects(&r.scope, &m.manifest, &m.packs).map(|(n, _)| n));
            }
        }
        keep.extend(n.place.clone().filter(|_| !word_is_old));
        let strange =
            |n: &String| parse_name(n).is_none_or(|p| p.0 != scope) && object(n, &scope).is_none();
        if listed.iter().any(strange) {
            return Ok(Vec::new()); // it may need anything
        }
        let mut out: Vec<String> = listed.to_vec();
        out.retain(|n| !keep.contains(n));
        out.sort_by_key(|n| !n.starts_with("records/"));
        Ok(out)
    }

    /// Which of `listed`, all that the store has of `orb`, nothing needs. With any doubt, none.
    /// The caller holds `saving`.
    async fn of_no_use(&self, db: &Db, orb: OrbId, listed: &[String]) -> Result<Vec<String>> {
        let scope = format!("orb-{orb}");
        {
            let mut now = self.now();
            let of_it = |n: &String| parse_name(n).is_some_and(|p| p.0 == scope);
            now.unreadable.retain(|n| !of_it(n) || listed.contains(n));
            if now.no_delete.is_some()
                || now.tasks.iter().any(|t| t.orb.id == orb)
                || now.settling.contains_key(&orb)
                || now.checks.values().any(|c| c.of(&scope))
                || now.unreadable.iter().any(of_it)
            {
                return Ok(Vec::new());
            }
        }
        let names = db.call(move |c| {
            let sql = "SELECT name FROM backups WHERE orb_id = ?1
                       UNION ALL SELECT name FROM places WHERE orb_id = ?1";
            let mut st = c.prepare_cached(sql)?;
            let names = st.query_map([orb.to_string()], |r| r.get::<_, String>(0))?;
            Ok(names.collect::<rusqlite::Result<Vec<_>>>()?)
        });
        let here = names.await?;
        // Of each kind the newest here. One that is newer may be all that there is: so is a whole
        // one after which only a part was read.
        let newest = |kinds: &[Kind]| {
            let all = here.iter().filter_map(|n| parse_name(n));
            all.filter(|p| kinds.contains(&p.2)).map(|p| p.1).max()
        };
        let whole = newest(&[Kind::Full]);
        let last = newest(&[Kind::Full, Kind::Part]);
        let new = listed.iter().filter(|n| !here.contains(n)).any(|n| {
            parse_name(n).is_some_and(|(_, seq, kind)| match kind {
                Kind::Full => Some(seq) > whole,
                Kind::Part => Some(seq) > last,
                Kind::Place => Some(seq) > last.max(newest(&[Kind::Place])),
            })
        });
        if new {
            let unreadable = self.read_in(db, listed).await?;
            self.now().unreadable.extend(unreadable);
            return Ok(Vec::new());
        }
        let mut lacks = here;
        lacks.retain(|n| !listed.contains(n));
        let mut wait = false;
        for n in lacks {
            // One that nobody can read any more is no reason to wait: its orb is damaged by now, or
            // deleted. But what says where an orb is may be all that says that it was deleted.
            let place = parse_name(&n).is_some_and(|p| p.2 == Kind::Place);
            wait |= self.keep_record(db, &n).await? || place;
        }
        if wait {
            return Ok(Vec::new());
        }
        let needs = db.call(move |c| {
            let ready = store::hosts_unconfirmed(c)?.is_none();
            Ok(if ready { needs(c, orb)? } else { None })
        });
        match needs.await? {
            Some(needs) => self.unneeded(db, orb, listed, &needs).await,
            None => Ok(Vec::new()),
        }
    }
}

impl Inner {
    /// Goes on with clearing the store, for about a second.
    pub(super) async fn clear(&self, b: &Backups, state: &mut Clearing) -> Result<()> {
        let (every, keep) = times();
        if state.left.is_empty() && state.listed.is_none_or(|t| t.elapsed() >= every) {
            state.listed = Some(Instant::now());
            let mut sizes: HashMap<String, u64> = HashMap::new();
            let (mut snapshots, began) = (Vec::new(), unix_ms_now());
            for what in ["records/", "data/"] {
                for (name, size) in b.remote.list(what).await? {
                    let scope = name[what.len()..].split('/').next().unwrap_or_default();
                    *sizes.entry(format!("{what}{scope}")).or_default() += size;
                    if name.starts_with("data/snap-") {
                        snapshots.push(name);
                        continue;
                    }
                    // Nothing else is orbd's.
                    let id = scope.strip_prefix("orb-").map(OrbId::parse);
                    if let Some(Ok(orb)) = id {
                        state.left.entry(orb).or_default().push(name);
                    }
                }
            }
            b.now().sizes = sizes;
            state.snapshots = Some((snapshots, began));
            let there: HashSet<&String> = state.left.values().flatten().collect();
            state.since.retain(|n, _| there.contains(n));
        }
        let at = state.listed.unwrap_or_else(Instant::now);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(1)
            && let Some((orb, listed)) = state.left.pop_first()
        {
            let is_data = |n: &String| n.starts_with("data/");
            match listed.iter().any(is_data) {
                true => b.now().empty.remove(&orb),
                false => b.now().empty.insert(orb),
            };
            // Nobody writes a record or a statement, or has an orb restored, meanwhile.
            let _one = b.saving.lock().await;
            let mut due = b.of_no_use(&self.db, orb, &listed).await?;
            for n in &listed {
                if !due.contains(n) {
                    state.since.remove(n);
                }
            }
            due.retain(|n| {
                let since = state.since.entry(n.clone()).or_insert(at);
                at.duration_since(*since) >= keep
            });
            if due.is_empty() {
                continue;
            }
            b.still_owns().await?;
            let part: Vec<String> = due.iter().take(IN_A_ROW).cloned().collect();
            let all = part.len() == due.len();
            let gone = part.clone();
            // Its key first: no memory is then something that got lost.
            let names = part.clone();
            if !self.db.call(move |c| forget(c, orb, &names)).await? {
                continue;
            }
            let (records, data): (Vec<_>, Vec<_>) =
                part.into_iter().partition(|n| n.starts_with("records/"));
            for names in [records, data] {
                b.delete_all(names).await?;
            }
            crate::crash_point!("coordinator::clear::deleted");
            tracing::info!(%orb, objects = gone.len(), "deleted from the store what nothing needs any more");
            metrics::counter!("orbd_backup_objects_deleted_total").increment(gone.len() as u64);
            let done = gone.clone();
            self.db
                .call(move |c| {
                    let tx = c.transaction()?;
                    for n in done {
                        for sql in [
                            "DELETE FROM bad_objects WHERE name = ?1",
                            "DELETE FROM backups WHERE name = ?1",
                        ] {
                            tx.prepare_cached(sql)?.execute([&n])?;
                        }
                        let sql = "DELETE FROM places WHERE name = ?1";
                        if tx.prepare_cached(sql)?.execute([&n])? > 0 && all {
                            // That it was deleted was the last to go: nor is there a record that
                            // the store has lost.
                            let sql = "DELETE FROM backups WHERE orb_id = ?1";
                            tx.execute(sql, [orb.to_string()])?;
                        }
                    }
                    Ok(tx.commit()?)
                })
                .await?;
            let part: HashSet<String> = gone.into_iter().collect();
            let left = listed.into_iter().filter(|n| !part.contains(n));
            let left: Vec<String> = left.collect();
            if !left.iter().any(is_data) {
                b.now().empty.insert(orb);
            }
            match all {
                true => drop(b.data_of(&format!("orb-{orb}")).await?),
                false => drop(state.left.insert(orb, left)),
            }
        }
        if state.left.is_empty()
            && let Some((listed, at)) = state.snapshots.take()
        {
            let left = b.clear_snapshots(&self.db, listed, at).await?;
            state.snapshots = (!left.is_empty()).then_some((left, at));
        }
        Ok(())
    }
}

/// The keys of the memory of `orb` that is among `names`, and of what never was all there: no
/// backup of it is under way. False if there is a doubt about it by now.
fn forget(c: &mut Connection, orb: OrbId, names: &[String]) -> Result<bool> {
    let (id, scope) = (orb.to_string(), format!("orb-{orb}"));
    let tx = c.transaction()?;
    if super::doubt(&tx, orb)?.is_some() {
        return Ok(false);
    }
    let tasks = names.iter().filter_map(|n| object(n, &scope));
    for task in tasks.map(|(t, _)| t).collect::<HashSet<_>>() {
        tx.execute("DELETE FROM memories WHERE task = ?1", [task])?;
    }
    let half = "DELETE FROM memories WHERE orb_id = ?1 AND backup IS NULL";
    tx.execute(half, [id])?;
    tx.commit()?;
    Ok(true)
}
