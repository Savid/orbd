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
//!   listing of a whole day ([`KEEP`]) showed to be needed is deleted.
//! * Memory is of no use from when the orb woke. Once a later whole backup replaced it, an hour of
//!   that is enough ([`SOON`]), also if it had passed by then: nothing here names it any more, and
//!   it is most of what piles up. Not the memory of the last one, though the orb woke since: if its
//!   host is lost, the orb goes on from there.
//! * Only time between listings counts, by the clock of the process that made them: never the time
//!   of day, nor what passed while no coordinator ran. The next process goes on from what the last
//!   one had ([`TABLE`]), if this database and the store fit together as that left them. The day
//!   begins anew if another coordinator, or an orbd that knows nothing of this, had the store in
//!   between; if either has a record that the other lacks, as when an old copy of one is back; if
//!   the last process ended before it had compared all of its last listing, or failed to; and if
//!   the store was closed here and is opened again. Copies of both from one moment are what they
//!   were then, and so is the time that had passed.
//! * An old copy of the database can look right all the same: a listing may leave out the one
//!   statement that an orb was restored. So the last hours of the day ([`ITSELF`]) are always this
//!   process's own, in several listings. Not for memory that was replaced: it is so for good. The
//!   newer whole backup is known here, records only get higher numbers, and none is ever restored
//!   but the last whole one.
//! * With any doubt about an orb ([`super::doubt`]) nothing of it is touched, and its day begins
//!   anew. Nor is anything of one that a host is just storing, fetching or checking.
//! * A record that a listing lacks is read, and written again if it is lost. One that is not known
//!   here is read in, and until then the orb may need anything.
//! * Nor does anything go before an operator said that all hosts are back (`confirm-hosts`): the
//!   database that has the memory's keys may be lost only for now.
//! * Records go before what they name, and memory's key before the memory. What is left of memory
//!   without a key is of no use to anybody: it has no other day to wait for ([`GOING`]).
//! * All that is stored under the task of memory that is needed stays with it, and its day begins
//!   for all of it at once.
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
/// How much of that a process has to see itself, whatever the last one saw.
const ITSELF: Duration = Duration::from_secs(3 * 3600);
/// And memory that a later backup replaced.
const SOON: Duration = Duration::from_secs(3600);
/// How long the store keeps what says that an orb was deleted, before it is not needed.
const KEEP_WORD: Duration = Duration::from_secs(30 * 24 * 3600);
/// Requests at a time.
const AT_ONCE: usize = 16;
/// How many objects go before the coordinator looks after the backups again.
pub(super) const IN_A_ROW: usize = 200;

/// What nothing needed when the store was last compared, for how long by then, and which claim
/// ([`super::owner`]) this coordinator had. Empty while it compares. No part of the schema: a
/// database without it only begins the day anew.
pub(crate) const TABLE: &str = "CREATE TABLE IF NOT EXISTS unneeded (
    name TEXT PRIMARY KEY, claim TEXT NOT NULL, for_ms INTEGER NOT NULL);";

/// The `backup` of memory whose key is gone, until all of it is: no record has this name.
const GOING: &str = "";

/// How often, [`KEEP`], [`SOON`] and [`ITSELF`].
fn times() -> (Duration, Duration, Duration, Duration) {
    // Seconds, `every/keep/soon/itself`. Without `soon`, that is as `keep`; without `itself`, three
    // times `every`, as it is here.
    fail::fail_point!("coordinator::clear::times", |v| {
        let v = v.unwrap_or_default();
        let mut v = v.split('/').map(|n| n.parse().expect("seconds"));
        let mut next = || v.next().map(Duration::from_secs);
        let (every, keep) = (next().expect("two numbers"), next().expect("two numbers"));
        let soon = next().unwrap_or(keep);
        (every, keep, soon, next().unwrap_or(3 * every))
    });
    (Duration::from_secs(3600), KEEP, SOON, ITSELF)
}

/// Since when a listing showed something not to be needed, and for how long an earlier process
/// had seen that.
#[derive(Clone, Copy)]
struct Since {
    at: Instant,
    before: Duration,
}

impl Since {
    fn long(&self, now: Instant) -> Duration {
        self.before
            .saturating_add(now.saturating_duration_since(self.at))
    }
}

/// How far it is.
#[derive(Default)]
pub(super) struct Clearing {
    /// When the store was last listed.
    listed: Option<Instant>,
    /// What was listed of each orb and is still to be looked at.
    left: BTreeMap<OrbId, Vec<String>>,
    /// What no listing showed to be needed, since the one from then.
    since: HashMap<String, Since>,
    /// As it was when the last process last had compared all: for what the first listing here shows
    /// not to be needed either.
    before: HashMap<String, Duration>,
    /// All was compared, and that is still to be written down.
    unsaved: bool,
    /// What was written down is from before the last listing, and could not be deleted yet.
    outdated: bool,
    /// What was listed of project snapshots from when on, still to be looked at.
    snapshots: Option<(Vec<String>, u64)>,
}

impl Clearing {
    /// Goes on where the last process ended, if nothing happened to the store or this database in
    /// between.
    pub(super) async fn begin(b: &Backups, db: &Db) -> Result<Self> {
        let (_, keep, _, itself) = times();
        let most = keep.saturating_sub(itself);
        let follows = b.now().follows.take();
        let read = db.call(move |c| {
            let tx = c.transaction()?;
            let before = {
                let sql = "SELECT name, for_ms FROM unneeded WHERE claim = ?1";
                let mut st = tx.prepare(sql)?;
                let get = |r: &rusqlite::Row| {
                    let ms = u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
                    Ok((r.get(0)?, Duration::from_millis(ms).min(most)))
                };
                match &follows {
                    Some(claim) => st
                        .query_map([claim], get)?
                        .collect::<rusqlite::Result<HashMap<String, _>>>()?,
                    None => HashMap::new(),
                }
            };
            tx.execute("DELETE FROM unneeded", [])?;
            tx.commit()?;
            Ok(before)
        });
        Ok(Self {
            before: read.await?,
            ..Self::default()
        })
    }

    /// Until the next listing.
    pub(super) fn give_up(&mut self) {
        self.left.clear();
        self.unsaved = false; // not all was compared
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
    /// The tasks that stored memory for whole backups before the last one, or whose memory has lost
    /// its key.
    replaced: HashSet<String>,
    /// When it was deleted, by the store.
    deleted_ms: Option<u64>,
}

#[derive(Default)]
struct Unneeded {
    all: Vec<String>,
    /// Of these, what goes after [`SOON`].
    soon: HashSet<String>,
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
    // Of a deleted orb all goes together: it can be brought back until then.
    let last = rows.iter().filter(|r| r.version.is_some());
    let last = last.filter_map(|r| super::seq_of(&r.name)).max();
    let mut st = c.prepare_cached(
        "SELECT task, backup FROM memories WHERE orb_id = ?1 AND backup IS NOT NULL",
    )?;
    let of = st.query_map([&id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let mut replaced = HashSet::new();
    for of in of {
        let (task, backup): (String, String) = of?;
        let before = |s| last.is_some_and(|last| s < last);
        if backup == GOING
            || deleted_ms.is_none()
                && !rows.iter().any(|r| r.name == backup)
                && super::seq_of(&backup).is_some_and(before)
        {
            replaced.insert(task);
        }
    }
    Ok(Some(Needs {
        memory,
        replaced,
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

    /// Which of the objects `listed` of `orb` nothing needs, records first, and which of these are
    /// memory that was replaced.
    async fn unneeded(
        &self,
        db: &Db,
        orb: OrbId,
        listed: &[String],
        n: &Needs,
    ) -> Result<Unneeded> {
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
                return Ok(Unneeded::default()); // it may need anything
            };
            keep.extend(r.disk().objects(&r.scope).map(|(n, _)| n));
            if let Some(m) = r
                .memory
                .as_ref()
                .filter(|_| n.memory.as_ref() == Some(name))
            {
                keep.extend(objects(&r.scope, &m.manifest, &m.packs).map(|(n, _)| n));
                // What its upload left beside it, as the manifests it wrote on the way, goes with
                // it: the key goes with the first object of a task.
                let task = hex::encode(m.manifest.task);
                let beside = |n: &&String| object(n, &scope).is_some_and(|(t, _)| t == task);
                keep.extend(listed.iter().filter(beside).cloned());
            }
        }
        keep.extend(n.place.clone().filter(|_| !word_is_old));
        let strange =
            |n: &String| parse_name(n).is_none_or(|p| p.0 != scope) && object(n, &scope).is_none();
        if listed.iter().any(strange) {
            return Ok(Unneeded::default()); // it may need anything
        }
        let mut out: Vec<String> = listed.to_vec();
        out.retain(|n| !keep.contains(n));
        out.sort_by_key(|n| !n.starts_with("records/"));
        let replaced = |o: &&String| object(o, &scope).is_some_and(|(t, _)| n.replaced.contains(t));
        let soon = out.iter().filter(replaced).cloned().collect();
        Ok(Unneeded { all: out, soon })
    }

    /// Which of `listed`, all that the store has of `orb`, nothing needs. With any doubt, none.
    /// The caller holds `saving`.
    async fn of_no_use(&self, db: &Db, orb: OrbId, listed: &[String]) -> Result<Unneeded> {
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
                return Ok(Unneeded::default());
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
            return Ok(Unneeded::default());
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
            return Ok(Unneeded::default());
        }
        let needs = db.call(move |c| {
            let ready = store::hosts_unconfirmed(c)?.is_none();
            Ok(if ready { needs(c, orb)? } else { None })
        });
        match needs.await? {
            Some(needs) => self.unneeded(db, orb, listed, &needs).await,
            None => Ok(Unneeded::default()),
        }
    }
}

impl Inner {
    /// Goes on with clearing the store, for about a second.
    pub(super) async fn clear(&self, b: &Backups, state: &mut Clearing) -> Result<()> {
        let (every, keep, soon, _) = times();
        if state.left.is_empty() && state.listed.is_none_or(|t| t.elapsed() >= every) {
            // If this ends before all is compared, nobody knows whether something was needed.
            state.unsaved = false;
            state.outdated = true;
            self.drop_outdated(state, true).await;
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
            let task = |(orb, names): (&OrbId, &Vec<String>)| {
                let scope = format!("orb-{orb}");
                let tasks = names
                    .iter()
                    .filter_map(|n| Some(object(n, &scope)?.0.to_owned()));
                tasks.collect::<Vec<_>>()
            };
            let tasks: HashSet<String> = state.left.iter().flat_map(task).collect();
            self.db.call(move |c| gone(c, &tasks)).await?;
            state.unsaved = true;
            crate::crash_point!("coordinator::clear::listed");
        }
        if state.outdated {
            self.drop_outdated(state, false).await;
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
            let Unneeded {
                all: mut due,
                soon: replaced,
            } = b.of_no_use(&self.db, orb, &listed).await?;
            let no_use: HashSet<&String> = due.iter().collect();
            for n in listed.iter().filter(|n| !no_use.contains(n)) {
                state.since.remove(n);
                state.before.remove(n);
            }
            due.retain(|n| {
                let before = state.before.remove(n).unwrap_or_default();
                let since = Since { at, before };
                let since = state.since.entry(n.clone()).or_insert(since);
                since.long(at) >= if replaced.contains(n) { soon } else { keep }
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
        if state.left.is_empty() && state.unsaved {
            state.unsaved = false;
            state.before.clear();
            let saved = self.save_unneeded(b, state, at).await;
            state.outdated &= saved.is_err();
            if let Err(e) = saved {
                // Then the day begins anew after a restart: no reason to clear nothing at all.
                tracing::warn!(error = %format!("{e:#}"), "what nothing in the store needs cannot be written down");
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

    /// Deletes what was written down before the last listing. If that fails, clearing goes on, as
    /// this process does not count it, and it is tried again at each step. The next process does not
    /// count what it cannot delete either ([`Clearing::begin`]).
    async fn drop_outdated(&self, state: &mut Clearing, tell: bool) {
        let gone = self
            .db
            .call(|c| Ok(c.execute("DELETE FROM unneeded", [])?))
            .await;
        state.outdated = gone.is_err();
        if let Err(e) = gone
            && tell
        {
            tracing::warn!(error = %format!("{e:#}"), "what nothing in the store needed before cannot be deleted here");
        }
    }

    /// Writes down what nothing needs, all of the listing from `at` being compared.
    async fn save_unneeded(&self, b: &Backups, state: &Clearing, at: Instant) -> Result<()> {
        let claim = b.claimed().context("the store is another coordinator's")?;
        let ms = |s: &Since| s.long(at).as_millis().min(i64::MAX as u128) as i64;
        let all: Vec<(String, i64)> = state
            .since
            .iter()
            .map(|(n, s)| (n.clone(), ms(s)))
            .collect();
        self.db
            .call(move |c| {
                let tx = c.transaction()?;
                tx.execute("DELETE FROM unneeded", [])?;
                {
                    let sql = "INSERT INTO unneeded(name, claim, for_ms) VALUES (?1, ?2, ?3)";
                    let mut st = tx.prepare(sql)?;
                    for (name, ms) in all {
                        st.execute(rusqlite::params![name, claim, ms])?;
                    }
                }
                Ok(tx.commit()?)
            })
            .await
    }
}

/// The keys of the memory of `orb` that is among `names`, and of what never was all there: no
/// backup of it is under way. False if there is a doubt about it by now, or if the orb sleeps with
/// that memory. More of it may be left in the store than `names`, also if this fails or ends: what
/// it is stays known.
fn forget(c: &mut Connection, orb: OrbId, names: &[String]) -> Result<bool> {
    let (id, scope) = (orb.to_string(), format!("orb-{orb}"));
    let tx = c.transaction()?;
    if super::doubt(&tx, orb)?.is_some() {
        return Ok(false);
    }
    let at = store::get_orb(&tx, orb)?.map(|o| At::of(&o));
    let tasks = names.iter().filter_map(|n| object(n, &scope));
    for task in tasks.map(|(t, _)| t).collect::<HashSet<_>>() {
        if let Some(At::Store(v)) = &at {
            let sql = "SELECT 1 FROM memories m JOIN backups b ON b.name = m.backup
                       WHERE m.task = ?1 AND b.orb_id = ?2 AND b.version = ?3";
            if tx.prepare_cached(sql)?.exists([task, &id, &v.0])? {
                tracing::error!(%orb, task, "the memory that it sleeps with was to be deleted: nothing of it is");
                return Ok(false);
            }
        }
        let sql = "UPDATE memories SET backup = ?2, sealed = x'' WHERE task = ?1";
        tx.execute(sql, [task, GOING])?;
    }
    let half = "DELETE FROM memories WHERE orb_id = ?1 AND backup IS NULL";
    tx.execute(half, [id])?;
    tx.commit()?;
    Ok(true)
}

/// Memory without a key of which the store has nothing any more: `there` are all tasks that it has
/// something of.
fn gone(c: &mut Connection, there: &HashSet<String>) -> Result<()> {
    let tx = c.transaction()?;
    let tasks = {
        let mut st = tx.prepare("SELECT task FROM memories WHERE backup = ?1")?;
        let tasks = st.query_map([GOING], |r| r.get::<_, String>(0))?;
        tasks.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for task in tasks.iter().filter(|t| !there.contains(*t)) {
        tx.execute("DELETE FROM memories WHERE task = ?1", [task])?;
    }
    tx.commit()?;
    Ok(())
}
