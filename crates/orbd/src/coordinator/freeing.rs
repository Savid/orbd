//! When hosts' copies of orbs that are in the store go.
//!
//! A copy stays for a while (`backup.keep_copy_secs`), as a wake there then needs nothing from the
//! store. One that a host fetched stays until the orb was woken: that is what it is for. All that
//! stay count as free space: where something needs it, they go, oldest first. One of an earlier
//! version than the orb's last goes at once.
//!
//! From then on the store may have the only copy. So a host is told to delete one only when the
//! store has just shown the orb's last version whole ([`Handle::prove`]), and if there still is no
//! doubt about it ([`backup::doubt`]) as that is recorded. If there is, the copy stays past its
//! time, `orbd status` says so, and what needs the room is refused.
//!
//! An orb at rest that is not in the store yet takes room that nothing can have. So where there is
//! little left, these are stored without the usual wait ([`Core::tick_room`]), before an orb has to
//! be refused.
//!
//! While a copy is on its way out no orb starts from it. Only its host's word ends that.
//!
//! [`Handle::prove`]: crate::backend::fleet::backup::Handle::prove

use super::core::{Core, Msg, demand};
use super::errand::at_rest;
use super::hosts::name;
use super::pull::Latest;
use super::store;
use crate::backend::CopyOrder;
use crate::backend::fleet::backup::{self, Handle};
use crate::model::*;
use anyhow::Result;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How often a host is told again.
const RESEND: Duration = Duration::from_secs(60);
/// How long the store may take to show what it has.
const PROOF: Duration = Duration::from_secs(120);
/// And how long what it did not show then counts for an operator who asks again.
const AFRESH: Duration = Duration::from_secs(10);

/// How long nothing is tried again of an orb that the store did not show whole.
fn again() -> Duration {
    #[cfg(feature = "failpoints")]
    fail::fail_point!("coordinator::freeing::again", |s| Duration::from_secs(
        s.and_then(|s| s.parse().ok()).unwrap_or(1)
    ));
    Duration::from_secs(300)
}

#[derive(Default)]
pub(super) struct Freeing {
    /// By orb and agent.
    going: HashMap<(OrbId, String), Going>,
    /// Orbs whose copies stay, as the store did not show them whole.
    unproven: HashMap<OrbId, Unproven>,
}

struct Unproven {
    asked: Instant,
    why: String,
    /// The orb then: it says nothing of one that was used or restored since.
    orb: OrbRecord,
}

/// Why the store did not show an orb whole.
#[derive(Debug)]
pub(super) struct Unshown {
    pub why: String,
    /// It is over soon, or by now: asked again at once.
    passes: bool,
}

impl From<anyhow::Error> for Unshown {
    fn from(e: anyhow::Error) -> Self {
        Self {
            passes: e.downcast_ref().is_some_and(|d: &backup::Doubt| d.passes),
            why: format!("{e:#}"),
        }
    }
}

impl From<&str> for Unshown {
    fn from(why: &str) -> Self {
        Self {
            why: why.into(),
            passes: false,
        }
    }
}

/// Whether nothing became of an orb from `a` to `b`. One that was deleted and is restored may have
/// the same place, and no new command.
fn same(a: &OrbRecord, b: &OrbRecord) -> bool {
    let of = |o: &OrbRecord| (backup::At::of(o), o.last_issued_generation);
    a.location == b.location && of(a) == of(b)
}

struct Going {
    version: OrbVersion,
    /// Of what follows.
    since: Instant,
    step: Step,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The store is being asked.
    Asked,
    /// Its host was told.
    Told,
}

/// One that may go.
struct Kept {
    orb: OrbRecord,
    agent: String,
    version: OrbVersion,
    since_ms: u64,
    /// Whether it is of an earlier version than the orb's last, or of a deleted orb.
    outdated: bool,
    /// It was fetched there, and the orb not woken since.
    fetched: bool,
}

/// All copies but those that a job may be about to start from, and those of orbs of which nothing
/// is known here, or not what their last version is. The oldest first.
fn kept(c: &Connection) -> Result<Vec<Kept>> {
    let mut st = c.prepare(
        "SELECT orb_id, agent, version, since_ms, fetched FROM copies ORDER BY since_ms",
    )?;
    let rows: Vec<(String, String, String, i64, bool)> = st
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let last = match rows.is_empty() {
        true => HashMap::new(),
        false => backup::last_backups(c)?,
    };
    let mut out = Vec::new();
    for (orb, agent, version, since, fetched) in rows {
        let id = OrbId::parse(&orb)?;
        let Some(orb) = store::get_orb(c, id)? else {
            continue;
        };
        let version = OrbVersion(version);
        let deleted = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
        let outdated = match (deleted, orb.location.stored(), last.get(&id)) {
            (true, ..) => true,
            (_, Some(v), _) => version != *v,
            // It runs on another host.
            (_, None, Some(last)) => version != last.version,
            (_, None, None) => continue,
        };
        let there = orb.location.stored().is_none() && name(&orb.location) == agent;
        if !deleted && (there || (!outdated && store::has_job(c, &orb)?))
            || backup::doubt(c, id)?.is_some_and(|d| d.passes)
        {
            continue;
        }
        out.push(Kept {
            orb,
            agent,
            version,
            since_ms: since as u64,
            outdated,
            fetched,
        });
    }
    Ok(out)
}

/// Records that `agent` is told to delete its copy of `was`, unless there is a doubt about the orb
/// by now, or it is not as it was when the store was asked: then why. `version`: None if it is to
/// fetch the orb over what it has.
fn record_told(
    c: &mut Connection,
    was: &OrbRecord,
    agent: &str,
    version: Option<&OrbVersion>,
) -> Result<std::result::Result<(), Unshown>> {
    let tx = c.transaction()?;
    if let Some(d) = backup::doubt(&tx, was.id)? {
        return Ok(Err(anyhow::Error::from(d).into()));
    }
    let orb = store::get_orb(&tx, was.id)?;
    if !orb.is_some_and(|o| same(&o, was)) {
        return Ok(Err("it was used meanwhile".into()));
    }
    let sql = "UPDATE copies SET told_ms = ?4
               WHERE orb_id = ?1 AND agent = ?2 AND version = ?3";
    if let Some(v) = version {
        tx.execute(
            sql,
            params![was.id.to_string(), agent, v.0, unix_ms_now() as i64],
        )?;
    }
    tx.commit()?;
    Ok(Ok(()))
}

fn at_agent(orb: &OrbRecord, agent: &str) -> Location {
    Location::Fleet {
        backend_id: orb.location.backend_id().clone(),
        agent_id: AgentId::new(agent),
    }
}

/// Each host with one of them.
fn hosts(kept: &[Kept]) -> HashSet<Location> {
    kept.iter().map(|k| at_agent(&k.orb, &k.agent)).collect()
}

impl Core {
    /// Whether `agent`'s copy of `orb` is on its way out.
    pub(super) fn goes(&self, orb: OrbId, agent: &str) -> bool {
        self.freeing.going.contains_key(&(orb, agent.to_owned()))
    }

    /// [`kept`], and none while the store is not open: it shows no orb whole.
    async fn kept(&self) -> Result<Vec<Kept>> {
        match self.backups.as_ref().is_none_or(|b| b.is_ready()) {
            true => self.db.call(|c| kept(c)).await,
            false => Ok(Vec::new()),
        }
    }

    /// Those whose time is over go.
    pub(super) async fn tick_copies(&mut self) -> Result<()> {
        let Some(store) = self.backups.clone().filter(|s| s.is_configured()) else {
            return Ok(());
        };
        let (keep, now) = (store.keep_copy().as_millis() as u64, unix_ms_now());
        let kept = self.kept().await?;
        self.freeing
            .unproven
            .retain(|o, u| (kept.iter()).any(|k| k.orb.id == *o && same(&k.orb, &u.orb)));
        let mut stay = Vec::new();
        for k in &kept {
            let due = k.outdated || (!k.fetched && now.saturating_sub(k.since_ms) >= keep);
            if let Some(u) = self.freeing.unproven.get(&k.orb.id) {
                stay.push(u.why.clone());
                if u.asked.elapsed() < again() {
                    continue;
                }
                // Said until the store has shown it.
                match due {
                    true => self.free(k).await?,
                    false => drop(self.freeing.unproven.remove(&k.orb.id)),
                }
            } else if due && (k.outdated || self.can_go(k, None)) || self.goes(k.orb.id, &k.agent) {
                self.free(k).await?;
            }
        }
        store.copies_stay(stay.len(), stay.first().cloned());
        self.tick_room(&store).await?;
        // What runs there may have grown.
        for at in hosts(&kept) {
            self.make_room(&at, None, 0).await?;
        }
        Ok(())
    }

    /// Which hosts have no room for two more of the largest orbs that they get, or for one that they
    /// refused of late, even if all copies there went: orbs at rest there are not to wait.
    async fn tick_room(&self, store: &Handle) -> Result<()> {
        let rest = self.db.call(|c| {
            let orbs = store::live_orbs_created(c)?.into_iter().map(|(o, ..)| o);
            let here = |o: &OrbRecord| matches!(o.location, Location::Fleet { .. }) && at_rest(o);
            Ok(orbs.filter(here).map(|o| (o.location.clone(), o)).collect())
        });
        let rest: HashMap<Location, OrbRecord> = rest.await?;
        let mut full = HashSet::new();
        for (at, orb) in rest {
            let host = self.orb_host(&at, &orb);
            let Some(backend) = self.backend_of(&at) else {
                continue;
            };
            // Nothing leaves one that does without the store.
            let Some((_, limit)) = backend.disk(&at).filter(|_| host.store.is_some()) else {
                continue;
            };
            let gets = |o: &&Offering| {
                let runs = || backend.orb_host(&at, &o.spec.target)?.runs;
                o.backend_id == *at.backend_id()
                    && host.pool.as_ref() == Some(&o.pool)
                    && runs() == Some(true)
            };
            let sizes = self.offerings.values().filter(gets);
            let sizes = sizes.map(|o| demand(&self.policy, &o.spec).disk_bytes);
            let largest = sizes.filter(|n| *n <= limit).max().unwrap_or(0);
            let two = Some(largest.saturating_mul(2)).filter(|n| *n <= limit);
            let refused = store.lacked(&name(&at), limit);
            for (want, now) in [(two.unwrap_or(largest), false), (refused, true)] {
                if want == 0 {
                    continue;
                }
                let lacks = self.lacks(&at, None, want).await?;
                if lacks > 0 && lacks > self.droppable(&at, None).await? {
                    full.insert((name(&at), now));
                }
            }
        }
        store.make_room(full);
        Ok(())
    }

    /// [`Self::droppable`] of each host.
    pub(super) async fn all_droppable(&self) -> Result<HashMap<Location, u64>> {
        let mut out = HashMap::new();
        for at in hosts(&self.kept().await?) {
            let n = self.droppable(&at, None).await?;
            out.insert(at, n);
        }
        Ok(out)
    }

    /// The copies that `agent` has of `orbs` are to go now, or once nothing is under way with
    /// them: those that stay, and why.
    pub(super) async fn let_go(
        &mut self,
        agent: &str,
        orbs: &[OrbId],
    ) -> Result<HashMap<OrbId, String>> {
        let kept = self.kept().await?;
        let mut stay = HashMap::new();
        for id in orbs {
            let its = kept.iter().find(|k| k.agent == agent && k.orb.id == *id);
            let Some(k) = its else {
                continue;
            };
            match self.freeing.unproven.get(id) {
                // What an earlier try found may be over.
                Some(u) if u.asked.elapsed() < AFRESH => {
                    stay.insert(*id, u.why.clone());
                    continue;
                }
                _ => drop(self.freeing.unproven.remove(id)),
            }
            if k.outdated || self.can_go(k, None) {
                self.free(k).await?;
            }
        }
        Ok(stay)
    }

    /// `k` is to go: asks the store first, and again before each time that its host is told.
    async fn free(&mut self, k: &Kept) -> Result<()> {
        let key = (k.orb.id, k.agent.clone());
        match self.freeing.going.get(&key) {
            Some(g) if g.step != Step::Told || g.since.elapsed() < crate::wait(RESEND) => {
                return Ok(());
            }
            _ => {}
        }
        let at = at_agent(&k.orb, &k.agent);
        if !self.orb_host(&at, &k.orb).connected || self.fetches_to(k.orb.id, &at) {
            return Ok(()); // told when it is back; or what it fetches replaces this
        }
        let told = self.freeing.going.contains_key(&key);
        let going = Going {
            version: k.version.clone(),
            since: Instant::now(),
            // It may be gone by now.
            step: if told { Step::Told } else { Step::Asked },
        };
        self.freeing.going.insert(key, going);
        self.prove(&k.orb, k.agent.clone()).await
    }

    /// Has the store show the orb's last version whole ([`Msg::Proven`]), for `agent`, which is
    /// to delete what it has of the orb.
    pub(super) async fn prove(&self, orb: &OrbRecord, agent: String) -> Result<()> {
        let latest: std::result::Result<(), Unshown> = match self.latest(orb).await? {
            Latest::Yes => Ok(()),
            Latest::Asked => Err("the store has yet to be read".into()),
            Latest::No(r) => Err(r.message.as_str().into()),
        };
        let (store, tx, orb) = (self.backups.clone(), self.self_tx.clone(), orb.clone());
        tokio::spawn(async move {
            let shown = async {
                latest?;
                match store {
                    Some(s) => s.prove(&orb).await.map_err(Unshown::from),
                    None => Err("no store is configured".into()),
                }
            };
            let shown = tokio::time::timeout(PROOF, shown).await;
            let shown = shown.unwrap_or_else(|_| Err("the store does not answer".into()));
            let _ = tx
                .send(Msg::Proven {
                    orb: Box::new(orb),
                    agent,
                    shown,
                })
                .await;
        });
        Ok(())
    }

    /// The store has shown `was`, as the orb was when it was asked, whole, or has not.
    pub(super) async fn proven(
        &mut self,
        was: OrbRecord,
        agent: String,
        shown: std::result::Result<(), Unshown>,
    ) -> Result<()> {
        let id = was.id;
        let Some(orb) = self.db.call(move |c| store::get_orb(c, id)).await? else {
            return Ok(());
        };
        let at = at_agent(&orb, &agent);
        let key = (id, agent.clone());
        let fetches = self.fetches_to(id, &at);
        if fetches {
            // That one replaces what is there.
            self.freeing
                .going
                .retain(|k, g| *k != key || g.step == Step::Told);
        }
        let going = self.freeing.going.get(&key).filter(|_| !fetches);
        let version = going.map(|g| g.version.clone());
        let shown = match shown {
            Ok(()) if self.backups.as_ref().is_some_and(|b| b.unreadable(id)) => {
                Err("the store has a record of it that cannot be read".into())
            }
            Ok(()) => {
                let (was, version) = (was.clone(), version.clone());
                let told = move |c: &mut _| record_told(c, &was, &agent, version.as_ref());
                self.db.call(told).await?
            }
            no => no,
        };
        self.trip_proven(&orb, &at, &shown).await?;
        if shown.is_ok() {
            self.freeing.unproven.remove(&id);
        }
        let (Some(version), Some(g)) = (version, self.freeing.going.get_mut(&key)) else {
            return Ok(());
        };
        if let Err(Unshown { why, passes }) = shown {
            if !passes && same(&was, &orb) {
                tracing::warn!(orb = %id, agent = %key.1, %why, "a copy of an orb stays: the store does not show the orb whole");
                let asked = Instant::now();
                let u = Unproven {
                    asked,
                    why,
                    orb: was,
                };
                self.freeing.unproven.insert(id, u);
            }
            // One that was told may be deleting it all the same.
            if g.step == Step::Asked {
                self.freeing.going.remove(&key);
            }
            return Ok(());
        }
        let definition = self.definition(&orb);
        let order = CopyOrder::Delete(&version);
        let generation = orb.last_issued_generation;
        let backend = self.backend_of(&at);
        let sent =
            backend.is_some_and(|b| b.copy_order(&at, &definition, generation, order).is_ok());
        match self.freeing.going.get_mut(&key) {
            Some(g) if sent => (g.step, g.since) = (Step::Told, Instant::now()),
            // Asked again later.
            Some(g) if g.step == Step::Asked => drop(self.freeing.going.remove(&key)),
            _ => {}
        }
        Ok(())
    }

    /// `at` said which copies it has: all of them, or that of `only`.
    pub(super) fn copies_said(&mut self, at: &Location, only: Option<OrbId>) {
        let agent = name(at);
        self.freeing.going.retain(|(orb, a), g| {
            // If it is still there, it is a copy like any other: the host used it since, or was
            // not told. What the host has free it said just before.
            *a != agent || only.is_some_and(|o| o != *orb) || g.step == Step::Asked
        });
    }

    /// How much copies on `at` hold that would go for `but`, or for a new orb: by its own report,
    /// as what it has free is.
    pub(super) async fn droppable(&self, at: &Location, but: Option<OrbId>) -> Result<u64> {
        let disk = self.backend_of(at).and_then(|b| b.orb_disk(at));
        let Some(disk) = disk.filter(|d| !d.is_empty() && self.backups.is_some()) else {
            return Ok(0);
        };
        let (agent, kept) = (name(at), self.kept().await?);
        let mut orbs: Vec<OrbId> = kept
            .iter()
            .filter(|k| k.agent == agent && self.can_go(k, but))
            .map(|k| k.orb.id)
            .collect();
        orbs.extend(self.leaving(&agent));
        orbs.sort();
        orbs.dedup();
        let bytes = orbs.iter().filter_map(|o| disk.get(o));
        Ok(bytes.map(|d| d.allocated_bytes).sum())
    }

    /// Whose copies on `agent` are about to be gone, as far as is known.
    fn leaving(&self, agent: &str) -> impl Iterator<Item = OrbId> {
        let f = &self.freeing;
        let going = f.going.iter().filter(move |((o, a), g)| {
            a == agent && (g.step != Step::Asked || !f.unproven.contains_key(o))
        });
        going.map(|((o, _), _)| *o)
    }

    fn can_go(&self, k: &Kept, but: Option<OrbId>) -> bool {
        Some(k.orb.id) != but
            && !self.freeing.unproven.contains_key(&k.orb.id)
            && !self.fetches(k.orb.id)
            && !self.errands.contains_key(&k.orb.id)
    }

    /// How much `at` lacks to have `disk_bytes` free, for `orb` or a new one, besides its reserve
    /// and what is held for the others.
    async fn lacks(&self, at: &Location, orb: Option<OrbId>, disk_bytes: u64) -> Result<u64> {
        let Some((disk, limit)) = self.backend_of(at).and_then(|b| b.disk(at)) else {
            return Ok(0);
        };
        let (backend, pool) = (at.backend_id().to_string(), name(at));
        let used = self
            .db
            .call(move |c| store::pool_used(c, &backend, &pool, orb))
            .await?;
        let held = used.held.disk_bytes + self.arriving(at, orb).disk_bytes + disk_bytes;
        Ok((disk.reserve_bytes + held)
            .saturating_sub(disk.free_bytes)
            .max((disk.allocated_bytes + held).saturating_sub(limit)))
    }

    /// `at` is to have `disk_bytes` free, for `orb` or a new one, besides its reserve and what is
    /// held for the others. If that needs copies to go, true: they do, and it is to be asked again.
    pub(super) async fn make_room(
        &mut self,
        at: &Location,
        orb: Option<OrbId>,
        disk_bytes: u64,
    ) -> Result<bool> {
        let lacks = self.lacks(at, orb, disk_bytes).await?;
        if lacks == 0 {
            return Ok(false);
        }
        let used = self.backend_of(at).and_then(|b| b.orb_disk(at));
        let used = used.unwrap_or_default();
        let bytes = |o: &OrbId| used.get(o).map_or(0, |d| d.allocated_bytes);
        let agent = name(at);
        let mut freed: u64 = self.leaving(&agent).map(|o| bytes(&o)).sum();
        for k in self.kept().await? {
            if freed >= lacks {
                break;
            }
            if k.agent != agent || self.goes(k.orb.id, &agent) || !self.can_go(&k, orb) {
                continue;
            }
            freed += bytes(&k.orb.id);
            self.free(&k).await?;
        }
        Ok(freed > 0)
    }
}
