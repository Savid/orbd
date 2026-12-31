//! Hosts that offer more memory than they have (`ORBD_MEMORY_OVERBOOK`) and run short of it.
//! Such a host gets no orbs (`Core::place_new`), and has written the sleeps it held in RAM. If that
//! does not help, one orb that runs there is moved as an operator would move it
//! ([`super::errand`]). Without a host that has room for it, nothing happens.
//!
//! An orb whose move fails after it was put to sleep may find no room where it was, the host being
//! short of memory. It worked, and nobody else may wake it, so it is woken again and again until
//! it runs, for as long as it is left alone ([`ORB_RESTS`]).
//!
//! What was moved when is not recorded: a coordinator that restarts has forgotten it.

use super::core::Core;
use super::errand::{at_rest, runs};
use super::hosts::name;
use super::store;
use super::types::ReqAction;
use crate::backend::fleet::backup::last_backups;
use crate::backend::{Availability, PlacementCandidate, PlacementRequest};
use crate::model::*;
use anyhow::Result;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long a host has to help itself.
const HELPS_ITSELF: Duration = Duration::from_secs(60);
/// How long both hosts of a move rest after it.
const HOST_RESTS: Duration = Duration::from_secs(15 * 60);
/// How long an orb that was moved is left alone.
const ORB_RESTS: Duration = Duration::from_secs(2 * 3600);
/// How soon it tries again: to find an orb to move, or to wake one.
const AGAIN: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Guard {
    /// The hosts that are short of memory, and since when.
    short: HashMap<Location, Instant>,
    /// Hosts and orbs that are left alone until then.
    hosts: HashMap<Location, Instant>,
    orbs: HashMap<OrbId, Instant>,
    moving: Option<Move>,
}

struct Move {
    orb: OrbId,
    /// From where, and to where.
    hosts: [Location; 2],
    /// When the orb was last woken, if it still slept once the move was over.
    woken: Option<Instant>,
}

/// The best orb to move is the first by this: one that frees the `lacks` bytes, reckoning that it
/// uses half its memory; one that is `stored`, as there is less to write; the smallest. If none
/// frees enough, the largest.
fn order(memory: u64, stored: bool, lacks: u64) -> (bool, bool, u64) {
    match memory / 2 >= lacks {
        true => (false, !stored, memory),
        false => (true, false, u64::MAX - memory),
    }
}

/// Whether `c` stays well off with an orb of `memory` bytes that uses all of it.
fn has_plenty(c: &PlacementCandidate, memory: u64) -> bool {
    let keeps = c.capacity_ceiling.memory_bytes / 10 * 3;
    c.availability == Availability::Available
        && c.load.is_none_or(|l| l.busy_percent < BUSY_PERCENT)
        && c.memory.is_some_and(|m| {
            m.short_bytes == 0 && m.available_bytes >= memory.saturating_add(keeps)
        })
}

impl Core {
    pub(super) async fn tick_guard(&mut self) -> Result<()> {
        let (now, settling) = (Instant::now(), self.settling());
        let short = self.backends.values().flat_map(|b| b.short_of_memory());
        let short: HashMap<Location, u64> = short.collect();
        self.end_move(now).await?;
        let g = &mut self.guard;
        g.short.retain(|at, _| short.contains_key(at));
        for at in short.keys() {
            g.short.entry(at.clone()).or_insert(now);
        }
        g.hosts.retain(|_, until| *until > now);
        g.orbs.retain(|_, until| *until > now);
        let store = self.backups.as_ref();
        let store = store.is_some_and(|s| s.is_configured() && s.problem().is_none());
        if !store || g.moving.is_some() || !self.errands.is_empty() || settling {
            return Ok(());
        }
        let due = g.short.iter().filter(|(at, since)| {
            now.duration_since(**since) >= crate::wait(HELPS_ITSELF) && !g.hosts.contains_key(at)
        });
        let worst = due.max_by_key(|(at, _)| short[*at]);
        let Some((from, lacks)) = worst.map(|(at, _)| (at.clone(), short[at])) else {
            return Ok(());
        };
        let host = name(&from);
        let Some((orb, to)) = self.orb_to_move(&from, lacks).await? else {
            tracing::warn!(%host, "a host is short of memory, and no orb there can be moved to a host with plenty");
            self.guard.hosts.insert(from, now + crate::wait(AGAIN));
            return Ok(());
        };
        tracing::warn!(%host, orb = %orb.id, to = %name(&to), "a host is short of memory: moving an orb away");
        self.guard.orbs.insert(orb.id, now + crate::wait(ORB_RESTS));
        self.guard.moving = Some(Move {
            orb: orb.id,
            hosts: [from, to.clone()],
            woken: None,
        });
        // Nobody waits for the answer: it is logged.
        let (reply, _) = tokio::sync::oneshot::channel();
        self.begin_errand(orb, to, [true, false, false], String::new(), reply)
            .await
    }

    /// Once the move is over and the orb runs, or is not to run any more, both hosts rest.
    async fn end_move(&mut self, now: Instant) -> Result<()> {
        let id = match &self.guard.moving {
            Some(m) if !self.errands.contains_key(&m.orb) => m.orb,
            _ => return Ok(()),
        };
        let sleeps = self.db.call(move |c| {
            let orb = store::get_orb(c, id)?.filter(at_rest);
            Ok(match orb {
                Some(orb) if !store::is_tombstoned(c, id)? => Some((store::has_job(c, &orb)?, orb)),
                _ => None,
            })
        });
        // At some time it is given up.
        let sleeps = sleeps.await?;
        let sleeps = sleeps.filter(|_| self.guard.orbs.contains_key(&id));
        let Some(m) = &mut self.guard.moving else {
            return Ok(());
        };
        if let Some((busy, orb)) = sleeps {
            // The errand itself has just had it woken.
            let last = *m.woken.get_or_insert(now);
            if !busy && now.duration_since(last) >= crate::wait(AGAIN) {
                m.woken = Some(now);
                let by = store::by_operator(id);
                self.queue_job(&orb, ReqAction::Resume, by, unix_ms_now(), None)
                    .await?;
            }
            return Ok(());
        }
        let until = now + crate::wait(HOST_RESTS);
        let hosts = m.hosts.clone().map(|at| (at, until));
        self.guard.hosts.extend(hosts);
        self.guard.moving = None;
        Ok(())
    }

    /// An orb that runs at `from`, and the host of the same pool that is to have it.
    async fn orb_to_move(
        &self,
        from: &Location,
        lacks: u64,
    ) -> Result<Option<(OrbRecord, Location)>> {
        let Some(backend) = self.backend_of(from) else {
            return Ok(None);
        };
        let at = from.clone();
        let orbs = self.db.call(move |c| {
            let stored = last_backups(c)?;
            let mut out = Vec::new();
            for (orb, _, deleting) in store::live_orbs_created(c)? {
                let here = orb.location == at && runs(&orb) && !deleting;
                if here && store::open_command(c, orb.id)?.is_none() && !store::has_job(c, &orb)? {
                    let memory = orb.spec.template.resources.memory_bytes;
                    out.push((order(memory, stored.contains_key(&orb.id), lacks), orb));
                }
            }
            Ok(out)
        });
        let mut orbs = orbs.await?;
        orbs.retain(|(_, orb)| !self.guard.orbs.contains_key(&orb.id));
        orbs.sort_by_key(|(order, _)| *order);
        for (_, orb) in orbs {
            let request = PlacementRequest {
                target: orb.spec.template.target.clone(),
                resources: orb.spec.template.resources,
                existing: None,
                project_snapshot: None,
            };
            let all = self.candidates(&backend, request, Some(orb.id)).await;
            let all = all.unwrap_or_default();
            let Some(pool) = all.iter().find(|c| c.location == *from).map(|c| &c.pool) else {
                continue;
            };
            let memory = orb.spec.template.resources.memory_bytes;
            let mut to: Vec<_> = all
                .iter()
                .filter(|c| c.location != *from && c.pool == *pool && has_plenty(c, memory))
                .filter(|c| !self.guard.hosts.contains_key(&c.location))
                .collect();
            to.sort_by_key(|c| Reverse(c.memory.map(|m| m.available_bytes)));
            for c in to {
                if self
                    .vet_errand(&orb, &c.location, false, false)
                    .await?
                    .is_ok()
                {
                    let to = c.location.clone();
                    return Ok(Some((orb, to)));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smallest_orb_that_helps_goes_first() {
        let first = |lacks, orbs: &[(u64, bool)]| {
            let best = orbs
                .iter()
                .min_by_key(|(m, stored)| order(*m, *stored, lacks));
            *best.unwrap()
        };
        let orbs = [(16, false), (8, false), (4, true), (12, true)];
        assert_eq!(first(1, &orbs), (4, true));
        assert_eq!(first(3, &orbs), (12, true), "stored before smaller");
        assert_eq!(first(7, &orbs), (16, false));
        assert_eq!(first(9, &orbs), (16, false), "the most that can be done");
    }
}
