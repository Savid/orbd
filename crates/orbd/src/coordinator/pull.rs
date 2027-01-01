//! An orb in the store on its way to a host that starts it.
//!
//! A job that starts such an orb goes to a host that has a copy. Else one fetches it first, a
//! *trip*, and the job waits for that in its queue. The trip is the orb's, not the job's: it goes on if the job gives up,
//! and the next one finds the copy there. The orb stays in the store all the while. Only a
//! start takes it out, so a trip can fail, or be forgotten, without harm.
//!
//! Which host: one that runs such orbs and has room, by the same rules as for a new orb. If the
//! orb sleeps, only hosts that can restore its memory count, as long as one is there; one that
//! went away a moment ago, as in a restart, is waited for. If there is none, any will do, and
//! the orb boots from its disk. The whole order, with the pool that the orb's own overflows into,
//! is that of [`turns`].

use super::core::{
    Core, Only, PlacementReport, Refusal, Seen, Step, demand, overflows, plus, refuse,
};
use super::errand::at_rest;
use super::freeing::Unshown;
use super::hosts::{RESEND, name};
use super::store;
use super::turns::{Host, Is, Needs, Turn, turns};
use super::types::*;
use crate::backend::CopyOrder;
use crate::backend::fleet::backup::{Handle, Stored, deleted_later};
use crate::model::*;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long this process waits for the store to open, and for agents to connect, after its
/// start.
const SETTLE: Duration = Duration::from_secs(60);
/// How long new orbs do not overflow after that, as agents may still connect.
const RECONNECT: Duration = Duration::from_secs(10);
/// How long a host that could restore an orb's memory may be away before the orb goes without.
const RESTART: Duration = Duration::from_secs(150);
/// And how long it may take to stop before that: as long as it does by default.
const STOP: Duration = Duration::from_secs(crate::config::agent::DEFAULT_STOP_SECS);
/// How long one that fetches an orb may be away before another does, if one can.
const GONE: Duration = Duration::from_secs(30);
/// And how long if none can: so long it goes on by itself when it is back
/// (`agent::objects::PATIENCE`).
const LOST: Duration = Duration::from_secs(15 * 60);
/// How long a host that could not fetch an orb is not asked again.
const AVOID: Duration = Duration::from_secs(600);
/// How many orbs an agent fetches at a time: with more, all would be too late for the jobs that
/// wait.
const AT_ONCE: usize = 2;
/// A fetch that gets nothing from the store for this long no longer counts among those.
const STILL: Duration = Duration::from_secs(15);
/// And after this long another agent is to try, if the store answers this coordinator.
const IN_VAIN: Duration = Duration::from_secs(60);
/// How often a job that waits is told how far it is.
const TELL: Duration = Duration::from_secs(10);

const NO_COPY: &str = "the orb is in the store, and no host has a copy of it";

pub(super) struct Pulls {
    started: Instant,
    trips: HashMap<OrbId, Trip>,
    /// How many there were.
    begun: u64,
    /// Hosts that could not fetch a version of an orb, and why.
    failed: HashMap<OrbId, Vec<Failed>>,
    /// Hosts that took a start of an orb and then had no room for it, as what, and when.
    refused: HashMap<OrbId, (Location, u64, Instant)>,
    /// Jobs that wait for a host: which, and when they were told.
    pub(super) awaited: HashMap<InvocationId, (Instant, String)>,
}

impl Default for Pulls {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            trips: HashMap::new(),
            begun: 0,
            refused: HashMap::new(),
            failed: HashMap::new(),
            awaited: HashMap::new(),
        }
    }
}

struct Failed {
    at: Location,
    when: Instant,
    why: String,
    version: OrbVersion,
    memory: bool,
    /// Only because it went away or stopped: back, it may try again.
    away: bool,
}

impl Pulls {
    /// How many the same agent fetches before that of `orb`, if it has yet to begin and to wait
    /// for them. Those that a thread waits for go first, and one at a time of the others.
    fn queued(&self, orb: OrbId) -> Option<usize> {
        let its = self.trips.get(&orb).filter(|t| !t.under_way())?;
        let before = self.trips.values().filter(|t| {
            let first = (!t.urgent, t.number) < (!its.urgent, its.number);
            t.at == its.at
                && match t.under_way() {
                    true => t.still.is_none(),
                    false => t.away.is_none() && first,
                }
        });
        let n = before.count();
        (n >= if its.urgent { AT_ONCE } else { 1 }).then_some(n)
    }
}

struct Trip {
    id: FetchId,
    number: u64,
    /// The orb's thread waits for it.
    urgent: bool,
    at: Location,
    version: OrbVersion,
    memory: bool,
    /// What the orb will hold there once it runs.
    needs: Resources,
    ordered: Option<Instant>,
    /// Since when it is under way, and counts as such.
    begun: Option<Instant>,
    /// Since when it gets nothing from the store, if that is too long.
    still: Option<Instant>,
    /// The store was asked whether it has all of the orb, as the host gets nothing.
    doubted: bool,
    /// Since when the host is away.
    away: Option<Instant>,
    told: Option<Instant>,
    /// If the host has something of the orb already: whether the store has shown it whole.
    shown: Option<bool>,
}

impl Trip {
    fn under_way(&self) -> bool {
        self.ordered.is_some() || self.shown.is_some()
    }

    /// `got`: when its host last got something from the store.
    fn look(&mut self, got: Option<Instant>) {
        if !self.under_way() {
            (self.begun, self.still, self.doubted) = (None, None, false);
            return;
        }
        let begun = *self.begun.get_or_insert_with(Instant::now);
        let last = got.map_or(begun, |g| g.max(begun));
        self.still = (last.elapsed() > crate::wait(STILL)).then_some(last);
        self.doubted &= self.still.is_some();
    }
}

/// What the trip `id` of `agent` is to fetch: of which orb, and which version.
pub(crate) fn trip(
    c: &Connection,
    id: FetchId,
    agent: &str,
) -> Result<Option<(OrbId, OrbVersion)>> {
    let sql = "SELECT orb_id, version FROM trips WHERE id = ?1 AND agent = ?2";
    let row: Option<(String, String)> = c
        .query_row(sql, params![id.to_string(), agent], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    row.map(|(o, v)| Ok((OrbId::parse(&o)?, OrbVersion(v))))
        .transpose()
}

/// Who is to have an orb of the store ([`Core::place_stored`]).
pub(super) enum To {
    /// This one has a copy. If it starts without the programs it slept with: what to say of that.
    Copy(Location, Option<&'static str>),
    Fetch(Place),
    /// To be asked again in a moment: who is awaited.
    Wait(String),
}

pub(super) struct Place {
    at: Location,
    /// Whether its memory is restored there.
    memory: bool,
    /// That it goes to the pool that its own overflows into, and why.
    overflowed: Option<String>,
}

/// What becomes of a job that starts an orb of the store.
pub(super) enum Pulled {
    /// It is started there, from the copy.
    Copy(Location),
    Step(Step),
    Refused(Refusal),
}

impl Core {
    /// Finds the host for `head`, a start of `orb`, which is in the store. If none has it that
    /// should start it, one is to fetch it.
    pub(super) async fn pull(
        &mut self,
        head: &Req,
        orb: &OrbRecord,
        report: &mut PlacementReport,
    ) -> Result<Pulled> {
        let waits = Ok(Pulled::Step(Step::Waiting));
        let (Some(v), Some(store)) = (orb.location.stored(), self.backups.clone()) else {
            let m = "the orb is in the store, and none is configured";
            return Ok(Pulled::Refused(refuse(FailureCode::BackendUnavailable, m)));
        };
        let s = store.stored(orb.id, v).await;
        let resumes = matches!(head.action, ReqAction::Resume);
        let to = self.place_stored(orb, s.as_ref().ok(), resumes).await?;
        let trip = self.pulls.trips.get(&orb.id);
        let trip = trip.is_some_and(|t| t.version == *v);
        let Place {
            at: to,
            memory,
            overflowed,
        } = match to {
            Ok(To::Copy(at, loses)) => {
                report.loses = loses;
                return Ok(Pulled::Copy(at));
            }
            _ if trip => {
                self.fetch_soon(orb.id);
                self.say_how_far(head, orb.id, &store);
                return waits;
            }
            Ok(To::Fetch(p)) => p,
            Ok(To::Wait(who)) => {
                self.say_awaited(head, who);
                return waits;
            }
            Err(no) => {
                if self.not_woken_there(orb.id, &no).await? || s.is_err() && self.settling() {
                    return waits;
                }
                return Ok(Pulled::Refused(match s {
                    Ok(_) => no,
                    Err(e) => also(no, &format!("{e:#}")),
                }));
            }
        };
        let s = s?;
        let bytes = self.wake_headroom(orb) + s.bytes(memory);
        if self.make_room(&to, Some(orb.id), bytes).await? {
            return waits;
        }
        let mut m = format!("{} fetches the orb from the store", name(&to));
        let reason = overflowed.as_deref().unwrap_or("its thread waits for it");
        self.begin_trip(orb, v, to, memory, true, reason).await?;
        if let Some(n) = self.pulls.queued(orb.id) {
            m += &format!(", after {n} others");
        }
        if let Some(why) = overflowed {
            m += &format!("; {why}");
        }
        if !memory && asleep(orb) {
            m += &format!(". {}", boots_from_disk(&s));
        }
        if let Some(f) = self.pulls.failed.get(&orb.id).and_then(|f| f.last()) {
            m += &format!(". Before that, {} did not get it: {}", name(&f.at), f.why);
        }
        self.send_progress(head.invocation_id, m);
        waits
    }

    /// The host `at` took a start of `orb`, which is at rest again, and had no room for it. If
    /// another could take it, it is stored for that now, and once it is, others are asked first for
    /// a while. Until then its host is, if it seems to have room. Whether it is to be stored.
    pub(super) async fn host_refused(&mut self, orb: &OrbRecord, at: &Location) -> Result<bool> {
        let refused = &mut self.pulls.refused;
        refused.retain(|_, (.., when)| when.elapsed() < AVOID);
        let as_of = orb.last_issued_generation;
        refused.insert(orb.id, (at.clone(), as_of, Instant::now()));
        if orb.location.stored().is_none()
            && self.elsewhere(orb, !asleep(orb), true).await?.is_ok()
            && let Some(store) = &self.backups
        {
            // Why it cannot be, `orbd status` says.
            return Ok(store.hurry(orb).is_none());
        }
        Ok(false)
    }

    /// Whether `at` did, lately and since the orb's last command.
    fn refused_by(&self, orb: &OrbRecord, at: &Location) -> bool {
        let of = self.pulls.refused.get(&orb.id);
        of.is_some_and(|(by, as_of, when)| {
            by == at && *as_of == orb.last_issued_generation && when.elapsed() < AVOID
        })
    }

    /// `head`, a start of `orb`, at rest on its host and not in the store yet, was refused there
    /// with `no`. None: it waits, until its host is back, or until the orb is in the store if
    /// another host would take it from there as it is. That one is chosen only then. Else what it
    /// is refused with.
    pub(super) async fn home_refuses(
        &mut self,
        head: &Req,
        orb: &OrbRecord,
        mut no: Refusal,
    ) -> Result<Option<Refusal>> {
        let Some(store) = self.backups.clone().filter(|s| s.is_configured()) else {
            return Ok(Some(no));
        };
        let fleet = matches!(orb.location, Location::Fleet { .. });
        if !fleet || !at_rest(orb) {
            return Ok(Some(no));
        }
        let (at, target) = (name(&orb.location), &orb.spec.template.target);
        if no.code == FailureCode::BackendUnavailable {
            let h = self.orb_host(&orb.location, orb);
            if h.removed {
                return Ok(Some(no));
            }
            let unheard = || {
                let disk = self
                    .backend_of(&orb.location)
                    .and_then(|b| b.disk(&orb.location));
                disk.is_none()
            };
            let back = match (h.draining, h.away) {
                (Some(d), _) => d < crate::wait(STOP),
                (None, Some(a)) => a < crate::wait(RESTART),
                // This process has not heard of it yet.
                (None, None) => self.settling() && (!h.connected || unheard()),
            };
            if back {
                let who = format!("{at}, which is not back yet: it is in no other place");
                self.say_awaited(head, who);
                return Ok(None);
            }
            no.message +=
                "; the orb is not stored yet: send the message again once the host is back";
            return Ok(Some(no));
        }
        if !self.host_cannot_take(&no, &orb.location) {
            return Ok(Some(no));
        }
        if self.elsewhere(orb, !asleep(orb), true).await?.is_err() {
            // One that could take it may not be back yet.
            let wait = self.settling() && self.may_come(orb.location.backend_id(), target);
            if wait {
                self.say_awaited(head, "agents that have yet to connect".into());
            }
            return Ok((!wait).then_some(no));
        }
        if self.settling() && store.is_opening() {
            self.say_store_awaited(head);
            return Ok(None);
        }
        let wanted = match store.is_ready() {
            true => store.want(orb),
            false => Err(store.problem().unwrap_or_default()),
        };
        match wanted {
            Ok(far) => {
                let why = match no.code {
                    FailureCode::UnsupportedCapability => "cannot run it now",
                    _ => "has no room for it now",
                };
                let who = format!("the store, for another host to wake it: {at} {why}; {far}");
                self.say_awaited(head, who);
                Ok(None)
            }
            Err(why) => {
                no.message += &format!(
                    "; another host could wake the orb once it is in the store, but it is not yet: {why}"
                );
                Ok(Some(no))
            }
        }
    }

    /// Whether `orb`, which is in the store, would wake now, by what decides it for a job that
    /// starts it. Changes nothing.
    pub(super) async fn would_wake(
        &mut self,
        orb: OrbId,
    ) -> Result<std::result::Result<(), Refusal>> {
        let found = self.db.call(move |c| store::get_orb(c, orb)).await?;
        let Some((orb, v)) = found.and_then(|o| o.location.stored().cloned().map(|v| (o, v)))
        else {
            return Ok(Ok(()));
        };
        let wait = |m: &str| Ok(Err(refuse(FailureCode::BackendUnavailable, m)));
        match self.latest(&orb).await? {
            Latest::Yes => {}
            Latest::Asked => return wait("the store has yet to be read"),
            Latest::No(r) => return Ok(Err(r)),
        }
        let Some(store) = self.backups.clone() else {
            return Ok(Ok(()));
        };
        let s = store.stored(orb.id, &v).await;
        self.only_asks = true;
        let placed = self.place_stored(&orb, s.as_ref().ok(), false).await;
        self.only_asks = false;
        let placed = placed?;
        if matches!(placed, Ok(To::Copy(..))) {
            return Ok(Ok(()));
        }
        let problem = store.problem();
        if problem.is_none() && self.fetches(orb.id) {
            return Ok(Ok(()));
        }
        let problem = problem.map(|why| format!("it cannot be used now: {why}"));
        let problem = problem.or_else(|| s.err().map(|e| format!("{e:#}")));
        Ok(match (placed, problem) {
            (Err(no), Some(why)) => Err(also(no, &why)),
            (_, Some(why)) => Err(also(refuse(FailureCode::BackendUnavailable, NO_COPY), &why)),
            (Ok(To::Wait(who)), None) => Err(refuse(
                FailureCode::BackendUnavailable,
                format!("the orb waits for {who}"),
            )),
            (placed, None) => placed.map(|_| ()),
        })
    }

    /// `to` is to fetch `orb` as `v`, with its memory if it has any.
    async fn begin_trip(
        &mut self,
        orb: &OrbRecord,
        v: &OrbVersion,
        to: Location,
        memory: bool,
        urgent: bool,
        reason: &str,
    ) -> Result<()> {
        self.pulls.begun += 1;
        let t = Trip {
            id: FetchId::generate(),
            number: self.pulls.begun,
            urgent,
            at: to.clone(),
            version: v.clone(),
            memory,
            needs: demand(&self.policy, &orb.spec.template),
            ordered: None,
            begun: None,
            still: None,
            doubted: false,
            away: None,
            told: None,
            shown: None,
        };
        let (id, orb_id, agent, version) = (t.id, orb.id, name(&to), v.clone());
        self.db
            .call(move |c| {
                c.execute(
                    "INSERT OR REPLACE INTO trips(orb_id, id, agent, version, memory)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![orb_id.to_string(), id.to_string(), agent, version.0, memory],
                )?;
                Ok(())
            })
            .await?;
        crate::crash_point!("coordinator::pull::begun");
        tracing::info!(orb = %orb.id, amp_orb_id = %orb.identity.amp_orb_id, to = %name(&to), memory, %reason, "an agent fetches an orb from the store");
        metrics::counter!("orbd_pulls_total").increment(1);
        self.pulls.trips.insert(orb.id, t);
        self.order_trip(orb).await
    }

    /// `to`, which an operator named, is to fetch `orb`; `lose_processes`: also if it cannot
    /// restore the memory; `urgent`: its thread waits for it.
    pub(super) async fn fetch_to(
        &mut self,
        orb: &OrbRecord,
        to: &Location,
        lose_processes: bool,
        urgent: bool,
    ) -> Result<std::result::Result<(), Refusal>> {
        let away = |m: String| Ok(Err(refuse(FailureCode::BackendUnavailable, m)));
        let (Some(v), Some(store)) = (orb.location.stored(), self.backups.clone()) else {
            return away("it is not in the store".into());
        };
        let its = name(to);
        match self.latest(orb).await? {
            Latest::Yes => {}
            Latest::Asked => return Ok(Ok(())), // tried again
            Latest::No(r) => return Ok(Err(r)),
        }
        let s = match store.stored(orb.id, v).await {
            Ok(s) => s,
            Err(_) if self.pulls.started.elapsed() < crate::wait(SETTLE) => return Ok(Ok(())),
            Err(e) => return away(format!("{e:#}")),
        };
        let host = self.orb_host(to, orb);
        if !host.connected && self.pulls.started.elapsed() < crate::wait(SETTLE) {
            return Ok(Ok(()));
        }
        let Some(can) = host.store.filter(|h| h.needs == s.record.needs) else {
            return away(format!("{its} is not there, or does not run such orbs now"));
        };
        let memory = s.memory.as_ref().is_some_and(|m| m.needs == can.memory);
        if s.memory.is_some() && !memory && !lose_processes {
            return away(format!("{its} cannot restore its memory"));
        }
        if asleep(orb) && !memory && !s.record.synced {
            return away(format!(
                "its memory may hold files that its disk lacks, and {its} cannot restore it: let \
                 it wake and sleep again first"
            ));
        }
        let bytes = s.bytes(memory);
        // It was not short when the move began.
        let room = self.room_to_fetch(orb, vec![to.clone()], bytes, host.pool, false, true);
        if let Err(r) = room.await? {
            return Ok(Err(r));
        }
        let bytes = self.wake_headroom(orb) + bytes;
        if self.make_room(to, Some(orb.id), bytes).await? {
            return Ok(Ok(())); // tried again
        }
        let v = v.clone();
        let reason = "an operator moves it";
        self.begin_trip(orb, &v, to.clone(), memory, urgent, reason)
            .await?;
        Ok(Ok(()))
    }

    /// A thread waits for `orb`, which is being fetched.
    fn fetch_soon(&mut self, orb: OrbId) {
        if let Some(t) = self.pulls.trips.get_mut(&orb) {
            t.urgent = true;
        }
    }

    /// How many others are fetched before `orb`, if it waits for them.
    pub(super) fn fetched_after(&self, orb: OrbId) -> Option<usize> {
        self.pulls.queued(orb)
    }

    /// Whether a host is fetching it.
    pub(super) fn fetches(&self, orb: OrbId) -> bool {
        self.pulls.trips.contains_key(&orb)
    }

    /// Whether that is `at`.
    pub(super) fn fetches_to(&self, orb: OrbId, at: &Location) -> bool {
        self.pulls.trips.get(&orb).is_some_and(|t| t.at == *at)
    }

    /// Why `at` could not fetch it as `v`, if it tried `since` then.
    pub(super) fn could_not_fetch(
        &self,
        orb: OrbId,
        v: &OrbVersion,
        at: &Location,
        since: Instant,
    ) -> Option<String> {
        let mut all = self.pulls.failed.get(&orb)?.iter();
        let f = all.find(|f| f.at == *at && f.when > since && f.version == *v)?;
        Some(f.why.clone())
    }

    /// The one of `hosts` with the most room for `orb`, of which it has to write `bytes`. `guest`:
    /// `pool` is not its own, but overflowed into. `short_too`: [`Only::short_too`].
    pub(super) async fn room_to_fetch(
        &self,
        orb: &OrbRecord,
        hosts: Vec<Location>,
        disk_bytes: u64,
        pool: Option<PoolId>,
        guest: bool,
        short_too: bool,
    ) -> Result<std::result::Result<Location, Refusal>> {
        let only = Only {
            orb: orb.id,
            hosts,
            disk_bytes,
            short_too,
        };
        let offering = Offering {
            id: orb.offering_id.clone(),
            amp_endpoint: orb.identity.amp_endpoint.clone(),
            backend_id: orb.location.backend_id().clone(),
            pool: pool.unwrap_or_default(),
            overflow: None,
            spec: orb.spec.template.clone(),
            spill_to: Vec::new(),
        };
        let mut seen = Seen::default();
        seen.guest = guest;
        let placed = self
            .place_new(&offering, None, &mut seen, &[], Some(&only))
            .await?;
        Ok(placed.map(|(c, ..)| c.location))
    }

    /// Nothing is said while the store is only asked about one orb: that takes no time.
    pub(super) fn say_store_awaited(&mut self, head: &Req) {
        let Some(store) = self.backups.as_ref().filter(|s| !s.is_ready()) else {
            return;
        };
        let inv = head.invocation_id;
        if self
            .told_store
            .get(&inv)
            .is_some_and(|t| t.elapsed() < crate::wait(TELL))
        {
            return;
        }
        self.told_store.insert(inv, Instant::now());
        let m = match store.problem() {
            Some(why) => format!("waits for the backup store: {why}"),
            None => "waits until the backup store has been read".to_owned(),
        };
        self.send_progress(inv, m);
    }

    /// If `head` is a start of an orb that only the store has, or is to have first: what it waited
    /// for.
    pub(super) async fn kept_by_the_store(&self, head: &Req) -> Result<Option<String>> {
        let (ep, amp) = (head.amp_endpoint.clone(), head.amp_orb_id.clone());
        let get = move |c: &mut _| store::get_orb_by_identity(c, ep.as_str(), amp.as_str());
        let starts = matches!(head.action, ReqAction::Spawn { .. });
        let orb = match starts {
            true => self.db.call(get).await?,
            false => None,
        };
        let awaited = self.pulls.awaited.get(&head.invocation_id);
        let awaited = awaited.map(|(_, who)| {
            format!("the orb waited for {who}: send the message again in a few minutes")
        });
        let v = orb.as_ref().and_then(|o| o.location.stored().cloned());
        let Some((orb, v)) = orb.clone().zip(v) else {
            let stores =
                (orb.as_ref().zip(self.backups.as_ref())).is_some_and(|(o, b)| b.is_storing(o));
            let more = match stores {
                true => ". It is still being stored, also without this job",
                false => "",
            };
            return Ok(awaited.filter(|_| starts).map(|why| why + more));
        };
        let trip = self.pulls.trips.get(&orb.id).map(|t| name(&t.at));
        let problem = self.backups.as_ref().and_then(|b| b.problem());
        Ok(match (problem, trip) {
            (Some(why), _) => {
                let mut m = format!("the orb is in the store, which cannot be used now: {why}");
                for at in self.copies_of(&orb, &v).await? {
                    if !self.orb_host(&at, &orb).connected {
                        m += &format!("; {}, which has a copy, is not connected", name(&at));
                    }
                }
                Some(m)
            }
            (None, Some(at)) => Some(format!("{at} still fetches the orb from the store")),
            (None, None) => awaited,
        })
    }

    fn say_awaited(&mut self, head: &Req, who: String) {
        let inv = head.invocation_id;
        let told = self.pulls.awaited.get(&inv);
        if told.is_none_or(|(t, _)| t.elapsed() >= crate::wait(TELL)) {
            self.send_progress(inv, format!("the orb waits for {who}"));
            self.pulls.awaited.insert(inv, (Instant::now(), who));
        }
    }

    fn say_how_far(&mut self, head: &Req, orb: OrbId, store: &Handle) {
        let queued = self.pulls.queued(orb);
        let Some(t) = self.pulls.trips.get_mut(&orb) else {
            return;
        };
        if t.told.is_some_and(|t| t.elapsed() < crate::wait(TELL)) {
            return;
        }
        t.told = Some(Instant::now());
        let far = match (queued, t.still) {
            _ if t.away.is_some() => "it is not connected".to_owned(),
            (Some(n), _) => format!("waits for {n} others"),
            (None, Some(since)) => {
                let secs = since.elapsed().as_secs();
                let why = store
                    .problem()
                    .map(|w| format!(", and the store cannot be used: {w}"));
                format!("it has got nothing for {secs} s{}", why.unwrap_or_default())
            }
            (None, None) => format!("{} objects so far", store.progress(t.id).0),
        };
        let m = format!("{} fetches the orb from the store: {far}", name(&t.at));
        self.send_progress(head.invocation_id, m);
    }

    /// The hosts that may have `orb`, which is in the store as `s` (None: that cannot be read, and
    /// none can fetch it), and those that have a copy.
    pub(super) async fn hosts_for(
        &self,
        orb: &OrbRecord,
        s: Option<&Stored>,
        v: &OrbVersion,
    ) -> Result<Vec<Host>> {
        let backend = self.backend_of(&orb.location);
        let all = backend.map(|b| b.orb_hosts(&orb.spec.template.target));
        let memory = s.and_then(|s| s.memory.as_ref()).filter(|_| asleep(orb));
        // Its memory may be what was damaged, and not be asked for any more.
        let failed = self.pulls.failed.get(&orb.id).into_iter().flatten();
        let failed: Vec<_> = failed
            .filter(|f| f.when.elapsed() < AVOID && f.version == *v && !f.away)
            .filter(|f| s.is_some_and(|s| s.memory.is_some()) || !f.memory)
            .collect();
        let pool = self.home_pool(orb, v).await?;
        let over = self.overflow_of(orb, pool.as_ref());
        let copies = self.copies_of(orb, v).await?;
        let sent = match self.errands.get(&orb.id) {
            Some(e) => Some((name(&e.to), true)),
            None => self.preferred(orb, v).await?,
        };
        let mut out = Vec::new();
        for (at, h) in all.unwrap_or_default() {
            let (its, copy) = (name(&at), copies.contains(&at));
            let guest = over.is_some() && h.pool == over;
            let own = h.pool.is_none() || pool.is_none() || h.pool == pool;
            let named = sent.as_ref().filter(|(to, _)| *to == its);
            if h.removed || !(copy || own || guest) {
                continue;
            }
            let keeps = match (memory, &h.store) {
                (Some(m), Some(h)) => h.memory == m.needs,
                _ => true,
            };
            let fits =
                (h.store.as_ref()).is_some_and(|h| s.is_some_and(|s| h.needs == s.record.needs));
            let closed = match (self.closed(&at), &h.store) {
                (Some(c), _) => Some(c.refusal(&its)),
                // Its orbs stay on it: that it has a copy is from before.
                (None, None) => Some(format!("{its} does without the store")),
                (None, Some(_)) => None,
            };
            let back = match (h.draining, h.away) {
                (Some(d), _) if d < crate::wait(STOP) => Some(("stops", false)),
                (None, Some(a)) if a < crate::wait(RESTART) => {
                    Some(("is away", a < crate::wait(RECONNECT)))
                }
                _ => None,
            };
            let is = if !(own || guest || named.is_some()) {
                let [p, pool] = [&h.pool, &pool].map(|p| p.clone().unwrap_or_default());
                Is::No(format!("{its} is in pool {p}, and the orb in {pool}"))
            } else if h.connected && h.draining.is_none() {
                closed.map_or(Is::Open, Is::Closed)
            } else if let Some((how, at_once)) = back
                && memory.is_some()
                && (keeps && fits && (copy || closed.is_none()))
            {
                let who = format!("{its}, which can restore its memory and {how}");
                Is::Soon(who, at_once)
            } else {
                Is::No(format!("the orb's host {its} is unavailable"))
            };
            out.push(Host {
                fetches: is == Is::Open && fits && !failed.iter().any(|f| f.at == at),
                fetched: copy && guest && self.was_fetched(orb.id, &at).await?,
                named: named.is_some_and(|(_, loses)| keeps || *loses),
                refused: self.refused_by(orb, &at),
                at,
                is,
                guest,
                keeps,
                copy,
            });
        }
        Ok(out)
    }

    /// Whether there are hosts that have not been heard of since this process started, or have only
    /// just connected: until one reports its disk, it seems to have no room.
    fn may_come(&self, backend: &BackendId, target: &ExecutionTarget) -> bool {
        let Some(backend) = self.backends.get(backend) else {
            return false;
        };
        let mut hosts = backend.orb_hosts(target).into_iter();
        hosts.any(|(at, h)| match h.connected {
            true => h.runs == Some(true) && backend.disk(&at).is_none(),
            false => !h.removed && h.runs.is_none(),
        })
    }

    /// Whether to wait, right after the start, for hosts of a new orb's own pool: some may not
    /// have connected yet, or not said what room they have.
    pub(super) fn own_pool_may_come(&self, o: &Offering) -> bool {
        self.pulls.started.elapsed() < crate::wait(RECONNECT)
            && self.may_come(&o.backend_id, &o.spec.target)
    }

    /// Whether this process has only just started, and may not know much yet.
    pub(super) fn settling(&self) -> bool {
        self.pulls.started.elapsed() < crate::wait(SETTLE)
    }

    /// Who is to have `orb`, which is in the store as `s` (None: that cannot be read), by the order
    /// of [`turns`]. One that an operator moves goes nowhere else. `resumes`: only to go on with
    /// its programs.
    async fn place_stored(
        &mut self,
        orb: &OrbRecord,
        s: Option<&Stored>,
        resumes: bool,
    ) -> Result<std::result::Result<To, Refusal>> {
        self.pulls.failed.retain(|_, f| {
            f.retain(|f| f.when.elapsed() < AVOID);
            !f.is_empty()
        });
        let Some(v) = orb.location.stored() else {
            return Ok(Err(refuse(FailureCode::BackendUnavailable, NO_COPY)));
        };
        let hosts = self.hosts_for(orb, s, v).await?;
        let programs = s.is_some_and(|s| s.memory.is_some()) && asleep(orb);
        let settles = self.settling()
            && (s.is_none() || self.may_come(orb.location.backend_id(), &orb.spec.template.target));
        let needs = Needs {
            resumes,
            unsynced: programs && s.is_some_and(|s| !s.record.synced),
            coming: settles.then(|| self.pulls.started.elapsed() < crate::wait(RECONNECT)),
        };
        let errand = self.errands.get(&orb.id).map(|e| e.to.clone());
        let turns = match &errand {
            Some(to) => {
                let there = hosts.iter().filter(|h| h.at == *to && h.copy);
                there.map(Turn::Copy).collect()
            }
            None => turns(needs, &hosts),
        };
        let unavailable = |m: String| refuse(FailureCode::BackendUnavailable, m);
        let mut has = hosts.iter().filter(|h| h.copy).map(|h| match &h.is {
            Is::No(why) | Is::Closed(why) => why.clone(),
            _ => format!("{} has the orb, but cannot restore its memory", name(&h.at)),
        });
        let mut no_copy = unavailable(has.next().unwrap_or_else(|| NO_COPY.into()));
        let (mut at_home, mut elsewhere, mut advice) = (None, None, None);
        for turn in turns {
            let hosts_asked = match turn {
                Turn::Copy(h) => match self.room_at(orb, &h.at, true).await? {
                    Ok(_) => {
                        let loses = s.filter(|_| !h.keeps).map(boots_from_disk);
                        return Ok(Ok(To::Copy(h.at.clone(), loses)));
                    }
                    Err(r) => {
                        no_copy = r;
                        continue;
                    }
                },
                Turn::Wait(who) => return Ok(Ok(To::Wait(who))),
                Turn::Fetch(hosts) => hosts,
            };
            let (Some(s), Some(first)) = (s, hosts_asked.first()) else {
                continue;
            };
            let (memory, guest) = (programs && first.keeps, first.guest);
            // One that is at it has its room already.
            let trip = self.pulls.trips.get(&orb.id).filter(|t| t.version == *v);
            if let Some(h) = trip.and_then(|t| hosts_asked.iter().find(|h| h.at == t.at)) {
                return Ok(Ok(To::Fetch(Place {
                    at: h.at.clone(),
                    memory,
                    overflowed: None,
                })));
            }
            let pool = self.orb_host(&first.at, orb).pool;
            // Where an operator sent it, if that one's copy is gone. No room is kept from that.
            // A host that is short of memory only if no other of these can take it.
            let named = hosts_asked.iter().filter(|h| h.named);
            let named: Vec<_> = named.map(|h| h.at.clone()).collect();
            let all: Vec<_> = hosts_asked.iter().map(|h| h.at.clone()).collect();
            let mut room = Err(no_copy.clone());
            for (ask, guest, short_too) in [
                (&named, false, false),
                (&all, guest, false),
                (&named, false, true),
                (&all, guest, true),
            ] {
                if room.is_err() && !ask.is_empty() {
                    let bytes = s.bytes(memory);
                    room = self
                        .room_to_fetch(orb, ask.clone(), bytes, pool.clone(), guest, short_too)
                        .await?;
                }
            }
            match room {
                Ok(at) => {
                    let why = at_home.unwrap_or_else(|| self.nobody_at_home(orb, &hosts));
                    let overflowed = guest.then(|| overflows(&at, &pool.unwrap_or_default(), &why));
                    return Ok(Ok(To::Fetch(Place {
                        at,
                        memory,
                        overflowed,
                    })));
                }
                Err(r) if guest => elsewhere = Some(r.message),
                Err(r) => {
                    // Whether others are there, which would lose its programs.
                    advice =
                        memory.then(|| hosts.iter().any(|h| h.fetches && !h.guest && !h.keeps));
                    at_home = Some(r);
                }
            }
        }
        if errand.is_some() || s.is_none() {
            return Ok(Err(no_copy));
        }
        let mut home = at_home.unwrap_or_else(|| self.nobody_at_home(orb, &hosts));
        if let Some(others) = advice {
            home.message += ". Only these can restore its memory: pause something there";
            if others {
                home.message += &format!(
                    ", or wake it elsewhere without its programs: `orbd orb move {} --to <agent> \
                     --lose-processes`",
                    orb.identity.amp_orb_id
                );
            }
        }
        let mut no = also(no_copy, &home.message);
        if let Some(why) = elsewhere {
            no = also(no, &why);
        }
        Ok(Err(no))
    }

    /// Why none of `hosts` in the own pool of `orb` was asked to fetch it.
    fn nobody_at_home(&self, orb: &OrbRecord, hosts: &[Host]) -> Refusal {
        let own = || hosts.iter().filter(|h| !h.guest);
        let failed = self.pulls.failed.get(&orb.id).and_then(|f| f.last());
        let m = if let Some(who) = own().find_map(|h| match &h.is {
            Is::Soon(who, _) => Some(who),
            _ => None,
        }) {
            format!("it has {who}")
        } else if own().any(|h| h.fetches) {
            "none there can restore its memory".to_owned()
        } else if let Some(f) = failed {
            format!("{} could not fetch it: {}", name(&f.at), f.why)
        } else {
            let mut m = "no agent is there that can fetch it and run it".to_owned();
            for h in own() {
                if let Is::Closed(why) = &h.is {
                    m += &format!("; {why}");
                }
            }
            m
        };
        refuse(FailureCode::BackendUnavailable, m)
    }

    /// Tells the host of the orb's trip to fetch it: at first, and until it says that it has it,
    /// or cannot.
    async fn order_trip(&mut self, orb: &OrbRecord) -> Result<()> {
        let (Some(t), Some(store)) = (self.pulls.trips.get(&orb.id), self.backups.clone()) else {
            return Ok(());
        };
        if self.pulls.queued(orb.id).is_some() {
            return Ok(());
        }
        match self.latest(orb).await? {
            Latest::Yes => {}
            Latest::Asked => return Ok(()),
            // No job waits for it any more, and it is not the host's fault.
            Latest::No(r) => {
                tracing::warn!(orb = %orb.id, at = %name(&t.at), why = %r.message, "an orb is not fetched");
                return self.end_trip(orb.id, None).await;
            }
        }
        let (id, at, version, memory) = (t.id, t.at.clone(), t.version.clone(), t.memory);
        // What it has of the orb goes first, and only once this version was shown whole.
        let has = self.backend_of(&at).and_then(|b| b.orb_disk(&at));
        if t.shown.is_none() && has.is_none_or(|d| d.contains_key(&orb.id)) {
            self.prove(orb, name(&at)).await?;
            if let Some(t) = self.pulls.trips.get_mut(&orb.id) {
                t.shown = Some(false);
            }
        }
        let asked = self.pulls.trips.get(&orb.id).map(|t| t.shown);
        if asked == Some(Some(false)) {
            return Ok(());
        }
        let Ok(s) = store.stored(orb.id, &version).await else {
            return Ok(());
        };
        let spare = self.wake_headroom(orb);
        let fetch = store.fetch(id, &s, memory, orb, spare);
        let definition = self.definition(orb);
        let Some(backend) = self.backend_of(&at) else {
            return Ok(());
        };
        let generation = orb.last_issued_generation;
        let order = CopyOrder::Fetch(&version, &fetch);
        let sent = backend.copy_order(&at, &definition, generation, order);
        if sent.is_ok()
            && let Some(t) = self.pulls.trips.get_mut(&orb.id)
        {
            t.ordered = Some(Instant::now());
        }
        Ok(())
    }

    /// Whether the store has shown `orb` whole, for `at`, which is to fetch it over what it has.
    pub(super) async fn trip_proven(
        &mut self,
        orb: &OrbRecord,
        at: &Location,
        shown: &std::result::Result<(), Unshown>,
    ) -> Result<()> {
        let Some(t) = self.pulls.trips.get_mut(&orb.id) else {
            return Ok(());
        };
        if t.at == *at && t.shown != Some(false) && t.doubted {
            return match shown {
                Ok(()) => self.try_another(orb).await,
                // It is the store's fault.
                Err(_) => {
                    (t.begun, t.doubted) = (Some(Instant::now()), false);
                    Ok(())
                }
            };
        }
        if t.at != *at || t.shown != Some(false) {
            return Ok(());
        }
        match shown {
            Ok(()) => {
                t.shown = Some(true);
                self.order_trip(orb).await
            }
            Err(no) => self.end_trip(orb.id, Some(no.why.clone())).await,
        }
    }

    /// The host that is to fetch `orb` gets nothing from the store, which has all of it: another
    /// one does, if there is one with room that keeps as much of the orb.
    async fn try_another(&mut self, orb: &OrbRecord) -> Result<()> {
        let (Some(v), Some(store)) = (orb.location.stored(), self.backups.clone()) else {
            return Ok(());
        };
        let Some((at, memory, still)) = self
            .pulls
            .trips
            .get(&orb.id)
            .and_then(|t| Some((t.at.clone(), t.memory, t.still?)))
        else {
            return Ok(());
        };
        let Ok(s) = store.stored(orb.id, v).await else {
            return Ok(());
        };
        let hosts = self.hosts_for(orb, Some(&s), v).await?;
        let Some(its) = hosts.iter().find(|h| h.at == at) else {
            return Ok(());
        };
        let others = hosts
            .iter()
            .filter(|h| h.at != at && h.guest == its.guest && h.fetches && (h.keeps || !memory));
        let others = others.map(|h| h.at.clone()).collect();
        let pool = self.orb_host(&at, orb).pool;
        let room = self.room_to_fetch(orb, others, s.bytes(memory), pool, its.guest, true);
        if room.await?.is_ok() {
            let why = format!(
                "it got nothing from the store for {} s",
                still.elapsed().as_secs()
            );
            self.end_trip(orb.id, Some(why)).await?;
        }
        Ok(())
    }

    /// `at` said which copies it has; `failure`: why it does not have that of `only`.
    pub(super) async fn trips_reported(
        &mut self,
        at: &Location,
        only: Option<OrbId>,
        copies: &[(OrbId, OrbVersion)],
        failure: Option<(FetchId, CommandFailure)>,
    ) -> Result<()> {
        let there = |(orb, t): (&OrbId, &Trip)| {
            let has = copies.iter().any(|(o, v)| o == orb && *v == t.version);
            (t.at == *at && has).then_some(*orb)
        };
        let done: Vec<OrbId> = self.pulls.trips.iter().filter_map(there).collect();
        let agent = name(at);
        for orb in done {
            let (id, agent) = (orb.to_string(), agent.clone());
            self.db
                .call(move |c| {
                    let sql = "UPDATE copies SET fetched = 1 WHERE orb_id = ?1 AND agent = ?2";
                    Ok(c.execute(sql, [id, agent])?)
                })
                .await?;
            self.pulls.failed.remove(&orb);
            self.end_trip(orb, None).await?;
        }
        // That of an earlier trip says nothing of this one.
        if let (Some(orb), Some((id, f))) = (only, failure)
            && let Some(t) = self.pulls.trips.get(&orb)
            && t.at == *at
            && id == t.id
        {
            self.end_trip(orb, Some(f.message)).await?;
        }
        Ok(())
    }

    /// The trip is over, `why` it failed if it did. A host still at it gets no further leave to
    /// read, and removes what it has.
    async fn end_trip(&mut self, orb: OrbId, why: Option<String>) -> Result<()> {
        let Some(t) = self.pulls.trips.remove(&orb) else {
            return Ok(());
        };
        if let Some(s) = &self.backups {
            s.fetched(t.id);
        }
        let o = self
            .db
            .call(move |c| {
                c.execute("DELETE FROM trips WHERE orb_id = ?1", [orb.to_string()])?;
                store::get_orb(c, orb)
            })
            .await?;
        crate::crash_point!("coordinator::pull::ended");
        let Some(o) = o else {
            return Ok(());
        };
        if let Some(why) = why {
            tracing::warn!(%orb, at = %name(&t.at), %why, "an agent could not fetch an orb from the store");
            let host = self.orb_host(&t.at, &o);
            self.pulls.failed.entry(orb).or_default().push(Failed {
                at: t.at,
                when: Instant::now(),
                why,
                version: t.version,
                memory: t.memory,
                away: !host.connected || host.draining.is_some(),
            });
        }
        self.evaluate_orb(&o).await;
        Ok(())
    }

    /// Whether another host than the one that is on it would fetch `orb` now, without the programs
    /// that that one would keep only if it is `long` away. It may be back by now.
    async fn another_would(&mut self, orb: &OrbRecord, long: bool) -> Result<bool> {
        let (Some(v), Some(store)) = (orb.location.stored(), self.backups.clone()) else {
            return Ok(false);
        };
        let Some(t) = self.pulls.trips.get(&orb.id) else {
            return Ok(false);
        };
        let (its, keeps) = (t.at.clone(), t.memory);
        let Ok(s) = store.stored(orb.id, v).await else {
            return Ok(false);
        };
        let placed = self.place_stored(orb, Some(&s), false).await?;
        Ok(match placed {
            Ok(To::Fetch(p)) => p.at != its && (p.memory || !keeps || long),
            Ok(To::Copy(_, loses)) => loses.is_none() || !keeps || long,
            Ok(To::Wait(_)) | Err(_) => false,
        })
    }

    pub(super) async fn recover_trips(&mut self) -> Result<()> {
        type Row = (String, String, String, String, bool);
        let rows = self
            .db
            .call(|c| {
                let mut st = c.prepare(
                    "SELECT orb_id, id, agent, version, memory FROM trips ORDER BY rowid",
                )?;
                let rows: Vec<Row> = st
                    .query_map([], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                let mut out = Vec::new();
                for (orb, id, agent, version, memory) in rows {
                    if let Some(o) = store::get_orb(c, OrbId::parse(&orb)?)? {
                        out.push((o, FetchId::parse(&id)?, agent, OrbVersion(version), memory));
                    }
                }
                Ok(out)
            })
            .await?;
        for (orb, id, agent, version, memory) in rows {
            self.pulls.begun += 1;
            let t = Trip {
                id,
                number: self.pulls.begun,
                // The thread says it again.
                urgent: false,
                at: Location::Fleet {
                    backend_id: orb.location.backend_id().clone(),
                    agent_id: AgentId::new(agent),
                },
                version,
                memory,
                needs: demand(&self.policy, &orb.spec.template),
                ordered: None,
                begun: None,
                still: None,
                doubted: false,
                away: None,
                told: None,
                shown: None,
            };
            self.pulls.trips.insert(orb.id, t);
        }
        Ok(())
    }

    pub(super) async fn tick_trips(&mut self) -> Result<()> {
        let settling = self.pulls.started.elapsed() < crate::wait(SETTLE);
        let ids: Vec<OrbId> = self.pulls.trips.keys().copied().collect();
        for id in ids {
            let orb = self.db.call(move |c| store::get_orb(c, id)).await?;
            let Some(t) = self.pulls.trips.get(&id) else {
                continue;
            };
            // Deleted, or started from another copy.
            let Some(orb) = orb.filter(|o| o.location.stored() == Some(&t.version)) else {
                self.end_trip(id, None).await?;
                continue;
            };
            let host = self.orb_host(&t.at, &orb);
            let store = self.backups.clone();
            // By an operator, to that host.
            let sent = self.errands.contains_key(&id);
            let Some(t) = self.pulls.trips.get_mut(&id) else {
                continue;
            };
            if host.removed {
                self.end_trip(id, Some("it was removed".into())).await?;
            } else if !host.connected {
                (t.ordered, t.shown) = (None, None);
                let since = t.away.get_or_insert_with(Instant::now).elapsed();
                let long = since > crate::wait(RESTART);
                if since > crate::wait(GONE) && !settling {
                    crate::crash_point!("coordinator::pull::gone");
                }
                if since > crate::wait(GONE)
                    && !settling
                    && (sent || since > crate::wait(LOST) || self.another_would(&orb, long).await?)
                {
                    self.end_trip(id, Some("it went away".into())).await?;
                }
            } else {
                t.away = None;
                t.look(store.as_ref().and_then(|s| s.progress(t.id).1));
                let in_vain =
                    t.urgent && t.still.is_some_and(|s| s.elapsed() > crate::wait(IN_VAIN));
                if in_vain && !t.doubted && t.shown != Some(false) && !sent {
                    t.doubted = true;
                    let at = name(&t.at);
                    self.prove(&orb, at).await?;
                }
                let t = self.pulls.trips.get(&id);
                if t.is_some_and(|t| t.ordered.is_none_or(|o| o.elapsed() > crate::wait(RESEND))) {
                    self.order_trip(&orb).await?;
                }
            }
        }
        Ok(())
    }

    /// What orbs on their way to `at` will need there once they run.
    pub(super) fn arriving(&self, at: &Location, but: Option<OrbId>) -> Resources {
        let trips = self.pulls.trips.iter();
        trips
            .filter(|(orb, t)| t.at == *at && Some(**orb) != but)
            .fold(Resources::default(), |sum, (_, t)| plus(sum, t.needs))
    }
}

/// Whether an orb may start from the version that this database has for its last.
pub(super) enum Latest {
    Yes,
    /// The store has yet to say.
    Asked,
    No(Refusal),
}

impl Core {
    /// If the store says that `orb` was deleted, which this database, an old one, does not know:
    /// records it. Nothing is deleted by that.
    pub(super) async fn deleted_by_the_store(&self, orb: Option<&OrbRecord>) -> Result<bool> {
        let read = self.backups.as_ref().is_some_and(|b| b.is_ready());
        let Some(orb) = orb.filter(|_| read).cloned() else {
            return Ok(false);
        };
        let call = self.db.call(move |c| {
            let after = deleted_later(c, &orb)?;
            if after.is_some() {
                store::give_up_orb(c, orb.id, after, unix_ms_now())?;
            }
            Ok(after.is_some())
        });
        call.await
    }

    /// Every start asks this first. This database may be an old one that was put back, or the orb
    /// used by another coordinator; what the store has tells. Until this process has read that,
    /// or if the store is not this coordinator's any more, no orb that is in the store starts.
    /// For one that is on a host, the database is believed after a moment.
    pub(super) async fn latest(&self, orb: &OrbRecord) -> Result<Latest> {
        let stored = orb.location.stored().is_some();
        let unread = |why: &str| {
            let m = format!("the orb is in the store, which this coordinator has not read: {why}");
            Latest::No(refuse(FailureCode::BackendUnavailable, m))
        };
        let Some(store) = self.backups.as_ref().filter(|s| s.is_configured()) else {
            return Ok(match stored {
                true => unread("none is configured"),
                false => Latest::Yes,
            });
        };
        if !store.is_ready() {
            return Ok(match (self.settling(), stored) {
                (true, _) => Latest::Asked,
                (false, true) => unread(&store.problem().unwrap_or_else(|| "not yet".into())),
                (false, false) => Latest::Yes,
            });
        }
        Ok(match store.later(orb).await? {
            None => Latest::Yes,
            Some(why) => {
                let amp = &orb.identity.amp_orb_id;
                let mut m = format!(
                    "this coordinator knows an older state of the orb than the store, which has \
                     {why}. `orbd orb restore {amp}` says what would be lost, and brings it back"
                );
                if !stored {
                    let at = name(&orb.location);
                    m += &format!(
                        "; `orbd orb locate {amp} --on {at} --force` goes on with what {at} has"
                    );
                }
                Latest::No(refuse(FailureCode::BackendUnavailable, m))
            }
        })
    }
}

/// Of an orb that sleeps, and starts where its memory is not restored.
pub(super) fn boots_from_disk(s: &Stored) -> &'static str {
    match s.record.synced {
        true => "Its memory cannot be restored there: it boots from its disk",
        false => {
            "Its memory cannot be restored there: it boots from its disk, which may lack what was \
             written last"
        }
    }
}

pub(super) fn asleep(orb: &OrbRecord) -> bool {
    matches!(
        orb.observation.state,
        OrbState::Known {
            state: StableOrbState::Sleeping { .. }
        }
    )
}

fn also(mut r: Refusal, why: &str) -> Refusal {
    r.message = format!("{}; from the store: {why}", r.message);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trip_to(agent: &str, number: u64, urgent: bool) -> Trip {
        Trip {
            id: FetchId::generate(),
            number,
            urgent,
            at: Location::Fleet {
                backend_id: BackendId::new("fleet"),
                agent_id: AgentId::new(agent),
            },
            version: OrbVersion("v".into()),
            memory: true,
            needs: Resources::default(),
            ordered: None,
            begun: None,
            still: None,
            doubted: false,
            away: None,
            told: None,
            shown: None,
        }
    }

    /// Two at a time, one at a time of those that nobody waits for, and these last.
    #[test]
    fn fetches_go_in_turn() {
        let mut p = Pulls::default();
        let ids: Vec<OrbId> = (0..5).map(|_| OrbId::generate()).collect();
        for (n, id) in ids.iter().enumerate() {
            p.trips.insert(*id, trip_to("a", n as u64, n > 1));
        }
        let queued = |p: &Pulls| [0, 1, 2, 3, 4].map(|n| p.queued(ids[n]));
        assert_eq!(queued(&p), [Some(3), Some(4), None, None, Some(2)]);
        p.trips.get_mut(&ids[2]).unwrap().ordered = Some(Instant::now());
        p.trips.get_mut(&ids[3]).unwrap().shown = Some(false);
        assert_eq!(queued(&p), [Some(3), Some(4), None, None, Some(2)]);
        p.trips.remove(&ids[3]);
        assert_eq!(p.queued(ids[4]), None);
        // Nobody waits for a host that is away.
        p.trips.get_mut(&ids[4]).unwrap().away = Some(Instant::now());
        assert_eq!(p.queued(ids[0]), Some(1));
        p.trips.remove(&ids[2]);
        assert_eq!((p.queued(ids[0]), p.queued(ids[1])), (None, Some(1)));
    }

    /// An agent that fetches in vain holds up neither the others nor, for long, its own.
    #[test]
    fn fetches_in_vain_hold_up_nobody() {
        let mut p = Pulls::default();
        let ids: Vec<OrbId> = (0..4).map(|_| OrbId::generate()).collect();
        for (n, id) in ids.iter().enumerate() {
            let mut t = trip_to(["a", "a", "a", "b"][n], n as u64, true);
            t.ordered = (n < 2).then(Instant::now);
            p.trips.insert(*id, t);
        }
        assert_eq!((p.queued(ids[2]), p.queued(ids[3])), (Some(2), None));
        let t = p.trips.get_mut(&ids[0]).unwrap();
        let ago = |s| Instant::now().checked_sub(Duration::from_secs(s));
        t.look(None);
        assert!(t.still.is_none(), "it only began");
        t.begun = ago(20);
        t.look(ago(3));
        assert!(t.still.is_none(), "it got something 3 s ago");
        t.look(ago(17));
        assert!(t.still.is_some());
        assert_eq!(p.queued(ids[2]), None);
        let t = p.trips.get_mut(&ids[0]).unwrap();
        t.look(ago(0));
        assert_eq!(p.queued(ids[2]), Some(2), "it gets on again");
    }

    #[test]
    fn a_trip_is_of_one_agent() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE trips (orb_id TEXT, id TEXT, agent TEXT, version TEXT, memory INTEGER)",
        )
        .unwrap();
        let (orb, id) = (OrbId::generate(), FetchId::generate());
        c.execute(
            "INSERT INTO trips VALUES (?1, ?2, 'a', 'v', 1)",
            params![orb.to_string(), id.to_string()],
        )
        .unwrap();
        let v = OrbVersion("v".into());
        assert_eq!(trip(&c, id, "a").unwrap(), Some((orb, v)));
        assert_eq!(trip(&c, id, "b").unwrap(), None);
        assert_eq!(trip(&c, FetchId::generate(), "a").unwrap(), None);
        c.execute("DELETE FROM trips", []).unwrap();
        assert_eq!(trip(&c, id, "a").unwrap(), None);
    }
}
