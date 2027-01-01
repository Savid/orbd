//! An orb on its way to the agent that an operator named (`orbd orb move`), by way of the store.
//!
//! It goes the same way as an orb that sleeps on one agent and wakes on another: it is put to
//! sleep if it runs, its agent stores it, the other fetches it, and there it wakes if it ran.
//! What is due next follows from where the orb is ([`Core::next_step`]), so a coordinator that
//! restarts just goes on. Nothing here says where the orb is, and nothing is undone if an errand
//! ends early: the orb is where it is, and one that ran is woken there.
//!
//! A spawn meanwhile: an orb that slept wakes at once where it is, and the errand is over, until
//! the store has it. From then on, and all along if the orb ran, the spawn waits and wakes the
//! orb on the agent it goes to.

use super::core::{Core, Refusal, gib, job, state_label};
use super::hosts::{OrbReply, name, not_ours, other_pool};
use super::pull::Latest;
use super::store;
use super::types::*;
use crate::backend::OrbHost;
use crate::backend::fleet::backup::Handle;
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tonic::Status as GrpcStatus;

/// How often a job that waits is told so.
const TELL: Duration = Duration::from_secs(10);

pub(super) struct Errand {
    pub to: Location,
    /// The orb ran when it began: it is to run again.
    ran: bool,
    /// It was told to go to sleep, or to wake.
    paused: bool,
    woken: bool,
    /// Also without its memory, if `to` cannot restore that.
    lose_processes: bool,
    change_pool: bool,
    began_ms: u64,
    since: Instant,
    /// Where it was.
    from: String,
    phase: &'static str,
    told: Option<Instant>,
    /// What goes before the answer.
    prefix: String,
    reply: Option<OrbReply>,
}

type Row = (OrbId, String, bool, bool, bool, bool, bool, u64);

fn put(c: &Connection, r: Row) -> Result<()> {
    c.execute(
        "INSERT OR REPLACE INTO errands(orb_id, agent, ran, paused, woken, lose_processes,
            change_pool, began_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![r.0.to_string(), r.1, r.2, r.3, r.4, r.5, r.6, r.7 as i64],
    )?;
    Ok(())
}

fn all(c: &Connection) -> Result<Vec<Row>> {
    let mut st = c.prepare(
        "SELECT orb_id, agent, ran, paused, woken, lose_processes, change_pool, began_ms
         FROM errands",
    )?;
    let mut rows = st.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let (orb, began): (String, i64) = (r.get(0)?, r.get(7)?);
        let flags = (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?);
        let (ran, paused, woken, lose, pool) = flags;
        let id = OrbId::parse(&orb)?;
        out.push((id, r.get(1)?, ran, paused, woken, lose, pool, began as u64));
    }
    Ok(out)
}

/// Where each orb on its way is going (for operators).
pub(super) fn going_to(c: &Connection) -> Result<HashMap<OrbId, String>> {
    Ok(all(c)?.into_iter().map(|r| (r.0, r.1)).collect())
}

impl Errand {
    fn row(&self, orb: OrbId) -> Row {
        let to = name(&self.to);
        let (l, c) = (self.lose_processes, self.change_pool);
        (
            orb,
            to,
            self.ran,
            self.paused,
            self.woken,
            l,
            c,
            self.began_ms,
        )
    }
}

enum Next {
    Wait(&'static str),
    Pause,
    Fetch,
    Wake,
    Done(String),
    Failed(String),
}

type Checked = std::result::Result<(), GrpcStatus>;

fn no(m: String) -> Result<Checked> {
    Ok(Err(GrpcStatus::failed_precondition(m)))
}

fn asleep(orb: &OrbRecord) -> bool {
    matches!(
        orb.observation.state,
        OrbState::Known {
            state: StableOrbState::Sleeping { .. }
        }
    )
}

pub(super) fn runs(orb: &OrbRecord) -> bool {
    matches!(
        orb.observation.state,
        OrbState::Known {
            state: StableOrbState::Running
        }
    )
}

pub(super) fn at_rest(orb: &OrbRecord) -> bool {
    let stopped = matches!(
        orb.observation.state,
        OrbState::Known {
            state: StableOrbState::DiskOnlyStopped { .. }
        }
    );
    stopped || asleep(orb)
}

impl Core {
    /// Moves an orb to the agent `to`, and answers `reply` once it is there, or why it is not.
    pub(super) async fn start_errand(
        &mut self,
        orb: OrbRecord,
        to: AgentId,
        lose_processes: bool,
        change_pool: bool,
        reply: OrbReply,
    ) -> Result<()> {
        let to = Location::Fleet {
            backend_id: orb.location.backend_id().clone(),
            agent_id: to,
        };
        let vetted = self.vet_errand(&orb, &to, lose_processes, change_pool);
        if let Err(status) = vetted.await? {
            let _ = reply.send(Err(status));
            return Ok(());
        }
        let ran = runs(&orb);
        self.begin_errand(
            orb,
            to,
            [ran, lose_processes, change_pool],
            String::new(),
            reply,
        )
        .await
    }

    /// The same for an orb that was just restored: `done` says so.
    pub(super) async fn fetch_restored(
        &mut self,
        orb: OrbRecord,
        to: AgentId,
        change_pool: bool,
        done: String,
        reply: OrbReply,
    ) -> Result<()> {
        let to = Location::Fleet {
            backend_id: orb.location.backend_id().clone(),
            agent_id: to,
        };
        self.begin_errand(
            orb,
            to,
            [false, true, change_pool],
            format!("{done}; "),
            reply,
        )
        .await
    }

    async fn begin_errand(
        &mut self,
        orb: OrbRecord,
        to: Location,
        [ran, lose_processes, change_pool]: [bool; 3],
        prefix: String,
        reply: OrbReply,
    ) -> Result<()> {
        let e = Errand {
            from: name(&orb.location),
            to,
            ran,
            paused: false,
            woken: false,
            lose_processes,
            change_pool,
            began_ms: unix_ms_now(),
            since: Instant::now(),
            phase: "",
            told: None,
            prefix,
            reply: Some(reply),
        };
        let row = e.row(orb.id);
        self.db.call(move |c| put(c, row)).await?;
        crate::crash_point!("coordinator::errand::begun");
        tracing::info!(orb = %orb.id, amp_orb_id = %orb.identity.amp_orb_id, from = %e.from, to = %name(&e.to), ran, "moving an orb through the store");
        self.errands.insert(orb.id, e);
        self.go_on(orb.id).await
    }

    pub(super) async fn recover_errands(&mut self) -> Result<()> {
        let rows = self
            .db
            .call(|c| {
                let mut out = Vec::new();
                for r in all(c)? {
                    if let Some(o) = store::get_orb(c, r.0)? {
                        out.push((o, r));
                    }
                }
                Ok(out)
            })
            .await?;
        for (orb, (id, to, ran, paused, woken, lose_processes, change_pool, began_ms)) in rows {
            let e = Errand {
                to: Location::Fleet {
                    backend_id: orb.location.backend_id().clone(),
                    agent_id: AgentId::new(to),
                },
                ran,
                paused,
                woken,
                lose_processes,
                change_pool,
                began_ms,
                since: Instant::now(),
                from: name(&orb.location),
                phase: "",
                told: None,
                prefix: String::new(),
                reply: None,
            };
            self.errands.insert(id, e);
        }
        Ok(())
    }

    /// Checks everything the coordinator can see. Changes nothing.
    async fn vet_errand(
        &self,
        orb: &OrbRecord,
        to: &Location,
        lose_processes: bool,
        change_pool: bool,
    ) -> Result<Checked> {
        let (amp, its) = (&orb.identity.amp_orb_id, name(to));
        let id = orb.id;
        let deleting = self.db.call(move |c| store::is_tombstoned(c, id)).await?;
        if deleting || matches!(orb.observation.state.last_known(), StableOrbState::Deleted) {
            return no(format!("{amp} is being deleted"));
        }
        if let Some(e) = self.errands.get(&orb.id) {
            return no(format!("{amp} is already on its way to {}", name(&e.to)));
        }
        let stored = orb.location.stored();
        if let Some(why) = not_ours(orb) {
            return no(why);
        }
        if !self.backups.as_ref().is_some_and(|b| b.is_configured()) {
            return no(format!(
                "{amp} stays where it is: orbs move only through the store, and this coordinator \
                 has none. `backup:` in its configuration sets one (docs/store.md)"
            ));
        }
        if !runs(orb) && !at_rest(orb) {
            let state = state_label(&orb.observation.state);
            return no(format!(
                "{amp} is {state}: only an orb that runs or is at rest moves"
            ));
        }
        if orb.location == *to {
            return no(format!("{amp} is on {its} already"));
        }
        if let Err(status) = self.may_go(orb, to, change_pool).await? {
            return Ok(Err(status));
        }
        if let Some(why) = self.backups.as_ref().and_then(|s| s.problem()) {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "orbs move only through the store: {why}"
            ))));
        }
        let host = self.orb_host(to, orb);
        let (needs, memory, bytes) = match (stored, &self.backups) {
            (Some(v), Some(store)) => match store.stored(orb.id, v).await {
                Ok(s) => {
                    let bytes = s.bytes(true);
                    (Some(s.record.needs), s.memory.map(|m| m.needs), bytes)
                }
                Err(e) => return Ok(Err(GrpcStatus::unavailable(format!("{e:#}")))),
            },
            _ => {
                let (from, source) = (name(&orb.location), self.orb_host(&orb.location, orb));
                if !source.connected {
                    return Ok(Err(GrpcStatus::unavailable(format!(
                        "{from} is not connected"
                    ))));
                }
                let Some(s) = source.store else {
                    return no(format!(
                        "{amp} stays on {from}, which does without the store: {}. Orbs move only \
                         through the store. Ways out: let {from} use it, if it can (ORBD_STORE=on \
                         and a restart); or have Amp carry the thread's work over to a new orb \
                         (Change Orb... in the thread's Orb menu)",
                        source.refused
                    ));
                };
                let keeps = runs(orb) || asleep(orb);
                let bytes = self.bytes_to_move(orb, keeps);
                (Some(s.needs), keeps.then_some(s.memory), bytes)
            }
        };
        let can = host.store.as_ref();
        if can.map(|s| &s.needs) != needs.as_ref() {
            return no(format!("{its} does not run such orbs"));
        }
        if let Some(m) = memory
            && can.is_none_or(|s| s.memory != m)
            && !lose_processes
        {
            return no(format!(
                "{amp} has its processes in memory, which {its} cannot restore (another CPU, VMM \
                 or directory layout): moving it there loses them, and it boots from its disk on \
                 its next wake. Pass --lose-processes to move it anyway"
            ));
        }
        let room = self.room_to_fetch(orb, vec![to.clone()], bytes, host.pool, false, false);
        match room.await? {
            Ok(_) => Ok(Ok(())),
            Err(r) => no(format!(
                "{its} has no room for {amp}, which takes {}: {}",
                gib(bytes),
                r.message
            )),
        }
    }

    /// How far the move of `orb` is, if it is on its way.
    pub(super) fn on_its_way(&self, orb: OrbId) -> Option<String> {
        let e = self.errands.get(&orb)?;
        let phase = Some(e.phase).filter(|p| !p.is_empty());
        Some(format!("to {}: {}", name(&e.to), phase.unwrap_or("begins")))
    }

    /// What an orb that is on an agent takes on another one, about.
    pub(super) fn bytes_to_move(&self, orb: &OrbRecord, with_memory: bool) -> u64 {
        let used = self.backend_of(&orb.location);
        let used = used.and_then(|b| b.orb_disk(&orb.location));
        let used = used.and_then(|d| d.get(&orb.id).copied());
        let memory = orb.spec.template.resources.memory_bytes;
        let used = used.unwrap_or_default();
        // Memory that is saved there is part of what it takes.
        let disk = used.allocated_bytes.saturating_sub(used.checkpoint_bytes);
        disk.saturating_add(if with_memory { memory } else { 0 })
    }

    /// Whether `orb` may go to `to` at all.
    pub(super) async fn may_go(
        &self,
        orb: &OrbRecord,
        to: &Location,
        change_pool: bool,
    ) -> Result<Checked> {
        let its = name(to);
        let backend = self.backend_of(to);
        let host = backend.and_then(|b| b.orb_host(to, &orb.spec.template.target));
        let Some(host) = host.filter(|h| !h.removed) else {
            return Ok(Err(GrpcStatus::not_found(format!("no agent {its}"))));
        };
        if let Some(closed) = self.closed(to) {
            return no(closed.refusal(&its));
        }
        if !host.connected {
            let m = format!("{its} is not connected");
            return Ok(Err(GrpcStatus::unavailable(m)));
        }
        if host.store.is_none() {
            return no(match host.runs {
                Some(true) => format!(
                    "{its} does without the store, and orbs move only through it: {}. Choose \
                     another agent (`orbd agent list` says which do without)",
                    host.refused
                ),
                _ => format!("{its} does not run such orbs"),
            });
        }
        let last = match orb.location.stored() {
            Some(v) => self.last_pool(orb, v).await?,
            // Not known of an agent that is gone, or was never known here.
            None => self.orb_host(&orb.location, orb).pool,
        };
        let source = self.belongs(orb, last.clone());
        // Within the pool that its own overflowed into is no change either.
        if !change_pool && (host.pool.is_none() || ![&source, &last].contains(&&host.pool)) {
            let from = match orb.location.stored() {
                Some(_) => "in the store".into(),
                None => format!("on {}", name(&orb.location)),
            };
            return no(other_pool(&its, &host.pool, &from, &source));
        }
        let Some(backend) = self.backend_of(to) else {
            return no(format!("backend {} not configured", to.backend_id()));
        };
        Ok(self.target_fits(&backend, orb, to).await?.map(|_| ()))
    }

    /// What is due for the orb now.
    async fn next_step(&self, orb: &OrbRecord, e: &Errand) -> Result<Next> {
        let id = orb.id;
        let (deleting, busy, by, last) = self
            .db
            .call(move |c| {
                let by = store::by_operator(id);
                Ok((
                    store::is_tombstoned(c, id)?,
                    store::open_command(c, id)?.is_some(),
                    store::jobs_by(c, &by)?,
                    store::last_result_by(c, &by)?,
                ))
            })
            .await?;
        if deleting || matches!(orb.observation.state.last_known(), StableOrbState::Deleted) {
            return Ok(Next::Failed("it was deleted".into()));
        }
        if busy || by > 0 {
            return Ok(Next::Wait(match (e.woken, e.paused) {
                (true, _) => "waking",
                (_, true) => "going to sleep",
                _ => "waiting for a job",
            }));
        }
        // An agent that this process has not heard of since its start may still come.
        let unheard = |at: &Location| {
            let h = self.orb_host(at, orb);
            h.runs.is_none() && !h.removed
        };
        let away = unheard(&e.to) || orb.location.stored().is_none() && unheard(&orb.location);
        if away && self.settling() {
            return Ok(Next::Wait("waiting for an agent to connect"));
        }
        let its = name(&e.to);
        let OrbHost {
            connected, store, ..
        } = self.orb_host(&e.to, orb);
        // One that is still being opened gets a while for it.
        let unusable = |s: &Handle| match self.settling() {
            true => s.hurry(orb),
            false => s.hurry(orb).or_else(|| s.problem()),
        };
        let last = last.unwrap_or_else(|| "for a reason that is not known any more".into());
        let Some(v) = orb.location.stored() else {
            let at = name(&orb.location);
            return Ok(if orb.location == e.to {
                Next::Done(format!(
                    "it is on {its}{}",
                    if runs(orb) { ", and runs" } else { "" }
                ))
            } else if runs(orb) && !e.ran {
                Next::Failed(format!("it was woken on {at}"))
            } else if runs(orb) && e.paused {
                Next::Failed(format!("{at} did not put it to sleep: {last}"))
            } else if !connected {
                Next::Failed(format!("{its} is not connected"))
            } else if runs(orb) {
                Next::Pause
            } else if !at_rest(orb) {
                Next::Failed(format!("it is {}", state_label(&orb.observation.state)))
            } else if let Some(why) = self.backups.as_ref().and_then(unusable) {
                Next::Failed(format!("it could not be stored: {why}"))
            } else {
                Next::Wait("being stored")
            });
        };
        match self.latest(orb).await? {
            Latest::Yes => {}
            Latest::Asked => return Ok(Next::Wait("waiting for the store")),
            Latest::No(r) => return Ok(Next::Failed(r.message)),
        }
        if self.copies_of(orb, v).await?.contains(&e.to) {
            let Some(store) = store else {
                return Ok(Next::Failed(match connected {
                    true => format!("{its} has it, and does without the store now"),
                    false => format!("{its} has it, and is not connected"),
                }));
            };
            let asleep = asleep(orb);
            let memory = match &self.backups {
                Some(s) => s.stored(orb.id, v).await.ok().and_then(|s| s.memory),
                None => None,
            };
            let keeps = asleep && memory.is_some_and(|m| store.memory == m.needs);
            return Ok(match (e.ran && keeps, e.woken) {
                (true, false) => Next::Wake,
                (true, true) => Next::Failed(format!("{its} has it, and did not wake it: {last}")),
                (false, _) if keeps => Next::Done(format!(
                    "it is on {its}, where it sleeps with its processes"
                )),
                (false, _) => Next::Done(format!(
                    "it is on {its}, where it boots from its disk on its next spawn"
                )),
            });
        }
        if let Some(why) = self.backups.as_ref().and_then(|s| s.problem()) {
            return Ok(Next::Failed(format!("it could not be fetched: {why}")));
        }
        if self.fetches(orb.id) {
            return Ok(Next::Wait(match self.fetched_after(orb.id) {
                Some(_) => "waiting for others that are fetched",
                None => "being fetched",
            }));
        }
        Ok(match self.could_not_fetch(orb.id, v, &e.to, e.since) {
            Some(why) => Next::Failed(format!("{its} could not fetch it: {why}")),
            None => Next::Fetch,
        })
    }

    async fn go_on(&mut self, id: OrbId) -> Result<()> {
        let orb = self.db.call(move |c| store::get_orb(c, id)).await?;
        let Some(e) = self.errands.get(&id) else {
            return Ok(());
        };
        let Some(orb) = orb else {
            return self.end_errand(id, Err("it was deleted".into())).await;
        };
        let next = self.next_step(&orb, e).await?;
        let Some(e) = self.errands.get_mut(&id) else {
            return Ok(());
        };
        let action = match next {
            Next::Wait(phase) => {
                e.phase = phase;
                return Ok(());
            }
            Next::Done(m) => return self.end_errand(id, Ok(m)).await,
            Next::Failed(why) => return self.end_errand(id, Err(why)).await,
            Next::Fetch => {
                e.phase = "being fetched";
                let (to, lose, ran) = (e.to.clone(), e.lose_processes, e.ran);
                return match self.fetch_to(&orb, &to, lose, ran).await? {
                    Ok(()) => Ok(()),
                    Err(r) => self.end_errand(id, Err(r.message)).await,
                };
            }
            Next::Pause => {
                (e.paused, e.phase) = (true, "going to sleep");
                ReqAction::Pause {
                    snapshot_id: None,
                    keep_running: !e.lose_processes,
                }
            }
            Next::Wake => {
                (e.woken, e.phase) = (true, "waking");
                ReqAction::Resume
            }
        };
        let row = e.row(id);
        self.db.call(move |c| put(c, row)).await?;
        crate::crash_point!("coordinator::errand::told");
        let by = store::by_operator(id);
        self.queue_job(&orb, action, by, unix_ms_now(), None).await
    }

    /// `end`: where the orb is now, or why it did not get there. One that ran and does not any
    /// more is woken, wherever it can be.
    pub(super) async fn end_errand(
        &mut self,
        id: OrbId,
        end: std::result::Result<String, String>,
    ) -> Result<()> {
        let Some(mut e) = self.errands.remove(&id) else {
            return Ok(());
        };
        if let Some(s) = &self.backups {
            s.no_hurry(id);
        }
        let to = name(&e.to);
        let (agent, pool, loses) = (to.clone(), e.change_pool, e.lose_processes);
        let slept = e.ran && e.paused;
        let there = end.is_ok();
        let host_pool = self.errand_pool(&e.to, id).await?;
        let (orb, wakes) = self
            .db
            .call(move |c| {
                let tx = c.transaction()?;
                tx.execute("DELETE FROM errands WHERE orb_id = ?1", [id.to_string()])?;
                if there {
                    tx.execute(
                        "UPDATE backups SET prefer = ?2, prefer_loses = ?5,
                            pool = CASE WHEN ?3 THEN coalesce(?4, pool) ELSE pool END
                         WHERE orb_id = ?1 AND complete = 1",
                        params![
                            id.to_string(),
                            agent,
                            pool,
                            host_pool.map(|p| p.to_string()),
                            loses
                        ],
                    )?;
                }
                let orb = store::get_orb(&tx, id)?;
                let wakes = orb.as_ref().filter(|o| !there && slept && asleep(o));
                if let Some(o) = wakes {
                    let by = store::by_operator(id);
                    store::add_request(&tx, &job(o, ReqAction::Resume, by, unix_ms_now()))?;
                }
                let wakes = wakes.is_some();
                tx.commit()?;
                Ok((orb, wakes))
            })
            .await?;
        crate::crash_point!("coordinator::errand::ended");
        let amp = orb.as_ref().map(|o| o.identity.amp_orb_id.to_string());
        let amp = amp.unwrap_or_else(|| id.to_string());
        let answer = match end {
            Ok(m) => {
                tracing::info!(orb = %id, amp_orb_id = %amp, %to, took = ?e.since.elapsed(), "moved an orb");
                metrics::counter!("orbd_moves_total", "result" => "moved").increment(1);
                Ok(format!("{}{m}", e.prefix))
            }
            Err(why) => {
                tracing::warn!(orb = %id, amp_orb_id = %amp, %to, %why, "an orb was not moved");
                metrics::counter!("orbd_moves_total", "result" => "failed").increment(1);
                let at = match orb.as_ref().map(|o| (&o.location, o.location.stored())) {
                    Some((at, None)) => format!("on {}", name(at)),
                    _ => "in the store".into(),
                };
                let then = if wakes { ", and is woken" } else { "" };
                Err(GrpcStatus::aborted(format!(
                    "{}it did not get to {to}: {why}. It is {at}{then}",
                    e.prefix
                )))
            }
        };
        if let Some(reply) = e.reply.take() {
            let _ = reply.send(answer);
        }
        if let Some(orb) = orb.filter(|_| wakes) {
            self.evaluate_orb(&orb).await;
        }
        Ok(())
    }

    async fn errand_pool(&self, to: &Location, id: OrbId) -> Result<Option<PoolId>> {
        let orb = self.db.call(move |c| store::get_orb(c, id)).await?;
        Ok(orb.and_then(|o| self.orb_host(to, &o).pool))
    }

    pub(super) async fn tick_errands(&mut self) -> Result<()> {
        let ids: Vec<OrbId> = self.errands.keys().copied().collect();
        for id in ids {
            self.go_on(id).await?;
        }
        let views = self.errands.iter().map(|(id, e)| {
            let v = pb::OrbMove {
                phase: e.phase.into(),
                from: e.from.clone(),
                to: name(&e.to),
                began_unix_ms: e.began_ms,
            };
            (*id, v)
        });
        *self.move_views.lock().unwrap_or_else(|e| e.into_inner()) = views.collect();
        Ok(())
    }

    /// What `head` does while `orb` is on its way. None: what it always does.
    pub(super) async fn job_on_errand(
        &mut self,
        head: &Req,
        orb: &OrbRecord,
    ) -> Result<Option<super::core::Step>> {
        let ours = head.fingerprint == Some(store::by_operator(orb.id));
        let Some(e) = self.errands.get_mut(&orb.id) else {
            return Ok(None);
        };
        match &head.action {
            ReqAction::Resume => return Ok(None),
            ReqAction::Delete => {
                e.ran = false;
                self.end_errand(orb.id, Err("it was deleted".into()))
                    .await?;
                return Ok(None);
            }
            // It is to stay asleep, then.
            ReqAction::Pause { .. } => {
                if !ours && e.ran {
                    e.ran = false;
                    let row = e.row(orb.id);
                    self.db.call(move |c| put(c, row)).await?;
                }
                return Ok(None);
            }
            ReqAction::Spawn { .. } => {}
        }
        let (to, ran) = (e.to.clone(), e.ran);
        let there = match orb.location.stored() {
            Some(v) => self.copies_of(orb, v).await?.contains(&to),
            None if orb.location == to || runs(orb) => return Ok(None),
            None if !ran => {
                let why = format!("it was woken on {}", name(&orb.location));
                self.end_errand(orb.id, Err(why)).await?;
                return Ok(None);
            }
            None => false,
        };
        // It is there: this wakes it.
        if there {
            return Ok(None);
        }
        let Some(e) = self.errands.get_mut(&orb.id) else {
            return Ok(None);
        };
        if e.told.is_none_or(|t| t.elapsed() > crate::wait(TELL)) {
            e.told = Some(Instant::now());
            let m = format!("the orb moves to {}: {}", name(&e.to), e.phase);
            self.send_progress(head.invocation_id, m);
        }
        Ok(Some(super::core::Step::Waiting))
    }

    /// `r`: why the agent that the orb goes to, and has it, does not start it. Then any may.
    pub(super) async fn not_woken_there(&mut self, orb: OrbId, r: &Refusal) -> Result<bool> {
        let Some(e) = self.errands.get_mut(&orb) else {
            return Ok(false);
        };
        // The start that was refused is still there, and tries elsewhere.
        e.paused = false;
        let why = format!("{} does not wake it: {}", name(&e.to), r.message);
        self.end_errand(orb, Err(why)).await?;
        Ok(true)
    }
}
