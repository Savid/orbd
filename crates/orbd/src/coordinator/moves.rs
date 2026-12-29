//! Moving a stopped orb to another agent (`orbd orb move`).
//!
//! At any time exactly one agent may start the orb: the one its row in `orbs` names as
//! its location, and that one only while no move holds the orb. A move goes:
//!
//! ```text
//!  check      ask the target whether it would take the orb; nothing is recorded
//!  fencing    FENCE the source: it durably refuses commands for the orb from here on
//!  copying    the source sends the orb, the target keeps it aside, checked and durable
//!  committed  one transaction names the target as the orb's location; the target then
//!             makes what it holds the orb (ACTIVATE)
//!  releasing  the target has the orb and may start it; the source deletes its copy
//! ```
//!
//! Until `committed` every failure goes to `aborting`: the source keeps the orb, and may
//! start it again once it has lifted its fence (UNFENCE). From `committed` on the move
//! goes forward, and the source keeps its fenced copy until the orb's agent, asked just
//! before, says that it has the orb. The ways back, all while the orb cannot have run at
//! the target: the target is removed and was never sent a command for the orb; it says that
//! it has nothing of the orb; or an operator cancels, and the target confirms that it threw
//! its copy away (DISCARD).
//!
//! Both agents and this process may stop at any point. The phases are rows in `moves`;
//! what an agent holds is in its own database (`agent::moves`), and it says so when it
//! connects. Orders are repeated until answered. A coordinator that restarts finishes
//! committed moves, and gives the others up once the target has confirmed that it has
//! nothing: its database may be a backup from before the commit. What agents hold beyond
//! the rows here is settled in `super::strays`.
//!
//! A job for the orb while it moves never waits for the copy: before the commit it cancels
//! the move and runs at the source, after it it waits for ACTIVATE (no data moves any more)
//! and runs at the target. It fails, or is held back, only if the agent it then waits for is
//! away.
//!
//! [`Core::start_move`] is the whole interface: the `orbd orb move` command calls it, and
//! anything else that wants an orb elsewhere can.
//!
//! Crash points: `coordinator::move::fencing`, `::copying`, `::staged`, `::committed`,
//! `::activated`, `::aborting`, `::ending`.

use super::core::{Core, Step, current_egress, gib, refuse, state_label};
use super::store;
use super::types::*;
use crate::backend::fleet::backup;
use crate::backend::{
    Availability, ComputeBackend, MoveHost, PlacementCandidate, PlacementRequest,
};
use crate::model::*;
use anyhow::{Result, bail};
use orbd_proto::control::v1 as pb;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tonic::Status as GrpcStatus;

/// Moves checking, fencing or copying at once: their data all passes through here.
const MAX_MOVES: usize = 4;
/// How long the target may take to say whether it would take an orb.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the source may take to fence, writing a sleep held in RAM included.
const FENCE_TIMEOUT: Duration = Duration::from_secs(900);
/// How long a copy may go without [`COPY_PARTS`] passing (at its end the target writes
/// everything out and checks it).
const COPY_STALLED: Duration = Duration::from_secs(300);
/// Parts are of up to 1 MiB of data, or stand for 64 MiB of zeros.
const COPY_PARTS: u64 = 16;
/// An order without an answer, or answered with a failure, is repeated after this,
/// doubling up to [`RESEND_MAX`].
pub(super) const RESEND: Duration = Duration::from_secs(15);
pub(super) const RESEND_MAX: Duration = Duration::from_secs(600);
/// The same while a job waits for the answer.
const RESEND_JOB: Duration = Duration::from_secs(3);
/// The slowest a copy may be on the whole, besides [`COPY_STALLED`], for what it was
/// expected to hold before its source said anything: one that sends just enough not to stall
/// would hold the orb, and a slot, for good.
const COPY_MIN_RATE: u64 = 256 << 10;

/// The most a source may send of an orb last measured at `estimate`: it may have grown, and
/// a filesystem that compresses counts less than is read.
fn far_above(estimate: u64) -> u64 {
    estimate.saturating_mul(4).saturating_add(4 * GIB)
}
/// Whoever asked for a move hears this long after the commit that it is only waiting.
const ANSWER_WITHIN: Duration = Duration::from_secs(10);

/// How each orb's move is, as operators see it.
pub type Views = Arc<std::sync::Mutex<HashMap<OrbId, pb::OrbMove>>>;
pub type MoveReply = oneshot::Sender<std::result::Result<String, GrpcStatus>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Fencing,
    Copying,
    Committed,
    Releasing,
    Aborting,
}

const PHASES: [(Phase, &str); 5] = [
    (Phase::Fencing, "fencing"),
    (Phase::Copying, "copying"),
    (Phase::Committed, "committed"),
    (Phase::Releasing, "releasing"),
    (Phase::Aborting, "aborting"),
];

impl Phase {
    pub fn as_str(self) -> &'static str {
        PHASES.iter().find(|(p, _)| *p == self).expect("listed").1
    }

    /// Whether another agent may hold a complete copy, or the source a fence: no command
    /// for the orb goes out.
    pub fn holds(self) -> bool {
        self != Self::Releasing
    }
}

/// A row of `moves`.
#[derive(Clone, Debug)]
pub struct MoveRow {
    pub id: MoveId,
    pub orb: OrbId,
    pub source: Location,
    pub target: Location,
    pub phase: Phase,
    /// The orb's last command at the commit. None before it, and in rows of older versions.
    pub generation: Option<u64>,
    /// Nothing comes from the source: the orb is restored from its backup (`super::restore`).
    pub restore: bool,
    pub created_ms: u64,
}

/// A way back to the source, which waits for its answer: only while it still has the orb, set
/// aside for this move, may the target's copy go, or be left behind.
struct Back {
    /// The question it answers: an answer to an earlier one does not count.
    query: MoveId,
    since: Instant,
    why: String,
    /// By an operator, and then whether also without the target's word (`--old-copy`).
    old_copy: Option<bool>,
    reply: Option<MoveReply>,
}

/// What this process knows of a move besides its row.
pub(super) struct Live {
    amp_orb_id: AmpOrbId,
    target: Location,
    /// The checkpoint moves too.
    memory: bool,
    /// It may be left behind if it cannot.
    lose_processes: bool,
    /// Also to an agent of another pool.
    change_pool: bool,
    /// Still asking the target: there is no row yet.
    checking: bool,
    /// Checking, fencing or copying: it takes one of [`MAX_MOVES`].
    busy: bool,
    /// Begun by an earlier process.
    recovered: bool,
    /// An operator wants it back though it is committed.
    cancelling: bool,
    /// Until it is settled nothing is ordered, least of all that the source deletes its copy.
    back: Option<Back>,
    /// The source was told to delete its copy, which may be gone.
    release_sent: bool,
    /// A job waits for it.
    urgent: bool,
    /// When this phase began, or data last passed.
    since: Instant,
    /// When this phase began.
    phase_since: Instant,
    bytes: u64,
    /// Parts passed when `since` was last set.
    parts: u64,
    /// The most bytes the copy has, as its source says.
    total: u64,
    /// The same as last measured, before the move.
    estimate: u64,
    /// The last order, when it went out, and how long to wait for its answer.
    sent: Option<Instant>,
    wait: Duration,
    /// The order whose failure has made `wait` longer.
    failed: Option<Instant>,
    error: Option<String>,
    /// Why it cannot go on.
    problem: Option<String>,
    reply: Option<MoveReply>,
    /// It is a restore, of this backup.
    pub(super) restore: Option<Box<super::restore::Restore>>,
}

impl Live {
    pub(super) fn new(amp_orb_id: AmpOrbId, target: Location, reply: Option<MoveReply>) -> Self {
        Self {
            amp_orb_id,
            target,
            memory: false,
            lose_processes: false,
            change_pool: false,
            checking: false,
            busy: false,
            recovered: false,
            cancelling: false,
            back: None,
            release_sent: false,
            urgent: false,
            since: Instant::now(),
            phase_since: Instant::now(),
            bytes: 0,
            parts: 0,
            total: 0,
            estimate: 0,
            sent: None,
            wait: RESEND,
            failed: None,
            error: None,
            problem: None,
            reply,
            restore: None,
        }
    }

    /// The same for a restore: `checking` until every agent has said what it has.
    pub(super) fn restoring(self, r: super::restore::Restore, checking: bool) -> Self {
        let (total, estimate) = (r.record.used_bytes, r.record.used_bytes);
        Self {
            checking,
            busy: true,
            total,
            estimate,
            restore: Some(Box::new(r)),
            ..self
        }
    }

    pub(super) fn into_reply(self) -> Option<MoveReply> {
        self.reply
    }

    /// A new phase: its first order is due.
    fn enter(&mut self) {
        (self.since, self.phase_since) = (Instant::now(), Instant::now());
        (self.sent, self.wait) = (None, RESEND);
        (self.error, self.problem) = (None, None);
        self.urgent = false;
    }

    fn due(&self) -> bool {
        self.sent.is_none_or(|t| t.elapsed() >= self.wait)
    }
}

pub(super) fn name(l: &Location) -> String {
    match l {
        Location::Fleet { agent_id, .. } => agent_id.to_string(),
        Location::External { backend_id, .. } => backend_id.to_string(),
    }
}

/// Everything a move needs, checked.
struct Vetted {
    orb: OrbRecord,
    target: Location,
    memory: bool,
    /// What the target will have to write, as last measured, and the room it needs besides.
    bytes: u64,
    spare: u64,
    /// `bytes`, and memory not on disk yet.
    estimate: u64,
}

/// Why the orb does not go to an agent of another pool than its own agent's.
pub(super) fn other_pool(
    to: &str,
    host: &Option<PoolId>,
    from: &str,
    source: &Option<PoolId>,
) -> String {
    let pool = |p: &Option<PoolId>| p.as_ref().map_or("unknown".into(), |p| p.to_string());
    format!(
        "{to} is in pool {}, and the orb in pool {} on {from}. Pass --change-pool to move it to \
         the other pool",
        pool(host),
        pool(source)
    )
}

fn asleep_on(state: &OrbState) -> Option<SleepCheckpointRef> {
    match state {
        OrbState::Known {
            state: StableOrbState::Sleeping { checkpoint },
        } => Some(checkpoint.clone()),
        _ => None,
    }
}

impl Core {
    /// Moves one orb to the agent `to`, answering `reply` once it is there, was refused,
    /// or stays where it is. `lose_processes`: also without its memory checkpoint, if the
    /// target cannot restore it. `change_pool`: also to an agent of another pool.
    pub(super) async fn start_move(
        &mut self,
        amp_orb_id: AmpOrbId,
        to: AgentId,
        lose_processes: bool,
        change_pool: bool,
        reply: MoveReply,
    ) -> Result<()> {
        let vetted = self.vet_move(&amp_orb_id, &to, lose_processes, change_pool);
        let v = match vetted.await? {
            Ok(v) => v,
            Err(status) => {
                let _ = reply.send(Err(status));
                return Ok(());
            }
        };
        let id = MoveId::generate();
        let live = Live {
            memory: v.memory,
            lose_processes,
            change_pool,
            checking: true,
            busy: true,
            ..Live::new(amp_orb_id, v.target.clone(), Some(reply))
        };
        self.moves.insert(id, live);
        let check = MoveStep::Check {
            bytes: v.bytes,
            spare: v.spare,
            memory: v.memory,
        };
        self.order(id, &v.orb, &v.target, check);
        Ok(())
    }

    /// Checks everything the coordinator can see. Changes nothing; asked before the
    /// target is and again once it agreed.
    async fn vet_move(
        &self,
        amp_orb_id: &AmpOrbId,
        to: &AgentId,
        lose_processes: bool,
        change_pool: bool,
    ) -> Result<std::result::Result<Vetted, GrpcStatus>> {
        let no = |m: String| Ok(Err(GrpcStatus::failed_precondition(m)));
        let endpoints = self.endpoints();
        let id = amp_orb_id.clone();
        let found = self
            .db
            .call(move |c| {
                let mut out = Vec::new();
                for ep in &endpoints {
                    let Some(o) = store::get_orb_by_identity(c, ep.as_str(), id.as_str())? else {
                        continue;
                    };
                    let busy = store::open_command(c, o.id)?.is_some()
                        || !store::queued_for(c, ep.as_str(), id.as_str())?.is_empty();
                    let deleting = store::is_tombstoned(c, o.id)?;
                    let moving = holding_move(c, o.id)?;
                    out.push((o, busy, deleting, moving));
                }
                Ok(out)
            })
            .await?;
        let (orb, busy, deleting, moving) = match <[_; 1]>::try_from(found) {
            Ok([one]) => one,
            Err(v) if v.is_empty() => {
                return Ok(Err(GrpcStatus::not_found(self.no_orb(amp_orb_id).await?)));
            }
            Err(v) => {
                return no(format!(
                    "{amp_orb_id} names orbs under {} Amp endpoints",
                    v.len()
                ));
            }
        };
        let state = &orb.observation.state;
        if deleting {
            return no(format!("{amp_orb_id} is being deleted"));
        }
        if let Some(m) = moving {
            return no(match m.phase {
                Phase::Aborting => format!(
                    "a move of {amp_orb_id} was given up and {} has not confirmed it yet",
                    name(&m.source)
                ),
                _ => format!("{amp_orb_id} is already moving to {}", name(&m.target)),
            });
        }
        if let Some(why) = self.strays.get(&orb.id).and_then(|s| s.problem.as_ref()) {
            return no(format!("it is not certain where {amp_orb_id} is: {why}"));
        }
        if busy || self.ordered(orb.id) {
            return no(format!("{amp_orb_id} has a job running or queued"));
        }
        let Location::Fleet {
            backend_id,
            agent_id: from,
        } = &orb.location
        else {
            return no(format!(
                "{amp_orb_id} runs on {}, not on an agent",
                name(&orb.location)
            ));
        };
        match state {
            OrbState::Known {
                state: StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. },
            } => {}
            OrbState::Known {
                state: StableOrbState::Running,
            } => {
                return no(format!(
                    "{amp_orb_id} is running: only a paused orb can be moved (`orbd orb pause`)"
                ));
            }
            _ => {
                return no(format!(
                    "{amp_orb_id} is {}: only an orb that is asleep or stopped can be moved",
                    state_label(state)
                ));
            }
        }
        if from == to {
            return no(format!("{amp_orb_id} is on {to} already"));
        }
        let target = Location::Fleet {
            backend_id: backend_id.clone(),
            agent_id: to.clone(),
        };
        let Some(backend) = self.backends.get(backend_id).cloned() else {
            bail!("backend {backend_id} not configured");
        };
        let template = &orb.spec.template;
        let runtime = match &template.target {
            ExecutionTarget::Fleet { runtime } => runtime.as_str(),
            ExecutionTarget::Provider { .. } => "provider",
        };
        let source = backend
            .move_host(&orb.location, &template.target)
            .unwrap_or_default();
        let Some(host) = backend
            .move_host(&target, &template.target)
            .filter(|h| !h.removed)
        else {
            return Ok(Err(GrpcStatus::not_found(format!("no agent {to}"))));
        };
        if let Some(closed) = self.closed(&target) {
            return no(closed.refusal(to.as_str()));
        }
        for (agent, h) in [(from, &source), (to, &host)] {
            if !h.connected {
                return Ok(Err(GrpcStatus::unavailable(format!(
                    "{agent} is not connected"
                ))));
            }
        }
        // Both agents say what they can move; one that is older, or whose runtime cannot,
        // says nothing.
        let (Some(a), Some(b)) = (&source.support, &host.support) else {
            let which = if source.support.is_none() { from } else { to };
            return no(format!(
                "{which} cannot move {runtime} orbs: it does not run them, its orbd is too \
                 old, or orbs of that runtime cannot be moved (only firecracker ones can)"
            ));
        };
        if a.format != b.format {
            return no(format!(
                "{from} and {to} run versions of orbd that move orbs differently: upgrade the \
                 older one"
            ));
        }
        let cand = match self.target_fits(&backend, &orb, &target).await? {
            Ok(c) => c,
            Err(status) => return Ok(Err(status)),
        };
        let need = template.resources;
        let asleep = asleep_on(state).is_some();
        let memory =
            asleep && !a.restore_identity.is_empty() && a.restore_identity == b.restore_identity;
        let mut flags = Vec::new();
        if !change_pool && (host.pool.is_none() || source.pool != host.pool) {
            flags.push(other_pool(
                to.as_str(),
                &host.pool,
                from.as_str(),
                &source.pool,
            ));
        }
        if asleep && !memory && !lose_processes {
            flags.push(format!(
                "{amp_orb_id} is asleep with its processes in memory, which {to} cannot restore \
                 (another CPU, VMM or directory layout than {from}): moving it loses them, and it \
                 boots from its disk on its next wake. Pass --lose-processes to move it anyway"
            ));
        }
        if !flags.is_empty() {
            return no(flags.join(". "));
        }
        let used = backend
            .orb_disk(&orb.location)
            .and_then(|d| d.get(&orb.id).copied())
            .unwrap_or_default();
        let bytes = match memory {
            true => used.allocated_bytes,
            false => used.allocated_bytes.saturating_sub(used.checkpoint_bytes),
        };
        // An archive is unpacked before the orb boots. How much of the disk it fills only the
        // source says, so there must be room for all of it.
        let unpacked = if used.archived { need.disk_bytes } else { 0 };
        let spare = unpacked.saturating_add(self.wake_headroom(&orb));
        if let Err(status) = self.target_has_room(&cand, &target, bytes, spare).await? {
            return Ok(Err(status));
        }
        Ok(Ok(Vetted {
            orb,
            target,
            memory,
            bytes,
            spare,
            estimate: match memory {
                true => bytes.saturating_add(need.memory_bytes),
                false => bytes,
            },
        }))
    }

    /// Whether `target`, which is connected, can run the orb.
    pub(super) async fn target_fits(
        &self,
        backend: &Arc<dyn ComputeBackend>,
        orb: &OrbRecord,
        target: &Location,
    ) -> Result<std::result::Result<PlacementCandidate, GrpcStatus>> {
        let no = |m: String| Ok(Err(GrpcStatus::failed_precondition(m)));
        let (template, to) = (&orb.spec.template, name(target));
        let request = PlacementRequest {
            target: template.target.clone(),
            resources: template.resources,
            existing: Some(target.clone()),
            project_snapshot: None,
        };
        let cand = self
            .candidates(backend, request)
            .await
            .and_then(|v| v.into_iter().find(|c| c.location == *target));
        let Some(cand) = cand else {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "{to} is not available"
            ))));
        };
        if cand.availability != Availability::Available {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "{to} is shutting down"
            ))));
        }
        let mismatches = cand.capabilities.check(template);
        if !mismatches.is_empty() {
            let list: Vec<String> = mismatches.iter().map(|m| m.to_string()).collect();
            return no(format!("{to} cannot run the orb: {}", list.join("; ")));
        }
        let (need, cap) = (template.resources, cand.capacity_ceiling);
        if need.vcpus > cap.vcpus || need.memory_bytes > cap.memory_bytes {
            return no(format!(
                "{to} is too small for the orb ({} vCPUs, {} memory)",
                need.vcpus,
                gib(need.memory_bytes)
            ));
        }
        Ok(Ok(cand))
    }

    /// Whether it has room for `bytes` of the orb and `spare` more to wake it, and another
    /// move may begin.
    pub(super) async fn target_has_room(
        &self,
        cand: &PlacementCandidate,
        target: &Location,
        bytes: u64,
        spare: u64,
    ) -> Result<std::result::Result<(), GrpcStatus>> {
        let to = name(target);
        let cap = cand.capacity_ceiling;
        let held = self.pool_used(cand, None).await?.held.disk_bytes;
        let room = cand.disk.map(|d| {
            let limit = cap.disk_bytes.saturating_sub(d.allocated_bytes);
            d.free_bytes
                .saturating_sub(d.reserve_bytes)
                .min(if cap.disk_bytes == 0 { u64::MAX } else { limit })
                .saturating_sub(held)
        });
        match room {
            None => {
                return Ok(Err(GrpcStatus::unavailable(format!(
                    "{to} has not reported its disk yet"
                ))));
            }
            Some(room) if room < bytes.saturating_add(spare) => {
                return Ok(Err(GrpcStatus::failed_precondition(format!(
                    "{to} has no room for the orb's disk: it takes {} and {} more to wake, {} \
                     are free",
                    gib(bytes),
                    gib(spare),
                    gib(room)
                ))));
            }
            Some(_) => {}
        }
        if self.moves_in_flight() >= MAX_MOVES {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "{MAX_MOVES} orbs are being moved already: try again later"
            ))));
        }
        Ok(Ok(()))
    }

    /// What a wake of the orb is admitted for on its host's disk, about.
    pub(super) fn wake_headroom(&self, orb: &OrbRecord) -> u64 {
        super::core::demand(&self.policy, &orb.spec.template).disk_bytes
    }

    /// Moves that send data through here, or are about to. Later phases send none, and can
    /// wait long for an agent that is away.
    fn moves_in_flight(&self) -> usize {
        self.moves.values().filter(|l| l.busy).count()
    }

    /// Sends one step to `to`. Failures only mean that it is sent again later.
    pub(super) fn order(&mut self, id: MoveId, orb: &OrbRecord, to: &Location, step: MoveStep) {
        let Some(backend) = self.backends.get(to.backend_id()) else {
            return;
        };
        let kind = step.kind();
        if kind == MoveStepKind::Release
            && let Some(l) = self.moves.get_mut(&id)
        {
            l.release_sent = true;
        }
        let order = MoveOrder {
            id,
            orb: orb.id,
            definition: kind.needs_definition().then(|| self.definition(orb)),
            step,
        };
        if let Err(e) = backend.move_order(to, order) {
            tracing::debug!(move_id = %id, orb = %orb.id, ?kind, error = %e, "move order not sent; will retry");
        }
        if let Some(l) = self.moves.get_mut(&id) {
            l.sent = Some(Instant::now());
        }
    }

    pub(super) fn definition(&self, orb: &OrbRecord) -> OrbDefinition {
        OrbDefinition {
            id: orb.id,
            identity: orb.identity.clone(),
            offering_id: orb.offering_id.clone(),
            spec: orb.spec.clone(),
            spec_digest: orb.spec_digest.clone(),
            egress: current_egress(&self.offerings, orb),
        }
    }

    pub(super) fn move_host(&self, at: &Location, orb: &OrbRecord) -> MoveHost {
        self.backends
            .get(at.backend_id())
            .and_then(|b| b.move_host(at, &orb.spec.template.target))
            .unwrap_or_default()
    }

    pub(super) fn backend_of(&self, at: &Location) -> Option<Arc<dyn ComputeBackend>> {
        self.backends.get(at.backend_id()).cloned()
    }

    pub(super) async fn load(&self, id: MoveId) -> Result<Option<(MoveRow, OrbRecord)>> {
        self.db
            .call(move |c| {
                let Some(m) = get_move(c, id)? else {
                    return Ok(None);
                };
                Ok(store::get_orb(c, m.orb)?.map(|o| (m, o)))
            })
            .await
    }

    /// After a restart: no transfer of the last process goes on, so moves not committed here
    /// are given up, once their target has confirmed that it has nothing. Orders go out as the
    /// agents connect.
    pub(super) async fn recover_moves(&mut self) -> Result<()> {
        for m in self.db.call(|c| all_moves(c)).await? {
            tracing::info!(move_id = %m.id, orb = %m.orb, phase = m.phase.as_str(), from = %name(&m.source), to = %name(&m.target), "a move is not finished");
            let live = Live {
                recovered: true,
                ..Live::new(AmpOrbId::new(String::new()), m.target.clone(), None)
            };
            self.moves.insert(m.id, live);
        }
        Ok(())
    }

    // ---- answers ----------------------------------------------------------------------

    pub(super) async fn move_reported(&mut self, from: Location, r: MoveReport) -> Result<()> {
        let live = self.moves.get(&r.id);
        if live.is_some_and(|l| l.checking && l.restore.is_some()) {
            return self.restore_answered(from, r).await;
        }
        if live.is_some_and(|l| l.checking) {
            return match r.step {
                MoveStepKind::Check => self.checked(r, &from).await,
                _ => Ok(()),
            };
        }
        let asks = |l: &Live| l.back.as_ref().is_some_and(|b| b.query == r.id);
        if let Some(id) = self.moves.iter().find(|(_, l)| asks(l)).map(|(id, _)| *id) {
            return match self.load(id).await?.filter(|(m, _)| m.source == from) {
                Some((m, orb)) => self.source_answered(m, orb, r).await,
                None => Ok(()),
            };
        }
        let Some((m, orb)) = self.load(r.id).await?.filter(|(m, _)| m.orb == r.orb) else {
            return self.stray_reported(from, r).await;
        };
        let recovered = self.moves.get(&m.id).is_none_or(|l| l.recovered);
        if let (Err(f), Some(l)) = (&r.result, self.moves.get_mut(&r.id)) {
            tracing::info!(move_id = %m.id, orb = %orb.id, host = %name(&from), step = ?r.step, error = %f.message, "a step of a move failed");
            // Once, if it was sent twice (as each of two agents connected).
            if l.failed != l.sent {
                l.failed = l.sent;
                l.wait = (l.wait * 2).min(if l.urgent { RESEND_JOB } else { RESEND_MAX });
            }
            l.error = Some(format!("{}: {}", name(&from), f.message));
        }
        let (at_source, at_target) = (from == m.source, from == m.target);
        // The target had the orb by this move, wherever it went since: it answers so to a
        // step that comes too late.
        let had_it = r.held.as_ref().is_some_and(|h| h.took);
        match (m.phase, r.step, r.result) {
            // Its state is asked for as the row needs it.
            (Phase::Fencing | Phase::Copying, MoveStepKind::Discard, Ok(_))
                if at_target && recovered =>
            {
                self.tell_waiting(&orb, &format!(
                    "the coordinator restarted while the orb was being moved to {to}, which says that it has nothing of it: it stays on {from}",
                    to = name(&m.target),
                    from = name(&m.source),
                ))
                .await?;
                self.abort_move(&m, "the coordinator restarted").await
            }
            // This database is older than the commit.
            (Phase::Fencing | Phase::Copying, MoveStepKind::Discard, Err(_))
                if at_target && recovered && had_it =>
            {
                self.row_outdated(m).await
            }
            // Or that agent's is older than its files, which are kept.
            (
                Phase::Fencing | Phase::Copying | Phase::Committed,
                MoveStepKind::Discard | MoveStepKind::Activate,
                Err(f),
            ) if at_target && recovered && !had_it && f.code == FailureCode::OperationConflict => {
                self.row_outdated(m).await
            }
            (Phase::Aborting, MoveStepKind::Unfence, Err(f))
                if at_source
                    && (f.code == FailureCode::OrbDeleted
                        || r.held
                            .as_ref()
                            .is_some_and(|h| h.holding == Holding::Released)) =>
            {
                self.row_outdated(m).await
            }
            (Phase::Committed, MoveStepKind::Discard, Ok(_)) if at_target => {
                let why = "an operator cancelled the move";
                // The source had the orb when this was ordered.
                match self.moves.get(&m.id).is_some_and(|l| l.cancelling) {
                    true => self.revert_move(m, why).await,
                    false => self.ask_source(&m, &orb, why, None, None).await,
                }
            }
            (Phase::Committed, MoveStepKind::Discard | MoveStepKind::Activate, Err(_))
                if at_target && had_it =>
            {
                self.activated(m, orb, r.held).await
            }
            (Phase::Releasing, MoveStepKind::Query, Ok(_)) if from == orb.location => {
                // Only what it says having looked at its files, not at its records alone.
                let Some(h) = r.held.filter(|h| h.checked) else {
                    return Ok(());
                };
                if h.has_orb() {
                    self.catch_up(&orb, &h).await?;
                    // Nor while an operator decides about a copy, maybe that one.
                    if self.moves.get(&m.id).is_some_and(|l| l.back.is_some())
                        || self.ordered(orb.id)
                    {
                        return Ok(());
                    }
                    self.order(m.id, &orb, &m.source, MoveStep::Release { leftover: None });
                    return Ok(());
                }
                if let Some(l) = self.moves.get_mut(&m.id) {
                    l.problem = Some(format!(
                        "{} is to have the orb and does not say so: the copy on {} is kept",
                        name(&from),
                        name(&m.source)
                    ));
                }
                let r = MoveReport {
                    result: Ok(Fenced::default()),
                    held: Some(h),
                    ..r
                };
                self.stray_reported(from, r).await
            }
            // Of another part it had in moving the orb, or what it says as it connects.
            (_, MoveStepKind::Query, Ok(_)) => Ok(()),
            (Phase::Fencing, MoveStepKind::Fence, Ok(f)) if at_source && !recovered => {
                self.fenced(m, orb, f).await
            }
            (Phase::Fencing, MoveStepKind::Fence, Err(f)) if at_source && !recovered => {
                // Nothing is fenced. The checkpoint may be one this host itself could not
                // restore: then it is no loss, if losing processes is all right.
                let checkpoint = asleep_on(&orb.observation.state);
                if f.code == FailureCode::CheckpointIncompatible
                    && let Some(l) = self.moves.get_mut(&m.id)
                    && l.memory
                {
                    if l.lose_processes {
                        l.memory = false;
                        let fence = MoveStep::Fence {
                            generation: orb.last_issued_generation,
                            checkpoint,
                            memory: false,
                            to: name(&m.target),
                        };
                        self.order(m.id, &orb, &m.source, fence);
                        return Ok(());
                    }
                    let why = format!(
                        "{} (--lose-processes moves it without its memory)",
                        f.message
                    );
                    return self.abort_move(&m, &why).await;
                }
                self.abort_move(&m, &f.message).await
            }
            (Phase::Copying, MoveStepKind::Export, Err(f)) if at_source && !recovered => {
                let why = format!("{}: {}", name(&m.source), f.message);
                self.abort_move(&m, &why).await
            }
            (Phase::Copying, MoveStepKind::Import, Ok(_)) if at_target && !recovered => {
                self.commit_move(m, orb).await
            }
            (Phase::Copying, MoveStepKind::Import, Err(f)) if at_target && !recovered => {
                let why = format!("{}: {}", name(&m.target), f.message);
                self.abort_move(&m, &why).await
            }
            // Its import just ended for that; or thrown away, or not yet.
            (Phase::Aborting, MoveStepKind::Import, _) if at_target => Ok(()),
            (Phase::Aborting, MoveStepKind::Discard, result) if at_target => {
                let r = MoveReport {
                    id: m.id,
                    orb: orb.id,
                    step: MoveStepKind::Discard,
                    result,
                    held: r.held,
                };
                self.stray_reported(from, r).await
            }
            (Phase::Committed, MoveStepKind::Activate, Ok(_)) if at_target => {
                self.activated(m, orb, r.held).await
            }
            // Only this answer, not any failure, means that the target has nothing.
            (Phase::Committed, MoveStepKind::Activate, Err(f))
                if at_target && f.code == FailureCode::OrbDeleted =>
            {
                // It staged the orb before the commit, and may have thrown it away for an
                // operator since: if it knows neither, this database or its own is an old one.
                let knows = r
                    .held
                    .as_ref()
                    .is_some_and(|h| h.dropped || h.move_id == Some(m.id));
                if recovered && !knows {
                    return self.row_outdated(m).await;
                }
                // It may be left with part of a copy, which goes too.
                if let Some(h) = r.held.filter(|h| h.holding == Holding::Partial) {
                    self.note_stray(orb.id, &m.target, m.id, h.peer);
                }
                self.ask_source(&m, &orb, &f.message, None, None).await
            }
            (Phase::Releasing, MoveStepKind::Release, result) if at_source => {
                self.copy_released(orb.id, &from, &result);
                match result {
                    Ok(_) => self.end_move(m).await,
                    Err(_) => Ok(()),
                }
            }
            (Phase::Aborting, MoveStepKind::Unfence, Ok(_)) if at_source => self.end_move(m).await,
            _ => Ok(()),
        }
    }

    /// The target would take the orb, or not. If so the move becomes durable and the
    /// source is told to let go of the orb.
    async fn checked(&mut self, r: MoveReport, from: &Location) -> Result<()> {
        let Some(l) = self.moves.get(&r.id).filter(|l| l.target == *from) else {
            return Ok(());
        };
        let Location::Fleet { agent_id: to, .. } = l.target.clone() else {
            return Ok(());
        };
        if let Err(f) = r.result {
            let m = format!("{to} does not take the orb: {}", f.message);
            self.answer(r.id, Err(GrpcStatus::failed_precondition(m)));
            return Ok(());
        }
        let (amp, lose, change_pool) = (l.amp_orb_id.clone(), l.lose_processes, l.change_pool);
        // Not counted against itself.
        let reply = self.moves.remove(&r.id).and_then(|l| l.reply);
        let v = match self.vet_move(&amp, &to, lose, change_pool).await? {
            Ok(v) => v,
            Err(status) => {
                if let Some(reply) = reply {
                    let _ = reply.send(Err(status));
                }
                return Ok(());
            }
        };
        let id = r.id;
        let live = Live {
            memory: v.memory,
            lose_processes: lose,
            change_pool,
            busy: true,
            total: v.bytes,
            estimate: v.estimate,
            ..Live::new(amp, v.target.clone(), reply)
        };
        self.moves.insert(id, live);
        let (orb, target) = (v.orb.id, v.target.clone());
        let now = unix_ms_now();
        if let Err(e) = self
            .db
            .call(move |c| insert_move(c, id, orb, &target, now))
            .await
        {
            self.moves.remove(&id); // answers the caller
            return Err(e);
        }
        crate::crash_point!("coordinator::move::fencing");
        tracing::info!(move_id = %id, orb = %v.orb.id, from = %name(&v.orb.location), to = %to, memory = v.memory, "moving an orb");
        let fence = MoveStep::Fence {
            generation: v.orb.last_issued_generation,
            checkpoint: asleep_on(&v.orb.observation.state),
            memory: v.memory,
            to: to.to_string(),
        };
        let source = v.orb.location.clone();
        self.order(id, &v.orb, &source, fence);
        Ok(())
    }

    /// A line in the output of the jobs that wait for `orb`.
    async fn tell_waiting(&mut self, orb: &OrbRecord, line: &str) -> Result<()> {
        let i = orb.identity.clone();
        let waiting = self
            .db
            .call(move |c| store::queued_for(c, i.amp_endpoint.as_str(), i.amp_orb_id.as_str()))
            .await?;
        for q in waiting {
            self.send_progress(q.invocation_id, line.to_owned());
        }
        Ok(())
    }

    async fn fenced(&mut self, m: MoveRow, orb: OrbRecord, f: Fenced) -> Result<()> {
        // A row without `Live` is one of another process, given up at the start.
        let Some((memory, estimate)) = self.moves.get(&m.id).map(|l| (l.memory, l.estimate)) else {
            return self.abort_move(&m, "the coordinator restarted").await;
        };
        let Some(backend) = self.backend_of(&m.source) else {
            return Ok(());
        };
        let id = m.id;
        // Its word decides how much the target writes.
        let size = orb.spec.template.resources;
        if f.bytes > max_export(size) || f.unpacked > max_disk(size) {
            let why = format!(
                "{} says that it sends {}, more than an orb of its type can hold",
                name(&m.source),
                gib(f.bytes.max(f.unpacked))
            );
            return self.abort_move(&m, &why).await;
        }
        if f.bytes > far_above(estimate) {
            let why = format!(
                "{} says that it sends {}, far more than the {} last measured",
                name(&m.source),
                gib(f.bytes),
                gib(estimate)
            );
            return self.abort_move(&m, &why).await;
        }
        let unpacked = match f.unpacked {
            0 => 0,
            n => n.max(size.disk_bytes),
        };
        self.db
            .call(move |c| advance(c, id, Phase::Fencing, Phase::Copying))
            .await?;
        crate::crash_point!("coordinator::move::copying");
        if let Some(l) = self.moves.get_mut(&id) {
            l.enter();
            l.total = f.bytes;
        }
        if let Err(e) = backend.open_transfer(id, &m.source, &m.target) {
            let m = MoveRow {
                phase: Phase::Copying,
                ..m
            };
            return self.abort_move(&m, &e.to_string()).await;
        }
        let import = Import {
            generation: orb.last_issued_generation,
            checkpoint: asleep_on(&orb.observation.state).filter(|_| memory),
            next_checkpoint: f.next_checkpoint,
            restore: None,
            bytes: f.bytes,
            spare: unpacked.saturating_add(self.wake_headroom(&orb)),
            from: name(&m.source),
        };
        self.order(id, &orb, &m.target, MoveStep::Import(import));
        self.order(id, &orb, &m.source, MoveStep::Export);
        Ok(())
    }

    /// The target has all of the orb: it becomes its location.
    async fn commit_move(&mut self, m: MoveRow, orb: OrbRecord) -> Result<()> {
        let Some(memory) = self.moves.get(&m.id).map(|l| l.memory) else {
            return self.abort_move(&m, "the coordinator restarted").await;
        };
        crate::crash_point!("coordinator::move::staged");
        let (id, generation) = (m.id, orb.last_issued_generation);
        let restore = m.restore;
        let moved = self
            .db
            .call(move |c| match restore {
                true => super::restore::commit(c, id, generation),
                false => commit(c, id, generation, memory),
            })
            .await?;
        if !moved {
            let why = "the orb was used, or its target removed, meanwhile";
            return self.abort_move(&m, why).await;
        }
        crate::crash_point!("coordinator::move::committed");
        if let Some(b) = self.backend_of(&m.source) {
            b.close_transfer(id);
        }
        if let Some(l) = self.moves.get_mut(&id) {
            l.busy = false;
            l.enter();
        }
        tracing::info!(move_id = %id, orb = %orb.id, to = %name(&m.target), "orb moved: its new host is told");
        self.order(id, &orb, &m.target, MoveStep::Activate);
        Ok(())
    }

    /// The target has made it its orb: jobs for it go there, and the source's copy goes.
    async fn activated(&mut self, m: MoveRow, orb: OrbRecord, held: Option<Held>) -> Result<()> {
        let id = m.id;
        // Before a command can go out: a database that is behind would send stale ones.
        if let Some(h) = held.as_ref().filter(|h| h.has_orb()) {
            self.catch_up(&orb, h).await?;
        }
        self.db
            .call(move |c| advance(c, id, Phase::Committed, Phase::Releasing))
            .await?;
        crate::crash_point!("coordinator::move::activated");
        if let Some(l) = self.moves.get_mut(&id) {
            l.enter();
        }
        self.stray_over(orb.id, &m.target, id);
        metrics::counter!("orbd_moves_total", "result" => "moved").increment(1);
        let restored = self.moves.get(&id).and_then(|l| l.restore.as_ref());
        if let Some(said) = restored.map(|r| r.done(name(&m.target))) {
            self.answer(id, Ok(said));
        }
        let how = match (
            self.moves.get(&id).map(|l| l.memory),
            asleep_on(&orb.observation.state),
        ) {
            (Some(true), _) | (None, Some(_)) => "with its memory",
            _ => "without memory: it boots from its disk on its next wake",
        };
        let cancelling = self.moves.get(&id).is_some_and(|l| l.cancelling);
        self.answer(
            id,
            match cancelling {
                false => Ok(format!(
                    "from {} to {}, {how}",
                    name(&m.source),
                    name(&m.target)
                )),
                true => Err(GrpcStatus::failed_precondition(format!(
                    "too late: the orb is on {} already",
                    name(&m.target)
                ))),
            },
        );
        // The source's copy goes once the target, asked, has looked at what it has.
        let m = MoveRow {
            phase: Phase::Releasing,
            ..m
        };
        self.drive_release(&m, &orb).await?;
        self.evaluate_orb(&orb).await;
        // It may have gone on to a further agent.
        if let Some(held) = held.filter(|h| !h.has_orb()) {
            let r = MoveReport {
                id,
                orb: orb.id,
                step: MoveStepKind::Query,
                result: Ok(Fenced::default()),
                held: Some(held),
            };
            self.stray_reported(m.target, r).await?;
        }
        Ok(())
    }

    /// Gives a move up before its commit: the orb stays at the source, which may start it
    /// once it has lifted its fence.
    pub(super) async fn abort_move(&mut self, m: &MoveRow, why: &str) -> Result<()> {
        let (id, phase) = (m.id, m.phase);
        if !matches!(phase, Phase::Fencing | Phase::Copying) {
            return Ok(());
        }
        self.db
            .call(move |c| advance(c, id, phase, Phase::Aborting))
            .await?;
        crate::crash_point!("coordinator::move::aborting");
        metrics::counter!("orbd_moves_total", "result" => "aborted").increment(1);
        tracing::warn!(move_id = %id, orb = %m.orb, reason = %why, "move given up; the orb stays on its host");
        if let Some(b) = self.backend_of(&m.source) {
            b.close_transfer(id);
        }
        let live = self.moves.get_mut(&id);
        let recovered = live.as_ref().is_some_and(|l| l.recovered);
        if let Some(l) = live {
            l.busy = false;
            l.enter();
        }
        let status = GrpcStatus::aborted(format!("the orb stays on {}: {why}", name(&m.source)));
        self.answer(id, Err(status));
        if let Some((m, orb)) = self.load(id).await? {
            // Until it is done; a target that is away says what it holds when it is back.
            if phase == Phase::Copying && !recovered {
                self.note_stray(orb.id, &m.target, id, name(&m.source));
                self.resolve_stray(orb.id).await?;
            }
            self.drive_move(&m, &orb).await?;
        }
        Ok(())
    }

    /// The target has nothing of the orb and never ran it, or never will again and was sent
    /// no command for it: it goes back to the source, which still has it.
    async fn revert_move(&mut self, m: MoveRow, why: &str) -> Result<()> {
        tracing::error!(move_id = %m.id, orb = %m.orb, target = %name(&m.target), reason = %why, "a moved orb is not on its new host; going back to the copy on its old one");
        metrics::counter!("orbd_moves_total", "result" => "reverted").increment(1);
        let id = m.id;
        self.db.call(move |c| revert(c, id, false)).await?;
        let mut cancelled = false;
        if let Some(l) = self.moves.get_mut(&id) {
            l.enter();
            cancelled = std::mem::take(&mut l.cancelling);
        }
        let from = name(&m.source);
        self.answer(
            id,
            match cancelled {
                true => Ok(format!("cancelled; the orb is on {from} again")),
                false => Err(GrpcStatus::aborted(format!(
                    "the orb stays on {from}: {}: {why}",
                    name(&m.target)
                ))),
            },
        );
        if let Some((m, orb)) = self.load(id).await? {
            self.drive_move(&m, &orb).await?;
        }
        Ok(())
    }

    /// The source has answered last: nothing is left to do.
    pub(super) async fn end_move(&mut self, m: MoveRow) -> Result<()> {
        crate::crash_point!("coordinator::move::ending");
        let (id, orb) = (m.id, m.orb);
        let orb = self
            .db
            .call(move |c| {
                delete_move(c, id)?;
                store::get_orb(c, orb)
            })
            .await?;
        self.over(id, "the move ended meanwhile");
        if let Some(orb) = orb {
            self.stray_over(orb.id, &m.source, id);
            self.resolve_stray(orb.id).await?;
            self.evaluate_orb(&orb).await;
        }
        Ok(())
    }

    /// What an agent has or says does not fit the row: this database, or the agent's, is a
    /// backup from before. The row says nothing any more; the orb's agent has to.
    pub(super) async fn row_outdated(&mut self, m: MoveRow) -> Result<()> {
        tracing::warn!(move_id = %m.id, orb = %m.orb, phase = m.phase.as_str(), "what an agent has does not fit an unfinished move recorded here: an old database was put back");
        let id = m.id;
        self.db.call(move |c| forget_move(c, id)).await?;
        self.over(id, "the move is not as recorded here");
        self.ask_agent(m.orb).await
    }

    // ---- driving ----------------------------------------------------------------------

    /// Orders what is due next in a phase that waits for one answer.
    async fn drive_move(&mut self, m: &MoveRow, orb: &OrbRecord) -> Result<()> {
        let live = self.moves.get(&m.id);
        let recovered = live.is_none_or(|l| l.recovered);
        let cancelling = live.is_some_and(|l| l.cancelling);
        if live.is_some_and(|l| l.back.is_some()) {
            return Ok(());
        }
        if m.restore && m.phase == Phase::Aborting {
            return self.end_restore(m, orb).await;
        }
        let (at, step) = match m.phase {
            Phase::Fencing | Phase::Copying if recovered => (&m.target, MoveStep::Discard),
            Phase::Fencing | Phase::Copying => return Ok(()),
            Phase::Aborting => (&m.source, MoveStep::Unfence),
            Phase::Committed if cancelling => (&m.target, MoveStep::Discard),
            Phase::Committed => (&m.target, MoveStep::Activate),
            Phase::Releasing => return self.drive_release(m, orb).await,
        };
        let host = self.move_host(at, orb);
        if host.removed && m.phase == Phase::Committed && self.move_host(&m.source, orb).removed {
            return self.end_move(m.clone()).await; // neither can say anything any more
        }
        if host.removed {
            // Whether the orb went there, and ran there, only the process that moved it knows:
            // this database may be a backup from before.
            if recovered && m.phase != Phase::Aborting {
                if let Some(l) = self.moves.get_mut(&m.id) {
                    l.problem = Some(format!(
                        "{} was removed, and may have had the orb; `orbd orb move <orb> --cancel \
                         --old-copy` goes back to the copy on {}",
                        name(at),
                        name(&m.source)
                    ));
                }
                return Ok(());
            }
            return match m.phase {
                Phase::Fencing | Phase::Copying => {
                    self.abort_move_boxed(m.clone(), "its target was removed")
                        .await
                }
                // No command for the orb has gone there.
                Phase::Committed => self.ask_source(m, orb, "it was removed", None, None).await,
                // Its fence went with it.
                _ => self.end_move(m.clone()).await,
            };
        }
        if !host.connected {
            let away = format!("{} is not connected", name(at));
            if let Some(l) = self.moves.get_mut(&m.id) {
                l.problem = Some(away);
            }
            return Ok(());
        }
        if host.support.is_none() {
            // Its orbd was downgraded, or its runtime is not there. Such an agent knows no
            // fence, and one that does says so once it is back (`strays`). It must not be
            // asked to run an orb it has not activated, though.
            return match m.phase {
                Phase::Aborting => self.end_move(m.clone()).await,
                _ => {
                    if let Some(l) = self.moves.get_mut(&m.id) {
                        let why = "runs an orbd that knows no moves, or not the orb's runtime";
                        l.problem = Some(format!("{} {why}", name(at)));
                    }
                    Ok(())
                }
            };
        }
        if let Some(l) = self.moves.get_mut(&m.id) {
            l.problem = None;
        }
        // Each time before the target is told to throw its copy away.
        if step.kind() == MoveStepKind::Discard && m.phase == Phase::Committed {
            let why = "an operator cancelled the move";
            return self.ask_source(m, orb, why, Some(false), None).await;
        }
        let at = at.clone();
        self.order(m.id, orb, &at, step);
        Ok(())
    }

    /// Asks the orb's agent whether it has the orb, before the source's copy goes. The copy
    /// is the orb itself again if that agent was removed and never sent a command.
    async fn drive_release(&mut self, m: &MoveRow, orb: &OrbRecord) -> Result<()> {
        if m.restore {
            return self.end_move(m.clone()).await; // no copy was set aside for it
        }
        if self.moves.get(&m.id).is_some_and(|l| l.back.is_some()) || self.ordered(orb.id) {
            return Ok(());
        }
        let source = self.move_host(&m.source, orb);
        if source.removed {
            return self.end_move(m.clone()).await;
        }
        let at = self.move_host(&orb.location, orb);
        let deleted = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
        let mut problem = None;
        if at.removed && !deleted {
            if self.goes_back_itself(m, orb) {
                let why = "it was removed before the orb was used there";
                return self.ask_source(m, orb, why, None, None).await;
            }
            problem = Some(format!(
                "{} has the orb and was removed. The copy on {} is from before the orb moved \
                 there, and may be deleted already; `orbd orb move <orb> --cancel --old-copy` \
                 goes back to it if it is still there",
                name(&orb.location),
                name(&m.source)
            ));
        } else if !source.connected || source.support.is_none() {
            problem = Some(format!(
                "{} is not connected to delete its copy",
                name(&m.source)
            ));
        } else if deleted {
            self.order(m.id, orb, &m.source, MoveStep::Release { leftover: None });
        } else if at.connected {
            let l = self.moves.get(&m.id);
            // Kept until the agent has answered otherwise.
            problem = l
                .and_then(|l| l.problem.clone())
                .filter(|_| l.is_some_and(|l| l.sent.is_some()));
            self.order(m.id, orb, &orb.location.clone(), MoveStep::Query);
        } else {
            problem = Some(format!(
                "{} is not connected to confirm that it has the orb; until then {} keeps its copy",
                name(&orb.location),
                name(&m.source)
            ));
        }
        if let Some(l) = self.moves.get_mut(&m.id) {
            l.problem = problem;
        }
        Ok(())
    }

    fn abort_move_boxed<'a>(
        &'a mut self,
        m: MoveRow,
        why: &'a str,
    ) -> futures::future::BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.abort_move(&m, why).await })
    }

    /// A host connected, went away, started to shut down or was removed. A copy does not
    /// outlive either agent's session; every other phase goes on once the agent it waits
    /// for is back.
    pub(super) async fn moves_host_changed(&mut self, at: &Location) -> Result<()> {
        let checks: Vec<MoveId> = self
            .moves
            .iter()
            .filter(|(_, l)| l.checking && l.target == *at)
            .map(|(id, _)| *id)
            .collect();
        for id in checks {
            let m = format!("{} disconnected", name(at));
            self.answer(id, Err(GrpcStatus::unavailable(m)));
        }
        for m in self.db.call(|c| all_moves(c)).await? {
            // The orb may have gone on since; its present agent confirms that it has it.
            let party = m.source == *at || m.target == *at || m.phase == Phase::Releasing;
            if party && let Err(e) = self.move_host_changed(&m, at).await {
                tracing::error!(move_id = %m.id, orb = %m.orb, error = %format!("{e:#}"), "a move cannot go on");
            }
        }
        self.strays_host_changed(at).await;
        Ok(())
    }

    async fn move_host_changed(&mut self, m: &MoveRow, at: &Location) -> Result<()> {
        let live = self.moves.get_mut(&m.id);
        let recovered = live.as_ref().is_none_or(|l| l.recovered);
        if m.restore && m.phase == Phase::Copying && !recovered {
            // It goes on without the coordinator's session, and says so when asked again.
            return match self.load(m.id).await? {
                Some((m, orb)) if m.target == *at => self.order_restore(&m, &orb),
                _ => Ok(()),
            };
        }
        if matches!(m.phase, Phase::Fencing | Phase::Copying) && !recovered {
            let why = format!("{} disconnected, restarted or is stopping", name(at));
            return self.abort_move(m, &why).await;
        }
        if let Some(l) = live {
            l.wait = RESEND;
            if m.source == *at && l.back.is_some() {
                self.stays(m, &format!("{} disconnected", name(at)));
            }
        }
        match self.load(m.id).await? {
            Some((m, orb)) => self.drive_move(&m, &orb).await,
            None => Ok(()),
        }
    }

    /// Every second. A move, or what is left of one, that fails is tried again later and
    /// keeps nothing else from going on.
    pub(super) async fn tick_moves(&mut self) {
        let late: Vec<MoveId> = self
            .moves
            .iter()
            .filter(|(_, l)| l.checking && l.since.elapsed() > CHECK_TIMEOUT)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            let m = "an agent did not answer in time";
            self.answer(id, Err(GrpcStatus::unavailable(m)));
        }
        let rows = self.db.call(|c| all_moves(c)).await.unwrap_or_else(|e| {
            tracing::error!(error = %format!("{e:#}"), "reading moves");
            Vec::new()
        });
        for m in &rows {
            if let Err(e) = self.tick_move(m).await {
                let why = format!("{e:#}");
                tracing::error!(move_id = %m.id, orb = %m.orb, error = %why, "a move cannot go on");
                if let Some(l) = self.moves.get_mut(&m.id) {
                    (l.sent, l.wait) = (Some(Instant::now()), (l.wait * 2).min(RESEND_MAX));
                    l.error = Some(why);
                }
            }
        }
        self.tick_strays().await;
        if let Err(e) = self.publish_moves().await {
            tracing::error!(error = %format!("{e:#}"), "reading moves");
        }
    }

    async fn tick_move(&mut self, m: &MoveRow) -> Result<()> {
        let back = self.moves.get(&m.id).and_then(|l| l.back.as_ref());
        if back.is_some_and(|b| b.since.elapsed() > CHECK_TIMEOUT) {
            self.stays(m, &format!("{} does not say what it has", name(&m.source)));
        }
        let (bytes, parts) = self
            .backend_of(&m.source)
            .map(|b| b.transfer_progress(m.id))
            .unwrap_or_default();
        let Some(l) = self.moves.get_mut(&m.id) else {
            return Ok(()); // never: a row has one from its start, or this process's
        };
        l.bytes = l.bytes.max(bytes);
        if parts >= l.parts + if m.restore { 1 } else { COPY_PARTS } {
            (l.parts, l.since) = (parts, Instant::now());
        }
        if m.phase == Phase::Committed && l.phase_since.elapsed() > ANSWER_WITHIN {
            let (to, why) = (
                name(&m.target),
                l.error.as_deref().unwrap_or("no answer yet"),
            );
            let message = match l.cancelling {
                false => format!(
                    "committed; waiting for {to} ({why}). It goes on by itself: `orbd orb show` \
                     says how far it is"
                ),
                true => format!(
                    "waiting for {to} to confirm that it threw its copy away ({why}); the orb \
                     then goes back to {}",
                    name(&m.source)
                ),
            };
            self.answer(m.id, Ok(message));
        }
        let l = &self.moves[&m.id];
        let limit = match m.phase {
            Phase::Fencing if !l.recovered => FENCE_TIMEOUT,
            Phase::Copying if m.restore && !l.recovered => super::restore::STALLED,
            Phase::Copying if !l.recovered => COPY_STALLED,
            _ => {
                if l.due()
                    && let Some((m, orb)) = self.load(m.id).await?
                {
                    self.drive_move(&m, &orb).await?;
                }
                return Ok(());
            }
        };
        let all = limit + Duration::from_secs(l.estimate.saturating_add(GIB) / COPY_MIN_RATE);
        let why = if l.since.elapsed() > limit {
            format!(
                "nothing, or next to nothing, happened for {} s",
                limit.as_secs()
            )
        } else if m.phase == Phase::Copying && l.phase_since.elapsed() > all {
            format!("the copy did not end within {} s", all.as_secs())
        } else {
            return Ok(());
        };
        self.abort_move(m, &why).await
    }

    /// Tells the operators' API how the moves are.
    async fn publish_moves(&mut self) -> Result<()> {
        let ids: Vec<OrbId> = self.strays.keys().copied().collect();
        let (rows, orbs) = self
            .db
            .call(move |c| {
                let rows = all_moves(c)?;
                let mut orbs = HashMap::new();
                for id in rows.iter().map(|m| m.orb).chain(ids) {
                    if let Some(o) = store::get_orb(c, id)? {
                        orbs.insert(id, o);
                    }
                }
                Ok((rows, orbs))
            })
            .await?;
        let next = |sent: Option<Instant>, wait: Duration| {
            sent.map(|t| wait.saturating_sub(t.elapsed()))
                .map_or(0, |d| unix_ms_now() + d.as_millis() as u64)
        };
        let mut out: HashMap<OrbId, pb::OrbMove> = HashMap::new();
        for (id, s) in &self.strays {
            let Some(orb) = orbs.get(id) else { continue };
            let copies = Self::copies(s, &orb.location);
            if copies.is_empty() && s.problem.is_none() {
                continue;
            }
            let v = pb::OrbMove {
                last_error: s.error.clone().unwrap_or_default(),
                problem: s.problem.clone().unwrap_or_default(),
                copies,
                ..Default::default()
            };
            out.insert(*id, v);
        }
        // One that holds the orb after those that only clean up.
        for m in rows
            .iter()
            .filter(|m| !m.phase.holds())
            .chain(rows.iter().filter(|m| m.phase.holds()))
        {
            let Some(l) = self.moves.get(&m.id) else {
                continue;
            };
            let v = out.entry(m.orb).or_default();
            let copy = pb::OrbCopy {
                agent_id: name(&m.source),
                what: "the copy it moved from, set aside".into(),
                stray: false,
            };
            if !m.phase.holds() && orbs.get(&m.orb).is_some_and(|o| o.location != m.source) {
                v.copies.retain(|c| c.agent_id != copy.agent_id);
                v.copies.push(copy);
            }
            // That the orb gets no commands matters more than what is left to clean up.
            if !m.phase.holds() && !v.problem.is_empty() {
                continue;
            }
            (v.phase, v.from, v.to) = (m.phase.as_str().into(), name(&m.source), name(&m.target));
            (v.bytes, v.total_bytes) = (l.bytes, l.total);
            v.began_unix_ms = m.created_ms;
            v.last_error = l.error.clone().unwrap_or_default();
            v.next_try_unix_ms = match m.phase {
                Phase::Fencing | Phase::Copying if !l.recovered => 0,
                _ => next(l.sent, l.wait),
            };
            if let Some(p) = &l.problem {
                v.problem = p.clone();
            }
        }
        *self.move_views.lock().unwrap_or_else(|e| e.into_inner()) = out;
        Ok(())
    }

    /// The live orb an operator named.
    pub(super) async fn orb_named(
        &self,
        id: &AmpOrbId,
    ) -> Result<std::result::Result<OrbRecord, GrpcStatus>> {
        let (endpoints, amp) = (self.endpoints(), id.clone());
        let mut found = self
            .db
            .call(move |c| {
                let get =
                    |ep: &AmpEndpointId| store::get_orb_by_identity(c, ep.as_str(), amp.as_str());
                let all: Vec<_> = endpoints.iter().map(get).collect::<Result<_>>()?;
                Ok(all.into_iter().flatten().collect::<Vec<_>>())
            })
            .await?;
        Ok(match (found.pop(), found.len()) {
            (Some(orb), 0) => Ok(orb),
            (None, _) => Err(GrpcStatus::not_found(self.no_orb(id).await?)),
            (_, n) => Err(GrpcStatus::failed_precondition(format!(
                "{id} names orbs under {} Amp endpoints",
                n + 1
            ))),
        })
    }

    // ---- operators --------------------------------------------------------------------

    /// `orbd orb move --cancel`.
    pub(super) async fn cancel_move(
        &mut self,
        orb: OrbRecord,
        old_copy: bool,
        reply: MoveReply,
    ) -> Result<()> {
        let id = orb.id;
        let rows = self.db.call(move |c| moves_of(c, id)).await?;
        let refuse = |m: String| Err(GrpcStatus::failed_precondition(m));
        let Some(m) = rows
            .iter()
            .find(|m| m.phase.holds())
            .or_else(|| rows.last())
            .cloned()
        else {
            let _ = reply.send(refuse("no move of the orb is unfinished".into()));
            return Ok(());
        };
        let (from, to) = (name(&m.source), name(&m.target));
        let holder = name(&orb.location);
        let r = match m.phase {
            Phase::Fencing | Phase::Copying
                if self.moves.get(&m.id).is_some_and(|l| !l.recovered) =>
            {
                self.abort_move(&m, "an operator cancelled the move")
                    .await?;
                Ok(format!("cancelled; the orb stays on {from}"))
            }
            Phase::Aborting => refuse(format!(
                "the move is given up already: waiting for {from} to take the orb back"
            )),
            Phase::Releasing if !self.move_host(&orb.location, &orb).removed => refuse(format!(
                "the orb is on {holder} already; move it back with `orbd orb move`"
            )),
            Phase::Releasing if !old_copy => refuse(format!(
                "{holder} has the orb and was removed; --old-copy goes back to the copy on \
                 {from}, without what the orb did since it moved"
            )),
            Phase::Fencing | Phase::Copying if !self.silent(&m, &orb, old_copy) => refuse(format!(
                "the move is being given up already: waiting for {to} to say that it has nothing \
                 of the orb"
            )),
            Phase::Fencing | Phase::Copying | Phase::Committed
                if !old_copy && self.silent(&m, &orb, false) =>
            {
                refuse(format!(
                    "{to} is not there to say whether it has the orb. --old-copy goes back to the \
                     copy on {from} without asking it: what the orb did on {to}, if it ran there, \
                     is lost"
                ))
            }
            _ if self.moves.get(&m.id).is_none_or(|l| l.back.is_some()) => {
                refuse("already being cancelled".into())
            }
            _ => {
                let why = match old_copy {
                    true => "an operator chose the old copy",
                    false => "an operator cancelled the move",
                };
                return self
                    .ask_source(&m, &orb, why, Some(old_copy), Some(reply))
                    .await;
            }
        };
        let _ = reply.send(r);
        Ok(())
    }

    /// Whether the target of `m` cannot say what it has; with `--old-copy`, one that keeps
    /// failing says as little as one that is away.
    fn silent(&self, m: &MoveRow, orb: &OrbRecord, old_copy: bool) -> bool {
        let host = self.move_host(&m.target, orb);
        let failing = self.moves.get(&m.id).is_some_and(|l| l.error.is_some());
        host.removed || !host.connected || (old_copy && failing)
    }

    /// Whether the orb is to go back though its new agent took it over: that one was removed
    /// and never sent a command, and the source not told to delete its copy. An earlier
    /// process may have done either.
    fn goes_back_itself(&self, m: &MoveRow, orb: &OrbRecord) -> bool {
        let l = self.moves.get(&m.id);
        l.is_some_and(|l| !l.recovered && !l.release_sent)
            && orb.location == m.target
            && self.move_host(&m.target, orb).removed
            && m.generation == Some(orb.last_issued_generation)
    }

    /// The only way back once a move is committed: asks the source whether it still has the
    /// orb, set aside for this move. What follows is up to [`Self::source_answered`].
    async fn ask_source(
        &mut self,
        m: &MoveRow,
        orb: &OrbRecord,
        why: &str,
        old_copy: Option<bool>,
        reply: Option<MoveReply>,
    ) -> Result<()> {
        if m.restore {
            return self.restore_lost(m, why, reply).await;
        }
        let host = self.move_host(&m.source, orb);
        if host.removed && old_copy.is_none() {
            return self.row_outdated(m.clone()).await; // nor has the target anything
        }
        let query = MoveId::generate();
        // One at a time: an operator waits for the answer of the first.
        let Some(l) = self.moves.get_mut(&m.id).filter(|l| l.back.is_none()) else {
            return Ok(());
        };
        (l.sent, l.problem) = (Some(Instant::now()), None);
        l.back = Some(Back {
            query,
            since: Instant::now(),
            why: why.to_owned(),
            old_copy,
            reply,
        });
        if !host.connected || host.support.is_none() {
            let what = match host.removed {
                true => "was removed",
                false => "is not connected to say that it still has its copy",
            };
            self.stays(m, &format!("{} {what}", name(&m.source)));
            return Ok(());
        }
        self.order(query, orb, &m.source, MoveStep::Query);
        Ok(())
    }

    /// The source said what it has: the orb goes back, or not.
    async fn source_answered(&mut self, m: MoveRow, orb: OrbRecord, r: MoveReport) -> Result<()> {
        let from = name(&m.source);
        let committed = m.phase == Phase::Committed;
        let has = match (r.result, r.held.filter(|h| h.checked)) {
            (Err(f), _) => Err(f.message),
            (_, None) => Err("does not say what it has".into()),
            (_, Some(h)) => {
                let fenced = h.holding == Holding::Fenced && h.move_id == Some(m.id);
                // Before the commit it may not have set it aside yet.
                let early = matches!(m.phase, Phase::Fencing | Phase::Copying);
                match fenced || (early && h.holding == Holding::Orb) {
                    true => Ok(()),
                    false => {
                        let old = self
                            .moves
                            .get(&m.id)
                            .and_then(|l| l.back.as_ref()?.old_copy);
                        let gone = old.is_none() || self.move_host(&m.target, &orb).removed;
                        self.stays(&m, &format!("{from} {}", h.says()));
                        // Neither has it: the row is of no more use.
                        return match committed && gone {
                            true => self.row_outdated(m).await,
                            false => Ok(()),
                        };
                    }
                }
            }
        };
        if let Err(why) = has {
            self.stays(&m, &format!("{from}: {why}"));
            return Ok(());
        }
        let Some(b) = self.moves.get_mut(&m.id).and_then(|l| l.back.take()) else {
            return Ok(());
        };
        let (id, to) = (m.id, name(&m.target));
        if let Some(old_copy) = b.old_copy
            && committed
            && !self.silent(&m, &orb, old_copy)
        {
            if let Some(reply) = b.reply {
                let status = GrpcStatus::aborted("an operator cancelled the move");
                self.answer(id, Err(status));
                if let Some(l) = self.moves.get_mut(&id) {
                    l.enter();
                    (l.cancelling, l.reply) = (true, Some(reply));
                }
            }
            self.order(id, &orb, &m.target, MoveStep::Discard);
            return Ok(());
        }
        // As it is now: the move may have gone on, or an agent come or gone, since.
        let back = match (m.phase, b.old_copy) {
            (Phase::Aborting, _) | (_, Some(false)) => false,
            (Phase::Releasing, Some(true)) => self.move_host(&orb.location, &orb).removed,
            (_, Some(true)) => self.silent(&m, &orb, true),
            (Phase::Releasing, None) => self.goes_back_itself(&m, &orb),
            (_, None) => committed,
        };
        if !back {
            if let Some(reply) = b.reply {
                let m = "the move went on, or its agents changed, meanwhile: nothing was changed";
                let _ = reply.send(Err(GrpcStatus::failed_precondition(m)));
            }
            return Ok(());
        }
        match (m.phase, b.old_copy) {
            (Phase::Fencing | Phase::Copying, _) => self.abort_move(&m, &b.why).await?,
            (Phase::Releasing, Some(_)) => {
                tracing::warn!(move_id = %id, orb = %orb.id, "an operator chose the copy from before the orb ran on a removed host");
                self.db.call(move |c| revert(c, id, true)).await?;
                if let Some(l) = self.moves.get_mut(&id) {
                    l.enter();
                }
                if let Some((m, orb)) = self.load(id).await? {
                    self.drive_move(&m, &orb).await?;
                }
            }
            (_, old_copy) => {
                // One that only fails still has its copy, which goes once the orb is back.
                if old_copy.is_some() && !self.move_host(&m.target, &orb).removed {
                    self.note_stray(orb.id, &m.target, id, from.clone());
                }
                self.revert_move(m, &b.why).await?
            }
        }
        if let Some(reply) = b.reply {
            let lost = format!("what the orb did on {to}, if it ran there, is lost");
            let _ = reply.send(Ok(format!("back to the copy on {from}; {lost}")));
        }
        Ok(())
    }

    /// The move has no row any more: whoever still waits for it, or for a way back, hears `why`.
    pub(super) fn over(&mut self, id: MoveId, why: &str) {
        let Some(l) = self.moves.remove(&id) else {
            return;
        };
        for reply in [l.reply, l.back.and_then(|b| b.reply)]
            .into_iter()
            .flatten()
        {
            let _ = reply.send(Err(GrpcStatus::failed_precondition(why)));
        }
    }

    /// The way back is dropped: the source does not have what the orb would go back to, or
    /// does not say so.
    fn stays(&mut self, m: &MoveRow, why: &str) {
        let to = name(&m.target);
        tracing::warn!(move_id = %m.id, orb = %m.orb, reason = %why, "an orb does not go back to its old host");
        let Some(l) = self.moves.get_mut(&m.id) else {
            return;
        };
        let Some(b) = l.back.take() else {
            return;
        };
        match (b.reply, b.old_copy) {
            (Some(reply), _) => {
                let _ = reply.send(Err(GrpcStatus::failed_precondition(format!(
                    "{why}. The copy on {to} may be the only one; nothing was changed"
                ))));
            }
            (None, Some(_)) => {
                l.enter();
                l.cancelling = false;
                let status = GrpcStatus::failed_precondition(format!(
                    "{why}, and {to} may have thrown its copy away already"
                ));
                self.answer(m.id, Err(status));
            }
            (None, None) => {
                l.wait = (l.wait * 2).min(if l.urgent { RESEND_JOB } else { RESEND_MAX });
                l.problem = Some(format!("{to}: {}; to go back, {why}", b.why));
            }
        }
    }

    /// Answers whoever asked for the move; a check without a row ends with it.
    pub(super) fn answer(&mut self, id: MoveId, result: std::result::Result<String, GrpcStatus>) {
        let Some(l) = self.moves.get_mut(&id) else {
            return;
        };
        if let Some(reply) = l.reply.take() {
            let _ = reply.send(result);
        }
        if l.checking {
            self.moves.remove(&id);
        }
    }

    // ---- jobs for a moving orb --------------------------------------------------------

    /// What `head` does while its orb moves; None if it does not, or `head` does not
    /// mind. See the module docs.
    pub(super) async fn job_while_moving(&mut self, head: &Req) -> Result<Option<Step>> {
        // The orb is stopped: a plain pause has nothing to do.
        if matches!(head.action, ReqAction::Pause { snapshot_id: None }) {
            return Ok(None);
        }
        let (ep, aid) = (head.amp_endpoint.clone(), head.amp_orb_id.clone());
        let found = self
            .db
            .call(
                move |c| match store::get_orb_by_identity(c, ep.as_str(), aid.as_str())? {
                    Some(o) => Ok(Some((holding_move(c, o.id)?, backup::newer(c, o.id)?, o))),
                    None => Ok(None),
                },
            )
            .await?;
        let Some((m, newer, orb)) = found else {
            return Ok(None);
        };
        let doubt = self.strays.get(&orb.id).and_then(|s| s.problem.clone());
        let deleted = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
        let doubt = doubt.filter(|_| !deleted).or(newer.map(|n| n.why));
        if m.is_none() && doubt.is_none() {
            return Ok(None);
        }
        // An operator's job for the orb this one replaced: it will leave this one alone.
        if store::meant_for_another(head.fingerprint.as_deref(), orb.id) {
            return Ok(None);
        }
        let Some(m) = m else {
            // The way out if its agent has nothing of it.
            if matches!(head.action, ReqAction::Delete) && self.lost(&orb) {
                return Ok(None);
            }
            // Only for an operator: by Amp's word alone no orb is given up that another agent
            // may have.
            let give_up = head.fingerprint == Some(store::by_operator_giving_up(orb.id));
            if matches!(head.action, ReqAction::Delete)
                && (give_up || head.fingerprint == Some(store::by_operator(orb.id)))
                && let Some(peer) = self.delete_gone(&orb, give_up).await?
            {
                let what = format!("delete: the orb went to {peer}; forgotten here");
                return self
                    .finish_plain(head, Status::Succeeded, &what)
                    .await
                    .map(Some);
            }
            let why = doubt.unwrap_or_default();
            let why = format!("it is not certain where the orb is: {why}");
            return self.refuse_moving(head, &orb, why).await.map(Some);
        };
        let recovered = self.moves.get(&m.id).is_none_or(|l| l.recovered);
        let waits_for = match m.phase {
            // Of an earlier process: its target says first that it has nothing.
            Phase::Fencing | Phase::Copying if recovered => &m.target,
            Phase::Copying if m.restore => {
                let why = format!(
                    "the orb is being restored on {} from its last backup; try again when it is \
                     there",
                    name(&m.target)
                );
                return self.refuse_moving(head, &orb, why).await.map(Some);
            }
            Phase::Fencing | Phase::Copying => {
                let what = "cancelling a move of the orb to another host";
                self.send_progress(head.invocation_id, what.into());
                Box::pin(self.abort_move(&m, "a job for it arrived")).await?;
                &m.source
            }
            Phase::Aborting => &m.source,
            Phase::Committed | Phase::Releasing => &m.target,
        };
        let id = m.id;
        if self.db.call(move |c| get_move(c, id)).await?.is_none() {
            // It ended at once (its source knows no fence), which started what is queued.
            return Ok(Some(Step::Finished));
        }
        let host = self.move_host(waits_for, &orb);
        if host.connected && host.support.is_some() {
            // It waits for one answer: asked for at once, and often.
            if let Some(l) = self.moves.get_mut(&id)
                && !l.urgent
                && !l.busy
            {
                l.urgent = true;
                l.wait = RESEND_JOB;
                if l.sent.is_none_or(|t| t.elapsed() > Duration::from_secs(1)) {
                    l.sent = None; // at the next tick
                }
                let who = name(waits_for);
                let message = match m.phase {
                    Phase::Aborting => format!("waiting for {who} to take the orb back"),
                    Phase::Committed | Phase::Releasing => {
                        format!("waiting for {who}, where the orb moved, to take it over")
                    }
                    _ => format!("waiting for {who} to throw away what it got of the orb"),
                };
                self.send_progress(head.invocation_id, message);
            }
            return Ok(Some(Step::Waiting));
        }
        let problem = self.moves.get(&id).and_then(|l| l.problem.clone());
        let why = format!(
            "the orb's host {} is unavailable, and a move of the orb is not finished{}",
            name(waits_for),
            problem.map(|p| format!(": {p}")).unwrap_or_default()
        );
        self.refuse_moving(head, &orb, why).await.map(Some)
    }

    fn send_progress(&mut self, to: InvocationId, message: String) {
        let progress = pb::DispatchProgress {
            operation_id: String::new(),
            phase: "moving".into(),
            message,
        };
        let event = Some(pb::dispatch_event::Event::Progress(progress));
        self.send_event(to, pb::DispatchEvent { event });
    }

    /// As for any orb whose host is away. Never `start`: the host could be back by the time
    /// a command is sent, without the orb yet.
    async fn refuse_moving(&mut self, head: &Req, orb: &OrbRecord, why: String) -> Result<Step> {
        let r = refuse(FailureCode::BackendUnavailable, why);
        if matches!(head.action, ReqAction::Spawn { .. })
            && let Some(step) = self.hold(head, Some(orb), Some(r.clone())).await?
        {
            return Ok(step);
        }
        self.finish_refused(head, Some(orb), r).await
    }

    /// Boxed: jobs end moves, and the end of a move starts jobs.
    pub(super) fn evaluate_orb<'a>(
        &'a mut self,
        orb: &OrbRecord,
    ) -> futures::future::BoxFuture<'a, ()> {
        let (ep, amp) = (
            orb.identity.amp_endpoint.to_string(),
            orb.identity.amp_orb_id.to_string(),
        );
        Box::pin(async move { self.evaluate(&ep, &amp).await })
    }
}

// --- store ---------------------------------------------------------------------------

const COLS: &str = "id, orb_id, source_json, target_json, phase, generation, created_ms, \
     EXISTS (SELECT 1 FROM restores r WHERE r.move_id = moves.id)";

fn move_row(r: &Row) -> rusqlite::Result<MoveRow> {
    let bad = |i: usize, e: String| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, e.into())
    };
    let text = |i: usize| r.get::<_, String>(i);
    let location = |i: usize| serde_json::from_str(&text(i)?).map_err(|e| bad(i, e.to_string()));
    let phase = text(4)?;
    Ok(MoveRow {
        id: MoveId::parse(&text(0)?).map_err(|e| bad(0, e.to_string()))?,
        orb: OrbId::parse(&text(1)?).map_err(|e| bad(1, e.to_string()))?,
        source: location(2)?,
        target: location(3)?,
        phase: PHASES
            .iter()
            .find(|(_, n)| *n == phase)
            .ok_or_else(|| bad(4, format!("phase {phase}")))?
            .0,
        generation: r.get::<_, Option<i64>>(5)?.map(|g| g as u64),
        created_ms: r.get::<_, i64>(6)? as u64,
        restore: r.get(7)?,
    })
}

pub(super) fn get_move(c: &Connection, id: MoveId) -> Result<Option<MoveRow>> {
    Ok(c.query_row(
        &format!("SELECT {COLS} FROM moves WHERE id = ?1"),
        [id.to_string()],
        move_row,
    )
    .optional()?)
}

pub(super) fn all_moves(c: &Connection) -> Result<Vec<MoveRow>> {
    let mut st = c.prepare_cached(&format!("SELECT {COLS} FROM moves ORDER BY created_ms"))?;
    Ok(st
        .query_map([], move_row)?
        .collect::<rusqlite::Result<_>>()?)
}

/// The unfinished moves of `orb`, oldest first.
pub(super) fn moves_of(c: &Connection, orb: OrbId) -> Result<Vec<MoveRow>> {
    let mut st = c.prepare_cached(&format!(
        "SELECT {COLS} FROM moves WHERE orb_id = ?1 ORDER BY created_ms"
    ))?;
    Ok(st
        .query_map([orb.to_string()], move_row)?
        .collect::<rusqlite::Result<_>>()?)
}

/// The move that keeps commands from `orb`, if any.
pub fn holding_move(c: &Connection, orb: OrbId) -> Result<Option<MoveRow>> {
    Ok(c.query_row(
        &format!("SELECT {COLS} FROM moves WHERE orb_id = ?1 AND phase <> 'releasing'"),
        [orb.to_string()],
        move_row,
    )
    .optional()?)
}

/// Where each orb on its way is going (for operators).
pub fn moving_to(c: &Connection) -> Result<std::collections::HashMap<OrbId, String>> {
    Ok(all_moves(c)?
        .into_iter()
        .filter(|m| m.phase.holds() && m.phase != Phase::Aborting)
        .map(|m| (m.orb, name(&m.target)))
        .collect())
}

fn insert_move(
    c: &mut Connection,
    id: MoveId,
    orb: OrbId,
    target: &Location,
    now: u64,
) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if store::open_command(&tx, orb)?.is_some() {
        bail!("orb {orb} has an open command");
    }
    // The location as text, for the trigger that compares it.
    let n = tx.execute(
        "INSERT INTO moves(id, orb_id, source_json, target_json, phase, observation_json,
            created_ms)
         SELECT ?1, id, location_json, ?3, 'fencing', observation_json, ?4
         FROM orbs WHERE id = ?2 AND retired_ms IS NULL",
        params![
            id.to_string(),
            orb.to_string(),
            serde_json::to_string(target)?,
            now as i64
        ],
    )?;
    if n != 1 {
        bail!("orb {orb} is gone");
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn advance(c: &Connection, id: MoveId, from: Phase, to: Phase) -> Result<()> {
    let n = c.execute(
        "UPDATE moves SET phase = ?3 WHERE id = ?1 AND phase = ?2",
        params![id.to_string(), from.as_str(), to.as_str()],
    )?;
    if n != 1 {
        bail!("move {id} is no longer {}", from.as_str());
    }
    Ok(())
}

fn delete_move(c: &Connection, id: MoveId) -> Result<()> {
    c.execute(
        "DELETE FROM moves WHERE id = ?1 AND phase IN ('releasing', 'aborting')",
        [id.to_string()],
    )?;
    Ok(())
}

/// Deletes a move whatever its phase: the agents know better (`Core::row_outdated`).
fn forget_move(c: &Connection, id: MoveId) -> Result<()> {
    c.execute("DELETE FROM moves WHERE id = ?1", [id.to_string()])?;
    Ok(())
}

/// A database put back from a backup is behind by less than this many commands for one orb.
const MAX_BEHIND: u64 = 1 << 20;

/// The last command an agent says it took for an orb, unless that is absurd: one near the
/// largest number would leave none for the commands to come.
pub(super) fn sane_generation(issued: u64, said: u64) -> Option<u64> {
    (said <= issued.saturating_add(MAX_BEHIND)).then_some(said)
}

/// Records that `orb` is at `to`, whose last command for it was `generation`, in `state`:
/// this database is older than the agents'. Commands sent from now on are newer than any
/// that agent took. The state is left to an open command's outcome; that nothing of the orb ever
/// ran is not taken over, as the agent may be starting it just now.
pub(super) fn adopt(
    c: &mut Connection,
    orb: OrbId,
    to: &Location,
    generation: u64,
    state: Option<&OrbState>,
    now: u64,
) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(rec) = store::get_orb(&tx, orb)? else {
        bail!("orb {orb} is gone");
    };
    let issued = rec.last_issued_generation;
    let generation = sane_generation(issued, generation).unwrap_or(issued);
    let open = store::open_command(&tx, orb)?.is_some();
    backup::used_elsewhere(&tx, orb, generation, now)?;
    if rec.location != *to {
        if open {
            bail!("orb {orb} has an open command");
        }
        if crate::backend::fleet::is_removed(&tx, to)? {
            bail!("{} was removed meanwhile", name(to));
        }
        // None of them says where it is any more; above all none may have `to` delete it.
        tx.execute("DELETE FROM moves WHERE orb_id = ?1", [orb.to_string()])?;
        let id = MoveId::generate();
        // Only a committed move changes the location (`orbs_location_moves`).
        tx.execute(
            "INSERT INTO moves(id, orb_id, source_json, target_json, phase, observation_json,
                created_ms)
             SELECT ?1, id, location_json, ?3, 'committed', observation_json, ?4
             FROM orbs WHERE id = ?2",
            params![
                id.to_string(),
                orb.to_string(),
                serde_json::to_string(to)?,
                now as i64
            ],
        )?;
        relocate(&tx, id, "target_json", to)?;
        forget_move(&tx, id)?;
        store::forget_operators_delete(&tx, orb)?;
    }
    tx.execute(
        "UPDATE orbs SET last_issued_generation = max(last_issued_generation, ?2) WHERE id = ?1",
        params![orb.to_string(), generation as i64],
    )?;
    if let Some(state) = state.filter(|s| !open && !s.never_ran()) {
        store::observe(
            &tx,
            orb,
            state,
            generation.max(rec.observation.generation),
            now,
        )?;
        if *state == OrbState::known(StableOrbState::Running) {
            let size = rec.spec.template.resources;
            tx.execute(
                "UPDATE reservations SET vcpus = ?2, memory_bytes = ?3, kind = 'running'
                 WHERE orb_id = ?1",
                params![orb.to_string(), size.vcpus, size.memory_bytes as i64],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Makes the target the orb's location: with the move's phase, the state the orb is in
/// there and its reservation's pool, in one transaction. False, changing nothing, if
/// the orb is not as it was when the move began.
fn commit(c: &mut Connection, id: MoveId, generation: u64, memory: bool) -> Result<bool> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(m) = get_move(&tx, id)?.filter(|m| m.phase == Phase::Copying) else {
        bail!("move {id} is no longer copying");
    };
    let Some(orb) = store::get_orb(&tx, m.orb)? else {
        bail!("orb {} is gone", m.orb);
    };
    let stopped = matches!(
        orb.observation.state,
        OrbState::Known {
            state: StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. }
        }
    );
    if orb.location != m.source
        || orb.last_issued_generation != generation
        || !stopped
        || memory && asleep_on(&orb.observation.state).is_none()
        || store::open_command(&tx, m.orb)?.is_some()
        || store::is_tombstoned(&tx, m.orb)?
        || crate::backend::fleet::is_removed(&tx, &m.target)?
    {
        return Ok(false);
    }
    advance(&tx, id, Phase::Copying, Phase::Committed)?;
    tx.execute(
        "UPDATE moves SET generation = ?2 WHERE id = ?1",
        params![id.to_string(), generation as i64],
    )?;
    let mut observation = orb.observation;
    if !memory && asleep_on(&observation.state).is_some() {
        observation.state = OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: "moved to another host without its memory checkpoint; processes lost".into(),
        });
    }
    relocate(&tx, id, "target_json", &m.target)?;
    tx.execute(
        "UPDATE orbs SET observation_json = ?2 WHERE id = ?1",
        params![m.orb.to_string(), serde_json::to_string(&observation)?],
    )?;
    tx.commit()?;
    Ok(true)
}

/// Undoes [`commit`]: the orb is what it was then, at the source. Refused once a command for
/// it was issued, unless an operator gives up what it did since (`used`).
fn revert(c: &mut Connection, id: MoveId, used: bool) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(m) = get_move(&tx, id)? else {
        bail!("move {id} is gone");
    };
    let Some(orb) = store::get_orb(&tx, m.orb)? else {
        bail!("orb {} is gone", m.orb);
    };
    if store::open_command(&tx, m.orb)?.is_some() {
        bail!("orb {} has an open command", m.orb);
    }
    let unused = m.phase == Phase::Committed || m.generation == Some(orb.last_issued_generation);
    if !matches!(m.phase, Phase::Committed | Phase::Releasing) || !(unused || used) {
        bail!("move {id} cannot be undone");
    }
    advance(&tx, id, m.phase, Phase::Aborting)?;
    relocate(&tx, id, "source_json", &m.source)?;
    let before: String = tx.query_row(
        "SELECT observation_json FROM moves WHERE id = ?1",
        [id.to_string()],
        |r| r.get(0),
    )?;
    let before: VersionedObservation = serde_json::from_str(&before)?;
    store::observe(
        &tx,
        m.orb,
        &before.state,
        before.generation,
        before.observed_at_unix_ms,
    )?;
    tx.commit()?;
    Ok(())
}

/// Sets the orb's location to the move's `column` (which is `to`), and moves its
/// reservation there: a stopped orb's, which holds nothing but counts it.
pub(super) fn relocate(c: &Connection, id: MoveId, column: &str, to: &Location) -> Result<()> {
    c.execute(
        &format!(
            "UPDATE orbs SET location_json = (SELECT {column} FROM moves WHERE id = ?1)
             WHERE id = (SELECT orb_id FROM moves WHERE id = ?1)"
        ),
        [id.to_string()],
    )?;
    // An agent's capacity pool is named after it.
    c.execute(
        "UPDATE reservations SET backend_id = ?2, pool = ?3
         WHERE orb_id = (SELECT orb_id FROM moves WHERE id = ?1)",
        params![id.to_string(), to.backend_id().as_str(), name(to)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::db::test_connection;

    fn at(agent: &str) -> Location {
        Location::Fleet {
            backend_id: BackendId::new("fleet"),
            agent_id: AgentId::new(agent),
        }
    }

    /// A stopped orb on `a`, asleep on checkpoint 3, whose last command was the 5th.
    fn orb(c: &Connection) -> OrbId {
        let id = OrbId::generate();
        let spec = OrbSpec {
            template: SpecTemplate {
                target: ExecutionTarget::Fleet {
                    runtime: RuntimeKind::Fake,
                },
                resources: Resources::default(),
                requirements: CapabilityRequirements {
                    release_compute_when_paused: true,
                    nested_kvm: NestedKvmRequirement::NotRequired,
                    project_snapshots: SnapshotRequirement::NotRequired,
                    arch: Arch::Amd64,
                    egress: None,
                },
                pause_policy: PausePolicy::DiskOnly,
            },
            initial_disk: InitialDiskSource::Image {
                image_ref: "i".into(),
            },
        };
        let asleep = VersionedObservation {
            state: OrbState::known(StableOrbState::Sleeping {
                checkpoint: SleepCheckpointRef { generation: 3 },
            }),
            generation: 5,
            observed_at_unix_ms: 77,
        };
        c.execute(
            "INSERT INTO orbs VALUES (?1, 'amp', 'amp-1', 'o', ?2, 'd', ?3, 5, ?4, 5, 1, NULL)",
            params![
                id.to_string(),
                serde_json::to_string(&spec).unwrap(),
                serde_json::to_string(&at("a")).unwrap(),
                serde_json::to_string(&asleep).unwrap()
            ],
        )
        .unwrap();
        c.execute(
            "INSERT INTO reservations VALUES (?1, 'fleet', 'a', 0, 0, 0, 'stopped')",
            [id.to_string()],
        )
        .unwrap();
        id
    }

    fn copying(c: &mut Connection, orb: OrbId) -> MoveId {
        let id = MoveId::generate();
        insert_move(c, id, orb, &at("b"), 1).unwrap();
        advance(c, id, Phase::Fencing, Phase::Copying).unwrap();
        id
    }

    fn pool(c: &Connection) -> String {
        c.query_row("SELECT pool FROM reservations", [], |r| r.get(0))
            .unwrap()
    }

    /// The location changes with the commit and only with it, in any way SQL could ask.
    #[test]
    fn only_a_committed_move_changes_the_location() {
        let mut c = test_connection();
        let o = orb(&c);
        let relocate = |c: &Connection, to: &str| {
            c.execute(
                "UPDATE orbs SET location_json = ?1",
                [serde_json::to_string(&at(to)).unwrap()],
            )
        };
        assert!(relocate(&c, "b").is_err());
        let id = copying(&mut c, o);
        assert!(relocate(&c, "b").is_err(), "not committed yet");
        assert!(commit(&mut c, id, 5, true).unwrap());
        let now = store::get_orb(&c, o).unwrap().unwrap();
        assert_eq!((now.location, pool(&c).as_str()), (at("b"), "b"));
        assert_eq!(asleep_on(&now.observation.state).unwrap().generation, 3);
        assert_eq!(now.observation.observed_at_unix_ms, 77);
        assert!(relocate(&c, "a").is_err(), "no way back but `revert`");
        assert!(relocate(&c, "c").is_err());
        assert!(commit(&mut c, id, 5, true).is_err(), "twice");
        // The target's side is done: the location stays, a further move may start.
        assert!(holding_move(&c, o).unwrap().is_some());
        advance(&c, id, Phase::Committed, Phase::Releasing).unwrap();
        assert!(holding_move(&c, o).unwrap().is_none());
        c.execute("UPDATE orbs SET last_issued_generation = 6", [])
            .unwrap();
        assert!(revert(&mut c, id, false).is_err(), "used since");
        copying(&mut c, o);
        assert!(
            insert_move(&mut c, MoveId::generate(), o, &at("c"), 1).is_err(),
            "one move at a time"
        );
        // Specs stay immutable.
        assert!(c.execute("UPDATE orbs SET spec_digest = 'x'", []).is_err());
    }

    #[test]
    fn a_reverted_move_restores_what_was() {
        let mut c = test_connection();
        let o = orb(&c);
        let before = store::get_orb(&c, o).unwrap().unwrap();
        let id = copying(&mut c, o);
        assert!(commit(&mut c, id, 5, false).unwrap());
        let moved = store::get_orb(&c, o).unwrap().unwrap();
        assert!(matches!(
            moved.observation.state.last_known(),
            StableOrbState::DiskOnlyStopped { .. }
        ));
        revert(&mut c, id, false).unwrap();
        // Until the source has said that it has it, the other copy may be the only one.
        let ties = super::super::removal::ties(&c, &at("b"), &Default::default(), true).unwrap();
        assert!(
            ties.held[0].contains("may be the only one"),
            "{:?}",
            ties.held
        );
        let back = store::get_orb(&c, o).unwrap().unwrap();
        assert_eq!(back.location, before.location);
        assert_eq!(back.observation.state, before.observation.state);
        assert_eq!(pool(&c), "a");
        assert_eq!(get_move(&c, id).unwrap().unwrap().phase, Phase::Aborting);
        delete_move(&c, id).unwrap();
        assert!(holding_move(&c, o).unwrap().is_none());
    }

    /// An orb used since the move began, or being deleted, is not moved.
    #[test]
    fn a_changed_orb_is_not_committed() {
        let mut c = test_connection();
        let o = orb(&c);
        let id = copying(&mut c, o);
        assert!(!commit(&mut c, id, 4, true).unwrap());
        c.execute(
            "INSERT INTO delete_tombstones VALUES ('amp', 'amp-1', ?1, 1)",
            [o.to_string()],
        )
        .unwrap();
        assert!(!commit(&mut c, id, 5, true).unwrap());
        assert_eq!(store::get_orb(&c, o).unwrap().unwrap().location, at("a"));
        // Nor to an agent that was removed meanwhile.
        c.execute_batch(
            "DELETE FROM delete_tombstones;
             INSERT INTO agents VALUES ('b', 'k', 1, 1, 2)",
        )
        .unwrap();
        assert!(!commit(&mut c, id, 5, true).unwrap());
        assert!(adopt(&mut c, o, &at("b"), 5, None, 9).is_err());
        c.execute("UPDATE agents SET removed_ms = NULL", [])
            .unwrap();
        assert!(commit(&mut c, id, 5, true).unwrap());
        assert!(store::idle_orbs(&c, u64::MAX >> 1).unwrap().is_empty());
    }

    /// A delete by an operator that failed where the orb was not, before an operator said
    /// where it is, does not keep it from being used there. One of Amp's is still to be done.
    #[test]
    fn an_operators_failed_delete_ends_where_the_orb_was_not() {
        for (by_amp, left) in [(false, false), (true, true)] {
            let mut c = test_connection();
            let o = orb(&c);
            let by = if by_amp {
                store::BY_AMP.to_owned()
            } else {
                store::by_operator(o)
            };
            store::tests::failed_delete_of(&c, o, 6, &by);
            assert!(store::is_tombstoned(&c, o).unwrap());
            adopt(&mut c, o, &at("a"), 6, None, 100).unwrap();
            assert!(store::is_tombstoned(&c, o).unwrap(), "it is where it was");
            adopt(&mut c, o, &at("b"), 6, None, 100).unwrap();
            assert_eq!(store::is_tombstoned(&c, o).unwrap(), left, "{by}");
        }
    }

    /// A database older than the agents': the orb is where they say, its next command is
    /// newer than their last, and no old row can have that agent delete it.
    #[test]
    fn an_orb_is_adopted_where_its_agent_has_it() {
        let mut c = test_connection();
        let o = orb(&c);
        let id = copying(&mut c, o);
        assert!(commit(&mut c, id, 5, true).unwrap());
        advance(&c, id, Phase::Committed, Phase::Releasing).unwrap();
        let running = OrbState::known(StableOrbState::Running);
        adopt(&mut c, o, &at("a"), 9, Some(&running), 100).unwrap();
        let now = store::get_orb(&c, o).unwrap().unwrap();
        assert_eq!((now.location, pool(&c).as_str()), (at("a"), "a"));
        assert_eq!(now.last_issued_generation, 9);
        assert_eq!(
            (now.observation.state, now.observation.generation),
            (running, 9)
        );
        assert!(
            all_moves(&c).unwrap().is_empty(),
            "nothing has a delete its copy"
        );
        // The same agent, only ahead.
        adopt(&mut c, o, &at("a"), 11, None, 100).unwrap();
        let now = store::get_orb(&c, o).unwrap().unwrap();
        assert_eq!((now.location, now.last_issued_generation), (at("a"), 11));
        adopt(&mut c, o, &at("a"), 3, None, 100).unwrap();
        let now = store::get_orb(&c, o).unwrap().unwrap();
        assert_eq!(now.last_issued_generation, 11, "never back");
    }

    /// One that never ran, by its agent's last record, may be starting there just now.
    #[test]
    fn that_an_orb_never_ran_is_not_adopted() {
        let mut c = test_connection();
        let o = orb(&c);
        let uncreated = OrbState::known(StableOrbState::Uncreated);
        let sql =
            "UPDATE orbs SET observation_json = json_set(observation_json, '$.state', json(?1))";
        c.execute(sql, [serde_json::to_string(&uncreated).unwrap()])
            .unwrap();
        adopt(&mut c, o, &at("a"), 9, Some(&uncreated), 100).unwrap();
        let now = store::get_orb(&c, o).unwrap().unwrap();
        assert_eq!(now.last_issued_generation, 9);
        assert!(!store::never_started(&now));
        let ties = super::super::removal::ties(&c, &at("a"), &Default::default(), true).unwrap();
        let said = ties.held.join("\n");
        assert!(!said.contains("never started"), "{said}");
    }

    /// The old copy is the orb again by itself only if no command went to the target.
    #[test]
    fn a_used_orb_goes_back_only_when_an_operator_says_so() {
        for (used, choice, back) in [
            (false, false, true),
            (true, false, false),
            (true, true, true),
        ] {
            let mut c = test_connection();
            let o = orb(&c);
            let id = copying(&mut c, o);
            assert!(commit(&mut c, id, 5, true).unwrap());
            advance(&c, id, Phase::Committed, Phase::Releasing).unwrap();
            if used {
                c.execute("UPDATE orbs SET last_issued_generation = 6", [])
                    .unwrap();
            }
            assert_eq!(revert(&mut c, id, choice).is_ok(), back, "{used} {choice}");
            let now = store::get_orb(&c, o).unwrap().unwrap();
            assert_eq!(now.location, if back { at("a") } else { at("b") });
        }
    }
}
