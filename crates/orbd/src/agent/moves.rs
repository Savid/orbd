//! This agent's part in moving orbs to and from other agents. The coordinator runs each
//! move (`coordinator::moves` has the whole protocol) and orders its steps; everything
//! that decides who may start an orb is here and there:
//!
//! * As source, the agent *fences* the orb: a row in its database, written on the orb's
//!   actor once the orb is found stopped as expected, a sleep held in RAM written. From
//!   then on every command for the orb is refused, and the sweeps (archive, checkpoint
//!   age, holds) leave it alone, also after a restart. Only the coordinator lifts a
//!   fence ([`MoveStep::Unfence`]), or has the copy deleted ([`MoveStep::Release`]).
//! * As target, the agent collects the orb in `<state>/moves/<move>/`, where nothing takes
//!   it for an orb, and says so once it is checked and durable. It becomes an orb here,
//!   by a rename and one transaction, only when the coordinator has recorded this agent
//!   as its location and orders [`MoveStep::Activate`]; else it is thrown away
//!   ([`MoveStep::Discard`]).
//!
//! Every step can be ordered again and answers the same. What a crash leaves is
//! consistent: a fence stays, a finished import stays, an unfinished one is removed at the
//! next start. When a session starts the agent tells the coordinator what it holds of
//! every orb it had a part in moving ([`reports`]), which then orders what is left to do.
//! The rows of finished moves stay for good: they are what a coordinator restored from an
//! old backup finds a moved orb by.
//!
//! The contents ([`crate::bundle`], from [`crate::runtime::Runtime::export`]) go over a
//! connection of their own, so that they never hold up the session's heartbeats and
//! commands. Any other way of carrying the same bytes could take the place of [`send`]
//! and [`fetch`].
//!
//! Crash points: `agent::move::fenced`, `::part_sent`, `::part_received`, `::received`,
//! `::staged`, `::published`, `::activated`, `::deleted`, `::released`, `::unfenced`,
//! `::discarded`. `agent::move::part_ms=return(<ms>)` slows an export down;
//! `agent::move::damage=return(cut|flip)` damages one of its data records.

use super::db::{self, MovePart, MoveRow, MoveState};
use super::{Shared, executor, maintenance};
use crate::bundle;
use crate::config::agent::MoveMemory;
use crate::model::{
    CommandFailure, FailureCode, Fenced, Held, Holding, Import, InitialDiskSource, MoveId,
    MoveOrder, MoveReport, MoveStep, MoveStepKind, OrbDefinition, OrbId, StableOrbState,
    unix_ms_now,
};
use crate::runtime::{FlushOutcome, Runtime, RuntimeError, RuntimeObservation};
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::agent_control_client::AgentControlClient;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

/// How long writing a held sleep or deleting the source's copy may take.
const STEP_BUDGET: Duration = Duration::from_secs(900);
/// Parts of about 1 MiB on their way between the disk and the connection.
const PARTS: usize = 4;

type Answer = Result<Fenced, CommandFailure>;

/// Why this agent takes no memory from other agents, if it does not.
fn memory_refused(sh: &Shared) -> Option<&'static str> {
    (sh.config.agent.move_memory == MoveMemory::Refuse).then_some(
        "this agent restores no memory from other agents (ORBD_MOVE_MEMORY); \
         --lose-processes moves the orb without it",
    )
}

/// Exports and imports running here, by move.
#[derive(Default)]
pub(crate) struct Transfers {
    running: Mutex<HashMap<MoveId, Transfer>>,
    /// Fences being set, which an unfence arriving meanwhile cuts short.
    fencing: Mutex<HashMap<MoveId, CancellationToken>>,
    pace: Pace,
}

struct Transfer {
    cancel: CancellationToken,
    /// Turns true when nothing of it runs any more.
    done: watch::Receiver<bool>,
    /// An import's bytes: at most, and written so far.
    bytes: u64,
    written: Arc<AtomicU64>,
}

impl Transfers {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<MoveId, Transfer>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fencing(&self) -> std::sync::MutexGuard<'_, HashMap<MoveId, CancellationToken>> {
        self.fencing.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the imports running may still write.
    pub(super) fn disk_in_flight(&self) -> u64 {
        self.lock()
            .values()
            .map(|t| t.bytes.saturating_sub(t.written.load(Ordering::Relaxed)))
            .sum()
    }

    /// Stops the move's transfer, if any, and waits until it is gone.
    async fn stop(&self, id: MoveId) {
        let done = self.lock().get(&id).map(|t| {
            t.cancel.cancel();
            t.done.clone()
        });
        if let Some(mut done) = done {
            let _ = done.wait_for(|d| *d).await;
        }
    }
}

/// Spreads the bytes of every copy running here over time, sent and received ones
/// together, to at most `rate` a second (0: no limit).
#[derive(Default)]
pub(crate) struct Pace(Mutex<Option<Instant>>);

impl Pace {
    /// How long to wait after `bytes` more. Up to half a second's worth goes at once.
    fn wait(&self, bytes: usize, rate: u64) -> Duration {
        if rate == 0 {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let mut next = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let due =
            next.unwrap_or(now).max(now) + Duration::from_secs_f64(bytes as f64 / rate as f64);
        *next = Some(due);
        (due - now).saturating_sub(Duration::from_millis(500))
    }
}

/// Runs `f`, which reads, hashes or writes an orb, on a thread of its own at the lowest CPU
/// and I/O priority: a copy takes only what the orbs running here leave.
async fn in_background<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, CommandFailure> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("orbd-move".into())
        .spawn(move || {
            crate::runtime::vm::idle_thread();
            let _ = tx.send(f());
        })
        .map_err(failed)?;
    rx.await.map_err(|_| failed("the copying thread failed"))
}

/// Runs `work` as the transfer of the move `id`, unless one runs already. It ends early
/// when cancelled (the token) and when the agent stops.
fn start<F>(
    sh: &Arc<Shared>,
    id: MoveId,
    bytes: u64,
    work: impl FnOnce(CancellationToken, Arc<AtomicU64>) -> F,
) where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let mut running = sh.transfers.lock();
    if running.contains_key(&id) {
        return;
    }
    let (tx, done) = watch::channel(false);
    let cancel = sh.draining.child_token();
    let written = Arc::new(AtomicU64::new(0));
    running.insert(
        id,
        Transfer {
            cancel: cancel.clone(),
            done,
            bytes,
            written: written.clone(),
        },
    );
    drop(running);
    // Dropped however the work ends, a panic included.
    struct End(Arc<Shared>, MoveId, watch::Sender<bool>);
    impl Drop for End {
        fn drop(&mut self) {
            self.0.transfers.lock().remove(&self.1);
            let _ = self.2.send(true);
        }
    }
    let end = End(sh.clone(), id, tx);
    let work = work(cancel, written);
    sh.tasks.spawn(async move {
        let _end = end;
        work.await;
    });
}

fn refuse<T>(code: FailureCode, message: impl Into<String>) -> Result<T, CommandFailure> {
    Err(CommandFailure {
        code,
        message: message.into(),
    })
}

fn failed(e: impl std::fmt::Display) -> CommandFailure {
    CommandFailure {
        code: FailureCode::BackendFailure,
        message: e.to_string(),
    }
}

fn runtime_failure(e: RuntimeError) -> CommandFailure {
    CommandFailure {
        code: match &e {
            RuntimeError::InsufficientDisk(_) => FailureCode::InsufficientDisk,
            RuntimeError::CheckpointIncompatible(_) => FailureCode::CheckpointIncompatible,
            RuntimeError::Unsupported(_) => FailureCode::UnsupportedCapability,
            _ => FailureCode::BackendFailure,
        },
        message: e.to_string(),
    }
}

/// Answers a step. A refusal, and an activation, also says what the agent holds of the orb,
/// from which the coordinator may learn that it knows less than this agent.
async fn report(sh: &Shared, id: MoveId, orb: OrbId, step: MoveStepKind, result: Answer) {
    let mut about = None;
    if let Err(f) = &result {
        tracing::warn!(move_id = %id, %orb, ?step, error = %f.message, "move step failed");
    }
    // An activated orb may have run since, if it was activated before.
    if result.is_err() || step == MoveStepKind::Activate {
        about = sh.db.call(move |c| db::held(c, orb, Some(id))).await.ok();
    }
    send_report(sh, id, orb, step, result, about);
}

fn send_report(
    sh: &Shared,
    id: MoveId,
    orb: OrbId,
    step: MoveStepKind,
    result: Answer,
    held: Option<Held>,
) {
    let r = MoveReport {
        id,
        orb,
        step,
        result,
        held,
    };
    sh.send_control(move_event(&r));
}

/// What this agent holds of unfinished moves, or, of the orb `only`, whatever it has, as
/// answers to queries.
pub(super) async fn reports(sh: &Shared, only: Option<OrbId>) -> anyhow::Result<()> {
    let all = sh
        .db
        .call(move |c| {
            let orbs: Vec<OrbId> = match only {
                Some(orb) => vec![orb],
                None => db::open_moves(c)?.into_iter().map(|m| m.orb_id).collect(),
            };
            orbs.into_iter()
                .map(|o| Ok((o, db::held(c, o, None)?)))
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    for (orb, held) in all {
        let r = MoveReport {
            id: held.move_id.unwrap_or_else(MoveId::generate),
            orb,
            step: MoveStepKind::Query,
            result: Ok(Fenced::default()),
            held: Some(held),
        };
        sh.send_control_wait(move_event(&r)).await;
    }
    Ok(())
}

fn move_event(r: &MoveReport) -> pb::AgentEvent {
    pb::AgentEvent {
        event: Some(pb::agent_event::Event::Move(r.into())),
    }
}

/// Answers a query: the records, checked against what the runtime finds.
async fn query(sh: &Shared, id: MoveId, orb: OrbId) -> Result<Held, CommandFailure> {
    let (mut held, definition) = sh
        .db
        .call(move |c| Ok((db::held(c, orb, Some(id))?, db::get_orb_definition(c, orb)?)))
        .await
        .map_err(failed)?;
    if !matches!(
        held.holding,
        Holding::Orb | Holding::Nothing | Holding::Deleted | Holding::Released | Holding::Fenced
    ) {
        held.checked = true;
        return Ok(held);
    }
    let found = files_of(sh, orb, definition.as_ref()).await?;
    held.holding = match held.holding {
        Holding::Orb | Holding::Fenced if found != Found::Disk => Holding::NoDisk,
        Holding::Orb | Holding::Fenced => held.holding,
        _ if found != Found::Nothing => Holding::Unclear,
        _ => held.holding,
    };
    held.checked = true;
    Ok(held)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    /// Files, but not the disk.
    Remains,
    Disk,
}

/// What a runtime here has of the orb; any may, without a definition.
async fn files_of(
    sh: &Shared,
    orb: OrbId,
    definition: Option<&OrbDefinition>,
) -> Result<Found, CommandFailure> {
    let runtimes: Vec<Arc<dyn Runtime>> = match definition {
        Some(d) => executor::runtime_for(sh, d).into_iter().collect(),
        None => sh.runtimes.values().cloned().collect(),
    };
    for rt in runtimes.iter().filter(|r| r.moves().is_some()) {
        if rt.inspect(orb).await.map_err(runtime_failure)? != RuntimeObservation::Absent {
            return Ok(match rt.has_disk(orb) {
                true => Found::Disk,
                false => Found::Remains,
            });
        }
    }
    Ok(Found::Nothing)
}

/// Before this agent says that it has nothing of an orb that is not in its records: they may
/// be older than its files.
async fn nothing_here(sh: &Shared, orb: OrbId) -> Result<(), CommandFailure> {
    let known = sh
        .db
        .call(move |c| Ok(db::get_orb(c, orb)?.is_some_and(|r| r.created)))
        .await
        .map_err(failed)?;
    match !known && files_of(sh, orb, None).await? != Found::Nothing {
        true => refuse(
            FailureCode::OperationConflict,
            "there are files of the orb here that no record explains: kept",
        ),
        false => Ok(()),
    }
}

/// There from just before an import is put in place, until the move is over: what is in the
/// orb's place then came with it. Without it, whatever is there is not this move's.
fn placing(sh: &Shared, id: MoveId) -> PathBuf {
    dir(sh, id).join("placing")
}

fn dir(sh: &Shared, id: MoveId) -> PathBuf {
    sh.config.agent.state_dir.join("moves").join(id.to_string())
}

async fn remove_dir(path: PathBuf) -> std::io::Result<()> {
    tokio::task::spawn_blocking(move || orbd_vm::fsutil::remove(&path))
        .await
        .map_err(std::io::Error::other)?
}

/// At startup, before any order: what an interrupted import left goes; so does what
/// belongs to no open move.
pub(super) async fn recover(sh: &Arc<Shared>) -> anyhow::Result<()> {
    sh.db.call(|c| db::prune_moves(c)).await?;
    let open = sh.db.call(|c| db::open_moves(c)).await?;
    for m in &open {
        if m.state == MoveState::Receiving
            && let Err(e) = abandon(sh, m).await
        {
            tracing::warn!(move_id = %m.id, orb = %m.orb_id, error = %e.message, "removing an interrupted import");
        }
    }
    let keep: Vec<String> = open.iter().map(|m| m.id.to_string()).collect();
    for e in std::fs::read_dir(sh.config.agent.state_dir.join("moves"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if !keep.contains(&e.file_name().to_string_lossy().into_owned()) {
            let _ = remove_dir(e.path()).await;
        }
    }
    if !open.is_empty() {
        tracing::info!(moves = open.len(), "moves of orbs are not finished");
    }
    Ok(())
}

/// An import that did not work out: nothing of it stays but its row, until the coordinator
/// gives the move up too. Err if some of it could not be removed: worth another try.
async fn abandon(sh: &Shared, m: &MoveRow) -> Result<(), CommandFailure> {
    let (id, orb) = (m.id, m.orb_id);
    let (other, row) = sh
        .db
        .call(move |c| Ok((db::open_move_of(c, orb)?, db::get_orb(c, orb)?)))
        .await
        .map_err(failed)?;
    // Nor is it this import's if the orb is here, or on its way, by another move.
    let ours = other.is_none_or(|o| o == id) && !row.is_some_and(|r| r.created && !r.is_deleted());
    let mut left = Ok(());
    if ours
        && let Some(orb) = &m.orb
        && let Some(rt) = executor::runtime_for(sh, orb)
        && let Err(e) = rt.discard_import(orb.id, placing(sh, id).exists()).await
    {
        left = Err(runtime_failure(e));
    }
    // Last, and not if that failed: it says what is to be removed.
    if left.is_ok() {
        match remove_dir(dir(sh, id)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => left = Err(failed(e)),
            _ => {}
        }
    }
    sh.db
        .call(move |c| db::advance_move(c, id, MoveState::Receiving, MoveState::Failed))
        .await
        .map_err(failed)?;
    left
}

/// Handles an order from the session. Steps that change who may use the orb run on its
/// actor, one after the other and never beside its commands; the transfers run on their
/// own.
pub(super) async fn handle(sh: &Arc<Shared>, m: pb::MoveOrder) -> anyhow::Result<()> {
    let highest = sh.db.call(|c| db::highest_epoch(c)).await?;
    if m.controller_epoch < highest {
        tracing::warn!("ignoring a move ordered by an earlier coordinator");
        return Ok(());
    }
    let o = match MoveOrder::try_from(&m) {
        Ok(o)
            if o.definition
                .as_ref()
                .is_none_or(|d| d.spec.digest() == d.spec_digest) =>
        {
            o
        }
        Ok(_) => {
            tracing::warn!(move_id = %m.move_id, "ignoring a move order: bad spec digest");
            return Ok(());
        }
        Err(e) => {
            tracing::warn!(move_id = %m.move_id, error = %e, "ignoring a malformed move order");
            return Ok(());
        }
    };
    match &o.step {
        MoveStep::Check {
            bytes,
            spare,
            memory,
        } => {
            let (sh, bytes, spare, memory) = (sh.clone(), *bytes, *spare, *memory);
            tokio::spawn(async move {
                let refused = memory_refused(&sh).filter(|_| memory);
                let r = match (&o.definition, refused) {
                    (_, Some(why)) => refuse(FailureCode::UnsupportedCapability, why),
                    (Some(d), None) => would_take(&sh, d, bytes, spare).await,
                    (None, None) => refuse(FailureCode::InvalidRequest, "no definition"),
                };
                let r = r.map(|_| Fenced::default());
                report(&sh, o.id, o.orb, MoveStepKind::Check, r).await;
            });
        }
        // Not on the actor, where it would wait for whatever the orb is doing. But that this
        // agent has a copy set aside is said behind any order to delete it.
        MoveStep::Query => {
            let sh = sh.clone();
            tokio::spawn(async move {
                let orb = o.orb;
                let held = sh.db.call(move |c| db::held(c, orb, None)).await;
                match held.is_ok_and(|h| h.holding == Holding::Fenced) {
                    true => executor::enqueue_work(&sh, orb, executor::Work::Move(Box::new(o))),
                    false => answer_query(&sh, &o).await,
                }
            });
        }
        MoveStep::Export => start_export(sh, &o).await?,
        MoveStep::Import(i) => start_import(sh, &o, i.clone()).await?,
        MoveStep::Fence { .. }
        | MoveStep::Activate
        | MoveStep::Release { .. }
        | MoveStep::Discard
        | MoveStep::Unfence => {
            // Behind a fence that is still writing a sleep held in RAM: that stops, unless
            // Firecracker has begun, which ends its write first.
            if o.step == MoveStep::Unfence
                && let Some(t) = sh.transfers.fencing().get(&o.id)
            {
                t.cancel();
            }
            executor::enqueue_work(sh, o.orb, executor::Work::Move(Box::new(o)));
        }
    }
    Ok(())
}

/// Runs a step on the orb's actor and answers it.
pub(super) async fn run(sh: &Arc<Shared>, o: &MoveOrder) {
    let r = match &o.step {
        MoveStep::Fence { .. } => {
            let cancel = sh.draining.child_token();
            sh.transfers.fencing().insert(o.id, cancel.clone());
            let r = fence(sh, o, cancel).await;
            sh.transfers.fencing().remove(&o.id);
            r
        }
        MoveStep::Unfence => unfence(sh, o).await,
        MoveStep::Release { leftover } => release(sh, o, leftover.as_deref()).await,
        MoveStep::Activate => activate(sh, o).await,
        MoveStep::Discard => discard(sh, o).await,
        MoveStep::Query => return answer_query(sh, o).await,
        MoveStep::Check { .. } | MoveStep::Export | MoveStep::Import(_) => return,
    };
    report(sh, o.id, o.orb, o.step.kind(), r).await;
}

async fn answer_query(sh: &Shared, o: &MoveOrder) {
    let (held, r) = match query(sh, o.id, o.orb).await {
        Ok(h) => (Some(h), Ok(Fenced::default())),
        Err(e) => (None, Err(e)),
    };
    send_report(sh, o.id, o.orb, MoveStepKind::Query, r, held);
}

async fn row(sh: &Shared, id: MoveId) -> Result<Option<MoveRow>, CommandFailure> {
    sh.db
        .call(move |c| db::get_move(c, id))
        .await
        .map_err(failed)
}

fn over<T>(state: MoveState) -> Result<T, CommandFailure> {
    refuse(
        FailureCode::OperationConflict,
        format!("the move is at {state:?} here"),
    )
}

// --- source -------------------------------------------------------------------

async fn fence(sh: &Arc<Shared>, o: &MoveOrder, cancel: CancellationToken) -> Answer {
    let (
        MoveStep::Fence {
            generation,
            checkpoint,
            memory,
            to,
        },
        Some(orb),
    ) = (&o.step, &o.definition)
    else {
        return refuse(FailureCode::InvalidRequest, "not a fence");
    };
    if let Some(m) = row(sh, o.id).await? {
        return match (m.state, m.part) {
            (MoveState::Fenced, MovePart::Source { fenced, .. }) => Ok(fenced),
            (s, _) => over(s),
        };
    }
    if sh.draining.is_cancelled() {
        return refuse(FailureCode::BackendUnavailable, "the agent is stopping");
    }
    let id = orb.id;
    let rt = mover(sh, orb)?;
    let until = Instant::now() + STEP_BUDGET;
    let ctx = crate::runtime::OpContext {
        cancel,
        ..maintenance::context(id, *generation, until, until)
    };
    // Written even if it is not to be sent: the orb must be able to go back to it. A
    // write that fails leaves the sleep held and the orb here.
    if super::hold::is_held(&*rt, id) {
        match rt.flush_held(orb, &ctx).await {
            Ok(FlushOutcome::Written | FlushOutcome::NotHeld) => {}
            Ok(FlushOutcome::Lost) => {
                let observed = rt.inspect(id).await;
                let _ = executor::record_lost_sleep(sh, id, &observed).await;
                return refuse(
                    FailureCode::CheckpointFailed,
                    "the orb's VM, asleep in RAM, is gone",
                );
            }
            Err(e) => {
                return refuse(
                    runtime_failure(e).code,
                    "the orb sleeps in RAM and its memory could not be written to disk",
                );
            }
        }
    }
    match rt.inspect(id).await {
        Ok(RuntimeObservation::Stopped { checkpoint: found }) if found == *checkpoint => {}
        Ok(o @ RuntimeObservation::Stopped { .. }) => {
            let _ = executor::record_lost_sleep(sh, id, &Ok(o)).await;
            return refuse(
                FailureCode::CheckpointIncompatible,
                "the orb's memory checkpoint is not the one it went to sleep on",
            );
        }
        Ok(o) => {
            return refuse(
                FailureCode::OperationConflict,
                format!("the orb is not stopped ({o:?})"),
            );
        }
        Err(e) => return Err(runtime_failure(e)),
    }
    if let (Some(cp), false) = (checkpoint, memory) {
        // As `checkpoint_age` keeps such a checkpoint: what the guest had not written out
        // is nowhere else.
        let info = rt.checkpoint_info(id, cp).await.map_err(runtime_failure)?;
        if info.is_some_and(|i| !i.synced) {
            return refuse(
                FailureCode::CheckpointFailed,
                "the guest did not write its files out before it went to sleep: some may \
                 exist only in its memory, which this move would leave behind. Wake the \
                 orb and pause it again, then move it",
            );
        }
    }
    let send = checkpoint.clone().filter(|_| *memory);
    let export = rt
        .export(orb, send.as_ref(), &ctx)
        .await
        .map_err(runtime_failure)?;
    let unpacked = rt.archived(id).map_or(0, |a| a.disk_bytes);
    let bytes = tokio::task::spawn_blocking(move || bundle::data_bytes(&export.files))
        .await
        .map_err(failed)?
        .map_err(failed)?;
    let (mid, orb, generation, asleep_on) = (o.id, orb.clone(), *generation, checkpoint.clone());
    let to = to.clone();
    let fenced = sh
        .db
        .call(move |c| {
            let fenced = Fenced {
                next_checkpoint: match db::get_orb(c, orb.id)? {
                    Some(_) => db::next_checkpoint(c, orb.id)?,
                    None => 0,
                },
                bytes,
                unpacked,
            };
            let part = MovePart::Source {
                to,
                checkpoint: send,
                fenced,
            };
            let r = db::fence_orb(
                c,
                mid,
                &orb,
                generation,
                asleep_on.as_ref(),
                &part,
                unix_ms_now(),
            )?;
            Ok(r.map(|()| fenced))
        })
        .await
        .map_err(failed)?;
    crate::crash_point!("agent::move::fenced");
    match fenced {
        Ok(f) => {
            tracing::info!(move_id = %o.id, orb = %id, bytes, "orb fenced to be moved to another agent");
            Ok(f)
        }
        Err(why) => refuse(FailureCode::OperationConflict, why),
    }
}

async fn unfence(sh: &Arc<Shared>, o: &MoveOrder) -> Answer {
    sh.transfers.stop(o.id).await;
    let (id, orb) = (o.id, o.orb);
    match row(sh, id).await?.map(|m| m.state) {
        Some(MoveState::Fenced) => {
            sh.db
                .call(move |c| db::advance_move(c, id, MoveState::Fenced, MoveState::Unfenced))
                .await
                .map_err(failed)?;
            tracing::info!(move_id = %id, orb = %o.orb, "move given up: the orb stays on this agent");
        }
        Some(MoveState::Unfenced) => {}
        Some(s) => return over(s),
        None => sh
            .db
            .call(move |c| db::close_unknown_move(c, id, orb, MoveState::Unfenced, unix_ms_now()))
            .await
            .map_err(failed)?,
    }
    crate::crash_point!("agent::move::unfenced");
    // The coordinator takes this for the orb being here.
    let definition = sh
        .db
        .call(move |c| db::get_orb_definition(c, orb))
        .await
        .map_err(failed)?;
    match files_of(sh, orb, definition.as_ref()).await? {
        Found::Disk => Ok(Fenced::default()),
        _ => refuse(FailureCode::OrbDeleted, "the orb's disk is not here"),
    }
}

async fn release(sh: &Arc<Shared>, o: &MoveOrder, leftover: Option<&str>) -> Answer {
    sh.transfers.stop(o.id).await;
    let (id, orb) = (o.id, o.orb);
    match row(sh, id).await?.map(|m| m.state) {
        Some(MoveState::Fenced) => {}
        Some(MoveState::Released) => return Ok(Fenced::default()),
        Some(s) => return over(s),
        None => {
            let (here, open) = sh
                .db
                .call(move |c| Ok((db::get_orb(c, orb)?, db::open_move_of(c, orb)?)))
                .await
                .map_err(failed)?;
            let Some(r) = here.filter(|r| r.created && !r.is_deleted()) else {
                // An operator hears of files that stay.
                if leftover.is_some() {
                    nothing_here(sh, orb).await?;
                }
                return Ok(Fenced::default());
            };
            let last = r.last_state.as_ref().map(|s| s.last_known());
            if matches!(last, Some(StableOrbState::Running)) {
                return refuse(
                    FailureCode::OperationConflict,
                    "the copy is running here: stop this agent's orbs first",
                );
            }
            // Whoever has the orb never deletes it as what is left of it.
            let to = leftover.filter(|to| *to != sh.identity.agent_id.as_str());
            let Some(to) = to.filter(|_| open.is_none()) else {
                return refuse(
                    FailureCode::OperationConflict,
                    "the orb is here and was never fenced: not deleting it",
                );
            };
            let to = to.to_owned();
            sh.db
                .call(move |c| db::fence_leftover(c, id, orb, &to, unix_ms_now()))
                .await
                .map_err(failed)?;
            tracing::warn!(move_id = %id, %orb, "deleting a copy of an orb that is on another agent, as an operator asked");
        }
    }
    let definition = sh
        .db
        .call(move |c| match db::get_move(c, id)?.and_then(|m| m.orb) {
            Some(d) => Ok(Some(d)),
            None => db::get_orb_definition(c, orb),
        })
        .await
        .map_err(failed)?;
    let Some(definition) = definition else {
        return refuse(FailureCode::BackendFailure, "no record of what the orb is");
    };
    let rt = mover(sh, &definition)?;
    let until = Instant::now() + STEP_BUDGET;
    let ctx = maintenance::context(orb, 0, until, until);
    crate::crash_point!("agent::move::releasing");
    rt.delete(orb, &ctx).await.map_err(runtime_failure)?;
    crate::crash_point!("agent::move::deleted");
    sh.db
        .call(move |c| db::release_orb(c, id, orb))
        .await
        .map_err(failed)?;
    crate::crash_point!("agent::move::released");
    tracing::info!(move_id = %id, %orb, "orb moved to another agent; its copy here is deleted");
    sh.orb_deleted.notify_one();
    remeasure(sh);
    Ok(Fenced::default())
}

async fn start_export(sh: &Arc<Shared>, o: &MoveOrder) -> anyhow::Result<()> {
    let id = o.id;
    let m = sh.db.call(move |c| db::get_move(c, id)).await?;
    let Some(MoveRow {
        state: MoveState::Fenced,
        orb: Some(orb),
        part: MovePart::Source { checkpoint, .. },
        ..
    }) = m
    else {
        let r = refuse(FailureCode::OperationConflict, "the orb is not fenced");
        report(sh, id, o.orb, MoveStepKind::Export, r).await;
        return Ok(());
    };
    let sh2 = sh.clone();
    start(sh, id, 0, |cancel, _| async move {
        let sh = sh2;
        let export = async {
            let rt = mover(&sh, &orb)?;
            let until = Instant::now() + STEP_BUDGET;
            let ctx = maintenance::context(orb.id, 0, until, until);
            let export = rt
                .export(&orb, checkpoint.as_ref(), &ctx)
                .await
                .map_err(runtime_failure)?;
            send(&sh, id, &orb, rt.capabilities().kind, export, &cancel).await
        };
        let r = tokio::select! {
            r = export => r,
            _ = cancel.cancelled() => return,
        };
        match r {
            Ok(()) => tracing::info!(move_id = %id, orb = %orb.id, "orb sent"),
            Err(f) => report(&sh, id, orb.id, MoveStepKind::Export, Err(f)).await,
        }
    });
    Ok(())
}

/// Sends an export to the coordinator, as fast as it takes it.
async fn send(
    sh: &Arc<Shared>,
    id: MoveId,
    orb: &OrbDefinition,
    kind: crate::model::RuntimeKind,
    export: crate::runtime::Export,
    cancel: &CancellationToken,
) -> Result<(), CommandFailure> {
    let channel = sh.identity.mtls_channel().await.map_err(failed)?;
    let (tx, rx) = mpsc::channel::<pb::OrbPart>(PARTS);
    let (orb, cancel, sh2) = (orb.id, cancel.clone(), sh.clone());
    let writer = tokio::spawn(in_background(move || {
        let mut move_id = id.to_string();
        bundle::write(orb, kind, export.meta, &export.files, |data| {
            let part = pb::OrbPart {
                move_id: std::mem::take(&mut move_id),
                data: damaged(data)?,
            };
            let len = part.data.len();
            if cancel.is_cancelled() || tx.blocking_send(part).is_err() {
                return Err(std::io::Error::other("the transfer was cut off"));
            }
            crate::crash_point!("agent::move::part_sent");
            std::thread::sleep(sh2.transfers.pace.wait(len, sh2.config.agent.move_rate));
            Ok(())
        })
    }));
    let sent = AgentControlClient::new(channel)
        .send_orb(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await;
    // Its own error says more than the broken stream it causes.
    match writer.await.map_err(failed)?? {
        Err(e) if sent.is_ok() => {
            refuse(FailureCode::BackendFailure, format!("reading the orb: {e}"))
        }
        _ => sent.map(|_| ()).map_err(|s| failed(s.message())),
    }
}

/// Test hooks on an export's parts (see the module docs).
#[cfg(feature = "failpoints")]
fn damaged(mut data: Vec<u8>) -> std::io::Result<Vec<u8>> {
    if let Some(ms) = fail::eval("agent::move::part_ms", |a| {
        a.and_then(|a| a.parse::<u64>().ok())
    })
    .flatten()
    {
        std::thread::sleep(Duration::from_millis(ms));
    }
    if !bundle::is_data(&data) {
        return Ok(data);
    }
    let damage = fail::eval("agent::move::damage", |a| a).flatten();
    match damage.as_deref() {
        Some("cut") => Err(std::io::Error::other("cut")),
        Some("flip") => {
            let last = data.len() - 1;
            data[last] ^= 1;
            Ok(data)
        }
        _ => Ok(data),
    }
}

#[cfg(not(feature = "failpoints"))]
fn damaged(data: Vec<u8>) -> std::io::Result<Vec<u8>> {
    Ok(data)
}

// --- target -------------------------------------------------------------------

/// The orb's runtime, if it takes part in moves.
fn mover(sh: &Shared, orb: &OrbDefinition) -> Result<Arc<dyn Runtime>, CommandFailure> {
    match executor::runtime_for(sh, orb).filter(|r| r.moves().is_some()) {
        Some(rt) => Ok(rt),
        None => refuse(
            FailureCode::UnsupportedCapability,
            "this agent does not run the orb's runtime, or cannot move its orbs",
        ),
    }
}

/// Whether this agent would take `orb`, writing `bytes` and with `spare` bytes of room left
/// to unpack and wake it: everything the coordinator cannot see. Its runtime, if so.
async fn would_take(
    sh: &Shared,
    orb: &OrbDefinition,
    bytes: u64,
    spare: u64,
) -> Result<Arc<dyn Runtime>, CommandFailure> {
    if sh.draining.is_cancelled() {
        return refuse(FailureCode::BackendUnavailable, "the agent is stopping");
    }
    let rt = mover(sh, orb)?;
    if let Some(why) = super::session::refused_by_policy(
        &sh.config.agent,
        &rt.capabilities(),
        &crate::model::Action::Spawn,
        orb,
    ) {
        return refuse(FailureCode::UnsupportedCapability, why);
    }
    let (InitialDiskSource::Image { image_ref }
    | InitialDiskSource::ProjectSnapshot { image_ref, .. }) = &orb.spec.initial_disk;
    if let Err(e) = sh.config.agent.image_allow.check(image_ref) {
        return refuse(FailureCode::UnsupportedCapability, e);
    }
    let need = orb.spec.template.resources;
    if need.vcpus > sh.capacity.vcpus || need.memory_bytes > sh.capacity.memory_bytes {
        return refuse(
            FailureCode::InsufficientMemory,
            "the orb is bigger than this agent's capacity",
        );
    }
    // The source says how much it sends: never more than an orb of this size can be.
    if bytes > crate::model::max_export(need) {
        return refuse(
            FailureCode::InvalidRequest,
            format!(
                "{} MiB are announced, more than an orb of its type can hold",
                bytes >> 20
            ),
        );
    }
    let room = sh.disk_room().saturating_sub(sh.disk_reserve);
    if room < bytes.saturating_add(spare) {
        return refuse(
            FailureCode::InsufficientDisk,
            format!(
                "the orb takes {} MiB and {} MiB more to wake, {} MiB are free above the \
                 agent's reserve",
                bytes >> 20,
                spare >> 20,
                room >> 20
            ),
        );
    }
    match rt.inspect(orb.id).await {
        Ok(RuntimeObservation::Absent) => {}
        Ok(_) => {
            return refuse(
                FailureCode::OperationConflict,
                "the agent still has a copy of the orb",
            );
        }
        Err(e) => return Err(runtime_failure(e)),
    }
    // What arrives becomes an orb by a rename.
    let state = &sh.config.agent.state_dir;
    let (moves, orbs) = (state.join("moves"), state.join("orbs"));
    orbd_vm::fsutil::create_private_dir(&moves).map_err(failed)?;
    if orbs.is_dir()
        && let Err(e) = renames(&moves, &orbs)
    {
        return refuse(
            FailureCode::UnsupportedCapability,
            format!(
                "nothing can be renamed from moves/ to orbs/ in its state directory (they \
                 must be on one mount): {e}"
            ),
        );
    }
    Ok(rt)
}

/// Whether a directory can be renamed from `from` to `to`, by doing it: two bind mounts of
/// one filesystem have the same device number and still cannot.
fn renames(from: &Path, to: &Path) -> std::io::Result<()> {
    let name = format!(".check-{}", uuid::Uuid::new_v4().simple());
    let (a, b) = (from.join(&name), to.join(&name));
    std::fs::create_dir(&a)?;
    let r = std::fs::rename(&a, &b);
    let _ = std::fs::remove_dir(if r.is_ok() { b } else { a });
    r
}

async fn start_import(sh: &Arc<Shared>, o: &MoveOrder, import: Import) -> anyhow::Result<()> {
    let id = o.id;
    let Some(orb) = o.definition.clone() else {
        return Ok(()); // never: the wire refuses it
    };
    if let Some(m) = sh.db.call(move |c| db::get_move(c, id)).await? {
        let r = match m.state {
            MoveState::Receiving => return Ok(()),
            MoveState::Staged => Ok(Fenced::default()),
            s => over(s),
        };
        report(sh, id, orb.id, MoveStepKind::Import, r).await;
        return Ok(());
    }
    let taken = match import.checkpoint.as_ref().and_then(|_| memory_refused(sh)) {
        Some(why) => refuse(FailureCode::UnsupportedCapability, why),
        None => would_take(sh, &orb, import.bytes, import.spare).await,
    };
    let rt = match taken {
        Ok(rt) => rt,
        Err(f) => {
            report(sh, id, orb.id, MoveStepKind::Import, Err(f)).await;
            return Ok(());
        }
    };
    let (d, i) = (orb.clone(), import.clone());
    if let Err(why) = sh
        .db
        .call(move |c| db::begin_import(c, id, &d, &i, unix_ms_now()))
        .await?
    {
        let r = refuse(FailureCode::OperationConflict, why);
        report(sh, id, orb.id, MoveStepKind::Import, r).await;
        return Ok(());
    }
    // The room to unpack and wake it is held with the rest while it arrives.
    let (sh2, bytes) = (sh.clone(), import.bytes.saturating_add(import.spare));
    start(sh, id, bytes, |cancel, written| async move {
        let sh = sh2;
        // Never dropped halfway: nothing of it may write to the directory afterwards.
        let r = receive(&sh, &rt, id, &orb, &import, &written, &cancel).await;
        if r.is_err() {
            let m = MoveRow {
                id,
                orb_id: orb.id,
                state: MoveState::Receiving,
                orb: Some(orb.clone()),
                part: MovePart::Target(import),
            };
            if let Err(e) = abandon(&sh, &m).await {
                tracing::warn!(move_id = %id, orb = %orb.id, error = %e.message, "removing a failed import");
            }
        }
        let r = r.map(|()| Fenced::default());
        report(&sh, id, orb.id, MoveStepKind::Import, r).await;
    });
    Ok(())
}

/// Fetches, checks and stages the orb; Ok once all of it, and that it is, is durable.
async fn receive(
    sh: &Shared,
    rt: &Arc<dyn Runtime>,
    id: MoveId,
    orb: &OrbDefinition,
    import: &Import,
    written: &Arc<AtomicU64>,
    cancel: &CancellationToken,
) -> Result<(), CommandFailure> {
    let dir = dir(sh, id);
    let files = dir.join("files");
    // Both entries, before the row that says that the orb is in there: the other copy may
    // be deleted by that word.
    for d in [&sh.config.agent.state_dir.join("moves"), &dir] {
        orbd_vm::fsutil::create_private_dir_durable(d).map_err(failed)?;
    }
    orbd_vm::fsutil::create_private_dir(&files).map_err(failed)?;
    let started = Instant::now();
    let header = match &import.restore {
        Some(from) => super::backup::fetch(sh, rt, id, orb, import, from, &files, written, cancel)
            .await
            .map_err(|e| failed(format!("fetching the backup: {e:#}")))?,
        None => fetch(sh, rt, id, orb, import, files, written, cancel).await?,
    };
    crate::crash_point!("agent::move::received");
    rt.stage_import(orb, import.checkpoint.as_ref(), header, &dir)
        .await
        .map_err(runtime_failure)?;
    if cancel.is_cancelled() {
        return refuse(FailureCode::Cancelled, "cancelled");
    }
    let staged = sh
        .db
        .call(move |c| db::advance_move(c, id, MoveState::Receiving, MoveState::Staged))
        .await
        .map_err(failed)?;
    if !staged {
        return refuse(FailureCode::OperationConflict, "the move is over here");
    }
    crate::crash_point!("agent::move::staged");
    tracing::info!(
        move_id = %id,
        orb = %orb.id,
        bytes = written.load(Ordering::Relaxed),
        secs = started.elapsed().as_secs(),
        "orb received"
    );
    Ok(())
}

/// Reads the stream the coordinator passes on into `files`.
#[allow(clippy::too_many_arguments)]
async fn fetch(
    sh: &Shared,
    rt: &Arc<dyn Runtime>,
    id: MoveId,
    orb: &OrbDefinition,
    import: &Import,
    files: PathBuf,
    written: &Arc<AtomicU64>,
    cancel: &CancellationToken,
) -> Result<bundle::Header, CommandFailure> {
    let connect = async {
        let channel = sh.identity.mtls_channel().await.map_err(failed)?;
        AgentControlClient::new(channel)
            .fetch_orb(pb::FetchOrbRequest {
                move_id: id.to_string(),
            })
            .await
            .map_err(|s| failed(s.message()))
    };
    let mut parts = tokio::select! {
        r = connect => r?.into_inner(),
        _ = cancel.cancelled() => return refuse(FailureCode::Cancelled, "cancelled"),
    };
    let (tx, rx) = mpsc::channel::<Vec<u8>>(PARTS);
    let (rt, orb, import, written) = (rt.clone(), orb.clone(), import.clone(), written.clone());
    let reader = tokio::spawn(in_background(move || {
        let mut from = Parts {
            rx,
            data: Vec::new(),
            at: 0,
        };
        bundle::read(&mut from, &files, import.bytes, &written, |h| {
            rt.check_import(&orb, import.checkpoint.as_ref(), h)
        })
    }));
    let passed = async {
        while let Some(p) = parts.message().await? {
            let len = p.data.len();
            if tx.send(p.data).await.is_err() {
                break; // the reader gave up; it says why
            }
            crate::crash_point!("agent::move::part_received");
            let wait = sh.transfers.pace.wait(len, sh.config.agent.move_rate);
            tokio::time::sleep(wait).await;
        }
        Ok::<_, tonic::Status>(())
    };
    let passed = tokio::select! {
        r = passed => r,
        _ = cancel.cancelled() => Err(tonic::Status::cancelled("cancelled")),
    };
    // Always waited for, so that nothing writes to `files` after this.
    drop(tx);
    let read = reader.await.map_err(failed)??;
    match (passed, read) {
        (Err(s), _) => refuse(
            FailureCode::BackendFailure,
            format!("receiving the orb: {}", s.message()),
        ),
        (Ok(()), Err(e)) => refuse(
            FailureCode::BackendFailure,
            format!("receiving the orb: {e}"),
        ),
        (Ok(()), Ok(h)) => Ok(h),
    }
}

/// The parts of a stream as one reader, for a blocking thread.
struct Parts {
    rx: mpsc::Receiver<Vec<u8>>,
    data: Vec<u8>,
    at: usize,
}

impl std::io::Read for Parts {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.data.len() {
            match self.rx.blocking_recv() {
                Some(d) => (self.data, self.at) = (d, 0),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

async fn activate(sh: &Arc<Shared>, o: &MoveOrder) -> Answer {
    let id = o.id;
    let gone = || {
        refuse(
            FailureCode::OrbDeleted,
            "this agent has nothing of the moved orb",
        )
    };
    let Some(m) = row(sh, id).await? else {
        nothing_here(sh, o.orb).await?;
        return gone();
    };
    let (import, orb) = match (m.state, m.part, m.orb) {
        (MoveState::Staged, MovePart::Target(i), Some(orb)) => (i, orb),
        (MoveState::Active, ..) => {
            // Unless it went on to a further agent since: then this answer is not "here".
            let orb = o.orb;
            let last = sh
                .db
                .call(move |c| db::last_move_of(c, orb))
                .await
                .map_err(failed)?;
            return match last {
                Some(l) if l.id != id => over(l.state),
                _ => Ok(Fenced::default()),
            };
        }
        (MoveState::Failed | MoveState::Discarded, ..) => {
            nothing_here(sh, o.orb).await?;
            return gone();
        }
        (s, ..) => return over(s),
    };
    let rt = mover(sh, &orb)?;
    if dir(sh, id).is_dir() {
        let mark = placing(sh, id);
        tokio::task::spawn_blocking(move || {
            std::fs::File::create(&mark)?.sync_all()?;
            std::fs::File::open(mark.parent().expect("in a directory"))?.sync_all()
        })
        .await
        .map_err(failed)?
        .map_err(failed)?;
    }
    match rt.publish_import(orb.id, &dir(sh, id)).await {
        Ok(()) => {}
        Err(RuntimeError::NotFound(_)) => {
            nothing_here(sh, orb.id).await?;
            return gone();
        }
        Err(e) => return Err(runtime_failure(e)),
    }
    crate::crash_point!("agent::move::published");
    let (now, d) = (unix_ms_now(), orb.clone());
    sh.db
        .call(move |c| db::activate_import(c, id, &d, &import, now))
        .await
        .map_err(failed)?;
    crate::crash_point!("agent::move::activated");
    tracing::info!(move_id = %id, orb = %orb.id, "orb moved here from another agent");
    let _ = remove_dir(dir(sh, id)).await;
    remeasure(sh);
    Ok(Fenced::default())
}

async fn discard(sh: &Arc<Shared>, o: &MoveOrder) -> Answer {
    sh.transfers.stop(o.id).await;
    let (id, orb) = (o.id, o.orb);
    let m = row(sh, id).await?;
    match m.as_ref().map(|m| m.state) {
        Some(s @ (MoveState::Receiving | MoveState::Failed | MoveState::Staged)) => {
            // First, so that it can never be activated half removed. Not discarded yet: what
            // cannot be removed now is still there, and said to be.
            sh.db
                .call(move |c| db::advance_move(c, id, s, MoveState::Failed))
                .await
                .map_err(failed)?;
        }
        Some(MoveState::Discarded) => {
            nothing_here(sh, orb).await?;
            return Ok(Fenced::default());
        }
        Some(s) => return over(s),
        None => sh
            .db
            .call(move |c| db::close_unknown_move(c, id, orb, MoveState::Discarded, unix_ms_now()))
            .await
            .map_err(failed)?,
    }
    if let Some(m) = m {
        abandon(sh, &m).await?;
        crate::crash_point!("agent::move::removed");
        sh.db
            .call(move |c| db::advance_move(c, id, MoveState::Failed, MoveState::Discarded))
            .await
            .map_err(failed)?;
    }
    crate::crash_point!("agent::move::discarded");
    nothing_here(sh, orb).await?;
    remeasure(sh);
    Ok(Fenced::default())
}

/// The next heartbeats say what the disk holds now, without waiting a minute.
fn remeasure(sh: &Arc<Shared>) {
    let sh = sh.clone();
    tokio::spawn(async move { super::measure_disk(&sh).await });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// Copies together keep to the rate, whatever their number.
    #[test]
    fn copies_share_a_rate() {
        let (pace, mib) = (Pace::default(), 1 << 20);
        assert_eq!(pace.wait(100 * mib, 0), Duration::ZERO, "no limit");
        let waits: Vec<_> = (0..30).map(|_| pace.wait(mib, 10 << 20)).collect();
        assert_eq!(waits[0], Duration::ZERO);
        // 3 s' worth, half a second of it at once.
        let last = waits[29].as_secs_f64();
        assert!((2.3..=2.5).contains(&last), "{last}");
    }

    /// The check that an arriving orb can be put in place does it, and leaves nothing.
    #[test]
    fn renames_are_tried() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("moves"), d.path().join("orbs"));
        for d in [&a, &b] {
            std::fs::create_dir(d).unwrap();
        }
        renames(&a, &b).unwrap();
        let empty = |d: &Path| std::fs::read_dir(d).unwrap().next().is_none();
        assert!(empty(&a) && empty(&b));
        // Another filesystem, where this machine has one.
        if let Ok(shm) = tempfile::tempdir_in("/dev/shm")
            && std::fs::metadata(shm.path()).unwrap().dev() != std::fs::metadata(&a).unwrap().dev()
        {
            assert!(renames(&a, shm.path()).is_err());
            assert!(empty(&a) && empty(shm.path()));
        }
    }
}
