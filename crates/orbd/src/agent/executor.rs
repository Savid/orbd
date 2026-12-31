//! Per-orb executors. Accepted operations belong to the executor, not the connection.
//!
//! One actor task per orb pulls operation ids from a queue and runs them strictly one
//! at a time. Every step inspects the runtime first and records a durable intent
//! (`Progress`) before acting, so after an agent restart the same code re-runs an
//! unfinished operation and does not repeat an effect that already happened:
//!
//! * Spawn decides from `inspect`: Absent → new disk (only if the orb was never created
//!   or this very operation recorded the create intent), Stopped with checkpoint →
//!   memory restore, Stopped without → cold boot, Running → keep the start kind this
//!   operation recorded (it started the orb before the crash) or AlreadyRunning.
//! * Pause records its intent (checkpoint generation / cold stop) before acting; an
//!   already-stopped orb is reported from `inspect` plus that intent.
//! * Delete is state-based and idempotent.
//!
//! Between operations, a liveness check on the same actor notices a VMM that ended on
//! its own and reports the orb stopped (see [`watch`]).
//!
//! Deadlines are pinned at acceptance as unix ms; here they become `Instant`s. Past the
//! work deadline only cleanup runs, until the cleanup deadline.

use super::db::{self, PausePlan, Progress, Receipt, StartPlan};
use super::{Shared, session};
use crate::model::{
    Action, ActionResult, CheckpointFailurePolicy, CommandFailure, CommandOutcome, ExecutionTarget,
    FailureCode, InitialDiskSource, OperationId, OrbDefinition, OrbId, OrbState, PausePolicy,
    ProcessDisposition, ProjectSnapshotKey, SleepCheckpointRef, SnapshotDisposition,
    StableOrbState, StartKind, unix_ms_now,
};
use crate::runtime::{
    BootstrapRequest, GuestError, LogStream, OpContext, Runtime, RuntimeError, RuntimeObservation,
    Sleep, StartSource,
};
use crate::secrets::PermittedGuestEnv;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How long a newly admitted orb's memory counts against the host on top of what the
/// host reports: a cold boot or a restore takes a while to show up as used.
const RECENT_ADMIT: Duration = Duration::from_secs(120);
/// How often orbs holding a reservation are checked for a VMM that ended on its own.
const LIVENESS_INTERVAL: Duration = Duration::from_secs(5);
/// How long a wake that came too late still tries to set the guest's clock.
const LATE_RESYNC: Duration = Duration::from_secs(10);

pub(crate) fn runtime_for(sh: &Shared, orb: &OrbDefinition) -> Option<Arc<dyn Runtime>> {
    match &orb.spec.template.target {
        ExecutionTarget::Fleet { runtime } => sh.runtimes.get(runtime).cloned(),
        ExecutionTarget::Provider { .. } => None,
    }
}

fn instant_at(unix_ms: u64) -> Instant {
    let now_ms = unix_ms_now();
    let now = Instant::now();
    if unix_ms >= now_ms {
        now + Duration::from_millis(unix_ms - now_ms)
    } else {
        now.checked_sub(Duration::from_millis(now_ms - unix_ms))
            .unwrap_or(now)
    }
}

/// One unit of work for an orb's actor.
pub(crate) enum Work {
    Op(OperationId),
    /// Agent maintenance (drain checkpoint, restore after restart), serialized with the
    /// orb's operations so it never races a spawn, pause or delete.
    Maintenance(
        Box<OrbDefinition>,
        super::maintenance::Task,
        tokio::sync::oneshot::Sender<super::maintenance::Outcome>,
    ),
    /// About this host's copy of an orb (see `copies`).
    Copy(Box<super::copies::Order>),
    /// Liveness check of an orb holding a reservation (see [`watch`]).
    Check(Box<OrbDefinition>),
}

/// Startup: rebuild reservations from what is actually running, requeue every
/// accepted-but-not-terminal receipt in acceptance order, then restore orbs the last
/// drain checkpointed (unless their own operations or later commands supersede that).
pub(crate) async fn recover(sh: &Arc<Shared>) -> anyhow::Result<()> {
    let defs = sh.db.call(|c| db::list_orb_definitions(c)).await?;
    // Orbs whose type has kvm, which an agent with nested KVM off (the default)
    // never starts or wakes: say how many there are.
    let kvm: Vec<OrbDefinition> = match sh.config.agent.refuse_nested_kvm {
        true => defs
            .iter()
            .filter(|d| crate::runtime::needs_nested_kvm(d))
            .cloned()
            .collect(),
        false => Vec::new(),
    };
    if !kvm.is_empty() {
        let live = sh
            .db
            .call(move |c| {
                let mut live = std::collections::HashSet::new();
                for d in &kvm {
                    if db::get_orb(c, d.id)?.is_some_and(|r| !r.is_deleted()) {
                        live.insert(d.id);
                    }
                }
                Ok(live)
            })
            .await?;
        let n = super::session::kvm_orbs_held(&sh.config.agent, &defs, |d| live.contains(&d.id));
        if n > 0 {
            tracing::warn!(
                orbs = n,
                "{n} orb(s) here have a type with kvm, which this agent won't start or wake \
                 (nested KVM is off by default): run it with ORBD_NESTED_KVM=true \
                 to run them, or delete them"
            );
        }
    }
    for d in defs {
        let Some(rt) = runtime_for(sh, &d) else {
            // Running without the runtime would leave the orb's VMM unrecovered.
            let id = d.id;
            let row = sh.db.call(move |c| db::get_orb(c, id)).await?;
            if let ExecutionTarget::Fleet { runtime } = &d.spec.template.target
                && row.is_some_and(|r| !r.is_deleted())
            {
                if *runtime == crate::model::RuntimeKind::Docker {
                    anyhow::bail!(
                        "orb {id} runs on docker, and this build has no Docker runtime: start the \
                         build that ran the orb, delete it there, then update"
                    );
                }
                anyhow::bail!(
                    "orb {id} runs on {}, which this agent does not enable; enable that runtime \
                     again (or delete the orb from an agent that has it)",
                    runtime.as_str()
                );
            }
            continue;
        };
        let observed = rt.inspect(d.id).await;
        // A VMM that ended while the agent was down (host reboot, container stop
        // without a drain) took its processes with it: record that, not "running".
        record_stopped(
            sh,
            d.id,
            &observed,
            "the VM stopped while the agent was down; processes lost",
            true,
        )
        .await?;
        record_lost_sleep(sh, d.id, &observed).await?;
        // An orb we cannot inspect is assumed to hold its resources.
        let running = !matches!(
            observed,
            Ok(RuntimeObservation::Absent | RuntimeObservation::Stopped { .. })
        );
        if running {
            sh.reserved
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(d.id, d.spec.template.resources);
        }
    }
    let pending = sh.db.call(|c| db::list_unfinished(c)).await?;
    tracing::info!(count = pending.len(), "requeueing unfinished operations");
    let busy: std::collections::HashSet<OrbId> = pending.iter().map(|r| r.orb.id).collect();
    for r in pending {
        sh.token_for(r.operation_id);
        enqueue(sh, r.orb.id, r.operation_id);
    }
    super::maintenance::recover(sh, &busy).await
}

/// At startup: an orb recorded asleep on a checkpoint the host no longer has (a sleep
/// held in RAM whose VMM went with the agent, without a drain) is recorded as the host
/// has it, so it is reported and handled as such.
pub(super) async fn record_lost_sleep(
    sh: &Shared,
    id: OrbId,
    observed: &Result<RuntimeObservation, RuntimeError>,
) -> anyhow::Result<()> {
    let Ok(RuntimeObservation::Stopped { checkpoint }) = observed else {
        return Ok(());
    };
    let Some(row) = sh.db.call(move |c| db::get_orb(c, id)).await? else {
        return Ok(());
    };
    let Some(OrbState::Known {
        state: StableOrbState::Sleeping {
            checkpoint: recorded,
        },
    }) = &row.last_state
    else {
        return Ok(());
    };
    if checkpoint.as_ref() == Some(recorded) {
        return Ok(());
    }
    let state = OrbState::known(match checkpoint {
        Some(cp) => StableOrbState::Sleeping {
            checkpoint: cp.clone(),
        },
        None => StableOrbState::DiskOnlyStopped {
            reason: "its memory checkpoint is gone (asleep in RAM when the agent stopped \
                     without a drain); processes lost"
                .into(),
        },
    });
    tracing::warn!(orb = %id, now = ?state, "orb was recorded asleep on a checkpoint the host no longer has");
    metrics::counter!("orbd_agent_held_flushes_total", "reason" => "lost").increment(1);
    sh.db
        .call(move |c| db::set_last_state(c, id, &state))
        .await?;
    Ok(())
}

/// Records that an orb last known running was observed stopped, its VMM gone without a
/// command. Returns the orb as recorded, or None if it was not recorded as running or
/// was not observed stopped. `faulted_too` also takes an orb faulted while running (at
/// startup); the liveness sweep takes only a plain running orb, as the coordinator does.
async fn record_stopped(
    sh: &Shared,
    id: OrbId,
    observed: &Result<RuntimeObservation, RuntimeError>,
    reason: &str,
    faulted_too: bool,
) -> anyhow::Result<Option<db::OrbRow>> {
    let Ok(RuntimeObservation::Stopped { checkpoint }) = observed else {
        return Ok(None);
    };
    let Some(mut row) = sh.db.call(move |c| db::get_orb(c, id)).await? else {
        return Ok(None);
    };
    let running = match &row.last_state {
        Some(OrbState::Known {
            state: StableOrbState::Running,
        }) => true,
        Some(s @ OrbState::Faulted { .. }) => {
            faulted_too && matches!(s.last_known(), StableOrbState::Running)
        }
        _ => false,
    };
    if !running {
        return Ok(None);
    }
    let state = OrbState::known(match checkpoint {
        Some(cp) => StableOrbState::Sleeping {
            checkpoint: cp.clone(),
        },
        None => StableOrbState::DiskOnlyStopped {
            reason: reason.into(),
        },
    });
    tracing::warn!(orb = %id, state = ?state, "orb is no longer running");
    let st = state.clone();
    sh.db.call(move |c| db::set_last_state(c, id, &st)).await?;
    row.last_state = Some(state);
    Ok(Some(row))
}

/// While the agent runs, checks every [`LIVENESS_INTERVAL`] that orbs holding a
/// reservation still have their VMM, so one that dies on its own (killed, crashed) is
/// reported stopped and its compute freed within seconds. The check runs on the orb's
/// actor, never alongside its operations; an orb with an operation pending is left to
/// that operation, which reports what it finds.
pub(crate) async fn watch(sh: Arc<Shared>) {
    loop {
        tokio::select! {
            _ = sh.shutdown.cancelled() => return,
            _ = sh.draining.cancelled() => return,
            _ = tokio::time::sleep(LIVENESS_INTERVAL) => {}
        }
        // Orbs whose VMM process plainly still runs need nothing more; only the rest
        // (gone, or a runtime that cannot tell) cost a DB read and an `inspect`.
        let held: std::collections::HashSet<OrbId> = sh
            .reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .filter(|id| !sh.runtimes.values().any(|r| r.vmm_alive(*id) == Some(true)))
            .collect();
        if held.is_empty() {
            continue;
        }
        let found = sh
            .db
            .call(|c| Ok((db::list_orb_definitions(c)?, db::list_unfinished(c)?)))
            .await;
        let (defs, pending) = match found {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(error = %e, "liveness check: cannot list orbs");
                continue;
            }
        };
        let busy: std::collections::HashSet<OrbId> = pending.iter().map(|r| r.orb.id).collect();
        for d in defs {
            if held.contains(&d.id)
                && !busy.contains(&d.id)
                && sh
                    .liveness_queued
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(d.id)
            {
                enqueue_work(&sh, d.id, Work::Check(Box::new(d)));
            }
        }
    }
}

/// Reports an orb whose VMM has ended on its own as stopped (see [`watch`]).
async fn check_alive(sh: &Arc<Shared>, orb: &OrbDefinition) -> anyhow::Result<()> {
    let Some(rt) = runtime_for(sh, orb) else {
        return Ok(());
    };
    let observed = rt.inspect(orb.id).await;
    let Some(row) = record_stopped(
        sh,
        orb.id,
        &observed,
        "the VM stopped on its own; processes lost",
        false,
    )
    .await?
    else {
        return Ok(());
    };
    sh.reserved
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&orb.id);
    sh.send_control(session::orb_report_event(&row));
    Ok(())
}

pub(crate) fn enqueue(sh: &Arc<Shared>, orb: OrbId, op: OperationId) {
    enqueue_work(sh, orb, Work::Op(op));
}

pub(crate) fn enqueue_work(sh: &Arc<Shared>, orb: OrbId, work: Work) {
    // A command, or an order about a copy, ends a backup of the orb, which only reads.
    if matches!(work, Work::Op(_) | Work::Copy(_))
        && let Some(b) = sh
            .backing_up
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&orb)
    {
        b.cancel.cancel();
    }
    let tx = {
        let mut actors = sh.actors.lock().unwrap_or_else(|e| e.into_inner());
        actors
            .entry(orb)
            .or_insert_with(|| {
                let (tx, rx) = mpsc::unbounded_channel();
                sh.tasks.spawn(actor(sh.clone(), rx));
                tx
            })
            .clone()
    };
    let _ = tx.send(work);
}

async fn actor(sh: Arc<Shared>, mut rx: mpsc::UnboundedReceiver<Work>) {
    loop {
        let work = tokio::select! {
            _ = sh.shutdown.cancelled() => return,
            w = rx.recv() => match w { Some(w) => w, None => return },
        };
        let op = match work {
            // Draining: queued operations stay accepted and run after the restart.
            Work::Op(_) if sh.draining.is_cancelled() => continue,
            Work::Op(op) => op,
            Work::Maintenance(orb, task, done) => {
                let _ = done.send(super::maintenance::run(&sh, &orb, task).await);
                continue;
            }
            Work::Copy(order) => {
                super::copies::run(&sh, &order).await;
                continue;
            }
            Work::Check(orb) => {
                // Cleared however the check ends (a panic included), so the orb is
                // checked again on a later sweep.
                struct Unqueue<'a>(&'a Shared, OrbId);
                impl Drop for Unqueue<'_> {
                    fn drop(&mut self) {
                        self.0
                            .liveness_queued
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&self.1);
                    }
                }
                let _unqueue = Unqueue(&sh, orb.id);
                if !sh.draining.is_cancelled()
                    && let Err(e) = check_alive(&sh, &orb).await
                {
                    tracing::warn!(orb = %orb.id, error = %format!("{e:#}"), "liveness check failed");
                }
                continue;
            }
        };
        metrics::gauge!("orbd_agent_running_executors").increment(1.0);
        let r = run_op(&sh, op).await;
        metrics::gauge!("orbd_agent_running_executors").decrement(1.0);
        if let Err(e) = r {
            tracing::error!(operation_id = %op, error = %e, "operation left unfinished; it is retried after restart");
        }
    }
}

/// `orbd_agent_wakes_total`, by where the orb woke from.
fn count_wake(kind: StartKind, in_place: bool) {
    let from = match kind {
        StartKind::MemoryRestore if in_place => "ram",
        StartKind::MemoryRestore => "checkpoint",
        StartKind::ExistingDiskColdBoot => "disk",
        StartKind::NewDisk | StartKind::AlreadyRunning => return,
    };
    metrics::counter!("orbd_agent_wakes_total", "from" => from).increment(1);
}

// --- results ----------------------------------------------------------------

struct Finished {
    result: Result<ActionResult, CommandFailure>,
    processes: ProcessDisposition,
    snapshot: SnapshotDisposition,
    /// Observed state if the action already knows it; otherwise inspected afterwards.
    observed: Option<OrbState>,
}

impl Finished {
    fn ok(result: ActionResult, processes: ProcessDisposition) -> Self {
        Self {
            result: Ok(result),
            processes,
            snapshot: SnapshotDisposition::NotRequested,
            observed: None,
        }
    }

    fn fail(code: FailureCode, message: impl Into<String>, processes: ProcessDisposition) -> Self {
        Self {
            result: Err(CommandFailure {
                code,
                message: message.into(),
            }),
            processes,
            snapshot: SnapshotDisposition::NotRequested,
            observed: None,
        }
    }
}

enum Flow {
    /// Cancelled or past the work deadline.
    Interrupted,
    Failed(CommandFailure),
    /// The agent itself broke (database); the operation stays accepted.
    Fatal(anyhow::Error),
}

impl From<RuntimeError> for Flow {
    fn from(e: RuntimeError) -> Self {
        use FailureCode as F;
        let (code, msg) = match &e {
            RuntimeError::Cancelled | RuntimeError::DeadlineExceeded => return Flow::Interrupted,
            // Both mean: retry the spawn shortly.
            RuntimeError::ImageNotReady(_) => (F::ImageNotReady, e.to_string()),
            RuntimeError::CheckpointIncompatible(_) => (F::CheckpointIncompatible, e.to_string()),
            RuntimeError::CheckpointFailed(_) => (F::CheckpointFailed, e.to_string()),
            RuntimeError::InsufficientDisk(_) => (F::InsufficientDisk, e.to_string()),
            RuntimeError::Unsupported(_) => (F::UnsupportedCapability, e.to_string()),
            RuntimeError::NotFound(_) | RuntimeError::Other(_) => {
                (F::BackendFailure, e.to_string())
            }
        };
        Flow::Failed(CommandFailure { code, message: msg })
    }
}

impl From<anyhow::Error> for Flow {
    fn from(e: anyhow::Error) -> Self {
        Flow::Fatal(e)
    }
}

// --- operation runner -------------------------------------------------------

struct Run {
    sh: Arc<Shared>,
    rt: Arc<dyn Runtime>,
    receipt: Receipt,
    ctx: OpContext,
    progress: Progress,
    /// The guest may have been given its work by this operation, so the orb may have done some.
    may_have_run: bool,
}

/// The state of an orb that the runtime cannot make out. `may_have_run`: in the operation that is
/// not in `row` yet.
fn fault(row: Option<&db::OrbRow>, may_have_run: bool, reason: &str) -> OrbState {
    let last = row.and_then(|r| r.last_state.as_ref());
    OrbState::Faulted {
        last_known: last.map_or(StableOrbState::Uncreated, |s| s.last_known().clone()),
        reason: reason.into(),
        never_ran: !may_have_run && last.is_none_or(OrbState::never_ran),
    }
}

async fn run_op(sh: &Arc<Shared>, op_id: OperationId) -> anyhow::Result<()> {
    let Some(receipt) = sh.db.call(move |c| db::get_receipt(c, op_id)).await? else {
        return Ok(());
    };
    if receipt.terminal {
        return Ok(());
    }
    let action_name = receipt.command.action.name();
    let token = sh.token_for(op_id);
    let work_dl = instant_at(receipt.work_deadline_unix_ms);
    let cleanup_dl = instant_at(
        receipt
            .cleanup_deadline_unix_ms
            .max(receipt.work_deadline_unix_ms),
    );

    let Some(rt) = runtime_for(sh, &receipt.orb) else {
        let fin = Finished::fail(
            FailureCode::UnsupportedCapability,
            "this agent has no runtime for the orb's execution target",
            ProcessDisposition::Unknown,
        );
        let orb = receipt.orb.id;
        let row = sh.db.call(move |c| db::get_orb(c, orb)).await?;
        let observed = fault(row.as_ref(), receipt.progress.start.is_some(), "no runtime");
        return finalize(sh, &receipt, fin, observed, action_name).await;
    };

    let work_cancel = CancellationToken::new();
    let ctx = OpContext {
        operation_id: op_id,
        generation: receipt.command.generation,
        work_deadline: work_dl,
        cleanup_deadline: cleanup_dl,
        cancel: work_cancel.clone(),
        log: super::logs::sink(sh.logs.clone(), op_id),
    };
    let watcher = tokio::spawn({
        let (sh, token, wc) = (sh.clone(), token.clone(), work_cancel.clone());
        async move {
            tokio::select! {
                _ = token.cancelled() => {}
                _ = sh.shutdown.cancelled() => {}
                _ = sh.draining.cancelled() => {}
                _ = tokio::time::sleep_until(work_dl.into()) => {}
            }
            wc.cancel();
        }
    });

    let mut run = Run {
        sh: sh.clone(),
        rt,
        progress: receipt.progress.clone(),
        // It got as far as a start before the agent restarted: how much further is not known.
        may_have_run: receipt.progress.start.is_some(),
        receipt: receipt.clone(),
        ctx,
    };
    run.log(&format!("{action_name}: starting"));

    let already_late = token.is_cancelled()
        || sh.shutdown.is_cancelled()
        || sh.draining.is_cancelled()
        || Instant::now() >= work_dl;
    let res: Option<Result<Finished, Flow>> = if already_late {
        Some(Err(Flow::Interrupted))
    } else {
        // Runtimes must honour ctx.cancel; if one hangs, give it until the cleanup
        // deadline and then abandon the call. Not one that has to see to it that the orb
        // runs on ([`Sleep::OrRunOn`]): nobody else would, for as long as the VMM is busy.
        let waits = run.keeps_running();
        let hard_stop = async {
            work_cancel.cancelled().await;
            if waits {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep_until(cleanup_dl.into()).await;
        };
        tokio::select! {
            r = run.action() => Some(r),
            _ = hard_stop => None,
        }
    };
    watcher.abort();

    let (fin, observed) = match res {
        Some(Ok(fin)) => {
            let observed = match fin.observed.clone() {
                Some(o) => o,
                None => run.observe().await,
            };
            (fin, observed)
        }
        Some(Err(Flow::Failed(f))) => {
            let fin = Finished {
                result: Err(f),
                processes: ProcessDisposition::Unknown,
                snapshot: run.unpublished("operation failed"),
                observed: None,
            };
            let observed = run.observe().await;
            (fin, observed)
        }
        Some(Err(Flow::Fatal(e))) => return Err(e),
        Some(Err(Flow::Interrupted)) | None => {
            if sh.shutdown.is_cancelled() || sh.draining.is_cancelled() {
                return Ok(()); // stays accepted; resumed after restart
            }
            let (code, why) = if token.is_cancelled() {
                (FailureCode::Cancelled, "cancelled")
            } else {
                (FailureCode::DeadlineExceeded, "work deadline exceeded")
            };
            let (woken, observed) = if res.is_none() {
                let why = "runtime call did not return by the cleanup deadline";
                (None, run.faulted(why).await)
            } else {
                (run.cleanup().await, run.observe().await)
            };
            let fin = woken.unwrap_or_else(|| Finished {
                result: Err(CommandFailure {
                    code,
                    message: why.into(),
                }),
                processes: ProcessDisposition::Unknown,
                snapshot: run.unpublished(why),
                observed: None,
            });
            (fin, observed)
        }
    };
    finalize(sh, &receipt, fin, observed, action_name).await
}

/// Gives back the capacity of an orb that does not run, and the memory it was admitted
/// for: it takes none of the host's.
pub(super) fn release(sh: &Shared, orb: OrbId) {
    sh.reserved
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&orb);
    sh.recent_admits
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(_, _, o)| *o != orb);
}

/// Commits the terminal receipt, then announces it.
async fn finalize(
    sh: &Arc<Shared>,
    receipt: &Receipt,
    fin: Finished,
    observed: OrbState,
    action_name: &'static str,
) -> anyhow::Result<()> {
    let op = receipt.operation_id;
    let orb = receipt.orb.id;
    let outcome = CommandOutcome {
        result: fin.result,
        observed,
        processes: fin.processes,
        snapshot: fin.snapshot,
    };
    {
        let mut r = sh.reserved.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(outcome.observed.last_known(), StableOrbState::Running) {
            r.insert(orb, receipt.orb.spec.template.resources);
        } else {
            drop(r);
            release(sh, orb);
        }
    }
    let o2 = outcome.clone();
    sh.db
        .call(move |c| db::complete(c, op, orb, &o2, unix_ms_now()))
        .await?;
    crate::crash_point!("agent::terminal_committed");
    super::refresh_wake_release(sh, &receipt.orb, &outcome.observed).await;
    let result_label = match &outcome.result {
        Ok(_) => "ok".to_owned(),
        Err(f) => format!("{:?}", f.code).to_lowercase(),
    };
    metrics::counter!("orbd_agent_operations_total", "action" => action_name, "result" => result_label)
        .increment(1);
    tracing::info!(operation_id = %op, action = action_name, ok = outcome.result.is_ok(), "operation terminal");
    sh.send_control(session::completed_event(&receipt.command.key(), &outcome));
    sh.tokens
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&op);
    sh.logs.forget(op);
    Ok(())
}

impl Run {
    fn log(&self, msg: &str) {
        let _ = self
            .ctx
            .log
            .try_send((LogStream::Stderr, format!("{msg}\n").into()));
    }

    fn orb(&self) -> &OrbDefinition {
        &self.receipt.orb
    }

    fn check(&self) -> Result<(), Flow> {
        if self.ctx.cancel.is_cancelled() {
            Err(Flow::Interrupted)
        } else {
            Ok(())
        }
    }

    async fn row(&self) -> Result<db::OrbRow, Flow> {
        let id = self.orb().id;
        self.sh
            .db
            .call(move |c| db::get_orb(c, id))
            .await?
            .ok_or_else(|| Flow::Fatal(anyhow::anyhow!("orb row missing")))
    }

    async fn save(&self) -> Result<(), Flow> {
        let (op, p) = (self.receipt.operation_id, self.progress.clone());
        self.sh
            .db
            .call(move |c| db::save_progress(c, op, &p))
            .await?;
        Ok(())
    }

    fn unpublished(&self, why: &str) -> SnapshotDisposition {
        match &self.receipt.command.action {
            Action::Pause {
                publish_snapshot: Some(_),
                ..
            } => SnapshotDisposition::NotPublished { reason: why.into() },
            _ => SnapshotDisposition::NotRequested,
        }
    }

    async fn faulted(&self, reason: &str) -> OrbState {
        let row = self.row().await;
        // Without its row nothing is sure.
        let may_have_run = self.may_have_run || row.is_err();
        fault(row.ok().as_ref(), may_have_run, reason)
    }

    /// The observed state, from what the runtime sees on the host now.
    async fn observe(&self) -> OrbState {
        let row = self.row().await.ok();
        match self.rt.inspect(self.orb().id).await {
            Ok(RuntimeObservation::Running) => OrbState::known(StableOrbState::Running),
            Ok(RuntimeObservation::Stopped {
                checkpoint: Some(checkpoint),
            }) => OrbState::known(StableOrbState::Sleeping { checkpoint }),
            Ok(RuntimeObservation::Stopped { checkpoint: None }) => {
                OrbState::known(StableOrbState::DiskOnlyStopped {
                    reason: "stopped without a memory checkpoint".into(),
                })
            }
            Ok(RuntimeObservation::Absent) => match &row {
                Some(r) if r.is_deleted() => OrbState::known(StableOrbState::Deleted),
                Some(r) if r.created => self.faulted("disk is missing").await,
                _ => OrbState::known(StableOrbState::Uncreated),
            },
            Ok(RuntimeObservation::Inconsistent { reason }) => self.faulted(&reason).await,
            Err(e) => self.faulted(&format!("inspect failed: {e}")).await,
        }
    }

    /// Best-effort cleanup after cancellation/deadline, bounded by the cleanup deadline.
    /// What came of the command after all, if it did what it was to do: a wake may have come
    /// that far.
    async fn cleanup(&self) -> Option<Finished> {
        if self.receipt.command.action == Action::Resume {
            return self.woken_late().await;
        }
        let Action::Pause {
            keep_running: false,
            ..
        } = self.receipt.command.action
        else {
            return None;
        };
        let PausePolicy::MemoryPreserving {
            on_failure: CheckpointFailurePolicy::ColdStop,
        } = self.orb().spec.template.pause_policy
        else {
            return None;
        };
        let cctx = OpContext {
            cancel: CancellationToken::new(),
            work_deadline: self.ctx.cleanup_deadline,
            ..self.ctx.clone()
        };
        let fut = async {
            if let Ok(RuntimeObservation::Running) = self.rt.inspect(self.orb().id).await {
                self.log("pause interrupted: cold-stopping the orb (processes are lost)");
                if let Err(e) = self.rt.cold_stop(self.orb(), &cctx).await {
                    tracing::warn!(error = %e, "cleanup cold stop failed");
                }
            }
        };
        let _ = tokio::time::timeout_at(self.ctx.cleanup_deadline.into(), fut).await;
        None
    }

    /// The orb may run already, with the clock it went to sleep with.
    async fn woken_late(&self) -> Option<Finished> {
        let Ok(RuntimeObservation::Running) = self.rt.inspect(self.orb().id).await else {
            return None;
        };
        let cctx = OpContext {
            cancel: CancellationToken::new(),
            work_deadline: Instant::now() + LATE_RESYNC,
            ..self.ctx.clone()
        };
        let resync = self.rt.guest().resync(self.orb(), &cctx).await;
        let start = self.progress.start.as_ref().map(|p| p.kind);
        Some(self.woken(start.unwrap_or(StartKind::AlreadyRunning), resync))
    }

    /// The orb runs again, whether or not its guest could be told the time.
    fn woken(&self, start: StartKind, resync: Result<(), GuestError>) -> Finished {
        // A spawn sets both again.
        let warning = resync.err().map(|e| {
            tracing::warn!(orb = %self.orb().id, error = %e, "guest resync after a resume");
            format!(
                "its clock and network could not be set ({e}): its clock may be behind until its \
                 next message"
            )
        });
        let mut f = Finished::ok(
            ActionResult::Spawned {
                start,
                bootstrap_generation: 0,
                warning,
            },
            ProcessDisposition::Preserved,
        );
        f.observed = Some(OrbState::known(StableOrbState::Running));
        f
    }

    async fn action(&mut self) -> Result<Finished, Flow> {
        match self.receipt.command.action.clone() {
            Action::Spawn => self.spawn().await,
            Action::Resume => self.resume().await,
            Action::Pause {
                publish_snapshot, ..
            } => self.pause(publish_snapshot).await,
            Action::Delete => self.delete().await,
        }
    }

    async fn fault_result(&self, reason: &str) -> Finished {
        let mut f = Finished::fail(
            FailureCode::BackendFailure,
            format!("orb is faulted: {reason}"),
            ProcessDisposition::Unknown,
        );
        f.observed = Some(self.faulted(reason).await);
        f
    }

    /// Local admission: running orbs' vCPUs and memory must never exceed capacity, and
    /// nothing starts on a filesystem below its reserve. The coordinator admits disk by
    /// headroom; orb disk sizes are sparse and are not summed here.
    ///
    /// Memory is also admitted by what the host really has: capacity may overcommit
    /// (guests rarely touch all of theirs, and free-page reporting hands freed pages
    /// back), so an orb starts only if the host's available memory, less the reserve and
    /// less what orbs admitted in the last [`RECENT_ADMIT`] may still take, holds it.
    ///
    /// `new`: the orb does not sleep here. `resident`: its memory is in RAM already (a sleep held
    /// in RAM): the host's available memory does not need to hold it again.
    fn admit(&self, new: bool, resident: bool) -> Result<(), Flow> {
        // Feature `failpoints`: `agent::admit=return` refuses for want of memory, as a
        // host short of it right now would.
        fail::fail_point!("agent::admit", |_| Err(Flow::Failed(CommandFailure {
            code: FailureCode::InsufficientMemory,
            message: "agent capacity exceeded (memory: injected)".into(),
        })));
        let need = self.orb().spec.template.resources;
        let mut reserved = self.sh.reserved.lock().unwrap_or_else(|e| e.into_inner());
        if reserved.contains_key(&self.orb().id) {
            return Ok(());
        }
        let used = reserved
            .values()
            .fold(crate::model::Resources::default(), |a, r| {
                a.checked_add(*r).unwrap_or(a)
            });
        let total = used.checked_add(need);
        let cap = self.sh.capacity;
        // Committed writes (held sleeps' checkpoints, restores, room for one) are not
        // free.
        let free = self.sh.disk_room();
        let reserve = self.sh.disk_reserve;
        let mem_short = match resident {
            true => None,
            false => self.lacks_memory(new, need.memory_bytes, 0),
        };
        // Sleeps held in RAM (other than this orb's) count against capacity; not for a
        // wake from RAM, which takes no memory the host does not already show as used
        // (the next admission writes holds if it must).
        let held = match resident {
            true => 0,
            false => self.sh.held_resident_except(self.orb().id),
        };
        let (code, what) = match total {
            None => (FailureCode::InsufficientMemory, "resources overflow".into()),
            Some(t)
                if t.memory_bytes.saturating_add(held) > cap.memory_bytes
                    || t.vcpus > cap.vcpus =>
            {
                (FailureCode::InsufficientMemory, "memory/cpu".into())
            }
            Some(_) if mem_short.is_some() => (
                FailureCode::InsufficientMemory,
                mem_short.unwrap_or_default(),
            ),
            Some(_) if free < reserve => (
                FailureCode::InsufficientDisk,
                format!(
                    "disk: {} MiB free, below the {} MiB reserve",
                    free / crate::model::MIB,
                    reserve / crate::model::MIB
                ),
            ),
            Some(_) => {
                reserved.insert(self.orb().id, need);
                // A wake from RAM uses memory the host already shows as used.
                if !resident {
                    self.sh
                        .recent_admits
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((Instant::now(), need.memory_bytes, self.orb().id));
                }
                return Ok(());
            }
        };
        Err(Flow::Failed(CommandFailure {
            code,
            message: format!("agent capacity exceeded ({what})"),
        }))
    }

    /// Why the host could not hold `need` bytes more right now, were `freed` more available, or
    /// None if it could. `new`: as [`admit`](Self::admit).
    fn lacks_memory(&self, new: bool, need: u64, freed: u64) -> Option<String> {
        let available = match new {
            true => self.sh.memory_available(),
            false => self.sh.memory_for_wakes(),
        };
        let available = available?.saturating_add(freed);
        let recent: u64 = {
            let mut r = self
                .sh
                .recent_admits
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            r.retain(|(t, _, _)| t.elapsed() < RECENT_ADMIT);
            r.iter().map(|(_, b, _)| b).sum()
        };
        let room = available
            .saturating_sub(self.sh.memory_reserve)
            .saturating_sub(recent);
        let gib = |b: u64| format!("{:.1} GiB", b as f64 / crate::model::GIB as f64);
        (need > room).then(|| {
            format!(
                "memory: needs {}, {} usable on the host ({} available, {} reserve, {} for \
                 orbs just started)",
                gib(need),
                gib(room),
                gib(available),
                gib(self.sh.memory_reserve),
                gib(recent)
            )
        })
    }

    /// Deletes snapshots that the store has too until [`admit`](Self::admit) finds enough disk, or
    /// what a `new` orb should find, if that can be had.
    async fn make_disk_room(&self, new: bool) -> Result<(), Flow> {
        let sh = &self.sh;
        let make = async {
            if new {
                super::gc::make_room(sh, super::gc::orb_room()).await;
            }
            super::gc::need(sh, sh.disk_reserve + sh.disk_committed()).await;
        };
        tokio::select! {
            biased;
            _ = self.ctx.cancel.cancelled() => Err(Flow::Interrupted),
            () = make => Ok(()),
        }
    }

    /// Deletes snapshots that the store has too if the host is short of disk, and
    /// writes sleeps held in RAM (oldest first) while it lacks the memory this orb needs, up to
    /// `busy_wait` for busy orbs' (None: until the deadline, for an orb whose disk is on this
    /// host; see `hold::make_room`).
    async fn make_room(&self, busy_wait: Option<Duration>) -> Result<(), Flow> {
        // A wake does not wait for more than it must have.
        let new = busy_wait.is_some();
        self.make_disk_room(new).await?;
        let need = self.orb().spec.template.resources;
        let short = |freed: u64| {
            self.lacks_memory(new, need.memory_bytes, freed).is_some()
                || self.capacity_short(need, freed)
        };
        if !short(0) {
            return Ok(());
        }
        let written = tokio::select! {
            biased;
            _ = self.ctx.cancel.cancelled() => return Err(Flow::Interrupted),
            _ = tokio::time::sleep_until(self.ctx.work_deadline.into()) => return Err(Flow::Interrupted),
            n = super::hold::make_room(&self.sh, self.orb().id, busy_wait, short) => n,
        };
        if written > 0 {
            self.log(&format!(
                "wrote {written} sleep(s) held in RAM to disk to make room"
            ));
        }
        Ok(())
    }

    /// Whether running orbs and sleeps held in RAM (less `freed` of them) leave no
    /// capacity for `need`.
    fn capacity_short(&self, need: crate::model::Resources, freed: u64) -> bool {
        let used = self.sh.reserved_total();
        let held = self
            .sh
            .held_resident_except(self.orb().id)
            .saturating_sub(freed);
        used.memory_bytes
            .saturating_add(need.memory_bytes)
            .saturating_add(held)
            > self.sh.capacity.memory_bytes
    }

    /// A spawn that would fail for its image anyway does not write held sleeps first.
    fn image_not_ready(&self) -> Result<(), Flow> {
        let (Some(store), InitialDiskSource::Image { image_ref }) =
            (&self.sh.images, &self.orb().spec.initial_disk)
        else {
            return Ok(());
        };
        match store.get(image_ref) {
            Err(crate::image::ImageError::NotReady(m)) => Err(Flow::Failed(CommandFailure {
                code: FailureCode::ImageNotReady,
                message: format!("image not ready: {m}"),
            })),
            _ => Ok(()),
        }
    }

    /// Whether this pause may hold the orb's sleep in RAM: holds are on, the agent is
    /// not stopping, and the host would still fit another orb of this size without
    /// writing one (so admissions rarely wait on a write).
    fn may_hold(&self) -> Option<super::hold::Reservation<'_>> {
        // A move writes the memory to disk at once anyway, and only now can the orb still run
        // on if that fails.
        if self.keeps_running() {
            return None;
        }
        // A pause that publishes a project snapshot holds too: the disk is copied from
        // the paused VM (see `clone_disk`).
        if self.sh.config.agent.sleep_hold.is_none()
            || self.sh.draining.is_cancelled()
            || !self.rt.holds_sleeps()
        {
            return None;
        }
        super::hold::reserve(&self.sh, self.orb().spec.template.resources.memory_bytes)
    }

    // --- spawn --------------------------------------------------------------

    async fn spawn(&mut self) -> Result<Finished, Flow> {
        let orb_id = self.orb().id;
        let row = self.row().await?;
        if row.is_deleted() {
            let mut f = Finished::fail(
                FailureCode::OrbDeleted,
                "orb was deleted",
                ProcessDisposition::NotApplicable,
            );
            f.observed = Some(OrbState::known(StableOrbState::Deleted));
            return Ok(f);
        }
        let env = match self
            .sh
            .key
            .open(
                &self.receipt.sealed_env,
                self.receipt.operation_id.to_string().as_bytes(),
            )
            .ok()
            .and_then(|b| PermittedGuestEnv::from_json(&b).ok())
        {
            Some(e) => e,
            None => {
                return Ok(Finished::fail(
                    FailureCode::SecretUnavailable,
                    "sealed guest environment cannot be opened",
                    ProcessDisposition::NotApplicable,
                ));
            }
        };
        let last_known = row
            .last_state
            .as_ref()
            .map(|s| s.last_known().clone())
            .unwrap_or(StableOrbState::Uncreated);

        let planned = self.progress.start.clone();
        let mut resumed_in_place = false;
        let kind = match self.rt.inspect(orb_id).await? {
            RuntimeObservation::Running => {
                if let Some(plan) = planned {
                    // This operation started the orb before a restart.
                    if let (StartKind::MemoryRestore, Some(cp)) = (plan.kind, &plan.checkpoint) {
                        self.rt.discard_checkpoint(orb_id, cp).await?;
                    }
                    plan.kind
                } else {
                    StartKind::AlreadyRunning
                }
            }
            RuntimeObservation::Absent => {
                let planned_new = matches!(&planned, Some(p) if p.kind == StartKind::NewDisk);
                if row.created && !planned_new {
                    // A missing disk is a fault, never permission to recreate.
                    let reason = "disk is missing";
                    self.mark_fault(&last_known, reason);
                    return Ok(self.fault_result(reason).await);
                }
                // Before anything is resolved or pulled, whatever the coordinator sent.
                let (InitialDiskSource::Image { image_ref }
                | InitialDiskSource::ProjectSnapshot { image_ref, .. }) =
                    &self.orb().spec.initial_disk;
                if let Err(why) = self.sh.config.agent.image_allow.check(image_ref) {
                    tracing::warn!(orb_id = %orb_id, image_ref, "spawn refused: {why}");
                    if planned_new {
                        self.sh
                            .db
                            .call(move |c| db::clear_created(c, orb_id))
                            .await?;
                    }
                    return Ok(Finished::fail(
                        FailureCode::UnsupportedCapability,
                        why,
                        ProcessDisposition::NotApplicable,
                    ));
                }
                self.image_not_ready()?;
                let mut wanted = super::snapshots::want(&self.sh, self.orb()).await;
                self.make_room(Some(super::hold::NEW_ORB_WAIT)).await?;
                let in_the_way = self.sh.disk_room() < self.sh.disk_reserve;
                if in_the_way {
                    // Rather without its snapshot than not at all.
                    drop(wanted);
                    self.make_disk_room(false).await?;
                    wanted = super::snapshots::want(&self.sh, self.orb()).await;
                }
                self.admit(true, false)?;
                let gave_up = match in_the_way {
                    true => Some("no_room"),
                    false => {
                        super::snapshots::have(&self.sh, &*self.rt, self.orb(), &self.ctx).await
                    }
                };
                let mut missing = gave_up.unwrap_or("missing");
                let may_start = match &self.orb().spec.initial_disk {
                    InitialDiskSource::ProjectSnapshot { snapshot, .. }
                        if self.rt.builds_on_snapshots() =>
                    {
                        let may = super::gc::may_stay(&self.sh, snapshot.key.as_str());
                        crate::runtime::vm::bounded(&self.ctx, may).await?
                    }
                    _ => true,
                };
                self.check()?;
                if !planned_new {
                    self.progress.start = Some(StartPlan {
                        kind: StartKind::NewDisk,
                        checkpoint: None,
                    });
                    let (op, p) = (self.receipt.operation_id, self.progress.clone());
                    self.sh
                        .db
                        .call(move |c| db::begin_create(c, op, orb_id, &p))
                        .await?;
                }
                self.log("creating disk and booting");
                let src = StartSource::NewDisk(self.orb().spec.initial_disk.clone());
                let mut result = match may_start {
                    true => self.rt.start(self.orb(), src, &self.ctx).await,
                    false => Err(RuntimeError::InsufficientDisk(
                        "running orbs could not be saved if the project snapshot had to stay"
                            .into(),
                    )),
                };
                // The coordinator placed this orb here for a project snapshot the host
                // no longer has: start from the spawn's image instead of failing forever.
                let mut fell_back = false;
                if let (
                    Err(RuntimeError::NotFound(why) | RuntimeError::InsufficientDisk(why)),
                    InitialDiskSource::ProjectSnapshot { image_ref, .. },
                ) = (&result, &self.orb().spec.initial_disk)
                    && matches!(
                        self.rt.inspect(orb_id).await,
                        Ok(RuntimeObservation::Absent)
                    )
                {
                    tracing::warn!(orb_id = %orb_id, %why, image_ref, "no disk from the project snapshot; creating it from the image");
                    fell_back = true;
                    if matches!(result, Err(RuntimeError::InsufficientDisk(_))) {
                        missing = "no_room";
                    }
                    // It may be what takes the room.
                    drop(wanted);
                    self.log(&format!(
                        "{why}; creating the disk from {image_ref} instead"
                    ));
                    let src = StartSource::NewDisk(InitialDiskSource::Image {
                        image_ref: image_ref.clone(),
                    });
                    result = self.rt.start(self.orb(), src, &self.ctx).await;
                }
                if let Err(e) = result {
                    let absent = matches!(
                        self.rt.inspect(orb_id).await,
                        Ok(RuntimeObservation::Absent)
                    );
                    if absent {
                        self.sh
                            .db
                            .call(move |c| db::clear_created(c, orb_id))
                            .await?;
                    } else if fell_back {
                        // Its disk exists: a later start does not come this way again.
                        crate::runtime::vm::count_snapshot_fallback(missing);
                    }
                    return Err(e.into());
                }
                if fell_back {
                    crate::runtime::vm::count_snapshot_fallback(missing);
                }
                crate::crash_point!("agent::spawn::after_start");
                StartKind::NewDisk
            }
            RuntimeObservation::Stopped {
                checkpoint: Some(cp),
            } => {
                resumed_in_place = self.restore(cp).await?;
                StartKind::MemoryRestore
            }
            RuntimeObservation::Stopped { checkpoint: None } => {
                self.make_room(None).await?;
                self.admit(false, false)?;
                self.progress.start = Some(StartPlan {
                    kind: StartKind::ExistingDiskColdBoot,
                    checkpoint: None,
                });
                self.save().await?;
                self.check()?;
                self.log("cold-booting existing disk");
                self.rt
                    .start(self.orb(), StartSource::ExistingDiskColdBoot, &self.ctx)
                    .await?;
                crate::crash_point!("agent::spawn::after_start");
                StartKind::ExistingDiskColdBoot
            }
            RuntimeObservation::Inconsistent { reason } => {
                self.mark_fault(&last_known, &reason);
                return Ok(self.fault_result(&reason).await);
            }
        };
        count_wake(kind, resumed_in_place);
        let (cold_boot, processes) = match kind {
            StartKind::NewDisk => (true, ProcessDisposition::NotApplicable),
            StartKind::ExistingDiskColdBoot => (true, ProcessDisposition::Lost),
            StartKind::MemoryRestore | StartKind::AlreadyRunning => {
                (false, ProcessDisposition::Preserved)
            }
        };
        if self.progress.start.is_none() {
            // Before the guest gets its work: see `may_have_run`.
            self.progress.start = Some(StartPlan {
                kind,
                checkpoint: None,
            });
            self.save().await?;
        }

        if !self.progress.bootstrapped {
            self.check()?;
            self.log("bootstrapping guest");
            self.may_have_run = true;
            let generation = self.receipt.command.generation;
            let req = BootstrapRequest {
                generation,
                env,
                cold_boot,
            };
            match self.rt.guest().bootstrap(self.orb(), req, &self.ctx).await {
                Ok(()) => {}
                Err(GuestError::Cancelled | GuestError::DeadlineExceeded) => {
                    return Err(Flow::Interrupted);
                }
                Err(e) => {
                    return Ok(Finished::fail(
                        FailureCode::GuestBootstrapFailed,
                        e.to_string(),
                        processes,
                    ));
                }
            }
            crate::crash_point!("agent::spawn::after_bootstrap");
            self.progress.bootstrapped = true;
            self.save().await?;
        }
        let mut f = Finished::ok(
            ActionResult::Spawned {
                start: kind,
                bootstrap_generation: self.receipt.command.generation,
                warning: None,
            },
            processes,
        );
        f.observed = Some(OrbState::known(StableOrbState::Running));
        Ok(f)
    }

    /// Wakes the orb from its memory checkpoint; true if that was still in RAM.
    async fn restore(&mut self, cp: SleepCheckpointRef) -> Result<bool, Flow> {
        let orb_id = self.orb().id;
        // Held in RAM: its memory is there already, and it resumes in place.
        let held = super::hold::is_held(&*self.rt, orb_id);
        match held {
            true => self.make_disk_room(false).await?,
            false => self.make_room(None).await?,
        }
        self.admit(false, held)?;
        self.progress.start = Some(StartPlan {
            kind: StartKind::MemoryRestore,
            checkpoint: Some(cp.clone()),
        });
        self.save().await?;
        self.check()?;
        self.log("restoring from memory checkpoint");
        self.rt
            .start(
                self.orb(),
                StartSource::MemoryCheckpoint(cp.clone()),
                &self.ctx,
            )
            .await?;
        crate::crash_point!("agent::spawn::after_start");
        self.rt.discard_checkpoint(orb_id, &cp).await?;
        Ok(held)
    }

    /// Lets an orb go on where it was as it was put to sleep. It never boots one:
    /// only a spawn brings what a booted guest needs to work for Amp. As after a restart of
    /// the agent (`maintenance`), the guest gets its clock and network set, nothing else.
    async fn resume(&mut self) -> Result<Finished, Flow> {
        let orb_id = self.orb().id;
        let row = self.row().await?;
        if row.is_deleted() {
            let mut f = Finished::fail(
                FailureCode::OrbDeleted,
                "orb was deleted",
                ProcessDisposition::NotApplicable,
            );
            f.observed = Some(OrbState::known(StableOrbState::Deleted));
            return Ok(f);
        }
        let last_known = row
            .last_state
            .as_ref()
            .map(|s| s.last_known().clone())
            .unwrap_or(StableOrbState::Uncreated);
        let kind = match self.rt.inspect(orb_id).await? {
            // This operation started the orb before a restart, or it ran already.
            RuntimeObservation::Running => match self.progress.start.clone() {
                Some(plan) => {
                    if let Some(cp) = &plan.checkpoint {
                        self.rt.discard_checkpoint(orb_id, cp).await?;
                    }
                    plan.kind
                }
                None => StartKind::AlreadyRunning,
            },
            RuntimeObservation::Stopped {
                checkpoint: Some(cp),
            } => {
                let in_place = self.restore(cp).await?;
                count_wake(StartKind::MemoryRestore, in_place);
                StartKind::MemoryRestore
            }
            RuntimeObservation::Stopped { checkpoint: None } => {
                return Ok(Finished::fail(
                    FailureCode::CheckpointIncompatible,
                    "the orb has no memory checkpoint to go on from: it boots on its next spawn",
                    ProcessDisposition::Lost,
                ));
            }
            RuntimeObservation::Absent => {
                let reason = "disk is missing";
                self.mark_fault(&last_known, reason);
                return Ok(self.fault_result(reason).await);
            }
            RuntimeObservation::Inconsistent { reason } => {
                self.mark_fault(&last_known, &reason);
                return Ok(self.fault_result(&reason).await);
            }
        };
        // Also if it ran already: whoever woke it may not have come this far.
        match self.rt.guest().resync(self.orb(), &self.ctx).await {
            Err(GuestError::Cancelled | GuestError::DeadlineExceeded) => Err(Flow::Interrupted),
            done => Ok(self.woken(kind, done)),
        }
    }

    fn mark_fault(&self, last_known: &StableOrbState, reason: &str) {
        tracing::error!(orb_id = %self.orb().id, last_known = ?last_known, reason, "orb faulted");
    }

    // --- pause --------------------------------------------------------------

    async fn pause(&mut self, snapshot_key: Option<ProjectSnapshotKey>) -> Result<Finished, Flow> {
        let orb_id = self.orb().id;
        let row = self.row().await?;
        let last_known = row
            .last_state
            .as_ref()
            .map(|s| s.last_known().clone())
            .unwrap_or(StableOrbState::Uncreated);
        let mut fin = match self.rt.inspect(orb_id).await? {
            RuntimeObservation::Absent if row.created && !row.is_deleted() => {
                let reason = "disk is missing";
                self.mark_fault(&last_known, reason);
                return Ok(self.fault_result(reason).await);
            }
            RuntimeObservation::Absent => Finished::ok(
                ActionResult::Paused { checkpoint: None },
                ProcessDisposition::NotApplicable,
            ),
            RuntimeObservation::Inconsistent { reason } => {
                self.mark_fault(&last_known, &reason);
                return Ok(self.fault_result(&reason).await);
            }
            RuntimeObservation::Stopped { checkpoint } => {
                if let Some(reason) = self.progress.checkpoint_failed.clone() {
                    Finished::fail(
                        FailureCode::CheckpointFailed,
                        reason,
                        ProcessDisposition::Lost,
                    )
                } else {
                    let processes = if checkpoint.is_some() {
                        ProcessDisposition::Preserved
                    } else if self.progress.pause == Some(PausePlan::ColdStop) {
                        ProcessDisposition::Lost
                    } else {
                        ProcessDisposition::NotApplicable
                    };
                    Finished::ok(ActionResult::Paused { checkpoint }, processes)
                }
            }
            RuntimeObservation::Running => self.stop_running().await?,
        };

        if fin.result.is_ok()
            && let Some(key) = snapshot_key
        {
            self.check()?;
            // The copy may take minutes; the orb is asleep already, and one asleep in RAM
            // would count twice against capacity.
            release(&self.sh, self.orb().id);
            // An orb asleep in RAM stays held: its disk is copied from the paused VM.
            let held = super::hold::is_held(&*self.rt, self.orb().id);
            self.log("publishing project snapshot");
            match self.rt.clone_disk(self.orb(), &key, &self.ctx).await {
                Ok(snapshot) => {
                    let k = snapshot.key.clone();
                    self.sh
                        .db
                        .call(move |c| db::record_project_snapshot(c, &k, unix_ms_now()))
                        .await?;
                    self.sh.snapshot_published(snapshot.key.as_str());
                    crate::crash_point!("agent::pause::after_snapshot");
                    fin.snapshot = SnapshotDisposition::Published { snapshot };
                }
                Err(RuntimeError::Cancelled | RuntimeError::DeadlineExceeded) => {
                    return Err(Flow::Interrupted);
                }
                Err(e) => {
                    fin.snapshot = SnapshotDisposition::NotPublished {
                        reason: e.to_string(),
                    };
                    fin.result = Err(CommandFailure {
                        code: FailureCode::SnapshotFailed,
                        message: e.to_string(),
                    });
                }
            }
            // A held VM that ended meanwhile took the orb's processes with it.
            if held
                && let RuntimeObservation::Stopped { checkpoint: None } =
                    self.rt.inspect(self.orb().id).await?
            {
                if fin.result.is_ok() {
                    fin.result = Ok(ActionResult::Paused { checkpoint: None });
                }
                fin.processes = ProcessDisposition::Lost;
            }
        }
        Ok(fin)
    }

    /// Whether this pause must not cost the orb its processes.
    fn keeps_running(&self) -> bool {
        matches!(
            self.receipt.command.action,
            Action::Pause {
                keep_running: true,
                ..
            }
        )
    }

    async fn stop_running(&mut self) -> Result<Finished, Flow> {
        let orb_id = self.orb().id;
        let op = self.receipt.operation_id;
        match self.orb().spec.template.pause_policy {
            PausePolicy::DiskOnly => {
                self.progress.pause = Some(PausePlan::ColdStop);
                self.save().await?;
                self.check()?;
                self.log("stopping orb (processes are lost)");
                self.rt.cold_stop(self.orb(), &self.ctx).await?;
                crate::crash_point!("agent::pause::after_stop");
                Ok(Finished::ok(
                    ActionResult::Paused { checkpoint: None },
                    ProcessDisposition::Lost,
                ))
            }
            PausePolicy::MemoryPreserving { on_failure } => {
                let on_failure = match self.keeps_running() {
                    true => CheckpointFailurePolicy::KeepRunning,
                    false => on_failure,
                };
                if self.progress.checkpoint_failed.is_none() {
                    let generation = match self.progress.pause {
                        Some(PausePlan::Checkpoint { generation }) => generation,
                        _ => {
                            let mut p = self.progress.clone();
                            let g = self
                                .sh
                                .db
                                .call(move |c| {
                                    db::allocate_checkpoint_generation(c, op, orb_id, &mut p)
                                        .map(|g| (g, p))
                                })
                                .await?;
                            self.progress = g.1;
                            g.0
                        }
                    };
                    self.check()?;
                    // Held until the pause is done: concurrent pauses count it.
                    let reservation = self.may_hold();
                    let sleep = match reservation {
                        _ if self.keeps_running() => Sleep::OrRunOn,
                        Some(_) => Sleep::Hold,
                        None => Sleep::Write,
                    };
                    self.log("going to sleep");
                    let started = Instant::now();
                    let saved = self
                        .rt
                        .checkpoint_and_stop(self.orb(), generation, sleep, &self.ctx)
                        .await;
                    drop(reservation);
                    if saved.is_ok() && !super::hold::is_held(&*self.rt, orb_id) {
                        let memory = self.orb().spec.template.resources.memory_bytes;
                        super::hold::note_save(&self.sh, memory, started.elapsed());
                    }
                    match saved {
                        Ok(cp) => {
                            crate::crash_point!("agent::pause::after_stop");
                            return Ok(Finished::ok(
                                ActionResult::Paused {
                                    checkpoint: Some(cp),
                                },
                                ProcessDisposition::Preserved,
                            ));
                        }
                        Err(RuntimeError::Cancelled | RuntimeError::DeadlineExceeded) => {
                            return Err(Flow::Interrupted);
                        }
                        Err(e) => {
                            self.progress.checkpoint_failed = Some(e.to_string());
                            self.save().await?;
                        }
                    }
                }
                let reason = self.progress.checkpoint_failed.clone().unwrap_or_default();
                match on_failure {
                    CheckpointFailurePolicy::ColdStop => {
                        // Cleanup after a failed save must run even though the work
                        // budget may be nearly spent: it is bounded by the cleanup deadline.
                        let cctx = OpContext {
                            cancel: CancellationToken::new(),
                            work_deadline: self.ctx.cleanup_deadline,
                            ..self.ctx.clone()
                        };
                        self.log("checkpoint failed: cold-stopping the orb (processes are lost)");
                        self.rt.cold_stop(self.orb(), &cctx).await?;
                        crate::crash_point!("agent::pause::after_stop");
                        Ok(Finished::fail(
                            FailureCode::CheckpointFailed,
                            reason,
                            ProcessDisposition::Lost,
                        ))
                    }
                    CheckpointFailurePolicy::KeepRunning => Ok(Finished::fail(
                        FailureCode::CheckpointFailed,
                        reason,
                        ProcessDisposition::Preserved,
                    )),
                }
            }
        }
    }

    // --- delete -------------------------------------------------------------

    async fn delete(&mut self) -> Result<Finished, Flow> {
        let orb_id = self.orb().id;
        if let RuntimeObservation::Running = self.rt.inspect(orb_id).await? {
            self.check()?;
            self.log("stopping orb");
            self.rt.cold_stop(self.orb(), &self.ctx).await?;
            crate::crash_point!("agent::delete::after_stop");
        }
        self.check()?;
        self.log("deleting orb");
        self.rt.delete(orb_id, &self.ctx).await?;
        self.sh.orb_deleted.notify_one();
        crate::crash_point!("agent::delete::after_delete");
        let mut f = Finished::ok(ActionResult::Deleted, ProcessDisposition::NotApplicable);
        f.observed = Some(OrbState::known(StableOrbState::Deleted));
        Ok(f)
    }
}
