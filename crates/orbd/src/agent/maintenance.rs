//! Agent maintenance: a graceful stop keeps running orbs across the agent's restart.
//!
//! Drain (SIGTERM): the agent stops taking new commands and tells the coordinator it is
//! draining; in-flight operations are interrupted and stay accepted. Then every running
//! orb whose runtime and offering preserve memory is checkpointed through its own
//! executor (so it never races a spawn, pause or delete), smallest first, within
//! `ORBD_STOP_SECS` less what is [`kept`]. Those that wait for their turn stand still, their
//! files synced, so they do not slow the saves down. A restore intent bound to the orb's
//! command generation is recorded before that.
//!
//! An orb that is not saved is left as it is then, never shut down. In a container its VMM
//! dies with the agent, and the orb cold-boots from its synced files. Where the VMM outlives
//! the agent (it has a session of its own), the next agent lets the orb run on.
//!
//! Restart: once connected, the agent asks the coordinator about each orb with a restore
//! intent, as the orb may live elsewhere by now ([`ask`]); until it is told, the orb sleeps
//! and keeps its capacity. If it may run, it is restored from exactly that checkpoint, and the
//! guest only gets its clock and network resynced (no credentials: Amp sent no spawn). If
//! not, it stays asleep. An orb whose VMM still runs is adopted without a question. An orb
//! with its own unfinished operation, or a newer accepted command, is left to that command.
//! Nothing here reports an Amp command result.
//!
//! The same per-orb serialization runs [`super::checkpoint_age`]'s drops of memory
//! checkpoints older than `ORBD_CHECKPOINT_MAX_AGE_HOURS` and [`super::hold`]'s writes
//! of sleeps held in RAM (a drain writes every held sleep first).

use super::db::{self, RestoreIntent};
use super::{Shared, executor};
use crate::model::{
    OperationId, OrbDefinition, OrbId, OrbState, PausePolicy, SleepCheckpointRef, StableOrbState,
};
use crate::runtime::{LogStream, OpContext, Runtime, RuntimeObservation, Sleep, StartSource};
use orbd_proto::control::v1 as pb;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

/// What the agent keeps for itself of the time it has to stop: a quarter of this to end the
/// save under way, half for what else still runs.
pub(super) fn kept(stop_time: Duration) -> Duration {
    (stop_time / 6).min(Duration::from_secs(20))
}

/// Per-orb budget for restoring after a restart.
const RESTORE_BUDGET: Duration = Duration::from_secs(120);
/// How long the agent's start waits for the guest of an orb that runs on.
const RESYNC_BUDGET: Duration = Duration::from_secs(10);

pub(crate) enum Task {
    /// Sync the orb's files and let it stand still until its [`Task::Checkpoint`].
    StandStill {
        work: Instant,
    },
    /// Save it until `work`, and stop its VMM until `deadline`.
    Checkpoint {
        work: Instant,
        deadline: Instant,
    },
    Restore {
        intent: RestoreIntent,
    },
    /// Drop the memory checkpoint of an orb asleep longer than `max_age`, or record that
    /// its host no longer has it (see [`super::checkpoint_age`]).
    DropCheckpoint {
        checkpoint: SleepCheckpointRef,
        max_age: Duration,
    },
    /// Write a sleep held in RAM to its checkpoint (see [`super::hold`]); `reason` is a
    /// metrics label.
    FlushHeld {
        reason: &'static str,
    },
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Saved,
    Restored,
    /// The memory checkpoint was dropped.
    Dropped,
    /// The host no longer had the checkpoint the orb was recorded asleep on; what it
    /// has was recorded.
    Recorded,
    /// A held sleep's checkpoint was written.
    Flushed,
    /// It runs, and waits for its turn to be saved.
    Waits,
    /// Nothing to do (not running, or already running; for a drop, not due).
    Unchanged,
    /// Could not save it (it is left as it is), or not restore it (what is left was recorded).
    Failed(String),
}

/// Graceful stop: stop admission, then checkpoint running orbs within the budget.
pub(super) async fn drain(sh: &Arc<Shared>) {
    let started = Instant::now();
    let stop_time = sh.config.agent.stop_time;
    let budget = stop_time - kept(stop_time);
    let work = started + budget;
    let deadline = work + kept(stop_time) / 4;
    sh.draining.cancel();
    sh.send_control(super::session::heartbeat(sh));
    let known = sh.db.call(|c| {
        let defs = db::list_orb_definitions(c)?;
        let mut running = HashSet::new();
        for d in &defs {
            let state = db::get_orb(c, d.id)?.and_then(|r| r.last_state);
            if state.is_some_and(|s| matches!(s.last_known(), StableOrbState::Running)) {
                running.insert(d.id);
            }
        }
        Ok((defs, running))
    });
    let (defs, running) = match known.await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "drain: cannot list orbs");
            return;
        }
    };
    let mut orbs: Vec<OrbDefinition> = defs
        .into_iter()
        .filter(|d| {
            matches!(
                d.spec.template.pause_policy,
                PausePolicy::MemoryPreserving { .. }
            ) && executor::runtime_for(sh, d).is_some()
        })
        .collect();
    // Sleeps held in RAM are lost with the agent's processes unless written too: one
    // queue with the running orbs, smallest first, so the most orbs finish within the
    // budget whatever the disk's speed.
    let held: HashSet<OrbId> = sh
        .runtimes
        .values()
        .flat_map(|r| r.held())
        .map(|h| h.orb)
        .collect();
    orbs.retain(|d| !held.contains(&d.id));
    let mut queue: Vec<(u64, OrbDefinition, bool)> = orbs
        .into_iter()
        .map(|d| (d.spec.template.resources.memory_bytes, d, false))
        .collect();
    let held_defs = sh
        .db
        .call(move |c| {
            let mut v = Vec::new();
            for id in held {
                if let Some(d) = db::get_orb_definition(c, id)? {
                    v.push(d);
                }
            }
            Ok(v)
        })
        .await
        .unwrap_or_default();
    queue.extend(
        held_defs
            .into_iter()
            .map(|d| (d.spec.template.resources.memory_bytes, d, true)),
    );
    queue.sort_by_key(|(m, _, _)| *m);
    tracing::info!(
        candidates = queue.len(),
        budget_secs = budget.as_secs(),
        "draining: checkpointing running orbs and writing held sleeps, smallest first"
    );
    // All at once, but for one that has its turn now.
    let first = queue
        .iter()
        .find(|(_, orb, held)| *held || running.contains(&orb.id))
        .filter(|(_, _, held)| !held)
        .map(|(_, orb, _)| orb.id);
    let mut waiting = HashMap::new();
    for (_, orb, held) in &queue {
        if !held && Some(orb.id) != first {
            let (tx, rx) = oneshot::channel();
            let task = Task::StandStill { work };
            let task = executor::Work::Maintenance(Box::new(orb.clone()), task, tx);
            executor::enqueue_work(sh, orb.id, task);
            waiting.insert(orb.id, rx);
        }
    }
    let (mut saved, mut failed, mut unchanged) = (0, Vec::new(), 0);
    for (_, orb, held) in queue {
        if held {
            match tokio::time::timeout_at(work.into(), super::hold::flush(sh, orb.id, "drain"))
                .await
            {
                Ok(true) => saved += 1,
                _ => failed.push(format!("{}: held sleep not written", orb.id)),
            }
            continue;
        }
        if let Some(rx) = waiting.remove(&orb.id)
            && let Ok(Ok(Outcome::Unchanged)) = tokio::time::timeout_at(deadline.into(), rx).await
        {
            unchanged += 1;
            continue;
        }
        // It stands still: the save would first let it run on.
        if Instant::now() >= work {
            failed.push(format!("{}: no time left", orb.id));
            continue;
        }
        let (tx, rx) = oneshot::channel();
        let task = Task::Checkpoint { work, deadline };
        let task = executor::Work::Maintenance(Box::new(orb.clone()), task, tx);
        executor::enqueue_work(sh, orb.id, task);
        match tokio::time::timeout_at(deadline.into(), rx).await {
            Ok(Ok(Outcome::Saved)) => saved += 1,
            Ok(Ok(Outcome::Failed(e))) => failed.push(format!("{}: {e}", orb.id)),
            Ok(Ok(_)) => unchanged += 1,
            Ok(Err(_)) | Err(_) => failed.push(format!("{}: no time left", orb.id)),
        }
    }
    tracing::info!(
        saved,
        not_running = unchanged,
        failed = failed.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "drain finished"
    );
    for f in failed {
        tracing::error!(
            "drain: not saved (its processes are lost if its VM ends with the agent): {f}"
        );
    }
    // A pause that held after the queue was made (it decided before the drain began).
    let late: Vec<OrbId> = sh
        .runtimes
        .values()
        .flat_map(|r| r.held())
        .map(|h| h.orb)
        .collect();
    for orb in late {
        let _ = tokio::time::timeout_at(work.into(), super::hold::flush(sh, orb, "drain")).await;
    }
}

/// Startup: finds the orbs the last drain checkpointed, which wait for the coordinator's
/// word, and settles those that still run or cannot be restored. Orbs in `busy` have
/// unfinished operations of their own, which decide their fate instead.
pub(super) async fn recover(sh: &Arc<Shared>, busy: &HashSet<OrbId>) -> anyhow::Result<()> {
    let intents = sh.db.call(|c| db::list_restore_intents(c)).await?;
    if intents.is_empty() {
        return Ok(());
    }
    let defs = sh.db.call(|c| db::list_orb_definitions(c)).await?;
    let (mut saved, mut settled) = (HashMap::new(), Vec::new());
    for (row, intent) in intents {
        let def = defs.iter().find(|d| d.id == row.orb_id);
        let superseded = busy.contains(&row.orb_id)
            || row.highest_generation != intent.generation
            || row.is_deleted();
        let Some(def) = def.filter(|_| !superseded) else {
            tracing::info!(orb = %row.orb_id, "restore intent superseded by the orb's own commands");
            let state = row
                .last_state
                .clone()
                .unwrap_or(OrbState::known(StableOrbState::Uncreated));
            let orb = row.orb_id;
            sh.db
                .call(move |c| db::record_maintenance(c, orb, &state, None))
                .await?;
            continue;
        };
        sh.reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(def.id, def.spec.template.resources);
        let observed = match executor::runtime_for(sh, def) {
            Some(rt) => rt.inspect(def.id).await.ok(),
            None => None,
        };
        if let Some(RuntimeObservation::Stopped {
            checkpoint: Some(cp),
        }) = observed
            && cp == intent.checkpoint
        {
            saved.insert(def.id, intent);
            continue;
        }
        settled.push((def.id, enqueue_restore(sh, def, intent)));
    }
    if !saved.is_empty() {
        tracing::info!(
            orbs = saved.len(),
            "orbs that ran when the agent stopped wait for the coordinator's word"
        );
        *sh.saved.lock().unwrap_or_else(|e| e.into_inner()) = saved;
    }
    for (orb, rx) in settled {
        restored(orb, rx).await;
    }
    Ok(())
}

fn enqueue_restore(
    sh: &Arc<Shared>,
    orb: &OrbDefinition,
    intent: RestoreIntent,
) -> oneshot::Receiver<Outcome> {
    let (tx, rx) = oneshot::channel();
    let work = executor::Work::Maintenance(Box::new(orb.clone()), Task::Restore { intent }, tx);
    executor::enqueue_work(sh, orb.id, work);
    rx
}

async fn restored(orb: OrbId, rx: oneshot::Receiver<Outcome>) {
    if let Ok(o) = rx.await
        && !matches!(o, Outcome::Restored | Outcome::Unchanged)
    {
        tracing::warn!(%orb, outcome = ?o, "orb was not restored after the restart");
    }
}

/// Asks the coordinator which of the orbs that ran when the agent stopped may run again.
pub(super) fn ask(sh: &Shared) {
    if sh.draining.is_cancelled() {
        return;
    }
    let saved = sh.saved.lock().unwrap_or_else(|e| e.into_inner());
    let orbs: Vec<_> = saved
        .iter()
        .map(|(id, intent)| pb::SavedOrb {
            orb_id: id.to_string(),
            generation: intent.generation,
        })
        .collect();
    drop(saved);
    if !orbs.is_empty() {
        sh.send_control(super::session::saved_event(orbs));
    }
}

/// The coordinator's word on one of them.
pub(super) async fn answered(sh: &Arc<Shared>, a: pb::SavedOrbAnswer) -> anyhow::Result<()> {
    let about = a.orb.unwrap_or_default();
    let Ok(orb) = crate::model::wire::orb_id(&about.orb_id) else {
        tracing::warn!("ignoring an answer about an orb with a malformed id");
        return Ok(());
    };
    // Stopping again: the next start asks anew.
    if sh.draining.is_cancelled() {
        return Ok(());
    }
    let intent = {
        let mut saved = sh.saved.lock().unwrap_or_else(|e| e.into_inner());
        match saved.get(&orb) {
            Some(i) if i.generation == about.generation => saved.remove(&orb),
            _ => None, // answered before, or a command came first
        }
    };
    let Some(intent) = intent else {
        return Ok(());
    };
    let def = sh.db.call(move |c| db::get_orb_definition(c, orb)).await?;
    if let (true, Some(def)) = (a.wake, def) {
        let rx = enqueue_restore(sh, &def, intent);
        let sh = sh.clone();
        tokio::spawn(async move {
            restored(orb, rx).await;
            report(&sh, orb).await;
        });
        return Ok(());
    }
    let generation = intent.generation;
    let stays = move |c: &mut _| db::drop_restore_intent(c, orb, generation);
    if sh.db.call(stays).await? {
        tracing::warn!(%orb, reason = %a.reason, "an orb that ran when the agent stopped stays asleep");
        executor::release(sh, orb);
        report(sh, orb).await;
    }
    Ok(())
}

/// Tells the coordinator what became of the orb.
async fn report(sh: &Shared, orb: OrbId) {
    match sh.db.call(move |c| db::get_orb(c, orb)).await {
        Ok(Some(row)) => sh.send_control(super::session::orb_report_event(&row)),
        Ok(None) => {}
        Err(e) => tracing::warn!(%orb, error = %e, "reading an orb to report it"),
    }
}

/// Runs one maintenance task on the orb's actor.
pub(super) async fn run(sh: &Arc<Shared>, orb: &OrbDefinition, task: Task) -> Outcome {
    let Some(rt) = executor::runtime_for(sh, orb) else {
        return Outcome::Failed("no runtime for this orb".into());
    };
    let outcome = match task {
        // Not looked at afterwards: that would let it run on. A drained orb keeps its
        // reservation, as it is restored at the next start.
        Task::StandStill { work } => return stand_still(sh, &*rt, orb.id, work).await,
        Task::Checkpoint { work, deadline } => {
            return checkpoint(sh, &*rt, orb, work, deadline).await;
        }
        Task::Restore { intent } => restore(sh, &*rt, orb, intent).await,
        // Only ever drops a stopped orb's checkpoint: its reservation is unchanged.
        Task::DropCheckpoint {
            checkpoint,
            max_age,
        } => return super::checkpoint_age::run(sh, &*rt, orb.id, checkpoint, max_age).await,
        // Asleep and stopped orbs hold no reservation either.
        Task::FlushHeld { reason } => return super::hold::run(sh, &*rt, orb, reason).await,
    };
    let running = matches!(rt.inspect(orb.id).await, Ok(RuntimeObservation::Running));
    let mut reserved = sh.reserved.lock().unwrap_or_else(|e| e.into_inner());
    if !running {
        reserved.remove(&orb.id);
    }
    outcome
}

async fn stand_still(sh: &Shared, rt: &dyn Runtime, orb: OrbId, work: Instant) -> Outcome {
    let intent = match intend(sh, rt, orb).await {
        Ok(i) => i,
        Err(o) => return o,
    };
    let ctx = context(orb, intent.generation, work, work);
    match rt.stand_still(orb, &ctx).await {
        Ok(()) => tracing::info!(%orb, "drain: files synced; stands still until it is saved"),
        Err(e) => tracing::warn!(%orb, error = %e, "drain: runs on until it is saved"),
    }
    Outcome::Waits
}

/// Records, if the orb runs, that it is to be restored from the checkpoint it gets now:
/// before the save, so a crash mid-save still restores whatever the runtime publishes for
/// this generation. Err: what there is to say of the orb instead.
async fn intend(sh: &Shared, rt: &dyn Runtime, id: OrbId) -> Result<RestoreIntent, Outcome> {
    match rt.inspect(id).await {
        Ok(RuntimeObservation::Running) => {}
        Ok(_) => return Err(Outcome::Unchanged),
        Err(e) => return Err(Outcome::Failed(format!("inspect: {e}"))),
    }
    sh.db
        .call(move |c| {
            let row = db::get_orb(c, id)?;
            let g = db::allocate_maintenance_checkpoint(c, id)?;
            let intent = RestoreIntent {
                generation: row.map_or(0, |r| r.highest_generation),
                checkpoint: SleepCheckpointRef { generation: g },
            };
            db::record_maintenance(
                c,
                id,
                &OrbState::known(StableOrbState::Running),
                Some(&intent),
            )?;
            Ok(intent)
        })
        .await
        .map_err(|e| Outcome::Failed(format!("database: {e}")))
}

async fn checkpoint(
    sh: &Arc<Shared>,
    rt: &dyn Runtime,
    orb: &OrbDefinition,
    work: Instant,
    deadline: Instant,
) -> Outcome {
    let id = orb.id;
    let intent = match intend(sh, rt, id).await {
        Ok(i) => i,
        Err(o) => return o,
    };
    let ctx = context(orb.id, intent.generation, work, deadline);
    // Never held: the agent is stopping, and its orbs' memory with it.
    let saved = rt
        .checkpoint_and_stop(orb, intent.checkpoint.generation, Sleep::OrStandStill, &ctx)
        .await;
    let cp = match saved {
        Ok(cp) => cp,
        Err(e) => {
            // Others are still to be saved.
            if Instant::now() < work
                && let Err(e) = rt.stand_still(id, &ctx).await
            {
                tracing::warn!(orb = %id, error = %e, "drain: runs on after a failed save");
            }
            return Outcome::Failed(e.to_string());
        }
    };
    let state = OrbState::known(StableOrbState::Sleeping {
        checkpoint: cp.clone(),
    });
    let intent = RestoreIntent {
        checkpoint: cp.clone(),
        ..intent
    };
    let recorded = move |c: &mut _| db::record_maintenance(c, id, &state, Some(&intent));
    if let Err(e) = sh.db.call(recorded).await {
        return Outcome::Failed(format!("database: {e}"));
    }
    tracing::info!(orb = %id, checkpoint = cp.generation, "drain: checkpointed");
    Outcome::Saved
}

async fn restore(
    sh: &Arc<Shared>,
    rt: &dyn Runtime,
    orb: &OrbDefinition,
    intent: RestoreIntent,
) -> Outcome {
    let id = orb.id;
    let deadline = Instant::now() + RESTORE_BUDGET;
    let ctx = context(id, intent.generation, deadline, deadline);
    let observed = rt.inspect(id).await;
    let (state, outcome) = match observed {
        Ok(RuntimeObservation::Stopped {
            checkpoint: Some(cp),
        }) if cp == intent.checkpoint => {
            match rt
                .start(orb, StartSource::MemoryCheckpoint(cp.clone()), &ctx)
                .await
            {
                Ok(()) => {
                    if let Err(e) = rt.discard_checkpoint(id, &cp).await {
                        tracing::warn!(orb = %id, error = %e, "discarding a restored checkpoint");
                    }
                    if let Err(e) = rt.guest().resync(orb, &ctx).await {
                        tracing::warn!(orb = %id, error = %e, "guest resync after restore");
                    }
                    tracing::info!(orb = %id, checkpoint = cp.generation, "restored after agent restart");
                    (StableOrbState::Running, Outcome::Restored)
                }
                Err(e) => {
                    let s = observed_state(rt, id).await;
                    (s, Outcome::Failed(format!("restore: {e}")))
                }
            }
        }
        // The agent ended before the orb was saved, and not the VMM: it was resumed, with its
        // clock behind by as long as it stood still.
        Ok(RuntimeObservation::Running) => {
            let soon = Instant::now() + RESYNC_BUDGET;
            let ctx = context(id, intent.generation, soon, soon);
            if let Err(e) = rt.guest().resync(orb, &ctx).await {
                tracing::warn!(orb = %id, error = %e, "guest resync after a stop that did not save it");
            }
            (StableOrbState::Running, Outcome::Unchanged)
        }
        _ => {
            let s = observed_state(rt, id).await;
            let why = format!(
                "checkpoint {} is not restorable (found {s:?}); the orb cold-boots on its next spawn, processes lost",
                intent.checkpoint.generation
            );
            tracing::error!(orb = %id, "{why}");
            (s, Outcome::Failed(why))
        }
    };
    let state = OrbState::known(state);
    let _ = sh
        .db
        .call(move |c| db::record_maintenance(c, id, &state, None))
        .await;
    outcome
}

async fn observed_state(rt: &dyn Runtime, orb: OrbId) -> StableOrbState {
    match rt.inspect(orb).await {
        Ok(RuntimeObservation::Running) => StableOrbState::Running,
        Ok(RuntimeObservation::Stopped {
            checkpoint: Some(checkpoint),
        }) => StableOrbState::Sleeping { checkpoint },
        Ok(RuntimeObservation::Absent) => StableOrbState::Uncreated,
        _ => StableOrbState::DiskOnlyStopped {
            reason: "no restorable checkpoint; processes lost".into(),
        },
    }
}

/// A runtime context outside any command: fresh id, logs to the agent's own log.
pub(super) fn context(orb: OrbId, generation: u64, work: Instant, cleanup: Instant) -> OpContext {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(LogStream, bytes::Bytes)>(64);
    tokio::spawn(async move {
        while let Some((_, line)) = rx.recv().await {
            tracing::info!(%orb, "{}", String::from_utf8_lossy(&line).trim_end());
        }
    });
    OpContext {
        operation_id: OperationId::generate(),
        generation,
        work_deadline: work,
        cleanup_deadline: cleanup.max(work),
        cancel: CancellationToken::new(),
        log: tx,
    }
}
