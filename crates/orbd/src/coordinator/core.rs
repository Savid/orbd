//! The coordinator actor. One task owns all mutable coordinator state and processes
//! messages serially (dispatch requests, backend events, timer ticks). Admission,
//! reservations and per-orb serialization are therefore race-free by construction, and
//! are additionally enforced by SQLite constraints.

use super::db::Db;
use super::freeing::Unshown;
use super::logs::{self, LogStore};
use super::pull::{Latest, Pulled};
use super::store::{self, Applied, CreatePlan, DeleteLeft, End};
use super::types::*;
use super::wake::{Hold, Hook, Waker};
use crate::backend::{
    Availability, BackendError, BackendEvent, CancelRequest, Closed, CommandDelivery,
    CommandSecrets, ComputeBackend, ObservedOrb, OperationStatus, PlacementCandidate,
    PlacementRequest, ReconcileQuery,
};
use crate::config::coordinator::FLEET_BACKEND;
use crate::model::*;
use crate::secrets::{PermittedGuestEnv, SecretKey};
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tonic::Status as GrpcStatus;

type EventTx = mpsc::Sender<Result<pb::DispatchEvent, GrpcStatus>>;

const RESUBMIT_EVERY: Duration = Duration::from_secs(5);
const CANCEL_EVERY: Duration = Duration::from_secs(5);
const RECONCILE_EVERY: Duration = Duration::from_secs(10);
const RETIRED_EVERY: Duration = Duration::from_secs(10);
const RECLAIM_EVERY: Duration = Duration::from_secs(60);
/// What must be left of a job to wake an orb: with less, as after a long fetch, it would be cut off
/// halfway.
const WAKE: Duration = Duration::from_secs(20);
/// The same without its memory.
const BOOT: Duration = Duration::from_secs(30);
pub(super) const BACKEND_CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// A validated dispatch request (see `service`).
pub struct ValidatedRequest {
    pub invocation_id: InvocationId,
    /// The offering a new orb is placed as. An existing orb keeps its own.
    pub offering_id: OfferingId,
    pub amp_endpoint: AmpEndpointId,
    pub amp_orb_id: AmpOrbId,
    pub action: ReqAction,
    pub env: PermittedGuestEnv,
    pub fingerprint: Option<String>,
    pub remaining_budget_ms: u64,
}

pub struct Exec {
    pub req: ValidatedRequest,
    pub resume_after_log_seq: u64,
    pub tx: EventTx,
}

pub enum Msg {
    Execute(Box<Exec>),
    Backend(BackendEvent),
    Reconciled {
        key: CommandKey,
        status: OperationStatus,
    },
    /// Orb states a host reported when it became available (see `reconcile_location`).
    OrbsReported {
        location: Location,
        orbs: Vec<ObservedOrb>,
        /// What they are, if asked for all of them.
        definitions: Vec<OrbDefinition>,
        /// When it was asked for them; None: it said so unasked.
        asked_ms: Option<u64>,
    },
    /// `orbd orb pause|delete`: a job for one orb, queued as if Amp had sent it.
    /// Refusals arrive on `tx` as an error, results as dispatch events.
    OperatorJob {
        amp_orb_id: AmpOrbId,
        job: OperatorJob,
        tx: EventTx,
    },
    /// The agents said what they have of an orb that is to be restored.
    RestoreVetted(
        Box<super::restore::Restore>,
        Vec<super::restore::Said>,
        Option<crate::backend::fleet::backup::Said>,
    ),
    /// `orbd orb move` (see `super::errand`).
    MoveOrb {
        amp_orb_id: AmpOrbId,
        to: AgentId,
        lose_processes: bool,
        change_pool: bool,
        reply: super::hosts::OrbReply,
    },
    /// `orbd agent drain` (see `super::draining`).
    DrainAgent(
        pb::DrainAgentRequest,
        oneshot::Sender<pb::DrainAgentResponse>,
    ),
    /// `orbd orb move --cancel`.
    CancelMove {
        amp_orb_id: AmpOrbId,
        reply: super::hosts::OrbReply,
    },
    /// What only this knows of what would start where; `orbs`: in the store.
    WouldWake {
        orbs: Vec<OrbId>,
        reply: oneshot::Sender<WouldWake>,
    },
    /// Whether the store has just shown the last version of `orb` whole, for `agent` (see
    /// `super::freeing`).
    Proven {
        orb: Box<OrbRecord>,
        agent: String,
        shown: std::result::Result<(), Unshown>,
    },
    /// Whether the store can bring back `orb`, which an operator gives up.
    Restorable {
        orb: Box<OrbRecord>,
        can: std::result::Result<bool, String>,
    },
    /// `orbd orb restore` (see `super::restore`).
    RestoreOrb {
        found: Box<crate::backend::fleet::backup::Found>,
        to: Option<AgentId>,
        though: super::restore::Though,
        reply: super::hosts::OrbReply,
    },
    /// `orbd orb locate` (see `super::found`).
    Locate {
        amp_orb_id: AmpOrbId,
        agent: AgentId,
        force: bool,
        /// Once the backup store was told that the orb is there: what came of that.
        said: Option<crate::backend::fleet::backup::Said>,
        reply: super::hosts::OrbReply,
    },
    HookFinished {
        hook: Hook,
        result: std::result::Result<(), String>,
    },
}

#[derive(Clone, Copy, Debug)]
pub enum OperatorJob {
    Pause,
    /// Only an orb asleep, with no job, for `min_asleep`; `None` (`--force`) deletes
    /// it whatever it is doing.
    Delete {
        min_asleep: Option<Duration>,
        /// One off the agents leaves its thread before it is deleted.
        give_up: bool,
    },
    /// An operator says that nothing is left of the given-up orb.
    DropGivenUp(OrbId),
}

pub struct Core {
    pub db: Db,
    /// What is asked now is for an operator to see: no host is to make room for it.
    pub(super) only_asks: bool,
    pub key: Arc<SecretKey>,
    pub epoch: u64,
    pub offerings: HashMap<OfferingId, Offering>,
    pub backends: HashMap<BackendId, Arc<dyn ComputeBackend>>,
    pub self_tx: mpsc::Sender<Msg>,
    subs: HashMap<InvocationId, EventTx>,
    /// What the store can bring back of orbs that an operator gives up; None: it is being asked.
    pub(super) restorable: HashMap<OrbId, Option<super::found::Restorable>>,
    /// The jobs that were told that they wait for the store, and when.
    pub(super) told_store: HashMap<InvocationId, Instant>,
    logs: LogStore,
    last_submit: HashMap<OperationId, Instant>,
    last_cancel: HashMap<OperationId, Instant>,
    last_reconcile: HashMap<OperationId, Instant>,
    /// Orbs an idle reclaim was attempted for, and when (retried at most hourly).
    last_reclaim: HashMap<OrbId, Instant>,
    /// When it last looked at the clock.
    clock: Option<super::clock::Look>,
    pub(super) policy: Policy,
    ticks: u64,
    started_ms: u64,
    waker: Option<Waker>,
    pub(super) freeing: super::freeing::Freeing,
    pub(super) pulls: super::pull::Pulls,
    pub(super) errands: HashMap<OrbId, super::errand::Errand>,
    /// Orbs that agents list and this database does not know, or has elsewhere.
    pub(super) unknown_orbs: HashMap<(Location, OrbId), super::found::Unknown>,
    /// The hosts that have listed all their orbs since this process started.
    pub(super) listed: HashSet<Location>,
    /// The hosts that are being asked for that list, now or again after a failure.
    listing: HashMap<Location, tokio::task::AbortHandle>,
    pub(super) backups: Option<crate::backend::fleet::backup::Handle>,
    /// At the start no queued job begins before the backup store has been read or this has come:
    /// the database may be an old one, and the store say that the orb is elsewhere by now.
    pub(super) hold_jobs: Option<Instant>,
    /// How the moves are, for operators; renewed every second.
    pub move_views: super::hosts::Views,
    /// The unknown orbs, likewise.
    pub unknown_views: super::found::Views,
}

/// Placement and lifecycle policy from the coordinator config.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Disk each running orb may still grow by, held free on its host.
    pub running_orb_disk_headroom: u64,
    /// Orbs asleep longer than this are deleted. None disables.
    pub idle_orb_ttl: Option<Duration>,
}

pub(super) enum Step {
    /// Request finished without a command; look at the next queued request.
    Finished,
    /// A command now occupies the orb.
    Started,
    Waiting,
}

pub(super) type Refusal = CommandFailure;

/// How long jobs wait at the start for the backup store: little of the 4 minutes they have.
pub(super) const HOLD_JOBS: Duration = Duration::from_secs(10);

/// A host that did not list its orbs is asked again after this long, doubling up to
/// [`LIST_RETRY_MAX`].
const LIST_RETRY: Duration = Duration::from_secs(1);
const LIST_RETRY_MAX: Duration = Duration::from_secs(30);

/// All orbs that the host at `location` has, every page of them ([`Msg::OrbsReported`]).
async fn list_orbs(
    backend: &dyn ComputeBackend,
    location: &Location,
) -> std::result::Result<Msg, BackendError> {
    let asked_ms = Some(unix_ms_now());
    let (mut orbs, mut page_token) = (Vec::new(), None);
    let mut definitions = Vec::new();
    loop {
        fail::fail_point!("coordinator::list_orbs", |_| Err(
            BackendError::Unavailable("injected failure".into())
        ));
        let query = ReconcileQuery {
            location: location.clone(),
            operations: vec![],
            orbs: vec![],
            page_token: page_token.take(),
        };
        let page = tokio::time::timeout(Duration::from_secs(10), backend.reconcile(query)).await;
        let page = page.map_err(|_| BackendError::Unavailable("no answer in time".into()))??;
        orbs.extend(page.orbs);
        definitions.extend(page.definitions);
        match page.next_page_token {
            Some(t) if !t.is_empty() => page_token = Some(t),
            _ => {
                return Ok(Msg::OrbsReported {
                    location: location.clone(),
                    orbs,
                    definitions,
                    asked_ms,
                });
            }
        }
    }
}

pub(super) fn refuse(code: FailureCode, message: impl Into<String>) -> Refusal {
    CommandFailure {
        code,
        message: message.into(),
    }
}

fn event(e: pb::dispatch_event::Event) -> pb::DispatchEvent {
    pb::DispatchEvent { event: Some(e) }
}

impl Core {
    pub fn new(
        db: Db,
        key: Arc<SecretKey>,
        epoch: u64,
        offerings: HashMap<OfferingId, Offering>,
        backends: HashMap<BackendId, Arc<dyn ComputeBackend>>,
        self_tx: mpsc::Sender<Msg>,
        policy: Policy,
    ) -> Self {
        Self {
            only_asks: false,
            waker: None,
            freeing: Default::default(),
            pulls: Default::default(),
            errands: HashMap::new(),
            unknown_orbs: HashMap::new(),
            listed: HashSet::new(),
            listing: HashMap::new(),
            backups: None,
            hold_jobs: None,
            move_views: Default::default(),
            unknown_views: Default::default(),
            db,
            key,
            epoch,
            offerings,
            backends,
            self_tx,
            subs: HashMap::new(),
            restorable: HashMap::new(),
            told_store: HashMap::new(),
            logs: LogStore::default(),
            last_submit: HashMap::new(),
            last_cancel: HashMap::new(),
            last_reconcile: HashMap::new(),
            last_reclaim: HashMap::new(),
            clock: None,
            policy,
            ticks: 0,
            started_ms: unix_ms_now(),
        }
    }

    pub fn with_waker(mut self, waker: Option<Waker>) -> Self {
        self.waker = waker;
        self
    }

    /// Recovery: re-submit every non-terminal command (same operation id, generation and
    /// absolute deadlines), reconcile uncertain ones, and re-evaluate every queue.
    pub async fn recover(&mut self) -> Result<()> {
        self.look_at_clock(unix_ms_now()).await?;
        let open = self.db.call(|c| store::open_commands(c)).await?;
        tracing::info!(commands = open.len(), "recovering non-terminal commands");
        for (cmd, _) in &open {
            self.submit_command(cmd.operation_id).await;
            if cmd.status != CmdStatus::Accepted || cmd.submitted_ms.is_some() {
                self.start_reconcile(cmd.operation_id);
            }
        }
        self.recover_trips().await?;
        self.recover_errands().await?;
        for (ep, orb) in self.db.call(|c| store::queue_keys(c)).await? {
            self.evaluate(&ep, &orb).await;
        }
        Ok(())
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<Msg>, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut held = tokio::time::interval(Duration::from_millis(100));
        held.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = held.tick(), if self.hold_jobs.is_some() => self.release_jobs().await,
                m = rx.recv() => match m {
                    Some(m) => self.handle(m).await,
                    None => break,
                },
                _ = tick.tick() => self.tick().await,
            }
        }
    }

    /// Begins the jobs that were held, once the store has been read or they waited long enough.
    async fn release_jobs(&mut self) {
        let read = self.backups.as_ref().is_none_or(|b| b.is_ready());
        if !read && self.hold_jobs.is_some_and(|until| Instant::now() < until) {
            return;
        }
        self.hold_jobs = None;
        if !read {
            tracing::warn!(
                "the backup store could not be read in {} s: jobs go on without it. If this \
                 database is an old one, an old copy of an orb may start",
                HOLD_JOBS.as_secs()
            );
        }
        match self.db.call(|c| store::queue_keys(c)).await {
            Ok(keys) => {
                for (ep, orb) in keys {
                    self.evaluate(&ep, &orb).await;
                }
            }
            // The next tick begins them.
            Err(e) => tracing::error!(error = %format!("{e:#}"), "reading the queue failed"),
        }
    }

    async fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::Execute(e) => {
                let tx = e.tx.clone();
                if let Err(err) = self.execute(*e).await {
                    tracing::error!(error = %format!("{err:#}"), "dispatch request failed");
                    let _ = tx
                        .send(Err(GrpcStatus::unavailable("coordinator internal error")))
                        .await;
                }
            }
            Msg::Backend(ev) => {
                if let Err(err) = self.backend_event(ev).await {
                    tracing::error!(error = %format!("{err:#}"), "applying backend event failed");
                }
            }
            Msg::Reconciled { key, status } => {
                if let Err(err) = self.reconciled(key, status).await {
                    tracing::error!(error = %format!("{err:#}"), "applying reconcile result failed");
                }
            }
            Msg::OrbsReported {
                location,
                orbs,
                definitions,
                asked_ms,
            } => {
                let at = location.clone();
                // These are all.
                self.unknown_orbs.retain(|(l, _), _| *l != location);
                let done = self.orbs_reported(location.clone(), orbs, asked_ms);
                match done.await {
                    Ok(()) => {
                        self.listed.insert(location);
                    }
                    Err(err) => {
                        tracing::error!(error = %format!("{err:#}"), "applying reported orb states failed");
                        self.reconcile_location(location, LIST_RETRY);
                    }
                }
                for d in definitions {
                    if let Some(u) = self.unknown_orbs.get_mut(&(at.clone(), d.id)) {
                        u.definition = Some(d);
                    }
                }
            }
            Msg::OperatorJob {
                amp_orb_id,
                job,
                tx,
            } => {
                if let Err(err) = self.operator_job(amp_orb_id, job, tx.clone()).await {
                    tracing::error!(error = %format!("{err:#}"), "operator orb job failed");
                    let _ = tx
                        .send(Err(GrpcStatus::unavailable("coordinator internal error")))
                        .await;
                }
            }
            Msg::DrainAgent(ask, reply) => match self.drain(ask).await {
                Ok(r) => drop(reply.send(r)),
                Err(err) => {
                    tracing::error!(error = %format!("{err:#}"), "draining an agent failed");
                }
            },
            Msg::MoveOrb {
                amp_orb_id,
                to,
                lose_processes,
                change_pool,
                reply,
            } => {
                let start = async {
                    match self.orb_named(&amp_orb_id).await? {
                        Ok(orb) => {
                            let start =
                                self.start_errand(orb, to, lose_processes, change_pool, reply);
                            start.await
                        }
                        Err(status) => {
                            let _ = reply.send(Err(status));
                            Ok(())
                        }
                    }
                };
                // An error drops `reply`, which its caller sees.
                if let Err(err) = start.await {
                    tracing::error!(error = %format!("{err:#}"), "moving an orb failed");
                }
            }
            Msg::RestoreOrb {
                found,
                to,
                though,
                reply,
            } => {
                let r = self.start_restore(*found, to, though, reply);
                if let Err(err) = r.await {
                    tracing::error!(error = %format!("{err:#}"), "restoring an orb failed");
                }
            }
            Msg::RestoreVetted(r, said, told) => {
                if let Err(err) = self.restore(*r, said, told).await {
                    tracing::error!(error = %format!("{err:#}"), "restoring an orb failed");
                }
            }
            Msg::Restorable { orb, can } => {
                self.restorable.insert(orb.id, Some((Instant::now(), can)));
                self.evaluate_orb(&orb).await;
            }
            Msg::Proven { orb, agent, shown } => {
                if let Err(err) = self.proven(*orb, agent, shown).await {
                    tracing::error!(error = %format!("{err:#}"), "deleting a copy failed");
                }
            }
            Msg::WouldWake { orbs, reply } => {
                let mut out = WouldWake::default();
                match self.all_droppable().await {
                    Ok(d) => out.droppable = d,
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "copies not counted as free space");
                    }
                }
                for id in orbs {
                    match self.would_wake(id).await {
                        Ok(Ok(())) => {}
                        Ok(Err(why)) => {
                            out.refused.insert(id, why);
                        }
                        Err(e) => {
                            tracing::warn!(orb = %id, error = %format!("{e:#}"), "not known whether an orb would wake");
                        }
                    }
                }
                let _ = reply.send(out);
            }
            Msg::CancelMove { amp_orb_id, reply } => {
                let r = match self.orb_named(&amp_orb_id).await {
                    Ok(Ok(orb)) if self.errands.contains_key(&orb.id) => {
                        let end = self.end_errand(orb.id, Err("it was cancelled".into()));
                        let r = end.await;
                        let m = format!("the move of {amp_orb_id} is over: it stays where it is");
                        let _ = reply.send(Ok(m));
                        r
                    }
                    Ok(Ok(_)) => {
                        let m = format!("{amp_orb_id} is not being moved");
                        let _ = reply.send(Err(GrpcStatus::failed_precondition(m)));
                        Ok(())
                    }
                    Ok(Err(status)) => {
                        let _ = reply.send(Err(status));
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                if let Err(err) = r {
                    tracing::error!(error = %format!("{err:#}"), "cancelling a move failed");
                }
            }
            Msg::Locate {
                amp_orb_id,
                agent,
                force,
                said,
                reply,
            } => {
                let r = self.locate(&amp_orb_id, &agent, force, said, reply);
                if let Err(err) = r.await {
                    tracing::error!(error = %format!("{err:#}"), "taking over an orb failed");
                }
            }
            Msg::HookFinished { hook, result } => {
                if let Some(w) = &mut self.waker {
                    w.finished(hook, result);
                }
            }
        }
    }

    // ---- dispatch requests ------------------------------------------------------------

    async fn execute(&mut self, e: Exec) -> Result<()> {
        let Exec {
            req: v,
            resume_after_log_seq,
            tx,
        } = e;
        let inv = v.invocation_id;
        if let Some(existing) = self.db.call(move |c| store::get_request(c, inv)).await? {
            return self.reattach(existing, resume_after_log_seq, tx).await;
        }
        let now = unix_ms_now();
        let due = Deadlines::from_remaining(v.action.budget(), now, v.remaining_budget_ms);
        let mut req = Req {
            invocation_id: inv,
            offering_id: v.offering_id.clone(),
            amp_endpoint: v.amp_endpoint.clone(),
            amp_orb_id: v.amp_orb_id.clone(),
            action: v.action.clone(),
            fingerprint: v.fingerprint.clone(),
            seq: 0,
            start_ms: due.start_ms,
            work_deadline_ms: due.work_ms,
            cleanup_deadline_ms: due.cleanup_ms,
            dispatch_deadline_ms: due.dispatch_ms,
            status: ReqStatus::Queued,
            operation_id: None,
            result: None,
        };

        // Identical spawn already running on this orb: attach, never extend its deadline.
        if let (ReqAction::Spawn { .. }, Some(fp)) = (&req.action, &req.fingerprint)
            && now < req.work_deadline_ms
        {
            let (ep, aid) = (req.amp_endpoint.clone(), req.amp_orb_id.clone());
            let active = self
                .db
                .call(
                    move |c| match store::get_orb_by_identity(c, ep.as_str(), aid.as_str())? {
                        Some(orb) => store::open_command(c, orb.id),
                        None => Ok(None),
                    },
                )
                .await?;
            if let Some(cmd) = active
                && cmd.action == Action::Spawn
                && cmd.fingerprint.as_deref() == Some(fp.as_str())
            {
                req.status = ReqStatus::Active;
                req.operation_id = Some(cmd.operation_id);
                let r = req.clone();
                self.db
                    .call(move |c| store::insert_request(c, &r, None))
                    .await?;
                self.subs.insert(inv, tx);
                self.announce_accepted(inv, cmd.operation_id, cmd.generation, true, 0);
                return Ok(());
            }
        }

        let sealed = matches!(req.action, ReqAction::Spawn { .. }).then(|| {
            (
                inv.to_string(),
                self.key.seal(&v.env.to_json(), inv.to_string().as_bytes()),
            )
        });
        let r = req.clone();
        self.db
            .call(move |c| store::insert_request(c, &r, sealed))
            .await?;
        crate::crash_point!("coordinator::request_persisted");
        self.subs.insert(inv, tx);
        self.evaluate(req.amp_endpoint.as_str(), req.amp_orb_id.as_str())
            .await;
        if let Some(r) = self.db.call(move |c| store::get_request(c, inv)).await?
            && r.status == ReqStatus::Queued
        {
            let pos = self.db.call(move |c| store::queue_position(c, &r)).await?;
            self.send_event(
                inv,
                event(pb::dispatch_event::Event::Queued(pb::DispatchQueued {
                    position: pos,
                })),
            );
        }
        Ok(())
    }

    async fn reattach(&mut self, req: Req, after: u64, tx: EventTx) -> Result<()> {
        let inv = req.invocation_id;
        match req.status {
            ReqStatus::Finished => {
                if let Some(op) = req.operation_id {
                    for chunk in self.logs.replay(op, after) {
                        if tx
                            .send(Ok(event(pb::dispatch_event::Event::Log(chunk))))
                            .await
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                }
                let res = req.result.unwrap_or_else(|| {
                    StoredResult::plain(Status::OutcomeUnknown, "request finished without a result")
                });
                let _ = tx
                    .send(Ok(event(pb::dispatch_event::Event::Result(res.to_pb()))))
                    .await;
            }
            ReqStatus::Queued => {
                let pos = self
                    .db
                    .call(move |c| store::queue_position(c, &req))
                    .await?;
                self.subs.insert(inv, tx);
                self.send_event(
                    inv,
                    event(pb::dispatch_event::Event::Queued(pb::DispatchQueued {
                        position: pos,
                    })),
                );
            }
            ReqStatus::Active => {
                let Some(op) = req.operation_id else {
                    return Ok(());
                };
                let cmd = self.db.call(move |c| store::get_command(c, op)).await?;
                self.subs.insert(inv, tx);
                if let Some(cmd) = cmd {
                    self.announce_accepted(inv, op, cmd.generation, false, after);
                }
            }
        }
        Ok(())
    }

    fn announce_accepted(
        &mut self,
        inv: InvocationId,
        op: OperationId,
        generation: u64,
        attached: bool,
        after: u64,
    ) {
        self.send_event(
            inv,
            event(pb::dispatch_event::Event::Accepted(pb::DispatchAccepted {
                operation_id: op.to_string(),
                generation,
                attached,
            })),
        );
        for chunk in self.logs.replay(op, after) {
            self.send_event(inv, event(pb::dispatch_event::Event::Log(chunk)));
        }
    }

    /// Best-effort delivery to a connected client. Disconnected clients are dropped;
    /// accepted work never depends on them.
    pub(super) fn send_event(&mut self, inv: InvocationId, ev: pb::DispatchEvent) {
        if let Some(tx) = self.subs.get(&inv)
            && let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(Ok(ev))
        {
            self.subs.remove(&inv);
        }
    }

    async fn notify_result(&mut self, inv: InvocationId, action: &str, result: &StoredResult) {
        metrics::counter!(
            "orbd_dispatch_requests_total",
            "action" => action.to_owned(),
            "status" => result.status.label()
        )
        .increment(1);
        if let Some(tx) = self.subs.remove(&inv) {
            let ev = Ok(event(pb::dispatch_event::Event::Result(result.to_pb())));
            // The result must not be lost to a momentarily full buffer.
            tokio::spawn(async move {
                let _ = tx.send(ev).await;
            });
        }
    }

    async fn finish_req(&mut self, req: &Req, result: StoredResult) -> Result<()> {
        let inv = req.invocation_id;
        let r = result.clone();
        let changed = self
            .db
            .call(move |c| store::finish_request(c, inv, &r))
            .await?;
        if changed {
            self.notify_result(inv, req.action.name(), &result).await;
        }
        Ok(())
    }

    // ---- queue evaluation -------------------------------------------------------------

    /// Starts, attaches or finishes queued requests for one orb identity, FIFO. Infra
    /// errors leave the queue untouched; the next tick retries.
    pub(super) async fn evaluate(&mut self, ep: &str, orb: &str) {
        loop {
            match self.evaluate_head(ep, orb).await {
                Ok(true) => continue,
                Ok(false) => break,
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "queue evaluation failed");
                    break;
                }
            }
        }
    }

    /// Returns true when another head should be examined.
    async fn evaluate_head(&mut self, ep: &str, orb: &str) -> Result<bool> {
        let (e, o) = (ep.to_owned(), orb.to_owned());
        let (queued, active) = self
            .db
            .call(move |c| {
                let q = store::queued_for(c, &e, &o)?;
                let active = match store::get_orb_by_identity(c, &e, &o)? {
                    Some(orb) => store::open_command(c, orb.id)?,
                    None => None,
                };
                Ok((q, active))
            })
            .await?;
        let Some(head) = queued.into_iter().next() else {
            return Ok(false);
        };
        if unix_ms_now() >= head.work_deadline_ms {
            self.finish_expired(&head).await?;
            return Ok(true);
        }
        if let Some(cmd) = active {
            if matches!(head.action, ReqAction::Spawn { .. })
                && cmd.action == Action::Spawn
                && head.fingerprint.is_some()
                && head.fingerprint == cmd.fingerprint
            {
                let (inv, op) = (head.invocation_id, cmd.operation_id);
                self.db
                    .call(move |c| store::attach_request(c, inv, op))
                    .await?;
                self.announce_accepted(inv, op, cmd.generation, true, 0);
                return Ok(true);
            }
            return Ok(false);
        }
        if self.hold_jobs.is_some() {
            self.say_store_awaited(&head);
            return Ok(false);
        }
        match self.start(&head).await? {
            Step::Finished => Ok(true),
            Step::Started | Step::Waiting => Ok(false),
        }
    }

    /// Finishes a queued request whose work deadline has passed.
    async fn finish_expired(&mut self, req: &Req) -> Result<()> {
        let r = req.clone();
        let message = match self.db.call(move |c| store::deleted_first(c, &r)).await? {
            None => match self.kept_by_the_store(req).await? {
                Some(why) => format!("deadline exceeded: {why}; nothing was started"),
                None => "deadline exceeded while queued; nothing was started".into(),
            },
            Some(false) => {
                "deadline exceeded while the thread's old orb was being deleted; no new \
                            one was started"
                    .into()
            }
            Some(true) => "deadline exceeded after the thread's old orb was deleted; no new one \
                           was started"
                .into(),
        };
        let result = StoredResult {
            status: Status::DeadlineExceeded,
            operation_id: None,
            outcome: None,
            outcome_known: true,
            message,
        };
        self.finish_req(req, result).await
    }

    pub(super) async fn finish_plain(
        &mut self,
        req: &Req,
        status: Status,
        msg: &str,
    ) -> Result<Step> {
        self.finish_req(req, StoredResult::plain(status, msg))
            .await?;
        Ok(Step::Finished)
    }

    pub(super) async fn finish_refused(
        &mut self,
        req: &Req,
        orb: Option<&OrbRecord>,
        r: Refusal,
    ) -> Result<Step> {
        let observed = orb
            .map(|o| o.observation.state.clone())
            .unwrap_or(OrbState::known(StableOrbState::Uncreated));
        let outcome = synthetic_outcome(observed, r);
        let code = outcome.result.as_ref().err().map(|f| f.code);
        let mut res =
            StoredResult::from_outcome(req.action.name(), OperationId::generate(), &outcome);
        res.operation_id = None;
        res.status = match code {
            Some(FailureCode::BackendUnavailable) => Status::Unavailable,
            Some(FailureCode::InvalidRequest) => Status::Invalid,
            Some(FailureCode::DeadlineExceeded) => Status::DeadlineExceeded,
            _ => Status::Failed,
        };
        self.finish_req(req, res).await?;
        Ok(Step::Finished)
    }

    /// Decides what the head request does now that its orb has no open command.
    async fn start(&mut self, head: &Req) -> Result<Step> {
        let (ep, aid) = (head.amp_endpoint.clone(), head.amp_orb_id.clone());
        let (mut orb, tomb) = self
            .db
            .call(move |c| {
                let orb = store::get_orb_by_identity(c, ep.as_str(), aid.as_str())?;
                let tomb = match &orb {
                    Some(o) => store::is_tombstoned(c, o.id)?,
                    None => false,
                };
                Ok((orb, tomb))
            })
            .await?;
        // An operator's job is for the orb it was checked against, not for one that a spawn
        // ahead of it in the queue put in its place.
        if let Some(o) = &orb
            && store::meant_for_another(head.fingerprint.as_deref(), o.id)
        {
            let msg = format!(
                "{}: the orb it was for is gone; the thread's new orb was left alone",
                head.action.name()
            );
            return self.finish_plain(head, Status::Succeeded, &msg).await;
        }
        if let Some(o) = &orb
            && let Some(step) = self.job_on_errand(head, o).await?
        {
            return Ok(step);
        }
        let state = orb.as_ref().map(|o| &o.observation.state);
        let stopped = |s: &OrbState| {
            matches!(
                s,
                OrbState::Known {
                    state: StableOrbState::Sleeping { .. }
                        | StableOrbState::DiskOnlyStopped { .. }
                        | StableOrbState::Uncreated
                        | StableOrbState::Deleted
                }
            )
        };
        match &head.action {
            ReqAction::Delete => {
                let Some(o) = &orb else {
                    self.forget_found(&head.amp_orb_id).await?;
                    return self
                        .finish_plain(head, Status::Succeeded, "delete: orb does not exist")
                        .await;
                };
                if state.is_some_and(|s| is_known(s, &StableOrbState::Deleted)) {
                    return self
                        .finish_plain(head, Status::Succeeded, "delete: orb already deleted")
                        .await;
                }
                if head.fingerprint == Some(store::by_operator(o.id))
                    && self.orb_host(&o.location, o).removed
                {
                    let o = o.clone();
                    return self.delete_left_behind(head, o).await;
                }
                // No host has it. Those with a copy are told to delete that, and the store what
                // became of it.
                if o.location.stored().is_some() {
                    let id = o.id;
                    self.db
                        .call(move |c| store::give_up_orb(c, id, None, unix_ms_now()))
                        .await?;
                    tracing::info!(orb = %id, amp_orb_id = %head.amp_orb_id, "deleted an orb in the store");
                    return self
                        .finish_plain(head, Status::Succeeded, "delete: orb deleted")
                        .await;
                }
            }
            ReqAction::Pause { snapshot_id, .. } => {
                if orb.is_none() {
                    return self
                        .finish_plain(head, Status::Succeeded, "pause: orb does not exist")
                        .await;
                }
                // A requested project snapshot still has to be published, so only a
                // plain pause of a stopped orb is a no-op. Not on Boat: that it stopped may be
                // what Boat said in passing, and one that runs there after all costs money.
                let on_boat =
                    (orb.as_ref()).is_some_and(|o| matches!(o.location, Location::External { .. }));
                let deleted = state.is_some_and(|s| is_known(s, &StableOrbState::Deleted));
                if snapshot_id.is_none() && state.is_some_and(stopped) && (!on_boat || deleted) {
                    return self
                        .finish_plain(head, Status::Succeeded, "pause: orb is already stopped")
                        .await;
                }
            }
            ReqAction::Resume => {
                let asleep = matches!(
                    state,
                    Some(OrbState::Known {
                        state: StableOrbState::Sleeping { .. }
                    })
                );
                if !asleep || tomb {
                    return self
                        .finish_plain(head, Status::Succeeded, "resume: orb is not asleep")
                        .await;
                }
            }
            ReqAction::Spawn { .. } => {
                let deleted = state.is_some_and(|s| is_known(s, &StableOrbState::Deleted));
                if let Some(o) = orb.as_ref().filter(|_| deleted)
                    && let Latest::No(r) = self.latest(o).await?
                {
                    // It was brought back since, and may run somewhere.
                    return self.finish_refused(head, Some(o), r).await;
                }
                if deleted || self.deleted_by_the_store(orb.as_ref()).await? {
                    // Amp resets an orb by deleting it and spawning the same ORB_ID again.
                    // The deleted incarnation never runs again; the spawn creates a new
                    // one (new internal id, fresh disk, fresh placement).
                    let old = orb.take().expect("deleted orb exists");
                    tracing::info!(orb = %old.id, amp_orb_id = %head.amp_orb_id, "spawn after delete: creating a new incarnation");
                    self.db.call(move |c| store::retire_orb(c, old.id)).await?;
                } else if tomb {
                    let old = orb.expect("a tombstoned orb exists");
                    return self.delete_old_first(head, old).await;
                }
            }
        }

        if orb.is_none()
            && let Some(why) = self.found_of(&head.amp_orb_id).await?
        {
            let r = refuse(FailureCode::BackendUnavailable, why);
            return self.finish_refused(head, None, r).await;
        }

        if head.action.starts()
            && let Some(o) = &orb
        {
            match self.latest(o).await? {
                Latest::Yes => {}
                // One that is on a host does not wait for the store.
                Latest::Asked if o.location.stored().is_none() => {}
                Latest::Asked => {
                    self.say_store_awaited(head);
                    return Ok(Step::Waiting);
                }
                Latest::No(r) => return self.finish_refused(head, Some(o), r).await,
            }
        }

        // An existing orb keeps the offering it was created as, whatever the job names
        // (a pause has no orb type; a thread's orb type or provider may have changed).
        // Only a new orb needs the job's offering.
        let mut offering = match &orb {
            Some(o) => {
                if o.offering_id != head.offering_id {
                    let (kept, asked) = (&o.offering_id, &head.offering_id);
                    if matches!(head.action, ReqAction::Spawn { .. }) {
                        tracing::info!(orb = %o.id, offering = %kept, requested = %asked, "orb keeps the type it was created as, though the spawn names another");
                    } else {
                        tracing::debug!(orb = %o.id, offering = %kept, requested = %asked, "orb keeps its offering");
                    }
                }
                None
            }
            None => match self.offerings.get(&head.offering_id).cloned() {
                Some(o) => Some(o),
                None => {
                    return self
                        .finish_plain(head, Status::Invalid, "unknown offering")
                        .await;
                }
            },
        };
        let spawn = matches!(head.action, ReqAction::Spawn { .. });
        // During and after the sleep command, the agent may still look available.
        if spawn
            && self.waker.as_ref().is_some_and(|w| w.holding())
            && self.on_fleet(orb.as_ref(), offering.as_ref(), false)
            && let Some(step) = self.hold(head, orb.as_ref(), None).await?
        {
            return Ok(step);
        }
        let mut report = PlacementReport::default();
        // An orb that never started has nothing on its host (its agent said so), so
        // nothing ties it there once that host will not take it: its spawn then places a
        // new incarnation like a new orb, away from every host that refused it. At once
        // when its agent refused it for a reason of its own the coordinator cannot see
        // (its image not allowed there), or kept refusing it for want of room; otherwise
        // only when the coordinator finds its host cannot take it now: no room, unable
        // to run it, or gone well beyond a restart ([`HOST_GONE`]) or removed. Never when
        // it was asked to wait (an image being prepared).
        let unstarted = match (&orb, spawn) {
            (Some(o), true) => {
                let (id, generation) = (o.id, o.last_issued_generation);
                self.db
                    .call(move |c| store::unstarted(c, id, generation))
                    .await?
            }
            _ => None,
        };
        let leaves = match (&unstarted, &orb) {
            (Some(_), Some(o)) => self.must_leave(head, o),
            _ => None,
        };
        let mut replaced: Option<(OrbRecord, String)> = None;
        // Asked before too: an agent may report its room while this plans without it.
        let may_come = |c: &Self, o: Option<&Offering>| o.is_some_and(|o| c.own_pool_may_come(o));
        let anew = orb.as_ref().and_then(|o| self.type_anew(head, o));
        let could_come = may_come(self, offering.as_ref().or(anew));
        let mut planned = None;
        // Nothing of it is on its host yet: where it may not start there, it is placed like a new
        // orb, or refused.
        if let (Some((why, o2)), Some(o)) = (leaves, &orb) {
            let p = match &o2 {
                Some(o2) => self.plan(head, Some(o2), None, &mut report, &[]).await?,
                None => {
                    report.wake_in_vain = true;
                    Err(refuse(
                        FailureCode::BackendUnavailable,
                        format!(
                            "{why}, and its orb type is no longer configured, so it has no other \
                             place{ASK_OPERATOR}"
                        ),
                    ))
                }
            };
            planned = Some(p.map(|mut p| {
                p.retire = Some((o.id, o.last_issued_generation));
                replaced = Some((o.clone(), why));
                offering = o2;
                p
            }));
        } else if let (Some(u), Some(o)) = (&unstarted, &orb)
            && let Some(why) = refused_for_good(u)
            && let Some((p, o2)) = self.replace_unstarted(head, o, &mut report).await?
        {
            replaced = Some((o.clone(), why));
            offering = Some(o2);
            planned = Some(Ok(p));
        }
        // The copy that an orb of the store starts from.
        let mut copy = None;
        if head.action.starts()
            && let Some(o) = orb.as_ref().filter(|o| o.location.stored().is_some())
        {
            match self.pull(head, o, &mut report).await? {
                Pulled::Copy(at) => copy = Some(at),
                Pulled::Step(step) => return Ok(step),
                Pulled::Refused(r) => planned = Some(Err(r)),
            }
        }
        let planned = match planned {
            Some(p) => p,
            None => {
                report.copy = copy;
                let p = self
                    .plan(head, offering.as_ref(), orb.as_ref(), &mut report, &[])
                    .await?;
                match (&p, &unstarted, &orb) {
                    (Err(r), Some(_), Some(o)) if self.host_cannot_take(r, &o.location) => {
                        match self.replace_unstarted(head, o, &mut report).await? {
                            Some((np, o2)) => {
                                replaced = Some((o.clone(), r.message.clone()));
                                offering = Some(o2);
                                Ok(np)
                            }
                            None => p,
                        }
                    }
                    _ => p,
                }
            }
        };
        if replaced.is_some() {
            orb = None;
        }
        if report.overflowed.is_some() && (could_come || may_come(self, offering.as_ref())) {
            return Ok(Step::Waiting);
        }
        // Nobody asks for this one again, and its host may not have come back to this process yet.
        if matches!(head.action, ReqAction::Resume)
            && self.settling()
            && planned
                .as_ref()
                .is_err_and(|r| r.code == FailureCode::BackendUnavailable)
        {
            return Ok(Step::Waiting);
        }
        let wakes =
            spawn && self.waker.is_some() && self.on_fleet(orb.as_ref(), offering.as_ref(), true);
        let planned = match (planned, &orb) {
            // The waker waits for its hosts itself.
            (Err(r), Some(o))
                if head.action.starts()
                    && !(wakes && r.code == FailureCode::BackendUnavailable) =>
            {
                match self.home_refuses(head, o, r).await? {
                    Some(r) => Err(r),
                    None => return Ok(Step::Waiting),
                }
            }
            (p, _) => p,
        };
        let plan = match planned {
            Ok(p) => p,
            Err(r)
                if wakes && r.code == FailureCode::BackendUnavailable && !report.wake_in_vain =>
            {
                return match self.hold(head, orb.as_ref(), Some(r.clone())).await? {
                    Some(step) => Ok(step),
                    None => self.finish_refused(head, orb.as_ref(), r).await,
                };
            }
            Err(r) => {
                if let Some(w) = &mut self.waker {
                    w.forget(head.invocation_id);
                }
                report.report(&head.amp_orb_id, false);
                return self.finish_refused(head, orb.as_ref(), r).await;
            }
        };
        if let Some((.., need)) = &plan.reservation {
            let (at, known) = match (&plan.to, &plan.new_orb, &orb) {
                (Some(at), ..) => (Some(at), Some(plan.orb_id)),
                (_, Some(new), _) => (Some(&new.location), None),
                (_, _, o) => (o.as_ref().map(|o| &o.location), Some(plan.orb_id)),
            };
            if let Some(at) = at.cloned()
                && self.make_room(&at, known, need.disk_bytes).await?
            {
                return Ok(Step::Waiting);
            }
        }
        if let Some(w) = &mut self.waker {
            w.forget(head.invocation_id);
        }
        let left = head.work_deadline_ms.saturating_sub(unix_ms_now());
        let needs = match orb.as_ref().map(|o| &o.observation.state) {
            Some(OrbState::Known {
                state: StableOrbState::Sleeping { .. },
            }) if report.loses.is_none() => WAKE,
            Some(OrbState::Known {
                state: StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. },
            }) => BOOT,
            _ => Duration::ZERO,
        };
        if spawn
            && let Some(o) = &orb
            && u128::from(left) < crate::wait(needs).as_millis()
        {
            let at = super::hosts::name(plan.to.as_ref().unwrap_or(&o.location));
            let m = format!(
                "the orb is on {at} now, but this job has only {} s left, too few to start it. \
                 It is unchanged: send the message again",
                left / 1000
            );
            let r = refuse(FailureCode::DeadlineExceeded, m);
            return self.finish_refused(head, orb.as_ref(), r).await;
        }
        let op = plan.operation_id;
        let p = plan;
        let (generation, orb_id) = (p.generation, p.orb_id);
        self.db.call(move |c| store::create_command(c, &p)).await?;
        crate::crash_point!("coordinator::command_committed");
        report.report(&head.amp_orb_id, true);
        let loses = report.loses.map(str::to_owned);
        for m in report.overflowed.take().into_iter().chain(loses) {
            self.send_progress(head.invocation_id, m);
        }
        if let Some((old, why)) = replaced {
            tracing::info!(orb = %old.id, new_orb = %orb_id, amp_orb_id = %head.amp_orb_id, location = ?old.location, reason = %why, "spawn of an orb that never started: placing it anew");
            metrics::counter!("orbd_unstarted_orbs_replaced_total").increment(1);
            self.cleanup_retired(Some(old.id)).await?;
        }
        self.announce_accepted(head.invocation_id, op, generation, false, 0);
        tracing::info!(operation = %op, orb = %orb_id, generation, action = head.action.name(), "command created");
        self.submit_command(op).await;
        Ok(Step::Started)
    }

    /// A spawn (`head`) of an orb whose delete failed. If Amp asked for that delete and the
    /// orb was not paused since ([`DeleteLeft::Finish`]), what is left of it is deleted
    /// first, and the spawn, still queued, then creates a new incarnation; never before
    /// the delete succeeded: the two would exist together. One delete per spawn
    /// ([`store::by_spawn`]); when that fails too, the spawn is refused. Any other orb may
    /// still be in use: it is left alone and the spawn refused.
    async fn delete_old_first(&mut self, head: &Req, old: OrbRecord) -> Result<Step> {
        let (id, amp) = (old.id, &head.amp_orb_id);
        let req = head.clone();
        let (failed, tried) = self
            .db
            .call(move |c| {
                Ok((
                    store::failed_delete(c, id)?,
                    store::deleted_first(c, &req)?.is_some(),
                ))
            })
            .await?;
        let why = &failed.why;
        let kept = match failed.left {
            DeleteLeft::Finish => None,
            DeleteLeft::PausedSince => Some("it was paused after that, so it may hold newer work"),
            DeleteLeft::NotAmps => Some("nothing says that Amp asked for that delete"),
        };
        let refusal = match kept {
            Some(kept) => Some(format!(
                "a delete of this thread's orb failed ({why}) and {kept}: orbd keeps the orb \
                 and starts no new one. See `orbd orb show {amp}`; once nothing on its disk is \
                 needed, `orbd orb delete --force {amp}` deletes it, and the thread's next \
                 message then starts a new orb"
            )),
            None if tried => Some(format!(
                "this thread's old orb could not be deleted ({why}), so no new one was \
                 started. The thread's next message tries again; see `orbd orb show {amp}`"
            )),
            None => None,
        };
        if let Some(message) = refusal {
            let r = refuse(FailureCode::OrbDeleted, message);
            return self.finish_refused(head, Some(&old), r).await;
        }
        // As in `start`: not on a host that is going to sleep, and one that sleeps is woken.
        let fleet = self.on_fleet(Some(&old), None, false);
        if fleet
            && self.waker.as_ref().is_some_and(|w| w.holding())
            && let Some(step) = self.hold(head, Some(&old), None).await?
        {
            return Ok(step);
        }
        // An invocation of its own: the spawn's stays queued, and keeps its secrets.
        let delete = Req {
            invocation_id: InvocationId::generate(),
            action: ReqAction::Delete,
            fingerprint: Some(store::by_spawn(head.invocation_id)),
            ..head.clone()
        };
        let mut report = PlacementReport::default();
        let plan = match self
            .plan(&delete, None, Some(&old), &mut report, &[])
            .await?
        {
            Ok(p) => p,
            Err(r) => {
                if fleet
                    && r.code == FailureCode::BackendUnavailable
                    && let Some(step) = self.hold(head, Some(&old), Some(r.clone())).await?
                {
                    return Ok(step);
                }
                return self.finish_refused(head, Some(&old), r).await;
            }
        };
        if let Some(w) = &mut self.waker {
            w.forget(head.invocation_id);
        }
        let op = plan.operation_id;
        tracing::info!(operation = %op, orb = %id, amp_orb_id = %amp, location = ?old.location, %why, "spawn after a failed delete: deleting the old orb first");
        self.db
            .call(move |c| store::create_command(c, &plan))
            .await?;
        crate::crash_point!("coordinator::old_orb_delete_committed");
        self.send_event(
            head.invocation_id,
            event(pb::dispatch_event::Event::Progress(pb::DispatchProgress {
                operation_id: op.to_string(),
                phase: "deleting".into(),
                message: format!(
                    "Amp deleted this thread's old orb, but that failed ({why}): deleting it \
                     now, then starting a new one"
                ),
            })),
        );
        self.submit_command(op).await;
        Ok(Step::Started)
    }

    /// Plans a new incarnation of `old`, an orb that never started, like a new orb
    /// (the job's orb type, else the one it was created as), away from every host that
    /// refused this Amp orb lately ([`REFUSALS_KEPT`]) if another fits; the plan
    /// retires `old` in the same transaction (see [`CreatePlan::retire`]). None, leaving
    /// `old` as it is, when no host takes it, when only hosts that refused it do, or
    /// when it was placed anew [`MAX_REPLACEMENTS`] times lately already.
    async fn replace_unstarted(
        &mut self,
        head: &Req,
        old: &OrbRecord,
        report: &mut PlacementReport,
    ) -> Result<Option<(CreatePlan, Offering)>> {
        let Some(offering) = self.type_anew(head, old).cloned() else {
            return Ok(None);
        };
        let (ep, amp) = (
            old.identity.amp_endpoint.to_string(),
            old.identity.amp_orb_id.to_string(),
        );
        let since = unix_ms_now().saturating_sub(REFUSALS_KEPT.as_millis() as u64);
        let mut avoid = self
            .db
            .call(move |c| store::refused_hosts(c, &ep, &amp, since))
            .await?;
        if avoid.len() >= MAX_REPLACEMENTS {
            tracing::debug!(orb = %old.id, amp_orb_id = %old.identity.amp_orb_id, "placed anew too often lately; staying where it is");
            return Ok(None);
        }
        avoid.push(old.location.clone());
        let mut placed = PlacementReport::default();
        let plan = self.plan(head, Some(&offering), None, &mut placed, &avoid);
        let Ok(mut p) = plan.await? else {
            return Ok(None);
        };
        if p.new_orb
            .as_ref()
            .is_none_or(|n| avoid.iter().any(|a| same_host(a, &n.location)))
        {
            return Ok(None);
        }
        p.retire = Some((old.id, old.last_issued_generation));
        *report = placed;
        Ok(Some((p, offering)))
    }

    /// The thread lets go of `orb`, off the agents, at once; orbd goes on deleting it there.
    async fn give_up(&mut self, orb: OrbRecord) -> Result<String> {
        let o = orb.clone();
        let waiting = self
            .db
            .call(move |c| store::leave_orb(c, &o, unix_ms_now()))
            .await?;
        for req in waiting {
            let failed = StoredResult::plain(Status::Failed, "an operator gave the orb up");
            self.finish_req(&req, failed).await?;
        }
        self.cleanup_retired(Some(orb.id)).await?;
        let identity = &orb.identity;
        self.evaluate(identity.amp_endpoint.as_str(), identity.amp_orb_id.as_str())
            .await;
        Ok(format!(
            "its thread has lost its files, and starts an empty orb with its next message. {}",
            left_on(orb.location.backend_id())
        ))
    }

    /// The orbs of `amp` that were given up, and are not known to be deleted.
    pub(super) async fn given_up(&self, amp: &AmpOrbId) -> Result<Vec<store::RetiredUndeleted>> {
        let mut all = self.db.call(|c| store::retired_undeleted(c)).await?;
        all.retain(|o| o.off_agents() && o.amp_orb_id == amp.as_str());
        Ok(all)
    }

    /// Takes a given-up orb off the list, on an operator's word that nothing is left of it.
    async fn drop_given_up(&mut self, id: OrbId) -> Result<String> {
        if let Some(cmd) = self.db.call(move |c| store::open_command(c, id)).await? {
            let key = CommandKey {
                operation_id: cmd.operation_id,
                orb_id: id,
                generation: cmd.generation,
            };
            let r = refuse(FailureCode::Cancelled, "an operator dropped the orb");
            let gone = OrbState::known(StableOrbState::Deleted);
            let outcome = synthetic_outcome(gone, r);
            self.complete(key, outcome, End::Unanswered).await?;
        }
        self.db
            .call(move |c| store::drop_given_up(c, id, unix_ms_now()))
            .await?;
        tracing::warn!(orb = %id, "an operator says that nothing is left of a given-up orb; orbd no longer tries to delete it");
        Ok("orbd no longer tries to delete it, and `orbd status` no longer lists it".into())
    }

    /// The type that `old`, which never started, gets if it is placed anew for `head`.
    fn type_anew(&self, head: &Req, old: &OrbRecord) -> Option<&Offering> {
        let ids = [&head.offering_id, &old.offering_id];
        ids.into_iter().find_map(|id| self.offerings.get(id))
    }

    /// Why `old`, which never started, may not start where it is, and the type it gets
    /// elsewhere, if that still exists: it is outside its type's pool, or its host is closed.
    fn must_leave(&self, head: &Req, old: &OrbRecord) -> Option<(String, Option<Offering>)> {
        if let Some((why, offering)) = self.outside_pool(head, old) {
            return Some((why, Some(offering)));
        }
        let closed = self.closed(&old.location)?;
        let why = format!("its agent is {closed}");
        Some((why, self.type_anew(head, old).cloned()))
    }

    /// Why `old`, which never started, may not start where it is, and the type it gets
    /// elsewhere: its host, or its type, is in another pool by now. Not while the pool of its
    /// host is not known.
    fn outside_pool(&self, head: &Req, old: &OrbRecord) -> Option<(String, Offering)> {
        let offering = self.type_anew(head, old)?;
        let backend = self.backends.get(old.location.backend_id())?;
        let why = outside_pool(offering, backend.pool(&old.location))?;
        Some((why, offering.clone()))
    }

    /// Whether the coordinator's refusal `r` of an orb at `location` says that host
    /// cannot take it now: no room or unable to run it, or gone (disconnected) well
    /// beyond a restart ([`HOST_GONE`]) or removed. Not while it restarts or drains.
    pub(super) fn host_cannot_take(&self, r: &Refusal, location: &Location) -> bool {
        match r.code {
            FailureCode::InsufficientMemory
            | FailureCode::InsufficientDisk
            | FailureCode::QuotaExceeded
            | FailureCode::UnsupportedCapability => true,
            FailureCode::BackendUnavailable => self
                .backends
                .get(location.backend_id())
                .and_then(|b| b.host_absence(location))
                .is_some_and(|gone| gone >= HOST_GONE),
            _ => false,
        }
    }

    /// Tells the old host of each orb that never started and was placed anew (retired,
    /// its delete not done; `only` that one) to delete what it recorded of it: an
    /// agent's row and receipt, or a Boat sandbox whose create response was lost. Only
    /// while that host is available, so no command piles up for one that is gone; again
    /// after [`CLEANUP_EVERY`], doubling, at most [`CLEANUP_ATTEMPTS`] times. A host that
    /// answers it cannot run the orb created nothing of it: done
    /// ([`store::retired_undeleted`]).
    async fn cleanup_retired(&mut self, only: Option<OrbId>) -> Result<()> {
        let orbs = self.db.call(|c| store::retired_undeleted(c)).await?;
        let now = unix_ms_now();
        for orb in orbs {
            // At once after a start: what kept orbd from it may have been put right.
            let last = orb.last_attempt_ms;
            let last = last.filter(|t| !orb.off_agents() || *t >= self.started_ms);
            let due = match only {
                Some(id) => id == orb.id,
                None => cleanup_due(orb.attempts, last, now, orb.off_agents()),
            };
            if orb.busy || !due {
                continue;
            }
            let Some(backend) = self.backends.get(orb.location.backend_id()).cloned() else {
                continue;
            };
            let cands = self
                .candidates(
                    &backend,
                    PlacementRequest {
                        target: orb.target.clone(),
                        resources: orb.resources,
                        existing: Some(orb.location.clone()),
                        project_snapshot: None,
                    },
                    None,
                )
                .await;
            let available = cands.is_some_and(|v| {
                v.iter().any(|c| {
                    c.location == orb.location && c.availability == Availability::Available
                })
            });
            if !available {
                continue;
            }
            let due = Deadlines::from_start(JobBudget::STANDARD, now);
            let mut plan = CreatePlan {
                invocation_id: InvocationId::generate(),
                new_orb: None,
                orb_id: orb.id,
                prev_generation: orb.last_issued_generation,
                generation: orb.last_issued_generation + 1,
                operation_id: OperationId::generate(),
                to: None,
                action: Action::Delete,
                command_digest: String::new(),
                fingerprint: None,
                work_deadline_ms: due.work_ms,
                cleanup_deadline_ms: due.cleanup_ms,
                reservation: None,
                tombstone: None,
                sealed: None,
                retire: None,
            };
            plan.command_digest = command_digest(&plan, &orb.spec_digest);
            let op = plan.operation_id;
            tracing::info!(orb = %orb.id, amp_orb_id = %orb.amp_orb_id, location = ?orb.location, attempt = orb.attempts + 1, "deleting a retired orb where it was");
            self.db
                .call(move |c| store::create_command(c, &plan))
                .await?;
            self.submit_command(op).await;
        }
        Ok(())
    }

    /// `spill`: a new orb also counts when a spill target is on the agents.
    fn on_fleet(&self, orb: Option<&OrbRecord>, offering: Option<&Offering>, spill: bool) -> bool {
        let fleet = |o: &Offering| o.backend_id.as_str() == FLEET_BACKEND;
        match (orb, offering) {
            (Some(o), _) => !matches!(o.location, Location::External { .. }),
            (None, Some(o)) => {
                fleet(o)
                    || spill
                        && o.spill_to
                            .iter()
                            .filter_map(|id| self.offerings.get(id))
                            .any(fleet)
            }
            (None, None) => false,
        }
    }

    /// Set if an operator closed the host at `at`: no orb goes there. The one place that decides
    /// so, for new orbs and for moves; orbs that are there do not ask.
    pub(super) fn closed(&self, at: &Location) -> Option<Closed> {
        self.backends.get(at.backend_id())?.closed(at)
    }

    /// `refusal`: placement found no host. None: carry on as without `wake:`.
    pub(super) async fn hold(
        &mut self,
        head: &Req,
        orb: Option<&OrbRecord>,
        refusal: Option<Refusal>,
    ) -> Result<Option<Step>> {
        let Some(w) = &mut self.waker else {
            return Ok(None);
        };
        let inv = head.invocation_id;
        let (hold, note) = w.hold(inv, refusal.is_some());
        if let Some(message) = note {
            self.send_event(
                inv,
                event(pb::dispatch_event::Event::Progress(pb::DispatchProgress {
                    operation_id: String::new(),
                    phase: "waking".into(),
                    message,
                })),
            );
        }
        match (hold, refusal) {
            (Hold::Wait, _) => Ok(Some(Step::Waiting)),
            (Hold::GiveUp(why), Some(mut r)) => {
                // Before whom to ask, which ends it.
                let end = r.message.rfind(ASK_OPERATOR).unwrap_or(r.message.len());
                r.message.insert_str(end, &format!("; {why}"));
                Ok(Some(self.finish_refused(head, orb, r).await?))
            }
            _ => Ok(None),
        }
    }

    /// `orb`: what they are for, if it is not new. Copies of others that may go count as free.
    pub(super) async fn candidates(
        &self,
        backend: &Arc<dyn ComputeBackend>,
        req: PlacementRequest,
        orb: Option<OrbId>,
    ) -> Option<Vec<PlacementCandidate>> {
        match tokio::time::timeout(BACKEND_CALL_TIMEOUT, backend.candidates(req)).await {
            Ok(Ok(mut v)) => {
                for c in &mut v {
                    match self.droppable(&c.location, orb).await {
                        Ok(n) => c.gains(n),
                        Err(e) => {
                            tracing::warn!(error = %format!("{e:#}"), "copies not counted as free space");
                        }
                    }
                }
                Some(v)
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "placement candidates failed");
                None
            }
            Err(_) => {
                tracing::warn!("placement candidates timed out");
                None
            }
        }
    }

    pub(super) async fn pool_used(
        &self,
        cand: &PlacementCandidate,
        exclude: Option<OrbId>,
    ) -> Result<store::PoolUse> {
        let (b, p) = (
            cand.location.backend_id().to_string(),
            cand.capacity_pool.clone(),
        );
        let mut used = self
            .db
            .call(move |c| store::pool_used(c, &b, &p, exclude))
            .await?;
        used.held = plus(used.held, self.arriving(&cand.location, exclude));
        Ok(used)
    }

    /// How busy a host is, and would be with an orb of `vcpus` more, if that is known: what it
    /// reported, and that orb and those which that report cannot show yet, as if they used all
    /// of their vCPUs. So several orbs started at once do not all go to the host that was the
    /// least busy before, and a small host is not taken for as good as a large one.
    async fn load(&self, cand: &PlacementCandidate, vcpus: u32) -> Result<Option<Load>> {
        let Some(report) = cand.load else {
            return Ok(None);
        };
        let (b, p) = (
            cand.location.backend_id().to_string(),
            cand.capacity_pool.clone(),
        );
        let now = unix_ms_now();
        let started = self
            .db
            .call(move |c| store::vcpus_not_seen(c, &b, &p, LOAD_WINDOW, now))
            .await?;
        let arriving = self.arriving(&cand.location, None).vcpus;
        let busy = |vcpus: u32| {
            let unseen = started + f64::from(arriving + vcpus);
            let percent = unseen * 100.0 / f64::from(report.threads.max(1));
            report.busy_percent.saturating_add(percent as u32)
        };
        Ok(Some(Load {
            now: busy(0),
            with_orb: busy(vcpus),
        }))
    }

    /// What a running orb of `spec` reserves on its host. Disk is headroom, not the disk
    /// size: room to grow (at most to its size) plus, for memory-preserving sleep, its
    /// next memory checkpoint. What it has already written is in the host's free space.
    fn demand(&self, spec: &SpecTemplate) -> Resources {
        demand(&self.policy, spec)
    }

    /// Admission: choose/verify the location and build the atomic creation plan.
    /// `report`: what to report once the command is committed or the spawn refused.
    /// `avoid`: for a new orb, hosts to place it away from if another fits.
    async fn plan(
        &mut self,
        head: &Req,
        offering: Option<&Offering>,
        orb: Option<&OrbRecord>,
        report: &mut PlacementReport,
        avoid: &[Location],
    ) -> Result<std::result::Result<CreatePlan, Refusal>> {
        let op = OperationId::generate();
        let digest_fp = head.fingerprint.clone();
        let mut plan = CreatePlan {
            invocation_id: head.invocation_id,
            new_orb: None,
            orb_id: OrbId::generate(),
            prev_generation: 0,
            generation: 1,
            operation_id: op,
            to: None,
            action: Action::Spawn,
            command_digest: String::new(),
            fingerprint: digest_fp,
            work_deadline_ms: head.work_deadline_ms,
            cleanup_deadline_ms: head.cleanup_deadline_ms,
            reservation: None,
            tombstone: None,
            sealed: None,
            retire: None,
        };
        plan.action = match &head.action {
            ReqAction::Spawn { .. } => Action::Spawn,
            ReqAction::Resume => Action::Resume,
            ReqAction::Pause {
                snapshot_id,
                keep_running,
            } => Action::Pause {
                keep_running: *keep_running,
                publish_snapshot: snapshot_id
                    .as_deref()
                    .map(ProjectSnapshotKey::from_external),
            },
            ReqAction::Delete => Action::Delete,
        };
        if matches!(head.action, ReqAction::Delete) {
            plan.tombstone = Some((head.amp_endpoint.to_string(), head.amp_orb_id.to_string()));
        }

        match orb {
            Some(orb) => {
                let starts = head.action.starts();
                // An orb of the store starts from the copy that was chosen ([`Core::pull`]).
                let cand = match (orb.location.stored(), &report.copy) {
                    (Some(v), None) => self.at_a_copy(orb, v).await?,
                    (Some(_), Some(at)) => self.room_at(orb, at, starts).await?,
                    (None, _) => self.room_at(orb, &orb.location, starts).await?,
                };
                let cand = match cand {
                    Ok(c) => c,
                    Err(r) => return Ok(Err(r)),
                };
                if orb.location.stored().is_some() {
                    plan.to = Some(cand.location.clone());
                }
                if starts {
                    plan.reservation = Some((
                        cand.location.backend_id().to_string(),
                        cand.capacity_pool.clone(),
                        self.demand(&orb.spec.template),
                    ));
                }
                plan.orb_id = orb.id;
                plan.prev_generation = orb.last_issued_generation;
                plan.generation = orb.last_issued_generation + 1;
                plan.command_digest = command_digest(&plan, &orb.spec_digest);
                if let Some(s) = self.seal_for(head, op).await? {
                    plan.sealed = Some(s);
                } else if matches!(head.action, ReqAction::Spawn { .. }) {
                    return Ok(Err(refuse(
                        FailureCode::SecretUnavailable,
                        "queued secrets unavailable",
                    )));
                }
                Ok(Ok(plan))
            }
            None => {
                let ReqAction::Spawn {
                    image_ref,
                    snapshot_id,
                } = &head.action
                else {
                    // pause/delete of an unknown orb was handled as a no-op earlier
                    return Ok(Err(refuse(
                        FailureCode::InvalidRequest,
                        "orb does not exist",
                    )));
                };
                let offering = offering.expect("a new orb's offering was looked up");
                let snap_key = snapshot_id
                    .as_deref()
                    .map(ProjectSnapshotKey::from_external);
                // The offering's own hosts first, then its spill_to offerings in order.
                let mut seen = Seen::default();
                let mut overflowed = None;
                let mut placed = self
                    .place_new(offering, snap_key.as_ref(), &mut seen, avoid, None)
                    .await?;
                if let Err(first) = &placed {
                    let mut tried = Vec::new();
                    for id in &offering.spill_to {
                        let Some(target) = self.offerings.get(id).cloned() else {
                            continue;
                        };
                        seen.guest = target.pool != offering.pool;
                        match self
                            .place_new(&target, snap_key.as_ref(), &mut seen, avoid, None)
                            .await?
                        {
                            Ok(p) => {
                                tracing::info!(
                                    offering = %offering.id,
                                    spill_to = %target.id,
                                    amp_orb_id = %head.amp_orb_id,
                                    reason = %first.message,
                                    "spilling a new orb"
                                );
                                overflowed = (seen.guest)
                                    .then(|| overflows(&p.0.location, &target.pool, first));
                                metrics::counter!("orbd_spills_total", "offering" => offering.id.to_string(), "to" => target.id.to_string()).increment(1);
                                placed = Ok(p);
                                break;
                            }
                            Err(r) => tried.push(format!("{}: {}", target.id, r.message)),
                        }
                    }
                    if let Err(first) = &mut placed
                        && !tried.is_empty()
                    {
                        first.message = format!("{}; spill: {}", first.message, tried.join("; "));
                    }
                }
                let (chosen, demand, template) = match placed {
                    Ok(p) => p,
                    Err(mut r) => {
                        report.wake_in_vain = seen.closed && !seen.may_come;
                        if seen.ask_operator {
                            r.message.push_str(ASK_OPERATOR);
                        }
                        return Ok(Err(r));
                    }
                };
                let snapshot_placement = snap_key.as_ref().map(|k| SnapshotReport {
                    placement: SnapshotPlacement::of(
                        chosen.has_project_snapshot,
                        chosen.capabilities.project_snapshots != SnapshotCapability::Unsupported,
                        !seen.holders.is_empty(),
                        seen.holder_passed_over,
                    ),
                    fetches: chosen.can_fetch_snapshot && !chosen.has_project_snapshot,
                    snapshot: k.as_str().get(..12).unwrap_or(k.as_str()).to_owned(),
                    host: chosen.capacity_pool.clone(),
                    holders: seen.holders_said(),
                });
                let initial_disk = match &snap_key {
                    // The agent fetches it if it has to.
                    Some(k) if chosen.has_project_snapshot || chosen.can_fetch_snapshot => {
                        InitialDiskSource::ProjectSnapshot {
                            snapshot: ProjectSnapshotRef { key: k.clone() },
                            image_ref: image_ref.clone(),
                        }
                    }
                    _ => InitialDiskSource::Image {
                        image_ref: image_ref.clone(),
                    },
                };
                let spec = OrbSpec {
                    template,
                    initial_disk,
                };
                let spec_digest = spec.digest();
                let orb_id = OrbId::generate();
                plan.orb_id = orb_id;
                plan.generation = 1;
                plan.new_orb = Some(OrbRecord {
                    id: orb_id,
                    identity: OrbIdentity {
                        amp_endpoint: head.amp_endpoint.clone(),
                        amp_orb_id: head.amp_orb_id.clone(),
                    },
                    offering_id: offering.id.clone(),
                    spec,
                    spec_digest: spec_digest.clone(),
                    location: chosen.location.clone(),
                    last_issued_generation: 1,
                    observation: VersionedObservation {
                        state: OrbState::known(StableOrbState::Uncreated),
                        generation: 0,
                        observed_at_unix_ms: unix_ms_now(),
                    },
                });
                plan.reservation = Some((
                    chosen.location.backend_id().to_string(),
                    chosen.capacity_pool.clone(),
                    demand,
                ));
                plan.command_digest = command_digest(&plan, &spec_digest);
                match self.seal_for(head, op).await? {
                    Some(s) => plan.sealed = Some(s),
                    None => {
                        return Ok(Err(refuse(
                            FailureCode::SecretUnavailable,
                            "queued secrets unavailable",
                        )));
                    }
                }
                *report = PlacementReport {
                    snapshot: snapshot_placement,
                    overflowed,
                    ..Default::default()
                };
                Ok(Ok(plan))
            }
        }
    }

    /// Whether `orb` can run a command at `at`; for one that `starts` it, whether it has room
    /// there: the host, or why not.
    pub(super) async fn room_at(
        &self,
        orb: &OrbRecord,
        at: &Location,
        starts: bool,
    ) -> Result<std::result::Result<PlacementCandidate, Refusal>> {
        // An existing orb lives on its own backend, which differs from the
        // offering's when the orb was spilled.
        let Some(backend) = self.backends.get(at.backend_id()).cloned() else {
            return Ok(Err(refuse(
                FailureCode::BackendUnavailable,
                super::not_configured(at.backend_id()),
            )));
        };
        let template = &orb.spec.template;
        let docker = ExecutionTarget::Fleet {
            runtime: RuntimeKind::Docker,
        };
        if starts && template.target == docker {
            return Ok(Err(refuse(
                FailureCode::UnsupportedCapability,
                "this orb ran in a Docker container, and orbd no longer runs those: it cannot start",
            )));
        }
        let cands = self
            .candidates(
                &backend,
                PlacementRequest {
                    target: template.target.clone(),
                    resources: template.resources,
                    existing: Some(at.clone()),
                    project_snapshot: None,
                },
                Some(orb.id),
            )
            .await;
        let cand = cands.and_then(|v| {
            v.into_iter()
                .find(|c| c.location == *at && c.availability == Availability::Available)
        });
        let Some(cand) = cand else {
            return Ok(Err(refuse(
                FailureCode::BackendUnavailable,
                format!("the orb's host {} is unavailable", super::hosts::name(at)),
            )));
        };
        // An orb with restricted egress never starts where it would run open
        // (e.g. its agent was downgraded); its agent refuses it as well.
        if starts
            && template.requirements.egress.is_some()
            && cand.capabilities.egress_policy != crate::model::Support::Supported
        {
            return Ok(Err(refuse(
                FailureCode::UnsupportedCapability,
                "the orb's host does not enforce restricted egress, which its orb type \
                 has (egress)",
            )));
        }
        if starts {
            // A running orb already holds its reservation; re-spawning it (a
            // bootstrap retry) needs nothing new.
            let running = matches!(orb.observation.state.last_known(), StableOrbState::Running);
            if !running {
                // Checked net of what its wake frees (`wake_demand`); once
                // running it reserves its whole demand, that room being then
                // free space held for its next checkpoint.
                let release = backend.wake_releases(at).remove(&orb.id);
                let need = wake_demand(&self.policy, template, &orb.observation.state, release);
                let used = self.pool_used(&cand, Some(orb.id)).await?;
                let short = shortfalls(&cand, &used, need);
                self.note_lack(&cand.location, &short, need);
                if let Some(first) = short.first() {
                    return Ok(Err(refuse(
                        first.0,
                        format!(
                            "the orb's host lacks capacity to run it: {}",
                            describe(&short)
                        ),
                    )));
                }
            }
        }
        Ok(Ok(cand))
    }

    /// Places a new orb of `offering` on one of its backend's hosts (of the agents, one in
    /// the offering's pool): the chosen candidate, what the orb reserves there, and the spec
    /// template it runs with. Notes in `seen` what kept hosts from taking it. `only`: for an orb
    /// that is not new.
    pub(super) async fn place_new(
        &self,
        offering: &Offering,
        snap_key: Option<&ProjectSnapshotKey>,
        seen: &mut Seen,
        avoid: &[Location],
        only: Option<&Only>,
    ) -> Result<std::result::Result<(PlacementCandidate, Resources, SpecTemplate), Refusal>> {
        let Some(backend) = self.backends.get(&offering.backend_id).cloned() else {
            return Ok(Err(refuse(
                FailureCode::BackendUnavailable,
                "backend not configured",
            )));
        };
        let cands = self
            .candidates(
                &backend,
                PlacementRequest {
                    target: offering.spec.target.clone(),
                    resources: offering.spec.resources,
                    existing: None,
                    project_snapshot: snap_key.cloned(),
                },
                only.map(|o| o.orb),
            )
            .await;
        let Some(cands) = cands else {
            return Ok(Err(refuse(
                FailureCode::BackendUnavailable,
                "no available host can run this offering (the backend did not list its hosts)",
            )));
        };
        for c in cands.iter().filter(|c| c.has_project_snapshot) {
            seen.holders.entry(c.capacity_pool.clone()).or_default();
        }
        let all = cands.len();
        let cands: Vec<_> = cands
            .into_iter()
            .filter(|c| c.pool.as_ref() == Some(&offering.pool))
            .collect();
        // Nothing is said of pools where nobody named one.
        let pool = Some(&offering.pool).filter(|p| !p.is_default() || cands.len() < all);
        // From here on closed ones are no hosts: they are only said to be closed.
        let able = |c: &PlacementCandidate| c.capabilities.check(&offering.spec).is_empty();
        let is_closed = |at: &Location| {
            let closed = self.closed(at)?;
            Some(closed.refusal(&super::hosts::name(at)))
        };
        let mut closed = Vec::new();
        let cands: Vec<_> = cands
            .into_iter()
            .filter(|c| match is_closed(&c.location) {
                Some(why) => {
                    closed.extend(able(c).then_some(why));
                    false
                }
                None => true,
            })
            .collect();
        let available: Vec<PlacementCandidate> = cands
            .iter()
            .filter(|c| {
                c.availability == Availability::Available
                    && able(c)
                    && only.is_none_or(|o| o.hosts.contains(&c.location))
            })
            .cloned()
            .collect();
        if only.is_some() && available.is_empty() {
            return Ok(Err(refuse(
                FailureCode::BackendUnavailable,
                "no host is there that can fetch it and run it",
            )));
        }
        if available.is_empty() {
            // Which pool these are in, and what they can run, is not known.
            let hosts = backend.orb_hosts(&offering.spec.target);
            seen.closed |= !closed.is_empty();
            seen.may_come |=
                cands.iter().any(able) || hosts.iter().any(|(_, h)| !h.removed && !h.connected);
            let mut unheard = Vec::new();
            let mut unsure = Vec::new();
            for (at, _) in hosts
                .into_iter()
                .filter(|(_, h)| !h.removed && h.pool.is_none())
            {
                let name = super::hosts::name(&at);
                let so = if pool.is_some() {
                    ", pool not known: it"
                } else {
                    ", and"
                };
                if self.closed(&at).is_some() {
                    unsure.push(format!(
                        "{name} is closed{so} has not connected since the coordinator started"
                    ));
                } else if pool.is_some() {
                    unheard.push(name);
                }
            }
            seen.ask_operator |= pool.is_some() || !(closed.is_empty() && unsure.is_empty());
            let mut why = Vec::new();
            if !closed.is_empty() && unheard.is_empty() && !cands.iter().any(able) {
                why.push(format!(
                    "every connected agent{} that can run this offering is closed ({})",
                    in_pool(pool),
                    closed.join("; ")
                ));
            } else {
                why.push(no_host_message(&offering.spec, &cands, pool, &unheard));
                why.append(&mut closed);
            }
            why.append(&mut unsure);
            return Ok(Err(refuse(FailureCode::BackendUnavailable, why.join("; "))));
        }
        let mut demand = self.demand(&offering.spec);
        demand.disk_bytes = demand
            .disk_bytes
            .saturating_add(only.map_or(0, |o| o.disk_bytes));
        let mut fitting: Vec<Fit> = Vec::new();
        let mut refusals: Vec<(String, Vec<(FailureCode, String)>)> = Vec::new();
        let mut lacking = Vec::new();
        let short_too = only.is_some_and(|o| o.short_too);
        for mut cand in available {
            if let Some(m) = cand.memory.as_mut().filter(|_| short_too) {
                m.available_bytes = m.for_wakes_bytes;
            }
            let used = self.pool_used(&cand, None).await?;
            let mut short = shortfalls(&cand, &used, demand);
            if short.is_empty() && seen.guest {
                short = self.short_for_its_own(&cand, &used, demand).await?;
            }
            if cand.short && !short_too {
                let why = "memory: the host is short of it, and gets no orbs until that is over";
                short.push((FailureCode::InsufficientMemory, why.into()));
            }
            if short.is_empty() {
                let room = match only {
                    // It is a wake itself.
                    Some(_) => Resources::default(),
                    None => self.wake_room(&backend, &cand).await?,
                };
                let leaves_wake_room = shortfalls(&cand, &used, plus(demand, room)).is_empty();
                let score = if leaves_wake_room {
                    let kept = store::PoolUse {
                        held: plus(used.held, room),
                        ..used
                    };
                    room_score(&cand, &kept)
                } else {
                    room_score(&cand, &used)
                };
                let avoided = cand.short || avoid.iter().any(|a| same_host(a, &cand.location));
                let load = self.load(&cand, demand.vcpus).await?;
                if let Some(h) = seen.holders.get_mut(&cand.capacity_pool) {
                    *h = load;
                }
                fitting.push(Fit {
                    cand,
                    score,
                    load,
                    leaves_wake_room,
                    avoided,
                });
            } else {
                lacking.push((cand.location.clone(), short.clone()));
                refusals.push((cand.capacity_pool.clone(), short));
            }
        }
        if fitting.is_empty() {
            for (at, short) in &lacking {
                self.note_lack(at, short, demand);
            }
            let mut hosts: Vec<String> = refusals
                .iter()
                .map(|(pool, short)| format!("{pool}: {}", describe(short)))
                .collect();
            seen.ask_operator |= !closed.is_empty();
            hosts.extend(closed);
            return Ok(Err(refuse(
                limiting(&refusals),
                format!(
                    "no host{} has capacity for this orb ({} vCPUs, {} memory, {} disk \
                             headroom); {}",
                    in_pool(pool),
                    demand.vcpus,
                    gib(demand.memory_bytes),
                    gib(demand.disk_bytes),
                    hosts.join("; ")
                ),
            )));
        }
        let (chosen, passed_over) = choose(fitting, snap_key.is_some());
        seen.holder_passed_over = seen.holder_passed_over.or(passed_over);
        Ok(Ok((chosen, demand, offering.spec.clone())))
    }

    /// The host at `at` lacks `short` for an orb that needs `need`: if that is room on its disk,
    /// some is made for the next try.
    fn note_lack(&self, at: &Location, short: &[(FailureCode, String)], need: Resources) {
        let disk = |(code, _): &(FailureCode, String)| *code == FailureCode::InsufficientDisk;
        let refused = !self.only_asks && short.iter().any(disk);
        if let Some(b) = self.backups.as_ref().filter(|_| refused) {
            b.lacks_room(super::hosts::name(at), need.disk_bytes);
        }
    }

    /// The most that waking one of the orbs recently asleep or stopped on a host needs, of each
    /// resource ([`wake_demand`], with what the host reports each wake frees), computed by the
    /// database. Not for orbs being deleted, faulted, retired, or asleep longer than
    /// [`WAKE_ROOM_RECENT`].
    async fn wake_room(
        &self,
        backend: &Arc<dyn ComputeBackend>,
        cand: &PlacementCandidate,
    ) -> Result<Resources> {
        let (b, p) = (
            cand.location.backend_id().to_string(),
            cand.capacity_pool.clone(),
        );
        let releases: Vec<_> = backend.wake_releases(&cand.location).into_iter().collect();
        let headroom = self.policy.running_orb_disk_headroom;
        let since = unix_ms_now().saturating_sub(WAKE_ROOM_RECENT.as_millis() as u64);
        self.db
            .call(move |c| store::largest_wake(c, &b, &p, headroom, since, &releases, None))
            .await
    }

    /// What `cand` would lack to wake the largest orb of its own pool ([`Self::wake_room`]), asleep
    /// there or in the store, once it runs a guest, an orb of a pool that overflows into it, that
    /// needs `demand`. Not to wake all of them: then it would hardly ever take one. Orbs that it
    /// could not run even if it were empty do not count.
    async fn short_for_its_own(
        &self,
        cand: &PlacementCandidate,
        used: &store::PoolUse,
        demand: Resources,
    ) -> Result<Vec<(FailureCode, String)>> {
        let b = cand.location.backend_id().to_string();
        let cap = cand.capacity_ceiling;
        let own = self.offerings.values().filter(|o| {
            Some(&o.pool) == cand.pool.as_ref() && cand.capabilities.check(&o.spec).is_empty()
        });
        let own: Vec<_> = own.map(|o| o.id.to_string()).collect();
        let p = cand.capacity_pool.clone();
        let headroom = self.policy.running_orb_disk_headroom;
        let since = unix_ms_now().saturating_sub(WAKE_ROOM_RECENT.as_millis() as u64);
        let room = self
            .db
            .call(move |c| {
                let own = Some((own.as_slice(), cap));
                store::largest_wake(c, &b, &p, headroom, since, &[], own)
            })
            .await?;
        let mut short = shortfalls(cand, used, plus(demand, room));
        for (_, why) in &mut short {
            *why = format!("with room kept to wake an orb of its own pool, {why}");
        }
        Ok(short)
    }

    /// Re-seals a queued request's guest env under the new operation id.
    async fn seal_for(&self, head: &Req, op: OperationId) -> Result<Option<Vec<u8>>> {
        if !matches!(head.action, ReqAction::Spawn { .. }) {
            return Ok(None);
        }
        let owner = head.invocation_id.to_string();
        let o = owner.clone();
        let Some(sealed) = self.db.call(move |c| store::get_payload(c, &o)).await? else {
            return Ok(None);
        };
        let Ok(plain) = self.key.open(&sealed, owner.as_bytes()) else {
            return Ok(None);
        };
        Ok(Some(self.key.seal(&plain, op.to_string().as_bytes())))
    }

    // ---- delivery ---------------------------------------------------------------------

    async fn build_delivery(&self, op: OperationId) -> Result<Option<(CommandDelivery, CmdRow)>> {
        let now = unix_ms_now();
        let Some((cmd, orb, payload)) = self
            .db
            .call(move |c| {
                let Some(cmd) = store::get_command(c, op)? else {
                    return Ok(None);
                };
                let orb = store::get_orb(c, cmd.orb_id)?;
                let payload = store::get_payload(c, &op.to_string())?;
                Ok(orb.map(|o| (cmd, o, payload)))
            })
            .await?
        else {
            return Ok(None);
        };
        if cmd.status == CmdStatus::Terminal {
            return Ok(None);
        }
        let secrets = if cmd.action == Action::Spawn {
            let opened = payload
                .and_then(|p| self.key.open(&p, op.to_string().as_bytes()).ok())
                .and_then(|plain| PermittedGuestEnv::from_json(&plain).ok());
            match opened {
                Some(env) => CommandSecrets::Bootstrap(env),
                None => {
                    tracing::error!(operation = %op, "sealed guest env is unavailable; not delivering");
                    return Ok(None);
                }
            }
        } else {
            CommandSecrets::None
        };
        let delivery = CommandDelivery {
            command: Command {
                operation_id: op,
                orb_id: orb.id,
                generation: cmd.generation,
                spec_digest: orb.spec_digest.clone(),
                command_digest: CommandDigest(cmd.command_digest.clone()),
                action: cmd.action.clone(),
            },
            controller_epoch: self.epoch,
            budget: ExecutionBudget {
                work_remaining_ms: cmd.work_deadline_ms.saturating_sub(now),
                cleanup_remaining_ms: cmd.cleanup_deadline_ms.saturating_sub(now),
            },
            orb: self.definition(&orb),
            orb_exists: store::has_disk(&orb),
            version: cmd.version.as_ref().map(|v| v.0.clone()),
            location: cmd.location.clone(),
            secrets,
        };
        Ok(Some((delivery, cmd)))
    }

    /// Delivery attempt. `submitted_ms` is made durable first, so "never submitted" is
    /// provable after a crash. An `Err` from the backend proves nothing: we retry.
    async fn submit_command(&mut self, op: OperationId) {
        let built = match self.build_delivery(op).await {
            Ok(Some(b)) => b,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "building delivery failed");
                return;
            }
        };
        let (delivery, _cmd) = built;
        let Some(backend) = self.backends.get(delivery.location.backend_id()).cloned() else {
            tracing::error!("command location references an unconfigured backend");
            return;
        };
        let now = unix_ms_now();
        if let Err(e) = self
            .db
            .call(move |c| store::mark_submitted(c, op, now))
            .await
        {
            tracing::error!(error = %format!("{e:#}"), "recording submission failed");
            return;
        }
        crate::crash_point!("coordinator::before_submit");
        self.last_submit.insert(op, Instant::now());
        tokio::spawn(async move {
            if let Err(e) = backend.submit(delivery).await {
                tracing::warn!(operation = %op, error = %e, "submit failed; will retry");
            }
        });
    }

    fn send_cancel(&mut self, op: OperationId, key: CommandKey, location: Location) {
        let Some(backend) = self.backends.get(location.backend_id()).cloned() else {
            return;
        };
        self.last_cancel.insert(op, Instant::now());
        tokio::spawn(async move {
            let r = backend
                .cancel(CancelRequest {
                    key,
                    location,
                    reason: "work deadline reached".into(),
                })
                .await;
            if let Err(e) = r {
                tracing::warn!(operation = %key.operation_id, error = %e, "cancel failed; will retry");
            }
        });
    }

    fn start_reconcile(&mut self, op: OperationId) {
        self.last_reconcile.insert(op, Instant::now());
        let db = self.db.clone();
        let backends = self.backends.clone();
        let tx = self.self_tx.clone();
        tokio::spawn(async move {
            let Ok(Some(cmd)) = db.call(move |c| store::get_command(c, op)).await else {
                return;
            };
            let Some(backend) = backends.get(cmd.location.backend_id()) else {
                return;
            };
            let key = CommandKey {
                operation_id: op,
                orb_id: cmd.orb_id,
                generation: cmd.generation,
            };
            let query = ReconcileQuery {
                location: cmd.location,
                operations: vec![key],
                orbs: vec![cmd.orb_id],
                page_token: None,
            };
            match tokio::time::timeout(Duration::from_secs(10), backend.reconcile(query)).await {
                Ok(Ok(page)) => {
                    if let Some((_, status)) = page.operations.into_iter().find(|(k, _)| *k == key)
                    {
                        let _ = tx.send(Msg::Reconciled { key, status }).await;
                    }
                }
                Ok(Err(e)) => tracing::debug!(operation = %op, error = %e, "reconcile unavailable"),
                Err(_) => tracing::debug!(operation = %op, "reconcile timed out"),
            }
        });
    }

    /// Asks a host that just became available, `after` a while, for every orb it holds. Its VMs
    /// may have died while it was away (a host reboot or freeze), when it could not report them
    /// (`BackendEvent::OrbsObserved`); without this such an orb stays "running", holding
    /// its compute, until its next command. Or it runs orbs recorded asleep
    /// ([`store::observe_running`]). Until it has said all, it is not called empty
    /// (`BackendEvent::Removing`), so it is asked again until it has or is gone.
    pub(super) fn reconcile_location(&mut self, location: Location, after: Duration) {
        let Some(backend) = self.backends.get(location.backend_id()).cloned() else {
            return;
        };
        let (tx, at) = (self.self_tx.clone(), location.clone());
        let task = tokio::spawn(async move {
            let mut wait = after;
            let listed = loop {
                tokio::time::sleep(wait).await;
                match list_orbs(&*backend, &at).await {
                    Ok(listed) => break listed,
                    // Only agents are asked before they are removed.
                    Err(e) if !matches!(at, Location::Fleet { .. }) => {
                        tracing::debug!(location = ?at, error = %e, "orb reconcile unavailable");
                        return;
                    }
                    Err(e) => {
                        wait = (wait * 2).clamp(LIST_RETRY, LIST_RETRY_MAX);
                        tracing::warn!(location = ?at, error = %e, again_in = ?wait, "a host did not list its orbs");
                    }
                }
            };
            let _ = tx.send(listed).await;
        });
        if let Some(old) = self.listing.insert(location, task.abort_handle()) {
            old.abort();
        }
    }

    async fn orbs_reported(
        &mut self,
        location: Location,
        orbs: Vec<ObservedOrb>,
        asked_ms: Option<u64>,
    ) -> Result<()> {
        for o in orbs {
            self.heard_of(&location, &o).await?;
            let (orb, generation, state, saved) = (o.id, o.generation, o.state, o.saved);
            let (loc, st, now) = (location.clone(), state.clone(), unix_ms_now());
            match (state.last_known(), asked_ms) {
                _ if saved => continue,
                (StableOrbState::Running, Some(asked)) => {
                    let policy = self.policy;
                    let corrected = self.db.call(move |c| {
                        let demand = |spec: &SpecTemplate| demand(&policy, spec);
                        store::observe_running(c, orb, &loc, generation, asked, demand, now)
                    });
                    if corrected.await? {
                        tracing::warn!(%orb, ?location, "orb recorded as asleep or stopped runs on its host");
                    }
                    continue;
                }
                _ => {}
            }
            let replaced = self
                .db
                .call(move |c| store::observe_stopped(c, orb, &loc, generation, &st, now))
                .await?;
            match replaced {
                Some(OrbState::Known {
                    state: StableOrbState::Sleeping { .. },
                }) => {
                    tracing::info!(%orb, ?state, "asleep orb lost its memory checkpoint on its host; it cold-boots on its next wake");
                }
                Some(_) => {
                    tracing::warn!(%orb, ?state, "orb recorded as running has stopped on its host");
                    metrics::counter!("orbd_orbs_found_stopped_total").increment(1);
                }
                None => {}
            }
        }
        Ok(())
    }

    /// The host at `at` is back and asks whether `orb`, which ran when it stopped, may run
    /// again. Not answered while that is not certain: it asks again.
    async fn saved_orb(&mut self, at: &Location, orb: OrbId, generation: u64) -> Result<()> {
        fail::fail_point!("coordinator::saved_orb", |_| Ok(()));
        // A database put back from a backup learns the orb's number first.
        let known = self.db.call(move |c| store::get_orb(c, orb)).await?;
        if let Some(rec) = known.filter(|r| r.location == *at) {
            self.catch_up(&rec, generation, None).await?;
            let rec = self.db.call(move |c| store::get_orb(c, orb)).await?;
            if let Some(rec) = rec
                && !matches!(self.latest(&rec).await?, Latest::Yes)
            {
                return Ok(());
            }
        }
        let (loc, policy, now) = (at.clone(), self.policy, unix_ms_now());
        let decided = self.db.call(move |c| {
            let demand = |spec: &SpecTemplate| demand(&policy, spec);
            store::wake_saved(c, orb, &loc, generation, demand, now)
        });
        let answer = match decided.await? {
            store::SavedOrb::Wakes => Ok(()),
            store::SavedOrb::Stays(why) => {
                tracing::warn!(%orb, location = ?at, %why, "an orb that ran when its host stopped stays asleep there");
                Err(why)
            }
            store::SavedOrb::Undecided => return Ok(()),
        };
        if let Some(b) = self.backends.get(at.backend_id())
            && let Err(e) = b.answer_saved(at, orb, generation, answer)
        {
            tracing::debug!(%orb, error = %e, "not told; its host asks again");
        }
        Ok(())
    }

    // ---- backend events ---------------------------------------------------------------

    async fn backend_event(&mut self, ev: BackendEvent) -> Result<()> {
        match ev {
            BackendEvent::Accepted { key } => {
                let (op, now) = (key.operation_id, unix_ms_now());
                self.db
                    .call(move |c| store::mark_accepted(c, op, now))
                    .await?;
                self.fan_out(key.operation_id, |op| {
                    pb::dispatch_event::Event::Progress(pb::DispatchProgress {
                        operation_id: op.to_string(),
                        phase: "accepted".into(),
                        message: "accepted by executor".into(),
                    })
                })
                .await;
            }
            BackendEvent::Rejected { key, failure } => {
                let orb = self.db.call(move |c| store::get_orb(c, key.orb_id)).await?;
                let observed = orb
                    .map(|o| o.observation.state)
                    .unwrap_or(OrbState::known(StableOrbState::Uncreated));
                let outcome = synthetic_outcome(observed, failure);
                self.complete(key, outcome, End::Refused).await?;
            }
            BackendEvent::Progress {
                key,
                phase,
                message,
            } => {
                self.fan_out(key.operation_id, move |op| {
                    pb::dispatch_event::Event::Progress(pb::DispatchProgress {
                        operation_id: op.to_string(),
                        phase: phase.clone(),
                        message: message.clone(),
                    })
                })
                .await;
            }
            BackendEvent::Log { key, chunk } => {
                let op = key.operation_id;
                let dropped = chunk.dropped_before;
                let pbc = logs::to_pb(op, &chunk, dropped);
                if self.logs.push(op, chunk) {
                    self.fan_out(op, move |_| pb::dispatch_event::Event::Log(pbc.clone()))
                        .await;
                }
            }
            BackendEvent::Completed { key, outcome } => {
                self.complete(key, outcome, End::Told).await?;
            }
            BackendEvent::ReconcileNeeded { key } => self.start_reconcile(key.operation_id),
            BackendEvent::Removing { location, reply } => {
                let orbs = self.unexplained(&location);
                let listed = self.listed.contains(&location);
                let _ = reply.send(crate::backend::OrbsSaid { orbs, listed });
            }
            BackendEvent::Removed { location } => {
                self.unknown_orbs.retain(|(l, _), _| *l != location);
                // Its host will never run, or answer for, what it was sent: those commands
                // end failed, the orbs as last recorded, so a spawn of one that never
                // started is placed anew on its next try.
                let open = self.db.call(|c| store::open_commands(c)).await?;
                for (cmd, orb) in open {
                    if cmd.location != location {
                        continue;
                    }
                    let key = CommandKey {
                        operation_id: cmd.operation_id,
                        orb_id: orb.id,
                        generation: cmd.generation,
                    };
                    tracing::info!(operation = %cmd.operation_id, orb = %orb.id, ?location, "ending a command of a removed host");
                    let outcome = synthetic_outcome(
                        orb.observation.state.clone(),
                        refuse(
                            FailureCode::BackendUnavailable,
                            "its host was removed; it never answered",
                        ),
                    );
                    self.complete(key, outcome, End::Unanswered).await?;
                }
            }
            BackendEvent::AvailabilityChanged {
                location,
                availability,
            } => {
                tracing::info!(?location, ?availability, "backend availability changed");
                if let (Location::Fleet { agent_id, .. }, Some(w)) = (&location, &mut self.waker) {
                    if availability == Availability::Available {
                        w.agent_connected(agent_id.to_string());
                    } else {
                        w.agent_disconnected(&agent_id.to_string());
                    }
                }
                if availability == Availability::Available {
                    let open = self.db.call(|c| store::open_commands(c)).await?;
                    for (cmd, _) in open {
                        if cmd.location == location {
                            self.submit_command(cmd.operation_id).await;
                        }
                    }
                    self.reconcile_location(location.clone(), Duration::ZERO);
                } else if availability != Availability::Draining
                    && let Some(asking) = self.listing.remove(&location)
                {
                    asking.abort();
                }
            }
            BackendEvent::Saved { location, orbs } => {
                for (orb, generation) in orbs {
                    self.saved_orb(&location, orb, generation).await?;
                }
            }
            BackendEvent::Copies {
                location,
                only,
                copies,
                failure,
            } => {
                self.copies_reported(location, only, copies, failure)
                    .await?
            }
            BackendEvent::OrbsObserved {
                asked_ms,
                location,
                orbs,
            } => {
                self.orbs_reported(location, orbs, asked_ms).await?;
            }
        }
        Ok(())
    }

    /// Fan an event out to every connected invocation attached to `op`.
    async fn fan_out(
        &mut self,
        op: OperationId,
        make: impl Fn(OperationId) -> pb::dispatch_event::Event,
    ) {
        if self.subs.is_empty() {
            return;
        }
        let invs: Vec<InvocationId> = self.subs.keys().copied().collect();
        let ops = self
            .db
            .call(move |c| {
                let mut out = Vec::new();
                for inv in invs {
                    if let Some(r) = store::get_request(c, inv)?
                        && r.operation_id == Some(op)
                        && r.status == ReqStatus::Active
                    {
                        out.push(inv);
                    }
                }
                Ok(out)
            })
            .await
            .unwrap_or_default();
        for inv in ops {
            self.send_event(inv, event(make(op)));
        }
    }

    /// Applies a terminal outcome durably, then acknowledges it to a host that waits for
    /// that, and wakes the queue.
    async fn complete(&mut self, key: CommandKey, outcome: CommandOutcome, end: End) -> Result<()> {
        let applied = self
            .db
            .call({
                let outcome = outcome.clone();
                move |c| store::apply_completion(c, key, &outcome, end, unix_ms_now())
            })
            .await?;
        crate::crash_point!("coordinator::result_committed");
        let ack = matches!(end, End::Told | End::Refused);
        let location = match applied {
            Applied::Unknown => {
                tracing::warn!(operation = %key.operation_id, "completion for unknown command ignored");
                return Ok(());
            }
            Applied::AlreadyTerminal => self
                .db
                .call(move |c| store::get_command(c, key.operation_id))
                .await?
                .map(|cmd| cmd.location),
            Applied::Done(done) => {
                let store::Done {
                    cmd,
                    orb,
                    finished,
                    mut results,
                } = *done;
                // Nothing in that may keep the results from who waits for them.
                let stored = match &outcome.result {
                    Err(no)
                        if matches!(cmd.action, Action::Spawn | Action::Resume)
                            && super::errand::at_rest(&orb)
                            && self.host_cannot_take(no, &cmd.location) =>
                    {
                        self.host_refused(&orb, &cmd.location).await
                    }
                    _ => Ok(false),
                };
                if matches!(stored, Ok(true)) {
                    for r in &mut results {
                        r.message += "; the orb will be stored, so that another host can wake it: send the \
                                      message again in a few minutes";
                    }
                }
                for (inv, res) in finished.into_iter().zip(results) {
                    self.notify_result(inv, cmd.action.name(), &res).await;
                }
                self.last_submit.remove(&key.operation_id);
                self.last_cancel.remove(&key.operation_id);
                self.last_reconcile.remove(&key.operation_id);
                let (ep, aid) = (
                    orb.identity.amp_endpoint.to_string(),
                    orb.identity.amp_orb_id.to_string(),
                );
                if ack {
                    self.ack(&cmd.location, key);
                }
                stored?;
                self.evaluate(&ep, &aid).await;
                return Ok(());
            }
        };
        if ack && let Some(loc) = location {
            self.ack(&loc, key);
        }
        Ok(())
    }

    fn ack(&self, location: &Location, key: CommandKey) {
        let Some(backend) = self.backends.get(location.backend_id()).cloned() else {
            return;
        };
        let location = location.clone();
        tokio::spawn(async move {
            if let Err(e) = backend.acknowledge_completion(&location, key).await {
                tracing::warn!(operation = %key.operation_id, error = %e, "ack failed; completion will be replayed");
            }
        });
    }

    async fn reconciled(&mut self, key: CommandKey, status: OperationStatus) -> Result<()> {
        let op = key.operation_id;
        let Some(cmd) = self.db.call(move |c| store::get_command(c, op)).await? else {
            return Ok(());
        };
        if cmd.status == CmdStatus::Terminal {
            return Ok(());
        }
        match status {
            OperationStatus::Completed(outcome) => self.complete(key, outcome, End::Told).await?,
            OperationStatus::Running => {
                let now = unix_ms_now();
                self.db
                    .call(move |c| store::mark_accepted(c, op, now))
                    .await?;
            }
            OperationStatus::CancelledBeforeAccept => {
                let orb = self.db.call(move |c| store::get_orb(c, key.orb_id)).await?;
                let observed = orb
                    .map(|o| o.observation.state)
                    .unwrap_or(OrbState::known(StableOrbState::Uncreated));
                let outcome = synthetic_outcome(
                    observed,
                    refuse(
                        FailureCode::Cancelled,
                        "cancelled before the executor accepted it",
                    ),
                );
                self.complete(key, outcome, End::Cancelled).await?;
            }
            OperationStatus::NotAccepted => {
                // A delivery may still be in flight, so this alone is not terminal.
                // Past the work deadline, cancel (writes the executor-side tombstone);
                // the next reconcile then reports CancelledBeforeAccept.
                if cmd.cancel_requested_ms.is_some() || unix_ms_now() >= cmd.work_deadline_ms {
                    self.send_cancel(op, key, cmd.location);
                } else {
                    self.submit_command(op).await;
                }
            }
            OperationStatus::Unknown => {}
        }
        Ok(())
    }

    // ---- timers -----------------------------------------------------------------------

    async fn tick(&mut self) {
        self.ticks += 1;
        if let Err(e) = self.tick_inner().await {
            tracing::error!(error = %format!("{e:#}"), "tick failed");
        }
    }

    async fn tick_inner(&mut self) -> Result<()> {
        let now = unix_ms_now();

        self.take_over_found().await?;

        // 1. Queued requests past their work deadline are finished, never delivered.
        for req in self.db.call(move |c| store::expired_queued(c, now)).await? {
            self.finish_expired(&req).await?;
        }
        for (ep, orb) in self.db.call(|c| store::queue_keys(c)).await? {
            self.evaluate(&ep, &orb).await;
        }

        // 2. Open commands: cancel at the work deadline, resubmit unconfirmed ones,
        //    reconcile uncertain ones.
        let (open, waiting) = self
            .db
            .call(|c| Ok((store::open_commands(c)?, store::waiting_deadlines(c)?)))
            .await?;
        let fleet_jobs = open
            .iter()
            .any(|(cmd, _)| matches!(cmd.location, Location::Fleet { .. }));
        for (cmd, orb) in &open {
            let op = cmd.operation_id;
            let key = CommandKey {
                operation_id: op,
                orb_id: orb.id,
                generation: cmd.generation,
            };
            let id = &orb.identity;
            let waiter = (id.amp_endpoint.to_string(), id.amp_orb_id.to_string());
            if cmd.cancel_requested_ms.is_some()
                || now >= cmd.work_due_ms(waiting.get(&waiter).copied())
            {
                if cmd.submitted_ms.is_none() {
                    // Provably never delivered: no side effect can exist.
                    let outcome = synthetic_outcome(
                        orb.observation.state.clone(),
                        refuse(
                            FailureCode::DeadlineExceeded,
                            "deadline exceeded before submission",
                        ),
                    );
                    self.complete(key, outcome, End::Unanswered).await?;
                    continue;
                }
                if cmd.cancel_requested_ms.is_none() {
                    self.db
                        .call(move |c| store::mark_cancel_requested(c, op, now))
                        .await?;
                }
                if self
                    .last_cancel
                    .get(&op)
                    .is_none_or(|t| t.elapsed() >= crate::wait(CANCEL_EVERY))
                {
                    self.send_cancel(op, key, cmd.location.clone());
                }
            } else if cmd.status == CmdStatus::Pending
                && self
                    .last_submit
                    .get(&op)
                    .is_none_or(|t| t.elapsed() >= crate::wait(RESUBMIT_EVERY))
            {
                self.submit_command(op).await;
            }
            let uncertain = cmd.status == CmdStatus::Unknown
                || (now >= cmd.cleanup_deadline_ms && cmd.submitted_ms.is_some());
            if uncertain
                && self
                    .last_reconcile
                    .get(&op)
                    .is_none_or(|t| t.elapsed() >= crate::wait(RECONCILE_EVERY))
            {
                self.start_reconcile(op);
            }
        }

        // 3. Dispatch deadline: answer the client, but keep the command slot occupied.
        for req in self
            .db
            .call(move |c| store::active_past_dispatch(c, now))
            .await?
        {
            let Some(op) = req.operation_id else { continue };
            let Some(cmd) = self.db.call(move |c| store::get_command(c, op)).await? else {
                continue;
            };
            let result = match (&cmd.status, &cmd.outcome) {
                (CmdStatus::Terminal, Some(o)) => {
                    StoredResult::from_outcome(req.action.name(), op, o)
                }
                _ if cmd.submitted_ms.is_none() => StoredResult {
                    status: Status::DeadlineExceeded,
                    operation_id: Some(op),
                    outcome: None,
                    outcome_known: true,
                    message: "deadline exceeded before the command was submitted".into(),
                },
                _ => {
                    self.db.call(move |c| store::mark_unknown(c, op)).await?;
                    StoredResult {
                        status: Status::DeadlineExceeded,
                        operation_id: Some(op),
                        outcome: None,
                        outcome_known: false,
                        message: format!(
                            "{} outcome unknown at the deadline; reconciliation continues",
                            req.action.name()
                        ),
                    }
                }
            };
            self.finish_req(&req, result).await?;
        }

        // 4. Orbs on their way: repeat unanswered orders, give up what stalls. Like jobs, they
        //    wait until the store has been read; [`Core::latest`] tells what holds after that.
        if self.hold_jobs.is_none() {
            self.tick_copies().await?;
            self.tick_trips().await?;
            self.tick_errands().await?;
        }

        // 5. Housekeeping and metrics.
        if self.ticks.is_multiple_of(600) {
            let cutoff = now.saturating_sub(3_600_000);
            self.db.call(move |c| store::gc(c, cutoff)).await?;
            let before = now.saturating_sub(RETIRED_KEPT.as_millis() as u64);
            let pruned = self
                .db
                .call(move |c| store::prune_retired_unstarted(c, before, CLEANUP_ATTEMPTS))
                .await?;
            if pruned > 0 {
                tracing::info!(
                    pruned,
                    "removed the rows of incarnations retired for a new placement"
                );
            }
        }
        if self
            .ticks
            .is_multiple_of(crate::wait(RETIRED_EVERY).as_secs().max(1))
        {
            // One that was given up may have ended its open command.
            self.cleanup_retired(None).await?;
        }
        if self
            .ticks
            .is_multiple_of(crate::wait(RECLAIM_EVERY).as_secs().max(1))
        {
            self.reclaim_idle(now).await?;
        }
        let (queued, active, pools) = self
            .db
            .call(|c| {
                Ok((
                    store::count_where(c, "SELECT COUNT(*) FROM requests WHERE status = 'queued'")?,
                    store::count_where(
                        c,
                        "SELECT COUNT(*) FROM commands WHERE status <> 'terminal'",
                    )?,
                    store::pool_gauges(c)?,
                ))
            })
            .await?;
        if let Some(w) = &mut self.waker {
            let fleet = format!("{FLEET_BACKEND}/");
            let running = pools
                .iter()
                .any(|(pool, u)| pool.starts_with(&fleet) && u.running > 0);
            w.tick(fleet_jobs || running);
            if let Some(b) = &self.backups {
                b.idle(w.idle());
            }
        }
        metrics::gauge!("orbd_queue_depth").set(queued as f64);
        metrics::gauge!("orbd_active_commands").set(active as f64);
        for (pool, u) in pools {
            metrics::gauge!("orbd_reserved_memory_bytes", "pool" => pool.clone())
                .set(u.held.memory_bytes as f64);
            metrics::gauge!("orbd_reserved_disk_bytes", "pool" => pool.clone())
                .set(u.held.disk_bytes as f64);
            metrics::gauge!("orbd_orbs", "pool" => pool.clone()).set(u.orbs as f64);
            metrics::gauge!("orbd_running_orbs", "pool" => pool).set(u.running as f64);
        }
        self.subs.retain(|_, tx| !tx.is_closed());
        let subs = &self.subs;
        self.told_store.retain(|inv, _| subs.contains_key(inv));
        self.pulls.awaited.retain(|inv, _| subs.contains_key(inv));
        Ok(())
    }

    /// True: nothing is to be deleted for having slept long (see [`super::clock`]).
    async fn look_at_clock(&mut self, now: u64) -> Result<bool> {
        let expected = self.clock.map(|l| l.expects());
        self.clock = Some(super::clock::Look::now(now));
        let look = move |c: &mut _| super::clock::look(c, expected, now);
        self.db.call(look).await
    }

    /// Deletes orbs asleep longer than the idle TTL through the ordinary delete path.
    /// Amp sends no delete when a thread is archived, only a pause, so without this
    /// abandoned orbs keep their disks forever. A later spawn of the same orb creates a
    /// fresh one.
    async fn reclaim_idle(&mut self, now: u64) -> Result<()> {
        // Until the store was read and an orb's agent has listed its orbs, this database may be an
        // old copy of which nobody has said so yet.
        let read = self.backups.as_ref().is_none_or(|b| b.is_ready());
        let held = self.look_at_clock(now).await? || !read;
        let Some(ttl) = self.policy.idle_orb_ttl.filter(|_| !held) else {
            return Ok(());
        };
        let cutoff = now.saturating_sub(ttl.as_millis() as u64);
        self.last_reclaim
            .retain(|_, t| t.elapsed() < Duration::from_secs(3600));
        let idle = self.db.call(move |c| store::idle_orbs(c, cutoff)).await?;
        for orb in idle {
            let away = matches!(orb.location, Location::Fleet { .. })
                && !self.listed.contains(&orb.location);
            let unclear = away || self.unknown_orbs.keys().any(|(_, id)| *id == orb.id);
            if unclear || self.last_reclaim.contains_key(&orb.id) {
                continue;
            }
            self.last_reclaim.insert(orb.id, Instant::now());
            let asleep_days = now.saturating_sub(orb.observation.observed_at_unix_ms) / 86_400_000;
            tracing::info!(
                orb = %orb.id,
                amp_orb_id = %orb.identity.amp_orb_id,
                location = ?orb.location,
                asleep_days,
                ttl_days = ttl.as_secs() / 86_400,
                "deleting orb asleep past the idle TTL"
            );
            metrics::counter!("orbd_idle_orbs_reclaimed_total").increment(1);
            let by = store::by_operator(orb.id);
            self.queue_job(&orb, ReqAction::Delete, by, now, None)
                .await?;
        }
        Ok(())
    }

    /// Pauses or deletes one orb on an operator's request (`orbd orb pause|delete`),
    /// through the ordinary path, queued behind any job Amp has for it.
    ///
    /// A delete with `min_asleep` (e.g. from a job that finds archived threads) takes
    /// only an orb [`store::idle_orbs`] judges idle with a cutoff `min_asleep` ago:
    /// last seen asleep or stopped before the cutoff, no open command, and no request
    /// queued, running, or started since the cutoff (finished requests are pruned
    /// after about an hour), and none while that is in doubt (see [`super::clock`]). An orb
    /// Amp is using is never deleted; checking and
    /// queueing here in the actor leaves no gap for a spawn to slip in between.
    ///
    /// Pause and a forced delete are for orbs Amp no longer drives, e.g. one left
    /// running when its provider's token stopped being served: nothing else would
    /// ever stop it.
    async fn operator_job(
        &mut self,
        amp_orb_id: AmpOrbId,
        job: OperatorJob,
        tx: EventTx,
    ) -> Result<()> {
        let now = unix_ms_now();
        let min_asleep = match job {
            OperatorJob::Delete { min_asleep, .. } => min_asleep,
            OperatorJob::Pause => None,
            OperatorJob::DropGivenUp(id) => {
                let m = self.drop_given_up(id).await?;
                return answer(&tx, Ok(m)).await;
            }
        };
        let cutoff = min_asleep.map(|m| now.saturating_sub(m.as_millis() as u64));
        let endpoints = self.endpoints();
        // A forced delete also takes an orb whose earlier delete did not finish (it has a
        // tombstone but is not deleted): Amp's next spawn finishes only a delete of Amp's own
        // ([`DeleteLeft`]).
        let force = matches!(
            job,
            OperatorJob::Delete {
                min_asleep: None,
                ..
            }
        );
        let id = amp_orb_id.clone();
        let (orbs, idle, held) = self
            .db
            .call(move |c| {
                let mut orbs = Vec::new();
                for ep in &endpoints {
                    if let Some(o) = store::get_orb_by_identity(c, ep.as_str(), id.as_str())?
                        && (!store::is_tombstoned(c, o.id)?
                            || force
                                && !matches!(
                                    o.observation.state,
                                    OrbState::Known {
                                        state: StableOrbState::Deleted
                                    }
                                ))
                    {
                        orbs.push(o);
                    }
                }
                let idle: Vec<OrbId> = match cutoff {
                    Some(cutoff) => store::idle_orbs(c, cutoff)?.iter().map(|o| o.id).collect(),
                    None => Vec::new(),
                };
                Ok((orbs, idle, super::clock::held(c)?.is_some()))
            })
            .await?;
        let mins = min_asleep.unwrap_or_default().as_secs() / 60;
        if orbs.is_empty() && force && self.forget_found(&amp_orb_id).await? {
            let m = "its backup counts as deleted, and its thread may start over";
            return answer(&tx, Ok(m.into())).await;
        }
        let refusal = match orbs.as_slice() {
            [] => Some(GrpcStatus::not_found(self.no_orb(&amp_orb_id).await?)),
            [_, _, ..] => Some(GrpcStatus::failed_precondition(format!(
                "{amp_orb_id} names orbs under {} Amp endpoints",
                orbs.len()
            ))),
            [o] if cutoff.is_some() && !idle.contains(&o.id) => {
                Some(GrpcStatus::failed_precondition(format!(
                    "{amp_orb_id} is {} (recorded {} min ago); it must have been last seen \
                     asleep or stopped at least {mins} min ago, with no job from Amp open or \
                     started since (finished jobs are kept for about an hour)",
                    state_label(&o.observation.state),
                    now.saturating_sub(o.observation.observed_at_unix_ms) / 60_000
                )))
            }
            [_] if cutoff.is_some() && held => Some(GrpcStatus::failed_precondition(format!(
                "how long {amp_orb_id} has slept is not certain: the coordinator was off for more \
                 than a day, its database is an old copy, or its clock was set. Run `orbd agent \
                 confirm-hosts` once every host is connected and `date` is right; --force deletes \
                 the orb all the same"
            ))),
            [_] => None,
        };
        if let Some(status) = refusal {
            return answer(&tx, Err(status)).await;
        }
        let orb = orbs.into_iter().next().expect("checked above");
        if matches!(job, OperatorJob::Delete { give_up: true, .. })
            && matches!(orb.location, Location::External { .. })
        {
            tracing::warn!(orb = %orb.id, amp_orb_id = %orb.identity.amp_orb_id, location = ?orb.location, "an operator gives an orb up");
            let m = self.give_up(orb).await?;
            return answer(&tx, Ok(m)).await;
        }
        let action = match job {
            OperatorJob::Pause => ReqAction::Pause {
                snapshot_id: None,
                keep_running: false,
            },
            _ => ReqAction::Delete,
        };
        tracing::info!(
            orb = %orb.id,
            amp_orb_id = %orb.identity.amp_orb_id,
            location = ?orb.location,
            state = %state_label(&orb.observation.state),
            state_age_mins = now.saturating_sub(orb.observation.observed_at_unix_ms) / 60_000,
            ?job,
            "{} orb on request",
            match action {
                ReqAction::Delete => "deleting",
                _ => "pausing",
            }
        );
        let by = store::by_operator(orb.id);
        self.queue_job(&orb, action, by, now, Some(tx)).await
    }

    /// Every Amp endpoint an orb may belong to.
    pub(super) fn endpoints(&self) -> Vec<AmpEndpointId> {
        let mut endpoints: Vec<AmpEndpointId> = self
            .offerings
            .values()
            .map(|o| o.amp_endpoint.clone())
            .collect();
        endpoints.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        endpoints.dedup();
        endpoints
    }

    /// Queues a pause or delete request for `orb`, and only for this incarnation of it
    /// ([`store::by_operator`]), and starts it if the orb is free. With `tx`, the caller
    /// follows it like a dispatch.
    pub(super) async fn queue_job(
        &mut self,
        orb: &OrbRecord,
        action: ReqAction,
        by: String,
        now: u64,
        tx: Option<EventTx>,
    ) -> Result<()> {
        let req = job(orb, action, by, now);
        let inv = req.invocation_id;
        self.db
            .call(move |c| store::insert_request(c, &req, None))
            .await?;
        if let Some(tx) = tx {
            self.subs.insert(inv, tx);
        }
        self.evaluate_orb(orb).await;
        Ok(())
    }
}

/// A job of orbd's own for `orb`.
pub(super) fn job(orb: &OrbRecord, action: ReqAction, by: String, now: u64) -> Req {
    let due = Deadlines::from_start(action.budget(), now);
    Req {
        invocation_id: InvocationId::generate(),
        offering_id: orb.offering_id.clone(),
        amp_endpoint: orb.identity.amp_endpoint.clone(),
        amp_orb_id: orb.identity.amp_orb_id.clone(),
        action,
        fingerprint: Some(by),
        seq: 0,
        start_ms: due.start_ms,
        work_deadline_ms: due.work_ms,
        cleanup_deadline_ms: due.cleanup_ms,
        dispatch_deadline_ms: due.dispatch_ms,
        status: ReqStatus::Queued,
        operation_id: None,
        result: None,
    }
}

/// An orb's state in words: running, asleep, stopped, uncreated, deleted, or faulted
/// (with its last known state).
pub(crate) fn state_label(s: &OrbState) -> String {
    let stable = |s: &StableOrbState| match s {
        StableOrbState::Uncreated => "uncreated",
        StableOrbState::Running => "running",
        StableOrbState::Sleeping { .. } => "asleep",
        StableOrbState::DiskOnlyStopped { .. } => "stopped",
        StableOrbState::Deleted => "deleted",
    };
    match s {
        OrbState::Known { state } => stable(state).into(),
        OrbState::Faulted { last_known, .. } => format!("faulted ({})", stable(last_known)),
    }
}

fn js<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializable")
}

pub(super) fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB as f64)
}

/// How much room a fitting host has left, for choosing among fitting hosts (higher is
/// better): the scarcer of its free memory (capacity less running orbs) and its usable
/// disk (filesystem free space less the reserve and running orbs' headroom), each as a
/// fraction of the host's own (in millionths). By memory alone, the host with the most
/// free memory took every new orb however full its disk was, and orbs only move between
/// hosts when an operator says so; this way a host whose disk is filling up takes fewer, while memory
/// still decides between hosts whose disks have room. Shares, not bytes: hosts fill
/// evenly, rather than the biggest taking orbs until it is as empty as the others.
pub(super) fn room_score(cand: &PlacementCandidate, used: &store::PoolUse) -> u64 {
    const PARTS: u128 = 1_000_000;
    let frac = |part: u64, whole: u64| match whole {
        0 => PARTS as u64,
        w => (u128::from(part.min(w)) * PARTS / u128::from(w)) as u64,
    };
    let cap = cand.capacity_ceiling;
    let memory = frac(
        cap.memory_bytes.saturating_sub(used.held.memory_bytes),
        cap.memory_bytes,
    );
    // The filesystem's room, and the room under the agent's disk limit (`shortfalls`
    // checks both), each as a share of its whole.
    let disk = match cand.disk {
        Some(d) if d.total_bytes > 0 => {
            let fs = frac(
                d.free_bytes
                    .saturating_sub(d.reserve_bytes)
                    .saturating_sub(used.held.disk_bytes),
                d.total_bytes,
            );
            let limit = match cap.disk_bytes {
                0 => PARTS as u64,
                c => frac(
                    c.saturating_sub(d.allocated_bytes)
                        .saturating_sub(used.held.disk_bytes),
                    c,
                ),
            };
            fs.min(limit)
        }
        _ => PARTS as u64,
    };
    memory.min(disk)
}

/// What a running orb of `spec` reserves on its host (see `Core::demand`).
pub(super) fn demand(policy: &Policy, spec: &SpecTemplate) -> Resources {
    let r = spec.resources;
    let checkpoint = match spec.pause_policy {
        PausePolicy::MemoryPreserving { .. } => r.memory_bytes,
        PausePolicy::DiskOnly => 0,
    };
    Resources {
        disk_bytes: r
            .disk_bytes
            .min(policy.running_orb_disk_headroom)
            .saturating_add(checkpoint),
        ..r
    }
}

/// What waking an orb of `spec` in `state` needs admitted on its host: its [`demand`],
/// less what its host reported the wake frees now (`release`, see
/// [`crate::backend::WakeRelease`]), up to the checkpoint headroom. That is room the
/// host already counts as taken (a sleep held in RAM, whose agent commits the orb's
/// memory size for its checkpoint; a checkpoint on disk where a restore reads it into
/// memory and it is deleted right after), and what the orb's next checkpoint takes
/// again: charging it as new headroom too would refuse wakes the host can take. Credit
/// only on that positive knowledge, for a wake from the reported checkpoint generation:
/// a checkpoint a restored VMM keeps mapped until the next sleep is written (Firecracker),
/// or one not measured since the orb went to sleep, is reported by no host; an orb
/// stopped without a checkpoint, faulted or never started gets none.
pub(super) fn wake_demand(
    policy: &Policy,
    spec: &SpecTemplate,
    state: &OrbState,
    release: Option<crate::backend::WakeRelease>,
) -> Resources {
    let mut need = demand(policy, spec);
    let checkpoint = match spec.pause_policy {
        PausePolicy::MemoryPreserving { .. } => spec.resources.memory_bytes,
        PausePolicy::DiskOnly => 0,
    };
    if let OrbState::Known {
        state: StableOrbState::Sleeping { checkpoint: cp },
    } = state
        && let Some(r) = release
        && r.checkpoint_generation == cp.generation
    {
        need.disk_bytes = need.disk_bytes.saturating_sub(r.bytes.min(checkpoint));
    }
    need
}

/// Ends a refusal that only the operator can change.
const ASK_OPERATOR: &str = ". Ask the operator of these agents (`orbd status` says what to do)";

/// How long a host must have been gone (disconnected) before an orb that never started
/// there is placed anew elsewhere: well beyond an agent's restart or upgrade.
const HOST_GONE: Duration = Duration::from_secs(30 * 60);
/// How long the hosts that refused an Amp orb before it started are avoided for it.
const REFUSALS_KEPT: Duration = Duration::from_secs(24 * 3600);
/// At most this many new placements of one Amp orb that never started per
/// [`REFUSALS_KEPT`]; after that it stays where it is.
const MAX_REPLACEMENTS: usize = 4;
/// How many refusals in a row for want of room by its agent move an orb that never
/// started, while the coordinator finds room for it there.
const CAPACITY_REFUSALS: u32 = 3;
/// How long the rows of an incarnation retired for a new placement are kept once
/// nothing is left to do for it.
const RETIRED_KEPT: Duration = Duration::from_secs(7 * 24 * 3600);

/// How long after a delete of a retired orb its old host is told again, while it has
/// not deleted it; doubling with each try.
const CLEANUP_EVERY: Duration = Duration::from_secs(600);
/// How many deletes a retired orb's old host is sent at most (the last one about
/// 21 hours after the first that went unanswered).
const CLEANUP_ATTEMPTS: u32 = 8;

/// Whether a retired orb's old host is due another delete: the first at once, then
/// [`CLEANUP_EVERY`] after the last, doubling, at most [`CLEANUP_ATTEMPTS`] in all.
/// `forever`: it may cost money there, so without an end, and doubling only thrice.
fn cleanup_due(attempts: u32, last_attempt_ms: Option<u64>, now_ms: u64, forever: bool) -> bool {
    if !forever && attempts >= CLEANUP_ATTEMPTS {
        return false;
    }
    let Some(last) = last_attempt_ms else {
        return true;
    };
    let doublings = attempts.saturating_sub(1).min(if forever { 3 } else { 16 });
    let wait = (CLEANUP_EVERY.as_millis() as u64).saturating_mul(1 << doublings);
    now_ms >= last.saturating_add(wait)
}

/// What becomes of a given-up orb on `backend`.
pub(super) fn left_on(backend: &BackendId) -> String {
    format!(
        "What {backend} has of it may still run and cost money: orbd goes on trying to delete it \
         there, and `orbd status` lists it until {backend} confirms that it is gone"
    )
}

/// Ends an operator's job with what was done, or why nothing was.
async fn answer(tx: &EventTx, r: std::result::Result<String, GrpcStatus>) -> Result<()> {
    let done = |m: String| StoredResult::plain(Status::Succeeded, m).to_pb();
    let r = r.map(|m| event(pb::dispatch_event::Event::Result(done(m))));
    let _ = tx.send(r).await;
    Ok(())
}

/// Whether `a` and `b` are the same host: the same agent, or the same external backend
/// and scope (one capacity pool; its allocations differ per orb).
fn same_host(a: &Location, b: &Location) -> bool {
    match (a, b) {
        (
            Location::Fleet {
                backend_id: ba,
                agent_id: aa,
            },
            Location::Fleet {
                backend_id: bb,
                agent_id: ab,
            },
        ) => ba == bb && aa == ab,
        (
            Location::External {
                backend_id: ba,
                scope: sa,
                ..
            },
            Location::External {
                backend_id: bb,
                scope: sb,
                ..
            },
        ) => ba == bb && sa == sb,
        _ => false,
    }
}

/// How long ago an orb may have gone to sleep or stopped and still have new orbs rather go to
/// another host than take its room ([`choose`]): orbs asleep longer rarely wake.
const WAKE_ROOM_RECENT: Duration = Duration::from_secs(24 * 3600);

pub(super) fn plus(a: Resources, b: Resources) -> Resources {
    Resources {
        vcpus: a.vcpus.saturating_add(b.vcpus),
        memory_bytes: a.memory_bytes.saturating_add(b.memory_bytes),
        disk_bytes: a.disk_bytes.saturating_add(b.disk_bytes),
    }
}

/// Hosts whose loads differ by no more, in percent of a host, are as good as equally busy: less
/// is noise, and would send orbs away from the host with the most room.
const LOAD_MARGIN: u32 = 20;

/// How busy a host is, in percent of all its threads: see `Core::load`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Load {
    /// Without the new orb.
    pub now: u32,
    pub with_orb: u32,
}

/// A host that fits a new orb, as [`choose`] ranks it.
#[derive(Clone, Debug)]
pub(super) struct Fit {
    pub cand: PlacementCandidate,
    /// [`room_score`]; for a host that keeps its wake room, with that room counted as
    /// taken, so hosts are ranked by what they have left beyond their own orbs' wakes.
    pub score: u64,
    /// `Core::load`.
    pub load: Option<Load>,
    /// Whether the host still fits the largest wake of the orbs recently asleep or
    /// stopped on it (the room `wake_room` gives) once it takes the new orb.
    pub leaves_wake_room: bool,
    /// The host this orb is placed away from: it refused the orb (see
    /// `Core::replace_unstarted`), or is short of memory.
    pub avoided: bool,
}

/// Chooses among the hosts that fit a new orb (`fitting`, not empty), narrowing tier by
/// tier, each only when some host passes it:
///
/// 1. Not a host to avoid (one that refused this orb, or is short of memory).
/// 2. One that still leaves room to wake the orbs asleep there that are not in the store: they
///    cannot wake anywhere else. Ahead of the project snapshot: missing it costs a new orb a
///    slower first boot.
/// 3. Not one that is overloaded, i.e. busy ([`BUSY_PERCENT`]) already without the new orb, and
///    with it would be much busier ([`LOAD_MARGIN`]) than the least busy one. Ahead of the project
///    snapshot: the threads of a project would else all go to the one host that has it.
/// 4. One holding the project snapshot the orb names (`wants_snapshot`), or able to fetch it from
///    the store. Ahead of smaller differences in load: without it the orb runs the project's
///    whole setup, which takes minutes and keeps its host busy.
/// 5. Not one much busier than the least busy one.
/// 6. One holding the snapshot: a fetch takes a while.
/// 7. The most room ([`Fit::score`]); ties by location.
///
/// One whose load is not known passes 3 and 5: it is judged by the rest, as if nobody's were.
///
/// Returns the host, and why every host holding the snapshot was passed over, if they were.
pub(super) fn choose(
    mut fitting: Vec<Fit>,
    wants_snapshot: bool,
) -> (PlacementCandidate, Option<PassedOver>) {
    if fitting.iter().any(|f| !f.avoided) {
        fitting.retain(|f| !f.avoided);
    }
    let held = |fits: &[Fit]| wants_snapshot && fits.iter().any(|f| f.cand.has_project_snapshot);
    let much_busier = |fits: &[Fit]| {
        let least = fits.iter().filter_map(|f| f.load).map(|l| l.with_orb).min();
        let most = least.unwrap_or(0).saturating_add(LOAD_MARGIN);
        move |f: &Fit| f.load.is_some_and(|l| l.with_orb > most)
    };
    let mut passed_over = None;
    let before = held(&fitting);
    if fitting.iter().any(|f| f.leaves_wake_room) {
        fitting.retain(|f| f.leaves_wake_room);
    }
    if before && !held(&fitting) {
        passed_over = Some(PassedOver::WakeRoom);
    }
    let before = held(&fitting);
    let busier = much_busier(&fitting);
    fitting.retain(|f| !(busier(f) && f.load.is_some_and(|l| l.now >= BUSY_PERCENT)));
    if before && !held(&fitting) {
        passed_over = Some(PassedOver::Busy);
    }
    // A new orb elsewhere starts from the base image.
    let gets = |f: &Fit| f.cand.has_project_snapshot || f.cand.can_fetch_snapshot;
    if wants_snapshot && fitting.iter().any(gets) {
        fitting.retain(gets);
    }
    let busier = much_busier(&fitting);
    fitting.retain(|f| !busier(f));
    if held(&fitting) {
        fitting.retain(|f| f.cand.has_project_snapshot);
    }
    let chosen = fitting
        .into_iter()
        .max_by(|a, b| {
            a.score.cmp(&b.score).then_with(|| {
                let (ja, jb) = (js(&a.cand.location), js(&b.cand.location));
                jb.cmp(&ja)
            })
        })
        .expect("non-empty");
    (chosen.cand, passed_over)
}

/// Every resource `cand` lacks for `demand` after the reservations in `used`, with the
/// numbers. Memory must also fit what the host really has available, less its reserve:
/// a host's capacity may overcommit memory, and its agent rechecks this at admission. Disk is judged by what the host reports, not by orb disk sizes (sparse): the
/// filesystem's free space less its reserve, and the agent's disk limit less what orbd
/// has allocated, must each still hold the headroom of every running orb plus this one.
pub(super) fn shortfalls(
    cand: &PlacementCandidate,
    used: &store::PoolUse,
    demand: Resources,
) -> Vec<(FailureCode, String)> {
    let cap = cand.capacity_ceiling;
    let held = used.held;
    let running = used.running;
    let mut out = Vec::new();
    let free_mem = cap.memory_bytes.saturating_sub(held.memory_bytes);
    if demand.memory_bytes > free_mem {
        out.push((
            FailureCode::InsufficientMemory,
            format!(
                "memory: needs {}, {} free of {} (running orbs: {running})",
                gib(demand.memory_bytes),
                gib(free_mem),
                gib(cap.memory_bytes)
            ),
        ));
    }
    if let Some(m) = cand.memory {
        let room = m.available_bytes.saturating_sub(m.reserve_bytes);
        if demand.memory_bytes > room && demand.memory_bytes <= free_mem {
            out.push((
                FailureCode::InsufficientMemory,
                format!(
                    "memory: needs {}, {} usable on the host ({} available, {} reserve)",
                    gib(demand.memory_bytes),
                    gib(room),
                    gib(m.available_bytes),
                    gib(m.reserve_bytes)
                ),
            ));
        }
    }
    let free_cpu = cap.vcpus.saturating_sub(held.vcpus);
    if demand.vcpus > free_cpu {
        out.push((
            FailureCode::QuotaExceeded,
            format!(
                "vCPUs: needs {}, {free_cpu} free of {} (running orbs: {running})",
                demand.vcpus, cap.vcpus
            ),
        ));
    }
    match cand.disk {
        None => out.push((
            FailureCode::BackendUnavailable,
            "disk: the agent has not reported its disk yet".into(),
        )),
        Some(d) => {
            let reserve = d.reserve_bytes;
            let fs_room = d
                .free_bytes
                .saturating_sub(reserve)
                .saturating_sub(held.disk_bytes);
            let cap_room = cap
                .disk_bytes
                .saturating_sub(d.allocated_bytes)
                .saturating_sub(held.disk_bytes);
            if demand.disk_bytes > fs_room.min(cap_room) {
                let detail = if fs_room <= cap_room {
                    let of = if d.total_bytes > 0 {
                        format!(" of {}", gib(d.total_bytes))
                    } else {
                        String::new()
                    };
                    format!(
                        "disk: needs {} headroom, {} usable (filesystem {} free{of}, {} \
                         reserve, {} held by {running} running)",
                        gib(demand.disk_bytes),
                        gib(fs_room),
                        gib(d.free_bytes),
                        gib(reserve),
                        gib(held.disk_bytes)
                    )
                } else {
                    format!(
                        "disk: needs {} headroom, {} usable (agent disk limit {}, {} \
                         allocated, {} held by {running} running)",
                        gib(demand.disk_bytes),
                        gib(cap_room),
                        gib(cap.disk_bytes),
                        gib(d.allocated_bytes),
                        gib(held.disk_bytes)
                    )
                };
                out.push((FailureCode::InsufficientDisk, detail));
            }
        }
    }
    out
}

fn in_pool(pool: Option<&PoolId>) -> String {
    pool.map(|p| format!(" in pool {p}")).unwrap_or_default()
}

/// Why no host can take a new orb of `spec`, given its runtime's hosts (`cands`; only those
/// of `pool`, if it is to be named), none of them both available and able to run it: the
/// hosts that could run it but are not available, then what the others lack (once each), or
/// that there are none at all; and the agents that may be of the pool (`unheard`).
fn no_host_message(
    spec: &SpecTemplate,
    cands: &[PlacementCandidate],
    pool: Option<&PoolId>,
    unheard: &[String],
) -> String {
    let within = in_pool(pool);
    let mut reasons: Vec<String> = Vec::new();
    if !unheard.is_empty() {
        reasons.push(format!(
            "not heard from since the coordinator started, so their pool is not known: {}",
            unheard.join(", ")
        ));
    } else if cands.is_empty()
        && let ExecutionTarget::Fleet { runtime } = &spec.target
    {
        reasons.push(format!("no agent{within} runs {} orbs", runtime.as_str()));
    } else if cands.is_empty() && pool.is_some() {
        reasons.push(format!("Boat is not{within}"));
    }
    let mut lacking: Vec<CapabilityMismatch> = Vec::new();
    for c in cands {
        let m = c.capabilities.check(spec);
        if m.is_empty() {
            match &c.availability {
                Availability::Unavailable { reason } => {
                    reasons.push(format!("{}: {reason}", c.capacity_pool))
                }
                Availability::Draining => reasons.push(format!("{}: draining", c.capacity_pool)),
                Availability::Available => {}
            }
        }
        for x in m {
            if !lacking.contains(&x) {
                lacking.push(x);
            }
        }
    }
    // A host with nested KVM that is not available is named above instead.
    let nests = cands
        .iter()
        .any(|c| c.capabilities.nested_kvm == Support::Supported);
    let (mut want, mut have) = (None, Vec::new());
    for m in &lacking {
        match m {
            CapabilityMismatch::NestedKvm if nests => {}
            CapabilityMismatch::NestedKvm => reasons.push(
                "its type has kvm, which needs ORBD_NESTED_KVM=true on a host whose KVM nests"
                    .into(),
            ),
            CapabilityMismatch::Arch(w, h) => {
                want = Some(*w);
                if !have.contains(h) {
                    have.push(*h);
                }
            }
            other => reasons.push(other.to_string()),
        }
    }
    if let Some(w) = want {
        reasons.push(format!("{} hosts cannot run {w} orbs", have.join(" and ")));
    }
    let mut message = format!("no available host{within} can run this offering");
    if !reasons.is_empty() {
        message = format!("{message} ({})", reasons.join("; "));
    }
    message
}

/// Why an orb that never started should move at once for how its agent refused it, if
/// it should: for a reason of that host's own the coordinator cannot see (its image not
/// allowed or no runtime for it there), or for want of room [`CAPACITY_REFUSALS`] times
/// in a row (once may pass: room admitted lately frees up within minutes). Never when
/// asked to wait and retry there (an image being prepared, a deadline, a cancel).
fn refused_for_good(u: &store::Unstarted) -> Option<String> {
    match u.last_failure {
        Some(FailureCode::UnsupportedCapability) => {
            Some("its agent cannot run it (UnsupportedCapability)".into())
        }
        Some(code) if u.capacity_refusals >= CAPACITY_REFUSALS => Some(format!(
            "its agent refused it for want of room {} times ({code:?})",
            u.capacity_refusals
        )),
        _ => None,
    }
}

fn describe(short: &[(FailureCode, String)]) -> String {
    short
        .iter()
        .map(|(_, s)| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The refusal code when no host fits: the resource most hosts lack (memory before
/// disk before vCPUs on a tie). Hosts that only lack a disk report are unavailable,
/// not full.
fn limiting(refusals: &[(String, Vec<(FailureCode, String)>)]) -> FailureCode {
    const ORDER: [FailureCode; 3] = [
        FailureCode::InsufficientMemory,
        FailureCode::InsufficientDisk,
        FailureCode::QuotaExceeded,
    ];
    let count = |code: FailureCode| {
        refusals
            .iter()
            .filter(|(_, s)| s.iter().any(|(c, _)| *c == code))
            .count()
    };
    ORDER
        .into_iter()
        .filter(|c| count(*c) > 0)
        .max_by_key(|c| {
            (
                count(*c),
                std::cmp::Reverse(ORDER.iter().position(|o| o == c)),
            )
        })
        .unwrap_or(FailureCode::BackendUnavailable)
}

/// A restricted orb's policy as its orb type (the offering it records, wherever it was
/// placed or spilled) has it now, which its agent applies from the orb's next launch on.
/// None for an unrestricted orb, and for one whose orb type is gone (renamed) or no
/// longer has `egress`: its agent then keeps the policy it last applied.
pub(super) fn current_egress(
    offerings: &HashMap<OfferingId, Offering>,
    orb: &OrbRecord,
) -> Option<crate::model::EgressPolicy> {
    orb.spec.template.requirements.egress.as_ref()?;
    offerings
        .get(&orb.offering_id)?
        .spec
        .requirements
        .egress
        .clone()
}

/// Digest over the immutable command contents, including the identity (keyed
/// fingerprint) of the secret payload.
fn command_digest(plan: &CreatePlan, spec_digest: &SpecDigest) -> String {
    let body = serde_json::to_vec(&(
        plan.operation_id,
        plan.orb_id,
        plan.generation,
        &spec_digest.0,
        &plan.action,
        &plan.fingerprint,
    ))
    .expect("serializable");
    hex::encode(Sha256::digest(body))
}

/// Where a new orb that names a project snapshot (`ORB_SNAPSHOT_ID`) was placed, as far
/// as the snapshot goes. A host the coordinator believes holds it may still start the
/// orb from its image (it deleted the snapshot, and the coordinator has not heard yet,
/// or passes it over for another lineage): the agent counts those in
/// `orbd_project_snapshot_fallbacks_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotPlacement {
    /// On a host that holds it.
    Hit,
    /// On a host of a backend without project snapshots (e.g. Boat).
    Unsupported,
    /// Elsewhere: the hosts holding it could not take the orb (full, unavailable, of
    /// another pool, or unable to run its offering).
    Elsewhere,
    /// Elsewhere: a host holding it could take the orb, but was passed over ([`choose`]).
    PassedOver(PassedOver),
    /// No host of the backends tried holds it.
    Absent,
}

/// Why hosts that could take a new orb and hold its project snapshot did not get it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PassedOver {
    /// It would use the room that they keep to wake their own orbs.
    WakeRoom,
    /// They are busy already without the orb, and another is much less so.
    Busy,
}

impl SnapshotPlacement {
    fn of(
        chosen_holds: bool,
        chosen_supports: bool,
        held: bool,
        passed_over: Option<PassedOver>,
    ) -> Self {
        match (chosen_holds, chosen_supports, held, passed_over) {
            (true, ..) => Self::Hit,
            (false, false, ..) => Self::Unsupported,
            (false, true, _, Some(why)) => Self::PassedOver(why),
            (false, true, true, None) => Self::Elsewhere,
            (false, true, false, None) => Self::Absent,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Unsupported => "unsupported",
            Self::Elsewhere => "elsewhere",
            Self::PassedOver(PassedOver::WakeRoom) => "wake_room",
            Self::PassedOver(PassedOver::Busy) => "busy",
            Self::Absent => "absent",
        }
    }
}

/// Why an orb of `offering` that never started may not start on its host, which is in the pool
/// `host` if that is known: another than its type's, and not the one that this overflows into.
pub(super) fn outside_pool(offering: &Offering, host: Option<PoolId>) -> Option<String> {
    let (host, pool) = (host?, &offering.pool);
    (host != *pool && offering.overflow.as_ref() != Some(&host))
        .then(|| format!("its host is in pool {host}, its type in {pool}"))
}

/// What placing a new orb found out about the hosts it tried.
#[derive(Debug, Default)]
pub(super) struct Seen {
    /// The orb would be in a pool that its own overflows into.
    pub(super) guest: bool,
    /// Those holding the project snapshot the orb names, available or not, able to run it or
    /// not; how busy, of those that could take it.
    holders: BTreeMap<String, Option<Load>>,
    /// Why those holding it that could take the orb were passed over ([`choose`]).
    holder_passed_over: Option<PassedOver>,
    /// None could, for a reason that only the operator can change.
    ask_operator: bool,
    /// One that can run it is closed.
    closed: bool,
    /// One is away, or can run it and is not closed: it may take the orb once it is back.
    may_come: bool,
}

impl Seen {
    fn holders_said(&self) -> String {
        let said = self.holders.iter().map(|(name, load)| match load {
            Some(l) => format!("{name} ({}% busy)", l.now),
            None => name.clone(),
        });
        said.collect::<Vec<_>>().join(", ")
    }
}

/// Where an orb that is not new may go, and the room it needs there besides that to run.
pub(super) struct Only {
    pub orb: OrbId,
    pub hosts: Vec<Location>,
    pub disk_bytes: u64,
    /// Also to one that is short of memory, if none of the others can take it, and by what is
    /// available to orbs that are not new.
    pub short_too: bool,
}

/// See [`Msg::WouldWake`].
#[derive(Default)]
pub struct WouldWake {
    /// Those that would not wake now, and why.
    pub refused: HashMap<OrbId, Refusal>,
    /// What each host has in copies that may go.
    pub droppable: HashMap<Location, u64>,
}

/// What to report of a plan.
#[derive(Debug, Default)]
pub(super) struct PlacementReport {
    /// For a new orb that names a project snapshot: where it went, as far as the
    /// snapshot goes.
    snapshot: Option<SnapshotReport>,
    /// Refused for what waking agents does not change: those that can run it are closed, and
    /// none is away.
    wake_in_vain: bool,
    /// The host whose copy an orb of the store starts from.
    copy: Option<Location>,
    /// What to say of an orb that starts without the programs it slept with.
    pub(super) loses: Option<&'static str>,
    /// What to say of a new orb that went to the pool that its own overflows into.
    overflowed: Option<String>,
}

/// `no`: why no host of the orb's own pool takes it.
pub(super) fn overflows(at: &Location, pool: &PoolId, no: &Refusal) -> String {
    let its = super::hosts::name(at);
    format!(
        "the orb goes to {its} of pool {pool}, as no agent of its own pool takes it: {}",
        no.message
    )
}

impl PlacementReport {
    /// `placed`: the plan's command is committed; else it was refused.
    fn report(&self, amp_orb_id: &impl std::fmt::Display, placed: bool) {
        if let Some(s) = self.snapshot.as_ref().filter(|_| placed) {
            s.report(amp_orb_id);
        }
    }
}

/// A new orb's [`SnapshotPlacement`], reported once its command is committed.
#[derive(Debug)]
struct SnapshotReport {
    /// The host fetches it from the store. The placement says why none that holds it was taken.
    fetches: bool,
    placement: SnapshotPlacement,
    /// The start of the snapshot's (storage) key.
    snapshot: String,
    host: String,
    /// The hosts that hold it.
    holders: String,
}

impl SnapshotReport {
    /// Counts the placement, and logs a miss a host could have avoided.
    fn report(&self, amp_orb_id: &impl std::fmt::Display) {
        let why = self.placement.label();
        let result = if self.fetches { "fetch" } else { why };
        metrics::counter!("orbd_project_snapshot_placements_total", "result" => result)
            .increment(1);
        if self.fetches {
            tracing::info!(
                %amp_orb_id,
                snapshot = %self.snapshot,
                why,
                host = %self.host,
                holders = %self.holders,
                "the new orb's host fetches its project snapshot from the store"
            );
        } else if matches!(
            self.placement,
            SnapshotPlacement::Elsewhere
                | SnapshotPlacement::PassedOver(_)
                | SnapshotPlacement::Absent
        ) {
            tracing::info!(
                %amp_orb_id,
                snapshot = %self.snapshot,
                result,
                host = %self.host,
                holders = %self.holders,
                "project snapshot miss: the new orb starts from its image"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentId, BackendId, DiskReport, MemoryReport, RuntimeKind};

    fn policy() -> Policy {
        Policy {
            running_orb_disk_headroom: 10 * GIB,
            idle_orb_ttl: None,
        }
    }

    /// A 100 GiB-disk, 32 GiB orb that keeps its memory when it sleeps.
    fn big_spec() -> SpecTemplate {
        SpecTemplate {
            target: ExecutionTarget::Fleet {
                runtime: RuntimeKind::Firecracker,
            },
            resources: Resources {
                vcpus: 8,
                memory_bytes: 32 * GIB,
                disk_bytes: 100 * GIB,
            },
            requirements: CapabilityRequirements {
                release_compute_when_paused: true,
                nested_kvm: NestedKvmRequirement::NotRequired,
                project_snapshots: SnapshotRequirement::NotRequired,
                arch: Arch::Amd64,
                egress: None,
            },
            pause_policy: PausePolicy::MemoryPreserving {
                on_failure: CheckpointFailurePolicy::ColdStop,
            },
        }
    }

    fn sleeping() -> OrbState {
        OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 9 },
        })
    }

    fn release(generation: u64, gib: u64) -> Option<crate::backend::WakeRelease> {
        Some(crate::backend::WakeRelease {
            checkpoint_generation: generation,
            bytes: gib * GIB,
        })
    }

    /// A wake is credited only what its host reports the wake frees, for the checkpoint
    /// generation it sleeps on, up to its checkpoint headroom: a sleep held in RAM (its
    /// memory size, committed by its agent) or a checkpoint a restore reads into memory
    /// (what it measured, sparse). Nothing reported (a Firecracker checkpoint on disk,
    /// which the restored VMM keeps mapped until its next sleep is written; or one not
    /// measured yet), a report for another generation, or any other state: the whole
    /// demand.
    #[test]
    fn a_wake_is_credited_only_what_its_host_reports_it_frees() {
        let (p, spec) = (policy(), big_spec());
        let full = demand(&p, &spec);
        assert_eq!(
            full.disk_bytes,
            42 * GIB,
            "10 GiB growth + 32 GiB checkpoint"
        );
        let wake = |state: &OrbState, r| wake_demand(&p, &spec, state, r);
        // Held in RAM (32 GiB committed), or a fully written QEMU checkpoint.
        assert_eq!(wake(&sleeping(), release(9, 32)).disk_bytes, 10 * GIB);
        // A sparse QEMU checkpoint frees only what it takes.
        assert_eq!(wake(&sleeping(), release(9, 6)).disk_bytes, 36 * GIB);
        assert_eq!(wake(&sleeping(), release(9, 64)).disk_bytes, 10 * GIB);
        // Nothing reported: a Firecracker checkpoint on disk, or not measured yet.
        assert_eq!(wake(&sleeping(), None), full);
        // A report of an earlier sleep's checkpoint.
        assert_eq!(wake(&sleeping(), release(8, 32)), full);
        // Memory and vCPUs are what they are.
        assert_eq!(
            wake(&sleeping(), release(9, 32)).memory_bytes,
            full.memory_bytes
        );
        assert_eq!(wake(&sleeping(), release(9, 32)).vcpus, full.vcpus);
        for state in [
            OrbState::known(StableOrbState::DiskOnlyStopped {
                reason: "checkpoint dropped".into(),
            }),
            OrbState::known(StableOrbState::Uncreated),
            OrbState::known(StableOrbState::Running),
            OrbState::Faulted {
                never_ran: false,
                last_known: StableOrbState::Sleeping {
                    checkpoint: SleepCheckpointRef { generation: 9 },
                },
                reason: "inspect failed".into(),
            },
        ] {
            assert_eq!(wake(&state, release(9, 32)), full, "{state:?}");
        }
        let mut disk_only = big_spec();
        disk_only.pause_policy = PausePolicy::DiskOnly;
        assert_eq!(
            wake_demand(&p, &disk_only, &sleeping(), release(9, 32)).disk_bytes,
            10 * GIB
        );
    }

    /// An orb that never started moves at once when its agent cannot run it there, or
    /// refused it for want of room [`CAPACITY_REFUSALS`] times in a row; not after one
    /// such refusal (room admitted lately frees up), nor when asked to wait and retry
    /// (its image being prepared there), nor for anything else.
    #[test]
    fn unstarted_orbs_move_at_once_only_for_lasting_refusals() {
        use FailureCode as F;
        let u = |last: F, capacity_refusals: u32| store::Unstarted {
            last_failure: Some(last),
            capacity_refusals,
        };
        assert!(refused_for_good(&u(F::UnsupportedCapability, 0)).is_some());
        for code in [F::InsufficientMemory, F::InsufficientDisk, F::QuotaExceeded] {
            assert!(refused_for_good(&u(code, 1)).is_none(), "{code:?} once");
            assert!(refused_for_good(&u(code, CAPACITY_REFUSALS - 1)).is_none());
            assert!(
                refused_for_good(&u(code, CAPACITY_REFUSALS)).is_some(),
                "{code:?}"
            );
        }
        for code in [
            F::ImageNotReady,
            F::DeadlineExceeded,
            F::Cancelled,
            F::BackendFailure,
            F::BackendUnavailable,
            F::GuestBootstrapFailed,
            F::SecretUnavailable,
            F::StaleGeneration,
            F::InvalidRequest,
        ] {
            assert!(refused_for_good(&u(code, 0)).is_none(), "{code:?}");
        }
        assert!(refused_for_good(&store::Unstarted::default()).is_none());
    }

    /// A retired orb's old host gets a delete at once, then again only after a wait
    /// that doubles from [`CLEANUP_EVERY`], and no more than [`CLEANUP_ATTEMPTS`] in all.
    #[test]
    fn cleanup_deletes_back_off_and_stop() {
        let every = CLEANUP_EVERY.as_millis() as u64;
        let cleanup_due = |n, last, now| super::cleanup_due(n, last, now, false);
        assert!(cleanup_due(0, None, 0));
        assert!(!cleanup_due(1, Some(1_000), 1_000 + every - 1));
        assert!(cleanup_due(1, Some(1_000), 1_000 + every));
        assert!(!cleanup_due(2, Some(1_000), 1_000 + 2 * every - 1));
        assert!(cleanup_due(2, Some(1_000), 1_000 + 2 * every));
        assert!(cleanup_due(3, Some(0), 4 * every));
        assert!(!cleanup_due(CLEANUP_ATTEMPTS, Some(0), u64::MAX));
        assert!(super::cleanup_due(1_000, Some(0), 8 * every, true));
    }

    /// The same host is the same agent, or the same external backend and scope, whatever
    /// allocation each orb there got.
    #[test]
    fn same_host_ignores_allocations() {
        let agent = |id: &str| Location::Fleet {
            backend_id: BackendId::new("fleet"),
            agent_id: AgentId::new(id.to_owned()),
        };
        let boat = |scope: &str| Location::External {
            backend_id: BackendId::new("boat"),
            scope: BackendScopeId::new(scope),
            allocation_id: AllocationId::generate(),
        };
        assert!(same_host(&agent("a"), &agent("a")));
        assert!(!same_host(&agent("a"), &agent("b")));
        assert!(
            same_host(&boat("s"), &boat("s")),
            "fresh allocations, same pool"
        );
        assert!(!same_host(&boat("s"), &boat("t")));
        assert!(!same_host(&agent("a"), &boat("s")));
    }

    fn host(
        id: &str,
        free_gib: u64,
        held: Resources,
        running: u32,
    ) -> (PlacementCandidate, store::PoolUse) {
        let cand = PlacementCandidate {
            location: Location::Fleet {
                backend_id: BackendId::new("fleet"),
                agent_id: AgentId::new(id.to_owned()),
            },
            availability: Availability::Available,
            capabilities: crate::backend::fleet::capabilities::ceiling(RuntimeKind::Firecracker),
            capacity_pool: id.into(),
            capacity_ceiling: Resources {
                vcpus: 32,
                memory_bytes: 64 * GIB,
                disk_bytes: 1000 * GIB,
            },
            demand: Resources::default(),
            disk: Some(DiskReport {
                free_bytes: free_gib * GIB,
                total_bytes: 1000 * GIB,
                allocated_bytes: 600 * GIB,
                reserve_bytes: 50 * GIB,
            }),
            memory: None,
            load: None,
            short: false,
            has_project_snapshot: false,
            can_fetch_snapshot: false,
            pool: None,
        };
        let used = store::PoolUse {
            held,
            running,
            orbs: running,
        };
        (cand, used)
    }

    /// A host with 150 GiB free, a 50 GiB reserve and five running orbs holding 14 GiB
    /// each has 30 GiB usable: a 32 GiB orb asleep there, held in RAM, was refused its
    /// 42 GiB of headroom, though its wake frees as much as its next sleep takes; net of
    /// that it needs 10.
    #[test]
    fn a_sleeping_orb_wakes_where_only_its_growth_fits() {
        let (p, spec) = (policy(), big_spec());
        let held = Resources {
            vcpus: 10,
            memory_bytes: 20 * GIB,
            disk_bytes: 70 * GIB,
        };
        let (cand, used) = host("h", 150, held, 5);
        let short = shortfalls(&cand, &used, demand(&p, &spec));
        assert_eq!(short.len(), 1, "{short:?}");
        assert_eq!(short[0].0, FailureCode::InsufficientDisk);
        assert!(
            short[0]
                .1
                .contains("needs 42.0 GiB headroom, 30.0 GiB usable"),
            "{}",
            short[0].1
        );
        let need = wake_demand(&p, &spec, &sleeping(), release(9, 32));
        assert!(shortfalls(&cand, &used, need).is_empty());
        // Unreported (a Firecracker checkpoint on disk), it needs room for the next one.
        let need = wake_demand(&p, &spec, &sleeping(), None);
        assert!(!shortfalls(&cand, &used, need).is_empty());
    }

    fn fit(id: &str, score: u64, leaves_wake_room: bool, holds: bool) -> Fit {
        let (mut cand, _) = host(id, 500, Resources::default(), 0);
        cand.has_project_snapshot = holds;
        Fit {
            cand,
            score,
            load: None,
            leaves_wake_room,
            avoided: false,
        }
    }

    fn pool(c: &PlacementCandidate) -> &str {
        c.capacity_pool.as_str()
    }

    /// Hosts that fit a new orb are narrowed by tier: those that leave room to wake their own
    /// orbs, then those holding the project snapshot, then the most room. Each tier applies only
    /// when a host passes it: no host leaving wake room still places the orb. Passing over a host
    /// holding the snapshot to keep its wake room is reported.
    #[test]
    fn new_orbs_leave_room_for_wakes_before_seeking_their_snapshot() {
        // The snapshot's host would fill up: the orb goes elsewhere, a wake_room miss.
        let (c, kept) = choose(
            vec![
                fit("holder", 900, false, true),
                fit("other", 100, true, false),
            ],
            true,
        );
        assert_eq!((pool(&c), kept), ("other", Some(PassedOver::WakeRoom)));
        // Both keep their wake room: the snapshot decides, then room.
        let (c, kept) = choose(
            vec![
                fit("holder", 100, true, true),
                fit("other", 900, true, false),
            ],
            true,
        );
        assert_eq!((pool(&c), kept), ("holder", None));
        // No host keeps its wake room: placed anyway, by snapshot then room.
        let (c, kept) = choose(
            vec![
                fit("holder", 100, false, true),
                fit("other", 900, false, false),
            ],
            true,
        );
        assert_eq!((pool(&c), kept), ("holder", None));
        let (c, _) = choose(
            vec![fit("a", 100, false, false), fit("b", 900, false, false)],
            false,
        );
        assert_eq!(pool(&c), "b");
        // Without a snapshot, wake room then room decide; nothing is reported.
        let (c, kept) = choose(
            vec![
                fit("roomy", 900, false, false),
                fit("keeps", 100, true, false),
            ],
            false,
        );
        assert_eq!((pool(&c), kept), ("keeps", None));
        // A host passed over for wake room that does not hold the snapshot is no miss.
        let (c, kept) = choose(
            vec![
                fit("full", 900, false, false),
                fit("holder", 100, true, true),
            ],
            true,
        );
        assert_eq!((pool(&c), kept), ("holder", None));
        // A host that refused the orb is avoided ahead of wake room, snapshot and room,
        // and kept when no other fits (the caller then leaves the orb where it is).
        let avoid = |mut f: Fit| {
            f.avoided = true;
            f
        };
        let (c, _) = choose(
            vec![
                avoid(fit("refused", 900, true, true)),
                fit("other", 100, false, false),
            ],
            true,
        );
        assert_eq!(pool(&c), "other");
        let (c, _) = choose(vec![avoid(fit("refused", 900, true, true))], true);
        assert_eq!(pool(&c), "refused");
    }

    /// A host that can fetch the snapshot is as good as one that holds it if that is much busier,
    /// and otherwise better than one that can do neither.
    #[test]
    fn load_decides_between_a_host_with_the_snapshot_and_one_that_can_fetch_it() {
        let at = |now, mut f: Fit| {
            f.load = Some(Load {
                now,
                with_orb: now + 10,
            });
            f
        };
        let fetcher = |now| {
            let mut f = at(now, fit("fetcher", 100, true, false));
            f.cand.can_fetch_snapshot = true;
            f
        };
        let holder = |now| at(now, fit("holder", 50, true, true));
        let neither = || at(0, fit("neither", 900, true, false));
        let chosen = |fits| {
            let (c, why) = choose(fits, true);
            (pool(&c).to_owned(), why)
        };
        let (held, fetched) = (("holder".to_owned(), None), ("fetcher".to_owned(), None));
        assert_eq!(chosen(vec![holder(20), fetcher(0), neither()]), held);
        assert_eq!(chosen(vec![holder(21), fetcher(0), neither()]), fetched);
        assert_eq!(chosen(vec![fetcher(79), neither()]), fetched);
        let over = Some(PassedOver::Busy);
        assert_eq!(chosen(vec![fetcher(80), neither()]).0, "neither");
        assert_eq!(chosen(vec![holder(80), fetcher(0)]), (fetched.0, over));
    }

    /// Loads count in two ways. A host that is overloaded without the orb, and much busier than
    /// the least busy one, is left out ahead of the snapshot, which is reported; one that is only
    /// much busier after it. Within the margin loads count as equal, and one that is not known
    /// neither wins by that nor loses.
    #[test]
    fn new_orbs_avoid_hosts_much_busier_than_others() {
        // `orb`: what the new orb adds.
        let adds = |orb: u32, now: Option<u32>, mut f: Fit| {
            let with = |now| Load {
                now,
                with_orb: now + orb,
            };
            f.load = now.map(with);
            f
        };
        let at = |now, f| adds(10, now, f);
        let chosen = |fits: Vec<Fit>| pool(&choose(fits, true).0).to_owned();
        let idle = || at(Some(0), fit("idle", 100, true, false));
        let holder = |now| at(now, fit("holder", 900, true, true));
        let why = |fits| {
            let (c, why) = choose(fits, true);
            (pool(&c).to_owned(), why)
        };
        let kept = ("holder".to_owned(), None);
        let over = ("idle".to_owned(), Some(PassedOver::Busy));
        assert_eq!(why(vec![holder(Some(79)), idle()]), kept);
        assert_eq!(why(vec![holder(Some(80)), idle()]), over);
        let nearly = at(Some(60), fit("nearly", 100, true, false));
        assert_eq!(why(vec![holder(Some(80)), nearly]), kept, "as busy");
        assert_eq!(chosen(vec![holder(None), idle()]), "holder", "not known");
        // The orb itself does not overload it: 8 vCPUs on 16 threads, and on 8 of a host that
        // idles, where another has 32.
        let big = |orb, now, f| adds(orb, Some(now), f);
        let big_holder = |orb, now| big(orb, now, fit("holder", 900, true, true));
        let big_idle = |orb| big(orb, 0, fit("idle", 100, true, false));
        assert_eq!(why(vec![big_holder(50, 60), big_idle(50)]), kept);
        assert_eq!(why(vec![big_holder(100, 1), big_idle(25)]), kept);
        // Those that started just before do: the third of a burst moves on.
        assert_eq!(why(vec![big_holder(50, 50), big_idle(50)]), kept);
        assert_eq!(why(vec![big_holder(50, 100), big_idle(50)]), over);
        // Of two that hold it, the less busy one, though it has less room.
        let second = |now| at(Some(now), fit("second", 50, true, true));
        assert_eq!(chosen(vec![holder(Some(70)), second(30), idle()]), "second");
        let both = vec![holder(Some(90)), second(30), idle()];
        assert_eq!(why(both), ("second".to_owned(), None));

        // Without a snapshot.
        let plain = |load| at(load, fit("plain", 900, true, false));
        assert_eq!(chosen(vec![plain(Some(21)), idle()]), "idle");
        assert_eq!(chosen(vec![plain(Some(20)), idle()]), "plain", "margin");
        let poor = || at(None, fit("poor", 50, true, false));
        assert_eq!(chosen(vec![poor(), idle()]), "idle", "not taken for idle");
        // The one that is not known does not save the busy one, nor is it alone preferred.
        let busy = || at(Some(190), fit("busy", 900, true, true));
        assert_eq!(chosen(vec![busy(), poor(), idle()]), "idle");
        assert_eq!(chosen(vec![busy(), poor()]), "busy");
        // Not busy, but it could then not wake its own orbs.
        let tight = at(Some(10), fit("tight", 900, false, false));
        assert_eq!(chosen(vec![busy(), tight]), "busy");
        assert_eq!(chosen(vec![busy()]), "busy", "never refused");
    }

    /// Among fitting hosts the one with more room wins, room being the scarcer of free
    /// memory and usable disk, each as a fraction of the host's: a host with more free
    /// memory but a filling disk loses to one whose disk has room.
    #[test]
    fn placement_prefers_the_host_with_more_room_in_its_scarcer_resource() {
        let gib = crate::model::GIB;
        let score = |mem_used_gib: u64, disk_free_gib: u64, disk_total_gib: u64| {
            let cand = PlacementCandidate {
                location: Location::Fleet {
                    backend_id: BackendId::new("fleet"),
                    agent_id: AgentId::new("h".to_owned()),
                },
                availability: Availability::Available,
                capabilities: crate::backend::fleet::capabilities::ceiling(
                    RuntimeKind::Firecracker,
                ),
                capacity_pool: "h".into(),
                capacity_ceiling: Resources {
                    vcpus: 32,
                    memory_bytes: 54 * gib,
                    disk_bytes: 888 * gib,
                },
                demand: Resources::default(),
                disk: Some(DiskReport {
                    free_bytes: disk_free_gib * gib,
                    total_bytes: disk_total_gib * gib,
                    allocated_bytes: 0,
                    reserve_bytes: 44 * gib,
                }),
                memory: None,
                load: None,
                short: false,
                has_project_snapshot: false,
                can_fetch_snapshot: false,
                pool: None,
            };
            let used = store::PoolUse {
                held: Resources {
                    vcpus: 0,
                    memory_bytes: mem_used_gib * gib,
                    disk_bytes: 0,
                },
                running: 1,
                orbs: 1,
            };
            room_score(&cand, &used)
        };
        let host = |mem_used_gib: u64, disk_free_gib: u64| score(mem_used_gib, disk_free_gib, 888);
        // More free memory on the second host, but its disk is filling up.
        let (one, two) = (host(40, 329), host(20, 214));
        assert!(one > two, "{one} vs {two}");
        // With disks alike, memory decides.
        assert!(host(20, 329) > host(40, 329));
        // A host that has not reported its disk total is judged by memory alone.
        assert_eq!(score(20, 0, 0), score(20, 888, 888));
        // Disk the scarcer resource: it decides even against much more free memory.
        assert!(score(40, 600, 888) > score(10, 120, 888));
    }

    /// A new orb no host can take says why: hosts that could run it but are not
    /// available, by name; what the others lack, once each; nested KVM's switch only when
    /// no host has it at all; and a runtime no agent offers.
    #[test]
    fn no_host_message_says_why() {
        let spec = |kvm: bool, arch: Arch| SpecTemplate {
            target: ExecutionTarget::Fleet {
                runtime: RuntimeKind::Qemu,
            },
            resources: Resources::default(),
            requirements: CapabilityRequirements {
                release_compute_when_paused: true,
                nested_kvm: if kvm {
                    NestedKvmRequirement::GuestDevice
                } else {
                    NestedKvmRequirement::NotRequired
                },
                project_snapshots: SnapshotRequirement::NotRequired,
                arch,
                egress: None,
            },
            pause_policy: PausePolicy::DiskOnly,
        };
        let host = |id: &str, availability: Availability, nests: bool, arch: Arch| {
            let mut capabilities = crate::backend::fleet::capabilities::ceiling(RuntimeKind::Qemu);
            capabilities.nested_kvm = if nests {
                Support::Supported
            } else {
                Support::Unsupported
            };
            capabilities.arch = Some(arch);
            PlacementCandidate {
                location: Location::Fleet {
                    backend_id: BackendId::new("fleet"),
                    agent_id: AgentId::new(id.to_owned()),
                },
                availability,
                capabilities,
                capacity_pool: id.into(),
                capacity_ceiling: Resources::default(),
                demand: Resources::default(),
                disk: None,
                memory: None,
                load: None,
                short: false,
                has_project_snapshot: false,
                can_fetch_snapshot: false,
                pool: None,
            }
        };
        let kvm = spec(true, Arch::Amd64);
        let plain = host("a", Availability::Available, false, Arch::Amd64);
        assert_eq!(
            no_host_message(&kvm, std::slice::from_ref(&plain), None, &[]),
            "no available host can run this offering (its type has kvm, which needs \
             ORBD_NESTED_KVM=true on a host whose KVM nests)"
        );
        // A host with nested KVM that is draining or gone is named instead.
        for (availability, why) in [
            (Availability::Draining, "draining"),
            (
                Availability::Unavailable {
                    reason: "agent has not connected".into(),
                },
                "agent has not connected",
            ),
        ] {
            let nesting = host("b", availability, true, Arch::Amd64);
            assert_eq!(
                no_host_message(&kvm, &[plain.clone(), nesting], None, &[]),
                format!("no available host can run this offering (b: {why})")
            );
        }
        let mac = host("m", Availability::Available, false, Arch::Arm64);
        assert_eq!(
            no_host_message(&spec(false, Arch::Amd64), &[mac.clone(), mac], None, &[]),
            "no available host can run this offering (arm64 hosts cannot run amd64 orbs)"
        );
        assert_eq!(
            no_host_message(&kvm, &[], None, &[]),
            "no available host can run this offering (no agent runs qemu orbs)"
        );
    }

    /// The current policy of a restricted orb's type goes with its commands: an edited
    /// one, the type's own for an orb spilled to another place, none for a type that
    /// lost `egress` or is gone (the agent keeps what it applied last) and none for an
    /// unrestricted orb, whatever its type has now.
    #[test]
    fn current_egress_follows_the_orb_type() {
        let yaml = |egress: &str| {
            format!(
                "config_version: v2\npublic_url: https://c.example:7443\n\
                 provider: {{ token_file: /t/p }}\n\
                 orb_types:\n  - {{ id: t, vcpus: 2, memory_mib: 2048, disk_gib: 4, \
                 arch: [amd64, arm64]{egress} }}\n  - {{ id: u, vcpus: 2, memory_mib: 2048, disk_gib: 4 }}\n"
            )
        };
        let offerings = |egress: &str| -> HashMap<OfferingId, Offering> {
            let c: crate::config::coordinator::CoordinatorConfig =
                crate::config::from_yaml(&yaml(egress)).unwrap();
            c.validate().unwrap();
            let all = c.offerings().unwrap().into_iter();
            all.map(|o| (o.id.clone(), o)).collect()
        };
        let created = offerings(", egress: { domains: [a.example] }");
        let orb = |offering: &str, spec_from: &str| {
            let template = created[&OfferingId::new(spec_from)].spec.clone();
            let spec = OrbSpec {
                template,
                initial_disk: InitialDiskSource::Image {
                    image_ref: "i".into(),
                },
            };
            OrbRecord {
                id: OrbId::generate(),
                identity: OrbIdentity {
                    amp_endpoint: AmpEndpointId::new("amp"),
                    amp_orb_id: AmpOrbId::new("amp-1"),
                },
                offering_id: OfferingId::new(offering),
                spec_digest: spec.digest(),
                spec,
                location: Location::Fleet {
                    backend_id: BackendId::new("fleet"),
                    agent_id: AgentId::new("a".to_owned()),
                },
                last_issued_generation: 1,
                observation: VersionedObservation {
                    state: OrbState::known(StableOrbState::Running),
                    generation: 1,
                    observed_at_unix_ms: 0,
                },
            }
        };
        let domains = |p: Option<crate::model::EgressPolicy>| p.map(|p| p.parts().0);
        let restricted = orb("t", "t");
        // Spilled to t@arm64: the orb records its type, t.
        let spilled = orb("t", "t@arm64");
        let edited = offerings(", egress: { domains: [a.example, b.example] }");
        for o in [&restricted, &spilled] {
            assert_eq!(
                domains(current_egress(&created, o)),
                Some(vec!["a.example".to_owned()])
            );
            assert_eq!(
                domains(current_egress(&edited, o)),
                Some(vec!["a.example".to_owned(), "b.example".to_owned()])
            );
            assert_eq!(current_egress(&offerings(""), o), None, "egress removed");
        }
        let mut renamed = restricted.clone();
        renamed.offering_id = OfferingId::new("gone");
        assert_eq!(current_egress(&edited, &renamed), None);
        // An unrestricted orb of a type that gained egress stays unrestricted.
        let plain = orb("t", "u");
        assert_eq!(current_egress(&edited, &plain), None);
    }

    #[test]
    fn memory_fits_overcommitted_capacity_only_while_the_host_has_it() {
        let cand = |available_gib: u64| PlacementCandidate {
            location: Location::Fleet {
                backend_id: BackendId::new("fleet"),
                agent_id: AgentId::new("n100".to_owned()),
            },
            availability: Availability::Available,
            capabilities: crate::backend::fleet::capabilities::ceiling(RuntimeKind::Qemu),
            capacity_pool: "n100".into(),
            capacity_ceiling: Resources {
                vcpus: 80,
                memory_bytes: 88 * GIB,
                disk_bytes: 1000 * GIB,
            },
            demand: Resources::default(),
            disk: Some(DiskReport {
                free_bytes: 900 * GIB,
                total_bytes: 1800 * GIB,
                allocated_bytes: 100 * GIB,
                reserve_bytes: 90 * GIB,
            }),
            memory: Some(MemoryReport {
                available_bytes: available_gib * GIB,
                for_wakes_bytes: available_gib * GIB,
                reserve_bytes: 8 * GIB,
            }),
            load: None,
            short: false,
            has_project_snapshot: false,
            can_fetch_snapshot: false,
            pool: None,
        };
        // Three running orbs reserve 34 GiB and 17 vCPUs nominally, as on 2026-10-30.
        let used = store::PoolUse {
            held: Resources {
                vcpus: 17,
                memory_bytes: 34 * GIB,
                disk_bytes: 30 * GIB,
            },
            running: 3,
            orbs: 18,
        };
        let demand = Resources {
            vcpus: 8,
            memory_bytes: 16 * GIB,
            disk_bytes: 10 * GIB,
        };
        // 34 GiB available - 8 GiB reserve = 26 GiB: a 16 GiB orb fits.
        assert!(shortfalls(&cand(34), &used, demand).is_empty());
        // 23 GiB - 8 GiB = 15 GiB: it does not, although capacity has room.
        let short = shortfalls(&cand(23), &used, demand);
        assert_eq!(short.len(), 1, "{short:?}");
        assert_eq!(short[0].0, FailureCode::InsufficientMemory);
        assert!(short[0].1.contains("usable on the host"), "{}", short[0].1);
    }
}
