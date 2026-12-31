//! Agent-fleet compute backend: agents dial the coordinator over mTLS gRPC
//! (`orbd.control.v1.AgentControl`) and run orbs with their local runtimes.
//! The gRPC protocol is this backend's private transport.
//!
//! Identity: the coordinator's built-in CA ([`crate::pki`]) issues every agent
//! certificate. Agents enroll once with a single-use join token, and renew with a request
//! that their key signs.
//! The registry in the coordinator database decides who may connect: a session needs a
//! certificate from the CA naming an active agent *and* the key recorded at enrollment.
//! `orbd agent remove` revokes for good; the agent's orbs stay recorded on it.
//!
//! Session model: one live session per registered agent id. A new `Hello` replaces the
//! old session. All control traffic to an agent goes through that session's own
//! unbounded queue (control messages are small and are never queued behind anything;
//! there is no outbound log traffic). Inbound, control events and log chunks reach the
//! core through separate channels merged with control priority; the log channel is
//! bounded and drops (and counts) on overflow, so logs can never block control handling.
//!
//! Registry state is kept for disconnected agents too: they remain candidates with
//! `Availability::Unavailable` (a disconnect is not evidence their orbs stopped).

pub mod admin;
pub(crate) mod backup;
pub(crate) mod capabilities;
mod registry;
mod server;

use super::{
    Availability, BackendError, BackendEvent, BackendHandle, CancelRequest, CapabilityError,
    CommandDelivery, CommandSecrets, ComputeBackend, LogChunk, ObservedOrb, OperationStatus,
    PlacementCandidate, PlacementRequest, ReconcilePage, ReconcileQuery,
};
use crate::config::coordinator::{CoordinatorConfig, FLEET_BACKEND};
use crate::coordinator::db::Db;
use crate::coordinator::epoch;
use crate::coordinator::removal::{self, Abilities, Shown, Ties};
use crate::model::wire;
use crate::model::{
    AgentId, BUSY_PERCENT, BackendCapabilities, BackendId, CommandKey, ExecutionTarget,
    LOAD_WINDOW, LoadReport, Location, OperationId, PoolId, Resources, SpecTemplate, unix_ms_now,
};
use crate::pki::Ca;
use anyhow::Context;
use async_trait::async_trait;
use futures::StreamExt;
use futures::stream::{PollNext, select_with_strategy};
use orbd_proto::control::v1 as pb;
use secrecy::ExposeSecret;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, UnboundedReceiverStream};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Capacity of the inbound log channel towards the core.
const LOG_CHANNEL_CAPACITY: usize = 1024;
/// How long `reconcile` waits for the agent's matching response.
const RECONCILE_TIMEOUT: Duration = Duration::from_secs(15);
/// Missed heartbeat intervals before an agent is marked Unavailable.
const MISSED_HEARTBEATS: u32 = 3;

pub struct FleetBackend {
    inner: Arc<Inner>,
}

struct Inner {
    id: BackendId,
    controller_epoch: u64,
    heartbeat_interval: Duration,
    /// URLs agents may dial (`public_url` first); join tokens carry one of them.
    agent_urls: Vec<String>,
    ca: Ca,
    db: Db,
    state: Mutex<State>,
    control_tx: mpsc::UnboundedSender<BackendEvent>,
    log_tx: mpsc::Sender<BackendEvent>,
    orb_types: Vec<OrbType>,
    /// There is a command that wakes agents for new orbs.
    wakes_agents: bool,
    backups: Option<backup::Backups>,
    shutdown: CancellationToken,
}

/// How orbs of a runtime use the store on the agent that said `r`, if they do.
fn store_host(r: &pb::RuntimeInfo) -> Option<super::StoreHost> {
    let s = r.store.as_ref().filter(|s| s.refused.is_empty())?;
    Some(super::StoreHost {
        needs: crate::model::Needs {
            arch: wire::arch(r.arch).ok()?,
            runtime: wire::runtime_kind(r.kind).ok()?,
            disks: s.disks.clone(),
        },
        memory: s.memory.clone(),
    })
}

/// How long the core may take to say what agents have.
const CORE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the store may take to show all orbs of which an agent has a copy, and if the agent is
/// removed whatever it says.
const SHOW: Duration = Duration::from_secs(120);
const SHOW_FORCED: Duration = Duration::from_secs(15);

/// Whether the agent at `at` was removed for good, by the database.
pub(crate) fn is_removed(c: &rusqlite::Connection, at: &Location) -> anyhow::Result<bool> {
    match at {
        Location::Fleet { agent_id, .. } => registry::is_removed(c, agent_id.as_str()),
        Location::External { .. } | Location::Stored { .. } => Ok(false),
    }
}

#[derive(Default)]
struct State {
    /// Every registered agent, removed ones included.
    agents: BTreeMap<AgentId, AgentSlot>,
    /// Operation id -> key, learned from submits and agent messages; needed because
    /// `LogChunk` carries only the operation id. Removed on acknowledge/reject.
    op_keys: HashMap<OperationId, CommandKey>,
    /// When the database was found to be an old one, until every agent has connected since.
    restored: Option<u64>,
    /// When the hosts' load was last logged.
    load_logged: Option<Instant>,
}

impl State {
    /// While a host is busy, logs how busy each one is and what its orbs have booked, every
    /// [`LOAD_WINDOW`]: over time, whether moving orbs that run would help.
    fn log_load(&mut self) {
        let known = self.agents.iter().filter_map(|(id, s)| {
            let booked = s.heartbeat.as_ref()?.0.reserved.unwrap_or_default();
            Some((id, s.load()?.busy_percent, booked))
        });
        let known: Vec<_> = known.collect();
        let due = self.load_logged.is_none_or(|t| t.elapsed() >= LOAD_WINDOW);
        if !due || known.iter().all(|(_, busy, _)| *busy < BUSY_PERCENT) {
            return;
        }
        let said = known.iter().map(|(id, busy, r)| {
            let gib = r.memory_bytes / crate::model::GIB;
            format!("{id} {busy}% ({} vCPUs, {gib} GiB booked)", r.vcpus)
        });
        tracing::info!(hosts = %said.collect::<Vec<_>>().join(", "), "a host is busy");
        self.load_logged = Some(Instant::now());
    }
}

struct AgentSlot {
    /// Registry record (mirrors the `agents` row).
    key_sha256: String,
    cert_not_after_ms: u64,
    enrolled_ms: u64,
    removed: bool,
    closed: Option<super::Closed>,
    session: Option<Session>,
    hello: Option<pb::Hello>,
    heartbeat: Option<(pb::Heartbeat, Instant)>,
    unavailable_reason: String,
    /// It refuses this coordinator: the higher epoch it has seen.
    refused: Option<u64>,
    /// It has seen a start of the coordinator that the database does not know.
    missing_start: bool,
    /// Project snapshot keys the agent holds: from its Hello, plus later publications.
    snapshots: HashSet<String>,
    /// When it last renewed its certificate.
    renewed: Option<Instant>,
}

impl AgentSlot {
    /// Why none of its orbs use the store; empty if some do, or it has not said.
    fn no_store(&self) -> String {
        let runtimes = self.hello.as_ref().map_or(&[][..], |h| &h.runtimes);
        if runtimes.iter().any(|r| store_host(r).is_some()) {
            return String::new();
        }
        let mut why: Vec<&str> = runtimes
            .iter()
            .filter_map(|r| Some(r.store.as_ref()?.refused.as_str()))
            .collect();
        why.dedup();
        why.join("; ")
    }
}

struct Session {
    id: Uuid,
    opened: Instant,
    /// Since when it stops. Announced by heartbeat; a new session (agent restart) does not.
    draining: Option<Instant>,
    tx: mpsc::UnboundedSender<pb::CoordinatorEvent>,
    cancel: CancellationToken,
    pending_reconcile: HashMap<String, oneshot::Sender<pb::ReconcileResponse>>,
}

impl AgentSlot {
    fn new(row: registry::AgentRow) -> Self {
        Self {
            key_sha256: row.key_sha256,
            cert_not_after_ms: row.cert_not_after_ms,
            enrolled_ms: row.enrolled_ms,
            removed: row.removed,
            closed: row.closed,
            session: None,
            hello: None,
            heartbeat: None,
            unavailable_reason: String::new(),
            refused: None,
            missing_start: false,
            snapshots: HashSet::new(),
            renewed: None,
        }
    }

    /// None: it did not say, or not lately.
    fn load(&self) -> Option<LoadReport> {
        let (hb, at) = self.heartbeat.as_ref()?;
        (hb.cpu_threads > 0 && at.elapsed() < LOAD_WINDOW).then_some(LoadReport {
            threads: hb.cpu_threads,
            busy_percent: hb.cpu_busy_percent,
        })
    }

    /// It has said what it holds since the coordinator started.
    fn heard(&self) -> bool {
        self.hello.is_some() && self.refused.is_none()
    }

    /// The pool it is in, once it has said: `server` lets no invalid name in.
    fn pool(&self) -> Option<PoolId> {
        let h = self.hello.as_ref()?;
        Some(PoolId::parse(&h.pool).unwrap_or_default())
    }
}

/// An orb type that agents run, as `orbd status` checks it against the agents.
struct OrbType {
    id: String,
    pool: PoolId,
    overflow: Option<PoolId>,
    /// It, and what it spills to, on agents.
    places: Vec<SpecTemplate>,
    /// It also has a place off the agents, for which their pools do not matter.
    elsewhere: bool,
}

impl OrbType {
    /// Those of `config`.
    fn all(config: &CoordinatorConfig) -> anyhow::Result<Vec<Self>> {
        let all = config.orb_types.iter().map(|t| {
            let all = config.places(t)?;
            let (pool, overflow) = (all[0].pool.clone(), all[0].overflow.clone());
            let (places, others): (Vec<_>, Vec<_>) = all
                .into_iter()
                .map(|o| o.spec)
                .partition(|s| matches!(s.target, ExecutionTarget::Fleet { .. }));
            Ok(Self {
                id: t.id.to_string(),
                pool,
                overflow,
                places,
                elsewhere: !others.is_empty(),
            })
        });
        all.collect()
    }

    fn report(&self, st: &State) -> pb::OrbTypePool {
        let able = |slot: &AgentSlot| {
            let hello = slot.hello.as_ref().filter(|_| !slot.removed);
            self.places.iter().any(|spec| {
                let ExecutionTarget::Fleet { runtime } = &spec.target else {
                    return false;
                };
                let caps = hello.and_then(|h| capabilities::said(*runtime, h));
                caps.is_some_and(|c| c.check(spec).is_empty())
            })
        };
        let able = st.agents.iter().filter(|(_, slot)| able(slot));
        pb::OrbTypePool {
            orb_type: self.id.clone(),
            pool: self.pool.to_string(),
            overflow: self
                .overflow
                .as_ref()
                .map_or(String::new(), |p| p.to_string()),
            off_agents: self.elsewhere,
            able_agents: able.map(|(id, _)| id.to_string()).collect(),
        }
    }
}

impl FleetBackend {
    /// Loads the registry and starts the AgentControl listener. The returned admin
    /// service is for the local admin socket.
    pub async fn start(
        config: &CoordinatorConfig,
        ca: Ca,
        db: Db,
        controller_epoch: u64,
        shutdown: CancellationToken,
    ) -> anyhow::Result<(BackendHandle, admin::AdminService)> {
        let backups = match &config.backup {
            Some(c) => Some(backup::Backups::new(c, &config.state_dir).context("backup")?),
            None => None,
        };
        let mut state = State {
            restored: db.call(|c| epoch::restored(c)).await?,
            ..Default::default()
        };
        for row in db.call(|c| registry::load(c)).await? {
            state
                .agents
                .insert(AgentId::new(row.id.clone()), AgentSlot::new(row));
        }
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (log_tx, log_rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let inner = Arc::new(Inner {
            id: BackendId::new(FLEET_BACKEND),
            controller_epoch,
            heartbeat_interval: Duration::from_millis(config.heartbeat_interval_ms),
            agent_urls: config.agent_urls(),
            ca,
            db,
            state: Mutex::new(state),
            control_tx,
            log_tx,
            orb_types: OrbType::all(config)?,
            wakes_agents: config.wake.is_some(),
            backups,
            shutdown: shutdown.clone(),
        });
        server::serve(inner.clone(), config).await?;
        crate::crash_point!("coordinator::agents_served");
        tokio::spawn(inner.clone().make_backups());
        let admin = admin::AdminService(inner.clone());
        {
            // Counted: agents may have connected by now.
            let st = inner.lock();
            Inner::update_connected_gauge(&st);
            Inner::update_closed_gauge(&st);
        }

        // Control events always win over logs.
        let events = select_with_strategy(
            UnboundedReceiverStream::new(control_rx),
            ReceiverStream::new(log_rx),
            |_: &mut PollNext| PollNext::Left,
        )
        .boxed();
        let backend: Arc<dyn ComputeBackend> = Arc::new(FleetBackend { inner });
        Ok((BackendHandle { backend, events }, admin))
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn location(&self, agent: &AgentId) -> Location {
        Location::Fleet {
            backend_id: self.id.clone(),
            agent_id: agent.clone(),
        }
    }

    fn emit(&self, ev: BackendEvent) {
        // The receiver only disappears when the core is gone.
        let _ = self.control_tx.send(ev);
    }

    fn agent_of(&self, location: &Location) -> Result<AgentId, BackendError> {
        match location {
            Location::Fleet {
                backend_id,
                agent_id,
            } if backend_id == &self.id && self.lock().agents.contains_key(agent_id) => {
                Ok(agent_id.clone())
            }
            other => Err(BackendError::Invalid(format!(
                "location {other:?} does not belong to fleet backend {}",
                self.id
            ))),
        }
    }

    fn send_to(&self, agent: &AgentId, event: pb::CoordinatorEvent) -> Result<(), BackendError> {
        let st = self.lock();
        let session = st
            .agents
            .get(agent)
            .and_then(|s| s.session.as_ref())
            .ok_or_else(|| BackendError::Unavailable(format!("agent {agent} not connected")))?;
        session
            .tx
            .send(event)
            .map_err(|_| BackendError::Unavailable(format!("agent {agent} session closed")))
    }

    fn update_connected_gauge(st: &State) {
        let n = st.agents.values().filter(|s| s.session.is_some()).count();
        metrics::gauge!("orbd_fleet_connected_agents").set(n as f64);
    }

    fn update_closed_gauge(st: &State) {
        let n = st.agents.values().filter(|s| s.closed.is_some()).count();
        metrics::gauge!("orbd_fleet_closed_agents").set(n as f64);
    }

    /// Installs a new session for `agent`, replacing any older one, if `key_sha256` is
    /// the active agent's registered key. Welcome is queued before `Available` is
    /// emitted.
    fn open_session(
        &self,
        agent: &AgentId,
        key_sha256: &str,
        hello: pb::Hello,
    ) -> Option<(
        Uuid,
        CancellationToken,
        mpsc::UnboundedReceiver<pb::CoordinatorEvent>,
    )> {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = Uuid::new_v4();
        let cancel = self.shutdown.child_token();
        let mut st = self.lock();
        let slot = st
            .agents
            .get_mut(agent)
            .filter(|s| !s.removed && s.key_sha256 == key_sha256)?;
        let replaced = slot.session.take();
        if let Some(old) = &replaced {
            // Cancels the old reader; dropping `old` closes its outbound stream.
            old.cancel.cancel();
            metrics::counter!("orbd_fleet_sessions_replaced_total").increment(1);
        }
        drop(replaced);
        slot.snapshots = hello.project_snapshot_keys.iter().cloned().collect();
        slot.hello = Some(hello);
        slot.unavailable_reason.clear();
        slot.refused = None;
        let _ = tx.send(pb::CoordinatorEvent {
            event: Some(pb::coordinator_event::Event::Welcome(pb::Welcome {
                session_id: id.to_string(),
                controller_epoch: self.controller_epoch,
                protocol_version: orbd_proto::CONTROL_PROTOCOL_VERSION,
                heartbeat_interval_ms: self.heartbeat_interval.as_millis() as u64,
            })),
        });
        slot.session = Some(Session {
            id,
            opened: Instant::now(),
            draining: None,
            tx,
            cancel: cancel.clone(),
            pending_reconcile: HashMap::new(),
        });
        metrics::counter!("orbd_fleet_sessions_opened_total").increment(1);
        self.emit(BackendEvent::AvailabilityChanged {
            location: self.location(agent),
            availability: Availability::Available,
        });
        Self::update_connected_gauge(&st);
        Some((id, cancel, rx))
    }

    /// What an agent that connects says of the epochs it has seen (see `coordinator::epoch`).
    /// Err: it would refuse this coordinator.
    async fn hear_epoch(&self, agent: &AgentId, key_sha256: &str, seen: u64) -> anyhow::Result<()> {
        if seen == 0 || seen == self.controller_epoch {
            return Ok(());
        }
        let (id, key, now) = (
            agent.as_str().to_owned(),
            key_sha256.to_owned(),
            unix_ms_now(),
        );
        let (active, missing) = self
            .db
            .call(move |c| {
                let active = registry::is_active(c, &id, &key)?;
                Ok((active, active && epoch::heard(c, seen, now)?))
            })
            .await?;
        if !active {
            return Ok(()); // refused for that
        }
        let mut st = self.lock();
        if missing && st.restored.is_none() {
            st.restored = Some(now);
            tracing::warn!(%agent, seen, "an agent knows of a later start of the coordinator than this database, which is from a backup; orbs may have moved since: connect every agent before using them");
        }
        let refuses = seen > self.controller_epoch;
        if let Some(slot) = st.agents.get_mut(agent) {
            slot.missing_start = missing;
            slot.refused = refuses.then_some(seen);
        }
        if !refuses {
            return Ok(());
        }
        anyhow::bail!(
            "agent {agent} has seen a coordinator with a higher epoch ({seen}, this one has {}); \
             see `orbd status` on the coordinator",
            self.controller_epoch
        )
    }

    /// Once every agent has connected, it no longer matters that the database is an old one:
    /// each has said what it holds.
    async fn all_heard(&self) -> anyhow::Result<()> {
        {
            let mut st = self.lock();
            let silent = |s: &AgentSlot| !s.removed && !s.heard();
            if st.restored.is_none() || st.agents.values().any(silent) {
                return Ok(());
            }
            st.restored = None;
        }
        self.db.call(|c| epoch::all_heard(c)).await
    }

    /// Revokes `agent` (durably first) and ends its live session.
    async fn remove(&self, agent: &AgentId, force: bool) -> anyhow::Result<registry::Removal> {
        let (id, at) = (agent.as_str().to_owned(), self.location(agent));
        let mut can = self.all_abilities(agent).await;
        can.forced = force;
        can.shown = self
            .show(agent, if force { SHOW_FORCED } else { SHOW })
            .await?;
        let done = self
            .db
            .call(move |c| registry::remove(c, &id, &at, &can, force))
            .await?;
        if !matches!(done, registry::Removal::Removed(_)) {
            return Ok(done);
        }
        self.revoke(agent);
        self.all_heard().await?;
        Ok(done)
    }

    /// With what agents have said of orbs, which only the core knows. Once it has answered, all
    /// that it was just placing somewhere is in the database.
    async fn all_abilities(&self, agent: &AgentId) -> Abilities {
        let mut can = self.abilities(agent);
        let (reply, mut said) = mpsc::unbounded_channel();
        self.emit(BackendEvent::Removing {
            location: self.location(agent),
            reply,
        });
        match tokio::time::timeout(CORE_TIMEOUT, said.recv()).await {
            Ok(Some(said)) => {
                can.said = said.orbs;
                // An id that only has a token never had any.
                let enrolled = self.lock().agents.contains_key(agent);
                if enrolled && !said.listed && can.unknown.is_none() {
                    let why = "it has not said yet, since the coordinator started, which it has";
                    can.unknown = Some(why.into());
                }
            }
            _ => can.unknown = Some("the coordinator does not say what is on it".into()),
        }
        can
    }

    /// Has the store show each orb of which `agent` has a copy: only then nothing is lost with
    /// that.
    async fn show(&self, agent: &AgentId, within: Duration) -> anyhow::Result<Vec<Shown>> {
        let id = agent.as_str().to_owned();
        let orbs = self.db.call(move |c| removal::with_copy(c, &id)).await?;
        let until = tokio::time::Instant::now() + within;
        let store = self.backups.as_ref();
        let all = futures::stream::iter(orbs).map(|orb| async move {
            let whole = async {
                match store {
                    None => anyhow::bail!("no store is configured"),
                    Some(b) => b.prove(&self.db, &orb).await,
                }
            };
            let whole = match tokio::time::timeout_at(until, whole).await {
                Ok(r) => r.map_err(|e| format!("{e:#}")),
                Err(_) => Err("the store did not answer in time".into()),
            };
            Shown { orb, whole }
        });
        Ok(all.buffer_unordered(8).collect().await)
    }

    /// Closes `agent` to new orbs, and says what ties orbs to it, those included that were just
    /// placed there or on their way. None: there is no such agent.
    async fn close(
        self: &Arc<Self>,
        agent: &AgentId,
    ) -> anyhow::Result<Option<(super::Closed, Ties)>> {
        let (inner, id) = (self.clone(), agent.clone());
        // Both on the database's thread, so that the two agree whatever else is asked for.
        let closed = self
            .db
            .call(move |c| {
                let closed = registry::close(c, id.as_str())?;
                inner.set_closed(&id, closed);
                Ok(closed)
            })
            .await?;
        let Some(closed) = closed else {
            return Ok(None);
        };
        tracing::info!(%agent, "agent closed: it gets no new orbs");
        let (mut can, at) = (self.all_abilities(agent).await, self.location(agent));
        can.shown = self.show(agent, SHOW).await?;
        let ties = self.db.call(move |c| removal::ties(c, &at, &can, false));
        let ties = ties.await?;
        Ok(Some((closed, ties)))
    }

    /// Opens it again. Whether it was closed, and whether it is connected; None: there is no such
    /// agent.
    async fn open(self: &Arc<Self>, agent: &AgentId) -> anyhow::Result<Option<(bool, bool)>> {
        let (inner, id) = (self.clone(), agent.clone());
        let was = self
            .db
            .call(move |c| {
                let was = registry::open(c, id.as_str())?;
                inner.set_closed(&id, None);
                Ok(was)
            })
            .await?;
        if was == Some(true) {
            tracing::info!(%agent, "agent opened: it gets new orbs again");
        }
        Ok(was.map(|was| (was, self.abilities(agent).connected)))
    }

    fn set_closed(&self, agent: &AgentId, closed: Option<super::Closed>) {
        let mut st = self.lock();
        if let Some(slot) = st.agents.get_mut(agent) {
            slot.closed = closed;
        }
        Self::update_closed_gauge(&st);
    }

    fn revoke(&self, agent: &AgentId) {
        let mut st = self.lock();
        if let Some(slot) = st.agents.get_mut(agent) {
            slot.removed = true;
            slot.closed = None;
            self.emit(BackendEvent::Removed {
                location: self.location(agent),
            });
            if let Some(old) = slot.session.take() {
                old.cancel.cancel();
                slot.unavailable_reason = "agent removed".into();
                self.emit(BackendEvent::AvailabilityChanged {
                    location: self.location(agent),
                    availability: Availability::Unavailable {
                        reason: slot.unavailable_reason.clone(),
                    },
                });
            }
        }
        Self::update_connected_gauge(&st);
        Self::update_closed_gauge(&st);
        tracing::info!(%agent, "agent removed");
    }

    fn abilities(&self, agent: &AgentId) -> Abilities {
        let st = self.lock();
        let slot = st.agents.get(agent);
        let unknown = match slot {
            Some(s) if !s.heard() => Some("it has not connected since the coordinator started"),
            Some(_) if st.restored.is_some() => {
                Some("the coordinator's database is from a backup (`orbd status`)")
            }
            _ => None,
        };
        let runtimes = slot
            .and_then(|s| s.hello.as_ref())
            .map(|h| h.runtimes.as_slice())
            .unwrap_or_default();
        let store = self.backups.is_some();
        Abilities {
            forced: false,
            stays: match store {
                true => "its agent does without the store",
                false => "orbs move only through the store, and the coordinator has none",
            },
            said: Vec::new(),
            shown: Vec::new(),
            unknown: unknown.map(str::to_owned),
            connected: slot.is_some_and(|s| s.session.is_some()),
            moves: runtimes
                .iter()
                .filter(|r| store && store_host(r).is_some())
                .map(|r| r.kind)
                .collect(),
        }
    }

    /// Ends session `sid` if it is still the current one.
    fn end_session(&self, agent: &AgentId, sid: Uuid, reason: String) {
        let mut st = self.lock();
        let Some(slot) = st.agents.get_mut(agent) else {
            return;
        };
        if slot.session.as_ref().map(|s| s.id) != Some(sid) {
            return;
        }
        slot.session = None;
        let age = slot
            .heartbeat
            .as_ref()
            .map(|(_, at)| format!(", last heartbeat {}s ago", at.elapsed().as_secs()))
            .unwrap_or_default();
        slot.unavailable_reason = format!("{reason}{age}");
        let reason = slot.unavailable_reason.clone();
        tracing::info!(%agent, %reason, "agent session ended");
        self.emit(BackendEvent::AvailabilityChanged {
            location: self.location(agent),
            availability: Availability::Unavailable { reason },
        });
        Self::update_connected_gauge(&st);
    }

    /// Handles one inbound message. Returns false if the session is stale (caller stops).
    /// Runs entirely under the registry lock so a replaced session can never emit.
    fn handle_event(&self, agent: &AgentId, sid: Uuid, event: pb::AgentEvent) -> bool {
        let mut st = self.lock();
        let current = st
            .agents
            .get(agent)
            .and_then(|s| s.session.as_ref())
            .map(|s| s.id);
        if current != Some(sid) {
            return false;
        }
        let Some(ev) = event.event else {
            tracing::warn!(%agent, "dropping agent message with no event");
            metrics::counter!("orbd_fleet_malformed_messages_total").increment(1);
            return true;
        };
        metrics::counter!("orbd_fleet_messages_total", "type" => event_type(&ev)).increment(1);
        match self.map_event(&mut st, agent, ev) {
            Ok(()) => {}
            Err(e) => {
                tracing::warn!(%agent, error = %e, "dropping malformed agent message");
                metrics::counter!("orbd_fleet_malformed_messages_total").increment(1);
            }
        }
        true
    }

    fn map_event(
        &self,
        st: &mut State,
        agent: &AgentId,
        ev: pb::agent_event::Event,
    ) -> Result<(), wire::WireError> {
        use pb::agent_event::Event as E;
        let key_of = |k: &Option<pb::CommandKey>| -> Result<CommandKey, wire::WireError> {
            CommandKey::try_from(
                k.as_ref()
                    .ok_or_else(|| wire::WireError("missing command key".into()))?,
            )
        };
        match ev {
            E::Hello(_) => tracing::warn!(%agent, "ignoring repeated Hello on live session"),
            E::Heartbeat(hb) => {
                if let Some(slot) = st.agents.get_mut(agent) {
                    if let Some(s) = slot.session.as_mut()
                        && hb.draining
                        && s.draining.is_none()
                    {
                        s.draining = Some(Instant::now());
                        tracing::info!(%agent, "agent is draining");
                        self.emit(BackendEvent::AvailabilityChanged {
                            location: self.location(agent),
                            availability: Availability::Draining,
                        });
                    }
                    let d = disk_report(&hb);
                    let a = agent.to_string();
                    metrics::gauge!("orbd_agent_memory_short", "agent" => a.clone())
                        .set(hb.memory_shortage.is_some() as u8 as f64);
                    metrics::gauge!("orbd_agent_disk_free_bytes", "agent" => a.clone())
                        .set(d.free_bytes as f64);
                    metrics::gauge!("orbd_agent_disk_total_bytes", "agent" => a.clone())
                        .set(d.total_bytes as f64);
                    metrics::gauge!("orbd_agent_disk_allocated_bytes", "agent" => a)
                        .set(d.allocated_bytes as f64);
                    for key in &hb.deleted_project_snapshot_keys {
                        slot.snapshots.remove(key);
                    }
                    slot.heartbeat = Some((hb, Instant::now()));
                }
                st.log_load();
            }
            E::Accepted(a) => {
                let key = key_of(&a.key)?;
                st.op_keys.insert(key.operation_id, key);
                self.emit(BackendEvent::Accepted { key });
            }
            E::Rejected(r) => {
                let key = key_of(&r.key)?;
                let failure = r
                    .failure
                    .as_ref()
                    .ok_or_else(|| wire::WireError("rejection without failure".into()))?
                    .try_into()?;
                st.op_keys.remove(&key.operation_id);
                self.emit(BackendEvent::Rejected { key, failure });
            }
            E::Progress(p) => {
                let key = key_of(&p.key)?;
                st.op_keys.insert(key.operation_id, key);
                self.emit(BackendEvent::Progress {
                    key,
                    phase: p.phase,
                    message: p.message,
                });
            }
            E::Log(l) => {
                let op = wire::operation_id(&l.operation_id)?;
                let stream = match pb::LogStream::try_from(l.stream) {
                    Ok(pb::LogStream::Stdout) => super::LogStream::Stdout,
                    Ok(pb::LogStream::Stderr) => super::LogStream::Stderr,
                    _ => return Err(wire::WireError(format!("log stream {}", l.stream))),
                };
                let Some(key) = st.op_keys.get(&op).copied() else {
                    metrics::counter!("orbd_fleet_logs_dropped_total", "reason" => "unknown_op")
                        .increment(1);
                    return Ok(());
                };
                let ev = BackendEvent::Log {
                    key,
                    chunk: LogChunk {
                        seq: l.seq,
                        stream,
                        data: l.data.into(),
                        dropped_before: l.dropped_before,
                    },
                };
                if self.log_tx.try_send(ev).is_err() {
                    metrics::counter!("orbd_fleet_logs_dropped_total", "reason" => "overflow")
                        .increment(1);
                }
            }
            E::Completed(c) => {
                let key = key_of(&c.key)?;
                let outcome: crate::model::CommandOutcome = c
                    .outcome
                    .as_ref()
                    .ok_or_else(|| wire::WireError("completion without outcome".into()))?
                    .try_into()?;
                if let crate::model::SnapshotDisposition::Published { snapshot } = &outcome.snapshot
                    && let Some(slot) = st.agents.get_mut(agent)
                {
                    slot.snapshots.insert(snapshot.key.0.clone());
                }
                st.op_keys.insert(key.operation_id, key);
                self.emit(BackendEvent::Completed { key, outcome });
            }
            E::CancelResult(c) => {
                let key = key_of(&c.key)?;
                match pb::CancelStatus::try_from(c.status) {
                    // The agent replays Completed; nothing more to do.
                    Ok(pb::CancelStatus::AlreadyTerminal) | Ok(pb::CancelStatus::Cancelling) => {}
                    // Tombstone written: reconciliation will show CancelledBeforeAccept.
                    Ok(pb::CancelStatus::RecordedBeforeAccept) => {
                        self.emit(BackendEvent::ReconcileNeeded { key });
                    }
                    _ => return Err(wire::WireError(format!("cancel status {}", c.status))),
                }
            }
            E::Saved(s) => {
                let orb = |o: &pb::SavedOrb| Ok((wire::orb_id(&o.orb_id)?, o.generation));
                self.emit(BackendEvent::Saved {
                    location: self.location(agent),
                    orbs: s
                        .orbs
                        .iter()
                        .map(orb)
                        .collect::<Result<_, wire::WireError>>()?,
                });
            }
            E::Copies(c) => {
                let fetch = crate::model::FetchId::parse(&c.failed_fetch_id).ok();
                let failure = c.failure.as_ref().map(TryInto::try_into).transpose()?;
                let copy = |p: &pb::Copy| {
                    Ok((
                        wire::orb_id(&p.orb_id)?,
                        crate::model::OrbVersion(p.version.clone()),
                    ))
                };
                self.emit(BackendEvent::Copies {
                    location: self.location(agent),
                    only: match c.orb_id.as_str() {
                        "" => None,
                        o => Some(wire::orb_id(o)?),
                    },
                    copies: c
                        .copies
                        .iter()
                        .map(copy)
                        .collect::<Result<_, wire::WireError>>()?,
                    failure: fetch.zip(failure),
                });
            }
            // Unsolicited: an orb the agent saw stop outside any command.
            E::Reconcile(r) if r.correlation_id.is_empty() => {
                self.emit(BackendEvent::OrbsObserved {
                    asked_ms: None,
                    location: self.location(agent),
                    orbs: page_from_wire(r)?.orbs,
                });
            }
            E::Reconcile(r) => {
                let waiter = st
                    .agents
                    .get_mut(agent)
                    .and_then(|s| s.session.as_mut())
                    .and_then(|s| s.pending_reconcile.remove(&r.correlation_id));
                match waiter {
                    Some(w) => {
                        let _ = w.send(r);
                    }
                    None => tracing::debug!(%agent, "reconcile response with no waiter"),
                }
            }
        }
        Ok(())
    }
}

fn disk_report(hb: &pb::Heartbeat) -> crate::model::DiskReport {
    crate::model::DiskReport {
        free_bytes: hb.disk_free_bytes,
        total_bytes: hb.disk_total_bytes,
        allocated_bytes: hb.disk_allocated_bytes,
        reserve_bytes: hb.disk_reserve_bytes,
    }
}

fn event_type(ev: &pb::agent_event::Event) -> &'static str {
    use pb::agent_event::Event as E;
    match ev {
        E::Hello(_) => "hello",
        E::Heartbeat(_) => "heartbeat",
        E::Accepted(_) => "accepted",
        E::Rejected(_) => "rejected",
        E::Progress(_) => "progress",
        E::Log(_) => "log",
        E::Completed(_) => "completed",
        E::CancelResult(_) => "cancel_result",
        E::Reconcile(_) => "reconcile",
        E::Saved(_) => "saved",
        E::Copies(_) => "copies",
    }
}

fn to_bytes_err(e: wire::WireError) -> BackendError {
    BackendError::Invalid(e.to_string())
}

#[async_trait]
impl ComputeBackend for FleetBackend {
    fn id(&self) -> &BackendId {
        &self.inner.id
    }

    fn capabilities(
        &self,
        target: &ExecutionTarget,
    ) -> Result<BackendCapabilities, CapabilityError> {
        capabilities::for_target(target)
    }

    async fn candidates(
        &self,
        request: PlacementRequest,
    ) -> Result<Vec<PlacementCandidate>, BackendError> {
        let ExecutionTarget::Fleet { runtime } = request.target else {
            return Err(BackendError::Invalid(
                "fleet backend serves only fleet execution targets".into(),
            ));
        };
        let restrict = match &request.existing {
            None => None,
            Some(loc) => match self.inner.agent_of(loc) {
                Ok(a) => Some(a),
                // Another backend's or unknown agent's location: nothing here.
                Err(_) => return Ok(Vec::new()),
            },
        };
        let named = request.project_snapshot.as_ref();
        let named = named.zip(self.inner.backups.as_ref());
        if let Some((key, b)) = named {
            b.snapshot_named(&self.inner.db, key.as_str()).await;
        }
        let st = self.inner.lock();
        let fetchable = named.map(|(key, b)| b.fetchable(&st, key.as_str(), runtime));
        let mut out = Vec::new();
        for (agent, slot) in &st.agents {
            if restrict.as_ref().is_some_and(|r| r != agent) {
                continue;
            }
            // A removed agent's orbs stay there, unavailable; it gets no new ones.
            if slot.removed && restrict.is_none() {
                continue;
            }
            let hello = slot.hello.as_ref();
            let caps = hello.and_then(|h| capabilities::said(runtime, h));
            let (capabilities, ceiling) = match (caps, slot.hello.as_ref()) {
                (Some(caps), Some(hello)) => (
                    caps,
                    hello.capacity.map(Resources::from).unwrap_or_default(),
                ),
                // An existing orb's location stays visible (as Unavailable) even if the
                // agent has not reconnected since a coordinator restart.
                _ if restrict.is_some() => (capabilities::ceiling(runtime), Resources::default()),
                _ => continue,
            };
            let availability = if slot.removed {
                Availability::Unavailable {
                    reason: "agent removed".into(),
                }
            } else if let Some(s) = slot.session.as_ref() {
                if s.draining.is_some() {
                    Availability::Draining
                } else {
                    Availability::Available
                }
            } else if slot.unavailable_reason.is_empty() {
                Availability::Unavailable {
                    reason: "agent has not connected".into(),
                }
            } else {
                Availability::Unavailable {
                    reason: slot.unavailable_reason.clone(),
                }
            };
            out.push(PlacementCandidate {
                location: self.inner.location(agent),
                availability,
                capabilities,
                capacity_pool: agent.to_string(),
                capacity_ceiling: ceiling,
                demand: request.resources,
                disk: slot.heartbeat.as_ref().map(|(hb, _)| disk_report(hb)),
                memory: slot
                    .heartbeat
                    .as_ref()
                    .filter(|(hb, _)| hb.memory_available_bytes > 0)
                    .map(|(hb, _)| {
                        let all = hb.memory_available_bytes.max(hb.memory_for_wakes_bytes);
                        crate::model::MemoryReport {
                            available_bytes: match restrict {
                                Some(_) => all,
                                None => hb.memory_available_bytes,
                            },
                            for_wakes_bytes: all,
                            reserve_bytes: hb.memory_reserve_bytes,
                        }
                    }),
                short: (slot.heartbeat.as_ref())
                    .is_some_and(|(hb, _)| hb.memory_shortage.is_some()),
                load: slot.load(),
                has_project_snapshot: request
                    .project_snapshot
                    .as_ref()
                    .is_some_and(|k| slot.snapshots.contains(k.as_str())),
                can_fetch_snapshot: fetchable.as_ref().is_some_and(|f| f.contains(agent)),
                pool: slot.pool(),
            });
        }
        Ok(out)
    }

    async fn submit(&self, delivery: CommandDelivery) -> Result<(), BackendError> {
        let agent = self.inner.agent_of(&delivery.location)?;
        let secrets = match &delivery.secrets {
            CommandSecrets::None => None,
            CommandSecrets::Bootstrap(env) => Some(pb::CommandSecrets {
                guest_env: env
                    .0
                    .iter()
                    .map(|(n, v)| pb::EnvVar {
                        name: n.clone(),
                        value: v.expose_secret().to_owned(),
                    })
                    .collect(),
            }),
        };
        let msg = pb::CommandDelivery {
            orb_exists: delivery.orb_exists,
            version: delivery.version.clone().unwrap_or_default(),
            command: Some((&delivery.command).into()),
            controller_epoch: delivery.controller_epoch,
            orb: Some((&delivery.orb).try_into().map_err(to_bytes_err)?),
            work_remaining_ms: delivery.budget.work_remaining_ms,
            cleanup_remaining_ms: delivery.budget.cleanup_remaining_ms,
            secrets,
        };
        let key = delivery.command.key();
        self.inner.lock().op_keys.insert(key.operation_id, key);
        self.inner.send_to(
            &agent,
            pb::CoordinatorEvent {
                event: Some(pb::coordinator_event::Event::Command(msg)),
            },
        )
    }

    async fn cancel(&self, request: CancelRequest) -> Result<(), BackendError> {
        let agent = self.inner.agent_of(&request.location)?;
        self.inner.send_to(
            &agent,
            pb::CoordinatorEvent {
                event: Some(pb::coordinator_event::Event::Cancel(pb::CancelCommand {
                    key: Some(request.key.into()),
                    reason: request.reason,
                })),
            },
        )
    }

    async fn reconcile(&self, query: ReconcileQuery) -> Result<ReconcilePage, BackendError> {
        let agent = self.inner.agent_of(&query.location)?;
        let correlation_id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        let req = pb::ReconcileRequest {
            correlation_id: correlation_id.clone(),
            operation_ids: query
                .operations
                .iter()
                .map(|k| k.operation_id.to_string())
                .collect(),
            orb_ids: query.orbs.iter().map(|o| o.to_string()).collect(),
            all_orbs: query.operations.is_empty() && query.orbs.is_empty(),
            page_token: query.page_token.unwrap_or_default(),
        };
        {
            let mut st = self.inner.lock();
            let session = st
                .agents
                .get_mut(&agent)
                .and_then(|s| s.session.as_mut())
                .ok_or_else(|| BackendError::Unavailable(format!("agent {agent} not connected")))?;
            session
                .tx
                .send(pb::CoordinatorEvent {
                    event: Some(pb::coordinator_event::Event::Reconcile(req)),
                })
                .map_err(|_| BackendError::Unavailable(format!("agent {agent} session closed")))?;
            session.pending_reconcile.insert(correlation_id.clone(), tx);
        }
        let resp = match tokio::time::timeout(RECONCILE_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                return Err(BackendError::Unavailable(format!(
                    "agent {agent} session ended during reconcile"
                )));
            }
            Err(_) => {
                if let Some(s) = self
                    .inner
                    .lock()
                    .agents
                    .get_mut(&agent)
                    .and_then(|s| s.session.as_mut())
                {
                    s.pending_reconcile.remove(&correlation_id);
                }
                return Err(BackendError::Unavailable(format!(
                    "agent {agent} did not answer reconcile in time"
                )));
            }
        };
        page_from_wire(resp).map_err(|e| BackendError::Other(format!("agent {agent}: {e}")))
    }

    async fn acknowledge_completion(
        &self,
        location: &Location,
        key: CommandKey,
    ) -> Result<(), BackendError> {
        let agent = self.inner.agent_of(location)?;
        self.inner.lock().op_keys.remove(&key.operation_id);
        self.inner.send_to(
            &agent,
            pb::CoordinatorEvent {
                event: Some(pb::coordinator_event::Event::Ack(
                    pb::AcknowledgeCompletion {
                        key: Some(key.into()),
                    },
                )),
            },
        )
    }

    fn orb_disk(
        &self,
        location: &Location,
    ) -> Option<HashMap<crate::model::OrbId, super::OrbDiskUse>> {
        let agent = self.inner.agent_of(location).ok()?;
        let st = self.inner.lock();
        let slot = st.agents.get(&agent)?;
        let (hb, at) = slot.heartbeat.as_ref()?;
        if slot.session.as_ref().is_some_and(|s| *at < s.opened) {
            return None;
        }
        Some(
            hb.orb_disk
                .iter()
                .filter_map(|u| {
                    let id = crate::model::OrbId::parse(&u.orb_id).ok()?;
                    Some((
                        id,
                        super::OrbDiskUse {
                            allocated_bytes: u.allocated_bytes,
                            checkpoint_bytes: u.checkpoint_bytes,
                        },
                    ))
                })
                .collect(),
        )
    }

    fn host_absence(&self, location: &Location) -> Option<std::time::Duration> {
        let agent = self.inner.agent_of(location).ok()?;
        let st = self.inner.lock();
        let slot = st.agents.get(&agent)?;
        if slot.removed {
            return Some(std::time::Duration::MAX);
        }
        if slot.session.is_some() {
            return None;
        }
        slot.heartbeat.as_ref().map(|(_, at)| at.elapsed())
    }

    fn closed(&self, location: &Location) -> Option<super::Closed> {
        let agent = self.inner.agent_of(location).ok()?;
        self.inner.lock().agents.get(&agent)?.closed
    }

    fn pool(&self, location: &Location) -> Option<PoolId> {
        let agent = self.inner.agent_of(location).ok()?;
        self.inner.lock().agents.get(&agent)?.pool()
    }

    fn orb_host(&self, location: &Location, target: &ExecutionTarget) -> Option<super::OrbHost> {
        let ExecutionTarget::Fleet { runtime } = target else {
            return None;
        };
        let kind = pb::RuntimeKind::from(*runtime) as i32;
        let agent = self.inner.agent_of(location).ok()?;
        let st = self.inner.lock();
        let slot = st.agents.get(&agent)?;
        let hello = slot.hello.as_ref();
        let runtime = hello.and_then(|h| h.runtimes.iter().find(|r| r.kind == kind));
        Some(super::OrbHost {
            removed: slot.removed,
            connected: slot.session.is_some(),
            draining: (slot.session.as_ref())
                .and_then(|s| s.draining)
                .map(|t| t.elapsed()),
            away: match (&slot.session, &slot.heartbeat) {
                (None, Some((_, at))) => Some(at.elapsed()),
                _ => None,
            },
            runs: hello.map(|_| runtime.is_some()),
            store: runtime.and_then(store_host),
            refused: runtime
                .and_then(|r| r.store.as_ref())
                .map_or_else(String::new, |s| s.refused.clone()),
            pool: slot.pool(),
        })
    }

    fn orb_hosts(&self, target: &ExecutionTarget) -> Vec<(Location, super::OrbHost)> {
        let agents: Vec<AgentId> = self.inner.lock().agents.keys().cloned().collect();
        let at = |agent_id| Location::Fleet {
            backend_id: self.id().clone(),
            agent_id,
        };
        let all = agents.into_iter().map(at);
        all.filter_map(|l| self.orb_host(&l, target).map(|h| (l, h)))
            .collect()
    }

    fn disk(&self, location: &Location) -> Option<(crate::model::DiskReport, u64)> {
        let agent = self.inner.agent_of(location).ok()?;
        let st = self.inner.lock();
        let slot = st.agents.get(&agent)?;
        let capacity = slot.hello.as_ref()?.capacity.map(Resources::from)?;
        let (hb, _) = slot.heartbeat.as_ref()?;
        Some((disk_report(hb), capacity.disk_bytes))
    }

    fn copy_order(
        &self,
        location: &Location,
        orb: &crate::model::OrbDefinition,
        generation: u64,
        order: super::CopyOrder<'_>,
    ) -> Result<(), BackendError> {
        let agent = self.inner.agent_of(location)?;
        let (version, fetch) = match order {
            super::CopyOrder::Delete(v) => (v, None),
            super::CopyOrder::Fetch(v, f) => (v, Some(f)),
        };
        let order = pb::CopyOrder {
            controller_epoch: self.inner.controller_epoch,
            orb: Some(orb.try_into().map_err(to_bytes_err)?),
            generation,
            version: version.0.clone(),
            fetch: fetch.map(Into::into),
        };
        self.inner.send_to(
            &agent,
            pb::CoordinatorEvent {
                event: Some(pb::coordinator_event::Event::Copy(order)),
            },
        )
    }

    fn answer_saved(
        &self,
        location: &Location,
        orb: crate::model::OrbId,
        generation: u64,
        answer: Result<(), String>,
    ) -> Result<(), BackendError> {
        let agent = self.inner.agent_of(location)?;
        let answer = pb::SavedOrbAnswer {
            orb: Some(pb::SavedOrb {
                orb_id: orb.to_string(),
                generation,
            }),
            wake: answer.is_ok(),
            reason: answer.err().unwrap_or_default(),
        };
        self.inner.send_to(
            &agent,
            pb::CoordinatorEvent {
                event: Some(pb::coordinator_event::Event::Saved(answer)),
            },
        )
    }

    fn wake_releases(
        &self,
        location: &Location,
    ) -> HashMap<crate::model::OrbId, super::WakeRelease> {
        let Ok(agent) = self.inner.agent_of(location) else {
            return HashMap::new();
        };
        let st = self.inner.lock();
        let Some((hb, _)) = st.agents.get(&agent).and_then(|a| a.heartbeat.as_ref()) else {
            return HashMap::new();
        };
        hb.wake_releases
            .iter()
            .filter_map(|r| {
                let id = crate::model::OrbId::parse(&r.orb_id).ok()?;
                Some((
                    id,
                    super::WakeRelease {
                        checkpoint_generation: r.checkpoint_generation,
                        bytes: r.bytes,
                    },
                ))
            })
            .collect()
    }
}

fn page_from_wire(resp: pb::ReconcileResponse) -> Result<ReconcilePage, wire::WireError> {
    let bad = |m: &str| wire::WireError(m.to_owned());
    let mut operations = Vec::with_capacity(resp.operations.len());
    for op in &resp.operations {
        let key = CommandKey::try_from(op.key.as_ref().ok_or_else(|| bad("operation key"))?)?;
        let status = match pb::OperationStatus::try_from(op.status) {
            Ok(pb::OperationStatus::NotAccepted) => OperationStatus::NotAccepted,
            Ok(pb::OperationStatus::CancelledBeforeAccept) => {
                OperationStatus::CancelledBeforeAccept
            }
            Ok(pb::OperationStatus::Running) => OperationStatus::Running,
            Ok(pb::OperationStatus::Unknown) => OperationStatus::Unknown,
            Ok(pb::OperationStatus::Completed) => OperationStatus::Completed(
                op.outcome
                    .as_ref()
                    .ok_or_else(|| bad("completed operation without outcome"))?
                    .try_into()?,
            ),
            _ => return Err(wire::WireError(format!("operation status {}", op.status))),
        };
        operations.push((key, status));
    }
    let mut orbs = Vec::with_capacity(resp.orbs.len());
    for o in &resp.orbs {
        orbs.push(ObservedOrb {
            id: wire::orb_id(&o.orb_id)?,
            generation: o.generation,
            state: o
                .state
                .as_ref()
                .ok_or_else(|| bad("orb state"))?
                .try_into()?,
            saved: o.saved,
            copy: match o.copy.as_str() {
                "" => None,
                v => Some(crate::model::OrbVersion(v.into())),
            },
        });
    }
    // One that makes no sense only leaves its orb without.
    let definitions = resp.definitions.iter().filter_map(|d| d.try_into().ok());
    Ok(ReconcilePage {
        operations,
        orbs,
        definitions: definitions.collect(),
        next_page_token: (!resp.next_page_token.is_empty()).then_some(resp.next_page_token),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_load_that_is_old_is_not_known() {
        let db = crate::coordinator::db::test_connection();
        db.execute(
            "INSERT INTO agents(id, key_sha256, cert_not_after_ms, enrolled_ms)
             VALUES ('agent-a', '', 0, 0)",
            [],
        )
        .unwrap();
        let mut slot = AgentSlot::new(registry::load(&db).unwrap().remove(0));
        let mut load = |age| {
            let hb = pb::Heartbeat {
                cpu_threads: 4,
                ..Default::default()
            };
            slot.heartbeat = Some((hb, Instant::now() - age));
            slot.load().is_some()
        };
        assert!(load(Duration::ZERO));
        assert!(!load(LOAD_WINDOW));
    }
}
