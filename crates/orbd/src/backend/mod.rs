//! The compute-backend seam.
//!
//! The coordinator core owns orb identity, placement choice, atomic admission and
//! reservations, request queueing, per-orb serialization, the command journal and
//! outbox, and applying results. A [`ComputeBackend`] supplies placement candidates and
//! capabilities, delivers commands, forwards cancellation, answers reconciliation, and
//! reports acceptance/progress/logs/completion as [`BackendEvent`]s.
//!
//! Executors (durable acceptance, execution, terminal receipts) live *behind* a
//! backend: on agents for the agent fleet ([`fleet`]); inside the coordinator, with a
//! backend-private store, for API backends ([`boat`]).
//!
//! Rules every backend follows:
//! * `submit` is a delivery attempt. It is neither durable acceptance nor completion.
//!   An `Err` does not prove the command was not accepted.
//! * Acceptance and completion are replayable: completion is re-sent until
//!   [`ComputeBackend::acknowledge_completion`] is called (after the core commits it).
//! * A transport disconnect does not end the event stream or any accepted operation.
//! * `NotAccepted` in reconciliation requires authoritative receipt evidence.

pub mod boat;
pub mod fleet;

use crate::model::{
    BackendCapabilities, BackendId, CommandKey, CommandOutcome, ExecutionBudget, ExecutionTarget,
    Location, OrbDefinition, PoolId, Resources,
};
use crate::secrets::PermittedGuestEnv;
use async_trait::async_trait;
use futures::stream::BoxStream;
use std::sync::Arc;

pub struct BackendHandle {
    pub backend: Arc<dyn ComputeBackend>,
    /// Single consumer: the coordinator core. Reconnects are handled inside the backend.
    pub events: BoxStream<'static, BackendEvent>,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// Transport or location unavailable. Does not prove anything about acceptance.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error("backend rejected request: {0}")]
    Invalid(String),
    #[error("backend failure: {0}")]
    Other(String),
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct CapabilityError(pub String);

/// Input to [`ComputeBackend::candidates`].
#[derive(Clone, Debug)]
pub struct PlacementRequest {
    pub target: ExecutionTarget,
    pub resources: Resources,
    /// For an existing orb: its recorded location. Candidates are then restricted to it
    /// (used to check availability/capacity before resuming), never anywhere else.
    pub existing: Option<Location>,
    /// Project snapshot the new orb should start from, if any (prefer locations holding it).
    pub project_snapshot: Option<crate::model::ProjectSnapshotKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// Disconnected or unhealthy. Not evidence that its orbs stopped.
    Unavailable {
        reason: String,
    },
    /// Connected but shutting down: takes no new commands until it reconnects.
    Draining,
}

#[derive(Clone, Debug)]
pub struct PlacementCandidate {
    pub location: Location,
    pub availability: Availability,
    pub capabilities: BackendCapabilities,
    /// Capacity pool this candidate draws from (an agent, a provider quota).
    pub capacity_pool: String,
    /// Gross ceiling of the pool. The core subtracts its own reservations; backends must
    /// not report an already-net figure.
    pub capacity_ceiling: Resources,
    /// Resources one orb of this request reserves in the pool (spec + overhead). The
    /// core replaces the disk figure with its headroom policy.
    pub demand: Resources,
    /// The location's disk as last reported; None until it reports.
    pub disk: Option<crate::model::DiskReport>,
    /// The location's memory as last reported; None when it does not report it.
    pub memory: Option<crate::model::MemoryReport>,
    /// How busy the location is as last reported; None if that is not known.
    pub load: Option<crate::model::LoadReport>,
    /// True when the location already holds the requested project snapshot.
    pub has_project_snapshot: bool,
    /// It could fetch it from the store.
    pub can_fetch_snapshot: bool,
    /// The pool it is in; None if that is not known.
    pub pool: Option<PoolId>,
}

impl PlacementCandidate {
    /// `bytes` of what its disk holds count as free.
    pub fn gains(&mut self, bytes: u64) {
        if let Some(d) = &mut self.disk {
            d.free_bytes = d.free_bytes.saturating_add(bytes);
            d.allocated_bytes = d.allocated_bytes.saturating_sub(bytes);
        }
    }
}

/// What a host is to do about its copy of an orb.
pub enum CopyOrder<'a> {
    /// Delete the one of this version.
    Delete(&'a crate::model::OrbVersion),
    /// Have one of this version, in place of any other.
    Fetch(&'a crate::model::OrbVersion, &'a crate::model::Fetch),
}

/// Domain form of a delivery. `secrets` is secret-bearing: never logged.
#[derive(Clone, Debug)]
pub struct CommandDelivery {
    pub command: crate::model::Command,
    pub controller_epoch: u64,
    pub budget: ExecutionBudget,
    pub orb: OrbDefinition,
    /// It was started before: its host is not to make a new disk for it.
    pub orb_exists: bool,
    /// The version it is to start from, if it sleeps in the store.
    pub version: Option<String>,
    pub location: Location,
    pub secrets: CommandSecrets,
}

#[derive(Clone, Debug, Default)]
pub enum CommandSecrets {
    #[default]
    None,
    Bootstrap(PermittedGuestEnv),
}

#[derive(Clone, Debug)]
pub struct CancelRequest {
    pub key: CommandKey,
    pub location: Location,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ReconcileQuery {
    pub location: Location,
    pub operations: Vec<CommandKey>,
    pub orbs: Vec<crate::model::OrbId>,
    pub page_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum OperationStatus {
    NotAccepted,
    CancelledBeforeAccept,
    Running,
    Completed(CommandOutcome),
    Unknown,
}

/// What a host says of one orb it has.
#[derive(Clone, Debug)]
pub struct ObservedOrb {
    pub id: crate::model::OrbId,
    /// Of the last command for it that the host took.
    pub generation: u64,
    pub state: crate::model::OrbState,
    /// It ran when its host stopped, and sleeps only for the host's restart: not asleep.
    pub saved: bool,
    /// It is only a copy, of this version. Known if the host was asked for all its orbs.
    pub copy: Option<crate::model::OrbVersion>,
}

#[derive(Clone, Debug)]
pub struct ReconcilePage {
    pub operations: Vec<(CommandKey, OperationStatus)>,
    pub orbs: Vec<ObservedOrb>,
    /// What these orbs are, if all were asked for.
    pub definitions: Vec<crate::model::OrbDefinition>,
    pub next_page_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug)]
pub struct LogChunk {
    pub seq: u64,
    pub stream: LogStream,
    pub data: bytes::Bytes,
    /// Chunks discarded before this one by bounded buffers.
    pub dropped_before: u64,
}

#[derive(Clone, Debug)]
pub enum BackendEvent {
    /// The executor durably accepted the command.
    Accepted {
        key: CommandKey,
    },
    /// The executor refused the delivery without executing anything.
    Rejected {
        key: CommandKey,
        failure: crate::model::CommandFailure,
    },
    Progress {
        key: CommandKey,
        phase: String,
        message: String,
    },
    Log {
        key: CommandKey,
        chunk: LogChunk,
    },
    /// Terminal; replayed until acknowledged.
    Completed {
        key: CommandKey,
        outcome: CommandOutcome,
    },
    /// The backend lost track of an operation's status; the core should reconcile.
    ReconcileNeeded {
        key: CommandKey,
    },
    AvailabilityChanged {
        location: Location,
        availability: Availability,
    },
    /// The location's host was removed for good (an agent revoked): it will never run,
    /// or answer for, anything sent to it.
    Removed {
        location: Location,
    },
    /// The host is about to be removed, or was closed: which orbs it has, by what hosts have
    /// said, each with its name (see `coordinator::removal`)?
    Removing {
        location: Location,
        reply: tokio::sync::mpsc::UnboundedSender<OrbsSaid>,
    },
    /// A host is back and asks whether orbs that ran when it stopped may run again: each
    /// with the generation it ran under. Asked again until it is told
    /// ([`ComputeBackend::answer_saved`]).
    Saved {
        location: Location,
        orbs: Vec<(crate::model::OrbId, u64)>,
    },
    /// Which stored versions a host has copies of: all of them, or that of `only`.
    Copies {
        location: Location,
        only: Option<crate::model::OrbId>,
        copies: Vec<(crate::model::OrbId, crate::model::OrbVersion)>,
        /// Why it could not fetch `only`, and by which fetch.
        failure: Option<(crate::model::FetchId, crate::model::CommandFailure)>,
    },
    /// Orb states observed outside any command (a VM that exited on its own). One that runs
    /// counts only with `asked_ms`: when its host was asked.
    OrbsObserved {
        asked_ms: Option<u64>,
        location: Location,
        orbs: Vec<ObservedOrb>,
    },
}

/// What one orb holds on its location's disk, as last measured there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrbDiskUse {
    pub allocated_bytes: u64,
    /// The part held by memory checkpoints.
    pub checkpoint_bytes: u64,
}

/// What waking one orb would free on its location's disk now, as the location last
/// reported it: a sleep held in RAM frees the checkpoint room its agent committed, a
/// checkpoint on disk frees its blocks where a restore reads it into memory. Only for a
/// wake from `checkpoint_generation`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeRelease {
    pub checkpoint_generation: u64,
    pub bytes: u64,
}

/// A host that an operator closed (`orbd agent close`): it gets no new orbs, and none is moved
/// to it. Those on it run, sleep, wake and leave as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    pub since_ms: u64,
}

impl Closed {
    /// Why nothing goes to `agent`.
    pub fn refusal(&self, agent: &str) -> String {
        format!(
            "{agent} is {self}: no orbs are placed on it or moved to it until `orbd agent open \
             {agent}`"
        )
    }
}

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "closed since {}", crate::cli::utc(self.since_ms))
    }
}

/// The answer to [`BackendEvent::Removing`].
#[derive(Debug)]
pub struct OrbsSaid {
    /// Name of each orb, and what is said of it.
    pub orbs: Vec<(String, String)>,
    /// The host has listed all it has since this process started: there are no others.
    pub listed: bool,
}

/// A host that an orb may be on, or go to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrbHost {
    /// Removed for good: it will never answer, or run, anything again.
    pub removed: bool,
    pub connected: bool,
    /// Since when it stops, if it is connected and does: it takes nothing any more.
    pub draining: Option<std::time::Duration>,
    /// Since when it is not connected, if it was since this process started.
    pub away: Option<std::time::Duration>,
    /// Whether it has the runtime asked about, as it said when it last connected; None if it
    /// has not since this process started.
    pub runs: Option<bool>,
    /// The pool it is in; None if it has not connected since this process started.
    pub pool: Option<PoolId>,
    /// How such orbs use the store there; None: they do not, as `refused` says.
    pub store: Option<StoreHost>,
    pub refused: String,
}

/// What a host has of what a stored orb needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreHost {
    pub needs: crate::model::Needs,
    /// See [`crate::model::StoreSupport::memory`].
    pub memory: String,
}

/// A backend that is one place for orbs itself, without agents, as operators see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub pool: PoolId,
    /// As in its [`PlacementCandidate`]s.
    pub capacity_pool: String,
    pub capacity_ceiling: Resources,
    /// Why it takes no new orbs now, or none of some kind.
    pub refuses: Vec<String>,
}

#[async_trait]
pub trait ComputeBackend: Send + Sync {
    fn id(&self) -> &BackendId;

    /// Why it could not be started; it then runs nothing until the coordinator's next start.
    fn broken(&self) -> Option<&str> {
        None
    }

    /// Static/configured feature ceiling for one execution profile.
    fn capabilities(
        &self,
        target: &ExecutionTarget,
    ) -> Result<BackendCapabilities, CapabilityError>;

    /// Eligible locations. No side effects.
    async fn candidates(
        &self,
        request: PlacementRequest,
    ) -> Result<Vec<PlacementCandidate>, BackendError>;

    /// Delivery attempt (see module docs).
    async fn submit(&self, delivery: CommandDelivery) -> Result<(), BackendError>;

    /// Requests cancellation; returning does not establish it.
    async fn cancel(&self, request: CancelRequest) -> Result<(), BackendError>;

    /// Bounded, paginated inspection of one location.
    async fn reconcile(&self, query: ReconcileQuery) -> Result<ReconcilePage, BackendError>;

    /// Called only after the core has committed the result and its consequences.
    async fn acknowledge_completion(
        &self,
        location: &Location,
        key: CommandKey,
    ) -> Result<(), BackendError>;

    /// Disk use of each orb at `location`, by orb id, as the location last reported it.
    /// None when the backend does not measure it, or the host has yet to say after it connected.
    fn orb_disk(
        &self,
        _location: &Location,
    ) -> Option<std::collections::HashMap<crate::model::OrbId, OrbDiskUse>> {
        None
    }

    /// How long `location`'s host has been gone: removed (forever, [`Duration::MAX`]),
    /// or disconnected since its last heartbeat this coordinator saw. None while it is
    /// connected (draining included) or when it cannot tell.
    fn host_absence(&self, _location: &Location) -> Option<std::time::Duration> {
        None
    }

    /// Set if an operator closed the host at `location`. The one thing that keeps orbs from
    /// it: `candidates` lists it all the same.
    fn closed(&self, _location: &Location) -> Option<Closed> {
        None
    }

    /// The pool that the host at `location` is in; None if that is not known.
    fn pool(&self, location: &Location) -> Option<PoolId>;

    /// None if its orbs live on agents.
    fn place(&self) -> Option<Place> {
        None
    }

    /// The host at `location` for orbs of `target`. None if there is no such host, or orbs of
    /// the backend cannot go from one to another.
    fn orb_host(&self, _location: &Location, _target: &ExecutionTarget) -> Option<OrbHost> {
        None
    }

    /// All of them.
    fn orb_hosts(&self, _target: &ExecutionTarget) -> Vec<(Location, OrbHost)> {
        Vec::new()
    }

    /// `location`'s disk as it last reported it, and the most that orbs may take of it.
    fn disk(&self, _location: &Location) -> Option<(crate::model::DiskReport, u64)> {
        None
    }

    /// Tells a host what to do about its copy of `orb`, unless it took a command for it later than
    /// `generation`. It answers with [`BackendEvent::Copies`].
    fn copy_order(
        &self,
        _location: &Location,
        _orb: &crate::model::OrbDefinition,
        _generation: u64,
        _order: CopyOrder<'_>,
    ) -> Result<(), BackendError> {
        Err(BackendError::Invalid("no copies of orbs here".into()))
    }

    /// Answers [`BackendEvent::Saved`] for one orb: it may run again, or why it stays asleep.
    fn answer_saved(
        &self,
        _location: &Location,
        _orb: crate::model::OrbId,
        _generation: u64,
        _answer: Result<(), String>,
    ) -> Result<(), BackendError> {
        Err(BackendError::Invalid("this host never asks".into()))
    }

    /// The hosts that are short of memory, and of how much ([`crate::model::MemoryReport`]).
    fn short_of_memory(&self) -> Vec<(Location, u64)> {
        Vec::new()
    }

    /// What waking each orb at `location` would free on its disk, by orb id, as the
    /// location last reported it ([`WakeRelease`]). Empty when it reports none.
    fn wake_releases(
        &self,
        _location: &Location,
    ) -> std::collections::HashMap<crate::model::OrbId, WakeRelease> {
        Default::default()
    }
}
