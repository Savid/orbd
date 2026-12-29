//! Boat backend: each orb is a Boat sandbox (<https://boat.dev>), driven by the
//! coordinator over Boat's HTTP API. There is no agent: the executor runs in the
//! coordinator, with its receipts in its own SQLite store (`boat.sqlite` in the
//! coordinator's state directory).
//!
//! * Spawn creates the sandbox (or resumes it), then starts `amp orb bootstrap` in it as
//!   `user`. Boat's base machine is used, not Amp's orb image: the Amp CLI is installed
//!   on first spawn.
//! * Pause stops the sandbox. Boat keeps its disk, not its processes, for at least 14 days;
//!   set `idle_orb_ttl_days` below that. An orb whose sandbox or disk is gone is not
//!   spawned: it would be an empty one.
//! * Delete deletes the sandbox and its snapshots.
//!
//! Sandboxes are created with `noEnv` (none of the Boat account's secrets), labelled
//! with the orb's internal id and disk incarnation, and with an idempotency key, so a
//! lost create response is found again instead of creating a second sandbox.

mod api;
mod executor;

use super::{
    Availability, BackendError, BackendHandle, CancelRequest, CapabilityError, CommandDelivery,
    ComputeBackend, Place, PlacementCandidate, PlacementRequest, ReconcilePage, ReconcileQuery,
};
use crate::config::coordinator::{BOAT_BACKEND, BoatConfig};
use crate::coordinator::store::RetiredUndeleted;
use crate::model::{
    AllocationId, BackendCapabilities, BackendId, BackendProfileId, BackendScopeId,
    CapabilityRequirements, CommandKey, DiskReport, ExecutionTarget, Location, MIB, OperationId,
    OrbId, PausePolicy, PoolId, Resources, SleepCapability, SleepingCompute, SnapshotCapability,
    SpecTemplate, Support,
};
use crate::secrets::SecretKey;
use anyhow::Context;
use async_trait::async_trait;
use futures::StreamExt;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio_stream::wrappers::UnboundedReceiverStream;

/// One Boat machine size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    /// Boat's `type`.
    pub name: &'static str,
    pub vcpus: u32,
    pub memory_mib: u64,
}

/// Boat's sizes (<https://docs.boat.dev/machines>). `large` and `xlarge` need a paid plan.
pub const SIZES: [Size; 4] = [
    Size {
        name: "small",
        vcpus: 2,
        memory_mib: 4096,
    },
    Size {
        name: "default",
        vcpus: 4,
        memory_mib: 8192,
    },
    Size {
        name: "large",
        vcpus: 8,
        memory_mib: 16384,
    },
    Size {
        name: "xlarge",
        vcpus: 16,
        memory_mib: 32768,
    },
];

pub fn size_for(vcpus: u32, memory_mib: u64) -> Option<Size> {
    SIZES
        .into_iter()
        .find(|s| s.vcpus == vcpus && s.memory_mib == memory_mib)
}

pub fn describe_sizes() -> String {
    let all: Vec<String> = SIZES
        .iter()
        .map(|s| format!("{} vCPUs/{} MiB ({})", s.vcpus, s.memory_mib, s.name))
        .collect();
    all.join(", ")
}

/// Boat keeps the disk of a stopped sandbox at least this long, and may delete it then.
pub const DISK_KEPT_DAYS: u64 = 14;

/// Whether orbs that need this can run on Boat, in one of its sizes.
pub fn can_run(needs: &CapabilityRequirements, vcpus: u32, memory_mib: u64) -> bool {
    size_for(vcpus, memory_mib).is_some_and(|size| {
        let spec = SpecTemplate {
            target: ExecutionTarget::Provider {
                profile: BackendProfileId::new(size.name),
            },
            resources: Resources::default(),
            requirements: needs.clone(),
            pause_policy: PausePolicy::DiskOnly,
        };
        capabilities().check(&spec).is_empty()
    })
}

/// The one capacity pool and scope: the configured Boat account.
const POOL: &str = "boat";

pub struct BoatBackend {
    id: BackendId,
    /// The agents' pool it is the last place of.
    pool: PoolId,
    ceiling: Resources,
    /// Or why it could not be started.
    executor: Result<Arc<executor::Executor>, String>,
}

impl BoatBackend {
    /// Opens the backend's store and resumes its unfinished operations. If that fails, only
    /// Boat does not run, not the coordinator with it.
    pub async fn start(
        config: &BoatConfig,
        idle_orb_ttl_days: u64,
        state_dir: &std::path::Path,
        key: Arc<SecretKey>,
        cancelled: HashSet<OperationId>,
    ) -> BackendHandle {
        if !(1..DISK_KEPT_DAYS).contains(&idle_orb_ttl_days) {
            tracing::warn!(
                idle_orb_ttl_days,
                "Boat may delete the disk of a sandbox stopped for {DISK_KEPT_DAYS} days, and its \
                 orb cannot start again then; set idle_orb_ttl_days below {DISK_KEPT_DAYS} so \
                 orbd deletes idle Boat orbs first"
            );
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let executor = Self::executor(config, state_dir, key, &cancelled, tx).await;
        let executor = executor.map_err(|e| {
            let why = format!("{e:#}");
            tracing::error!(
                "Boat is not started: {why}. No new orbs go there, and those on it can neither \
                 wake, pause nor be deleted, until that is corrected and the coordinator restarted"
            );
            why
        });
        let backend = Arc::new(BoatBackend {
            id: BackendId::new(BOAT_BACKEND),
            pool: config.pool.clone(),
            ceiling: Resources {
                vcpus: config.capacity.vcpus,
                memory_bytes: config.capacity.memory_mib.saturating_mul(MIB),
                // Boat sizes the disks; orbd does not limit them.
                disk_bytes: u64::MAX / 4,
            },
            executor,
        });
        BackendHandle {
            backend,
            events: UnboundedReceiverStream::new(rx).boxed(),
        }
    }

    async fn executor(
        config: &BoatConfig,
        state_dir: &std::path::Path,
        key: Arc<SecretKey>,
        cancelled: &HashSet<OperationId>,
        events: tokio::sync::mpsc::UnboundedSender<super::BackendEvent>,
    ) -> anyhow::Result<Arc<executor::Executor>> {
        let api_key = std::fs::read_to_string(&config.api_key_file)
            .with_context(|| format!("reading {}", config.api_key_file.display()))?;
        let api_key = api_key.trim();
        if api_key.is_empty() {
            anyhow::bail!("{} is empty", config.api_key_file.display());
        }
        let api = api::Client::new(&config.api_url, api_key.to_owned().into())?;
        let executor = executor::Executor::open(
            &state_dir.join(STORE),
            api,
            key,
            (config.auto_stop_secs > 0).then_some(config.auto_stop_secs),
            events,
        )?;
        executor.recover(cancelled).await?;
        executor.watch();
        Ok(executor)
    }

    fn running(&self) -> Result<&Arc<executor::Executor>, BackendError> {
        let not = |why: &String| BackendError::Other(format!("Boat was not started: {why}"));
        self.executor.as_ref().map_err(not)
    }

    fn check_location(&self, location: &Location) -> Result<(), BackendError> {
        match location {
            Location::External { backend_id, .. } if backend_id == &self.id => Ok(()),
            other => Err(BackendError::Invalid(format!(
                "location {other:?} does not belong to backend {}",
                self.id
            ))),
        }
    }
}

/// The executor's store, in the coordinator's state directory.
const STORE: &str = "boat.sqlite";

/// The ids at Boat of the sandboxes of `orbs`, as far as the store can be read and has them.
pub(crate) fn sandbox_ids(
    state_dir: &std::path::Path,
    orbs: &[RetiredUndeleted],
) -> HashMap<OrbId, String> {
    let mut ids = HashMap::new();
    if orbs.is_empty() {
        return ids;
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE;
    let Ok(db) = rusqlite::Connection::open_with_flags(state_dir.join(STORE), flags) else {
        return ids;
    };
    for o in orbs {
        let sql = "SELECT sandbox_id FROM sandboxes WHERE orb_id = ?1 AND sandbox_id IS NOT NULL";
        if let Ok(id) = db.query_row(sql, [o.id.to_string()], |r| r.get(0)) {
            ids.insert(o.id, id);
        }
    }
    ids
}

fn capabilities() -> BackendCapabilities {
    BackendCapabilities {
        arch: Some(crate::model::Arch::Amd64),
        // A stopped sandbox keeps its disk, not its processes, and bills no compute.
        sleep: SleepCapability::DiskOnly {
            compute: SleepingCompute::Released,
        },
        // Its machines have /dev/kvm, but orbd gives none to orbs there.
        nested_kvm: Support::Unsupported,
        // Boat's network is its own.
        egress_policy: Support::Unsupported,
        project_snapshots: SnapshotCapability::Unsupported,
    }
}

#[async_trait]
impl ComputeBackend for BoatBackend {
    fn id(&self) -> &BackendId {
        &self.id
    }

    fn broken(&self) -> Option<&str> {
        self.executor.as_ref().err().map(String::as_str)
    }

    fn capabilities(
        &self,
        target: &ExecutionTarget,
    ) -> Result<BackendCapabilities, CapabilityError> {
        match target {
            ExecutionTarget::Provider { profile } if SIZES.iter().any(|s| s.name == profile.0) => {
                Ok(capabilities())
            }
            other => Err(CapabilityError(format!(
                "the boat backend cannot serve {other:?}"
            ))),
        }
    }

    async fn candidates(
        &self,
        request: PlacementRequest,
    ) -> Result<Vec<PlacementCandidate>, BackendError> {
        let size = match &request.target {
            ExecutionTarget::Provider { profile } => profile.0.as_str(),
            _ => return Ok(Vec::new()),
        };
        let (location, availability) = match request.existing {
            // An existing orb can live nowhere else; its pause and delete need no start.
            Some(loc) if self.check_location(&loc).is_ok() => (loc, Availability::Available),
            Some(_) => return Ok(Vec::new()),
            None => (
                Location::External {
                    backend_id: self.id.clone(),
                    scope: BackendScopeId::new(POOL),
                    allocation_id: AllocationId::generate(),
                },
                // While Boat cannot start one, new orbs spill to other offerings.
                match self.running().map(|e| e.starts_refused(size)) {
                    Ok(Some(reason)) => Availability::Unavailable { reason },
                    _ => Availability::Available,
                },
            ),
        };
        let availability = match self.running() {
            Ok(_) => availability,
            Err(e) => Availability::Unavailable {
                reason: e.to_string(),
            },
        };
        Ok(vec![PlacementCandidate {
            location,
            availability,
            capabilities: capabilities(),
            capacity_pool: POOL.into(),
            capacity_ceiling: self.ceiling,
            demand: request.resources,
            memory: None,
            disk: Some(DiskReport {
                free_bytes: self.ceiling.disk_bytes,
                total_bytes: self.ceiling.disk_bytes,
                allocated_bytes: 0,
                reserve_bytes: 0,
            }),
            has_project_snapshot: false,
            overflow: false,
            pool: Some(self.pool.clone()),
        }])
    }

    fn pool(&self, location: &Location) -> Option<PoolId> {
        self.check_location(location).ok()?;
        Some(self.pool.clone())
    }

    fn place(&self) -> Option<Place> {
        Some(Place {
            pool: self.pool.clone(),
            capacity_pool: POOL.into(),
            capacity_ceiling: self.ceiling,
            refuses: match &self.executor {
                Ok(e) => e.refusals(),
                Err(_) => vec!["it was not started".into()],
            },
        })
    }

    async fn submit(&self, delivery: CommandDelivery) -> Result<(), BackendError> {
        self.check_location(&delivery.location)?;
        self.running()?
            .submit(delivery)
            .await
            .map_err(|e| BackendError::Other(format!("{e:#}")))
    }

    async fn cancel(&self, request: CancelRequest) -> Result<(), BackendError> {
        self.check_location(&request.location)?;
        self.running()?
            .cancel(request.key)
            .await
            .map_err(|e| BackendError::Other(format!("{e:#}")))
    }

    async fn reconcile(&self, query: ReconcileQuery) -> Result<ReconcilePage, BackendError> {
        self.check_location(&query.location)?;
        let mut operations = Vec::new();
        for key in query.operations {
            let status = self
                .running()?
                .status(key)
                .await
                .map_err(|e| BackendError::Other(format!("{e:#}")))?;
            operations.push((key, status));
        }
        Ok(ReconcilePage {
            operations,
            orbs: Vec::new(),
            definitions: Vec::new(),
            draining: false,
            next_page_token: None,
        })
    }

    async fn acknowledge_completion(
        &self,
        location: &Location,
        key: CommandKey,
    ) -> Result<(), BackendError> {
        self.check_location(location)?;
        self.running()?
            .acknowledge(key)
            .await
            .map_err(|e| BackendError::Other(format!("{e:#}")))
    }
}
