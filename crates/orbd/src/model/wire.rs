//! Conversions between the domain model and `orbd.control.v1` protobuf types.
//! Unknown or unspecified enum values and missing `oneof`s are rejected, never guessed.

use super::*;
use orbd_proto::control::v1 as pb;

#[derive(Debug, thiserror::Error)]
#[error("invalid wire message: {0}")]
pub struct WireError(pub String);

fn err<T>(msg: impl Into<String>) -> Result<T, WireError> {
    Err(WireError(msg.into()))
}

fn uuid<T>(s: &str, what: &str, f: impl FnOnce(uuid::Uuid) -> T) -> Result<T, WireError> {
    uuid::Uuid::parse_str(s)
        .map(f)
        .map_err(|_| WireError(format!("bad {what}: {s:?}")))
}

pub fn orb_id(s: &str) -> Result<OrbId, WireError> {
    uuid(s, "orb_id", OrbId)
}

pub fn operation_id(s: &str) -> Result<OperationId, WireError> {
    uuid(s, "operation_id", OperationId)
}

// --- enums ------------------------------------------------------------------

impl From<RuntimeKind> for pb::RuntimeKind {
    fn from(k: RuntimeKind) -> Self {
        match k {
            RuntimeKind::Fake => Self::Fake,
            RuntimeKind::Docker => Self::Docker,
            RuntimeKind::Qemu => Self::Qemu,
            RuntimeKind::Firecracker => Self::Firecracker,
        }
    }
}

pub fn runtime_kind(v: i32) -> Result<RuntimeKind, WireError> {
    Ok(match pb::RuntimeKind::try_from(v) {
        Ok(pb::RuntimeKind::Fake) => RuntimeKind::Fake,
        Ok(pb::RuntimeKind::Docker) => RuntimeKind::Docker,
        Ok(pb::RuntimeKind::Qemu) => RuntimeKind::Qemu,
        Ok(pb::RuntimeKind::Firecracker) => RuntimeKind::Firecracker,
        _ => return err(format!("runtime kind {v}")),
    })
}

macro_rules! failure_codes {
    ($($d:ident),* $(,)?) => {
        impl From<FailureCode> for pb::FailureCode {
            fn from(c: FailureCode) -> Self {
                match c { $(FailureCode::$d => Self::$d,)* }
            }
        }
        pub fn failure_code(v: i32) -> Result<FailureCode, WireError> {
            match pb::FailureCode::try_from(v) {
                $(Ok(pb::FailureCode::$d) => Ok(FailureCode::$d),)*
                _ => err(format!("failure code {v}")),
            }
        }
    };
}

failure_codes!(
    BackendUnavailable,
    InsufficientMemory,
    InsufficientDisk,
    QuotaExceeded,
    ImageNotReady,
    UnsupportedCapability,
    CheckpointIncompatible,
    CheckpointFailed,
    SnapshotFailed,
    GuestBootstrapFailed,
    SecretUnavailable,
    SpecMismatch,
    OperationConflict,
    StaleGeneration,
    StaleController,
    DeadlineExceeded,
    Cancelled,
    BackendFailure,
    OrbDeleted,
    InvalidRequest,
);

impl From<ProcessDisposition> for pb::ProcessDisposition {
    fn from(p: ProcessDisposition) -> Self {
        match p {
            ProcessDisposition::NotApplicable => Self::NotApplicable,
            ProcessDisposition::Preserved => Self::Preserved,
            ProcessDisposition::Lost => Self::Lost,
            ProcessDisposition::Unknown => Self::Unknown,
        }
    }
}

fn process_disposition(v: i32) -> Result<ProcessDisposition, WireError> {
    Ok(match pb::ProcessDisposition::try_from(v) {
        Ok(pb::ProcessDisposition::NotApplicable) => ProcessDisposition::NotApplicable,
        Ok(pb::ProcessDisposition::Preserved) => ProcessDisposition::Preserved,
        Ok(pb::ProcessDisposition::Lost) => ProcessDisposition::Lost,
        Ok(pb::ProcessDisposition::Unknown) => ProcessDisposition::Unknown,
        _ => return err(format!("process disposition {v}")),
    })
}

impl From<Arch> for pb::Arch {
    fn from(a: Arch) -> Self {
        match a {
            Arch::Amd64 => Self::Amd64,
            Arch::Arm64 => Self::Arm64,
        }
    }
}

/// Unspecified (older peers) is amd64.
pub fn arch(v: i32) -> Result<Arch, WireError> {
    Ok(match pb::Arch::try_from(v) {
        Ok(pb::Arch::Unspecified | pb::Arch::Amd64) => Arch::Amd64,
        Ok(pb::Arch::Arm64) => Arch::Arm64,
        _ => return err(format!("arch {v}")),
    })
}

impl From<StartKind> for pb::StartKind {
    fn from(s: StartKind) -> Self {
        match s {
            StartKind::NewDisk => Self::NewDisk,
            StartKind::MemoryRestore => Self::MemoryRestore,
            StartKind::ExistingDiskColdBoot => Self::ExistingDiskColdBoot,
            StartKind::AlreadyRunning => Self::AlreadyRunning,
        }
    }
}

fn start_kind(v: i32) -> Result<StartKind, WireError> {
    Ok(match pb::StartKind::try_from(v) {
        Ok(pb::StartKind::NewDisk) => StartKind::NewDisk,
        Ok(pb::StartKind::MemoryRestore) => StartKind::MemoryRestore,
        Ok(pb::StartKind::ExistingDiskColdBoot) => StartKind::ExistingDiskColdBoot,
        Ok(pb::StartKind::AlreadyRunning) => StartKind::AlreadyRunning,
        _ => return err(format!("start kind {v}")),
    })
}

// --- resources and spec -----------------------------------------------------

impl From<Resources> for pb::Resources {
    fn from(r: Resources) -> Self {
        Self {
            vcpus: r.vcpus,
            memory_bytes: r.memory_bytes,
            disk_bytes: r.disk_bytes,
        }
    }
}

impl From<pb::Resources> for Resources {
    fn from(r: pb::Resources) -> Self {
        Self {
            vcpus: r.vcpus,
            memory_bytes: r.memory_bytes,
            disk_bytes: r.disk_bytes,
        }
    }
}

/// Fleet specs only: a `Provider` execution target never reaches an agent.
impl TryFrom<&OrbSpec> for pb::OrbSpec {
    type Error = WireError;
    fn try_from(s: &OrbSpec) -> Result<Self, WireError> {
        let ExecutionTarget::Fleet { runtime } = &s.template.target else {
            return err("provider execution target cannot be sent to an agent");
        };
        let (pause_mode, on_failure) = match s.template.pause_policy {
            PausePolicy::DiskOnly => (pb::PauseMode::DiskOnly, None),
            PausePolicy::MemoryPreserving { on_failure } => {
                (pb::PauseMode::MemoryPreserving, Some(on_failure))
            }
        };
        let on_failure = match on_failure {
            None => pb::CheckpointFailurePolicy::Unspecified,
            Some(CheckpointFailurePolicy::KeepRunning) => pb::CheckpointFailurePolicy::KeepRunning,
            Some(CheckpointFailurePolicy::ColdStop) => pb::CheckpointFailurePolicy::ColdStop,
        };
        let req = &s.template.requirements;
        let nested = match req.nested_kvm {
            NestedKvmRequirement::NotRequired => pb::NestedKvm::NotRequired,
            NestedKvmRequirement::GuestDevice => pb::NestedKvm::GuestDevice,
            NestedKvmRequirement::GuestDeviceAndPreservedNestedState => {
                pb::NestedKvm::GuestDeviceAndPreservedState
            }
        };
        let snap_scope = match req.project_snapshots {
            SnapshotRequirement::NotRequired => pb::SnapshotScope::Unspecified,
            SnapshotRequirement::Required {
                scope: SnapshotScope::RecordedLocation,
            } => pb::SnapshotScope::RecordedLocation,
            SnapshotRequirement::Required {
                scope: SnapshotScope::BackendScope,
            } => pb::SnapshotScope::Backend,
        };
        let (source, fallback_image_ref) = match &s.initial_disk {
            InitialDiskSource::Image { image_ref } => (
                pb::initial_disk_source::Source::ImageRef(image_ref.clone()),
                String::new(),
            ),
            InitialDiskSource::ProjectSnapshot {
                snapshot,
                image_ref,
            } => (
                pb::initial_disk_source::Source::ProjectSnapshotKey(snapshot.key.0.clone()),
                image_ref.clone(),
            ),
        };
        Ok(Self {
            runtime: pb::RuntimeKind::from(*runtime) as i32,
            resources: Some(s.template.resources.into()),
            pause_mode: pause_mode as i32,
            on_checkpoint_failure: on_failure as i32,
            nested_kvm: nested as i32,
            initial_disk: Some(pb::InitialDiskSource {
                source: Some(source),
                fallback_image_ref,
            }),
            release_compute_when_paused: req.release_compute_when_paused,
            required_snapshot_scope: snap_scope as i32,
            arch: pb::Arch::from(req.arch) as i32,
            egress: req.egress.as_ref().map(Into::into),
        })
    }
}

impl TryFrom<&pb::OrbSpec> for OrbSpec {
    type Error = WireError;
    fn try_from(s: &pb::OrbSpec) -> Result<Self, WireError> {
        let runtime = runtime_kind(s.runtime)?;
        let pause_policy = match pb::PauseMode::try_from(s.pause_mode) {
            Ok(pb::PauseMode::DiskOnly) => PausePolicy::DiskOnly,
            Ok(pb::PauseMode::MemoryPreserving) => PausePolicy::MemoryPreserving {
                on_failure: match pb::CheckpointFailurePolicy::try_from(s.on_checkpoint_failure) {
                    Ok(pb::CheckpointFailurePolicy::KeepRunning) => {
                        CheckpointFailurePolicy::KeepRunning
                    }
                    Ok(pb::CheckpointFailurePolicy::ColdStop) => CheckpointFailurePolicy::ColdStop,
                    _ => return err("checkpoint failure policy"),
                },
            },
            _ => return err("pause mode"),
        };
        let nested_kvm = match pb::NestedKvm::try_from(s.nested_kvm) {
            Ok(pb::NestedKvm::NotRequired) => NestedKvmRequirement::NotRequired,
            Ok(pb::NestedKvm::GuestDevice) => NestedKvmRequirement::GuestDevice,
            Ok(pb::NestedKvm::GuestDeviceAndPreservedState) => {
                NestedKvmRequirement::GuestDeviceAndPreservedNestedState
            }
            _ => return err("nested kvm"),
        };
        let project_snapshots = match pb::SnapshotScope::try_from(s.required_snapshot_scope) {
            Ok(pb::SnapshotScope::Unspecified) => SnapshotRequirement::NotRequired,
            Ok(pb::SnapshotScope::RecordedLocation) => SnapshotRequirement::Required {
                scope: SnapshotScope::RecordedLocation,
            },
            Ok(pb::SnapshotScope::Backend) => SnapshotRequirement::Required {
                scope: SnapshotScope::BackendScope,
            },
            Err(_) => return err("snapshot scope"),
        };
        let disk = s
            .initial_disk
            .as_ref()
            .ok_or(WireError("initial disk source".into()))?;
        let initial_disk = match &disk.source {
            Some(pb::initial_disk_source::Source::ImageRef(r)) => InitialDiskSource::Image {
                image_ref: r.clone(),
            },
            Some(pb::initial_disk_source::Source::ProjectSnapshotKey(k)) => {
                if disk.fallback_image_ref.is_empty() {
                    return err("fallback image for a project snapshot");
                }
                InitialDiskSource::ProjectSnapshot {
                    snapshot: ProjectSnapshotRef {
                        key: ProjectSnapshotKey(k.clone()),
                    },
                    image_ref: disk.fallback_image_ref.clone(),
                }
            }
            None => return err("initial disk source"),
        };
        Ok(Self {
            template: SpecTemplate {
                target: ExecutionTarget::Fleet { runtime },
                resources: s
                    .resources
                    .map(Into::into)
                    .ok_or(WireError("resources".into()))?,
                requirements: CapabilityRequirements {
                    release_compute_when_paused: s.release_compute_when_paused,
                    nested_kvm,
                    project_snapshots,
                    arch: arch(s.arch)?,
                    egress: s.egress.as_ref().map(egress_policy).transpose()?,
                },
                pause_policy,
            },
            initial_disk,
        })
    }
}

impl TryFrom<&OrbDefinition> for pb::OrbDefinition {
    type Error = WireError;
    fn try_from(d: &OrbDefinition) -> Result<Self, WireError> {
        Ok(Self {
            orb_id: d.id.to_string(),
            amp_endpoint: d.identity.amp_endpoint.0.clone(),
            amp_orb_id: d.identity.amp_orb_id.0.clone(),
            offering_id: d.offering_id.0.clone(),
            spec: Some((&d.spec).try_into()?),
            spec_digest: d.spec_digest.0.clone(),
            egress: d.egress.as_ref().map(Into::into),
        })
    }
}

impl TryFrom<&pb::OrbDefinition> for OrbDefinition {
    type Error = WireError;
    fn try_from(d: &pb::OrbDefinition) -> Result<Self, WireError> {
        Ok(Self {
            id: orb_id(&d.orb_id)?,
            identity: OrbIdentity {
                amp_endpoint: AmpEndpointId(d.amp_endpoint.clone()),
                amp_orb_id: AmpOrbId::parse(&d.amp_orb_id).map_err(|e| WireError(e.to_string()))?,
            },
            offering_id: OfferingId(d.offering_id.clone()),
            spec: d
                .spec
                .as_ref()
                .ok_or(WireError("spec".into()))?
                .try_into()?,
            spec_digest: SpecDigest(d.spec_digest.clone()),
            egress: d.egress.as_ref().map(egress_policy).transpose()?,
        })
    }
}

impl From<&EgressPolicy> for pb::EgressPolicy {
    fn from(p: &EgressPolicy) -> Self {
        let (domains, ports, allow) = p.parts();
        Self {
            domains,
            ports,
            allow,
        }
    }
}

/// A policy from the wire, validated as one from orbd.yaml.
pub fn egress_policy(p: &pb::EgressPolicy) -> Result<EgressPolicy, WireError> {
    EgressPolicy::from_parts(&p.domains, &p.ports, &p.allow).map_err(WireError)
}

// --- commands ---------------------------------------------------------------

impl From<&Command> for pb::Command {
    fn from(c: &Command) -> Self {
        use pb::command::Action as A;
        let action = match &c.action {
            Action::Spawn => A::Spawn(pb::SpawnAction {}),
            Action::Pause { publish_snapshot } => A::Pause(pb::PauseAction {
                project_snapshot_key: publish_snapshot.as_ref().map(|k| k.0.clone()),
            }),
            Action::Delete => A::Delete(pb::DeleteAction {}),
        };
        Self {
            operation_id: c.operation_id.to_string(),
            orb_id: c.orb_id.to_string(),
            generation: c.generation,
            spec_digest: c.spec_digest.0.clone(),
            command_digest: c.command_digest.0.clone(),
            action: Some(action),
        }
    }
}

impl TryFrom<&pb::Command> for Command {
    type Error = WireError;
    fn try_from(c: &pb::Command) -> Result<Self, WireError> {
        use pb::command::Action as A;
        let action = match &c.action {
            Some(A::Spawn(_)) => Action::Spawn,
            Some(A::Pause(p)) => Action::Pause {
                publish_snapshot: p.project_snapshot_key.clone().map(ProjectSnapshotKey),
            },
            Some(A::Delete(_)) => Action::Delete,
            None => return err("unknown or missing command action"),
        };
        Ok(Self {
            operation_id: operation_id(&c.operation_id)?,
            orb_id: orb_id(&c.orb_id)?,
            generation: c.generation,
            spec_digest: SpecDigest(c.spec_digest.clone()),
            command_digest: CommandDigest(c.command_digest.clone()),
            action,
        })
    }
}

impl From<CommandKey> for pb::CommandKey {
    fn from(k: CommandKey) -> Self {
        Self {
            operation_id: k.operation_id.to_string(),
            orb_id: k.orb_id.to_string(),
            generation: k.generation,
        }
    }
}

impl TryFrom<&pb::CommandKey> for CommandKey {
    type Error = WireError;
    fn try_from(k: &pb::CommandKey) -> Result<Self, WireError> {
        Ok(Self {
            operation_id: operation_id(&k.operation_id)?,
            orb_id: orb_id(&k.orb_id)?,
            generation: k.generation,
        })
    }
}

impl From<&CommandFailure> for pb::CommandFailure {
    fn from(f: &CommandFailure) -> Self {
        Self {
            code: pb::FailureCode::from(f.code) as i32,
            message: f.message.clone(),
        }
    }
}

impl TryFrom<&pb::CommandFailure> for CommandFailure {
    type Error = WireError;
    fn try_from(f: &pb::CommandFailure) -> Result<Self, WireError> {
        Ok(Self {
            code: failure_code(f.code)?,
            message: f.message.clone(),
        })
    }
}

// --- state and outcomes -----------------------------------------------------

impl From<&OrbState> for pb::OrbState {
    fn from(s: &OrbState) -> Self {
        use pb::orb_state::Stable;
        let (last, fault, never_ran) = match s {
            OrbState::Known { state } => (state, None, false),
            OrbState::Faulted {
                last_known,
                reason,
                never_ran,
            } => (last_known, Some(reason.clone()), *never_ran),
        };
        let mut out = Self {
            fault,
            never_ran,
            ..Default::default()
        };
        out.stable = match last {
            StableOrbState::Uncreated => Stable::Uncreated,
            StableOrbState::Running => Stable::Running,
            StableOrbState::Sleeping { checkpoint } => {
                out.checkpoint_generation = checkpoint.generation;
                Stable::Sleeping
            }
            StableOrbState::DiskOnlyStopped { reason } => {
                out.disk_only_reason = reason.clone();
                Stable::DiskOnlyStopped
            }
            StableOrbState::Deleted => Stable::Deleted,
        } as i32;
        out
    }
}

impl TryFrom<&pb::OrbState> for OrbState {
    type Error = WireError;
    fn try_from(s: &pb::OrbState) -> Result<Self, WireError> {
        use pb::orb_state::Stable;
        let stable = match Stable::try_from(s.stable) {
            Ok(Stable::Uncreated) => StableOrbState::Uncreated,
            Ok(Stable::Running) => StableOrbState::Running,
            Ok(Stable::Sleeping) => StableOrbState::Sleeping {
                checkpoint: SleepCheckpointRef {
                    generation: s.checkpoint_generation,
                },
            },
            Ok(Stable::DiskOnlyStopped) => StableOrbState::DiskOnlyStopped {
                reason: s.disk_only_reason.clone(),
            },
            Ok(Stable::Deleted) => StableOrbState::Deleted,
            _ => return err(format!("orb state {}", s.stable)),
        };
        Ok(match &s.fault {
            None => OrbState::Known { state: stable },
            Some(reason) => OrbState::Faulted {
                never_ran: s.never_ran && stable == StableOrbState::Uncreated,
                last_known: stable,
                reason: reason.clone(),
            },
        })
    }
}

impl From<&CommandOutcome> for pb::CommandOutcome {
    fn from(o: &CommandOutcome) -> Self {
        use pb::command_outcome::Result as R;
        use pb::snapshot_disposition::Disposition as D;
        let result = match &o.result {
            Ok(ActionResult::Spawned {
                start,
                bootstrap_generation,
            }) => R::Spawned(pb::SpawnResult {
                start: pb::StartKind::from(*start) as i32,
                bootstrap_generation: *bootstrap_generation,
            }),
            Ok(ActionResult::Paused { checkpoint }) => R::Paused(pb::PauseResult {
                checkpoint_generation: checkpoint.as_ref().map(|c| c.generation),
            }),
            Ok(ActionResult::Deleted) => R::Deleted(pb::DeleteResult {}),
            Err(f) => R::Failure(f.into()),
        };
        let snapshot = match &o.snapshot {
            SnapshotDisposition::NotRequested => D::NotRequested(true),
            SnapshotDisposition::Published { snapshot } => {
                D::PublishedSnapshotKey(snapshot.key.0.clone())
            }
            SnapshotDisposition::NotPublished { reason } => D::NotPublishedReason(reason.clone()),
        };
        Self {
            result: Some(result),
            observed: Some((&o.observed).into()),
            processes: pb::ProcessDisposition::from(o.processes) as i32,
            snapshot: Some(pb::SnapshotDisposition {
                disposition: Some(snapshot),
            }),
        }
    }
}

impl TryFrom<&pb::CommandOutcome> for CommandOutcome {
    type Error = WireError;
    fn try_from(o: &pb::CommandOutcome) -> Result<Self, WireError> {
        use pb::command_outcome::Result as R;
        use pb::snapshot_disposition::Disposition as D;
        let result = match &o.result {
            Some(R::Spawned(s)) => Ok(ActionResult::Spawned {
                start: start_kind(s.start)?,
                bootstrap_generation: s.bootstrap_generation,
            }),
            Some(R::Paused(p)) => Ok(ActionResult::Paused {
                checkpoint: p
                    .checkpoint_generation
                    .map(|generation| SleepCheckpointRef { generation }),
            }),
            Some(R::Deleted(_)) => Ok(ActionResult::Deleted),
            Some(R::Failure(f)) => Err(f.try_into()?),
            None => return err("outcome result"),
        };
        let snapshot = match o.snapshot.as_ref().and_then(|s| s.disposition.as_ref()) {
            Some(D::NotRequested(_)) => SnapshotDisposition::NotRequested,
            Some(D::PublishedSnapshotKey(k)) => SnapshotDisposition::Published {
                snapshot: ProjectSnapshotRef {
                    key: ProjectSnapshotKey(k.clone()),
                },
            },
            Some(D::NotPublishedReason(r)) => {
                SnapshotDisposition::NotPublished { reason: r.clone() }
            }
            None => return err("snapshot disposition"),
        };
        Ok(Self {
            result,
            observed: o
                .observed
                .as_ref()
                .ok_or(WireError("observed".into()))?
                .try_into()?,
            processes: process_disposition(o.processes)?,
            snapshot,
        })
    }
}

// --- moves ------------------------------------------------------------------

impl From<MoveStepKind> for pb::MoveStep {
    fn from(s: MoveStepKind) -> Self {
        match s {
            MoveStepKind::Check => Self::Check,
            MoveStepKind::Fence => Self::Fence,
            MoveStepKind::Export => Self::Export,
            MoveStepKind::Import => Self::Import,
            MoveStepKind::Activate => Self::Activate,
            MoveStepKind::Release => Self::Release,
            MoveStepKind::Discard => Self::Discard,
            MoveStepKind::Unfence => Self::Unfence,
            MoveStepKind::Query => Self::Query,
        }
    }
}

fn move_step(v: i32) -> Result<MoveStepKind, WireError> {
    Ok(match pb::MoveStep::try_from(v) {
        Ok(pb::MoveStep::Check) => MoveStepKind::Check,
        Ok(pb::MoveStep::Fence) => MoveStepKind::Fence,
        Ok(pb::MoveStep::Export) => MoveStepKind::Export,
        Ok(pb::MoveStep::Import) => MoveStepKind::Import,
        Ok(pb::MoveStep::Activate) => MoveStepKind::Activate,
        Ok(pb::MoveStep::Release) => MoveStepKind::Release,
        Ok(pb::MoveStep::Discard) => MoveStepKind::Discard,
        Ok(pb::MoveStep::Unfence) => MoveStepKind::Unfence,
        Ok(pb::MoveStep::Query) => MoveStepKind::Query,
        _ => return err(format!("move step {v}")),
    })
}

fn move_id(s: &str) -> Result<MoveId, WireError> {
    uuid(s, "move_id", MoveId)
}

/// `epoch`: the coordinator's, which agents check as for commands.
pub fn move_order_pb(o: &MoveOrder, epoch: u64) -> Result<pb::MoveOrder, WireError> {
    let mut m = pb::MoveOrder {
        move_id: o.id.to_string(),
        controller_epoch: epoch,
        step: pb::MoveStep::from(o.step.kind()) as i32,
        orb: o.definition.as_ref().map(TryInto::try_into).transpose()?,
        orb_id: o.orb.to_string(),
        ..Default::default()
    };
    match &o.step {
        MoveStep::Check {
            bytes,
            spare,
            memory,
        } => (m.bytes, m.spare_bytes, m.memory) = (*bytes, *spare, *memory),
        MoveStep::Fence {
            generation,
            checkpoint,
            memory,
            to,
        } => {
            m.peer = to.clone();
            m.generation = *generation;
            m.checkpoint_generation = checkpoint.as_ref().map(|c| c.generation);
            m.memory = *memory;
        }
        MoveStep::Import(i) => {
            m.generation = i.generation;
            m.checkpoint_generation = i.checkpoint.as_ref().map(|c| c.generation);
            m.next_checkpoint_generation = i.next_checkpoint;
            m.bytes = i.bytes;
            m.spare_bytes = i.spare;
            m.peer = i.from.clone();
            m.restore = i.restore.as_ref().map(|r| pb::RestoreSource {
                store: Some((&r.store).into()),
                manifest: serde_json::to_string(&r.manifest).expect("serializes"),
            });
        }
        MoveStep::Release { leftover } => {
            m.leftover = leftover.is_some();
            m.peer = leftover.clone().unwrap_or_default();
        }
        MoveStep::Export
        | MoveStep::Activate
        | MoveStep::Discard
        | MoveStep::Unfence
        | MoveStep::Query => {}
    }
    Ok(m)
}

impl TryFrom<&pb::MoveOrder> for MoveOrder {
    type Error = WireError;
    fn try_from(m: &pb::MoveOrder) -> Result<Self, WireError> {
        let checkpoint = m
            .checkpoint_generation
            .map(|generation| SleepCheckpointRef { generation });
        let kind = move_step(m.step)?;
        let orb = orb_id(&m.orb_id)?;
        let definition: Option<OrbDefinition> =
            m.orb.as_ref().map(TryInto::try_into).transpose()?;
        if definition.as_ref().is_some_and(|d| d.id != orb)
            || kind.needs_definition() && definition.is_none()
        {
            return err("move order without its orb");
        }
        Ok(Self {
            id: move_id(&m.move_id)?,
            orb,
            definition,
            step: match kind {
                MoveStepKind::Check => MoveStep::Check {
                    bytes: m.bytes,
                    spare: m.spare_bytes,
                    memory: m.memory,
                },
                MoveStepKind::Fence => MoveStep::Fence {
                    generation: m.generation,
                    checkpoint,
                    memory: m.memory,
                    to: m.peer.clone(),
                },
                MoveStepKind::Export => MoveStep::Export,
                MoveStepKind::Import => MoveStep::Import(Import {
                    generation: m.generation,
                    checkpoint,
                    next_checkpoint: m.next_checkpoint_generation,
                    bytes: m.bytes,
                    spare: m.spare_bytes,
                    from: m.peer.clone(),
                    restore: m.restore.as_ref().map(restore_source).transpose()?,
                }),
                MoveStepKind::Activate => MoveStep::Activate,
                MoveStepKind::Release => MoveStep::Release {
                    leftover: m.leftover.then(|| m.peer.clone()),
                },
                MoveStepKind::Discard => MoveStep::Discard,
                MoveStepKind::Unfence => MoveStep::Unfence,
                MoveStepKind::Query => MoveStep::Query,
            },
        })
    }
}

impl From<&StoreAccess> for pb::StoreAccess {
    fn from(a: &StoreAccess) -> Self {
        Self {
            scope: a.scope.clone(),
            key: a.key.to_vec(),
            ca: a.ca.clone(),
            bytes_per_sec: a.bytes_per_sec,
        }
    }
}

pub fn store_access(k: Option<&pb::StoreAccess>) -> Result<StoreAccess, WireError> {
    let k = k.ok_or_else(|| WireError("no access to the store".into()))?;
    orbd_store::check_scope(&k.scope).map_err(|e| WireError(e.to_string()))?;
    let key = <[u8; 32]>::try_from(k.key.as_slice())
        .map_err(|_| WireError("a store key is 32 bytes".into()))?;
    Ok(StoreAccess {
        scope: k.scope.clone(),
        key: key.into(),
        ca: k.ca.clone(),
        bytes_per_sec: k.bytes_per_sec,
    })
}

fn restore_source(r: &pb::RestoreSource) -> Result<RestoreSource, WireError> {
    Ok(RestoreSource {
        store: store_access(r.store.as_ref())?,
        manifest: serde_json::from_str(&r.manifest)
            .map_err(|e| WireError(format!("manifest: {e}")))?,
    })
}

const HOLDINGS: [(Holding, pb::MoveHolding); 9] = [
    (Holding::Nothing, pb::MoveHolding::Nothing),
    (Holding::Orb, pb::MoveHolding::Orb),
    (Holding::Deleted, pb::MoveHolding::Deleted),
    (Holding::Fenced, pb::MoveHolding::Fenced),
    (Holding::Partial, pb::MoveHolding::Partial),
    (Holding::Staged, pb::MoveHolding::Staged),
    (Holding::Released, pb::MoveHolding::Released),
    (Holding::Unclear, pb::MoveHolding::Unclear),
    (Holding::NoDisk, pb::MoveHolding::NoDisk),
];

fn held_pb(h: &Held, orb: OrbId) -> pb::MoveHeld {
    let holding = HOLDINGS.iter().find(|(a, _)| *a == h.holding);
    pb::MoveHeld {
        holding: holding.expect("listed").1 as i32,
        move_id: h.move_id.map(|i| i.to_string()).unwrap_or_default(),
        peer: h.peer.clone(),
        observation: Some(pb::OrbObservation {
            orb_id: orb.to_string(),
            generation: h.generation,
            state: h.state.as_ref().map(Into::into),
        }),
        took: h.took,
        checked: h.checked,
        last_used_unix_ms: h.last_used_ms,
        dropped: h.dropped,
    }
}

fn held(h: &pb::MoveHeld) -> Result<Held, WireError> {
    let holding = HOLDINGS.iter().find(|(_, b)| *b as i32 == h.holding);
    let seen = h.observation.as_ref();
    Ok(Held {
        holding: holding
            .ok_or_else(|| WireError(format!("move holding {}", h.holding)))?
            .0,
        move_id: match h.move_id.as_str() {
            "" => None,
            id => Some(move_id(id)?),
        },
        peer: h.peer.clone(),
        generation: seen.map_or(0, |o| o.generation),
        state: seen
            .and_then(|o| o.state.as_ref())
            .map(TryInto::try_into)
            .transpose()?,
        took: h.took,
        checked: h.checked,
        last_used_ms: h.last_used_unix_ms,
        dropped: h.dropped,
    })
}

impl From<&MoveReport> for pb::MoveReport {
    fn from(r: &MoveReport) -> Self {
        let fenced = r.result.as_ref().copied().unwrap_or_default();
        Self {
            move_id: r.id.to_string(),
            orb_id: r.orb.to_string(),
            step: pb::MoveStep::from(r.step) as i32,
            failure: r.result.as_ref().err().map(Into::into),
            next_checkpoint_generation: fenced.next_checkpoint,
            bytes: fenced.bytes,
            unpacked_bytes: fenced.unpacked,
            held: r.held.as_ref().map(|h| held_pb(h, r.orb)),
        }
    }
}

impl TryFrom<&pb::MoveReport> for MoveReport {
    type Error = WireError;
    fn try_from(r: &pb::MoveReport) -> Result<Self, WireError> {
        Ok(Self {
            id: move_id(&r.move_id)?,
            orb: orb_id(&r.orb_id)?,
            step: move_step(r.step)?,
            result: match &r.failure {
                Some(f) => Err(f.try_into()?),
                None => Ok(Fenced {
                    next_checkpoint: r.next_checkpoint_generation,
                    bytes: r.bytes,
                    unpacked: r.unpacked_bytes,
                }),
            },
            held: r.held.as_ref().map(held).transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nor does it count for an orb that ran.
    #[test]
    fn only_the_agent_says_that_a_faulted_orb_never_ran() {
        let state = |last_known, never_ran| OrbState::Faulted {
            last_known,
            reason: "x".into(),
            never_ran,
        };
        let sure = state(StableOrbState::Uncreated, true);
        let mut sent = pb::OrbState::from(&sure);
        assert_eq!(OrbState::try_from(&sent).unwrap(), sure);
        sent.never_ran = false;
        let unsure = OrbState::try_from(&sent).unwrap();
        assert!(sure.never_ran() && !unsure.never_ran());
        let ran = pb::OrbState::from(&state(StableOrbState::Running, true));
        assert!(!OrbState::try_from(&ran).unwrap().never_ran());
        // As the databases have it of orbs that were faulted before this field.
        let old = r#"{"kind":"faulted","last_known":{"kind":"uncreated"},"reason":"x"}"#;
        assert_eq!(serde_json::from_str::<OrbState>(old).unwrap(), unsure);
    }

    fn spec(egress: Option<EgressPolicy>) -> OrbSpec {
        OrbSpec {
            template: SpecTemplate {
                target: ExecutionTarget::Fleet {
                    runtime: RuntimeKind::Firecracker,
                },
                resources: Resources {
                    vcpus: 2,
                    memory_bytes: 2 * GIB,
                    disk_bytes: 4 * GIB,
                },
                requirements: CapabilityRequirements {
                    release_compute_when_paused: true,
                    nested_kvm: NestedKvmRequirement::NotRequired,
                    project_snapshots: SnapshotRequirement::NotRequired,
                    arch: Arch::Amd64,
                    egress,
                },
                pause_policy: PausePolicy::MemoryPreserving {
                    on_failure: CheckpointFailurePolicy::ColdStop,
                },
            },
            initial_disk: InitialDiskSource::Image {
                image_ref: "image".into(),
            },
        }
    }

    /// The egress policy survives the wire unchanged (so does the spec's digest), the
    /// current one beside the spec too, and a malformed one is rejected, never dropped.
    #[test]
    fn egress_policies_cross_the_wire() {
        let policy: EgressPolicy = serde_json::from_str(
            r#"{"domains":["ampcode.com","*.ampcode.com"],"ports":["tcp:443","udp:443"],"allow":["tcp:203.0.113.0/24:443"]}"#,
        )
        .unwrap();
        for egress in [None, Some(policy.clone())] {
            let s = spec(egress.clone());
            let w = pb::OrbSpec::try_from(&s).unwrap();
            assert_eq!(w.egress.is_some(), egress.is_some());
            let back = OrbSpec::try_from(&w).unwrap();
            assert_eq!(back, s);
            assert_eq!(back.digest(), s.digest());
            let d = OrbDefinition {
                id: OrbId::generate(),
                identity: OrbIdentity {
                    amp_endpoint: AmpEndpointId::new("amp"),
                    amp_orb_id: AmpOrbId::new("amp-1"),
                },
                offering_id: OfferingId::new("untrusted"),
                spec_digest: s.digest(),
                spec: s,
                egress: egress.clone(),
            };
            let back = OrbDefinition::try_from(&pb::OrbDefinition::try_from(&d).unwrap()).unwrap();
            assert_eq!(back, d);
        }
        let mut w = pb::OrbSpec::try_from(&spec(Some(policy))).unwrap();
        w.egress.as_mut().unwrap().domains.push("*".into());
        let e = OrbSpec::try_from(&w).unwrap_err();
        assert!(e.to_string().contains("egress.domains"), "{e}");
    }
}
