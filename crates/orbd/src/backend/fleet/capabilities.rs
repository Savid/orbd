//! Static capability ceilings per fleet runtime, and their intersection with what an
//! agent actually advertised in its `Hello`.

use crate::backend::CapabilityError;
use crate::model::{
    BackendCapabilities, CapacityModel, ExecutionTarget, IdleCharge, IdleCost,
    NestedStatePreservation, ResumeLocality, RuntimeKind, SleepCapability, SleepingCompute,
    SnapshotCapability, SnapshotScope, StateLocation, StateStore, Support,
};
use orbd_proto::control::v1 as pb;

/// What the runtime kind can ever promise (agents may advertise less).
pub fn ceiling(runtime: RuntimeKind) -> BackendCapabilities {
    let (sleep, nested_kvm) = match runtime {
        RuntimeKind::Fake => (
            SleepCapability::MemoryPreserving {
                compute: SleepingCompute::Released,
                nested_state: NestedStatePreservation::Qualified,
            },
            Support::Supported,
        ),
        RuntimeKind::Docker => (
            SleepCapability::DiskOnly {
                compute: SleepingCompute::Released,
            },
            Support::Unsupported,
        ),
        RuntimeKind::Qemu => (
            SleepCapability::MemoryPreserving {
                compute: SleepingCompute::Released,
                nested_state: NestedStatePreservation::Unqualified,
            },
            Support::Supported,
        ),
        RuntimeKind::Firecracker => (
            SleepCapability::MemoryPreserving {
                compute: SleepingCompute::Released,
                nested_state: NestedStatePreservation::Unsupported,
            },
            Support::Unsupported,
        ),
    };
    // Orbs in orbd's network namespaces (Linux VMs); agents that cannot (macOS QEMU)
    // say so. The fake runtime enforces nothing; it advertises what its config says.
    let egress_policy = match runtime {
        RuntimeKind::Docker => Support::Unsupported,
        RuntimeKind::Fake | RuntimeKind::Qemu | RuntimeKind::Firecracker => Support::Supported,
    };
    BackendCapabilities {
        arch: None,
        sleep,
        nested_kvm,
        egress_policy,
        project_snapshots: SnapshotCapability::Supported {
            scope: SnapshotScope::RecordedLocation,
        },
        capacity: CapacityModel::BinPackedHosts,
        resume_locality: ResumeLocality::RecordedHost,
        state_location: StateLocation {
            disk: StateStore::OwnerLocal,
            sleep_checkpoint: StateStore::OwnerLocal,
        },
        idle_cost: IdleCost {
            compute: IdleCharge::None,
            storage: IdleCharge::DeploymentDependent,
        },
    }
}

pub fn for_target(target: &ExecutionTarget) -> Result<BackendCapabilities, CapabilityError> {
    match target {
        ExecutionTarget::Fleet { runtime } => Ok(ceiling(*runtime)),
        ExecutionTarget::Provider { profile } => Err(CapabilityError(format!(
            "agent-fleet backend cannot serve provider profile {profile:?}"
        ))),
    }
}

/// What the agent that said `hello` can do with `runtime`; None if it does not run it.
pub fn said(runtime: RuntimeKind, hello: &pb::Hello) -> Option<BackendCapabilities> {
    let kind = pb::RuntimeKind::from(runtime) as i32;
    let info = hello.runtimes.iter().find(|r| r.kind == kind)?;
    effective(runtime, info)
}

/// Ceiling intersected with the agent's advertised flags. Flags never raise a ceiling.
/// None for a runtime of an architecture this coordinator does not know: it runs nothing.
pub fn effective(runtime: RuntimeKind, info: &pb::RuntimeInfo) -> Option<BackendCapabilities> {
    let mut caps = ceiling(runtime);
    caps.arch = Some(crate::model::wire::arch(info.arch).ok()?);
    caps.sleep = match caps.sleep {
        SleepCapability::MemoryPreserving {
            compute,
            nested_state,
        } => {
            if info.memory_preserving_sleep {
                let nested_state = match nested_state {
                    NestedStatePreservation::Qualified if !info.nested_state_qualified => {
                        NestedStatePreservation::Unqualified
                    }
                    other => other,
                };
                SleepCapability::MemoryPreserving {
                    compute,
                    nested_state,
                }
            } else {
                SleepCapability::DiskOnly { compute }
            }
        }
        other => other,
    };
    if !info.nested_kvm {
        caps.nested_kvm = Support::Unsupported;
    }
    if !info.egress_policy {
        caps.egress_policy = Support::Unsupported;
    }
    if !info.project_snapshots {
        caps.project_snapshots = SnapshotCapability::Unsupported;
    }
    Some(caps)
}
