//! Placement: where each orb is, as one recorded fact.

use super::identity::{
    AgentId, AllocationId, BackendId, BackendScopeId, OfferingId, OrbId, OrbIdentity,
};
use super::spec::{OrbSpec, SpecDigest};
use super::state::VersionedObservation;
use serde::{Deserialize, Serialize};

/// Where an orb is. Committed (with its resource reservation) before anything is created.
/// Whether it runs, sleeps or is stopped there is its observation; what is sent to or from
/// the store is a task: neither is a place.
///
/// An orb is on its host until a version of it is recorded in the store, and from then on
/// stored until a start is sent to a host, which names that version. Nothing else changes
/// it: not that the agent is offline, that the first execution fails, or that a disk is
/// missing. A database that was wrong is set right (`coordinator::found`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Location {
    Fleet {
        backend_id: BackendId,
        agent_id: AgentId,
    },
    /// API backend allocation. The provider's resource id is bound later in
    /// executor-owned state, because placement is committed before the provider is called.
    External {
        backend_id: BackendId,
        scope: BackendScopeId,
        allocation_id: AllocationId,
    },
    /// At rest in the store of the backend's agents, as this version. Agents may have copies
    /// of it; none of them has the orb.
    Stored {
        backend_id: BackendId,
        version: OrbVersion,
    },
}

/// Names one state of an orb at rest: its files, after its command of one number.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OrbVersion(pub String);

impl std::fmt::Display for OrbVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Location {
    pub fn backend_id(&self) -> &BackendId {
        match self {
            Self::Fleet { backend_id, .. }
            | Self::External { backend_id, .. }
            | Self::Stored { backend_id, .. } => backend_id,
        }
    }

    pub fn stored(&self) -> Option<&OrbVersion> {
        match self {
            Self::Stored { version, .. } => Some(version),
            _ => None,
        }
    }
}

/// One host's orb filesystem as its agent last reported it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskReport {
    /// Bytes available on the filesystem holding the agent's state directory.
    pub free_bytes: u64,
    /// Size of that filesystem; 0 when the agent does not report it.
    pub total_bytes: u64,
    /// Bytes orbd has allocated under the state directory (sparse files count only
    /// their allocated blocks).
    pub allocated_bytes: u64,
    /// Free space admission never hands out.
    pub reserve_bytes: u64,
}

/// One host's memory as its agent last reported it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryReport {
    /// The host's available memory (MemAvailable).
    pub available_bytes: u64,
    /// Available memory admission never hands out.
    pub reserve_bytes: u64,
    /// It is short of so much, and gets no orbs.
    pub short_bytes: u64,
}

/// Over how long hosts average their load.
pub const LOAD_WINDOW: std::time::Duration = std::time::Duration::from_secs(120);

/// From here on a host counts as busy, in percent of all its threads.
pub const BUSY_PERCENT: u32 = 80;

/// How busy a host's CPUs are, as its agent last reported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadReport {
    pub threads: u32,
    /// Of all threads, averaged over [`LOAD_WINDOW`]. On Linux, not what runs at low priority.
    pub busy_percent: u32,
}

/// The default disk reserve of a host: max(10 GiB, 5% of the filesystem). Admission
/// never hands out a host's reserve; below it every new or waking orb is refused.
pub fn disk_reserve(total_bytes: u64) -> u64 {
    (10 * super::GIB).max(total_bytes / 20)
}

/// Coordinator record for one orb.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrbRecord {
    pub id: OrbId,
    pub identity: OrbIdentity,
    pub offering_id: OfferingId,
    pub spec: OrbSpec,
    pub spec_digest: SpecDigest,
    pub location: Location,
    pub last_issued_generation: u64,
    pub observation: VersionedObservation,
}

/// Everything an executor needs to know about the orb a command targets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrbDefinition {
    pub id: OrbId,
    pub identity: OrbIdentity,
    pub offering_id: OfferingId,
    pub spec: OrbSpec,
    pub spec_digest: SpecDigest,
    /// For an orb whose spec restricts egress: its orb type's policy as the coordinator
    /// has it now, which the agent applies at the orb's next launch (an operator's edit
    /// of the list reaches existing orbs then). None (the type lost `egress` or is gone):
    /// the agent keeps the policy the orb last launched with. Not sent for an
    /// unrestricted spec, which no later setting restricts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<super::EgressPolicy>,
}

impl OrbDefinition {
    /// Whether the orb's spec restricts its egress, and with what as far as this
    /// definition knows: its orb type's current policy, else the one in its spec. (An
    /// agent prefers the policy the orb last launched with to the spec's, and also
    /// restricts orbs its own records say are restricted: see `runtime::vm::egress`.)
    pub fn egress_policy(&self) -> Option<&super::EgressPolicy> {
        let recorded = self.spec.template.requirements.egress.as_ref()?;
        Some(self.egress.as_ref().unwrap_or(recorded))
    }
}
