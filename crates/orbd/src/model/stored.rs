//! What the store and the hosts have to agree on: which host can wake which stored orb.
//!
//! A stored version says what it needs, a host what it has; both are compared as they are, and
//! nothing else is assumed of either.

use super::{Arch, RuntimeKind};
use serde::{Deserialize, Serialize};

/// What a host needs to boot an orb from its disks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Needs {
    pub arch: Arch,
    pub runtime: RuntimeKind,
    /// How that runtime keeps an orb's disks: which files, in which format.
    pub disks: String,
}

impl std::fmt::Display for Needs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (arch, runtime) = (self.arch.as_str(), self.runtime.as_str());
        write!(f, "{arch}, {runtime}, disks as {}", self.disks)
    }
}

/// How a runtime of a host uses the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreSupport {
    /// [`Needs::disks`] of what it stores and can boot.
    pub disks: String,
    /// Equal, and not empty, between hosts that can restore each other's memory.
    pub memory: String,
}
