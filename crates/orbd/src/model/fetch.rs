//! What a host is told to fetch an orb from the store.

use super::{FetchId, Resources, SleepCheckpointRef};

/// A version of an orb that a host is to have a copy of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetch {
    pub id: FetchId,
    /// Only commands above it may run on the host.
    pub generation: u64,
    /// The checkpoint that comes with it; without one the orb arrives stopped.
    pub checkpoint: Option<SleepCheckpointRef>,
    pub next_checkpoint: u64,
    /// The most bytes to write.
    pub bytes: u64,
    /// Room needed besides, to wake the orb.
    pub spare: u64,
    pub from: Box<RestoreSource>,
}

/// What an agent needs for one transfer to or from the store, besides leave
/// (`agent::objects`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoreAccess {
    /// Where in it the orb's things are, and their key.
    pub scope: String,
    pub key: orbd_store::crypto::Key,
    /// [`orbd_store::remote::client`].
    pub ca: String,
    /// The most it sends or receives; 0: no limit.
    pub bytes_per_sec: u64,
}

/// A backup, for the agent that is to have the orb.
#[derive(Clone, PartialEq, Eq)]
pub struct RestoreSource {
    pub store: StoreAccess,
    pub manifest: orbd_store::manifest::Ref,
    /// The memory of the checkpoint, and its key.
    pub memory: Option<(orbd_store::manifest::Ref, orbd_store::crypto::Key)>,
}

impl std::fmt::Debug for RestoreSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RestoreSource({})",
            self.manifest.name(&self.store.scope)
        )
    }
}

/// The most disk an orb of `r` may arrive with: a base image or project snapshot may be
/// bigger than the orb type's disk, which such an orb then keeps, but not without limit.
pub fn max_disk(r: Resources) -> u64 {
    r.disk_bytes.saturating_mul(4)
}

/// The most bytes an export of an orb of `r` may hold: disk, memory and small files.
pub fn max_export(r: Resources) -> u64 {
    max_disk(r)
        .saturating_add(r.memory_bytes)
        .saturating_add(super::GIB)
}
