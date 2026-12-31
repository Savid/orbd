//! What every fetch of an orb from the store needs on this host: whether the orb would be taken,
//! the room it takes while it arrives, and where that is, `<state>/arriving/<fetch>/`, where
//! nothing takes it for an orb. It becomes one by a rename (see [`super::copies`]).

use super::{Shared, executor};
use crate::model::{CommandFailure, FailureCode, FetchId, InitialDiskSource, OrbDefinition};
use crate::runtime::{Runtime, RuntimeError, RuntimeObservation};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// What arrives now: the most bytes of it, and those written so far.
#[derive(Default)]
pub(crate) struct Arrivals(Mutex<HashMap<FetchId, (u64, Arc<AtomicU64>)>>);

impl Arrivals {
    fn lock(&self) -> MutexGuard<'_, HashMap<FetchId, (u64, Arc<AtomicU64>)>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What may still be written.
    pub(super) fn disk_in_flight(&self) -> u64 {
        let left = |(bytes, written): &(u64, Arc<AtomicU64>)| {
            bytes.saturating_sub(written.load(Ordering::Relaxed))
        };
        self.lock().values().map(left).sum()
    }
}

/// Dropped however the work ends, a panic included.
pub(super) struct End(Arc<Shared>, FetchId);
impl Drop for End {
    fn drop(&mut self) {
        self.0.arrivals.lock().remove(&self.1);
    }
}

/// Notes that `id` writes `bytes` from here on, until the last of what it returns is dropped;
/// None if it does already.
pub(super) fn track(sh: &Arc<Shared>, id: FetchId, bytes: u64) -> Option<(Arc<AtomicU64>, End)> {
    let mut now = sh.arrivals.lock();
    if now.contains_key(&id) {
        return None;
    }
    let written = Arc::new(AtomicU64::new(0));
    now.insert(id, (bytes, written.clone()));
    drop(now);
    Some((written, End(sh.clone(), id)))
}

fn refuse<T>(code: FailureCode, message: impl Into<String>) -> Result<T, CommandFailure> {
    Err(CommandFailure {
        code,
        message: message.into(),
    })
}

pub(super) fn failed(e: impl std::fmt::Display) -> CommandFailure {
    CommandFailure {
        code: FailureCode::BackendFailure,
        message: e.to_string(),
    }
}

pub(super) fn runtime_failure(e: RuntimeError) -> CommandFailure {
    CommandFailure {
        code: match &e {
            RuntimeError::InsufficientDisk(_) => FailureCode::InsufficientDisk,
            RuntimeError::CheckpointIncompatible(_) => FailureCode::CheckpointIncompatible,
            RuntimeError::Unsupported(_) => FailureCode::UnsupportedCapability,
            _ => FailureCode::BackendFailure,
        },
        message: e.to_string(),
    }
}

fn arriving(sh: &Shared) -> PathBuf {
    sh.config.agent.state_dir.join("arriving")
}

/// The directory of one fetch, made.
pub(super) fn make_dir(sh: &Shared, id: FetchId) -> std::io::Result<PathBuf> {
    let dir = arriving(sh).join(id.to_string());
    for d in [&arriving(sh), &dir] {
        orbd_vm::fsutil::create_private_dir_durable(d)?;
    }
    Ok(dir)
}

/// Removes it, or (None) those of all fetches.
pub(super) async fn remove_dir(sh: &Shared, id: Option<FetchId>) -> std::io::Result<()> {
    let all = arriving(sh);
    let path = id.map_or(all.clone(), |id| all.join(id.to_string()));
    let gone = tokio::task::spawn_blocking(move || orbd_vm::fsutil::remove(&path));
    gone.await.map_err(std::io::Error::other)?
}

/// Whether this agent would take `orb`, writing `bytes` and with `spare` bytes of room left
/// to unpack and wake it: everything the coordinator cannot see. Its runtime, if so.
pub(super) async fn would_take(
    sh: &Arc<Shared>,
    orb: &OrbDefinition,
    bytes: u64,
    spare: u64,
) -> Result<Arc<dyn Runtime>, CommandFailure> {
    if sh.draining.is_cancelled() {
        return refuse(FailureCode::BackendUnavailable, "the agent is stopping");
    }
    let Some(rt) = executor::runtime_for(sh, orb) else {
        return refuse(
            FailureCode::UnsupportedCapability,
            "this agent does not run the orb's runtime",
        );
    };
    if let Err(why) = super::session::store_support(sh, &*rt) {
        return refuse(FailureCode::UnsupportedCapability, why);
    }
    if let Some(why) = super::session::refused_by_policy(
        &sh.config.agent,
        &rt.capabilities(),
        &crate::model::Action::Spawn,
        orb,
    ) {
        return refuse(FailureCode::UnsupportedCapability, why);
    }
    let (InitialDiskSource::Image { image_ref }
    | InitialDiskSource::ProjectSnapshot { image_ref, .. }) = &orb.spec.initial_disk;
    if let Err(e) = sh.config.agent.image_allow.check(image_ref) {
        return refuse(FailureCode::UnsupportedCapability, e);
    }
    let need = orb.spec.template.resources;
    if need.vcpus > sh.capacity.vcpus || need.memory_bytes > sh.capacity.memory_bytes {
        return refuse(
            FailureCode::InsufficientMemory,
            "the orb is bigger than this agent's capacity",
        );
    }
    // Never more than an orb of this size can be.
    if bytes > crate::model::max_export(need) {
        return refuse(
            FailureCode::InvalidRequest,
            format!(
                "{} MiB are announced, more than an orb of its type can hold",
                bytes >> 20
            ),
        );
    }
    let all = sh.disk_reserve + sh.disk_committed();
    super::gc::need(sh, all.saturating_add(bytes).saturating_add(spare)).await;
    let room = sh.disk_room().saturating_sub(sh.disk_reserve);
    if room < bytes.saturating_add(spare) {
        return refuse(
            FailureCode::InsufficientDisk,
            format!(
                "the orb takes {} MiB and {} MiB more to wake, {} MiB are free above the \
                 agent's reserve",
                bytes >> 20,
                spare >> 20,
                room >> 20
            ),
        );
    }
    match rt.inspect(orb.id).await {
        Ok(RuntimeObservation::Absent) => {}
        Ok(_) => {
            return refuse(
                FailureCode::OperationConflict,
                "the agent still has a copy of the orb",
            );
        }
        Err(e) => return Err(runtime_failure(e)),
    }
    // What arrives becomes an orb by a rename.
    let state = &sh.config.agent.state_dir;
    let (arriving, orbs) = (arriving(sh), state.join("orbs"));
    orbd_vm::fsutil::create_private_dir(&arriving).map_err(failed)?;
    if orbs.is_dir()
        && let Err(e) = renames(&arriving, &orbs)
    {
        return refuse(
            FailureCode::UnsupportedCapability,
            format!(
                "nothing can be renamed from arriving/ to orbs/ in its state directory (they \
                 must be on one mount): {e}"
            ),
        );
    }
    Ok(rt)
}

/// Whether a directory can be renamed from `from` to `to`, by doing it: two bind mounts of
/// one filesystem have the same device number and still cannot.
fn renames(from: &Path, to: &Path) -> std::io::Result<()> {
    let name = format!(".check-{}", uuid::Uuid::new_v4().simple());
    let (a, b) = (from.join(&name), to.join(&name));
    std::fs::create_dir(&a)?;
    let r = std::fs::rename(&a, &b);
    let _ = std::fs::remove_dir(if r.is_ok() { b } else { a });
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// The check that an arriving orb can be put in place does it, and leaves nothing.
    #[test]
    fn renames_are_tried() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("arriving"), d.path().join("orbs"));
        for d in [&a, &b] {
            std::fs::create_dir(d).unwrap();
        }
        renames(&a, &b).unwrap();
        let empty = |d: &Path| std::fs::read_dir(d).unwrap().next().is_none();
        assert!(empty(&a) && empty(&b));
        // Another filesystem, where this machine has one.
        if let Ok(shm) = tempfile::tempdir_in("/dev/shm")
            && std::fs::metadata(shm.path()).unwrap().dev() != std::fs::metadata(&a).unwrap().dev()
        {
            assert!(renames(&a, shm.path()).is_err());
            assert!(empty(&a) && empty(shm.path()));
        }
    }
}
