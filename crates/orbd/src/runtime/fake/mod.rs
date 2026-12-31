//! Fake runtime with durable on-disk state, effect counters and failpoints, used to
//! prove the executor and protocol without real VMs.
//!
//! State lives in `<state_dir>/fake/<orb id>.json`, written atomically (temp file, fsync,
//! rename, directory fsync). Like a real VM it survives agent restarts: `running` is a
//! persisted flag. Counters record every effect so tests can assert "no duplicate create".
//!
//! Failpoints (built with `--features failpoints`, configured via `FAILPOINTS`):
//! * `fake::<method>=return(msg)` makes the method fail with an injected error;
//! * `fake::<method>::delay=return(<ms>)` delays the method (async; cancellable and
//!   bounded by the deadline) — use `return`, not `sleep`, which would block a thread;
//! * `fake::<method>::after_effect=return` aborts the process right after the effect was
//!   persisted (crash point).
//!
//! An orb may have a payload, `<orb id>.disk`, which only tests write: it goes with the
//! orb to another agent, as a VM's disk does. What tests put in `<state_dir>/orbs/<orb id>`
//! counts as the orb's use of the disk, and goes when it is deleted. A project snapshot of an
//! orb with a payload is a file with a copy of it, as a VM's.
//!
//! Methods: `inspect`, `start`, `checkpoint_and_stop`, `stand_still`, `cold_stop`, `discard_checkpoint`,
//! `clone_disk`, `delete`, `bootstrap`, `resync`.

use super::{
    BootstrapRequest, CheckpointInfo, Export, GuestControl, GuestError, Header, OpContext, Runtime,
    RuntimeCapabilities, RuntimeError, RuntimeObservation, Source, StartSource,
};
use crate::config::agent::FakeRuntimeConfig;
use crate::model::{
    InitialDiskSource, OrbDefinition, OrbId, ProjectSnapshotKey, ProjectSnapshotRef, RuntimeKind,
    SleepCheckpointRef, StoreSupport,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Effect counters. Never reset, not even by `delete`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeCounters {
    pub disk_creates: u64,
    pub boots: u64,
    pub restores: u64,
    pub checkpoints: u64,
    pub cold_stops: u64,
    pub deletes: u64,
    pub clones: u64,
    /// Woken without a bootstrap.
    pub resyncs: u64,
}

/// One recorded guest bootstrap. Env *names* only, never values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapRecord {
    pub generation: u64,
    pub cold_boot: bool,
    pub env_names: Vec<String>,
}

/// Durable state of one fake orb.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeOrbState {
    pub disk: bool,
    pub running: bool,
    /// It runs, but stands still until something looks at it (`stand_still`).
    #[serde(default)]
    pub still: bool,
    /// Checkpoint generations published and not invalidated.
    pub checkpoints: Vec<u64>,
    /// Checkpoint generations consumed (restored from, or invalidated by a cold boot).
    pub consumed: Vec<u64>,
    /// When each checkpoint generation was saved (unix ms), as a VM's manifest records.
    pub checkpoint_saved_unix_ms: std::collections::BTreeMap<u64, u64>,
    /// Checkpoint generations saved without the guest syncing its disk first (as when a
    /// VM's guest does not answer PrepareSleep); tests set it.
    pub checkpoints_unsynced: Vec<u64>,
    /// What each checkpoint generation would take on disk: the orb's memory size.
    pub checkpoint_bytes: std::collections::BTreeMap<u64, u64>,
    /// Project snapshot keys cloned from this orb.
    pub snapshots: Vec<String>,
    /// The one its payload was copied from.
    #[serde(default)]
    pub from_snapshot: Option<ProjectSnapshotKey>,
    pub counters: FakeCounters,
    pub bootstraps: Vec<BootstrapRecord>,
}

impl FakeOrbState {
    fn latest_checkpoint(&self) -> Option<u64> {
        self.checkpoints
            .iter()
            .copied()
            .filter(|g| !self.consumed.contains(g))
            .max()
    }
}

fn fake_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("fake")
}

/// The orb's payload, if a test gave it one (see the module docs).
pub fn payload_file(state_dir: &Path, orb: OrbId) -> PathBuf {
    fake_dir(state_dir).join(format!("{orb}.disk"))
}

fn writable() -> std::fs::Permissions {
    std::os::unix::fs::PermissionsExt::from_mode(0o600)
}

/// What the orb's last sleep saved: [`memory_of`].
fn memory_file(state_dir: &Path, orb: OrbId) -> PathBuf {
    fake_dir(state_dir).join(format!("{orb}.memory"))
}

fn memory_of(orb: OrbId, generation: u64) -> Vec<u8> {
    format!("{orb} at {generation}\n").repeat(4000).into()
}

fn orb_file(state_dir: &Path, orb: OrbId) -> PathBuf {
    fake_dir(state_dir).join(format!("{orb}.json"))
}

/// Read-only helper for tests: the fake state of `orb` under the agent `state_dir`
/// (the same directory given to [`FakeRuntime::new`]). `None` if the orb never existed.
pub fn load_orb_state(state_dir: &Path, orb: OrbId) -> std::io::Result<Option<FakeOrbState>> {
    match std::fs::read(orb_file(state_dir, orb)) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(std::io::Error::other),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().expect("state file has a parent");
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

pub struct FakeRuntime {
    state_dir: PathBuf,
    arch: crate::model::Arch,
    egress_policy: bool,
    restore_keeps_checkpoint: bool,
    /// Its [`StoreSupport::memory`]; None: it does not use the store.
    memory: Option<String>,
    /// Serializes read-modify-write of state files (held only for sync file IO).
    lock: Mutex<()>,
}

impl FakeRuntime {
    pub fn new(state_dir: PathBuf, config: &FakeRuntimeConfig) -> Self {
        let _ = std::fs::create_dir_all(fake_dir(&state_dir));
        Self {
            state_dir,
            arch: config.arch,
            egress_policy: config.egress_policy,
            restore_keeps_checkpoint: config.restore_keeps_checkpoint,
            memory: (!config.no_store).then(|| match config.restore_identity.as_str() {
                "" => "fake".into(),
                i => i.into(),
            }),
            lock: Mutex::new(()),
        }
    }

    fn load(&self, orb: OrbId) -> Result<FakeOrbState, RuntimeError> {
        load_orb_state(&self.state_dir, orb)
            .map(Option::unwrap_or_default)
            .map_err(|e| RuntimeError::Other(format!("fake state: {e}")))
    }

    /// Loads, mutates and atomically persists one orb's state.
    fn update<R>(
        &self,
        orb: OrbId,
        f: impl FnOnce(&mut FakeOrbState) -> Result<R, RuntimeError>,
    ) -> Result<R, RuntimeError> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = self.load(orb)?;
        let r = f(&mut st)?;
        let json = serde_json::to_vec_pretty(&st).expect("fake state serializes");
        write_atomic(&orb_file(&self.state_dir, orb), &json)
            .map_err(|e| RuntimeError::Other(format!("fake state: {e}")))?;
        Ok(r)
    }
}

/// `NAME=return(MS)`: that long the call hears nothing, not even that it is cancelled.
#[cfg_attr(not(feature = "failpoints"), allow(unused_variables))]
fn stuck(name: &str) -> Option<u64> {
    fail::fail_point!(name, |ms| ms.and_then(|v| v.parse().ok()));
    None
}

/// Async delay failpoint, bounded by cancellation and the work deadline.
#[cfg(feature = "failpoints")]
async fn delay(name: &'static str, ctx: &OpContext) -> Result<(), RuntimeError> {
    let ms = fail::eval(name, |arg| arg.and_then(|a| a.parse::<u64>().ok()))
        .flatten()
        .unwrap_or(0);
    if ms > 0 {
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_millis(ms)) => {}
            _ = ctx.cancel.cancelled() => return Err(RuntimeError::Cancelled),
            _ = tokio::time::sleep_until(ctx.work_deadline.into()) => {
                return Err(RuntimeError::DeadlineExceeded)
            }
        }
    }
    Ok(())
}

#[cfg(not(feature = "failpoints"))]
async fn delay(_name: &'static str, _ctx: &OpContext) -> Result<(), RuntimeError> {
    Ok(())
}

fn check_ctx(ctx: &OpContext) -> Result<(), RuntimeError> {
    if ctx.cancel.is_cancelled() {
        Err(RuntimeError::Cancelled)
    } else if std::time::Instant::now() >= ctx.work_deadline {
        Err(RuntimeError::DeadlineExceeded)
    } else {
        Ok(())
    }
}

#[cfg(feature = "failpoints")]
fn injected(arg: Option<String>) -> String {
    format!("injected failure: {}", arg.unwrap_or_default())
}

#[async_trait]
impl Runtime for FakeRuntime {
    fn builds_on_snapshots(&self) -> bool {
        fail::fail_point!("fake::builds_on_snapshots", |_| true);
        false
    }

    /// Like QEMU's unless configured like Firecracker's (`restore_keeps_checkpoint`).
    fn restore_frees_checkpoint(&self) -> bool {
        !self.restore_keeps_checkpoint
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            kind: RuntimeKind::Fake,
            version: "fake-1".into(),
            nested_kvm: true,
            nested_state_qualified: false,
            project_snapshots: true,
            arch: self.arch,
            egress_policy: self.egress_policy,
        }
    }

    async fn inspect(&self, orb: OrbId) -> Result<RuntimeObservation, RuntimeError> {
        fail::fail_point!("fake::inspect", |a| Err(RuntimeError::Other(injected(a))));
        let st = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.load(orb)?
        };
        if st.still {
            self.update(orb, |st| {
                st.still = false;
                Ok(())
            })?;
        }
        Ok(match (st.disk, st.running) {
            (false, false) => RuntimeObservation::Absent,
            (false, true) => RuntimeObservation::Inconsistent {
                reason: "process without disk".into(),
            },
            (true, true) => RuntimeObservation::Running,
            (true, false) => RuntimeObservation::Stopped {
                checkpoint: st
                    .latest_checkpoint()
                    .map(|generation| SleepCheckpointRef { generation }),
            },
        })
    }

    async fn start(
        &self,
        orb: &OrbDefinition,
        source: StartSource,
        ctx: &OpContext,
    ) -> Result<(), RuntimeError> {
        check_ctx(ctx)?;
        if orb.egress_policy().is_some() && !self.egress_policy {
            return Err(RuntimeError::Unsupported(super::EGRESS_REFUSED.into()));
        }
        delay("fake::start::delay", ctx).await?;
        fail::fail_point!("fake::start::incompatible", |a| Err(
            RuntimeError::CheckpointIncompatible(injected(a))
        ));
        fail::fail_point!("fake::start", |a| Err(RuntimeError::Other(injected(a))));
        self.update(orb.id, |st| {
            if st.running {
                return Err(RuntimeError::Other("already running".into()));
            }
            match source {
                StartSource::NewDisk(from) => {
                    if st.disk {
                        return Err(RuntimeError::Other("disk already exists".into()));
                    }
                    // An orb with a payload publishes files, and one that starts from those gets
                    // it. Without them a snapshot is but a name.
                    if let InitialDiskSource::ProjectSnapshot { snapshot, .. } = &from {
                        let dir = self.state_dir.join("projects").join(snapshot.key.as_str());
                        if dir.join("disk.raw").is_file() {
                            super::vm::mark_used(&dir);
                            let to = payload_file(&self.state_dir, orb.id);
                            std::fs::copy(dir.join("disk.raw"), &to)
                                .and_then(|_| std::fs::set_permissions(&to, writable()))
                                .map_err(|e| RuntimeError::Other(e.to_string()))?;
                            st.from_snapshot = Some(snapshot.key.clone());
                        }
                    }
                    st.disk = true;
                    st.counters.disk_creates += 1;
                    st.counters.boots += 1;
                }
                StartSource::MemoryCheckpoint(cp) => {
                    if !st.disk || st.latest_checkpoint() != Some(cp.generation) {
                        return Err(RuntimeError::CheckpointIncompatible(format!(
                            "checkpoint {} is not restorable",
                            cp.generation
                        )));
                    }
                    // Consumed in the same durable write that makes it running.
                    st.consumed.push(cp.generation);
                    st.counters.restores += 1;
                }
                StartSource::ExistingDiskColdBoot => {
                    if !st.disk {
                        return Err(RuntimeError::NotFound("disk".into()));
                    }
                    // Booting writes the disk: published checkpoints become stale.
                    let stale: Vec<u64> = st.checkpoints.clone();
                    st.consumed.extend(stale);
                    st.counters.boots += 1;
                }
            }
            st.running = true;
            Ok(())
        })?;
        crate::crash_point!("fake::start::after_effect");
        Ok(())
    }

    async fn checkpoint_and_stop(
        &self,
        orb: &OrbDefinition,
        checkpoint_generation: u64,
        sleep: super::Sleep,
        ctx: &OpContext,
    ) -> Result<SleepCheckpointRef, RuntimeError> {
        check_ctx(ctx)?;
        if sleep == super::Sleep::OrStandStill {
            self.stand_still(orb.id, ctx).await?;
        }
        delay("fake::checkpoint_and_stop::delay", ctx).await?;
        // The guest runs on, as after any save that does not come to its end.
        if let Some(ms) = stuck("fake::checkpoint_and_stop::stuck") {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            return Err(RuntimeError::DeadlineExceeded);
        }
        fail::fail_point!("fake::checkpoint_and_stop::late", |_| Err(
            RuntimeError::DeadlineExceeded
        ));
        fail::fail_point!("fake::checkpoint_and_stop", |a| Err(
            RuntimeError::CheckpointFailed(injected(a))
        ));
        let need = orb.spec.template.resources.memory_bytes;
        super::vm::room_for("checkpoint", need, &self.state_dir).await?;
        let memory = memory_of(orb.id, checkpoint_generation);
        std::fs::write(memory_file(&self.state_dir, orb.id), memory)
            .map_err(|e| RuntimeError::Other(e.to_string()))?;
        self.update(orb.id, |st| {
            if !st.running {
                return Err(RuntimeError::CheckpointFailed("not running".into()));
            }
            st.running = false;
            st.still = false;
            st.checkpoints.push(checkpoint_generation);
            st.checkpoint_saved_unix_ms
                .insert(checkpoint_generation, crate::model::unix_ms_now());
            st.checkpoint_bytes.insert(
                checkpoint_generation,
                orb.spec.template.resources.memory_bytes,
            );
            st.counters.checkpoints += 1;
            Ok(())
        })?;
        crate::crash_point!("fake::checkpoint_and_stop::after_effect");
        Ok(SleepCheckpointRef {
            generation: checkpoint_generation,
        })
    }

    async fn stand_still(&self, orb: OrbId, _ctx: &OpContext) -> Result<(), RuntimeError> {
        fail::fail_point!("fake::stand_still", |a| Err(RuntimeError::Other(injected(
            a
        ))));
        self.update(orb, |st| {
            st.still = st.running;
            Ok(())
        })
    }

    async fn cold_stop(&self, orb: &OrbDefinition, ctx: &OpContext) -> Result<(), RuntimeError> {
        check_ctx(ctx)?;
        delay("fake::cold_stop::delay", ctx).await?;
        fail::fail_point!("fake::cold_stop", |a| Err(RuntimeError::Other(injected(a))));
        self.update(orb.id, |st| {
            if st.running {
                st.running = false;
                st.counters.cold_stops += 1;
            }
            Ok(())
        })?;
        crate::crash_point!("fake::cold_stop::after_effect");
        Ok(())
    }

    async fn discard_checkpoint(
        &self,
        orb: OrbId,
        checkpoint: &SleepCheckpointRef,
    ) -> Result<(), RuntimeError> {
        fail::fail_point!("fake::discard_checkpoint", |a| Err(RuntimeError::Other(
            injected(a)
        )));
        self.update(orb, |st| {
            if !st.consumed.contains(&checkpoint.generation) {
                st.consumed.push(checkpoint.generation);
            }
            Ok(())
        })?;
        crate::crash_point!("fake::discard_checkpoint::after_effect");
        Ok(())
    }

    async fn checkpoint_info(
        &self,
        orb: OrbId,
        checkpoint: &SleepCheckpointRef,
    ) -> Result<Option<CheckpointInfo>, RuntimeError> {
        let st = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.load(orb)?
        };
        let g = checkpoint.generation;
        if !st.checkpoints.contains(&g) || st.consumed.contains(&g) {
            return Ok(None);
        }
        // The fake holds no files: a checkpoint is as big as the orb's memory was when
        // saved, as a VM's would be (0 for one saved before that was recorded).
        Ok(st
            .checkpoint_saved_unix_ms
            .get(&g)
            .map(|&saved_unix_ms| CheckpointInfo {
                saved_unix_ms,
                bytes: st.checkpoint_bytes.get(&g).copied().unwrap_or(0),
                synced: !st.checkpoints_unsynced.contains(&g),
            }))
    }

    async fn clone_disk(
        &self,
        orb: &OrbDefinition,
        key: &ProjectSnapshotKey,
        ctx: &OpContext,
    ) -> Result<ProjectSnapshotRef, RuntimeError> {
        check_ctx(ctx)?;
        delay("fake::clone_disk::delay", ctx).await?;
        fail::fail_point!("fake::clone_disk", |a| Err(RuntimeError::Other(injected(
            a
        ))));
        let payload = payload_file(&self.state_dir, orb.id);
        if payload.is_file() {
            let res = orb.spec.template.resources;
            let _ = std::fs::create_dir_all(self.state_dir.join("projects"));
            super::vm::publish_project(
                ctx,
                &self.state_dir,
                key,
                orb.id,
                Some("fake".into()),
                self.load(orb.id)?.from_snapshot.as_ref(),
                super::vm::OrbSize {
                    vcpus: res.vcpus,
                    memory_bytes: res.memory_bytes,
                },
                &super::vm::disktools::DiskTools::new(None),
                |raw| async move {
                    let copied = std::fs::copy(payload, raw).map(drop);
                    copied.map_err(|e| RuntimeError::Other(e.to_string()))
                },
            )
            .await?;
        }
        self.update(orb.id, |st| {
            if !st.disk || st.running {
                return Err(RuntimeError::Other(
                    "disk must exist and be stopped to clone".into(),
                ));
            }
            if !st.snapshots.contains(&key.0) {
                st.snapshots.push(key.0.clone());
                st.counters.clones += 1;
            }
            Ok(())
        })?;
        crate::crash_point!("fake::clone_disk::after_effect");
        Ok(ProjectSnapshotRef { key: key.clone() })
    }

    async fn export(
        &self,
        orb: &OrbDefinition,
        checkpoint: Option<&SleepCheckpointRef>,
        _ctx: &OpContext,
    ) -> Result<Export, RuntimeError> {
        let st = {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.load(orb.id)?
        };
        if !st.disk || st.running {
            return Err(RuntimeError::Other("not a stopped orb".into()));
        }
        if checkpoint.is_some_and(|c| st.latest_checkpoint() != Some(c.generation)) {
            return Err(RuntimeError::CheckpointIncompatible("not there".into()));
        }
        let mut files = vec![Source {
            name: "state.json".into(),
            path: orb_file(&self.state_dir, orb.id),
        }];
        let payload = payload_file(&self.state_dir, orb.id);
        if payload.exists() {
            files.push(Source {
                name: "disk.raw".into(),
                path: payload,
            });
        }
        if checkpoint.is_some() {
            files.push(Source {
                name: "memory".into(),
                path: memory_file(&self.state_dir, orb.id),
            });
        }
        Ok(Export {
            meta: serde_json::Value::Null,
            files,
        })
    }

    fn store(&self) -> Result<StoreSupport, String> {
        match &self.memory {
            Some(memory) => Ok(StoreSupport {
                disks: "fake/1".into(),
                memory: memory.clone(),
            }),
            None => Err("these fake orbs cannot be stored".into()),
        }
    }

    fn check_import(
        &self,
        orb: &OrbDefinition,
        checkpoint: Option<&SleepCheckpointRef>,
        header: &Header,
    ) -> Result<(), String> {
        let mut names: Vec<&str> = header.files.iter().map(|f| f.name.as_str()).collect();
        if checkpoint.is_some() && names.pop() != Some("memory") {
            return Err("its memory is missing".into());
        }
        if header.orb != orb.id
            || header.runtime != RuntimeKind::Fake
            || !matches!(names[..], ["state.json"] | ["state.json", "disk.raw"])
        {
            return Err("not an export of this fake orb".into());
        }
        Ok(())
    }

    async fn stage_import(
        &self,
        orb: &OrbDefinition,
        checkpoint: Option<&SleepCheckpointRef>,
        _header: Header,
        dir: &Path,
    ) -> Result<(), RuntimeError> {
        fail::fail_point!("fake::stage_import", |a| Err(RuntimeError::Other(
            injected(a)
        )));
        let staged = || {
            let b = std::fs::read(dir.join("files/state.json"))?;
            let mut st: FakeOrbState = serde_json::from_slice(&b)?;
            if !st.disk || st.running {
                return Err(std::io::Error::other("not a stopped orb"));
            }
            if checkpoint.is_none() {
                st.consumed = st.checkpoints.clone();
            }
            if st.latest_checkpoint() != checkpoint.map(|c| c.generation) {
                return Err(std::io::Error::other("another checkpoint"));
            }
            if let Some(c) = checkpoint
                && std::fs::read(dir.join("files/memory"))? != memory_of(orb.id, c.generation)
            {
                return Err(std::io::Error::other("another memory"));
            }
            write_atomic(&dir.join("orb.json"), &serde_json::to_vec_pretty(&st)?)
        };
        staged().map_err(|e| RuntimeError::Other(format!("fake import: {e}")))
    }

    async fn publish_import(&self, orb: OrbId, dir: &Path) -> Result<(), RuntimeError> {
        fail::fail_point!("fake::publish_import", |a| Err(RuntimeError::Other(
            injected(a)
        )));
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let staged = dir.join("orb.json");
        if !staged.exists() {
            return match self.load(orb)?.disk {
                true => Ok(()),
                false => Err(RuntimeError::NotFound("nothing staged".into())),
            };
        }
        let publish = || {
            for (name, to) in [
                ("files/disk.raw", payload_file(&self.state_dir, orb)),
                ("files/memory", memory_file(&self.state_dir, orb)),
            ] {
                if dir.join(name).exists() {
                    std::fs::rename(dir.join(name), to)?;
                }
            }
            std::fs::rename(staged, orb_file(&self.state_dir, orb))?;
            std::fs::File::open(fake_dir(&self.state_dir))?.sync_all()
        };
        publish().map_err(|e| RuntimeError::Other(format!("fake import: {e}")))
    }

    async fn delete(&self, orb: OrbId, ctx: &OpContext) -> Result<(), RuntimeError> {
        check_ctx(ctx)?;
        delay("fake::delete::delay", ctx).await?;
        fail::fail_point!("fake::delete", |a| Err(RuntimeError::Other(injected(a))));
        let _ = std::fs::remove_file(payload_file(&self.state_dir, orb));
        let _ = std::fs::remove_file(memory_file(&self.state_dir, orb));
        let _ = std::fs::remove_dir_all(self.state_dir.join("orbs").join(orb.to_string()));
        self.update(orb, |st| {
            let existed = st.disk || st.running;
            st.disk = false;
            st.running = false;
            st.checkpoints.clear();
            if existed {
                st.counters.deletes += 1;
            }
            Ok(())
        })?;
        crate::crash_point!("fake::delete::after_effect");
        Ok(())
    }

    fn guest(&self) -> &dyn GuestControl {
        self
    }
}

#[async_trait]
impl GuestControl for FakeRuntime {
    async fn resync(&self, orb: &OrbDefinition, _ctx: &OpContext) -> Result<(), GuestError> {
        fail::fail_point!("fake::resync", |a| Err(GuestError::BootstrapFailed(
            injected(a)
        )));
        self.update(orb.id, |st| {
            st.counters.resyncs += 1;
            Ok(())
        })
        .map_err(|e| GuestError::Unreachable(e.to_string()))
    }

    async fn bootstrap(
        &self,
        orb: &OrbDefinition,
        request: BootstrapRequest,
        ctx: &OpContext,
    ) -> Result<(), GuestError> {
        let cancel_err = |e: RuntimeError| match e {
            RuntimeError::DeadlineExceeded => GuestError::DeadlineExceeded,
            _ => GuestError::Cancelled,
        };
        check_ctx(ctx).map_err(cancel_err)?;
        delay("fake::bootstrap::delay", ctx)
            .await
            .map_err(cancel_err)?;
        fail::fail_point!("fake::bootstrap", |a| Err(GuestError::BootstrapFailed(
            injected(a)
        )));
        let names: Vec<String> = request.env.0.iter().map(|(n, _)| n.clone()).collect();
        self.update(orb.id, |st| {
            if !st.running {
                return Err(RuntimeError::Other("guest unreachable: not running".into()));
            }
            st.bootstraps.push(BootstrapRecord {
                generation: request.generation,
                cold_boot: request.cold_boot,
                env_names: names,
            });
            Ok(())
        })
        .map_err(|e| GuestError::Unreachable(e.to_string()))?;
        crate::crash_point!("fake::bootstrap::after_effect");
        Ok(())
    }
}
