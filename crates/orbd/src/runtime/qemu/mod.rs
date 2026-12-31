//! QEMU runtime: one VM per orb with memory-preserving sleep. On Linux a q35 KVM VM with
//! nested `/dev/kvm`; on Apple Silicon Macs a `virt` VM under Hypervisor.framework (HVF),
//! whose saved memory is a plain file (no keychain), so orbs restore while the Mac is
//! locked.
//!
//! Storage (per the agent layout):
//!
//! ```text
//! <state>/orbs/<orb>/vm.json                  immutable recipe (resources, base disk, network)
//!                   /disk.qcow2               overlay over a raw base (image or project snapshot)
//!                   /checkpoints/<gen>/       published: memory, manifest.json[, consumed]
//!                   /checkpoints/<gen>.tmp/   save in progress (complete once manifest.json exists)
//!                   /logs/{qemu.log,console.log}
//! <state>/projects/<key>/{disk.raw,meta.json} standalone sparse raw project snapshots
//! <state>/staging/, <state>/trash/            build-then-rename and delete-by-rename areas
//! <state>/net/<index>, <state>/uids/<index>   network index and jail uid claimed by an orb
//! <run>/qemu/<orb>/{launch.json,qemu.pid,qmp.sock,guest.sock}
//! <run>/qemu/<orb>/vmm/{qemu.pid,qmp.sock,guest.sock}  a jailed QEMU's (linked from above)
//! ```
//!
//! On Linux each QEMU runs in its orb's jail (`super::vm::jail`) unless
//! `ORBD_VMM_JAIL=off`, in the orb's own network namespace behind orbd's egress filter,
//! as Firecracker orbs do. macOS orbs use QEMU's user-mode network, fenced by pf
//! (`network_group`).
//!
//! Every publication is rename-based and fsynced, and every method first reconciles
//! what is on the host (adopting QEMUs that outlived an earlier agent, finishing or
//! discarding interrupted saves and restores), so a crash at any point converges:
//!
//! * a save has QEMU write `<gen>.tmp/memory` itself (file migration, `mapped-ram`) and
//!   publishes the checkpoint only after QEMU reported `completed`, the file was fsynced,
//!   the manifest was written and QEMU has exited; an interrupted save is either
//!   finished (complete file, QEMU never resumed) or cancelled and discarded before the
//!   guest is resumed;
//! * a restore marks the checkpoint consumed (durably) after the load and before `cont`,
//!   so stale RAM is never replayed against a disk the guest has since written; a
//!   loaded-but-unconsumed QEMU is killed (its vCPUs never ran);
//! * a cold boot discards every published checkpoint first.
//!
//! Requires QEMU 9.0 or newer (file migration with `mapped-ram`); checkpoints restore
//! only on the exact QEMU binary, machine type, host CPU and kernel they were saved with.
//!
//! Crash points (feature `failpoints`): `qemu::create::after_publish`,
//! `qemu::save::after_stop`, `qemu::save::after_migrate` (QEMU still writing),
//! `qemu::save::after_manifest`, `qemu::save::after_quit`, `qemu::save::after_publish`,
//! `qemu::restore::after_load`, `qemu::restore::after_consume`,
//! `qemu::clone::after_publish`. Fault injection: `qemu::save::write=return` fails a
//! save that is still writing as QEMU does on ENOSPC (cancelled, partial file left);
//! `qemu::save::throttle=return(<MiB/s>)` caps the save's bandwidth.

pub mod fence;
mod guest;

use super::vm::checkpoints::{Checkpoints, MANIFEST, remove_trashed};
use super::vm::fsutil::{
    fsync_dir, read_json, remove_via_trash, rename_durable, write_json_atomic,
};
use super::vm::guest as channel;
use super::vm::images::ImageProvider;
use super::vm::jail::{self, Ids, Jailer};
use super::vm::net::{self, NetAttachment};
use super::vm::process::{self, CpuIdentity, KernelIdentity, LaunchKind, Process, VmmIdentity};
use super::vm::{
    OrbLocks, SAVES, adopt_net, bounded, create_private_dir, file_digest, io_err, log, log_tail,
    machine_id, on_path, publish_project, run_tool,
};
use super::{
    CheckpointInfo, GuestControl, OpContext, Runtime, RuntimeCapabilities, RuntimeError,
    RuntimeObservation, StartSource,
};
use crate::config::agent::QemuRuntimeConfig;
use crate::image::ImageError;
use crate::model::{
    InitialDiskSource, MIB, OrbDefinition, OrbId, ProjectSnapshotKey, ProjectSnapshotRef,
    RuntimeKind, SleepCheckpointRef, unix_ms_now,
};
use async_trait::async_trait;
use orbd_qemu::launch::{
    self, DEFAULT_CPU_MODEL, HostFiles, LaunchConfig, LaunchRecord, Machine, NO_NESTED_CPU_MODEL,
};
use orbd_qemu::migration::{self, MigrationError};
use orbd_qemu::probe::{self, check_qemu_version, machine_type};
use orbd_qemu::qmp::{self, FileMigration, Qmp};
use orbd_vm::jail::{Access, Bind, Jail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Memory files are written and read in place (`mapped-ram`) by 8 multifd threads,
/// bypassing the page cache. Measured on a Ryzen 7940HS: about 2.2 GB/s save and 4.9 GB/s
/// restore with 4 GiB dirty, against 1.5 and 3.3 GB/s for 4 channels through the cache.
/// Without O_DIRECT on the state filesystem (tmpfs) the page cache is used.
const MIGRATION: FileMigration = FileMigration {
    multifd_channels: 8,
    direct_io: true,
};
const QMP_TIMEOUT: Duration = Duration::from_secs(5);
const PREPARE_SLEEP_TIMEOUT: Duration = Duration::from_secs(15);
/// Orb's own kernel command line (guest contract in `guest/README.md`): the console is
/// the 8250 UART on x86_64 and the PL011 on arm64's `virt`.
const KERNEL_CMDLINE: &str = if cfg!(target_arch = "aarch64") {
    "console=ttyAMA0 root=/dev/vda rw"
} else {
    "console=ttyS0 root=/dev/vda rw"
};
/// `sockaddr_un.sun_path` (108 bytes on Linux, 104 on macOS).
const SUN_PATH_MAX: usize = if cfg!(target_os = "linux") { 108 } else { 104 };
/// How long a cold stop waits for a clean guest shutdown before quitting QEMU.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// Checkpoint headroom beyond guest RAM (device state, ROMs, stream framing).
pub(crate) const CHECKPOINT_MARGIN: u64 = 256 * MIB;
const POLL: Duration = Duration::from_millis(100);

/// The `-name` value carrying the launch nonce; matched in `/proc/<pid>/cmdline` and QMP.
fn launch_name(orb: OrbId, record: &LaunchRecord) -> String {
    launch::name(&name_prefix(orb), record)
}

fn name_prefix(orb: OrbId) -> String {
    format!("orbd-{orb}")
}

/// Immutable per-orb recipe, written once with the disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct VmRecipe {
    orb: OrbId,
    vcpus: u32,
    memory_bytes: u64,
    disk_bytes: u64,
    base: BaseDisk,
    /// The image lineage the disk descends from (see `vm::project_lineage`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lineage: Option<String>,
    net: NetAttachment,
    created_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
enum BaseSource {
    Image {
        image_ref: String,
        key: String,
        manifest_digest: String,
    },
    ProjectSnapshot {
        key: ProjectSnapshotKey,
    },
}

/// Raw backing file of the overlay, with the identity it had when the orb was created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BaseDisk {
    source: BaseSourceKey,
    path: PathBuf,
    size: u64,
    inode: u64,
    mtime_ns: i64,
}

/// `BaseSource` flattened for equality checks.
type BaseSourceKey = String;

impl BaseDisk {
    fn of(path: &Path, source: &BaseSource) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path)?;
        Ok(Self {
            source: serde_json::to_string(source).map_err(std::io::Error::other)?,
            path: path.to_owned(),
            size: m.len(),
            inode: m.ino(),
            mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
        })
    }
}

/// The base disk directories (`images/<key>`, `projects/<key>`) a QEMU orb's `vm.json`
/// reads through to, or None if `json` is not a QEMU recipe.
pub(crate) fn recipe_bases(json: &[u8]) -> Option<Vec<String>> {
    let recipe: VmRecipe = serde_json::from_slice(json).ok()?;
    let mut bases = Vec::new();
    match serde_json::from_str(&recipe.base.source) {
        Ok(BaseSource::Image { key, .. }) => bases.push(format!("images/{key}")),
        Ok(BaseSource::ProjectSnapshot { key }) => bases.push(format!("projects/{key}")),
        Err(_) => {}
    }
    // The backing file itself, whatever the source says.
    let dir = recipe.base.path.parent()?;
    if let (Some(kind), Some(key)) = (dir.parent().and_then(|p| p.file_name()), dir.file_name()) {
        bases.push(format!(
            "{}/{}",
            kind.to_string_lossy(),
            key.to_string_lossy()
        ));
    }
    Some(bases)
}

/// `checkpoints/<gen>/manifest.json`. Its presence in a `.tmp` directory marks the
/// memory file complete (QMP `completed`, stream EOF, fsync).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct CheckpointManifest {
    orb: OrbId,
    generation: u64,
    created_unix_ms: u64,
    /// QEMU binary/version, host CPU, kernel digest and the exact machine/device args.
    launch: LaunchConfig,
    /// Base disk (image key = platform digest + recipe + guest integration digest).
    base: BaseDisk,
    ram_bytes: u64,
    /// How QEMU wrote the memory file (and must read it).
    migration: FileMigration,
    /// Apparent size; `mapped-ram` files are sparse (pages at fixed offsets, zero pages
    /// never written).
    memory_file_bytes: u64,
    /// Guest boot id at PrepareSleep, if the guest answered.
    guest_boot_id: Option<String>,
    save_ms: u64,
}

struct OrbPaths {
    dir: PathBuf,
    recipe: PathBuf,
    disk: PathBuf,
    checkpoints: PathBuf,
    console_log: PathBuf,
    qemu_log: PathBuf,
}

struct RunPaths {
    dir: PathBuf,
    launch: PathBuf,
    pidfile: PathBuf,
    qmp: PathBuf,
    guest_sock: PathBuf,
}

/// What reconciliation found on the host.
enum Observed {
    Absent,
    /// A validated QEMU process for this orb, and its QMP run state.
    Live {
        proc: Process,
        status: String,
    },
    Stopped {
        checkpoint: Option<u64>,
    },
    Inconsistent(String),
}

impl std::fmt::Display for Observed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("absent"),
            Self::Live { status, .. } => write!(f, "live ({status})"),
            Self::Stopped {
                checkpoint: Some(g),
            } => write!(f, "sleeping (checkpoint {g})"),
            Self::Stopped { checkpoint: None } => f.write_str("stopped"),
            Self::Inconsistent(r) => write!(f, "inconsistent: {r}"),
        }
    }
}

pub struct QemuRuntime {
    config: QemuRuntimeConfig,
    state_dir: PathBuf,
    run_dir: PathBuf,
    images: Arc<dyn ImageProvider>,
    qemu: VmmIdentity,
    /// `orbd-netgroup`, setgid to `network_group` (macOS).
    group_exec: Option<PathBuf>,
    /// Builds each QEMU's jail (Linux); None with `ORBD_VMM_JAIL=off`, and on macOS.
    jail: Option<Jailer>,
    /// Whether orbs may start as far as their egress fence goes (macOS).
    fence: fence::EgressFence,
    /// Versioned machine type (`q35` or `virt` resolved at startup), recorded in each
    /// launch.
    machine: String,
    migration: FileMigration,
    cpu: CpuIdentity,
    direct_io: bool,
    nested_kvm: bool,
    locks: OrbLocks,
}

/// QEMU's `-cpu` for a cold boot: on x86_64 the host CPU with VMX and SVM hidden unless
/// `nested` (the orb's type has kvm and this agent allows nested KVM). Other
/// architectures (Apple Silicon under Hypervisor.framework) always get the host CPU:
/// those flags are x86's.
fn cpu_model(nested: bool) -> &'static str {
    if nested || cfg!(not(target_arch = "x86_64")) {
        DEFAULT_CPU_MODEL
    } else {
        NO_NESTED_CPU_MODEL
    }
}

impl QemuRuntime {
    /// [`Runtime::restore_frees_checkpoint`]: yes. A restore loads the memory file into
    /// the guest's own (anonymous) memory, so the checkpoint's blocks are freed when it
    /// is discarded right after.
    pub const RESTORE_FREES_CHECKPOINT: bool = true;

    /// Checks host prerequisites and identifies the QEMU binary and host CPU. Running
    /// VMs are adopted lazily, by the first `inspect` of each orb (agent recovery).
    pub fn new(
        config: QemuRuntimeConfig,
        state_dir: &Path,
        run_dir: &Path,
        images: Arc<dyn ImageProvider>,
    ) -> Result<Self, RuntimeError> {
        let other = |what: &str, e: &dyn std::fmt::Display| {
            RuntimeError::Other(format!("qemu runtime: {what}: {e}"))
        };
        // Disks and checkpoints hold guest secrets (credentials in files and RAM).
        for d in ["orbs", "projects", "staging", "trash"] {
            create_private_dir(&state_dir.join(d)).map_err(|e| other(d, &e))?;
        }
        let qemu_run = run_dir.join("qemu");
        std::fs::create_dir_all(&qemu_run).map_err(|e| other("run dir", &e))?;
        // Longest socket path must fit sockaddr_un.sun_path (a jailed QEMU binds it in its
        // view of the run directory; the agent connects through the link).
        let longest = qemu_run
            .join(OrbId(uuid::Uuid::nil()).to_string())
            .join("guest.sock");
        if longest.as_os_str().len() >= SUN_PATH_MAX {
            return Err(other(
                "run_dir",
                &format!("{} is too long for unix socket paths", run_dir.display()),
            ));
        }
        // Jailed QEMUs resolve paths from their own root: a relative one is made absolute.
        let mut config = config;
        config.kernel = std::path::absolute(&config.kernel).map_err(|e| other("kernel", &e))?;
        if !config.kernel.is_file() {
            return Err(other("kernel", &config.kernel.display()));
        }
        let qemu_path = on_path(&config.qemu)
            .ok_or_else(|| other("qemu", &format!("{} not found", config.qemu.display())))?;
        // `network_group` fences QEMU's user-mode network on macOS; Linux orbs have their
        // own filtered network namespaces.
        let group_exec = match &config.network_group {
            Some(group) if cfg!(target_os = "macos") => {
                let exec = on_path(Path::new(GROUP_EXEC))
                    .ok_or_else(|| other("network_group", &format!("{GROUP_EXEC} not found")))?;
                check_network_group(&exec, group).map_err(|e| other("network_group", &e))?;
                Some(exec)
            }
            Some(_) => {
                tracing::warn!(
                    "runtime.qemu.network_group has no effect on Linux: QEMU orbs have their own \
                     filtered network namespaces"
                );
                None
            }
            None => None,
        };
        let fence_probe = match (&group_exec, &config.network_group) {
            (Some(exec), Some(group)) if cfg!(target_os = "macos") => {
                Some(fence::probe_for(exec, group).map_err(|e| other("network_group", &e))?)
            }
            _ => None,
        };
        let fence = fence::EgressFence::new(
            cfg!(target_os = "macos"),
            config.allow_unfenced_egress,
            fence_probe,
        );
        fence.monitor();
        let version = probe::qemu_version(&qemu_path)
            .map_err(|e| other(&qemu_path.display().to_string(), &e))?;
        check_qemu_version(&version).map_err(|e| other("qemu", &e))?;
        let machine = machine_type(&qemu_path).map_err(|e| other("qemu", &e))?;
        let qemu = VmmIdentity {
            sha256: file_digest(&qemu_path, "qemu binary")?,
            path: qemu_path,
            version,
        };
        let jail = match config.jail {
            Some(s) => {
                let j = Jailer::new(s, state_dir, run_dir).map_err(|e| other("jail", &e))?;
                let (mut binds, links) = j.system(&qemu.path).map_err(|e| other("jail", &e))?;
                binds.push(Bind::at(&qemu.path, Access::Exec));
                j.probe(&qemu.path, &["--version"], binds, links)
                    .map_err(|e| {
                        other(
                            "jail",
                            &format!("{e} (run the agent as real root, or set ORBD_VMM_JAIL=off)"),
                        )
                    })?;
                Some(j)
            }
            None => None,
        };
        if cfg!(target_os = "linux") {
            super::vm::egress::prepare(
                state_dir,
                &config.egress,
                &config.limits,
                &config.dns_servers,
                jail.as_ref(),
            )
            .map_err(|e| other("network", &e))?;
        }
        let cpu = CpuIdentity::host();
        // Nested virtualization is on unless the loaded KVM module says it is off.
        let nested_kvm = probe::nested_kvm();
        let direct_io = probe::direct_io(&state_dir.join("orbs"));
        let migration = FileMigration {
            direct_io: MIGRATION.direct_io && direct_io,
            ..MIGRATION
        };
        tracing::info!(qemu = %qemu.version, %machine, cpu = %cpu.model, direct_io, ?migration, nested_kvm, jailed = jail.is_some(), "qemu runtime ready");
        Ok(Self {
            config,
            state_dir: state_dir.to_owned(),
            run_dir: run_dir.to_owned(),
            images,
            qemu,
            group_exec,
            jail,
            fence,
            machine,
            migration,
            cpu,
            direct_io,
            nested_kvm,
            locks: OrbLocks::default(),
        })
    }

    fn orb_paths(&self, orb: OrbId) -> OrbPaths {
        let dir = self.state_dir.join("orbs").join(orb.to_string());
        OrbPaths {
            recipe: dir.join("vm.json"),
            disk: dir.join("disk.qcow2"),
            checkpoints: dir.join("checkpoints"),
            console_log: dir.join("logs/console.log"),
            qemu_log: dir.join("logs/qemu.log"),
            dir,
        }
    }

    fn run_paths(&self, orb: OrbId) -> RunPaths {
        let dir = self.run_dir.join("qemu").join(orb.to_string());
        RunPaths {
            launch: dir.join("launch.json"),
            pidfile: dir.join("qemu.pid"),
            qmp: dir.join("qmp.sock"),
            guest_sock: dir.join("guest.sock"),
            dir,
        }
    }

    fn trash(&self) -> PathBuf {
        self.state_dir.join("trash")
    }

    fn project_dir(&self, key: &ProjectSnapshotKey) -> PathBuf {
        self.state_dir.join("projects").join(key.as_str())
    }

    fn cgroup_dir(&self, orb: OrbId) -> Option<PathBuf> {
        self.config
            .cgroup_parent
            .as_ref()
            .map(|p| p.join(format!("orbd-{orb}")))
    }

    async fn lock(&self, orb: OrbId) -> tokio::sync::OwnedMutexGuard<()> {
        self.locks.lock(orb).await
    }

    fn read_recipe(&self, orb: OrbId) -> Result<VmRecipe, RuntimeError> {
        read_json(&self.orb_paths(orb).recipe)
            .map_err(|e| RuntimeError::Other(format!("reading vm.json: {e}")))?
            .ok_or_else(|| RuntimeError::NotFound(format!("orb {orb} has no disk")))
    }

    /// The orb's jail uid and gid (claimed on first use); None when QEMU runs unjailed.
    fn jail_ids(&self, orb: OrbId) -> Result<Option<Ids>, RuntimeError> {
        self.jail
            .as_ref()
            .map(|j| j.ids(orb))
            .transpose()
            .map_err(|e| RuntimeError::Other(format!("jail: {e}")))
    }

    /// The jail of a launch: puts the orb's files in the jail's ownership (see
    /// `vm::jail`; also for orbs created or saved unjailed) and binds what this QEMU
    /// uses. Called with the run directory freshly created.
    fn jail_for(
        &self,
        jailer: &Jailer,
        orb: OrbId,
        ids: Ids,
        kind: LaunchKind,
        config: &LaunchConfig,
        recipe: &VmRecipe,
    ) -> Result<Jail, RuntimeError> {
        let op = self.orb_paths(orb);
        let rp = self.run_paths(orb);
        let fixed = (|| {
            for d in [&op.dir, &op.dir.join("logs"), &op.checkpoints] {
                jail::traversable(d, ids)?;
            }
            jail::owned(&op.disk, ids)?;
            // QEMU opens the console itself.
            jail::owned_new(&op.console_log, ids)?;
            // Bases are the agent's (images are read-only already; project snapshots
            // published before jails are made so); kernels are the operator's.
            let base = &recipe.base.path;
            jail::shared_input(base, base.starts_with(&self.state_dir))?;
            jail::shared_input(&config.kernel.path, false)?;
            let (mut binds, links) = jailer
                .system(&config.qemu.path)
                .map_err(std::io::Error::other)?;
            binds.extend([
                Bind::at(&config.qemu.path, Access::Exec),
                Bind::at(&config.kernel.path, Access::Read),
                Bind::at(base, Access::Read),
                Bind::at(&op.dir, Access::Write),
                Bind {
                    src: jail::socket_dir(&rp.dir, ids, &["qemu.pid", "qmp.sock", "guest.sock"])?,
                    dst: rp.dir.clone(),
                    access: Access::Write,
                },
            ]);
            if let LaunchKind::Restore { generation } = kind {
                let dir = self.checkpoints(orb).published(generation);
                jail::traversable(&dir, ids)?;
                jail::readable(&dir.join("memory"), ids)?;
            }
            binds.extend(jail::devices(recipe.net.is_tap()));
            Ok::<_, std::io::Error>((binds, links))
        })();
        let (binds, links) = fixed.map_err(|e| RuntimeError::Other(format!("jail: {e}")))?;
        Ok(jailer.jail(ids, binds, links, &[]))
    }

    fn checkpoints(&self, orb: OrbId) -> Checkpoints {
        Checkpoints::new(orb, self.orb_paths(orb).checkpoints, self.trash())
    }

    fn clear_run(&self, orb: OrbId) {
        let _ = std::fs::remove_dir_all(self.run_paths(orb).dir);
    }

    // --- reconciliation ---------------------------------------------------------

    /// Brings the orb to a stable state after any interruption and reports it. Callers
    /// hold the orb lock.
    async fn reconcile(&self, orb: OrbId) -> Result<Observed, RuntimeError> {
        let op = self.orb_paths(orb);
        let rp = self.run_paths(orb);
        let record: Option<LaunchRecord> = process::read_record(&rp.launch);
        let proc = record
            .as_ref()
            .and_then(|r| Process::adopt(r, &launch_name(orb, r), Some(&self.pidfile(orb))));
        if let (Some(p), Some(r), Some(_)) = (&proc, &record, &self.jail)
            && r.jail.is_none()
        {
            jail::warn_unjailed(orb, p.pid);
        }
        if !op.dir.is_dir() {
            if let Some(p) = proc {
                return Ok(Observed::Inconsistent(format!(
                    "QEMU process {} runs without a disk",
                    p.pid
                )));
            }
            self.clear_run(orb);
            return Ok(Observed::Absent);
        }
        match (proc, record) {
            (Some(proc), Some(record)) => {
                if let Some(live) = self.settle_live(orb, proc, &record).await? {
                    return Ok(live);
                }
            }
            _ => self.clear_run(orb),
        }
        self.settle_stopped(orb)
    }

    /// Resolves a live QEMU left in a transitional state. `None` means the process was
    /// stopped and the orb is now judged from its files.
    async fn settle_live(
        &self,
        orb: OrbId,
        proc: Process,
        record: &LaunchRecord,
    ) -> Result<Option<Observed>, RuntimeError> {
        let rp = self.run_paths(orb);
        let qmp = match Qmp::connect(&rp.qmp, Some(self.server_uid(orb)), QMP_TIMEOUT).await {
            Ok(q) => q,
            Err(e) => {
                return Ok(Some(Observed::Inconsistent(format!(
                    "QEMU process {} does not answer on QMP: {e}",
                    proc.pid
                ))));
            }
        };
        let expected = launch_name(orb, record);
        if qmp.name().await.map_err(qmp_err)?.as_deref() != Some(expected.as_str()) {
            return Ok(Some(Observed::Inconsistent(format!(
                "QEMU process {} is not this orb's launch",
                proc.pid
            ))));
        }
        let status = qmp.status().await.map_err(qmp_err)?;
        if let LaunchKind::Restore { generation } = record.kind
            && !self.checkpoints(orb).is_consumed(generation)
        {
            if status == "running" {
                // Cannot happen (consumed before cont); be safe: RAM has moved on.
                tracing::error!(orb = %orb, generation, "restored VM runs with an unconsumed checkpoint");
                self.checkpoints(orb).consume(generation)?;
            } else {
                // Loaded or loading, vCPUs never ran: drop it, the checkpoint stays valid.
                tracing::warn!(orb = %orb, generation, %status, "discarding an unfinished restore");
                drop(qmp);
                proc.kill_and_wait(Duration::from_secs(10)).await;
                self.clear_run(orb);
                return Ok(None);
            }
        }
        // QEMU writes a save's memory file itself, so a save whose agent died may still
        // be running. Stop it: without its agent it gets no manifest and is discarded.
        cancel_migration(&qmp).await?;
        let mut status = qmp.status().await.map_err(qmp_err)?;
        for _ in 0..100 {
            if !matches!(status.as_str(), "finish-migrate" | "save-vm" | "restore-vm") {
                break;
            }
            tokio::time::sleep(POLL).await;
            status = qmp.status().await.map_err(qmp_err)?;
        }
        match status.as_str() {
            "running" => {
                let cps = self.checkpoints(orb);
                cps.discard_tmps()?;
                cps.discard_all()?;
            }
            "paused" | "postmigrate" | "prelaunch" => {
                let complete = self.checkpoints(orb).complete_tmp();
                if let (Some(g), "postmigrate") = (complete, status.as_str()) {
                    // A save finished but its agent died before QEMU exited: the guest
                    // never resumed, so finish the save.
                    tracing::warn!(orb = %orb, generation = g, "finishing an interrupted save");
                    let _ = qmp.quit().await;
                    drop(qmp);
                    if !proc
                        .wait_exit(Instant::now() + Duration::from_secs(10))
                        .await
                        && !proc.kill_and_wait(Duration::from_secs(10)).await
                    {
                        return Ok(Some(Observed::Inconsistent(format!(
                            "QEMU process {} does not exit",
                            proc.pid
                        ))));
                    }
                    self.clear_run(orb);
                    return Ok(None);
                }
                // It stood still for its turn to be saved, or an interrupted save (or a
                // restore whose cont was lost): discard any partial checkpoint, then resume
                // the guest where it stopped.
                tracing::info!(orb = %orb, %status, "resuming a paused VM");
                self.checkpoints(orb).discard_tmps()?;
                qmp.cont().await.map_err(qmp_err)?;
                status = qmp.status().await.map_err(qmp_err)?;
            }
            _ => {}
        }
        Ok(Some(Observed::Live { proc, status }))
    }

    /// No process: publish complete saves, discard partial ones, report the latest
    /// restorable checkpoint.
    fn settle_stopped(&self, orb: OrbId) -> Result<Observed, RuntimeError> {
        // A checkpoint this host can no longer restore exactly (QEMU, CPU, kernel or
        // machine changed) is dropped: the orb cold-boots and its processes are lost.
        let checkpoint = self
            .checkpoints(orb)
            .settle(|g| self.restorable(orb, g).map(|_| ()))?;
        Ok(Observed::Stopped { checkpoint })
    }

    async fn inspect_inner(&self, orb: OrbId) -> Result<RuntimeObservation, RuntimeError> {
        let _g = self.lock(orb).await;
        Ok(match self.reconcile(orb).await? {
            Observed::Absent => RuntimeObservation::Absent,
            Observed::Live { status, .. } if status == "running" => RuntimeObservation::Running,
            Observed::Live { proc, status } => RuntimeObservation::Inconsistent {
                reason: format!("QEMU process {} is {status}", proc.pid),
            },
            Observed::Stopped { checkpoint } => RuntimeObservation::Stopped {
                checkpoint: checkpoint.map(|generation| SleepCheckpointRef { generation }),
            },
            Observed::Inconsistent(reason) => RuntimeObservation::Inconsistent { reason },
        })
    }

    // --- launching --------------------------------------------------------------

    /// The machine of a cold boot. Unless `nested` (its orb type has kvm and this agent
    /// allows nested KVM), x86 guests do not see VMX or SVM. A restore uses the machine
    /// it was saved with instead, so a checkpoint keeps its CPU.
    fn boot_config(&self, recipe: &VmRecipe, nested: bool) -> Result<LaunchConfig, RuntimeError> {
        if !recipe.memory_bytes.is_multiple_of(MIB) || recipe.memory_bytes == 0 {
            return Err(RuntimeError::Other(format!(
                "guest memory {} is not a whole number of MiB",
                recipe.memory_bytes
            )));
        }
        let kernel = KernelIdentity {
            path: self.config.kernel.clone(),
            sha256: file_digest(&self.config.kernel, "kernel")?,
        };
        let machine_args = Machine {
            machine_type: &self.machine,
            cpu_model: cpu_model(nested),
            vcpus: recipe.vcpus,
            memory_mib: recipe.memory_bytes / MIB,
            kernel: &kernel.path,
            kernel_cmdline: &format!(
                "{KERNEL_CMDLINE} systemd.machine_id={}",
                machine_id(recipe.orb)
            ),
            net_args: recipe.net.qemu_args().map_err(RuntimeError::Other)?,
            extra_args: Vec::new(),
        }
        .args();
        Ok(LaunchConfig {
            qemu: self.qemu.clone(),
            cpu: self.cpu.clone(),
            kernel,
            machine_args,
        })
    }

    /// Starts QEMU in the orb's jail (unless VMMs run unjailed) and waits until its QMP
    /// socket answers as this launch.
    async fn launch(
        &self,
        orb: OrbId,
        kind: LaunchKind,
        config: LaunchConfig,
        ctx: &OpContext,
    ) -> Result<Process, RuntimeError> {
        let recipe = self.read_recipe(orb)?;
        let rp = self.run_paths(orb);
        self.clear_run(orb);
        create_private_dir(&rp.dir).map_err(io_err)?;
        let op = self.orb_paths(orb);
        let jail = match &self.jail {
            Some(j) => {
                let ids = j
                    .ids(orb)
                    .map_err(|e| RuntimeError::Other(format!("jail: {e}")))?;
                j.kill_strays(ids).map_err(RuntimeError::Other)?;
                Some(self.jail_for(j, orb, ids, kind, &config, &recipe)?)
            }
            None => None,
        };
        // Checked on every launch: replacing the binary drops the setgid bit.
        let group_exec = match (&jail, &self.group_exec, &self.config.network_group) {
            (None, Some(exec), Some(group)) => {
                check_network_group(exec, group).map_err(RuntimeError::Other)?;
                Some(exec.as_path())
            }
            _ => None,
        };
        let prefix = name_prefix(orb);
        let (proc, record) = launch::spawn(launch::Launch {
            record: LaunchRecord::new(kind, config),
            name_prefix: &prefix,
            files: HostFiles {
                pidfile: &rp.pidfile,
                qmp: &rp.qmp,
                guest_sock: &rp.guest_sock,
                console_log: &op.console_log,
                disk: &op.disk,
            },
            direct_io: self.direct_io,
            log: &op.qemu_log,
            record_path: &rp.launch,
            cgroup: self.cgroup_dir(orb),
            netns: recipe.net.netns_path(),
            sandbox: launch::Sandbox {
                orb_dir: &op.dir,
                run_dir: &rp.dir,
                base_dir: recipe.base.path.parent().unwrap_or(&recipe.base.path),
            },
            group_exec,
            jail,
        })
        .map_err(|e| {
            RuntimeError::Other(format!("launching QEMU: {e} {}", log_tail(&op.qemu_log)))
        })?;
        log(ctx, &format!("QEMU started (pid {})", proc.pid));
        let expected = launch_name(orb, &record);
        let ready = launch::wait_ready(
            &proc,
            &rp.qmp,
            Some(self.server_uid(orb)),
            &expected,
            Duration::from_secs(30),
            POLL,
        );
        match bounded(ctx, ready).await {
            Ok(Ok(())) => Ok(proc),
            Ok(Err(launch::ReadyError::Exited)) => Err(RuntimeError::Other(format!(
                "QEMU exited during start: {}",
                log_tail(&op.qemu_log)
            ))),
            Ok(Err(launch::ReadyError::Timeout)) => {
                proc.kill_and_wait(Duration::from_secs(5)).await;
                Err(RuntimeError::Other(
                    "QEMU did not open its QMP socket within 30s".into(),
                ))
            }
            Err(e) => {
                proc.kill_and_wait(Duration::from_secs(5)).await;
                Err(e)
            }
        }
    }

    /// The uid that must serve the orb's sockets (see `vm::jail::socket_owner`); none
    /// can when that cannot be told.
    fn server_uid(&self, orb: OrbId) -> u32 {
        jail::socket_owner(&self.run_paths(orb).dir).unwrap_or(u32::MAX)
    }

    /// QEMU's pidfile where it really is (a jailed QEMU's own directory).
    fn pidfile(&self, orb: OrbId) -> PathBuf {
        jail::vmm_file(&self.run_paths(orb).dir, "qemu.pid")
    }

    async fn qmp(&self, orb: OrbId) -> Result<Qmp, RuntimeError> {
        Qmp::connect(
            &self.run_paths(orb).qmp,
            Some(self.server_uid(orb)),
            QMP_TIMEOUT,
        )
        .await
        .map_err(qmp_err)
    }

    /// Limits the disk of an orb just launched, if the agent limits them.
    async fn limit_disk(&self, qmp: &Qmp) -> Result<(), RuntimeError> {
        match self.config.limits.disk_bytes_per_sec() {
            Some(limit) => qmp.limit_disk(limit).await.map_err(qmp_err),
            None => Ok(()),
        }
    }

    /// The base disk is the one the orb was created on.
    fn verify_base(&self, recipe: &VmRecipe) -> Result<(), RuntimeError> {
        let source: BaseSource = serde_json::from_str(&recipe.base.source)
            .map_err(|e| RuntimeError::Other(format!("vm.json base: {e}")))?;
        let now = BaseDisk::of(&recipe.base.path, &source).map_err(|e| {
            RuntimeError::Other(format!(
                "base disk {} is unavailable: {e}",
                recipe.base.path.display()
            ))
        })?;
        if now != recipe.base {
            return Err(RuntimeError::Other(format!(
                "base disk {} changed since the orb was created",
                recipe.base.path.display()
            )));
        }
        Ok(())
    }

    /// Linux QEMU orbs run only in their own network namespace, never on QEMU's
    /// unfiltered user-mode network.
    fn check_net(&self, net: &NetAttachment) -> Result<(), RuntimeError> {
        if cfg!(target_os = "linux") && !net.is_tap() {
            return Err(RuntimeError::Unsupported(
                "this QEMU orb's recipe names QEMU's unfiltered user-mode network, which Linux \
                 agents do not run: delete it (`orbd orb delete`) and Amp starts a new one"
                    .into(),
            ));
        }
        Ok(())
    }

    async fn boot(&self, orb: &OrbDefinition, ctx: &OpContext) -> Result<(), RuntimeError> {
        let recipe = self.read_recipe(orb.id)?;
        self.verify_base(&recipe)?;
        self.check_net(&recipe.net)?;
        let ids = self.jail_ids(orb.id)?;
        adopt_net(orb, &self.orb_paths(orb.id).dir, &recipe.net, ids).await?;
        if let Some(i) = recipe.net.index() {
            super::vm::net::forget_connections(i);
        }
        let nested =
            super::needs_nested_kvm(orb) && self.nested_kvm && !self.config.refuse_nested_kvm;
        let config = self.boot_config(&recipe, nested)?;
        let proc = self.launch(orb.id, LaunchKind::Boot, config, ctx).await?;
        let qmp = self.qmp(orb.id).await?;
        let status = qmp.status().await.map_err(qmp_err)?;
        if status != "running" {
            proc.kill_and_wait(Duration::from_secs(5)).await;
            return Err(RuntimeError::Other(format!("QEMU is {status} after boot")));
        }
        if let Err(e) = self.limit_disk(&qmp).await {
            proc.kill_and_wait(Duration::from_secs(5)).await;
            return Err(e);
        }
        log(ctx, "VM booted");
        Ok(())
    }

    async fn create_disk(
        &self,
        orb: &OrbDefinition,
        src: InitialDiskSource,
        ctx: &OpContext,
    ) -> Result<(), RuntimeError> {
        // Until the published recipe names the base, garbage collection must not take it.
        let _bases = bounded(ctx, super::vm::BASES.read()).await?;
        let requested_snapshot = matches!(src, InitialDiskSource::ProjectSnapshot { .. });
        let src = super::vm::initial_source(&*self.images, &self.state_dir, src, ctx).await;
        let passed_over = requested_snapshot && matches!(src, InitialDiskSource::Image { .. });
        let (base_path, source, lineage) = match src {
            InitialDiskSource::Image { image_ref } => {
                let img = self
                    .images
                    .prepared(&image_ref)
                    .await
                    .map_err(|e| match e {
                        ImageError::NotReady(m) => RuntimeError::ImageNotReady(m),
                        ImageError::Failed(m) => RuntimeError::Other(m),
                    })?;
                (
                    img.rootfs,
                    BaseSource::Image {
                        image_ref,
                        key: img.key,
                        manifest_digest: img.manifest_digest,
                    },
                    img.lineage,
                )
            }
            InitialDiskSource::ProjectSnapshot { snapshot: r, .. } => {
                let disk = self.project_dir(&r.key).join("disk.raw");
                if !disk.is_file() {
                    return Err(RuntimeError::NotFound(format!(
                        "project snapshot {} is not on this host",
                        r.key
                    )));
                }
                super::vm::mark_used(&self.project_dir(&r.key));
                let lineage = super::vm::project_lineage(&self.state_dir, &r.key);
                (disk, BaseSource::ProjectSnapshot { key: r.key }, lineage)
            }
        };
        let res = orb.spec.template.resources;
        let base = BaseDisk::of(&base_path, &source).map_err(io_err)?;
        // Project snapshots are published at their source orb's disk size, so one can
        // outsize the offering: the overlay then keeps the base's size.
        let disk_bytes = res.disk_bytes.max(base.size);
        if disk_bytes > res.disk_bytes {
            log(
                ctx,
                &format!("base is {} bytes, larger than the offering disk", base.size),
            );
        }
        // The jail uid and network index are claimed (durably, by this orb) before
        // anything is built.
        let net = if cfg!(target_os = "linux") {
            let ids = self.jail_ids(orb.id)?;
            let (id, state, network) = (orb.id, self.state_dir.clone(), self.config.guest_network);
            let restricted = orb.egress_policy().is_some();
            match tokio::task::spawn_blocking(move || {
                NetAttachment::tap(id, &state, network, ids, restricted)
            })
            .await
            {
                Ok(Ok(net)) => net,
                Ok(Err(e)) => {
                    self.undo_create(orb.id, None);
                    return Err(RuntimeError::Other(format!("network: {e}")));
                }
                Err(e) => {
                    self.undo_create(orb.id, None);
                    return Err(RuntimeError::Other(e.to_string()));
                }
            }
        } else {
            NetAttachment::user(orb.id, self.config.guest_network)
        };
        let recipe = VmRecipe {
            orb: orb.id,
            vcpus: res.vcpus,
            memory_bytes: res.memory_bytes,
            disk_bytes,
            base,
            lineage,
            net,
            created_unix_ms: unix_ms_now(),
        };
        let staging = self.state_dir.join("staging").join(format!(
            "orb-{}-{}",
            orb.id,
            uuid::Uuid::new_v4().simple()
        ));
        let built = async {
            for d in ["logs", "checkpoints"] {
                std::fs::create_dir_all(staging.join(d)).map_err(io_err)?;
            }
            write_json_atomic(&staging.join("vm.json"), &recipe).map_err(io_err)?;
            let disk = staging.join("disk.qcow2");
            log(ctx, "creating disk overlay");
            run_tool(
                ctx,
                &self.config.qemu_img,
                &[
                    "create".into(),
                    "-q".into(),
                    "-f".into(),
                    "qcow2".into(),
                    "-F".into(),
                    "raw".into(),
                    "-b".into(),
                    base_path.display().to_string(),
                    disk.display().to_string(),
                    disk_bytes.to_string(),
                ],
            )
            .await?;
            std::fs::File::open(&disk)
                .and_then(|f| f.sync_all())
                .map_err(io_err)?;
            fsync_dir(&staging).map_err(io_err)
        }
        .await;
        let published = built
            .and_then(|()| rename_durable(&staging, &self.orb_paths(orb.id).dir).map_err(io_err));
        if let Err(e) = published {
            // Unless the disk was published (and only its fsync failed).
            if !self.orb_paths(orb.id).dir.exists() {
                self.undo_create(orb.id, Some(&staging));
            }
            return Err(e);
        }
        if passed_over {
            super::vm::count_snapshot_fallback("lineage");
        }
        Ok(())
    }

    /// Undoes a create that did not publish the orb's disk: its staging directory and
    /// what was claimed for it (network namespace and index, jail uid).
    fn undo_create(&self, orb: OrbId, staging: Option<&Path>) {
        if let Some(staging) = staging {
            let _ = remove_via_trash(staging, &self.trash());
        }
        net::release(orb, &self.state_dir);
        jail::release(&self.state_dir, orb);
    }

    // --- save -------------------------------------------------------------------

    /// stop → QEMU writes `<gen>.tmp/memory` → completed → fsync → manifest. Leaves
    /// QEMU in `postmigrate`; the caller quits it and publishes.
    async fn save(
        &self,
        orb: OrbId,
        recipe: &VmRecipe,
        generation: u64,
        guest_boot_id: Option<String>,
        ctx: &OpContext,
    ) -> Result<CheckpointManifest, RuntimeError> {
        let started = Instant::now();
        let rp = self.run_paths(orb);
        let record: LaunchRecord = process::read_record(&rp.launch)
            .ok_or_else(|| RuntimeError::Other("launch record is missing".into()))?;
        let qmp = bounded(ctx, self.qmp(orb)).await??;
        bounded(
            ctx,
            qmp.configure_migration(self.migration, save_bandwidth()),
        )
        .await?
        .map_err(qmp_err)?;
        bounded(ctx, qmp.stop()).await?.map_err(qmp_err)?;
        crate::crash_point!("qemu::save::after_stop");

        let tmp = self.checkpoints(orb).fresh_tmp(generation)?;
        let memory = tmp.join("memory");
        // A jailed QEMU writes into a file of its own, in a directory of the agent's.
        if let Some(ids) = record.jail {
            jail::traversable(&tmp, ids).map_err(io_err)?;
        }
        let owner = record.jail.map(|i| (i.uid, i.gid));
        let mut next_log = 512 * MIB;
        let progress = |info: &qmp::MigrationInfo| {
            inject_write_fault()?;
            let done = info.ram.as_ref().map_or(0, |r| r.transferred);
            if done >= next_log {
                log(ctx, &format!("checkpoint: {} MiB written", done / MIB));
                next_log = (done / (512 * MIB) + 1) * 512 * MIB;
            }
            Ok(())
        };
        let saved = bounded(
            ctx,
            migration::save_to_file(&qmp, &memory, POLL, owner, progress),
        )
        .await?
        .map_err(|e| match e {
            MigrationError::Qmp(e) => qmp_err(e),
            MigrationError::Io(e) => io_err(e),
            MigrationError::Failed { status, desc } => {
                RuntimeError::CheckpointFailed(format!("migration {status}: {desc}"))
            }
            MigrationError::UnexpectedStatus(status) => {
                RuntimeError::CheckpointFailed(format!("QEMU is {status} after migration"))
            }
            MigrationError::Fsync(e) => {
                RuntimeError::CheckpointFailed(format!("fsync {}: {e}", memory.display()))
            }
            MigrationError::Aborted(why) => RuntimeError::CheckpointFailed(why),
            other => RuntimeError::Other(other.to_string()),
        })?;
        let (info, bytes) = (saved.info, saved.bytes);
        let manifest = CheckpointManifest {
            orb,
            generation,
            created_unix_ms: unix_ms_now(),
            launch: record.config,
            base: recipe.base.clone(),
            ram_bytes: recipe.memory_bytes,
            migration: self.migration,
            memory_file_bytes: bytes,
            guest_boot_id,
            save_ms: started.elapsed().as_millis() as u64,
        };
        // The manifest marks the memory file complete.
        write_json_atomic(&tmp.join(MANIFEST), &manifest).map_err(io_err)?;
        tracing::info!(
            orb = %orb,
            generation,
            ram_transferred = info.ram.map(|r| r.transferred).unwrap_or(0),
            file_bytes = bytes,
            ms = manifest.save_ms,
            "memory checkpoint written"
        );
        Ok(manifest)
    }

    /// After a failed or interrupted save: cancel the migration, discard the partial
    /// checkpoint, and resume the guest exactly where it stopped. Both failure policies
    /// start from a running guest (KeepRunning keeps it; ColdStop shuts it down cleanly).
    async fn abort_save(&self, orb: OrbId, generation: u64, deadline: Instant) {
        let fut = async {
            let qmp = self.qmp(orb).await?;
            cancel_migration(&qmp).await?;
            self.checkpoints(orb).discard_tmp(generation)?;
            if qmp.status().await.map_err(qmp_err)? != "running" {
                qmp.cont().await.map_err(qmp_err)?;
            }
            let status = qmp.status().await.map_err(qmp_err)?;
            if status != "running" {
                return Err(RuntimeError::Other(format!("QEMU is {status} after cont")));
            }
            Ok::<_, RuntimeError>(())
        };
        match tokio::time::timeout_at(deadline.into(), fut).await {
            Ok(Ok(())) => tracing::info!(orb = %orb, generation, "save aborted; guest resumed"),
            Ok(Err(e)) => {
                tracing::error!(orb = %orb, generation, error = %e, "could not resume the guest after a failed save")
            }
            Err(_) => {
                tracing::error!(orb = %orb, generation, "resuming the guest after a failed save timed out")
            }
        }
    }

    /// Ends a QEMU that must not run again: quit, then SIGKILL. True once it exited.
    async fn quit_and_reap(&self, orb: OrbId, proc: &Process, deadline: Instant) -> bool {
        if let Ok(q) = self.qmp(orb).await {
            let _ = tokio::time::timeout(QMP_TIMEOUT, q.quit()).await;
        }
        let soft = deadline.min(Instant::now() + Duration::from_secs(15));
        proc.wait_exit(soft).await || proc.kill_and_wait(Duration::from_secs(10)).await
    }

    // --- restore ----------------------------------------------------------------

    /// The checkpoint's manifest, if this host can restore it exactly.
    fn restorable(&self, orb: OrbId, generation: u64) -> Result<CheckpointManifest, RuntimeError> {
        let dir = self.checkpoints(orb).published(generation);
        let manifest: CheckpointManifest = read_json(&dir.join(MANIFEST))
            .map_err(io_err)?
            .ok_or_else(|| RuntimeError::CheckpointIncompatible("manifest missing".into()))?;
        let recipe = self.read_recipe(orb)?;
        self.check_compatible(&manifest, &recipe, &dir.join("memory"))?;
        Ok(manifest)
    }

    fn check_compatible(
        &self,
        m: &CheckpointManifest,
        recipe: &VmRecipe,
        memory: &Path,
    ) -> Result<(), RuntimeError> {
        let bad = |why: String| Err(RuntimeError::CheckpointIncompatible(why));
        // A jailed QEMU resolves paths from its own root.
        if self.jail.is_some() && !m.launch.kernel.path.is_absolute() {
            return bad(format!(
                "saved with the relative kernel path {}",
                m.launch.kernel.path.display()
            ));
        }
        if m.launch.qemu != self.qemu {
            return bad(format!(
                "saved by {:?}, this host runs {:?} (or another binary)",
                m.launch.qemu.version, self.qemu.version
            ));
        }
        if m.launch.cpu != self.cpu {
            return bad(format!(
                "saved on CPU {:?}, this host has {:?} (or different flags)",
                m.launch.cpu.model, self.cpu.model
            ));
        }
        if m.ram_bytes != recipe.memory_bytes || m.base != recipe.base {
            return bad("recipe changed since the save".into());
        }
        match super::vm::fsutil::sha256_file(&m.launch.kernel.path) {
            Ok(d) if d == m.launch.kernel.sha256 => {}
            Ok(_) => {
                return bad(format!(
                    "kernel {} changed since the save",
                    m.launch.kernel.path.display()
                ));
            }
            // Not knowing is not a mismatch: the checkpoint is kept.
            Err(e) => {
                return Err(RuntimeError::Other(format!(
                    "kernel {}: {e}",
                    m.launch.kernel.path.display()
                )));
            }
        }
        match std::fs::metadata(memory) {
            Ok(meta) if meta.len() == m.memory_file_bytes => Ok(()),
            Ok(meta) => bad(format!(
                "memory file has {} bytes, manifest says {}",
                meta.len(),
                m.memory_file_bytes
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bad(format!("memory file: {e}")),
            Err(e) => Err(io_err(e)),
        }
    }

    async fn restore(
        &self,
        orb: &OrbDefinition,
        cp: SleepCheckpointRef,
        ctx: &OpContext,
    ) -> Result<(), RuntimeError> {
        let g = cp.generation;
        match self.reconcile(orb.id).await? {
            Observed::Stopped {
                checkpoint: Some(latest),
            } if latest == g => {}
            other => {
                return Err(RuntimeError::CheckpointIncompatible(format!(
                    "checkpoint {g} is not restorable: orb is {other}"
                )));
            }
        }
        let manifest = self.restorable(orb.id, g)?;
        let memory = self.checkpoints(orb.id).published(g).join("memory");
        let recipe = self.read_recipe(orb.id)?;
        self.verify_base(&recipe)?;
        self.check_net(&recipe.net)?;
        let ids = self.jail_ids(orb.id)?;
        adopt_net(orb, &self.orb_paths(orb.id).dir, &recipe.net, ids).await?;
        let started = Instant::now();
        let proc = self
            .launch(
                orb.id,
                LaunchKind::Restore { generation: g },
                manifest.launch.clone(),
                ctx,
            )
            .await?;
        if let Err(e) = self.load(orb.id, &memory, manifest.migration, ctx).await {
            proc.kill_and_wait(Duration::from_secs(10)).await;
            self.clear_run(orb.id);
            return Err(e);
        }
        crate::crash_point!("qemu::restore::after_load");
        // While the checkpoint can still be restored, should this fail.
        let limited = match self.qmp(orb.id).await {
            Ok(qmp) => self.limit_disk(&qmp).await,
            Err(e) => Err(e),
        };
        if let Err(e) = limited {
            proc.kill_and_wait(Duration::from_secs(10)).await;
            self.clear_run(orb.id);
            return Err(e);
        }
        // From here the restored guest may run and write its disk: the checkpoint must
        // never be restored again.
        if let Err(e) = self.checkpoints(orb.id).consume(g) {
            proc.kill_and_wait(Duration::from_secs(10)).await;
            self.clear_run(orb.id);
            return Err(e);
        }
        crate::crash_point!("qemu::restore::after_consume");
        let qmp = self.qmp(orb.id).await?;
        qmp.cont().await.map_err(qmp_err)?;
        let status = qmp.status().await.map_err(qmp_err)?;
        if status != "running" {
            return Err(RuntimeError::Other(format!("QEMU is {status} after cont")));
        }
        let ms = started.elapsed().as_millis();
        tracing::info!(orb = %orb.id, generation = g, ms, "restored from memory checkpoint");
        log(ctx, &format!("restored checkpoint {g} in {ms} ms"));
        Ok(())
    }

    /// Has a `-incoming defer` QEMU read the memory file and waits for the load.
    async fn load(
        &self,
        orb: OrbId,
        memory: &Path,
        file_migration: FileMigration,
        ctx: &OpContext,
    ) -> Result<(), RuntimeError> {
        let qmp = self.qmp(orb).await?;
        bounded(
            ctx,
            migration::load_from_file(&qmp, memory, file_migration, POLL),
        )
        .await?
        .map_err(|e| match e {
            MigrationError::Failed { desc, .. } => RuntimeError::CheckpointIncompatible(format!(
                "QEMU could not load the checkpoint: {desc} {}",
                log_tail(&self.orb_paths(orb).qemu_log)
            )),
            MigrationError::UnexpectedStatus(status) => {
                RuntimeError::Other(format!("QEMU is {status} after loading"))
            }
            MigrationError::Qmp(e) => qmp_err(e),
            other => RuntimeError::Other(other.to_string()),
        })
    }

    // --- stop -------------------------------------------------------------------

    /// Clean guest shutdown within the grace period, then quit, then SIGKILL.
    async fn stop_process(
        &self,
        orb: OrbId,
        proc: &Process,
        status: &str,
        deadline: Instant,
        ctx: &OpContext,
    ) -> Result<(), RuntimeError> {
        if status == "running" {
            let grace = Instant::now() + SHUTDOWN_GRACE;
            let soft = grace.min(
                deadline
                    .checked_sub(Duration::from_secs(5))
                    .unwrap_or(deadline),
            );
            log(ctx, "shutting the guest down");
            channel::shutdown(
                &self.connector(orb),
                (Instant::now() + Duration::from_secs(3)).min(soft),
            )
            .await;
            if let Ok(q) = self.qmp(orb).await {
                let _ = q.system_powerdown().await;
            }
            if proc.wait_exit(soft).await {
                log(ctx, "guest shut down");
                return Ok(());
            }
            log(ctx, "guest did not shut down in time; stopping QEMU");
        }
        if self.quit_and_reap(orb, proc, deadline).await {
            Ok(())
        } else {
            Err(RuntimeError::Other(format!(
                "QEMU process {} does not exit",
                proc.pid
            )))
        }
    }
}

#[async_trait]
impl Runtime for QemuRuntime {
    fn restore_frees_checkpoint(&self) -> bool {
        Self::RESTORE_FREES_CHECKPOINT
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            kind: RuntimeKind::Qemu,
            version: self.qemu.version.clone(),
            nested_kvm: self.nested_kvm && !self.config.refuse_nested_kvm,
            nested_state_qualified: false,
            project_snapshots: true,
            arch: crate::model::Arch::HOST,
            // Linux orbs have their own filtered network namespaces; macOS orbs QEMU's
            // user network.
            egress_policy: cfg!(target_os = "linux") && super::vm::egress::enforced(),
        }
    }

    fn builds_on_snapshots(&self) -> bool {
        true
    }

    /// Macs stay off the store.
    fn shares_snapshots(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn vmm_alive(&self, orb: OrbId) -> Option<bool> {
        let rp = self.run_paths(orb);
        let record: LaunchRecord = process::read_record(&rp.launch)?;
        Some(
            Process::adopt(
                &record,
                &launch_name(orb, &record),
                Some(&self.pidfile(orb)),
            )
            .is_some(),
        )
    }

    async fn inspect(&self, orb: OrbId) -> Result<RuntimeObservation, RuntimeError> {
        self.inspect_inner(orb).await
    }

    async fn start(
        &self,
        orb: &OrbDefinition,
        source: StartSource,
        ctx: &OpContext,
    ) -> Result<(), RuntimeError> {
        // Also when the coordinator asks for it anyway: it does not decide this host's
        // policy.
        if self.config.refuse_nested_kvm && super::needs_nested_kvm(orb) {
            return Err(RuntimeError::Unsupported(super::NESTED_KVM_REFUSED.into()));
        }
        if orb.egress_policy().is_some()
            && !(cfg!(target_os = "linux") && super::vm::egress::enforced())
        {
            return Err(RuntimeError::Unsupported(super::EGRESS_REFUSED.into()));
        }
        let fence = self.fence.clone();
        tokio::task::spawn_blocking(move || fence.check())
            .await
            .map_err(|e| RuntimeError::Other(e.to_string()))?
            .map_err(RuntimeError::Other)?;
        let _g = bounded(ctx, self.lock(orb.id)).await?;
        match source {
            StartSource::NewDisk(src) => {
                match self.reconcile(orb.id).await? {
                    Observed::Absent => {}
                    other => {
                        return Err(RuntimeError::Other(format!(
                            "cannot create a disk: orb is {other}"
                        )));
                    }
                }
                self.create_disk(orb, src, ctx).await?;
                crate::crash_point!("qemu::create::after_publish");
                self.boot(orb, ctx).await
            }
            StartSource::ExistingDiskColdBoot => {
                match self.reconcile(orb.id).await? {
                    Observed::Stopped { .. } => {}
                    Observed::Live { status, .. } if status == "running" => return Ok(()),
                    Observed::Absent => {
                        return Err(RuntimeError::NotFound(format!(
                            "orb {} has no disk",
                            orb.id
                        )));
                    }
                    other => {
                        return Err(RuntimeError::Other(format!("cannot boot: orb is {other}")));
                    }
                }
                // Booting writes the disk: published checkpoints become stale first.
                self.checkpoints(orb.id).discard_all()?;
                self.boot(orb, ctx).await
            }
            StartSource::MemoryCheckpoint(cp) => self.restore(orb, cp, ctx).await,
        }
    }

    async fn checkpoint_and_stop(
        &self,
        orb: &OrbDefinition,
        checkpoint_generation: u64,
        sleep: super::Sleep,
        ctx: &OpContext,
    ) -> Result<SleepCheckpointRef, RuntimeError> {
        let g = checkpoint_generation;
        let done = SleepCheckpointRef { generation: g };
        let _lock = bounded(ctx, self.lock(orb.id)).await?;
        let proc = match self.reconcile(orb.id).await? {
            Observed::Live { proc, status } if status == "running" => proc,
            Observed::Stopped {
                checkpoint: Some(latest),
            } if latest == g => return Ok(done),
            other => {
                return Err(RuntimeError::CheckpointFailed(format!(
                    "orb is not running ({other})"
                )));
            }
        };
        let recipe = self.read_recipe(orb.id)?;
        let checkpoints = self.orb_paths(orb.id).checkpoints;
        let need = recipe.memory_bytes + CHECKPOINT_MARGIN;
        bounded(ctx, super::vm::room_for("checkpoint", need, &checkpoints)).await??;
        let _permit = bounded(ctx, SAVES.acquire())
            .await?
            .map_err(|_| RuntimeError::Other("save semaphore closed".into()))?;
        log(ctx, "asking the guest to prepare for sleep");
        let prep_deadline = (Instant::now() + PREPARE_SLEEP_TIMEOUT).min(ctx.work_deadline);
        let guest_boot_id = match bounded(
            ctx,
            channel::prepare_sleep(&self.connector(orb.id), prep_deadline),
        )
        .await?
        {
            Ok(boot_id) => Some(boot_id),
            Err(e) => {
                // The memory image is consistent without it; the sync only matters if
                // the checkpoint is later lost and the disk cold-boots (the manifest's
                // missing guest_boot_id keeps it from ORBD_CHECKPOINT_MAX_AGE_HOURS).
                tracing::warn!(orb = %orb.id, error = %e, "guest did not prepare for sleep; saving anyway");
                log(
                    ctx,
                    &format!("guest did not prepare for sleep ({e}); saving anyway"),
                );
                None
            }
        };
        log(ctx, &format!("saving memory checkpoint {g}"));
        let manifest = match self.save(orb.id, &recipe, g, guest_boot_id, ctx).await {
            Ok(m) => m,
            Err(e) => {
                log(ctx, &format!("save failed ({e})"));
                if sleep != super::Sleep::OrStandStill {
                    self.abort_save(orb.id, g, ctx.cleanup_deadline).await;
                }
                return Err(match e {
                    RuntimeError::Cancelled
                    | RuntimeError::DeadlineExceeded
                    | RuntimeError::InsufficientDisk(_)
                    | RuntimeError::CheckpointFailed(_) => e,
                    other => RuntimeError::CheckpointFailed(other.to_string()),
                });
            }
        };
        crate::crash_point!("qemu::save::after_manifest");
        // Never publish while the source could still run.
        if !self
            .quit_and_reap(orb.id, &proc, ctx.cleanup_deadline)
            .await
        {
            return Err(RuntimeError::Other(format!(
                "QEMU process {} does not exit after the save",
                proc.pid
            )));
        }
        crate::crash_point!("qemu::save::after_quit");
        self.checkpoints(orb.id).publish(g)?;
        crate::crash_point!("qemu::save::after_publish");
        self.clear_run(orb.id);
        log(
            ctx,
            &format!(
                "checkpoint {g} published: {} MiB for {} MiB of RAM in {} ms",
                manifest.memory_file_bytes / MIB,
                manifest.ram_bytes / MIB,
                manifest.save_ms
            ),
        );
        Ok(done)
    }

    async fn stand_still(&self, orb: OrbId, ctx: &OpContext) -> Result<(), RuntimeError> {
        let _lock = bounded(ctx, self.lock(orb)).await?;
        match self.reconcile(orb).await? {
            Observed::Live { status, .. } if status == "running" => {}
            _ => return Ok(()),
        }
        let until = (Instant::now() + PREPARE_SLEEP_TIMEOUT).min(ctx.work_deadline);
        bounded(ctx, channel::prepare_sleep(&self.connector(orb), until))
            .await?
            .map_err(|e| RuntimeError::Other(e.to_string()))?;
        let qmp = bounded(ctx, self.qmp(orb)).await??;
        bounded(ctx, qmp.stop()).await?.map_err(qmp_err)
    }

    async fn cold_stop(&self, orb: &OrbDefinition, ctx: &OpContext) -> Result<(), RuntimeError> {
        let _g = self.lock(orb.id).await;
        match self.reconcile(orb.id).await? {
            Observed::Absent => Err(RuntimeError::NotFound(format!(
                "orb {} has no disk",
                orb.id
            ))),
            Observed::Stopped { .. } => Ok(()),
            Observed::Inconsistent(r) => Err(RuntimeError::Other(r)),
            Observed::Live { proc, status } => {
                self.stop_process(orb.id, &proc, &status, ctx.work_deadline, ctx)
                    .await?;
                self.clear_run(orb.id);
                Ok(())
            }
        }
    }

    async fn discard_checkpoint(
        &self,
        orb: OrbId,
        checkpoint: &SleepCheckpointRef,
    ) -> Result<(), RuntimeError> {
        let trashed = {
            let _g = self.lock(orb).await;
            self.checkpoints(orb).trash(checkpoint.generation)?
        };
        remove_trashed(orb, trashed).await;
        Ok(())
    }

    async fn checkpoint_info(
        &self,
        orb: OrbId,
        checkpoint: &SleepCheckpointRef,
    ) -> Result<Option<CheckpointInfo>, RuntimeError> {
        self.checkpoints(orb).info(checkpoint.generation)
    }

    /// `qemu-img convert` of the stopped overlay (with its backing) into a standalone
    /// sparse raw image, published as `projects/<key>/`. Crash-consistent; the guest
    /// synced its filesystems in PrepareSleep when the orb was put to sleep.
    async fn clone_disk(
        &self,
        orb: &OrbDefinition,
        key: &ProjectSnapshotKey,
        ctx: &OpContext,
    ) -> Result<ProjectSnapshotRef, RuntimeError> {
        let done = ProjectSnapshotRef { key: key.clone() };
        if super::vm::reuse_project(ctx, &self.state_dir, key).await? {
            return Ok(done);
        }
        let _g = bounded(ctx, self.lock(orb.id)).await?;
        match self.reconcile(orb.id).await? {
            Observed::Stopped { .. } => {}
            other => {
                return Err(RuntimeError::Other(format!(
                    "snapshot needs a stopped orb, found {other}"
                )));
            }
        }
        let disk = self.orb_paths(orb.id).disk;
        log(ctx, &format!("converting disk into project snapshot {key}"));
        let recipe = self.read_recipe(orb.id)?;
        self.verify_base(&recipe)?;
        // The overlay's header is the VMM's: converted in the orb's jail, reading through
        // to the recipe's base only.
        let ids = self.jail_ids(orb.id)?;
        if let Some(ids) = ids {
            // The orb's disk is its uid's even if it never launched jailed (a failed boot,
            // or created with the jail off); idempotent otherwise.
            let base = &recipe.base.path;
            jail::owned(&disk, ids)
                .and_then(|()| jail::shared_input(base, base.starts_with(&self.state_dir)))
                .map_err(|e| RuntimeError::Other(format!("jail: {e}")))?;
        }
        let tools = super::vm::disktools::DiskTools::new(self.jail.as_ref().zip(ids));
        let (tools_ref, base, disk_bytes) = (&tools, recipe.base.path.clone(), recipe.disk_bytes);
        let size = super::vm::OrbSize {
            vcpus: recipe.vcpus,
            memory_bytes: recipe.memory_bytes,
        };
        // The source the recipe declares: its base, which the new snapshot supersedes.
        let parent = match serde_json::from_str(&recipe.base.source) {
            Ok(BaseSource::ProjectSnapshot { key }) => Some(key),
            _ => None,
        };
        publish_project(
            ctx,
            &self.state_dir,
            key,
            orb.id,
            recipe.lineage,
            parent.as_ref(),
            size,
            &tools,
            |raw: PathBuf| async move {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&raw)
                    .and_then(|f| f.set_len(disk_bytes))
                    .map_err(io_err)?;
                super::vm::disktools::qcow2_to_raw(
                    tools_ref,
                    ctx,
                    &self.config.qemu_img,
                    &disk,
                    &base,
                    &raw,
                )
                .await
            },
        )
        .await?;
        crate::crash_point!("qemu::clone::after_publish");
        log(ctx, &format!("project snapshot {key} published"));
        Ok(done)
    }

    async fn delete(&self, orb: OrbId, ctx: &OpContext) -> Result<(), RuntimeError> {
        let _g = bounded(ctx, self.lock(orb)).await?;
        let rp = self.run_paths(orb);
        if let Some(record) = process::read_record::<LaunchConfig>(&rp.launch)
            && let Some(proc) = Process::adopt(
                &record,
                &launch_name(orb, &record),
                Some(&self.pidfile(orb)),
            )
        {
            log(ctx, &format!("killing QEMU (pid {})", proc.pid));
            if !proc.kill_and_wait(Duration::from_secs(10)).await {
                return Err(RuntimeError::Other(format!(
                    "QEMU process {} does not exit",
                    proc.pid
                )));
            }
        }
        let state = self.state_dir.clone();
        tokio::task::spawn_blocking(move || net::release(orb, &state))
            .await
            .map_err(|e| RuntimeError::Other(e.to_string()))?;
        let dir = self.orb_paths(orb).dir;
        if dir.exists() {
            log(ctx, "removing disk and checkpoints");
        }
        remove_via_trash(&dir, &self.trash()).map_err(io_err)?;
        self.clear_run(orb);
        match &self.jail {
            Some(j) => j.release(orb),
            None => jail::release(&self.state_dir, orb),
        }
        if let Some(cg) = self.cgroup_dir(orb) {
            let _ = std::fs::remove_dir(cg);
        }
        Ok(())
    }

    fn guest(&self) -> &dyn GuestControl {
        self
    }
}

/// Runs a program with the group it is setgid to (`src/bin/orbd-netgroup.rs`).
pub(crate) const GROUP_EXEC: &str = "orbd-netgroup";

/// `exec` must be setgid `group`, so every socket QEMU opens for an orb (slirp) carries
/// that group and host firewall rules for it (macOS pf `group`) apply to orb traffic only.
pub(crate) fn check_network_group(exec: &Path, group: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let g = nix::unistd::Group::from_name(group)
        .map_err(|e| format!("group {group}: {e}"))?
        .ok_or_else(|| format!("group {group} does not exist"))?;
    let m = std::fs::metadata(exec).map_err(|e| format!("{}: {e}", exec.display()))?;
    if m.mode() & 0o2000 == 0 || m.gid() != g.gid.as_raw() {
        return Err(format!(
            "{} must be setgid {group} (chgrp {group}; chmod g+s), or orb traffic escapes the \
             firewall rules for that group",
            exec.display()
        ));
    }
    Ok(())
}

/// Cancels an outgoing migration that is still running and waits (up to 30 s) until
/// it stopped.
async fn cancel_migration(qmp: &Qmp) -> Result<(), RuntimeError> {
    migration::cancel_outgoing(qmp, POLL)
        .await
        .map_err(|e| match e {
            MigrationError::Qmp(e) => qmp_err(e),
            other => RuntimeError::Other(other.to_string()),
        })
}

/// Bandwidth cap for saves: unlimited unless `qemu::save::throttle=return(<MiB/s>)`.
fn save_bandwidth() -> u64 {
    #[cfg(feature = "failpoints")]
    if let Some(mib) = fail::eval("qemu::save::throttle", |a| {
        a.and_then(|a| a.parse::<u64>().ok())
    })
    .flatten()
    {
        return mib * MIB;
    }
    0
}

/// `qemu::save::write=return`: the running save fails as QEMU's does when the disk
/// fills (the caller cancels it, leaving a partial file).
fn inject_write_fault() -> Result<(), String> {
    #[cfg(feature = "failpoints")]
    if fail::eval("qemu::save::write", |_| ()).is_some() {
        return Err(format!(
            "migration failed: writing the checkpoint: {}",
            std::io::Error::from_raw_os_error(nix::libc::ENOSPC)
        ));
    }
    Ok(())
}

fn qmp_err(e: qmp::QmpError) -> RuntimeError {
    RuntimeError::Other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What orbd 0.5.1 wrote of an orb asleep is read, and written, as it is: such orbs still
    /// wake with their programs.
    #[test]
    fn orbs_asleep_since_older_builds_are_read() {
        fn same<T: Serialize + serde::de::DeserializeOwned>(json: &str) {
            let read: T = serde_json::from_str(json).unwrap();
            let wrote: serde_json::Value = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_value(read).unwrap(), wrote);
        }
        same::<VmRecipe>(include_str!("testdata/vm.json"));
        same::<CheckpointManifest>(include_str!("testdata/manifest.json"));
    }

    /// VMX and SVM are hidden only on x86_64, and only from orbs without kvm; an arm64
    /// agent (a Mac under Hypervisor.framework) never passes x86 CPU flags to QEMU.
    #[test]
    fn nested_virtualization_is_hidden_only_on_x86() {
        assert_eq!(cpu_model(true), DEFAULT_CPU_MODEL);
        if cfg!(target_arch = "x86_64") {
            assert_eq!(cpu_model(false), NO_NESTED_CPU_MODEL);
        } else {
            assert_eq!(cpu_model(false), DEFAULT_CPU_MODEL);
            assert!(!cpu_model(false).contains("vmx") && !cpu_model(false).contains("svm"));
        }
    }

    fn manifest(guest_boot_id: Option<String>) -> CheckpointManifest {
        CheckpointManifest {
            orb: OrbId::generate(),
            generation: 1,
            created_unix_ms: 1_700_000_000_000,
            launch: LaunchConfig {
                qemu: VmmIdentity {
                    path: "/usr/bin/qemu-system-x86_64".into(),
                    version: "1".into(),
                    sha256: "s".into(),
                },
                cpu: CpuIdentity {
                    model: "cpu".into(),
                    flags_sha256: "f".into(),
                },
                kernel: KernelIdentity {
                    path: "/k".into(),
                    sha256: "k".into(),
                },
                machine_args: vec!["-m".into(), "4096M".into()],
            },
            base: BaseDisk {
                source: "{}".into(),
                path: "/b/rootfs.ext4".into(),
                size: 1,
                inode: 1,
                mtime_ns: 1,
            },
            ram_bytes: 64 << 20,
            migration: MIGRATION,
            memory_file_bytes: 64 << 20,
            guest_boot_id,
            save_ms: 3,
        }
    }

    /// The agent reads a QEMU checkpoint's save time and whether the guest synced its
    /// disk from the manifest this runtime writes.
    #[test]
    fn checkpoint_info_reads_this_runtimes_manifest() {
        let info = crate::runtime::vm::checkpoints::info_of(&manifest(Some("boot".into())));
        assert_eq!((info.saved_unix_ms, info.synced), (1_700_000_000_000, true));
        let info = crate::runtime::vm::checkpoints::info_of(&manifest(None));
        assert!(!info.synced, "the guest did not answer PrepareSleep");
    }
}
