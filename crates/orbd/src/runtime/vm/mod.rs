//! What the VM runtimes (QEMU, Firecracker) share: durable file operations, checkpoint
//! directories, VMM process supervision and jails, networking, the guest channel and
//! root disk images. Each runtime keeps its own launch configuration and the state machine that
//! interprets its VMM.

pub mod checkpoints;
pub mod codec;
pub mod disktools;
pub mod dns;
pub mod egress;
pub mod flowlog;
pub mod guest;
pub mod images;
pub mod jail;
pub mod net;
pub mod reflink;

pub use orbd_vm::fsutil::{self, create_private_dir, create_private_dir_durable};
pub use orbd_vm::process;

use super::{LogStream, OpContext, RuntimeError};
use crate::model::{InitialDiskSource, OrbId, ProjectSnapshotKey};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Memory saves at once on this host, across runtimes (disk bandwidth is the
/// bottleneck).
pub static SAVES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// How fast memory is written here, in bytes a second, and when that was measured.
#[derive(Debug, Default)]
pub struct SaveRate(std::sync::Mutex<Option<(u64, std::time::Instant)>>);

impl SaveRate {
    /// Assumed until something was written: a write that is hopeless even at this rate is not
    /// begun.
    const ASSUMED: u64 = 500 << 20;
    /// A disk may be slow for a while only.
    const HOLDS: std::time::Duration = std::time::Duration::from_secs(3600);

    /// What was last measured, if that says anything still.
    fn measured(&self) -> Option<u64> {
        let last = *self.0.lock().unwrap_or_else(|e| e.into_inner());
        last.filter(|(_, at)| at.elapsed() < Self::HOLDS)
            .map(|(rate, _)| rate)
    }

    /// A write that ended, in time or not. Slower ones count at once, faster ones by and by.
    pub fn note(&self, bytes: u64, took: std::time::Duration) {
        let rate = bytes.saturating_mul(1000) / (took.as_millis() as u64).max(1);
        let rate = match self.measured() {
            Some(old) if old < rate => (old / 4).saturating_mul(3).saturating_add(rate / 4),
            _ => rate,
        };
        let now = std::time::Instant::now();
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some((rate.max(1), now));
    }

    /// Refuses to begin to write `bytes` of memory if that would hardly end by `deadline`.
    pub fn in_time(&self, bytes: u64, deadline: std::time::Instant) -> Result<(), RuntimeError> {
        let rate = self.measured().unwrap_or(Self::ASSUMED);
        let needs = std::time::Duration::from_millis(bytes.saturating_mul(1000) / rate);
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if needs <= left {
            return Ok(());
        }
        Err(RuntimeError::CheckpointFailed(format!(
            "not begun, as it would come too late: writing the orb's memory takes about {} s \
             here, and {} s are left (other orbs' memory may have been written first)",
            needs.as_secs().max(1),
            left.as_secs()
        )))
    }
}

/// Runs `write`, of an orb that is only put to sleep to be moved, while it has the host's one
/// permit for writes ([`SAVES`]). The permit goes back after a quarter of the time there is,
/// though the write goes on: a disk that hangs must not keep the pauses of other orbs waiting,
/// which would stop those for good once their own time is up.
pub async fn sharing<T>(
    permit: Option<tokio::sync::SemaphorePermit<'_>>,
    deadline: std::time::Instant,
    write: impl Future<Output = T>,
) -> T {
    let share = deadline.saturating_duration_since(std::time::Instant::now()) / 4;
    tokio::pin!(write);
    if let Ok(done) = tokio::time::timeout(share, &mut write).await {
        return done;
    }
    drop(permit);
    write.await
}

/// Why an orb that must keep its processes is not put to sleep: its host could not restore
/// the memory it would write.
pub fn would_be_lost(e: RuntimeError) -> RuntimeError {
    let RuntimeError::CheckpointIncompatible(why) = e else {
        return e;
    };
    RuntimeError::CheckpointFailed(format!(
        "its processes would be lost, as its agent could not restore its memory ({why}): the \
         orb's VM was started before that changed"
    ))
}

/// How often it is tried to have a guest run on after a save that failed
/// ([`Sleep::OrRunOn`](super::Sleep::OrRunOn)), a second apart. One that does not is left
/// paused, not killed: the next look at the orb resumes it.
pub const RUN_ON_TRIES: u32 = 10;

/// Base disks (prepared images, project snapshots) in use: a disk is created from a
/// base under a shared guard held until the orb's recipe names the base, and a project
/// snapshot is published under one; the agent's garbage collection holds it
/// exclusively while it decides which bases no orb is built on and deletes them.
pub static BASES: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// Name of the file whose modification time records a base's last use.
const LAST_USED: &str = "last_used";

/// Deletes what earlier deletions of `orb`, or of its checkpoints, left in `trash` (they are
/// renamed there first): a deletion is done only when no copy of the orb remains.
pub(crate) fn purge_trashed(trash: &Path, orb: OrbId) -> std::io::Result<()> {
    let prefix = format!("{orb}-");
    let entries = match std::fs::read_dir(trash) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => r?,
    };
    for e in entries {
        let e = e?;
        if e.file_name().to_string_lossy().starts_with(&prefix) {
            match fsutil::remove(&e.path()) {
                // Whoever put it there was deleting it too.
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            if e.path().symlink_metadata().is_ok() {
                fsutil::remove(&e.path())?;
            }
        }
    }
    Ok(())
}

/// Lowers the calling thread's CPU and I/O priority to idle (in a child before exec: the
/// whole process's).
pub(crate) fn idle_thread() {
    // SAFETY: plain syscalls on the calling thread; failures leave the priority as is.
    #[cfg(target_os = "linux")]
    unsafe {
        nix::libc::setpriority(nix::libc::PRIO_PROCESS, 0, 19);
        // ioprio_set(IOPRIO_WHO_PROCESS, self, IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT).
        nix::libc::syscall(nix::libc::SYS_ioprio_set, 1, 0, 3 << 13);
    }
}

/// Records that a base disk directory (`images/<key>`, `projects/<key>`) was used now.
pub fn mark_used(dir: &Path) {
    let r = std::fs::File::create(dir.join(LAST_USED))
        .and_then(|f| f.set_modified(std::time::SystemTime::now()));
    if let Err(e) = r {
        tracing::warn!(dir = %dir.display(), error = %e, "recording a base's use");
    }
}

/// When a base disk directory was last marked used since its publication, if ever.
pub fn marked_used(dir: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(dir.join(LAST_USED))
        .and_then(|m| m.modified())
        .ok()
}

/// The guest size of an orb. Amp keeps one project snapshot per orb size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OrbSize {
    pub vcpus: u32,
    pub memory_bytes: u64,
}

/// Counts an orb whose disk was created from its image although it was placed for a
/// project snapshot (`reason`: `missing`, `lineage`, `too_slow` to arrive, or `no_room` for a
/// copy), once its disk exists.
pub fn count_snapshot_fallback(reason: &'static str) {
    metrics::counter!("orbd_project_snapshot_fallbacks_total", "reason" => reason).increment(1);
}

/// When a base disk directory was last used: published, or used since.
pub fn last_used(dir: &Path) -> std::io::Result<std::time::SystemTime> {
    let published = std::fs::metadata(dir)?.modified()?;
    Ok(
        match std::fs::metadata(dir.join(LAST_USED)).and_then(|m| m.modified()) {
            Ok(used) => used.max(published),
            Err(_) => published,
        },
    )
}

/// Makes sure `orb`'s host network exists before a launch (repaired after a host
/// reboot; its TAP owned by `owner` for a jailed VMM), restricted to the egress policy
/// it launches with, if any (see [`egress`]; `orb_dir` holds its policy file).
pub async fn adopt_net(
    orb: &crate::model::OrbDefinition,
    orb_dir: &Path,
    net: &net::NetAttachment,
    owner: Option<jail::Ids>,
) -> Result<(), RuntimeError> {
    let restricted = egress::restricted(orb, orb_dir, net);
    if restricted && !net.is_tap() {
        return Err(RuntimeError::Unsupported(super::EGRESS_REFUSED.into()));
    }
    let n = net.clone();
    tokio::task::spawn_blocking(move || n.adopt(owner, restricted))
        .await
        .map_err(|e| RuntimeError::Other(e.to_string()))?
        .map_err(|e| RuntimeError::Other(format!("network: {e}")))?;
    egress::apply(orb, orb_dir, net).await
}

/// The DNS servers `orb`'s guest uses: the agent's (`ORBD_DNS`), or, for an orb with
/// restricted egress, its gateway, which leads to the agent's DNS proxy.
pub fn guest_dns(
    orb: &crate::model::OrbDefinition,
    orb_dir: &Path,
    net: &net::NetAttachment,
    dns_servers: &[String],
) -> Vec<String> {
    match egress::restricted(orb, orb_dir, net) {
        true => egress::guest_dns(net),
        false => dns_servers.to_vec(),
    }
}

/// Runs a host tool with fixed arguments, bounded by the context; killed if cancelled
/// or late.
pub async fn run_tool(
    ctx: &OpContext,
    program: &Path,
    args: &[String],
) -> Result<(), RuntimeError> {
    let child = tokio::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = bounded(ctx, child)
        .await?
        .map_err(|e| RuntimeError::Other(format!("{}: {e}", program.display())))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg = format!("{} {}: {}", program.display(), args[0], err.trim());
        return Err(if err.contains("No space left") {
            RuntimeError::InsufficientDisk(msg)
        } else {
            RuntimeError::Other(msg)
        });
    }
    Ok(())
}

/// `program` itself if it has a directory part, else its first match on PATH; made
/// absolute (jailed processes resolve paths from their own root).
pub fn on_path(program: &Path) -> Option<PathBuf> {
    let found = if program.components().count() > 1 {
        program.to_owned()
    } else {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join(program))
            .find(|p| p.is_file())?
    };
    std::path::absolute(found).ok()
}

/// Stable per-orb systemd machine id (project-snapshot clones get their own).
pub fn machine_id(orb: OrbId) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(format!("orbd-machine-id:{orb}").as_bytes())[..16])
}

/// Last lines of a log, for error messages.
/// Reads only the end of the file (a guest or VMM writes it, at any size), never
/// through a link or from a FIFO.
pub fn log_tail(path: &Path) -> String {
    let text = tail_bytes(path, LOG_TAIL_BYTES).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().rev().take(5).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join(" | ")
}

/// How much of a log [`log_tail`] reads.
const LOG_TAIL_BYTES: u64 = 64 * 1024;

/// The last `max` bytes of the regular file at `path`.
fn tail_bytes(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let len = f.metadata()?.len();
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    f.seek(SeekFrom::Start(len.saturating_sub(max)))?;
    let mut buf = Vec::with_capacity(max as usize);
    f.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

/// The size past which a console log is cut, and what is kept of it then.
pub const CONSOLE_LOG_MAX: u64 = 16 << 20;
const CONSOLE_LOG_KEEP: u64 = 1 << 20;

/// Cuts the log at `path` to its last `keep` bytes once it is longer than `max`; whether
/// it did. In place, as a VMM has it open, in append mode: what it writes meanwhile may
/// be lost or land before the kept end. The VMM owns the file, so it is not trusted to
/// be one.
fn cap_log(path: &Path, max: u64, keep: u64) -> std::io::Result<bool> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() <= max {
        return Ok(false);
    }
    let end = tail_bytes(path, keep)?;
    f.set_len(0)?;
    f.write_all(&end)?;
    Ok(true)
}

/// Cuts every orb's console log under `state_dir` that is over [`CONSOLE_LOG_MAX`]: a
/// guest writes to its console what it likes.
pub fn cap_console_logs(state_dir: &Path) {
    let orbs = std::fs::read_dir(state_dir.join("orbs"));
    for orb in orbs.into_iter().flatten().flatten() {
        let log = orb.path().join("logs/console.log");
        match cap_log(&log, CONSOLE_LOG_MAX, CONSOLE_LOG_KEEP) {
            Ok(true) => {
                tracing::info!(orb = %orb.file_name().display(), "cut the orb's console log")
            }
            Ok(false) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(orb = %orb.file_name().display(), error = %e, "cannot cut the orb's console log")
            }
        }
    }
}

pub fn io_err(e: std::io::Error) -> RuntimeError {
    if e.raw_os_error() == Some(nix::libc::ENOSPC) {
        RuntimeError::InsufficientDisk(e.to_string())
    } else {
        RuntimeError::Other(e.to_string())
    }
}

/// Streams a progress line to the operation log. Advisory: dropped if the sink is full.
pub fn log(ctx: &OpContext, line: &str) {
    tracing::debug!(operation = %ctx.operation_id, "{line}");
    let _ = ctx
        .log
        .try_send((LogStream::Stdout, bytes::Bytes::from(format!("{line}\n"))));
}

/// Runs `fut` until it finishes, `ctx.cancel` fires or the work deadline passes.
pub async fn bounded<F: Future>(ctx: &OpContext, fut: F) -> Result<F::Output, RuntimeError> {
    tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => Err(RuntimeError::Cancelled),
        _ = tokio::time::sleep_until(ctx.work_deadline.into()) => Err(RuntimeError::DeadlineExceeded),
        out = fut => Ok(out),
    }
}

/// One lifecycle lock per orb: a runtime runs one method per orb at a time.
#[derive(Default)]
pub struct OrbLocks(std::sync::Mutex<HashMap<OrbId, Arc<tokio::sync::Mutex<()>>>>);

impl OrbLocks {
    pub async fn lock(&self, orb: OrbId) -> tokio::sync::OwnedMutexGuard<()> {
        let m = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(orb)
            .or_default()
            .clone();
        m.lock_owned().await
    }
}

/// Has the agent free that many bytes in all on the disk of its state directory, if it can by
/// deleting what it can fetch again. Returns what is free then.
pub type MakeRoom = Box<dyn Fn(u64) -> futures::future::BoxFuture<'static, u64> + Send + Sync>;
/// Set by the agent, which also tells the coordinator that this room is free.
pub static MAKE_ROOM: std::sync::OnceLock<MakeRoom> = std::sync::OnceLock::new();

/// Everything that writes much asks for its room here. Fails unless `need` bytes are free at `dir`.
pub async fn room_for(what: &str, need: u64, dir: &Path) -> Result<(), RuntimeError> {
    let free = match MAKE_ROOM.get() {
        Some(make) => make(need).await,
        None => u64::MAX,
    };
    let free = fsutil::free_bytes(dir).map_err(io_err)?.min(free);
    if free < need {
        return Err(RuntimeError::InsufficientDisk(format!(
            "{what} needs up to {need} bytes, {free} free"
        )));
    }
    Ok(())
}

/// Copies a raw disk image: a clone sharing its blocks where the filesystem supports
/// reflinks (see [`reflink`]), else a sparse copy. A failed clone where the startup
/// probe found reflinks is logged; every copy is counted by method
/// (`orbd_agent_disk_copies_total`).
pub async fn copy_disk(ctx: &OpContext, from: &Path, to: &Path) -> Result<(), RuntimeError> {
    let (f, t) = (from.to_owned(), to.to_owned());
    let cloned = tokio::task::spawn_blocking(move || reflink::clone_file(&f, &t))
        .await
        .map_err(|e| RuntimeError::Other(e.to_string()))?;
    match cloned {
        Ok(()) => {
            metrics::counter!("orbd_agent_disk_copies_total", "method" => "reflink").increment(1);
            return Ok(());
        }
        Err(e) if reflink::expected() => {
            tracing::warn!(from = %from.display(), to = %to.display(), error = %e, "reflink failed where the state directory supports them; copying in full");
        }
        Err(_) => {}
    }
    let bytes = std::fs::metadata(from).map_err(io_err)?;
    let bytes = std::os::unix::fs::MetadataExt::blocks(&bytes) * 512;
    let dir = to.parent().unwrap_or(to);
    bounded(ctx, room_for("a copy of the disk", bytes, dir)).await??;
    metrics::counter!("orbd_agent_disk_copies_total", "method" => "copy").increment(1);
    run_tool(
        ctx,
        Path::new("cp"),
        &[
            "--sparse=always".into(),
            from.display().to_string(),
            to.display().to_string(),
        ],
    )
    .await
}

/// Whether the project snapshot `key` is already published; if so, records its use
/// under [`BASES`], so garbage collection cannot delete it as it is named again.
pub async fn reuse_project(
    ctx: &OpContext,
    state_dir: &Path,
    key: &ProjectSnapshotKey,
) -> Result<bool, RuntimeError> {
    let dir = state_dir.join("projects").join(key.as_str());
    let _bases = bounded(ctx, BASES.read()).await?;
    if !dir.join("disk.raw").is_file() {
        return Ok(false);
    }
    mark_used(&dir);
    Ok(true)
}

/// The image lineage ([`crate::image::lineage`]) project snapshot `key` descends from,
/// as recorded at publication; None if none was.
pub fn project_lineage(state_dir: &Path, key: &ProjectSnapshotKey) -> Option<String> {
    let meta = std::fs::read(
        state_dir
            .join("projects")
            .join(key.as_str())
            .join("meta.json"),
    );
    let meta: serde_json::Value = serde_json::from_slice(&meta.ok()?).ok()?;
    meta.get("lineage")?.as_str().map(str::to_owned)
}

/// Where a new disk really comes from: a project snapshot that descends from another
/// lineage than the spawn image's current one (an older Debian or guest integration, or
/// unknown) is passed over for that image. Project snapshots copy forward from orb to
/// orb, so without this a project would keep its first image for good. The snapshot is
/// used as before while the image is not prepared or its lineage is unknown.
pub async fn initial_source(
    images: &dyn images::ImageProvider,
    state_dir: &Path,
    src: InitialDiskSource,
    ctx: &OpContext,
) -> InitialDiskSource {
    let InitialDiskSource::ProjectSnapshot {
        snapshot,
        image_ref,
    } = src
    else {
        return src;
    };
    // A snapshot that is not here is the runtime's NotFound (and the executor's fallback).
    let here = state_dir
        .join("projects")
        .join(snapshot.key.as_str())
        .join("disk.raw");
    let current = if here.is_file() {
        images
            .prepared(&image_ref)
            .await
            .ok()
            .and_then(|i| i.lineage)
    } else {
        None
    };
    let built_on = project_lineage(state_dir, &snapshot.key);
    let Some(current) = current.filter(|c| built_on.as_ref() != Some(c)) else {
        return InitialDiskSource::ProjectSnapshot {
            snapshot,
            image_ref,
        };
    };
    let why = format!(
        "project snapshot {} was built on another image lineage ({}); creating the disk from {image_ref}",
        snapshot.key,
        match built_on {
            Some(_) => "another Debian release or guest integration",
            None => "not recorded",
        }
    );
    tracing::info!(current, "{why}");
    log(ctx, &why);
    InitialDiskSource::Image { image_ref }
}

/// Publishes the project snapshot `<state>/projects/<key>/{disk.raw, meta.json}`:
/// `write_raw` fills a standalone raw disk in staging (an empty file lent to `tools`),
/// which is taken back, made read-only (0444), fsynced and renamed into place. The format
/// is the same for every VM runtime. `lineage` is the source orb's (see
/// [`project_lineage`]); `parent` the project snapshot its disk was created from (None:
/// an image) and `size` its size, which garbage collection uses to tell when the new
/// snapshot supersedes its parent.
///
/// The disk is published as copied, crash-consistent (the guest synced before it was
/// stopped): no host tool checks or shrinks its filesystem here. Shrinking rewrote much
/// of the disk on every publish (write wear, and unshared blocks a reflink had shared)
/// and saved no space (a sparse copy holds the same blocks). The guest replays its
/// journal at the next mount; an orb whose offering disk is smaller than the snapshot
/// gets it shrunk when its disk is made (see [`disktools::shrink_ext4_to`]).
#[allow(clippy::too_many_arguments)]
pub async fn publish_project<F: Future<Output = Result<(), RuntimeError>>>(
    ctx: &OpContext,
    state_dir: &Path,
    key: &ProjectSnapshotKey,
    source_orb: OrbId,
    lineage: Option<String>,
    parent: Option<&ProjectSnapshotKey>,
    size: OrbSize,
    tools: &disktools::DiskTools<'_>,
    write_raw: impl FnOnce(PathBuf) -> F,
) -> Result<(), RuntimeError> {
    use fsutil::{fsync_dir, remove_via_trash, write_json_atomic};
    let trash = state_dir.join("trash");
    let staging = state_dir
        .join("staging")
        .join(format!("project-{key}-{}", uuid::Uuid::new_v4().simple()));
    let built = async {
        std::fs::create_dir_all(&staging).map_err(io_err)?;
        let raw = staging.join("disk.raw");
        std::fs::File::create(&raw).map_err(io_err)?;
        let lent = tools.lend(&raw).map_err(io_err)?;
        write_raw(raw.clone()).await?;
        let f = tools.take_back(lent).map_err(io_err)?;
        // Read-only from here; world-readable (inside root-only directories) so jailed
        // QEMUs of orbs built on it read through to it.
        f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
        drop(f);
        let meta = serde_json::json!({
            "key": key,
            "source_orb": source_orb,
            "lineage": lineage,
            "parent": parent,
            "size": size,
            "created_unix_ms": crate::model::unix_ms_now(),
            "bytes": std::fs::metadata(&raw).map(|m| m.len()).unwrap_or(0),
        });
        write_json_atomic(&staging.join("meta.json"), &meta).map_err(io_err)?;
        fsync_dir(&staging).map_err(io_err)
    }
    .await;
    if let Err(e) = built {
        let _ = remove_via_trash(&staging, &trash);
        return Err(e);
    }
    let _bases = match bounded(ctx, BASES.read()).await {
        Ok(g) => g,
        Err(e) => {
            let _ = remove_via_trash(&staging, &trash);
            return Err(e);
        }
    };
    place_project(state_dir, key, &staging).map_err(io_err)
}

/// Makes `staged` the project snapshot `key`, unless it is there by now: if it is published here
/// and fetched from the store at once, the first stays, as orbs may be built on it. The caller
/// holds [`BASES`].
pub fn place_project(
    state_dir: &Path,
    key: &ProjectSnapshotKey,
    staged: &Path,
) -> std::io::Result<()> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let trash = state_dir.join("trash");
    let dest = state_dir.join("projects").join(key.as_str());
    if dest.join("disk.raw").is_file() {
        return fsutil::remove_via_trash(staged, &trash);
    }
    fsutil::remove_via_trash(&dest, &trash)?;
    fsutil::rename_durable(staged, &dest)
}

/// Hex sha256 of a file, as a runtime error.
pub fn file_digest(path: &Path, what: &str) -> Result<String, RuntimeError> {
    fsutil::sha256_file(path)
        .map_err(|e| RuntimeError::Other(format!("{what} {}: {e}", path.display())))
}

/// Runs the unit test `path` again inside a user and network namespace of its own (`unshare
/// -rn`), where it returns true: there the test does its work, elsewhere nothing more. Skipped
/// where that or nft is unavailable, unless `ORBD_TEST_NFT=1` (CI) requires it.
#[cfg(all(test, target_os = "linux"))]
fn in_own_netns(path: &str) -> bool {
    use std::process::Command;
    const INNER: &str = "ORBD_TEST_NETNS_INNER";
    if std::env::var_os(INNER).is_some() {
        return true;
    }
    let probe = Command::new("unshare")
        .args(["-rn", "nft", "list", "ruleset"])
        .output();
    if !probe.is_ok_and(|o| o.status.success()) {
        assert!(
            std::env::var("ORBD_TEST_NFT").is_err(),
            "ORBD_TEST_NFT is set but `unshare -rn nft` does not work"
        );
        eprintln!("skipped: no unprivileged network namespace with nft");
        return false;
    }
    let out = Command::new("unshare")
        .arg("-rn")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", path, "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && text.contains("1 passed"),
        "inner test failed:\n{text}"
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An orb may be built on the one that is there: another that arrives, fetched or published,
    /// does not take its place. One without a disk is none.
    #[test]
    fn a_project_snapshot_is_not_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        let key = ProjectSnapshotKey("k".into());
        let place = |what: &str| {
            let staged = state.join("staged");
            std::fs::create_dir(&staged).unwrap();
            std::fs::write(staged.join("disk.raw"), what).unwrap();
            place_project(state, &key, &staged).unwrap();
            assert!(!staged.exists());
            std::fs::read_to_string(state.join("projects/k/disk.raw")).unwrap()
        };
        std::fs::create_dir_all(state.join("projects/k")).unwrap();
        assert_eq!(place("first"), "first");
        assert_eq!(place("second"), "first");
    }

    /// A host that was slow does not begin what it cannot end, until it proves faster.
    #[test]
    fn a_write_is_judged_by_the_last_ones() {
        use std::time::{Duration, Instant};
        let (rate, gib) = (SaveRate::default(), 1u64 << 30);
        let fits = |bytes: u64, secs: u64| {
            rate.in_time(bytes, Instant::now() + Duration::from_secs(secs))
                .is_ok()
        };
        assert!(fits(8 * gib, 30) && !fits(8 * gib, 10), "nothing is known");
        rate.note(8 * gib, Duration::from_secs(8));
        assert!(fits(8 * gib, 10));
        rate.note(gib, Duration::from_secs(50));
        assert!(!fits(8 * gib, 240) && fits(4 * gib, 240));
        for _ in 0..9 {
            rate.note(8 * gib, Duration::from_secs(8));
        }
        assert!(fits(8 * gib, 20));
    }

    /// A log past its limit keeps its end, and the VMM writes on after it.
    #[test]
    fn long_console_logs_are_cut_in_place() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("orbs/a/logs");
        std::fs::create_dir_all(&logs).unwrap();
        // An orb without a log, and a stray file.
        std::fs::create_dir_all(dir.path().join("orbs/b")).unwrap();
        std::fs::write(dir.path().join("orbs/c"), "").unwrap();
        let log = logs.join("console.log");
        // As the VMM has it.
        let mut vmm = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        vmm.write_all(&vec![b'x'; CONSOLE_LOG_MAX as usize])
            .unwrap();
        cap_console_logs(dir.path());
        assert_eq!(std::fs::metadata(&log).unwrap().len(), CONSOLE_LOG_MAX);
        vmm.write_all(b"last").unwrap();
        cap_console_logs(dir.path());
        vmm.write_all(b" line").unwrap();
        let text = std::fs::read(&log).unwrap();
        assert_eq!(text.len() as u64, CONSOLE_LOG_KEEP + 5);
        assert!(text.ends_with(b"xlast line"));

        // Not through a link the VMM left in its place.
        let other = dir.path().join("other");
        std::fs::write(&other, vec![b'y'; 64]).unwrap();
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&other, &log).unwrap();
        assert!(cap_log(&log, 1, 1).is_err());
        assert_eq!(std::fs::metadata(&other).unwrap().len(), 64);
    }

    /// Only a log's end is read, and only from a regular file.
    #[test]
    fn log_tails_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("console.log");
        let mut text = "x".repeat(3 * LOG_TAIL_BYTES as usize);
        text.push_str("\nlast line\n");
        std::fs::write(&log, &text).unwrap();
        assert!(log_tail(&log).ends_with("last line"));
        assert!(tail_bytes(&log, LOG_TAIL_BYTES).unwrap().len() as u64 == LOG_TAIL_BYTES);
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&log, &link).unwrap();
        assert_eq!(log_tail(&link), "");
        let fifo = dir.path().join("fifo.log");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert_eq!(log_tail(&fifo), "", "a FIFO neither blocks nor counts");
    }
    use crate::image::{ImageError, PreparedImage};
    use crate::model::ProjectSnapshotRef;

    /// Serves one image of the given lineage, or nothing (`None`: not prepared).
    struct Fake(Option<Option<&'static str>>);

    #[async_trait::async_trait]
    impl images::ImageProvider for Fake {
        async fn prepared(&self, image_ref: &str) -> Result<PreparedImage, ImageError> {
            let lineage = self
                .0
                .ok_or_else(|| ImageError::NotReady("preparing".into()))?;
            Ok(PreparedImage {
                key: "k".into(),
                image_ref: image_ref.into(),
                manifest_digest: "sha256:m".into(),
                rootfs: "/nonexistent".into(),
                rootfs_bytes: 0,
                lineage: lineage.map(str::to_owned),
            })
        }
    }

    /// A project snapshot of another (or an unrecorded) lineage than the spawn image's
    /// gives way to the image; one of the same lineage is used, and so is any snapshot
    /// while the image's lineage cannot be known.
    #[tokio::test]
    async fn a_snapshot_of_another_lineage_gives_way_to_the_image() {
        let state = tempfile::tempdir().unwrap();
        let key = ProjectSnapshotKey::from_external("project-1");
        let dir = state.path().join("projects").join(key.as_str());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("disk.raw"), b"").unwrap();
        let (log, _rx) = tokio::sync::mpsc::channel(16);
        let now = std::time::Instant::now();
        let ctx = OpContext {
            operation_id: crate::model::OperationId::generate(),
            generation: 1,
            work_deadline: now,
            cleanup_deadline: now,
            cancel: Default::default(),
            log,
        };
        let snapshot = || InitialDiskSource::ProjectSnapshot {
            snapshot: ProjectSnapshotRef { key: key.clone() },
            image_ref: "amp-orb:latest".into(),
        };
        let uses_snapshot = |images: Fake, meta: serde_json::Value| {
            std::fs::write(dir.join("meta.json"), meta.to_string()).unwrap();
            let (state, ctx) = (state.path().to_owned(), ctx.clone());
            async move {
                match initial_source(&images, &state, snapshot(), &ctx).await {
                    InitialDiskSource::ProjectSnapshot { .. } => true,
                    InitialDiskSource::Image { image_ref } => {
                        assert_eq!(image_ref, "amp-orb:latest");
                        false
                    }
                }
            }
        };
        let same = serde_json::json!({ "lineage": "trixie" });
        let older = serde_json::json!({ "lineage": "bookworm" });
        let unrecorded = serde_json::json!({ "source_orb": "x" });
        assert!(uses_snapshot(Fake(Some(Some("trixie"))), same.clone()).await);
        assert!(!uses_snapshot(Fake(Some(Some("trixie"))), older.clone()).await);
        assert!(!uses_snapshot(Fake(Some(Some("trixie"))), unrecorded).await);
        assert!(
            uses_snapshot(Fake(None), older.clone()).await,
            "image not prepared"
        );
        assert!(
            uses_snapshot(Fake(Some(None)), older.clone()).await,
            "lineage unknown"
        );
        // Not on this host: left to the runtime (NotFound) and the executor's fallback.
        std::fs::remove_file(dir.join("disk.raw")).unwrap();
        assert!(
            uses_snapshot(Fake(Some(Some("trixie"))), older).await,
            "missing"
        );
        let image = InitialDiskSource::Image {
            image_ref: "amp-orb:latest".into(),
        };
        assert_eq!(
            initial_source(
                &Fake(Some(Some("trixie"))),
                state.path(),
                image.clone(),
                &ctx
            )
            .await,
            image
        );
    }
}
