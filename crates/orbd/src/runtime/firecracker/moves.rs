//! Handing a stopped orb to another agent, and taking one (see `agent::moves`).
//!
//! An export is the orb's recipe and its files: the disk, or its archive as it is; the
//! memory checkpoint it sleeps on, if the target can restore it; the egress policy it last
//! launched with. Logs stay behind.
//!
//! Host-local claims do not move: the target takes a network index and jail uid of its
//! own. What the guest sees does (addresses, MAC, machine), since a restored guest has it
//! configured. A snapshot also names its disk and vsock by path, so memory moves only
//! between hosts with the same state and run directories, besides the same Firecracker
//! and CPU (`restorable`), kernel and microcode: all of that is
//! [`FirecrackerRuntime::restore_identity`].
//!
//! The target takes nothing the source says about the orb's shape on trust ([`check`]),
//! nor what a snapshot opens on the host ([`FirecrackerRuntime::expected_vm`]). It does
//! trust it with what the guest is: its disk, memory and CPU state.
//!
//! ```text
//! <dir>/files/   as received
//! <dir>/orb/     the orb's directory, complete: renamed to <state>/orbs/<orb> to publish
//! ```

use super::api::{Api, VmConfig};
use super::{
    Checkpoints, DiskSource, FirecrackerRuntime, MANIFEST, NetAttachment, Observed, VmRecipe,
};
use crate::bundle::{Header, Source};
use crate::model::{MIB, OrbDefinition, OrbId, RuntimeKind, SleepCheckpointRef};
use crate::runtime::vm::fsutil::{
    create_private_dir, fsync_dir, read_json, remove_via_trash, rename_durable, write_json_atomic,
};
use crate::runtime::vm::{egress, io_err, jail, net};
use crate::runtime::{ArchiveInfo, Export, RuntimeError};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DISK: &str = "disk.raw";
const ARCHIVE: &str = "disk.raw.zst";
const ARCHIVE_META: &str = "archive.json";
/// In a checkpoint's directory: it was saved by another agent.
pub(super) const IMPORTED: &str = "imported";
const CHECKPOINT: [&str; 3] = ["memory", "vmstate", MANIFEST];
/// JSON files and the VM state are small; larger ones are not what they say.
const MAX_SMALL: u64 = 64 * MIB;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    recipe: VmRecipe,
}

/// Whether `s` can only be a file name.
fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('.')
        && !s.contains(|c: char| c == '/' || c == '\\' || c.is_control())
}

/// Judges an export's header: the recipe must be `orb`'s and the files exactly those of a
/// stopped orb, with a checkpoint only if `checkpoint` is expected. Returns the recipe.
pub(super) fn check(
    orb: &OrbDefinition,
    checkpoint: Option<&SleepCheckpointRef>,
    header: &Header,
) -> Result<VmRecipe, String> {
    if header.orb != orb.id || header.runtime != RuntimeKind::Firecracker {
        return Err("the export is of another orb".into());
    }
    let Meta { recipe } = serde_json::from_value(header.meta.clone())
        .map_err(|e| format!("the orb's recipe is not readable: {e}"))?;
    let want = orb.spec.template.resources;
    if recipe.orb != orb.id
        || recipe.vcpus != want.vcpus
        || recipe.memory_bytes != want.memory_bytes
    {
        return Err("the orb's recipe is not its spec's".into());
    }
    let base = match &recipe.source {
        DiskSource::Image { key, .. } => key,
        DiskSource::ProjectSnapshot { key } => &key.0,
    };
    // A disk may be bigger than the spec's (its base was), not as big as the source likes.
    if recipe.disk_bytes > crate::model::max_disk(want) {
        return Err("the orb's disk is far bigger than its spec's".into());
    }
    if !is_name(base) || recipe.lineage.as_deref().is_some_and(|l| !is_name(l)) {
        return Err("the orb's recipe names a bad base".into());
    }
    let size = |name: &str| header.files.iter().find(|f| f.name == name).map(|f| f.size);
    match (size(DISK), size(ARCHIVE), size(ARCHIVE_META)) {
        (Some(d), None, None) if d == recipe.disk_bytes => {}
        // zstd adds next to nothing to what it cannot shrink.
        (None, Some(a), Some(m)) if m <= MAX_SMALL && a <= recipe.disk_bytes + 64 * MIB => {}
        _ => return Err("the export has no disk, or a disk of another size".into()),
    }
    let memory = CHECKPOINT.map(size);
    match (checkpoint, memory) {
        (None, [None, None, None]) => {}
        (Some(_), [Some(memory), Some(state), Some(manifest)])
            if memory == recipe.memory_bytes && state <= MAX_SMALL && manifest <= MAX_SMALL => {}
        _ => return Err("the export's memory checkpoint is not the expected one".into()),
    }
    let known = |n: &str| {
        [DISK, ARCHIVE, ARCHIVE_META, egress::POLICY_FILE].contains(&n) || CHECKPOINT.contains(&n)
    };
    if header.files.iter().any(|f| !known(&f.name))
        || size(egress::POLICY_FILE).is_some_and(|s| s > MAX_SMALL)
    {
        return Err("the export has unexpected files".into());
    }
    Ok(recipe)
}

fn publish(staged: &Path, dest: &Path) -> Result<(), RuntimeError> {
    match (staged.is_dir(), dest.is_dir()) {
        (true, false) => rename_durable(staged, dest).map_err(io_err),
        // Renamed by an earlier call; its fsync may not have happened.
        (false, true) => fsync_dir(dest.parent().unwrap_or(dest)).map_err(io_err),
        (true, true) => Err(RuntimeError::Other("the orb exists here already".into())),
        (false, false) => Err(RuntimeError::NotFound("nothing staged".into())),
    }
}

/// Whether the orb's directory `dir` holds its disk or its archive: one is always complete.
pub(super) fn has_disk(dir: &Path) -> bool {
    ["disk.raw", ARCHIVE]
        .iter()
        .any(|f| std::fs::symlink_metadata(dir.join(f)).is_ok_and(|m| m.is_file() && m.len() > 0))
}

/// Removes an orb's directory for good. Ok only if no copy is left, in the trash neither.
fn remove_copy(dir: &Path, trash: &Path, orb: OrbId) -> std::io::Result<()> {
    remove_via_trash(dir, trash)?;
    crate::runtime::vm::purge_trashed(trash, orb)
}

/// What of `vm` is not as orbd configures the VM of `recipe`, if anything.
fn unexpected(vm: &VmConfig, recipe: &VmRecipe, disk: &Path, vsock: &Path) -> Option<&'static str> {
    if vm.machine.vcpu_count != recipe.vcpus
        || vm.machine.mem_size_mib.saturating_mul(MIB) != recipe.memory_bytes
    {
        return Some("another size");
    }
    match vm.drives.as_slice() {
        [d] if d.path_on_host.as_deref() == Some(disk) && d.socket.is_none() => {}
        _ => return Some("other disks"),
    }
    match vm.nets.as_slice() {
        [n] if n.host_dev_name == net::TAP
            && n.guest_mac
                .as_ref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&recipe.net.mac)) => {}
        _ => return Some("other network interfaces"),
    }
    if vm.vsock.as_ref().is_none_or(|v| v.uds_path != vsock) {
        return Some("another vsock");
    }
    (!vm.pmem.is_empty()).then_some("persistent memory")
}

impl FirecrackerRuntime {
    /// Everything another host must share with this one to restore its checkpoints.
    pub(super) fn restore_identity(&self) -> String {
        use sha2::{Digest, Sha256};
        let all = serde_json::to_vec(&(
            &self.firecracker,
            &self.cpu,
            orbd_vm::process::restore_host(),
            &self.state_dir,
            &self.run_dir,
        ))
        .expect("serializes");
        hex::encode(Sha256::digest(all))
    }

    /// [`crate::runtime::Runtime::export`], the caller holding the orb's lock.
    pub(super) async fn export_locked(
        &self,
        orb: OrbId,
        checkpoint: Option<&SleepCheckpointRef>,
    ) -> Result<Export, RuntimeError> {
        // Of an archived disk, the archive moves; a restore of it under way would only
        // race the reads.
        self.cancel_restore(orb).await;
        let found = match self.reconcile(orb).await? {
            Observed::Stopped { checkpoint } => checkpoint,
            other => return Err(RuntimeError::Other(format!("the orb is {other}"))),
        };
        let mut export = self.disk_files(orb, true)?;
        if let Some(cp) = checkpoint {
            if found != Some(cp.generation) {
                return Err(RuntimeError::CheckpointIncompatible(format!(
                    "checkpoint {} is gone",
                    cp.generation
                )));
            }
            // Not worth sending if this host could not restore it either.
            self.restorable(orb, cp.generation)?;
            let published = self.checkpoints(orb).published(cp.generation);
            export.files.extend(CHECKPOINT.map(|f| Source {
                name: f.into(),
                path: published.join(f),
            }));
        }
        Ok(export)
    }

    /// The export without memory; of an archive only if `archived`.
    pub(super) fn disk_files(&self, orb: OrbId, archived: bool) -> Result<Export, RuntimeError> {
        let recipe = self.read_recipe(orb)?;
        let dir = self.orb_paths(orb).dir;
        let mut files = Vec::new();
        let mut add = |name: &str| {
            files.push(Source {
                name: name.into(),
                path: dir.join(name),
            })
        };
        if dir.join(DISK).is_file() {
            add(DISK);
        } else if archived && self.archive_info(orb).is_some() {
            add(ARCHIVE);
            add(ARCHIVE_META);
        } else {
            return Err(RuntimeError::NotFound("the orb has no disk".into()));
        }
        if dir.join(egress::POLICY_FILE).is_file() {
            add(egress::POLICY_FILE);
        }
        Ok(Export {
            meta: serde_json::to_value(Meta { recipe })
                .map_err(|e| RuntimeError::Other(e.to_string()))?,
            files,
        })
    }

    /// [`crate::runtime::Runtime::stage_import`].
    pub(super) async fn stage_moved(
        &self,
        orb: &OrbDefinition,
        checkpoint: Option<&SleepCheckpointRef>,
        header: Header,
        dir: &Path,
    ) -> Result<(), RuntimeError> {
        let _lock = self.locks.lock(orb.id).await;
        if self.orb_paths(orb.id).dir.exists() {
            return Err(RuntimeError::Other("the orb exists here already".into()));
        }
        let mut recipe = check(orb, checkpoint, &header).map_err(RuntimeError::Other)?;
        let (from, to) = (dir.join("files"), dir.join("orb"));
        for d in [&to, &to.join("logs"), &to.join("checkpoints")] {
            create_private_dir(d).map_err(io_err)?;
        }
        let take =
            |name: &str, to: &Path| std::fs::rename(from.join(name), to.join(name)).map_err(io_err);
        if from.join(DISK).is_file() {
            take(DISK, &to)?;
        } else {
            let mut info: ArchiveInfo = read_json(&from.join(ARCHIVE_META))
                .map_err(io_err)?
                .ok_or_else(|| RuntimeError::NotFound(ARCHIVE_META.into()))?;
            let size = std::fs::metadata(from.join(ARCHIVE)).map_err(io_err)?.len();
            if info.disk_bytes != recipe.disk_bytes || info.compressed_bytes != size {
                return Err(RuntimeError::Other(
                    "the orb's archive is not of its disk".into(),
                ));
            }
            // How much room is kept for its restore here: what it says it fills of the disk
            // is only the source's word.
            info.allocated_bytes = info.disk_bytes;
            take(ARCHIVE, &to)?;
            write_json_atomic(&to.join(ARCHIVE_META), &info).map_err(io_err)?;
        }
        let policy = from.join(egress::POLICY_FILE);
        let policy = match policy.is_file() {
            true => Some(std::fs::read(&policy).map_err(io_err)?),
            false => None,
        };
        if let Some(p) = &policy {
            let spec = orb.spec.template.requirements.egress.as_ref();
            egress::import_applied(p, spec, &to).map_err(RuntimeError::Other)?;
        }
        if let Some(cp) = checkpoint {
            let cps = Checkpoints::new(orb.id, to.join("checkpoints"), self.trash());
            let published = cps.published(cp.generation);
            create_private_dir(&published).map_err(io_err)?;
            for f in CHECKPOINT {
                take(f, &published)?;
            }
            let m = self.restorable_in(&published, &recipe)?;
            if m.orb != orb.id || m.generation != cp.generation {
                return Err(RuntimeError::CheckpointIncompatible(
                    "it is another checkpoint's".into(),
                ));
            }
            std::fs::File::create(published.join(IMPORTED))
                .and_then(|f| f.sync_all())
                .map_err(io_err)?;
            fsync_dir(&published).map_err(io_err)?;
            fsync_dir(&to.join("checkpoints")).map_err(io_err)?;
        }
        let ids = self.jail_ids(orb.id)?;
        let restricted =
            orb.egress_policy().is_some() || recipe.net.is_restricted() || policy.is_some();
        let (id, state, source) = (orb.id, self.state_dir.clone(), recipe.net.clone());
        recipe.net = tokio::task::spawn_blocking(move || {
            NetAttachment::moved(id, &state, &source, ids, restricted)
        })
        .await
        .map_err(|e| RuntimeError::Other(e.to_string()))?
        .map_err(|e| RuntimeError::Other(format!("network: {e}")))?;
        // This host must be able to boot it.
        self.machine(&recipe)?;
        write_json_atomic(&to.join("vm.json"), &recipe).map_err(io_err)?;
        fsync_dir(&to).map_err(io_err)?;
        fsync_dir(dir).map_err(io_err)
    }

    /// [`crate::runtime::Runtime::publish_import`], the caller holding the orb's lock.
    pub(super) fn publish_moved(&self, orb: OrbId, dir: &Path) -> Result<(), RuntimeError> {
        publish(&dir.join("orb"), &self.orb_paths(orb).dir)
    }

    /// [`crate::runtime::Runtime::discard_import`], the caller holding the orb's lock.
    pub(super) async fn discard_moved(&self, orb: OrbId, placed: bool) -> Result<(), RuntimeError> {
        let (state, dir, trash) = (
            self.state_dir.clone(),
            self.orb_paths(orb).dir,
            self.trash(),
        );
        if !placed && dir.exists() {
            // Not the import's, and the claims are its own.
            return Ok(());
        }
        tokio::task::spawn_blocking(move || {
            if placed {
                remove_copy(&dir, &trash, orb)?;
            }
            net::release(orb, &state);
            jail::release(&state, orb);
            Ok(())
        })
        .await
        .map_err(|e| RuntimeError::Other(e.to_string()))?
        .map_err(io_err)
    }

    /// Whether the VM loaded from a checkpoint another agent saved is the one orbd would
    /// have made, before it runs: a snapshot names the files and devices it opens.
    pub(super) async fn expected_vm(
        &self,
        orb: OrbId,
        recipe: &VmRecipe,
        api: &Api,
    ) -> Result<(), RuntimeError> {
        let vm = api
            .vm_config(super::API_TIMEOUT)
            .await
            .map_err(super::api_err)?;
        let (disk, vsock) = (self.orb_paths(orb).disk, self.run_paths(orb).vsock);
        unexpected(&vm, recipe, &disk, &vsock).map_or(Ok(()), |what| {
            Err(RuntimeError::CheckpointIncompatible(format!(
                "the memory another agent saved is of a VM with {what}"
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::FileEntry;
    use crate::model::*;

    const DISK_BYTES: u64 = 1 << 30;

    /// What is kept beside a disk is no orb.
    #[test]
    fn an_orb_without_its_disk_is_not_there() {
        let d = tempfile::tempdir().unwrap();
        assert!(!has_disk(&d.path().join("gone")));
        for f in ["vm.json", "disk.raw.zst.tmp"] {
            std::fs::write(d.path().join(f), b"x").unwrap();
        }
        assert!(!has_disk(d.path()));
        for f in ["disk.raw", ARCHIVE] {
            let f = d.path().join(f);
            std::fs::write(&f, b"").unwrap();
            assert!(!has_disk(d.path()), "empty");
            std::fs::write(&f, b"x").unwrap();
            assert!(has_disk(d.path()));
            std::fs::remove_file(f).unwrap();
        }
    }

    fn orb() -> OrbDefinition {
        let spec = OrbSpec {
            template: SpecTemplate {
                target: ExecutionTarget::Fleet {
                    runtime: RuntimeKind::Firecracker,
                },
                resources: Resources {
                    vcpus: 2,
                    memory_bytes: 512 * MIB,
                    disk_bytes: DISK_BYTES,
                },
                pause_policy: PausePolicy::DiskOnly,
                requirements: CapabilityRequirements {
                    release_compute_when_paused: true,
                    nested_kvm: NestedKvmRequirement::NotRequired,
                    project_snapshots: SnapshotRequirement::NotRequired,
                    arch: Arch::Amd64,
                    egress: None,
                },
            },
            initial_disk: InitialDiskSource::Image {
                image_ref: "example.invalid/a".into(),
            },
        };
        OrbDefinition {
            id: OrbId(uuid::Uuid::from_u128(7)),
            identity: OrbIdentity {
                amp_endpoint: AmpEndpointId::new("amp"),
                amp_orb_id: AmpOrbId::new("amp-1"),
            },
            offering_id: OfferingId::new("o"),
            spec_digest: spec.digest(),
            spec,
            egress: None,
        }
    }

    fn header(
        orb: &OrbDefinition,
        edit: impl Fn(&mut serde_json::Value),
        files: &[(&str, u64)],
    ) -> Header {
        let mut meta = serde_json::json!({"recipe": {
            "orb": orb.id,
            "vcpus": 2,
            "memory_bytes": 512 * MIB,
            "disk_bytes": DISK_BYTES,
            "source": {"kind": "image", "image_ref": "i", "key": "abc", "manifest_digest": "d"},
            "net": NetAttachment::user(orb.id, Default::default()),
            "created_unix_ms": 1,
        }});
        edit(&mut meta["recipe"]);
        Header {
            orb: orb.id,
            runtime: RuntimeKind::Firecracker,
            meta,
            files: files
                .iter()
                .map(|(n, size)| FileEntry {
                    name: (*n).into(),
                    size: *size,
                })
                .collect(),
        }
    }

    /// Only a whole orb of the expected shape is let in.
    #[test]
    fn headers_are_checked() {
        let orb = orb();
        let cp = SleepCheckpointRef { generation: 3 };
        let disk = ("disk.raw", DISK_BYTES);
        let memory = [
            disk,
            ("memory", 512 * MIB),
            ("vmstate", 9),
            ("manifest.json", 9),
        ];
        let ok = |files: &[(&str, u64)], cp| check(&orb, cp, &header(&orb, |_| {}, files)).is_ok();
        assert!(ok(&[disk], None));
        assert!(ok(&[disk, ("egress.json", 9)], None));
        assert!(ok(&[("disk.raw.zst", 5), ("archive.json", 9)], None));
        assert!(ok(&memory, Some(&cp)));
        assert!(!ok(&memory, None), "a checkpoint nobody expects");
        assert!(!ok(&[disk], Some(&cp)), "no checkpoint");
        assert!(!ok(&memory[..3], Some(&cp)), "part of a checkpoint");
        assert!(!ok(&[], None));
        assert!(!ok(&[("disk.raw", 5)], None), "another size");
        assert!(!ok(&[disk, ("disk.raw.zst", 5), ("archive.json", 9)], None));
        assert!(!ok(&[disk, ("vm.json", 5)], None));
        let bomb = [("disk.raw.zst", 2 * DISK_BYTES), ("archive.json", 9)];
        assert!(!ok(&bomb, None), "an archive bigger than its disk");
        assert!(!ok(&[disk, ("consumed", 0)], None));
        assert!(!ok(&[disk, ("egress.json", u64::MAX / 4)], None));

        // A base bigger than the type's disk is all right, up to a limit.
        for (times, fine) in [(4, true), (5, false)] {
            let size = times * DISK_BYTES;
            let h = header(
                &orb,
                |r| r["disk_bytes"] = size.into(),
                &[("disk.raw", size)],
            );
            assert_eq!(
                check(&orb, None, &h).is_ok(),
                fine,
                "{times} times the spec"
            );
        }

        let refused = |edit: &dyn Fn(&mut serde_json::Value)| {
            check(&orb, None, &header(&orb, edit, &[disk])).is_err()
        };
        assert!(!refused(&|_| {}));
        assert!(refused(&|r| r["orb"] = serde_json::json!(uuid::Uuid::nil())));
        assert!(refused(&|r| r["vcpus"] = 4.into()));
        assert!(refused(&|r| r["memory_bytes"] = 1.into()));
        assert!(refused(&|r| r["source"]["key"] = "../../images/x".into()));
        assert!(refused(&|r| r["lineage"] = "/etc".into()));
        assert!(refused(&|r| r["net"] = serde_json::Value::Null));
        let mut other = header(&orb, |_| {}, &[disk]);
        other.orb = OrbId(uuid::Uuid::nil());
        assert!(check(&orb, None, &other).is_err());
    }

    /// The guest's addresses come from the source, but only ones orbd gives.
    #[test]
    fn foreign_network_attachments_are_refused() {
        let state = tempfile::tempdir().unwrap();
        let id = OrbId(uuid::Uuid::from_u128(7));
        let mut tap = NetAttachment::user(id, Default::default());
        let refused = |net: &NetAttachment| {
            let e = NetAttachment::moved(id, state.path(), net, None, false).unwrap_err();
            assert!(!state.path().join("net").exists(), "{e}");
            e
        };
        refused(&tap);
        tap.backend = net::NetBackend::Tap {
            netns: format!("orbd-{id}"),
            index: 4,
        };
        let edits: [fn(&mut NetAttachment); 6] = [
            |n| n.mac = "02:00:00:00:00:01".into(),
            |n| n.ipv4_cidr = "169.254.0.15/24".into(),
            |n| n.ipv4_cidr = "10.0.2.16/24".into(),
            |n| n.ipv4_cidr = "10.0.2.15/24; reboot".into(),
            |n| n.ipv4_gateway = "10.0.2.3".into(),
            |n| n.mtu = 9000,
        ];
        for edit in edits {
            let mut bad = tap.clone();
            edit(&mut bad);
            refused(&bad);
        }
    }

    /// Publishing is one rename, and can be repeated after a crash anywhere.
    #[test]
    fn a_staged_orb_is_published_once() {
        let d = tempfile::tempdir().unwrap();
        let (staged, dest) = (d.path().join("moves/orb"), d.path().join("orbs/7"));
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let nothing = publish(&staged, &dest).unwrap_err();
        assert!(matches!(nothing, RuntimeError::NotFound(_)), "{nothing}");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::write(staged.join("disk.raw"), "disk").unwrap();
        publish(&staged, &dest).unwrap();
        assert!(!staged.exists());
        publish(&staged, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("disk.raw")).unwrap(), b"disk");
        // Never over an orb that is there.
        std::fs::create_dir_all(&staged).unwrap();
        assert!(publish(&staged, &dest).is_err());
        assert_eq!(std::fs::read(dest.join("disk.raw")).unwrap(), b"disk");
    }

    /// A copy is gone only when nothing of it is left, an earlier try's trash included.
    #[test]
    fn a_copy_is_removed_from_the_trash_too() {
        let d = tempfile::tempdir().unwrap();
        let (orb, other) = (orb().id, OrbId(uuid::Uuid::from_u128(8)));
        let trash = d.path().join("trash");
        let dir = d.path().join("orbs").join(orb.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        // Renamed there by a deletion that then failed.
        let earlier = trash.join(format!("{orb}-0123"));
        let others = trash.join(format!("{other}-0123"));
        for t in [&earlier, &others] {
            std::fs::create_dir_all(t).unwrap();
        }
        remove_copy(&dir, &trash, orb).unwrap();
        assert!(!dir.exists() && !earlier.exists() && others.exists());
        remove_copy(&dir, &trash, orb).unwrap();
    }

    /// A snapshot from elsewhere runs only as the VM orbd would have made.
    #[test]
    fn loaded_vms_must_be_the_expected_ones() {
        let orb = orb();
        let recipe = check(
            &orb,
            None,
            &header(&orb, |_| {}, &[("disk.raw", DISK_BYTES)]),
        )
        .unwrap();
        let (disk, vsock) = (
            Path::new("/s/orbs/7/disk.raw"),
            Path::new("/r/7/vsock.sock"),
        );
        let differs = |edit: &dyn Fn(&mut serde_json::Value)| {
            // As Firecracker answers, with more than orbd reads.
            let mut vm = serde_json::json!({
                "balloon": {"amount_mib": 0},
                "boot-source": {"kernel_image_path": "", "boot_args": null},
                "machine-config": {"vcpu_count": 2, "mem_size_mib": 512, "smt": false},
                "drives": [{"drive_id": "rootfs", "path_on_host": disk, "is_root_device": true}],
                "network-interfaces": [{"iface_id": "eth0", "host_dev_name": net::TAP,
                    "guest_mac": recipe.net.mac.to_uppercase()}],
                "vsock": {"guest_cid": 3, "uds_path": vsock},
                "mmds-config": null,
                "pmem": [],
            });
            edit(&mut vm);
            let vm: VmConfig = serde_json::from_value(vm).unwrap();
            unexpected(&vm, &recipe, disk, vsock).is_some()
        };
        assert!(!differs(&|_| {}));
        assert!(differs(&|v| v["machine-config"]["vcpu_count"] = 3.into()));
        assert!(differs(&|v| v["machine-config"]["mem_size_mib"] = 9.into()));
        assert!(differs(
            &|v| v["drives"][0]["path_on_host"] = "/etc/shadow".into()
        ));
        assert!(differs(&|v| v["drives"][0]["socket"] = "/run/x.sock".into()));
        assert!(differs(&|v| {
            let another = v["drives"][0].clone();
            v["drives"].as_array_mut().unwrap().push(another);
        }));
        assert!(differs(&|v| v["drives"] = serde_json::json!([])));
        assert!(differs(
            &|v| v["network-interfaces"][0]["host_dev_name"] = "eth0".into()
        ));
        assert!(differs(
            &|v| v["network-interfaces"][0]["guest_mac"] = serde_json::Value::Null
        ));
        assert!(differs(
            &|v| v["vsock"]["uds_path"] = "/run/docker.sock".into()
        ));
        assert!(differs(&|v| v["vsock"] = serde_json::Value::Null));
        assert!(differs(
            &|v| v["pmem"] = serde_json::json!([{"path_on_host": "/etc"}])
        ));
    }
}
