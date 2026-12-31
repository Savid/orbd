//! Runtime and capacity detection, for agents started without runtime configuration.
//!
//! Detection probes function, not file existence. Orbs run in VMs only: without usable KVM and
//! QEMU the agent does not start. It also runs Firecracker orbs when `firecracker` works (it
//! does in orbd's image); an agent whose orbs need a runtime it no longer has refuses to start
//! (see `executor::recover`).

use crate::config::agent::{AgentConfig, FirecrackerRuntimeConfig, QemuRuntimeConfig};
use crate::model::{GIB, MIB, Resources};
use anyhow::{Context, Result, bail};
use std::path::Path;

fn qemu_usable() -> Result<(), String> {
    crate::doctor::accel_usable()?;
    let qemu = orbd_qemu::probe::QEMU_SYSTEM;
    let out = std::process::Command::new(qemu)
        .arg("--version")
        .output()
        .map_err(|e| format!("{qemu}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{qemu} --version: {}", out.status));
    }
    Ok(())
}

/// Fills in a runtime when the config names none, and the agent's DNS servers.
pub(crate) fn runtime(config: &mut AgentConfig) -> Result<()> {
    let r = &mut config.runtime;
    if r.fake.is_none() && r.qemu.is_none() && r.firecracker.is_none() {
        if let Err(why) = qemu_usable() {
            let fix = if cfg!(target_os = "macos") {
                "install QEMU (Homebrew's qemu) and put it on the agent's PATH"
            } else {
                "give the agent /dev/kvm (in Docker: --device /dev/kvm)"
            };
            bail!(
                "no usable VM runtime: QEMU needs {} and {} ({why}); {fix}",
                crate::doctor::ACCEL_NAME,
                orbd_qemu::probe::QEMU_SYSTEM,
            );
        }
        r.qemu = Some(QemuRuntimeConfig::default());
        match crate::runtime::firecracker::version(Path::new("firecracker")) {
            Ok(_) => r.firecracker = Some(FirecrackerRuntimeConfig::default()),
            // Expected on macOS. On Linux, orb types without kvm run only in Firecracker:
            // without it this agent takes none of them.
            Err(why) if cfg!(target_os = "linux") && config.agent.refuse_nested_kvm => {
                tracing::warn!(
                    "firecracker runtime off ({why}): this agent takes no orb types without kvm \
                     until `firecracker` is on its PATH (or run orbd's container image, which \
                     ships it), and with nested KVM off (the default) no orbs at all; \
                     ORBD_NESTED_KVM=true lets it run kvm orb types"
                )
            }
            Err(why) if cfg!(target_os = "linux") => tracing::warn!(
                "firecracker runtime off ({why}): this agent takes no orb types without kvm \
                 until `firecracker` is on its PATH (or run orbd's container image, which ships \
                 it)"
            ),
            Err(why) => tracing::debug!("firecracker runtime off: {why}"),
        }
    }
    let r = &mut config.runtime;
    let jail = if r.qemu.is_some() || r.firecracker.is_some() {
        crate::runtime::vm::jail::settings(config.agent.vmm_jail, config.agent.vmm_jail_uid_base)
            .map_err(anyhow::Error::msg)?
    } else {
        None
    };
    if let Some(q) = &mut r.qemu {
        q.dns_servers = config.agent.dns_servers.clone();
        q.guest_network = config.agent.guest_network;
        q.egress = config.agent.egress.clone();
        q.jail = jail;
        q.refuse_nested_kvm = config.agent.refuse_nested_kvm;
        q.allow_unfenced_egress = config.agent.allow_unfenced_egress;
        q.limits = config.agent.orb_limits;
    }
    if let Some(f) = &mut r.firecracker {
        f.dns_servers = config.agent.dns_servers.clone();
        f.guest_network = config.agent.guest_network;
        f.egress = config.agent.egress.clone();
        f.jail = jail;
        f.limits = config.agent.orb_limits;
    }
    // orbd filters the traffic of VM orbs in their own network namespaces: every VM orb
    // on Linux (macOS orbs are fenced by pf instead).
    let filtered = r.firecracker.is_some() || (cfg!(target_os = "linux") && r.qemu.is_some());
    if !filtered && config.agent.egress != Default::default() {
        tracing::warn!(
            "ORBD_EGRESS_ALLOW / ORBD_FLOW_LOG have no effect: \
             this agent's orbs have no network namespaces of their own"
        );
    }
    // Only amd64 QEMU orbs can have /dev/kvm (Hypervisor.framework does not nest).
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) && config.runtime.qemu.is_some() {
        if config.agent.refuse_nested_kvm {
            tracing::info!(
                "nested KVM off (the default): this agent starts no orb whose type has kvm; \
                 ORBD_NESTED_KVM=true allows them"
            );
        } else {
            tracing::info!(
                "nested KVM on (ORBD_NESTED_KVM=true): orbs whose type has kvm get /dev/kvm"
            );
        }
    }
    Ok(())
}

/// What to offer for `memory` times `factor`, and what that is. No more than `swap` on top, or than
/// `usable` RAM and `swap` hold; no less than `memory`, which is offered without overbooking too.
fn overbooked(memory: u64, factor: f64, usable: u64, swap: u64) -> (u64, u64) {
    let wanted = (memory as f64 * factor) as u64;
    let most = usable.min(memory).saturating_add(swap);
    (wanted.min(most).max(memory), wanted)
}

/// Memory that stays available on the host.
pub(super) fn memory_reserve(config: &AgentConfig) -> u64 {
    match config.agent.capacity.memory_reserve_gib {
        Some(g) => g.saturating_mul(GIB),
        None => (4 * GIB).max(mem_total().unwrap_or(0) / 10),
    }
}

/// The capacity ceiling: detected resources minus a reserve for the host, with
/// per-field overrides.
pub(crate) fn capacity(config: &AgentConfig) -> Result<Resources> {
    let o = config.agent.capacity;
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let memory = match o.memory_mib {
        Some(_) => 0,
        None => local_memory()?,
    };
    let (_, disk) = super::disk_stats(config);
    let detected = memory.saturating_sub((2 * GIB).max(memory / 10));
    let mut memory = o.memory_mib.map_or(detected, |m| m.saturating_mul(MIB));
    if o.overbooks() {
        let (ram, reserve) = (local_memory()?, memory_reserve(config));
        let swap = swap().map_or(0, |(_, free)| free);
        let usable = ram.saturating_sub(reserve);
        let (offered, wanted) = overbooked(memory, o.memory_overbook, usable, swap);
        memory = offered;
        if memory < wanted {
            tracing::warn!(
                wanted_mib = wanted / MIB,
                offered_mib = memory / MIB,
                free_swap_mib = swap / MIB,
                "ORBD_MEMORY_OVERBOOK asks for more than RAM and free swap, less the reserve"
            );
        }
    }
    let c = Resources {
        vcpus: o
            .vcpus
            .unwrap_or_else(|| cpus.saturating_sub(1).min(u32::MAX as u64) as u32),
        memory_bytes: memory,
        // A limit on what orbd allocates; by default the filesystem's size, so only its
        // free space (less a reserve, see `disk_reserve`) limits orbs.
        disk_bytes: o.disk_gib.map(|g| g.saturating_mul(GIB)).unwrap_or(disk),
    };
    if c.vcpus == 0 || c.memory_bytes == 0 || c.disk_bytes == 0 {
        bail!(
            "no capacity for orbs: {} vCPUs, {} MiB memory, {} GiB disk after reserving 1 CPU \
             and max(2 GiB, 10%) memory (filesystem of {}); set ORBD_CAPACITY_VCPUS, \
             ORBD_CAPACITY_MEMORY_MIB or ORBD_CAPACITY_DISK_GIB",
            c.vcpus,
            c.memory_bytes / MIB,
            c.disk_bytes / GIB,
            config.agent.state_dir.display()
        );
    }
    tracing::info!(
        vcpus = c.vcpus,
        memory_mib = c.memory_bytes / MIB,
        disk_gib = c.disk_bytes / GIB,
        "capacity ceiling"
    );
    Ok(c)
}

/// The host's physical memory in bytes.
#[cfg(target_os = "macos")]
pub(crate) fn mem_total() -> Option<u64> {
    orbd_vm::sysctl::u64("hw.memsize")
}

/// Memory the kernel considers available, in bytes: on macOS `kern.memorystatus_level`
/// percent of it (counting compressible and purgeable pages).
#[cfg(target_os = "macos")]
pub(crate) fn mem_available() -> Option<u64> {
    let level = orbd_vm::sysctl::u64("kern.memorystatus_level")?.min(100);
    Some(mem_total()? / 100 * level)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn mem_total() -> Option<u64> {
    meminfo("MemTotal:")
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn mem_available() -> Option<u64> {
    meminfo("MemAvailable:")
}

/// A `/proc/meminfo` field in bytes, e.g. `MemAvailable:`.
#[cfg(not(target_os = "macos"))]
fn meminfo(field: &str) -> Option<u64> {
    kib(&std::fs::read_to_string("/proc/meminfo").ok()?, field)
}

/// The host's swap, and what is free of it. None on macOS, which sizes it as it needs.
pub(super) fn swap() -> Option<(u64, u64)> {
    let all = std::fs::read_to_string("/proc/meminfo").ok()?;
    Some((kib(&all, "SwapTotal:")?, kib(&all, "SwapFree:")?))
}

/// The percentage of the last 10 seconds in which something waited for memory, by a file like
/// `/proc/pressure/memory`.
pub(super) fn pressure(path: &std::path::Path) -> Option<f32> {
    let all = std::fs::read_to_string(path).ok()?;
    let some = all.strip_prefix("some avg10=")?;
    some.split(' ').next()?.parse().ok()
}

/// What processes of this name have in memory of files that they mapped.
pub(super) fn mapped_files(process: &str) -> u64 {
    let all = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter_map(|p| std::fs::read_to_string(p.path().join("status")).ok())
        .filter(|s| s.lines().next().and_then(|l| l.strip_prefix("Name:\t")) == Some(process))
        .filter_map(|s| kib(&s, "RssFile:"))
        .sum()
}

/// The bytes that `field` has in a file like `/proc/meminfo`.
fn kib(all: &str, field: &str) -> Option<u64> {
    all.lines()
        .find_map(|l| l.strip_prefix(field))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse::<u64>()
        .ok()
        .map(|kib| kib * 1024)
}

/// Physical memory.
#[cfg(target_os = "macos")]
fn local_memory() -> Result<u64> {
    mem_total().context("reading hw.memsize")
}

/// Physical memory, capped by this process's cgroup limit (v2 or v1).
#[cfg(not(target_os = "macos"))]
fn local_memory() -> Result<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").context("reading /proc/meminfo")?;
    let total = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        .context("no MemTotal in /proc/meminfo")?
        * 1024;
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let v2 = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| format!("/sys/fs/cgroup{}/memory.max", p.trim_end_matches('/')));
    let limit = [
        v2.as_deref().unwrap_or("/sys/fs/cgroup/memory.max"),
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ]
    .iter()
    .filter_map(|p| std::fs::read_to_string(p).ok())
    .find_map(|v| v.trim().parse::<u64>().ok());
    Ok(limit.map_or(total, |l| l.min(total)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::agent::AgentSection;

    #[test]
    fn only_swap_allows_overbooking() {
        // Of 60 GiB, 54 are offered without it.
        let offered = |usable, swap| overbooked(54, 1.25, usable, swap).0;
        assert_eq!([offered(54, 49), offered(54, 5)], [67, 59]);
        assert_eq!(offered(50, 5), 55, "a large reserve");
        assert_eq!([offered(54, 0), offered(58, 0), offered(50, 0)], [54; 3]);
    }

    #[test]
    fn memory_pressure_is_that_of_the_last_seconds() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let said = "some avg10=12.50 avg60=1.00 avg300=3.00 total=9\n\
                    full avg10=0.50 avg60=0.00 avg300=0.00 total=1\n";
        std::fs::write(f.path(), said).unwrap();
        assert_eq!(pressure(f.path()), Some(12.5));
        assert_eq!(pressure(std::path::Path::new("/no/such/file")), None);
    }

    /// A process that has read a file of 64 MiB through a mapping: this one.
    #[cfg(target_os = "linux")]
    #[test]
    fn mapped_files_of_a_process_are_counted() {
        use nix::libc;
        const SIZE: usize = 64 << 20;
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let name = status.lines().next().unwrap().strip_prefix("Name:\t");
        let before = mapped_files(name.unwrap());
        let f = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut &f, &vec![1; SIZE]).unwrap();
        let flags = libc::MAP_PRIVATE | libc::MAP_POPULATE;
        // SAFETY: a new mapping of a file that stays as it is.
        let at = unsafe {
            let fd = std::os::fd::AsRawFd::as_raw_fd(&f);
            libc::mmap(std::ptr::null_mut(), SIZE, libc::PROT_READ, flags, fd, 0)
        };
        assert_ne!(at, libc::MAP_FAILED);
        let after = mapped_files(name.unwrap());
        // SAFETY: mapped above, and not used any more.
        unsafe { libc::munmap(at, SIZE) };
        assert!(after >= before + SIZE as u64 / 2, "{before}, then {after}");
        assert_eq!(mapped_files("no such process"), 0);
    }

    /// However a config is made (flags, a default, a file), it allows no nested
    /// KVM unless told otherwise.
    #[test]
    fn agents_give_no_nested_kvm_by_default() {
        for agent in [AgentSection::new("/s".into()), AgentSection::default()] {
            assert!(agent.refuse_nested_kvm);
        }
        assert!(QemuRuntimeConfig::default().refuse_nested_kvm);
        let file: QemuRuntimeConfig = crate::config::from_yaml("kernel: /k").unwrap();
        assert!(file.refuse_nested_kvm);
    }
}
