//! Whether this host's kernel has the fixes for the known ways out of a VM orb.
//!
//! An orb's guest controls what its VMM's TAP hands the host's network stack and, on
//! agents with nested KVM, what the host's shadow paging sees, so these bugs are the
//! host kernel's alone to fix. In a container this is still the host's kernel.

/// First release of each kernel.org series with the fix of every one of [`FIXES`], by
/// their CVE records. CVE-2026-99999 is the last fixed in each. Other series lack some:
/// 5.10 has its fix (5.10.272) but neither KVM one, 7.1 only the KVM ones.
const FIXED: &[((u32, u32), u32)] = &[
    ((5, 15), 223),
    ((6, 1), 190),
    ((6, 6), 159),
    ((6, 12), 113),
    ((6, 18), 57),
    ((7, 2), 11),
];
/// The first series fixed from its first release.
const FIXED_SINCE: (u32, u32) = (7, 3);
/// Network stack corruption from a guest's packets; two KVM shadow paging bugs, reached
/// through nested virtualization.
const FIXES: &str = "CVE-2026-99999 and, with ORBD_NESTED_KVM, CVE-2026-53359 and CVE-2026-64561";

#[derive(Debug, PartialEq, Eq)]
pub enum HostKernel {
    Fixed(String),
    /// Older than the first fixed release, by kernel.org's numbers.
    Old(String),
    /// The release does not say: a distribution's own numbering.
    Unknown(String),
}

/// The running kernel's.
pub fn check() -> HostKernel {
    const RELEASE: &str = "/proc/sys/kernel/osrelease";
    let build = std::fs::read_to_string("/proc/sys/kernel/version").unwrap_or_default();
    match std::fs::read_to_string(RELEASE) {
        Ok(r) => judge(r.trim(), &build),
        Err(e) => HostKernel::Unknown(format!("{RELEASE}: {e}")),
    }
}

/// `build` is `uname -v`, where Debian 12 and older name kernel.org's version (`#1 SMP
/// PREEMPT_DYNAMIC Debian 6.1.158-1 (2025-11-09)`); their release says 6.1.0.
fn judge(release: &str, build: &str) -> HostKernel {
    let unknown = || {
        HostKernel::Unknown(format!(
            "{release}: cannot tell whether it has the fixes for guest-to-host escapes \
             ({FIXES}); check with your distribution"
        ))
    };
    let mut words = build.split_whitespace();
    let debian = words.find(|w| *w == "Debian").and_then(|_| words.next());
    let version = debian.unwrap_or(release);
    let version = version.split(['-', '+', '_']).next().unwrap_or_default();
    let mut parts = version.split('.').map(str::parse::<u32>);
    let (Some(Ok(major)), Some(Ok(minor))) = (parts.next(), parts.next()) else {
        return unknown();
    };
    let series = (major, minor);
    // Its fixes came in late release candidates.
    if series == FIXED_SINCE && release.contains("-rc") {
        return unknown();
    }
    if series >= FIXED_SINCE {
        return HostKernel::Fixed(release.to_owned());
    }
    // Proxmox's are Ubuntu's, with fixes and a patch number of their own.
    if release.ends_with("-pve") {
        return unknown();
    }
    // Ubuntu's and RHEL's kernels stay at patch 0, whatever fixes they carry.
    let patch = match parts.next() {
        Some(Ok(p)) if p > 0 => p,
        _ => return unknown(),
    };
    let fixed = FIXED.iter().find(|(s, _)| *s == series).map(|(_, p)| *p);
    match fixed {
        Some(p) if patch >= p => HostKernel::Fixed(release.to_owned()),
        Some(p) => HostKernel::Old(format!(
            "{release} predates {major}.{minor}.{p}, the first with all the fixes ({FIXES}): an \
             orb may be able to take over this host. Unless your \
             distribution added them, update the kernel and reboot"
        )),
        None => HostKernel::Old(format!(
            "{release}: Linux {major}.{minor} never got all the fixes from kernel.org ({FIXES}): \
             an orb may be able to take over this host. Unless your distribution added them, \
             update the kernel and reboot"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernels_are_judged_by_their_series() {
        for r in [
            "6.12.113+deb13-amd64",
            "6.12.118+deb13-amd64",
            "6.18.57-1-lts",
            "7.2.11",
            "7.3.0",
            "7.3.4-1-pve",
            "7.4.0-rc1",
            "7.3.9-arch1-1",
            "8.0.1",
        ] {
            assert_eq!(judge(r, ""), HostKernel::Fixed(r.into()), "{r}");
        }
        for r in [
            "6.12.112+deb13-amd64",
            "5.10.276",
            "5.15.222",
            "7.2.10-arch1-1",
            "7.1.9",
            "6.13.4",
        ] {
            assert!(matches!(judge(r, ""), HostKernel::Old(_)), "{r}");
        }
        for r in [
            "6.8.0-90-generic",
            "6.8.12-15-pve",
            "6.17.4-2-pve",
            "7.3.0-rc1",
            "7.3.0-rc7-arch1",
            "5.14.0-611.el9.x86_64",
            "6.12",
            "custom",
            "",
        ] {
            assert!(matches!(judge(r, ""), HostKernel::Unknown(_)), "{r}");
        }
        let debian12 = |v: &str| {
            let build = format!("#1 SMP PREEMPT_DYNAMIC Debian {v}-1 (2026-11-09)");
            judge("6.1.0-41-amd64", &build)
        };
        assert!(matches!(debian12("6.1.189"), HostKernel::Old(_)));
        assert!(matches!(debian12("6.1.190"), HostKernel::Fixed(_)));
    }
}
