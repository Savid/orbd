//! `orbd-guest init`: early-boot setup run by `orbd-guest.service` before the helper
//! serves the host. Every step is idempotent and runs on every boot; failures are logged
//! and do not block boot.

use crate::cmd::run;
use crate::files::write_atomic;
use std::ffi::CString;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

const STATE_DIR: &str = "/var/lib/orbd-guest";
/// The MAC this disk last booted with. orbd gives every orb a stable MAC, so a change
/// means this disk now belongs to a different orb (a project-snapshot clone).
const IDENTITY_FILE: &str = "/var/lib/orbd-guest/identity";
const TOOL: Duration = Duration::from_secs(60);
const BASH_LOGOUT: &str = "/home/user/.bash_logout";
/// Debian's and Ubuntu's /etc/skel/.bash_logout, which `useradd -m` copies.
const STOCK_BASH_LOGOUT: &[u8] = b"\
# ~/.bash_logout: executed by bash(1) when login shell exits.

# when leaving the console clear the screen to increase privacy

if [ \"$SHLVL\" = 1 ]; then
    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q
fi
";

pub fn init() {
    for (what, result) in [
        ("growing root filesystem", grow_root()),
        ("/dev/kvm access", kvm_access()),
        ("machine identity", identity()),
        ("/etc/hosts", hosts()),
        (BASH_LOGOUT, bash_logout(Path::new(BASH_LOGOUT))),
    ] {
        if let Err(e) = result {
            log!("init: {what}: {e}");
        }
    }
}

/// Grows the root ext4 filesystem online to the size of its block device (the per-orb
/// disk is larger than the image it was created from).
fn grow_root() -> Result<(), String> {
    // EXT4_IOC_RESIZE_FS = _IOW('f', 16, __u64)
    const EXT4_IOC_RESIZE_FS: libc::c_ulong = 0x4008_6610;
    let root = std::fs::File::open("/").map_err(|e| e.to_string())?;
    let meta = root.metadata().map_err(|e| e.to_string())?;
    let dev = std::os::unix::fs::MetadataExt::dev(&meta);
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    let sectors: u64 = std::fs::read_to_string(format!("/sys/dev/block/{major}:{minor}/size"))
        .map_err(|e| format!("device {major}:{minor}: {e}"))?
        .trim()
        .parse()
        .map_err(|e| format!("device size: {e}"))?;
    // SAFETY: statvfs fills the struct; fd is valid.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(std::os::fd::AsRawFd::as_raw_fd(&root), &mut st) } < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let block = st.f_frsize as u64;
    let mut blocks: u64 = sectors * 512 / block;
    let before = st.f_blocks as u64;
    // SAFETY: the ioctl reads one u64 (the new block count). Equal size is a no-op;
    // the kernel refuses to shrink.
    let r = unsafe {
        libc::ioctl(
            std::os::fd::AsRawFd::as_raw_fd(&root),
            EXT4_IOC_RESIZE_FS as _,
            &mut blocks as *mut u64,
        )
    };
    if r < 0 {
        return Err(format!(
            "EXT4_IOC_RESIZE_FS: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: as above.
    unsafe { libc::fstatvfs(std::os::fd::AsRawFd::as_raw_fd(&root), &mut st) };
    if st.f_blocks as u64 != before {
        log!(
            "init: grew / from {} to {} MiB",
            (before * block) >> 20,
            ((st.f_blocks as u64) * block) >> 20
        );
    }
    Ok(())
}

/// `/dev/kvm` as root:kvm 0666, as on Amp-hosted orbs: Amp's agent sets its own
/// supplementary groups (not kvm), so group access alone does not reach its shell. The
/// VM is single-tenant. `user` stays in the kvm group for tools that check it. Images
/// without udev get the kernel's root-only node, so this runs on every boot.
fn kvm_access() -> Result<(), String> {
    let has_group = std::fs::read_to_string("/etc/group")
        .map_err(|e| e.to_string())?
        .lines()
        .any(|l| l.starts_with("kvm:"));
    if !has_group {
        let out = run(&["groupadd", "--system", "kvm"], TOOL)?;
        if !out.ok {
            return Err(format!("groupadd kvm: {}", out.stderr.trim()));
        }
        log!("init: created group kvm");
    }
    let member = run(&["id", "-nG", "user"], TOOL)?;
    if member.ok && !member.stdout.split_whitespace().any(|g| g == "kvm") {
        let out = run(&["usermod", "-aG", "kvm", "user"], TOOL)?;
        if !out.ok {
            return Err(format!("usermod: {}", out.stderr.trim()));
        }
        log!("init: added user to group kvm");
    }
    let gid = group_id("kvm")?;
    let path = CString::new("/dev/kvm").unwrap();
    if !Path::new("/dev/kvm").exists() {
        return Err("/dev/kvm is missing (no nested virtualization from the host?)".into());
    }
    // SAFETY: valid path.
    unsafe {
        if libc::chown(path.as_ptr(), 0, gid) < 0 || libc::chmod(path.as_ptr(), 0o666) < 0 {
            return Err(format!("/dev/kvm: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Container images rely on the runtime for /etc/hosts; a VM has to resolve its own
/// hostname (sudo complains on every call otherwise).
fn hosts() -> Result<(), String> {
    let hostname = std::fs::read_to_string("/etc/hostname")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let current = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
    let known = |name: &str| {
        current.lines().any(|l| {
            l.split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .skip(1)
                .any(|n| n == name)
        })
    };
    let mut body = current.clone();
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    if !known("localhost") {
        body.push_str("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n");
    }
    if !hostname.is_empty() && !known(&hostname) {
        // Replace the image's (or the snapshot source's) name rather than adding one.
        body = body
            .lines()
            .filter(|l| !l.starts_with("127.0.1.1"))
            .map(|l| format!("{l}\n"))
            .collect();
        body.push_str(&format!("127.0.1.1\t{hostname}\n"));
    }
    if body != current {
        write_atomic(Path::new("/etc/hosts"), body.as_bytes(), 0o644, None)
            .map_err(|e| e.to_string())?;
        log!("init: updated /etc/hosts");
    }
    Ok(())
}

/// Removes the distribution's stock `~/.bash_logout`. Amp sets an orb up with `bash -lc`
/// commands: a login shell's `exit` runs that file, its `clear_console` fails without a
/// Linux console or a usable TERM (TERM=xterm or a pty do not help), and under `set -e`
/// this turns `exit 0` into 1, so the setup fails. A file with any other content is the
/// user's or the project's own, and stays.
fn bash_logout(path: &Path) -> Result<(), String> {
    // The user controls this path: no following of links, no waiting for a FIFO's writer.
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => {
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
    };
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Ok(());
    }
    let mut body = Vec::new();
    file.take(STOCK_BASH_LOGOUT.len() as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    if body == STOCK_BASH_LOGOUT {
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
        log!("init: removed the stock {}", path.display());
    }
    Ok(())
}

/// Names the guest after its orb: /etc/hostname, the live hostname and /etc/hosts.
pub fn set_hostname(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !valid {
        return Err(format!("invalid hostname {name:?}"));
    }
    let current = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    if current.trim() != name {
        write_atomic(
            Path::new("/etc/hostname"),
            format!("{name}\n").as_bytes(),
            0o644,
            None,
        )
        .map_err(|e| format!("/etc/hostname: {e}"))?;
    }
    // SAFETY: valid buffer and length.
    if unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } < 0 {
        return Err(format!("sethostname: {}", std::io::Error::last_os_error()));
    }
    hosts()?;
    if current.trim() != name {
        log!("hostname: {name}");
    }
    Ok(())
}

fn group_id(name: &str) -> Result<u32, String> {
    let c = CString::new(name).unwrap();
    // SAFETY: getgrnam returns static storage or null; single-threaded here.
    let gr = unsafe { libc::getgrnam(c.as_ptr()) };
    if gr.is_null() {
        return Err(format!("no group {name}"));
    }
    // SAFETY: non-null group entry.
    Ok(unsafe { (*gr).gr_gid })
}

fn primary_mac() -> Option<String> {
    let mut macs: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .filter(|e| e.path().join("device").exists())
        .filter_map(|e| std::fs::read_to_string(e.path().join("address")).ok())
        .map(|s| s.trim().to_owned())
        .collect();
    macs.sort();
    macs.into_iter().next()
}

/// Resets per-machine identity when this disk first boots as a new orb (from the shared
/// image, or as a clone of another orb's disk): SSH host keys and the systemd random seed
/// follow the current machine id instead of the image's or the source orb's.
///
/// The machine id itself is set before this runs: the image ships an empty
/// /etc/machine-id (systemd generates one on first boot), and the host may pass
/// `systemd.machine_id=` on the kernel command line, which covers clones.
fn identity() -> Result<(), String> {
    let Some(mac) = primary_mac() else {
        return Err("no network interface".into());
    };
    let machine_id = std::fs::read_to_string("/etc/machine-id")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let current = format!("mac={mac}\nmachine_id={machine_id}\n");
    let recorded = std::fs::read_to_string(IDENTITY_FILE).unwrap_or_default();
    if recorded == current {
        return Ok(());
    }
    let recorded_mac = recorded.lines().find_map(|l| l.strip_prefix("mac="));
    let recorded_id = recorded.lines().find_map(|l| l.strip_prefix("machine_id="));
    log!(
        "init: new machine identity (mac {} -> {mac}, machine id {} -> {machine_id})",
        recorded_mac.unwrap_or("none"),
        recorded_id.unwrap_or("none")
    );
    if recorded_mac.is_some() && recorded_id == Some(machine_id.as_str()) {
        log!(
            "init: warning: this disk moved to a new orb but kept its machine id; pass \
             systemd.machine_id= on the kernel command line to give clones their own"
        );
    }
    let _ = std::fs::remove_file("/var/lib/systemd/random-seed");
    if Path::new("/etc/ssh").is_dir() {
        for entry in std::fs::read_dir("/etc/ssh")
            .map_err(|e| e.to_string())?
            .flatten()
        {
            let name = entry.file_name();
            if name.as_bytes().starts_with(b"ssh_host_") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        if Path::new("/usr/bin/ssh-keygen").exists() {
            let out = run(&["ssh-keygen", "-A"], TOOL)?;
            if !out.ok {
                return Err(format!("ssh-keygen -A: {}", out.stderr.trim()));
            }
            log!("init: regenerated SSH host keys");
        }
    }
    std::fs::create_dir_all(STATE_DIR).map_err(|e| e.to_string())?;
    write_atomic(Path::new(IDENTITY_FILE), current.as_bytes(), 0o644, None)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_bash_logout_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".bash_logout");
        std::fs::write(&path, STOCK_BASH_LOGOUT).unwrap();
        bash_logout(&path).unwrap();
        assert!(!path.exists());
        // Later boots find none.
        bash_logout(&path).unwrap();
    }

    #[test]
    fn own_bash_logout_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".bash_logout");
        let added = [STOCK_BASH_LOGOUT, b"rm -rf ~/scratch\n"].concat();
        for body in [&added[..], &STOCK_BASH_LOGOUT[1..], b""] {
            std::fs::write(&path, body).unwrap();
            bash_logout(&path).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), body);
        }
    }

    #[test]
    fn bash_logout_that_is_no_file_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".bash_logout");
        let target = dir.path().join("dotfiles");
        std::fs::write(&target, STOCK_BASH_LOGOUT).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        bash_logout(&path).unwrap();
        assert!(path.is_symlink() && target.exists());

        std::fs::remove_file(&path).unwrap();
        let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        bash_logout(&path).unwrap();
        assert!(path.exists());
    }
}
