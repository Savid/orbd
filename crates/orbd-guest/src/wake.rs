//! `Wake`: clock, network/DNS, credentials, and (re)starting Amp's bootstrap.

use crate::cmd::{self, check, run};
use crate::files::{create_dirs_owned, user_ids, write_atomic};
use crate::proto::{EnvVar, Resync, Wake};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// The image's unit: runs `amp orb bootstrap` for the life of the orb; its ExecStartPre
/// updates the orb's amp CLI on every start.
const BOOTSTRAP_UNIT: &str = "amp-headless-bootstrap.service";
const HEADLESS_UNIT: &str = "amp-headless.service";
/// Transient unit used only when the image lacks [`BOOTSTRAP_UNIT`].
const FALLBACK_UNIT: &str = "orbd-amp-bootstrap.service";
const ORB_USER: &str = "user";
const ENV_DIR: &str = "/home/user/.config/amp";
const ENV_FILE: &str = "/home/user/.config/amp/headless-bootstrap.env";
/// Amp's units carry a drop-in `ConditionPathExists=` on this file, so after a cold boot
/// they stay down until fresh credentials arrive. /run is tmpfs: a cold boot clears it, a
/// memory restore keeps it.
pub const CREDENTIALS_READY: &str = "/run/orbd-guest/credentials-ready";
/// `amp orb bootstrap` writes its pid here once Amp has accepted the orb's token, with the
/// time at which that runs out (`credentialExpiresAt`), and removes it when it ends. A token
/// that Amp refuses, or an Amp that cannot be reached, ends it before that.
///
/// The file is internal to Amp's CLI, its lock against a second one, so it may change with
/// any version. Only the time in it comes from Amp's answer: a file without one says nothing,
/// and then [`BOOTSTRAP_SETTLE`] decides. If the time is past already, the CLI writes the file
/// all the same, removes it within some 40 ms and exits with 0, which systemd takes for a good
/// end: it would not start it again. Hence [`ACCEPTED_FOR`].
const ACCEPTED_FILE: &str = "/home/user/.cache/amp/pids/headless-bootstrap.pid";
/// How long the bootstrap unit must stay up (same process, no restarts) to count as
/// started without [`ACCEPTED_FILE`]. `amp orb bootstrap` never exits on success.
const BOOTSTRAP_SETTLE: Duration = Duration::from_secs(5);
/// How long [`ACCEPTED_FILE`] and the unit must be there to count.
const ACCEPTED_FOR: Duration = Duration::from_millis(300);
/// How often [`ACCEPTED_FILE`] is looked at, and the unit, while it starts.
const LOOK: Duration = Duration::from_millis(50);
const LOOK_AT_UNIT: Duration = Duration::from_millis(500);
const SYSTEMD_BOOT_WAIT: Duration = Duration::from_secs(90);
const SYSTEMCTL: Duration = Duration::from_secs(60);

/// orbd's [`Handler`](crate::server::Handler): [`wake`] and [`resync`].
pub struct Bootstrap;

impl crate::server::Handler for Bootstrap {
    fn wake(&self, wake: &Wake) -> Result<(), String> {
        self::wake(wake)
    }

    fn resync(&self, resync: &Resync) -> Result<(), String> {
        self::resync(resync)
    }
}

pub fn wake(w: &Wake) -> Result<(), String> {
    /// The latest Wake's generation.
    static LATEST: AtomicU64 = AtomicU64::new(0);
    LATEST.store(w.generation, Ordering::SeqCst);
    log!(
        "wake: generation {} ({} boot)",
        w.generation,
        if w.cold_boot { "cold" } else { "warm" }
    );
    if w.current_time_unix_ns > 0 {
        step_clock(w.current_time_unix_ns)?;
    }
    if let Some(net) = &w.network {
        crate::net::apply(net)?;
    }
    if !w.hostname.is_empty() {
        crate::init::set_hostname(&w.hostname)?;
    }
    let body = env_file(&w.permitted_env)?;
    let redact = |s: &str| redact(s, &w.permitted_env);

    if w.cold_boot {
        // amp-headless.service is enabled after first setup; it must not keep (or come
        // up with) the env from before this boot. The bootstrap starts it again.
        let out = run(&["systemctl", "stop", HEADLESS_UNIT], SYSTEMCTL)?;
        if !out.ok {
            log!("stopping {HEADLESS_UNIT}: {}", out.stderr.trim());
        }
    }

    let (uid, gid) = user_ids(ORB_USER).map_err(|e| format!("user {ORB_USER}: {e}"))?;
    create_dirs_owned(Path::new(ENV_DIR), (uid, gid)).map_err(|e| format!("{ENV_DIR}: {e}"))?;
    write_atomic(Path::new(ENV_FILE), &body, 0o600, Some((uid, gid)))
        .map_err(|e| format!("writing {ENV_FILE}: {e}"))?;
    log!("wrote {ENV_FILE}");
    std::fs::create_dir_all("/run/orbd-guest").map_err(|e| e.to_string())?;
    std::fs::write(CREDENTIALS_READY, b"").map_err(|e| format!("{CREDENTIALS_READY}: {e}"))?;

    wait_for_systemd();

    // One that was left behind, e.g. by a VM that was killed, says nothing.
    let stale = AcceptedFile::read(Path::new(ACCEPTED_FILE));
    let unit = if has_unit(BOOTSTRAP_UNIT)? {
        log!("restarting {BOOTSTRAP_UNIT}");
        // Wakes in quick succession are no crash loop: none counts towards its start limit.
        let _ = run(&["systemctl", "reset-failed", BOOTSTRAP_UNIT], SYSTEMCTL);
        let out = run(&["systemctl", "restart", BOOTSTRAP_UNIT], SYSTEMCTL)?;
        if !out.ok {
            let what = format!(
                "systemctl restart {BOOTSTRAP_UNIT} failed: {}",
                out.stderr.trim()
            );
            return Err(redact(&failed(BOOTSTRAP_UNIT, &what)));
        }
        BOOTSTRAP_UNIT
    } else {
        log!(
            "image has no {BOOTSTRAP_UNIT}; falling back to `amp orb bootstrap` ({FALLBACK_UNIT})"
        );
        let _ = run(&["systemctl", "stop", FALLBACK_UNIT], SYSTEMCTL);
        let _ = run(&["systemctl", "reset-failed", FALLBACK_UNIT], SYSTEMCTL);
        let env_file = format!("--property=EnvironmentFile={ENV_FILE}");
        let out = run(
            &[
                "systemd-run",
                "--unit",
                FALLBACK_UNIT,
                "--uid=user",
                "--gid=user",
                "--property=Restart=on-failure",
                &env_file,
                "/bin/sh",
                "-lc",
                "exec amp orb bootstrap",
            ],
            SYSTEMCTL,
        )?;
        if !out.ok {
            let what = format!("systemd-run {FALLBACK_UNIT} failed: {}", out.stderr.trim());
            return Err(redact(&failed(FALLBACK_UNIT, &what)));
        }
        FALLBACK_UNIT
    };

    let first = UnitState::get(unit)?;
    let until = Instant::now() + BOOTSTRAP_SETTLE;
    let accepted = || {
        AcceptedFile::read(Path::new(ACCEPTED_FILE))
            .is_some_and(|f| f.accepts(&first.main_pid, stale.as_ref(), unix_ms()))
    };
    match started(&first, until, accepted, || UnitState::get(unit))? {
        Started::Accepted => {
            log!("{unit} is running, and Amp accepted its token");
            // Nobody waits for the rest of the time, but the log tells if it ends in that.
            let (generation, env) = (w.generation, Secrets(w.permitted_env.clone()));
            let watch = move || {
                if let Ok(Started::Ended(s)) =
                    started(&first, until, || false, || UnitState::get(unit))
                    && LATEST.load(Ordering::SeqCst) == generation
                {
                    log!(
                        "{}",
                        self::redact(&failed(unit, &s.ended_later(unit)), &env.0)
                    );
                }
            };
            // Without a thread for it nothing is lost but that line.
            let _ = std::thread::Builder::new().spawn(watch);
            Ok(())
        }
        Started::StayedUp => {
            log!(
                "{unit} stayed up for {} s, without a confirmation by Amp",
                BOOTSTRAP_SETTLE.as_secs()
            );
            Ok(())
        }
        Started::Ended(s) => Err(redact(&failed(unit, &s.did_not_stay(unit)))),
    }
}

/// How a start of the bootstrap unit went.
#[derive(Debug, PartialEq)]
enum Started {
    /// It runs, and Amp accepted the orb's token.
    Accepted,
    /// It ran until the time was over.
    StayedUp,
    /// It is not what was started any more.
    Ended(UnitState),
}

/// Watches what was started as `first` until it was `accepted` for [`ACCEPTED_FOR`], ends, or
/// `until` is over.
fn started(
    first: &UnitState,
    until: Instant,
    accepted: impl Fn() -> bool,
    unit: impl Fn() -> Result<UnitState, String>,
) -> Result<Started, String> {
    let same =
        |s: &UnitState| s.running() && s.main_pid == first.main_pid && s.restarts == first.restarts;
    if !same(first) {
        return Ok(Started::Ended(first.clone()));
    }
    let mut looked = Instant::now();
    let mut since = None;
    loop {
        std::thread::sleep(LOOK);
        since = accepted().then(|| since.unwrap_or_else(Instant::now));
        let accepted = since.is_some_and(|s| s.elapsed() >= ACCEPTED_FOR);
        let over = Instant::now() >= until;
        if accepted || over || looked.elapsed() >= LOOK_AT_UNIT {
            let now = unit()?;
            if !same(&now) {
                return Ok(Started::Ended(now));
            }
            looked = Instant::now();
        }
        if accepted {
            return Ok(Started::Accepted);
        }
        if over {
            return Ok(Started::StayedUp);
        }
    }
}

/// [`ACCEPTED_FILE`] as it was read: which file, whose pid is in it, and when the token that
/// Amp accepted runs out.
#[derive(Debug, PartialEq)]
struct AcceptedFile {
    inode: u64,
    modified: (i64, i64),
    pid: String,
    expires_ms: Option<i64>,
}

impl AcceptedFile {
    /// Whether this says that Amp accepted the token of the bootstrap with `main_pid`.
    /// `stale` is the file from before its start, e.g. of a VM that was killed: the same pid
    /// can come again after a boot.
    fn accepts(&self, main_pid: &str, stale: Option<&Self>, now_ms: i64) -> bool {
        self.pid == main_pid && Some(self) != stale && self.expires_ms.is_some_and(|at| now_ms < at)
    }

    /// None if there is none, or it is not as Amp writes it: `{"pid":<pid>,...}`. The orb's
    /// user can put anything in its place, so nothing here waits for it.
    fn read(path: &Path) -> Option<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let meta = file.metadata().ok().filter(|m| m.is_file())?;
        let mut text = String::new();
        file.take(4096).read_to_string(&mut text).ok()?;
        let value = |key: &str| {
            let (_, rest) = text.split_once(key)?;
            Some(rest.split_once([',', '}'])?.0.trim())
        };
        let pid = value("\"pid\":")?;
        Some(Self {
            inode: meta.ino(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            pid: pid.to_owned(),
            expires_ms: value("\"credentialExpiresAt\":").and_then(|v| v.parse().ok()),
        })
    }
}

/// `Resync`: clock and network only, after a restore no spawn asked for.
pub fn resync(r: &Resync) -> Result<(), String> {
    log!("resync");
    if r.current_time_unix_ns > 0 {
        step_clock(r.current_time_unix_ns)?;
    }
    if let Some(net) = &r.network {
        crate::net::apply(net)?;
    }
    Ok(())
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn step_clock(unix_ns: i64) -> Result<(), String> {
    let ts = libc::timespec {
        tv_sec: unix_ns.div_euclid(1_000_000_000) as _,
        tv_nsec: unix_ns.rem_euclid(1_000_000_000) as _,
    };
    // As the kernel counts it: see `clock::ticks`.
    let before = crate::clock::read(libc::CLOCK_REALTIME_COARSE);
    // SAFETY: valid timespec.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } < 0 {
        return Err(format!(
            "clock_settime: {}",
            std::io::Error::last_os_error()
        ));
    }
    let skew_ms = unix_ns / 1_000_000 - before.as_millis() as i64;
    log!("clock: stepped by {skew_ms} ms");
    Ok(())
}

/// Waits (bounded) until boot finished, so the restart is not queued behind boot jobs.
fn wait_for_systemd() {
    match run(
        &["systemctl", "is-system-running", "--wait"],
        SYSTEMD_BOOT_WAIT,
    ) {
        Ok(out) => {
            let state = out.stdout.trim().to_owned();
            if state == "degraded" {
                let failed = run(
                    &["systemctl", "--failed", "--plain", "--no-legend"],
                    SYSTEMCTL,
                )
                .map(|o| o.stdout)
                .unwrap_or_default();
                log!("systemd is degraded; failed units:\n{}", failed.trim_end());
            } else {
                log!("systemd is {state}");
            }
        }
        Err(e) => log!("systemd boot wait: {e}"),
    }
}

/// False only when systemd reports the unit `not-found`. A masked or broken unit is a
/// bootstrap failure, not a reason to fall back.
fn has_unit(unit: &str) -> Result<bool, String> {
    let out = check(
        &["systemctl", "show", "--property=LoadState", "--value", unit],
        SYSTEMCTL,
    )?;
    match out.stdout.trim() {
        "not-found" => Ok(false),
        "loaded" => Ok(true),
        other => Err(format!("{unit} is {other}")),
    }
}

#[derive(Clone, Debug, PartialEq)]
struct UnitState {
    active: String,
    sub: String,
    main_pid: String,
    restarts: String,
}

impl UnitState {
    fn get(unit: &str) -> Result<Self, String> {
        let out = check(
            &[
                "systemctl",
                "show",
                "--property=ActiveState,SubState,MainPID,NRestarts",
                unit,
            ],
            SYSTEMCTL,
        )?;
        let get = |k: &str| {
            out.stdout
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        Ok(Self {
            active: get("ActiveState"),
            sub: get("SubState"),
            main_pid: get("MainPID"),
            restarts: get("NRestarts"),
        })
    }

    fn running(&self) -> bool {
        self.active == "active" && self.sub == "running"
    }

    fn did_not_stay(&self, unit: &str) -> String {
        format!(
            "{unit} did not stay running ({}/{}, restarts {})",
            self.active, self.sub, self.restarts
        )
    }

    /// The same once Amp had accepted it. A unit that is `inactive` did not fail.
    fn ended_later(&self, unit: &str) -> String {
        if self.active != "inactive" {
            return format!("{}, though Amp had confirmed it", self.did_not_stay(unit));
        }
        format!("{unit} was stopped, as before a snapshot, or ended by itself without an error")
    }
}

/// Failure message with the unit's journal tail (caller redacts).
fn failed(unit: &str, what: &str) -> String {
    let journal = match cmd::run(
        &[
            "journalctl",
            "--unit",
            unit,
            "--lines=40",
            "--no-pager",
            "--output=short-iso",
        ],
        SYSTEMCTL,
    ) {
        Ok(o) => o.stdout,
        Err(e) => format!("(journal unavailable: {e})"),
    };
    format!("{what}; journal tail:\n{journal}")
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The bootstrap unit's EnvironmentFile body: `NAME="value"` lines with systemd's
/// double-quote escapes. Control characters would let a value inject other variables.
fn env_file(env: &[EnvVar]) -> Result<Zeroizing<Vec<u8>>, String> {
    if !env.iter().any(|v| v.name == "ORB_TOKEN") {
        return Err("guest env has no ORB_TOKEN".into());
    }
    let mut out = Zeroizing::new(Vec::new());
    for v in env {
        if !valid_name(&v.name) {
            return Err(format!("bad guest env name {:?}", v.name));
        }
        if v.value.chars().any(char::is_control) {
            return Err(format!("guest env {} contains control characters", v.name));
        }
        out.extend_from_slice(v.name.as_bytes());
        out.extend_from_slice(b"=\"");
        for c in v.value.chars() {
            if matches!(c, '"' | '\\' | '`' | '$') {
                out.push(b'\\');
            }
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
        out.extend_from_slice(b"\"\n");
    }
    Ok(out)
}

/// Env values that are kept after the Wake they came with, and wiped when they are dropped.
struct Secrets(Vec<EnvVar>);

impl Drop for Secrets {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|v| v.value.zeroize());
    }
}

/// Replaces env values in text sent back to the host (journal, stderr).
fn redact(text: &str, env: &[EnvVar]) -> String {
    let mut text = text.to_owned();
    for v in env {
        if v.value.len() >= 4 {
            text = text.replace(&v.value, &format!("[{} redacted]", v.name));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn unit(active: &str, main_pid: &str, restarts: &str) -> UnitState {
        UnitState {
            active: active.into(),
            sub: if active == "active" {
                "running"
            } else {
                "dead"
            }
            .into(),
            main_pid: main_pid.into(),
            restarts: restarts.into(),
        }
    }

    /// A start is over as soon as Amp accepted it, not after [`BOOTSTRAP_SETTLE`].
    #[test]
    fn an_accepted_bootstrap_is_not_waited_for() {
        let first = unit("active", "7", "0");
        let began = Instant::now();
        let until = began + BOOTSTRAP_SETTLE;
        let accepted = || began.elapsed() >= Duration::from_millis(200);
        let end = started(&first, until, accepted, || Ok(first.clone()));
        assert_eq!(end, Ok(Started::Accepted));
        assert!(began.elapsed() >= Duration::from_millis(200) + ACCEPTED_FOR);
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    /// An expired token: Amp's CLI writes its file, removes it at once and exits with 0.
    #[test]
    fn a_word_that_is_taken_back_is_none() {
        let first = unit("active", "7", "0");
        let began = Instant::now();
        let until = began + BOOTSTRAP_SETTLE;
        let accepted = || began.elapsed() < ACCEPTED_FOR / 2;
        // For systemd it runs a little longer than its file is there.
        let now = || {
            Ok(if began.elapsed() < ACCEPTED_FOR * 2 {
                first.clone()
            } else {
                unit("inactive", "0", "0")
            })
        };
        let end = started(&first, until, accepted, now);
        assert_eq!(end, Ok(Started::Ended(unit("inactive", "0", "0"))));
        assert!(began.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn only_a_new_file_of_its_own_with_time_left_accepts_a_bootstrap() {
        let file = |modified, expires_ms| AcceptedFile {
            inode: 5,
            modified: (modified, 0),
            pid: "7".into(),
            expires_ms,
        };
        let new = file(20, Some(1000));
        assert!(new.accepts("7", None, 999));
        assert!(!new.accepts("8", None, 999), "another's pid");
        assert!(!new.accepts("7", None, 1000), "expired");
        assert!(!file(20, None).accepts("7", None, 999), "no time in it");
        // The same pid as before the start, as after another boot.
        assert!(!new.accepts("7", Some(&new), 999), "left behind");
        let before = file(10, Some(1000));
        assert!(new.accepts("7", Some(&before), 999), "written again");
    }

    #[test]
    fn a_later_end_tells_a_stop_from_a_failure() {
        let said = |active| unit(active, "0", "0").ended_later("u.service");
        assert!(said("failed").contains("did not stay running (failed"));
        assert!(said("inactive").contains("was stopped"));
        assert!(!said("inactive").contains("did not stay running"));
    }

    /// Without a word of Amp's it has to stay up all the time; any end before is one.
    #[test]
    fn a_bootstrap_that_ends_before_it_is_accepted_failed() {
        let first = unit("active", "7", "0");
        for then in [
            unit("failed", "0", "0"),
            unit("active", "8", "0"),
            unit("active", "7", "1"),
        ] {
            // Also if Amp accepted it, or the time is over, just before.
            for (accepted, until) in [
                (false, BOOTSTRAP_SETTLE),
                (true, BOOTSTRAP_SETTLE),
                (false, LOOK),
            ] {
                let until = Instant::now() + until;
                let end = started(&first, until, || accepted, || Ok(then.clone()));
                assert_eq!(end, Ok(Started::Ended(then.clone())));
            }
        }
        let gone = unit("failed", "0", "0");
        let end = started(&gone, Instant::now(), || true, || unreachable!());
        assert_eq!(end, Ok(Started::Ended(gone)));

        let looks = Cell::new(0);
        let until = Instant::now() + LOOK_AT_UNIT * 3;
        let end = started(
            &first,
            until,
            || false,
            || {
                looks.set(looks.get() + 1);
                Ok(first.clone())
            },
        );
        assert_eq!(end, Ok(Started::StayedUp));
        assert!(Instant::now() >= until && looks.get() >= 1);
    }

    #[test]
    fn what_amp_writes_is_read_and_anything_else_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("headless-bootstrap.pid");
        assert_eq!(AcceptedFile::read(&path), None);

        let amps = r#"{"pid":932,"processIdentity":"linux:b:51","credentialExpiresAt":17}"#;
        std::fs::write(&path, amps).unwrap();
        let left = AcceptedFile::read(&path).unwrap();
        assert_eq!((left.pid.as_str(), left.expires_ms), ("932", Some(17)));
        // The same pid written again, as after another boot, is not the same file.
        assert_eq!(AcceptedFile::read(&path).as_ref(), Some(&left));
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, amps).unwrap();
        assert_ne!(AcceptedFile::read(&path).unwrap(), left);

        // An Amp that says no time, or something else there.
        for other in [
            r#"{"pid":932}"#,
            r#"{"pid":932,"credentialExpiresAt":null}"#,
        ] {
            std::fs::write(&path, other).unwrap();
            let file = AcceptedFile::read(&path).unwrap();
            assert_eq!((file.pid.as_str(), file.expires_ms), ("932", None));
        }

        // Half of it, something else, a link, and a pipe that nobody writes to.
        for other in [r#"{"pid":93"#, "932", ""] {
            std::fs::write(&path, other).unwrap();
            assert_eq!(AcceptedFile::read(&path), None, "{other:?}");
        }
        std::fs::write(&path, amps).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(AcceptedFile::read(&link), None);
        let pipe = dir.path().join("pipe");
        let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(AcceptedFile::read(&pipe), None);
    }
}
