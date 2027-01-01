//! `Wake`: clock, network/DNS, credentials, and (re)starting Amp's bootstrap.

use crate::cmd::{self, check, run};
use crate::files::{create_dirs_owned, user_ids, write_atomic};
use crate::proto::{EnvVar, Resync, Wake};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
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
/// How long a look at [`ACCEPTED_FILE`] may take.
const LOOK_LIMIT: Duration = Duration::from_secs(1);
/// The start that Amp accepted ([`UnitState::start`]), until it has stayed up for
/// [`BOOTSTRAP_SETTLE`]. If that is not what runs when the next Wake comes, it ended early,
/// and that Wake waits for the whole time: one that always ends early must fail its spawns.
/// In /run, as the last acked generation: a boot forgets it, a memory restore does not.
const ON_TRIAL: &str = "/run/orbd-guest/on-trial";
const SYSTEMD_BOOT_WAIT: Duration = Duration::from_secs(90);
const SYSTEMCTL: Duration = Duration::from_secs(60);
/// The NTP client of Amp's image, if it is there and runs.
const NTP_UNIT: &str = "systemd-timesyncd.service";
const NTP_CLOCK: &str = "/var/lib/systemd/timesync/clock";
const NTP_STOP: Duration = Duration::from_secs(10);
/// The clock is set with [`NTP_UNIT`] stopped if it is wrong by more than this.
const BIG_STEP: Duration = Duration::from_secs(1);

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

    // One that was left behind, e.g. by a VM that was killed, says nothing. Nor does any, if
    // it is not known what was there.
    let stale = accepted_file();
    let amps = UnitState::get(BOOTSTRAP_UNIT)?;
    let (unit, before) = match amps.load.as_str() {
        "loaded" => (BOOTSTRAP_UNIT, amps),
        "not-found" => (FALLBACK_UNIT, UnitState::get(FALLBACK_UNIT)?),
        // A masked or broken unit is a failure, not a reason to fall back.
        other => return Err(format!("{BOOTSTRAP_UNIT} is {other}")),
    };
    let ended_early = ended_early(std::fs::read_to_string(ON_TRIAL).ok(), &before);
    let restart;
    if unit == BOOTSTRAP_UNIT {
        log!("restarting {BOOTSTRAP_UNIT}");
        // Wakes in quick succession are no crash loop: none counts towards its start limit.
        let _ = run(&["systemctl", "reset-failed", BOOTSTRAP_UNIT], SYSTEMCTL);
        restart = Restart::now(unit, before);
        let out = run(&["systemctl", "restart", BOOTSTRAP_UNIT], SYSTEMCTL)?;
        if !out.ok {
            let what = format!(
                "systemctl restart {BOOTSTRAP_UNIT} failed: {}",
                out.stderr.trim()
            );
            return Err(redact(&restart.failed(&UnitState::get(unit)?, &what)));
        }
    } else {
        log!(
            "image has no {BOOTSTRAP_UNIT}; falling back to `amp orb bootstrap` ({FALLBACK_UNIT})"
        );
        let _ = run(&["systemctl", "stop", FALLBACK_UNIT], SYSTEMCTL);
        let _ = run(&["systemctl", "reset-failed", FALLBACK_UNIT], SYSTEMCTL);
        let env_file = format!("--property=EnvironmentFile={ENV_FILE}");
        restart = Restart::now(unit, before);
        let out = run(
            &[
                "systemd-run",
                "--unit",
                FALLBACK_UNIT,
                "--uid=user",
                "--gid=user",
                // As Amp's own unit: started again after 10 s, however often it ends.
                "--property=Restart=on-failure",
                "--property=RestartSec=10",
                "--property=StartLimitIntervalSec=0",
                &env_file,
                "/bin/sh",
                "-lc",
                "exec amp orb bootstrap",
            ],
            SYSTEMCTL,
        )?;
        if !out.ok {
            let what = format!("systemd-run {FALLBACK_UNIT} failed: {}", out.stderr.trim());
            return Err(redact(&restart.failed(&UnitState::get(unit)?, &what)));
        }
    }

    let first = UnitState::get(unit)?;
    let until = Instant::now() + BOOTSTRAP_SETTLE;
    let accepted = || {
        let Some(stale) = stale.as_ref().filter(|_| !ended_early) else {
            return false;
        };
        accepted_file()
            .flatten()
            .is_some_and(|f| f.accepts(&first.main_pid, stale.as_ref(), unix_ms()))
    };
    match started(&first, until, accepted, || UnitState::get(unit))? {
        Started::Accepted => {
            log!("{unit} is running, and Amp accepted its token");
            let _ = std::fs::write(ON_TRIAL, first.start());
            // Nobody waits for the rest of the time, but if it ends in that the log tells.
            let (generation, env) = (w.generation, Secrets(w.permitted_env.clone()));
            let watch = move || {
                let end = started(&first, until, || false, || UnitState::get(unit));
                let word = match end {
                    Ok(Started::Ended(s)) => restart.failed(&first, &s.ended_later(unit)),
                    Ok(_) => String::new(),
                    Err(e) => format!("{unit}: {e}"),
                };
                // Only now: a later Wake's start has secrets that are not known here, and the
                // journal may have had some of it already.
                if LATEST.load(Ordering::SeqCst) != generation {
                    return;
                }
                if word.is_empty() {
                    let _ = std::fs::remove_file(ON_TRIAL);
                } else {
                    log!("{}", self::redact(&word, &env.0));
                }
            };
            // Without a thread for it only that is lost.
            let _ = std::thread::Builder::new().spawn(watch);
            Ok(())
        }
        Started::StayedUp => {
            let _ = std::fs::remove_file(ON_TRIAL);
            log!(
                "{unit} stayed up for {} s, without a confirmation by Amp",
                BOOTSTRAP_SETTLE.as_secs()
            );
            Ok(())
        }
        Started::Ended(s) => Err(redact(&restart.failed(&first, &s.did_not_stay(unit)))),
    }
}

/// Whether the start that Amp accepted last (`on_trial`, if it is noted still) is not what
/// runs `now`.
fn ended_early(on_trial: Option<String>, now: &UnitState) -> bool {
    on_trial.is_some_and(|start| !now.running() || now.start() != start)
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
    let same = |s: &UnitState| s.running() && s.start() == first.start();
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

/// [`ACCEPTED_FILE`] as it was read: whose pid is in it, and when the token that Amp accepted
/// runs out. `text` is all of it, with the boot and the time at which that process started.
#[derive(Debug, PartialEq)]
struct AcceptedFile {
    text: String,
    pid: String,
    expires_ms: Option<i64>,
}

impl AcceptedFile {
    /// Whether this says that Amp accepted the token of the bootstrap with `main_pid`, and for
    /// longer than [`BOOTSTRAP_SETTLE`].
    /// `stale` is the file from before its start, e.g. of a VM that was killed: the same pid
    /// can come again after a boot.
    fn accepts(&self, main_pid: &str, stale: Option<&Self>, now_ms: i64) -> bool {
        let needed_until = now_ms + BOOTSTRAP_SETTLE.as_millis() as i64;
        self.pid == main_pid
            && Some(self) != stale
            && self.expires_ms.is_some_and(|at| needed_until < at)
    }

    /// None if there is none, or no JSON object with a pid, as Amp writes it. The orb's user
    /// can put anything in its place, so nothing here waits for it, but for a file system that
    /// does not answer: see [`Looks`].
    fn read(path: &Path) -> Option<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        file.metadata().ok().filter(|m| m.is_file())?;
        let mut text = String::new();
        file.take(4096).read_to_string(&mut text).ok()?;
        let json: serde_json::Value = serde_json::from_str(&text).ok()?;
        Some(Self {
            pid: json.get("pid")?.as_u64()?.to_string(),
            expires_ms: json.get("credentialExpiresAt").and_then(|v| v.as_i64()),
            text,
        })
    }
}

/// Reads that may never end, as on a mount whose server is gone: each on a thread of its own,
/// and no other while one hangs, however many wakes there are.
struct Looks(AtomicBool);

impl Looks {
    /// What `read` says, or None if it does not within [`LOOK_LIMIT`], or an earlier one still
    /// hangs.
    fn look<T: Send + 'static>(
        &'static self,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        if self.0.swap(true, Ordering::SeqCst) {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let thread = std::thread::Builder::new().spawn(move || {
            let read = read();
            self.0.store(false, Ordering::SeqCst);
            let _ = tx.send(read);
        });
        if thread.is_err() {
            self.0.store(false, Ordering::SeqCst);
            return None;
        }
        rx.recv_timeout(LOOK_LIMIT).ok()
    }
}

/// None if [`ACCEPTED_FILE`] cannot be read now, Some(None) if there is none.
fn accepted_file() -> Option<Option<AcceptedFile>> {
    static LOOKS: Looks = Looks(AtomicBool::new(false));
    LOOKS.look(|| AcceptedFile::read(Path::new(ACCEPTED_FILE)))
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

/// Sets the clock to `unix_ns`, the time at which this is called.
///
/// An NTP client must not run meanwhile. An answer that it got just after a memory restore is
/// measured by the old clock, so it finds the clock behind by all the time that the VM slept.
/// If it gets to add that only once the clock is set here, the clock is ahead by as much, and
/// Amp's CLI takes its token for expired. It starts anew afterwards, and asks again.
fn step_clock(unix_ns: i64) -> Result<(), String> {
    let began = Instant::now();
    let now = || unix_ns.saturating_add(began.elapsed().as_nanos() as i64);
    let skew_ms = || now() / 1_000_000 - unix_ms();
    // By less than that no such answer is wrong by more.
    let ntp = skew_ms().unsigned_abs() > BIG_STEP.as_millis() as u64 && stop_ntp();
    let (time, skew_ms) = (now(), skew_ms());
    let ts = libc::timespec {
        tv_sec: time.div_euclid(1_000_000_000) as _,
        tv_nsec: time.rem_euclid(1_000_000_000) as _,
    };
    // SAFETY: valid timespec.
    let set = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
    let error = std::io::Error::last_os_error();
    if ntp {
        start_ntp();
    }
    if set < 0 {
        return Err(format!("clock_settime: {error}"));
    }
    log!("clock: stepped by {skew_ms} ms");
    Ok(())
}

/// Stops [`NTP_UNIT`]. Returns whether it ran, and is to be started again.
fn stop_ntp() -> bool {
    if !UnitState::get(NTP_UNIT).is_ok_and(|u| u.active == "active" || u.active == "activating") {
        return false;
    }
    if let Err(e) = check(&["systemctl", "stop", NTP_UNIT], NTP_STOP) {
        log!("{e}");
    }
    true
}

fn start_ntp() {
    // It starts with the clock no earlier than this file's time, which is too late if the clock
    // was ahead. Without the file it takes any time.
    let noted = std::fs::metadata(NTP_CLOCK).and_then(|m| m.modified());
    if noted.is_ok_and(|t| t > std::time::SystemTime::now()) {
        let _ = std::fs::remove_file(NTP_CLOCK);
    }
    // Wakes in quick succession do not count towards its start limit either.
    let _ = run(&["systemctl", "reset-failed", NTP_UNIT], SYSTEMCTL);
    if let Err(e) = check(&["systemctl", "start", "--no-block", NTP_UNIT], SYSTEMCTL) {
        log!("{e}");
    }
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

#[derive(Clone, Debug, PartialEq)]
struct UnitState {
    load: String,
    active: String,
    sub: String,
    main_pid: String,
    restarts: String,
    /// systemd's id of this start. It stays that of the last one if a start never began, as a
    /// unit that it needs failed or a condition is not met.
    invocation: String,
}

impl UnitState {
    fn get(unit: &str) -> Result<Self, String> {
        let out = check(
            &[
                "systemctl",
                "show",
                "--property=LoadState,ActiveState,SubState,MainPID,NRestarts,InvocationID",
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
            load: get("LoadState"),
            active: get("ActiveState"),
            sub: get("SubState"),
            main_pid: get("MainPID"),
            restarts: get("NRestarts"),
            invocation: get("InvocationID"),
        })
    }

    fn running(&self) -> bool {
        self.active == "active" && self.sub == "running"
    }

    /// Which start of the unit this is: another has another pid, or comes after a restart.
    fn start(&self) -> String {
        format!("{} {}", self.main_pid, self.restarts)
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

/// A restart of `unit`, which was as `before` until then.
struct Restart {
    unit: &'static str,
    before: UnitState,
    /// By the clock that only ever runs on: the other one is set at a wake, maybe back.
    at: Duration,
}

impl Restart {
    fn now(unit: &'static str, before: UnitState) -> Self {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid timespec to write to.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        let at = Duration::new(ts.tv_sec as _, ts.tv_nsec as _);
        Self { unit, before, at }
    }

    /// Failure message with the tail of what the journal has of the unit since the restart
    /// (caller redacts), which ended up as `now`.
    fn failed(&self, now: &UnitState, what: &str) -> String {
        let journal = match cmd::run(
            &[
                "journalctl",
                "--boot",
                "--unit",
                self.unit,
                "--lines=40",
                // What is too long for `run` is cut at its end: that is the oldest then.
                "--reverse",
                "--no-pager",
                "--output=json",
                "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID,_SYSTEMD_INVOCATION_ID",
            ],
            SYSTEMCTL,
        ) {
            Ok(o) => self.tail(now, &o.stdout),
            Err(e) => format!("(journal unavailable: {e})"),
        };
        format!("{what}; journal tail:\n{journal}")
    }

    /// The lines of `json` (newest first) that are from the restart or later, oldest first, and
    /// not from the program that it stopped: the secrets of that are not known here.
    ///
    /// journald does not know the invocation of a process that is gone when it gets to its
    /// line. So such a line counts, unless it is from the old main process. What could
    /// still be taken for the new start's: the last few ms of another old process, and a start
    /// that systemd made by itself just before the restart.
    fn tail(&self, now: &UnitState, json: &str) -> String {
        let began = !now.invocation.is_empty() && now.invocation != self.before.invocation;
        let line = |line: &str| {
            let line: serde_json::Value = serde_json::from_str(line).ok()?;
            let get = |k: &str| line[k].as_str().unwrap_or_default();
            let at = Duration::from_micros(get("__MONOTONIC_TIMESTAMP").parse().ok()?);
            let since = at.checked_sub(self.at)?;
            let (pid, invocation) = (get("_PID"), get("_SYSTEMD_INVOCATION_ID"));
            let old = pid == self.before.main_pid
                || !invocation.is_empty() && invocation == self.before.invocation;
            if pid != "1" && (!began || old) {
                return None;
            }
            let message = match &line["MESSAGE"] {
                serde_json::Value::String(s) => s.clone(),
                // Not only text, as with colours.
                serde_json::Value::Array(bytes) => {
                    let byte = |b: &serde_json::Value| b.as_u64().and_then(|b| b.try_into().ok());
                    let bytes: Vec<u8> = bytes.iter().filter_map(byte).collect();
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    text.replace(|c: char| c.is_control() && c != '\n', "")
                }
                _ => "(over 4 KiB)".into(),
            };
            Some(format!(
                "+{:.3}s {}[{pid}]: {message}\n",
                since.as_secs_f64(),
                get("SYSLOG_IDENTIFIER"),
            ))
        };
        let lines: Vec<String> = json.lines().filter_map(line).collect();
        lines.into_iter().rev().collect()
    }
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
            load: "loaded".into(),
            active: active.into(),
            sub: if active == "active" {
                "running"
            } else {
                "dead"
            }
            .into(),
            main_pid: main_pid.into(),
            restarts: restarts.into(),
            invocation: "1f".into(),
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
        let file = |process: &str, expires_ms| AcceptedFile {
            text: format!("{process} {expires_ms:?}"),
            pid: "7".into(),
            expires_ms,
        };
        let new = file("this boot", Some(9000));
        assert!(new.accepts("7", None, 3999));
        assert!(!new.accepts("8", None, 3999), "another's pid");
        assert!(!new.accepts("7", None, 9000), "expired");
        assert!(!new.accepts("7", None, 4000), "expires within 5 s");
        assert!(!file("this boot", None).accepts("7", None, 1), "no time");
        // The same pid as before the start, as after another boot.
        assert!(!new.accepts("7", Some(&new), 1), "left behind");
        let before = file("another boot", Some(9000));
        assert!(new.accepts("7", Some(&before), 1), "written again");
    }

    #[test]
    fn a_start_on_trial_has_to_run_still() {
        let good = unit("active", "7", "0");
        let noted = || Some(good.start());
        assert!(!ended_early(None, &unit("failed", "0", "0")));
        assert!(!ended_early(noted(), &good));
        for now in [
            unit("active", "8", "0"),
            unit("active", "7", "1"),
            unit("inactive", "7", "0"),
        ] {
            assert!(ended_early(noted(), &now), "{now:?}");
        }
    }

    #[test]
    fn a_journal_tail_has_nothing_of_the_start_before() {
        let restart = Restart {
            unit: BOOTSTRAP_UNIT,
            before: unit("active", "7", "0"),
            at: Duration::from_secs(100),
        };
        let line = |ms: u64, pid: &str, invocation: &str, message: &str| {
            format!(
                r#"{{"__MONOTONIC_TIMESTAMP":"{ms}000","_PID":"{pid}","SYSLOG_IDENTIFIER":"x",{invocation}"MESSAGE":{message}}}"#
            )
        };
        let (old, new) = (
            r#""_SYSTEMD_INVOCATION_ID":"1f","#,
            r#""_SYSTEMD_INVOCATION_ID":"2f","#,
        );
        let json = [
            line(100_500, "9", new, "null"),
            line(100_400, "9", new, r#"[27,91,49,109,104,105,255]"#),
            line(100_300, "9", "", r#""ended at once""#),
            line(100_200, "1", "", r#""Stopped.""#),
            line(100_100, "7", "", r#""its last word""#),
            line(100_100, "8", old, r#""its child's""#),
            line(99_900, "9", "", r#""long ago""#),
            line(99_900, "1", "", r#""Started.""#),
            r#"{"cut"#.into(),
        ]
        .join("\n");
        let mut now = unit("failed", "0", "0");
        let systemds = "+0.200s x[1]: Stopped.\n";
        assert_eq!(restart.tail(&now, &json), systemds, "never began");
        now.invocation.clear();
        assert_eq!(restart.tail(&now, &json), systemds, "nor is it known");
        now.invocation = "2f".into();
        let all = format!(
            "{systemds}+0.300s x[9]: ended at once\n+0.400s x[9]: [1mhi\u{fffd}\n\
             +0.500s x[9]: (over 4 KiB)\n"
        );
        assert_eq!(restart.tail(&now, &json), all);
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
    fn what_amp_writes_is_read_in_any_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let read = || AcceptedFile::read(&path).map(|f| (f.pid, f.expires_ms));
        assert_eq!(read(), None);
        let pid = |expires_ms| Some(("932".to_owned(), expires_ms));
        for (text, file) in [
            (
                r#"{"pid":932,"processIdentity":"linux:b:51","credentialExpiresAt":17}"#,
                pid(Some(17)),
            ),
            (
                "{\n  \"credentialExpiresAt\" : 17,\n  \"pid\" : 932\n}\n",
                pid(Some(17)),
            ),
            (r#"{"parent":{"pid":1},"pid":932}"#, pid(None)),
            (r#"{"pid":932,"credentialExpiresAt":null}"#, pid(None)),
            (r#"{"pid":932,"credentialExpiresAt":"17"}"#, pid(None)),
            (r#"{"pid":"932"}"#, None),
            (r#"{"pid":93"#, None),
            ("932", None),
            ("", None),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(read(), file, "{text}");
        }
    }

    /// Nor is it new if it was only touched or copied meanwhile.
    #[test]
    fn a_file_left_behind_and_touched_is_still_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let (path, copy) = (dir.path().join("f"), dir.path().join("copy"));
        std::fs::write(&path, r#"{"pid":932,"processIdentity":"linux:b:51"}"#).unwrap();
        let stale = AcceptedFile::read(&path);
        assert!(stale.is_some());
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(AcceptedFile::read(&path), stale);
        std::fs::copy(&path, &copy).unwrap();
        assert_eq!(AcceptedFile::read(&copy), stale);
    }

    /// Whatever the orb's user puts in its place is read at once, or not at all.
    #[test]
    fn nothing_in_its_place_makes_the_read_wait() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let (path, good) = (dir.path().join("f"), dir.path().join("good"));
        let amps = r#"{"pid":7,"credentialExpiresAt":17}"#;
        std::fs::write(&good, amps).unwrap();
        let read = |what: &str| {
            let began = Instant::now();
            let got = AcceptedFile::read(&path);
            assert!(began.elapsed() < Duration::from_secs(1), "{what}");
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&path);
            got
        };
        std::fs::create_dir(&path).unwrap();
        assert_eq!(read("a directory"), None);
        let huge = std::fs::File::create(&path).unwrap();
        huge.set_len(1 << 42).unwrap();
        assert_eq!(read("a huge file"), None);
        std::fs::write(&path, [amps.as_bytes(), &[0xff; 9]].concat()).unwrap();
        assert_eq!(read("not UTF-8"), None);
        symlink(&good, &path).unwrap();
        assert_eq!(read("a link to a good one"), None);
        symlink(&path, &path).unwrap();
        assert_eq!(read("a link to itself"), None);
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(read("a pipe that nobody writes to"), None);
        let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(read("a socket"), None);
        // A lease that is never given up: an open that waits takes 45 s.
        std::fs::write(&path, amps).unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: SIGIO would end the test; the descriptor is open.
        unsafe {
            libc::signal(libc::SIGIO, libc::SIG_IGN);
            let lease = libc::fcntl(held.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK);
            assert_eq!(lease, 0);
        }
        assert_eq!(read("a lease"), None);
        drop(held);
        std::fs::write(&path, amps).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read("read-only").is_some());
    }

    #[test]
    fn a_look_that_hangs_is_given_up_and_is_the_only_one() {
        static LOOKS: Looks = Looks(AtomicBool::new(false));
        assert_eq!(LOOKS.look(|| 1), Some(1));
        let (answer, server) = mpsc::channel::<()>();
        let began = Instant::now();
        assert_eq!(LOOKS.look(move || server.recv().is_ok()), None);
        assert!(began.elapsed() < LOOK_LIMIT * 2);
        for _ in 0..100 {
            assert_eq!(LOOKS.look(|| -> u8 { panic!("a second one") }), None);
        }
        assert!(began.elapsed() < LOOK_LIMIT * 2);
        // The server is back.
        answer.send(()).unwrap();
        while LOOKS.0.load(Ordering::SeqCst) {
            std::thread::sleep(LOOK);
        }
        assert_eq!(LOOKS.look(|| 2), Some(2));
    }
}
