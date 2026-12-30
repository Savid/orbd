//! The Boat executor: durable acceptance, execution and terminal receipts, in the
//! coordinator process with its own store.
//!
//! A delivery is accepted once its receipt (command, orb, sealed guest env, pinned
//! deadlines) is committed; completion is reported until acknowledged and survives a
//! restart, which re-runs every unfinished operation. Operations of one orb run one at
//! a time. Every step reads the sandbox's state from Boat before it acts, so a re-run
//! continues where the last attempt stopped:
//!
//! * The orb's sandbox is found by its recorded id, else by its labels (a create whose
//!   response was lost); a create sends an idempotency key, so a retry cannot make a
//!   second sandbox either.
//! * Spawn records how it starts the sandbox (create or resume) before acting, so a
//!   re-run that finds it running reports that start, not `AlreadyRunning`.
//! * An orb whose sandbox has run is never given an empty one: when that sandbox or its
//!   disk is gone, its spawn is refused.
//!
//! Boat may say in passing that a sandbox does not exist, or is in error, while it runs: that
//! is believed only after some time, and taken back ([`Look`]).
//!
//! [`Executor::watch`] looks for sandboxes that Boat stopped by itself, and for those that
//! appear or run after their orb was deleted or paused.

use super::api::{ApiError, Client, CreateSandbox, Sandbox};
use crate::backend::{
    BackendEvent, CommandDelivery, CommandSecrets, LogChunk, LogStream, ObservedOrb,
    OperationStatus,
};
use crate::coordinator::db::Db;
use crate::model::{
    Action, ActionResult, Command, CommandFailure, CommandKey, CommandOutcome, ExecutionTarget,
    FailureCode, Location, OperationId, OrbDefinition, OrbId, OrbState, ProcessDisposition,
    SnapshotDisposition, StableOrbState, StartKind, unix_ms_now,
};
use crate::secrets::{PermittedGuestEnv, SecretKey, env_file, redact};
use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

const SCHEMA_VERSION: i64 = 2;
const SCHEMA: &str = r#"
CREATE TABLE receipts (
    operation_id TEXT PRIMARY KEY,
    orb_id TEXT NOT NULL,
    command_json TEXT NOT NULL,
    orb_json TEXT NOT NULL,
    location_json TEXT NOT NULL,
    -- The coordinator knows of a disk of the orb.
    orb_exists INTEGER NOT NULL,
    -- Spawn only: the guest env, sealed with the coordinator's key (aad = operation id).
    sealed_env BLOB,
    work_deadline_ms INTEGER NOT NULL,
    cleanup_deadline_ms INTEGER NOT NULL,
    -- Spawn: how this operation started the sandbox, recorded before it acted.
    start_json TEXT,
    outcome_json TEXT,
    accepted_ms INTEGER NOT NULL,
    acked_ms INTEGER
);
-- Operations cancelled before acceptance; a later delivery of one is refused.
CREATE TABLE tombstones (
    operation_id TEXT PRIMARY KEY,
    created_ms INTEGER NOT NULL
);
-- Each orb's sandbox. `incarnation` counts sandboxes that Boat gave up before they ran, and
-- is part of the labels and idempotency key of its create; `sandbox_id` is bound once Boat
-- returned it. `asked_ms`: when a create was last sent that may have made one whose id is
-- not known. `unused`: proof that no sandbox of the orb has files of it, as this store saw that
-- there was none, asked for each since, and saw none run. `asleep`: it was stopped when last
-- seen, and not started since. `stop_owed`: it is to be stopped should it run, as a pause ended
-- without finding it, or without asking, or a spawn failed before it ran.
-- The location and generation are the last command's.
CREATE TABLE sandboxes (
    orb_id TEXT PRIMARY KEY,
    incarnation INTEGER NOT NULL,
    sandbox_id TEXT,
    asked_ms INTEGER,
    unused INTEGER NOT NULL DEFAULT 0,
    asleep INTEGER NOT NULL DEFAULT 0,
    stop_owed INTEGER NOT NULL DEFAULT 0,
    location_json TEXT,
    generation INTEGER,
    deleted_ms INTEGER
);
-- Sandboxes that another took the place of because Boat said that they do not exist. Boat may say
-- so in passing: one that runs after all is stopped.
CREATE TABLE replaced (
    sandbox_id TEXT PRIMARY KEY,
    orb_id TEXT NOT NULL,
    replaced_ms INTEGER NOT NULL
);
"#;

/// The accounts at Boat in which a sandbox of the orb was made, or a create sent ("" until it is
/// known, as a key may not ask: [`Executor::saw`] tells it). Boat says of a sandbox of another
/// account that it does not exist, so that is believed only if this is the key's account and no
/// other.
const MAKERS: &str = "CREATE TABLE IF NOT EXISTS makers (
    orb_id TEXT NOT NULL,
    account TEXT NOT NULL,
    PRIMARY KEY (orb_id, account)
)";

/// Polling interval for sandbox state.
const POLL: Duration = Duration::from_secs(2);
/// A stop Boat has not acted on is sent again after this long.
const STOP_RESEND: Duration = Duration::from_secs(30);
/// How often sandboxes that should run, and the API itself, are looked at; and how often
/// while the API is down.
const WATCH: Duration = Duration::from_secs(30);
const WATCH_DOWN: Duration = Duration::from_secs(10);
/// An orb is taken for stopped once its sandbox was missing or in error for this long, at so
/// many looks. Boat repairs some errors by itself.
const DOUBTED: Duration = Duration::from_secs(5 * 60);
const DOUBTED_LOOKS: u32 = 5;
/// A command does not wait that long: it asks again for this long after a missing sandbox, and
/// for one in error, which a resume takes back to its last snapshot.
const MISSING_WAIT: Duration = Duration::from_secs(20);
const ERROR_WAIT: Duration = Duration::from_secs(60);
/// How long a command goes on asking Boat for what it can do without: to keep a sandbox that
/// runs, and to look at one that was stopped when last seen.
const SPARE_WAIT: Duration = Duration::from_secs(15);
/// A create whose answer was lost has made its sandbox by then, or never does.
const CREATE_SETTLED: Duration = Duration::from_secs(10 * 60);
/// How long a sandbox that was replaced as missing is looked for.
const REPLACED_WATCH: Duration = Duration::from_secs(3600);
/// How long new orbs avoid Boat after it refused a start and named no wait. A refused
/// start costs nothing, so the first start after this only probes.
const START_REFUSED_BACKOFF: Duration = Duration::from_secs(15 * 60);
/// The longest wait orbd takes from Boat (its longest window is a day).
const START_REFUSED_MAX: Duration = Duration::from_secs(24 * 3600);
/// Acknowledged receipts and tombstones are kept this long.
const RETAIN_MS: u64 = 3_600_000;

const ENV_PATH: &str = "/home/user/.config/amp/orbd-bootstrap.env";
/// Boat's base machine has no Amp CLI: install it as Amp's Boat example does, and
/// link it where Amp expects it.
const INSTALL_AMP: &str = r#"set -eu
chmod 600 /home/user/.config/amp/orbd-bootstrap.env
export PATH="$HOME/.local/bin:$HOME/.amp/bin:$PATH"
if ! command -v amp >/dev/null 2>&1; then
  curl -fsSL https://ampcode.com/install.sh | bash
fi
if [ ! -e /usr/local/bin/amp ]; then
  sudo -n ln -sf "$(command -v amp)" /usr/local/bin/amp || true
fi
amp --version
"#;
/// (Re)starts `amp orb bootstrap` as the one unit of that name, so that there are never two:
/// after a quick resume Boat hands back the same machine with its programs running. On a new
/// boot amp-headless.service (enabled by the first bootstrap) comes up with the credentials
/// from before the stop, and a bootstrap leaves a running one alone, so it is stopped first.
/// Boat starts enabled services some seconds after `ready`, so that is waited for.
/// The credentials reach the unit from the env file, never a command line. May run twice.
///
/// Prints `new boot` if the operation `@OP@` is the first to get a bootstrap to stay up on
/// this boot, else `same boot`; fails with the unit's journal unless it stays up for 5 s (it
/// never exits on success). `/etc/boat-exact-stop` makes Boat's own stops exact.
const START_BOOTSTRAP: &str = r#"sudo -n bash -c "$(cat <<'ORBD'
unit=orbd-amp-bootstrap.service
headless=amp-headless.service
exec 9>/run/orbd-amp-bootstrap.lock
flock 9
touch /etc/boat-exact-stop
booted=$(cat /run/orbd-booted 2>/dev/null)
if [ -z "$booted" ]; then
  if [ ! -e /run/orbd-headless-came ] && systemctl is-enabled --quiet "$headless" 2>/dev/null; then
    for _ in $(seq 60); do
      [ "$(systemctl is-active "$headless")" = inactive ] || break
      sleep 1
    done
  fi
  touch /run/orbd-headless-came
  systemctl stop "$headless" 2>/dev/null
fi
systemctl stop "$unit" 2>/dev/null
systemctl reset-failed "$unit" 2>/dev/null
systemd-run --quiet --unit="$unit" --uid=user --gid=user \
  --property=WorkingDirectory=/home/user \
  --property=EnvironmentFile=/home/user/.config/amp/orbd-bootstrap.env \
  --property=Restart=on-failure --property=TimeoutStopSec=10 \
  /bin/bash -lc 'export PATH="$HOME/.local/bin:$HOME/.amp/bin:$PATH"; exec amp orb bootstrap' 9>&- || exit 1
for _ in 1 2 3 4 5; do
  sleep 1
  if ! systemctl is-active --quiet "$unit" ||
    [ "$(systemctl show --property=NRestarts --value "$unit")" != 0 ]; then
    journalctl --unit="$unit" --lines=20 --output=cat --no-pager
    exit 1
  fi
done
[ -n "$booted" ] || echo @OP@ >/run/orbd-booted
case "$booted" in
'' | @OP@) echo 'new boot' ;;
*) echo 'same boot' ;;
esac
ORBD
)"
"#;

#[derive(Clone, Debug)]
struct Receipt {
    command: Command,
    orb: OrbDefinition,
    location: Location,
    orb_exists: bool,
    sealed_env: Option<Vec<u8>>,
    work_deadline_ms: u64,
    cleanup_deadline_ms: u64,
    start: Option<StartKind>,
    outcome: Option<CommandOutcome>,
    acked: bool,
}

#[derive(Debug)]
struct Binding {
    incarnation: u64,
    sandbox_id: Option<String>,
    asked_ms: Option<u64>,
    unused: bool,
    asleep: bool,
    deleted: bool,
}

impl Binding {
    /// Whether the orb may have files in a sandbox, `found` being the one that Boat has. It has
    /// if the coordinator knows of a disk: this store may be an old copy. Else only the store's
    /// own proof says no, and not what it does not know, which it may have lost.
    fn had_disk(&self, r: &Receipt, found: Option<&Sandbox>) -> bool {
        r.orb_exists || (!self.unused && (self.sandbox_id.is_some() || found.is_some()))
    }

    /// Whether Boat may have a sandbox of the orb.
    fn may_exist(&self, r: &Receipt) -> bool {
        r.orb_exists || self.sandbox_id.is_some() || self.asked_ms.is_some() || !self.unused
    }
}

fn js<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializes")
}

fn parse<T: for<'de> serde::Deserialize<'de>>(s: &str) -> anyhow::Result<T> {
    serde_json::from_str(s).context("corrupt boat receipt")
}

fn get_receipt(c: &Connection, op: OperationId) -> anyhow::Result<Option<Receipt>> {
    let row = c
        .query_row(
            "SELECT command_json, orb_json, sealed_env, work_deadline_ms, cleanup_deadline_ms,
                    start_json, outcome_json, acked_ms, location_json, orb_exists
             FROM receipts WHERE operation_id = ?1",
            [op.to_string()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, bool>(9)?,
                ))
            },
        )
        .optional()?;
    let Some((
        command,
        orb,
        sealed_env,
        work,
        cleanup,
        start,
        outcome,
        acked,
        location,
        orb_exists,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(Receipt {
        command: parse(&command)?,
        orb: parse(&orb)?,
        location: parse(&location)?,
        orb_exists,
        sealed_env,
        work_deadline_ms: work as u64,
        cleanup_deadline_ms: cleanup as u64,
        start: start.as_deref().map(parse).transpose()?,
        outcome: outcome.as_deref().map(parse).transpose()?,
        acked: acked.is_some(),
    }))
}

fn tombstoned(c: &Connection, op: OperationId) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM tombstones WHERE operation_id = ?1)",
        [op.to_string()],
        |r| r.get(0),
    )
}

/// The orb's sandbox row, created on first use.
fn binding(c: &Connection, orb: OrbId) -> rusqlite::Result<Binding> {
    c.execute(
        "INSERT OR IGNORE INTO sandboxes (orb_id, incarnation) VALUES (?1, 0)",
        [orb.to_string()],
    )?;
    c.query_row(
        "SELECT incarnation, sandbox_id, asked_ms, unused, asleep, deleted_ms
         FROM sandboxes
         WHERE orb_id = ?1",
        [orb.to_string()],
        |r| {
            Ok(Binding {
                incarnation: r.get::<_, i64>(0)? as u64,
                sandbox_id: r.get(1)?,
                asked_ms: r.get::<_, Option<i64>>(2)?.map(|ms| ms as u64),
                unused: r.get(3)?,
                asleep: r.get(4)?,
                deleted: r.get::<_, Option<i64>>(5)?.is_some(),
            })
        },
    )
}

fn made_by(c: &Connection, orb: OrbId, account: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO makers (orb_id, account) VALUES (?1, ?2)",
        [&orb.to_string(), account],
    )?;
    Ok(())
}

/// Whether a create that was sent then has made its sandbox by now, or never does.
fn settled(asked_ms: u64) -> bool {
    unix_ms_now().saturating_sub(asked_ms) as u128 >= CREATE_SETTLED.as_millis()
}

fn instant_at(unix_ms: u64) -> Instant {
    let now_ms = unix_ms_now();
    let now = Instant::now();
    if unix_ms >= now_ms {
        now + Duration::from_millis(unix_ms - now_ms)
    } else {
        now.checked_sub(Duration::from_millis(now_ms - unix_ms))
            .unwrap_or(now)
    }
}

/// Why an operation stopped before producing its own result.
enum Stop {
    /// Cancelled or past its work deadline.
    Interrupted,
    /// A Boat call failed for good; the result is this failure with the observed state.
    Failed(CommandFailure),
    /// Local failure (store); the operation stays unfinished and re-runs after restart.
    Fatal(anyhow::Error),
}

impl From<anyhow::Error> for Stop {
    fn from(e: anyhow::Error) -> Self {
        Self::Fatal(e)
    }
}

fn failed(code: FailureCode, message: impl Into<String>) -> Stop {
    Stop::Failed(CommandFailure {
        code,
        message: message.into(),
    })
}

/// "3h 12m", "4m", "30s".
fn human(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s % 3600 / 60) {
        (0, 0) => format!("{s}s"),
        (0, m) => format!("{m}m"),
        (h, 0) => format!("{h}h"),
        (h, m) => format!("{h}h {m}m"),
    }
}

/// Set while Boat refuses sandbox starts (a full quota, an empty wallet, no right to them):
/// new orbs are placed elsewhere.
struct StartsRefused {
    until: Instant,
    reason: String,
}

fn api_failure(what: &str, e: &ApiError) -> CommandFailure {
    let code = match e.status() {
        Some(402 | 429) => FailureCode::QuotaExceeded,
        // It refuses the key, not an orb.
        Some(401 | 403) => FailureCode::BackendUnavailable,
        Some(s) if s >= 500 => FailureCode::BackendUnavailable,
        None => FailureCode::BackendUnavailable,
        Some(_) => FailureCode::BackendFailure,
    };
    CommandFailure {
        code,
        message: format!("{what}: {e}"),
    }
}

fn stopped(reason: impl Into<String>) -> OrbState {
    OrbState::known(StableOrbState::DiskOnlyStopped {
        reason: reason.into(),
    })
}

/// Boat has run this sandbox, so that it has files of the orb.
fn has_run(sb: &Sandbox) -> bool {
    matches!(
        sb.state.as_str(),
        "ready" | "idle" | "running" | "archiving" | "archived"
    )
}

/// What a sandbox's Boat state means for the orb. `had_disk`: the orb has files in it. One
/// that does not run holds no capacity, whatever became of it.
fn observed(sb: Option<&Sandbox>, had_disk: bool) -> OrbState {
    let gone = || match had_disk {
        true => stopped("its Boat sandbox no longer exists"),
        false => OrbState::known(StableOrbState::Uncreated),
    };
    let Some(sb) = sb else {
        return gone();
    };
    let why = sb.error.as_deref().unwrap_or("no reason given");
    match sb.state.as_str() {
        "archived" if sb.data_expired_at.is_some() => {
            stopped("Boat deleted the disk of its stopped sandbox")
        }
        "archived" => stopped("Boat sandbox stopped: disk kept, processes lost"),
        "cancelled" => gone(),
        "error" if had_disk => stopped(format!("Boat sandbox {} failed: {why}", sb.id)),
        "error" => OrbState::Faulted {
            last_known: StableOrbState::Uncreated,
            reason: format!("Boat sandbox {} failed: {why}", sb.id),
            never_ran: true,
        },
        // On its way, or lost there. Its stop is owed ([`Executor::owe_stop_unused`]).
        _ if !had_disk && !has_run(sb) => OrbState::Faulted {
            last_known: StableOrbState::Uncreated,
            reason: format!("Boat sandbox {} has not started ({})", sb.id, sb.state),
            never_ran: false,
        },
        _ => OrbState::known(StableOrbState::Running),
    }
}

/// The newest sandbox of those of one orb, from its incarnation `from` on, and which it is.
fn newest(found: Vec<Sandbox>, from: u64) -> Option<(u64, Sandbox)> {
    let which = |sb: &Sandbox| sb.label(DISK_LABEL)?.parse().ok();
    let all = found.into_iter().filter(|sb| sb.state != "cancelled");
    let all = all.map(|sb| (which(&sb).unwrap_or(0), sb));
    all.filter(|(n, _)| *n >= from).max_by_key(|(n, _)| *n)
}

/// What the looks at an orb's sandbox since its last operation came to.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Look {
    /// It ran, and the core was told.
    Runs,
    /// Boat stopped it, and the core was told.
    Stopped,
    /// It is missing or in error, in so many looks. `told`: for so long that the core was told
    /// it stopped.
    Doubted {
        since: Instant,
        looks: u32,
        told: bool,
    },
}

impl Look {
    /// After one more look, at `sb`; and whether the core is to hear its state now.
    fn next(last: Option<Self>, sb: Option<&Sandbox>, now: Instant) -> (Option<Self>, bool) {
        match sb.map(|sb| sb.state.as_str()) {
            Some("ready" | "idle" | "running") => (Some(Self::Runs), last != Some(Self::Runs)),
            Some("archived") => (Some(Self::Stopped), last != Some(Self::Stopped)),
            None | Some("error" | "cancelled") => {
                let (since, looks, told) = match last {
                    Some(Self::Doubted { since, looks, told }) => (since, looks + 1, told),
                    _ => (now, 1, false),
                };
                let sure = looks >= DOUBTED_LOOKS && now - since >= DOUBTED;
                let doubted = Self::Doubted {
                    since,
                    looks,
                    told: told || sure,
                };
                (Some(doubted), sure && !told)
            }
            // On its way to one of the others.
            Some(_) => (last, false),
        }
    }
}

fn tail(stdout: &str, stderr: &str) -> String {
    let all = format!("{}\n{}", stdout.trim_end(), stderr.trim_end());
    let lines: Vec<&str> = all.trim().lines().collect();
    lines[lines.len().saturating_sub(20)..].join("\n")
}

/// One running operation.
struct Ctx {
    key: CommandKey,
    amp_orb_id: String,
    work_deadline: Instant,
    cleanup_deadline: Instant,
    cancel: CancellationToken,
    events: UnboundedSender<BackendEvent>,
    log_seq: AtomicU64,
}

impl Ctx {
    async fn bounded<T>(&self, f: impl Future<Output = T>) -> Result<T, Stop> {
        tokio::select! {
            _ = self.cancel.cancelled() => Err(Stop::Interrupted),
            _ = tokio::time::sleep_until(self.work_deadline.into()) => Err(Stop::Interrupted),
            v = f => Ok(v),
        }
    }

    async fn sleep(&self, d: Duration) -> Result<(), Stop> {
        self.bounded(tokio::time::sleep(d)).await
    }

    fn remaining(&self) -> Duration {
        self.work_deadline.saturating_duration_since(Instant::now())
    }

    fn remaining_secs(&self) -> u64 {
        self.remaining().as_secs()
    }

    /// [`SPARE_WAIT`], or less where that would leave too little for the rest.
    fn spare_wait(&self) -> Duration {
        crate::wait(SPARE_WAIT).min(self.remaining() / 4)
    }

    /// The orb's files are gone: refuses to start it empty in their place.
    fn gone(&self, what: &str) -> Stop {
        failed(
            FailureCode::BackendUnavailable,
            format!(
                "{what}, and the orb's files with it: not starting an empty orb in its place. \
                 If they are not to be had back, `orbd orb delete --force {}`; its thread's \
                 next message then starts a new orb",
                self.amp_orb_id
            ),
        )
    }

    /// A line for Amp's setup log.
    fn log(&self, line: &str) {
        tracing::info!(operation = %self.key.operation_id, orb = %self.key.orb_id, "{line}");
        let _ = self.events.send(BackendEvent::Log {
            key: self.key,
            chunk: LogChunk {
                seq: self.log_seq.fetch_add(1, Ordering::Relaxed),
                stream: LogStream::Stdout,
                data: bytes::Bytes::from(format!("{line}\n")),
                dropped_before: 0,
            },
        });
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Finished {
    result: Result<ActionResult, CommandFailure>,
    observed: OrbState,
    processes: ProcessDisposition,
}

pub struct Executor {
    db: Db,
    api: Client,
    key: Arc<SecretKey>,
    auto_stop_secs: Option<u64>,
    events: UnboundedSender<BackendEvent>,
    /// Operations being executed, with their cancellation.
    running: Mutex<HashMap<OperationId, CancellationToken>>,
    orb_locks: Mutex<HashMap<OrbId, Arc<tokio::sync::Mutex<()>>>>,
    /// By Boat size, or for all of them ("").
    starts_refused: Mutex<BTreeMap<String, StartsRefused>>,
    looks: Mutex<HashMap<OrbId, Look>>,
    /// The key's account, once asked for.
    account: tokio::sync::OnceCell<Option<String>>,
}

impl Executor {
    pub fn open(
        path: &std::path::Path,
        api: Client,
        key: Arc<SecretKey>,
        auto_stop_secs: Option<u64>,
        events: UnboundedSender<BackendEvent>,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            db: Db::open_with(path, SCHEMA, SCHEMA_VERSION, MAKERS)?,
            api,
            key,
            auto_stop_secs,
            events,
            running: Mutex::default(),
            orb_locks: Mutex::default(),
            starts_refused: Mutex::default(),
            looks: Mutex::default(),
            account: Default::default(),
        }))
    }

    /// Why Boat cannot start a sandbox of `size` now, as far as is known.
    pub fn starts_refused(&self, size: &str) -> Option<String> {
        let all = self.refused();
        let mut of = all.iter().filter(|(s, _)| s.is_empty() || s == size);
        of.next().map(|(_, why)| why.clone())
    }

    /// The same for every size.
    pub fn refusals(&self) -> Vec<String> {
        self.refused().into_iter().map(|(_, why)| why).collect()
    }

    /// Why, by size; first what holds for all of them ("").
    fn refused(&self) -> Vec<(String, String)> {
        if let Some(why) = self.api.down() {
            return vec![(String::new(), why)];
        }
        let mut g = lock(&self.starts_refused);
        let now = Instant::now();
        g.retain(|_, r| r.until > now);
        let why = |r: &StartsRefused| {
            let left = human(r.until - now);
            format!("{}, for about {left} more", r.reason)
        };
        g.iter().map(|(size, r)| (size.clone(), why(r))).collect()
    }

    /// Runs a call that starts a sandbox (create or resume). When the account may start
    /// none for a while (or none of this size), new orbs avoid Boat until then, and the
    /// failure says so.
    async fn start_call<T, F, Fut>(
        &self,
        ctx: &Ctx,
        what: &str,
        size: &str,
        f: F,
    ) -> Result<Result<T, ApiError>, Stop>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, ApiError>>,
    {
        let e = match self.retrying(ctx, f).await? {
            Ok(v) => {
                let mut refused = lock(&self.starts_refused);
                refused.remove("");
                refused.remove(size);
                return Ok(Ok(v));
            }
            Err(e) => e,
        };
        let status = e.status();
        // Refused by `requireDiskRetention`, for whatever it says of it.
        let no_disk = status == Some(409)
            && (e.code() == "snapshots_disabled" || e.to_string().contains("retention"));
        let trial = e.code() == "trial_auto_stop_required";
        if !matches!(status, Some(402 | 403 | 429)) && !no_disk && !trial {
            return Ok(Err(e));
        }
        let wait = e
            .retry_after()
            .unwrap_or(START_REFUSED_BACKOFF)
            .clamp(Duration::from_secs(1), START_REFUSED_MAX);
        // `machine_class_plan_required`, `trial_machine_class_not_allowed`.
        let of_size = status == Some(403) && e.code().contains("machine_class");
        let reason = if e.code() == "rate_limited" {
            format!("Boat's sandbox start quota is full ({e})")
        } else if status == Some(402) {
            format!("Boat's wallet does not cover a start ({e})")
        } else if of_size {
            format!("Boat's plan does not include {size} sandboxes ({e})")
        } else if no_disk {
            format!(
                "Boat's account does not keep the disks of stopped sandboxes, and with them the \
                 orbs' files ({e}): turn its snapshots on and zero data retention off"
            )
        } else if trial {
            format!("Boat's free trial wants `auto_stop_secs` between 1 and 7200 ({e})")
        } else {
            format!("Boat refuses to start sandboxes ({e})")
        };
        tracing::warn!(
            wait_secs = wait.as_secs(),
            "{reason}; new orbs avoid Boat meanwhile"
        );
        let refused = StartsRefused {
            until: Instant::now() + wait,
            reason: reason.clone(),
        };
        let of = if of_size { size } else { "" };
        lock(&self.starts_refused).insert(of.to_owned(), refused);
        Err(failed(
            FailureCode::QuotaExceeded,
            format!(
                "{what}: {reason}. It is asked again in about {}; new orbs go to other \
                 offerings until then, but this orb lives on Boat",
                human(wait)
            ),
        ))
    }

    /// Looks, for as long as the coordinator runs, for sandboxes that Boat stopped by
    /// itself (its auto-stop, a plan limit, a failed machine), whose orbs hold capacity
    /// until that is known, and for whether the API answers.
    pub fn watch(self: &Arc<Self>) {
        let this = Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(e) = this.upgrade() {
                // A few tries, so that one lost answer does not count as an outage.
                for _ in 0..3 {
                    match e.api.probe().await {
                        Err(e) if e.unanswered() => tokio::time::sleep(crate::wait(POLL)).await,
                        _ => break,
                    }
                }
                let down = e.api.down().is_some();
                if !down && let Err(err) = e.look().await {
                    tracing::warn!(error = %format!("{err:#}"), "looking at Boat's sandboxes");
                }
                drop(e);
                tokio::time::sleep(crate::wait(if down { WATCH_DOWN } else { WATCH })).await;
            }
        });
    }

    async fn look(&self) -> anyhow::Result<()> {
        self.look_for_late_creates().await?;
        self.look_for_replaced().await?;
        const WHICH: &str = "deleted_ms IS NULL AND sandbox_id IS NOT NULL
                             AND location_json IS NOT NULL";
        for orb in self.orbs_where(WHICH).await? {
            // One with an operation says itself what became of it.
            let Ok(_serial) = self.orb_lock(orb).try_lock_owned() else {
                continue;
            };
            type Row = (String, String, i64, bool, bool);
            let row: Option<Row> = self
                .row_where(
                    orb,
                    "sandbox_id, location_json, generation, stop_owed, unused",
                    WHICH,
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .await?;
            let Some((id, location, generation, stop_owed, unused)) = row else {
                continue;
            };
            let last = lock(&self.looks).get(&orb).copied();
            if last == Some(Look::Stopped) {
                continue;
            }
            let asked_ms = unix_ms_now();
            let Ok(sb) = self.api.get(&id).await else {
                continue;
            };
            if let Some(sb) = &sb {
                self.saw(orb, sb).await?;
            }
            let (next, tell) = Look::next(last, sb.as_ref(), Instant::now());
            if stop_owed && next == Some(Look::Runs) {
                tracing::warn!(%orb, sandbox = %id, "a Boat sandbox runs whose stop is owed; stopping it");
                if let Err(e) = self.api.stop(&id).await {
                    tracing::warn!(%orb, sandbox = %id, error = %e, "stopping it failed; trying again");
                }
                continue;
            }
            if let Some(next) = next {
                lock(&self.looks).insert(orb, next);
            }
            // The core knows better than `unused` of one that did not run.
            if !tell || (unused && !sb.as_ref().is_some_and(has_run)) {
                continue;
            }
            let state = observed(sb.as_ref(), true);
            tracing::info!(%orb, sandbox = %id, ?state, "Boat sandbox seen");
            self.emit(BackendEvent::OrbsObserved {
                asked_ms: Some(asked_ms),
                location: parse(&location)?,
                orbs: vec![ObservedOrb {
                    id: orb,
                    generation: generation as u64,
                    state,
                    saved: false,
                    copy: None,
                }],
            });
        }
        Ok(())
    }

    async fn orbs_where(&self, which: &'static str) -> anyhow::Result<Vec<OrbId>> {
        let ids: Vec<String> = self
            .db
            .call(move |c| {
                let mut st = c.prepare(&format!("SELECT orb_id FROM sandboxes WHERE {which}"))?;
                let rows = st.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        ids.iter().map(|id| Ok(OrbId::parse(id)?)).collect()
    }

    /// What the orb's row says if it is still one of `which`: read under the orb's lock, as an
    /// operation may have changed it since it was listed.
    async fn row_where<T: Send + 'static>(
        &self,
        orb: OrbId,
        cols: &'static str,
        which: &'static str,
        f: fn(&rusqlite::Row) -> rusqlite::Result<T>,
    ) -> anyhow::Result<Option<T>> {
        self.db
            .call(move |c| {
                let sql = format!("SELECT {cols} FROM sandboxes WHERE orb_id = ?1 AND {which}");
                Ok(c.query_row(&sql, [orb.to_string()], f).optional()?)
            })
            .await
    }

    /// Sandboxes that show up only after their orb was deleted, which are deleted too, or
    /// paused, or its spawn failed, which [`Self::look`] then stops.
    async fn look_for_late_creates(&self) -> anyhow::Result<()> {
        const WHICH: &str = "sandbox_id IS NULL AND asked_ms IS NOT NULL
                             AND (deleted_ms IS NOT NULL OR stop_owed)";
        for orb in self.orbs_where(WHICH).await? {
            let Ok(_serial) = self.orb_lock(orb).try_lock_owned() else {
                continue;
            };
            let row: Option<(i64, i64, bool)> = self
                .row_where(
                    orb,
                    "incarnation, asked_ms, deleted_ms IS NOT NULL",
                    WHICH,
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .await?;
            let Some((incarnation, asked_ms, deleted)) = row else {
                continue;
            };
            let settled = settled(asked_ms as u64)
                && match self.account().await {
                    Ok(me) => self.made_only_by(orb, me).await?,
                    Err(_) => false,
                };
            let Ok(found) = self.api.list(&of_orb(orb)).await else {
                continue;
            };
            if !deleted {
                if let Some((n, sb)) = newest(found, incarnation as u64) {
                    self.bind(orb, n, &sb.id).await?;
                } else if settled {
                    self.asked_in_vain(orb).await?;
                }
                continue;
            }
            let (came, mut all_gone) = (!found.is_empty(), true);
            for sb in found {
                tracing::warn!(%orb, sandbox = %sb.id, "deleting a Boat sandbox that showed up after its orb was deleted");
                match self.api.delete(&sb.id).await {
                    Ok(known) => all_gone &= known,
                    Err(e) => {
                        tracing::warn!(%orb, sandbox = %sb.id, error = %e, "deleting it failed; trying again");
                        all_gone = false;
                    }
                }
            }
            if (settled || came) && all_gone {
                self.asked_in_vain(orb).await?;
            }
        }
        Ok(())
    }

    /// Sandboxes that were replaced as missing: one that runs after all is stopped. It is not
    /// deleted before its orb is, as it may have run unseen.
    async fn look_for_replaced(&self) -> anyhow::Result<()> {
        let rows: Vec<(String, String)> = self
            .db
            .call(|c| {
                c.execute(
                    "DELETE FROM replaced WHERE replaced_ms < ?1",
                    [unix_ms_now().saturating_sub(REPLACED_WATCH.as_millis() as u64) as i64],
                )?;
                let mut st = c.prepare("SELECT sandbox_id, orb_id FROM replaced")?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        for (id, orb) in rows {
            let orb = OrbId::parse(&orb)?;
            let Ok(_serial) = self.orb_lock(orb).try_lock_owned() else {
                continue;
            };
            let Ok(Some(sb)) = self.api.get(&id).await else {
                continue;
            };
            match sb.state.as_str() {
                "ready" | "idle" | "running" => {
                    tracing::warn!(%orb, sandbox = %id, "a Boat sandbox that was replaced runs after all; stopping it");
                    if let Err(e) = self.api.stop(&id).await {
                        tracing::warn!(%orb, sandbox = %id, error = %e, "stopping it failed; trying again");
                    }
                }
                "archived" | "cancelled" => {
                    self.db
                        .call(move |c| {
                            c.execute("DELETE FROM replaced WHERE sandbox_id = ?1", [id])?;
                            Ok(())
                        })
                        .await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Remembers whether `sb`, the orb's sandbox, is stopped, and that it may have files of the
    /// orb once it has run.
    async fn saw(&self, orb: OrbId, sb: &Sandbox) -> anyhow::Result<()> {
        let (ran, asleep) = (has_run(sb), sb.state == "archived");
        // Of a sandbox that the key's account sees, a 404 is an answer too.
        let maker = match &sb.created_by_id {
            Some(id) => Some(id.clone()),
            None => self.account().await.ok().flatten(),
        };
        self.db
            .call(move |c| {
                if let Some(maker) = maker {
                    made_by(c, orb, &maker)?;
                    let sql = "DELETE FROM makers WHERE orb_id = ?1 AND account = ''";
                    c.execute(sql, [orb.to_string()])?;
                }
                c.execute(
                    "UPDATE sandboxes SET unused = unused AND NOT ?2, asleep = ?3
                     WHERE orb_id = ?1 AND (asleep <> ?3 OR (unused AND ?2))",
                    params![orb.to_string(), ran, asleep],
                )?;
                Ok(())
            })
            .await
    }

    fn orb_lock(&self, orb: OrbId) -> Arc<tokio::sync::Mutex<()>> {
        lock(&self.orb_locks).entry(orb).or_default().clone()
    }

    fn emit(&self, ev: BackendEvent) {
        let _ = self.events.send(ev);
    }

    fn reject(&self, key: CommandKey, code: FailureCode, message: &str) {
        self.emit(BackendEvent::Rejected {
            key,
            failure: CommandFailure {
                code,
                message: message.into(),
            },
        });
    }

    /// Startup: report results the core may not have committed, re-run the rest, of which those
    /// `cancelled` while this store could not be told only end.
    pub async fn recover(self: &Arc<Self>, cancelled: &HashSet<OperationId>) -> anyhow::Result<()> {
        let (done, open) = self
            .db
            .call(|c| {
                let mut done = Vec::new();
                let mut open = Vec::new();
                let mut stmt = c.prepare(
                    "SELECT operation_id FROM receipts WHERE acked_ms IS NULL ORDER BY accepted_ms",
                )?;
                let ops: Vec<String> = stmt
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for op in ops {
                    let op = OperationId::parse(&op)?;
                    let Some(r) = get_receipt(c, op)? else {
                        continue;
                    };
                    match r.outcome {
                        Some(o) => done.push((r.command.key(), o)),
                        None => open.push(op),
                    }
                }
                Ok((done, open))
            })
            .await?;
        tracing::info!(
            unfinished = open.len(),
            unacknowledged = done.len(),
            "boat executor recovered"
        );
        for (key, outcome) in done {
            self.emit(BackendEvent::Completed { key, outcome });
        }
        for op in open {
            let token = CancellationToken::new();
            if cancelled.contains(&op) {
                token.cancel();
            }
            self.run_with(op, token);
        }
        Ok(())
    }

    pub async fn submit(self: &Arc<Self>, d: CommandDelivery) -> anyhow::Result<()> {
        let key = d.command.key();
        let op = key.operation_id;
        let sealed = match &d.secrets {
            CommandSecrets::Bootstrap(env) => {
                Some(self.key.seal(&env.to_json(), op.to_string().as_bytes()))
            }
            CommandSecrets::None => None,
        };
        if d.command.action == Action::Spawn && sealed.is_none() {
            self.reject(
                key,
                FailureCode::SecretUnavailable,
                "spawn without guest env",
            );
            return Ok(());
        }
        let now = unix_ms_now();
        let new = Receipt {
            command: d.command.clone(),
            orb: d.orb.clone(),
            location: d.location.clone(),
            orb_exists: d.orb_exists,
            sealed_env: sealed,
            work_deadline_ms: now.saturating_add(d.budget.work_remaining_ms),
            cleanup_deadline_ms: now.saturating_add(d.budget.cleanup_remaining_ms),
            start: None,
            outcome: None,
            acked: false,
        };
        // Accept unless cancelled first; one transaction, so cancel and accept never
        // both win.
        let (tomb, receipt) = self
            .db
            .call(move |c| {
                let tx = c.transaction()?;
                if tombstoned(&tx, op)? {
                    return Ok((true, None));
                }
                if let Some(r) = get_receipt(&tx, op)? {
                    return Ok((false, Some(r)));
                }
                tx.execute(
                    "INSERT INTO receipts (operation_id, orb_id, command_json, orb_json, sealed_env,
                         work_deadline_ms, cleanup_deadline_ms, accepted_ms, location_json,
                         orb_exists)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        op.to_string(),
                        new.orb.id.to_string(),
                        js(&new.command),
                        js(&new.orb),
                        new.sealed_env,
                        new.work_deadline_ms as i64,
                        new.cleanup_deadline_ms as i64,
                        now as i64,
                        js(&new.location),
                        new.orb_exists,
                    ],
                )?;
                tx.commit()?;
                Ok((false, Some(new)))
            })
            .await?;
        let Some(r) = receipt else {
            debug_assert!(tomb);
            self.reject(key, FailureCode::Cancelled, "cancelled before acceptance");
            return Ok(());
        };
        if r.command.command_digest != d.command.command_digest {
            self.reject(
                key,
                FailureCode::OperationConflict,
                "operation redelivered with a different command",
            );
            return Ok(());
        }
        match r.outcome {
            Some(outcome) if !r.acked => self.emit(BackendEvent::Completed { key, outcome }),
            Some(_) => {}
            None => {
                self.emit(BackendEvent::Accepted { key });
                self.run(op);
            }
        }
        Ok(())
    }

    pub async fn cancel(&self, key: CommandKey) -> anyhow::Result<()> {
        let op = key.operation_id;
        if let Some(t) = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&op)
        {
            t.cancel();
            return Ok(());
        }
        let now = unix_ms_now() as i64;
        self.db
            .call(move |c| {
                c.execute(
                    "INSERT OR IGNORE INTO tombstones (operation_id, created_ms)
                     SELECT ?1, ?2 WHERE NOT EXISTS
                         (SELECT 1 FROM receipts WHERE operation_id = ?1)",
                    params![op.to_string(), now],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn status(&self, key: CommandKey) -> anyhow::Result<OperationStatus> {
        let op = key.operation_id;
        let (tomb, r) = self
            .db
            .call(move |c| Ok((tombstoned(c, op)?, get_receipt(c, op)?)))
            .await?;
        Ok(match (r, tomb) {
            (Some(r), _) => match r.outcome {
                Some(o) => OperationStatus::Completed(o),
                None => OperationStatus::Running,
            },
            (None, true) => OperationStatus::CancelledBeforeAccept,
            (None, false) => OperationStatus::NotAccepted,
        })
    }

    pub async fn acknowledge(&self, key: CommandKey) -> anyhow::Result<()> {
        let now = unix_ms_now() as i64;
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE receipts SET acked_ms = ?2
                     WHERE operation_id = ?1 AND outcome_json IS NOT NULL AND acked_ms IS NULL",
                    params![key.operation_id.to_string(), now],
                )?;
                let cutoff = now - RETAIN_MS as i64;
                c.execute("DELETE FROM receipts WHERE acked_ms < ?1", [cutoff])?;
                c.execute("DELETE FROM tombstones WHERE created_ms < ?1", [cutoff])?;
                Ok(())
            })
            .await
    }

    /// Executes `op` in the background unless it already runs.
    fn run(self: &Arc<Self>, op: OperationId) {
        self.run_with(op, CancellationToken::new());
    }

    fn run_with(self: &Arc<Self>, op: OperationId, token: CancellationToken) {
        match lock(&self.running).entry(op) {
            Entry::Occupied(_) => return,
            Entry::Vacant(v) => v.insert(token.clone()),
        };
        let this = self.clone();
        tokio::spawn(async move {
            if let Err(e) = this.execute(op, token).await {
                tracing::error!(operation = %op, error = %format!("{e:#}"), "boat operation left unfinished; it re-runs after restart");
            }
            this.running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&op);
        });
    }

    async fn execute(&self, op: OperationId, cancel: CancellationToken) -> anyhow::Result<()> {
        let Some(r) = self.db.call(move |c| get_receipt(c, op)).await? else {
            return Ok(());
        };
        let key = r.command.key();
        if let Some(outcome) = r.outcome {
            if !r.acked {
                self.emit(BackendEvent::Completed { key, outcome });
            }
            return Ok(());
        }
        let _serial = self.orb_lock(r.orb.id).lock_owned().await;
        let (orb, at) = (r.orb.id, js(&r.location));
        let generation = r.command.generation as i64;
        let spawns = matches!(r.command.action, Action::Spawn);
        self.db
            .call(move |c| {
                binding(c, orb)?;
                c.execute(
                    "UPDATE sandboxes SET location_json = ?2, generation = ?3, stop_owed = 0,
                         asleep = asleep AND NOT ?4
                     WHERE orb_id = ?1",
                    params![orb.to_string(), at, generation, spawns],
                )?;
                Ok(())
            })
            .await?;
        lock(&self.looks).remove(&orb);
        let ctx = Ctx {
            key,
            amp_orb_id: r.orb.identity.amp_orb_id.to_string(),
            work_deadline: instant_at(r.work_deadline_ms),
            cleanup_deadline: instant_at(r.cleanup_deadline_ms),
            cancel,
            events: self.events.clone(),
            // The core ignores chunks with seq 0.
            log_seq: AtomicU64::new(1),
        };
        let publish = matches!(
            r.command.action,
            Action::Pause {
                publish_snapshot: Some(_),
                ..
            }
        );
        let snapshot = if publish {
            SnapshotDisposition::NotPublished {
                reason: "Boat orbs have no project snapshots".into(),
            }
        } else {
            SnapshotDisposition::NotRequested
        };
        let result = match &r.command.action {
            Action::Spawn => self.spawn(&r, &ctx).await,
            // For orbs that move between agents: never sent here.
            Action::Resume => Err(Stop::Failed(CommandFailure {
                code: FailureCode::UnsupportedCapability,
                message: "Boat orbs are woken by a spawn only".into(),
            })),
            Action::Pause { .. } => self.pause(&r, &ctx).await,
            Action::Delete => self.delete(&r, &ctx).await,
        };
        let outcome = match result {
            Ok(f) => CommandOutcome {
                result: f.result,
                observed: f.observed,
                processes: f.processes,
                snapshot,
            },
            Err(Stop::Fatal(e)) => return Err(e),
            Err(stop) => {
                let failure = match stop {
                    Stop::Failed(f) => f,
                    _ if ctx.cancel.is_cancelled() => CommandFailure {
                        code: FailureCode::Cancelled,
                        message: format!("{} cancelled", r.command.action.name()),
                    },
                    _ => CommandFailure {
                        code: FailureCode::DeadlineExceeded,
                        message: format!("{} did not finish in time", r.command.action.name()),
                    },
                };
                ctx.log(&format!("failed: {}", failure.message));
                if r.command.action == Action::Spawn && !r.orb_exists {
                    self.owe_stop_unused(r.orb.id).await?;
                }
                CommandOutcome {
                    result: Err(failure),
                    observed: self.observe(&r, &ctx).await,
                    processes: ProcessDisposition::Unknown,
                    snapshot,
                }
            }
        };
        let o = outcome.clone();
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE receipts SET outcome_json = ?2
                     WHERE operation_id = ?1 AND outcome_json IS NULL",
                    params![op.to_string(), js(&o)],
                )?;
                Ok(())
            })
            .await?;
        self.emit(BackendEvent::Completed { key, outcome });
        Ok(())
    }

    /// Runs a Boat call, repeating it on transient errors until the work deadline.
    async fn retrying<T, F, Fut>(&self, ctx: &Ctx, mut f: F) -> Result<Result<T, ApiError>, Stop>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, ApiError>>,
    {
        let mut delay = Duration::from_millis(500);
        loop {
            match ctx.bounded(f()).await? {
                Err(e) if e.transient() => {
                    tracing::debug!(operation = %ctx.key.operation_id, error = %e, "boat call failed; retrying");
                    ctx.sleep(delay).await?;
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
                r => return Ok(r),
            }
        }
    }

    async fn call<T, F, Fut>(&self, ctx: &Ctx, what: &str, f: F) -> Result<T, Stop>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, ApiError>>,
    {
        self.retrying(ctx, f)
            .await?
            .map_err(|e| Stop::Failed(api_failure(what, &e)))
    }

    async fn binding(&self, orb: OrbId) -> Result<Binding, Stop> {
        Ok(self.db.call(move |c| Ok(binding(c, orb)?)).await?)
    }

    /// The orb's sandbox in its current incarnation: the bound one, else one a create
    /// left behind before its response was lost (which is then bound).
    async fn find(&self, orb: OrbId, b: &Binding, ctx: &Ctx) -> Result<Option<Sandbox>, Stop> {
        if let Some(id) = &b.sandbox_id {
            let sb = self
                .call(ctx, "reading the Boat sandbox", || self.api.get(id))
                .await?;
            if let Some(sb) = &sb {
                self.saw(orb, sb).await?;
            }
            return Ok(sb);
        }
        let all = of_orb(orb);
        let found = self
            .call(ctx, "looking up the Boat sandbox", || self.api.list(&all))
            .await?;
        let Some((n, sb)) = newest(found, b.incarnation) else {
            return Ok(None);
        };
        self.bind(orb, n, &sb.id).await?;
        self.saw(orb, &sb).await?;
        Ok(Some(sb))
    }

    /// Before a create, which is sent only where Boat has no sandbox of the orb and none is
    /// known to have had files: the one it makes is unused until it runs.
    async fn asking(&self, orb: OrbId, ctx: &Ctx) -> Result<(), Stop> {
        let me = self.retrying(ctx, || self.account()).await?;
        let me = me.ok().flatten().unwrap_or_default();
        let now = unix_ms_now() as i64;
        self.db
            .call(move |c| {
                made_by(c, orb, &me)?;
                c.execute(
                    "UPDATE sandboxes SET asked_ms = ?2, unused = 1 WHERE orb_id = ?1",
                    params![orb.to_string(), now],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// The id of the account of the key, which stays the same until the coordinator restarts.
    async fn account(&self) -> Result<Option<String>, ApiError> {
        let ask = || self.api.account();
        self.account.get_or_try_init(ask).await.cloned()
    }

    /// Whether every sandbox of the orb was made in the account `me`.
    async fn made_only_by(&self, orb: OrbId, me: Option<String>) -> anyhow::Result<bool> {
        let makers: Vec<String> = self
            .db
            .call(move |c| {
                let mut st = c.prepare("SELECT account FROM makers WHERE orb_id = ?1")?;
                let rows = st.query_map([orb.to_string()], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        Ok(me.is_some_and(|me| makers == [me]))
    }

    /// No sandbox comes of the creates sent.
    async fn asked_in_vain(&self, orb: OrbId) -> anyhow::Result<()> {
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE sandboxes SET asked_ms = NULL WHERE orb_id = ?1",
                    [orb.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    async fn bind(&self, orb: OrbId, incarnation: u64, id: &str) -> anyhow::Result<()> {
        let id = id.to_owned();
        self.db
            .call(move |c| {
                c.execute(
                    // One of an incarnation that this store did not ask for proves nothing.
                    "UPDATE sandboxes SET sandbox_id = ?3, incarnation = ?2,
                         unused = unused AND incarnation = ?2
                     WHERE orb_id = ?1",
                    params![orb.to_string(), incarnation as i64, id],
                )?;
                Ok(())
            })
            .await
    }

    /// A pause ends without having seen the orb's sandbox: should one show up that runs,
    /// [`Self::look`] stops it.
    async fn owe_stop(&self, orb: OrbId) -> anyhow::Result<()> {
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE sandboxes SET stop_owed = 1 WHERE orb_id = ?1",
                    [orb.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    /// A spawn failed before the sandbox ran that it asked for: nobody waits for it now, and it
    /// is stopped once it runs, unless another spawn takes it first.
    async fn owe_stop_unused(&self, orb: OrbId) -> anyhow::Result<()> {
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE sandboxes SET stop_owed = 1
                     WHERE orb_id = ?1 AND unused
                       AND (sandbox_id IS NOT NULL OR asked_ms IS NOT NULL)",
                    [orb.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    /// Boat gave the orb's sandbox up before it ran, which `unused` proves: its next one is a
    /// new incarnation. `missing`: it may still show up.
    async fn replace(&self, orb: OrbId, missing: Option<String>) -> Result<(), Stop> {
        self.db
            .call(move |c| {
                if let Some(id) = missing {
                    c.execute(
                        "INSERT OR REPLACE INTO replaced (sandbox_id, orb_id, replaced_ms)
                         VALUES (?1, ?2, ?3)",
                        params![id, orb.to_string(), unix_ms_now() as i64],
                    )?;
                }
                c.execute(
                    "UPDATE sandboxes SET incarnation = incarnation + 1, sandbox_id = NULL,
                         asked_ms = NULL
                     WHERE orb_id = ?1",
                    [orb.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Records how this spawn starts the orb (the first record wins), before it acts.
    async fn record_start(
        &self,
        op: OperationId,
        start: &mut Option<StartKind>,
        kind: StartKind,
    ) -> Result<(), Stop> {
        if start.is_some() {
            return Ok(());
        }
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE receipts SET start_json = ?2 WHERE operation_id = ?1",
                    params![op.to_string(), js(&kind)],
                )?;
                Ok(())
            })
            .await?;
        *start = Some(kind);
        Ok(())
    }

    /// Best-effort state of the orb for a failed result, within the cleanup deadline.
    async fn observe(&self, r: &Receipt, ctx: &Ctx) -> OrbState {
        let orb = r.orb.id;
        let b = match self.db.call(move |c| Ok(binding(c, orb)?)).await {
            Ok(b) => b,
            Err(e) => {
                return OrbState::Faulted {
                    never_ran: false,
                    last_known: StableOrbState::Running,
                    reason: format!("{e:#}"),
                };
            }
        };
        if b.deleted {
            return OrbState::known(StableOrbState::Deleted);
        }
        if !b.may_exist(r) {
            return OrbState::known(StableOrbState::Uncreated);
        }
        let deadline = ctx
            .cleanup_deadline
            .max(Instant::now() + Duration::from_secs(5));
        let looked = match &b.sandbox_id {
            Some(id) => tokio::time::timeout_at(deadline.into(), self.api.get(id)).await,
            None => tokio::time::timeout_at(deadline.into(), self.api.list(&of_orb(orb)))
                .await
                .map(|r| r.map(|found| newest(found, b.incarnation).map(|(_, sb)| sb))),
        };
        let why = match looked {
            Ok(Ok(sb)) => return observed(sb.as_ref(), b.had_disk(r, sb.as_ref())),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the Boat API did not answer".into(),
        };
        OrbState::Faulted {
            last_known: match b.had_disk(r, None) {
                true => StableOrbState::Running,
                false => StableOrbState::Uncreated,
            },
            reason: format!("state unknown: {why}"),
            never_ran: b.unused && !r.orb_exists,
        }
    }

    // --- spawn ----------------------------------------------------------------

    async fn spawn(&self, r: &Receipt, ctx: &Ctx) -> Result<Finished, Stop> {
        let op = r.command.operation_id;
        let ExecutionTarget::Provider { profile } = &r.orb.spec.template.target else {
            return Err(failed(
                FailureCode::InvalidRequest,
                "not a Boat execution target",
            ));
        };
        let env = r
            .sealed_env
            .as_ref()
            .and_then(|s| self.key.open(s, op.to_string().as_bytes()).ok())
            .and_then(|plain| PermittedGuestEnv::from_json(&plain).ok())
            .ok_or_else(|| {
                failed(
                    FailureCode::SecretUnavailable,
                    "sealed guest env unreadable",
                )
            })?;
        let (id, start) = self.start(r, &profile.0, ctx).await?;
        let running = OrbState::known(StableOrbState::Running);
        let bootstrapped = self.bootstrap(op, &id, &env, ctx).await?;
        let processes = match start {
            StartKind::NewDisk => ProcessDisposition::NotApplicable,
            StartKind::AlreadyRunning => ProcessDisposition::Preserved,
            // Boat may give a sandbox its machine back within minutes of the stop.
            _ if bootstrapped == Ok(Boot::Same) => ProcessDisposition::Preserved,
            _ => ProcessDisposition::Lost,
        };
        let result = match bootstrapped {
            Ok(_) => Ok(ActionResult::Spawned {
                start,
                bootstrap_generation: r.command.generation,
                warning: None,
            }),
            Err(message) => {
                ctx.log(&message);
                Err(CommandFailure {
                    code: FailureCode::GuestBootstrapFailed,
                    message,
                })
            }
        };
        Ok(Finished {
            result,
            observed: running,
            processes,
        })
    }

    /// Makes the orb's sandbox run: creates, resumes or waits for it.
    async fn start(&self, r: &Receipt, size: &str, ctx: &Ctx) -> Result<(String, StartKind), Stop> {
        let orb = r.orb.id;
        let op = r.command.operation_id;
        let mut start = r.start;
        let mut resumed = false;
        let mut replaced = false;
        // Since when the sandbox is missing, or in error.
        let mut wrong: Option<Instant> = None;
        // One that ran already keeps no stop from before.
        let mut kept = false;
        loop {
            let b = self.binding(orb).await?;
            if b.deleted {
                return Err(failed(FailureCode::OrbDeleted, "the orb was deleted"));
            }
            let found = match b.may_exist(r) {
                true => self.find(orb, &b, ctx).await?,
                false => None,
            };
            let had_disk = b.had_disk(r, found.as_ref());
            let Some(sb) = found else {
                if (b.sandbox_id.is_some() || had_disk)
                    && wrong.get_or_insert_with(Instant::now).elapsed() < crate::wait(MISSING_WAIT)
                {
                    ctx.sleep(crate::wait(POLL)).await?;
                    continue;
                }
                if had_disk {
                    let which = b.sandbox_id.as_deref().unwrap_or("of this orb");
                    return Err(ctx.gone(&format!(
                        "the Boat sandbox {which} no longer exists (deleted at Boat, or \
                         `api_key_file` is another account's)"
                    )));
                }
                if b.sandbox_id.is_some() {
                    ctx.log("Boat gave the sandbox up before it ran; creating another");
                    self.replace(orb, b.sandbox_id).await?;
                    continue;
                }
                self.record_start(op, &mut start, StartKind::NewDisk)
                    .await?;
                ctx.log(&format!("creating a {size} Boat sandbox"));
                let amp_id = r.orb.identity.amp_orb_id.as_str();
                let mut labels = of_orb(orb).to_vec();
                labels.push((DISK_LABEL, b.incarnation.to_string()));
                labels.push(("amp-orb", amp_id.to_owned()));
                let name: String = amp_id.chars().take(120).collect();
                let idempotency_key = format!("orbd-{orb}-{}", b.incarnation);
                let request = CreateSandbox {
                    size,
                    name: &name,
                    labels: &labels,
                    auto_stop_secs: self.auto_stop_secs,
                };
                let what = "creating the Boat sandbox";
                self.asking(orb, ctx).await?;
                let unanswered = AtomicBool::new(false);
                let created = self
                    .start_call(ctx, what, size, || async {
                        let r = self.api.create(&idempotency_key, &request).await;
                        if r.as_ref().is_err_and(ApiError::unanswered) {
                            unanswered.store(true, Ordering::Relaxed);
                        }
                        r
                    })
                    .await;
                // Refused every time it was asked: there is no sandbox.
                let refused = matches!(created, Ok(Err(_)) | Err(Stop::Failed(_)));
                if refused && !unanswered.load(Ordering::Relaxed) {
                    self.asked_in_vain(orb).await?;
                }
                let sb = created?.map_err(|e| Stop::Failed(api_failure(what, &e)))?;
                self.bind(orb, b.incarnation, &sb.id).await?;
                ctx.log(&format!("created Boat sandbox {}", sb.id));
                continue;
            };
            match sb.state.as_str() {
                // Boat may still be trying a stop that a pause gave up on. Only a resume ends it.
                "ready" | "idle" | "running" if start.is_none() && !resumed && !kept => {
                    kept = true;
                    let what = "keeping the Boat sandbox running";
                    let resume = self.start_call(ctx, what, size, || {
                        self.api.resume(&sb.id, self.auto_stop_secs)
                    });
                    let refused = match tokio::time::timeout(ctx.spare_wait(), resume).await {
                        Ok(Ok(Ok(()))) => continue,
                        Ok(Ok(Err(e))) => e.to_string(),
                        Ok(Err(Stop::Failed(f))) => f.message,
                        Ok(Err(stop)) => return Err(stop),
                        Err(_) => "Boat did not answer a resume of it".into(),
                    };
                    ctx.log(&format!(
                        "{refused}. It runs, so going on; Boat may stop it"
                    ));
                }
                "ready" | "idle" | "running" => {
                    ctx.log(&format!("Boat sandbox {} is running", sb.id));
                    return Ok((sb.id, start.unwrap_or(StartKind::AlreadyRunning)));
                }
                "init" | "provisioning" | "provisioned" | "cloning" | "archiving" => {
                    // A start nobody recorded was made by an earlier, unfinished spawn.
                    if sb.state != "archiving" && start.is_none() {
                        self.record_start(op, &mut start, StartKind::ExistingDiskColdBoot)
                            .await?;
                    }
                    ctx.sleep(crate::wait(POLL)).await?;
                }
                "archived" if sb.data_expired_at.is_some() => return Err(expired(ctx, &sb)),
                // It provably never ran, so nothing is lost with it.
                "error" if !had_disk && !replaced => {
                    ctx.log(&format!(
                        "Boat sandbox {} failed to start ({}); creating another",
                        sb.id,
                        sb.error.as_deref().unwrap_or("no reason given")
                    ));
                    let deleted = self
                        .call(ctx, "deleting the Boat sandbox", || self.api.delete(&sb.id))
                        .await?;
                    self.replace(orb, (!deleted).then_some(sb.id)).await?;
                    replaced = true;
                }
                // Boat may repair it, and a resume loses what was written since its snapshot.
                "error"
                    if had_disk
                        && !resumed
                        && wrong.get_or_insert_with(Instant::now).elapsed()
                            < crate::wait(ERROR_WAIT) =>
                {
                    ctx.sleep(crate::wait(POLL)).await?;
                }
                "archived" | "error" if !resumed && had_disk => {
                    if sb.state == "error" {
                        ctx.log(&format!(
                            "Boat sandbox {} is in error ({}); resuming it",
                            sb.id,
                            sb.error.as_deref().unwrap_or("no reason given")
                        ));
                    } else {
                        ctx.log(&format!("resuming Boat sandbox {}", sb.id));
                    }
                    self.record_start(op, &mut start, StartKind::ExistingDiskColdBoot)
                        .await?;
                    let what = "resuming the Boat sandbox";
                    match self
                        .start_call(ctx, what, size, || {
                            self.api.resume(&sb.id, self.auto_stop_secs)
                        })
                        .await?
                    {
                        Ok(()) => {}
                        Err(e) if e.code() == "snapshot_data_expired" => {
                            return Err(expired(ctx, &sb));
                        }
                        Err(e) => return Err(Stop::Failed(api_failure(what, &e))),
                    }
                    resumed = true;
                }
                "archived" => ctx.sleep(crate::wait(POLL)).await?,
                "error" => {
                    return Err(failed(
                        FailureCode::BackendFailure,
                        format!(
                            "Boat sandbox {} failed to start: {}",
                            sb.id,
                            sb.error.as_deref().unwrap_or("no reason given")
                        ),
                    ));
                }
                "cancelled" if had_disk => {
                    return Err(ctx.gone(&format!("Boat cancelled the sandbox {}", sb.id)));
                }
                "cancelled" => {
                    ctx.log("Boat cancelled the sandbox (no machine was free); creating another");
                    self.replace(orb, None).await?;
                }
                other => {
                    return Err(failed(
                        FailureCode::BackendFailure,
                        format!("Boat sandbox {} is in unknown state {other}", sb.id),
                    ));
                }
            }
        }
    }

    /// Delivers the guest env and (re)starts `amp orb bootstrap`. `Ok(Err)` is a bootstrap
    /// failure (with redacted output); the sandbox keeps running.
    async fn bootstrap(
        &self,
        op: OperationId,
        id: &str,
        env: &PermittedGuestEnv,
        ctx: &Ctx,
    ) -> Result<Result<Boot, String>, Stop> {
        let body = match env_file(env) {
            Ok(b) => b,
            Err(e) => return Ok(Err(e)),
        };
        self.call(ctx, "writing the bootstrap environment", || {
            self.api.write_file(id, ENV_PATH, &body)
        })
        .await?;
        ctx.log("installing the Amp CLI if needed");
        let out = self
            .call(ctx, "installing the Amp CLI", || {
                self.api.run(id, INSTALL_AMP, ctx.remaining_secs().min(300))
            })
            .await?;
        if out.exit_code != Some(0) {
            return Ok(Err(redact(
                &format!(
                    "installing the Amp CLI failed ({}):\n{}",
                    if out.timed_out {
                        "timed out".to_owned()
                    } else {
                        format!("exit {:?}", out.exit_code)
                    },
                    tail(&out.stdout, &out.stderr)
                ),
                env,
            )));
        }
        ctx.log(&format!(
            "Amp CLI {}",
            out.stdout.lines().last().unwrap_or_default().trim()
        ));
        ctx.log("starting amp orb bootstrap");
        let script = START_BOOTSTRAP.replace("@OP@", &op.to_string());
        let out = self
            .call(ctx, "starting amp orb bootstrap", || {
                self.api.run(id, &script, 150)
            })
            .await?;
        if out.exit_code != Some(0) {
            return Ok(Err(redact(
                &format!(
                    "amp orb bootstrap did not stay up:\n{}",
                    tail(&out.stdout, &out.stderr)
                ),
                env,
            )));
        }
        ctx.log("amp orb bootstrap is running");
        Ok(Ok(match out.stdout.trim() {
            "same boot" => Boot::Same,
            _ => Boot::New,
        }))
    }

    // --- pause ----------------------------------------------------------------

    async fn pause(&self, r: &Receipt, ctx: &Ctx) -> Result<Finished, Stop> {
        let orb = r.orb.id;
        let paused = |observed, processes| Finished {
            result: Ok(ActionResult::Paused { checkpoint: None }),
            observed,
            processes,
        };
        let b = self.binding(orb).await?;
        let look = async {
            match b.may_exist(r) {
                true => self.find(orb, &b, ctx).await,
                false => Ok(None),
            }
        };
        let mut found = if b.asleep {
            match tokio::time::timeout(ctx.spare_wait(), look).await {
                Ok(Err(Stop::Interrupted)) => return Err(Stop::Interrupted),
                Ok(Ok(found)) => found,
                Ok(Err(_)) | Err(_) => {
                    ctx.log("Boat does not answer; its sandbox was stopped when last seen");
                    self.owe_stop(orb).await?;
                    return Ok(paused(
                        stopped("Boat sandbox stopped: disk kept, processes lost"),
                        ProcessDisposition::Lost,
                    ));
                }
            }
        } else {
            look.await?
        };
        let had_disk = b.had_disk(r, found.as_ref());
        let bound = self.binding(orb).await?.sandbox_id;
        let Some(id) = bound else {
            // Unless a create is still on its way.
            self.owe_stop(orb).await?;
            return Ok(paused(
                observed(None, had_disk),
                ProcessDisposition::NotApplicable,
            ));
        };
        let mut stop_sent: Option<Instant> = None;
        let mut missing: Option<Instant> = None;
        loop {
            match found.as_ref().map(|sb| sb.state.as_str()) {
                Some("archived") => {
                    if let Some(sb) = &found {
                        self.saw(orb, sb).await?;
                    }
                    ctx.log(&format!("Boat sandbox {id} stopped"));
                    return Ok(paused(
                        observed(found.as_ref(), true),
                        ProcessDisposition::Lost,
                    ));
                }
                Some("cancelled") => {
                    return Ok(paused(
                        observed(found.as_ref(), had_disk),
                        ProcessDisposition::NotApplicable,
                    ));
                }
                None if missing.get_or_insert_with(Instant::now).elapsed()
                    >= crate::wait(MISSING_WAIT) =>
                {
                    ctx.log(&format!("Boat has no sandbox {id} any more"));
                    self.owe_stop(orb).await?;
                    return Ok(paused(observed(None, had_disk), ProcessDisposition::Lost));
                }
                Some("archiving") => {}
                _ if stop_sent.is_none_or(|t| t.elapsed() >= crate::wait(STOP_RESEND)) => {
                    ctx.log(&format!(
                        "stopping Boat sandbox {id} (Boat keeps its disk, not its processes)"
                    ));
                    // Also one that Boat says is not there: it may say so in passing.
                    match self.retrying(ctx, || self.api.stop(&id)).await? {
                        Err(e) if e.status() != Some(404) => {
                            let what = "stopping the Boat sandbox";
                            return Err(Stop::Failed(api_failure(what, &e)));
                        }
                        Err(_) => {}
                        Ok(()) => stop_sent = Some(Instant::now()),
                    }
                }
                _ => {}
            }
            ctx.sleep(crate::wait(POLL)).await?;
            found = self
                .call(ctx, "reading the Boat sandbox", || self.api.get(&id))
                .await?;
        }
    }

    // --- delete ---------------------------------------------------------------

    async fn delete(&self, r: &Receipt, ctx: &Ctx) -> Result<Finished, Stop> {
        let orb = r.orb.id;
        let b = self.binding(orb).await?;
        // Every incarnation's sandbox, in case one outlived its replacement.
        let all = of_orb(orb);
        let mut ids: Vec<String> = self
            .db
            .call(move |c| {
                let mut st = c.prepare("SELECT sandbox_id FROM replaced WHERE orb_id = ?1")?;
                let rows = st.query_map([orb.to_string()], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        ids.extend(b.sandbox_id);
        for sb in self
            .call(ctx, "listing the orb's Boat sandboxes", || {
                self.api.list(&all)
            })
            .await?
        {
            self.saw(orb, &sb).await?;
            if !ids.contains(&sb.id) {
                ids.push(sb.id);
            }
        }
        // Of what is found, only a 404 leaves a doubt.
        let creating = ids.is_empty() && b.asked_ms.is_some_and(|ms| !settled(ms));
        let now = unix_ms_now() as i64;
        let mut missed = false;
        for id in &ids {
            ctx.log(&format!("deleting Boat sandbox {id}"));
            missed |= !self
                .call(ctx, "deleting the Boat sandbox", || self.api.delete(id))
                .await?;
        }
        if missed || ids.is_empty() && (r.orb_exists || b.asked_ms.is_some()) {
            let me = self.retrying(ctx, || self.account()).await?;
            if !self.made_only_by(orb, me.ok().flatten()).await? {
                let which = match ids.as_slice() {
                    [] => "the orb's sandbox".into(),
                    ids => ids.join(", "),
                };
                return Err(failed(
                    FailureCode::BackendUnavailable,
                    format!(
                        "Boat does not know {which} under this key, which it says also of a \
                         sandbox of another account. It takes a key with `account.read` of the \
                         account that made it; without one, use `orbd orb delete --force --give-up \
                         {0}` and then `orbd orb delete --drop-given-up {0}`",
                        ctx.amp_orb_id
                    ),
                ));
            }
        }
        self.db
            .call(move |c| {
                c.execute(
                    "UPDATE sandboxes SET deleted_ms = ?2 WHERE orb_id = ?1 AND deleted_ms IS NULL",
                    params![orb.to_string(), now],
                )?;
                c.execute("DELETE FROM replaced WHERE orb_id = ?1", [orb.to_string()])?;
                // Boat may say in passing that there is none: looked for like a late create.
                if missed {
                    c.execute(
                        "UPDATE sandboxes SET sandbox_id = NULL, asked_ms = ?2 WHERE orb_id = ?1",
                        params![orb.to_string(), now],
                    )?;
                }
                Ok(())
            })
            .await?;
        Ok(Finished {
            result: Ok(ActionResult::Deleted),
            observed: OrbState::known(StableOrbState::Deleted),
            // Unknown: a create that was sent may still make a sandbox, or Boat said only in
            // passing that there is none.
            processes: match creating || missed {
                true => ProcessDisposition::Unknown,
                false => ProcessDisposition::NotApplicable,
            },
        })
    }
}

fn expired(ctx: &Ctx, sb: &Sandbox) -> Stop {
    ctx.gone(&format!(
        "Boat deleted the disk of the stopped sandbox {} (it keeps one for at least 14 days)",
        sb.id
    ))
}

/// Whether the machine is the one the orb was last bootstrapped on, its programs running.
#[derive(Debug, PartialEq)]
enum Boot {
    Same,
    New,
}

/// The label with a sandbox's incarnation.
const DISK_LABEL: &str = "orbd-disk";

/// The label that finds every sandbox of an orb.
fn of_orb(orb: OrbId) -> [(&'static str, String); 1] {
    [("orbd-orb", orb.to_string())]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A missing or failed sandbox is taken for stopped only after minutes; one that is back
    /// is told at once, and a stop as well.
    #[test]
    fn a_passing_answer_is_not_believed() {
        let sb = |state: &str| -> Option<Sandbox> {
            serde_json::from_value(serde_json::json!({ "id": "bx_1", "state": state })).ok()
        };
        let start = Instant::now();
        let mut last = None;
        let mut look = |state: Option<&str>, secs: u64| {
            let sb = state.and_then(sb);
            let (next, tell) = Look::next(last, sb.as_ref(), start + Duration::from_secs(secs));
            last = next;
            tell
        };
        assert!(look(Some("ready"), 0), "once after a start");
        assert!(!look(Some("idle"), 30));
        for (i, state) in [None, Some("error"), None, Some("error")]
            .iter()
            .enumerate()
        {
            assert!(!look(*state, 60 + 30 * i as u64));
        }
        assert!(look(Some("ready"), 180), "told again, whatever was said");
        assert!(!look(None, 200));
        assert!(!look(None, 600), "two looks are few");
        assert!(!look(Some("archiving"), 610));
        for secs in [620, 630] {
            assert!(!look(None, secs));
        }
        assert!(look(None, 640), "missing for long");
        assert!(!look(Some("error"), 670), "told once");
        assert!(look(Some("ready"), 700), "back");
        assert!(look(Some("archived"), 730));
        assert!(!look(Some("archived"), 760));
    }
}
