//! `orbd dispatch`: executed (via the `orbd-dispatch` wrapper) by `amp orb provider`
//! once per job, with no arguments. Reads the job from the environment, forwards it to
//! the coordinator's local `Dispatch` socket, streams logs to stdout/stderr and exits
//! with the result.

use crate::model::JobBudget;
use crate::secrets::PermittedGuestEnv;
use hyper_util::rt::TokioIo;
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::dispatch_client::DispatchClient;
use orbd_proto::control::v1::dispatch_event::Event;
use secrecy::SecretString;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::time::Instant;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

/// Exit codes. Diagnostic only: Amp does not treat them differently.
pub mod exit {
    pub const SUCCESS: i32 = 0;
    pub const FAILED: i32 = 1;
    pub const INVALID: i32 = 2;
    pub const UNAVAILABLE_OR_UNKNOWN: i32 = 75;
    pub const DEADLINE: i32 = 124;
}

/// Environment of a dispatch: the provider, set by the coordinator for its `amp orb
/// provider` children, or an offering for local dispatch (tests).
pub const ENV_OFFERING_ID: &str = "ORBD_OFFERING_ID";
pub const ENV_PROVIDER_ID: &str = "ORBD_PROVIDER_ID";
pub const ENV_DISPATCH_SOCKET: &str = "ORBD_DISPATCH_SOCKET";

/// Marker for the coordinator's Amp CLI probation (`provider.rs`): after a result,
/// `orbd dispatch: cli-check <good|bad> <amp orb id>` says whether this job showed the
/// CLI that ran it keeps orbd's dispatch contract. Only spawns count as good; a job
/// orbd could not parse, a request the coordinator found invalid, or a guest that got
/// no usable bootstrap env counts as bad.
pub const CLI_CHECK: &str = "cli-check";

/// How long to keep trying before declaring the coordinator unreachable when no
/// connection has ever been established.
const INITIAL_CONNECT_WINDOW: Duration = Duration::from_secs(10);
const MAX_RETRY_PAUSE: Duration = Duration::from_secs(2);

/// Variables every spawn forwards into the guest when set, whether or not `ORB_ENVS`
/// names them: the ones Amp CLIs listed in `ORB_ENVS` before they stopped setting it.
const GUEST_ENV: &str = "AMP_URL ORB_TOKEN AMP_THREAD_ID AMP_SANDBOX_ID";

/// Names that must never be forwarded into a guest, whatever `ORB_ENVS` says.
fn forbidden_guest_env(name: &str) -> bool {
    name == "AMP_ORB_PROVIDER_TOKEN" || name.starts_with("ORBD_")
}

struct Job {
    socket: PathBuf,
    request: pb::DispatchRequest,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn require(name: &str) -> Result<String, String> {
    var(name).ok_or_else(|| format!("required environment variable {name} is not set"))
}

/// Guest env = values of the variables named by `ORB_ENVS` (unset names are skipped).
fn collect_guest_env(
    orb_envs: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<PermittedGuestEnv, String> {
    let mut out: Vec<(String, SecretString)> = Vec::new();
    for name in orb_envs.split_whitespace() {
        if name.len() > crate::secrets::MAX_GUEST_ENV_NAME
            || !name
                .bytes()
                .enumerate()
                .all(|(i, b)| b == b'_' || b.is_ascii_uppercase() || (i > 0 && b.is_ascii_digit()))
        {
            return Err(format!("invalid guest env name {name:?}"));
        }
        if forbidden_guest_env(name) {
            return Err(format!("ORB_ENVS names {name}, which is never forwarded"));
        }
        if out.iter().any(|(n, _)| n == name) {
            continue;
        }
        if let Some(v) = get(name) {
            out.push((name.to_owned(), SecretString::from(v)));
        }
    }
    let env = PermittedGuestEnv(out);
    env.validate()?;
    Ok(env)
}

fn build_job() -> Result<Job, String> {
    let socket = PathBuf::from(require(ENV_DISPATCH_SOCKET)?);
    let provider_id = var(ENV_PROVIDER_ID).unwrap_or_default();
    let offering_id = if provider_id.is_empty() {
        require(ENV_OFFERING_ID)?
    } else {
        String::new()
    };
    let operation = require("ORB_OPERATION")?;
    let amp_orb_id = require("ORB_ID")?;
    let action = match operation.as_str() {
        "spawn" => {
            let image_ref = require("ORB_IMAGE")?;
            // Amp's dispatch contract passes ORB_TOKEN and AMP_URL for the guest; older
            // CLIs also listed them in ORB_ENVS, newer ones (2026-10-29) do not.
            let names = format!("{} {GUEST_ENV}", var("ORB_ENVS").unwrap_or_default());
            let guest_env = collect_guest_env(&names, var)?;
            use secrecy::ExposeSecret;
            pb::dispatch_request::Action::Spawn(pb::SpawnRequest {
                image_ref,
                project_snapshot_id: var("ORB_SNAPSHOT_ID"),
                guest_env: guest_env
                    .0
                    .iter()
                    .map(|(n, v)| pb::EnvVar {
                        name: n.clone(),
                        value: v.expose_secret().to_owned(),
                    })
                    .collect(),
            })
        }
        "pause" => pb::dispatch_request::Action::Pause(pb::PauseRequest {
            project_snapshot_id: var("ORB_SNAPSHOT_ID"),
        }),
        "delete" => pb::dispatch_request::Action::Delete(pb::DeleteRequest {}),
        other => return Err(format!("unsupported ORB_OPERATION {other:?}")),
    };
    Ok(Job {
        socket,
        request: pb::DispatchRequest {
            invocation_id: uuid::Uuid::new_v4().to_string(),
            offering_id,
            amp_orb_id,
            remaining_budget_ms: 0,
            resume_after_log_seq: 0,
            action: Some(action),
            provider_id,
            orb_type: var("ORB_TYPE").unwrap_or_default(),
        },
    })
}

/// A gRPC channel over a local unix socket.
pub(crate) async fn connect(socket: &std::path::Path) -> Result<Channel, tonic::transport::Error> {
    let socket = socket.to_owned();
    // The URI is required by tonic but unused by the connector.
    Endpoint::from_static("http://orbd.invalid")
        .connect_with_connector(service_fn(move |_: Uri| {
            let socket = socket.clone();
            async move { UnixStream::connect(socket).await.map(TokioIo::new) }
        }))
        .await
}

fn say(msg: impl AsRef<str>) {
    let mut e = std::io::stderr().lock();
    let _ = writeln!(e, "orbd dispatch: {}", msg.as_ref());
    let _ = e.flush();
}

fn write_log(chunk: &pb::LogChunk) {
    fn put<W: Write>(mut w: W, data: &[u8]) {
        let _ = w.write_all(data);
        let _ = w.flush();
    }
    if chunk.dropped_before > 0 {
        say(format!(
            "{} log chunk(s) were dropped before this point",
            chunk.dropped_before
        ));
    }
    if chunk.stream == pb::LogStream::Stderr as i32 {
        put(std::io::stderr().lock(), &chunk.data);
    } else {
        put(std::io::stdout().lock(), &chunk.data);
    }
}

fn result_exit(r: &pb::DispatchResult) -> i32 {
    use pb::DispatchStatus as S;
    match S::try_from(r.status).unwrap_or(S::Unspecified) {
        S::Succeeded => exit::SUCCESS,
        S::Failed => exit::FAILED,
        S::Invalid => exit::INVALID,
        S::Unavailable | S::OutcomeUnknown | S::Unspecified => exit::UNAVAILABLE_OR_UNKNOWN,
        S::DeadlineExceeded => exit::DEADLINE,
    }
}

/// Outcome of one attempt (one connection) to follow the invocation.
enum Attempt {
    Done(i32),
    /// Stream broke or connect failed.
    Retry,
}

struct Progress {
    last_seq: u64,
    ever_connected: bool,
}

async fn attempt(job: &mut Job, deadline: Instant, prog: &mut Progress) -> Attempt {
    let channel = match connect(&job.socket).await {
        Ok(c) => c,
        Err(_) => return Attempt::Retry,
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    job.request.remaining_budget_ms = remaining.as_millis() as u64;
    job.request.resume_after_log_seq = prog.last_seq;
    let mut client = DispatchClient::new(channel);
    let mut stream = match client.execute(job.request.clone()).await {
        Ok(r) => r.into_inner(),
        Err(s) => return handle_status(s),
    };
    prog.ever_connected = true;
    loop {
        let next = tokio::time::timeout_at(deadline, stream.message()).await;
        let msg = match next {
            Err(_) => return Attempt::Retry,
            Ok(Err(s)) => return handle_status(s),
            Ok(Ok(None)) => {
                say("stream ended without a result; reconnecting");
                return Attempt::Retry;
            }
            Ok(Ok(Some(m))) => m,
        };
        match msg.event {
            Some(Event::Queued(q)) => say(format!("queued ({} ahead)", q.position)),
            Some(Event::Accepted(a)) => say(format!(
                "accepted operation {} generation {}{}",
                a.operation_id,
                a.generation,
                if a.attached { " (attached)" } else { "" }
            )),
            Some(Event::Progress(p)) => say(format!("{}: {}", p.phase, p.message)),
            Some(Event::Log(l)) => {
                if l.seq > prog.last_seq {
                    prog.last_seq = l.seq;
                    write_log(&l);
                }
            }
            Some(Event::Result(r)) => {
                let code = result_exit(&r);
                let spawn = matches!(
                    job.request.action,
                    Some(pb::dispatch_request::Action::Spawn(_))
                );
                if let Some(good) = cli_verdict(&r, spawn) {
                    cli_check(good, &job.request.amp_orb_id);
                }
                if let Some(how) = woke(&r) {
                    say(how);
                }
                say(format!(
                    "result {:?}{}: {}",
                    pb::DispatchStatus::try_from(r.status).unwrap_or_default(),
                    if r.outcome_known || code != exit::UNAVAILABLE_OR_UNKNOWN {
                        ""
                    } else {
                        " (outcome not known)"
                    },
                    r.message
                ));
                return Attempt::Done(code);
            }
            None => {}
        }
    }
}

/// Whether an orb that was there already kept its programs. The agent's log says it too, but may
/// get lost.
fn woke(r: &pb::DispatchResult) -> Option<&'static str> {
    let Some(pb::command_outcome::Result::Spawned(s)) = r.outcome.as_ref()?.result.as_ref() else {
        return None;
    };
    match pb::StartKind::try_from(s.start) {
        Ok(pb::StartKind::MemoryRestore) => Some("the orb woke from memory, with its programs"),
        Ok(pb::StartKind::ExistingDiskColdBoot) => {
            Some("the orb booted from its disk, without the programs it had")
        }
        _ => None,
    }
}

/// What a result says about the Amp CLI that ran the job; None when it says nothing
/// (capacity, an unavailable host, a failure inside the orb).
fn cli_verdict(r: &pb::DispatchResult, spawn: bool) -> Option<bool> {
    use pb::DispatchStatus as S;
    use pb::command_outcome::Result as R;
    match S::try_from(r.status).unwrap_or(S::Unspecified) {
        S::Succeeded => spawn.then_some(true),
        S::Invalid => Some(false),
        S::Failed => {
            let code = match r.outcome.as_ref().and_then(|o| o.result.as_ref()) {
                Some(R::Failure(f)) => pb::FailureCode::try_from(f.code).ok(),
                _ => None,
            };
            matches!(
                code,
                Some(pb::FailureCode::GuestBootstrapFailed | pb::FailureCode::SecretUnavailable)
            )
            .then_some(false)
        }
        _ => None,
    }
}

fn cli_check(good: bool, amp_orb_id: &str) {
    let verdict = if good { "good" } else { "bad" };
    say(format!("{CLI_CHECK} {verdict} {amp_orb_id}"));
}

fn handle_status(s: tonic::Status) -> Attempt {
    match s.code() {
        tonic::Code::InvalidArgument | tonic::Code::PermissionDenied => {
            say(format!("rejected: {}", s.message()));
            Attempt::Done(exit::INVALID)
        }
        // Server-side failures and transport errors both mean the coordinator may still
        // know about this invocation: retry with the same id.
        code => {
            say(format!("coordinator call failed ({code:?}); will retry"));
            Attempt::Retry
        }
    }
}

/// The budget of a job, as the coordinator's `ReqAction::budget`.
fn budget(action: Option<&pb::dispatch_request::Action>) -> JobBudget {
    match action {
        Some(pb::dispatch_request::Action::Pause(p)) if p.project_snapshot_id.is_some() => {
            JobBudget::SNAPSHOT_PAUSE
        }
        _ => JobBudget::STANDARD,
    }
}

/// How long this job may take, optionally lowered (never raised) by
/// `ORBD_DISPATCH_BUDGET_MS`. The coordinator derives the work and cleanup deadlines
/// from the remaining budget.
fn dispatch_budget(action: Option<&pb::dispatch_request::Action>) -> Duration {
    let whole = budget(action).dispatch;
    var("ORBD_DISPATCH_BUDGET_MS")
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis)
        .map_or(whole, |d| d.min(whole))
}

/// Runs one dispatch job from the process environment; returns the exit code.
pub async fn run_from_env() -> i32 {
    let started = Instant::now();
    let mut job = match build_job() {
        Ok(j) => j,
        Err(e) => {
            say(format!("invalid job: {e}"));
            cli_check(false, &var("ORB_ID").unwrap_or_default());
            return exit::INVALID;
        }
    };
    let deadline = started + dispatch_budget(job.request.action.as_ref());
    say(format!(
        "invocation {} for orb {} ({})",
        job.request.invocation_id,
        job.request.amp_orb_id,
        match &job.request.action {
            Some(pb::dispatch_request::Action::Spawn(_)) => "spawn",
            Some(pb::dispatch_request::Action::Pause(_)) => "pause",
            _ => "delete",
        }
    ));
    let mut prog = Progress {
        last_seq: 0,
        ever_connected: false,
    };
    let mut pause = Duration::from_millis(200);
    loop {
        match attempt(&mut job, deadline, &mut prog).await {
            Attempt::Done(code) => return code,
            Attempt::Retry => {}
        }
        let now = Instant::now();
        if now >= deadline {
            say("dispatch budget exhausted before a result arrived; outcome unknown");
            return exit::UNAVAILABLE_OR_UNKNOWN;
        }
        if !prog.ever_connected && now.duration_since(started) >= INITIAL_CONNECT_WINDOW {
            say(format!(
                "coordinator not reachable at {}",
                job.socket.display()
            ));
            return exit::UNAVAILABLE_OR_UNKNOWN;
        }
        tokio::time::sleep(pause.min(deadline.saturating_duration_since(now))).await;
        pause = (pause * 2).min(MAX_RETRY_PAUSE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_orb_envs_listed_vars_are_forwarded() {
        let get = |n: &str| match n {
            "ORB_TOKEN" => Some("t".to_owned()),
            "AMP_URL" => Some("u".to_owned()),
            "AMP_ORB_PROVIDER_TOKEN" => Some("secret".to_owned()),
            _ => None,
        };
        let env = collect_guest_env("ORB_TOKEN MISSING", get).unwrap();
        let names: Vec<_> = env.0.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["ORB_TOKEN"]);
        // Newer Amp CLIs set no ORB_ENVS; the token must still reach the guest.
        let env = collect_guest_env(&format!("{GUEST_ENV} "), get).unwrap();
        let names: Vec<_> = env.0.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["AMP_URL", "ORB_TOKEN"]);
        assert!(collect_guest_env("AMP_ORB_PROVIDER_TOKEN", get).is_err());
        assert!(collect_guest_env("bad-name", |_| Some("x".into())).is_err());
    }

    /// The client must allow what the coordinator does: deadlines follow the time the
    /// client has left.
    #[test]
    fn only_a_pause_that_saves_a_snapshot_waits_longer() {
        use pb::dispatch_request::Action as A;
        let pause = |id: Option<&str>| {
            A::Pause(pb::PauseRequest {
                project_snapshot_id: id.map(str::to_owned),
            })
        };
        let spawn = A::Spawn(pb::SpawnRequest {
            project_snapshot_id: Some("snap-1".into()),
            ..Default::default()
        });
        let of = |a: &A| budget(Some(a));
        assert_eq!(of(&pause(Some("snap-1"))), JobBudget::SNAPSHOT_PAUSE);
        for a in [pause(None), spawn, A::Delete(pb::DeleteRequest {})] {
            assert_eq!(of(&a), JobBudget::STANDARD, "{a:?}");
        }
    }

    #[test]
    fn cli_verdicts_blame_the_cli_only_for_contract_failures() {
        use pb::DispatchStatus as S;
        let failed = |code: pb::FailureCode| pb::DispatchResult {
            status: S::Failed as i32,
            outcome: Some(pb::CommandOutcome {
                result: Some(pb::command_outcome::Result::Failure(pb::CommandFailure {
                    code: code as i32,
                    message: String::new(),
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
        let status = |s: S| pb::DispatchResult {
            status: s as i32,
            ..Default::default()
        };
        assert_eq!(cli_verdict(&status(S::Succeeded), true), Some(true));
        // A paused orb proves nothing about the spawn env.
        assert_eq!(cli_verdict(&status(S::Succeeded), false), None);
        assert_eq!(cli_verdict(&status(S::Invalid), false), Some(false));
        assert_eq!(
            cli_verdict(&failed(pb::FailureCode::GuestBootstrapFailed), true),
            Some(false)
        );
        assert_eq!(
            cli_verdict(&failed(pb::FailureCode::InsufficientMemory), true),
            None
        );
        assert_eq!(cli_verdict(&status(S::Unavailable), true), None);
    }
}
