//! `orbd orb list|show|pause|move|delete`.

use super::{CliError, Exit, age, gib, orbs_client, size, table, to_json, utc};
use crate::model::unix_ms_now;
use orbd_proto::control::v1 as pb;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

/// An orb as `--json` prints it.
#[derive(Clone, Debug, Serialize)]
pub struct OrbJson {
    pub amp_orb_id: String,
    /// Amp thread of the orb (`T-<uuid>`).
    pub thread_id: String,
    /// Whether that thread is archived in Amp. Null when not known: the coordinator has
    /// no `amp_api_token_file`, Amp has not answered lately, the token may not read the
    /// thread, or the orb is not asleep or has a job.
    pub thread_archived: Option<bool>,
    /// Internal id: the orb's directory on its agent (`<state_dir>/orbs/<orb_id>`).
    pub orb_id: String,
    /// running, asleep, stopped, uncreated, deleting (a delete started and has not
    /// finished), lost (its agent was removed), or faulted (<last known state>).
    pub state: String,
    /// The last known state without the fault: running, asleep, stopped, ...
    pub stable_state: String,
    pub faulted: bool,
    pub state_since_unix_ms: u64,
    pub state_for_secs: u64,
    /// Agent the orb lives on (until an operator moves it, `orbd orb move`); null outside
    /// the agent fleet.
    pub agent_id: Option<String>,
    /// In the store, and on no agent.
    pub stored: bool,
    /// Then: the agents with a copy of it, any of which can start it.
    pub copies_on: Vec<String>,
    /// And the agent that an operator sent it to: it wakes there, if that can take it.
    pub sent_to: Option<String>,
    /// It cannot be moved now: its agent does without the store or is away, or there is none.
    pub cannot_move: bool,
    /// When it went to rest in the state its last backup has; null if there is none.
    pub backup_unix_ms: Option<u64>,
    /// Whether it has not been used since then.
    pub backup_current: Option<bool>,
    /// Why it gets no backup now.
    pub no_backup: Option<String>,
    /// An unfinished move of it, or what one left behind.
    pub r#move: Option<MoveJson>,
    /// Backend of an orb outside the agent fleet (e.g. boat).
    pub backend_id: Option<String>,
    pub overflow_agent: bool,
    pub orb_type: String,
    pub arch: String,
    pub runtime: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    /// Disk size (sparse; see `disk_allocated_bytes`).
    pub disk_size_bytes: u64,
    /// On the agent's disk: all of the orb's files, and the memory checkpoint among them
    /// (blocks shared with a cloned image count in full). Null when the agent does not
    /// report it.
    pub disk_allocated_bytes: Option<u64>,
    pub checkpoint_bytes: Option<u64>,
    pub created_unix_ms: u64,
    /// When Amp last spawned or paused it successfully (its creation if never).
    pub last_active_unix_ms: u64,
    pub fault: Option<String>,
    /// Why it could not start on its agent right now, as admission would refuse it;
    /// empty when it would, when it runs, or while it is starting.
    pub wake_blockers: Vec<Blocker>,
    /// Failures of one action since that action's last success: failed spawns if any,
    /// else the action that failed last.
    pub failures_since_success: u32,
    /// Latest first, at most 5.
    pub failures: Vec<FailureJson>,
    pub open_command: Option<CommandJson>,
    pub queued_requests: u32,
    /// Its delete failed: whether its thread's next message deletes it and its files (else
    /// that message is refused and the orb kept). Null when no delete of it failed.
    pub next_spawn_deletes: Option<bool>,
    /// It never started, and its next spawn does not start it on its agent but places it like a
    /// new orb, or is refused: why. Null otherwise.
    pub placed_anew: Option<String>,
}

/// Why something was or would be refused. `code` is a failure code in snake_case:
/// insufficient_memory, insufficient_disk, quota_exceeded (vCPUs), backend_unavailable
/// (its agent is down), ...
#[derive(Clone, Debug, Serialize)]
pub struct Blocker {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FailureJson {
    pub action: String,
    pub code: String,
    pub message: String,
    pub unix_ms: u64,
    /// Null for a request refused before a command was created (e.g. no capacity).
    pub operation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CommandJson {
    pub operation_id: String,
    pub action: String,
    pub generation: u64,
    pub status: String,
    pub created_unix_ms: u64,
    pub accepted_unix_ms: Option<u64>,
    pub finished_unix_ms: Option<u64>,
    pub result: String,
    pub failure: Option<FailureJson>,
}

fn nz(v: u64) -> Option<u64> {
    (v > 0).then_some(v)
}

fn some(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

/// `insufficient_memory` for `FAILURE_CODE_INSUFFICIENT_MEMORY`.
pub fn code_name(code: i32) -> String {
    match pb::FailureCode::try_from(code) {
        Ok(c) => c
            .as_str_name()
            .trim_start_matches("FAILURE_CODE_")
            .to_lowercase(),
        Err(_) => format!("code_{code}"),
    }
}

/// A refusal for room (memory, vCPUs or disk) rather than a fault.
pub fn is_capacity(code: &str) -> bool {
    matches!(
        code,
        "insufficient_memory" | "insufficient_disk" | "quota_exceeded"
    )
}

fn failure(f: &pb::OrbFailure) -> FailureJson {
    FailureJson {
        action: f.action.clone(),
        code: code_name(f.code),
        message: f.message.clone(),
        unix_ms: f.unix_ms,
        operation_id: some(&f.operation_id),
    }
}

fn command(c: &pb::OrbCommand) -> CommandJson {
    CommandJson {
        operation_id: c.operation_id.clone(),
        action: c.action.clone(),
        generation: c.generation,
        status: c.status.clone(),
        created_unix_ms: c.created_unix_ms,
        accepted_unix_ms: nz(c.accepted_unix_ms),
        finished_unix_ms: nz(c.finished_unix_ms),
        result: c.result.clone(),
        failure: c.failure.as_ref().map(failure),
    }
}

pub fn thread_id(amp_orb_id: &str) -> String {
    match amp_orb_id.strip_prefix("amp-") {
        // `amp-<uuid>-tools` is the sandbox of the same thread's agent tools.
        Some(rest) => format!("T-{}", rest.strip_suffix("-tools").unwrap_or(rest)),
        None => String::new(),
    }
}

impl OrbJson {
    pub fn from_pb(o: &pb::OrbInfo, now: u64) -> Self {
        let r = o.resources.unwrap_or_default();
        let stable = match o.state.strip_prefix("faulted (") {
            Some(rest) => rest.trim_end_matches(')').to_owned(),
            None => o.state.clone(),
        };
        Self {
            amp_orb_id: o.amp_orb_id.clone(),
            thread_id: thread_id(&o.amp_orb_id),
            thread_archived: o.thread_archived,
            orb_id: o.orb_id.clone(),
            state: o.state.clone(),
            stable_state: stable,
            faulted: !o.fault.is_empty(),
            state_since_unix_ms: o.observed_unix_ms,
            state_for_secs: now.saturating_sub(o.observed_unix_ms) / 1000,
            agent_id: some(&o.agent_id),
            stored: o.stored,
            copies_on: o.copies_on.clone(),
            sent_to: some(&o.sent_to),
            cannot_move: o.cannot_move,
            backup_unix_ms: o.backup.as_ref().map(|b| b.unix_ms),
            backup_current: o.backup.as_ref().map(|b| b.current),
            no_backup: some(&o.no_backup),
            r#move: o.r#move.as_ref().map(MoveJson::from_pb),
            backend_id: some(&o.backend_id),
            overflow_agent: o.overflow_agent,
            orb_type: o.offering_id.clone(),
            arch: o.arch.clone(),
            runtime: o.runtime.clone(),
            vcpus: r.vcpus,
            memory_bytes: r.memory_bytes,
            disk_size_bytes: r.disk_bytes,
            disk_allocated_bytes: o.disk.as_ref().map(|d| d.allocated_bytes),
            checkpoint_bytes: o.disk.as_ref().map(|d| d.checkpoint_bytes),
            created_unix_ms: o.created_unix_ms,
            last_active_unix_ms: o.last_active_unix_ms,
            fault: some(&o.fault),
            wake_blockers: o
                .wake_blockers
                .iter()
                .map(|b| Blocker {
                    code: code_name(b.code),
                    message: b.message.clone(),
                })
                .collect(),
            failures_since_success: o.failures_since_success,
            failures: o.failures.iter().map(failure).collect(),
            open_command: o.open_command.as_ref().map(command),
            queued_requests: o.queued_requests,
            next_spawn_deletes: o.next_spawn_deletes,
            placed_anew: some(&o.placed_anew),
        }
    }

    /// Its agent, or its backend outside the agent fleet.
    pub fn host(&self) -> &str {
        if self.stored {
            return "the store";
        }
        self.agent_id
            .as_deref()
            .or(self.backend_id.as_deref())
            .unwrap_or("")
    }

    pub fn running(&self) -> bool {
        self.stable_state == "running" && self.state != "deleting"
    }

    pub fn asleep(&self) -> bool {
        matches!(self.state.as_str(), "asleep" | "stopped")
    }

    /// Asleep, and its thread is known to be archived.
    pub fn archived(&self) -> bool {
        self.asleep() && self.thread_archived == Some(true)
    }

    pub fn blocked_by(&self, code: &str) -> bool {
        self.wake_blockers.iter().any(|b| b.code == code)
    }

    /// Its agent lacks room for it (memory or vCPUs).
    pub fn blocked_by_room(&self) -> bool {
        self.blocked_by("insufficient_memory") || self.blocked_by("quota_exceeded")
    }

    /// How long a running orb has gone without Amp starting or pausing it, if a day or
    /// more: Amp never touches the orb of a deleted thread again. (Not how long it has
    /// run: an agent restart restores it, which renews its state.)
    pub fn undriven_for(&self, now: u64) -> Option<u64> {
        let t = now.saturating_sub(self.last_active_unix_ms);
        (self.running() && self.open_command.is_none() && t >= 86_400_000).then_some(t)
    }

    /// How long its open command has been in flight, if over 10 minutes.
    pub fn stuck_for(&self, now: u64) -> Option<u64> {
        let c = self.open_command.as_ref()?;
        let t = now.saturating_sub(c.created_unix_ms);
        (t > 10 * 60_000).then_some(t)
    }

    /// Its delete started and nothing is running it any more: it failed.
    pub fn delete_failed(&self) -> bool {
        self.state == "deleting" && self.open_command.is_none() && self.queued_requests == 0
    }

    /// What to do about its failed delete, and what becomes of its files.
    pub fn failed_delete_hint(&self) -> String {
        let (id, host) = (&self.amp_orb_id, self.host());
        let next = match self.next_spawn_deletes {
            Some(true) => format!(
                "its thread's next message deletes it, files and all, and starts a new orb: copy any file still needed from its disk on {host} before that"
            ),
            Some(false) => format!(
                "orbd keeps it and its files on {host}, and refuses its thread's messages until it is deleted"
            ),
            None => "it is kept until then".into(),
        };
        format!("`orbd orb delete --force {id}` deletes it now; {next}")
    }

    /// Its last spawn was refused for room.
    fn refused_for_room(&self) -> bool {
        let last = self.failures.first();
        last.is_some_and(|f| f.action == "spawn" && is_capacity(&f.code)) && !self.running()
    }

    /// Its last spawn was refused for room it has now: it wakes on its thread's next
    /// message. Not known of Boat, which has quotas and a wallet of its own.
    pub fn refused_but_fits_now(&self) -> bool {
        self.refused_for_room()
            && self.wake_blockers.is_empty()
            && self.placed_anew.is_none()
            && self.agent_id.is_some()
    }

    /// Its last spawn was refused for room, and the next one goes elsewhere or is refused.
    pub fn refused_and_placed_anew(&self) -> Option<&str> {
        let why = self.placed_anew.as_deref();
        why.filter(|_| self.refused_for_room() && self.wake_blockers.is_empty())
    }

    /// Whose log tells about it: its agent's, or the coordinator's if it has none (Boat).
    fn log(&self) -> String {
        match &self.agent_id {
            Some(a) => format!("the agent's log on {a}"),
            None => "the coordinator's log".into(),
        }
    }

    /// The resources its blockers name: `memory`, `vCPUs`, `disk`, `agent down`.
    fn blocker_short(&self) -> String {
        let mut v: Vec<&str> = self
            .wake_blockers
            .iter()
            .map(|b| match b.code.as_str() {
                "insufficient_memory" => "memory",
                "quota_exceeded" => "vCPUs",
                "insufficient_disk" => "disk",
                "backend_unavailable" if self.agent_id.is_none() => "unavailable",
                "backend_unavailable" => "agent down",
                other => other,
            })
            .collect();
        v.dedup();
        v.join(", ")
    }

    /// One-line note for `orb list`.
    fn note(&self, now: u64) -> String {
        let mut n = Vec::new();
        if let Some(f) = &self.fault {
            n.push(format!("fault: {f}"));
        }
        if self.delete_failed() {
            n.push("delete failed".into());
        }
        if self.state == "lost" {
            n.push("its agent was removed".into());
        }
        if self.failures_since_success > 0 {
            let last = &self.failures[0];
            let times = match self.failures_since_success {
                1 => String::new(),
                k => format!(" ({k} failures)"),
            };
            if !self.wake_blockers.is_empty() {
                n.push(format!("can't wake: {}{times}", self.blocker_short()));
            } else if self.refused_but_fits_now() {
                n.push(format!("spawn refused{times}, fits now"));
            } else {
                n.push(format!("{} failed: {}{times}", last.action, last.code));
            }
        } else if !self.wake_blockers.is_empty() {
            n.push(format!("would not fit now: {}", self.blocker_short()));
        }
        if let Some(c) = &self.open_command {
            n.push(format!(
                "{} in flight {}",
                c.action,
                age(now.saturating_sub(c.created_unix_ms))
            ));
        }
        if self.queued_requests > 0 {
            n.push(format!("{} queued", self.queued_requests));
        }
        if self.archived() {
            n.push("thread archived".into());
        }
        n.join("; ")
    }
}

/// `orb list` filters.
#[derive(Clone, Debug, Default)]
pub struct ListFilter {
    pub agent: Option<String>,
    pub state: Option<String>,
    /// Asleep or stopped for at least this long.
    pub asleep_for: Option<Duration>,
    /// Only asleep or stopped orbs whose thread is known to be archived.
    pub archived: bool,
    /// Only orbs named by a problem of `orbd status` of severity warning or error.
    pub problems: bool,
}

pub async fn fetch(socket: &Path) -> Result<pb::ListOrbsResponse, CliError> {
    Ok(orbs_client(socket)
        .await?
        .list_orbs(pb::ListOrbsRequest {})
        .await
        .map_err(|s| CliError::from_status(&s, Some("listing orbs")))?
        .into_inner())
}

pub async fn list(socket: &Path, f: &ListFilter, json: bool) -> Result<String, CliError> {
    let now = unix_ms_now();
    let listed = fetch(socket).await?;
    if f.archived && !listed.checks_threads {
        return Err(CliError::new(
            Exit::Usage,
            "the coordinator does not know which threads are archived",
        )
        .hint("set `amp_api_token_file` in its configuration"));
    }
    let threads_error = Some(listed.threads_error).filter(|e| !e.is_empty());
    let all: Vec<OrbJson> = listed
        .orbs
        .iter()
        .map(|o| OrbJson::from_pb(o, now))
        .collect();
    let named: Option<std::collections::HashSet<String>> = if f.problems {
        let agents = super::status::agents(socket).await?;
        let problems =
            super::status::problems(&agents, &all, super::status::Thresholds::default(), now);
        Some(
            problems
                .into_iter()
                .filter(|p| p.severity != super::status::Severity::Info)
                .flat_map(|p| p.amp_orb_ids)
                .collect(),
        )
    } else {
        None
    };
    let mut unknown = 0;
    let orbs: Vec<OrbJson> = all
        .into_iter()
        .filter(|o| f.agent.as_ref().is_none_or(|a| o.host() == a))
        .filter(|o| {
            f.state
                .as_ref()
                .is_none_or(|s| o.state == *s || (s == "faulted" && o.faulted))
        })
        .filter(|o| {
            f.asleep_for
                .is_none_or(|d| o.asleep() && o.state_for_secs >= d.as_secs())
        })
        .filter(|o| named.as_ref().is_none_or(|n| n.contains(&o.amp_orb_id)))
        .filter(|o| {
            unknown += usize::from(o.asleep() && o.thread_archived.is_none());
            !f.archived || o.archived()
        })
        .collect();
    if json {
        #[derive(Serialize)]
        struct Out {
            now_unix_ms: u64,
            /// Why the coordinator's last check for archived threads failed; null if it
            /// did not, or makes none.
            threads_error: Option<String>,
            orbs: Vec<OrbJson>,
        }
        return Ok(to_json(&Out {
            now_unix_ms: now,
            threads_error,
            orbs,
        }));
    }
    // An empty or short list must not read as "nothing else is archived".
    let mut note = String::new();
    if f.archived && unknown > 0 {
        note = format!("not known for {unknown} other asleep orbs");
        if let Some(e) = threads_error {
            note.push_str(&format!(" (the last check failed: {e})"));
        }
        note.push('\n');
    }
    if orbs.is_empty() {
        return Ok(format!("no orbs\n{note}"));
    }
    let rows: Vec<Vec<String>> = orbs
        .iter()
        .map(|o| {
            vec![
                o.amp_orb_id.clone(),
                o.state.clone(),
                age(o.state_for_secs * 1000),
                match &o.sent_to {
                    Some(to) => format!("{}, for {to}", o.host()),
                    None => o.host().to_owned(),
                },
                o.orb_type.clone(),
                o.arch.clone(),
                size(o.disk_allocated_bytes),
                size(o.checkpoint_bytes),
                match (o.backup_unix_ms, o.backup_current) {
                    (Some(at), Some(true)) => format!("{} ago", age(now.saturating_sub(at))),
                    (Some(at), _) => format!("older, {} ago", age(now.saturating_sub(at))),
                    _ => "-".into(),
                },
                o.note(now),
            ]
        })
        .collect();
    let table = table(
        &[
            "ORB", "STATE", "FOR", "AGENT", "TYPE", "ARCH", "DISK", "CKPT", "BACKUP", "NOTE",
        ],
        &rows,
    );
    Ok(table + &note)
}

#[derive(Serialize)]
struct ShowJson {
    now_unix_ms: u64,
    #[serde(flatten)]
    orb: OrbJson,
    amp_endpoint: String,
    image_ref: String,
    spec_digest: String,
    generation: u64,
    /// Latest first.
    commands: Vec<CommandJson>,
    /// Amp requests the coordinator holds (finished ones for about an hour), latest first.
    requests: Vec<RequestJson>,
    /// Suggested next steps.
    hints: Vec<String>,
}

#[derive(Serialize)]
struct RequestJson {
    action: String,
    status: String,
    start_unix_ms: u64,
    result: Option<String>,
    message: Option<String>,
    operation_id: Option<String>,
}

pub async fn show(socket: &Path, orb: &str, history: u32, json: bool) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .get_orb(pb::GetOrbRequest {
            orb: orb.to_owned(),
            history,
        })
        .await
        .map_err(|s| CliError::from_status(&s, None))?
        .into_inner();
    let now = unix_ms_now();
    let info = r.orb.unwrap_or_default();
    let o = OrbJson::from_pb(&info, now);
    let hints = hints(&o, now);
    let commands: Vec<CommandJson> = r.commands.iter().map(command).collect();
    let requests: Vec<RequestJson> = r
        .requests
        .iter()
        .map(|q| RequestJson {
            action: q.action.clone(),
            status: q.status.clone(),
            start_unix_ms: q.start_unix_ms,
            result: some(&q.result),
            message: some(&q.message),
            operation_id: some(&q.operation_id),
        })
        .collect();
    if json {
        return Ok(to_json(&ShowJson {
            now_unix_ms: now,
            orb: o,
            amp_endpoint: r.amp_endpoint,
            image_ref: r.image_ref,
            spec_digest: r.spec_digest,
            generation: r.generation,
            commands,
            requests,
            hints,
        }));
    }

    let mut out = String::new();
    let mut kv = |k: &str, v: String| out.push_str(&format!("  {k:<11} {v}\n"));
    let ago = |t: u64| age(now.saturating_sub(t));
    kv(
        "thread",
        match o.thread_archived {
            Some(true) => format!("{} (archived)", o.thread_id),
            Some(false) => format!("{} (not archived)", o.thread_id),
            None => o.thread_id.clone(),
        },
    );
    kv(
        "orb id",
        format!("{} (its directory on the agent)", o.orb_id),
    );
    kv(
        "state",
        format!(
            "{} for {} (since {}), generation {}",
            o.state,
            age(o.state_for_secs * 1000),
            utc(o.state_since_unix_ms),
            r.generation
        ),
    );
    if let Some(f) = &o.fault {
        kv("fault", f.clone());
    }
    kv(
        "agent",
        format!(
            "{}{}",
            o.host(),
            match (o.overflow_agent, &o.copies_on[..]) {
                (_, on @ [_, ..]) => format!(" (copies on: {})", on.join(", ")),
                (true, _) => " (overflow)".into(),
                _ => String::new(),
            } + &o
                .sent_to
                .iter()
                .map(|to| format!(", sent to {to}: it wakes there, if that can take it"))
                .collect::<String>()
        ),
    );
    if let Some(m) = &o.r#move {
        kv("move", m.line(now));
    }
    kv(
        "type",
        format!(
            "{}: {} vCPUs, {} memory, {} disk, {}, {}",
            o.orb_type,
            o.vcpus,
            gib(o.memory_bytes),
            gib(o.disk_size_bytes),
            o.arch,
            o.runtime
        ),
    );
    kv(
        "on disk",
        match (o.disk_allocated_bytes, o.checkpoint_bytes) {
            (Some(a), Some(c)) => format!("{} ({} of it the memory checkpoint)", gib(a), gib(c)),
            _ => "not reported by the agent".into(),
        },
    );
    let at = o.backup_unix_ms.map(|at| format!("{} ago", ago(at)));
    match (at, &o.no_backup) {
        (Some(at), None) => kv("backup", format!("as it was {at}")),
        (Some(at), Some(w)) => kv("backup", format!("an older one, as it was {at}; {w}")),
        (None, Some(w)) => kv("backup", format!("none; {w}")),
        (None, None) => {}
    }
    kv("image", r.image_ref.clone());
    kv(
        "created",
        format!(
            "{} ({} ago)",
            utc(o.created_unix_ms),
            ago(o.created_unix_ms)
        ),
    );
    kv(
        "last active",
        format!("{} ago (last spawn or pause)", ago(o.last_active_unix_ms)),
    );
    if o.asleep() || o.state == "uncreated" || o.placed_anew.is_some() {
        let starting = o.open_command.as_ref().is_some_and(|c| c.action == "spawn");
        kv(
            "wake check",
            if starting {
                "starting now".into()
            } else if let Some(why) = o
                .placed_anew
                .as_ref()
                .filter(|_| o.wake_blockers.is_empty())
            {
                format!("never started, and is placed like a new orb, or refused: {why}")
            } else if o.wake_blockers.is_empty() {
                "fits on its agent now".into()
            } else {
                format!(
                    "would be refused: {}",
                    o.wake_blockers
                        .iter()
                        .map(|b| b.message.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            },
        );
    }
    match &o.open_command {
        Some(c) => kv(
            "in flight",
            format!(
                "{} (operation {}, {}, for {}), {} queued behind it",
                c.action,
                c.operation_id,
                c.status,
                ago(c.created_unix_ms),
                o.queued_requests
            ),
        ),
        None if o.queued_requests > 0 => kv("in flight", format!("{} queued", o.queued_requests)),
        None => {}
    }
    if o.failures_since_success > 0 {
        let a = &o.failures[0].action;
        kv(
            "failing",
            format!(
                "{} {a} failures since its last successful {a}:",
                o.failures_since_success
            ),
        );
        for f in &o.failures {
            out.push_str(&format!(
                "                {} ago  {}: {}\n",
                ago(f.unix_ms),
                f.code,
                f.message
            ));
        }
    }

    out.insert_str(0, &format!("{}\n", o.amp_orb_id));
    if !commands.is_empty() {
        out.push_str("\nCOMMANDS (latest first)\n");
        let rows: Vec<Vec<String>> = commands
            .iter()
            .map(|c| {
                let took = match c.finished_unix_ms {
                    Some(f) => format!(
                        "{:.1}s",
                        f.saturating_sub(c.created_unix_ms) as f64 / 1000.0
                    ),
                    None => "-".into(),
                };
                let result = match &c.failure {
                    Some(f) => format!("failed: {}: {}", f.code, f.message),
                    None => c.result.clone(),
                };
                vec![
                    format!("{} ago", ago(c.created_unix_ms)),
                    c.action.clone(),
                    c.generation.to_string(),
                    c.status.clone(),
                    took,
                    result,
                ]
            })
            .collect();
        out.push_str(&table(
            &["WHEN", "ACTION", "GEN", "STATUS", "TOOK", "RESULT"],
            &rows,
        ));
    }
    if !requests.is_empty() {
        out.push_str("\nAMP REQUESTS (latest first; finished ones are kept for about an hour)\n");
        let rows: Vec<Vec<String>> = requests
            .iter()
            .map(|q| {
                vec![
                    format!("{} ago", ago(q.start_unix_ms)),
                    q.action.clone(),
                    q.status.clone(),
                    q.message.clone().unwrap_or_default(),
                ]
            })
            .collect();
        out.push_str(&table(&["WHEN", "ACTION", "STATUS", "RESULT"], &rows));
    }
    if !hints.is_empty() {
        out.push_str("\nNEXT\n");
        for h in &hints {
            out.push_str(&format!("  - {h}\n"));
        }
    }
    Ok(out)
}

/// What an operator could do about the orb's state, if anything.
pub fn hints(o: &OrbJson, now: u64) -> Vec<String> {
    let mut h = Vec::new();
    let id = &o.amp_orb_id;
    let host = o.host();
    if o.state == "lost" {
        h.push(format!(
            "its agent {host} was removed, and no other agent has said that it has a copy. One that is away now may have one (`orbd agent list`), and says so once it is back. If the store has it, `orbd orb restore {id}` says what would be lost, and brings it back. Without either, `orbd orb delete --force {id}` lets its thread start over"
        ));
        return h;
    }
    if o.agent_id.is_none() && !o.stored && o.blocked_by("backend_unavailable") {
        let why = o.wake_blockers.iter().map(|b| b.message.as_str());
        h.extend(why.map(String::from));
    } else if o.blocked_by("backend_unavailable") && !o.stored {
        h.push(format!(
            "its agent {host} is down, and its disk is there: it wakes once the agent is back (`orbd agent list`)"
        ));
    }
    if o.blocked_by_room() && o.stored {
        h.push(format!(
            "it needs {}, which no agent that can take it has free: delete orbs whose threads are gone (`orbd orb delete --force <id>`, no checkpoint written) or pause idle ones (`orbd orb list --state running`)",
            gib(o.memory_bytes)
        ));
    } else if o.blocked_by_room() && o.agent_id.is_none() {
        h.push(format!(
            "the orbs that run on {host} hold its `capacity` in the coordinator's configuration: raise that, or pause or delete idle ones there"
        ));
    } else if o.blocked_by_room() {
        h.push(format!(
            "it needs {} on {host}, which is full. {} there: delete orbs whose threads are gone (`orbd orb delete --force <id>`, no checkpoint written) or pause idle ones (`orbd orb list --agent {host} --state running`)",
            gib(o.memory_bytes),
            match o.cannot_move {
                true => "Make room".into(),
                false => format!("Move it to an agent with room (`orbd orb move {id} --to <agent>`), or make room"),
            }
        ));
    }
    if o.blocked_by("insufficient_disk") {
        h.push(format!(
            "{host} is short of disk: delete orbs of archived threads there (`orbd orb list --agent {host} --asleep-days 3`, then `orbd orb delete <id>`)"
        ));
    }
    if o.fault.is_some() && o.agent_id.is_none() {
        h.push(format!("faulted: read {} for orb {}", o.log(), o.orb_id));
    } else if o.fault.is_some() {
        h.push(format!(
            "faulted: read the agent's log on {host} for orb {} (and `<state_dir>/orbs/{}/logs/`)",
            o.orb_id, o.orb_id
        ));
    }
    if o.delete_failed() {
        h.push(format!(
            "its delete did not finish: {}",
            o.failed_delete_hint()
        ));
    }
    if let Some(t) = o.stuck_for(now) {
        h.push(format!(
            "a command has been in flight for {}; {} says what it is doing",
            age(t),
            o.log()
        ));
    }
    if let Some(why) = o
        .placed_anew
        .as_ref()
        .filter(|_| o.wake_blockers.is_empty())
    {
        h.push(format!(
            "it never started, and does not start on {host}: {why}. Its thread's next message places it like a new orb, or is refused if no agent can take one (`orbd status`)"
        ));
    } else if let Some(f) = o.failures.first()
        && o.wake_blockers.is_empty()
        && o.fault.is_none()
    {
        if o.refused_but_fits_now() {
            h.push("its last spawn was refused for room it has now: its thread's next message wakes it".into());
        } else if f.action == "pause" && f.code == "insufficient_disk" {
            h.push(format!(
                "it could not be paused: no disk on {host} for its memory checkpoint, so it keeps running and holding its memory. Free disk there (`orbd orb list --agent {host} --asleep-days 3`)"
            ));
        } else {
            h.push(format!(
                "the last {} failed ({}); {} has the details",
                f.action,
                f.code,
                o.log()
            ));
        }
    }
    if let Some(t) = o.undriven_for(now) {
        h.push(format!(
            "running with no spawn or pause from Amp for {}: Amp never pauses the orb of a deleted thread. If its thread is gone, `orbd orb delete --force {id}` (frees its memory without writing a checkpoint); otherwise `orbd orb pause {id}`",
            age(t)
        ));
    }
    if o.archived() {
        h.push(format!(
            "its thread is archived: `orbd orb delete {id}` (once asleep an hour) frees {}. Its files go with it, uncommitted and unpushed work too",
            o.disk_allocated_bytes.map_or("its disk".into(), gib)
        ));
    } else if o.asleep() && o.thread_archived.is_none() && o.state_for_secs >= 3 * 86_400 {
        h.push(format!(
            "asleep for {}: if its thread is archived, `orbd orb delete {id}` frees {}",
            age(o.state_for_secs * 1000),
            o.disk_allocated_bytes.map_or("its disk".into(), gib)
        ));
    }
    h
}

fn job_error(s: &tonic::Status, what: &str) -> CliError {
    let e = CliError::from_status(s, Some(what));
    match e.exit {
        Exit::Refused => e.hint(
            "nothing was done; `orbd orb show <orb>` says what it is doing: wait, or `orbd orb pause` it first",
        ),
        Exit::Failed => e.hint("`orbd orb show <orb>` shows whether it happened and why it failed"),
        _ => e,
    }
}

pub async fn delete(
    socket: &Path,
    orb: &str,
    min_asleep: Option<Duration>,
    give_up: bool,
    json: bool,
) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .delete_orb(pb::DeleteOrbRequest {
            amp_orb_id: orb.to_owned(),
            min_asleep_secs: min_asleep.unwrap_or_default().as_secs(),
            force: min_asleep.is_none(),
            give_up,
            drop_given_up: false,
        })
        .await
        .map_err(|s| job_error(&s, &format!("{orb} not deleted")))?;
    let message = r.into_inner().message;
    let what = match message.contains("goes on trying to delete it") {
        true => "given up",
        false => "deleted",
    };
    done(orb, what, message, json)
}

pub async fn drop_given_up(socket: &Path, orb: &str, json: bool) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .delete_orb(pb::DeleteOrbRequest {
            amp_orb_id: orb.to_owned(),
            drop_given_up: true,
            ..Default::default()
        })
        .await
        .map_err(|s| CliError::from_status(&s, Some(&format!("{orb} not dropped"))))?;
    done(orb, "dropped", r.into_inner().message, json)
}

pub async fn pause(socket: &Path, orb: &str, json: bool) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .pause_orb(pb::PauseOrbRequest {
            amp_orb_id: orb.to_owned(),
        })
        .await
        .map_err(|s| job_error(&s, &format!("{orb} not paused")))?;
    done(orb, "paused", r.into_inner().message, json)
}

/// An orb on its way to an agent, by way of the store (see `coordinator::errand`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MoveJson {
    /// What it waits for: "being stored", "being fetched", ...
    pub phase: String,
    pub from: String,
    pub to: String,
    pub began_unix_ms: u64,
}

impl MoveJson {
    fn from_pb(m: &pb::OrbMove) -> Self {
        Self {
            phase: m.phase.clone(),
            from: m.from.clone(),
            to: m.to.clone(),
            began_unix_ms: m.began_unix_ms,
        }
    }

    pub fn age(&self, now: u64) -> Duration {
        Duration::from_millis(now.saturating_sub(self.began_unix_ms))
    }

    /// How far it is, in one line.
    pub fn line(&self, now: u64) -> String {
        let since = age(self.age(now).as_millis() as u64);
        format!("to {}: {}, for {since}", self.to, self.phase)
    }
}

/// Says on stderr how the move of `orb` goes, whenever that changes, until dropped.
async fn progress(socket: &Path, orb: &str) {
    let mut last = String::new();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Ok(mut c) = orbs_client(socket).await else {
            continue;
        };
        let get = pb::GetOrbRequest {
            orb: orb.to_owned(),
            history: 1,
        };
        let Ok(r) = c.get_orb(get).await else {
            continue;
        };
        let Some(m) = r.into_inner().orb.and_then(|o| o.r#move) else {
            continue;
        };
        let line = MoveJson::from_pb(&m).line(unix_ms_now());
        // Not again for the time that passed only.
        let what = line.split(", for ").next().unwrap_or_default().to_owned();
        if what != last {
            eprintln!("{line}");
            last = what;
        }
    }
}

pub async fn cancel_move(socket: &Path, orb: &str, json: bool) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .cancel_move(pb::CancelMoveRequest {
            amp_orb_id: orb.to_owned(),
        })
        .await
        .map_err(|s| CliError::from_status(&s, Some(&format!("{orb}: move not cancelled"))))?;
    done(orb, "move", r.into_inner().message, json)
}

/// Says that `orb` is on the agent `on`.
pub async fn locate(
    socket: &Path,
    orb: &str,
    on: &str,
    force: bool,
    json: bool,
) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .locate(pb::LocateRequest {
            amp_orb_id: orb.to_owned(),
            agent_id: on.to_owned(),
            force,
        })
        .await
        .map_err(|s| CliError::from_status(&s, Some(&format!("{orb}: not changed"))))?;
    done(orb, "located", r.into_inner().message, json)
}

/// Takes over every orb that the agent `on` has and the coordinator does not know, and says what
/// came of each; false if one was not taken over.
pub async fn locate_all(socket: &Path, on: &str, json: bool) -> Result<(String, bool), CliError> {
    let listed = fetch(socket).await?;
    let its = |u: &&pb::UnknownOrb| u.agent_id == on && u.recorded.is_empty();
    let (mut out, mut lines, mut all) = (String::new(), Vec::new(), true);
    for u in listed.unknown.iter().filter(its) {
        let orb = match &*u.amp_orb_id {
            "" => &u.orb_id,
            amp => amp,
        };
        let r = match u.amp_orb_id.is_empty() {
            true => Err(format!("{on} has not said whose orb it is")),
            false => locate(socket, orb, on, false, false)
                .await
                .map_err(|e| e.message),
        };
        all &= r.is_ok();
        let (result, message) = match r {
            Ok(m) => ("located", m),
            Err(m) => ("refused", m + "\n"),
        };
        out += &message;
        lines.push(serde_json::json!({
            "orb": orb, "result": result, "message": message.trim_end(),
        }));
    }
    if json {
        return Ok((to_json(&lines), all));
    }
    if lines.is_empty() {
        out = format!("{on} has no orb that the coordinator does not know\n");
    }
    Ok((out, all))
}

pub fn not_all_located() -> CliError {
    CliError::new(Exit::Refused, "some were not taken over (see above)")
}

pub async fn move_to(
    socket: &Path,
    orb: &str,
    to: &str,
    lose_processes: bool,
    change_pool: bool,
    json: bool,
) -> Result<String, CliError> {
    let mut client = orbs_client(socket).await?;
    let ask = client.move_orb(pb::MoveOrbRequest {
        amp_orb_id: orb.to_owned(),
        to_agent: to.to_owned(),
        lose_processes,
        change_pool,
    });
    let r = tokio::select! {
        r = ask => r,
        () = progress(socket, orb) => unreachable!("it never ends"),
    };
    let mut message = r
        .map_err(|s| CliError::from_status(&s, Some(&format!("{orb} not moved"))))?
        .into_inner()
        .message;
    let get = pb::GetOrbRequest {
        orb: orb.to_owned(),
        history: 1,
    };
    let now = client.get_orb(get).await.ok();
    if let Some(o) = now.and_then(|r| r.into_inner().orb)
        && !o.wake_blockers.is_empty()
    {
        let why: Vec<_> = o.wake_blockers.iter().map(|b| b.message.as_str()).collect();
        message += &format!(". It would not wake now: {}", why.join("; "));
    }
    done(orb, "moved", message, json)
}

pub async fn restore(
    socket: &Path,
    orb: &str,
    to: Option<String>,
    [lose_changes, old_host_off, deleted, change_pool]: [bool; 4],
    json: bool,
) -> Result<String, CliError> {
    let mut client = orbs_client(socket).await?;
    let ask = client.restore_orb(pb::RestoreOrbRequest {
        orb: orb.to_owned(),
        to_agent: to.unwrap_or_default(),
        lose_changes,
        old_host_off,
        deleted,
        change_pool,
    });
    let r = tokio::select! {
        r = ask => r,
        () = progress(socket, orb) => unreachable!("it never ends"),
    };
    let r = r.map_err(|s| CliError::from_status(&s, Some(&format!("{orb} not restored"))))?;
    done(orb, "restored", r.into_inner().message, json)
}

/// `orbd orb backups`.
pub async fn backups(socket: &Path, json: bool) -> Result<String, CliError> {
    let now = unix_ms_now();
    let r = orbs_client(socket)
        .await?
        .list_backups(pb::ListBackupsRequest {})
        .await
        .map_err(|s| CliError::from_status(&s, None))?;
    let orbs = r.into_inner().orbs;
    let time = |ms: u64| Some(ms).filter(|ms| *ms > 0);
    if json {
        let orbs: Vec<_> = orbs
            .iter()
            .map(|o| {
                serde_json::json!({
                    "amp_orb_id": o.amp_orb_id,
                    "orb_id": o.orb_id,
                    "agent_id": o.agent_id,
                    "backup_unix_ms": o.unix_ms,
                    "used_bytes": o.used_bytes,
                    "known": o.known,
                    "used_since_unix_ms": time(o.used_since_unix_ms),
                    "deleted_unix_ms": time(o.deleted_unix_ms),
                    "damaged_unix_ms": time(o.damaged_unix_ms),
                    "checked_unix_ms": time(o.checked_unix_ms),
                    "later_unreadable": o.later_unreadable,
                })
            })
            .collect();
        return Ok(to_json(&serde_json::json!({
            "now_unix_ms": now,
            "backups": orbs,
        })));
    }
    if orbs.is_empty() {
        return Ok("no backups\n".into());
    }
    let mut out = String::new();
    for o in orbs {
        let ago = |ms: u64| super::age(now.saturating_sub(ms));
        let since = match (time(o.deleted_unix_ms), time(o.used_since_unix_ms)) {
            (Some(t), _) => format!(", deleted {} ago", ago(t)),
            (None, Some(t)) => format!(", used since {} ago", ago(t)),
            (None, None) if o.known => String::new(),
            (None, None) => ", not an orb here now".into(),
        };
        let found = match (time(o.damaged_unix_ms), time(o.checked_unix_ms)) {
            (Some(t), _) => format!(", found damaged {} ago", ago(t)),
            (None, Some(t)) => format!(", checked {} ago", ago(t)),
            (None, None) => String::new(),
        };
        let later = match o.later_unreadable {
            true => "; there is a later one that cannot be read",
            false => "",
        };
        out += &format!(
            "{}  as it was {} ago on {}, {:.1} GiB{since}{found}{later}\n",
            o.amp_orb_id,
            ago(o.unix_ms),
            o.agent_id,
            o.used_bytes as f64 / (1u64 << 30) as f64,
        );
    }
    Ok(out)
}

/// `orbd agent confirm-hosts`.
pub async fn confirm_hosts(socket: &Path) -> Result<String, CliError> {
    orbs_client(socket)
        .await?
        .confirm_hosts(pb::ConfirmHostsRequest {})
        .await
        .map_err(|s| CliError::from_status(&s, None))?;
    Ok("all hosts are back: new orbs are made, and those that slept long are deleted\n".into())
}

/// `orbd orb backups --use-bucket`.
pub async fn use_bucket(socket: &Path, json: bool) -> Result<String, CliError> {
    let r = orbs_client(socket)
        .await?
        .use_bucket(pb::UseBucketRequest {})
        .await
        .map_err(|s| CliError::from_status(&s, None))?;
    let key = r.into_inner().key_file;
    Ok(match json {
        true => to_json(&serde_json::json!({ "result": "in_use", "key_file": key })),
        false => format!(
            "this coordinator writes its backups to the bucket now\nKeep a copy of {key} off this \
             host: nothing in the bucket can be read without it, and nobody can make it again.\n"
        ),
    })
}

/// Before the names of damaged objects that are of an orb's memory, not of its disk.
pub const OF_MEMORY: &str = "memory: ";

/// `orbd orb check-backup`: what is left to print, as the text comes line by line, and what is
/// wrong: damage, or else why a backup was not checked. `orb`: None for all.
pub async fn check_backups(
    socket: &Path,
    orb: Option<&str>,
    on: &str,
    json: bool,
) -> Result<(String, Option<CliError>), CliError> {
    let mut client = orbs_client(socket).await?;
    let orbs = match orb {
        Some(o) => vec![o.to_owned()],
        None => {
            let r = client.list_backups(pb::ListBackupsRequest {}).await;
            let r = r.map_err(|s| CliError::from_status(&s, None))?.into_inner();
            r.orbs.into_iter().map(|o| o.orb_id).collect()
        }
    };
    let (mut all, mut damaged, mut unchecked) = (Vec::new(), false, None);
    // One after the other: each reads as fast as the network allows.
    for orb in orbs {
        let ask = pb::CheckBackupRequest {
            orb: orb.clone(),
            on_agent: on.to_owned(),
        };
        let (line, value) = match client.check_backup(ask).await {
            Ok(r) => {
                let r = r.into_inner();
                let of_memory = |n: &String| n.strip_prefix(OF_MEMORY).map(str::to_owned);
                let memory: Vec<String> = r.damaged.iter().filter_map(of_memory).collect();
                let disk: Vec<_> = r
                    .damaged
                    .iter()
                    .filter(|n| of_memory(n).is_none())
                    .collect();
                damaged |= !r.damaged.is_empty();
                let line = match (disk.len(), memory.len()) {
                    (0, 0) => format!(
                        "{}  as it was stored: {} read on {}",
                        r.amp_orb_id,
                        super::gib(r.bytes),
                        r.agent_id
                    ),
                    (0, n) => format!(
                        "{}  its memory is damaged: {n} objects are missing or not as they were \
                         stored. Its disk is as it was stored. If no agent has a copy of the orb, \
                         it starts from its disk, without its programs",
                        r.amp_orb_id
                    ),
                    (1, 0) if disk[0].starts_with("records/") => format!(
                        "{}  damaged: its record {} cannot be read. If an agent has the orb, or a \
                         copy, the next backup replaces it",
                        r.amp_orb_id, disk[0]
                    ),
                    (n, m) => format!(
                        "{}  damaged: {n} objects are missing or not as they were stored{}. The \
                         next backup stores them again, once the orb is at rest on its agent",
                        r.amp_orb_id,
                        match m {
                            0 => String::new(),
                            m => format!(", and {m} of its memory"),
                        }
                    ),
                };
                let value = serde_json::json!({
                    "amp_orb_id": r.amp_orb_id,
                    "agent_id": r.agent_id,
                    "read_bytes": r.bytes,
                    "damaged": disk,
                    "damaged_memory": memory,
                });
                (line, value)
            }
            Err(s) => {
                unchecked.get_or_insert_with(|| {
                    CliError::from_status(&s, Some(&format!("{orb} not checked")))
                });
                (
                    format!("{orb}  not checked: {}", s.message()),
                    serde_json::json!({ "orb": orb, "error": s.message() }),
                )
            }
        };
        if !json {
            println!("{line}");
        }
        all.push(value);
    }
    let out = match json {
        true => to_json(&serde_json::json!({ "checked": all })),
        false => String::new(),
    };
    let wrong = match damaged {
        true => Some(super::status::unhealthy()),
        false => unchecked,
    };
    Ok((out, wrong))
}

fn done(orb: &str, what: &str, message: String, json: bool) -> Result<String, CliError> {
    if json {
        return Ok(to_json(&serde_json::json!({
            "orb": orb,
            "result": what,
            "message": message,
        })));
    }
    Ok(format!("{orb} {what}: {message}\n"))
}
