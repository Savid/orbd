//! `orbd status` (agents, orbs and what needs attention) and `orbd agent list`.

use super::orbs::{OrbJson, fetch};
use super::{CliError, Exit, admin_client, age, gib, gib_short, table, to_json, utc};
use crate::coordinator::epoch;
use crate::model::unix_ms_now;
use orbd_proto::control::v1 as pb;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// An agent as `--json` prints it. Booked = held by running orbs (asleep orbs hold no
/// vCPUs or memory); usable disk = what admission would still hand out: free space less
/// the agent's reserve, and its disk limit less what orbd allocated, each less the
/// headroom held for running orbs.
#[derive(Clone, Debug, Serialize)]
pub struct AgentJson {
    pub agent_id: String,
    /// connected, disconnected or removed.
    pub state: String,
    pub overflow: bool,
    pub orbs: u32,
    pub running_orbs: u32,
    pub vcpus: u32,
    pub vcpus_booked: u32,
    pub memory_bytes: u64,
    pub memory_booked_bytes: u64,
    pub memory_unbooked_bytes: u64,
    /// The host's available memory and the part the agent keeps (null: not reported).
    pub host_memory_available_bytes: Option<u64>,
    pub host_memory_reserve_bytes: Option<u64>,
    /// Null until the agent reports its disk.
    pub disk_total_bytes: Option<u64>,
    pub disk_free_bytes: Option<u64>,
    pub disk_reserve_bytes: Option<u64>,
    pub disk_held_bytes: u64,
    pub disk_usable_bytes: Option<u64>,
    /// Allocated under the agent's state directory (orb disks, checkpoints, images).
    pub disk_allocated_bytes: Option<u64>,
    pub disk_limit_bytes: u64,
    pub enrolled_unix_ms: u64,
    pub certificate_expires_unix_ms: u64,
    /// Set while it refuses this coordinator, having seen this higher epoch.
    pub refused_epoch: Option<u64>,
    /// It has connected since the coordinator started, and does not refuse it.
    pub heard: bool,
    /// It has seen a start of the coordinator that the database does not know.
    pub missing_start: bool,
}

impl AgentJson {
    fn from_pb(a: &pb::AgentInfo) -> Self {
        let cap = a.capacity.unwrap_or_default();
        let held = a.reserved.unwrap_or_default();
        let disk = |v: u64| a.disk_reported.then_some(v);
        let mem = |v: u64| (a.memory_available_bytes > 0).then_some(v);
        let fs_room = a
            .disk_free_bytes
            .saturating_sub(a.disk_reserve_bytes)
            .saturating_sub(held.disk_bytes);
        let cap_room = cap
            .disk_bytes
            .saturating_sub(a.disk_allocated_bytes)
            .saturating_sub(held.disk_bytes);
        Self {
            agent_id: a.agent_id.clone(),
            state: match (a.removed, a.connected) {
                (true, _) => "removed",
                (false, true) => "connected",
                (false, false) => "disconnected",
            }
            .into(),
            overflow: a.overflow,
            orbs: a.orbs,
            running_orbs: a.running_orbs,
            vcpus: cap.vcpus,
            vcpus_booked: held.vcpus,
            memory_bytes: cap.memory_bytes,
            memory_booked_bytes: held.memory_bytes,
            memory_unbooked_bytes: cap.memory_bytes.saturating_sub(held.memory_bytes),
            host_memory_available_bytes: mem(a.memory_available_bytes),
            host_memory_reserve_bytes: mem(a.memory_reserve_bytes),
            disk_total_bytes: disk(a.disk_total_bytes).filter(|t| *t > 0),
            disk_free_bytes: disk(a.disk_free_bytes),
            disk_reserve_bytes: disk(a.disk_reserve_bytes),
            disk_held_bytes: held.disk_bytes,
            disk_usable_bytes: disk(fs_room.min(cap_room)),
            disk_allocated_bytes: disk(a.disk_allocated_bytes),
            disk_limit_bytes: cap.disk_bytes,
            enrolled_unix_ms: a.enrolled_unix_ms,
            certificate_expires_unix_ms: a.certificate_expires_unix_ms,
            refused_epoch: Some(a.refused_epoch).filter(|e| *e > 0),
            heard: a.heard,
            missing_start: a.missing_start,
        }
    }
}

/// The agents, and when the coordinator's database was found to be from a backup, if agents
/// are still to connect since.
async fn list_agents(socket: &Path) -> Result<(Vec<AgentJson>, Option<u64>), CliError> {
    let r = admin_client(socket)
        .await?
        .list_agents(pb::ListAgentsRequest {})
        .await
        .map_err(|s| CliError::from_status(&s, Some("listing agents")))?
        .into_inner();
    let agents = r.agents.iter().map(AgentJson::from_pb).collect();
    Ok((agents, Some(r.restored_unix_ms).filter(|ms| *ms > 0)))
}

pub async fn agents(socket: &Path) -> Result<Vec<AgentJson>, CliError> {
    Ok(list_agents(socket).await?.0)
}

/// `orbd agent list`: one line per agent, or `{"agents": [...]}` with `json`.
pub async fn agent_list(socket: &Path, json: bool) -> Result<String, CliError> {
    let now = unix_ms_now();
    let agents = agents(socket).await?;
    if json {
        #[derive(Serialize)]
        struct Out {
            now_unix_ms: u64,
            agents: Vec<AgentJson>,
        }
        return Ok(to_json(&Out {
            now_unix_ms: now,
            agents,
        }));
    }
    let mut out = String::new();
    for a in &agents {
        let state = if a.overflow {
            format!("{} (overflow)", a.state)
        } else {
            a.state.clone()
        };
        let days = a.certificate_expires_unix_ms.saturating_sub(now) / 86_400_000;
        let disk = match (
            a.disk_free_bytes,
            a.disk_reserve_bytes,
            a.disk_allocated_bytes,
        ) {
            (Some(free), Some(reserve), Some(allocated)) => {
                let of = a
                    .disk_total_bytes
                    .map_or(String::new(), |t| format!(" of {}", gib(t)));
                format!(
                    "disk {} free{of} ({} kept free), {} allocated, {} reserved, limit {}",
                    gib(free),
                    gib(reserve),
                    gib(allocated),
                    gib(a.disk_held_bytes),
                    gib(a.disk_limit_bytes)
                )
            }
            _ => "disk not reported".into(),
        };
        let host_mem = match (a.host_memory_available_bytes, a.host_memory_reserve_bytes) {
            (Some(avail), Some(keep)) => format!(
                " ({} available on the host, {} kept)",
                gib(avail),
                gib(keep)
            ),
            _ => String::new(),
        };
        out.push_str(&format!(
            "{}\t{state}\t{} orbs ({} running)\tvCPUs {}/{}\tmemory {}/{}{host_mem}\t{disk}\t\
             certificate expires in {days}d\n",
            a.agent_id,
            a.orbs,
            a.running_orbs,
            a.vcpus_booked,
            a.vcpus,
            gib(a.memory_booked_bytes),
            gib(a.memory_bytes),
        ));
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

pub const PROBLEM_KINDS_HELP: &str = "\
Problem kinds (stable; `kind` in --json), worst first:
  agent_disconnected  an agent is gone (error; warning with no orbs; info for overflow agents)
  agent_refuses       an agent has seen a coordinator with a higher epoch and refuses this one
  agent_disk_full     an agent's free disk is within its reserve: nothing starts there
  orb_faulted         an orb is faulted
  orb_cannot_wake     an orb's wake was refused lately and still would be
  orb_delete_failed   a delete of an orb started and did not finish
  orb_failing         an orb's spawn, pause or delete failed lately (info when a refused
                      spawn fits now)
  orb_command_stuck   a command has been in flight for over 10 minutes
  database_restored   the coordinator's database was put back from a backup, and agents have
                      not connected since. A backup from the coordinator's last run is not
                      noticed: after putting any back, connect all agents first
  agent_memory_full   asleep orbs active lately would be refused memory or vCPUs on wake
  agent_keeps_room    an agent takes no new orbs, to keep room to wake asleep ones
                      (only with wake_room_orbs)
  agent_disk_low      asleep orbs active lately would be refused disk on wake
  orb_undriven        an orb runs with no spawn or pause from Amp for a day (Amp never
                      pauses the orb of a deleted thread)
  thread_checks_failing
                      Amp did not say which threads are archived (only with
                      amp_api_token_file)
  orbs_archived       asleep orbs of archived threads (cleanup candidates; only with
                      amp_api_token_file)
  orbs_idle           orbs asleep for --idle-days or more, where Amp has not said whether
                      their thread is archived (cleanup candidates)";

/// Something that needs attention. `kind` is stable (see [`PROBLEM_KINDS_HELP`]).
#[derive(Clone, Debug, Serialize)]
pub struct Problem {
    pub severity: Severity,
    pub kind: &'static str,
    /// The agent it is about, if one.
    pub agent_id: Option<String>,
    /// The orbs it is about.
    pub amp_orb_ids: Vec<String>,
    /// Bytes involved, where that is the point (e.g. disk held by idle orbs).
    pub bytes: Option<u64>,
    pub message: String,
    /// A command that shows more or fixes it.
    pub hint: Option<String>,
}

impl Problem {
    fn new(severity: Severity, kind: &'static str, message: String) -> Self {
        Self {
            severity,
            kind,
            agent_id: None,
            amp_orb_ids: vec![],
            bytes: None,
            message,
            hint: None,
        }
    }
    fn agent(mut self, a: &str) -> Self {
        self.agent_id = Some(a.into());
        self
    }
    fn orbs<'a>(mut self, ids: impl IntoIterator<Item = &'a str>) -> Self {
        self.amp_orb_ids = ids.into_iter().map(Into::into).collect();
        self
    }
    fn hint(mut self, h: String) -> Self {
        self.hint = Some(h);
        self
    }
}

#[derive(Debug, Default, Serialize)]
pub struct OrbCounts {
    pub total: u32,
    pub running: u32,
    pub asleep: u32,
    pub stopped: u32,
    pub deleting: u32,
    pub faulted: u32,
    pub other: u32,
}

/// Thresholds for `orbd status`.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Thresholds {
    /// Orbs asleep this long are cleanup candidates; asleep orbs not active for this
    /// long do not count towards an agent's memory or disk being full.
    #[serde(serialize_with = "secs")]
    pub idle: Duration,
    /// Failures older than this are history, not a problem.
    #[serde(serialize_with = "secs")]
    pub failure_window: Duration,
}

fn secs<S: serde::Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u64(d.as_secs())
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(3 * 86_400),
            failure_window: Duration::from_secs(86_400),
        }
    }
}

/// A move this old is worth a look, and one that cannot go on earlier.
const MOVE_TAKES_LONG: Duration = Duration::from_secs(600);
const MOVE_WAITS: Duration = Duration::from_secs(60);

/// Everything wrong with the fleet, worst first.
pub fn problems(agents: &[AgentJson], orbs: &[OrbJson], t: Thresholds, now: u64) -> Vec<Problem> {
    let mut out = Vec::new();
    let idle_ms = t.idle.as_millis() as u64;
    let days = (t.idle.as_secs() / 86_400).max(1);
    // Asleep orbs that may well be woken (active lately): an agent too full for them
    // matters; one too full for orbs of long-archived threads does not.
    let wakeable = |o: &&OrbJson| {
        o.asleep()
            && o.failures_since_success == 0
            && now.saturating_sub(o.last_active_unix_ms) < idle_ms
    };
    for o in orbs {
        let (id, host) = (o.amp_orb_id.as_str(), o.host());
        let Some(m) = &o.r#move else { continue };
        let old = m.phase.is_some() && m.age(now) > MOVE_TAKES_LONG;
        // An agent that restarts is back sooner.
        let stuck = m.phase.is_none() || m.age(now) > MOVE_WAITS;
        if let Some(why) = m.problem.as_ref().filter(|_| stuck) {
            out.push(
                Problem::new(
                    Severity::Error,
                    "orb_move_stuck",
                    match &m.phase {
                        Some(p) => format!(
                            "{id}: its move has been {p} for {}: {why}",
                            age(m.age(now).as_millis() as u64)
                        ),
                        None => format!("{id} gets no commands: {why}"),
                    },
                )
                .agent(host)
                .orbs([id])
                .hint(match &m.phase {
                    Some(_) => format!("`orbd orb show {id}`"),
                    // Its agent has nothing of it, and so may the others.
                    None if why.contains("delete --force") => format!(
                        "`orbd orb locate {id} --on <agent>` if another agent has it; if none \
                         has, `orbd orb delete --force {id}` lets its thread start over"
                    ),
                    None => format!(
                        "`orbd orb locate {id} --on <agent>`: it asks every agent, and prints \
                         what each says"
                    ),
                }),
            );
        } else if old {
            out.push(
                Problem::new(
                    Severity::Warning,
                    "orb_move_slow",
                    format!("{id}: moving {}", m.line(now)),
                )
                .agent(host)
                .orbs([id])
                .hint(match (m.phase.as_deref(), &m.from) {
                    // It has moved: only the copy it left is still there.
                    (Some("releasing"), Some(from)) => format!(
                        "`orbd orb show {id}`; `orbd orb delete-copy {id} --on {from}` deletes \
                         the copy left there"
                    ),
                    _ => format!("`orbd orb show {id}`; `orbd orb move {id} --cancel` gives it up"),
                }),
            );
        }
        // While it is not certain where the orb is, no copy is called one to delete.
        let gone = agents
            .iter()
            .any(|a| a.agent_id == host && ["disconnected", "removed"].contains(&&*a.state));
        let unclear = gone || (m.phase.is_none() && m.problem.is_some());
        for c in m.copies.iter().filter(|c| c.stray && c.agent_id != host) {
            let at = c.agent_id.as_str();
            if unclear {
                let what = &c.what;
                out.push(
                    Problem::new(
                        Severity::Error,
                        "orb_copy",
                        format!("{id} is recorded on {host}; {at} {what}. Nothing was changed"),
                    )
                    .agent(at)
                    .orbs([id])
                    .hint(format!(
                        "`orbd orb locate {id} --on <agent>` prints what every agent says and \
                         settles which one has the orb; delete nothing before that"
                    )),
                );
                continue;
            }
            out.push(
                Problem::new(
                    Severity::Warning,
                    "orb_copy",
                    format!("{id} is on {host}; {at} also has a copy of it, which is never used"),
                )
                .agent(at)
                .orbs([id])
                .hint(format!(
                    "see that the orb on {host} is the one you want, then delete the other: `orbd orb delete-copy {id} --on {at}` (it asks {host} first)"
                )),
            );
        }
    }
    for a in agents.iter().filter(|a| a.state != "removed") {
        let id = a.agent_id.as_str();
        let on: Vec<&OrbJson> = orbs.iter().filter(|o| o.host() == id).collect();
        if let Some(seen) = a.refused_epoch.filter(|e| !epoch::plausible(*e, now)) {
            out.push(
                Problem::new(
                    Severity::Error,
                    "agent_refuses",
                    format!(
                        "{id} refuses this coordinator for a higher epoch ({seen}) that no \
                         coordinator's clock can have given: its own record is wrong, or this \
                         host's clock is wrong"
                    ),
                )
                .agent(id)
                .orbs(on.iter().map(|o| o.amp_orb_id.as_str()))
                .hint("`orbd agent take-over` leaves it out; README, \"Restored backups\", says what to do".into()),
            );
            continue;
        }
        if let Some(seen) = a.refused_epoch {
            out.push(
                Problem::new(
                    Severity::Error,
                    "agent_refuses",
                    format!(
                        "{id} refuses this coordinator, having seen one with a higher epoch \
                         ({}): either another coordinator runs with a copy of this one's \
                         state directory, or this database was put back from a backup and the \
                         clock was ahead before",
                        utc(seen)
                    ),
                )
                .agent(id)
                .orbs(on.iter().map(|o| o.amp_orb_id.as_str()))
                .hint(
                    "stop the other coordinator, or, if this is the one to keep and no other \
                     runs, `orbd agent take-over` and restart this one"
                        .into(),
                ),
            );
            continue;
        }
        if a.state == "disconnected" {
            let severity = match (a.overflow, a.orbs) {
                (true, _) => Severity::Info,
                (false, 0) => Severity::Warning,
                _ => Severity::Error,
            };
            out.push(
                Problem::new(
                    severity,
                    "agent_disconnected",
                    format!(
                        "{id} is disconnected: none of its {} orbs can wake or pause{}",
                        a.orbs,
                        if a.overflow {
                            " (an overflow agent, often off)"
                        } else {
                            ""
                        }
                    ),
                )
                .agent(id)
                .orbs(on.iter().map(|o| o.amp_orb_id.as_str()))
                .hint(format!(
                    "check orbd on {id} (its log, `docker ps`); `orbd agent list`"
                )),
            );
            continue;
        }
        let idle_bytes: u64 = on
            .iter()
            .filter(|o| o.asleep())
            .filter_map(|o| o.disk_allocated_bytes)
            .sum();
        let filter = match on.iter().any(|o| o.archived()) {
            true => "--archived".to_owned(),
            false => format!("--asleep-days {days}"),
        };
        let disk_hint = format!(
            "delete orbs of archived threads: `orbd orb list --agent {id} {filter}` ({} held by asleep orbs there)",
            gib(idle_bytes)
        );
        if let (Some(free), Some(reserve)) = (a.disk_free_bytes, a.disk_reserve_bytes)
            && free <= reserve
        {
            let mut p = Problem::new(
                Severity::Error,
                "agent_disk_full",
                format!(
                    "{id}: {} free is within its {} reserve: no orb can start or wake there",
                    gib(free),
                    gib(reserve)
                ),
            )
            .agent(id)
            .hint(disk_hint.clone());
            p.bytes = Some(free);
            out.push(p);
        }
        let room: Vec<&OrbJson> = on
            .iter()
            .copied()
            .filter(wakeable)
            .filter(|o| o.blocked_by_room())
            .collect();
        if !room.is_empty() {
            out.push(
                Problem::new(
                    if a.overflow {
                        Severity::Info
                    } else {
                        Severity::Warning
                    },
                    "agent_memory_full",
                    format!(
                        "{id}: {} of {} memory booked by {} running orbs; {} asleep orbs active in the last {days}d would be refused if woken now",
                        gib(a.memory_booked_bytes),
                        gib(a.memory_bytes),
                        a.running_orbs,
                        room.len()
                    ),
                )
                .agent(id)
                .orbs(room.iter().map(|o| o.amp_orb_id.as_str()))
                .hint(format!(
                    "delete orbs there whose threads are gone, pause idle ones (`orbd orb list --agent {id} --state running`), or move some that are asleep to another agent (`orbd orb move <id> --to <agent>`)"
                )),
            );
        }
        let disk: Vec<&OrbJson> = on
            .iter()
            .copied()
            .filter(wakeable)
            .filter(|o| o.blocked_by("insufficient_disk"))
            .collect();
        if !disk.is_empty() {
            let mut p = Problem::new(
                Severity::Warning,
                "agent_disk_low",
                format!(
                    "{id}: {} of disk usable; {} asleep orbs active in the last {days}d would be refused disk if woken now",
                    a.disk_usable_bytes.map_or("?".into(), gib),
                    disk.len()
                ),
            )
            .agent(id)
            .orbs(disk.iter().map(|o| o.amp_orb_id.as_str()))
            .hint(disk_hint);
            p.bytes = a.disk_usable_bytes;
            out.push(p);
        }
    }

    let window = t.failure_window.as_millis() as u64;
    for o in orbs {
        let id = o.amp_orb_id.as_str();
        let host = o.host();
        let show = format!("orbd orb show {id}");
        let p = |severity, kind, message| {
            Problem::new(severity, kind, message)
                .agent(host)
                .orbs([id])
                .hint(show.clone())
        };
        if let Some(f) = &o.fault {
            out.push(p(
                Severity::Error,
                "orb_faulted",
                format!("{id} on {host} is faulted: {f}"),
            ));
        }
        if o.delete_failed() {
            out.push(
                p(
                    Severity::Error,
                    "orb_delete_failed",
                    format!("{id} on {host}: its delete started and did not finish"),
                )
                .hint(o.failed_delete_hint()),
            );
        }
        let recent = o
            .failures
            .first()
            .filter(|f| now.saturating_sub(f.unix_ms) <= window);
        if let Some(f) = recent
            && o.fault.is_none()
        {
            let n = o.failures_since_success;
            let times = if n == 1 {
                "once".into()
            } else {
                format!("{n} times")
            };
            let when = age(now.saturating_sub(f.unix_ms));
            if f.action == "spawn" && !o.wake_blockers.is_empty() && !o.running() {
                out.push(p(
                    Severity::Error,
                    "orb_cannot_wake",
                    format!(
                        "{id} cannot wake on {host} (refused {times}, last {when} ago): {}",
                        o.wake_blockers
                            .iter()
                            .map(|b| b.message.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    ),
                ));
            } else if o.refused_but_fits_now() {
                out.push(p(
                    Severity::Info,
                    "orb_failing",
                    format!(
                        "{id} on {host}: spawn refused {times}, last {when} ago ({}); it fits now",
                        f.code
                    ),
                ));
            } else if !o.delete_failed() {
                // A pause refused for disk (no room for its checkpoint) keeps the orb
                // running, holding its memory: a warning like any other failure.
                out.push(p(
                    Severity::Warning,
                    "orb_failing",
                    format!(
                        "{id} on {host}: {} failed {times}, last {when} ago: {}: {}",
                        f.action, f.code, f.message
                    ),
                ));
            }
        }
        if let (Some(c), Some(t)) = (&o.open_command, o.stuck_for(now)) {
            out.push(p(
                Severity::Warning,
                "orb_command_stuck",
                format!(
                    "{id} on {host}: {} in flight for {} ({})",
                    c.action,
                    age(t),
                    c.status
                ),
            ));
        }
        if let Some(t) = o.undriven_for(now) {
            out.push(
                p(
                    Severity::Warning,
                    "orb_undriven",
                    format!(
                        "{id} on {host} runs, holding {}, with no spawn or pause from Amp for {} (Amp never pauses the orb of a deleted thread)",
                        gib(o.memory_bytes),
                        age(t)
                    ),
                )
                .hint(format!(
                    "if its thread is gone: `orbd orb delete --force {id}` (writes no checkpoint); else `orbd orb pause {id}`"
                )),
            );
        }
    }

    let archived: Vec<&OrbJson> = orbs.iter().filter(|o| o.archived()).collect();
    if !archived.is_empty() {
        let bytes: u64 = archived.iter().filter_map(|o| o.disk_allocated_bytes).sum();
        let mut p = Problem::new(
            Severity::Info,
            "orbs_archived",
            format!(
                "{} asleep orbs of archived threads hold {} on disk ({})",
                archived.len(),
                gib(bytes),
                per_host(&archived)
            ),
        )
        .orbs(archived.iter().map(|o| o.amp_orb_id.as_str()))
        .hint(
            "`orbd orb list --archived`; `orbd orb delete <id>` deletes one, uncommitted and unpushed work too"
                .into(),
        );
        p.bytes = Some(bytes);
        out.push(p);
    }

    // Those of archived threads are named above; those of open ones are in use.
    let idle: Vec<&OrbJson> = orbs
        .iter()
        .filter(|o| o.asleep() && o.thread_archived.is_none() && o.state_for_secs * 1000 >= idle_ms)
        .collect();
    if !idle.is_empty() {
        let bytes: u64 = idle.iter().filter_map(|o| o.disk_allocated_bytes).sum();
        let mut p = Problem::new(
            Severity::Info,
            "orbs_idle",
            format!(
                "{} orbs asleep for {days}d or more hold {} on disk ({}); archiving a thread does not delete its orb",
                idle.len(),
                gib(bytes),
                per_host(&idle)
            ),
        )
        .orbs(idle.iter().map(|o| o.amp_orb_id.as_str()))
        .hint(format!(
            "`orbd orb list --asleep-days {days}`; `orbd orb delete <id>` for those whose threads are archived"
        ));
        p.bytes = Some(bytes);
        out.push(p);
    }
    out.sort_by_key(|p| p.severity);
    out
}

/// What is wrong with the coordinator's database, if it is from a backup (noticed at `at`).
fn restored(agents: &[AgentJson], at: u64, now: u64) -> Problem {
    let ids = |f: fn(&AgentJson) -> bool| -> Vec<&str> {
        let these = agents.iter().filter(|a| a.state != "removed" && f(a));
        these.map(|a| a.agent_id.as_str()).collect()
    };
    let says = ids(|a| a.missing_start);
    let who = match says.as_slice() {
        [] => "an agent knew".into(),
        [one] => format!("{one} knows"),
        all => format!("{} know", all.join(", ")),
    };
    let mut message = format!(
        "{who} of a later start of the coordinator than its database does (noticed {} ago). \
         Either the database was put back from a backup, and does not know what happened since, \
         such as orbs that moved",
        age(now.saturating_sub(at))
    );
    // Two do not make up the same.
    if says.len() < 2 {
        message += ", or that agent's own record is wrong";
    }
    if !ids(|a| a.refused_epoch.is_some()).is_empty() {
        message += ", or another coordinator runs with a copy of the state directory";
    }
    let missing = ids(|a| !a.heard);
    if !missing.is_empty() {
        message += &format!(". Not connected since: {}", missing.join(", "));
    }
    Problem::new(Severity::Warning, "database_restored", message).hint(
        "connect every agent before using orbs that may have moved: each says what it has as it \
         connects. Do not remove one instead: it may have the only copy of an orb"
            .into(),
    )
}

/// `agent-1: 2, agent-2: 1`: how many of `orbs` each host holds.
fn per_host(orbs: &[&OrbJson]) -> String {
    let mut per: BTreeMap<&str, u32> = BTreeMap::new();
    for o in orbs {
        *per.entry(o.host()).or_default() += 1;
    }
    let each: Vec<String> = per.iter().map(|(a, n)| format!("{a}: {n}")).collect();
    each.join(", ")
}

fn counts(orbs: &[OrbJson]) -> OrbCounts {
    let mut c = OrbCounts::default();
    for o in orbs {
        c.total += 1;
        match o.state.as_str() {
            _ if o.faulted => c.faulted += 1,
            "running" => c.running += 1,
            "asleep" => c.asleep += 1,
            "stopped" => c.stopped += 1,
            "deleting" => c.deleting += 1,
            _ => c.other += 1,
        }
    }
    c
}

/// What an agent keeps from new orbs to wake its sleeping ones.
#[derive(Serialize)]
struct KeptJson {
    vcpus: u32,
    memory_bytes: u64,
    disk_bytes: u64,
}

/// `orbd status`: the output, and whether no problem is an error.
pub async fn status(socket: &Path, t: Thresholds, json: bool) -> Result<(String, bool), CliError> {
    let now = unix_ms_now();
    let (agents, restored_at) = list_agents(socket).await?;
    let listed = fetch(socket).await?;
    let orbs: Vec<OrbJson> = listed
        .orbs
        .iter()
        .map(|o| OrbJson::from_pb(o, now))
        .collect();
    let mut problems = problems(&agents, &orbs, t, now);
    if !listed.threads_error.is_empty() {
        problems.push(
            Problem::new(
                Severity::Warning,
                "thread_checks_failing",
                format!(
                    "could not check which threads are archived: {}",
                    listed.threads_error
                ),
            )
            .hint("checked again every 15 minutes; see `amp_api_token_file`".into()),
        );
    }
    for w in listed
        .wake_rooms
        .iter()
        .filter(|w| !w.takes_no_new_orbs.is_empty())
    {
        let id = &w.agent_id;
        problems.push(
            Problem::new(
                Severity::Info,
                "agent_keeps_room",
                format!(
                    "{id}: takes no new orbs, to keep room to wake orbs asleep there ({})",
                    w.takes_no_new_orbs
                ),
            )
            .agent(id)
            .hint(format!(
                "delete orbs there that are not needed, or move asleep ones to another agent (`orbd orb list --agent {id} --state asleep`, `orbd orb move <id> --to <agent>`), or lower `wake_room_orbs`; a running orb that is paused may have its room kept in turn"
            )),
        );
    }
    problems.extend(restored_at.map(|at| restored(&agents, at, now)));
    problems.sort_by_key(|p| p.severity);
    let healthy = !problems.iter().any(|p| p.severity == Severity::Error);
    let kept: BTreeMap<&str, KeptJson> = listed
        .wake_rooms
        .iter()
        .filter_map(|w| {
            let r = w.kept?;
            let kept = KeptJson {
                vcpus: r.vcpus,
                memory_bytes: r.memory_bytes,
                disk_bytes: r.disk_bytes,
            };
            Some((w.agent_id.as_str(), kept))
        })
        .collect();
    if json {
        #[derive(Serialize)]
        struct Out<'a> {
            now_unix_ms: u64,
            /// No problem of severity error.
            healthy: bool,
            thresholds_secs: Thresholds,
            agents: &'a [AgentJson],
            /// Per agent that keeps room from new orbs (`wake_room_orbs`).
            #[serde(skip_serializing_if = "BTreeMap::is_empty")]
            kept_for_wakes: BTreeMap<&'a str, KeptJson>,
            orb_counts: OrbCounts,
            problems: &'a [Problem],
        }
        let s = to_json(&Out {
            now_unix_ms: now,
            healthy,
            thresholds_secs: t,
            agents: &agents,
            kept_for_wakes: kept,
            orb_counts: counts(&orbs),
            problems: &problems,
        });
        return Ok((s, healthy));
    }

    let mut out = String::new();
    let rows: Vec<Vec<String>> = agents
        .iter()
        .filter(|a| a.state != "removed")
        .map(|a| {
            let opt = |v: Option<u64>| v.map_or("-".into(), gib_short);
            let mut row = vec![
                a.agent_id.clone(),
                format!("{}{}", a.state, if a.overflow { " (overflow)" } else { "" }),
                format!("{}/{}", a.running_orbs, a.orbs),
                format!("{}/{}", a.vcpus_booked, a.vcpus),
                format!(
                    "{}/{}",
                    gib_short(a.memory_booked_bytes),
                    gib_short(a.memory_bytes)
                ),
                opt(a.host_memory_available_bytes),
                opt(a.disk_free_bytes),
                opt(a.disk_usable_bytes),
                opt(a.disk_allocated_bytes),
            ];
            if !kept.is_empty() {
                row.push(kept.get(a.agent_id.as_str()).map_or("-".into(), |k| {
                    let (memory, disk) = (gib_short(k.memory_bytes), gib_short(k.disk_bytes));
                    format!("{memory}, {} vCPUs, {disk} disk", k.vcpus)
                }));
            }
            row
        })
        .collect();
    let mut header = vec![
        "AGENT",
        "STATE",
        "RUNNING/ORBS",
        "VCPUS",
        "MEMORY BOOKED",
        "HOST MEM FREE",
        "DISK FREE",
        "DISK USABLE",
        "ORBD ON DISK",
    ];
    if !kept.is_empty() {
        header.push("KEPT FOR WAKES");
    }
    out.push_str(&table(&header, &rows));
    let c = counts(&orbs);
    let extra = |n: u32, what: &str| {
        if n > 0 {
            format!(", {n} {what}")
        } else {
            String::new()
        }
    };
    out.push_str(&format!(
        "\n{} orbs: {} running, {} asleep{}{}{}{}\n",
        c.total,
        c.running,
        c.asleep,
        extra(c.stopped, "stopped"),
        extra(c.deleting, "deleting"),
        extra(c.faulted, "faulted"),
        extra(c.other, "other"),
    ));
    if problems.is_empty() {
        out.push_str("\nno problems\n");
    } else {
        out.push_str("\nPROBLEMS\n");
        for p in &problems {
            let sev = match p.severity {
                Severity::Error => "error",
                Severity::Warning => "warn",
                Severity::Info => "info",
            };
            out.push_str(&format!("  {sev:<5}  {}\n", p.message));
            if let Some(h) = &p.hint {
                out.push_str(&format!("         -> {h}\n"));
            }
        }
    }
    Ok((out, healthy))
}

pub fn unhealthy() -> CliError {
    CliError::new(Exit::Unhealthy, "problems of severity error (see above)")
}

#[cfg(test)]
mod tests {
    use super::super::orbs::{Blocker, FailureJson};
    use super::*;

    const DAY: u64 = 86_400_000;
    const NOW: u64 = 100 * DAY;
    const G: u64 = super::super::GIB;

    fn orb(id: &str, agent: &str, state: &str, since: u64, active: u64) -> OrbJson {
        OrbJson {
            amp_orb_id: id.into(),
            thread_id: String::new(),
            thread_archived: None,
            orb_id: String::new(),
            state: state.into(),
            stable_state: state.into(),
            faulted: false,
            state_since_unix_ms: since,
            state_for_secs: (NOW - since) / 1000,
            agent_id: Some(agent.into()),
            moving_to: None,
            r#move: None,
            backend_id: None,
            overflow_agent: false,
            orb_type: "4vcpu-8gb".into(),
            arch: "amd64".into(),
            runtime: "firecracker".into(),
            vcpus: 4,
            memory_bytes: 8 * G,
            disk_size_bytes: 50 * G,
            disk_allocated_bytes: Some(12 * G),
            checkpoint_bytes: Some(8 * G),
            disk_archived: false,
            created_unix_ms: 0,
            last_active_unix_ms: active,
            fault: None,
            wake_blockers: vec![],
            failures_since_success: 0,
            failures: vec![],
            open_command: None,
            queued_requests: 0,
            next_spawn_deletes: None,
        }
    }

    fn agent(id: &str, state: &str, free: u64, reserve: u64, overflow: bool) -> AgentJson {
        AgentJson {
            agent_id: id.into(),
            state: state.into(),
            overflow,
            orbs: 2,
            running_orbs: 1,
            vcpus: 32,
            vcpus_booked: 4,
            memory_bytes: 54 * G,
            memory_booked_bytes: 8 * G,
            memory_unbooked_bytes: 46 * G,
            host_memory_available_bytes: None,
            host_memory_reserve_bytes: None,
            disk_total_bytes: Some(900 * G),
            disk_free_bytes: Some(free),
            disk_reserve_bytes: Some(reserve),
            disk_held_bytes: 18 * G,
            disk_usable_bytes: Some(free.saturating_sub(reserve + 18 * G)),
            disk_allocated_bytes: Some(100 * G),
            disk_limit_bytes: 900 * G,
            enrolled_unix_ms: 0,
            certificate_expires_unix_ms: 0,
            refused_epoch: None,
            heard: state == "connected",
            missing_start: false,
        }
    }

    fn blocked(mut o: OrbJson, code: &str) -> OrbJson {
        o.wake_blockers = vec![Blocker {
            code: code.into(),
            message: format!("{code}: ..."),
        }];
        o
    }

    fn failed(mut o: OrbJson, action: &str, code: &str, at: u64) -> OrbJson {
        o.failures_since_success = 1;
        o.failures = vec![FailureJson {
            action: action.into(),
            code: code.into(),
            message: "...".into(),
            unix_ms: at,
            operation_id: None,
        }];
        o
    }

    fn kinds(p: &[Problem]) -> Vec<(Severity, &str, Vec<&str>)> {
        p.iter()
            .map(|p| {
                (
                    p.severity,
                    p.kind,
                    p.amp_orb_ids.iter().map(String::as_str).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn problems_worst_first() {
        let agents = [
            agent("a", "connected", 500 * G, 44 * G, false),
            agent("b", "disconnected", 500 * G, 44 * G, false),
            agent("c", "connected", 40 * G, 44 * G, false),
            agent("laptop", "disconnected", 500 * G, 44 * G, true),
        ];
        let orbs = [
            // Restored by an agent restart lately, but Amp has not driven it for 2 days.
            orb("amp-orphan", "a", "running", NOW - 60_000, NOW - 2 * DAY),
            orb("amp-busy", "a", "running", NOW - 3 * DAY, NOW - 60_000),
            orb("amp-old", "a", "asleep", NOW - 4 * DAY, NOW - 4 * DAY),
            // Would not fit: counts for a full agent only if active lately.
            blocked(
                orb("amp-recent", "a", "asleep", NOW - DAY, NOW - DAY),
                "insufficient_memory",
            ),
            blocked(
                orb("amp-stale", "a", "asleep", NOW - 5 * DAY, NOW - 5 * DAY),
                "insufficient_memory",
            ),
            // Refused lately and still would be.
            failed(
                blocked(
                    orb("amp-stuck", "a", "asleep", NOW - DAY, NOW - DAY),
                    "insufficient_memory",
                ),
                "spawn",
                "insufficient_memory",
                NOW - 60_000,
            ),
            // Refused, fits now.
            failed(
                orb("amp-fits", "c", "asleep", NOW - DAY, NOW - DAY),
                "spawn",
                "insufficient_memory",
                NOW - 60_000,
            ),
            // Could not checkpoint for lack of disk: keeps running.
            failed(
                orb("amp-nopause", "c", "running", NOW - DAY, NOW - 60_000),
                "pause",
                "insufficient_disk",
                NOW - 60_000,
            ),
        ];
        let got = problems(&agents, &orbs, Thresholds::default(), NOW);
        assert_eq!(
            kinds(&got),
            [
                (Severity::Error, "agent_disconnected", vec![]),
                (Severity::Error, "agent_disk_full", vec![]),
                (Severity::Error, "orb_cannot_wake", vec!["amp-stuck"]),
                (Severity::Warning, "agent_memory_full", vec!["amp-recent"]),
                (Severity::Warning, "orb_undriven", vec!["amp-orphan"]),
                (Severity::Warning, "orb_failing", vec!["amp-nopause"]),
                (Severity::Info, "agent_disconnected", vec![]),
                (Severity::Info, "orb_failing", vec!["amp-fits"]),
                (Severity::Info, "orbs_idle", vec!["amp-old", "amp-stale"]),
            ]
        );
        // Known archived: named as such however short its sleep, and not as idle too.
        let mut orbs = orbs;
        orbs[2].thread_archived = Some(true);
        orbs[3].thread_archived = Some(true);
        let archived = problems(&agents, &orbs, Thresholds::default(), NOW);
        let info: Vec<_> = kinds(&archived).split_off(archived.len() - 2);
        assert_eq!(
            info,
            [
                (
                    Severity::Info,
                    "orbs_archived",
                    vec!["amp-old", "amp-recent"]
                ),
                (Severity::Info, "orbs_idle", vec!["amp-stale"]),
            ]
        );
        // Known to be in use: no candidate for cleanup.
        orbs[4].thread_archived = Some(false);
        let open = problems(&agents, &orbs, Thresholds::default(), NOW);
        assert!(open.iter().all(|p| p.kind != "orbs_idle"), "{open:?}");
        let undriven = got.iter().find(|p| p.kind == "orb_undriven").unwrap();
        assert!(undriven.message.contains("for 2d"), "{}", undriven.message);
        assert!(undriven.hint.as_ref().unwrap().contains("delete --force"));
    }

    /// Moves that wait, and copies left somewhere: which of them is the orb, and how the
    /// other goes.
    #[test]
    fn stuck_moves_and_copies_are_problems() {
        use crate::cli::orbs::{CopyJson, MoveJson};
        let with = |m: MoveJson| {
            let mut o = orb("amp-1", "agent-a", "asleep", NOW - 1000, NOW - 1000);
            o.r#move = Some(m);
            problems(&[], &[o], Thresholds::default(), NOW)
        };
        let base = |phase: Option<&str>, secs: u64| MoveJson {
            phase: phase.map(Into::into),
            from: Some("agent-a".into()),
            to: Some("agent-b".into()),
            bytes: G,
            total_bytes: 4 * G,
            began_unix_ms: NOW - secs * 1000,
            last_error: None,
            next_try_unix_ms: None,
            problem: None,
            copies: vec![],
        };
        assert!(with(base(Some("copying"), 60)).is_empty(), "just moving");
        let p = with(MoveJson {
            last_error: Some("agent-b: disk full".into()),
            next_try_unix_ms: Some(NOW + 30_000),
            ..base(Some("committed"), 3600)
        });
        assert_eq!((p.len(), p[0].kind), (1, "orb_move_slow"));
        for part in ["waiting for agent-b", "disk full", "next try in 30s"] {
            assert!(p[0].message.contains(part), "{}", p[0].message);
        }
        assert!(p[0].hint.as_ref().unwrap().contains("--cancel"));
        let p = with(base(Some("releasing"), 3600));
        let hint = p[0].hint.as_ref().unwrap();
        assert!(hint.contains("delete-copy amp-1 --on agent-a"), "{hint}");
        // Refused commands are worth saying at once.
        let p = with(MoveJson {
            problem: Some("agent-b is not connected".into()),
            ..base(None, 1)
        });
        assert_eq!((p.len(), p[0].kind), (1, "orb_move_stuck"));
        assert!(p[0].message.contains("gets no commands"));
        for (secs, shown) in [(30, 0), (90, 1)] {
            let p = with(MoveJson {
                problem: Some("agent-b is not connected".into()),
                ..base(Some("releasing"), secs)
            });
            assert_eq!(p.len(), shown);
        }
        let copy = |stray| MoveJson {
            copies: vec![CopyJson {
                agent_id: "agent-b".into(),
                what: "a copy".into(),
                stray,
            }],
            ..base(None, 1)
        };
        assert!(with(copy(false)).is_empty(), "goes by itself");
        let p = with(copy(true));
        assert_eq!((p.len(), p[0].kind), (1, "orb_copy"));
        assert!(
            p[0].message
                .starts_with("amp-1 is on agent-a; agent-b also")
        );
        let hint = p[0].hint.as_ref().unwrap();
        assert!(
            hint.contains("`orbd orb delete-copy amp-1 --on agent-b`"),
            "{hint}"
        );
    }
}
