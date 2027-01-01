//! `orbd status` (agents, orbs and what needs attention) and `orbd agent list`.

use super::orbs::{OrbJson, fetch};
use super::{CliError, Exit, admin_client, age, gib, gib_short, table, to_json, utc};
use crate::backend::Closed;
use crate::backend::fleet::admin::EPOCH_FIX;
use crate::coordinator::epoch;
use crate::model::{PoolId, unix_ms_now};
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
    /// Null until it has connected since the coordinator started.
    pub pool: Option<String>,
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
    /// Set while the host is short of memory: it gets no orbs.
    pub host_memory_shortage: Option<ShortageJson>,
    /// How busy the host's CPU threads are, averaged over two minutes (null: not known).
    pub host_cpu_threads: Option<u32>,
    pub host_cpu_busy_percent: Option<u32>,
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
    /// Set while it is closed to new orbs (`orbd agent close`).
    pub closed_since_unix_ms: Option<u64>,
    /// Why its orbs do not use the coordinator's store, if there is one: they stay on it.
    pub no_store: Option<String>,
    /// Orbs (orbd's ids) it has files of and no record.
    pub orbs_without_record: Vec<FilesJson>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ShortageJson {
    pub pressure_percent: u32,
    pub swap_used_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FilesJson {
    pub orb_id: String,
    pub allocated_bytes: u64,
}

impl AgentJson {
    fn from_pb(a: &pb::AgentInfo) -> Self {
        let cap = a.capacity.unwrap_or_default();
        let held = a.reserved.unwrap_or_default();
        let disk = |v: u64| a.disk_reported.then_some(v);
        let mem = |v: u64| (a.memory_available_bytes > 0).then_some(v);
        let cpu = |v: u32| (a.cpu_threads > 0).then_some(v);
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
            pool: Some(a.pool.clone()).filter(|p| !p.is_empty()),
            orbs: a.orbs,
            running_orbs: a.running_orbs,
            vcpus: cap.vcpus,
            vcpus_booked: held.vcpus,
            memory_bytes: cap.memory_bytes,
            memory_booked_bytes: held.memory_bytes,
            memory_unbooked_bytes: cap.memory_bytes.saturating_sub(held.memory_bytes),
            host_memory_available_bytes: mem(a.memory_available_bytes),
            host_memory_reserve_bytes: mem(a.memory_reserve_bytes),
            host_memory_shortage: a.memory_shortage.map(|s| ShortageJson {
                pressure_percent: s.pressure_percent,
                swap_used_bytes: s.swap_used_bytes,
            }),
            host_cpu_threads: cpu(a.cpu_threads),
            host_cpu_busy_percent: cpu(a.cpu_busy_percent),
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
            no_store: Some(a.no_store.clone()).filter(|w| !w.is_empty()),
            orbs_without_record: a
                .no_record
                .iter()
                .map(|o| FilesJson {
                    orb_id: o.orb_id.clone(),
                    allocated_bytes: o.allocated_bytes,
                })
                .collect(),
            closed_since_unix_ms: Some(a.closed_since_unix_ms).filter(|ms| *ms > 0),
        }
    }

    fn closed(&self) -> Option<Closed> {
        let since_ms = self.closed_since_unix_ms?;
        Some(Closed { since_ms })
    }
}

struct Listed {
    agents: Vec<AgentJson>,
    /// When the coordinator's database was found to be from a backup, if agents are still to
    /// connect since.
    restored: Option<u64>,
    orb_type_pools: Vec<pb::OrbTypePool>,
    wakes_agents: bool,
    /// The places that are not agents (Boat); only `status` asks for them.
    places: Vec<pb::BackendPlace>,
}

impl Listed {
    /// Whether an agent, orb type or Boat names a pool. Else nothing is said of them.
    fn named_pools(&self) -> bool {
        let agents = self.agents.iter().filter(|a| a.state != "removed");
        let types = self.orb_type_pools.iter().map(|t| t.pool.as_str());
        let places = self.places.iter().map(|p| p.pool.as_str());
        let mut all = (agents.filter_map(|a| a.pool.as_deref()))
            .chain(types)
            .chain(places);
        all.any(|p| p != PoolId::DEFAULT)
    }

    /// The pool of `a` for people, if pools are used.
    fn pool_of(&self, a: &AgentJson) -> String {
        if a.state == "removed" || !self.named_pools() {
            return String::new();
        }
        match &a.pool {
            Some(p) => format!(" (pool {p})"),
            None => " (pool not known until it connects)".into(),
        }
    }

    /// Orb types whose new orbs are all refused, for want of an agent rather than of room.
    fn lacks(&self) -> Vec<Lack<'_>> {
        self.lacking(false)
    }

    /// `off_agents`: of the types that have a place off the agents, where their orbs go instead.
    fn lacking(&self, off_agents: bool) -> Vec<Lack<'_>> {
        let types = self.orb_type_pools.iter();
        let types = types.filter(|t| t.off_agents == off_agents);
        types.filter_map(|t| self.lack(t)).collect()
    }

    /// Those of them that `id` might take if it were open.
    fn lacking_with(&self, id: &str, off_agents: bool) -> Vec<String> {
        let lacks = self.lacking(off_agents).into_iter();
        let mine = lacks.filter(|l| ids(&l.closed).contains(&id));
        mine.map(|l| l.orb_type.to_owned()).collect()
    }

    fn lack<'a>(&'a self, t: &'a pb::OrbTypePool) -> Option<Lack<'a>> {
        let mut l = Lack {
            orb_type: &t.orb_type,
            pool: &t.pool,
            overflow: &t.overflow,
            nobody: true,
            closed: vec![],
            away: vec![],
            astray: vec![],
            unheard: vec![],
        };
        for a in self.agents.iter().filter(|a| a.state != "removed") {
            let Some(pool) = &a.pool else {
                match a.closed() {
                    Some(_) => l.closed.push(a),
                    None => l.unheard.push(a),
                }
                continue;
            };
            let here = *pool == t.pool || *pool == t.overflow;
            l.nobody &= !here;
            if !t.able_agents.contains(&a.agent_id) {
                continue;
            }
            if here && a.closed().is_some() {
                l.closed.push(a);
            } else if here && a.state == "connected" {
                return None;
            } else if here {
                l.away.push(a);
            } else if self.unused(pool) {
                l.astray.push(a);
            }
        }
        // It may connect one of these.
        let woken = self.wakes_agents && !(l.away.is_empty() && l.unheard.is_empty());
        (!woken).then_some(l)
    }

    fn unused(&self, pool: &str) -> bool {
        let mut types = self.orb_type_pools.iter();
        types.all(|t| t.pool != pool && t.overflow != pool)
    }

    /// Orb types that no agent can take now, and agents in a pool of no type.
    fn placement_problems(&self) -> Vec<Problem> {
        let named = self.named_pools();
        let lacks = self.lacks();
        // Types that lack an agent for the same reason are one problem.
        let mut causes: BTreeMap<(&str, &str, Cause), Vec<&str>> = BTreeMap::new();
        for l in &lacks {
            let types = causes
                .entry((l.pool, l.overflow, l.cause(named)))
                .or_default();
            types.push(l.orb_type);
        }
        let mut out = Vec::new();
        for ((pool, overflow, cause), types) in causes {
            let of = match (named, overflow) {
                (true, "") => format!(" of pool {pool}"),
                (true, to) => format!(" of pool {pool}, or {to}, which it overflows into,"),
                (false, _) => String::new(),
            };
            let what = format!(
                "no agent{of} can take new orbs of type {} now: {}",
                types.join(", "),
                cause.why
            );
            out.push(Problem::new(cause.severity, "no_agent_for_type", what).hint(cause.remedy));
        }
        let agents = || self.agents.iter().filter(|a| a.state != "removed");
        let into: BTreeMap<_, _> = (self.orb_type_pools.iter())
            .filter(|t| !t.overflow.is_empty())
            .filter(|t| agents().all(|a| a.pool.as_ref().is_some_and(|p| *p != t.overflow)))
            .map(|t| (&t.pool, &t.overflow))
            .collect();
        for (pool, to) in into {
            let what = format!("pool {pool} overflows into {to}, which no agent is in");
            let done = "if that is not meant, correct `pools`, or ORBD_POOL of an agent".to_owned();
            out.push(Problem::new(Severity::Info, "overflow_without_agent", what).hint(done));
        }
        if !named {
            return out;
        }
        for p in &self.places {
            if p.orb_types.is_empty() && p.other_types.is_empty() {
                let (id, pool) = (&p.backend_id, &p.pool);
                let what = format!(
                    "{id} is in pool {pool}, which no orb type uses: no new orbs go there, and {} \
                     live there",
                    p.orbs
                );
                let gone = match p.orbs {
                    0 => "",
                    _ => "delete them (`orbd orb list --json` has them), ",
                };
                let done = format!(
                    "if that is not meant, correct `{id}.pool` or `pool` of the orb types. To stop \
                     using {id}, {gone}wait until no `orb_given_up` is listed here, then remove \
                     `{id}:` from the configuration"
                );
                out.push(Problem::new(Severity::Info, "pool_unused", what).hint(done));
            }
        }
        let astray: Vec<&str> = lacks.iter().flat_map(|l| ids(&l.astray)).collect();
        for a in self.agents.iter().filter(|a| a.state != "removed") {
            let Some(pool) = a.pool.as_ref().filter(|p| self.unused(p)) else {
                continue;
            };
            if !astray.contains(&a.agent_id.as_str()) {
                let what = format!("{} is in pool {pool}, which no orb type uses", a.agent_id);
                let p = Problem::new(Severity::Info, "pool_unused", what);
                out.push(p.agent(&a.agent_id));
            }
        }
        out
    }
}

/// An orb type that no agent can take now, and the agents that could if something changed.
struct Lack<'a> {
    orb_type: &'a str,
    /// Agents of either will do.
    pool: &'a str,
    overflow: &'a str,
    /// No agent is known to be in them.
    nobody: bool,
    /// Closed ones that can run it and are in its pool, or that have not connected since the
    /// coordinator started: whether they could is not known.
    closed: Vec<&'a AgentJson>,
    /// They can run it, and are in its pool, but not connected.
    away: Vec<&'a AgentJson>,
    /// They can run it, but are in a pool that no orb type uses: one of the two is misspelt.
    astray: Vec<&'a AgentJson>,
    /// Open ones that have not connected since the coordinator started: whether they could is
    /// not known.
    unheard: Vec<&'a AgentJson>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Cause {
    severity: Severity,
    why: String,
    remedy: String,
}

fn ids<'a>(agents: &[&'a AgentJson]) -> Vec<&'a str> {
    agents.iter().map(|a| a.agent_id.as_str()).collect()
}

impl Lack<'_> {
    /// `named`: whether pools are used.
    fn cause(&self, named: bool) -> Cause {
        let (mut why, mut remedy) = (Vec::new(), Vec::new());
        let (away, unheard) = (ids(&self.away), ids(&self.unheard));
        let nobody = self.nobody && named;
        if nobody {
            why.push("no agent is known to be in it".to_owned());
        } else if [&self.closed, &self.away, &self.astray, &self.unheard]
            .iter()
            .all(|v| v.is_empty())
        {
            why.push("none can run them".into());
        }
        for a in &self.closed {
            let id = &a.agent_id;
            let (state, start) = match (&a.pool, a.state.as_str()) {
                (None, _) if named => (
                    " (not connected since the coordinator started, pool not known)",
                    " and start it",
                ),
                (None, _) => (
                    " (not connected since the coordinator started)",
                    " and start it",
                ),
                (_, "connected") => ("", ""),
                _ => (" (and not connected)", " and start it"),
            };
            why.push(format!("{id} is closed{state}"));
            remedy.push(format!("`orbd agent open {id}`{start}"));
        }
        for a in &self.astray {
            let pool = a.pool.as_deref().unwrap_or_default();
            let id = &a.agent_id;
            let (closed, open) = match a.closed() {
                Some(_) => ("closed, and ", format!(", and `orbd agent open {id}`")),
                None => ("", String::new()),
            };
            why.push(format!(
                "{id} is {closed}in pool {pool}, which no orb type uses"
            ));
            remedy.push(format!(
                "correct ORBD_POOL of {id}, or `pool` of the orb types{open}"
            ));
        }
        if !away.is_empty() {
            why.push(format!("not connected: {}", away.join(", ")));
        }
        if !unheard.is_empty() {
            let so = if named {
                ", so their pool is not known"
            } else {
                ""
            };
            why.push(format!(
                "not connected since the coordinator started{so}: {}",
                unheard.join(", ")
            ));
        }
        let away = [away, unheard].concat();
        if !away.is_empty() {
            remedy.push(format!("start {}", away.join(" or ")));
        }
        if nobody && self.astray.is_empty() {
            remedy.push(format!(
                "start one that can run them with ORBD_POOL={}, or correct `pool` of the orb types",
                self.pool
            ));
        } else if remedy.is_empty() {
            remedy.push("start one that can".into());
        }
        // One that is only away may often be. A pool that nobody is in is misspelt, unless one
        // that has yet to connect is in it. A closed one that has yet to connect may be of
        // another pool, if others of this one are known.
        let closed = self.closed.iter().any(|a| a.pool.is_some())
            || !self.closed.is_empty() && (self.away.is_empty() || !named);
        let error = closed || !self.astray.is_empty() || nobody && self.unheard.is_empty();
        Cause {
            severity: match error {
                true => Severity::Error,
                false => Severity::Warning,
            },
            why: why.join("; "),
            remedy: remedy.join("; or "),
        }
    }
}

async fn list_agents(socket: &Path) -> Result<Listed, CliError> {
    let r = admin_client(socket)
        .await?
        .list_agents(pb::ListAgentsRequest {})
        .await
        .map_err(|s| CliError::from_status(&s, Some("listing agents")))?
        .into_inner();
    Ok(Listed {
        agents: r.agents.iter().map(AgentJson::from_pb).collect(),
        restored: Some(r.restored_unix_ms).filter(|ms| *ms > 0),
        orb_type_pools: r.orb_type_pools,
        wakes_agents: r.wakes_agents,
        places: vec![],
    })
}

pub async fn agents(socket: &Path) -> Result<Vec<AgentJson>, CliError> {
    Ok(list_agents(socket).await?.agents)
}

/// `orbd agent list`: one line per agent, or `{"agents": [...]}` with `json`.
pub async fn agent_list(socket: &Path, json: bool) -> Result<String, CliError> {
    let now = unix_ms_now();
    let listed = list_agents(socket).await?;
    if json {
        #[derive(Serialize)]
        struct Out {
            now_unix_ms: u64,
            agents: Vec<AgentJson>,
        }
        return Ok(to_json(&Out {
            now_unix_ms: now,
            agents: listed.agents,
        }));
    }
    let mut out = String::new();
    for a in &listed.agents {
        let mut state = format!("{}{}", a.state, listed.pool_of(a));
        if let Some(closed) = a.closed() {
            state += &format!(", {closed}");
        }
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
        let cpu = match (a.host_cpu_busy_percent, a.host_cpu_threads) {
            (Some(busy), Some(threads)) => format!(" (host {busy}% busy, {threads} threads)"),
            _ => String::new(),
        };
        let store = match &a.no_store {
            Some(why) => format!("\tno store: {why}"),
            None => String::new(),
        };
        out.push_str(&format!(
            "{}\t{state}\t{} orbs ({} running)\tvCPUs {}/{}{cpu}\tmemory {}/{}{host_mem}\t{disk}\t\
             certificate expires in {days}d{store}\n",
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

/// Closes the agent: what is on it, and in words that it is closed, and which orb types have no
/// agent now.
pub(super) async fn close(
    socket: &Path,
    id: &str,
) -> Result<(pb::CloseAgentResponse, String), CliError> {
    let r = admin_client(socket)
        .await?
        .close_agent(pb::CloseAgentRequest {
            agent_id: id.into(),
        })
        .await
        .map_err(|s| agent_error(&s, id, "closed"))?
        .into_inner();
    let since_ms = r.since_unix_ms;
    let closed = Closed { since_ms };
    let mut out = format!(
        "{id} is {closed}: it gets no new orbs, and none is moved to it, until `orbd agent open \
         {id}`\n"
    );
    // It is closed whether or not this is known.
    let (types, elsewhere) = match list_agents(socket).await {
        Ok(listed) => (
            listed.lacking_with(id, false),
            listed.lacking_with(id, true),
        ),
        Err(_) => (vec![], vec![]),
    };
    if !elsewhere.is_empty() {
        out += &format!(
            "new orbs of type {} go to Boat now, if it takes them (`orbd status` says so), and it \
             bills for them: no other agent can take them\n",
            elsewhere.join(", ")
        );
    }
    if !types.is_empty() {
        out += &format!(
            "new orbs of type {} are refused now: no other agent can take them (`orbd status` says \
             why)\n",
            types.join(", ")
        );
    }
    Ok((r, out))
}

/// `orbd agent close`: closes it, and says what is still on it.
pub async fn agent_close(socket: &Path, id: &str) -> Result<String, CliError> {
    let (r, mut out) = close(socket, id).await?;
    let list = |out: &mut String, what: &str, lines: &[String]| {
        *out += what;
        for l in lines {
            *out += &format!("  {l}\n");
        }
    };
    if !r.held.is_empty() {
        let what = "not empty: its orbs run, sleep and wake there as before. Removing it now would \
                    lose:\n";
        list(&mut out, what, &r.held);
    }
    if !r.moves.is_empty() {
        let what = "on their way there; if it is removed now, their moves are over:\n";
        list(&mut out, what, &r.moves);
    }
    if !r.unknown.is_empty() {
        out += &format!("there may be more on it than is said here: {}\n", r.unknown);
    } else if r.held.is_empty() && r.moves.is_empty() {
        out += "nothing is on it\n";
    }
    Ok(out)
}

/// `orbd agent open`.
pub async fn agent_open(socket: &Path, id: &str) -> Result<String, CliError> {
    let r = admin_client(socket)
        .await?
        .open_agent(pb::OpenAgentRequest {
            agent_id: id.into(),
        })
        .await
        .map_err(|s| agent_error(&s, id, "opened"))?
        .into_inner();
    let mut out = match r.was_closed {
        true => format!("{id} is open"),
        false => format!("{id} was open already"),
    };
    out += match r.connected {
        true => ": it gets new orbs\n",
        false => {
            ", but not connected: it gets new orbs once it is. If its state directory is gone it \
             never will be: remove it, and join the host under a new name\n"
        }
    };
    Ok(out)
}

/// `id` was not `done`, or that is not known.
fn agent_error(s: &tonic::Status, id: &str, done: &str) -> CliError {
    use tonic::Code;
    match s.code() {
        Code::NotFound | Code::InvalidArgument => {
            let mut e = CliError::from_status(s, Some(&format!("{id} was not {done}")));
            e.hint = None; // of orbs
            e
        }
        // It may have ended after it saved that.
        _ => CliError::new(
            Exit::Failed,
            format!("it is not known whether {id} was {done}: {}", s.message()),
        )
        .hint("`orbd agent list` says whether it is closed"),
    }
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
  agent_disconnected  an agent is gone (error; warning with no orbs, or none but overflow at rest)
  agent_refuses       an agent has seen a coordinator with a higher epoch and refuses this one
  provider_down       `amp orb provider` does not keep running, so jobs from Amp do not arrive,
                      e.g. because Amp rejects the provider's token
  backend_not_configured
                      orbs live on Boat, and the coordinator's configuration has no `boat:`
  orb_given_up        an orb on Boat was given up (`orbd orb delete --give-up`) or deleted, and
                      it is not sure yet that its sandbox is gone: it may cost money
  backend_not_started Boat could not be started, e.g. for want of its key; all else runs
  agent_disk_full     an agent's free disk is within its reserve: nothing starts there
  orb_faulted         an orb is faulted
  agent_without_store an agent's orbs do not use the store, by choice or for now (info)
  orb_cannot_wake     an orb's wake was refused lately and still would be
  orb_delete_failed   a delete of an orb started and did not finish
  orb_failing         an orb's spawn, pause or delete failed lately (info when a refused
                      spawn fits now)
  orb_command_stuck   a command has been in flight for over 10 minutes
  orb_move_stuck      a move of an orb waits for something, or keeps failing
  orb_move_slow       a move of an orb takes over 10 minutes
  orb_copy            another agent has a copy of an orb too, which is not used
  database_restored   the coordinator's database was put back from a backup, and agents have
                      not connected since. A backup from the coordinator's last run is not
                      noticed: after putting any back, connect all agents first
  agent_memory_short  an agent's host is short of memory, and gets no orbs until that is over (only
                      with ORBD_MEMORY_OVERBOOK)
  agent_memory_full   asleep orbs active lately would be refused memory or vCPUs on wake
  agent_disk_low      asleep orbs active lately would be refused disk on wake
  orb_undriven        an orb runs with no spawn or pause from Amp for a day (Amp never
                      pauses the orb of a deleted thread)
  thread_checks_failing
                      Amp did not say which threads are archived (only with
                      amp_api_token_file)
  no_agent_for_type   no agent can take new orbs of an orb type now, so they are refused: none
                      that can run it is in its pool, connected and open (warning; error where
                      one is closed, or the name of a pool looks misspelt)
  agent_closed        an operator closed an agent: it gets no new orbs until it is opened
  pool_unused         an agent or Boat is in a pool that no orb type uses, so it gets no new
                      orbs
  overflow_without_agent
                      no agent is in the pool that another overflows into (info)
  orbs_archived       asleep orbs of archived threads (cleanup candidates; only with
                      amp_api_token_file)
  hosts_not_confirmed a new coordinator makes no new orbs until an operator says that all hosts
                      are back (error)
  idle_orbs_kept      no orb is deleted for sleeping long, or without --force, until an operator
                      says that the clock is right and all hosts are back
  orbs_unknown        agents have orbs that the coordinator does not know
  orbs_elsewhere      agents have orbs that the coordinator has elsewhere
  orb_files_unrecorded
                      an agent has files of orbs that it has no record of
  orb_move_slow       an orb has been on its way to another agent for a long time
  no_backups          the backup store cannot be used: no orb is backed up (error)
  not_backed_up       backups of these orbs fail (error), or their agent cannot make any
  backups_old         orbs were used and not stored since for twice `backup.at_least_every_secs`
  backups_damaged     a backup is missing something in the store, or damaged there
  copies_stay         copies of stored orbs stay on hosts: the store does not show them whole
  store_not_cleared   what is not needed any more is not deleted from the store
  store_large         the store holds more than `backup.warn_gib`
  backup_records_unreadable
                      records in the store that cannot be read
  orbs_left_behind    orbs whose agent was removed: bring them back from their backups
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
    /// Their agent was removed.
    pub lost: u32,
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

/// A move this old is worth a look.
const MOVE_TAKES_LONG: Duration = Duration::from_secs(1800);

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
        if m.age(now) > MOVE_TAKES_LONG {
            out.push(
                Problem::new(
                    Severity::Warning,
                    "orb_move_slow",
                    format!("{id}: moving {}", m.line(now)),
                )
                .agent(host)
                .orbs([id])
                .hint(format!(
                    "`orbd orb show {id}`; `orbd orb move {id} --cancel` gives it up"
                )),
            );
        }
    }
    for a in agents.iter().filter(|a| a.state != "removed") {
        let id = a.agent_id.as_str();
        let on: Vec<&OrbJson> = orbs.iter().filter(|o| o.host() == id).collect();
        if let Some(closed) = a.closed() {
            let what = format!("{id} is {closed}: no orbs are placed on it or moved to it");
            let p = Problem::new(Severity::Info, "agent_closed", what).agent(id);
            out.push(p.hint(format!(
                "`orbd agent open {id}` once it may have orbs again"
            )));
        }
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
                .hint(format!("`orbd agent take-over` leaves it out. {EPOCH_FIX}")),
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
            // One that only takes the overflow of others may well be off, as a workstation is.
            let guests = |o: &&OrbJson| o.overflow_agent && o.state != "running";
            let severity = match a.orbs {
                0 => Severity::Warning,
                _ if !on.is_empty() && on.iter().all(guests) => Severity::Warning,
                _ => Severity::Error,
            };
            out.push(
                Problem::new(
                    severity,
                    "agent_disconnected",
                    format!(
                        "{id} is disconnected: none of its {} orbs can wake or pause",
                        a.orbs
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
        if let Some(s) = &a.host_memory_shortage {
            let what = format!(
                "{id} is short of memory and gets no orbs: {} available, {} kept, pressure {}%, {} of swap \
                 used",
                gib(a.host_memory_available_bytes.unwrap_or(0)),
                gib(a.host_memory_reserve_bytes.unwrap_or(0)),
                s.pressure_percent,
                gib(s.swap_used_bytes)
            );
            let p = Problem::new(Severity::Warning, "agent_memory_short", what).agent(id);
            out.push(p.hint(format!(
                "`orbd orb move <orb> --to <agent>` relieves it (`orbd orb list --agent {id} --state running`)"
            )));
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
                    Severity::Warning,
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
                .hint(match room.iter().all(|o| o.cannot_move) {
                    true => format!(
                        "delete orbs there whose threads are gone, or pause idle ones (`orbd orb list --agent {id} --state running`)"
                    ),
                    false => format!(
                        "delete orbs there whose threads are gone, pause idle ones (`orbd orb list --agent {id} --state running`), or move some that are asleep to another agent (`orbd orb move <id> --to <agent>`)"
                    ),
                }),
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
            } else if let Some(why) = o.refused_and_placed_anew() {
                out.push(p(
                    Severity::Info,
                    "orb_failing",
                    format!(
                        "{id} on {host}: spawn refused {times}, last {when} ago ({}); it never \
                         started, and its next one is placed like a new orb: {why}",
                        f.code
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

/// `backend` is configured, but could not be started.
fn broken(backend: &str, why: &str) -> Problem {
    let what = format!(
        "{backend} was not started: {why}. No new orbs go there, and those on it can neither wake, \
         pause nor be deleted"
    );
    Problem::new(Severity::Error, "backend_not_started", what)
        .hint("correct that and restart the coordinator".into())
}

/// An orb that left its thread, and may still be where it was, off the agents.
fn given_up(o: &pb::GivenUpOrb, places: &[pb::BackendPlace], broken: bool, now: u64) -> Problem {
    let (amp, at) = (&o.amp_orb_id, &o.backend_id);
    let sandbox = match o.external_id.as_str() {
        "" => format!("sandbox there, named {amp},"),
        id => format!("sandbox {id} there"),
    };
    let trying = match places.iter().any(|p| p.backend_id == *at) {
        true if broken => format!("orbd deletes it once {at} is started"),
        true => "orbd goes on trying to delete it".into(),
        false => format!("orbd deletes it once `{at}:` is in the configuration again"),
    };
    let failed = match o.failed.as_str() {
        "" => String::new(),
        why => format!(" (last: {why})"),
    };
    Problem::new(
        Severity::Warning,
        "orb_given_up",
        format!(
            "{amp} on {at} was given up or deleted {} ago; its {sandbox} may still run and cost \
             money. {trying}{failed}",
            age(now.saturating_sub(o.since_unix_ms))
        ),
    )
    .orbs(std::iter::once(amp.as_str()))
    .hint(format!(
        "if you have deleted the sandbox at {at} yourself, or closed the account: `orbd orb delete \
         --drop-given-up {amp}`"
    ))
}

/// Orbs live on `backend`, which the coordinator's configuration lacks.
fn not_configured(backend: &str, orbs: &[OrbJson]) -> Problem {
    let on: Vec<&OrbJson> = orbs.iter().filter(|o| o.host() == backend).collect();
    Problem::new(
        Severity::Error,
        "backend_not_configured",
        format!(
            "{} orbs live on {backend}, which is not in the coordinator's configuration: they \
             can neither wake, pause nor be deleted, and what runs there goes on",
            on.len()
        ),
    )
    .orbs(on.iter().map(|o| o.amp_orb_id.as_str()))
    .hint(format!(
        "put `{backend}:` back and restart the coordinator, until they are deleted; `orbd orb \
         delete --force --give-up <id>` frees the thread of one, which loses its files, and leaves \
         what is there to be deleted"
    ))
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
            "lost" => c.lost += 1,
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

/// The orbs that fail to get a backup, or cannot, by reason. Others wait or run, which the
/// line on backups says.
fn without_backup(orbs: &[OrbJson]) -> Vec<Problem> {
    let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for o in orbs {
        let why = o.no_backup.as_deref().unwrap_or_default();
        if !why.is_empty() && o.state != "running" && !why.starts_with("waiting") {
            by.entry(why).or_default().push(&o.amp_orb_id);
        }
    }
    by.into_iter()
        .map(|(why, ids)| {
            let failing = why.starts_with("the last try") || why.starts_with("failing");
            let severity = match failing {
                true => Severity::Error,
                false => Severity::Warning,
            };
            let n = match ids.len() {
                1 => "1 orb is".into(),
                n => format!("{n} orbs are"),
            };
            let message = format!("{n} not backed up: {why}");
            Problem::new(severity, "not_backed_up", message).orbs(ids)
        })
        .collect()
}

/// The orbs whose agent was removed: they are only in the store, if there.
fn left_behind(agents: &[AgentJson], orbs: &[OrbJson], now: u64) -> Vec<Problem> {
    let gone = agents.iter().filter(|a| a.state == "removed");
    gone.filter_map(|a| {
        let id = &a.agent_id;
        let these = || orbs.iter().filter(|o| o.host() == id);
        let list = these().map(|o| match o.backup_unix_ms {
            Some(at) => format!(
                "{} (backup of {} ago)",
                o.amp_orb_id,
                age(now.saturating_sub(at))
            ),
            None => format!("{} (no backup)", o.amp_orb_id),
        });
        let list = list.collect::<Vec<_>>().join(", ");
        (!list.is_empty()).then(|| {
            Problem::new(
                Severity::Warning,
                "orbs_left_behind",
                format!("{id} was removed with these orbs: {list}"),
            )
            .agent(id)
            .orbs(these().map(|o| o.amp_orb_id.as_str()))
            .hint(
                "`orbd orb restore <orb> --to <agent>` brings one back from its backup; without \
                 one, `orbd orb delete --force <orb>` lets its thread start over"
                    .into(),
            )
        })
    })
    .collect()
}

/// What agents have and the coordinator does not know, or has elsewhere: as a new one, or one on an
/// old database.
fn unknown_orbs(unknown: &[pb::UnknownOrb], orbs: &[OrbJson]) -> Vec<Problem> {
    let mut by: BTreeMap<(&str, bool), Vec<&pb::UnknownOrb>> = BTreeMap::new();
    for u in unknown {
        let known = !u.recorded.is_empty();
        by.entry((&u.agent_id, known)).or_default().push(u);
    }
    let problem = |((at, known), all): ((&str, bool), Vec<&pb::UnknownOrb>)| {
        let line = |u: &&pb::UnknownOrb| match &*u.amp_orb_id {
            "" => u.orb_id.clone(),
            amp if known => format!("{amp} ({})", u.recorded),
            amp if orbs.iter().any(|o| o.amp_orb_id == amp) => {
                format!("{amp} (whose thread has another orb by now)")
            }
            amp => amp.to_owned(),
        };
        let list = all.iter().map(line).collect::<Vec<_>>().join(", ");
        let (message, hint) = match known {
            false => (
                format!("{at} has orbs that the coordinator does not know: {list}"),
                format!(
                    "once every host is connected, `orbd orb locate <orb> --on {at}` takes one \
                     over, and `orbd orb locate --all --on {at}` all of them"
                ),
            ),
            true => (
                format!("{at} has orbs that the coordinator has elsewhere: {list}"),
                format!(
                    "they are not used, and may have work that the others do not. `orbd orb locate \
                     <orb> --on {at} --force` uses the one there instead"
                ),
            ),
        };
        let kind = if known {
            "orbs_elsewhere"
        } else {
            "orbs_unknown"
        };
        Problem::new(Severity::Warning, kind, message)
            .agent(at)
            .orbs(all.iter().map(|u| &*u.amp_orb_id).filter(|a| !a.is_empty()))
            .hint(hint)
    };
    by.into_iter().map(problem).collect()
}

/// Files of orbs that agents have no record of: their database was lost, or is an older one.
fn files_without_record(agents: &[AgentJson], orbs: &[OrbJson]) -> Vec<Problem> {
    let all = agents.iter().filter(|a| !a.orbs_without_record.is_empty());
    let problem = |a: &AgentJson| {
        let at = &a.agent_id;
        let of = |f: &FilesJson| orbs.iter().find(|o| o.orb_id == f.orb_id);
        let line = |f: &FilesJson| {
            let size = gib_short(f.allocated_bytes);
            match of(f) {
                Some(o) => format!("{} ({}, {size})", f.orb_id, o.amp_orb_id),
                None => format!("{} ({size})", f.orb_id),
            }
        };
        let files = &a.orbs_without_record;
        let list = files.iter().map(line).collect::<Vec<_>>().join(", ");
        let what = format!("{at} has files of orbs that it has no record of: {list}");
        Problem::new(Severity::Warning, "orb_files_unrecorded", what)
            .agent(at)
            .orbs(files.iter().filter_map(of).map(|o| &*o.amp_orb_id))
            .hint(format!(
                "they are neither used nor deleted: delete `orbs/<id>` in the state directory of \
                 {at} once nothing there is needed"
            ))
    };
    all.map(problem).collect()
}

/// How the backups are, in one line, and the project snapshots in the store in another.
fn backup_line(b: &pb::BackupStatus, now: u64) -> String {
    let mut out = format!(
        "\nbackups: {} orbs stored as they are, {} waiting, {} failing",
        b.current, b.waiting, b.failing
    );
    if b.waiting_since_unix_ms > 0 {
        let waits = age(now.saturating_sub(b.waiting_since_unix_ms));
        out += &format!(" (the first since {waits})");
    }
    for (n, what) in [
        (b.resting, "not stored yet as they fell asleep lately"),
        (b.running, "running"),
        (b.not_covered, "that cannot be backed up"),
    ] {
        if n > 0 {
            out += &format!(", {n} {what}");
        }
    }
    if b.stored_bytes > 0 {
        out += &format!("; the store holds {}", gib_short(b.stored_bytes));
    }
    if b.snapshots > 0 || !b.snapshot_failed.is_empty() {
        let size = gib_short(b.snapshot_bytes);
        out += &format!("\nproject snapshots in the store: {}, {size}", b.snapshots);
    }
    if !b.snapshot_failed.is_empty() {
        out += &format!("; the last one was not stored: {}", b.snapshot_failed);
    }
    out + "\n"
}

/// A place for orbs that is not an agent: Boat.
#[derive(Serialize)]
struct PlaceJson {
    id: String,
    pool: String,
    orbs: u32,
    running_orbs: u32,
    vcpus: u32,
    vcpus_booked: u32,
    memory_bytes: u64,
    memory_booked_bytes: u64,
    /// Why it takes no new orbs now, or none of some kind.
    refuses: Vec<String>,
    /// The orb types whose new orbs go there once no agent takes them, and those of its pool
    /// that it cannot run.
    orb_types: Vec<String>,
    other_types: Vec<String>,
}

impl PlaceJson {
    fn from_pb(p: &pb::BackendPlace) -> Self {
        let (cap, held) = (
            p.capacity.unwrap_or_default(),
            p.reserved.unwrap_or_default(),
        );
        Self {
            id: p.backend_id.clone(),
            pool: p.pool.clone(),
            orbs: p.orbs,
            running_orbs: p.running_orbs,
            vcpus: cap.vcpus,
            vcpus_booked: held.vcpus,
            memory_bytes: cap.memory_bytes,
            memory_booked_bytes: held.memory_bytes,
            refuses: p.refuses.clone(),
            orb_types: p.orb_types.clone(),
            other_types: p.other_types.clone(),
        }
    }

    fn line(&self, named_pools: bool) -> String {
        let pool = match named_pools {
            true => format!(" (pool {})", self.pool),
            false => String::new(),
        };
        let mut line = format!(
            "{}{pool}: {} of {} orbs run, with {} of {} vCPUs and {} of {} memory",
            self.id,
            self.running_orbs,
            self.orbs,
            self.vcpus_booked,
            self.vcpus,
            gib_short(self.memory_booked_bytes),
            gib_short(self.memory_bytes),
        );
        if self.orb_types.is_empty() {
            line += "; no orb type's new orbs go there";
        }
        if !self.other_types.is_empty() {
            line += &format!("; not for new orbs of type {}", self.other_types.join(", "));
        }
        for why in &self.refuses {
            line += &format!("; new orbs refused now: {why}");
        }
        line
    }
}

/// `orbd status`: the output, and whether no problem is an error.
pub async fn status(socket: &Path, t: Thresholds, json: bool) -> Result<(String, bool), CliError> {
    let now = unix_ms_now();
    let mut of_agents = list_agents(socket).await?;
    let mut listed = fetch(socket).await?;
    of_agents.places = std::mem::take(&mut listed.places);
    let agents = &of_agents.agents;
    let places: Vec<PlaceJson> = of_agents.places.iter().map(PlaceJson::from_pb).collect();
    let orbs: Vec<OrbJson> = listed
        .orbs
        .iter()
        .map(|o| OrbJson::from_pb(o, now))
        .collect();
    let mut problems = problems(agents, &orbs, t, now);
    for p in &listed.providers_down {
        let id = &p.provider_id;
        problems.push(
            Problem::new(
                Severity::Error,
                "provider_down",
                format!(
                    "no jobs from Amp arrive for {id}: `amp orb provider` stopped: {}",
                    p.why
                ),
            )
            .hint(format!(
                "if Amp rejects the token, put the provider's current one into {} (tried again \
                 within a minute); else see the coordinator's log",
                p.token_file
            )),
        );
    }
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
    problems.extend(
        listed
            .missing_backends
            .iter()
            .map(|b| not_configured(b, &orbs)),
    );
    problems.extend(listed.given_up.iter().map(|o| {
        let broken = listed.broken_backends.contains_key(&o.backend_id);
        given_up(o, &of_agents.places, broken, now)
    }));
    problems.extend(listed.broken_backends.iter().map(|(b, why)| broken(b, why)));
    if listed.hosts_unconfirmed_since_unix_ms > 0 {
        let what = "this coordinator is new, and orbs may be on hosts that are not back yet: it \
                    makes no new orbs";
        problems.push(
            Problem::new(Severity::Error, "hosts_not_confirmed", what.into()).hint(
                "`orbd agent confirm-hosts` once every host that has orbs is connected".into(),
            ),
        );
    }
    if listed.idle_held_since_unix_ms > 0 {
        let what = "no orb is deleted for sleeping long, or by `orbd orb delete` without --force: the \
                    coordinator was off for more than a day, its database is an old copy, or its clock was set";
        problems.push(
            Problem::new(Severity::Warning, "idle_orbs_kept", what.into()).hint(
                "`orbd agent confirm-hosts` once every host is connected and `date` is right. \
                 `orbd orb list --asleep-days <n>` shows which orbs go then"
                    .into(),
            ),
        );
    }
    problems.extend(unknown_orbs(&listed.unknown, &orbs));
    problems.extend(files_without_record(agents, &orbs));
    if let Some(b) = listed.backups.as_ref().filter(|b| !b.problem.is_empty()) {
        problems.push(Problem::new(
            Severity::Error,
            "no_backups",
            format!("orbs are not backed up: {}", b.problem),
        ));
    }
    if let Some(b) = &listed.backups {
        if !b.not_cleared.is_empty() {
            problems.push(
                Problem::new(
                    Severity::Warning,
                    "store_not_cleared",
                    format!(
                        "nothing is deleted from the store, which grows: {}",
                        b.not_cleared
                    ),
                )
                .hint("`backup.access_key_id` has to be allowed to delete".into()),
            );
        }
        if b.copies_stay > 0 {
            problems.push(
                Problem::new(
                    Severity::Warning,
                    "copies_stay",
                    format!(
                        "{} copies of orbs stay on their hosts, and take room there: the store \
                         does not show those orbs whole ({})",
                        b.copies_stay, b.copies_stay_why
                    ),
                )
                .hint("`orbd orb check-backup --all` says what is damaged".into()),
            );
        }
        if b.warn_bytes > 0 && b.stored_bytes > b.warn_bytes {
            problems.push(Problem::new(
                Severity::Warning,
                "store_large",
                format!(
                    "the store holds {}, more than the {} of `backup.warn_gib`: once it is full, \
                     no orb can be stored",
                    gib_short(b.stored_bytes),
                    gib_short(b.warn_bytes)
                ),
            ));
        }
    }
    let unreadable = listed.backups.iter().flat_map(|b| &b.unreadable).count();
    if unreadable > 0 {
        problems.push(
            Problem::new(
                Severity::Warning,
                "backup_records_unreadable",
                format!("{unreadable} records in the backup store cannot be read"),
            )
            .hint("the coordinator's log names them; the orbs are backed up anew".into()),
        );
    }
    let damaged = listed.backups.iter().flat_map(|b| &b.damaged);
    let damaged: Vec<&str> = damaged.map(String::as_str).collect();
    if !damaged.is_empty() {
        problems.push(
            Problem::new(
                Severity::Warning,
                "backups_damaged",
                format!(
                    "the last backup of {} is missing something in the store, or damaged there",
                    match damaged.len() {
                        n @ 5.. => format!("{} and {} more orbs", damaged[..3].join(", "), n - 3),
                        _ => damaged.join(", "),
                    }
                ),
            )
            .hint(
                "the next one replaces it, once the orb is at rest on its agent. One that is in \
                 the store already is stored again only if a host has a copy"
                    .into(),
            )
            .orbs(damaged),
        );
    }
    for b in listed.backups.iter().filter(|b| !b.overdue.is_empty()) {
        let orbs: Vec<&str> = b.overdue.iter().map(String::as_str).collect();
        problems.push(
            Problem::new(
                Severity::Warning,
                "backups_old",
                format!(
                    "{} {} not stored since {} ago or longer: what was done since would be lost \
                     with the host",
                    match orbs.len() {
                        n @ 5.. => format!("{} and {} more orbs", orbs[..3].join(", "), n - 3),
                        _ => orbs.join(", "),
                    },
                    if orbs.len() == 1 { "was" } else { "were" },
                    age(b.overdue_secs * 1000),
                ),
            )
            .hint(
                "an orb is stored only while it is at rest, which takes two minutes or more: let \
                 it sleep. `orbd orb list --json` says for each why it has no backup"
                    .into(),
            )
            .orbs(orbs),
        );
    }
    problems.extend(without_backup(&orbs));
    problems.extend(left_behind(agents, &orbs, now));
    for a in agents.iter().filter(|a| a.state != "removed") {
        if let Some(why) = &a.no_store {
            let id = &a.agent_id;
            let m = format!("{id} does without the store, so its orbs stay on it: {why}");
            problems.push(Problem::new(Severity::Info, "agent_without_store", m).agent(id));
        }
    }
    problems.extend(of_agents.placement_problems());
    problems.extend(of_agents.restored.map(|at| restored(agents, at, now)));
    problems.sort_by_key(|p| p.severity);
    let healthy = !problems.iter().any(|p| p.severity == Severity::Error);
    if json {
        #[derive(Serialize)]
        struct Out<'a> {
            now_unix_ms: u64,
            /// No problem of severity error.
            healthy: bool,
            thresholds_secs: Thresholds,
            agents: &'a [AgentJson],
            /// Where orbs run without an agent (Boat).
            #[serde(skip_serializing_if = "<[_]>::is_empty")]
            places: &'a [PlaceJson],
            orb_counts: OrbCounts,
            #[serde(skip_serializing_if = "Option::is_none")]
            backups: Option<serde_json::Value>,
            problems: &'a [Problem],
        }
        let s = to_json(&Out {
            now_unix_ms: now,
            healthy,
            thresholds_secs: t,
            agents,
            places: &places,
            orb_counts: counts(&orbs),
            backups: listed.backups.as_ref().map(|b| {
                let since = Some(b.waiting_since_unix_ms).filter(|t| *t > 0);
                serde_json::json!({
                    "current": b.current,
                    "resting": b.resting,
                    "waiting": b.waiting,
                    "failing": b.failing,
                    "running": b.running,
                    "not_covered": b.not_covered,
                    "waiting_since_unix_ms": since,
                    "stored_bytes": b.stored_bytes,
                    "copies_stay": b.copies_stay,
                    "snapshots": b.snapshots,
                    "snapshot_bytes": b.snapshot_bytes,
                    "snapshot_failed": Some(&b.snapshot_failed).filter(|p| !p.is_empty()),
                    "not_cleared": Some(&b.not_cleared).filter(|p| !p.is_empty()),
                    "problem": Some(&b.problem).filter(|p| !p.is_empty()),
                })
            }),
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
            vec![
                a.agent_id.clone(),
                format!(
                    "{}{}{}",
                    a.state,
                    of_agents.pool_of(a),
                    a.closed().map_or("", |_| ", closed")
                ),
                format!("{}/{}", a.running_orbs, a.orbs),
                format!("{}/{}", a.vcpus_booked, a.vcpus),
                a.host_cpu_busy_percent
                    .map_or("-".into(), |b| format!("{b}%")),
                format!(
                    "{}/{}",
                    gib_short(a.memory_booked_bytes),
                    gib_short(a.memory_bytes)
                ),
                opt(a.host_memory_available_bytes),
                opt(a.disk_free_bytes),
                opt(a.disk_usable_bytes),
                opt(a.disk_allocated_bytes),
            ]
        })
        .collect();
    let header = [
        "AGENT",
        "STATE",
        "RUNNING/ORBS",
        "VCPUS",
        "CPU BUSY",
        "MEMORY BOOKED",
        "HOST MEM FREE",
        "DISK FREE",
        "DISK USABLE",
        "ORBD ON DISK",
    ];
    out.push_str(&table(&header, &rows));
    for p in &places {
        out.push_str(&format!("\n{}\n", p.line(of_agents.named_pools())));
    }
    let c = counts(&orbs);
    let extra = |n: u32, what: &str| {
        if n > 0 {
            format!(", {n} {what}")
        } else {
            String::new()
        }
    };
    out.push_str(&format!(
        "\n{} orbs: {} running, {} asleep{}{}{}{}{}\n",
        c.total,
        c.running,
        c.asleep,
        extra(c.stopped, "stopped"),
        extra(c.deleting, "deleting"),
        extra(c.faulted, "faulted"),
        extra(c.lost, "lost with a removed agent"),
        extra(c.other, "other"),
    ));
    if let Some(b) = &listed.backups {
        out.push_str(&backup_line(b, now));
    }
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
            stored: false,
            copies_on: Vec::new(),
            sent_to: None,
            cannot_move: false,
            backup_unix_ms: None,
            backup_current: None,
            no_backup: None,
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
            created_unix_ms: 0,
            last_active_unix_ms: active,
            fault: None,
            wake_blockers: vec![],
            failures_since_success: 0,
            failures: vec![],
            open_command: None,
            queued_requests: 0,
            next_spawn_deletes: None,
            placed_anew: None,
        }
    }

    fn agent(id: &str, state: &str, free: u64, reserve: u64) -> AgentJson {
        AgentJson {
            agent_id: id.into(),
            state: state.into(),
            pool: None,
            orbs: 2,
            running_orbs: 1,
            vcpus: 32,
            vcpus_booked: 4,
            memory_bytes: 54 * G,
            memory_booked_bytes: 8 * G,
            memory_unbooked_bytes: 46 * G,
            host_memory_available_bytes: None,
            host_memory_reserve_bytes: None,
            host_memory_shortage: None,
            host_cpu_threads: None,
            host_cpu_busy_percent: None,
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
            closed_since_unix_ms: None,
            no_store: None,
            orbs_without_record: vec![],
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

    /// Orb types `t` and `u` of `pool`; the agents, each as its id, pool ("?": not heard from),
    /// whether it is connected and whether it can run them.
    fn listed(pool: &str, agents: &[(&str, &str, bool, bool)]) -> Listed {
        let able = agents.iter().filter(|a| a.3);
        let of = |t: &str| pb::OrbTypePool {
            orb_type: t.into(),
            pool: pool.into(),
            overflow: String::new(),
            off_agents: false,
            able_agents: able.clone().map(|a| a.0.into()).collect(),
        };
        let agent = |a: &(&str, &str, bool, bool)| {
            let state = if a.2 { "connected" } else { "disconnected" };
            let mut made = agent(a.0, state, 0, 0);
            made.pool = Some(a.1.to_owned()).filter(|p| p != "?");
            made
        };
        Listed {
            agents: agents.iter().map(agent).collect(),
            restored: None,
            orb_type_pools: vec![of("t"), of("u")],
            wakes_agents: false,
            places: vec![],
        }
    }

    fn lacking(l: &Listed) -> Vec<(Severity, String, String)> {
        let all = l.placement_problems().into_iter();
        let mine = all.filter(|p| p.kind == "no_agent_for_type");
        mine.map(|p| (p.severity, p.message, p.hint.unwrap()))
            .collect()
    }

    /// A close whose answer was lost may have been done, and is not said to have failed.
    #[test]
    fn a_close_that_was_cut_off_is_not_known() {
        let e = agent_error(&tonic::Status::unavailable("gone"), "a", "closed");
        assert_eq!(e.exit, Exit::Failed);
        assert!(e.message.contains("not known whether a was closed"));
    }

    /// Each reason no agent can take an orb type, with pools and without; an error where a name
    /// looks misspelt.
    #[test]
    fn an_orb_type_without_an_agent_says_why() {
        use Severity::{Error, Warning};
        const D: &str = "default";
        let says = |l: &Listed, severity, why: &str, remedy: &str| {
            let of = match l.named_pools() {
                true => format!(" of pool {}", l.orb_type_pools[0].pool),
                false => String::new(),
            };
            let what = format!("no agent{of} can take new orbs of type t, u now: {why}");
            assert_eq!(lacking(l), [(severity, what, remedy.to_owned())]);
        };
        let not_yet = "not connected since the coordinator started";
        // Without pools.
        assert_eq!(lacking(&listed(D, &[("a", D, true, true)])), []);
        let one_away = listed(D, &[("a", D, false, true), ("arm", D, true, false)]);
        says(&one_away, Warning, "not connected: a", "start a");
        let unheard = listed(D, &[("a", "?", false, false), ("arm", D, true, false)]);
        says(&unheard, Warning, &format!("{not_yet}: a"), "start a");
        let unable = listed(D, &[("arm", D, true, false)]);
        says(&unable, Warning, "none can run them", "start one that can");
        says(
            &listed(D, &[]),
            Warning,
            "none can run them",
            "start one that can",
        );
        // The wake command may connect one that is away, and no other.
        for (mut l, woken) in [(one_away, true), (unheard, true), (unable, false)] {
            l.wakes_agents = true;
            assert_eq!(lacking(&l).is_empty(), woken);
        }
        let mut l = listed(D, &[]);
        l.orb_type_pools
            .iter_mut()
            .for_each(|t| t.off_agents = true);
        assert_eq!(lacking(&l), [], "it has another place");

        // With pools.
        let ok = listed("spot", &[("a", D, true, true), ("s", "spot", true, true)]);
        assert_eq!(lacking(&ok), []);
        let away = listed("spot", &[("s", "spot", false, true)]);
        says(&away, Warning, "not connected: s", "start s");
        let unable = listed("spot", &[("s", "spot", true, false)]);
        says(&unable, Warning, "none can run them", "start one that can");
        // One of the pool that it overflows into does as well, and is no pool of no type.
        let over = |agents| {
            let mut l = listed("spot", agents);
            (l.orb_type_pools.iter_mut()).for_each(|t| t.overflow = "desk".into());
            l
        };
        let l = over(&[("s", "spot", false, true), ("d", "desk", true, true)]);
        assert!(l.placement_problems().is_empty());
        let l = over(&[("s", "spot", true, false), ("d", "desk", false, true)]);
        let what = "no agent of pool spot, or desk, which it overflows into, can take new orbs of \
                    type t, u now: not connected: d";
        assert_eq!(lacking(&l), [(Warning, what.into(), "start d".into())]);
        // In neither pool is one, though there is one that could.
        assert_eq!(lacking(&over(&[("a", D, true, true)]))[0].0, Error);
        let kinds = |l: Listed| -> Vec<_> {
            let all = l.placement_problems().into_iter();
            all.map(|p| (p.severity, p.kind)).collect()
        };
        let none = [(Severity::Info, "overflow_without_agent")];
        assert_eq!(kinds(over(&[("s", "spot", true, true)])), none);
        let unsure = [("s", "spot", true, true), ("a", "?", false, false)];
        assert_eq!(kinds(over(&unsure)), []);
        let nobody = "no agent is known to be in it";
        let start = "start one that can run them with ORBD_POOL=sopt, or correct `pool` of the orb \
                     types";
        // An agent that cannot run them is no sign of a misspelt name.
        let misspelt = listed("sopt", &[("s", "spot", true, false)]);
        says(&misspelt, Error, nobody, start);
        let maybe = listed(
            "sopt",
            &[("s", "spot", true, false), ("a", "?", false, false)],
        );
        says(
            &maybe,
            Warning,
            &format!("{nobody}; {not_yet}, so their pool is not known: a"),
            &format!("start a; or {start}"),
        );
        let astray = "s is in pool spot, which no orb type uses";
        let correct = "correct ORBD_POOL of s, or `pool` of the orb types";
        let l = listed(
            "sopt",
            &[("s", "spot", true, true), ("a", "sopt", false, true)],
        );
        says(
            &l,
            Error,
            &format!("{astray}; not connected: a"),
            &format!("{correct}; or start a"),
        );
        let l = listed(
            "sopt",
            &[("s", "spot", true, true), ("a", "?", false, false)],
        );
        let why = format!("{nobody}; {astray}; {not_yet}, so their pool is not known: a");
        says(&l, Error, &why, &format!("{correct}; or start a"));
        assert_eq!(l.placement_problems().len(), 1, "s is named once");

        // A closed one that may be the one is an error, with what else could take them.
        let close = |mut l: Listed, id: &str| {
            let a = l.agents.iter_mut().find(|a| a.agent_id == id).unwrap();
            a.closed_since_unix_ms = Some(1);
            l
        };
        let l = close(
            listed(D, &[("a", D, true, true), ("b", D, true, true)]),
            "a",
        );
        assert_eq!((lacking(&l), l.lacking_with("a", false)), (vec![], vec![]));
        let agents = [
            ("a", D, true, true),
            ("b", D, false, true),
            ("c", D, true, false),
        ];
        let mut l = close(listed(D, &agents), "a");
        let open = "`orbd agent open a`";
        let why = "a is closed; not connected: b";
        says(&l, Error, why, &format!("{open}; or start b"));
        assert_eq!(l.lacking_with("a", false), ["t", "u"]);
        assert_eq!(l.lacking_with("b", false), [""; 0]);
        l.wakes_agents = true;
        assert_eq!(lacking(&l), [], "b may be woken");
        let mut l = close(l, "b");
        l.wakes_agents = true;
        let why = "a is closed; b is closed (and not connected)";
        let both = format!("{open}; or `orbd agent open b` and start it");
        says(&l, Error, why, &both);
        // One that cannot run them is no reason.
        let l = close(listed(D, &[("a", D, true, false)]), "a");
        says(&l, Warning, "none can run them", "start one that can");
        let l = close(listed("sopt", &[("a", "spot", true, true)]), "a");
        let why = format!("{nobody}; a is closed, and in pool spot, which no orb type uses");
        let both = format!("correct ORBD_POOL of a, or `pool` of the orb types, and {open}");
        says(&l, Error, &why, &both);
    }

    #[test]
    fn problems_worst_first() {
        let agents = [
            agent("a", "connected", 500 * G, 44 * G),
            agent("b", "disconnected", 500 * G, 44 * G),
            agent("c", "connected", 40 * G, 44 * G),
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
        // A workstation with orbs of another pool may be off, but not while one ran there.
        for (state, severity) in [("asleep", Severity::Warning), ("running", Severity::Error)] {
            let mut a = agent("w", "disconnected", 0, 0);
            a.orbs = 1;
            let mut o = orb("amp-guest", "w", state, NOW, NOW);
            o.overflow_agent = true;
            let got = problems(&[a], &[o], Thresholds::default(), NOW);
            assert_eq!(
                (got[0].severity, got[0].kind),
                (severity, "agent_disconnected")
            );
        }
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

    #[test]
    fn slow_moves_are_problems() {
        let with = |mins: u64| {
            let mut o = orb("amp-1", "agent-a", "asleep", NOW - 1000, NOW - 1000);
            o.r#move = Some(crate::cli::orbs::MoveJson {
                phase: "being fetched".into(),
                from: "agent-a".into(),
                to: "agent-b".into(),
                began_unix_ms: NOW - mins * 60_000,
            });
            problems(&[], &[o], Thresholds::default(), NOW)
        };
        assert!(with(20).is_empty(), "just moving");
        let p = with(60);
        assert_eq!((p.len(), p[0].kind), (1, "orb_move_slow"));
        assert!(
            p[0].message.contains("to agent-b: being fetched"),
            "{}",
            p[0].message
        );
        assert!(p[0].hint.as_ref().unwrap().contains("--cancel"));
    }
}
