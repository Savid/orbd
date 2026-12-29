//! `orbd.control.v1.Orbs` on the admin socket, and the `orbd orb` and `orbd status` CLI:
//! the coordinator's orbs and why one is stuck, deleting one whose thread is gone (Amp
//! never deletes the orbs of archived threads), and pausing or deleting one Amp no
//! longer drives.

use super::core::{
    BACKEND_CALL_TIMEOUT, Msg, OperatorJob, Policy, WouldWake, demand, kept_shortfalls,
    outside_pool, shortfalls, state_label, wake_demand, wake_room,
};
use super::db::Db;
use super::store::{self, CmdHistory, DeleteLeft};
use super::types::{Req, ReqStatus, Status as ReqResult};
use crate::backend::fleet::backup::last_backups;
use crate::backend::{
    Availability, ComputeBackend, OrbDiskUse, PlacementCandidate, PlacementRequest,
};
use crate::cli::orbs::OF_MEMORY;
use crate::model::{
    ActionResult, AgentId, AmpOrbId, BackendId, CommandFailure, ExecutionTarget, FailureCode,
    Location, Offering, OfferingId, OrbId, OrbRecord, OrbState, Resources, StableOrbState,
};
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::dispatch_event::Event;
use orbd_proto::control::v1::orbs_server::Orbs;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

pub struct OrbsService {
    pub(super) core: mpsc::Sender<Msg>,
    pub(super) db: Db,
    pub(super) backends: HashMap<BackendId, Arc<dyn ComputeBackend>>,
    pub(super) policy: Policy,
    pub(super) offerings: Arc<HashMap<OfferingId, Offering>>,
    /// Which threads are archived, when the coordinator asks Amp.
    pub(super) threads: Option<crate::amp::threads::Threads>,
    pub(super) moves: super::hosts::Views,
    pub(super) providers_down: crate::amp::provider::Down,
    pub(super) unknown: super::found::Views,
    pub(super) backups: crate::backend::fleet::backup::Handle,
    pub(super) state_dir: std::path::PathBuf,
}

/// Commands read per orb for its failures and its open command.
const RECENT_COMMANDS: u32 = 50;
const MAX_FAILURES: usize = 5;

fn internal(e: anyhow::Error) -> Status {
    Status::internal(format!("{e:#}"))
}

/// serde's snake_case name of a unit enum value.
fn snake<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

/// A live orb: its record, when it was created, and whether a delete of it started.
type Live = (OrbRecord, u64, bool);

/// What `ListOrbs` and `GetOrb` read from the database for some orbs.
struct Snapshot {
    /// Per orb: its latest commands (latest first) and when it last spawned or paused.
    activity: HashMap<OrbId, (Vec<CmdHistory>, Option<u64>)>,
    requests: Vec<Req>,
    pools: HashMap<(String, String), store::PoolUse>,
    /// What each orb's own running reservation holds, left out of its wake check as
    /// admission leaves it out.
    own: HashMap<OrbId, Resources>,
    /// What is left of each orb whose delete failed.
    failed_deletes: HashMap<OrbId, DeleteLeft>,
    /// Started, and on an agent that was removed.
    lost: HashSet<OrbId>,
    /// Who has a copy of each orb in the store, as it is there.
    copies: HashMap<OrbId, Vec<String>>,
    /// The agent that an operator sent it to.
    sent: HashMap<OrbId, Vec<String>>,
    /// The last backup of each orb that has one.
    backups: HashMap<OrbId, crate::backend::fleet::backup::Row>,
}

#[tonic::async_trait]
impl Orbs for OrbsService {
    async fn list_orbs(
        &self,
        _: Request<pb::ListOrbsRequest>,
    ) -> Result<Response<pb::ListOrbsResponse>, Status> {
        let live = self.live().await?;
        let snap = self.snapshot(&live, RECENT_COMMANDS).await?;
        let records: Vec<OrbRecord> = live.iter().map(|(o, ..)| o.clone()).collect();
        let orbs = self.infos(&snap, &live).await;
        let missing = super::on_missing_backends(&live, |b| self.backends.contains_key(b));
        let unconfirmed = match self.backups.is_configured() {
            true => self.db.call(|c| store::hosts_unconfirmed(c)).await,
            false => Ok(None),
        };
        let idle_held = self.db.call(|c| super::clock::held(c)).await;
        Ok(Response::new(pb::ListOrbsResponse {
            orbs,
            missing_backends: missing.into_keys().collect(),
            broken_backends: self
                .backends
                .values()
                .filter_map(|b| Some((b.id().to_string(), b.broken()?.to_owned())))
                .collect(),
            places: self.places(&live, &snap),
            given_up: {
                let all = self.given_up().await.map_err(internal)?;
                all.into_iter().map(|(_, o)| o).collect()
            },
            wake_rooms: self.wake_rooms(&snap, &records).await.map_err(internal)?,
            providers_down: {
                let down = self.providers_down.lock();
                let down = down.unwrap_or_else(|e| e.into_inner());
                down.values().cloned().collect()
            },
            checks_threads: self.threads.is_some(),
            threads_error: self
                .threads
                .as_ref()
                .and_then(|t| t.error())
                .unwrap_or_default(),
            backups: self.backups.status(&records, &snap.backups).1,
            unknown: self
                .unknown
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            hosts_unconfirmed_since_unix_ms: unconfirmed.map_err(internal)?.unwrap_or(0),
            idle_held_since_unix_ms: idle_held.map_err(internal)?.unwrap_or(0),
        }))
    }

    async fn get_orb(
        &self,
        request: Request<pb::GetOrbRequest>,
    ) -> Result<Response<pb::GetOrbResponse>, Status> {
        let r = request.into_inner();
        let live = self.live().await?;
        let one = resolve(&live, &r.orb)?.clone();
        let history = match r.history {
            0 => 20,
            n => n.min(500),
        };
        let snap = self
            .snapshot(std::slice::from_ref(&one), history.max(RECENT_COMMANDS))
            .await?;
        let info = self
            .infos(&snap, std::slice::from_ref(&one))
            .await
            .pop()
            .expect("one orb");
        let orb = one.0;
        let commands = snap
            .activity
            .get(&orb.id)
            .map(|(c, _)| c.iter().take(history as usize).map(command_pb).collect())
            .unwrap_or_default();
        let requests = snap
            .requests
            .iter()
            .rev()
            .filter(|q| {
                q.amp_endpoint == orb.identity.amp_endpoint
                    && q.amp_orb_id == orb.identity.amp_orb_id
            })
            .map(|q| {
                let res = q.result.as_ref();
                pb::OrbRequest {
                    action: q.action.name().into(),
                    status: q.status.as_str().into(),
                    start_unix_ms: q.start_ms,
                    result: res.map(|r| r.status.label().to_owned()).unwrap_or_default(),
                    message: res.map(|r| r.message.clone()).unwrap_or_default(),
                    operation_id: q.operation_id.map(|o| o.to_string()).unwrap_or_default(),
                }
            })
            .collect();
        let image_ref = match &orb.spec.initial_disk {
            crate::model::InitialDiskSource::Image { image_ref }
            | crate::model::InitialDiskSource::ProjectSnapshot { image_ref, .. } => {
                image_ref.clone()
            }
        };
        Ok(Response::new(pb::GetOrbResponse {
            orb: Some(info),
            amp_endpoint: orb.identity.amp_endpoint.to_string(),
            spec_digest: orb.spec_digest.0.clone(),
            image_ref,
            generation: orb.observation.generation,
            commands,
            requests,
        }))
    }

    async fn delete_orb(
        &self,
        request: Request<pb::DeleteOrbRequest>,
    ) -> Result<Response<pb::DeleteOrbResponse>, Status> {
        let r = request.into_inner();
        let min_asleep = (!r.force).then(|| Duration::from_secs(r.min_asleep_secs));
        let mut amp_orb_id = r.amp_orb_id;
        let job = match r.drop_given_up {
            true => {
                let (id, amp) = self.named_given_up(&amp_orb_id).await?;
                amp_orb_id = amp;
                OperatorJob::DropGivenUp(id)
            }
            false => OperatorJob::Delete {
                min_asleep,
                give_up: r.give_up,
            },
        };
        let message = self.job(&amp_orb_id, job).await?;
        Ok(Response::new(pb::DeleteOrbResponse { message }))
    }

    async fn pause_orb(
        &self,
        request: Request<pb::PauseOrbRequest>,
    ) -> Result<Response<pb::PauseOrbResponse>, Status> {
        let r = request.into_inner();
        let message = self.job(&r.amp_orb_id, OperatorJob::Pause).await?;
        Ok(Response::new(pb::PauseOrbResponse { message }))
    }

    async fn move_orb(
        &self,
        request: Request<pb::MoveOrbRequest>,
    ) -> Result<Response<pb::MoveOrbResponse>, Status> {
        let r = request.into_inner();
        if r.to_agent.is_empty() {
            return Err(Status::invalid_argument("which agent to move it to?"));
        }
        ours(&self.live().await?, &r.amp_orb_id)?;
        let amp_orb_id = self.named(&r.amp_orb_id).await?;
        self.ask(|reply| Msg::MoveOrb {
            amp_orb_id,
            to: crate::model::AgentId::new(r.to_agent),
            lose_processes: r.lose_processes,
            change_pool: r.change_pool,
            reply,
        })
        .await
    }

    async fn cancel_move(
        &self,
        request: Request<pb::CancelMoveRequest>,
    ) -> Result<Response<pb::MoveOrbResponse>, Status> {
        let r = request.into_inner();
        ours(&self.live().await?, &r.amp_orb_id)?;
        let amp_orb_id = self.named(&r.amp_orb_id).await?;
        self.ask(|reply| Msg::CancelMove { amp_orb_id, reply })
            .await
    }

    async fn restore_orb(
        &self,
        request: Request<pb::RestoreOrbRequest>,
    ) -> Result<Response<pb::MoveOrbResponse>, Status> {
        let r = request.into_inner();
        ours(&self.live().await?, &r.orb)?;
        let (orb, _) = self.stored_orb(&r.orb).await?;
        let found = Box::new(self.backups.find(orb).await?);
        self.ask(|reply| Msg::RestoreOrb {
            found,
            to: Some(r.to_agent)
                .filter(|a| !a.is_empty())
                .map(crate::model::AgentId::new),
            though: super::restore::Though {
                lose_changes: r.lose_changes,
                old_host_off: r.old_host_off,
                deleted: r.deleted,
                change_pool: r.change_pool,
            },
            reply,
        })
        .await
    }

    async fn check_backup(
        &self,
        request: Request<pb::CheckBackupRequest>,
    ) -> Result<Response<pb::CheckBackupResponse>, Status> {
        let r = request.into_inner();
        let (orb, own) = self.stored_orb(&r.orb).await?;
        let on = Some(r.on_agent).filter(|a| !a.is_empty());
        let c = self
            .backups
            .check(orb, on.map(AgentId::new), AgentId::new(own))
            .await?;
        let of_memory = c.damaged_memory.iter().map(|n| format!("{OF_MEMORY}{n}"));
        Ok(Response::new(pb::CheckBackupResponse {
            amp_orb_id: c.amp_orb_id,
            agent_id: c.agent.to_string(),
            damaged: c.damaged.iter().cloned().chain(of_memory).collect(),
            bytes: c.bytes,
        }))
    }

    async fn use_bucket(
        &self,
        _: Request<pb::UseBucketRequest>,
    ) -> Result<Response<pb::UseBucketResponse>, Status> {
        let key_file = self.backups.use_bucket().await?;
        Ok(Response::new(pb::UseBucketResponse { key_file }))
    }

    async fn confirm_hosts(
        &self,
        _: Request<pb::ConfirmHostsRequest>,
    ) -> Result<Response<pb::ConfirmHostsResponse>, Status> {
        // It may name orbs that no agent has.
        if self.backups.is_configured() {
            self.backups.read()?;
        }
        let confirm = |c: &mut _| {
            super::clock::confirm(c)?;
            store::confirm_hosts(c)
        };
        self.db.call(confirm).await.map_err(internal)?;
        tracing::warn!(
            "an operator says that all hosts are back, and the clock is right: new orbs are made, \
             and those that slept long are deleted"
        );
        Ok(Response::new(pb::ConfirmHostsResponse {}))
    }

    async fn list_backups(
        &self,
        _: Request<pb::ListBackupsRequest>,
    ) -> Result<Response<pb::ListBackupsResponse>, Status> {
        if !self.backups.is_configured() {
            return Err(Status::failed_precondition("no backup store is configured"));
        }
        let live = self.live().await?;
        let stored = self.db.call(|c| last_backups(c)).await.map_err(internal)?;
        let mut orbs: Vec<_> = stored
            .into_values()
            .filter(|b| b.deleted_ms.is_none() || !self.backups.is_empty(b.orb))
            .map(|b| pb::StoredOrb {
                later_unreadable: self.backups.later_unreadable(&b),
                known: live.iter().any(|(o, ..)| o.id == b.orb),
                amp_orb_id: b.amp_orb_id,
                orb_id: b.orb.to_string(),
                agent_id: b.agent,
                unix_ms: b.rest_ms,
                used_bytes: b.used_bytes,
                used_since_unix_ms: b.used_ms.unwrap_or(0),
                deleted_unix_ms: b.deleted_ms.unwrap_or(0),
                damaged_unix_ms: b.damaged_ms.unwrap_or(0),
                checked_unix_ms: b.checked_ms.unwrap_or(0),
            })
            .collect();
        orbs.sort_by_key(|o| std::cmp::Reverse(o.unix_ms));
        Ok(Response::new(pb::ListBackupsResponse { orbs }))
    }

    async fn locate(
        &self,
        request: Request<pb::LocateRequest>,
    ) -> Result<Response<pb::MoveOrbResponse>, Status> {
        let r = request.into_inner();
        ours(&self.live().await?, &r.amp_orb_id)?;
        let amp_orb_id = self.named(&r.amp_orb_id).await?;
        self.ask(|reply| Msg::Locate {
            amp_orb_id,
            agent: crate::model::AgentId::new(r.agent_id),
            force: r.force,
            said: None,
            reply,
        })
        .await
    }
}

/// `query` as an Amp orb id: `T-<uuid>` and a bare uuid become `amp-<uuid>`. None when
/// nothing follows the prefix.
fn amp_id(query: &str) -> Option<String> {
    let q = query.trim();
    let rest = q
        .strip_prefix("T-")
        .or_else(|| q.strip_prefix("amp-"))
        .unwrap_or(q);
    (!rest.is_empty()).then(|| format!("amp-{rest}"))
}

/// Refuses what is only done with orbs on agents if `query` names another.
fn ours(live: &[Live], query: &str) -> Result<(), Status> {
    let found = resolve_exact(live, query);
    match found.and_then(|(o, ..)| super::hosts::not_ours(o)) {
        Some(why) => Err(Status::failed_precondition(why)),
        None => Ok(()),
    }
}

/// The live orb `query` names exactly: its internal id, Amp id or thread id.
fn resolve_exact<'a>(orbs: &'a [Live], query: &str) -> Option<&'a Live> {
    let q = query.trim();
    orbs.iter()
        .find(|(o, _, _)| o.id.to_string() == q)
        .or_else(|| {
            let id = amp_id(q)?;
            orbs.iter().find(|(o, _, _)| o.identity.amp_orb_id.0 == id)
        })
}

/// Finds the one live orb `query` names: exactly (see [`resolve_exact`]), or by a
/// unique prefix of its Amp id.
fn resolve<'a>(orbs: &'a [Live], query: &str) -> Result<&'a Live, Status> {
    if let Some(o) = resolve_exact(orbs, query) {
        return Ok(o);
    }
    let Some(prefix) = amp_id(query) else {
        return Err(Status::invalid_argument(format!(
            "{query:?} names no orb: give an Amp orb id, a prefix of one, or a thread id"
        )));
    };
    let matches: Vec<_> = orbs
        .iter()
        .filter(|(o, _, _)| o.identity.amp_orb_id.0.starts_with(&prefix))
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(Status::not_found(format!(
            "no orb matches {query:?} (deleted orbs are not kept)"
        ))),
        many => Err(Status::invalid_argument(format!(
            "{query:?} matches {} orbs, give more of the id: {}",
            many.len(),
            many.iter()
                .take(10)
                .map(|(o, _, _)| o.identity.amp_orb_id.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn failure_pb(action: &str, f: &CommandFailure, at: u64, op: String) -> pb::OrbFailure {
    pb::OrbFailure {
        action: action.into(),
        code: pb::FailureCode::from(f.code) as i32,
        message: f.message.clone(),
        unix_ms: at,
        operation_id: op,
    }
}

fn command_pb(c: &CmdHistory) -> pb::OrbCommand {
    let at = c.terminal_ms.unwrap_or(c.created_ms);
    let (result, failure) = match c.outcome.as_ref().map(|o| &o.result) {
        Some(Ok(ActionResult::Spawned { start, .. })) => {
            (format!("spawned ({})", snake(start)), None)
        }
        Some(Ok(ActionResult::Paused {
            checkpoint: Some(_),
        })) => ("paused (memory checkpoint)".into(), None),
        Some(Ok(ActionResult::Paused { checkpoint: None })) => ("paused (disk only)".into(), None),
        Some(Ok(ActionResult::Deleted)) => ("deleted".into(), None),
        Some(Err(f)) => (
            "failed".into(),
            Some(failure_pb(
                c.action.name(),
                f,
                at,
                c.operation_id.to_string(),
            )),
        ),
        None => (String::new(), None),
    };
    pb::OrbCommand {
        operation_id: c.operation_id.to_string(),
        action: c.action.name().into(),
        generation: c.generation,
        status: c.status.clone(),
        created_unix_ms: c.created_ms,
        accepted_unix_ms: c.accepted_ms.unwrap_or(0),
        finished_unix_ms: c.terminal_ms.unwrap_or(0),
        result,
        failure,
    }
}

/// An outcome: (time, action, failure or None for a success).
type Outcome = (u64, &'static str, Option<pb::OrbFailure>);

/// Outcomes of one orb's commands and of its Amp requests that never became a command,
/// latest first. A request is dated when it started (finished ones are kept for about
/// an hour, and the coordinator does not record when one finished).
fn outcomes(
    orb: &OrbRecord,
    created: u64,
    commands: &[CmdHistory],
    requests: &[Req],
) -> Vec<Outcome> {
    let mut out: Vec<Outcome> = commands
        .iter()
        .filter(|c| c.status == "terminal")
        .map(|c| {
            (
                c.terminal_ms.unwrap_or(c.created_ms),
                c.action.name(),
                command_pb(c).failure,
            )
        })
        .collect();
    for q in requests {
        if q.amp_endpoint != orb.identity.amp_endpoint
            || q.amp_orb_id != orb.identity.amp_orb_id
            || q.start_ms < created
            || q.operation_id.is_some()
            || q.status != ReqStatus::Finished
        {
            continue;
        }
        let Some(r) = &q.result else { continue };
        let failure = (r.status != ReqResult::Succeeded).then(|| {
            match r.outcome.as_ref().map(|o| &o.result) {
                Some(Err(f)) => failure_pb(q.action.name(), f, q.start_ms, String::new()),
                _ => {
                    let code = match r.status {
                        ReqResult::Unavailable => FailureCode::BackendUnavailable,
                        ReqResult::Invalid => FailureCode::InvalidRequest,
                        ReqResult::DeadlineExceeded => FailureCode::DeadlineExceeded,
                        _ => FailureCode::BackendFailure,
                    };
                    let f = CommandFailure {
                        code,
                        message: r.message.clone(),
                    };
                    failure_pb(q.action.name(), &f, q.start_ms, String::new())
                }
            }
        });
        out.push((q.start_ms, q.action.name(), failure));
    }
    out.sort_by_key(|(t, _, _)| std::cmp::Reverse(*t));
    out
}

/// Failures of one action back to that action's last success, latest first: failed
/// spawns if there are any (a pause that succeeds, e.g. Amp giving up on a wake, or one
/// that fails, does not hide them), else those of the action that failed last.
fn failing(outcomes: &[Outcome]) -> Vec<pb::OrbFailure> {
    let streak = |action: &str| -> Vec<pb::OrbFailure> {
        outcomes
            .iter()
            .filter(|(_, a, _)| *a == action)
            .map_while(|(_, _, f)| f.clone())
            .collect()
    };
    let spawns = streak("spawn");
    if !spawns.is_empty() {
        return spawns;
    }
    outcomes
        .iter()
        .filter(|(_, a, f)| f.is_some() && *a != "spawn")
        .map(|(_, a, _)| streak(a))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

fn blocker(code: FailureCode, message: String) -> pb::CommandFailure {
    pb::CommandFailure {
        code: pb::FailureCode::from(code) as i32,
        message,
    }
}

impl OrbsService {
    async fn live(&self) -> Result<Vec<Live>, Status> {
        self.db
            .call(|c| store::live_orbs_created(c))
            .await
            .map_err(internal)
    }

    /// The orb with a backup that an operator means by `name`, and the agent it is or was on.
    async fn stored_orb(&self, name: &str) -> Result<(OrbId, String), Status> {
        let live = self.live().await?;
        let stored = self.db.call(|c| last_backups(c)).await.map_err(internal)?;
        let amp = amp_id(name);
        // The orb it is now, else the last one its thread had: also if there is no backup of
        // the one it is now, so that what is in the way is said.
        let now = resolve_exact(&live, name).map(|l| l.0.id);
        let orb = now
            .filter(|id| stored.contains_key(id))
            .or_else(|| {
                stored
                    .values()
                    .filter(|b| b.orb.to_string() == name || Some(&b.amp_orb_id) == amp.as_ref())
                    .max_by_key(|b| b.rest_ms)
                    .map(|b| b.orb)
            })
            .or(now);
        let Some(orb) = orb else {
            return Err(Status::not_found(format!(
                "no orb and no backup is named {:?} (`orbd orb backups` lists them)",
                name
            )));
        };
        let at = live.iter().find(|(o, ..)| o.id == orb);
        let at = match at.map(|(o, ..)| &o.location) {
            Some(Location::Fleet { agent_id, .. }) => agent_id.to_string(),
            _ => stored
                .get(&orb)
                .map(|b| b.agent.clone())
                .unwrap_or_default(),
        };
        Ok((orb, at))
    }

    /// Reads what `infos` needs for `orbs`: per orb, with its indexes.
    async fn snapshot(&self, orbs: &[Live], commands: u32) -> Result<Snapshot, Status> {
        let ids: Vec<(OrbId, bool)> = orbs.iter().map(|(o, _, tomb)| (o.id, *tomb)).collect();
        let used = orbs
            .iter()
            .filter(|(o, _, tomb)| !tomb && !store::never_started(o));
        let used: Vec<_> = used.map(|(o, ..)| (o.id, o.location.clone())).collect();
        let backends: Vec<String> = self.backends.keys().map(|b| b.to_string()).collect();
        self.db
            .call(move |c| {
                let mut pools = HashMap::new();
                for b in backends {
                    for (pool, used) in store::pools(c, &b)? {
                        pools.insert((b.clone(), pool), used);
                    }
                }
                let mut activity = HashMap::new();
                let mut failed_deletes = HashMap::new();
                for (id, tombstoned) in ids {
                    if tombstoned && store::open_command(c, id)?.is_none() {
                        failed_deletes.insert(id, store::failed_delete(c, id)?.left);
                    }
                    let cmds = store::orb_commands(c, id, commands)?;
                    activity.insert(id, (cmds, store::last_active(c, id)?));
                }
                let mut lost = HashSet::new();
                for (id, at) in used {
                    if crate::backend::fleet::is_removed(c, &at)? {
                        lost.insert(id);
                    }
                }
                Ok(Snapshot {
                    lost,
                    activity,
                    requests: store::all_requests(c)?,
                    pools,
                    own: store::running_reservations(c)?,
                    failed_deletes,
                    copies: super::stored::all_holders(c)?,
                    sent: super::stored::all_sent(c)?,
                    backups: last_backups(c)?,
                })
            })
            .await
            .map_err(internal)
    }

    /// `OrbInfo` of each of `orbs`, with a check against its host now, as admission
    /// would make it, for each orb that does not run.
    async fn infos(&self, snap: &Snapshot, orbs: &[Live]) -> Vec<pb::OrbInfo> {
        let mut disk: HashMap<Location, HashMap<OrbId, OrbDiskUse>> = HashMap::new();
        let mut releases: HashMap<Location, HashMap<OrbId, crate::backend::WakeRelease>> =
            HashMap::new();
        let mut hosts: HashMap<Location, Result<PlacementCandidate, pb::CommandFailure>> =
            HashMap::new();
        let mut out = Vec::with_capacity(orbs.len());
        let records: Vec<OrbRecord> = orbs.iter().map(|(o, ..)| o.clone()).collect();
        let without = self.backups.status(&records, &snap.backups).0;
        let WouldWake {
            mut refused,
            droppable,
        } = self.would_wake(&records).await;
        for (orb, created, tombstoned) in orbs {
            let backup = snap.backups.get(&orb.id).map(|b| pb::OrbBackup {
                unix_ms: b.rest_ms,
                current: b.is_current(orb),
            });
            // One in the store is looked at where it has a copy.
            let mut at = orb.clone();
            let copies_on = match orb.location.stored() {
                Some(_) => snap.copies.get(&orb.id).cloned().unwrap_or_default(),
                None => Vec::new(),
            };
            if let Some(a) = copies_on.first() {
                at.location = Location::Fleet {
                    backend_id: orb.location.backend_id().clone(),
                    agent_id: AgentId::new(a.clone()),
                };
            }
            let backend = self.backends.get(at.location.backend_id());
            if !disk.contains_key(&at.location) {
                let d = backend
                    .and_then(|b| b.orb_disk(&at.location))
                    .unwrap_or_default();
                disk.insert(at.location.clone(), d);
            }
            if let Some(backend) = backend
                && !hosts.contains_key(&at.location)
            {
                let mut h = self.host(backend, &at).await;
                if let Ok(c) = &mut h {
                    c.gains(droppable.get(&at.location).copied().unwrap_or_default());
                }
                hosts.insert(at.location.clone(), h);
            }
            let host = hosts.get(&at.location);
            let (commands, last_success) = snap
                .activity
                .get(&orb.id)
                .map(|(c, l)| (c.as_slice(), *l))
                .unwrap_or_default();
            let open_command = commands
                .iter()
                .find(|c| c.status != "terminal")
                .map(command_pb);
            let state = &orb.observation.state;
            let stable = state.last_known();
            let starting = open_command.as_ref().is_some_and(|c| c.action == "spawn");
            let mut wake_blockers = Vec::new();
            let mut placed_anew = None;
            if !matches!(stable, StableOrbState::Running | StableOrbState::Deleted)
                && !tombstoned
                && !starting
            {
                let unstarted = store::never_started(orb);
                placed_anew = unstarted.then(|| self.must_leave(orb)).flatten();
                match (backend, host) {
                    _ if placed_anew.is_some() => {}
                    // Where it wakes is not decided before it does.
                    _ if orb.location.stored().is_some() => {
                        let why = refused.remove(&orb.id);
                        wake_blockers.extend(why.map(|r| blocker(r.code, r.message)));
                    }
                    (None, _) => wake_blockers.push(blocker(
                        FailureCode::BackendUnavailable,
                        super::not_configured(at.location.backend_id()),
                    )),
                    (_, None) => {}
                    (_, Some(Err(e))) => wake_blockers.push(e.clone()),
                    (_, Some(Ok(cand))) => {
                        let key = (
                            cand.location.backend_id().to_string(),
                            cand.capacity_pool.clone(),
                        );
                        let mut used = snap.pools.get(&key).copied().unwrap_or_default();
                        // As admission does: the orb's own reservation is not in its way.
                        if let Some(own) = snap.own.get(&orb.id) {
                            used.held.vcpus = used.held.vcpus.saturating_sub(own.vcpus);
                            used.held.memory_bytes =
                                used.held.memory_bytes.saturating_sub(own.memory_bytes);
                            used.held.disk_bytes =
                                used.held.disk_bytes.saturating_sub(own.disk_bytes);
                            used.running = used.running.saturating_sub(1);
                        }
                        // Net of what its wake frees, as admission does.
                        let release = releases
                            .entry(at.location.clone())
                            .or_insert_with(|| {
                                backend
                                    .map(|b| b.wake_releases(&at.location))
                                    .unwrap_or_default()
                            })
                            .get(&orb.id)
                            .copied();
                        let need = wake_demand(
                            &self.policy,
                            &orb.spec.template,
                            &orb.observation.state,
                            release,
                        );
                        wake_blockers.extend(
                            shortfalls(cand, &used, need)
                                .into_iter()
                                .map(|(code, msg)| blocker(code, msg)),
                        );
                        if unstarted
                            && wake_blockers.is_empty()
                            && self.policy.keeps_wake_room(&cand.location, cand.overflow)
                            && let Some(backend) = backend
                        {
                            let room = wake_room(&self.db, &**backend, &self.policy, cand, &used);
                            let short = match room.await {
                                Ok(room) => kept_shortfalls(cand, &used, need, room),
                                Err(e) => {
                                    tracing::warn!(error = %format!("{e:#}"), "room kept for wakes not read");
                                    vec![]
                                }
                            };
                            let keeps = "its agent keeps room to wake orbs asleep there";
                            placed_anew = (!short.is_empty()).then(|| keeps.to_owned());
                        }
                    }
                }
            }
            // If a copy of it is elsewhere, there may be one to go back to.
            let lost = snap.lost.contains(&orb.id)
                && !(self.moves.lock().unwrap_or_else(|e| e.into_inner())).contains_key(&orb.id);
            let mut failures = failing(&outcomes(orb, *created, commands, &snap.requests));
            let failures_since_success = failures.len() as u32;
            failures.truncate(MAX_FAILURES);
            let queued_requests = snap
                .requests
                .iter()
                .filter(|q| {
                    q.status == ReqStatus::Queued
                        && q.amp_endpoint == orb.identity.amp_endpoint
                        && q.amp_orb_id == orb.identity.amp_orb_id
                })
                .count() as u32;
            // A job for the orb means its thread is in use, whatever Amp said before.
            let thread_archived = self
                .threads
                .as_ref()
                .filter(|_| open_command.is_none() && queued_requests == 0)
                .and_then(|t| t.archived(orb));
            let tmpl = &orb.spec.template;
            let (agent_id, backend_id) = match &orb.location {
                Location::Fleet { agent_id, .. } => (agent_id.to_string(), String::new()),
                Location::External { backend_id, .. } => (String::new(), backend_id.to_string()),
                Location::Stored { .. } => Default::default(),
            };
            out.push(pb::OrbInfo {
                amp_orb_id: orb.identity.amp_orb_id.to_string(),
                offering_id: orb.offering_id.to_string(),
                agent_id,
                state: if *tombstoned {
                    "deleting".into()
                } else if lost {
                    "lost".into()
                } else {
                    state_label(state)
                },
                observed_unix_ms: orb.observation.observed_at_unix_ms,
                orb_id: orb.id.to_string(),
                arch: tmpl.requirements.arch.as_str().into(),
                runtime: match &tmpl.target {
                    ExecutionTarget::Fleet { runtime } => runtime.as_str().into(),
                    ExecutionTarget::Provider { profile } => profile.to_string(),
                },
                resources: Some(tmpl.resources.into()),
                created_unix_ms: *created,
                disk: disk[&at.location].get(&orb.id).map(|d| pb::DiskUse {
                    allocated_bytes: d.allocated_bytes,
                    checkpoint_bytes: d.checkpoint_bytes,
                }),
                wake_blockers,
                failures,
                failures_since_success,
                open_command,
                queued_requests,
                last_active_unix_ms: last_success.unwrap_or(*created),
                fault: match state {
                    OrbState::Faulted { reason, .. } => reason.clone(),
                    OrbState::Known { .. } => String::new(),
                },
                backend_id,
                overflow_agent: matches!(host, Some(Ok(c)) if c.overflow),
                thread_archived,
                next_spawn_deletes: snap
                    .failed_deletes
                    .get(&orb.id)
                    .map(|left| *left == DeleteLeft::Finish),
                no_backup: match &backup {
                    Some(b) if b.current => String::new(),
                    _ => without.get(&orb.id).cloned().unwrap_or_default(),
                },
                backup,
                stored: orb.location.stored().is_some(),
                copies_on,
                sent_to: snap
                    .sent
                    .get(&orb.id)
                    .and_then(|a| a.first().cloned())
                    .unwrap_or_default(),
                r#move: self
                    .moves
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&orb.id)
                    .cloned(),
                placed_anew: placed_anew.unwrap_or_default(),
                cannot_move: !self.backups.can_move(orb),
            });
        }
        out
    }

    /// Which of `orbs` are in the store and would not wake now, as the core decides it, and what
    /// it may free where.
    async fn would_wake(&self, orbs: &[OrbRecord]) -> WouldWake {
        if !self.backups.is_configured() {
            return WouldWake::default();
        }
        let stored = orbs.iter().filter(|o| o.location.stored().is_some());
        let orbs: Vec<OrbId> = stored.map(|o| o.id).collect();
        let (reply, answer) = tokio::sync::oneshot::channel();
        let asked = async {
            self.core.send(Msg::WouldWake { orbs, reply }).await.ok()?;
            answer.await.ok()
        };
        let found = tokio::time::timeout(BACKEND_CALL_TIMEOUT, asked).await;
        found.ok().flatten().unwrap_or_default()
    }

    /// Why `orb`, which never started, does not start on its host, as [`Core`](super::core::Core)
    /// decides it for one whose thread asks for no other type.
    fn must_leave(&self, orb: &OrbRecord) -> Option<String> {
        let at = &orb.location;
        let backend = self.backends.get(at.backend_id());
        let offering = self.offerings.get(&orb.offering_id);
        let pool = backend.and_then(|b| b.pool(at));
        let outside = offering.and_then(|o| outside_pool(o, pool));
        let closed = || backend?.closed(at).map(|c| format!("its agent is {c}"));
        outside.or_else(closed)
    }

    async fn given_up(&self) -> anyhow::Result<Vec<(OrbId, pb::GivenUpOrb)>> {
        let mut orbs = self.db.call(|c| store::retired_undeleted(c)).await?;
        orbs.retain(|o| o.off_agents());
        // Boat may not be configured or started, so its executor is not asked.
        let mut ids = crate::backend::boat::sandbox_ids(&self.state_dir, &orbs);
        let pb = |o: store::RetiredUndeleted| {
            let given_up = pb::GivenUpOrb {
                external_id: ids.remove(&o.id).unwrap_or_default(),
                backend_id: o.location.backend_id().to_string(),
                amp_orb_id: o.amp_orb_id,
                since_unix_ms: o.retired_ms,
                failed: o.failed.unwrap_or_default(),
            };
            (o.id, given_up)
        };
        Ok(orbs.into_iter().map(pb).collect())
    }

    /// The one given-up orb that `query` names: by its Amp orb or thread id, or, as a thread may
    /// have given up several, by its sandbox's id, or its own where that is not known.
    async fn named_given_up(&self, query: &str) -> Result<(OrbId, String), Status> {
        let amp = amp_id(query);
        let mut all = self.given_up().await.map_err(internal)?;
        all.retain(|(id, o)| {
            Some(&o.amp_orb_id) == amp.as_ref() || o.external_id == query || id.to_string() == query
        });
        match all.as_slice() {
            [] => Err(Status::failed_precondition(format!(
                "no orb {query} was given up that is still to be deleted"
            ))),
            [(id, o)] => Ok((*id, o.amp_orb_id.clone())),
            several => {
                let ids = several.iter().map(|(id, o)| match o.external_id.as_str() {
                    "" => id.to_string(),
                    sandbox => sandbox.to_owned(),
                });
                Err(Status::failed_precondition(format!(
                    "{query} gave up {} orbs; name the sandbox that is gone: {}",
                    several.len(),
                    ids.collect::<Vec<_>>().join(", ")
                )))
            }
        }
    }

    /// The backends that are places themselves, and the orb types that go there last.
    fn places(&self, live: &[Live], snap: &Snapshot) -> Vec<pb::BackendPlace> {
        let mut types: Vec<&Offering> = self.offerings.values().collect();
        // The other places of an orb type are offerings `<type>@...`.
        types.retain(|o| {
            let base =
                o.id.as_str()
                    .split_once('@')
                    .map(|(b, _)| OfferingId::new(b));
            base.is_none_or(|b| !self.offerings.contains_key(&b))
        });
        types.sort_by_key(|o| o.id.to_string());
        let mut out = Vec::new();
        for (id, backend) in &self.backends {
            let Some(p) = backend.place() else {
                continue;
            };
            let goes = |o: &Offering| {
                let mut places = std::iter::once(o)
                    .chain(o.spill_to.iter().filter_map(|s| self.offerings.get(s)));
                places.any(|s| s.backend_id == *id && s.pool == p.pool)
            };
            let of = |there: bool| {
                let these = types.iter().filter(|o| goes(o) == there);
                let these = these.filter(|o| there || o.pool == p.pool);
                these.map(|o| o.id.to_string()).collect()
            };
            let (orb_types, other_types) = (of(true), of(false));
            let key = (id.to_string(), p.capacity_pool);
            let used = snap.pools.get(&key).copied().unwrap_or_default();
            let on = live.iter().filter(|(o, ..)| o.location.backend_id() == id);
            out.push(pb::BackendPlace {
                backend_id: id.to_string(),
                pool: p.pool.to_string(),
                capacity: Some(p.capacity_ceiling.into()),
                reserved: Some(used.held.into()),
                orbs: on.count() as u32,
                running_orbs: used.running,
                refuses: p.refuses,
                orb_types,
                other_types,
            });
        }
        out
    }

    /// The room agents keep from new orbs to wake their sleeping ones, and which take no
    /// new orb for it, as placement decides it. Of the agents that can run an orb type of
    /// their pool, and are not closed: those take none anyway.
    async fn wake_rooms(
        &self,
        snap: &Snapshot,
        orbs: &[OrbRecord],
    ) -> anyhow::Result<Vec<pb::AgentWakeRoom>> {
        let droppable = self.would_wake(orbs).await.droppable;
        let mut offerings: Vec<&Offering> = self.offerings.values().collect();
        offerings.sort_by_key(|o| {
            let r = o.spec.resources;
            (r.memory_bytes, r.vcpus, o.id.to_string())
        });
        // Each such agent, and the types it can run, smallest first.
        let mut agents: BTreeMap<String, (PlacementCandidate, Vec<&Offering>)> = BTreeMap::new();
        for o in offerings {
            let Some(backend) = self.backends.get(&o.backend_id) else {
                continue;
            };
            let req = PlacementRequest {
                target: o.spec.target.clone(),
                resources: o.spec.resources,
                existing: None,
                project_snapshot: None,
            };
            let cands = tokio::time::timeout(BACKEND_CALL_TIMEOUT, backend.candidates(req)).await;
            for mut cand in cands.ok().and_then(Result::ok).unwrap_or_default() {
                cand.gains(droppable.get(&cand.location).copied().unwrap_or_default());
                if cand.pool.as_ref() == Some(&o.pool)
                    && backend.closed(&cand.location).is_none()
                    && cand.availability == Availability::Available
                    && self.policy.keeps_wake_room(&cand.location, cand.overflow)
                    && cand.capabilities.check(&o.spec).is_empty()
                {
                    let agent = agents.entry(cand.capacity_pool.clone());
                    agent.or_insert((cand, Vec::new())).1.push(o);
                }
            }
        }
        let mut out = Vec::new();
        for (agent_id, (cand, types)) in agents {
            let backend_id = cand.location.backend_id();
            let key = (backend_id.to_string(), agent_id.clone());
            let used = snap.pools.get(&key).copied().unwrap_or_default();
            let backend = self.backends[backend_id].as_ref();
            let kept = wake_room(&self.db, backend, &self.policy, &cand, &used).await?;
            let lacks: Vec<(&Offering, Vec<(FailureCode, String)>)> = types
                .into_iter()
                .map(|o| (o, demand(&self.policy, &o.spec)))
                .filter(|(_, need)| shortfalls(&cand, &used, *need).is_empty())
                .map(|(o, need)| (o, kept_shortfalls(&cand, &used, need, kept)))
                .collect();
            let none = lacks.iter().all(|(_, short)| !short.is_empty());
            let smallest = lacks.first().filter(|_| none).map(|(o, short)| {
                let short: Vec<&str> = short.iter().map(|(_, s)| s.as_str()).collect();
                format!("{}: {}", o.id, short.join(", "))
            });
            out.push(pb::AgentWakeRoom {
                agent_id,
                kept: Some(kept.into()),
                takes_no_new_orbs: smallest.unwrap_or_default(),
            });
        }
        Ok(out)
    }

    /// The orb's host as a placement candidate, or why it cannot take the orb now.
    async fn host(
        &self,
        backend: &Arc<dyn ComputeBackend>,
        orb: &OrbRecord,
    ) -> Result<PlacementCandidate, pb::CommandFailure> {
        let unavailable = |m: String| blocker(FailureCode::BackendUnavailable, m);
        let tmpl = &orb.spec.template;
        let req = PlacementRequest {
            target: tmpl.target.clone(),
            resources: tmpl.resources,
            existing: Some(orb.location.clone()),
            project_snapshot: None,
        };
        let cands = match tokio::time::timeout(BACKEND_CALL_TIMEOUT, backend.candidates(req)).await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(unavailable(format!("its host could not be checked: {e}"))),
            Err(_) => {
                return Err(unavailable(
                    "its host could not be checked: timed out".into(),
                ));
            }
        };
        let host = super::hosts::name(&orb.location);
        match cands.into_iter().find(|c| c.location == orb.location) {
            None => Err(unavailable(format!("{host} is not a known host"))),
            Some(c) => match &c.availability {
                Availability::Available => Ok(c),
                Availability::Draining => Err(unavailable(format!("{host} is shutting down"))),
                Availability::Unavailable { reason } => {
                    Err(unavailable(format!("{host} is unavailable: {reason}")))
                }
            },
        }
    }

    /// Sends the core a request about a move and waits for its answer.
    async fn ask(
        &self,
        msg: impl FnOnce(super::hosts::OrbReply) -> Msg,
    ) -> Result<Response<pb::MoveOrbResponse>, Status> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.core
            .send(msg(reply))
            .await
            .map_err(|_| Status::unavailable("coordinator is shutting down"))?;
        let message = answer.await.map_err(|_| {
            Status::unknown(
                "the coordinator stopped or failed meanwhile: it gives a move up, or finishes \
                 it if the orb had arrived (`orbd orb show` says where it is)",
            )
        })??;
        Ok(Response::new(pb::MoveOrbResponse { message }))
    }

    /// The Amp id of the orb named exactly by `query` (see [`resolve_exact`]).
    async fn named(&self, query: &str) -> Result<AmpOrbId, Status> {
        let live = self.live().await?;
        let id = match resolve_exact(&live, query) {
            Some((o, _, _)) => o.identity.amp_orb_id.0.clone(),
            None => amp_id(query).ok_or_else(|| {
                Status::invalid_argument(format!(
                    "{query:?} names no orb: give its Amp orb id or thread id"
                ))
            })?,
        };
        AmpOrbId::parse(&id)
            .map_err(|_| Status::invalid_argument(format!("{query:?} is not an orb id")))
    }

    /// Runs `job` on the orb `query` names (see [`Self::named`]) through the coordinator
    /// and waits for its result message.
    async fn job(&self, query: &str, job: OperatorJob) -> Result<String, Status> {
        let amp_orb_id = self.named(query).await?;
        let (tx, mut rx) = mpsc::channel(64);
        self.core
            .send(Msg::OperatorJob {
                amp_orb_id,
                job,
                tx,
            })
            .await
            .map_err(|_| Status::unavailable("coordinator is shutting down"))?;
        while let Some(ev) = rx.recv().await {
            if let Some(Event::Result(res)) = ev?.event {
                use pb::DispatchStatus as D;
                return match D::try_from(res.status) {
                    Ok(D::Succeeded) => Ok(res.message),
                    Ok(D::Unavailable) => Err(Status::unavailable(res.message)),
                    Ok(D::Invalid) => Err(Status::invalid_argument(res.message)),
                    Ok(D::Failed) => Err(Status::aborted(res.message)),
                    _ => Err(Status::unknown(format!(
                        "{} (the outcome is not known: it may have happened)",
                        res.message
                    ))),
                };
            }
        }
        Err(Status::unavailable(
            "the coordinator stopped before the job finished",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(action: &str) -> Option<pb::OrbFailure> {
        Some(pb::OrbFailure {
            action: action.into(),
            ..Default::default()
        })
    }

    #[test]
    fn failed_spawns_end_only_with_a_spawn() {
        // Latest first: a pause succeeded after two failed wakes, before them a wake.
        let o = vec![
            (5, "pause", None),
            (4, "spawn", f("spawn")),
            (3, "spawn", f("spawn")),
            (2, "spawn", None),
            (1, "spawn", f("spawn")),
        ];
        assert_eq!(failing(&o).len(), 2);
        let woke = [vec![(6, "spawn", None)], o.clone()].concat();
        assert!(failing(&woke).is_empty());
        // A failed pause after them does not hide them either.
        let paused = [vec![(6, "pause", f("pause"))], o].concat();
        let got = failing(&paused);
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|f| f.action == "spawn"));
        // With no failed spawn: the action that failed last.
        let pauses = [
            (3, "pause", f("pause")),
            (2, "delete", f("delete")),
            (1, "pause", None),
        ];
        assert_eq!(failing(&pauses)[0].action, "pause");
        assert!(failing(&[(1, "pause", None)]).is_empty());
    }

    #[test]
    fn ids_resolve_exactly_or_by_unique_prefix() {
        assert_eq!(amp_id("T-01a1-x").as_deref(), Some("amp-01a1-x"));
        assert_eq!(amp_id(" 01a1-x ").as_deref(), Some("amp-01a1-x"));
        assert_eq!(amp_id("amp-01a1").as_deref(), Some("amp-01a1"));
        for empty in ["T-", "amp-", "", "  "] {
            assert_eq!(amp_id(empty), None, "{empty:?}");
        }
        let none: Vec<Live> = vec![];
        assert_eq!(
            resolve(&none, "T-").unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            resolve(&none, "amp-1").unwrap_err().code(),
            tonic::Code::NotFound
        );
    }
}
