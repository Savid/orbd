//! `orbd.control.v1.Admin` (local unix socket): join tokens and the agent registry.

use super::Inner;
use super::registry::{self, Removal};
use crate::coordinator::epoch;
use crate::coordinator::store::{self, PoolUse};
use crate::model::{AgentId, unix_ms_now};
use crate::pki::{self, JoinToken};
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::admin_server::Admin;
use std::sync::Arc;
use std::time::Duration;
use tonic::{Request, Response, Status};

pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(3600);

pub struct AdminService(pub(super) Arc<Inner>);

impl AdminService {
    pub fn into_server(self) -> pb::admin_server::AdminServer<Self> {
        pb::admin_server::AdminServer::new(self)
    }

    pub(crate) fn backups(&self) -> super::backup::Handle {
        super::backup::Handle(self.0.clone())
    }
}

fn no_agent(id: &AgentId) -> Status {
    Status::not_found(format!(
        "no agent {id} (`orbd agent list` lists them; a removed one stays so)"
    ))
}

fn internal(e: anyhow::Error) -> Status {
    tracing::error!(error = %format!("{e:#}"), "admin request failed");
    Status::internal(format!("{e:#}"))
}

#[tonic::async_trait]
impl Admin for AdminService {
    async fn create_join_token(
        &self,
        request: Request<pb::CreateJoinTokenRequest>,
    ) -> Result<Response<pb::CreateJoinTokenResponse>, Status> {
        let r = request.into_inner();
        pki::validate_agent_id(&r.agent_id).map_err(Status::invalid_argument)?;
        let ttl = match r.ttl_secs {
            0 => DEFAULT_TOKEN_TTL,
            s => Duration::from_secs(s),
        };
        let expires = unix_ms_now().saturating_add(ttl.as_millis() as u64);
        let url = match r.url.as_str() {
            "" => &self.0.agent_urls[0],
            u => self.0.agent_urls.iter().find(|a| *a == u).ok_or_else(|| {
                Status::invalid_argument(format!(
                    "{u:?} is not public_url or one of extra_urls ({})",
                    self.0.agent_urls.join(", ")
                ))
            })?,
        };
        let token = JoinToken::new(url, &self.0.ca.cert_der, &r.agent_id);
        let encoded = token.encode();
        self.0
            .db
            .call(move |c| registry::create_token(c, &token, expires))
            .await
            .map_err(internal)??;
        tracing::info!(agent = %r.agent_id, ttl_secs = ttl.as_secs(), "join token created");
        Ok(Response::new(pb::CreateJoinTokenResponse {
            token: encoded,
        }))
    }

    async fn list_agents(
        &self,
        _: Request<pb::ListAgentsRequest>,
    ) -> Result<Response<pb::ListAgentsResponse>, Status> {
        let backend = self.0.id.to_string();
        let pools: std::collections::HashMap<String, PoolUse> = self
            .0
            .db
            .call(move |c| store::pools(c, &backend))
            .await
            .map_err(internal)?
            .into_iter()
            .collect();
        let st = self.0.lock();
        let agents = st
            .agents
            .iter()
            .map(|(id, s)| {
                let used = pools.get(id.as_str()).copied().unwrap_or_default();
                let disk = s.heartbeat.as_ref().map(|(hb, _)| super::disk_report(hb));
                let d = disk.unwrap_or_default();
                pb::AgentInfo {
                    agent_id: id.to_string(),
                    removed: s.removed,
                    connected: s.session.is_some(),
                    enrolled_unix_ms: s.enrolled_ms,
                    certificate_expires_unix_ms: s.cert_not_after_ms,
                    capacity: s.hello.as_ref().and_then(|h| h.capacity),
                    disk_reported: disk.is_some(),
                    disk_free_bytes: d.free_bytes,
                    disk_total_bytes: d.total_bytes,
                    disk_allocated_bytes: d.allocated_bytes,
                    disk_reserve_bytes: d.reserve_bytes,
                    memory_available_bytes: s
                        .heartbeat
                        .as_ref()
                        .map_or(0, |(hb, _)| hb.memory_available_bytes),
                    memory_reserve_bytes: s
                        .heartbeat
                        .as_ref()
                        .map_or(0, |(hb, _)| hb.memory_reserve_bytes),
                    reserved: Some(used.held.into()),
                    orbs: used.orbs,
                    running_orbs: used.running,
                    overflow: s.hello.as_ref().is_some_and(|h| h.overflow),
                    refused_epoch: s.refused.unwrap_or_default(),
                    heard: s.heard(),
                    missing_start: s.missing_start,
                    pool: s.pool().map(|p| p.to_string()).unwrap_or_default(),
                    closed_since_unix_ms: s.closed.map_or(0, |c| c.since_ms),
                }
            })
            .collect();
        Ok(Response::new(pb::ListAgentsResponse {
            agents,
            restored_unix_ms: st.restored.unwrap_or_default(),
            checks_removal: true,
            orb_type_pools: self.0.orb_types.iter().map(|t| t.report(&st)).collect(),
            wakes_agents: self.0.wakes_agents,
        }))
    }

    async fn take_over(
        &self,
        _: Request<pb::TakeOverRequest>,
    ) -> Result<Response<pb::TakeOverResponse>, Status> {
        let now = unix_ms_now();
        let refused: Vec<(String, u64)> = self
            .0
            .lock()
            .agents
            .iter()
            .filter(|(_, s)| !s.removed)
            .filter_map(|(id, s)| Some((id.to_string(), s.refused?)))
            .collect();
        let (refused, wrong): (Vec<_>, Vec<_>) = refused
            .into_iter()
            .partition(|(_, seen)| epoch::plausible(*seen, now));
        let ids = |v: Vec<(String, u64)>| v.into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        let wrong = ids(wrong);
        let Some(seen) = refused.iter().map(|(_, e)| *e).max() else {
            return Err(Status::failed_precondition(match wrong.is_empty() {
                true => "no agent refuses this coordinator: nothing was changed".into(),
                false => format!(
                    "nothing was changed: {} for an epoch that no coordinator's clock can have \
                     given: the agent's own record is wrong, or this host's clock is. {EPOCH_FIX}",
                    match wrong.len() {
                        1 => format!("only {} refuses this coordinator,", wrong[0]),
                        _ => format!("{} refuse this coordinator, each", wrong.join(", ")),
                    }
                ),
            }));
        };
        self.0
            .db
            .call(move |c| Ok(epoch::take_over(c, seen, now).map_err(|e| format!("{e:#}"))))
            .await
            .map_err(internal)?
            .map_err(Status::failed_precondition)?;
        tracing::warn!(
            seen,
            "an operator has this coordinator go above every other one at its next start"
        );
        Ok(Response::new(pb::TakeOverResponse {
            agent_ids: ids(refused),
            implausible_agent_ids: wrong,
        }))
    }

    async fn close_agent(
        &self,
        request: Request<pb::CloseAgentRequest>,
    ) -> Result<Response<pb::CloseAgentResponse>, Status> {
        let id = AgentId::new(request.into_inner().agent_id);
        let done = self.0.close(&id).await.map_err(internal)?;
        let (closed, ties) = done.ok_or_else(|| no_agent(&id))?;
        Ok(Response::new(pb::CloseAgentResponse {
            since_unix_ms: closed.since_ms,
            held: ties.held,
            moves: ties.others,
            unknown: ties.unknown.unwrap_or_default(),
        }))
    }

    async fn open_agent(
        &self,
        request: Request<pb::OpenAgentRequest>,
    ) -> Result<Response<pb::OpenAgentResponse>, Status> {
        let id = AgentId::new(request.into_inner().agent_id);
        let was = self.0.open(&id).await.map_err(internal)?;
        let (was_closed, connected) = was.ok_or_else(|| no_agent(&id))?;
        Ok(Response::new(pb::OpenAgentResponse {
            was_closed,
            connected,
        }))
    }

    async fn remove_agent(
        &self,
        request: Request<pb::RemoveAgentRequest>,
    ) -> Result<Response<pb::RemoveAgentResponse>, Status> {
        let r = request.into_inner();
        let id = AgentId::new(r.agent_id);
        match self.0.remove(&id, r.force).await.map_err(internal)? {
            Removal::Unknown => Err(Status::not_found(format!(
                "no agent or join token for {id}"
            ))),
            Removal::Refused(t) => {
                let first = match t.held.is_empty() {
                    true => {
                        "Connect it first (all agents, if the database is from a backup), and try again a \
                             moment later"
                    }
                    false => "Move or delete them first",
                };
                Err(Status::failed_precondition(format!(
                    "{id} was not removed: that is for good, it can never connect again, and what \
                     only it has would be lost:\n  {}\n{first}. If the agent is dead for good, \
                     `orbd agent remove {id} --force` removes it all the same: orbs recorded on \
                     it stay so, and no job for them works any more; those with a backup can then be \
                     restored on another agent (`orbd orb restore`)",
                    lines(&t).join("\n  ")
                )))
            }
            Removal::Removed(t) => Ok(Response::new(pb::RemoveAgentResponse {
                lost: lines(&t),
                moves: t.others,
            })),
        }
    }
}

// --- CLI (`orbd join-token`, `orbd agent list|remove`) ---------------------------

async fn client(
    socket: &std::path::Path,
) -> anyhow::Result<pb::admin_client::AdminClient<tonic::transport::Channel>> {
    use anyhow::Context;
    let channel = crate::amp::dispatch::connect(socket)
        .await
        .with_context(|| {
            format!(
                "connecting to {} (is the coordinator running?)",
                socket.display()
            )
        })?;
    Ok(pb::admin_client::AdminClient::new(channel))
}

fn status(s: Status) -> anyhow::Error {
    anyhow::anyhow!("{}", s.message())
}

/// What removing an agent costs, or would, a line for each orb, and what is not known.
fn lines(t: &crate::coordinator::removal::Ties) -> Vec<String> {
    let unknown = t.unknown.iter();
    let unknown = unknown.map(|why| format!("not known: whether it has other orbs; {why}"));
    t.held.iter().cloned().chain(unknown).collect()
}

/// What to do about an agent that has seen an epoch no clock can have given.
pub const EPOCH_FIX: &str = "Check this host's clock first: if it was far behind, set it right and \
     restart the coordinator. Only else correct the agent's record: stop the agent and run \
     `sqlite3 agent.sqlite \"UPDATE meta SET value = '0' WHERE key = 'controller_epoch'\"` in its \
     state directory";

/// `orbd agent take-over`: returns what to do next.
pub async fn cli_take_over(socket: &std::path::Path) -> anyhow::Result<String> {
    let r = client(socket)
        .await?
        .take_over(pb::TakeOverRequest {})
        .await
        .map_err(status)?
        .into_inner();
    let mut out = format!(
        "restart the coordinator now: from then on {} accept{} it, and no coordinator that \
         started before",
        r.agent_ids.join(", "),
        if r.agent_ids.len() == 1 { "s" } else { "" }
    );
    if !r.implausible_agent_ids.is_empty() {
        out += &format!(
            ". Still not: {}, with an epoch that no coordinator's clock can have given, or this host's \
             clock is wrong. {EPOCH_FIX}",
            r.implausible_agent_ids.join(", ")
        );
    }
    Ok(out)
}

/// How long `orbd join-token` waits for a coordinator that is just starting.
const STARTING: Duration = Duration::from_secs(10);

/// Creates a join token; returns it as one line.
pub async fn cli_join_token(
    socket: &std::path::Path,
    agent_id: &str,
    ttl: Duration,
    url: Option<&str>,
) -> anyhow::Result<String> {
    let until = tokio::time::Instant::now() + STARTING;
    let mut waits = false;
    let mut client = loop {
        match client(socket).await {
            Err(_) if tokio::time::Instant::now() < until => {
                if !waits {
                    eprintln!("the coordinator does not answer yet: waiting up to {STARTING:?}");
                    waits = true;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            done => break done?,
        }
    };
    let r = client
        .create_join_token(pb::CreateJoinTokenRequest {
            agent_id: agent_id.to_owned(),
            ttl_secs: ttl.as_secs().max(1),
            url: url.unwrap_or_default().to_owned(),
        })
        .await
        .map_err(status)?;
    Ok(r.into_inner().token)
}

/// `orbd agent remove`: returns what became of the orbs the agent had to do with, one line
/// each.
pub async fn cli_remove(
    socket: &std::path::Path,
    agent_id: &str,
    force: bool,
) -> anyhow::Result<Vec<String>> {
    let mut client = client(socket).await?;
    // One that was not restarted since this binary was replaced removes at once.
    let agents = client
        .list_agents(pb::ListAgentsRequest {})
        .await
        .map_err(status)?
        .into_inner();
    let mut unchecked = Vec::new();
    if !agents.checks_removal {
        let orbs = crate::cli::orbs_client(socket)
            .await?
            .list_orbs(pb::ListOrbsRequest {})
            .await
            .map_err(status)?
            .into_inner();
        unchecked = unchecked_orbs(&orbs.orbs, agent_id);
        if !unchecked.is_empty() && !force {
            anyhow::bail!(
                "{agent_id} was not removed: the coordinator runs an older orbd, and these orbs \
                 would be lost with the agent:\n  {}\nRestart the coordinator, or pass --force \
                 if the agent is dead for good",
                unchecked.join("\n  ")
            );
        }
    }
    let r = client
        .remove_agent(pb::RemoveAgentRequest {
            agent_id: agent_id.to_owned(),
            force,
        })
        .await
        .map_err(status)?
        .into_inner();
    Ok([unchecked, r.lost, r.moves].concat())
}

/// The orbs on `agent_id`, for a coordinator that does not look itself.
fn unchecked_orbs(orbs: &[pb::OrbInfo], agent_id: &str) -> Vec<String> {
    let on = orbs.iter().filter(|o| o.agent_id == agent_id);
    on.map(|o| format!("{}: {}", o.amp_orb_id, o.state))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cli_looks_for_orbs_where_the_coordinator_does_not() {
        let orb = |id: &str, on: &str| pb::OrbInfo {
            amp_orb_id: id.into(),
            agent_id: on.into(),
            state: "asleep".into(),
            ..Default::default()
        };
        let orbs = [orb("amp-1", "a"), orb("amp-2", "b")];
        assert_eq!(unchecked_orbs(&orbs, "a"), ["amp-1: asleep"]);
        assert!(unchecked_orbs(&orbs, "c").is_empty());
        // As an older one answers.
        assert!(!pb::ListAgentsResponse::default().checks_removal);
    }
}
