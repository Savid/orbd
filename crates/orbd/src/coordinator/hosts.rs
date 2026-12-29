//! What the rest of the coordinator asks of the hosts of orbs, and says to those who wait.

use super::core::{Core, current_egress, gib};
use super::store;
use crate::backend::{Availability, ComputeBackend, OrbHost, PlacementCandidate, PlacementRequest};
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tonic::Status as GrpcStatus;

/// An order without an answer is repeated after this.
pub(super) const RESEND: Duration = Duration::from_secs(15);

/// How each orb that is on its way is, as operators see it.
pub type Views = Arc<std::sync::Mutex<HashMap<OrbId, pb::OrbMove>>>;
/// To the operator who asked for something about one orb.
pub type OrbReply = oneshot::Sender<std::result::Result<String, GrpcStatus>>;

pub(super) fn name(l: &Location) -> String {
    match l {
        Location::Fleet { agent_id, .. } => agent_id.to_string(),
        Location::External { backend_id, .. } => backend_id.to_string(),
        Location::Stored { .. } => "the store".into(),
    }
}

/// What is said to an operator who wants something done with an orb that only agents' orbs have
/// done to them.
pub(super) fn not_ours(orb: &OrbRecord) -> Option<String> {
    let id = &orb.identity.amp_orb_id;
    match orb.location {
        Location::Fleet { .. } | Location::Stored { .. } => None,
        Location::External { .. } => Some(format!(
            "{id} is on Boat, and stays there: orbs on Boat are not moved, backed up or restored"
        )),
    }
}

/// Why the orb does not go to an agent of another pool than its own agent's.
pub(super) fn other_pool(
    to: &str,
    host: &Option<PoolId>,
    from: &str,
    source: &Option<PoolId>,
) -> String {
    let pool = |p: &Option<PoolId>| p.as_ref().map_or("unknown".into(), |p| p.to_string());
    format!(
        "{to} is in pool {}, and the orb in pool {} {from}. Pass --change-pool to move it to \
         the other pool",
        pool(host),
        pool(source)
    )
}

impl Core {
    /// Whether `target`, which is connected, can run the orb.
    pub(super) async fn target_fits(
        &self,
        backend: &Arc<dyn ComputeBackend>,
        orb: &OrbRecord,
        target: &Location,
    ) -> Result<std::result::Result<PlacementCandidate, GrpcStatus>> {
        let no = |m: String| Ok(Err(GrpcStatus::failed_precondition(m)));
        let (template, to) = (&orb.spec.template, name(target));
        let request = PlacementRequest {
            target: template.target.clone(),
            resources: template.resources,
            existing: Some(target.clone()),
            project_snapshot: None,
        };
        let cand = self
            .candidates(backend, request, Some(orb.id))
            .await
            .and_then(|v| v.into_iter().find(|c| c.location == *target));
        let Some(cand) = cand else {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "{to} is not available"
            ))));
        };
        if cand.availability != Availability::Available {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "{to} is shutting down"
            ))));
        }
        let mismatches = cand.capabilities.check(template);
        if !mismatches.is_empty() {
            let list: Vec<String> = mismatches.iter().map(|m| m.to_string()).collect();
            return no(format!("{to} cannot run the orb: {}", list.join("; ")));
        }
        let (need, cap) = (template.resources, cand.capacity_ceiling);
        if need.vcpus > cap.vcpus || need.memory_bytes > cap.memory_bytes {
            return no(format!(
                "{to} is too small for the orb ({} vCPUs, {} memory)",
                need.vcpus,
                gib(need.memory_bytes)
            ));
        }
        Ok(Ok(cand))
    }

    /// What a wake of the orb is admitted for on its host's disk, about.
    pub(super) fn wake_headroom(&self, orb: &OrbRecord) -> u64 {
        super::core::demand(&self.policy, &orb.spec.template).disk_bytes
    }

    pub(super) fn definition(&self, orb: &OrbRecord) -> OrbDefinition {
        OrbDefinition {
            id: orb.id,
            identity: orb.identity.clone(),
            offering_id: orb.offering_id.clone(),
            spec: orb.spec.clone(),
            spec_digest: orb.spec_digest.clone(),
            egress: current_egress(&self.offerings, orb),
        }
    }

    pub(super) fn orb_host(&self, at: &Location, orb: &OrbRecord) -> OrbHost {
        self.backends
            .get(at.backend_id())
            .and_then(|b| b.orb_host(at, &orb.spec.template.target))
            .unwrap_or_default()
    }

    pub(super) fn backend_of(&self, at: &Location) -> Option<Arc<dyn ComputeBackend>> {
        self.backends.get(at.backend_id()).cloned()
    }

    /// The live orb an operator named.
    pub(super) async fn orb_named(
        &self,
        id: &AmpOrbId,
    ) -> Result<std::result::Result<OrbRecord, GrpcStatus>> {
        let (endpoints, amp) = (self.endpoints(), id.clone());
        let mut found = self
            .db
            .call(move |c| {
                let get =
                    |ep: &AmpEndpointId| store::get_orb_by_identity(c, ep.as_str(), amp.as_str());
                let all: Vec<_> = endpoints.iter().map(get).collect::<Result<_>>()?;
                Ok(all.into_iter().flatten().collect::<Vec<_>>())
            })
            .await?;
        Ok(match (found.pop(), found.len()) {
            (Some(orb), 0) => Ok(orb),
            (None, _) => Err(GrpcStatus::not_found(self.no_orb(id).await?)),
            (_, n) => Err(GrpcStatus::failed_precondition(format!(
                "{id} names orbs under {} Amp endpoints",
                n + 1
            ))),
        })
    }

    pub(super) fn send_progress(&mut self, to: InvocationId, message: String) {
        let progress = pb::DispatchProgress {
            operation_id: String::new(),
            phase: "moving".into(),
            message,
        };
        let event = Some(pb::dispatch_event::Event::Progress(progress));
        self.send_event(to, pb::DispatchEvent { event });
    }

    /// Boxed: jobs end moves, and the end of a move starts jobs.
    pub(super) fn evaluate_orb<'a>(
        &'a mut self,
        orb: &OrbRecord,
    ) -> futures::future::BoxFuture<'a, ()> {
        let (ep, amp) = (
            orb.identity.amp_endpoint.to_string(),
            orb.identity.amp_orb_id.to_string(),
        );
        Box::pin(async move { self.evaluate(&ep, &amp).await })
    }
}
