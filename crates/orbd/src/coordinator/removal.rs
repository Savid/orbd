//! What `orbd agent remove` would lose: an agent is removed for good, and nobody can start,
//! move or delete what only it has afterwards.

use super::core::state_label;
use super::moves::{MoveRow, Phase, all_moves, name};
use super::store::{has_disk, live_orbs_created, never_started};
use crate::model::{ExecutionTarget, Location, OrbRecord, OrbState, StableOrbState};
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};

/// What an agent can do now for the orbs on it.
#[derive(Default)]
pub(crate) struct Abilities {
    pub connected: bool,
    /// The runtimes (`pb::RuntimeKind`) whose orbs it can hand to another agent.
    pub moves: Vec<i32>,
    /// Orbs it has by what agents have said, whatever the database says: name and line.
    pub said: Vec<(String, String)>,
    /// Why there may be more on it than is known.
    pub unknown: Option<String>,
}

/// One line for each orb, naming it.
#[derive(Default)]
pub(crate) struct Ties {
    /// Orbs that are recorded on the agent, or of which it has the only copy.
    pub held: Vec<String>,
    /// Why there may be more on it than is known.
    pub unknown: Option<String>,
    /// Moves it is part of whose orb another agent has.
    pub others: Vec<String>,
}

/// What ties orbs to the agent `at`. In the transaction that removes it, so that no move can
/// be committed between the two.
pub(crate) fn ties(c: &Connection, at: &Location, can: &Abilities) -> Result<Ties> {
    let mut moves: HashMap<_, Vec<MoveRow>> = HashMap::new();
    for m in all_moves(c)? {
        moves.entry(m.orb).or_default().push(m);
    }
    let mut out = Ties {
        unknown: can.unknown.clone(),
        ..Ties::default()
    };
    let gone = |l: &Location| crate::backend::fleet::is_removed(c, l);
    let mut named = HashSet::new();
    for (orb, _, deleting) in live_orbs_created(c)? {
        let id = &orb.identity.amp_orb_id;
        let rows = moves.get(&orb.id).map(Vec::as_slice).unwrap_or_default();
        let here = orb.location == *at;
        // The one that keeps commands from the orb says most.
        let row = rows
            .iter()
            .filter(|m| m.source == *at || m.target == *at)
            .max_by_key(|m| (m.phase.holds(), m.created_ms));
        let lost = match row {
            Some(m) if m.source == *at => gone(&m.target)?,
            _ => false,
        };
        let said = row.and_then(|m| Some((m, moving(m, at, id.as_str(), lost)?)));
        let only_copy = |m: &MoveRow| match m.phase {
            Phase::Committed => m.source == *at,
            Phase::Releasing => m.source == *at && lost,
            // On its way back after the commit.
            Phase::Aborting => m.target == *at && m.generation.is_some(),
            _ => false,
        };
        if here || said.is_some() {
            named.insert(id.to_string());
        }
        match said {
            Some((m, what)) if here || only_copy(m) => out.held.push(format!("{id}: {what}")),
            Some((_, what)) => out.others.push(format!("{id}: {what}")),
            None if here => out
                .held
                .push(format!("{id}: {}", stands(&orb, deleting, can))),
            None => {}
        }
    }
    let said = can.said.iter().filter(|(id, _)| !named.contains(id));
    out.held
        .extend(said.map(|(id, what)| format!("{id}: {what}")));
    Ok(out)
}

/// How an orb that no move holds is, and whether it can be moved off its agent.
fn stands(orb: &OrbRecord, deleting: bool, can: &Abilities) -> String {
    let id = &orb.identity.amp_orb_id;
    let state = state_label(&orb.observation.state);
    if deleting {
        return "being deleted: nothing of it is needed any more".into();
    }
    if never_started(orb) {
        return "never started: nothing is lost, its next spawn goes to another agent".into();
    }
    let movable = match &orb.spec.template.target {
        ExecutionTarget::Fleet { runtime } => can
            .moves
            .contains(&(pb::RuntimeKind::from(*runtime) as i32)),
        ExecutionTarget::Provider { .. } => false,
    };
    let to = format!("`orbd orb move {id} --to <agent>`");
    match &orb.observation.state {
        _ if !can.connected => {
            format!("{state}; cannot be moved while its agent is not connected")
        }
        _ if !movable => format!("{state}; its agent cannot move orbs of its runtime"),
        OrbState::Known {
            state: StableOrbState::Running,
        } => format!("{state}; once it is paused, {to} moves it"),
        OrbState::Known { .. } if !has_disk(orb) => {
            format!("{state} when last heard of, but it may have run since")
        }
        OrbState::Known { .. } => format!("{state}; {to} moves it"),
        OrbState::Faulted { .. } => format!("{state}; cannot be moved as it is"),
    }
}

/// What removing `at` does to the move `m` of the orb `id`. `lost`: it is the source, and the
/// target was removed.
fn moving(m: &MoveRow, at: &Location, id: &str, lost: bool) -> Option<String> {
    let (from, to) = (name(&m.source), name(&m.target));
    let (source, target) = (m.source == *at, m.target == *at);
    // Then this database may be older than what the orb did there.
    let restarted = match target {
        true => {
            " (if the coordinator restarted since it began, only by `orbd orb move <id> --cancel --old-copy`)"
        }
        false => "",
    };
    Some(match m.phase {
        Phase::Fencing | Phase::Copying => {
            format!("its move from {from} to {to} is given up{restarted}")
        }
        Phase::Committed | Phase::Releasing if lost => format!(
            "it went to {to}, which was removed: the copy here is the only one left. `orbd orb \
             move {id} --cancel --old-copy` has it used again"
        ),
        Phase::Committed if target => {
            format!("it goes back to {from}, if that says that it still has it{restarted}")
        }
        Phase::Committed => format!(
            "it is moving to {to}, which has not taken it over yet; the copy here, the only \
             other one, is given up"
        ),
        Phase::Aborting if source => {
            format!("it was to stay on this agent; {to} may still have a copy, or nobody")
        }
        Phase::Aborting if m.generation.is_some() => format!(
            "it was to go back to {from}, which has not said that it still has it: the copy here \
             may be the only one"
        ),
        Phase::Aborting => return None,
        Phase::Releasing if target => format!(
            "it is on this agent; {from} may still have a copy from before the move, or have deleted it already. If the orb was not used, {from} not told to delete the copy, and the coordinator not restarted since, it goes back to that by itself; else `orbd orb move <id> --cancel --old-copy` does, if the copy is still there"
        ),
        Phase::Releasing => format!("it is on {to}; the old copy here is left behind"),
    })
}
