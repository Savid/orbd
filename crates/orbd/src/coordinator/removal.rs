//! What `orbd agent remove` would lose: an agent is removed for good, and nobody can start,
//! move or delete what only it has afterwards. `orbd agent close` says so too, beforehand.

use super::core::state_label;
use super::moves::{MoveRow, Phase, all_moves, name};
use super::store::{self, DeleteLeft, has_disk, live_orbs_created, never_started};
use crate::backend::fleet::backup::last_backups;
use crate::model::{Action, ExecutionTarget, Location, OrbRecord, OrbState, StableOrbState};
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
    /// It is removed whatever is lost by that.
    pub forced: bool,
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
/// be committed between the two; without `removing`, it only might be removed, and moves go on.
pub(crate) fn ties(c: &Connection, at: &Location, can: &Abilities, removing: bool) -> Result<Ties> {
    let mut moves: HashMap<_, Vec<MoveRow>> = HashMap::new();
    for m in all_moves(c)? {
        moves.entry(m.orb).or_default().push(m);
    }
    let mut out = Ties {
        unknown: can.unknown.clone(),
        ..Ties::default()
    };
    let gone = |l: &Location| crate::backend::fleet::is_removed(c, l);
    let backups = last_backups(c)?;
    // What can be brought back without the agent.
    let backup = |orb: &OrbRecord| match backups.get(&orb.id) {
        Some(b) => {
            let at = crate::cli::utc(b.rest_ms);
            let same = b.generation == orb.last_issued_generation && b.used_ms.is_none();
            let used = match same {
                true => "not used since",
                false => "used since",
            };
            let bad = match b.damaged_ms {
                Some(_) => ", and damaged in the store",
                None => "",
            };
            format!("; its last backup is from {at}, {used}{bad}")
        }
        None => String::new(),
    };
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
        let said = row.and_then(|m| Some((m, moving(m, at, id.as_str(), lost, removing)?)));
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
            Some((m, what)) if here || only_copy(m) => {
                out.held.push(format!("{id}: {what}{}", backup(&orb)));
            }
            Some((_, what)) => out.others.push(format!("{id}: {what}")),
            None if here => out.held.push(format!(
                "{id}: {}{}",
                stands(c, &orb, deleting, can)?,
                backup(&orb)
            )),
            None => {}
        }
    }
    let said = can.said.iter().filter(|(id, _)| !named.contains(id));
    out.held
        .extend(said.map(|(id, what)| format!("{id}: {what}")));
    Ok(out)
}

/// How an orb that no move holds is, and whether it can be moved off its agent.
fn stands(c: &Connection, orb: &OrbRecord, deleting: bool, can: &Abilities) -> Result<String> {
    let id = &orb.identity.amp_orb_id;
    let open = store::open_command(c, orb.id)?.map(|cmd| cmd.action);
    if deleting && open == Some(Action::Delete) {
        return Ok("being deleted: nothing of it is needed any more".into());
    }
    if can.forced && !never_started(orb) {
        let state = state_label(&orb.observation.state);
        return Ok(format!("lost with this agent ({state} when last heard of)"));
    }
    if deleting {
        let failed = store::failed_delete(c, orb.id)?;
        let next = match failed.left {
            DeleteLeft::Finish => "Amp asked for that, so its thread's next message does too",
            _ => "until then orbd keeps it, and refuses its thread's messages",
        };
        return Ok(format!(
            "its delete failed ({}). Once nothing on its disk is needed, `orbd orb delete --force \
             {id}` deletes it; {next}",
            failed.why
        ));
    }
    let starting = open == Some(Action::Spawn);
    let state = match &open {
        Some(Action::Spawn) => "being started there now".into(),
        Some(Action::Pause { .. }) => "being paused there now".into(),
        _ => state_label(&orb.observation.state),
    };
    if never_started(orb) && !starting {
        let delete = match can.connected {
            true => format!("`orbd orb delete --force {id}` clears it; so does"),
            false => "it is cleared by".into(),
        };
        return Ok(format!(
            "never started: no work of it is there. {delete} its next spawn, once this agent is \
             closed or removed and another one has room"
        ));
    }
    let movable = match &orb.spec.template.target {
        ExecutionTarget::Fleet { runtime } => can
            .moves
            .contains(&(pb::RuntimeKind::from(*runtime) as i32)),
        ExecutionTarget::Provider { .. } => false,
    };
    let to = format!("`orbd orb move {id} --to <agent>`");
    Ok(match &orb.observation.state {
        _ if !can.connected => {
            format!("{state}; cannot be moved while its agent is not connected: start that first")
        }
        _ if !movable => format!(
            "{state}; its agent cannot move orbs of its runtime. Change Orb… in its thread has Amp \
             save its work into a new orb; `orbd orb delete {id}` deletes it with all it has"
        ),
        _ if matches!(open, Some(Action::Pause { .. })) => {
            format!("{state}; once it is, {to} moves it")
        }
        _ if starting => {
            format!("{state}; once it runs, `orbd orb pause {id}`, then {to}, moves it")
        }
        OrbState::Known {
            state: StableOrbState::Running,
        } => format!("{state}; `orbd orb pause {id}`, then {to}, moves it"),
        OrbState::Known { .. } if !has_disk(orb) => {
            format!("{state} when last heard of, but it may have run since")
        }
        OrbState::Known { .. } => format!("{state}; {to} moves it"),
        OrbState::Faulted { .. } => {
            format!("{state}; cannot be moved as it is: `orbd orb show {id}` says why")
        }
    })
}

/// What removing `at` does to the move `m` of the orb `id`, or would do if not `removing`. `lost`:
/// it is the source, and the target was removed.
fn moving(m: &MoveRow, at: &Location, id: &str, lost: bool, removing: bool) -> Option<String> {
    let (from, to) = (name(&m.source), name(&m.target));
    let (source, target) = (m.source == *at, m.target == *at);
    // Then this database may be older than what the orb did there.
    let restarted = match target {
        true => {
            " (if the coordinator restarted since it began, only by `orbd orb move <id> --cancel --old-copy`)"
        }
        false => "",
    };
    let goes_on = match removing {
        true => String::new(),
        false => format!("its move from {from} to {to} goes on; if this agent is removed now, "),
    };
    Some(match m.phase {
        Phase::Fencing | Phase::Copying if !removing => {
            format!("{goes_on}that is given up{restarted}")
        }
        Phase::Fencing | Phase::Copying => {
            format!("its move from {from} to {to} is given up{restarted}")
        }
        Phase::Committed | Phase::Releasing if lost => format!(
            "it went to {to}, which was removed: the copy here is the only one left. `orbd orb \
             move {id} --cancel --old-copy` has it used again"
        ),
        Phase::Committed if target => {
            format!("{goes_on}it goes back to {from}, if that says that it still has it{restarted}")
        }
        Phase::Committed if !removing => format!(
            "{goes_on}the copy here is given up, the only other one while {to} has not taken it \
             over"
        ),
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
        Phase::Releasing => {
            format!("it is on {to}; this agent may still have an old copy")
        }
    })
}
