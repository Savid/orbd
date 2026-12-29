//! What `orbd agent remove` would lose: an agent is removed for good, and nobody can start,
//! move or delete what only it has afterwards. `orbd agent close` says so too, beforehand.

use super::core::state_label;
use super::hosts::name;
use super::store::{self, DeleteLeft, has_disk, live_orbs_created, never_started};
use crate::backend::fleet::backup::{doubt, last_backups};
use crate::model::{Action, ExecutionTarget, Location, OrbId, OrbRecord, OrbState, StableOrbState};
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use rusqlite::Connection;
use std::collections::HashSet;

/// What an agent can do now for the orbs on it.
#[derive(Default)]
pub(crate) struct Abilities {
    pub connected: bool,
    /// The runtimes (`pb::RuntimeKind`) whose orbs can be moved off it, and why others cannot.
    pub moves: Vec<i32>,
    pub stays: &'static str,
    /// Orbs it says it has that the database does not have there: name and line.
    pub said: Vec<(String, String)>,
    /// Whether the store has just shown each orb whole of which it has a copy, as the orb was then.
    pub shown: Vec<Shown>,
    /// Why there may be more on it than is known.
    pub unknown: Option<String>,
    /// It is removed whatever is lost by that.
    pub forced: bool,
}

/// What the store has of an orb; Err: why it does not show it whole.
pub(crate) struct Shown {
    pub orb: OrbRecord,
    pub whole: std::result::Result<(), String>,
}

/// The orbs of which `agent` has a copy, but those deleted.
pub(crate) fn with_copy(c: &Connection, agent: &str) -> Result<Vec<OrbRecord>> {
    let mut st = c.prepare("SELECT orb_id FROM copies WHERE agent = ?1 ORDER BY 1")?;
    let ids: Vec<String> = st
        .query_map([agent], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::new();
    for id in ids {
        let orb = store::get_orb(c, OrbId::parse(&id)?)?;
        let live =
            |o: &OrbRecord| !matches!(o.observation.state.last_known(), StableOrbState::Deleted);
        out.extend(orb.filter(live));
    }
    Ok(out)
}

/// Why nobody may have `orb` whole but the agent that is to go, which has a copy of it.
fn only_here(c: &Connection, orb: &OrbRecord, can: &Abilities) -> Result<Option<String>> {
    if let Some(d) = doubt(c, orb.id)? {
        return Ok(Some(d.why.into()));
    }
    let same = |s: &&Shown| {
        s.orb.id == orb.id
            && s.orb.location == orb.location
            && s.orb.last_issued_generation == orb.last_issued_generation
    };
    Ok(match can.shown.iter().find(same) {
        Some(s) => s.whole.clone().err(),
        None => Some("it was used just now".into()),
    })
}

/// One line for each orb, naming it.
#[derive(Default)]
pub(crate) struct Ties {
    /// Orbs that are recorded on the agent, or that it says it has.
    pub held: Vec<String>,
    /// Why there may be more on it than is known.
    pub unknown: Option<String>,
    /// Orbs on their way to it.
    pub others: Vec<String>,
}

/// What ties orbs to the agent `at`. In the transaction that removes it, so that no orb can get
/// there between the two; without `removing`, it only might be removed, and moves go on.
pub(crate) fn ties(c: &Connection, at: &Location, can: &Abilities, removing: bool) -> Result<Ties> {
    let going = super::errand::going_to(c)?;
    let its = name(at);
    let mut out = Ties {
        unknown: can.unknown.clone(),
        ..Ties::default()
    };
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
        let to = going.get(&orb.id);
        if orb.location == *at {
            named.insert(id.to_string());
            let state = match to {
                Some(to) if !removing => format!("on its way to {to}"),
                Some(to) => format!("its move to {to} is given up"),
                None => stands(c, &orb, deleting, can)?,
            };
            out.held.push(format!("{id}: {state}{}", backup(&orb)));
        } else if to == Some(&its) {
            let from = name(&orb.location);
            out.others.push(match removing {
                true => format!("{id}: its move here is given up; it is on {from}"),
                false => format!("{id}: it is on its way here from {from}"),
            });
        }
    }
    for orb in with_copy(c, &its)? {
        let id = &orb.identity.amp_orb_id;
        if named.contains(id.as_str()) {
            continue;
        }
        if let Some(why) = only_here(c, &orb, can)? {
            named.insert(id.to_string());
            let next = match can.forced {
                true => "",
                false => {
                    ". If something is lost there, it is stored again from here while this agent \
                     is connected"
                }
            };
            out.held.push(format!(
                "{id}: this agent has a copy, and maybe the only whole one, as the store has not \
                 shown that it has all of it: {why}{next}"
            ));
        }
    }
    let said = can.said.iter().filter(|(id, _)| !named.contains(id));
    out.held
        .extend(said.map(|(id, what)| format!("{id}: {what}")));
    Ok(out)
}

/// How an orb that is on no way is, and whether it can be moved off its agent.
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
            "{state}; it cannot be moved: {}. Change Orb… in its thread has Amp save its work into \
             a new orb; `orbd orb delete {id}` deletes it with all it has",
            can.stays
        ),
        _ if matches!(open, Some(Action::Pause { .. })) => {
            format!("{state}; once it is, {to} moves it")
        }
        _ if starting => {
            format!("{state}; once it runs, {to} moves it")
        }
        OrbState::Known { .. } if !has_disk(orb) => {
            format!("{state} when last heard of, but it may have run since")
        }
        OrbState::Known { .. } => format!("{state}; {to} moves it"),
        OrbState::Faulted { .. } => {
            format!("{state}; cannot be moved as it is: `orbd orb show {id}` says why")
        }
    })
}
