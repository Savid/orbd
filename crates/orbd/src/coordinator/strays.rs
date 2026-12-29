//! What agents hold of an orb besides what `orbs` and `moves` say here.
//!
//! Usually nothing. It happens after a move that was given up while its target was away, and
//! when a database, here or on an agent, was put back from a backup. Agents say what they
//! hold ([`Held`]) of unfinished moves when they connect, and of an orb whose command they
//! refuse. That is rare, so nothing is concluded from it: the orb waits for an operator.
//!
//! * The agent `orbs` names has the orb. Only its own word can put that in doubt: if it says
//!   that it set the orb aside, gave it away or does not have it, and no move here explains
//!   that ([`doubt`]), the orb gets no commands until an operator says where it is
//!   (`orbd orb locate`, [`locate`]), having been told what every agent says.
//! * What any other agent says it has is a copy, for operators to see. It neither changes
//!   where the orb is nor keeps commands from it.
//! * Of those, only what came with a move and was never made the orb goes by itself, once the
//!   orb's agent has said that it has the orb. Anything else an operator deletes
//!   (`orbd orb delete-copy`, [`delete`]).

use super::core::{Core, Msg};
use super::found::Unknown;
use super::moves::{self, MoveRow, Phase, RESEND, RESEND_MAX, name, sane_generation};
use super::store;
use crate::backend::MoveHost;
use crate::backend::fleet::backup::{self, Said};
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tonic::Status as GrpcStatus;

/// How long the agents may take to say what they have, for an operator.
const ASK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an operator's order may take in all.
const ORDER_TIMEOUT: Duration = Duration::from_secs(120);

/// The way out for an orb that no agent has any more.
const NOBODY: &str =
    "; if no agent has it, `orbd orb delete --force <orb>` lets its thread start over";

type Answers = HashMap<Location, Held>;

/// Whether an agent can be asked something now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reach {
    Here,
    Away,
    /// Connected, with an orbd that knows no moves.
    Old,
    /// Connected, without the orb's runtime: it has nothing of the orb, or listed it.
    Unfit,
    /// For good.
    Removed,
}

impl Reach {
    fn of(h: &MoveHost) -> Self {
        match (h.removed, h.connected, h.runs) {
            (true, ..) => Self::Removed,
            (_, true, _) if h.support.is_some() => Self::Here,
            (_, true, Some(false)) => Self::Unfit,
            (_, true, _) => Self::Old,
            _ => Self::Away,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wish {
    /// This is the orb.
    Locate,
    Delete,
}

/// What an operator wants of what an agent has of an orb.
struct Order {
    at: Location,
    wish: Wish,
    force: bool,
    /// By this database, the orb was moved away from there.
    moved: bool,
    since: Instant,
    /// The agents to ask, and whether each can be.
    hosts: Vec<(Location, Reach)>,
    /// The backup store has a newer word of where the orb is: that agent, or none.
    newer: Option<Option<String>>,
    /// The backup store hears where the orb will be before anything changes here: whether it
    /// was asked to, and what came of it.
    asked_store: bool,
    said_there: Option<Said>,
    /// The agent was told, once.
    sent: bool,
    /// What the agents said, to go with the answer.
    said: String,
    reply: moves::MoveReply,
}

/// What is known of one orb.
pub(super) struct Stray {
    held: Answers,
    /// The orb's agent is to say what it has.
    ask: bool,
    /// The last order and how long to wait for its answer, as for moves.
    sent: Option<Instant>,
    wait: Duration,
    pub error: Option<String>,
    /// Why the orb gets no commands: its agent does not have it, as it says.
    pub problem: Option<String>,
    order: Option<Order>,
}

impl Default for Stray {
    fn default() -> Self {
        Self {
            held: HashMap::new(),
            ask: false,
            sent: None,
            wait: RESEND,
            error: None,
            problem: None,
            order: None,
        }
    }
}

impl Stray {
    fn answer(&mut self, r: std::result::Result<String, String>) {
        if let Some(o) = self.order.take() {
            let _ = o.reply.send(r.map_err(GrpcStatus::failed_precondition));
        }
    }
}

/// The agent `peer` of the fleet `at` is in.
fn peer_of(at: &Location, peer: &str) -> Option<Location> {
    match at {
        Location::Fleet { backend_id, .. } if !peer.is_empty() => Some(Location::Fleet {
            backend_id: backend_id.clone(),
            agent_id: AgentId::new(peer),
        }),
        _ => None,
    }
}

impl Held {
    /// The orb is there whole, or was until it was deleted on command.
    pub(super) fn has_orb(&self) -> bool {
        matches!(
            self.holding,
            Holding::Orb | Holding::Deleted | Holding::Fenced
        )
    }

    /// There is no orb to start there, and it was not to go.
    fn is_lost(&self) -> bool {
        matches!(self.holding, Holding::Nothing | Holding::NoDisk)
    }

    /// Asked again later: it may be in the middle of a delete.
    fn may_change(&self) -> bool {
        matches!(self.holding, Holding::Unclear | Holding::NoDisk)
    }

    fn runs(&self) -> bool {
        let state = self.state.as_ref().map(OrbState::last_known);
        self.holding == Holding::Orb && matches!(state, Some(StableOrbState::Running))
    }

    /// What it says, for operators.
    pub(super) fn says(&self) -> String {
        let peer = &self.peer;
        let what = match self.holding {
            Holding::Orb if self.runs() => "has the orb, running".into(),
            Holding::Orb => "has the orb".into(),
            Holding::Deleted => "deleted the orb on command".into(),
            Holding::Fenced => format!("has the orb, set aside to move to {peer}"),
            Holding::Partial => format!("has part of a copy from {peer}"),
            Holding::Staged => format!("has a copy from {peer} that it was never told to use"),
            Holding::Released => return format!("moved the orb to {peer}"),
            Holding::Nothing => return "has nothing of the orb".into(),
            Holding::Unclear => "has files of the orb that its records do not explain".into(),
            Holding::NoDisk => "has a record of the orb, but not its disk".into(),
        };
        match self.last_used_ms {
            0 => format!("{what} (command {})", self.generation),
            at => format!(
                "{what} (command {}, last used {} ago)",
                self.generation,
                crate::cli::age(unix_ms_now().saturating_sub(at))
            ),
        }
    }
}

/// Why it is not certain that the orb's agent has it, by its own word `h`, which no move
/// here explains. `exists`: the orb has been started before.
fn doubt(at: &Location, h: &Held, rows: &[MoveRow], exists: bool) -> Option<String> {
    if matches!(h.holding, Holding::Orb | Holding::Deleted)
        || (h.is_lost() && !exists)
        || rows.iter().any(|m| m.phase.holds())
    {
        return None;
    }
    let mut why = format!(
        "{} {}, and no move here explains it. `orbd orb locate <orb> --on <agent>` settles \
         where the orb is",
        name(at),
        h.says()
    );
    if h.is_lost() {
        why += NOBODY;
    }
    Some(why)
}

/// Whether what `at` is asked to be the orb is, and what every agent says of it; Err: why not.
fn locate(
    location: &Location,
    issued: u64,
    o: &Order,
    held: &Answers,
) -> std::result::Result<String, String> {
    let mut lines = Vec::new();
    let (mut silent, mut newer, mut running) = (Vec::new(), Vec::new(), Vec::new());
    let to = name(&o.at);
    let answer = |at: &Location| held.get(at).filter(|h| h.checked);
    let chosen = answer(&o.at);
    let rank = |h: &Held| (h.generation, h.last_used_ms);
    for (at, reach) in &o.hosts {
        let host = name(at);
        let line = match (answer(at), reach) {
            (Some(h), _) => {
                if *at != o.at && h.runs() {
                    running.push(host.clone());
                }
                let whole = matches!(h.holding, Holding::Orb | Holding::Fenced | Holding::Staged);
                if *at != o.at && whole && chosen.is_some_and(|c| rank(h) > rank(c)) {
                    newer.push(host.clone());
                }
                h.says()
            }
            // Gone for good, and only of interest if it had the orb.
            (None, Reach::Removed) if at != location => continue,
            // Unless it listed the orb.
            (None, Reach::Unfit) if at != location && !held.contains_key(at) => continue,
            (None, reach) => {
                silent.push(host.clone());
                match reach {
                    Reach::Removed => "was removed",
                    Reach::Away => "is not connected",
                    Reach::Old => "runs an orbd too old to say what it has",
                    Reach::Unfit => "does not run orbs of this type now, so it cannot say",
                    Reach::Here => "does not answer",
                }
                .into()
            }
        };
        lines.push(format!("  {host} {line}"));
    }
    let all = format!("What the agents say:\n{}", lines.join("\n"));
    let Some(chosen) = chosen else {
        return Err(format!("{to} did not say what it has of the orb. {all}"));
    };
    if !matches!(
        chosen.holding,
        Holding::Orb | Holding::Fenced | Holding::Staged
    ) {
        let has =
            |h: &Held| !h.is_lost() && !matches!(h.holding, Holding::Released | Holding::Deleted);
        let nobody = silent.is_empty() && !held.values().any(has);
        let way_out = if nobody { NOBODY } else { "" };
        return Err(format!("{to} does not have the orb{way_out}. {all}"));
    }
    if sane_generation(issued, chosen.generation).is_none() {
        return Err(format!(
            "{to} says that it took {} commands for the orb, which cannot be: it would refuse \
             every further one. {all}",
            chosen.generation
        ));
    }
    // Two would run it.
    if !running.is_empty() {
        return Err(format!(
            "{} runs the orb now: stop it there first. {all}",
            running.join(", ")
        ));
    }
    let mut why = Vec::new();
    let by_store = o.newer.as_ref().map(Option::as_deref);
    if let Some(on) = by_store.filter(|on| *on != Some(&to)) {
        why.push(backup::store_says(on));
    } else if by_store.is_none()
        && o.at != *location
        && answer(location).is_some_and(|h| h.holding == Holding::Orb)
    {
        why.push(format!("{} has the orb, as recorded here", name(location)));
    }
    for (who, what) in [
        (newer, "has a newer copy, whose work would not be used"),
        (
            silent,
            "cannot be asked, and may have a newer copy, or run it",
        ),
    ] {
        if !who.is_empty() {
            why.push(format!("{} {what}", who.join(", ")));
        }
    }
    match (why.is_empty(), o.force) {
        (false, false) => Err(format!(
            "{}. Pass --force if the orb on {to} is the one you want. {all}",
            why.join("; ")
        )),
        _ => Ok(all),
    }
}

/// The order for an operator who wants the copy at `o.at` deleted; Err: why not.
fn delete(location: &Location, o: &Order, held: &Answers) -> std::result::Result<MoveStep, String> {
    let (at, from) = (name(location), name(&o.at));
    let Some(own) = held.get(location).filter(|h| h.checked) else {
        return Err(format!("{at} does not say whether it has the orb"));
    };
    let Some(copy) = held.get(&o.at).filter(|h| h.checked) else {
        return Err(format!("{from} does not say what it has"));
    };
    // Never "deleted" for what is still there, or never was.
    let not = match copy.holding {
        Holding::Orb | Holding::Fenced | Holding::NoDisk => None,
        Holding::Nothing | Holding::Deleted | Holding::Released => Some(""),
        Holding::Unclear => Some(
            ". If you do not need them, delete the orb's directory in orbs/ in its state \
             directory there",
        ),
        Holding::Partial | Holding::Staged => {
            Some(". That goes by itself once the orb's agent has said that it has the orb")
        }
    };
    if let Some(more) = not {
        return Err(format!("{from} {}{more}", copy.says()));
    }
    if !matches!(own.holding, Holding::Orb | Holding::Deleted) || copy.generation > own.generation {
        return Err(format!(
            "{at} does not say that it has the orb, at least as recent as the copy: that may be \
             the only copy of its data"
        ));
    }
    // The one names the other, which says that it took the orb by that move.
    let left = o.moved
        || (matches!(copy.holding, Holding::Fenced | Holding::Released)
            && peer_of(location, &copy.peer).as_ref() == Some(location)
            && own.took);
    if !left && !o.force {
        return Err(format!(
            "nothing shows that the orb left {from}: this may be the only copy of its data. If \
             you are sure that the orb on {at} is the one you want, pass --force"
        ));
    }
    Ok(MoveStep::Release { leftover: Some(at) })
}

/// An orb that went to another agent, none of which is known to have it.
struct Gone {
    peer: String,
    /// Why it is not certain that nobody has it.
    why_not: Vec<String>,
    /// Those who can say.
    ask: Vec<Location>,
}

/// Why an agent that did not say whether it has an orb may have it; None if it cannot. `to`: the
/// orb went to that one.
fn unsaid(reach: Reach, to: bool) -> Option<&'static str> {
    match reach {
        Reach::Removed => None,
        Reach::Unfit if !to => None,
        Reach::Unfit => Some("does not run orbs of this type now, so it cannot say if it has it"),
        Reach::Here => Some("has not said yet whether it has it"),
        Reach::Old => Some("runs an orbd too old to say whether it has it"),
        Reach::Away => Some("is not connected, and may have it"),
    }
}

impl Gone {
    fn refusal(&self) -> String {
        format!(
            "it went to {}, but {}. If no agent has it, or it does not matter, `orbd orb delete --force --give-up <orb>` lets its thread start over",
            self.peer,
            self.why_not.join(", and ")
        )
    }
}

/// Whether a move holds the orb, and whether a command for it is open.
fn in_use(c: &mut rusqlite::Connection, id: OrbId) -> Result<(bool, bool)> {
    let busy = store::open_command(c, id)?.is_some();
    Ok((moves::holding_move(c, id)?.is_some(), busy))
}

impl Core {
    /// Whether an operator's order for the orb is being carried out.
    pub(super) fn ordered(&self, id: OrbId) -> bool {
        self.strays.get(&id).is_some_and(|s| s.order.is_some())
    }

    /// Whether the orb's agent says that it has nothing of it: then only a delete makes
    /// sense, if no other agent has it.
    pub(super) fn lost(&self, orb: &OrbRecord) -> bool {
        let own = self
            .strays
            .get(&orb.id)
            .and_then(|s| s.held.get(&orb.location));
        own.is_some_and(Held::is_lost)
    }

    /// Where the orb went by its own agent's word, if no agent says that it has something of it:
    /// then only a delete makes sense. With who has yet to say so; one that is gone for good
    /// cannot, and one that deleted the orb on command has.
    fn went_with(&self, orb: &OrbRecord) -> Option<Gone> {
        let held = &self.strays.get(&orb.id)?.held;
        let own = held.get(&orb.location)?;
        let peer = peer_of(&orb.location, &own.peer)?;
        let target = &orb.spec.template.target;
        let backend = self.backend_of(&peer)?;
        let host = backend.move_host(&peer, target);
        let over = |h: &Held| matches!(h.holding, Holding::Released | Holding::Deleted);
        let elsewhere = held
            .iter()
            .any(|(at, h)| *at != orb.location && !h.is_lost() && !over(h));
        if !own.checked || own.holding != Holding::Released || elsewhere {
            return None;
        }
        let (to, peer) = (peer.clone(), name(&peer));
        let mut why_not = Vec::new();
        if host.is_none() {
            why_not.push(format!(
                "{peer} is not known in this database, so it may be alive, and run the orb"
            ));
        }
        // It may have gone on from there.
        let mut hosts = backend.move_hosts(target);
        hosts.sort_by_key(|(at, _)| name(at));
        let mut ask = Vec::new();
        for (at, h) in hosts {
            let answered = held.get(&at).is_some_and(|h| h.checked);
            let reach = Reach::of(&h);
            let Some(why) = unsaid(reach, at == to) else {
                continue;
            };
            if at == orb.location || answered {
                continue;
            }
            why_not.push(format!("{} {why}", name(&at)));
            if reach == Reach::Here {
                ask.push(at);
            }
        }
        Some(Gone { peer, why_not, ask })
    }

    /// An operator's delete of an orb that went to another agent and is not there any more: its
    /// own agent has nothing to delete, and would refuse. Returns that agent. `give_up`: also if agents that
    /// may have the orb cannot be asked.
    pub(super) async fn delete_gone(
        &mut self,
        orb: &OrbRecord,
        give_up: bool,
    ) -> Result<Option<String>> {
        let gone = self.went_with(orb);
        // One that can be asked is waited for in any case.
        let sure = |g: &Gone| g.why_not.is_empty() || (give_up && g.ask.is_empty());
        let Some(g) = gone.filter(sure) else {
            return Ok(None);
        };
        let id = orb.id;
        tracing::warn!(orb = %id, peer = %g.peer, not_certain = ?g.why_not, "an operator gives up an orb that its agent moved on");
        self.db
            .call(move |c| store::give_up_orb(c, id, unix_ms_now()))
            .await?;
        self.strays.remove(&id);
        Ok(Some(g.peer))
    }

    /// Orbs that `at` has by what agents have said, and not by this database: a line for each,
    /// with the orb's name. Not a copy older than the orb its own agent confirms.
    pub(super) async fn said_to_be_on(&self, at: &Location) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        for (id, s) in &self.strays {
            let id = *id;
            let found = self
                .db
                .call(move |c| match store::get_orb(c, id)? {
                    Some(o) => Ok(Some((o, moves::moves_of(c, id)?))),
                    None => Ok(None),
                })
                .await?;
            // Where a move here explains it, that is said of the move.
            let Some((orb, _)) = found.filter(|(o, rows)| {
                o.location != *at && !rows.iter().any(|m| m.source == *at || m.target == *at)
            }) else {
                continue;
            };
            let own = s.held.get(&orb.location);
            let copy = s.held.get(at);
            let here = name(&orb.location);
            let what = match (copy, own) {
                (Some(h), _)
                    if matches!(
                        h.holding,
                        Holding::Orb | Holding::Fenced | Holding::Staged | Holding::Unclear
                    ) =>
                {
                    let has = |o: &&Held| o.checked && o.holding == Holding::Orb;
                    if own
                        .filter(has)
                        .is_some_and(|o| o.generation >= h.generation)
                    {
                        continue;
                    }
                    format!(
                        "it {}, and {here} has not confirmed that it has it",
                        h.says()
                    )
                }
                (Some(h), _) if h.checked => continue,
                (_, Some(o))
                    if o.holding == Holding::Released
                        && peer_of(&orb.location, &o.peer).as_ref() == Some(at) =>
                {
                    format!("{here} says that it moved the orb to this agent")
                }
                _ => continue,
            };
            let orb = orb.identity.amp_orb_id.to_string();
            let line = format!("{what}; `orbd orb locate {orb} --on <agent>` settles where it is");
            out.push((orb, line));
        }
        for (_, id) in self.unknown_orbs.keys().filter(|(l, _)| l == at) {
            let line = "it has this orb, which is not known in this database".to_owned();
            out.push((id.to_string(), line));
        }
        out.sort();
        Ok(out)
    }

    fn reach(&self, at: &Location, orb: &OrbRecord) -> Reach {
        Reach::of(&self.move_host(at, orb))
    }

    /// An agent said what it holds of an orb, or answered a step sent from here.
    pub(super) async fn stray_reported(&mut self, from: Location, r: MoveReport) -> Result<()> {
        let settles = matches!(r.step, MoveStepKind::Unfence | MoveStepKind::Activate);
        let s = self.strays.entry(r.orb).or_default();
        let ordered = s.order.as_ref().is_some_and(|o| o.at == from && o.sent);
        let asked = s.order.as_ref().is_some_and(|o| !o.sent);
        match (&r.result, r.held) {
            (Err(f), held) => {
                s.error = Some(format!("{}: {}", name(&from), f.message));
                s.wait = (s.wait * 2).min(RESEND_MAX);
                if let Some(h) = held {
                    s.held.insert(from.clone(), h);
                }
                let said_why = r.step != MoveStepKind::Query;
                // Of any other agent, that counts as no answer.
                let needed = |o: &Order| o.wish == Wish::Delete || o.at == from;
                let asked = asked && s.order.as_ref().is_some_and(needed);
                if (ordered && said_why) || (asked && !said_why) {
                    s.answer(Err(format!("{}: {}", name(&from), f.message)));
                }
            }
            (Ok(_), Some(h)) if h.may_change() => {
                (s.sent, s.wait) = (Some(Instant::now()), (s.wait * 2).min(RESEND_MAX));
                s.held.insert(from.clone(), h);
            }
            (Ok(_), held) => {
                (s.sent, s.wait) = (None, RESEND);
                match held {
                    Some(h) => {
                        s.held.insert(from.clone(), h);
                    }
                    // A late answer about one move says nothing of another.
                    None if s.held.get(&from).is_some_and(|h| {
                        h.move_id == Some(r.id) || r.step == MoveStepKind::Release
                    }) =>
                    {
                        s.held.remove(&from);
                    }
                    None => {}
                }
                if ordered && settles {
                    let all = s.order.as_mut().map(|o| std::mem::take(&mut o.said));
                    let all = all.unwrap_or_default();
                    s.answer(Ok(format!("the orb is on {}. {all}", name(&from))));
                } else if ordered && r.step == MoveStepKind::Release {
                    s.answer(Ok(format!("the copy on {} is deleted", name(&from))));
                }
            }
        }
        self.resolve_stray(r.orb).await
    }

    /// A move's row handles `at`'s answer to a delete: so does an operator who ordered it.
    pub(super) fn copy_released(
        &mut self,
        orb: OrbId,
        at: &Location,
        r: &std::result::Result<Fenced, CommandFailure>,
    ) {
        if let Some(s) = self.strays.get_mut(&orb)
            && s.order.as_ref().is_some_and(|o| o.sent && o.at == *at)
        {
            s.answer(match r {
                Ok(_) => Ok(format!("the copy on {} is deleted", name(at))),
                Err(f) => Err(format!("{}: {}", name(at), f.message)),
            });
        }
    }

    /// The backup store had a newer word of where `orb` is: shown, unless it is already.
    pub(super) async fn newer_found(&mut self, orb: OrbId) -> Result<()> {
        if self.strays.get(&orb).is_some_and(|s| s.problem.is_some())
            || self
                .db
                .call(move |c| backup::newer(c, orb))
                .await?
                .is_none()
        {
            return Ok(());
        }
        self.strays.entry(orb).or_default();
        self.resolve_stray(orb).await
    }

    /// The orb's agent is to say what it has: a move of this database that it finished, or
    /// was to undo, is not as recorded here.
    pub(super) async fn ask_agent(&mut self, orb: OrbId) -> Result<()> {
        let s = self.strays.entry(orb).or_default();
        (s.ask, s.sent) = (true, None);
        self.resolve_stray(orb).await
    }

    /// The move `id` is over at `at`: what `at` said of it before is no longer so.
    pub(super) fn stray_over(&mut self, orb: OrbId, at: &Location, id: MoveId) {
        if let Some(s) = self.strays.get_mut(&orb)
            && s.held.get(at).is_some_and(|h| h.move_id == Some(id))
        {
            s.held.remove(at);
        }
    }

    /// Records that `at` may have part of a copy by the move `id`, to be thrown away.
    pub(super) fn note_stray(&mut self, orb: OrbId, at: &Location, id: MoveId, peer: String) {
        let s = self.strays.entry(orb).or_default();
        let part = Held {
            move_id: Some(id),
            peer,
            ..Held::new(Holding::Partial)
        };
        s.held.insert(at.clone(), part);
        s.sent = None;
    }

    /// `at` lists `orb` among those it has. If it is not the orb's agent, that is a copy,
    /// whatever it says of it; if it is, it may be ahead of this database. `saved`: it only
    /// saved the orb for its restart, so what the orb is, it says once it is back.
    pub(super) async fn copy_reported(
        &mut self,
        at: &Location,
        orb: OrbId,
        generation: u64,
        state: &OrbState,
        saved: bool,
    ) -> Result<()> {
        let known = self
            .db
            .call(move |c| match store::get_orb(c, orb)? {
                Some(o) => Ok(Some((o, moves::moves_of(c, orb)?))),
                None => Ok(None),
            })
            .await?;
        let none = matches!(
            state.last_known(),
            StableOrbState::Deleted | StableOrbState::Uncreated
        );
        let Some((rec, rows)) = known else {
            let key = (at.clone(), orb);
            let was = self.unknown_orbs.remove(&key);
            if !none {
                let u = Unknown {
                    generation,
                    state: state.clone(),
                    saved,
                    definition: was.and_then(|u| u.definition),
                    aside: self.aside.get(&key).cloned(),
                };
                self.unknown_orbs.insert(key, u);
            }
            return Ok(());
        };
        let mut h = Held {
            generation,
            state: Some(state.clone()),
            ..Held::new(Holding::Orb)
        };
        if rec.location == *at {
            h.state.take_if(|_| saved);
            return self.catch_up(&rec, &h).await;
        }
        // What it holds for a move it says itself, more exactly.
        if !none && !rows.iter().any(|m| m.source == *at || m.target == *at) {
            let s = self.strays.entry(orb).or_default();
            s.held.entry(at.clone()).or_insert(h);
            s.ask = true; // the orb's agent may know why
        }
        Ok(())
    }

    /// Does what is next for one orb (see the module docs), and forgets it once nothing is.
    pub(super) async fn resolve_stray(&mut self, id: OrbId) -> Result<()> {
        let found = self
            .db
            .call(move |c| match store::get_orb(c, id)? {
                Some(o) => Ok(Some((o, moves::moves_of(c, id)?, backup::newer(c, id)?))),
                None => Ok(None),
            })
            .await?;
        let Some((orb, rows, newer)) = found else {
            // Not known here: left alone, but for whether an agent was to give it away.
            for (at, h) in self.strays.remove(&id).into_iter().flat_map(|s| s.held) {
                let key = (at, id);
                let to = matches!(h.holding, Holding::Fenced | Holding::Staged).then_some(h.peer);
                if let Some(u) = self.unknown_orbs.get_mut(&key) {
                    u.aside.clone_from(&to);
                }
                match to {
                    Some(peer) => self.aside.insert(key, peer),
                    None => self.aside.remove(&key),
                };
            }
            return Ok(());
        };
        let Some(s) = self.strays.get(&id) else {
            return Ok(());
        };
        let exists = store::has_disk(&orb);
        let own = s.held.get(&orb.location);
        let mut problem = own.and_then(|h| doubt(&orb.location, h, &rows, exists));
        let gone = self.went_with(&orb);
        if let Some(why) = &mut problem {
            match &gone {
                Some(g) if g.why_not.is_empty() => why.push_str(NOBODY),
                Some(g) => *why = format!("{why}; {}", g.refusal()),
                None => {}
            }
        }
        problem = problem.or(newer.map(|n| n.why));
        let checked = own.is_some_and(|h| h.checked && !h.may_change());
        let certain = own.filter(|h| h.checked && h.has_orb()).is_some() && problem.is_none();
        let changed = s.problem != problem;
        if let (true, Some(why)) = (changed, &problem) {
            tracing::error!(orb = %id, problem = %why, "where an orb is is not certain; it gets no commands until an operator says it (`orbd orb locate`)");
        }
        // Asked again if what it said is from before it last connected.
        let mut ask = (problem.is_some() || s.ask) && !checked;
        // What came with a move that is given up goes.
        let mut discard = None;
        if problem.is_none() {
            let mut parts: Vec<_> = s
                .held
                .iter()
                .filter(|(at, h)| {
                    **at != orb.location
                        && matches!(h.holding, Holding::Partial | Holding::Staged)
                        && self.reach(at, &orb) == Reach::Here
                })
                .filter_map(|(at, h)| Some((at.clone(), h.move_id?)))
                .collect();
            parts.sort_by_key(|(at, _)| name(at));
            // Not of a move that was committed: until its source has taken the orb back, that
            // may be the only copy.
            let aborting = |id| {
                let never = |m: &MoveRow| m.phase == Phase::Aborting && m.generation.is_none();
                rows.iter().any(|m| m.id == id && never(m))
            };
            let held_up = rows.iter().any(|m| m.phase.holds());
            discard = parts
                .iter()
                .find(|(_, id)| aborting(*id) || (certain && !held_up))
                .cloned();
            ask |= discard.is_none() && !parts.is_empty() && !held_up && !checked;
        }
        let others = gone.map(|g| g.ask).unwrap_or_default();
        let s = self.strays.get_mut(&id).expect("checked above");
        s.problem = problem;
        s.ask &= !checked;
        let due = s.sent.is_none_or(|t| t.elapsed() >= s.wait);
        if s.order.is_some() {
            self.carry_out(&orb).await?;
        } else if let Some((at, mid)) = discard {
            if due {
                self.tell(&orb, &at, mid, MoveStep::Discard);
            }
        } else if ask {
            if due && self.reach(&orb.location, &orb) == Reach::Here {
                let at = orb.location.clone();
                self.tell(&orb, &at, MoveId::generate(), MoveStep::Query);
            }
        } else if !others.is_empty() {
            for at in others.iter().filter(|_| due) {
                self.tell(&orb, at, MoveId::generate(), MoveStep::Query);
            }
        } else if let Some(s) = self.strays.get(&id) {
            let over = |h: &Held| {
                matches!(
                    h.holding,
                    Holding::Nothing | Holding::Released | Holding::Deleted
                )
            };
            // What the orb's agent says of another move counts once this one ends.
            let later = s.problem.is_some() || own_counts(s.held.get(&orb.location));
            if !later && s.held.iter().all(|(at, h)| *at == orb.location || over(h)) {
                self.strays.remove(&id);
            }
        }
        if changed {
            self.evaluate_orb(&orb).await;
        }
        Ok(())
    }

    fn tell(&mut self, orb: &OrbRecord, at: &Location, id: MoveId, step: MoveStep) {
        if let Some(s) = self.strays.get_mut(&orb.id) {
            s.sent = Some(Instant::now());
        }
        tracing::info!(orb = %orb.id, move_id = %id, host = %name(at), step = ?step.kind(), "settling what an agent has of an orb");
        self.order(id, orb, at, step);
    }

    /// Does what an operator ordered, once those asked have answered: one attempt, and
    /// nothing is left to happen later.
    async fn carry_out(&mut self, orb: &OrbRecord) -> Result<()> {
        let id = orb.id;
        let s = self.strays.get_mut(&id).expect("has an order");
        let o = s.order.as_ref().expect("has an order");
        let said = |at: &Location| s.held.get(at).is_some_and(|h| h.checked);
        let waiting = |(at, r): &(Location, Reach)| *r == Reach::Here && !said(at);
        let telling = o.asked_store && o.said_there.is_none();
        if o.sent || telling || (o.hosts.iter().any(waiting) && o.since.elapsed() < ASK_TIMEOUT) {
            return Ok(());
        }
        // The orb may have been used, or moved, since the order was taken.
        let (moving, busy) = self.db.call(move |c| in_use(c, id)).await?;
        let (at, delete_it) = (o.at.clone(), o.wish == Wish::Delete);
        let ready = if moving || busy || (delete_it && at == orb.location) {
            Err("the orb was used or moved meanwhile".into())
        } else if delete_it {
            delete(&orb.location, o, &s.held).map(|step| {
                // One that is set aside is known there by its move.
                let copy = s.held.get(&at).filter(|h| h.holding == Holding::Fenced);
                let mid = copy.and_then(|h| h.move_id);
                let mid = mid.unwrap_or_else(MoveId::generate);
                (String::new(), Some((mid, step)))
            })
        } else {
            locate(&orb.location, orb.last_issued_generation, o, &s.held).map(|all| {
                let h = &s.held[&at];
                // A copy that is set aside, or was never used, has to be made usable first.
                let step = match h.holding {
                    Holding::Fenced => Some(MoveStep::Unfence),
                    Holding::Staged => Some(MoveStep::Activate),
                    _ => None,
                };
                (all, h.move_id.zip(step))
            })
        };
        let (all, next) = match ready {
            Ok(r) => r,
            Err(why) => {
                s.answer(Err(why));
                return Ok(());
            }
        };
        let o = s.order.as_mut().expect("has an order");
        if !delete_it && (at != orb.location || o.newer.is_some()) {
            let force = o.force;
            match &o.said_there {
                None => {
                    o.asked_store = true;
                    let to = AgentId::new(name(&at));
                    self.say_first(id, to, move |said| Msg::PlaceSaid { orb: id, said });
                    return Ok(());
                }
                Some(Err(why)) if !force => {
                    let why = format!("{why}{}", super::found::SAID_LATER);
                    s.answer(Err(why));
                    return Ok(());
                }
                Some(_) => {}
            }
        }
        if !delete_it {
            let s = self.strays.get_mut(&id).expect("has an order");
            let h = s.held[&at].clone();
            tracing::warn!(orb = %id, recorded = %name(&orb.location), location = %name(&at), generation = h.generation, "an operator says where the orb is");
            let (to, now) = (at.clone(), unix_ms_now());
            let rows = self.db.call(move |c| moves::moves_of(c, id)).await?;
            let done = self
                .db
                .call(move |c| {
                    store::undelete(c, id)?;
                    moves::adopt(c, id, &to, h.generation, h.state.as_ref(), now)?;
                    backup::settled(c, id)
                })
                .await;
            let s = self.strays.get_mut(&id).expect("has an order");
            if let Err(e) = done {
                s.answer(Err(format!("{e:#}")));
                return Ok(());
            }
            // Their rows went, if that changed where the orb is.
            for m in rows.iter().filter(|_| at != orb.location) {
                self.over(m.id, "`orbd orb locate` settled meanwhile where the orb is");
            }
            let s = self.strays.get_mut(&id).expect("has an order");
            // Until it is usable there.
            s.problem = next
                .as_ref()
                .map(|_| format!("{} has yet to take it over", name(&at)));
        }
        let s = self.strays.get_mut(&id).expect("has an order");
        match next {
            Some((mid, step)) => {
                if let Some(o) = &mut s.order {
                    (o.sent, o.said) = (true, all);
                }
                self.tell(orb, &at, mid, step);
            }
            None => {
                s.answer(Ok(format!("the orb is on {}. {all}", name(&at))));
                self.evaluate_orb(orb).await;
            }
        }
        Ok(())
    }

    /// The backup store was told where the orb will be: an operator's order goes on.
    pub(super) async fn place_said(&mut self, orb: OrbId, said: Said) -> Result<()> {
        let order = self.strays.get_mut(&orb).and_then(|s| s.order.as_mut());
        if let Some(o) = order.filter(|o| o.asked_store) {
            o.said_there = Some(said);
        }
        self.resolve_stray(orb).await
    }

    /// The orb's own agent has taken commands for it that this database does not know, or
    /// of which it knows the number alone (an agent about to restart said no more).
    pub(super) async fn catch_up(&self, orb: &OrbRecord, h: &Held) -> Result<()> {
        let (issued, said) = (orb.last_issued_generation, h.generation);
        if said <= issued {
            let id = orb.id;
            let told = said <= orb.observation.generation;
            // An open command's outcome will tell.
            let open = move |c: &mut _| Ok(store::open_command(c, id)?.is_some());
            if told || self.db.call(open).await? {
                return Ok(());
            }
        }
        if sane_generation(issued, said).is_none() {
            tracing::error!(orb = %orb.id, agent = %name(&orb.location), recorded = issued, generation = said, "an orb's agent says that it took far more commands than were ever issued; ignored");
            return Ok(());
        }
        let (id, at, h) = (orb.id, orb.location.clone(), h.clone());
        tracing::warn!(orb = %id, recorded = issued, generation = said, "an orb's agent is ahead of this database");
        self.db
            .call(move |c| moves::adopt(c, id, &at, said, h.state.as_ref(), unix_ms_now()))
            .await
    }

    /// An agent connected, went away or was removed: what it said may no longer hold.
    pub(super) async fn strays_host_changed(&mut self, at: &Location) {
        let ids: Vec<OrbId> = self.strays.keys().copied().collect();
        for id in ids {
            let orb = match self.db.call(move |c| store::get_orb(c, id)).await {
                Ok(Some(o)) => o,
                _ => continue,
            };
            let gone = self.reach(at, &orb) != Reach::Here;
            if let Some(s) = self.strays.get_mut(&id) {
                // The doubt about an orb outlives its agent's session.
                if gone && s.order.as_ref().is_some_and(|o| o.at == *at) {
                    s.answer(Err(format!("{} disconnected", name(at))));
                }
                if gone && *at != orb.location {
                    s.held.remove(at);
                } else if let Some(h) = s.held.get_mut(at) {
                    h.checked = false;
                }
                (s.sent, s.wait) = (None, RESEND);
            }
            self.try_resolve(id).await;
        }
    }

    pub(super) async fn tick_strays(&mut self) {
        let mut due = Vec::new();
        for (id, s) in &mut self.strays {
            if let Some(o) = s.order.take_if(|o| o.since.elapsed() > ORDER_TIMEOUT) {
                let m = format!("{} did not do it in time; try again", name(&o.at));
                let _ = o.reply.send(Err(GrpcStatus::unavailable(m)));
            }
            if s.order.is_some() || s.sent.is_none_or(|t| t.elapsed() >= s.wait) {
                due.push(*id);
            }
        }
        for id in due {
            self.try_resolve(id).await;
        }
    }

    async fn try_resolve(&mut self, id: OrbId) {
        if let Err(e) = self.resolve_stray(id).await {
            tracing::error!(orb = %id, error = %format!("{e:#}"), "settling what an agent has of an orb");
            if let Some(s) = self.strays.get_mut(&id) {
                s.error = Some(format!("{e:#}"));
                (s.sent, s.wait) = (Some(Instant::now()), (s.wait * 2).min(RESEND_MAX));
            }
        }
    }

    /// `orbd orb locate` and `orbd orb delete-copy`: asks the agents, now, what they have of
    /// the orb, then does it or says why not.
    pub(super) async fn order_copy(
        &mut self,
        orb: OrbRecord,
        agent: AgentId,
        delete: bool,
        force: bool,
        reply: moves::MoveReply,
    ) -> Result<()> {
        let id = orb.id;
        let target = &orb.spec.template.target;
        let mut hosts: Vec<_> = self
            .backends
            .get(orb.location.backend_id())
            .map(|b| b.move_hosts(target))
            .unwrap_or_default()
            .into_iter()
            .map(|(at, h)| (at, Reach::of(&h)))
            .collect();
        hosts.sort_by_key(|(at, _)| name(at));
        let at = peer_of(&orb.location, agent.as_str());
        let host = at.and_then(|at| hosts.iter().find(|(l, _)| *l == at).cloned());
        let (moving, busy) = self.db.call(move |c| in_use(c, id)).await?;
        let rows = self.db.call(move |c| moves::moves_of(c, id)).await?;
        let newer = self.db.call(move |c| backup::newer(c, id)).await?;
        let s = self.strays.get(&id);
        let no = |m: String| Err(GrpcStatus::failed_precondition(m));
        let checked = match host {
            None => Err(GrpcStatus::not_found(format!("no agent {agent}"))),
            Some((_, r)) if r != Reach::Here => Err(GrpcStatus::unavailable(format!(
                "{agent} is not connected, or cannot move orbs of this type"
            ))),
            _ if moving => no("a move of the orb is not finished (`orbd orb show`)".into()),
            _ if busy => no("the orb has a job".into()),
            _ if s.is_some_and(|s| s.order.is_some()) => no("already asked".into()),
            Some((at, _)) if delete && at == orb.location => no(format!(
                "the orb is on {agent}: that is no copy (`orbd orb delete` deletes the orb)"
            )),
            _ if delete && self.reach(&orb.location, &orb) != Reach::Here => {
                Err(GrpcStatus::unavailable(format!(
                    "{} is not connected to confirm that it has the orb",
                    name(&orb.location)
                )))
            }
            _ if delete && s.is_some_and(|s| s.problem.is_some()) => {
                let why = s.and_then(|s| s.problem.as_deref()).unwrap_or_default();
                no(format!("it is not certain where the orb is: {why}"))
            }
            Some((at, _)) => Ok(at),
        };
        let at = match checked {
            Ok(at) => at,
            Err(status) => {
                let _ = reply.send(Err(status));
                return Ok(());
            }
        };
        if delete {
            hosts.retain(|(l, _)| *l == orb.location || *l == at);
        }
        let s = self.strays.entry(id).or_default();
        for h in s.held.values_mut() {
            h.checked = false;
        }
        // About the move the copy says it is there by, if any: did the orb arrive by that?
        // Not one with a row here: its answers go to that.
        let query = s
            .held
            .get(&at)
            .and_then(|h| h.move_id)
            .filter(|id| rows.iter().all(|m| m.id != *id))
            .unwrap_or_else(MoveId::generate);
        s.sent = None;
        let ask: Vec<Location> = hosts
            .iter()
            .filter(|(_, r)| *r == Reach::Here)
            .map(|(l, _)| l.clone())
            .collect();
        s.order = Some(Order {
            moved: rows
                .iter()
                .any(|m| m.phase == Phase::Releasing && m.source == at),
            at,
            wish: if delete { Wish::Delete } else { Wish::Locate },
            force,
            since: Instant::now(),
            hosts,
            newer: newer.map(|n| n.agent),
            asked_store: false,
            said_there: None,
            sent: false,
            said: String::new(),
            reply,
        });
        for l in ask {
            self.order(query, &orb, &l, MoveStep::Query);
        }
        Ok(())
    }

    /// The copies of an orb outside its location, for operators.
    pub(super) fn copies(s: &Stray, location: &Location) -> Vec<pb::OrbCopy> {
        let mut out: Vec<_> = s
            .held
            .iter()
            .filter(|(at, h)| {
                let none = matches!(
                    h.holding,
                    Holding::Nothing | Holding::Deleted | Holding::Released
                );
                *at != location && !none
            })
            .map(|(at, h)| pb::OrbCopy {
                agent_id: name(at),
                what: h.says(),
                stray: !matches!(h.holding, Holding::Partial | Holding::Staged),
            })
            .collect();
        out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        out
    }
}

/// Whether what the orb's agent said is to be remembered while a move is under way.
fn own_counts(h: Option<&Held>) -> bool {
    h.is_some_and(|h| {
        !matches!(
            h.holding,
            Holding::Orb | Holding::Deleted | Holding::Nothing
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Holding::*;

    fn at(agent: &str) -> Location {
        Location::Fleet {
            backend_id: BackendId::new("fleet"),
            agent_id: AgentId::new(agent),
        }
    }

    /// What an agent says having looked, after `generation` commands.
    fn has(holding: Holding, generation: u64, peer: &str) -> Held {
        Held {
            generation,
            peer: peer.into(),
            checked: true,
            ..Held::new(holding)
        }
    }

    fn order(on: &str, force: bool, hosts: &[(&str, Reach)]) -> Order {
        Order {
            at: at(on),
            wish: Wish::Locate,
            force,
            moved: false,
            since: Instant::now(),
            hosts: hosts.iter().map(|(a, r)| (at(a), *r)).collect(),
            newer: None,
            asked_store: false,
            said_there: None,
            sent: false,
            said: String::new(),
            reply: tokio::sync::oneshot::channel().0,
        }
    }

    fn answers(all: &[(&str, Held)]) -> Answers {
        all.iter().map(|(a, h)| (at(a), h.clone())).collect()
    }

    #[test]
    fn only_what_the_orbs_agent_lacks_is_a_doubt() {
        let of = |h, exists| doubt(&at("a"), &has(h, 5, "b"), &[], exists).is_some();
        for fine in [Orb, Deleted] {
            assert!(!of(fine, true));
        }
        for bad in [Fenced, Released, Partial, Staged, Unclear, NoDisk, Nothing] {
            assert!(of(bad, true), "{bad:?}");
        }
        assert!(!of(Nothing, false), "never started");
        let why = doubt(&at("a"), &has(Released, 5, "b"), &[], true).unwrap();
        for part in ["a moved the orb to b", "orbd orb locate"] {
            assert!(why.contains(part), "{why}");
        }
    }

    /// Where the orb is said to be must have it; what may be lost by that takes --force, and
    /// nothing makes two agents run it.
    #[test]
    fn an_orb_is_located_with_care() {
        let all = [("a", Reach::Here), ("b", Reach::Here)];
        let try_it = |force, hosts: &[(&str, Reach)], said: &[(&str, Held)]| {
            locate(&at("a"), 5, &order("b", force, hosts), &answers(said))
        };
        let gone = ("a", has(Released, 5, "b"));
        let said = try_it(false, &all, &[gone.clone(), ("b", has(Orb, 9, "a"))]).unwrap();
        assert!(said.contains("a moved the orb to b") && said.contains("b has the orb"));
        for h in [Fenced, Staged] {
            assert!(try_it(false, &all, &[gone.clone(), ("b", has(h, 5, "a"))]).is_ok());
        }
        // Whatever is forced: it has nothing, was not looked at, or cannot be used.
        let mut unchecked = has(Orb, 9, "a");
        unchecked.checked = false;
        for h in [
            has(Nothing, 0, ""),
            has(Partial, 5, "a"),
            has(Unclear, 5, "a"),
            has(Released, 5, "a"),
            has(Orb, u64::MAX, "a"),
            unchecked,
        ] {
            assert!(try_it(true, &all, &[gone.clone(), ("b", h)]).is_err());
        }
        let b = ("b", has(Orb, 5, "a"));
        let mut runs = has(Orb, 4, "");
        runs.state = Some(OrbState::known(StableOrbState::Running));
        let e = try_it(true, &all, &[("a", runs), b.clone()]).unwrap_err();
        assert!(e.contains("a runs the orb now"), "{e}");
        // Only by force.
        let away = [("a", Reach::Away), ("b", Reach::Here)];
        let old = [all[0], all[1], ("c", Reach::Old)];
        let removed = [("a", Reach::Removed), ("b", Reach::Here)];
        for (hosts, said, why) in [
            (
                &all[..],
                vec![("a", has(Fenced, 6, "b")), b.clone()],
                "a newer copy",
            ),
            (&all, vec![("a", has(Orb, 5, "")), b.clone()], "as recorded"),
            (&all, vec![b.clone()], "cannot be asked"),
            (&away, vec![b.clone()], "cannot be asked"),
            (
                &old,
                vec![gone.clone(), b.clone()],
                "c runs an orbd too old to say",
            ),
            (&removed, vec![b.clone()], "cannot be asked"),
        ] {
            let e = try_it(false, hosts, &said).unwrap_err();
            assert!(e.contains(why) && e.contains("--force"), "{e}");
            assert!(try_it(true, hosts, &said).is_ok());
        }
    }

    /// Without a word from it, the agent that an orb went to may have it, whatever it runs now.
    #[test]
    fn an_agent_that_did_not_say_may_have_the_orb() {
        for reach in [Reach::Here, Reach::Away, Reach::Old, Reach::Unfit] {
            assert!(unsaid(reach, true).is_some(), "{reach:?}");
            assert_eq!(unsaid(reach, false).is_none(), reach == Reach::Unfit);
        }
        assert!(unsaid(Reach::Removed, true).is_none());
    }

    /// An agent that has no use for such orbs counts only if it has listed this one.
    #[test]
    fn agents_of_another_kind_do_not_count() {
        let hosts = [("a", Reach::Here), ("b", Reach::Here), ("c", Reach::Unfit)];
        let mut said = vec![("a", has(Released, 5, "b")), ("b", has(Orb, 5, "a"))];
        let try_it =
            |said: &[(&str, Held)]| locate(&at("a"), 5, &order("b", false, &hosts), &answers(said));
        let all = try_it(&said).unwrap();
        assert!(!all.contains("\n  c "), "{all}");
        said.push(("c", Held::new(Orb)));
        let e = try_it(&said).unwrap_err();
        assert!(e.contains("c does not run orbs of this type now"), "{e}");

        let host = |connected, runs, moves: bool| MoveHost {
            restores: moves,
            removed: false,
            pool: None,
            connected,
            runs,
            support: moves.then(|| MoveSupport {
                format: 1,
                restore_identity: String::new(),
            }),
        };
        for (h, reach) in [
            (host(true, Some(true), true), Reach::Here),
            (host(true, Some(true), false), Reach::Old),
            (host(true, Some(false), false), Reach::Unfit),
            (host(false, Some(false), false), Reach::Away),
            (host(false, Some(true), true), Reach::Away),
            (host(false, None, false), Reach::Away),
        ] {
            assert_eq!(Reach::of(&h), reach, "{h:?}");
        }
    }

    /// A copy goes only once the orb's agent has said that it has the orb, no older than it.
    #[test]
    fn a_copy_is_deleted_with_care() {
        let try_it = |force, moved, own: Held, copy: Held| {
            let mut o = order("b", force, &[]);
            o.moved = moved;
            delete(&at("a"), &o, &answers(&[("a", own), ("b", copy)]))
        };
        let own = has(Orb, 5, "");
        assert!(try_it(false, false, own.clone(), has(Orb, 5, "")).is_err());
        assert!(try_it(true, false, own.clone(), has(Orb, 5, "")).is_ok());
        assert!(try_it(false, true, own.clone(), has(Orb, 5, "")).is_ok());
        // The two name each other and the move.
        let mut took = own.clone();
        took.took = true;
        assert!(try_it(false, false, took.clone(), has(Fenced, 5, "a")).is_ok());
        assert!(try_it(false, false, took, has(Fenced, 5, "c")).is_err());
        assert!(try_it(false, false, own.clone(), has(Fenced, 5, "a")).is_err());
        // Never, whatever is forced.
        let mut unchecked = own.clone();
        unchecked.checked = false;
        assert!(try_it(true, true, own.clone(), has(Orb, 6, "")).is_err());
        assert!(try_it(true, true, own, unchecked.clone()).is_err());
        assert!(try_it(true, true, unchecked, has(Orb, 5, "")).is_err());
        for h in [Fenced, Released, Partial, Staged, Unclear, NoDisk, Nothing] {
            assert!(try_it(true, true, has(h, 5, ""), has(Orb, 5, "")).is_err());
        }
    }
}
