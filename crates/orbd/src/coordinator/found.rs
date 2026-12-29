//! Orbs that an agent has and this database does not know, or has elsewhere: it is a new
//! coordinator's, or an older copy, or an operator gave the orb up while its agent was away.
//!
//! One that the backup store places on that agent, while this database has an older state of it or
//! none, is taken over by itself, unless the store knows of a use that the agent does not
//! ([`doubt`]). Any other takes an operator's word (`orbd orb locate <orb> --on <agent>`): the
//! agent may have an old copy, and which orbs it has is all it is trusted with. So does what the
//! agent itself calls a copy of what is stored: another may have woken the orb since. Until then,
//! and while the store has a backup of a thread's orb that no agent reported, a spawn for the
//! thread is refused: a new orb would hide the one it has.
//!
//! Nothing here starts or deletes what an agent has: it stays there, and `orbd status` lists it.
//!
//! Nor does a new coordinator make any new orb until an operator says that all hosts are back
//! ([`store::hosts_unconfirmed`]): an orb without a backup is not known before its host is.

use super::core::{Core, Msg, Step, demand, refuse};
use super::hosts::{OrbReply, name};
use super::store::{self, sane_generation};
use super::stored;
use super::types::{Req, Status};
use crate::backend::ObservedOrb;
use crate::backend::fleet::backup;
use crate::backend::fleet::backup::{At, Known, Said, Told};
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use rusqlite::TransactionBehavior;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tonic::Status as GrpcStatus;

pub type Views = Arc<Mutex<Vec<pb::UnknownOrb>>>;

/// What an agent said of an orb that is not known here.
#[derive(Clone, Debug)]
pub(super) struct Unknown {
    pub generation: u64,
    pub state: OrbState,
    /// It only saved the orb for its restart.
    pub saved: bool,
    /// It says that this is only a copy, of this version.
    pub copy: Option<OrbVersion>,
    pub definition: Option<OrbDefinition>,
    /// What this database says of it, if it knows it: its thread, and where it is.
    pub recorded: Option<(AmpOrbId, String)>,
}

fn recorded(orb: &OrbRecord) -> (AmpOrbId, String) {
    let deleted = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
    let place = match (deleted, orb.location.stored()) {
        (true, _) => "as deleted".into(),
        (_, Some(_)) => "in the store".into(),
        _ => format!("on {}", name(&orb.location)),
    };
    (orb.identity.amp_orb_id.clone(), place)
}

/// Why what `at` has may be older than the orb, by its own word and what the store says.
fn doubt(k: Option<&Known>, at: &Location, u: &Unknown) -> Option<String> {
    let Some(k) = k else {
        let (_, place) = u.recorded.as_ref()?;
        return Some(format!("this coordinator has the orb {place}"));
    };
    if k.deleted {
        return Some("the backup store says that the orb was deleted".into());
    }
    if let (Some(copy), Some(last)) = (&u.copy, &k.stored) {
        return match (copy == last, k.used_after) {
            (true, None) => None,
            (true, _) => Some("the orb was used after that was stored".into()),
            _ => Some("the backup store has another state of the orb".into()),
        };
    }
    if k.stored.is_some() && u.generation > k.generation {
        return None; // it was started there from the store, which has yet to hear of it
    }
    if k.home != name(at) {
        return Some(match &*k.home {
            "" if k.stored.is_some() => "an operator had the orb restored after that".into(),
            "" => "what the backup store says of where the orb is cannot be read".into(),
            home => format!("the backup store says that the orb is on {home}"),
        });
    }
    if k.used_after.is_some_and(|g| u.generation <= g) {
        return Some("the orb was used after what that agent knows of".into());
    }
    (u.generation < k.orb.observation.generation)
        .then(|| "the orb's last backup is newer than that".into())
}

/// Whether the store can bring an orb back, and when it said so.
pub(super) type Restorable = (Instant, std::result::Result<bool, String>);

/// How long the store may take to say whether it can bring an orb back, and that counts.
const FRESH: Duration = Duration::from_secs(60);

/// What `--force` does where the store cannot be told of an orb's place first.
pub(super) const SAID_LATER: &str = ". Try again; --force goes ahead, and the store hears of it \
     later: if this coordinator is lost before, a new one may take an old copy elsewhere for the orb";

impl Core {
    /// Has the store say that `orb` is at `at`, then sends `next` what came of it. The
    /// coordinator does not wait for it.
    pub(super) fn say_first(
        &self,
        orb: OrbId,
        generation: u64,
        at: At,
        next: impl FnOnce(Said) -> Msg + Send + 'static,
    ) {
        let (backups, tx) = (self.backups.clone(), self.self_tx.clone());
        tokio::spawn(async move {
            let said = match backups {
                Some(b) => b.will_be(orb, generation, at).await,
                None => Ok(Told::default()),
            };
            let _ = tx.send(next(said)).await;
        });
    }

    /// An operator's delete of an orb whose agent was removed, and so cannot do it: the orb is
    /// forgotten here, unless there is something to bring it back from.
    pub(super) async fn delete_left_behind(&mut self, head: &Req, orb: OrbRecord) -> Result<Step> {
        let (id, amp) = (orb.id, &orb.identity.amp_orb_id);
        let ready = self.backups.clone().filter(|b| b.is_ready());
        let stored = match self.restorable.remove(&id) {
            Some(Some((at, can))) if at.elapsed() < FRESH => can,
            Some(None) => {
                self.restorable.insert(id, None);
                return Ok(Step::Waiting);
            }
            // Asked without the coordinator waiting for it.
            _ => match ready.filter(|b| b.is_configured()) {
                Some(store) => {
                    self.restorable.insert(id, None);
                    let tx = self.self_tx.clone();
                    tokio::spawn(async move {
                        let can = tokio::time::timeout(FRESH, store.restorable(id)).await;
                        let can = can.unwrap_or_else(|_| Err("it does not answer".into()));
                        let orb = Box::new(orb);
                        let _ = tx.send(Msg::Restorable { orb, can }).await;
                    });
                    return Ok(Step::Waiting);
                }
                None => Ok(false),
            },
        };
        let configured = self.backups.as_ref().is_some_and(|b| b.is_configured());
        let has = move |c: &mut _| stored::is_backed_up(c, id);
        let backed_up = !configured && self.db.call(has).await?;
        let deleted = |u: &Unknown| matches!(u.state.last_known(), StableOrbState::Deleted);
        let all = self.unknown_orbs.iter();
        let mut others = all.filter(|((at, o), u)| *o == id && *at != orb.location && !deleted(u));
        let instead = if let Err(why) = &stored {
            Some(format!("the store may have it, and cannot tell now: {why}"))
        } else if stored == Ok(true) {
            Some(format!(
                "it is in the store: `orbd orb restore {amp}` says what would be lost, and brings \
                 it back. If you do not want it, delete it after that"
            ))
        } else if backed_up {
            Some(format!(
                "it has a backup, and the coordinator runs without its store: put `backup:` back \
                 into its configuration, then `orbd orb restore {amp}` brings it back. If you do \
                 not want it, delete it after that"
            ))
        } else if let Some(((at, _), _)) = others.next() {
            let at = name(at);
            Some(format!(
                "{at} says that it has it: `orbd orb locate {amp} --on {at}` has that used"
            ))
        } else if self.backups.as_ref().is_some_and(|b| !b.is_ready()) {
            Some("the store has not been read yet, and may have it: see `orbd status`".into())
        } else {
            None
        };
        let host = name(&orb.location);
        if let Some(instead) = instead {
            let why = format!("its agent {host} was removed, but {instead}");
            let r = refuse(FailureCode::BackendUnavailable, why);
            return self.finish_refused(head, Some(&orb), r).await;
        }
        tracing::warn!(orb = %id, %host, "an operator gives up an orb of a removed agent");
        self.db
            .call(move |c| store::give_up_orb(c, id, None, unix_ms_now()))
            .await?;
        let what = format!("delete: {host} was removed; the orb is forgotten here");
        self.finish_plain(head, Status::Succeeded, &what).await
    }

    /// The agents other than `at` that say they have the orb, and may have it as it is.
    fn others(&self, at: &Location, id: OrbId, k: Option<&Known>) -> Vec<String> {
        let all = self.unknown_orbs.iter();
        let others = all.filter(|((l, o), u)| *o == id && l != at && doubt(k, l, u).is_none());
        others.map(|((l, _), _)| name(l)).collect()
    }

    /// The thread's orbs among those that are not known here.
    fn unknown_of<'a>(
        &'a self,
        amp: &AmpOrbId,
        known: &HashMap<OrbId, Known>,
    ) -> Vec<(&'a Location, OrbId, &'a Unknown)> {
        let all = self.unknown_orbs.iter();
        let ours = all.filter(|((_, id), u)| {
            let said = |d: &OrbDefinition| d.identity.amp_orb_id == *amp;
            known.contains_key(id)
                || u.definition.as_ref().is_some_and(said)
                || u.recorded.as_ref().is_some_and(|(a, _)| a == amp)
        });
        ours.map(|((at, id), u)| (at, *id, u)).collect()
    }

    /// `at` lists `orb` among those it has. If this database has it there, the agent may be ahead of
    /// it. If not, that is no copy of what is in the store, and nothing here explains it.
    pub(super) async fn heard_of(&mut self, at: &Location, o: &ObservedOrb) -> Result<()> {
        let (id, key) = (o.id, (at.clone(), o.id));
        let was = self.unknown_orbs.remove(&key);
        let of = at.clone();
        let (known, copy) = self
            .db
            .call(move |c| Ok((store::get_orb(c, id)?, stored::has_copy(c, id, &of)?)))
            .await?;
        if let Some(rec) = known.as_ref().filter(|r| r.location == *at) {
            // One that was only saved for a restart is what it is once its agent is back.
            let state = (!o.saved).then_some(&o.state);
            return self.catch_up(rec, o.generation, state).await;
        }
        let none = matches!(
            o.state.last_known(),
            StableOrbState::Deleted | StableOrbState::Uncreated
        );
        if !none && (known.is_none() || (!copy && o.copy.is_none())) {
            let u = Unknown {
                generation: o.generation,
                state: o.state.clone(),
                saved: o.saved,
                copy: o.copy.clone(),
                definition: was.and_then(|u| u.definition),
                recorded: known.as_ref().map(recorded),
            };
            self.unknown_orbs.insert(key, u);
        }
        Ok(())
    }

    /// The orb's own agent took commands for it that this database does not know, or of which it
    /// knows the number alone (`state`: None, as an agent about to restart said no more).
    pub(super) async fn catch_up(
        &self,
        orb: &OrbRecord,
        said: u64,
        state: Option<&OrbState>,
    ) -> Result<()> {
        let (id, issued) = (orb.id, orb.last_issued_generation);
        if said <= issued {
            let told = said <= orb.observation.generation;
            // An open command's outcome will tell.
            let open = move |c: &mut _| Ok(store::open_command(c, id)?.is_some());
            if told || self.db.call(open).await? {
                return Ok(());
            }
        }
        if sane_generation(issued, said).is_none() {
            tracing::error!(orb = %id, agent = %name(&orb.location), recorded = issued, generation = said, "an orb's agent says that it took far more commands than were ever issued; ignored");
            return Ok(());
        }
        tracing::warn!(orb = %id, recorded = issued, generation = said, "an orb's agent is ahead of this database");
        let state = state.cloned();
        self.db
            .call(move |c| store::catch_up(c, id, said, state.as_ref(), unix_ms_now()))
            .await
    }

    /// What `at` has that nothing here explains: each orb's name, and a line on it.
    pub(super) fn unexplained(&self, at: &Location) -> Vec<(String, String)> {
        let all = self.unknown_orbs.iter().filter(|((l, _), _)| l == at);
        let mut out: Vec<_> = all
            .map(|((_, id), u)| match &u.recorded {
                None => (
                    id.to_string(),
                    "it has this orb, which is not known in this database".to_owned(),
                ),
                Some((amp, place)) => (
                    amp.to_string(),
                    format!(
                        "it has this orb, which this database has {place}. `orbd orb locate {amp} \
                         --on {}` takes it from there",
                        name(at)
                    ),
                ),
            })
            .collect();
        out.sort();
        out
    }

    /// What this database says of these orbs may have changed since they were heard of.
    async fn look_again(&mut self) -> Result<()> {
        let keys: Vec<_> = self.unknown_orbs.keys().cloned().collect();
        let now = self.db.call(move |c| {
            let mut out = Vec::new();
            for (at, id) in keys {
                let rec = store::get_orb(c, id)?;
                let here = rec.as_ref().is_some_and(|r| r.location == at);
                let copy = rec.is_some() && stored::has_copy(c, id, &at)?;
                out.push(((at, id), here || copy, rec.as_ref().map(recorded)));
            }
            Ok(out)
        });
        for (key, explained, recorded) in now.await? {
            if explained {
                self.unknown_orbs.remove(&key);
            } else if let Some(u) = self.unknown_orbs.get_mut(&key) {
                u.recorded = recorded;
            }
        }
        Ok(())
    }

    /// Takes over the orbs that the store's records place where they are, and tells the
    /// operators' API of the others.
    pub(super) async fn take_over_found(&mut self) -> Result<()> {
        if self.unknown_orbs.is_empty() {
            self.unknown_views
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            return Ok(());
        }
        self.look_again().await?;
        let known = self.db.call(|c| backup::unknown(c, None)).await?;
        let mut due = Vec::new();
        for ((at, id), u) in &self.unknown_orbs {
            let Some(k) = known.get(id) else { continue };
            let sure = doubt(Some(k), at, u).is_none() && self.others(at, *id, Some(k)).is_empty();
            if !u.saved && u.copy.is_none() && sure {
                due.push((at.clone(), k.orb.clone()));
            }
        }
        for (at, orb) in due {
            if let Err(why) = self.take_over(&at, orb).await? {
                tracing::debug!(%why, "an orb is not taken over");
            }
        }
        let left = self.unknown_orbs.iter().map(|((at, id), u)| {
            let said = u.definition.as_ref().map(|d| &d.identity);
            let amp = known.get(id).map(|k| &k.orb.identity).or(said);
            let (amp, recorded) = match &u.recorded {
                Some((amp, place)) => (Some(amp), place.clone()),
                None => (amp.map(|i| &i.amp_orb_id), String::new()),
            };
            pb::UnknownOrb {
                agent_id: name(at),
                orb_id: id.to_string(),
                amp_orb_id: amp.map_or_else(String::new, AmpOrbId::to_string),
                recorded,
            }
        });
        let mut left: Vec<_> = left.collect();
        left.sort_by(|a, b| (&a.agent_id, &a.amp_orb_id).cmp(&(&b.agent_id, &b.amp_orb_id)));
        *self.unknown_views.lock().unwrap_or_else(|e| e.into_inner()) = left;
        Ok(())
    }

    /// Records `orb` as what `at` says it is there.
    async fn take_over(
        &mut self,
        at: &Location,
        mut orb: OrbRecord,
    ) -> Result<std::result::Result<(), String>> {
        let (id, amp) = (orb.id, orb.identity.amp_orb_id.clone());
        let Some(u) = self.unknown_orbs.get(&(at.clone(), id)).cloned() else {
            return Ok(Err(format!("{} does not say that it has it", name(at))));
        };
        let Some(said) = sane_generation(orb.last_issued_generation, u.generation) else {
            return Ok(Err("it took far more commands than were ever issued".into()));
        };
        let now = unix_ms_now();
        orb.last_issued_generation = orb.last_issued_generation.max(said);
        let was = &orb.observation;
        if orb.location != *at || was.generation != said || was.state != u.state {
            orb.observation = VersionedObservation {
                state: u.state,
                generation: said,
                observed_at_unix_ms: now,
            };
        }
        orb.location = match &u.copy {
            Some(v) => Location::Stored {
                backend_id: at.backend_id().clone(),
                version: v.clone(),
            },
            None => at.clone(),
        };
        let (copy, from) = (u.copy.clone(), at.clone());
        let need = demand(&self.policy, &orb.spec.template);
        let was_at = self
            .db
            .call(move |c| Ok(store::get_orb(c, id)?.map(|o| o.location)))
            .await?;
        let taken = self
            .db
            .call(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                if crate::backend::fleet::is_removed(&tx, &from)? {
                    return Ok(Err(format!("{} was removed meanwhile", name(&from))));
                }
                if let Err(why) = store::adopt(&tx, &orb, now)? {
                    return Ok(Err(why));
                }
                if let Some(v) = &copy {
                    stored::add_copy(&tx, orb.id, &from, v)?;
                }
                if *orb.observation.state.last_known() == StableOrbState::Running {
                    store::reserve_running(&tx, orb.id, need)?;
                }
                if copy.is_none() {
                    backup::used_elsewhere(&tx, orb.id, said, now)?;
                }
                tx.commit()?;
                Ok(Ok(()))
            })
            .await?;
        if taken.is_ok() {
            tracing::warn!(orb = %id, amp_orb_id = %amp, agent = %name(at), "took over an orb that this database did not know");
            self.unknown_views
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|u| u.orb_id != id.to_string());
            // What others have of it is a copy.
            let mut copies = Vec::new();
            self.unknown_orbs.retain(|(l, o), u| {
                if *o == id && l != at {
                    copies.push((
                        l.clone(),
                        ObservedOrb {
                            id,
                            generation: u.generation,
                            state: u.state.clone(),
                            saved: u.saved,
                            copy: u.copy.clone(),
                        },
                    ));
                }
                *o != id
            });
            for (l, o) in copies {
                self.heard_of(&l, &o).await?;
            }
            // What the one before has is now what nothing explains.
            if let Some(l) = was_at.filter(|l| l != at && matches!(l, Location::Fleet { .. })) {
                self.reconcile_location(l, Duration::ZERO);
            }
        }
        Ok(taken)
    }

    /// An operator says that `agent` has the thread's orb.
    pub(super) async fn locate(
        &mut self,
        amp: &AmpOrbId,
        agent: &AgentId,
        force: bool,
        said: Option<Said>,
        reply: OrbReply,
    ) -> Result<()> {
        let no = |reply: OrbReply, why| {
            let _ = reply.send(Err(GrpcStatus::failed_precondition(why)));
            Ok(())
        };
        let thread = amp.as_str().to_owned();
        let known = self
            .db
            .call(move |c| backup::unknown(c, Some(&thread)))
            .await?;
        let mut found = Vec::new();
        for (at, id, u) in self.unknown_of(amp, &known) {
            if name(at) != agent.as_str() {
                continue;
            }
            let k = known.get(&id);
            let others = self.others(at, id, k).join(", ");
            let why = match others.is_empty() {
                true => doubt(k, at, u),
                false => Some(format!("{others} has it too, by what is said there")),
            };
            if let Some(why) = why.filter(|_| !force) {
                let why = format!(
                    "{agent} may have an old copy: {why}. Connect every host that may have the \
                     orb first; --force takes the one on {agent}"
                );
                return no(reply, why);
            }
            let there = match &u.copy {
                Some(v) => At::Store(v.clone()),
                None => At::Agent(agent.to_string()),
            };
            if let Some(k) = k {
                found.push((at.clone(), k.orb.clone(), u.generation, there));
            } else if u.recorded.is_some() {
                let Some(orb) = self.db.call(move |c| store::get_orb(c, id)).await? else {
                    continue;
                };
                // Two would run it.
                let runs = *orb.observation.state.last_known() == StableOrbState::Running;
                if runs && self.orb_host(&orb.location, &orb).connected {
                    let on = name(&orb.location);
                    let why = format!("{amp} runs on {on}: `orbd orb pause {amp}` it there first");
                    return no(reply, why);
                }
                found.push((at.clone(), orb, u.generation, there));
            } else if let Some(d) = &u.definition {
                let orb = OrbRecord {
                    id: d.id,
                    identity: d.identity.clone(),
                    offering_id: d.offering_id.clone(),
                    spec: d.spec.clone(),
                    spec_digest: d.spec_digest.clone(),
                    location: at.clone(),
                    last_issued_generation: 0,
                    observation: VersionedObservation {
                        state: u.state.clone(),
                        generation: 0,
                        observed_at_unix_ms: 0,
                    },
                };
                found.push((at.clone(), orb, u.generation, there));
            }
        }
        // Or it is recorded there already, and the store has a later word of it.
        let recorded = match found.is_empty() {
            true => self.recorded_on(amp, agent).await?,
            false => None,
        };
        let mut known_there = false;
        if let Some(orb) = recorded {
            let later = match &self.backups {
                Some(store) => store.later(&orb).await?,
                None => None,
            };
            if let Some(why) = later.as_ref().filter(|_| !force) {
                let why = format!(
                    "the store has {why}: {agent} may have an old copy. --force goes on with that"
                );
                return no(reply, why);
            }
            if later.is_some() || said.is_some() {
                known_there = true;
                let there = At::Agent(agent.to_string());
                let generation = orb.last_issued_generation;
                found.push((orb.location.clone(), orb, generation, there));
            }
        }
        let Some((at, orb, generation, there)) = found.pop().filter(|_| found.is_empty()) else {
            let why = match found.is_empty() {
                true => {
                    format!("{agent} does not say that it has an orb of {amp} besides those known")
                }
                false => format!("{agent} has several orbs of {amp}"),
            };
            return no(reply, why);
        };
        let stores = self.backups.as_ref().is_some_and(|b| b.is_configured());
        match &said {
            // The store hears of it first, and then this is asked again.
            None => {
                let (amp_orb_id, agent) = (amp.clone(), agent.clone());
                self.say_first(orb.id, generation, there, move |said| Msg::Locate {
                    amp_orb_id,
                    agent,
                    force,
                    said: Some(said),
                    reply,
                });
                return Ok(());
            }
            // Without a store none is told, unless there is one later: then of this too.
            Some(Err(why)) if !force && stores => {
                return no(reply, why.clone() + SAID_LATER);
            }
            Some(_) => {}
        }
        let (id, told) = (orb.id, matches!(said, Some(Ok(_))));
        let taken = match known_there {
            true => Ok(()),
            false => self.take_over(&at, orb).await?,
        };
        if !told && taken.is_ok() {
            self.db.call(move |c| backup::overrule(c, id)).await?;
        }
        let taken = taken.map(|()| format!("{amp} is on {agent}: taken over from there"));
        let _ = reply.send(taken.map_err(GrpcStatus::failed_precondition));
        Ok(())
    }

    /// The thread's orb, if this database has it on `agent`.
    async fn recorded_on(&self, amp: &AmpOrbId, agent: &AgentId) -> Result<Option<OrbRecord>> {
        let Ok(orb) = self.orb_named(amp).await? else {
            return Ok(None);
        };
        let gone = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
        Ok(Some(orb).filter(|o| !gone && name(&o.location) == agent.as_str()))
    }

    /// The orb that the thread has somewhere, though this database knows none, and the way to
    /// it.
    pub(super) async fn found_of(&self, amp: &AmpOrbId) -> Result<Option<String>> {
        let thread = amp.as_str().to_owned();
        let (known, unconfirmed) = self
            .db
            .call(move |c| {
                let known = backup::unknown(c, Some(&thread))?;
                Ok((known, store::hosts_unconfirmed(c)?.is_some()))
            })
            .await?;
        let mut found = Vec::new();
        for (at, id, u) in self.unknown_of(amp, &known) {
            let k = known.get(&id);
            if !k.is_some_and(|k| k.deleted) {
                found.push((doubt(k, at, u), u.copy.is_some(), name(at)));
            }
        }
        // First those that may well be the orb.
        found.sort();
        match found.into_iter().next() {
            Some((None, true, at)) => {
                return Ok(Some(format!(
                    "{at} has this thread's orb as it was once stored. If no other agent has used \
                     it since, `orbd orb locate {amp} --on {at}` takes it over"
                )));
            }
            Some((None, false, at)) => {
                return Ok(Some(format!(
                    "{at} has an orb of this thread, which this coordinator does not know: \
                     `orbd orb locate {amp} --on {at}` takes it over"
                )));
            }
            Some((Some(why), _, at)) => {
                return Ok(Some(format!(
                    "{at} has an orb of this thread, but it may be an old copy: {why}. Connect \
                     every host that may have the orb; `orbd orb locate {amp} --on <agent>` takes \
                     one over"
                )));
            }
            None => {}
        }
        if let Some(k) = known.values().find(|k| !k.deleted) {
            let ago = crate::cli::age(unix_ms_now().saturating_sub(k.rest_ms));
            if k.home.is_empty() && k.stored.is_some() {
                return Ok(Some(format!(
                    "the thread's orb is in the store as it was {ago} ago, which this \
                     coordinator's database, an old one, does not know. `orbd orb restore {amp}` \
                     brings it back, or let the thread start over (`orbd orb delete --force \
                     {amp}`)"
                )));
            }
            return Ok(Some(format!(
                "the thread's orb was on {}, which does not say now that it has it. Connect that \
                 agent, or bring the orb back from its backup, made {ago} ago (`orbd orb restore \
                 {amp} --to <agent>`), or let the thread start over (`orbd orb delete --force \
                 {amp}`)",
                if k.home.is_empty() {
                    "an agent whose name cannot be read"
                } else {
                    &k.home
                }
            )));
        }
        let Some(b) = self.backups.as_ref().filter(|b| b.is_configured()) else {
            return Ok(None);
        };
        Ok(unconfirmed.then(|| match b.is_ready() {
            false => "this coordinator is new, and has yet to read in the backup store which orbs \
                 there are (see `orbd status`)"
                .into(),
            true => "this coordinator is new, and the thread may have an orb on a host that is \
                 not back yet: there are no new orbs until an operator says that all are \
                 (`orbd agent confirm-hosts`)"
                .into(),
        }))
    }

    /// For an operator who named an orb that is not known here.
    pub(super) async fn no_orb(&self, amp: &AmpOrbId) -> Result<String> {
        if let Some(o) = self.given_up(amp).await?.first() {
            let left = super::core::left_on(o.location.backend_id());
            return Ok(format!("{amp} was given up or deleted already. {left}"));
        }
        let found = self.found_of(amp).await?;
        Ok(format!("no orb {amp}") + &found.map_or_else(String::new, |f| format!(": {f}")))
    }

    /// The thread lets go of the orb that only the store knows of: it counts as deleted, there
    /// too.
    pub(super) async fn forget_found(&mut self, amp: &AmpOrbId) -> Result<bool> {
        let (thread, now) = (amp.as_str().to_owned(), unix_ms_now());
        self.db
            .call(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mut any = false;
                for (_, k) in backup::unknown(&tx, Some(&thread))? {
                    let mut orb = k.orb;
                    // Later than what the store says.
                    let last = k.generation.max(orb.last_issued_generation) + 1;
                    orb.last_issued_generation = last;
                    orb.observation.generation = last;
                    orb.observation.state = OrbState::known(StableOrbState::Deleted);
                    orb.observation.observed_at_unix_ms = now;
                    if !k.deleted {
                        store::adopt(&tx, &orb, now)?.map_err(anyhow::Error::msg)?;
                        store::retire_orb(&tx, orb.id)?;
                        any = true;
                    }
                }
                tx.commit()?;
                Ok(any)
            })
            .await
    }
}
