//! `orbd agent drain`: a closed agent is emptied. Orbs that run move to others (`super::errand`),
//! those at rest go to the store, and then the agent's copies go (`super::freeing`), which has the
//! store show each orb whole first. An agent without orbs and copies, that gets none as it is
//! closed, has nothing that could wake there. That is what "empty" means, and only this process,
//! where all that is decided, says it.
//!
//! Nothing is recorded. The command asks for one step after the other, also after a restart.
//! What is on its way to the agent is waited for, not ended: a message may wait for it.

use super::core::{Core, state_label};
use super::errand::{at_rest, runs};
use super::hosts::name;
use super::pull::{Latest, asleep};
use super::removal::with_copy;
use super::store;
use super::turns::{Host, Is};
use crate::backend::fleet::backup::{Doubt, doubt};
use crate::model::*;
use anyhow::Result;
use orbd_proto::control::v1 as pb;
use std::collections::{HashMap, HashSet};

/// What an orb still waits for, or why it stays.
type Left = std::result::Result<String, String>;

struct Orb {
    orb: OrbRecord,
    deleting: bool,
    /// A command of it is under way, or a job waits for it.
    busy: bool,
    /// The agent has a copy of it, and what speaks against deleting that.
    copy: Option<Option<Doubt>>,
    /// The agent was sent a command of it.
    sent: bool,
}

fn orbs(c: &mut rusqlite::Connection, at: &Location) -> Result<Vec<Orb>> {
    let copies: HashSet<_> = with_copy(c, &name(at))?.iter().map(|o| o.id).collect();
    let mut out = Vec::new();
    for (orb, _, deleting) in store::live_orbs_created(c)? {
        let open = store::open_command(c, orb.id)?;
        let copy = copies.contains(&orb.id).then(|| doubt(c, orb.id));
        out.push(Orb {
            deleting,
            busy: open.is_some() || store::has_job(c, &orb)?,
            copy: copy.transpose()?,
            sent: open.is_some_and(|cmd| cmd.location == *at),
            orb,
        });
    }
    Ok(out)
}

const NO_STORE: &str = "orbs leave an agent only through the store, and this coordinator has none \
     (docs/store.md)";

impl Core {
    pub(super) async fn drain(
        &mut self,
        ask: pb::DrainAgentRequest,
    ) -> Result<pb::DrainAgentResponse> {
        let at = self.backends.keys().map(|b| Location::Fleet {
            backend_id: b.clone(),
            agent_id: AgentId::new(&ask.agent_id),
        });
        let Some(at) = at.into_iter().find(|at| self.closed(at).is_some()) else {
            return Ok(pb::DrainAgentResponse::default());
        };
        let its = at.clone();
        let all = self.db.call(move |c| orbs(c, &its)).await?;
        let disk = self.backend_of(&at).and_then(|b| b.orb_disk(&at));
        let disk = disk.unwrap_or_default();
        let entry = |orb: &OrbRecord, left: Left| {
            let (waits, stays) = match left {
                Ok(waits) => (waits, String::new()),
                Err(why) => (String::new(), why),
            };
            pb::DrainOrb {
                amp_orb_id: orb.identity.amp_orb_id.to_string(),
                bytes: disk.get(&orb.id).map_or(0, |d| d.allocated_bytes),
                waits,
                stays,
                r#move: None,
            }
        };
        let alone = |o: &OrbRecord| ask.stay.contains(&o.identity.amp_orb_id.to_string());
        let mut out = pb::DrainAgentResponse {
            closed: true,
            connected: true,
            orbs: Vec::new(),
        };
        let (mut run, mut go, mut elsewhere) = (Vec::new(), Vec::new(), Vec::new());
        let (mut moving, mut until) = (false, HashMap::new());
        for o in &all {
            let id = o.orb.id;
            let on_its_way = self.on_its_way(id);
            let arrives =
                self.fetches_to(id, &at) || self.errands.get(&id).is_some_and(|e| e.to == at);
            if o.orb.location != at && o.copy.is_none() && !o.sent && !arrives {
                elsewhere.push(&o.orb);
                continue;
            }
            let moves = on_its_way.is_some();
            moving |= moves;
            let left = if alone(&o.orb) {
                Ok(String::new())
            } else if let Some(far) = on_its_way {
                Ok(format!("moves {far}"))
            } else if arrives {
                Ok("is being fetched there, for a message".into())
            } else if !self.orb_host(&at, &o.orb).connected {
                out.connected = false;
                Ok("waits: its agent is not connected".into())
            } else if self.hold_jobs.is_some() || self.settling() && !self.listed.contains(&at) {
                Ok("waits: the coordinator has just started".into())
            } else if runs(&o.orb) && o.orb.location == at && !o.deleting {
                run.push(&o.orb);
                continue;
            } else if o.busy {
                Ok("has a job under way".into())
            } else if o.copy.is_some() {
                let left = self.copy_leaves(o, &at, ask.lose_processes).await?;
                if left.is_ok() {
                    until.extend(o.copy.iter().flatten().map(|d| (id, d.why)));
                    go.push(&o.orb);
                    continue;
                }
                left
            } else {
                self.is_stored(o).await?
            };
            // What is on its way first: that is what is said of the whole.
            let n = if moves { 0 } else { out.orbs.len() };
            out.orbs.insert(n, entry(&o.orb, left));
        }
        let ids: Vec<_> = go.iter().map(|o| o.id).collect();
        let mut stay = self.let_go(&ask.agent_id, &ids).await?;
        for o in go {
            let why = stay
                .remove(&o.id)
                .map(|why| format!("its copy there stays: {why}"));
            let goes = "is off it but for a copy, which goes".to_owned();
            let goes = until
                .get(&o.id)
                .map_or(goes.clone(), |d| format!("{goes} later: {d}"));
            out.orbs.push(entry(o, why.map_or(Ok(goes), Err)));
        }
        for o in run {
            let mut e = entry(o, Ok("waits for its turn to move".into()));
            if !moving {
                match self.elsewhere(o, ask.lose_processes, false).await? {
                    Ok((to, other_pool)) => {
                        moving = true;
                        e.r#move = Some(pb::MoveOrbRequest {
                            amp_orb_id: e.amp_orb_id.clone(),
                            to_agent: to.to_string(),
                            lose_processes: ask.lose_processes,
                            change_pool: other_pool,
                        });
                    }
                    Err(why) => e = entry(o, Err(why)),
                }
            }
            out.orbs.push(e);
        }
        for (amp_orb_id, stays) in self.unexplained(&at) {
            if !out.orbs.iter().any(|o| o.amp_orb_id == amp_orb_id) {
                out.orbs.push(pb::DrainOrb {
                    amp_orb_id,
                    stays,
                    ..Default::default()
                });
            }
        }
        if !self.listed.contains(&at) {
            out.connected = false;
        }
        // Last: those in the store that need this agent, though it has no copy of them.
        if out.orbs.iter().all(|o| o.waits.is_empty()) {
            let open = self.backups.as_ref().is_none_or(|b| b.is_ready());
            for o in elsewhere {
                match self.wakes_without(o, &at, ask.lose_processes).await? {
                    Some(Err(why)) => out.orbs.push(entry(o, Err(why))),
                    None if !open && !alone(o) => {
                        out.orbs
                            .push(entry(o, Ok("waits: the store is not open".into())));
                    }
                    // It was not there: nothing of it is lost with this agent.
                    _ => {}
                }
            }
        }
        Ok(out)
    }

    /// An orb on the agent that does not run, and has no job.
    async fn is_stored(&self, o: &Orb) -> Result<Left> {
        let (orb, amp) = (&o.orb, &o.orb.identity.amp_orb_id);
        if o.deleting {
            return Ok(Err(format!(
                "its delete failed: `orbd orb show {amp}` says why"
            )));
        }
        if !at_rest(orb) {
            return Ok(Err(match store::never_started(orb) {
                true => format!(
                    "it never started, and has no work: `orbd orb delete --force {amp}` clears it"
                ),
                false => format!(
                    "it is {}: `orbd orb show {amp}` says why",
                    state_label(&orb.observation.state)
                ),
            }));
        }
        let Some(store) = self.backups.as_ref().filter(|b| b.is_configured()) else {
            return Ok(Err(NO_STORE.into()));
        };
        let stored = Ok("is being stored".into());
        Ok(match self.latest(orb).await? {
            Latest::Yes => store.hurry(orb).map_or(stored, Err),
            Latest::Asked => stored,
            Latest::No(r) => Err(r.message),
        })
    }

    /// Whether the agent's copy of an orb that is in the store, or on another agent, may go.
    async fn copy_leaves(&self, o: &Orb, at: &Location, lose_processes: bool) -> Result<Left> {
        if self.goes(o.orb.id, &name(at)) {
            return Ok(Ok(String::new()));
        }
        if let Some(Some(d)) = &o.copy
            && !d.passes
        {
            return Ok(Err(format!("its copy there stays: {}", d.why)));
        }
        let wakes = self.wakes_without(&o.orb, at, lose_processes).await?;
        let unread = "the store's record of it cannot be read";
        Ok(wakes.unwrap_or(Err(unread.into())))
    }

    /// Where `orb`, which runs, goes from its agent, and whether that is in the pool that its own
    /// overflows into: with its programs if it can, as if it woke from the store. `short_too`:
    /// [`Only::short_too`], if no other can.
    pub(super) async fn elsewhere(
        &self,
        orb: &OrbRecord,
        lose_processes: bool,
        short_too: bool,
    ) -> Result<std::result::Result<(AgentId, bool), String>> {
        let (at, source) = (name(&orb.location), self.orb_host(&orb.location, orb));
        let Some(its) = source.store else {
            let why = format!("{at} does without the store: {}", source.refused);
            return Ok(Err(why));
        };
        let own = self.belongs(orb, source.pool);
        let over = self.overflow_of(orb, own.as_ref());
        let all = self.backend_of(&orb.location);
        let mut all = all.map_or(vec![], |b| b.orb_hosts(&orb.spec.template.target));
        all.retain(|(at, h)| {
            let fits = h.store.as_ref().is_some_and(|s| s.needs == its.needs);
            fits && h.connected && *at != orb.location && self.closed(at).is_none()
        });
        let mut why = "none is there that could go on with its programs".to_owned();
        for keeps in [true, false] {
            for (guest, pool) in [(false, &own), (true, &over)] {
                let these = all.iter().filter(|(_, h)| {
                    let same = h.store.as_ref().is_some_and(|s| s.memory == its.memory);
                    pool.is_some() && h.pool == *pool && same == keeps
                });
                let these: Vec<_> = these.map(|(at, _)| at.clone()).collect();
                if these.is_empty() {
                    continue;
                }
                if !keeps && !lose_processes {
                    why += ". Without its programs it may fit elsewhere: --lose-processes accepts that";
                    break;
                }
                let bytes = self.bytes_to_move(orb, keeps);
                let ask = |short| {
                    self.room_to_fetch(orb, these.clone(), bytes, pool.clone(), guest, short)
                };
                let mut room = ask(false).await?;
                if room.is_err() && short_too {
                    room = ask(true).await?;
                }
                match room {
                    Ok(at) => return Ok(Ok((AgentId::new(name(&at)), guest))),
                    Err(r) => why = r.message,
                }
            }
        }
        Ok(Err(format!("no other agent can take it: {why}")))
    }

    /// Whether `orb`, if it is in the store, can wake as it is without the agent `from`. None: what
    /// the store has of it cannot be read.
    async fn wakes_without(
        &self,
        orb: &OrbRecord,
        from: &Location,
        lose_processes: bool,
    ) -> Result<Option<Left>> {
        let (Some(v), Some(store)) = (orb.location.stored(), &self.backups) else {
            return Ok(Some(Ok(String::new())));
        };
        let Ok(s) = store.stored(orb.id, v).await else {
            return Ok(None);
        };
        let hosts = self.hosts_for(orb, Some(&s), v).await?;
        let (its, others): (Vec<_>, Vec<_>) = hosts.iter().partition(|h| h.at == *from);
        let unsynced = asleep(orb) && s.memory.is_some() && !s.record.synced;
        let here = its.iter().any(|h| h.keeps);
        Ok(Some(wakes(here, &others, unsynced, lose_processes)))
    }
}

/// `here`: the agent that is emptied could wake it as it is. `unsynced`: only its memory is sure to
/// have all of its files. Only `others` that are there and open count: one that is closed may be
/// the next to go.
fn wakes(here: bool, others: &[&Host], unsynced: bool, lose_processes: bool) -> Left {
    let able = |h: &&Host| h.is == Is::Open && h.keeps && (h.fetches || h.copy);
    let boots = others.iter().any(|h| h.fetches && !h.keeps);
    if !here || others.iter().any(able) || boots && !unsynced && lose_processes {
        return Ok(String::new());
    }
    let why = match (boots, unsynced) {
        (false, _) => "run it now",
        (true, true) => {
            "restore its memory, which may hold files that its disk lacks: let it wake and sleep \
             again first"
        }
        (true, false) => {
            "restore its programs. --lose-processes gives them up: it then boots from its disk on \
             its next wake"
        }
    };
    Err(format!(
        "it is in the store, but no other open agent can {why}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_wakes_without_an_agent() {
        let host = |keeps, open: bool| Host {
            at: Location::Fleet {
                backend_id: BackendId::new("fleet"),
                agent_id: AgentId::new("other"),
            },
            is: match open {
                true => Is::Open,
                false => Is::No(String::new()),
            },
            guest: false,
            keeps,
            fetches: open,
            copy: false,
            fetched: false,
            refused: false,
            named: false,
        };
        let (able, lossy, away) = (host(true, true), host(false, true), host(true, false));
        let left = |others: &[&Host], unsynced, lose| wakes(true, others, unsynced, lose);
        assert!(left(&[&lossy, &able], true, false).is_ok());
        // Its programs only on the operator's word, its files never.
        let why = |l: Left| l.unwrap_err();
        assert!(why(left(&[&lossy, &away], false, false)).contains("--lose-processes"));
        assert!(left(&[&lossy], false, true).is_ok());
        assert!(why(left(&[&lossy], true, true)).contains("files"));
        for lose in [false, true] {
            assert!(why(left(&[&away], false, lose)).contains("no other open agent can run it"));
        }
        // A closed one with a copy is no help: it may be drained next.
        let closed = Host {
            is: Is::Closed(String::new()),
            copy: true,
            ..host(true, false)
        };
        assert!(left(&[&closed], false, true).is_err());
        // The agent could not wake it as it is either.
        assert!(wakes(false, &[&lossy], true, false).is_ok());
    }
}
