//! Bringing an orb back from its last backup (`orbd orb restore`).
//!
//! It is a move ([`super::moves`]) whose source is the store: a row that starts at
//! `copying`, with one in `restores`. The target fetches the orb from the store, keeps it
//! aside until it is whole and durable, and only the commit makes it the orb. Nothing is
//! asked of the agent the orb was on, so before anything begins it must be certain that no
//! agent still has the orb:
//!
//! * the orb's agent was removed (`orbd agent remove`), or says that it has nothing of the
//!   orb. That it is not connected says nothing: the orb may be running there;
//! * where this coordinator does not know that agent, as a new one that found the backup in
//!   the store, an operator says that it is off (`--old-host-off`);
//! * no other connected agent says that it has the orb;
//! * one that says that it gave the orb to another agent leads to that one, which must have
//!   answered too, or be removed, or be off by an operator's word. This database may be from
//!   before that move.
//!
//! What the orb did after the backup is lost, and only if an operator says so
//! (`--lose-changes`). What the store says of that counts whatever is known here, and so does
//! a later record that cannot be read. A new coordinator asks for that always: the store says
//! when an orb was used after its backup, but not that it was not. A deleted orb comes back
//! only if asked for as one (`--deleted`).
//!
//! As with a move, no orb goes to a closed agent, nor to another pool unless told to
//! (`--change-pool`).
//!
//! Before the target gets anything, the store says that the orb is there
//! (`backend::fleet::backup`). But for that, until the commit a failure leaves everything as it
//! was. The target goes on through a
//! lost session; a restore that a restart of the coordinator interrupts is given up.

use super::core::Core;
use super::moves::{self, Live, MoveReply, MoveRow, Phase, name};
use super::store;
use crate::backend::fleet::backup::{self, Found, Record};
use crate::model::*;
use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::HashSet;
use std::time::Duration;
use tonic::Status as GrpcStatus;

/// How long the target may go without asking for a piece. It tries for a while itself when
/// the store is away.
pub(super) const STALLED: Duration = Duration::from_secs(30 * 60);
/// The first commands here are newer than any that a coordinator this one does not know may
/// have sent since the backup.
const AHEAD: u64 = 1000;
/// Where a restored orb comes from, in place of an agent's name.
const FROM: &str = "its backup";

/// What an operator restores an orb in spite of.
#[derive(Clone, Copy, Debug, Default)]
pub struct Though {
    pub lose_changes: bool,
    pub old_host_off: bool,
    pub deleted: bool,
    pub change_pool: bool,
}

/// A restore, as an operator asked for it.
pub(super) struct Restore {
    pub record: Record,
    access: StoreAccess,
    used_ms: Option<u64>,
    deleted_ms: Option<u64>,
    later_unreadable: bool,
    to: AgentId,
    though: Though,
    /// Where the orb is by what is known here.
    location: Location,
    /// The last command that is known here.
    issued: u64,
    /// An agent knows of something that the orb did after the backup.
    outdated: bool,
    /// The agents that said what they have, and to whom others gave the orb, or from whom
    /// they have part of it: each by its own word.
    answered: HashSet<String>,
    leads: Vec<(String, String)>,
    /// What it did after the backup, which is lost.
    lost: Option<String>,
    /// The agents that have yet to say what they have of the orb.
    waiting: HashSet<Location>,
    /// The target would take it.
    fits: bool,
}

impl Restore {
    pub(super) fn done(&self, to: String) -> String {
        let r = &self.record;
        let how = match r.synced {
            true => "",
            false => {
                ". Its guest had not written all its files out by then: some may be missing, or \
                 older"
            }
        };
        let lost = match &self.lost {
            Some(l) => format!(". What it did after that is lost: {l}"),
            None => ". No use of it after that is recorded".into(),
        };
        format!(
            "restored on {to} from its backup, as it was {}{lost}. Its processes are gone: it \
             boots from its disk on its next wake{how}",
            when(r.rest_ms)
        )
    }
}

/// What a restore starts from.
struct Vetted {
    orb: OrbRecord,
    target: Location,
    /// There is no row of it.
    new: bool,
    lost: Option<String>,
}

type Checked<T> = std::result::Result<T, GrpcStatus>;

fn no<T>(m: String) -> Result<Checked<T>> {
    Ok(Err(GrpcStatus::failed_precondition(m)))
}

fn when(ms: u64) -> String {
    let ago = crate::cli::age(unix_ms_now().saturating_sub(ms));
    format!("{} ago ({})", ago, crate::cli::utc(ms))
}

impl Core {
    pub(super) async fn start_restore(
        &mut self,
        found: Found,
        to: AgentId,
        though: Though,
        reply: MoveReply,
    ) -> Result<()> {
        let found_at = found.record.orb.location.clone();
        let mut r = Restore {
            record: found.record,
            access: found.access,
            used_ms: found.used_ms,
            deleted_ms: found.deleted_ms,
            later_unreadable: found.later_unreadable,
            location: found_at,
            issued: 0,
            outdated: false,
            answered: HashSet::new(),
            leads: vec![],
            to,
            though,
            lost: None,
            waiting: HashSet::new(),
            fits: false,
        };
        let v = match self.vet_restore(&r).await? {
            Ok(v) => v,
            Err(status) => {
                let _ = reply.send(Err(status));
                return Ok(());
            }
        };
        r.location = v.orb.location.clone();
        r.issued = v.orb.last_issued_generation;
        let id = MoveId::generate();
        let hosts = self
            .backend_of(&v.target)
            .map(|b| b.move_hosts(&v.orb.spec.template.target))
            .unwrap_or_default();
        r.waiting = hosts
            .into_iter()
            .filter(|(_, h)| h.connected && h.support.is_some())
            .map(|(at, _)| at)
            .collect();
        let ask: Vec<Location> = r.waiting.iter().cloned().collect();
        let check = MoveStep::Check {
            bytes: r.record.used_bytes,
            spare: self.wake_headroom(&v.orb),
            memory: false,
        };
        let live = Live::new(
            v.orb.identity.amp_orb_id.clone(),
            v.target.clone(),
            Some(reply),
        );
        self.moves.insert(id, live.restoring(r, true));
        for at in ask {
            self.order(id, &v.orb, &at, MoveStep::Query);
        }
        self.order(id, &v.orb, &v.target, check);
        Ok(())
    }

    /// Everything the coordinator can see. Changes nothing; asked before the agents are and
    /// again once they answered.
    async fn vet_restore(&self, r: &Restore) -> Result<Checked<Vetted>> {
        let was = r.record.orb.clone();
        let (id, i) = (was.id, was.identity.clone());
        let generation = was.last_issued_generation;
        let (row, same_thread, open, tombstoned, moving, used, newer) = self
            .db
            .call(move |c| {
                let (ep, amp) = (i.amp_endpoint.as_str(), i.amp_orb_id.as_str());
                Ok((
                    store::get_orb(c, id)?,
                    store::get_orb_by_identity(c, ep, amp)?,
                    store::open_command(c, id)?.is_some(),
                    store::is_tombstoned(c, id)?,
                    moves::holding_move(c, id)?,
                    store::used_since(c, id, generation)?,
                    backup::newer(c, id)?,
                ))
            })
            .await?;
        let amp = was.identity.amp_orb_id.clone();
        let gone =
            |o: &OrbRecord| matches!(o.observation.state.last_known(), StableOrbState::Deleted);
        if let Some(o) = same_thread.filter(|o| o.id != id && !gone(o)) {
            return no(format!(
                "{amp} has another orb now, on {}: the backup is of the one before it. If the new \
                 one is not needed, `orbd orb delete {amp} --force` it first",
                name(&o.location)
            ));
        }
        let deleted = row.as_ref().is_some_and(gone);
        if open || (tombstoned && !deleted) {
            return no(format!("{amp} has a job running, or is being deleted"));
        }
        if let Some(m) = moving {
            return no(format!(
                "{amp} is already on its way to {}",
                name(&m.target)
            ));
        }
        if (deleted || r.deleted_ms.is_some()) && !r.though.deleted {
            let at = r
                .deleted_ms
                .map_or_else(String::new, |t| format!(" {}", when(t)));
            return no(format!(
                "{amp} was deleted{at}. --deleted restores it all the same"
            ));
        }
        let new = row.is_none();
        let recorded = was.location.clone();
        let mut orb = row.unwrap_or(was);
        // This database is itself from before the backup.
        let behind = r.record.orb.last_issued_generation > orb.last_issued_generation;
        if new || behind {
            orb.last_issued_generation = r.record.orb.last_issued_generation + AHEAD;
        }
        let Location::Fleet { backend_id, .. } = &orb.location else {
            return no(format!("{amp} is not on an agent"));
        };
        let target = Location::Fleet {
            backend_id: backend_id.clone(),
            agent_id: r.to.clone(),
        };
        let Some(backend) = self.backend_of(&target) else {
            bail!("backend {backend_id} not configured");
        };
        let runtime = &orb.spec.template.target;
        let newer = newer.and_then(|n| n.agent).map(|on| Location::Fleet {
            backend_id: backend_id.clone(),
            agent_id: AgentId::new(on),
        });
        // Those that had it, or have it by the store.
        let mut had = vec![&orb.location];
        if behind && recorded != orb.location {
            had.push(&recorded);
        }
        had.extend(&newer);
        for at in had {
            let from = name(at);
            if target == *at {
                return no(format!(
                    "{amp} was on {from}: restore it on another agent. If {from} lost its disk, \
                     set it up again as a new one"
                ));
            }
            match backend.move_host(at, runtime) {
                Some(h) if h.removed => {}
                // It says itself what it has.
                Some(h) if h.connected && h.support.is_some() => {}
                Some(h) if h.connected => {
                    return no(format!(
                        "{from}, which has the orb, does not run such orbs now and cannot say if \
                         it still does"
                    ));
                }
                Some(_) => {
                    return no(format!(
                        "{from}, which has the orb, is not connected, and may still be running \
                         it. Bring it back; or, if it is gone for good, make sure that it is off \
                         and run `orbd agent remove {from} --force`"
                    ));
                }
                None if r.though.old_host_off => {}
                None => {
                    return no(format!(
                        "{amp} was on {from}, which this coordinator does not know: that, or a \
                         host it went to since, may still be running it. Make sure that every \
                         host that is not connected here is off, then pass --old-host-off"
                    ));
                }
            }
        }
        // What is lost.
        let used = used.or(r.used_ms);
        let lost = match used {
            _ if r.later_unreadable => Some(
                "it was used again: the store has a later record of it, which cannot be read"
                    .to_owned(),
            ),
            Some(t) => Some(format!("it was used again {}", when(t))),
            None if r.outdated => Some(
                "it was used or moved, by what the agents say, which is not recorded here"
                    .to_owned(),
            ),
            None if new || behind => Some(
                "whether it was used again is not known (the store has no word of it, which may \
                 only not have got there)"
                    .to_owned(),
            ),
            None => None,
        };
        if let Some(lost) = lost.as_ref().filter(|_| !r.though.lose_changes) {
            return no(format!(
                "the last backup of {amp} is as it was {}; after that, {lost}. --lose-changes \
                 restores it without what it did since",
                when(r.record.rest_ms)
            ));
        }
        // The one that is to have it.
        let Some(host) = backend.move_host(&target, runtime).filter(|h| !h.removed) else {
            return Ok(Err(GrpcStatus::not_found(format!("no agent {}", r.to))));
        };
        if let Some(closed) = self.closed(&target) {
            return no(closed.refusal(r.to.as_str()));
        }
        if !host.connected {
            return Ok(Err(GrpcStatus::unavailable(format!(
                "{} is not connected",
                r.to
            ))));
        }
        if !host.restores {
            return no(format!("{} does not run such orbs", r.to));
        }
        if !r.though.change_pool {
            // Its agent's. That of one that is gone may not be known: then its type's.
            let source = backend.move_host(&orb.location, runtime);
            let source = source.and_then(|h| h.pool).or_else(|| {
                let offering = self.offerings.get(&orb.offering_id)?;
                Some(offering.pool.clone())
            });
            if host.pool.is_none() || host.pool != source {
                let from = name(&orb.location);
                let why = moves::other_pool(r.to.as_str(), &host.pool, &from, &source);
                return no(why);
            }
        }
        let cand = match self.target_fits(&backend, &orb, &target).await? {
            Ok(c) => c,
            Err(status) => return Ok(Err(status)),
        };
        let spare = self.wake_headroom(&orb);
        let room = self
            .target_has_room(&cand, &target, r.record.used_bytes, spare)
            .await?;
        Ok(room.map(|()| Vetted {
            orb,
            target,
            new,
            lost,
        }))
    }

    /// An agent said what it has of the orb, or the target whether it takes it.
    pub(super) async fn restore_answered(&mut self, from: Location, a: MoveReport) -> Result<()> {
        let Some(r) = self.moves.get_mut(&a.id).and_then(|l| l.restore.as_mut()) else {
            return Ok(());
        };
        let at = name(&from);
        let refused = match (a.step, a.result, a.held) {
            (MoveStepKind::Check, Ok(_), _) if at == r.to.as_str() => {
                r.fits = true;
                None
            }
            (MoveStepKind::Check, Err(f), _) if at == r.to.as_str() => {
                Some(format!("{at} does not take the orb: {}", f.message))
            }
            (MoveStepKind::Query, Ok(_), Some(h)) if h.checked => {
                r.waiting.remove(&from);
                let mut lead = false;
                match h.holding {
                    Holding::Released => {
                        lead = true;
                        r.outdated |= from == r.location;
                    }
                    Holding::Partial | Holding::Staged => lead = h.peer != FROM,
                    _ => {}
                }
                if lead {
                    r.leads.push((format!("{at} {}", h.says()), h.peer.clone()));
                }
                r.outdated |= matches!(
                    h.holding,
                    Holding::Released | Holding::Deleted | Holding::NoDisk
                ) && h.generation > r.issued;
                r.answered.insert(at.clone());
                // What was never the orb there does not count, nor a record without a disk.
                let has = matches!(h.holding, Holding::Orb | Holding::Fenced | Holding::Unclear);
                has.then(|| {
                    format!(
                        "{at} {}: nothing is to be restored. `orbd orb move` moves an orb, `orbd \
                         orb locate` says which agent has it",
                        h.says()
                    )
                })
            }
            (MoveStepKind::Query, Err(f), _) => {
                Some(format!("{at} cannot say if it has the orb: {}", f.message))
            }
            _ => None,
        };
        if let Some(why) = refused {
            self.answer(a.id, Err(GrpcStatus::failed_precondition(why)));
            return Ok(());
        }
        if !r.fits || !r.waiting.is_empty() {
            return Ok(());
        }
        if let Some(why) = self.elsewhere(a.id) {
            self.answer(a.id, Err(GrpcStatus::failed_precondition(why)));
            return Ok(());
        }
        self.begin_restore(a.id).await
    }

    /// Why the orb may be on an agent that some other one names and that did not answer.
    fn elsewhere(&self, id: MoveId) -> Option<String> {
        let l = self.moves.get(&id)?;
        let r = l.restore.as_ref()?;
        let runtime = &r.record.orb.spec.template.target;
        for (says, peer) in &r.leads {
            if r.answered.contains(peer) {
                continue;
            }
            let at = Location::Fleet {
                backend_id: r.location.backend_id().clone(),
                agent_id: AgentId::new(peer.clone()),
            };
            match self.backend_of(&at).and_then(|b| b.move_host(&at, runtime)) {
                Some(h) if h.removed => {}
                Some(_) => {
                    return Some(format!(
                        "{says}, and {peer} cannot say now if it has it: it may be running it. \
                         Bring it back; or, if it is gone for good, make sure that it is off and \
                         run `orbd agent remove {peer} --force`"
                    ));
                }
                None if r.though.old_host_off => {}
                None => {
                    return Some(format!(
                        "{says}, which this coordinator does not know: that, or a host the orb \
                         went to since, may still be running it. Make sure that every host that \
                         is not connected here is off, then pass --old-host-off"
                    ));
                }
            }
        }
        None
    }

    async fn begin_restore(&mut self, id: MoveId) -> Result<()> {
        // Not counted against itself.
        let Some(mut l) = self.moves.remove(&id) else {
            return Ok(());
        };
        let Some(mut r) = l.restore.take() else {
            return Ok(());
        };
        let v = match self.vet_restore(&r).await? {
            Ok(v) => v,
            Err(status) => {
                if let Some(reply) = l.into_reply() {
                    let _ = reply.send(Err(status));
                }
                return Ok(());
            }
        };
        let (orb, target, new) = (v.orb, v.target.clone(), v.new);
        r.lost = v.lost;
        let row = MoveRow {
            id,
            orb: orb.id,
            source: orb.location.clone(),
            target: target.clone(),
            phase: Phase::Copying,
            generation: None,
            restore: true,
            created_ms: unix_ms_now(),
        };
        let manifest = serde_json::to_string(&r.record.manifest)?;
        let (m, o) = (row.clone(), orb.clone());
        // An error drops `l`, which its caller sees.
        self.db
            .call(move |c| insert(c, &m, &o, new, &manifest))
            .await?;
        crate::crash_point!("coordinator::restore::begun");
        tracing::info!(move_id = %id, orb = %orb.id, from = %name(&row.source), to = %name(&target), backup_ms = r.record.rest_ms, "restoring an orb from its backup");
        let live = Live::new(orb.identity.amp_orb_id.clone(), target, l.into_reply());
        self.moves.insert(id, live.restoring(*r, false));
        self.order_restore(&row, &orb)
    }

    /// Tells the target to fetch the orb, or asks how that ended.
    pub(super) fn order_restore(&mut self, m: &MoveRow, orb: &OrbRecord) -> Result<()> {
        let Some(r) = self.moves.get(&m.id).and_then(|l| l.restore.as_ref()) else {
            return Ok(());
        };
        let (r, store) = (&r.record, r.access.clone());
        let import = Import {
            generation: orb.last_issued_generation,
            checkpoint: None,
            next_checkpoint: orb.last_issued_generation + 1,
            bytes: r.used_bytes,
            spare: self.wake_headroom(orb),
            from: FROM.into(),
            restore: Some(RestoreSource {
                store,
                manifest: r.manifest.clone(),
            }),
        };
        self.order(m.id, orb, &m.target, MoveStep::Import(import));
        Ok(())
    }

    /// Given up before its commit: nothing was changed but at the target, which throws away
    /// what it got.
    pub(super) async fn end_restore(&mut self, m: &MoveRow, orb: &OrbRecord) -> Result<()> {
        self.order(m.id, orb, &m.target, MoveStep::Discard);
        self.end_move(m.clone()).await
    }

    /// After the commit, the target has nothing of the orb, for good. The backup is still
    /// there.
    pub(super) async fn restore_lost(
        &mut self,
        m: &MoveRow,
        why: &str,
        reply: Option<MoveReply>,
    ) -> Result<()> {
        let to = name(&m.target);
        if let Some(reply) = reply {
            let _ = reply.send(Err(GrpcStatus::failed_precondition(format!(
                "too late: the orb is {to}'s already"
            ))));
            return Ok(());
        }
        let why = format!("{to} lost what was restored ({why}): restore the orb again");
        tracing::error!(move_id = %m.id, orb = %m.orb, reason = %why, "a restore came to nothing");
        self.answer(m.id, Err(GrpcStatus::aborted(why)));
        self.row_outdated(m.clone()).await
    }
}

/// Records the move, and the orb itself if there is no row of it (`new`).
fn insert(
    c: &mut Connection,
    m: &MoveRow,
    orb: &OrbRecord,
    new: bool,
    manifest: &str,
) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // One that the thread had since then and that is deleted, as when a new one replaces it.
    let i = &orb.identity;
    let other = store::get_orb_by_identity(&tx, i.amp_endpoint.as_str(), i.amp_orb_id.as_str())?;
    if let Some(o) = other.filter(|o| o.id != orb.id) {
        if store::has_disk(&o) || store::open_command(&tx, o.id)?.is_some() {
            bail!("the thread has another orb, {}", o.id);
        }
        store::retire_orb(&tx, o.id)?;
    }
    if new {
        store::insert_found_orb(&tx, orb, m.created_ms)?;
    }
    // A deleted one stays deleted until the commit.
    tx.execute(
        "UPDATE orbs SET last_issued_generation = ?2, retired_ms = NULL WHERE id = ?1",
        params![orb.id.to_string(), orb.last_issued_generation as i64],
    )?;
    if store::open_command(&tx, m.orb)?.is_some() {
        bail!("orb {} has an open command", m.orb);
    }
    // The location as text, for the trigger that compares it.
    let n = tx.execute(
        "INSERT INTO moves(id, orb_id, source_json, target_json, phase, observation_json,
            created_ms)
         SELECT ?1, id, location_json, ?3, 'copying', observation_json, ?4
         FROM orbs WHERE id = ?2 AND retired_ms IS NULL",
        params![
            m.id.to_string(),
            m.orb.to_string(),
            serde_json::to_string(&m.target)?,
            m.created_ms as i64
        ],
    )?;
    if n != 1 {
        bail!("orb {} is gone", m.orb);
    }
    tx.execute(
        "INSERT INTO restores(move_id, manifest) VALUES (?1, ?2)",
        params![m.id.to_string(), manifest],
    )?;
    tx.commit()?;
    Ok(())
}

/// The orb that the restore `id` brings to `to`, while it does.
pub(crate) fn restoring(c: &Connection, id: MoveId, to: &Location) -> Result<Option<OrbId>> {
    let sql = "SELECT 1 FROM restores WHERE move_id = ?1";
    let found: Option<i64> = c
        .query_row(sql, [id.to_string()], |r| r.get(0))
        .optional()?;
    let m = moves::get_move(c, id)?.filter(|m| found.is_some() && m.phase == Phase::Copying);
    Ok(m.filter(|m| m.target == *to).map(|m| m.orb))
}

/// Makes the target the orb's location, and the orb stopped there. False, changing nothing,
/// if the orb is not as it was when the restore began.
pub(super) fn commit(c: &mut Connection, id: MoveId, generation: u64) -> Result<bool> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(m) = moves::get_move(&tx, id)?.filter(|m| m.phase == Phase::Copying) else {
        bail!("move {id} is no longer copying");
    };
    let Some(orb) = store::get_orb(&tx, m.orb)? else {
        bail!("orb {} is gone", m.orb);
    };
    let deleted = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
    if orb.location != m.source
        || orb.last_issued_generation != generation
        || store::open_command(&tx, m.orb)?.is_some()
        || (store::is_tombstoned(&tx, m.orb)? && !deleted)
        || orb_retired(&tx, m.orb)?
        || crate::backend::fleet::is_removed(&tx, &m.target)?
    {
        return Ok(false);
    }
    moves::advance(&tx, id, Phase::Copying, Phase::Committed)?;
    tx.execute(
        "UPDATE moves SET generation = ?2 WHERE id = ?1",
        params![id.to_string(), generation as i64],
    )?;
    if deleted {
        let sql = "DELETE FROM delete_tombstones WHERE orb_id = ?1";
        tx.execute(sql, [m.orb.to_string()])?;
        store::reserve_stopped(&tx, &orb)?;
    }
    let manifest: String = tx.query_row(
        "SELECT manifest FROM restores WHERE move_id = ?1",
        [id.to_string()],
        |r| r.get(0),
    )?;
    backup::restored(&tx, m.orb, &manifest, &m.target)?;
    moves::relocate(&tx, id, "target_json", &m.target)?;
    let state = OrbState::known(StableOrbState::DiskOnlyStopped {
        reason: "restored from its backup".into(),
    });
    store::observe(&tx, m.orb, &state, generation, unix_ms_now())?;
    tx.commit()?;
    Ok(true)
}

/// Whether its thread has another orb by now.
fn orb_retired(c: &Connection, orb: OrbId) -> Result<bool> {
    let sql = "SELECT 1 FROM orbs WHERE id = ?1 AND retired_ms IS NOT NULL";
    Ok(c.prepare_cached(sql)?.exists([orb.to_string()])?)
}
