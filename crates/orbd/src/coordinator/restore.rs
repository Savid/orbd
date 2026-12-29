//! Bringing an orb back from the store (`orbd orb restore`).
//!
//! It only records that the orb's last whole version in the store is the orb from here on. The
//! next spawn wakes it, as any orb in the store ([`super::pull`]). With an agent named, that
//! fetches it first ([`super::errand`]).
//!
//! No agent may still have the orb, or it would be there twice:
//!
//! * the agent it was on was removed (`orbd agent remove`), or is asked and does not list it.
//!   That it is not connected says nothing: the orb may be running there;
//! * no other connected agent lists it, but as a copy;
//! * where this coordinator does not know the agent, as a new one that found the orb in the
//!   store, or the store says that the orb was used by somebody else, an operator says that every
//!   host that is not connected is off (`--old-host-off`).
//!
//! What the orb did after that version is lost, and only if an operator says so
//! (`--lose-changes`). What the store says of that counts whatever is known here, and so does
//! a later record that cannot be read. A new coordinator asks for that always: the store says
//! when an orb was used after it was stored, but not that it was not. A deleted orb comes back
//! only if asked for as one (`--deleted`).
//!
//! Before anything changes here, the store says that this version is the orb: no new coordinator
//! then takes an older copy for it. If that cannot be written, nothing is restored.
//!
//! The memory of an orb that slept has a key that only the coordinator has that stored it. For
//! any other, the orb boots from its disk.

use super::core::{Core, Msg};
use super::hosts::{OrbReply, name};
use super::store;
use crate::backend::fleet::backup::{self, At, Found};
use crate::backend::{ObservedOrb, ReconcileQuery};
use crate::model::*;
use anyhow::{Result, bail};
use rusqlite::{Connection, TransactionBehavior};
use std::time::Duration;
use tonic::Status as GrpcStatus;

/// How long the agents may take to list their orbs.
const ASK_TIMEOUT: Duration = Duration::from_secs(15);
/// The first commands here are newer than any that a coordinator this one does not know may
/// have sent since the orb was stored.
const AHEAD: u64 = 1000;

/// What an operator restores an orb in spite of.
#[derive(Clone, Copy, Debug, Default)]
pub struct Though {
    pub lose_changes: bool,
    pub old_host_off: bool,
    pub deleted: bool,
    pub change_pool: bool,
}

/// A restore, as an operator asked for it.
pub struct Restore {
    found: Found,
    /// The agent that is to fetch it at once.
    to: Option<AgentId>,
    though: Though,
    reply: OrbReply,
}

/// What an agent that was asked has of the orb, or why it did not say.
pub type Said = (Location, std::result::Result<Vec<ObservedOrb>, String>);

/// What a restore starts from.
struct Vetted {
    orb: OrbRecord,
    /// There is no row of it.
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
        to: Option<AgentId>,
        though: Though,
        reply: OrbReply,
    ) -> Result<()> {
        let r = Restore {
            found,
            to,
            though,
            reply,
        };
        // What can be refused at once.
        if let Err(status) = self.vet_restore(&r, None).await? {
            let _ = r.reply.send(Err(status));
            return Ok(());
        }
        let orb = &r.found.record.orb;
        let Some(backend) = self.backend_of(&orb.location) else {
            bail!("backend {} not configured", orb.location.backend_id());
        };
        let hosts = backend.orb_hosts(&orb.spec.template.target).into_iter();
        let there: Vec<_> = hosts.filter(|(_, h)| h.connected).collect();
        let (id, tx) = (orb.id, self.self_tx.clone());
        tokio::spawn(async move {
            let ask = there.into_iter().map(|(at, _)| {
                let query = ReconcileQuery {
                    location: at.clone(),
                    operations: vec![],
                    orbs: vec![id],
                    page_token: None,
                };
                let backend = backend.clone();
                async move {
                    let said =
                        match tokio::time::timeout(ASK_TIMEOUT, backend.reconcile(query)).await {
                            Ok(Ok(page)) => Ok(page.orbs),
                            Ok(Err(e)) => Err(e.to_string()),
                            Err(_) => Err("no answer in time".into()),
                        };
                    (at, said)
                }
            });
            let said: Vec<Said> = futures::future::join_all(ask).await;
            let _ = tx.send(Msg::RestoreVetted(Box::new(r), said, None)).await;
        });
        Ok(())
    }

    /// The agents have answered; and then the store was told (`told`), or why it was not.
    pub(super) async fn restore(
        &mut self,
        r: Restore,
        said: Vec<Said>,
        told: Option<backup::Said>,
    ) -> Result<()> {
        let v = match self.vet_restore(&r, Some(&said)).await? {
            Ok(v) => v,
            Err(status) => {
                let _ = r.reply.send(Err(status));
                return Ok(());
            }
        };
        let (rec, memory) = (&r.found.record, r.found.memory);
        let version = rec.orb_version();
        let _told = match told {
            None => {
                let at = At::Store(version);
                let generation = v.orb.last_issued_generation;
                self.say_first(v.orb.id, generation, at, move |told| {
                    Msg::RestoreVetted(Box::new(r), said, Some(told))
                });
                return Ok(());
            }
            Some(Err(why)) => {
                let _ = r.reply.send(Err(GrpcStatus::unavailable(why)));
                return Ok(());
            }
            Some(Ok(told)) => told,
        };
        let state = match memory {
            true => rec.orb.observation.state.clone(),
            false => OrbState::known(StableOrbState::DiskOnlyStopped {
                reason: "restored from the store".into(),
            }),
        };
        let slept = matches!(
            rec.orb.observation.state.last_known(),
            StableOrbState::Sleeping { .. }
        );
        let mut orb = v.orb;
        orb.location = Location::Stored {
            backend_id: rec.orb.location.backend_id().clone(),
            version: version.clone(),
        };
        orb.observation = VersionedObservation {
            state,
            generation: orb.last_issued_generation,
            observed_at_unix_ms: unix_ms_now(),
        };
        let o = orb.clone();
        let recorded = self.db.call(move |c| record(c, &o, &version, memory));
        if let Err(why) = recorded.await? {
            let _ = r.reply.send(Err(GrpcStatus::failed_precondition(why)));
            return Ok(());
        }
        crate::crash_point!("coordinator::restore::recorded");
        self.unknown_orbs.retain(|(_, id), _| *id != orb.id);
        tracing::warn!(orb = %orb.id, amp_orb_id = %orb.identity.amp_orb_id, stored_ms = rec.rest_ms, lost = v.lost.as_deref().unwrap_or("nothing that is recorded"), "restored an orb from the store");
        let lost = match &v.lost {
            Some(l) => format!("What it did after that is lost: {l}"),
            None => "No use of it after that is recorded".into(),
        };
        let programs = match (slept, memory, rec.synced) {
            (true, true, _) => "It goes on with its programs, on an agent that can restore them",
            (_, _, true) => "Its processes are gone: it boots from its disk",
            (_, _, false) => {
                "Its processes are gone: it boots from its disk. Its guest had not written all its \
                 files out by then: some may be missing, or older"
            }
        };
        let m = format!(
            "restored as it was {}. {lost}. {programs}",
            when(rec.rest_ms)
        );
        match r.to {
            None => {
                let _ = r.reply.send(Ok(format!("{m}. Its next spawn wakes it")));
                Ok(())
            }
            Some(to) => {
                self.fetch_restored(orb, to, r.though.change_pool, m, r.reply)
                    .await
            }
        }
    }

    /// Everything the coordinator can see; and `said`, once the agents were asked. Changes
    /// nothing.
    async fn vet_restore(&self, r: &Restore, said: Option<&[Said]>) -> Result<Checked<Vetted>> {
        let was = r.found.record.orb.clone();
        let (id, i) = (was.id, was.identity.clone());
        let (row, same_thread, open, tombstoned) = self
            .db
            .call(move |c| {
                let (ep, amp) = (i.amp_endpoint.as_str(), i.amp_orb_id.as_str());
                Ok((
                    store::get_orb(c, id)?,
                    store::get_orb_by_identity(c, ep, amp)?,
                    store::open_command(c, id)?.is_some(),
                    store::is_tombstoned(c, id)?,
                ))
            })
            .await?;
        let amp = was.identity.amp_orb_id.clone();
        let gone =
            |o: &OrbRecord| matches!(o.observation.state.last_known(), StableOrbState::Deleted);
        if let Some(o) = same_thread.filter(|o| o.id != id && !gone(o)) {
            return no(format!(
                "{amp} has another orb now, on {}: the store has the one before it. If the new \
                 one is not needed, `orbd orb delete {amp} --force` it first",
                name(&o.location)
            ));
        }
        let deleted = row.as_ref().is_some_and(gone);
        if open || (tombstoned && !deleted) {
            return no(format!("{amp} has a job running, or is being deleted"));
        }
        if let Some(e) = self.errands.get(&id) {
            return no(format!("{amp} is already on its way to {}", name(&e.to)));
        }
        if (deleted || r.found.deleted_ms.is_some()) && !r.though.deleted {
            let at = r.found.deleted_ms;
            let at = at.map_or_else(String::new, |t| format!(" {}", when(t)));
            return no(format!(
                "{amp} was deleted{at}. --deleted restores it all the same"
            ));
        }
        let new = row.is_none();
        let recorded = was.location.clone();
        let mut orb = row.unwrap_or(was);
        if let Some(why) = super::hosts::not_ours(&orb) {
            return no(why);
        }
        let f = &r.found;
        let later = f.used_ms.is_some() || f.deleted_ms.is_some() || f.later_unreadable;
        let keeps = f.memory || f.record.memory.is_none();
        if orb.location.stored() == Some(&f.record.orb_version()) && !later && keeps && !deleted {
            return no(format!(
                "nothing is to be restored: {amp} is in the store as it was {}, and nothing later \
                 is known of it. Its next spawn wakes it where there is room; `orbd orb move` \
                 sends it to an agent",
                when(f.record.rest_ms)
            ));
        }
        // This database is itself from before the orb was stored.
        let behind = r.found.record.orb.last_issued_generation > orb.last_issued_generation;
        let generation = r.found.record.orb.last_issued_generation;
        let from = r.found.counts_from;
        let used = self
            .db
            .call(move |c| store::used_since(c, id, from))
            .await?;
        if new || behind {
            orb.last_issued_generation = generation + AHEAD;
        }
        // Somebody else had it last, who is not known here.
        let elsewhere = new || behind || used.is_none() && r.found.used_ms.is_some();
        let mut had = Vec::new();
        if orb.location.stored().is_none() {
            had.push(&orb.location);
        }
        if elsewhere && recorded != orb.location {
            had.push(&recorded);
        }
        if let Err(why) = self.may_run(&orb, &had, elsewhere, r, said) {
            return no(why);
        }
        // What is lost.
        let used = used.or(r.found.used_ms);
        let lost = match used {
            _ if r.found.later_unreadable => Some(
                "it was used again: the store has a later record of it, which cannot be read"
                    .to_owned(),
            ),
            Some(t) => Some(format!("it was used again {}", when(t))),
            None if new || behind => Some(
                "whether it was used again is not known (the store has no word of it, which may \
                 only not have got there)"
                    .to_owned(),
            ),
            None => None,
        };
        if let Some(lost) = lost.as_ref().filter(|_| !r.though.lose_changes) {
            return no(format!(
                "the store has {amp} as it was {}; after that, {lost}. --lose-changes restores it \
                 without what it did since",
                when(r.found.record.rest_ms)
            ));
        }
        if let Some(to) = &r.to {
            let to = Location::Fleet {
                backend_id: orb.location.backend_id().clone(),
                agent_id: to.clone(),
            };
            if let Err(status) = self.may_go(&orb, &to, r.though.change_pool).await? {
                return Ok(Err(status));
            }
            let needs = self.orb_host(&to, &orb).store.map(|s| s.needs);
            if needs.as_ref() != Some(&r.found.record.needs) {
                return no(format!("{} does not run such orbs", name(&to)));
            }
        }
        Ok(Ok(Vetted { orb, lost }))
    }

    /// Why an agent may still have the orb. `had`: those that did. `elsewhere`: so may any other.
    fn may_run(
        &self,
        orb: &OrbRecord,
        had: &[&Location],
        elsewhere: bool,
        r: &Restore,
        said: Option<&[Said]>,
    ) -> std::result::Result<(), String> {
        let amp = &orb.identity.amp_orb_id;
        let backend = self.backend_of(&orb.location);
        let host = |at: &Location| {
            let b = backend.as_ref()?;
            b.orb_host(at, &orb.spec.template.target)
        };
        for at in had {
            let from = name(at);
            match host(at) {
                Some(h) if h.removed || h.connected => {}
                Some(_) => {
                    return Err(format!(
                        "{from}, which has the orb, is not connected, and may still be running \
                         it. Bring it back; or, if it is gone for good, make sure that it is off \
                         and run `orbd agent remove {from} --force`"
                    ));
                }
                None if r.though.old_host_off => {}
                None => {
                    return Err(format!(
                        "{amp} was on {from}, which this coordinator does not know: that, or a \
                         host it went to since, may still be running it. Make sure that every \
                         host that is not connected here is off, then pass --old-host-off"
                    ));
                }
            }
        }
        if elsewhere && r.found.used_ms.is_some() && !r.though.old_host_off {
            let hosts = backend.iter();
            let hosts = hosts.flat_map(|b| b.orb_hosts(&orb.spec.template.target));
            let away: Vec<String> = hosts
                .filter(|(_, h)| !h.connected && !h.removed)
                .map(|(at, _)| name(&at))
                .collect();
            let away = match away.is_empty() {
                true => String::new(),
                false => format!(" ({})", away.join(", ")),
            };
            let on = match &r.found.on {
                Some(a) => {
                    format!("on {a}, by what the store says: that, or a host it went to since,")
                }
                None => "on a host that this coordinator does not know, which".into(),
            };
            return Err(format!(
                "{amp} was used after it was stored, {on} may still be running it. Make sure that \
                 every host that is not connected here{away} is off, then pass --old-host-off"
            ));
        }
        let Some(said) = said else {
            return Ok(());
        };
        for (at, said) in said {
            let from = name(at);
            let has = match said {
                Ok(orbs) => orbs.iter().find(|o| o.id == orb.id),
                Err(e) => return Err(format!("{from} cannot say if it has the orb: {e}")),
            };
            let nothing = |o: &&ObservedOrb| {
                let last = o.state.last_known();
                o.copy.is_some()
                    || matches!(last, StableOrbState::Deleted | StableOrbState::Uncreated)
            };
            if has.is_some_and(|o| !nothing(&o)) {
                let way = match self.unknown_orbs.contains_key(&(at.clone(), orb.id)) {
                    true => format!("`orbd orb locate {amp} --on {from}` takes it over from there"),
                    false => "`orbd orb move` moves an orb".into(),
                };
                return Err(format!(
                    "{from} has the orb: nothing is to be restored. {way}"
                ));
            }
        }
        // One that connected, or left, since it was asked.
        let hosts = backend.map(|b| b.orb_hosts(&orb.spec.template.target));
        for (at, h) in hosts.unwrap_or_default() {
            if h.connected && !said.iter().any(|(l, _)| *l == at) {
                return Err(format!("{} has just connected: try again", name(&at)));
            }
        }
        Ok(())
    }
}

/// Makes `orb` as it is what the database says, and the version `v` of it the last.
fn record(
    c: &mut Connection,
    orb: &OrbRecord,
    v: &OrbVersion,
    memory: bool,
) -> Result<std::result::Result<(), String>> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Err(why) = store::adopt(&tx, orb, orb.observation.observed_at_unix_ms)? {
        return Ok(Err(why));
    }
    backup::not_used(&tx, orb.id, v)?;
    if !memory {
        backup::forget_memory(&tx, orb.id, v)?;
    }
    tx.commit()?;
    Ok(Ok(()))
}
