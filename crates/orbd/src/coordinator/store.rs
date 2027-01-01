//! Typed SQLite access. Every function runs on the DB thread.

use super::types::*;
use crate::model::*;
use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{HashMap, HashSet};

fn js<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializable")
}

fn conv<E: std::error::Error + Send + Sync + 'static>(idx: usize, e: E) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
}

fn de<T: DeserializeOwned>(row: &Row, idx: usize) -> rusqlite::Result<T> {
    let s: String = row.get(idx)?;
    serde_json::from_str(&s).map_err(|e| conv(idx, e))
}

fn de_opt<T: DeserializeOwned>(row: &Row, idx: usize) -> rusqlite::Result<Option<T>> {
    let s: Option<String> = row.get(idx)?;
    s.map(|s| serde_json::from_str(&s).map_err(|e| conv(idx, e)))
        .transpose()
}

fn uuid_col<T>(
    row: &Row,
    idx: usize,
    f: impl FnOnce(&str) -> Result<T, uuid::Error>,
) -> rusqlite::Result<T> {
    let s: String = row.get(idx)?;
    f(&s).map_err(|e| conv(idx, e))
}

fn u(row: &Row, idx: usize) -> rusqlite::Result<u64> {
    Ok(row.get::<_, i64>(idx)? as u64)
}

fn u_opt(row: &Row, idx: usize) -> rusqlite::Result<Option<u64>> {
    Ok(row.get::<_, Option<i64>>(idx)?.map(|v| v as u64))
}

const ORB_COLS: &str = "id, amp_endpoint, amp_orb_id, offering_id, spec_json, spec_digest, \
                        location_json, last_issued_generation, observation_json";

fn orb_row(row: &Row) -> rusqlite::Result<OrbRecord> {
    Ok(OrbRecord {
        id: uuid_col(row, 0, OrbId::parse)?,
        identity: OrbIdentity {
            amp_endpoint: AmpEndpointId(row.get(1)?),
            amp_orb_id: AmpOrbId(row.get(2)?),
        },
        offering_id: OfferingId(row.get(3)?),
        spec: de(row, 4)?,
        spec_digest: SpecDigest(row.get(5)?),
        location: de(row, 6)?,
        last_issued_generation: u(row, 7)?,
        observation: de(row, 8)?,
    })
}

const CMD_COLS: &str = "operation_id, orb_id, generation, action_json, command_digest, fingerprint, \
                        status, outcome_json, submitted_ms, work_deadline_ms, cleanup_deadline_ms, \
                        cancel_requested_ms, location_json, version, accepted_ms IS NOT NULL";

fn cmd_row(row: &Row) -> rusqlite::Result<CmdRow> {
    let status: String = row.get(6)?;
    Ok(CmdRow {
        operation_id: uuid_col(row, 0, OperationId::parse)?,
        orb_id: uuid_col(row, 1, OrbId::parse)?,
        generation: u(row, 2)?,
        action: de(row, 3)?,
        command_digest: row.get(4)?,
        fingerprint: row.get(5)?,
        status: CmdStatus::parse(&status).ok_or_else(|| conv(6, std::fmt::Error))?,
        outcome: de_opt(row, 7)?,
        submitted_ms: u_opt(row, 8)?,
        work_deadline_ms: u(row, 9)?,
        cleanup_deadline_ms: u(row, 10)?,
        cancel_requested_ms: u_opt(row, 11)?,
        location: de(row, 12)?,
        version: row.get::<_, Option<String>>(13)?.map(OrbVersion),
        accepted: row.get(14)?,
    })
}

const REQ_COLS: &str = "seq, invocation_id, offering_id, amp_endpoint, amp_orb_id, action_json, \
                        fingerprint, status, start_ms, work_deadline_ms, cleanup_deadline_ms, \
                        dispatch_deadline_ms, operation_id, result_json";

fn req_row(row: &Row) -> rusqlite::Result<Req> {
    let status: String = row.get(7)?;
    let op: Option<String> = row.get(12)?;
    Ok(Req {
        seq: row.get(0)?,
        invocation_id: uuid_col(row, 1, InvocationId::parse)?,
        offering_id: OfferingId(row.get(2)?),
        amp_endpoint: AmpEndpointId(row.get(3)?),
        amp_orb_id: AmpOrbId(row.get(4)?),
        action: de(row, 5)?,
        fingerprint: row.get(6)?,
        status: ReqStatus::parse(&status).ok_or_else(|| conv(7, std::fmt::Error))?,
        start_ms: u(row, 8)?,
        work_deadline_ms: u(row, 9)?,
        cleanup_deadline_ms: u(row, 10)?,
        dispatch_deadline_ms: u(row, 11)?,
        operation_id: op
            .map(|s| OperationId::parse(&s).map_err(|e| conv(12, e)))
            .transpose()?,
        result: de_opt(row, 13)?,
    })
}

// --- reads ---------------------------------------------------------------------------

pub fn get_orb_by_identity(c: &Connection, ep: &str, orb: &str) -> Result<Option<OrbRecord>> {
    Ok(c.query_row(
        &format!(
            "SELECT {ORB_COLS} FROM orbs WHERE amp_endpoint = ?1 AND amp_orb_id = ?2 \
             AND retired_ms IS NULL"
        ),
        params![ep, orb],
        orb_row,
    )
    .optional()?)
}

pub fn get_orb(c: &Connection, id: OrbId) -> Result<Option<OrbRecord>> {
    Ok(c.query_row(
        &format!("SELECT {ORB_COLS} FROM orbs WHERE id = ?1"),
        params![id.to_string()],
        orb_row,
    )
    .optional()?)
}

/// Sizes an orb's reservation to the state it was observed in: a stopped orb holds no
/// compute, an orb with no disk holds nothing; Running and Faulted keep everything.
fn reserve_for(c: &Connection, orb: OrbId, state: &OrbState) -> Result<()> {
    let orb_id = orb.to_string();
    match state {
        OrbState::Known {
            state: StableOrbState::Uncreated | StableOrbState::Deleted,
        } => {
            c.execute(
                "DELETE FROM reservations WHERE orb_id = ?1",
                params![orb_id],
            )?;
        }
        OrbState::Known {
            state: StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. },
        } => {
            c.execute(
                "UPDATE reservations SET vcpus = 0, memory_bytes = 0, disk_bytes = 0,
                    kind = 'stopped'
                 WHERE orb_id = ?1",
                params![orb_id],
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// Records an orb that this database does not know, from its backup: as it was then, where it
/// was then.
pub fn insert_found_orb(c: &Connection, orb: &OrbRecord, now: u64) -> Result<()> {
    c.execute(
        "INSERT INTO orbs(id, amp_endpoint, amp_orb_id, offering_id, spec_json, spec_digest,
            location_json, last_issued_generation, observation_json, observation_generation,
            created_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            orb.id.to_string(),
            orb.identity.amp_endpoint.as_str(),
            orb.identity.amp_orb_id.as_str(),
            orb.offering_id.as_str(),
            js(&orb.spec),
            orb.spec_digest.0,
            js(&orb.location),
            orb.last_issued_generation as i64,
            js(&orb.observation),
            orb.observation.generation as i64,
            now as i64,
        ],
    )?;
    reserve_stopped(c, orb)
}

/// The place of an orb at rest, which holds nothing.
pub fn reserve_stopped(c: &Connection, orb: &OrbRecord) -> Result<()> {
    let pool = super::hosts::name(&orb.location);
    c.execute(
        "INSERT OR REPLACE INTO reservations(orb_id, backend_id, pool, vcpus, memory_bytes, disk_bytes, kind)
         VALUES (?1, ?2, ?3, 0, 0, 0, 'stopped')",
        params![orb.id.to_string(), orb.location.backend_id().as_str(), pool],
    )?;
    Ok(())
}

/// Makes `orb`, as it is, what this database says of it, whatever it said before. Err: why not.
pub fn adopt(c: &Connection, orb: &OrbRecord, now: u64) -> Result<std::result::Result<(), String>> {
    let i = &orb.identity;
    let other = get_orb_by_identity(c, i.amp_endpoint.as_str(), i.amp_orb_id.as_str())?;
    if let Some(o) = other.filter(|o| o.id != orb.id) {
        if has_disk(&o) || open_command(c, o.id)?.is_some() {
            return Ok(Err(format!(
                "the thread has another orb by now, {} on {}. If that one is not needed, `orbd \
                 orb delete --force {}` it first",
                o.id,
                super::hosts::name(&o.location),
                i.amp_orb_id
            )));
        }
        retire_orb(c, o.id)?;
    }
    if open_command(c, orb.id)?.is_some() {
        return Ok(Err("a job for the orb is not finished".into()));
    }
    if get_orb(c, orb.id)?.is_none() {
        insert_found_orb(c, orb, now)?;
    }
    let id = orb.id.to_string();
    c.execute(
        "UPDATE orbs SET last_issued_generation = ?2, retired_ms = NULL WHERE id = ?1",
        params![id, orb.last_issued_generation as i64],
    )?;
    c.execute("DELETE FROM delete_tombstones WHERE orb_id = ?1", [&id])?;
    reserve_stopped(c, orb)?;
    relocate(c, orb.id, &orb.location)?;
    let (state, generation) = (&orb.observation.state, orb.observation.generation);
    observe(c, orb.id, state, generation, now)?;
    Ok(Ok(()))
}

/// A database put back from a backup is behind by less than this many commands for one orb.
const MAX_BEHIND: u64 = 1 << 20;

/// The last command an agent says it took for an orb, unless that is absurd: one near the
/// largest number would leave none for the commands to come.
pub(super) fn sane_generation(issued: u64, said: u64) -> Option<u64> {
    (said <= issued.saturating_add(MAX_BEHIND)).then_some(said)
}

/// The agent that `orb` is on took commands up to `generation` for it, which this database does
/// not know, and has it in `state`. Commands sent from now on are newer. The state is left to an
/// open command's outcome; that nothing of the orb ever ran is not taken over, as the agent may
/// be starting it just now.
pub(super) fn catch_up(
    c: &mut Connection,
    orb: OrbId,
    generation: u64,
    state: Option<&OrbState>,
    now: u64,
) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(rec) = get_orb(&tx, orb)? else {
        bail!("orb {orb} is gone");
    };
    crate::backend::fleet::backup::used_elsewhere(&tx, orb, generation, now)?;
    if generation > rec.last_issued_generation {
        super::clock::behind(&tx, now)?;
    }
    tx.execute(
        "UPDATE orbs SET last_issued_generation = max(last_issued_generation, ?2) WHERE id = ?1",
        params![orb.to_string(), generation as i64],
    )?;
    let open = open_command(&tx, orb)?.is_some();
    if let Some(state) = state.filter(|s| !open && !s.never_ran()) {
        observe(
            &tx,
            orb,
            state,
            generation.max(rec.observation.generation),
            now,
        )?;
        if *state == OrbState::known(StableOrbState::Running) {
            let size = rec.spec.template.resources;
            tx.execute(
                "UPDATE reservations SET vcpus = ?2, memory_bytes = ?3, kind = 'running'
                 WHERE orb_id = ?1",
                params![orb.to_string(), size.vcpus, size.memory_bytes as i64],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Records what an orb is as its host says, or the store.
pub fn observe(
    c: &Connection,
    orb: OrbId,
    state: &OrbState,
    generation: u64,
    at_ms: u64,
) -> Result<()> {
    let obs = VersionedObservation {
        state: state.clone(),
        generation,
        observed_at_unix_ms: at_ms,
    };
    c.execute(
        "UPDATE orbs SET observation_json = ?2, observation_generation = ?3 WHERE id = ?1",
        params![orb.to_string(), js(&obs), generation as i64],
    )?;
    reserve_for(c, orb, state)
}

/// The orb never runs again.
fn bury(c: &Connection, orb: &OrbRecord, now: u64) -> Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            orb.identity.amp_endpoint.as_str(),
            orb.identity.amp_orb_id.as_str(),
            orb.id.to_string(),
            now as i64
        ],
    )?;
    Ok(())
}

/// Frees the thread of an orb off the agents at once, whatever the orb does. It is deleted where
/// it is once that can be done ([`retired_undeleted`]); a start of it that is under way is
/// cancelled. Returns the requests that wait for its open command.
pub fn leave_orb(c: &mut Connection, orb: &OrbRecord, now: u64) -> Result<Vec<Req>> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    bury(&tx, orb, now)?;
    retire_orb(&tx, orb.id)?;
    let id = orb.id.to_string();
    tx.execute(
        "UPDATE commands SET cancel_requested_ms = COALESCE(cancel_requested_ms, ?2)
         WHERE orb_id = ?1 AND status <> 'terminal'
           AND json_extract(action_json, '$.kind') <> 'delete'",
        params![id, now as i64],
    )?;
    let waiting = {
        let mut st = tx.prepare(&format!(
            "SELECT {REQ_COLS} FROM requests WHERE status = 'active' AND operation_id IN
                 (SELECT operation_id FROM commands WHERE orb_id = ?1 AND status <> 'terminal')"
        ))?;
        let rows = st.query_map([id], req_row)?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    tx.commit()?;
    Ok(waiting)
}

/// The commands that were to be cancelled: an executor that was away may not know of it.
pub fn cancelled(c: &Connection) -> Result<HashSet<OperationId>> {
    let sql = "SELECT operation_id FROM commands WHERE cancel_requested_ms IS NOT NULL";
    let mut st = c.prepare(sql)?;
    let rows = st.query_map([], |r| uuid_col(r, 0, OperationId::parse))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Records `orb` as deleted without a command: nobody has it any more. `after`: by the store,
/// after this command, which this database may not know.
pub fn give_up_orb(c: &mut Connection, orb: OrbId, after: Option<u64>, now: u64) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(rec) = get_orb(&tx, orb)? else {
        bail!("orb {orb} is gone");
    };
    if open_command(&tx, orb)?.is_some() {
        bail!("orb {orb} was used meanwhile");
    }
    bury(&tx, &rec, now)?;
    // Later than anything that the store was told before.
    let generation = after.unwrap_or(rec.last_issued_generation + 1);
    tx.execute(
        "UPDATE orbs SET last_issued_generation = ?2 WHERE id = ?1",
        params![orb.to_string(), generation as i64],
    )?;
    let deleted = OrbState::known(StableOrbState::Deleted);
    observe(&tx, orb, &deleted, generation, now)?;
    tx.commit()?;
    Ok(())
}

/// Applies what the orb's host reports outside any command: only that an orb recorded
/// as running has stopped (its VM died with the host, or while the agent was down), or
/// that an orb recorded asleep has lost its memory checkpoint (its agent dropped it past
/// `ORBD_CHECKPOINT_MAX_AGE_HOURS`), only when no command is open for it and the report
/// is not older than the record. Returns the state it replaced, if it changed.
pub fn observe_stopped(
    c: &mut Connection,
    orb: OrbId,
    location: &Location,
    generation: u64,
    state: &OrbState,
    now: u64,
) -> Result<Option<OrbState>> {
    let (stopped, without_checkpoint) = match state {
        OrbState::Known {
            state: StableOrbState::Sleeping { .. },
        } => (true, false),
        OrbState::Known {
            state: StableOrbState::DiskOnlyStopped { .. },
        } => (true, true),
        _ => (false, false),
    };
    if !stopped {
        return Ok(None);
    }
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(rec) = get_orb(&tx, orb)? else {
        return Ok(None);
    };
    let (running, asleep) = match &rec.observation.state {
        OrbState::Known {
            state: StableOrbState::Running,
        } => (true, false),
        OrbState::Known {
            state: StableOrbState::Sleeping { .. },
        } => (false, true),
        _ => (false, false),
    };
    let lost_checkpoint = asleep && without_checkpoint;
    if &rec.location != location
        || generation < rec.observation.generation
        || !(running || lost_checkpoint)
        || open_command(&tx, orb)?.is_some()
    {
        return Ok(None);
    }
    let obs = VersionedObservation {
        state: state.clone(),
        generation: rec.observation.generation,
        // An orb that lost its checkpoint has been stopped since it went to sleep: its
        // idle time (`idle_orb_ttl_days`, `--asleep-days`) goes on from then.
        observed_at_unix_ms: if lost_checkpoint {
            rec.observation.observed_at_unix_ms
        } else {
            now
        },
    };
    tx.execute(
        "UPDATE orbs SET observation_json = ?2 WHERE id = ?1",
        params![orb.to_string(), js(&obs)],
    )?;
    reserve_for(&tx, orb, state)?;
    tx.commit()?;
    Ok(Some(rec.observation.state))
}

/// Corrects an orb recorded asleep that its host reports running, and books what it holds
/// (`demand` of its spec): the coordinator was told that it sleeps while its agent had
/// only saved it for a restart. Only where the report is about this very sleep: by the
/// orb's own host, for the same `generation`, asked for (`asked_ms`) after the sleep was
/// recorded, so not from before a pause that has ended since. The same for one recorded as
/// stopped on Boat, which may say so in passing. Never an orb that is
/// retired or deleted, or has a command open: those say what it is. Returns whether it did.
///
/// The host runs the orb already, so it is booked even beyond the host's capacity: until
/// enough others sleep there, nothing more starts or wakes on that host.
pub fn observe_running(
    c: &mut Connection,
    orb: OrbId,
    location: &Location,
    generation: u64,
    asked_ms: u64,
    demand: impl Fn(&crate::model::SpecTemplate) -> Resources,
    now: u64,
) -> Result<bool> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(rec) = get_orb_by_id_live(&tx, orb)? else {
        return Ok(false);
    };
    let asleep = matches!(
        rec.observation.state,
        OrbState::Known {
            state: StableOrbState::Sleeping { .. }
        }
    ) || (matches!(location, Location::External { .. })
        && matches!(
            rec.observation.state,
            OrbState::Known {
                state: StableOrbState::DiskOnlyStopped { .. }
            }
        ));
    if !asleep
        || &rec.location != location
        || generation != rec.observation.generation
        || rec.observation.observed_at_unix_ms >= asked_ms
        || is_tombstoned(&tx, orb)?
        || open_command(&tx, orb)?.is_some()
    {
        return Ok(false);
    }
    book_running(&tx, &rec, generation, demand, now)?;
    tx.commit()?;
    Ok(true)
}

/// What a host is told that asks whether an orb which ran when it stopped may run again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedOrb {
    /// It is recorded running there, and booked.
    Wakes,
    /// It stays asleep, for this reason.
    Stays(String),
    /// Something under way decides it. The host asks again.
    Undecided,
}

/// Decides that for `orb`, which ran at `location` under its command `generation`. It may run
/// only where it is recorded to be: else it could run twice.
pub fn wake_saved(
    c: &mut Connection,
    orb: OrbId,
    location: &Location,
    generation: u64,
    demand: impl Fn(&crate::model::SpecTemplate) -> Resources,
    now: u64,
) -> Result<SavedOrb> {
    let stays = |why: &str| Ok(SavedOrb::Stays(why.into()));
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(rec) = get_orb_by_id_live(&tx, orb)? else {
        return stays("the coordinator does not know it, or a new orb took its place");
    };
    let state = rec.observation.state.last_known();
    if matches!(state, StableOrbState::Deleted) || is_tombstoned(&tx, orb)? {
        return stays("it was deleted");
    }
    if &rec.location != location {
        return stays("it is on another host now");
    }
    // Its outcome tells what the orb is, wherever it got to.
    if open_command(&tx, orb)?.is_some() {
        return Ok(SavedOrb::Undecided);
    }
    let taken: Option<i64> = tx.query_row(
        "SELECT max(generation) FROM commands WHERE orb_id = ?1 AND accepted_ms IS NOT NULL",
        params![orb.to_string()],
        |r| r.get(0),
    )?;
    if taken.is_some_and(|g| g as u64 > generation) {
        return stays("it has had commands since that its host does not know");
    }
    match state {
        StableOrbState::Running => {}
        StableOrbState::Sleeping { .. } => book_running(&tx, &rec, generation, demand, now)?,
        _ => return stays("it is recorded as stopped"),
    }
    tx.commit()?;
    Ok(SavedOrb::Wakes)
}

/// Records that the orb runs, and books what it holds.
fn book_running(
    c: &Connection,
    rec: &OrbRecord,
    generation: u64,
    demand: impl Fn(&crate::model::SpecTemplate) -> Resources,
    now: u64,
) -> Result<()> {
    let generation = generation.max(rec.observation.generation);
    let running = OrbState::known(StableOrbState::Running);
    observe(c, rec.id, &running, generation, now)?;
    reserve_running(c, rec.id, demand(&rec.spec.template))
}

/// The orb was found running: it holds `r` where it is.
pub fn reserve_running(c: &Connection, orb: OrbId, r: Resources) -> Result<()> {
    c.execute(
        "UPDATE reservations SET vcpus = ?2, memory_bytes = ?3, disk_bytes = ?4,
            kind = 'running'
         WHERE orb_id = ?1",
        params![
            orb.to_string(),
            r.vcpus as i64,
            r.memory_bytes as i64,
            r.disk_bytes as i64
        ],
    )?;
    Ok(())
}

/// Since when this new coordinator has to do with orbs it does not know; 0: it has not.
const HOSTS: &str = "hosts_unconfirmed_ms";

/// At the start, where there is a backup store: in a database that never knew an orb, no new
/// ones are made ([`hosts_unconfirmed`]) until the store turns out never to have been used, or an
/// operator says that all hosts are back ([`confirm_hosts`]).
pub fn expect_hosts(c: &Connection, now: u64) -> Result<()> {
    let sql = "INSERT OR IGNORE INTO meta(key, value)
         SELECT ?1, ?2 WHERE NOT EXISTS (SELECT 1 FROM orbs)";
    c.execute(sql, params![HOSTS, now as i64])?;
    Ok(())
}

pub fn confirm_hosts(c: &Connection) -> Result<()> {
    c.execute("UPDATE meta SET value = 0 WHERE key = ?1", [HOSTS])?;
    Ok(())
}

pub fn hosts_unconfirmed(c: &Connection) -> Result<Option<u64>> {
    let get = "SELECT value FROM meta WHERE key = ?1 AND value > 0";
    let since: Option<i64> = c.query_row(get, [HOSTS], |r| r.get(0)).optional()?;
    Ok(since.map(|t| t as u64))
}

pub fn get_command(c: &Connection, op: OperationId) -> Result<Option<CmdRow>> {
    Ok(c.query_row(
        &format!("SELECT {CMD_COLS} FROM commands WHERE operation_id = ?1"),
        params![op.to_string()],
        cmd_row,
    )
    .optional()?)
}

pub fn open_command(c: &Connection, orb: OrbId) -> Result<Option<CmdRow>> {
    Ok(c.query_row(
        &format!("SELECT {CMD_COLS} FROM commands WHERE orb_id = ?1 AND status <> 'terminal'"),
        params![orb.to_string()],
        cmd_row,
    )
    .optional()?)
}

/// All non-terminal commands with their orb.
pub fn open_commands(c: &Connection) -> Result<Vec<(CmdRow, OrbRecord)>> {
    let mut st = c.prepare(&format!(
        "SELECT {CMD_COLS} FROM commands WHERE status <> 'terminal' ORDER BY created_ms"
    ))?;
    let cmds = st
        .query_map([], cmd_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for cmd in cmds {
        match get_orb(c, cmd.orb_id)? {
            Some(orb) => out.push((cmd, orb)),
            None => bail!("command {} references a missing orb", cmd.operation_id),
        }
    }
    Ok(out)
}

/// Whether a job waits for the orb, or is at it.
pub fn has_job(c: &Connection, orb: &OrbRecord) -> Result<bool> {
    let sql = "SELECT 1 FROM requests
               WHERE amp_endpoint = ?1 AND amp_orb_id = ?2 AND status <> 'finished'";
    let i = &orb.identity;
    Ok(c.prepare_cached(sql)?
        .exists([i.amp_endpoint.as_str(), i.amp_orb_id.as_str()])?)
}

/// Orbs asleep (or stopped) since before `cutoff_ms` with no open command, no pending
/// deletion and no request since the cutoff: what an idle reclaim deletes.
pub fn idle_orbs(c: &Connection, cutoff_ms: u64) -> Result<Vec<OrbRecord>> {
    let mut st = c.prepare(&format!(
        "SELECT {ORB_COLS} FROM orbs o WHERE retired_ms IS NULL
           AND NOT EXISTS (SELECT 1 FROM commands m
                           WHERE m.orb_id = o.id AND m.status <> 'terminal')
           AND NOT EXISTS (SELECT 1 FROM delete_tombstones t WHERE t.orb_id = o.id)
           AND NOT EXISTS (SELECT 1 FROM errands e WHERE e.orb_id = o.id)
           AND NOT EXISTS (SELECT 1 FROM requests r
                           WHERE r.amp_endpoint = o.amp_endpoint
                             AND r.amp_orb_id = o.amp_orb_id
                             AND (r.status <> 'finished' OR r.start_ms >= ?1))"
    ))?;
    let orbs = st
        .query_map(params![cutoff_ms as i64], orb_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(orbs
        .into_iter()
        .filter(|o| {
            o.observation.observed_at_unix_ms < cutoff_ms
                && matches!(
                    o.observation.state,
                    OrbState::Known {
                        state: StableOrbState::Sleeping { .. }
                            | StableOrbState::DiskOnlyStopped { .. }
                    }
                )
        })
        .collect())
}

/// The most that waking one of the orbs asleep or stopped in one pool needs, of each resource, as
/// `core::wake_demand` sizes a wake (growth headroom up to `headroom`, plus the memory checkpoint of a memory-preserving
/// orb, less what `releases` reports its wake frees, for the checkpoint generation it
/// sleeps on). Computed here, not from each orb's record. Only orbs that may wake: known
/// asleep or stopped (not faulted) since `since_ms` or later, not retired, and no
/// delete begun. `only`: orbs of these types, also those in the store,
/// that a host of this size can run.
pub fn largest_wake(
    c: &Connection,
    backend: &str,
    pool: &str,
    headroom: u64,
    since_ms: u64,
    releases: &[(OrbId, crate::backend::WakeRelease)],
    only: Option<(&[String], Resources)>,
) -> Result<Resources> {
    let releases = serde_json::to_string(
        &releases
            .iter()
            .map(|(id, r)| (id.to_string(), r.checkpoint_generation, r.bytes))
            .collect::<Vec<_>>(),
    )?;
    let mut st = c.prepare(
        "WITH rel(id, gen, bytes) AS (
             SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'),
                    json_extract(value, '$[2]')
             FROM json_each(?5)),
         w AS (
             SELECT json_extract(o.spec_json, '$.template.resources.vcpus') AS vcpus,
                    json_extract(o.spec_json, '$.template.resources.memory_bytes') AS mem,
                    MIN(json_extract(o.spec_json, '$.template.resources.disk_bytes'), ?3)
                        AS growth,
                    CASE WHEN json_extract(o.spec_json, '$.template.pause_policy.mode')
                              = 'memory_preserving'
                         THEN json_extract(o.spec_json, '$.template.resources.memory_bytes')
                         ELSE 0 END AS ckpt,
                    CASE WHEN json_extract(o.observation_json, '$.state.state.kind')
                              = 'sleeping'
                          AND rel.gen = json_extract(o.observation_json,
                                                     '$.state.state.checkpoint.generation')
                         THEN rel.bytes ELSE 0 END AS freed
             FROM orbs o LEFT JOIN rel ON rel.id = o.id
             WHERE o.retired_ms IS NULL
               AND (o.id IN (SELECT orb_id FROM reservations
                             WHERE backend_id = ?1 AND pool = ?2 AND kind = 'stopped')
                    OR ?6 IS NOT NULL
                       AND json_extract(o.location_json, '$.kind') = 'stored'
                       AND json_extract(o.location_json, '$.backend_id') = ?1)
               AND (?6 IS NULL
                    OR o.offering_id IN (SELECT value FROM json_each(?6))
                       AND json_extract(o.spec_json, '$.template.resources.vcpus') <= ?7
                       AND json_extract(o.spec_json, '$.template.resources.memory_bytes') <= ?8)
               AND json_extract(o.observation_json, '$.state.kind') = 'known'
               AND json_extract(o.observation_json, '$.state.state.kind')
                   IN ('sleeping', 'disk_only_stopped')
               AND json_extract(o.observation_json, '$.observed_at_unix_ms') >= ?4
               AND NOT EXISTS (SELECT 1 FROM delete_tombstones t WHERE t.orb_id = o.id))
         SELECT coalesce(max(vcpus), 0), coalesce(max(mem), 0),
                coalesce(max(growth + ckpt - MIN(freed, ckpt)), 0) FROM w",
    )?;
    Ok(st.query_row(
        params![
            backend,
            pool,
            headroom as i64,
            since_ms as i64,
            releases,
            only.map(|(types, _)| serde_json::to_string(types))
                .transpose()?,
            only.map(|(_, size)| size.vcpus),
            only.map(|(_, size)| size.memory_bytes as i64)
        ],
        |r| {
            Ok(Resources {
                vcpus: u(r, 0)?.min(u32::MAX as u64) as u32,
                memory_bytes: u(r, 1)?,
                disk_bytes: u(r, 2)?,
            })
        },
    )?)
}

/// How an orb that never started was refused ([`unstarted`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unstarted {
    /// How its last command failed.
    pub last_failure: Option<FailureCode>,
    /// How many of its latest commands in a row its host refused for want of room
    /// (memory, disk or vCPUs).
    pub capacity_refusals: u32,
}

const CAPACITY_CODES: [FailureCode; 3] = [
    FailureCode::InsufficientMemory,
    FailureCode::InsufficientDisk,
    FailureCode::QuotaExceeded,
];

/// Whether `orb` never started, and how it was refused: known uncreated by its last
/// command (`generation`, nothing issued since, none open), none of its commands ever
/// started or paused it, not retired, no delete begun. Its host said nothing of it
/// ever ran there. None if not such an orb.
pub fn unstarted(c: &Connection, orb: OrbId, generation: u64) -> Result<Option<Unstarted>> {
    let Some(rec) = get_orb_by_id_live(c, orb)? else {
        return Ok(None);
    };
    let unstarted = rec.last_issued_generation == generation
        && never_started(&rec)
        && open_command(c, orb)?.is_none()
        && last_active(c, orb)?.is_none()
        && !is_tombstoned(c, orb)?;
    if !unstarted {
        return Ok(None);
    }
    let failures: Vec<Option<FailureCode>> = orb_commands(c, orb, 16)?
        .into_iter()
        // A pause that found nothing to pause says nothing of its host.
        .filter(|h| {
            let done = h.outcome.as_ref().is_some_and(|o| o.result.is_ok());
            !(done && matches!(h.action, Action::Pause { .. }))
        })
        .map(|h| h.outcome.and_then(|o| o.result.err()).map(|f| f.code))
        .collect();
    let capacity_refusals = failures
        .iter()
        .take_while(|f| f.is_some_and(|code| CAPACITY_CODES.contains(&code)))
        .count() as u32;
    Ok(Some(Unstarted {
        last_failure: failures.first().copied().flatten(),
        capacity_refusals,
    }))
}

/// The hosts that refused an Amp orb before it ever started, since `since_ms`: where its
/// incarnations retired for a new placement were ([`CreatePlan::retire`]), newest first.
pub fn refused_hosts(
    c: &Connection,
    ep: &str,
    amp_orb: &str,
    since_ms: u64,
) -> Result<Vec<Location>> {
    let mut st = c.prepare(
        "SELECT o.location_json FROM orbs o
         WHERE o.amp_endpoint = ?1 AND o.amp_orb_id = ?2 AND o.retired_ms >= ?3
           AND EXISTS (SELECT 1 FROM delete_tombstones t WHERE t.orb_id = o.id)
           AND NOT EXISTS (SELECT 1 FROM commands m WHERE m.orb_id = o.id
                             AND m.status = 'terminal'
                             AND json_extract(m.action_json, '$.kind') IN ('spawn', 'resume', 'pause')
                             AND json_type(m.outcome_json, '$.result.Ok') IS NOT NULL)
         ORDER BY o.retired_ms DESC",
    )?;
    let rows = st.query_map(params![ep, amp_orb, since_ms as i64], |r| de(r, 0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// SQL: the orb `o` is deleted where it was. Off the agents a delete also succeeds that is in
/// doubt ([`doubted`]).
const GONE: &str =
    "(COALESCE(json_extract(o.observation_json, '$.state.state.kind'), '') = 'deleted'
    AND NOT (json_extract(o.location_json, '$.kind') = 'external'
        AND COALESCE((SELECT json_extract(m.outcome_json, '$.processes') FROM commands m
                      WHERE m.orb_id = o.id AND m.status = 'terminal'
                        AND json_extract(m.action_json, '$.kind') = 'delete'
                      ORDER BY m.generation DESC LIMIT 1), '') = 'unknown'))";

/// The delete found nothing off the agents, where a sandbox may still show up: the orb is gone
/// for its thread, and is deleted again like one that was given up.
fn doubted(orb: &OrbRecord, o: &CommandOutcome) -> bool {
    matches!(orb.location, Location::External { .. })
        && matches!(o.result, Ok(ActionResult::Deleted))
        && o.processes == ProcessDisposition::Unknown
}

/// Removes the rows of incarnations retired for a new placement before `before_ms`
/// (orb, commands, tombstone, reservation) once nothing is left to do for them: their
/// old host deleted them, answered that it cannot run them, or was sent every delete
/// it gets ([`retired_undeleted`]). Returns how many it removed.
pub fn prune_retired_unstarted(
    c: &mut Connection,
    before_ms: u64,
    max_deletes: u32,
) -> Result<usize> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ids: Vec<String> = {
        let mut st = tx.prepare(&format!(
            "SELECT o.id FROM orbs o
             WHERE o.retired_ms IS NOT NULL AND o.retired_ms < ?1
               AND EXISTS (SELECT 1 FROM delete_tombstones t WHERE t.orb_id = o.id)
               AND NOT EXISTS (SELECT 1 FROM commands m WHERE m.orb_id = o.id
                                 AND m.status <> 'terminal')
               AND NOT EXISTS (SELECT 1 FROM commands m WHERE m.orb_id = o.id
                                 AND m.status = 'terminal'
                                 AND json_extract(m.action_json, '$.kind') IN ('spawn', 'resume', 'pause')
                                 AND json_type(m.outcome_json, '$.result.Ok') IS NOT NULL)
               AND ({GONE}
                    OR EXISTS (SELECT 1 FROM commands m WHERE m.orb_id = o.id
                                 AND m.status = 'terminal'
                                 AND json_extract(m.action_json, '$.kind') = 'delete'
                                 AND json_extract(m.outcome_json, '$.result.Err.code')
                                     = 'unsupported_capability')
                    OR json_extract(o.location_json, '$.kind') = 'fleet'
                       AND (SELECT COUNT(*) FROM commands m WHERE m.orb_id = o.id
                          AND json_extract(m.action_json, '$.kind') = 'delete') >= ?2)",
        ))?;
        st.query_map(params![before_ms as i64, max_deletes as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in &ids {
        tx.execute("DELETE FROM commands WHERE orb_id = ?1", params![id])?;
        tx.execute("DELETE FROM reservations WHERE orb_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM delete_tombstones WHERE orb_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM orbs WHERE id = ?1", params![id])?;
    }
    tx.commit()?;
    Ok(ids.len())
}

/// A retired orb its old host is still to delete ([`retired_undeleted`]).
#[derive(Clone, Debug)]
pub struct RetiredUndeleted {
    pub id: OrbId,
    pub amp_orb_id: String,
    pub location: Location,
    pub last_issued_generation: u64,
    pub spec_digest: SpecDigest,
    pub target: ExecutionTarget,
    pub resources: Resources,
    /// Deletes sent for it so far, and when the last one was created.
    pub attempts: u32,
    pub last_attempt_ms: Option<u64>,
    pub retired_ms: u64,
    /// Why the last one failed.
    pub failed: Option<String>,
    /// A command of it is open.
    pub busy: bool,
}

impl RetiredUndeleted {
    /// It is off the agents (on Boat), where it may cost money until it is deleted.
    pub fn off_agents(&self) -> bool {
        matches!(self.location, Location::External { .. })
    }
}

/// Retired orbs whose old host is still to delete them: orbs that never started, replaced
/// by a new incarnation elsewhere ([`CreatePlan::retire`]), those that an operator gave
/// up ([`leave_orb`]), and those whose delete is in doubt ([`doubted`]). Not those deleted, or
/// whose host answered a delete that it cannot run them (`UnsupportedCapability`: an agent
/// without their runtime, which created nothing of them). Filtered here, only the fields a delete needs.
pub fn retired_undeleted(c: &Connection) -> Result<Vec<RetiredUndeleted>> {
    let mut st = c.prepare(&format!(
        "SELECT o.id, o.amp_orb_id, o.location_json, o.last_issued_generation, o.spec_digest,
                json_extract(o.spec_json, '$.template.target'),
                json_extract(o.spec_json, '$.template.resources'),
                (SELECT COUNT(*) FROM commands m WHERE m.orb_id = o.id
                   AND json_extract(m.action_json, '$.kind') = 'delete'),
                (SELECT MAX(created_ms) FROM commands m WHERE m.orb_id = o.id
                   AND json_extract(m.action_json, '$.kind') = 'delete'),
                (SELECT json_extract(m.outcome_json, '$.result.Err.message') FROM commands m
                 WHERE m.orb_id = o.id AND m.status = 'terminal'
                   AND json_extract(m.action_json, '$.kind') = 'delete'
                 ORDER BY m.generation DESC LIMIT 1),
                EXISTS (SELECT 1 FROM commands m
                        WHERE m.orb_id = o.id AND m.status <> 'terminal'),
                o.retired_ms
         FROM orbs o
         WHERE o.retired_ms IS NOT NULL
           AND EXISTS (SELECT 1 FROM delete_tombstones t WHERE t.orb_id = o.id)
           AND NOT {GONE}
           AND NOT EXISTS (SELECT 1 FROM commands m
                           WHERE m.orb_id = o.id AND m.status = 'terminal'
                             AND json_extract(m.action_json, '$.kind') = 'delete'
                             AND json_extract(m.outcome_json, '$.result.Err.code')
                                 = 'unsupported_capability')",
    ))?;
    let rows = st.query_map([], |r| {
        Ok(RetiredUndeleted {
            id: uuid_col(r, 0, OrbId::parse)?,
            amp_orb_id: r.get(1)?,
            location: de(r, 2)?,
            last_issued_generation: u(r, 3)?,
            spec_digest: SpecDigest(r.get(4)?),
            target: de(r, 5)?,
            resources: de(r, 6)?,
            attempts: u(r, 7)?.min(u32::MAX as u64) as u32,
            last_attempt_ms: u_opt(r, 8)?,
            failed: r.get(9)?,
            busy: r.get(10)?,
            retired_ms: u(r, 11)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// The orb, unless it is retired.
fn get_orb_by_id_live(c: &Connection, id: OrbId) -> Result<Option<OrbRecord>> {
    Ok(c.query_row(
        &format!("SELECT {ORB_COLS} FROM orbs WHERE id = ?1 AND retired_ms IS NULL"),
        params![id.to_string()],
        orb_row,
    )
    .optional()?)
}

/// Retires a deleted orb (or one that never started, [`CreatePlan::retire`]) so a new
/// incarnation can take its Amp id.
pub fn retire_orb(c: &Connection, orb: OrbId) -> Result<()> {
    c.execute(
        "UPDATE orbs SET retired_ms = ?2 WHERE id = ?1 AND retired_ms IS NULL",
        params![orb.to_string(), crate::model::unix_ms_now() as i64],
    )?;
    Ok(())
}

/// Whether nothing of the orb ever ran, by its last command.
pub fn never_started(orb: &OrbRecord) -> bool {
    orb.observation.state.never_ran() && orb.observation.generation == orb.last_issued_generation
}

/// Whether the orb has been started: its agent has a disk for it, and is not to make one.
pub fn has_disk(orb: &OrbRecord) -> bool {
    !matches!(
        orb.observation.state.last_known(),
        StableOrbState::Uncreated | StableOrbState::Deleted
    )
}

pub fn is_tombstoned(c: &Connection, orb: OrbId) -> Result<bool> {
    Ok(c.query_row(
        "SELECT 1 FROM delete_tombstones WHERE orb_id = ?1",
        params![orb.to_string()],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Who asked for a delete or an operator's pause, kept in the `fingerprint` of its request
/// and command (requests are pruned after about an hour).
pub const BY_AMP: &str = "amp";
const BY_SPAWN: &str = "spawn:";
const BY_OPERATOR: &str = "operator:";

/// [`BY_AMP`] for a delete a spawn starts itself, to finish one of Amp's that failed.
pub fn by_spawn(spawn: InvocationId) -> String {
    format!("{BY_SPAWN}{spawn}")
}

/// [`BY_AMP`] for a job of an operator, or of the idle TTL, for this orb and no other.
pub fn by_operator(orb: OrbId) -> String {
    format!("{BY_OPERATOR}{orb}")
}

/// Whether the job `by` was meant for another orb than `orb`.
pub fn meant_for_another(by: Option<&str>, orb: OrbId) -> bool {
    by.and_then(|b| b.strip_prefix(BY_OPERATOR))
        .is_some_and(|id| id != orb.to_string())
}

/// How many jobs `by` are not over.
pub fn jobs_by(c: &Connection, by: &str) -> Result<u64> {
    let sql = "SELECT COUNT(*) FROM requests WHERE fingerprint = ?1 AND status <> 'finished'";
    Ok(c.query_row(sql, [by], |r| u(r, 0))?)
}

/// How the last one ended that is over.
pub fn last_result_by(c: &Connection, by: &str) -> Result<Option<String>> {
    let sql = "SELECT result_json FROM requests WHERE fingerprint = ?1 AND status = 'finished'
               ORDER BY seq DESC LIMIT 1";
    let json: Option<Option<String>> = c.query_row(sql, [by], |r| r.get(0)).optional()?;
    let Some(json) = json.flatten() else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_str::<StoredResult>(&json)?.message))
}

/// What may be done about an orb whose delete failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteLeft {
    /// Amp asked for the delete and no pause of the orb succeeded since: a spawn finishes
    /// it.
    Finish,
    /// It was paused since, so it was in use and may hold newer work.
    PausedSince,
    /// Amp did not ask for it, or nothing says so: an operator or the idle TTL did.
    NotAmps,
}

/// An orb's failed delete.
#[derive(Clone, Debug)]
pub struct FailedDelete {
    pub left: DeleteLeft,
    /// Why the last delete failed.
    pub why: String,
}

/// What is left of a tombstoned orb that is not deleted and has no open command. Judged
/// by the order of its commands, never by clocks.
pub fn failed_delete(c: &Connection, orb: OrbId) -> Result<FailedDelete> {
    let mut st = c.prepare(
        "SELECT action_json, fingerprint, outcome_json FROM commands
         WHERE orb_id = ?1 AND json_extract(action_json, '$.kind') IN ('delete', 'pause')
         ORDER BY generation DESC",
    )?;
    let rows: Vec<(Action, Option<String>, Option<CommandOutcome>)> = st
        .query_map(params![orb.to_string()], |r| {
            Ok((de(r, 0)?, r.get(1)?, de_opt(r, 2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let why = rows
        .iter()
        .find(|(a, ..)| *a == Action::Delete)
        .and_then(|(.., o)| o.as_ref()?.result.as_ref().err())
        .map_or("it did not finish".into(), |f| {
            failure_text(f.code, &f.message)
        });
    let paused = |(a, _, o): &(Action, _, Option<CommandOutcome>)| {
        matches!(a, Action::Pause { .. }) && o.as_ref().is_some_and(|o| o.result.is_ok())
    };
    // The deletes since the last pause that succeeded.
    let since: Vec<Option<&str>> = rows
        .iter()
        .take_while(|r| !paused(r))
        .filter(|(a, ..)| *a == Action::Delete)
        .map(|(_, by, _)| by.as_deref())
        .collect();
    let left = if since
        .iter()
        .flatten()
        .any(|by| *by == BY_AMP || by.starts_with(BY_SPAWN))
    {
        DeleteLeft::Finish
    } else if since.is_empty() {
        DeleteLeft::PausedSince
    } else {
        DeleteLeft::NotAmps
    };
    Ok(FailedDelete { left, why })
}

/// Nothing is left of an orb that was given up, an operator says.
pub fn drop_given_up(c: &mut Connection, orb: OrbId, now: u64) -> Result<()> {
    give_up_orb(c, orb, None, now)?;
    let sql = "DELETE FROM delete_tombstones WHERE orb_id = ?1";
    c.execute(sql, [orb.to_string()])?;
    Ok(())
}

/// The delete that the spawn `req` started of its orb's old incarnation ([`by_spawn`]):
/// Some(whether it succeeded).
pub fn deleted_first(c: &Connection, req: &Req) -> Result<Option<bool>> {
    let outcome: Option<Option<CommandOutcome>> = c
        .query_row(
            "SELECT m.outcome_json FROM orbs o JOIN commands m ON m.orb_id = o.id
             WHERE o.amp_endpoint = ?1 AND o.amp_orb_id = ?2 AND m.fingerprint = ?3",
            params![
                req.amp_endpoint.as_str(),
                req.amp_orb_id.as_str(),
                by_spawn(req.invocation_id)
            ],
            |r| de_opt(r, 0),
        )
        .optional()?;
    Ok(outcome.map(|o| o.is_some_and(|o| o.result.is_ok())))
}

pub fn get_request(c: &Connection, inv: InvocationId) -> Result<Option<Req>> {
    Ok(c.query_row(
        &format!("SELECT {REQ_COLS} FROM requests WHERE invocation_id = ?1"),
        params![inv.to_string()],
        req_row,
    )
    .optional()?)
}

pub fn queued_for(c: &Connection, ep: &str, orb: &str) -> Result<Vec<Req>> {
    let mut st = c.prepare(&format!(
        "SELECT {REQ_COLS} FROM requests
         WHERE status = 'queued' AND amp_endpoint = ?1 AND amp_orb_id = ?2 ORDER BY seq"
    ))?;
    Ok(st
        .query_map(params![ep, orb], req_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn queue_keys(c: &Connection) -> Result<Vec<(String, String)>> {
    let mut st = c.prepare(
        "SELECT DISTINCT amp_endpoint, amp_orb_id FROM requests WHERE status = 'queued'",
    )?;
    Ok(st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// For each orb with a spawn or delete queued, when the first of them expires. A queued
/// pause waits for nothing: the orb is being paused already.
pub fn waiting_deadlines(
    c: &Connection,
) -> Result<std::collections::HashMap<(String, String), u64>> {
    let mut st = c.prepare(
        "SELECT amp_endpoint, amp_orb_id, MIN(work_deadline_ms) FROM requests
         WHERE status = 'queued' AND json_extract(action_json, '$.kind') <> 'pause'
         GROUP BY amp_endpoint, amp_orb_id",
    )?;
    Ok(st
        .query_map([], |r| Ok(((r.get(0)?, r.get(1)?), u(r, 2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn queue_position(c: &Connection, req: &Req) -> Result<u32> {
    let n: i64 = c.query_row(
        "SELECT COUNT(*) FROM requests WHERE status = 'queued'
         AND amp_endpoint = ?1 AND amp_orb_id = ?2 AND seq < ?3",
        params![req.amp_endpoint.as_str(), req.amp_orb_id.as_str(), req.seq],
        |r| r.get(0),
    )?;
    Ok(n as u32)
}

pub fn expired_queued(c: &Connection, now: u64) -> Result<Vec<Req>> {
    let mut st = c.prepare(&format!(
        "SELECT {REQ_COLS} FROM requests WHERE status = 'queued' AND work_deadline_ms <= ?1"
    ))?;
    Ok(st
        .query_map(params![now as i64], req_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn active_past_dispatch(c: &Connection, now: u64) -> Result<Vec<Req>> {
    let mut st = c.prepare(&format!(
        "SELECT {REQ_COLS} FROM requests WHERE status = 'active' AND dispatch_deadline_ms <= ?1"
    ))?;
    Ok(st
        .query_map(params![now as i64], req_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn count_where(c: &Connection, sql: &str) -> Result<u64> {
    Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))? as u64)
}

/// What the reservations of one pool hold.
#[derive(Clone, Copy, Debug, Default)]
pub struct PoolUse {
    /// Of running orbs: those at rest hold no vCPUs or memory, and their disk is already
    /// allocated (it is in the agent's free space).
    pub held: Resources,
    pub running: u32,
    pub orbs: u32,
}

/// The rows of orbs at rest have zeros ([`reserve_stopped`]).
const POOL_USE_SQL: &str = "SELECT
        COALESCE(SUM(vcpus), 0),
        COALESCE(SUM(memory_bytes), 0),
        COALESCE(SUM(disk_bytes), 0),
        COALESCE(SUM(kind = 'running'), 0),
        COUNT(*)
     FROM reservations";

fn pool_use_row(r: &Row, off: usize) -> rusqlite::Result<PoolUse> {
    Ok(PoolUse {
        held: Resources {
            vcpus: u(r, off)?.min(u32::MAX as u64) as u32,
            memory_bytes: u(r, off + 1)?,
            disk_bytes: u(r, off + 2)?,
        },
        running: u(r, off + 3)? as u32,
        orbs: u(r, off + 4)? as u32,
    })
}

/// Reservations in a pool, optionally excluding one orb (its own current row).
pub fn pool_used(
    c: &Connection,
    backend: &str,
    pool: &str,
    exclude: Option<OrbId>,
) -> Result<PoolUse> {
    let ex = exclude.map(|o| o.to_string()).unwrap_or_default();
    Ok(c.query_row(
        &format!("{POOL_USE_SQL} WHERE backend_id = ?1 AND pool = ?2 AND orb_id <> ?3"),
        params![backend, pool, ex],
        |r| pool_use_row(r, 0),
    )?)
}

/// The vCPUs of a pool's orbs that began to run less than `window` before `now`, each less the
/// part of the window that it has run: what an average over the window does not show yet. An orb
/// that ran already did not begin: its host says so, and until it does, or if the start failed,
/// that is so if it was started before and is not known to have stopped since.
pub fn vcpus_not_seen(
    c: &Connection,
    backend: &str,
    pool: &str,
    window: std::time::Duration,
    now: u64,
) -> Result<f64> {
    let window = window.as_millis() as u64;
    Ok(c.query_row(
        "SELECT COALESCE(SUM(vcpus * unseen), 0) / CAST(?4 AS REAL) FROM (
            SELECT r.vcpus, MIN(MAX(c.created_ms) - ?3, ?4) AS unseen
            FROM reservations r JOIN orbs o ON o.id = r.orb_id
            JOIN commands c ON c.orb_id = r.orb_id
            LEFT JOIN commands p ON p.orb_id = c.orb_id AND p.generation = c.generation - 1
            WHERE r.backend_id = ?1 AND r.pool = ?2 AND r.kind = 'running'
                AND c.created_ms > ?3
                AND json_extract(c.action_json, '$.kind') IN ('spawn', 'resume')
                AND COALESCE(
                    json_extract(c.outcome_json, '$.result.Ok.start') <> 'already_running',
                    COALESCE(json_extract(p.action_json, '$.kind'), '')
                            NOT IN ('spawn', 'resume')
                        OR json_extract(o.observation_json, '$.state.state.kind')
                            IS NOT 'running')
            GROUP BY r.orb_id)",
        params![
            backend,
            pool,
            now.saturating_sub(window) as i64,
            window as i64
        ],
        |r| r.get(0),
    )?)
}

/// Every pool of `backend` that holds reservations.
pub fn pools(c: &Connection, backend: &str) -> Result<Vec<(String, PoolUse)>> {
    let mut st = c.prepare(&format!(
        "{} WHERE backend_id = ?1 GROUP BY pool",
        POOL_USE_SQL.replacen("SELECT", "SELECT pool,", 1)
    ))?;
    let rows = st.query_map(params![backend], |r| Ok((r.get(0)?, pool_use_row(r, 1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn pool_gauges(c: &Connection) -> Result<Vec<(String, PoolUse)>> {
    let mut st = c.prepare(&format!(
        "{} GROUP BY backend_id, pool",
        POOL_USE_SQL.replacen("SELECT", "SELECT backend_id || '/' || pool,", 1)
    ))?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, pool_use_row(r, 1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn get_payload(c: &Connection, owner: &str) -> Result<Option<Vec<u8>>> {
    Ok(c.query_row(
        "SELECT sealed FROM secret_payloads WHERE owner = ?1",
        params![owner],
        |r| r.get(0),
    )
    .optional()?)
}

// --- writes --------------------------------------------------------------------------

pub fn insert_request(
    c: &mut Connection,
    req: &Req,
    sealed: Option<(String, Vec<u8>)>,
) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    add_request(&tx, req)?;
    if let Some((owner, bytes)) = sealed {
        tx.execute(
            "INSERT INTO secret_payloads(owner, sealed, created_ms) VALUES (?1, ?2, ?3)",
            params![owner, bytes, unix_ms_now() as i64],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// One without secrets, as part of the caller's transaction.
pub fn add_request(c: &Connection, req: &Req) -> Result<()> {
    c.execute(
        "INSERT INTO requests(invocation_id, offering_id, amp_endpoint, amp_orb_id, action_json,
            fingerprint, status, start_ms, work_deadline_ms, cleanup_deadline_ms,
            dispatch_deadline_ms, operation_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            req.invocation_id.to_string(),
            req.offering_id.as_str(),
            req.amp_endpoint.as_str(),
            req.amp_orb_id.as_str(),
            js(&req.action),
            req.fingerprint,
            req.status.as_str(),
            req.start_ms as i64,
            req.work_deadline_ms as i64,
            req.cleanup_deadline_ms as i64,
            req.dispatch_deadline_ms as i64,
            req.operation_id.map(|o| o.to_string()),
        ],
    )?;
    Ok(())
}

pub fn finish_request(
    c: &mut Connection,
    inv: InvocationId,
    result: &StoredResult,
) -> Result<bool> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let n = tx.execute(
        "UPDATE requests SET status = 'finished', result_json = ?2
         WHERE invocation_id = ?1 AND status <> 'finished'",
        params![inv.to_string(), js(result)],
    )?;
    tx.execute(
        "DELETE FROM secret_payloads WHERE owner = ?1",
        params![inv.to_string()],
    )?;
    tx.commit()?;
    Ok(n > 0)
}

/// Marks a queued request as attached to an existing open command.
pub fn attach_request(c: &mut Connection, inv: InvocationId, op: OperationId) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE requests SET status = 'active', operation_id = ?2 WHERE invocation_id = ?1",
        params![inv.to_string(), op.to_string()],
    )?;
    tx.execute(
        "DELETE FROM secret_payloads WHERE owner = ?1",
        params![inv.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

pub struct CreatePlan {
    pub invocation_id: InvocationId,
    pub new_orb: Option<OrbRecord>,
    pub orb_id: OrbId,
    /// Existing orb's generation before this command (compare-and-set).
    pub prev_generation: u64,
    pub generation: u64,
    pub operation_id: OperationId,
    /// The host that a command for an orb in the store goes to: the orb is there from now on.
    /// None: any other orb, which stays where it is.
    pub to: Option<Location>,
    pub action: Action,
    pub command_digest: String,
    pub fingerprint: Option<String>,
    pub work_deadline_ms: u64,
    pub cleanup_deadline_ms: u64,
    /// (backend, pool, resources) to reserve as 'running' (disk is the orb's headroom).
    pub reservation: Option<(String, String, Resources)>,
    pub tombstone: Option<(String, String)>,
    /// Sealed guest env for the new operation (aad = operation id).
    pub sealed: Option<Vec<u8>>,
    /// (orb, its last issued generation): an orb that never started ([`unstarted`]),
    /// retired in the same transaction, before `new_orb` takes its Amp id, with a
    /// delete tombstone so its old host is told to delete it (see
    /// [`retired_undeleted`]). Refused if it is no longer such an orb.
    pub retire: Option<(OrbId, u64)>,
}

/// Command creation + generation bump + reservation + outbox intent in one transaction.
pub fn create_command(c: &mut Connection, p: &CreatePlan) -> Result<()> {
    let now = unix_ms_now() as i64;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some((old, generation)) = p.retire {
        let Some(new) = &p.new_orb else {
            bail!("only a new orb replaces an orb that never started");
        };
        if unstarted(&tx, old, generation)?.is_none() {
            bail!("orb {old} changed concurrently");
        }
        retire_orb(&tx, old)?;
        tx.execute(
            "INSERT OR IGNORE INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                new.identity.amp_endpoint.as_str(),
                new.identity.amp_orb_id.as_str(),
                old.to_string(),
                now
            ],
        )?;
        tx.execute(
            "DELETE FROM reservations WHERE orb_id = ?1",
            params![old.to_string()],
        )?;
    }
    let mut version = None;
    let at;
    if let Some(orb) = &p.new_orb {
        at = orb.location.clone();
        tx.execute(
            "INSERT INTO orbs(id, amp_endpoint, amp_orb_id, offering_id, spec_json, spec_digest,
                location_json, last_issued_generation, observation_json, observation_generation,
                created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                orb.id.to_string(),
                orb.identity.amp_endpoint.as_str(),
                orb.identity.amp_orb_id.as_str(),
                orb.offering_id.as_str(),
                js(&orb.spec),
                orb.spec_digest.0,
                js(&orb.location),
                p.generation as i64,
                js(&orb.observation),
                orb.observation.generation as i64,
                now,
            ],
        )?;
    } else {
        let n = tx.execute(
            "UPDATE orbs SET last_issued_generation = ?2 WHERE id = ?1 AND last_issued_generation = ?3",
            params![p.orb_id.to_string(), p.generation as i64, p.prev_generation as i64],
        )?;
        if n != 1 {
            bail!("orb generation changed concurrently");
        }
        let Some(orb) = get_orb(&tx, p.orb_id)? else {
            bail!("orb {} is gone", p.orb_id);
        };
        version = orb.location.stored().cloned();
        at = match (&p.to, &version) {
            (None, None) => orb.location,
            (Some(to), Some(_)) if !matches!(p.action, Action::Delete) => {
                relocate(&tx, p.orb_id, to)?;
                to.clone()
            }
            _ => bail!("orb {} is not where it was", p.orb_id),
        };
    }
    tx.execute(
        "INSERT INTO commands(operation_id, orb_id, generation, action_json, command_digest,
            fingerprint, status, created_ms, work_deadline_ms, cleanup_deadline_ms,
            location_json, version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, ?9, ?10, ?11)",
        params![
            p.operation_id.to_string(),
            p.orb_id.to_string(),
            p.generation as i64,
            js(&p.action),
            p.command_digest,
            p.fingerprint,
            now,
            p.work_deadline_ms as i64,
            p.cleanup_deadline_ms as i64,
            js(&at),
            version.map(|v| v.0),
        ],
    )?;
    if let Some((backend, pool, r)) = &p.reservation {
        tx.execute(
            "INSERT INTO reservations(orb_id, backend_id, pool, vcpus, memory_bytes, disk_bytes, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'running')
             ON CONFLICT(orb_id) DO UPDATE SET backend_id = excluded.backend_id,
                pool = excluded.pool, vcpus = excluded.vcpus,
                memory_bytes = excluded.memory_bytes, disk_bytes = excluded.disk_bytes,
                kind = 'running'",
            params![
                p.orb_id.to_string(),
                backend,
                pool,
                r.vcpus as i64,
                r.memory_bytes as i64,
                r.disk_bytes as i64
            ],
        )?;
    }
    if let Some((ep, amp)) = &p.tombstone {
        tx.execute(
            "INSERT OR IGNORE INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![ep, amp, p.orb_id.to_string(), now],
        )?;
    }
    if let Some(sealed) = &p.sealed {
        tx.execute(
            "INSERT INTO secret_payloads(owner, sealed, created_ms) VALUES (?1, ?2, ?3)",
            params![p.operation_id.to_string(), sealed, now],
        )?;
    }
    tx.execute(
        "DELETE FROM secret_payloads WHERE owner = ?1",
        params![p.invocation_id.to_string()],
    )?;
    tx.execute(
        "UPDATE requests SET status = 'active', operation_id = ?2 WHERE invocation_id = ?1",
        params![p.invocation_id.to_string(), p.operation_id.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn mark_submitted(c: &Connection, op: OperationId, now: u64) -> Result<()> {
    c.execute(
        "UPDATE commands SET submitted_ms = COALESCE(submitted_ms, ?2) WHERE operation_id = ?1",
        params![op.to_string(), now as i64],
    )?;
    Ok(())
}

pub fn mark_accepted(c: &Connection, op: OperationId, now: u64) -> Result<()> {
    if let Some(cmd) = get_command(c, op)? {
        super::stored::taken(c, &cmd)?;
    }
    c.execute(
        "UPDATE commands SET status = 'accepted', accepted_ms = COALESCE(accepted_ms, ?2)
         WHERE operation_id = ?1 AND status IN ('pending', 'unknown')",
        params![op.to_string(), now as i64],
    )?;
    Ok(())
}

pub fn mark_unknown(c: &Connection, op: OperationId) -> Result<()> {
    c.execute(
        "UPDATE commands SET status = 'unknown' WHERE operation_id = ?1 AND status IN ('pending', 'accepted')",
        params![op.to_string()],
    )?;
    Ok(())
}

pub fn mark_cancel_requested(c: &Connection, op: OperationId, now: u64) -> Result<()> {
    c.execute(
        "UPDATE commands SET cancel_requested_ms = COALESCE(cancel_requested_ms, ?2)
         WHERE operation_id = ?1",
        params![op.to_string(), now as i64],
    )?;
    Ok(())
}

/// Sets where the orb is, and its reservation's pool, which is named after its host. From one
/// host to another only by way of the store, unless this database was wrong ([`adopt`]).
pub(crate) fn relocate(c: &Connection, orb: OrbId, to: &Location) -> Result<()> {
    c.execute(
        "UPDATE orbs SET location_json = ?2 WHERE id = ?1",
        params![orb.to_string(), js(to)],
    )?;
    c.execute(
        "UPDATE reservations SET backend_id = ?2, pool = ?3 WHERE orb_id = ?1",
        params![
            orb.to_string(),
            to.backend_id().as_str(),
            super::hosts::name(to)
        ],
    )?;
    Ok(())
}

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// By its host's word on what it did.
    Told,
    /// Its host says that it did not take it.
    Refused,
    /// Its host says that it has not taken it, and will not.
    Cancelled,
    /// It was never sent, or will never be answered.
    Unanswered,
}

pub enum Applied {
    /// Unknown operation or key mismatch.
    Unknown,
    AlreadyTerminal,
    Done(Box<Done>),
}

pub struct Done {
    pub cmd: CmdRow,
    pub orb: OrbRecord,
    pub finished: Vec<InvocationId>,
    pub results: Vec<StoredResult>,
}

/// Applies a terminal outcome in one transaction: command, observation, reservations,
/// sealed payload and the requests attached to the command.
///
/// An orb that this command took out of the store is there again, as the version it was, if
/// no host took the command: it was never sent, or its host says so. One that was sent and will
/// never be answered may have run: the word that it was taken may just not have come.
pub fn apply_completion(
    c: &mut Connection,
    key: CommandKey,
    outcome: &CommandOutcome,
    end: End,
    now: u64,
) -> Result<Applied> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(cmd) = get_command(&tx, key.operation_id)? else {
        return Ok(Applied::Unknown);
    };
    if cmd.orb_id != key.orb_id || cmd.generation != key.generation {
        return Ok(Applied::Unknown);
    }
    if cmd.status == CmdStatus::Terminal {
        return Ok(Applied::AlreadyTerminal);
    }
    tx.execute(
        "UPDATE commands SET status = 'terminal', outcome_json = ?2, terminal_ms = ?3
         WHERE operation_id = ?1",
        params![key.operation_id.to_string(), js(outcome), now as i64],
    )?;
    let Some(mut orb) = get_orb(&tx, cmd.orb_id)? else {
        bail!("command {} references a missing orb", key.operation_id);
    };
    // Never roll an observation back to an older generation.
    if cmd.generation >= orb.observation.generation {
        let obs = VersionedObservation {
            state: outcome.observed.clone(),
            generation: cmd.generation,
            observed_at_unix_ms: now,
        };
        tx.execute(
            "UPDATE orbs SET observation_json = ?2, observation_generation = ?3 WHERE id = ?1",
            params![orb.id.to_string(), js(&obs), cmd.generation as i64],
        )?;
        orb.observation = obs;
        if doubted(&orb, outcome) {
            retire_orb(&tx, orb.id)?;
        }
        if matches!(outcome.result, Ok(ActionResult::Deleted)) {
            tx.execute(
                "DELETE FROM reservations WHERE orb_id = ?1",
                params![orb.id.to_string()],
            )?;
        } else {
            reserve_for(&tx, orb.id, &outcome.observed)?;
        }
    }
    // Not by its status, which is `unknown` again once its deadline has passed.
    let not_taken = !cmd.accepted
        && match end {
            End::Told => false,
            End::Refused | End::Cancelled => true,
            End::Unanswered => cmd.submitted_ms.is_none(),
        };
    if end == End::Told {
        super::stored::taken(&tx, &cmd)?;
    }
    if let Some(version) = cmd.version.clone().filter(|_| not_taken)
        && orb.location == cmd.location
    {
        crate::backend::fleet::backup::not_used(&tx, orb.id, &version)?;
        orb.location = Location::Stored {
            backend_id: cmd.location.backend_id().clone(),
            version,
        };
        relocate(&tx, orb.id, &orb.location)?;
    }
    tx.execute(
        "DELETE FROM secret_payloads WHERE owner = ?1",
        params![key.operation_id.to_string()],
    )?;
    let action = cmd.action.name();
    let result = StoredResult::from_outcome(action, key.operation_id, outcome);
    let mut finished = Vec::new();
    let mut results = Vec::new();
    {
        let mut st = tx.prepare(
            "SELECT invocation_id FROM requests WHERE operation_id = ?1 AND status = 'active'",
        )?;
        let invs: Vec<String> = st
            .query_map(params![key.operation_id.to_string()], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        drop(st);
        for inv in invs {
            tx.execute(
                "UPDATE requests SET status = 'finished', result_json = ?2 WHERE invocation_id = ?1",
                params![inv, js(&result)],
            )?;
            finished.push(InvocationId::parse(&inv)?);
            results.push(result.clone());
        }
    }
    let mut cmd = cmd;
    cmd.status = CmdStatus::Terminal;
    cmd.outcome = Some(outcome.clone());
    tx.commit()?;
    Ok(Applied::Done(Box::new(Done {
        cmd,
        orb,
        finished,
        results,
    })))
}

pub fn gc(c: &Connection, older_than_ms: u64) -> Result<()> {
    c.execute(
        "DELETE FROM requests WHERE status = 'finished' AND dispatch_deadline_ms < ?1",
        params![older_than_ms as i64],
    )?;
    Ok(())
}

// --- operator views (`orbd orb`, `orbd status`) --------------------------------------

/// A command as operators see it.
#[derive(Clone, Debug)]
pub struct CmdHistory {
    pub operation_id: OperationId,
    pub generation: u64,
    pub action: Action,
    pub status: String,
    pub outcome: Option<CommandOutcome>,
    pub created_ms: u64,
    pub accepted_ms: Option<u64>,
    pub terminal_ms: Option<u64>,
}

const HIST_COLS: &str = "operation_id, generation, action_json, status, outcome_json, \
                         created_ms, accepted_ms, terminal_ms";

fn hist_row(row: &Row) -> rusqlite::Result<CmdHistory> {
    Ok(CmdHistory {
        operation_id: uuid_col(row, 0, OperationId::parse)?,
        generation: u(row, 1)?,
        action: de(row, 2)?,
        status: row.get(3)?,
        outcome: de_opt(row, 4)?,
        created_ms: u(row, 5)?,
        accepted_ms: u_opt(row, 6)?,
        terminal_ms: u_opt(row, 7)?,
    })
}

/// The latest `limit` commands of one orb, latest first (served by its
/// `(orb_id, generation)` index).
pub fn orb_commands(c: &Connection, orb: OrbId, limit: u32) -> Result<Vec<CmdHistory>> {
    let mut st = c.prepare(&format!(
        "SELECT {HIST_COLS} FROM commands WHERE orb_id = ?1 ORDER BY generation DESC LIMIT ?2"
    ))?;
    Ok(st
        .query_map(params![orb.to_string(), limit], hist_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Every request the coordinator holds (finished ones are kept for about an hour),
/// oldest first.
pub fn all_requests(c: &Connection) -> Result<Vec<Req>> {
    let mut st = c.prepare(&format!("SELECT {REQ_COLS} FROM requests ORDER BY seq"))?;
    Ok(st
        .query_map([], req_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Orbs that exist, oldest first, with when each was created and whether a delete of
/// it has started (tombstoned): those not deleted yet are listed too, so a delete that
/// fails or hangs stays visible.
pub fn live_orbs_created(c: &Connection) -> Result<Vec<(OrbRecord, u64, bool)>> {
    let mut st = c.prepare(&format!(
        "SELECT {ORB_COLS}, created_ms,
                EXISTS (SELECT 1 FROM delete_tombstones t WHERE t.orb_id = o.id)
         FROM orbs o WHERE retired_ms IS NULL ORDER BY created_ms"
    ))?;
    let rows = st
        .query_map([], |r| Ok((orb_row(r)?, u(r, 9)?, r.get::<_, bool>(10)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .into_iter()
        .filter(|(o, _, tomb)| {
            !*tomb || !matches!(o.observation.state.last_known(), StableOrbState::Deleted)
        })
        .collect())
}

/// The last command before `before_ms` that started each orb.
pub fn last_starts(c: &Connection, before_ms: u64) -> Result<HashMap<OrbId, u64>> {
    let mut st = c.prepare(
        "SELECT orb_id, max(generation) FROM commands
         WHERE status = 'terminal' AND terminal_ms <= ?1
           AND json_extract(action_json, '$.kind') IN ('spawn', 'resume')
           AND json_type(outcome_json, '$.result.Ok') IS NOT NULL
         GROUP BY orb_id",
    )?;
    let rows = st.query_map([before_ms.min(i64::MAX as u64) as i64], |r| {
        Ok((r.get::<_, String>(0)?, u(r, 1)?))
    })?;
    rows.map(|r| {
        let (id, generation) = r?;
        Ok((OrbId::parse(&id)?, generation))
    })
    .collect()
}

/// When the orb last spawned or paused successfully (indexed by orb). A pause that found that
/// it never started (Boat's are always sent) is none.
pub fn last_active(c: &Connection, orb: OrbId) -> Result<Option<u64>> {
    Ok(c.query_row(
        "SELECT terminal_ms FROM commands
         WHERE orb_id = ?1 AND status = 'terminal'
           AND json_extract(action_json, '$.kind') IN ('spawn', 'resume', 'pause')
           AND json_type(outcome_json, '$.result.Ok') IS NOT NULL
           AND ifnull(json_extract(outcome_json, '$.observed.state.kind'), '') <> 'uncreated'
         ORDER BY generation DESC LIMIT 1",
        params![orb.to_string()],
        |r| u_opt(r, 0),
    )
    .optional()?
    .flatten())
}

/// When the orb was first started after its command `generation`, if it was.
pub fn used_since(c: &Connection, orb: OrbId, generation: u64) -> Result<Option<u64>> {
    Ok(c.query_row(
        "SELECT MIN(created_ms) FROM commands
         WHERE orb_id = ?1 AND generation > ?2
           AND json_extract(action_json, '$.kind') IN ('spawn', 'resume')",
        params![orb.to_string(), generation as i64],
        |r| u_opt(r, 0),
    )?)
}

/// What each orb's running reservation holds (an orb admitted to start, or running).
pub fn running_reservations(c: &Connection) -> Result<std::collections::HashMap<OrbId, Resources>> {
    let mut st = c.prepare(
        "SELECT orb_id, vcpus, memory_bytes, disk_bytes FROM reservations WHERE kind = 'running'",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            uuid_col(r, 0, OrbId::parse)?,
            Resources {
                vcpus: u(r, 1)?.min(u32::MAX as u64) as u32,
                memory_bytes: u(r, 2)?,
                disk_bytes: u(r, 3)?,
            },
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A host that said it took the orb has it, also once the deadline passed.
    #[test]
    fn an_accepted_wake_past_its_deadline_is_still_taken() {
        let asleep = OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 3 },
        });
        let mut c = crate::coordinator::db::test_connection();
        let id = orb(&c, &asleep, 0);
        let stored = Location::Stored {
            backend_id: BackendId::new("fleet"),
            version: OrbVersion("v5".into()),
        };
        relocate(&c, id, &stored).unwrap();
        let p = CreatePlan {
            invocation_id: InvocationId::generate(),
            new_orb: None,
            orb_id: id,
            prev_generation: 5,
            generation: 6,
            operation_id: OperationId::generate(),
            to: Some(fleet("agent-b")),
            action: Action::Resume,
            command_digest: "d".into(),
            fingerprint: None,
            work_deadline_ms: 0,
            cleanup_deadline_ms: 0,
            reservation: None,
            tombstone: None,
            sealed: None,
            retire: None,
        };
        create_command(&mut c, &p).unwrap();
        mark_accepted(&c, p.operation_id, 1).unwrap();
        mark_unknown(&c, p.operation_id).unwrap();
        let key = CommandKey {
            operation_id: p.operation_id,
            orb_id: id,
            generation: 6,
        };
        let failure = CommandFailure {
            code: FailureCode::BackendUnavailable,
            message: "removed".into(),
        };
        let outcome = synthetic_outcome(asleep, failure);
        apply_completion(&mut c, key, &outcome, End::Unanswered, 2).unwrap();
        let at = get_orb(&c, id).unwrap().unwrap().location;
        assert_eq!(at, fleet("agent-b"));
    }

    /// A start takes an orb out of the store, to one host and as one version; it is back there
    /// only if that host certainly has not taken it.
    #[test]
    fn an_orb_is_in_the_store_until_a_host_takes_it() {
        use CmdStatus::{Accepted, Pending, Unknown};
        let asleep = OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 3 },
        });
        // Late: past its deadline, when it counts as unknown.
        let cases = [
            (Pending, End::Refused, true),
            (Unknown, End::Refused, true),
            (Pending, End::Cancelled, true),
            (Unknown, End::Cancelled, true),
            (Accepted, End::Cancelled, false),
            // It was not sent.
            (Pending, End::Unanswered, true),
            (Unknown, End::Unanswered, false),
            (Accepted, End::Unanswered, false),
            // Nor what it says later: it may have lost its database.
            (Accepted, End::Refused, false),
            // A start that failed there, with the orb as it was: the files may have changed.
            (Pending, End::Told, false),
            (Accepted, End::Told, false),
        ];
        let twice = cases.iter().flat_map(|c| [(c, false), (c, true)]);
        for (&(status, end, back), late) in twice {
            let mut c = crate::coordinator::db::test_connection();
            let id = orb(&c, &asleep, 0);
            let stored = Location::Stored {
                backend_id: BackendId::new("fleet"),
                version: OrbVersion("v5".into()),
            };
            relocate(&c, id, &stored).unwrap();
            let at = |c: &Connection| get_orb(c, id).unwrap().unwrap().location;
            let plan = |action, to: Option<&str>| CreatePlan {
                invocation_id: InvocationId::generate(),
                new_orb: None,
                orb_id: id,
                prev_generation: 5,
                generation: 6,
                operation_id: OperationId::generate(),
                to: to.map(fleet),
                action,
                command_digest: "d".into(),
                fingerprint: None,
                work_deadline_ms: 0,
                cleanup_deadline_ms: 0,
                reservation: None,
                tombstone: None,
                sealed: None,
                retire: None,
            };
            for wrong in [
                plan(Action::Spawn, None),
                plan(Action::Delete, Some("agent-b")),
            ] {
                create_command(&mut c, &wrong).unwrap_err();
                assert_eq!(at(&c), stored, "nothing changed");
            }
            let p = plan(Action::Resume, Some("agent-b"));
            create_command(&mut c, &p).unwrap();
            assert_eq!(at(&c), fleet("agent-b"));
            let cmd = get_command(&c, p.operation_id).unwrap().unwrap();
            assert_eq!(cmd.location, fleet("agent-b"));
            assert_eq!(cmd.version.as_ref(), stored.stored());
            if status != Pending || late {
                mark_submitted(&c, p.operation_id, 1).unwrap();
            }
            let back = back && !(late && end == End::Unanswered);
            match status {
                Accepted => mark_accepted(&c, p.operation_id, 1).unwrap(),
                Unknown => mark_unknown(&c, p.operation_id).unwrap(),
                _ => {}
            }
            if late {
                mark_unknown(&c, p.operation_id).unwrap();
            }
            let key = CommandKey {
                operation_id: p.operation_id,
                orb_id: id,
                generation: 6,
            };
            let failure = CommandFailure {
                code: FailureCode::BackendUnavailable,
                message: "no".into(),
            };
            let outcome = synthetic_outcome(asleep.clone(), failure);
            apply_completion(&mut c, key, &outcome, end, 2).unwrap();
            let expect = if back { stored } else { fleet("agent-b") };
            assert_eq!(at(&c), expect, "{status:?} {end:?} {late}");
        }
    }

    fn fleet(agent: &str) -> Location {
        Location::Fleet {
            backend_id: BackendId::new("fleet"),
            agent_id: AgentId::new(agent),
        }
    }

    /// An orb on agent-a, recorded `state` by its generation 5 command at
    /// `observed_at`.
    pub(crate) fn orb(c: &Connection, state: &OrbState, observed_at: u64) -> OrbId {
        let id = OrbId::generate();
        let spec = OrbSpec {
            template: SpecTemplate {
                target: ExecutionTarget::Fleet {
                    runtime: RuntimeKind::Fake,
                },
                resources: Resources {
                    vcpus: 2,
                    memory_bytes: 2 * GIB,
                    disk_bytes: 4 * GIB,
                },
                requirements: CapabilityRequirements {
                    release_compute_when_paused: true,
                    nested_kvm: NestedKvmRequirement::NotRequired,
                    project_snapshots: SnapshotRequirement::NotRequired,
                    arch: Arch::Amd64,
                    egress: None,
                },
                pause_policy: PausePolicy::MemoryPreserving {
                    on_failure: CheckpointFailurePolicy::ColdStop,
                },
            },
            initial_disk: InitialDiskSource::Image {
                image_ref: "image".into(),
            },
        };
        let obs = VersionedObservation {
            state: state.clone(),
            generation: 5,
            observed_at_unix_ms: observed_at,
        };
        c.execute(
            "INSERT INTO orbs(id, amp_endpoint, amp_orb_id, offering_id, spec_json, spec_digest,
                location_json, last_issued_generation, observation_json, observation_generation,
                created_ms)
             VALUES (?1, 'amp', ?2, 'offering', ?3, ?4, ?5, 5, ?6, 5, 0)",
            params![
                id.to_string(),
                format!("amp-{id}"),
                js(&spec),
                spec.digest().0,
                js(&fleet("agent-a")),
                js(&obs)
            ],
        )
        .unwrap();
        id
    }

    /// What a host reports outside any command is applied only to an orb recorded
    /// running (it stopped: stopped since now) or asleep that has lost its checkpoint
    /// (stopped since it went to sleep), from the orb's own location, not older than the
    /// record, and while no command is open for it.
    #[test]
    fn observe_stopped_applies_a_stop_or_a_lost_checkpoint_only() {
        let mut c = crate::coordinator::db::test_connection();
        let (here, then, now) = (fleet("agent-a"), 1_000_000, 2_000_000);
        let asleep = OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 3 },
        });
        let stopped = OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: "memory checkpoint dropped".into(),
        });
        let running = OrbState::known(StableOrbState::Running);
        let observed = |c: &Connection, id| get_orb(c, id).unwrap().unwrap().observation;

        let a = orb(&c, &asleep, then);
        let other = fleet("agent-b");
        assert_eq!(
            observe_stopped(&mut c, a, &other, 5, &stopped, now).unwrap(),
            None,
            "another location"
        );
        assert_eq!(
            observe_stopped(&mut c, a, &here, 4, &stopped, now).unwrap(),
            None,
            "older than the record"
        );
        c.execute(
            "INSERT INTO commands(operation_id, orb_id, generation, location_json, action_json,
                command_digest, status, created_ms, work_deadline_ms, cleanup_deadline_ms)
             VALUES (?1, ?2, 6, (SELECT location_json FROM orbs WHERE id = ?2), ?3, 'd', 'accepted', 0, 0, 0)",
            params![
                OperationId::generate().to_string(),
                a.to_string(),
                js(&Action::Spawn)
            ],
        )
        .unwrap();
        assert_eq!(
            observe_stopped(&mut c, a, &here, 6, &stopped, now).unwrap(),
            None,
            "a command is open"
        );
        c.execute("UPDATE commands SET status = 'terminal'", [])
            .unwrap();
        assert_eq!(
            observe_stopped(&mut c, a, &here, 6, &asleep, now).unwrap(),
            None,
            "asleep is no news"
        );
        assert_eq!(
            observe_stopped(&mut c, a, &here, 6, &running, now).unwrap(),
            None,
            "only stops are applied"
        );
        assert_eq!(observed(&c, a).state, asleep, "nothing applied so far");
        assert_eq!(
            observe_stopped(&mut c, a, &here, 6, &stopped, now).unwrap(),
            Some(asleep.clone()),
            "asleep, then lost its checkpoint"
        );
        let o = observed(&c, a);
        assert_eq!(
            (o.state, o.generation, o.observed_at_unix_ms),
            (stopped.clone(), 5, then),
            "stopped since it went to sleep"
        );

        let r = orb(&c, &running, then);
        assert_eq!(
            observe_stopped(&mut c, r, &here, 5, &stopped, now).unwrap(),
            Some(running.clone())
        );
        let o = observed(&c, r);
        assert_eq!(
            (o.state, o.observed_at_unix_ms),
            (stopped.clone(), now),
            "stopped since now"
        );

        let faulted = OrbState::Faulted {
            never_ran: false,
            last_known: StableOrbState::Running,
            reason: "inspect failed".into(),
        };
        let f = orb(&c, &faulted, then);
        assert_eq!(
            observe_stopped(&mut c, f, &here, 5, &stopped, now).unwrap(),
            None,
            "faulted"
        );
        assert_eq!(observed(&c, f).state, faulted);
    }

    /// Orbs count as not seen from when they begin to run until they have run for the whole
    /// window, less and less; one that runs and is started again (its thread goes on) does not.
    #[test]
    fn orbs_that_just_began_to_run_are_not_seen_yet() {
        let c = crate::coordinator::db::test_connection();
        let running = OrbState::known(StableOrbState::Running);
        let window = std::time::Duration::from_millis(1_000);
        let add = |kind: &str, commands: &[(Action, u64)]| {
            let id = orb(&c, &running, 0);
            c.execute(
                "INSERT INTO reservations(orb_id, backend_id, pool, vcpus, memory_bytes,
                    disk_bytes, kind) VALUES (?1, 'fleet', 'agent-a', 4, 0, 0, ?2)",
                params![id.to_string(), kind],
            )
            .unwrap();
            for (n, (action, at)) in commands.iter().enumerate() {
                let generation = n as u64 + 1;
                command(&c, id, generation, action, refused(), &running);
                c.execute(
                    "UPDATE commands SET created_ms = ?3 WHERE orb_id = ?1 AND generation = ?2",
                    params![id.to_string(), generation as i64, *at as i64],
                )
                .unwrap();
            }
        };
        let seen = |now| vcpus_not_seen(&c, "fleet", "agent-a", window, now).unwrap();
        // It has run for long, and its thread goes on; it no longer runs.
        add("running", &[(Action::Spawn, 1_000), (Action::Spawn, 9_990)]);
        add("stopped", &[(Action::Spawn, 9_990)]);
        assert_eq!(seen(10_000), 0.0);
        add("running", &[(Action::Spawn, 9_900), (Action::Spawn, 9_990)]);
        assert_eq!(seen(9_900), 4.0);
        assert_eq!(seen(10_400), 2.0);
        assert_eq!(seen(10_900), 0.0);
        // Awake again, by its thread or after a move.
        let pause = Action::Pause {
            publish_snapshot: None,
            keep_running: false,
        };
        for wake in [Action::Spawn, Action::Resume] {
            let slept = [
                (Action::Spawn, 1_000),
                (pause.clone(), 2_000),
                (wake, 20_000),
            ];
            add("running", &slept);
        }
        assert_eq!(seen(20_000), 8.0);
        // Again after a crash: while it starts, and once its host says how it did.
        let again = [(Action::Spawn, 1_000), (Action::Spawn, 30_000)];
        add("running", &again);
        assert_eq!(seen(30_000), 0.0);
        let set = |sql: &str| c.execute(sql, []).unwrap();
        set(
            "UPDATE orbs SET observation_json = replace(observation_json, 'running', 'uncreated')
             WHERE rowid = (SELECT max(rowid) FROM orbs)",
        );
        assert_eq!(seen(30_000), 4.0);
        set("UPDATE orbs SET observation_json = replace(observation_json, 'uncreated', 'running')");
        for (start, counts) in [
            (StartKind::ExistingDiskColdBoot, 4.0),
            (StartKind::AlreadyRunning, 0.0),
        ] {
            let spawned = ActionResult::Spawned {
                start,
                bootstrap_generation: 1,
                warning: None,
            };
            let outcome = serde_json::json!({ "result": { "Ok": spawned } });
            c.execute("UPDATE commands SET outcome_json = ?1", [js(&outcome)])
                .unwrap();
            assert_eq!(seen(30_000), counts);
        }
        let b = vcpus_not_seen(&c, "fleet", "agent-b", window, 20_000).unwrap();
        assert_eq!(b, 0.0);
    }

    /// An orb that its host saved for a restart runs again only where it is recorded to be, and
    /// is booked before it does.
    #[test]
    fn a_saved_orb_wakes_only_where_it_is() {
        let mut c = crate::coordinator::db::test_connection();
        let here = fleet("agent-a");
        let running = OrbState::known(StableOrbState::Running);
        let asleep = OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 3 },
        });
        let stopped = OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: "crash".into(),
        });
        let add = |c: &Connection, state: &OrbState| {
            let id = orb(c, state, 1_000);
            c.execute(
                "INSERT INTO reservations(orb_id, backend_id, pool, vcpus, memory_bytes,
                    disk_bytes, kind) VALUES (?1, 'fleet', 'agent-a', 0, 0, 0, 'stopped')",
                [id.to_string()],
            )
            .unwrap();
            id
        };
        let ask = |c: &mut Connection, id, at: &Location, generation| {
            wake_saved(c, id, at, generation, |s| s.resources, 3_000).unwrap()
        };
        let stays = |s: SavedOrb, why: &str| match s {
            SavedOrb::Stays(r) => assert!(r.contains(why), "{r}"),
            s => panic!("{why}: {s:?}"),
        };

        let id = add(&c, &running);
        assert_eq!(ask(&mut c, id, &here, 5), SavedOrb::Wakes);
        let at = get_orb(&c, id).unwrap().unwrap().observation;
        assert_eq!(at.observed_at_unix_ms, 1_000, "recorded so already");
        stays(ask(&mut c, id, &fleet("agent-b"), 5), "another host");
        stays(ask(&mut c, OrbId::generate(), &here, 5), "does not know it");
        let id = add(&c, &stopped);
        stays(ask(&mut c, id, &here, 5), "stopped");
        let id = add(&c, &OrbState::known(StableOrbState::Deleted));
        stays(ask(&mut c, id, &here, 5), "deleted");

        // Recorded asleep, by a coordinator that was told so: corrected, and booked.
        let id = add(&c, &asleep);
        assert_eq!(ask(&mut c, id, &here, 6), SavedOrb::Wakes);
        let at = get_orb(&c, id).unwrap().unwrap().observation;
        assert_eq!((at.state, at.generation), (running.clone(), 6));
        let vcpus: i64 = c
            .query_row(
                "SELECT vcpus FROM reservations WHERE orb_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(vcpus, 2);

        // A command decides while it is open; one that the host had is not forgotten.
        let id = add(&c, &running);
        c.execute(
            "INSERT INTO commands(operation_id, orb_id, generation, location_json, action_json,
                command_digest, status, created_ms, work_deadline_ms, cleanup_deadline_ms)
             VALUES (?1, ?2, 6, (SELECT location_json FROM orbs WHERE id = ?2), ?3, 'd', 'pending', 0, 0, 0)",
            params![
                OperationId::generate().to_string(),
                id.to_string(),
                js(&Action::Spawn)
            ],
        )
        .unwrap();
        assert_eq!(ask(&mut c, id, &here, 5), SavedOrb::Undecided);
        c.execute("UPDATE commands SET status = 'terminal'", [])
            .unwrap();
        assert_eq!(ask(&mut c, id, &here, 5), SavedOrb::Wakes, "never taken");
        c.execute("UPDATE commands SET accepted_ms = 1", [])
            .unwrap();
        stays(ask(&mut c, id, &here, 5), "commands since");
        assert_eq!(ask(&mut c, id, &here, 6), SavedOrb::Wakes);
    }

    /// An orb recorded asleep that its host reports running is recorded so, and booked;
    /// not on the word of another host or about another command, nor where the record is
    /// newer than the report, or a command, a move or a delete says what the orb is.
    #[test]
    fn observe_running_corrects_the_very_sleep_it_is_about_only() {
        let mut c = crate::coordinator::db::test_connection();
        let (here, then, asked, now) = (fleet("agent-a"), 1_000, 2_000, 3_000);
        let asleep = OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 3 },
        });
        let running = OrbState::known(StableOrbState::Running);
        let held = |c: &Connection, id: OrbId| -> (i64, i64, i64, String) {
            c.query_row(
                "SELECT vcpus, memory_bytes, disk_bytes, kind FROM reservations WHERE orb_id = ?1",
                [id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
        };
        let sleeper = |c: &Connection, state: &OrbState, at| {
            let id = orb(c, state, at);
            c.execute(
                "INSERT INTO reservations(orb_id, backend_id, pool, vcpus, memory_bytes,
                    disk_bytes, kind) VALUES (?1, 'fleet', 'agent-a', 0, 0, 0, 'stopped')",
                [id.to_string()],
            )
            .unwrap();
            id
        };
        let demand = |s: &crate::model::SpecTemplate| Resources {
            disk_bytes: 7,
            ..s.resources
        };
        let said = |c: &mut Connection, id, at: &Location, generation| {
            observe_running(c, id, at, generation, asked, demand, now).unwrap()
        };

        let a = sleeper(&c, &asleep, then);
        assert!(!said(&mut c, a, &fleet("agent-b"), 5), "another host");
        assert!(!said(&mut c, a, &here, 4), "older than the record");
        assert!(!said(&mut c, a, &here, 6), "a command not recorded here");
        let late = sleeper(&c, &asleep, asked);
        assert!(!said(&mut c, late, &here, 5), "asleep since it was asked");
        let stopped = OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: "crash".into(),
        });
        for state in [&stopped, &OrbState::known(StableOrbState::Deleted)] {
            let id = sleeper(&c, state, then);
            assert!(!said(&mut c, id, &here, 5), "{state:?}");
        }

        // Each of these holds it back for as long as it is there.
        let op = OperationId::generate().to_string();
        let id = a.to_string();
        for (what, set, unset) in [
            (
                "a command is open",
                format!(
                    "INSERT INTO commands(operation_id, orb_id, generation, location_json, action_json,
                        command_digest, status, created_ms, work_deadline_ms, cleanup_deadline_ms)
                     VALUES ('{op}', '{id}', 6, (SELECT location_json FROM orbs WHERE id = '{id}'),
                             '{}', 'd', 'accepted', 0, 0, 0)",
                    js(&Action::Spawn)
                ),
                "UPDATE commands SET status = 'terminal'",
            ),
            (
                "deleted",
                format!(
                    "INSERT INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
                     VALUES ('amp', 'x', '{id}', 1)"
                ),
                "DELETE FROM delete_tombstones",
            ),
            (
                "retired",
                format!("UPDATE orbs SET retired_ms = 1 WHERE id = '{id}'"),
                "UPDATE orbs SET retired_ms = NULL",
            ),
        ] {
            c.execute(&set, []).unwrap();
            assert!(!said(&mut c, a, &here, 5), "{what}");
            c.execute(unset, []).unwrap();
        }
        let rec = get_orb(&c, a).unwrap().unwrap().observation;
        assert_eq!((rec.state, rec.observed_at_unix_ms), (asleep, then));
        assert_eq!(held(&c, a), (0, 0, 0, "stopped".into()));

        assert!(said(&mut c, a, &here, 5));
        let rec = get_orb(&c, a).unwrap().unwrap().observation;
        assert_eq!(
            (rec.state, rec.generation, rec.observed_at_unix_ms),
            (running, 5, now)
        );
        assert_eq!(held(&c, a), (2, 2 * GIB as i64, 7, "running".into()));
        assert!(!said(&mut c, a, &here, 5), "no news");
    }

    /// A database older than the orb's agent: its next command is newer than the agent's last.
    #[test]
    fn a_database_catches_up_with_the_orbs_agent() {
        let mut c = crate::coordinator::db::test_connection();
        let id = orb(&c, &OrbState::known(StableOrbState::Uncreated), 1);
        reserve_stopped(&c, &get_orb(&c, id).unwrap().unwrap()).unwrap();
        let uncreated = OrbState::known(StableOrbState::Uncreated);
        // It may be starting there just now.
        catch_up(&mut c, id, 9, Some(&uncreated), 100).unwrap();
        let now = get_orb(&c, id).unwrap().unwrap();
        assert_eq!(now.last_issued_generation, 9);
        assert!(!never_started(&now));
        let running = OrbState::known(StableOrbState::Running);
        catch_up(&mut c, id, 11, Some(&running), 100).unwrap();
        let now = get_orb(&c, id).unwrap().unwrap();
        let seen = (now.observation.state.clone(), now.observation.generation);
        assert_eq!(seen, (running, 11));
        catch_up(&mut c, id, 3, None, 100).unwrap();
        let now = get_orb(&c, id).unwrap().unwrap();
        assert_eq!(now.last_issued_generation, 11, "never back");
        assert_eq!(sane_generation(5, 5 + MAX_BEHIND), Some(5 + MAX_BEHIND));
        assert_eq!(sane_generation(5, u64::MAX), None);
    }

    /// What is taken over replaces what was said of the orb, but not another one in use.
    #[test]
    fn an_orb_is_adopted_unless_its_thread_uses_another() {
        let c = crate::coordinator::db::test_connection();
        let asleep = OrbState::known(StableOrbState::Sleeping {
            checkpoint: SleepCheckpointRef { generation: 3 },
        });
        let id = orb(&c, &asleep, 1);
        reserve_stopped(&c, &get_orb(&c, id).unwrap().unwrap()).unwrap();
        let mut there = get_orb(&c, id).unwrap().unwrap();
        there.location = fleet("agent-b");
        there.last_issued_generation = 9;
        assert_eq!(adopt(&c, &there, 100).unwrap(), Ok(()));
        let now = get_orb(&c, id).unwrap().unwrap();
        assert_eq!(now.location, fleet("agent-b"));
        assert_eq!(now.last_issued_generation, 9);
        // One that was deleted here comes back, too.
        observe(&c, id, &OrbState::known(StableOrbState::Deleted), 9, 100).unwrap();
        retire_orb(&c, id).unwrap();
        assert_eq!(adopt(&c, &there, 100).unwrap(), Ok(()));
        assert!(get_orb_by_id_live(&c, id).unwrap().is_some());

        let mut other = there.clone();
        other.id = OrbId::generate();
        let e = adopt(&c, &other, 100).unwrap().unwrap_err();
        assert!(
            e.contains("another orb by now") && e.contains("agent-b"),
            "{e}"
        );
    }

    /// A command of `orb` at `generation`, terminal with `result` and `observed`.
    fn command(
        c: &Connection,
        orb: OrbId,
        generation: u64,
        action: &Action,
        result: Result<ActionResult, CommandFailure>,
        observed: &OrbState,
    ) {
        let outcome = CommandOutcome {
            result,
            observed: observed.clone(),
            processes: ProcessDisposition::NotApplicable,
            snapshot: SnapshotDisposition::NotRequested,
        };
        c.execute(
            "INSERT INTO commands(operation_id, orb_id, generation, location_json, action_json,
                command_digest, status, outcome_json, created_ms, terminal_ms, work_deadline_ms,
                cleanup_deadline_ms)
             VALUES (?1, ?2, ?3, (SELECT location_json FROM orbs WHERE id = ?2), ?4, 'd', 'terminal', ?5, 0, 1, 0, 0)",
            params![
                OperationId::generate().to_string(),
                orb.to_string(),
                generation as i64,
                js(action),
                js(&outcome)
            ],
        )
        .unwrap();
    }

    fn refused() -> Result<ActionResult, CommandFailure> {
        Err(CommandFailure {
            code: FailureCode::InsufficientMemory,
            message: "agent capacity exceeded".into(),
        })
    }

    /// An orb never started while its last command (nothing issued since, none open)
    /// left it known uncreated, none ever started or paused it and no delete has begun:
    /// with how that command failed.
    #[test]
    fn orbs_that_never_started_are_told_apart_with_their_last_failure() {
        let c = crate::coordinator::db::test_connection();
        let uncreated = OrbState::known(StableOrbState::Uncreated);
        let u = orb(&c, &uncreated, 0);
        command(&c, u, 3, &Action::Spawn, refused(), &uncreated);
        let not_ready = Err(CommandFailure {
            code: FailureCode::ImageNotReady,
            message: "preparing".into(),
        });
        command(&c, u, 4, &Action::Spawn, not_ready, &uncreated);
        command(&c, u, 5, &Action::Spawn, refused(), &uncreated);
        assert_eq!(
            unstarted(&c, u, 5).unwrap(),
            Some(Unstarted {
                last_failure: Some(FailureCode::InsufficientMemory),
                capacity_refusals: 1,
            }),
            "refusals for want of room count only in a row"
        );
        command(&c, u, 6, &Action::Spawn, refused(), &uncreated);
        c.execute(
            "UPDATE orbs SET last_issued_generation = 6, observation_generation = 6,
                observation_json = json_set(observation_json, '$.generation', 6) WHERE id = ?1",
            params![u.to_string()],
        )
        .unwrap();
        assert_eq!(unstarted(&c, u, 6).unwrap().unwrap().capacity_refusals, 2);

        // Nor did a pause that found nothing start it.
        let pause = Action::Pause {
            keep_running: false,
            publish_snapshot: None,
        };
        let paused = Ok(ActionResult::Paused { checkpoint: None });
        let p = orb(&c, &uncreated, 0);
        command(&c, p, 4, &Action::Spawn, refused(), &uncreated);
        command(&c, p, 5, &pause, paused, &uncreated);
        assert_eq!(unstarted(&c, p, 5).unwrap().unwrap().capacity_refusals, 1);
        assert_eq!(
            unstarted(&c, u, 5).unwrap(),
            None,
            "a newer generation was issued"
        );

        // It started once (a spawn succeeded): it has a disk somewhere.
        let s = orb(&c, &uncreated, 0);
        let spawned = Ok(ActionResult::Spawned {
            start: StartKind::NewDisk,
            bootstrap_generation: 4,
            warning: None,
        });
        command(
            &c,
            s,
            4,
            &Action::Spawn,
            spawned,
            &OrbState::known(StableOrbState::Running),
        );
        command(&c, s, 5, &Action::Spawn, refused(), &uncreated);
        assert_eq!(unstarted(&c, s, 5).unwrap(), None, "started before");

        for state in [
            OrbState::known(StableOrbState::Sleeping {
                checkpoint: SleepCheckpointRef { generation: 3 },
            }),
            OrbState::known(StableOrbState::DiskOnlyStopped {
                reason: "stopped".into(),
            }),
            OrbState::Faulted {
                never_ran: false,
                last_known: StableOrbState::Uncreated,
                reason: "disk is missing".into(),
            },
        ] {
            let o = orb(&c, &state, 0);
            assert_eq!(unstarted(&c, o, 5).unwrap(), None, "{state:?}");
        }
        // Its agent could not look, but is sure that nothing of it ran.
        let faulted = OrbState::Faulted {
            never_ran: true,
            last_known: StableOrbState::Uncreated,
            reason: "inspect failed".into(),
        };
        let f = orb(&c, &faulted, 0);
        command(&c, f, 5, &Action::Spawn, refused(), &faulted);
        assert!(unstarted(&c, f, 5).unwrap().is_some());

        let o = orb(&c, &uncreated, 0);
        c.execute(
            "INSERT INTO commands(operation_id, orb_id, generation, location_json, action_json,
                command_digest, status, created_ms, work_deadline_ms, cleanup_deadline_ms)
             VALUES (?1, ?2, 5, (SELECT location_json FROM orbs WHERE id = ?2), ?3, 'd', 'accepted', 0, 0, 0)",
            params![
                OperationId::generate().to_string(),
                o.to_string(),
                js(&Action::Spawn)
            ],
        )
        .unwrap();
        assert_eq!(unstarted(&c, o, 5).unwrap(), None, "a command is open");

        let d = orb(&c, &uncreated, 0);
        c.execute(
            "INSERT INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
             VALUES ('amp', ?1, ?2, 0)",
            params![format!("amp-{d}"), d.to_string()],
        )
        .unwrap();
        assert_eq!(unstarted(&c, d, 5).unwrap(), None, "being deleted");
    }

    /// A new incarnation of an orb that never started retires it in the command's own
    /// transaction (its Amp id is free only once the new one takes it), marks it for its
    /// old host to delete, and is refused, changing nothing, if the orb is no longer
    /// such an orb. Once that delete is done, nothing is left to clean up.
    #[test]
    fn a_new_incarnation_retires_an_orb_that_never_started_atomically() {
        let mut c = crate::coordinator::db::test_connection();
        let uncreated = OrbState::known(StableOrbState::Uncreated);
        let old = orb(&c, &uncreated, 0);
        command(&c, old, 5, &Action::Spawn, refused(), &uncreated);
        let rec = get_orb(&c, old).unwrap().unwrap();
        let plan = |retire: (OrbId, u64)| {
            let mut new = rec.clone();
            new.id = OrbId::generate();
            new.location = fleet("agent-b");
            new.last_issued_generation = 1;
            CreatePlan {
                invocation_id: InvocationId::generate(),
                orb_id: new.id,
                new_orb: Some(new),
                prev_generation: 0,
                generation: 1,
                operation_id: OperationId::generate(),
                to: None,
                action: Action::Spawn,
                command_digest: "d".into(),
                fingerprint: None,
                work_deadline_ms: 0,
                cleanup_deadline_ms: 0,
                reservation: None,
                tombstone: None,
                sealed: None,
                retire: Some(retire),
            }
        };
        let identity = |c: &Connection| {
            get_orb_by_identity(c, "amp", &format!("amp-{old}"))
                .unwrap()
                .map(|o| o.id)
        };

        // Stale: a newer generation was issued meanwhile.
        assert!(create_command(&mut c, &plan((old, 4))).is_err());
        assert_eq!(identity(&c), Some(old), "nothing changed");
        assert!(retired_undeleted(&c).unwrap().is_empty());

        let p = plan((old, 5));
        create_command(&mut c, &p).unwrap();
        assert_eq!(
            identity(&c),
            Some(p.orb_id),
            "the new incarnation has the Amp id"
        );
        assert!(is_tombstoned(&c, old).unwrap());
        assert!(!is_tombstoned(&c, p.orb_id).unwrap());
        let pending: Vec<OrbId> = retired_undeleted(&c)
            .unwrap()
            .iter()
            .map(|o| o.id)
            .collect();
        assert_eq!(pending, vec![old]);
        assert!(
            create_command(&mut c, &plan((old, 5))).is_err(),
            "retired once"
        );

        // A delete that failed (its host was busy): still to do, the try counted.
        command(
            &c,
            old,
            6,
            &Action::Delete,
            Err(CommandFailure {
                code: FailureCode::BackendFailure,
                message: "busy".into(),
            }),
            &uncreated,
        );
        let pending = retired_undeleted(&c).unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|o| (o.id, o.attempts, o.last_attempt_ms))
                .collect::<Vec<_>>(),
            vec![(old, 1, Some(0))]
        );
        // Its old host deleted it.
        command(
            &c,
            old,
            7,
            &Action::Delete,
            Ok(ActionResult::Deleted),
            &OrbState::known(StableOrbState::Deleted),
        );
        c.execute(
            "UPDATE orbs SET observation_json = ?2, last_issued_generation = 7 WHERE id = ?1",
            params![
                old.to_string(),
                js(&VersionedObservation {
                    state: OrbState::known(StableOrbState::Deleted),
                    generation: 7,
                    observed_at_unix_ms: 0,
                })
            ],
        )
        .unwrap();
        assert!(retired_undeleted(&c).unwrap().is_empty());

        // A host that cannot run an orb (no runtime for it there) created nothing of it:
        // its answer to the delete ends the cleanup.
        let other = orb(&c, &uncreated, 0);
        command(&c, other, 5, &Action::Spawn, refused(), &uncreated);
        let rec = get_orb(&c, other).unwrap().unwrap();
        let mut p = plan((other, 5));
        p.new_orb.as_mut().unwrap().identity = rec.identity.clone();
        create_command(&mut c, &p).unwrap();
        assert_eq!(retired_undeleted(&c).unwrap().len(), 1);
        command(
            &c,
            other,
            6,
            &Action::Delete,
            Err(CommandFailure {
                code: FailureCode::UnsupportedCapability,
                message: "this agent has no runtime for the orb's execution target".into(),
            }),
            &uncreated,
        );
        assert!(retired_undeleted(&c).unwrap().is_empty());
    }

    /// An orb with `resources`, memory-preserving or not, recorded `state` at
    /// `observed_at`, with a `kind` reservation in `pool`.
    fn sized_orb(
        c: &Connection,
        resources: Resources,
        memory_preserving: bool,
        state: &OrbState,
        observed_at: u64,
        pool: &str,
        kind: &str,
    ) -> OrbRecord {
        let id = orb(c, state, observed_at);
        let mut rec = get_orb(c, id).unwrap().unwrap();
        rec.spec.template.resources = resources;
        if !memory_preserving {
            rec.spec.template.pause_policy = PausePolicy::DiskOnly;
        }
        c.execute_batch("DROP TRIGGER orbs_identity_immutable").ok();
        c.execute(
            "UPDATE orbs SET spec_json = ?2 WHERE id = ?1",
            params![id.to_string(), js(&rec.spec)],
        )
        .unwrap();
        c.execute(
            "INSERT INTO reservations(orb_id, backend_id, pool, vcpus, memory_bytes, disk_bytes,
                kind) VALUES (?1, 'fleet', ?2, 0, 0, 0, ?3)",
            params![id.to_string(), pool, kind],
        )
        .unwrap();
        rec
    }

    /// The largest wake among the orbs that may wake there, per
    /// resource and net of what their host reports their wakes free (for the generation
    /// they sleep on), computed by the database exactly as `wake_demand` sizes each
    /// wake; not for orbs running, being deleted, faulted, retired, asleep before
    /// `since`, or in another pool.
    #[test]
    fn the_largest_wake_that_may_come_per_resource() {
        let c = crate::coordinator::db::test_connection();
        let policy = crate::coordinator::core::Policy {
            running_orb_disk_headroom: 10 * GIB,
            idle_orb_ttl: None,
        };
        let res = |vcpus, mem_gib: u64, disk_gib: u64| Resources {
            vcpus,
            memory_bytes: mem_gib * GIB,
            disk_bytes: disk_gib * GIB,
        };
        let asleep = |g| {
            OrbState::known(StableOrbState::Sleeping {
                checkpoint: SleepCheckpointRef { generation: g },
            })
        };
        let stopped = OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: "stopped".into(),
        });
        let (since, recent) = (1_000, 2_000);
        let big = sized_orb(
            &c,
            res(8, 32, 100),
            true,
            &asleep(9),
            recent,
            "a",
            "stopped",
        );
        let small = sized_orb(&c, res(2, 4, 50), true, &stopped, recent, "a", "stopped");
        let disk_only = sized_orb(&c, res(1, 1, 5), false, &stopped, recent, "a", "stopped");
        // None of these may wake here soon.
        let huge = res(32, 128, 500);
        sized_orb(&c, huge, true, &asleep(1), recent, "a", "running");
        sized_orb(&c, huge, true, &asleep(1), recent, "b", "stopped");
        sized_orb(&c, huge, true, &asleep(1), since - 1, "a", "stopped");
        let faulted = OrbState::Faulted {
            never_ran: false,
            last_known: StableOrbState::Sleeping {
                checkpoint: SleepCheckpointRef { generation: 1 },
            },
            reason: "inspect failed".into(),
        };
        sized_orb(&c, huge, true, &faulted, recent, "a", "stopped");
        let tomb = sized_orb(&c, huge, true, &asleep(1), recent, "a", "stopped");
        c.execute(
            "INSERT INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
             VALUES ('amp', ?1, ?2, 0)",
            params![format!("amp-{}", tomb.id), tomb.id.to_string()],
        )
        .unwrap();
        let retired = sized_orb(&c, huge, true, &asleep(1), recent, "a", "stopped");
        retire_orb(&c, retired.id).unwrap();

        let freed = |g, gib: u64| crate::backend::WakeRelease {
            checkpoint_generation: g,
            bytes: gib * GIB,
        };
        let room = |releases: &[(OrbId, crate::backend::WakeRelease)]| {
            largest_wake(&c, "fleet", "a", 10 * GIB, since, releases, None).unwrap()
        };
        // For a guest: only orbs of some types, and that fit a host of this size.
        let own = |types: &[&str], size| {
            let types: Vec<_> = types.iter().map(|t| t.to_string()).collect();
            largest_wake(&c, "fleet", "a", 10 * GIB, since, &[], Some((&types, size))).unwrap()
        };
        let its = big.offering_id.as_str();
        assert_eq!(own(&[its], res(8, 32, 0)), res(8, 32, 42));
        assert_eq!(own(&[its], res(4, 32, 0)), res(2, 4, 14));
        assert_eq!(own(&["other"], res(8, 32, 0)), Resources::default());
        // The big one held in RAM: its wake frees its checkpoint room; the small one
        // stopped without a checkpoint needs its growth and its next checkpoint.
        let releases = [(big.id, freed(9, 32))];
        assert_eq!(room(&releases), res(8, 32, 14));
        // As `wake_demand` would size each one.
        let by_rust = [&big, &small, &disk_only]
            .iter()
            .map(|o| {
                let r = releases.iter().find(|(id, _)| *id == o.id).map(|(_, r)| *r);
                crate::coordinator::core::wake_demand(
                    &policy,
                    &o.spec.template,
                    &o.observation.state,
                    r,
                )
            })
            .fold(Resources::default(), |a, n| Resources {
                vcpus: a.vcpus.max(n.vcpus),
                memory_bytes: a.memory_bytes.max(n.memory_bytes),
                disk_bytes: a.disk_bytes.max(n.disk_bytes),
            });
        assert_eq!(room(&releases), by_rust);
        // Nothing reported for it (a checkpoint on disk a Firecracker VM keeps mapped),
        // or for another generation: its whole headroom.
        assert_eq!(room(&[]), res(8, 32, 42));
        assert_eq!(room(&[(big.id, freed(8, 32))]), res(8, 32, 42));
        assert_eq!(
            largest_wake(&c, "fleet", "empty", 10 * GIB, since, &[], None).unwrap(),
            Resources::default()
        );
    }

    /// The hosts that refused an Amp orb before it started are where its incarnations
    /// retired for a new placement were, lately; not where an incarnation that ran was
    /// (deleted and replaced), nor long ago.
    #[test]
    fn refused_hosts_are_where_incarnations_that_never_started_were() {
        let c = crate::coordinator::db::test_connection();
        c.execute_batch("DROP TRIGGER orbs_identity_immutable")
            .unwrap();
        let uncreated = OrbState::known(StableOrbState::Uncreated);
        let retire_at = |id: OrbId, at: u64, agent: &str| {
            c.execute(
                "UPDATE orbs SET retired_ms = ?2, location_json = ?3, amp_orb_id = 'amp-x'
                 WHERE id = ?1",
                params![id.to_string(), at as i64, js(&fleet(agent))],
            )
            .unwrap();
            c.execute(
                "INSERT INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
                 VALUES ('amp', 'amp-x', ?1, 0)",
                params![id.to_string()],
            )
            .unwrap();
        };
        let a = orb(&c, &uncreated, 0);
        retire_at(a, 5_000, "agent-a");
        let b = orb(&c, &uncreated, 0);
        retire_at(b, 6_000, "agent-b");
        let long_ago = orb(&c, &uncreated, 0);
        retire_at(long_ago, 100, "agent-c");
        let ran = orb(&c, &OrbState::known(StableOrbState::Deleted), 0);
        let spawned = Ok(ActionResult::Spawned {
            start: StartKind::NewDisk,
            bootstrap_generation: 1,
            warning: None,
        });
        command(
            &c,
            ran,
            1,
            &Action::Spawn,
            spawned,
            &OrbState::known(StableOrbState::Running),
        );
        retire_at(ran, 7_000, "agent-d");
        assert_eq!(
            refused_hosts(&c, "amp", "amp-x", 1_000).unwrap(),
            vec![fleet("agent-b"), fleet("agent-a")]
        );
        assert!(refused_hosts(&c, "amp", "amp-y", 0).unwrap().is_empty());
    }

    /// The rows of an incarnation retired for a new placement go once nothing is left to
    /// do for it and it is old enough: its old host deleted it, cannot run it, or was
    /// sent every delete it gets. Not before, not one that ran, not a live orb.
    #[test]
    fn retired_incarnations_are_pruned_once_settled() {
        let mut c = crate::coordinator::db::test_connection();
        let uncreated = OrbState::known(StableOrbState::Uncreated);
        let deleted = OrbState::known(StableOrbState::Deleted);
        let retired = |c: &Connection, state: &OrbState, at: u64| {
            let id = orb(c, state, 0);
            c.execute(
                "UPDATE orbs SET retired_ms = ?2 WHERE id = ?1",
                params![id.to_string(), at as i64],
            )
            .unwrap();
            c.execute(
                "INSERT INTO delete_tombstones(amp_endpoint, amp_orb_id, orb_id, created_ms)
                 VALUES ('amp', ?1, ?2, 0)",
                params![format!("amp-{id}"), id.to_string()],
            )
            .unwrap();
            id
        };
        let busy = || {
            Err(CommandFailure {
                code: FailureCode::BackendFailure,
                message: "busy".into(),
            })
        };
        let done = retired(&c, &deleted, 100);
        command(&c, done, 5, &Action::Spawn, refused(), &uncreated);
        command(
            &c,
            done,
            6,
            &Action::Delete,
            Ok(ActionResult::Deleted),
            &deleted,
        );
        let unsupported = retired(&c, &uncreated, 100);
        let no_runtime = Err(CommandFailure {
            code: FailureCode::UnsupportedCapability,
            message: "no runtime".into(),
        });
        command(&c, unsupported, 6, &Action::Delete, no_runtime, &uncreated);
        let gave_up = retired(&c, &uncreated, 100);
        command(&c, gave_up, 6, &Action::Delete, busy(), &uncreated);
        command(&c, gave_up, 7, &Action::Delete, busy(), &uncreated);
        let pending = retired(&c, &uncreated, 100);
        command(&c, pending, 6, &Action::Delete, busy(), &uncreated);
        let young = retired(&c, &deleted, 5_000);
        let ran = retired(&c, &deleted, 100);
        let spawned = Ok(ActionResult::Spawned {
            start: StartKind::NewDisk,
            bootstrap_generation: 1,
            warning: None,
        });
        command(
            &c,
            ran,
            4,
            &Action::Spawn,
            spawned,
            &OrbState::known(StableOrbState::Running),
        );
        let live = orb(&c, &uncreated, 0);

        assert_eq!(prune_retired_unstarted(&mut c, 1_000, 2).unwrap(), 3);
        let left = |c: &Connection, id: OrbId| get_orb(c, id).unwrap().is_some();
        for id in [done, unsupported, gave_up] {
            assert!(!left(&c, id));
            assert!(orb_commands(&c, id, 10).unwrap().is_empty());
            assert!(!is_tombstoned(&c, id).unwrap());
        }
        for id in [pending, young, ran, live] {
            assert!(left(&c, id));
        }
    }
}
