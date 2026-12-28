//! Agent SQLite store, owned by one dedicated thread that runs closures sent over a
//! channel. All delivery decisions and result commits are single transactions.
//!
//! Tables: `meta` (highest controller epoch), `receipts` (one row per accepted
//! operation: command + orb definition, sealed guest env, pinned deadlines, progress
//! markers, terminal outcome, acked), `tombstones` (cancel-before-accept) and `orbs`
//! (highest accepted generation, created flag, last observed state, next checkpoint
//! generation, maintenance restore intent), `moves` (this agent's part in moves of orbs
//! between agents, see `super::moves`) and `imported_orbs` (definitions of the orbs that
//! came from another agent, which no receipt here has until their next command).

use crate::model::{
    Command, CommandFailure, CommandOutcome, FailureCode, OrbDefinition, OrbState, StableOrbState,
    StartKind,
};
use crate::model::{Fenced, Held, Holding, Import, MoveId, OperationId, OrbId, SleepCheckpointRef};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

type Job = Box<dyn FnOnce(&mut Connection) + Send>;

#[derive(Clone)]
pub struct Db {
    tx: std::sync::mpsc::Sender<Job>,
}

impl Db {
    /// Opens (creating if needed) the database and starts the owning thread.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let mut conn = Connection::open(path)?;
        init(&mut conn)?;
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("orbd-agent-db".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job(&mut conn);
                }
            })?;
        Ok(Self { tx })
    }

    /// Runs `f` on the DB thread.
    pub async fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<R> + Send + 'static,
    ) -> anyhow::Result<R> {
        let (otx, orx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Box::new(move |c| {
                let _ = otx.send(f(c));
            }))
            .map_err(|_| anyhow::anyhow!("agent database thread has stopped"))?;
        Ok(orx
            .await
            .map_err(|_| anyhow::anyhow!("agent database thread has stopped"))??)
    }
}

/// Bump on any schema change; there is no upgrade path (greenfield).
const SCHEMA_VERSION: i64 = 2;

const SCHEMA: &str = "CREATE TABLE meta (
            key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE receipts (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL UNIQUE,
            orb_id TEXT NOT NULL,
            generation INTEGER NOT NULL,
            command_digest TEXT NOT NULL,
            command_json TEXT NOT NULL,
            orb_json TEXT NOT NULL,
            sealed_env BLOB NOT NULL,
            work_deadline_unix_ms INTEGER NOT NULL,
            cleanup_deadline_unix_ms INTEGER NOT NULL,
            accepted_at_unix_ms INTEGER NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('accepted','terminal')),
            progress_json TEXT NOT NULL DEFAULT '{}',
            outcome_json TEXT,
            completed_at_unix_ms INTEGER,
            acked INTEGER NOT NULL DEFAULT 0);
         CREATE INDEX receipts_status ON receipts(status, acked);
         CREATE TABLE tombstones (
            operation_id TEXT PRIMARY KEY,
            orb_id TEXT NOT NULL,
            recorded_at_unix_ms INTEGER NOT NULL);
         CREATE TABLE orbs (
            orb_id TEXT PRIMARY KEY,
            highest_generation INTEGER NOT NULL,
            created INTEGER NOT NULL DEFAULT 0,
            last_state_json TEXT,
            next_checkpoint_generation INTEGER NOT NULL DEFAULT 1,
            restore_json TEXT);
         CREATE TABLE project_snapshots (
            key TEXT PRIMARY KEY,
            published_at_unix_ms INTEGER NOT NULL);";

/// Added after version 2 without a new version: an older agent opens the database and
/// does not see them. `state` is a [`MoveState`].
const ADDED: &str = "CREATE TABLE IF NOT EXISTS moves (
            move_id TEXT PRIMARY KEY,
            orb_id TEXT NOT NULL,
            state TEXT NOT NULL,
            orb_json TEXT NOT NULL,
            part_json TEXT NOT NULL,
            at_unix_ms INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS moves_orb ON moves(orb_id);
         CREATE TABLE IF NOT EXISTS imported_orbs (
            orb_id TEXT PRIMARY KEY,
            orb_json TEXT NOT NULL,
            at_unix_ms INTEGER NOT NULL);";

fn init(conn: &mut Connection) -> anyhow::Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let current: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    match current {
        SCHEMA_VERSION => {}
        0 => {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }
        v => anyhow::bail!(
            "agent database schema version {v} is not {SCHEMA_VERSION} (this orbd); orbd has \
             no upgrade path: delete the agent state directory to start over"
        ),
    }
    conn.execute_batch(ADDED)?;
    Ok(())
}

// --- records ----------------------------------------------------------------

/// Durable step markers so a restarted executor knows what it already decided/did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Progress {
    pub start: Option<StartPlan>,
    pub bootstrapped: bool,
    pub pause: Option<PausePlan>,
    pub checkpoint_failed: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartPlan {
    pub kind: StartKind,
    pub checkpoint: Option<SleepCheckpointRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum PausePlan {
    Checkpoint { generation: u64 },
    ColdStop,
}

#[derive(Clone, Debug)]
pub struct Receipt {
    pub operation_id: OperationId,
    pub command: Command,
    pub orb: OrbDefinition,
    pub sealed_env: Vec<u8>,
    pub work_deadline_unix_ms: u64,
    pub cleanup_deadline_unix_ms: u64,
    pub terminal: bool,
    pub progress: Progress,
    pub outcome: Option<CommandOutcome>,
}

#[derive(Clone, Debug)]
pub struct OrbRow {
    pub orb_id: OrbId,
    pub highest_generation: u64,
    pub created: bool,
    pub last_state: Option<OrbState>,
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializes")
}

fn from_json<T: for<'de> Deserialize<'de>>(s: &str) -> rusqlite::Result<T> {
    serde_json::from_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

const RECEIPT_COLS: &str = "command_json, orb_json, sealed_env, work_deadline_unix_ms, \
     cleanup_deadline_unix_ms, status, progress_json, outcome_json, operation_id";

fn receipt_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Receipt> {
    let outcome: Option<String> = r.get(7)?;
    let op: String = r.get(8)?;
    Ok(Receipt {
        operation_id: crate::model::wire::operation_id(&op).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
        })?,
        command: from_json(&r.get::<_, String>(0)?)?,
        orb: from_json(&r.get::<_, String>(1)?)?,
        sealed_env: r.get(2)?,
        work_deadline_unix_ms: r.get::<_, i64>(3)? as u64,
        cleanup_deadline_unix_ms: r.get::<_, i64>(4)? as u64,
        terminal: r.get::<_, String>(5)? == "terminal",
        progress: from_json(&r.get::<_, String>(6)?)?,
        outcome: outcome.map(|s| from_json(&s)).transpose()?,
    })
}

pub fn get_receipt(conn: &Connection, op: OperationId) -> rusqlite::Result<Option<Receipt>> {
    conn.query_row(
        &format!("SELECT {RECEIPT_COLS} FROM receipts WHERE operation_id = ?1"),
        [op.to_string()],
        receipt_from_row,
    )
    .optional()
}

/// Accepted-but-not-terminal receipts in acceptance order.
pub fn list_unfinished(conn: &Connection) -> rusqlite::Result<Vec<Receipt>> {
    let mut st = conn.prepare(&format!(
        "SELECT {RECEIPT_COLS} FROM receipts WHERE status = 'accepted' ORDER BY seq"
    ))?;
    st.query_map([], receipt_from_row)?.collect()
}

/// Terminal receipts whose completion has not been acknowledged.
pub fn list_unacked(conn: &Connection) -> rusqlite::Result<Vec<Receipt>> {
    let mut st = conn.prepare(&format!(
        "SELECT {RECEIPT_COLS} FROM receipts WHERE status = 'terminal' AND acked = 0 ORDER BY seq"
    ))?;
    st.query_map([], receipt_from_row)?.collect()
}

// --- meta / epoch -----------------------------------------------------------

pub fn highest_epoch(conn: &Connection) -> rusqlite::Result<u64> {
    let v: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'controller_epoch'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.and_then(|s| s.parse().ok()).unwrap_or(0))
}

fn set_epoch(tx: &Transaction<'_>, epoch: u64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO meta(key, value) VALUES ('controller_epoch', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [epoch.to_string()],
    )?;
    Ok(())
}

/// Records `epoch` if higher than seen. Returns false when `epoch` is stale.
pub fn observe_epoch(conn: &mut Connection, epoch: u64) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    let cur = highest_epoch(&tx)?;
    if epoch > cur {
        set_epoch(&tx, epoch)?;
    }
    tx.commit()?;
    Ok(epoch >= cur)
}

// --- delivery decision ------------------------------------------------------

pub struct NewReceipt {
    pub command: Command,
    pub orb: OrbDefinition,
    /// The coordinator says that the orb was started before.
    pub orb_exists: bool,
    pub sealed_env: Vec<u8>,
    pub work_deadline_unix_ms: u64,
    pub cleanup_deadline_unix_ms: u64,
    pub now_unix_ms: u64,
}

pub enum Decision {
    Rejected(CommandFailure),
    /// Known operation with the same digest: replay Accepted (+ Completed if terminal).
    Replay(Box<Receipt>),
    /// Newly and durably accepted.
    Accepted,
}

fn reject(code: FailureCode, msg: impl Into<String>) -> Decision {
    Decision::Rejected(CommandFailure {
        code,
        message: msg.into(),
    })
}

/// Steps 1–5 of delivery handling in one transaction.
pub fn decide_delivery(
    conn: &mut Connection,
    epoch: u64,
    new: NewReceipt,
) -> rusqlite::Result<Decision> {
    let tx = conn.transaction()?;
    let cur = highest_epoch(&tx)?;
    if epoch < cur {
        return Ok(reject(
            FailureCode::StaleController,
            format!("controller epoch {epoch} is below the highest seen ({cur})"),
        ));
    }
    if epoch > cur {
        set_epoch(&tx, epoch)?;
    }
    let op = new.command.operation_id;
    if let Some(existing) = get_receipt(&tx, op)? {
        tx.commit()?;
        if existing.command.command_digest != new.command.command_digest {
            return Ok(reject(
                FailureCode::OperationConflict,
                "operation id reused with a different command digest",
            ));
        }
        return Ok(Decision::Replay(Box::new(existing)));
    }
    let tomb: bool = tx
        .query_row(
            "SELECT 1 FROM tombstones WHERE operation_id = ?1",
            [op.to_string()],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if tomb {
        tx.commit()?;
        return Ok(reject(
            FailureCode::Cancelled,
            "cancelled before acceptance",
        ));
    }
    let orb = new.command.orb_id.to_string();
    // An orb leaving this agent, or arriving and not here yet, is not to be touched: it
    // may live on the other one by now (see `super::moves`).
    if open_move_of(&tx, new.command.orb_id)?.is_some() {
        tx.commit()?;
        return Ok(reject(
            FailureCode::BackendUnavailable,
            "the orb is being moved to another agent",
        ));
    }
    // Never "deleted", which would have the coordinator start a new, empty orb: one that
    // sends commands here was restored from a backup older than the move.
    if let Some(m) = last_move_of(&tx, new.command.orb_id)?
        && m.state == MoveState::Released
    {
        let to = m.peer().to_owned();
        tx.commit()?;
        return Ok(reject(
            FailureCode::BackendUnavailable,
            format!("the orb was moved to {to}; this agent no longer has it"),
        ));
    }
    // A new disk in place of one that is elsewhere, or lost, would pass for the orb.
    if new.orb_exists
        && matches!(new.command.action, crate::model::Action::Spawn)
        && !get_orb(&tx, new.command.orb_id)?.is_some_and(|r| r.created && !r.is_deleted())
    {
        tx.commit()?;
        return Ok(reject(
            FailureCode::BackendUnavailable,
            "the orb exists, but this agent has no disk of it: not starting an empty one",
        ));
    }
    let highest: Option<i64> = tx
        .query_row(
            "SELECT highest_generation FROM orbs WHERE orb_id = ?1",
            [&orb],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(h) = highest
        && new.command.generation <= h as u64
    {
        tx.commit()?;
        return Ok(reject(
            FailureCode::StaleGeneration,
            format!(
                "generation {} is not above the highest accepted ({h})",
                new.command.generation
            ),
        ));
    }
    // Any accepted command supersedes a maintenance restore intent.
    tx.execute(
        "INSERT INTO orbs(orb_id, highest_generation) VALUES (?1, ?2)
         ON CONFLICT(orb_id) DO UPDATE SET highest_generation = excluded.highest_generation,
            restore_json = NULL",
        params![orb, new.command.generation as i64],
    )?;
    // The receipt has the orb's definition from here on, whatever the clocks say.
    tx.execute("DELETE FROM imported_orbs WHERE orb_id = ?1", [&orb])?;
    tx.execute(
        "INSERT INTO receipts(operation_id, orb_id, generation, command_digest, command_json,
            orb_json, sealed_env, work_deadline_unix_ms, cleanup_deadline_unix_ms,
            accepted_at_unix_ms, status)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'accepted')",
        params![
            op.to_string(),
            orb,
            new.command.generation as i64,
            new.command.command_digest.0,
            json(&new.command),
            json(&new.orb),
            new.sealed_env,
            new.work_deadline_unix_ms as i64,
            new.cleanup_deadline_unix_ms as i64,
            new.now_unix_ms as i64,
        ],
    )?;
    tx.commit()?;
    Ok(Decision::Accepted)
}

// --- cancel -----------------------------------------------------------------

pub enum CancelDecision {
    RecordedBeforeAccept,
    Cancelling,
    AlreadyTerminal,
}

pub fn cancel_operation(
    conn: &mut Connection,
    op: OperationId,
    orb: OrbId,
    now: u64,
) -> rusqlite::Result<CancelDecision> {
    let tx = conn.transaction()?;
    let status: Option<String> = tx
        .query_row(
            "SELECT status FROM receipts WHERE operation_id = ?1",
            [op.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    let d = match status.as_deref() {
        Some("terminal") => CancelDecision::AlreadyTerminal,
        Some(_) => CancelDecision::Cancelling,
        None => {
            tx.execute(
                "INSERT OR IGNORE INTO tombstones(operation_id, orb_id, recorded_at_unix_ms)
                 VALUES (?1, ?2, ?3)",
                params![op.to_string(), orb.to_string(), now as i64],
            )?;
            CancelDecision::RecordedBeforeAccept
        }
    };
    tx.commit()?;
    Ok(d)
}

pub fn tombstone_orb(conn: &Connection, op: OperationId) -> rusqlite::Result<Option<OrbId>> {
    let v: Option<String> = conn
        .query_row(
            "SELECT orb_id FROM tombstones WHERE operation_id = ?1",
            [op.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.and_then(|s| crate::model::wire::orb_id(&s).ok()))
}

// --- executor writes --------------------------------------------------------

pub fn save_progress(conn: &Connection, op: OperationId, p: &Progress) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE receipts SET progress_json = ?2 WHERE operation_id = ?1",
        params![op.to_string(), json(p)],
    )?;
    Ok(())
}

/// Durably records "this operation is about to create the orb's disk": sets the orb's
/// created flag and the start plan in one transaction.
pub fn begin_create(
    conn: &mut Connection,
    op: OperationId,
    orb: OrbId,
    progress: &Progress,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE orbs SET created = 1 WHERE orb_id = ?1",
        [orb.to_string()],
    )?;
    save_progress(&tx, op, progress)?;
    tx.commit()
}

/// The orb has no disk after all (first start failed before creating anything).
pub fn clear_created(conn: &Connection, orb: OrbId) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE orbs SET created = 0 WHERE orb_id = ?1",
        [orb.to_string()],
    )?;
    Ok(())
}

/// Allocates the orb's next checkpoint generation and records it in the progress.
pub fn allocate_checkpoint_generation(
    conn: &mut Connection,
    op: OperationId,
    orb: OrbId,
    progress: &mut Progress,
) -> rusqlite::Result<u64> {
    let tx = conn.transaction()?;
    let g: i64 = tx.query_row(
        "SELECT next_checkpoint_generation FROM orbs WHERE orb_id = ?1",
        [orb.to_string()],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE orbs SET next_checkpoint_generation = ?2 WHERE orb_id = ?1",
        params![orb.to_string(), g + 1],
    )?;
    progress.pause = Some(PausePlan::Checkpoint {
        generation: g as u64,
    });
    save_progress(&tx, op, progress)?;
    tx.commit()?;
    Ok(g as u64)
}

/// Allocates the orb's next checkpoint generation outside any operation (agent drain).
pub fn allocate_maintenance_checkpoint(conn: &mut Connection, orb: OrbId) -> rusqlite::Result<u64> {
    let tx = conn.transaction()?;
    let g: i64 = tx.query_row(
        "SELECT next_checkpoint_generation FROM orbs WHERE orb_id = ?1",
        [orb.to_string()],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE orbs SET next_checkpoint_generation = ?2 WHERE orb_id = ?1",
        params![orb.to_string(), g + 1],
    )?;
    tx.commit()?;
    Ok(g as u64)
}

/// Restore the orb from `checkpoint` when the agent starts again, unless a command
/// with a generation above `generation` is accepted first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreIntent {
    pub generation: u64,
    pub checkpoint: SleepCheckpointRef,
}

/// Records what a maintenance step observed, with the restore intent it leaves.
pub fn record_maintenance(
    conn: &Connection,
    orb: OrbId,
    state: &OrbState,
    intent: Option<&RestoreIntent>,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE orbs SET last_state_json = ?2, restore_json = ?3 WHERE orb_id = ?1",
        params![orb.to_string(), json(state), intent.map(json)],
    )?;
    Ok(())
}

/// Records a project snapshot published on this host (idempotent).
pub fn record_project_snapshot(
    conn: &Connection,
    key: &crate::model::ProjectSnapshotKey,
    now: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO project_snapshots(key, published_at_unix_ms) VALUES (?1, ?2)",
        params![key.as_str(), now as i64],
    )?;
    Ok(())
}

/// Forgets a project snapshot deleted from this host.
pub fn forget_project_snapshot(conn: &Connection, key: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM project_snapshots WHERE key = ?1", params![key])?;
    Ok(())
}

pub fn list_project_snapshots(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = conn.prepare("SELECT key FROM project_snapshots ORDER BY key")?;
    st.query_map([], |r| r.get(0))?.collect()
}

pub fn set_last_state(conn: &Connection, orb: OrbId, state: &OrbState) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE orbs SET last_state_json = ?2 WHERE orb_id = ?1",
        params![orb.to_string(), json(state)],
    )?;
    Ok(())
}

pub fn list_restore_intents(conn: &Connection) -> rusqlite::Result<Vec<(OrbRow, RestoreIntent)>> {
    let mut st = conn.prepare(&format!(
        "SELECT {ORB_COLS}, restore_json FROM orbs WHERE restore_json IS NOT NULL ORDER BY orb_id"
    ))?;
    st.query_map([], |r| {
        Ok((orb_from_row(r)?, from_json(&r.get::<_, String>(4)?)?))
    })?
    .collect()
}

pub fn complete(
    conn: &mut Connection,
    op: OperationId,
    orb: OrbId,
    outcome: &CommandOutcome,
    now: u64,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE receipts SET status = 'terminal', outcome_json = ?2, completed_at_unix_ms = ?3
         WHERE operation_id = ?1",
        params![op.to_string(), json(outcome), now as i64],
    )?;
    tx.execute(
        "UPDATE orbs SET last_state_json = ?2 WHERE orb_id = ?1",
        params![orb.to_string(), json(&outcome.observed)],
    )?;
    tx.commit()
}

pub fn ack(conn: &Connection, op: OperationId) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE receipts SET acked = 1 WHERE operation_id = ?1 AND status = 'terminal'",
        [op.to_string()],
    )?;
    Ok(())
}

// --- orbs -------------------------------------------------------------------

fn orb_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrbRow> {
    let id: String = r.get(0)?;
    let state: Option<String> = r.get(3)?;
    Ok(OrbRow {
        orb_id: crate::model::wire::orb_id(&id).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?,
        highest_generation: r.get::<_, i64>(1)? as u64,
        created: r.get::<_, i64>(2)? != 0,
        last_state: state.map(|s| from_json(&s)).transpose()?,
    })
}

const ORB_COLS: &str = "orb_id, highest_generation, created, last_state_json";

pub fn get_orb(conn: &Connection, orb: OrbId) -> rusqlite::Result<Option<OrbRow>> {
    conn.query_row(
        &format!("SELECT {ORB_COLS} FROM orbs WHERE orb_id = ?1"),
        [orb.to_string()],
        orb_from_row,
    )
    .optional()
}

/// Orbs with `orb_id > after`, in id order.
pub fn list_orbs(conn: &Connection, after: &str, limit: usize) -> rusqlite::Result<Vec<OrbRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {ORB_COLS} FROM orbs WHERE orb_id > ?1 ORDER BY orb_id LIMIT ?2"
    ))?;
    st.query_map(params![after, limit as i64], orb_from_row)?
        .collect()
}

/// Orb rows, each with whether something other than its recorded state decides what
/// happens to it next: an accepted operation that is not terminal, a maintenance
/// restore intent, or a move to another agent.
const CLAIMED_ORBS: &str = "SELECT orb_id, highest_generation, created, last_state_json,
        restore_json IS NOT NULL OR EXISTS (
            SELECT 1 FROM receipts r WHERE r.orb_id = o.orb_id AND r.status = 'accepted')
        OR EXISTS (
            SELECT 1 FROM moves m WHERE m.orb_id = o.orb_id
                AND m.state IN ('fenced', 'receiving', 'failed', 'staged'))
     FROM orbs o";

fn claimed_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(OrbRow, bool)> {
    Ok((orb_from_row(r)?, r.get(4)?))
}

/// Every orb, with whether it is claimed (see [`CLAIMED_ORBS`]).
pub fn list_orbs_claimed(conn: &Connection) -> rusqlite::Result<Vec<(OrbRow, bool)>> {
    let mut st = conn.prepare(&format!("{CLAIMED_ORBS} ORDER BY o.orb_id"))?;
    st.query_map([], claimed_from_row)?.collect()
}

/// One orb, with whether it is claimed (see [`CLAIMED_ORBS`]).
pub fn get_orb_claimed(conn: &Connection, orb: OrbId) -> rusqlite::Result<Option<(OrbRow, bool)>> {
    conn.query_row(
        &format!("{CLAIMED_ORBS} WHERE o.orb_id = ?1"),
        [orb.to_string()],
        claimed_from_row,
    )
    .optional()
}

/// The most recent definition of `orb` the agent has accepted work for, or got with it
/// from another agent (the flow log's Amp ids; maintenance of one orb).
pub fn get_orb_definition(
    conn: &Connection,
    orb: OrbId,
) -> rusqlite::Result<Option<OrbDefinition>> {
    conn.query_row(
        "SELECT orb_json FROM (
            SELECT orb_json, 1 AS imported, 0 AS seq FROM imported_orbs WHERE orb_id = ?1
            UNION ALL
            SELECT orb_json, 0, seq FROM receipts WHERE orb_id = ?1)
         ORDER BY imported DESC, seq DESC LIMIT 1",
        [orb.to_string()],
        |r| from_json(&r.get::<_, String>(0)?),
    )
    .optional()
}

/// The most recent definition of every orb the agent has accepted work for or got from
/// another agent.
pub fn list_orb_definitions(conn: &Connection) -> rusqlite::Result<Vec<OrbDefinition>> {
    let mut st = conn.prepare(
        "SELECT orb_json FROM receipts r
         WHERE seq IN (SELECT MAX(seq) FROM receipts GROUP BY orb_id)
            AND NOT EXISTS (SELECT 1 FROM imported_orbs i WHERE i.orb_id = r.orb_id)
         UNION ALL
         SELECT orb_json FROM imported_orbs",
    )?;
    st.query_map([], |r| from_json(&r.get::<_, String>(0)?))?
        .collect()
}

/// When each orb was last used: its latest command's acceptance or completion, or its
/// arrival from another agent (unix ms).
pub fn last_activity(conn: &Connection) -> rusqlite::Result<HashMap<OrbId, u64>> {
    let mut st = conn.prepare(
        "SELECT orb_id, MAX(at) FROM (
            SELECT orb_id, MAX(accepted_at_unix_ms, COALESCE(completed_at_unix_ms, 0)) AS at
                FROM receipts
            UNION ALL SELECT orb_id, at_unix_ms FROM imported_orbs)
         GROUP BY orb_id",
    )?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = HashMap::new();
    for row in rows {
        let (orb, ms) = row?;
        if let Ok(orb) = OrbId::parse(&orb) {
            out.insert(orb, ms.max(0) as u64);
        }
    }
    Ok(out)
}

impl OrbRow {
    pub fn is_deleted(&self) -> bool {
        matches!(
            self.last_state.as_ref().map(OrbState::last_known),
            Some(StableOrbState::Deleted)
        )
    }
}

// --- moves (see `super::moves`) -----------------------------------------------

/// How far this agent's part in a move got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveState {
    /// Source: no commands for the orb are taken.
    Fenced,
    /// Target: the orb's contents are being fetched.
    Receiving,
    /// Target: they could not be, or not used; nothing is left of them.
    Failed,
    /// Target: complete and durable, waiting for the coordinator's decision.
    Staged,
    // Over:
    Unfenced,
    Released,
    Discarded,
    Active,
}

const MOVE_STATES: [(MoveState, &str); 8] = [
    (MoveState::Fenced, "fenced"),
    (MoveState::Receiving, "receiving"),
    (MoveState::Failed, "failed"),
    (MoveState::Staged, "staged"),
    (MoveState::Unfenced, "unfenced"),
    (MoveState::Released, "released"),
    (MoveState::Discarded, "discarded"),
    (MoveState::Active, "active"),
];

impl MoveState {
    fn as_str(self) -> &'static str {
        MOVE_STATES
            .iter()
            .find(|(s, _)| *s == self)
            .expect("listed")
            .1
    }
}

/// What a move's row holds besides its state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MovePart {
    Source {
        /// The target's name.
        #[serde(default)]
        to: String,
        /// The checkpoint to send, if any.
        checkpoint: Option<SleepCheckpointRef>,
        fenced: Fenced,
    },
    Target(Import),
    /// The move ended before this agent had any part in it.
    None,
}

#[derive(Clone, Debug)]
pub struct MoveRow {
    pub id: MoveId,
    pub orb_id: OrbId,
    pub state: MoveState,
    /// None for a move that ended before this agent had any part in it.
    pub orb: Option<OrbDefinition>,
    pub part: MovePart,
}

impl MoveRow {
    /// The other agent's name.
    pub fn peer(&self) -> &str {
        match &self.part {
            MovePart::Source { to, .. } => to,
            MovePart::Target(i) => &i.from,
            MovePart::None => "",
        }
    }
}

const MOVE_COLS: &str = "move_id, state, orb_json, part_json, orb_id";

fn move_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MoveRow> {
    let bad = |i, what: String| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, what.into())
    };
    let id: String = r.get(0)?;
    let state: String = r.get(1)?;
    let orb: String = r.get(4)?;
    Ok(MoveRow {
        orb_id: OrbId::parse(&orb).map_err(|e| bad(4, e.to_string()))?,
        id: MoveId::parse(&id).map_err(|e| bad(0, e.to_string()))?,
        state: MOVE_STATES
            .iter()
            .find(|(_, n)| *n == state)
            .ok_or_else(|| bad(1, format!("move state {state:?}")))?
            .0,
        orb: from_json(&r.get::<_, String>(2)?)?,
        part: from_json(&r.get::<_, String>(3)?)?,
    })
}

pub fn get_move(conn: &Connection, id: MoveId) -> rusqlite::Result<Option<MoveRow>> {
    conn.query_row(
        &format!("SELECT {MOVE_COLS} FROM moves WHERE move_id = ?1"),
        [id.to_string()],
        move_from_row,
    )
    .optional()
}

const OPEN: &str = "state IN ('fenced', 'receiving', 'failed', 'staged')";

/// Moves this agent still holds something for.
pub fn open_moves(conn: &Connection) -> rusqlite::Result<Vec<MoveRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {MOVE_COLS} FROM moves WHERE {OPEN} ORDER BY move_id"
    ))?;
    st.query_map([], move_from_row)?.collect()
}

pub fn open_move_of(conn: &Connection, orb: OrbId) -> rusqlite::Result<Option<MoveId>> {
    let id: Option<String> = conn
        .query_row(
            &format!("SELECT move_id FROM moves WHERE orb_id = ?1 AND {OPEN} LIMIT 1"),
            [orb.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id.and_then(|i| MoveId::parse(&i).ok()))
}

/// The move that says where `orb` is: the last one here that is open, brought it or took
/// it away. Those given up changed nothing.
pub fn last_move_of(conn: &Connection, orb: OrbId) -> rusqlite::Result<Option<MoveRow>> {
    conn.query_row(
        &format!(
            "SELECT {MOVE_COLS} FROM moves
             WHERE orb_id = ?1 AND state NOT IN ('unfenced', 'discarded')
             ORDER BY rowid DESC LIMIT 1"
        ),
        [orb.to_string()],
        move_from_row,
    )
    .optional()
}

/// Forgets the finished moves of orbs deleted here. Of those that went to another agent it
/// stays known where they went.
pub fn prune_moves(conn: &Connection) -> rusqlite::Result<usize> {
    let st = conn.prepare(&format!(
        "SELECT move_id, orb_id FROM moves WHERE NOT ({OPEN}) AND state <> 'released'"
    ));
    let rows: Vec<(String, String)> = st?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut n = 0;
    for (id, orb) in rows {
        let Ok(orb) = OrbId::parse(&orb) else {
            continue;
        };
        if get_orb(conn, orb)?.is_some_and(|r| r.is_deleted()) {
            n += conn.execute("DELETE FROM moves WHERE move_id = ?1", [id])?;
        }
    }
    Ok(n)
}

/// Whether the orb was moved away: the row of it left here says nothing about it, also
/// while a copy of it is on its way back.
pub fn moved_away(conn: &Connection, orb: OrbId) -> rusqlite::Result<bool> {
    let last: Option<String> = conn
        .query_row(
            "SELECT state FROM moves WHERE orb_id = ?1 AND state IN ('released', 'active')
             ORDER BY rowid DESC LIMIT 1",
            [orb.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(last.as_deref() == Some(MoveState::Released.as_str()))
}

/// What the records here say this agent holds of `orb` (the files are not looked at), and
/// whether the orb came here by the move `about`.
pub fn held(conn: &Connection, orb: OrbId, about: Option<MoveId>) -> rusqlite::Result<Held> {
    let last = last_move_of(conn, orb)?;
    let row = get_orb(conn, orb)?;
    let holding = match last.as_ref().map(|m| m.state) {
        Some(MoveState::Fenced) => Holding::Fenced,
        Some(MoveState::Receiving | MoveState::Failed) => Holding::Partial,
        Some(MoveState::Staged) => Holding::Staged,
        Some(MoveState::Released) => Holding::Released,
        _ => match &row {
            Some(r) if r.is_deleted() => Holding::Deleted,
            Some(r) if r.created => Holding::Orb,
            _ => Holding::Nothing,
        },
    };
    // Of an orb that is not one here yet, what came with it says how recent it is.
    let arriving = match (holding, last.as_ref().map(|m| &m.part)) {
        (Holding::Partial | Holding::Staged, Some(MovePart::Target(i))) => Some(i.generation),
        _ => None,
    };
    let last_used: Option<i64> = conn.query_row(
        "SELECT MAX(at) FROM (
            SELECT MAX(accepted_at_unix_ms, COALESCE(completed_at_unix_ms, 0)) AS at
                FROM receipts WHERE orb_id = ?1
            UNION ALL SELECT at_unix_ms FROM imported_orbs WHERE orb_id = ?1)",
        [orb.to_string()],
        |r| r.get(0),
    )?;
    let asked = match about {
        Some(id) => get_move(conn, id)?.map(|m| m.state),
        None => None,
    };
    Ok(Held {
        holding,
        move_id: last.as_ref().map(|m| m.id),
        peer: last
            .as_ref()
            .map(|m| m.peer().to_owned())
            .unwrap_or_default(),
        generation: arriving.unwrap_or(row.as_ref().map_or(0, |r| r.highest_generation)),
        // The row, if any, is from before that orb left.
        state: row
            .filter(|_| arriving.is_none())
            .and_then(|r| r.last_state),
        took: asked == Some(MoveState::Active),
        dropped: asked == Some(MoveState::Discarded),
        checked: false,
        last_used_ms: last_used.unwrap_or(0).max(0) as u64,
    })
}

fn insert_move(
    conn: &Connection,
    id: MoveId,
    orb_id: OrbId,
    orb: Option<&OrbDefinition>,
    state: MoveState,
    part: &MovePart,
    now: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO moves(move_id, orb_id, state, orb_json, part_json, at_unix_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id.to_string(),
            orb_id.to_string(),
            state.as_str(),
            json(&orb),
            json(part),
            now as i64
        ],
    )?;
    Ok(())
}

/// Fences `orb` for the move `id`: from here on no command for it is accepted. In one
/// transaction with the check that nothing else holds it: Err says why not.
#[allow(clippy::too_many_arguments)]
pub fn fence_orb(
    conn: &mut Connection,
    id: MoveId,
    orb: &OrbDefinition,
    generation: u64,
    asleep_on: Option<&SleepCheckpointRef>,
    part: &MovePart,
    now: u64,
) -> rusqlite::Result<Result<(), String>> {
    let tx = conn.transaction()?;
    if let Some(m) = get_move(&tx, id)? {
        return Ok(match m.state {
            MoveState::Fenced => Ok(()),
            s => Err(format!("this move is over here ({})", s.as_str())),
        });
    }
    let Some((row, claimed)) = get_orb_claimed(&tx, orb.id)? else {
        return Ok(Err("the orb is not on this agent".into()));
    };
    if claimed {
        return Ok(Err("the orb is in use".into()));
    }
    if !row.created || row.is_deleted() {
        return Ok(Err("the orb has no disk on this agent".into()));
    }
    if row.highest_generation > generation {
        return Ok(Err("the orb has had a later command".into()));
    }
    let as_expected = match (&row.last_state, asleep_on) {
        (
            Some(OrbState::Known {
                state: StableOrbState::Sleeping { checkpoint },
            }),
            Some(cp),
        ) => checkpoint == cp,
        (
            Some(OrbState::Known {
                state: StableOrbState::DiskOnlyStopped { .. },
            }),
            None,
        ) => true,
        _ => false,
    };
    if !as_expected {
        return Ok(Err(
            "the orb is not in the state the coordinator recorded; try again".into(),
        ));
    }
    insert_move(&tx, id, orb.id, Some(orb), MoveState::Fenced, part, now)?;
    // The coordinator applied them all (it has no command open); acknowledgements of
    // them would go to the orb's new agent once it has moved.
    tx.execute(
        "UPDATE receipts SET acked = 1 WHERE orb_id = ?1 AND status = 'terminal'",
        [orb.id.to_string()],
    )?;
    tx.commit()?;
    Ok(Ok(()))
}

/// Fences a copy of `orb` that no move left behind here, for its deletion: an operator says
/// that the orb is on `to`. Also forgets a restart's intent to start it.
pub fn fence_leftover(
    conn: &mut Connection,
    id: MoveId,
    orb: OrbId,
    to: &str,
    now: u64,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    let part = MovePart::Source {
        to: to.to_owned(),
        checkpoint: None,
        fenced: Fenced::default(),
    };
    let definition = get_orb_definition(&tx, orb)?;
    insert_move(
        &tx,
        id,
        orb,
        definition.as_ref(),
        MoveState::Fenced,
        &part,
        now,
    )?;
    tx.execute(
        "UPDATE orbs SET restore_json = NULL WHERE orb_id = ?1",
        [orb.to_string()],
    )?;
    tx.commit()
}

/// Starts this agent's part as target. Err: the orb is here, or another move of it is.
pub fn begin_import(
    conn: &mut Connection,
    id: MoveId,
    orb: &OrbDefinition,
    import: &Import,
    now: u64,
) -> rusqlite::Result<Result<(), String>> {
    let tx = conn.transaction()?;
    if open_move_of(&tx, orb.id)?.is_some() {
        return Ok(Err("another move of the orb is not finished here".into()));
    }
    if get_orb(&tx, orb.id)?.is_some_and(|r| r.created && !r.is_deleted()) {
        return Ok(Err("the orb is on this agent already".into()));
    }
    let part = MovePart::Target(import.clone());
    insert_move(&tx, id, orb.id, Some(orb), MoveState::Receiving, &part, now)?;
    tx.commit()?;
    Ok(Ok(()))
}

/// Moves on from `from` to `to`; false if the move was not at `from`.
pub fn advance_move(
    conn: &Connection,
    id: MoveId,
    from: MoveState,
    to: MoveState,
) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE moves SET state = ?3 WHERE move_id = ?1 AND state = ?2",
        params![id.to_string(), from.as_str(), to.as_str()],
    )?;
    Ok(n == 1)
}

/// Records that a move ended here (`to`) before any part of it arrived, so that a late
/// one is refused.
pub fn close_unknown_move(
    conn: &Connection,
    id: MoveId,
    orb: OrbId,
    to: MoveState,
    now: u64,
) -> rusqlite::Result<()> {
    insert_move(conn, id, orb, None, to, &MovePart::None, now)
}

/// The source's copy is deleted: the orb is recorded so, and the move is over here.
pub fn release_orb(conn: &mut Connection, id: MoveId, orb: OrbId) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    set_last_state(&tx, orb, &OrbState::known(StableOrbState::Deleted))?;
    advance_move(&tx, id, MoveState::Fenced, MoveState::Released)?;
    tx.commit()
}

/// The imported orb is in place: it is this agent's from here on, in the state it had,
/// and only commands after the ones its source saw are taken.
pub fn activate_import(
    conn: &mut Connection,
    id: MoveId,
    orb: &OrbDefinition,
    import: &Import,
    now: u64,
) -> rusqlite::Result<()> {
    let state = OrbState::known(match &import.checkpoint {
        Some(checkpoint) => StableOrbState::Sleeping {
            checkpoint: checkpoint.clone(),
        },
        None => StableOrbState::DiskOnlyStopped {
            reason: "moved here from another agent".into(),
        },
    });
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO orbs(orb_id, highest_generation, created, last_state_json,
            next_checkpoint_generation) VALUES (?1, ?2, 1, ?3, ?4)
         ON CONFLICT(orb_id) DO UPDATE SET
            highest_generation = MAX(highest_generation, excluded.highest_generation),
            created = 1, last_state_json = excluded.last_state_json, restore_json = NULL,
            next_checkpoint_generation =
                MAX(next_checkpoint_generation, excluded.next_checkpoint_generation)",
        params![
            orb.id.to_string(),
            import.generation as i64,
            json(&state),
            import.next_checkpoint as i64
        ],
    )?;
    tx.execute(
        "INSERT INTO imported_orbs(orb_id, orb_json, at_unix_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT(orb_id) DO UPDATE SET orb_json = excluded.orb_json,
            at_unix_ms = excluded.at_unix_ms",
        params![orb.id.to_string(), json(orb), now as i64],
    )?;
    advance_move(&tx, id, MoveState::Staged, MoveState::Active)?;
    tx.commit()
}

/// The checkpoint generation the orb's next save gets.
pub fn next_checkpoint(conn: &Connection, orb: OrbId) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT next_checkpoint_generation FROM orbs WHERE orb_id = ?1",
        [orb.to_string()],
        |r| r.get::<_, i64>(0).map(|g| g as u64),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Action;

    fn def(orb: OrbId, offering: &str) -> OrbDefinition {
        use crate::model::*;
        let spec = OrbSpec {
            template: SpecTemplate {
                target: ExecutionTarget::Fleet {
                    runtime: RuntimeKind::Fake,
                },
                resources: Resources::default(),
                requirements: CapabilityRequirements {
                    release_compute_when_paused: true,
                    nested_kvm: NestedKvmRequirement::NotRequired,
                    project_snapshots: SnapshotRequirement::NotRequired,
                    arch: Arch::Amd64,
                    egress: None,
                },
                pause_policy: PausePolicy::DiskOnly,
            },
            initial_disk: InitialDiskSource::Image {
                image_ref: "i".into(),
            },
        };
        OrbDefinition {
            id: orb,
            identity: OrbIdentity {
                amp_endpoint: AmpEndpointId::new("amp"),
                amp_orb_id: AmpOrbId::new("amp-1"),
            },
            offering_id: OfferingId::new(offering),
            spec_digest: spec.digest(),
            spec,
            egress: None,
        }
    }

    fn delivery(orb: &OrbDefinition, generation: u64) -> NewReceipt {
        NewReceipt {
            command: Command {
                operation_id: OperationId::generate(),
                orb_id: orb.id,
                generation,
                spec_digest: orb.spec_digest.clone(),
                command_digest: crate::model::CommandDigest("d".into()),
                action: Action::Spawn,
            },
            orb: orb.clone(),
            orb_exists: false,
            sealed_env: Vec::new(),
            work_deadline_unix_ms: 1,
            cleanup_deadline_unix_ms: 1,
            now_unix_ms: 5_000,
        }
    }

    /// An orb that moved here is known by what the last command for it said, whatever the
    /// clocks do; and one that moved away is never answered for as deleted.
    #[test]
    fn a_moved_orb_through_its_agents_database() {
        let mut c = Connection::open_in_memory().unwrap();
        init(&mut c).unwrap();
        let (orb, id) = (OrbId::generate(), MoveId::generate());
        let import = Import {
            generation: 5,
            checkpoint: None,
            next_checkpoint: 1,
            bytes: 1,
            spare: 0,
            from: "agent-a".into(),
        };
        let moved = def(orb, "as-moved");
        begin_import(&mut c, id, &moved, &import, 10_000)
            .unwrap()
            .unwrap();
        assert_eq!(held(&c, orb, Some(id)).unwrap().holding, Holding::Partial);
        assert!(advance_move(&c, id, MoveState::Receiving, MoveState::Staged).unwrap());
        assert_eq!(held(&c, orb, Some(id)).unwrap().holding, Holding::Staged);
        activate_import(&mut c, id, &moved, &import, 10_000).unwrap();
        let h = held(&c, orb, Some(id)).unwrap();
        assert_eq!(
            (h.holding, h.generation, h.peer.as_str(), h.took),
            (Holding::Orb, 5, "agent-a", true)
        );
        let known = |c: &Connection| {
            let all = list_orb_definitions(c).unwrap();
            assert_eq!(all.len(), 1);
            let one = get_orb_definition(c, orb).unwrap().unwrap();
            assert_eq!(one, all[0]);
            one.offering_id.to_string()
        };
        assert_eq!(known(&c), "as-moved");
        // By a clock set back 5 s.
        let spawn = delivery(&def(orb, "as-spawned"), 6);
        let taken = decide_delivery(&mut c, 1, spawn).unwrap();
        assert!(matches!(taken, Decision::Accepted));
        assert_eq!(known(&c), "as-spawned");

        let away = MoveId::generate();
        c.execute("UPDATE receipts SET status = 'terminal'", [])
            .unwrap();
        fence_leftover(&mut c, away, orb, "agent-b", 11_000).unwrap();
        assert_eq!(held(&c, orb, None).unwrap().holding, Holding::Fenced);
        release_orb(&mut c, away, orb).unwrap();
        let h = held(&c, orb, Some(MoveId::generate())).unwrap();
        assert_eq!(
            (h.holding, h.peer.as_str(), h.took),
            (Holding::Released, "agent-b", false)
        );
        let refused = decide_delivery(&mut c, 1, delivery(&moved, 9)).unwrap();
        let Decision::Rejected(f) = refused else {
            panic!("accepted");
        };
        assert_eq!(f.code, FailureCode::BackendUnavailable);
        assert!(f.message.contains("agent-b"), "{}", f.message);

        // On its way back the row here still says nothing of it.
        let again = MoveId::generate();
        begin_import(&mut c, again, &moved, &import, 12_000)
            .unwrap()
            .unwrap();
        let h = held(&c, orb, None).unwrap();
        assert_eq!((h.holding, h.state), (Holding::Partial, None));
        assert!(moved_away(&c, orb).unwrap());
        assert!(advance_move(&c, again, MoveState::Receiving, MoveState::Staged).unwrap());
        activate_import(&mut c, again, &moved, &import, 13_000).unwrap();
        assert!(!moved_away(&c, orb).unwrap());
    }
}
