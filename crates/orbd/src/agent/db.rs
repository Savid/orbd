//! Agent SQLite store, owned by one dedicated thread that runs closures sent over a
//! channel. All delivery decisions and result commits are single transactions.
//!
//! Tables: `meta` (highest controller epoch), `receipts` (one row per accepted
//! operation: command + orb definition, sealed guest env, pinned deadlines, progress
//! markers, terminal outcome, acked), `tombstones` (cancel-before-accept) and `orbs`
//! (highest accepted generation, created flag, last observed state, next checkpoint
//! generation, maintenance restore intent), `copies` and `fetches` (see `super::copies`) and
//! `imported_orbs` (definitions of the orbs that came from the store, which no receipt here
//! has until their next command).

use crate::model::{
    Command, CommandFailure, CommandOutcome, FailureCode, OrbDefinition, OrbState, StableOrbState,
    StartKind,
};
use crate::model::{OperationId, OrbId, SleepCheckpointRef};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
        init(&mut conn).map_err(|e| e.context(path.display().to_string()))?;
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

/// Bump on any schema change; a database of another version is refused.
const SCHEMA_VERSION: i64 = 3;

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
            published_at_unix_ms INTEGER NOT NULL);
         CREATE TABLE copies (
            orb_id TEXT PRIMARY KEY,
            version TEXT NOT NULL,
            stamp TEXT NOT NULL);
         CREATE TABLE fetches (
            orb_id TEXT PRIMARY KEY,
            orb_json TEXT NOT NULL);
         CREATE TABLE imported_orbs (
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
        v => anyhow::bail!(crate::other_schema(v, SCHEMA_VERSION)),
    }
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
    /// It has a [`RestoreIntent`].
    pub to_restore: bool,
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
    /// The version it is to start from, if it names one, with the files as they are now.
    pub copy: Option<Copy>,
    pub sealed_env: Vec<u8>,
    pub work_deadline_unix_ms: u64,
    pub cleanup_deadline_unix_ms: u64,
    pub now_unix_ms: u64,
}

/// A version of an orb, and this host's files that are a copy of it (see [`super::copies`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copy {
    pub version: String,
    pub stamp: String,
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
    // A new disk in place of one that is elsewhere, or lost, would pass for the orb.
    if new.orb_exists
        && matches!(
            new.command.action,
            crate::model::Action::Spawn | crate::model::Action::Resume
        )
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
    let have = get_copy(&tx, new.command.orb_id)?;
    let starts = matches!(
        new.command.action,
        crate::model::Action::Spawn | crate::model::Action::Resume
    );
    let why = match (&new.copy, &have) {
        (Some(want), have) if have.as_ref() != Some(want) => {
            // The files are not what they were: no copy of anything.
            if have.as_ref().is_some_and(|h| h.version == want.version) {
                tx.execute("DELETE FROM copies WHERE orb_id = ?1", [&orb])?;
            }
            Some("this agent does not have the orb as it was last stored")
        }
        // From a coordinator whose database is from before the orb was stored: it may have run
        // elsewhere since.
        (None, Some(_)) if starts => {
            Some("this agent has only a copy of the orb, and was not told of which version")
        }
        _ => None,
    };
    if let Some(why) = why {
        tx.commit()?;
        return Ok(reject(FailureCode::BackendUnavailable, why));
    }
    // From here on the files may change.
    tx.execute("DELETE FROM copies WHERE orb_id = ?1", [&orb])?;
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

/// Records that the orb's files, unchanged since its command `generation` ended, are a copy of
/// a version that the store has. False if they may not be: something came since.
pub fn record_copy(
    conn: &mut Connection,
    orb: OrbId,
    generation: u64,
    copy: &Copy,
) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    let is = put_copy(&tx, orb, generation, copy)?;
    if is {
        tx.commit()?;
    }
    Ok(is)
}

fn put_copy(tx: &Connection, orb: OrbId, generation: u64, copy: &Copy) -> rusqlite::Result<bool> {
    let at_rest = |r: &OrbRow| {
        r.created
            && r.highest_generation == generation
            && matches!(
                r.last_state,
                Some(OrbState::Known {
                    state: StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. }
                })
            )
    };
    tx.execute("DELETE FROM copies WHERE orb_id = ?1", [orb.to_string()])?;
    if !get_orb_claimed(tx, orb)?.is_some_and(|(r, claimed)| !claimed && at_rest(&r)) {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO copies(orb_id, version, stamp) VALUES (?1, ?2, ?3)",
        params![orb.to_string(), copy.version, copy.stamp],
    )?;
    Ok(true)
}

/// From here to [`end_fetch`] whatever is here of the orb is part of a copy, and of no use.
pub fn begin_fetch(conn: &Connection, orb: &OrbDefinition) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO fetches(orb_id, orb_json) VALUES (?1, ?2)",
        params![orb.id.to_string(), json(orb)],
    )?;
    Ok(())
}

/// Those not ended: the agent stopped meanwhile.
pub fn fetches(conn: &Connection) -> rusqlite::Result<Vec<OrbDefinition>> {
    let mut st = conn.prepare("SELECT orb_json FROM fetches")?;
    st.query_map([], |r| from_json(&r.get::<_, String>(0)?))?
        .collect()
}

/// The orbs whose files here are accounted for.
pub fn recorded_orbs(conn: &Connection) -> rusqlite::Result<HashSet<String>> {
    let mut st = conn.prepare("SELECT orb_id FROM orbs UNION SELECT orb_id FROM fetches")?;
    st.query_map([], |r| r.get(0))?.collect()
}

/// They are a copy, all of it; or (None) nothing of them is left.
pub fn end_fetch(
    conn: &mut Connection,
    orb: OrbId,
    copy: Option<(u64, &Copy)>,
) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM fetches WHERE orb_id = ?1", [orb.to_string()])?;
    let is = match copy {
        Some((generation, copy)) => put_copy(&tx, orb, generation, copy)?,
        None => {
            tx.execute("DELETE FROM copies WHERE orb_id = ?1", [orb.to_string()])?;
            // Not "deleted", which only a command does: this host has nothing of it.
            tx.execute("DELETE FROM orbs WHERE orb_id = ?1", [orb.to_string()])?;
            true
        }
    };
    if is {
        tx.commit()?;
    }
    Ok(is)
}

/// The versions this host has copies of: of `orb`, or of all.
pub fn copies(conn: &Connection, orb: Option<OrbId>) -> rusqlite::Result<Vec<(String, String)>> {
    let mut st =
        conn.prepare("SELECT orb_id, version FROM copies WHERE ?1 IS NULL OR orb_id = ?1")?;
    st.query_map([orb.map(|o| o.to_string())], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// What this host has of `orb` is to be deleted, and is of no use from here to [`end_fetch`].
/// False, changing nothing, if it took a command for it later than `generation`, or is at one, or
/// it has anything but a copy of `version`; for `another`, a copy of that.
pub fn give_up_copy(
    conn: &mut Connection,
    orb: &OrbDefinition,
    generation: u64,
    version: &str,
    another: bool,
) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    let id = orb.id.to_string();
    let open: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM receipts WHERE orb_id = ?1 AND status = 'accepted')",
        [&id],
        |r| r.get(0),
    )?;
    let has = get_orb(&tx, orb.id)?;
    let used = has
        .as_ref()
        .is_some_and(|r| r.highest_generation > generation);
    let other = match (get_copy(&tx, orb.id)?, another) {
        (Some(h), another) => (h.version == version) == another,
        // Left of one that was given up already.
        (None, false) => has.is_some(),
        (None, true) => false,
    };
    if open || used || other {
        return Ok(false);
    }
    tx.execute("DELETE FROM copies WHERE orb_id = ?1", [&id])?;
    tx.execute("DELETE FROM orbs WHERE orb_id = ?1", [&id])?;
    begin_fetch(&tx, orb)?;
    tx.commit()?;
    Ok(true)
}

fn get_copy(conn: &Connection, orb: OrbId) -> rusqlite::Result<Option<Copy>> {
    conn.query_row(
        "SELECT version, stamp FROM copies WHERE orb_id = ?1",
        [orb.to_string()],
        |r| {
            Ok(Copy {
                version: r.get(0)?,
                stamp: r.get(1)?,
            })
        },
    )
    .optional()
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

/// The orb stays asleep, though it ran when the agent stopped. False if a command came
/// since, or it is settled already.
pub fn drop_restore_intent(
    conn: &Connection,
    orb: OrbId,
    generation: u64,
) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE orbs SET restore_json = NULL
         WHERE orb_id = ?1 AND highest_generation = ?2 AND restore_json IS NOT NULL",
        params![orb.to_string(), generation as i64],
    )?;
    Ok(n > 0)
}

pub fn list_restore_intents(conn: &Connection) -> rusqlite::Result<Vec<(OrbRow, RestoreIntent)>> {
    let mut st = conn.prepare(&format!(
        "SELECT {ORB_COLS}, restore_json FROM orbs WHERE restore_json IS NOT NULL ORDER BY orb_id"
    ))?;
    st.query_map([], |r| {
        Ok((orb_from_row(r)?, from_json(&r.get::<_, String>(5)?)?))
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
        to_restore: r.get(4)?,
    })
}

const ORB_COLS: &str =
    "orb_id, highest_generation, created, last_state_json, restore_json IS NOT NULL";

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
/// restore intent, or, as it is a copy of what the store has, the coordinator.
const CLAIMED_ORBS: &str = "SELECT orb_id, highest_generation, created, last_state_json,
        restore_json IS NOT NULL, restore_json IS NOT NULL OR EXISTS (
            SELECT 1 FROM receipts r WHERE r.orb_id = o.orb_id AND r.status = 'accepted')
        OR EXISTS (SELECT 1 FROM copies p WHERE p.orb_id = o.orb_id)
        OR EXISTS (SELECT 1 FROM fetches f WHERE f.orb_id = o.orb_id)
     FROM orbs o";

fn claimed_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(OrbRow, bool)> {
    Ok((orb_from_row(r)?, r.get(5)?))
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
/// from the store (the flow log's Amp ids; maintenance of one orb).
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

impl OrbRow {
    /// It ran when the agent stopped, and sleeps only for the agent's restart.
    pub fn saved(&self) -> bool {
        let asleep = |s: &OrbState| matches!(s.last_known(), StableOrbState::Sleeping { .. });
        self.to_restore && self.last_state.as_ref().is_some_and(asleep)
    }

    pub fn is_deleted(&self) -> bool {
        matches!(
            self.last_state.as_ref().map(OrbState::last_known),
            Some(StableOrbState::Deleted)
        )
    }
}

/// The fetched files are in place: the orb is at rest here, as far as this agent knows.
pub fn put_fetched(
    conn: &mut Connection,
    orb: &OrbDefinition,
    generation: u64,
    checkpoint: Option<&SleepCheckpointRef>,
    next_checkpoint: u64,
    now: u64,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    let state = OrbState::known(match checkpoint {
        Some(checkpoint) => StableOrbState::Sleeping {
            checkpoint: checkpoint.clone(),
        },
        None => StableOrbState::DiskOnlyStopped {
            reason: "fetched from the store".into(),
        },
    });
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
            generation as i64,
            json(&state),
            next_checkpoint as i64
        ],
    )?;
    tx.execute(
        "INSERT INTO imported_orbs(orb_id, orb_json, at_unix_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT(orb_id) DO UPDATE SET orb_json = excluded.orb_json,
            at_unix_ms = excluded.at_unix_ms",
        params![orb.id.to_string(), json(orb), now as i64],
    )?;
    tx.commit()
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
            copy: None,
            sealed_env: Vec::new(),
            work_deadline_unix_ms: 1,
            cleanup_deadline_unix_ms: 1,
            now_unix_ms: 5_000,
        }
    }

    /// A start that names a version is accepted only from exactly that, and nothing is called a
    /// copy any more once a command came.
    #[test]
    fn a_start_takes_only_the_version_it_names() {
        let mut c = Connection::open_in_memory().unwrap();
        init(&mut c).unwrap();
        let orb = def(OrbId::generate(), "o");
        let copy = |version: &str, stamp: &str| Copy {
            version: version.into(),
            stamp: stamp.into(),
        };
        let decide = |c: &mut Connection, generation, named: Option<Copy>, action| {
            let mut new = delivery(&orb, generation);
            (new.copy, new.command.action) = (named, action);
            let op = new.command.operation_id;
            match decide_delivery(c, 1, new).unwrap() {
                Decision::Accepted => Ok(op),
                Decision::Rejected(f) => Err(f.message),
                Decision::Replay(_) => panic!("replayed"),
            }
        };
        let asleep = |c: &mut Connection, op| {
            let state = OrbState::known(StableOrbState::Sleeping {
                checkpoint: SleepCheckpointRef { generation: 1 },
            });
            let done = CommandOutcome {
                result: Ok(crate::model::ActionResult::Paused { checkpoint: None }),
                observed: state,
                processes: crate::model::ProcessDisposition::Preserved,
                snapshot: crate::model::SnapshotDisposition::NotRequested,
            };
            begin_create(c, op, orb.id, &Progress::default()).unwrap();
            complete(c, op, orb.id, &done, 1).unwrap();
        };
        let refused = "as it was last stored";
        let spawn = |c: &mut Connection, g, named| decide(c, g, named, Action::Spawn);

        let e = spawn(&mut c, 1, Some(copy("v1", "s"))).unwrap_err();
        assert!(e.contains(refused), "nothing is here: {e}");
        let op = spawn(&mut c, 1, None).unwrap();
        assert!(
            !record_copy(&mut c, orb.id, 1, &copy("v1", "s")).unwrap(),
            "runs"
        );
        asleep(&mut c, op);
        assert!(!record_copy(&mut c, orb.id, 2, &copy("v1", "s")).unwrap());
        assert!(record_copy(&mut c, orb.id, 1, &copy("v1", "s")).unwrap());
        assert!(
            get_orb_claimed(&c, orb.id).unwrap().unwrap().1,
            "left alone"
        );
        for other in [copy("v2", "s"), copy("v1", "changed"), copy("v1", "")] {
            assert!(record_copy(&mut c, orb.id, 1, &copy("v1", "s")).unwrap());
            assert!(spawn(&mut c, 2, Some(other)).unwrap_err().contains(refused));
        }
        assert!(record_copy(&mut c, orb.id, 1, &copy("v1", "s")).unwrap());
        // Woken elsewhere meanwhile, under numbers this host never saw.
        let op = spawn(&mut c, 7, Some(copy("v1", "s"))).unwrap();
        assert_eq!(get_copy(&c, orb.id).unwrap(), None);
        asleep(&mut c, op);
        let e = spawn(&mut c, 8, Some(copy("v1", "s"))).unwrap_err();
        assert!(e.contains(refused), "it ran since: {e}");

        // A copy does not start for a coordinator that does not know it as one.
        assert!(record_copy(&mut c, orb.id, 7, &copy("v2", "s")).unwrap());
        for action in [Action::Spawn, Action::Resume] {
            let e = decide(&mut c, 8, None, action).unwrap_err();
            assert!(e.contains("only a copy"), "{e}");
        }
        assert!(get_copy(&c, orb.id).unwrap().is_some());
        // Files that changed are a copy of nothing.
        spawn(&mut c, 8, Some(copy("v2", "changed"))).unwrap_err();
        assert_eq!(copies(&c, Some(orb.id)).unwrap(), []);

        // It goes only if nothing came after what whoever says so knows of.
        assert!(record_copy(&mut c, orb.id, 7, &copy("v2", "s")).unwrap());
        assert!(!give_up_copy(&mut c, &orb, 6, "v2", false).unwrap());
        assert!(!give_up_copy(&mut c, &orb, 7, "v3", false).unwrap());
        assert!(!give_up_copy(&mut c, &orb, 7, "v2", true).unwrap());
        assert_eq!(copies(&c, None).unwrap().len(), 1);
        assert!(give_up_copy(&mut c, &orb, 7, "v2", false).unwrap());
        assert!(give_up_copy(&mut c, &orb, 7, "v2", false).unwrap(), "again");
        assert_eq!(copies(&c, None).unwrap(), []);
        // To be cleared at the next start, if this one does not get to it; never "deleted".
        assert_eq!(fetches(&c).unwrap(), std::slice::from_ref(&orb));
        assert!(get_orb(&c, orb.id).unwrap().is_none());
        assert!(end_fetch(&mut c, orb.id, None).unwrap());
        assert_eq!(fetches(&c).unwrap(), []);
    }

    /// Nothing starts an orb that exists where this agent has no disk of it.
    #[test]
    fn an_orb_without_its_disk_is_not_started() {
        let mut c = Connection::open_in_memory().unwrap();
        init(&mut c).unwrap();
        let mut decide = |action, orb_exists| {
            let mut new = delivery(&def(OrbId::generate(), "o"), 5);
            (new.command.action, new.orb_exists) = (action, orb_exists);
            decide_delivery(&mut c, 1, new).unwrap()
        };
        for action in [Action::Spawn, Action::Resume] {
            let Decision::Rejected(f) = decide(action.clone(), true) else {
                panic!("{action:?} was accepted");
            };
            assert_eq!(f.code, FailureCode::BackendUnavailable);
            assert!(f.message.contains("no disk of it"), "{}", f.message);
        }
        assert!(matches!(decide(Action::Spawn, false), Decision::Accepted));
        assert!(matches!(decide(Action::Delete, true), Decision::Accepted));
    }

    /// An orb that was fetched is known by what the last command for it said, whatever the clocks
    /// do.
    #[test]
    fn a_fetched_orb_is_what_its_last_command_says() {
        let mut c = Connection::open_in_memory().unwrap();
        init(&mut c).unwrap();
        let orb = OrbId::generate();
        let known = |c: &Connection| {
            let all = list_orb_definitions(c).unwrap();
            assert_eq!(all.len(), 1);
            let one = get_orb_definition(c, orb).unwrap().unwrap();
            assert_eq!(one, all[0]);
            one.offering_id.to_string()
        };
        put_fetched(&mut c, &def(orb, "as-fetched"), 5, None, 1, 10_000).unwrap();
        assert_eq!(get_orb(&c, orb).unwrap().unwrap().highest_generation, 5);
        assert_eq!(known(&c), "as-fetched");
        // By a clock set back 5 s.
        let spawn = delivery(&def(orb, "as-spawned"), 6);
        let taken = decide_delivery(&mut c, 1, spawn).unwrap();
        assert!(matches!(taken, Decision::Accepted));
        assert_eq!(known(&c), "as-spawned");
    }
}
