//! SQLite owned by one dedicated thread. Async code sends closures; no connection is
//! ever shared across tasks.

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use std::path::Path;
use tokio::sync::oneshot;

type Job = Box<dyn FnOnce(&mut Connection) + Send>;

#[derive(Clone)]
pub struct Db {
    tx: std::sync::mpsc::Sender<Job>,
}

/// Bump on any schema change. There are no upgrade paths: a database with another
/// version is refused, unchanged ([`crate::other_schema`]). Only the tables of project snapshots
/// and of what the store may lose are no part of it: they are made at every start if they are not
/// there, and may be lost.
const SCHEMA_VERSION: i64 = 3;

const SCHEMA: &str = r#"
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);

CREATE TABLE orbs (
    id TEXT PRIMARY KEY,
    amp_endpoint TEXT NOT NULL,
    amp_orb_id TEXT NOT NULL,
    offering_id TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    spec_digest TEXT NOT NULL,
    location_json TEXT NOT NULL,
    last_issued_generation INTEGER NOT NULL,
    observation_json TEXT NOT NULL,
    observation_generation INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    -- Set when a deleted orb, or one that never started, is replaced by a new
    -- incarnation with the same Amp id.
    retired_ms INTEGER
);
CREATE UNIQUE INDEX orbs_identity ON orbs (amp_endpoint, amp_orb_id) WHERE retired_ms IS NULL;
CREATE TRIGGER orbs_identity_immutable
BEFORE UPDATE OF id, amp_endpoint, amp_orb_id, offering_id, spec_json, spec_digest
ON orbs
BEGIN
    SELECT RAISE(ABORT, 'orb offering and spec are immutable');
END;

CREATE TABLE commands (
    operation_id TEXT PRIMARY KEY,
    orb_id TEXT NOT NULL REFERENCES orbs(id),
    generation INTEGER NOT NULL,
    -- Where it was sent: the orb may be elsewhere by now.
    location_json TEXT NOT NULL,
    -- The version of the orb it starts from, if that was in the store.
    version TEXT,
    action_json TEXT NOT NULL,
    command_digest TEXT NOT NULL,
    fingerprint TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'terminal', 'unknown')),
    outcome_json TEXT,
    created_ms INTEGER NOT NULL,
    submitted_ms INTEGER,
    accepted_ms INTEGER,
    terminal_ms INTEGER,
    work_deadline_ms INTEGER NOT NULL,
    cleanup_deadline_ms INTEGER NOT NULL,
    cancel_requested_ms INTEGER,
    UNIQUE (orb_id, generation)
);
CREATE UNIQUE INDEX one_open_command_per_orb ON commands (orb_id) WHERE status <> 'terminal';

CREATE TABLE requests (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    invocation_id TEXT NOT NULL UNIQUE,
    offering_id TEXT NOT NULL,
    amp_endpoint TEXT NOT NULL,
    amp_orb_id TEXT NOT NULL,
    action_json TEXT NOT NULL,
    fingerprint TEXT,
    status TEXT NOT NULL CHECK (status IN ('queued', 'active', 'finished')),
    start_ms INTEGER NOT NULL,
    work_deadline_ms INTEGER NOT NULL,
    cleanup_deadline_ms INTEGER NOT NULL,
    dispatch_deadline_ms INTEGER NOT NULL,
    operation_id TEXT,
    result_json TEXT
);
CREATE INDEX requests_queue ON requests (status, amp_endpoint, amp_orb_id, seq);
CREATE INDEX requests_operation ON requests (operation_id);

CREATE TABLE reservations (
    orb_id TEXT PRIMARY KEY REFERENCES orbs(id),
    backend_id TEXT NOT NULL,
    pool TEXT NOT NULL,
    vcpus INTEGER NOT NULL,
    memory_bytes INTEGER NOT NULL,
    disk_bytes INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('running', 'stopped'))
);
CREATE INDEX reservations_pool ON reservations (backend_id, pool);

-- One per orb incarnation: once deleted, that incarnation (its disk, its location) can
-- never run again. A later spawn for the same Amp id creates a new incarnation.
CREATE TABLE delete_tombstones (
    amp_endpoint TEXT NOT NULL,
    amp_orb_id TEXT NOT NULL,
    orb_id TEXT PRIMARY KEY,
    created_ms INTEGER NOT NULL
);

-- Sealed guest env. owner is an operation id, or an invocation id while the request
-- is still queued. aad = owner.
CREATE TABLE secret_payloads (
    owner TEXT PRIMARY KEY,
    sealed BLOB NOT NULL,
    created_ms INTEGER NOT NULL
);

-- Agent registry: the source of truth for which agents may connect. Removed agents stay
-- as tombstones (their orbs keep referencing the id; the id is never reused).
CREATE TABLE agents (
    id TEXT PRIMARY KEY,
    -- SHA-256 (hex) of the agent's public key; certificates for any other key are refused.
    key_sha256 TEXT NOT NULL,
    cert_not_after_ms INTEGER NOT NULL,
    enrolled_ms INTEGER NOT NULL,
    removed_ms INTEGER
);

-- Single-use join tokens. Only a hash of the secret is stored.
CREATE TABLE join_tokens (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    secret_sha256 TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    revoked_ms INTEGER,
    redeemed_ms INTEGER,
    -- Set on redemption, so a retry with the same CSR gets the same certificate.
    csr_sha256 TEXT,
    cert_der BLOB
);
CREATE INDEX join_tokens_agent ON join_tokens (agent_id);

CREATE TABLE epochs (epoch INTEGER PRIMARY KEY);
-- Agents that take no new orbs (`orbd agent close`).
CREATE TABLE closed_agents (
    agent_id TEXT PRIMARY KEY,
    since_ms INTEGER NOT NULL
);
-- A copy of the records in the backup store (`backend::fleet::backup`), as they are there:
-- each orb's last whole one and what is newer. Of orbs that are not in `orbs`, too.
CREATE TABLE backups (
    name TEXT PRIMARY KEY,
    orb_id TEXT NOT NULL,
    amp_orb_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    seq INTEGER NOT NULL,
    complete INTEGER NOT NULL,
    -- The orb's last command by then, and when it went to rest after it.
    generation INTEGER NOT NULL,
    rest_ms INTEGER NOT NULL,
    used_bytes INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    -- Of a whole one: which version of the orb it is.
    version TEXT,
    -- Of a whole one: since when the orb was used after it, by the store or an agent.
    used_ms INTEGER,
    -- When it, or one of its objects, was found missing or damaged, and when all of it was last
    -- read and found right.
    damaged_ms INTEGER,
    checked_ms INTEGER,
    -- The agent that restored the orb from it, and so has seen all of it.
    restored_on TEXT,
    -- The pool of the agent that stored it, if that is known: the orb wakes in it.
    pool TEXT,
    -- The agent that an operator sent it to: it wakes there, if that can take it.
    prefer TEXT,
    -- And whether also if that loses its programs.
    prefer_loses INTEGER NOT NULL DEFAULT 0,
    -- The orb as it was (`OrbRecord`), to take it over from an agent that has it.
    orb_json TEXT NOT NULL
);
CREATE INDEX backups_orb ON backups (orb_id, seq);
-- The newest statement in the store of where an orb is, numbered with its records: on which
-- agent, or in the store as which version, or neither: it was deleted.
CREATE TABLE places (
    orb_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    agent TEXT,
    version TEXT,
    -- The orb's last command by then.
    generation INTEGER NOT NULL,
    at_ms INTEGER NOT NULL,
    -- Since when it was used after its last whole backup, if it was.
    used_ms INTEGER,
    -- As it is in the store. NULL: whether it got there is not known, or it cannot be read.
    sealed BLOB
);
-- Orbs whose place an operator chose while the store could not be told: it hears of that later,
-- whatever it says now.
CREATE TABLE overruled (orb_id TEXT PRIMARY KEY);
-- Which hosts have a copy of which stored version of an orb, as they say.
CREATE TABLE copies (
    orb_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    version TEXT NOT NULL,
    -- Since when, and whether it was fetched there.
    since_ms INTEGER NOT NULL,
    fetched INTEGER NOT NULL DEFAULT 0,
    -- When the host was told to delete it.
    told_ms INTEGER,
    PRIMARY KEY (orb_id, agent)
);
-- Orbs that hosts fetch from the store: who may read which version of what.
CREATE TABLE trips (
    orb_id TEXT PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    agent TEXT NOT NULL,
    version TEXT NOT NULL,
    memory INTEGER NOT NULL
);
-- Orbs that an operator sends to an agent (`super::errand`).
CREATE TABLE errands (
    orb_id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    ran INTEGER NOT NULL,
    paused INTEGER NOT NULL,
    woken INTEGER NOT NULL,
    lose_processes INTEGER NOT NULL,
    change_pool INTEGER NOT NULL,
    began_ms INTEGER NOT NULL
);
-- The backups under way.
CREATE TABLE backup_tasks (id TEXT PRIMARY KEY, sealed BLOB NOT NULL);
-- Objects in the backup store that are missing or damaged: nothing is built on them.
CREATE TABLE bad_objects (name TEXT PRIMARY KEY, found_ms INTEGER NOT NULL);
-- What this database calls itself in the backup store.
CREATE TABLE backup_owner (id TEXT NOT NULL);
-- The memory of orbs asleep in the store, with its key: nowhere else. `backup`: the row in
-- `backups` it belongs to, once it is there; '' without its key, while the store deletes it.
CREATE TABLE memories (
    task TEXT PRIMARY KEY,
    orb_id TEXT NOT NULL,
    backup TEXT,
    sealed BLOB NOT NULL
);
"#;

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with(
            path,
            SCHEMA,
            SCHEMA_VERSION,
            &crate::backend::fleet::backup::tables(),
        )
    }

    /// Opens a database with its own schema (backend-private stores, e.g. Boat's).
    /// `always`: run at every open, after the schema exists.
    pub(crate) fn open_with(path: &Path, schema: &str, version: i64, always: &str) -> Result<Self> {
        let mut conn =
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        init(&mut conn, path, schema, version)?;
        conn.execute_batch(always)?;
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("orbd-db".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job(&mut conn);
                }
            })?;
        Ok(Self { tx })
    }

    pub async fn call<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let (otx, orx) = oneshot::channel();
        let job: Job = Box::new(move |c| {
            let _ = otx.send(f(c));
        });
        self.tx
            .send(job)
            .map_err(|_| anyhow::anyhow!("database thread has stopped"))?;
        orx.await
            .map_err(|_| anyhow::anyhow!("database thread dropped the request"))?
    }
}

/// An in-memory database with the coordinator's schema, for tests of `store`.
#[cfg(test)]
pub(crate) fn test_connection() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    conn
}

fn init(conn: &mut Connection, path: &Path, schema: &str, version: i64) -> Result<()> {
    let current: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    match current {
        v if v == version => Ok(()),
        0 => {
            let tx = conn.transaction()?;
            tx.execute_batch(schema)?;
            tx.pragma_update(None, "user_version", version)?;
            tx.commit()?;
            Ok(())
        }
        v => bail!("{}: {}", path.display(), crate::other_schema(v, version)),
    }
}
