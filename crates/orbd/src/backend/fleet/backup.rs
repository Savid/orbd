//! Backups of orbs' disks in one S3-compatible store: the coordinator's part.
//!
//! An agent reads an orb's disk while the orb is at rest and sends what is new of it to the
//! store itself ([`orbd_store::put`]); no content passes through here. The coordinator has
//! the store's credentials and the master key. It says which orb is next, signs the agent's
//! requests one object at a time, and writes a *record* of what was stored.
//!
//! * The records in the store are the truth. A record has all it takes to restore the orb,
//!   its key too, sealed with the master key; the rows here are a copy, read from there at
//!   the start. A coordinator that has only the store and the master key can restore every
//!   orb in it (`coordinator::restore`).
//! * An agent may store objects only under the name of its task, which was never used
//!   before, and only the bytes the signature is for: it cannot touch an earlier backup, nor
//!   another orb's. Whether the store enforces that is tried at the start.
//! * An incomplete record, written now and then and when an orb is used again, only saves
//!   sending the same twice. It is never restored.
//! * A host builds only on what it stored itself, or has read and checked as it restored the
//!   orb: nobody has to believe another host, which may be a hostile one, about what the
//!   store holds. After a move the orb is stored in full once.
//! * What is found missing or damaged is stored again by the next backup ([`check`]).
//! * One coordinator writes to a bucket ([`owner`]).
//! * Where an orb is now, or that it was deleted, and whether it was used after its backup, is
//!   one statement in the store ([`Place`]), numbered with the orb's records: the newest of all
//!   these counts, and says on which agent the orb is. It is made anew, not changed. No use,
//!   move or delete of an orb waits for it, and it follows within seconds of them once the store
//!   is there: until then a new coordinator looks for the orb where it is no more, and asks (a
//!   host that has yet to give up what it moved away says so itself). So
//!   that nothing is said of a use does not mean that there was none.
//! * Where an older copy of the orb may be left on an agent, the statement comes first: a
//!   restore gets nothing, and `orbd orb locate` without `--force` changes nothing, before the store says where
//!   the orb will be. If nothing comes of it, the next one says where it still is.
//! * Whatever the store says that this database did not have is newer than it: an old database
//!   was put back. If they differ on where an orb is, nothing is written of it ([`newer`]).
//! * A few backups at a time in the fleet, one on each agent: there, the orb that has waited
//!   longest first.
//! * Nothing is ever deleted from the store.
//!
//! ```text
//! orbd.json                      which key the records need
//! owners/...                     which coordinator writes here
//! records/<scope>/<seq>-<id>-full|part
//! records/<scope>/<seq>-<id>-place    where the orb is since then
//! data/<scope>/<task>/<id>       see `orbd_store`
//! ```
//!
//! Crash points: `coordinator::backup::ordered`, `::recorded` (in the store, not yet here),
//! `::saved`.

mod check;
mod owner;

pub use check::Checked;

use super::{Inner, State};
use crate::config::coordinator::BackupConfig;
use crate::coordinator::db::Db;
use crate::coordinator::store;
use crate::model::*;
use crate::secrets;
use anyhow::{Context, Result, bail, ensure};
use orbd_proto::control::v1 as pb;
use orbd_store::manifest::{Pack, Ref};
use orbd_store::remote::{Digests, Remote, Signer};
use orbd_store::s3::Bucket;
use orbd_store::{Damage, crypto};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot};
use tonic::Status;
use uuid::Uuid;

/// Version of the records.
const RECORD: u32 = 1;
const NOTE: &str = "orbd.json";
const TICK: Duration = Duration::from_secs(2);
/// Backups under way in the fleet, of one orb on each agent. One can fill 1 Gbit/s, but most
/// only read a disk of which little has changed.
const AT_ONCE: usize = 4;
/// An agent away this long loses its task. One that is there, but asks for nothing, is told
/// again.
const SILENT: Duration = Duration::from_secs(20 * 60);
/// How long the coordinator's own requests are tried.
const PATIENCE: Duration = Duration::from_secs(20);
/// The next try for an orb whose backup failed, doubling up to a limit. One that was only
/// used meanwhile, or whose agent restarted, waits as after any use.
const RETRY: Duration = Duration::from_secs(300);
const RETRY_MAX: Duration = Duration::from_secs(1800);
/// How often what the store has is compared with what the backups need.
const COMPARE: Duration = Duration::from_secs(24 * 3600);
/// How often the orbs' backups are counted for the metrics.
const COUNT: Duration = Duration::from_secs(30);
/// More than any object an agent stores.
const MAX_OBJECT: u64 = 1 << 30;

mod key {
    use orbd_store::crypto::Key;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use zeroize::Zeroizing;
    pub fn serialize<S: Serializer>(k: &Key, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&Zeroizing::new(hex::encode(**k)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Key, D::Error> {
        let mut k = Key::default();
        let text = Zeroizing::new(String::deserialize(d)?);
        hex::decode_to_slice(&*text, &mut k[..]).map_err(D::Error::custom)?;
        Ok(k)
    }
}

/// One backup, as the store has it (sealed). A reader refuses another version.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    version: u32,
    /// The orb as it was, after which command. The agent it was on matters only to a
    /// coordinator that has to find out who may still run it: any agent can restore it.
    pub orb: OrbRecord,
    /// All of the disk as it was at rest after the orb's last command, and all of it in the
    /// store: it is written only once every object it names was seen there in its full size,
    /// and the store took none whose hash is not the one signed for. Which objects the
    /// manifest needs is the agent's word. Else it is not the disk's state at any one time.
    pub complete: bool,
    pub made_ms: u64,
    /// When the orb went to rest in this state.
    pub rest_ms: u64,
    /// Whether its guest had written its files out by then.
    pub synced: bool,
    pub scope: String,
    #[serde(with = "key")]
    pub key: crypto::Key,
    pub manifest: Ref,
    packs: Vec<Pack>,
    pub disk_bytes: u64,
    pub used_bytes: u64,
}

/// Where an orb is, in the store, sealed as its records are.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    version: u32,
    at_ms: u64,
    /// None: it was deleted.
    agent: Option<String>,
    /// Since when it was used after its last whole backup, if it was.
    used_ms: Option<u64>,
}

/// A whole backup, and what became of the orb since, as far as the store says.
pub struct Found {
    pub record: Record,
    pub access: StoreAccess,
    pub used_ms: Option<u64>,
    pub deleted_ms: Option<u64>,
    /// There is a later record, which cannot be read.
    pub later_unreadable: bool,
}

/// `orbd.json`, in the clear.
#[derive(Serialize, Deserialize)]
struct Note {
    version: u32,
    /// Tells the master key from another.
    key: String,
}

/// The backup an agent is at. Kept, sealed, so that a coordinator that restarts does not
/// cost the agent what it has sent.
#[derive(Clone, Serialize, Deserialize)]
struct Task {
    id: String,
    orb: OrbRecord,
    agent: AgentId,
    /// The agent process that was told.
    boot: String,
    scope: String,
    #[serde(with = "key")]
    key: crypto::Key,
    base: Option<Ref>,
    /// Its packs that must not be built on.
    bad: Vec<String>,
    began_ms: u64,
    /// The session the order went to.
    #[serde(skip)]
    session: Option<Uuid>,
    #[serde(skip)]
    heard: Option<Instant>,
    /// Why the agent's last request to the store failed.
    #[serde(skip)]
    trouble: Option<String>,
}

struct Backoff {
    until: Instant,
    wait: Duration,
    why: String,
    /// Another one of the agent, and it is tried at once.
    session: Option<Uuid>,
}

#[derive(Default)]
struct Now {
    /// Why there are no backups. None: there are.
    problem: Option<String>,
    /// Under way, of an orb each.
    tasks: Vec<Task>,
    failed: HashMap<OrbId, Backoff>,
    /// Records that cannot be read.
    unreadable: Vec<String>,
    /// Requests signed for each restore under way.
    restores: HashMap<MoveId, u64>,
    checks: HashMap<String, check::Check>,
    /// Of these orbs the store says where they will be ([`Told`]): how often.
    settling: HashMap<OrbId, usize>,
    /// The last number of a record or statement of each orb, whether or not it got there: one
    /// without an answer may get there later.
    numbers: HashMap<OrbId, u64>,
    /// None: the store is not open, or not this coordinator's.
    claim: Option<owner::Claim>,
    /// With it, this coordinator has read what the store has.
    open: bool,
    /// The last one of this process, whatever became of it.
    claimed: Option<owner::Claim>,
    /// An operator says that this coordinator is to use the bucket as it is, and waits for the
    /// answer.
    use_bucket: Option<oneshot::Sender<Result<(), String>>>,
}

pub struct Backups {
    remote: Remote<Bucket>,
    key_file: PathBuf,
    /// Once the store is open.
    master: std::sync::OnceLock<crypto::Key>,
    after: Duration,
    /// PEM, for the agents too.
    ca: String,
    /// Bytes a second of one transfer.
    upload: u64,
    download: u64,
    now: Mutex<Now>,
    /// One record at a time.
    saving: tokio::sync::Mutex<()>,
    /// To open the store now.
    wake: Notify,
}

/// What the rows here say of a record.
#[derive(Clone, Debug)]
pub struct Row {
    name: String,
    pub orb: OrbId,
    pub amp_orb_id: String,
    pub agent: String,
    pub generation: u64,
    pub rest_ms: u64,
    pub used_bytes: u64,
    /// As the store has it: see [`Found`].
    pub used_ms: Option<u64>,
    pub deleted_ms: Option<u64>,
    /// When something of it was found missing or damaged.
    pub damaged_ms: Option<u64>,
    /// When all of it was last read and found right.
    pub checked_ms: Option<u64>,
}

impl Row {
    /// Whether it is of `orb` as it is, and where it is: a record of its last agent would
    /// have a new coordinator look for the orb there. The store may know of a use that this
    /// coordinator, on an old database, does not.
    pub fn is_current(&self, orb: &OrbRecord) -> bool {
        self.generation == orb.last_issued_generation
            && self.agent == host(&orb.location)
            && self.damaged_ms.is_none()
            && self.used_ms.is_none()
    }
}

const ROW: &str = "name, orb_id, amp_orb_id, agent, generation, rest_ms, used_bytes, used_ms, \
     (SELECT p.at_ms FROM places p WHERE p.orb_id = backups.orb_id AND p.seq > backups.seq \
         AND p.agent IS NULL), \
     damaged_ms, checked_ms";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    let n = |i: usize| r.get::<_, i64>(i).map(|n| n as u64);
    let when = |i: usize| r.get::<_, Option<i64>>(i).map(|n| n.map(|n| n as u64));
    let orb: String = r.get(1)?;
    Ok(Row {
        name: r.get(0)?,
        orb: OrbId::parse(&orb).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?,
        amp_orb_id: r.get(2)?,
        agent: r.get(3)?,
        generation: n(4)?,
        rest_ms: n(5)?,
        used_bytes: n(6)?,
        used_ms: when(7)?,
        deleted_ms: when(8)?,
        damaged_ms: when(9)?,
        checked_ms: when(10)?,
    })
}

/// The last backup of every orb that has one.
pub fn last_backups(c: &Connection) -> Result<HashMap<OrbId, Row>> {
    let mut st = c.prepare_cached(&format!(
        "SELECT {ROW} FROM backups WHERE complete = 1 ORDER BY seq"
    ))?;
    let rows = st.query_map([], row)?;
    rows.map(|r| r.map(|r| (r.orb, r)).map_err(Into::into))
        .collect()
}

/// The last record of `orb`; only a whole one if `complete`. `by`: only one that this agent
/// may build on, as it stored it or restored the orb from it.
fn last_record(
    orb: OrbId,
    complete: bool,
    by: Option<AgentId>,
) -> impl FnOnce(&mut Connection) -> Result<Option<(Row, Vec<u8>)>> {
    move |c| {
        let sql = format!(
            "SELECT {ROW}, sealed FROM backups WHERE orb_id = ?1 AND complete >= ?2
                AND (?3 IS NULL OR agent = ?3 OR restored_on = ?3)
             ORDER BY seq DESC LIMIT 1"
        );
        let get = |r: &rusqlite::Row| Ok((row(r)?, r.get("sealed")?));
        let by = by.as_ref().map(AgentId::as_str);
        Ok(
            c.query_row(&sql, params![orb.to_string(), complete, by], get)
                .optional()?,
        )
    }
}

/// `at` has restored `orb` from the backup with this manifest (JSON), and so has checked it.
pub(crate) fn restored(c: &Connection, orb: OrbId, manifest: &str, at: &Location) -> Result<()> {
    let m: Ref = serde_json::from_str(manifest)?;
    settled(c, orb)?;
    c.execute(
        "UPDATE backups SET restored_on = ?3 WHERE orb_id = ?1 AND name LIKE '%-' || ?2 || '-full'",
        params![orb.to_string(), hex::encode(m.id), host(at)],
    )?;
    Ok(())
}

/// What the store's last word on an orb is.
pub(crate) struct Known {
    pub orb: OrbRecord,
    pub rest_ms: u64,
    pub deleted: bool,
    /// The agent that has it; empty if that cannot be read.
    pub home: String,
    /// It was used after this command.
    pub used_after: Option<u64>,
}

/// Of these orbs, or of the thread `amp`: those that this database has backups of, but does
/// not know.
pub(crate) fn unknown(c: &Connection, amp: Option<&str>) -> Result<HashMap<OrbId, Known>> {
    let mut st = c.prepare_cached(
        "SELECT b.orb_json, b.rest_ms, p.seq IS NOT NULL AND p.agent IS NULL,
            iif(p.seq IS NULL, b.agent, coalesce(p.agent, '')),
            (SELECT max(w.generation) FROM backups w
             WHERE w.orb_id = b.orb_id AND w.used_ms IS NOT NULL)
         FROM backups b LEFT JOIN places p ON p.orb_id = b.orb_id AND p.seq > b.seq
         WHERE (?1 IS NULL OR b.amp_orb_id = ?1)
            AND NOT EXISTS (SELECT 1 FROM orbs o WHERE o.id = b.orb_id)
         ORDER BY b.seq",
    )?;
    let rows = st.query_map([amp], |r| {
        let used: Option<i64> = r.get(4)?;
        let known = |orb| Known {
            orb,
            rest_ms: r.get::<_, i64>(1).unwrap_or_default() as u64,
            deleted: r.get(2).unwrap_or_default(),
            home: r.get(3).unwrap_or_default(),
            used_after: used.map(|n| n as u64),
        };
        Ok(serde_json::from_str(&r.get::<_, String>(0)?).map(known))
    })?;
    let mut out = HashMap::new();
    for r in rows {
        let known = r??;
        out.insert(known.orb.id, known);
    }
    Ok(out)
}

/// The orb took commands up to `generation` that are not known here, or may have: what it did
/// is not in its backup.
pub(crate) fn used_elsewhere(c: &Connection, orb: OrbId, generation: u64, now: u64) -> Result<()> {
    c.execute(
        "UPDATE backups SET used_ms = ?3
         WHERE orb_id = ?1 AND generation < ?2 AND used_ms IS NULL",
        params![orb.to_string(), generation as i64, now as i64],
    )?;
    Ok(())
}

/// The names and sizes of all that a backup needs.
fn objects<'a>(
    scope: &'a str,
    manifest: &Ref,
    packs: &'a [Pack],
) -> impl Iterator<Item = (String, u64)> + 'a {
    let first = (manifest.name(scope), manifest.bytes);
    std::iter::once(first).chain(packs.iter().map(move |p| (p.name(scope), p.len)))
}

/// Of the name of an object in `scope`, and of nothing else: its task and id.
fn object<'a>(name: &'a str, scope: &str) -> Option<(&'a str, &'a str)> {
    let rest = name.strip_prefix("data/")?.strip_prefix(scope)?;
    let (task, id) = rest.strip_prefix('/')?.split_once('/')?;
    let hex = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
    (hex(task) && hex(id)).then_some((task, id))
}

/// The names of all records known here, and of what is said of places.
fn known_records(c: &Connection) -> Result<HashSet<String>> {
    let mut st = c.prepare("SELECT name FROM backups UNION SELECT name FROM places")?;
    let names = st.query_map([], |r| r.get(0))?;
    Ok(names.collect::<rusqlite::Result<_>>()?)
}

/// Remembers a record that is in the store, and forgets here those it replaces.
fn remember(c: &mut Connection, name: &str, seq: u64, r: &Record, sealed: &[u8]) -> Result<()> {
    let tx = c.transaction()?;
    let orb = r.orb.id.to_string();
    tx.execute(
        "INSERT OR REPLACE INTO backups(name, orb_id, amp_orb_id, agent, seq, complete, generation,
            rest_ms, used_bytes, sealed, orb_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            name,
            orb,
            r.orb.identity.amp_orb_id.as_str(),
            host(&r.orb.location),
            seq as i64,
            r.complete,
            r.orb.last_issued_generation as i64,
            r.rest_ms as i64,
            r.used_bytes as i64,
            sealed,
            serde_json::to_string(&r.orb)?
        ],
    )?;
    tx.execute(
        "DELETE FROM backups WHERE orb_id = ?1 AND seq < ?2 AND complete <= ?3",
        params![orb, seq as i64, r.complete],
    )?;
    // Found while it was made.
    let bad = "UPDATE backups SET damaged_ms = b.found_ms FROM bad_objects b
         WHERE backups.name = ?1 AND b.name = ?2";
    for (o, _) in objects(&r.scope, &r.manifest, &r.packs) {
        tx.prepare_cached(bad)?.execute([name, &o])?;
    }
    tx.commit()?;
    Ok(())
}

fn host(l: &Location) -> String {
    match l {
        Location::Fleet { agent_id, .. } => agent_id.to_string(),
        Location::External { backend_id, .. } => backend_id.to_string(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Full,
    Part,
    Place,
}

/// `records/<scope>/<seq>-<id>-<kind>`: its scope, number and kind.
fn parse_name(name: &str) -> Option<(&str, u64, Kind)> {
    let (scope, rest) = name.strip_prefix("records/")?.split_once('/')?;
    let mut parts = rest.split('-');
    let (seq, _id, kind) = (parts.next()?, parts.next()?, parts.next()?);
    let kind = match kind {
        "full" => Kind::Full,
        "part" => Kind::Part,
        "place" => Kind::Place,
        _ => return None,
    };
    (parts.next().is_none()).then_some((scope, seq.parse().ok()?, kind))
}

/// Since when `orb` was used after `whole`, its last whole backup, if it has one and was.
fn used_after(c: &Connection, orb: OrbId, whole: Option<&Row>) -> Result<Option<u64>> {
    match whole {
        Some(r) if r.used_ms.is_none() => store::used_since(c, orb, r.generation),
        row => Ok(row.and_then(|r| r.used_ms)),
    }
}

/// Where an orb is by the store.
struct Stored {
    orb: OrbId,
    /// What says so: the newest statement, or a record that is newer.
    name: String,
    agent: Option<String>,
    used: bool,
    /// Of the newest statement.
    seq: Option<u64>,
}

/// Of all orbs with a record.
fn stored(c: &Connection) -> Result<Vec<Stored>> {
    let mut st = c.prepare_cached(
        "SELECT b.orb_id, iif(p.seq > max(b.seq), p.name, b.name),
            iif(p.seq > max(b.seq), p.agent, b.agent), p.used_ms IS NOT NULL, p.seq
         FROM backups b LEFT JOIN places p ON p.orb_id = b.orb_id GROUP BY b.orb_id",
    )?;
    let rows = st.query_map([], |r| {
        let id: String = r.get(0)?;
        let seq: Option<i64> = r.get(4)?;
        Ok((id, r.get(1)?, r.get(2)?, r.get(3)?, seq))
    })?;
    rows.map(|r| {
        let (id, name, agent, used, seq) = r?;
        Ok(Stored {
            orb: OrbId::parse(&id)?,
            name,
            agent,
            used,
            seq: seq.map(|s| s as u64),
        })
    })
    .collect()
}

/// The agent of the orb by this database; None: deleted.
fn agent_of(orb: &OrbRecord) -> Option<String> {
    let deleted = matches!(orb.observation.state.last_known(), StableOrbState::Deleted);
    (!deleted).then(|| host(&orb.location))
}

/// What the store says of where an orb is.
pub(crate) fn store_says(agent: Option<&str>) -> String {
    match agent {
        None => "the backup store says that the orb was deleted".into(),
        Some("") => "what the backup store says of where the orb is cannot be read".into(),
        Some(on) => format!("the backup store says that the orb is on {on}"),
    }
}

/// The store knew better than this database where an orb is, as it does if an old database was
/// put back: nothing is said there of the orb, and it gets no commands, until an operator says
/// where it is.
pub(crate) struct Newer {
    /// By the store; None: deleted.
    pub agent: Option<String>,
    pub why: String,
}

pub(crate) fn newer(c: &Connection, orb: OrbId) -> Result<Option<Newer>> {
    let get = "SELECT agent FROM newer_places WHERE orb_id = ?1";
    let mut st = c.prepare_cached(get)?;
    let agent: Option<Option<String>> = st.query_row([orb.to_string()], |r| r.get(0)).optional()?;
    let (Some(agent), Some(orb)) = (agent, store::get_orb(c, orb)?) else {
        return Ok(None);
    };
    let here = agent_of(&orb);
    if here == agent {
        return Ok(None);
    }
    let here = here.map_or_else(|| "was deleted".into(), |on| format!("is on {on}"));
    let why = format!(
        "{}, and this database, which may be an old one, that it {here}. `orbd orb locate <orb> \
         --on <agent>` settles where the orb is",
        store_says(agent.as_deref())
    );
    Ok(Some(Newer { agent, why }))
}

/// All orbs of which the store knew better.
pub(crate) fn all_newer(c: &Connection) -> Result<Vec<OrbId>> {
    let mut st = c.prepare_cached("SELECT orb_id FROM newer_places")?;
    let ids = st.query_map([], |r| r.get::<_, String>(0))?;
    ids.map(|id| Ok(OrbId::parse(&id?)?)).collect()
}

/// An operator said where the orb is.
pub(crate) fn settled(c: &Connection, orb: OrbId) -> Result<()> {
    let sql = "DELETE FROM newer_places WHERE orb_id = ?1";
    c.execute(sql, [orb.to_string()])?;
    Ok(())
}

/// Compares this database with what was just read in the store and is not among `had`.
fn find_newer(c: &mut Connection, had: &HashSet<String>) -> Result<()> {
    let tx = c.transaction()?;
    for s in stored(&tx)?.iter().filter(|s| !had.contains(&s.name)) {
        let Some(orb) = store::get_orb(&tx, s.orb)? else {
            continue;
        };
        settled(&tx, s.orb)?;
        if agent_of(&orb) != s.agent {
            tx.execute(
                "INSERT INTO newer_places(orb_id, agent) VALUES (?1, ?2)",
                params![s.orb.to_string(), s.agent],
            )?;
        }
    }
    Ok(tx.commit()?)
}

/// What the store does not say yet of an orb that it has records of.
struct Unsaid {
    orb: OrbId,
    /// Its agent; None: deleted.
    agent: Option<String>,
    at_ms: u64,
    /// The store has another agent; else only the use is new.
    elsewhere: bool,
}

fn unsaid(c: &Connection) -> Result<Vec<Unsaid>> {
    // Where these are is not decided.
    let mut busy = c.prepare_cached(
        "SELECT 1 FROM moves WHERE orb_id = ?1 AND phase IN ('fencing', 'copying')",
    )?;
    let whole = last_backups(c)?;
    let mut out = Vec::new();
    for s in stored(c)? {
        let id = s.orb;
        let Some(orb) = store::get_orb(c, id)? else {
            continue;
        };
        if busy.exists([id.to_string()])? || newer(c, id)?.is_some() {
            continue;
        }
        let agent = agent_of(&orb);
        let deleted = agent.is_none();
        let elsewhere = s.agent != agent;
        // What was said before the last whole one is not of a use after it.
        let whole = whole.get(&id);
        let used = s.used && s.seq > whole.and_then(|w| seq_of(&w.name));
        if elsewhere || (!used && !deleted && used_after(c, id, whole)?.is_some()) {
            let at_ms = match deleted {
                true => orb.observation.observed_at_unix_ms,
                false => unix_ms_now(),
            };
            out.push(Unsaid {
                orb: id,
                agent,
                at_ms,
                elsewhere,
            });
        }
    }
    Ok(out)
}

fn seq_of(name: &str) -> Option<u64> {
    parse_name(name).map(|p| p.1)
}

/// The orbs with a record here, and from when the last one is.
fn recorded(c: &Connection) -> Result<Vec<(OrbId, u64)>> {
    let mut st = c.prepare("SELECT orb_id, max(rest_ms) FROM backups GROUP BY orb_id")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    rows.map(|r| {
        let (id, ms) = r?;
        Ok((OrbId::parse(&id)?, ms as u64))
    })
    .collect()
}

/// Remembers the newest statement in the store of where `orb` is.
fn remember_place(c: &mut Connection, orb: OrbId, name: &str, seq: u64, p: &Place) -> Result<()> {
    let tx = c.transaction()?;
    let orb = orb.to_string();
    tx.execute(
        "INSERT OR REPLACE INTO places(orb_id, name, seq, agent, at_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![orb, name, seq as i64, p.agent, p.at_ms as i64],
    )?;
    if let Some(at) = p.used_ms {
        tx.execute(
            "UPDATE places SET used_ms = ?2 WHERE orb_id = ?1",
            params![orb, at as i64],
        )?;
        tx.execute(
            "UPDATE backups SET used_ms = coalesce(used_ms, ?2)
             WHERE orb_id = ?1 AND complete = 1 AND seq < ?3",
            params![orb, at as i64, seq as i64],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn at_rest(s: &OrbState) -> bool {
    matches!(
        s,
        OrbState::Known {
            state: StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. }
        }
    )
}

impl Backups {
    pub fn new(c: &BackupConfig, state_dir: &std::path::Path) -> Result<Self> {
        let secret = std::fs::read_to_string(&c.secret_access_key_file)
            .with_context(|| format!("reading {}", c.secret_access_key_file.display()))?;
        let secret = zeroize::Zeroizing::new(secret);
        let secret = zeroize::Zeroizing::new(secret.trim().to_owned());
        let bucket = Bucket::new(&c.endpoint, &c.bucket, &c.region, &c.access_key_id, secret)?;
        let ca = match &c.ca_file {
            Some(f) => {
                ensure!(
                    c.endpoint.starts_with("https:"),
                    "ca_file is of use only with an https:// endpoint"
                );
                std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?
            }
            None => String::new(),
        };
        let now = Now {
            problem: Some("the store has not been opened yet".into()),
            ..Now::default()
        };
        Ok(Self {
            remote: Remote::new(bucket, 0, PATIENCE, &ca)?,
            key_file: c
                .key_file
                .clone()
                .unwrap_or_else(|| state_dir.join("backup.key")),
            master: Default::default(),
            after: Duration::from_secs(c.after_secs),
            ca,
            upload: c.upload_mbit.saturating_mul(1_000_000 / 8),
            download: c.download_mbit.saturating_mul(1_000_000 / 8),
            now: Mutex::new(now),
            saving: Default::default(),
            wake: Notify::new(),
        })
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn master(&self) -> Result<&crypto::Key> {
        self.master.get().context("the store is not open")
    }

    fn access(&self, scope: &str, key: &crypto::Key, bytes_per_sec: u64) -> StoreAccess {
        StoreAccess {
            scope: scope.into(),
            key: key.clone(),
            ca: self.ca.clone(),
            bytes_per_sec,
        }
    }

    fn open_record(&self, name: &str, sealed: &[u8]) -> Result<Record> {
        let plain = crypto::open_record(self.master()?, name, sealed)
            .with_context(|| format!("record {name}"))?;
        let r: Record = serde_json::from_slice(&plain).with_context(|| format!("record {name}"))?;
        ensure!(
            r.version == RECORD,
            "{name} is of version {}, not {RECORD}",
            r.version
        );
        Ok(r)
    }

    /// Tries the store out, finds the master key it needs, makes this coordinator the one that
    /// writes to it and reads its records.
    async fn open(&self, db: &Db, use_bucket: bool) -> Result<()> {
        self.now().open = false;
        let by = self.remote.check().await?;
        let master = self.find_key(db, use_bucket).await?;
        let _ = self.master.set(master);
        // Not before the key fits: one that can do nothing there leaves it to the others.
        let others = self.claim(db, use_bucket).await?;
        // What there is now that nobody else adds to it.
        let listed = self.remote.list("records/").await?;
        let first = !others && listed.is_empty();
        self.sync(db, listed).await?;
        if first {
            db.call(|c| store::confirm_hosts(c)).await?;
        }
        self.now().open = true;
        tracing::info!(uploads_bound_by = ?by, "backup store open");
        Ok(())
    }

    /// The key that the store's records are sealed with; a new one for a new store. A bucket
    /// that is empty, or has none of the backups known here, is likely to be the wrong one, or
    /// to have been emptied: only an operator's word (`use_bucket`) begins with it.
    async fn find_key(&self, db: &Db, use_bucket: bool) -> Result<crypto::Key> {
        let off = |m: String| Err(anyhow::anyhow!(m));
        let mut listed = self.remote.list("records/").await?;
        let note = self.remote.list(NOTE).await?;
        let path = self.key_file.display();
        let noted = note.iter().any(|(n, _)| n == NOTE);
        let used = noted || !listed.is_empty();
        let known = db.call(|c| known_records(c)).await?;
        if !use_bucket && !known.is_empty() && !listed.iter().any(|(n, _)| known.contains(n)) {
            return off(format!(
                "the bucket has none of the {} backups that were made: it is another bucket, or \
                 was emptied. If it is the right one all the same, `orbd orb backups \
                 --use-bucket` begins anew with it, and forgets them",
                known.len()
            ));
        }
        if !use_bucket && !used {
            return off(
                "the bucket is empty: if it is the right one, `orbd orb backups --use-bucket` \
                 begins with it"
                    .into(),
            );
        }
        if !self.key_file.exists() {
            if used {
                return off(format!(
                    "the store has backups, and the key they are encrypted with is not at {path}: \
                     put it there"
                ));
            }
            secrets::create_key(&self.key_file)?;
            tracing::warn!(key = %path, "made the key that all backups are encrypted with: keep a copy of it elsewhere, without it they are lost");
        }
        let key = secrets::read_key(&self.key_file)?;
        if noted {
            let b = self.remote.read(NOTE, 1 << 16).await?;
            let note: Note = serde_json::from_slice(&b).with_context(|| format!("{NOTE} in it"))?;
            if note.version != RECORD || crypto::fingerprint(&key) != note.key {
                return off(format!(
                    "the store's backups are encrypted with another key than {path}, or by a \
                     newer orbd"
                ));
            }
            return Ok(key);
        }
        if used {
            // It got lost. If the key opens a record, it is the right one.
            listed.sort_by_key(|(n, _)| std::cmp::Reverse(parse_name(n).map(|p| p.1)));
            let mut fits = false;
            for (name, _) in listed.iter().take(20) {
                let sealed = self.remote.read(name, 16 << 20).await?;
                fits = fits || crypto::open_record(&key, name, &sealed).is_ok();
            }
            if !fits {
                return off(format!(
                    "the store has records but no {NOTE}, and the key at {path} opens none of \
                     the last ones"
                ));
            }
            tracing::warn!("the store has lost its {NOTE}: writing it again, as the key fits");
        }
        let note = Note {
            version: RECORD,
            key: crypto::fingerprint(&key),
        };
        let b = serde_json::to_vec(&note)?;
        self.remote.put(NOTE, b.into()).await?;
        Ok(key)
    }

    /// Makes the rows here say what the store's records do.
    async fn sync(&self, db: &Db, listed: Vec<(String, u64)>) -> Result<()> {
        let have = db.call(|c| known_records(c)).await?;
        for n in &have {
            if listed.iter().any(|(l, _)| l == n) {
                continue;
            }
            // A listing may leave something out.
            match self.remote.read(n, 16 << 20).await {
                Ok(_) => continue,
                Err(e) if e.is::<Damage>() => {}
                Err(e) => return Err(e),
            }
            tracing::warn!(
                record = n,
                "a backup recorded here is not in the store any more"
            );
            let n = n.clone();
            db.call(move |c| {
                c.execute("DELETE FROM places WHERE name = ?1", [&n])?;
                Ok(c.execute("DELETE FROM backups WHERE name = ?1", [n])?)
            })
            .await?;
        }
        // Of each orb the last whole one that can be read, and what is newer.
        let mut scopes: BTreeMap<&str, Vec<(u64, Kind, &String)>> = BTreeMap::new();
        for (name, _) in &listed {
            if let Some((scope, seq, kind @ (Kind::Full | Kind::Part))) = parse_name(name) {
                scopes.entry(scope).or_default().push((seq, kind, name));
            }
        }
        let mut unreadable = Vec::new();
        for names in scopes.values_mut() {
            names.sort_by_key(|(seq, ..)| std::cmp::Reverse(*seq));
            let mut new = Vec::new();
            for (seq, kind, name) in names {
                if !have.contains(&**name) {
                    let read = self.remote.read(name, 16 << 20).await;
                    let opened = match read {
                        Err(e) if !e.is::<Damage>() => return Err(e),
                        read => {
                            read.and_then(|sealed| Ok((self.open_record(name, &sealed)?, sealed)))
                        }
                    };
                    match opened {
                        Ok((r, sealed)) => new.push((name.to_string(), *seq, r, sealed)),
                        Err(e) => {
                            tracing::error!(error = %format!("{e:#}"), "a record in the store cannot be read");
                            unreadable.push(name.to_string());
                            continue;
                        }
                    }
                }
                if *kind == Kind::Full {
                    break;
                }
            }
            for (name, seq, r, sealed) in new.into_iter().rev() {
                db.call(move |c| remember(c, &name, seq, &r, &sealed))
                    .await?;
            }
        }
        // Where they are: the newest says it.
        for (orb, rest_ms) in db.call(|c| recorded(c)).await? {
            let scope = format!("orb-{orb}");
            let of_it = listed.iter().filter_map(|(n, _)| Some((n, parse_name(n)?)));
            let places = of_it.filter(|(_, (s, _, k))| *k == Kind::Place && *s == scope);
            let Some((name, (_, seq, _))) = places.max_by_key(|(_, (_, seq, _))| *seq) else {
                continue;
            };
            if have.contains(name) {
                continue;
            }
            let sealed = self.remote.read(name, 1 << 16).await?;
            let place = self.open_place(name, &sealed).unwrap_or_else(|e| {
                tracing::error!(%orb, error = %format!("{e:#}"), "a record in the store cannot be read");
                unreadable.push(name.clone());
                // On some agent, and used.
                Place {
                    version: RECORD,
                    at_ms: rest_ms,
                    agent: Some(String::new()),
                    used_ms: Some(rest_ms),
                }
            });
            let name = name.clone();
            db.call(move |c| remember_place(c, orb, &name, seq, &place))
                .await?;
        }
        self.now().unreadable = unreadable;
        db.call(move |c| find_newer(c, &have)).await
    }

    /// Whether the store has a later record of the orb than this one, which cannot be read.
    fn later_unreadable(&self, record: &str) -> bool {
        let Some((scope, seq, _)) = parse_name(record) else {
            return false;
        };
        let now = self.now();
        let mut others = now.unreadable.iter().filter_map(|n| parse_name(n));
        others.any(|(s, n, k)| s == scope && n > seq && matches!(k, Kind::Full | Kind::Part))
    }

    fn open_place(&self, name: &str, sealed: &[u8]) -> Result<Place> {
        let plain = crypto::open_record(self.master()?, name, sealed)?;
        let p: Place = serde_json::from_slice(&plain)?;
        ensure!(p.version == RECORD, "of version {}", p.version);
        Ok(p)
    }

    /// Writes to the store what became of orbs since it last heard of them.
    async fn say_places(&self, db: &Db) -> Result<()> {
        for u in db.call(|c| unsaid(c)).await? {
            let _one = self.saving.lock().await;
            // As it is now that nobody else writes.
            let again = db.call(|c| unsaid(c)).await?;
            let Some(u) = again.into_iter().find(|n| n.orb == u.orb) else {
                continue;
            };
            if u.elsewhere && self.settling(u.orb) {
                continue;
            }
            self.owns().await?;
            self.say_place(db, u.orb, u.agent, u.at_ms).await?;
        }
        Ok(())
    }

    fn settling(&self, orb: OrbId) -> bool {
        self.now().settling.contains_key(&orb)
    }

    /// Writes to the store that `orb` is on `agent`, or deleted, if it has records there. The
    /// caller holds `saving`.
    async fn say_place(
        &self,
        db: &Db,
        orb: OrbId,
        agent: Option<String>,
        at_ms: u64,
    ) -> Result<()> {
        let known = db.call(move |c| {
            let has = recorded(c)?.iter().any(|(o, _)| *o == orb);
            Ok((has, used_after(c, orb, last_backups(c)?.get(&orb))?))
        });
        let (true, used_ms) = known.await? else {
            return Ok(());
        };
        let prefix = format!("records/orb-{orb}/");
        let there = self.remote.list(&prefix).await?;
        let last = there.iter().filter_map(|(n, _)| seq_of(n)).max();
        let seq = self.next_seq(orb, last.unwrap_or(0))?;
        let id = hex::encode(crypto::random::<16>()?);
        let name = format!("{prefix}{seq:012}-{id}-place");
        let place = Place {
            version: RECORD,
            at_ms,
            agent,
            used_ms,
        };
        let sealed = crypto::seal_record(self.master()?, &name, &serde_json::to_vec(&place)?)?;
        // It may get there although the answer does not: until then nobody knows what the store
        // says, and it is said again.
        let unsure = Place {
            version: RECORD,
            at_ms,
            agent: Some(String::new()),
            used_ms: None,
        };
        let to = name.clone();
        db.call(move |c| remember_place(c, orb, &to, seq, &unsure))
            .await?;
        self.remote.put(&name, sealed.into()).await?;
        db.call(move |c| remember_place(c, orb, &name, seq, &place))
            .await
    }

    /// The same, before the database says so.
    async fn will_be_on(&self, db: &Db, orb: OrbId, agent: &AgentId) -> Result<()> {
        self.still_owns().await?;
        let to = Some(agent.to_string());
        self.say_place(db, orb, to, unix_ms_now()).await
    }

    fn failed(&self, orb: OrbId, why: &str, session: Option<Uuid>) {
        let mut now = self.now();
        let last = now.failed.get(&orb).filter(|b| !b.why.is_empty());
        let wait = match (why.is_empty(), last) {
            (true, _) => self.after,
            (_, None) => RETRY,
            (_, Some(b)) => (b.wait * 2).min(RETRY_MAX),
        };
        let b = Backoff {
            until: Instant::now() + wait,
            wait,
            why: why.to_owned(),
            session,
        };
        now.failed.insert(orb, b);
    }

    /// Of `agent`, if `id` is its task.
    fn task_of(&self, agent: &AgentId, id: &str) -> Result<Task, Status> {
        let mut now = self.now();
        let mut tasks = now.tasks.iter_mut();
        match tasks.find(|t| t.id == id && t.agent == *agent) {
            Some(t) => {
                t.heard = Some(Instant::now());
                Ok(t.clone())
            }
            None => Err(Status::failed_precondition("no such backup is under way")),
        }
    }

    /// How many requests a restore has asked for.
    pub(super) fn restore_progress(&self, id: MoveId) -> u64 {
        self.now().restores.get(&id).copied().unwrap_or_default()
    }

    pub(super) fn restore_over(&self, id: MoveId) {
        self.now().restores.remove(&id);
    }

    /// Without what only the caller can count.
    fn status(&self) -> pb::BackupStatus {
        let now = self.now();
        pb::BackupStatus {
            problem: now.problem.clone().unwrap_or_default(),
            unreadable: now.unreadable.clone(),
            ..Default::default()
        }
    }

    /// The last whole backup of `orb`. All its objects were just seen in the store.
    async fn find(&self, db: &Db, orb: OrbId) -> Result<Option<Found>> {
        self.owns().await?;
        let full = db.call(last_record(orb, true, None)).await?;
        let any = db.call(last_record(orb, false, None)).await?;
        let Some((row, sealed)) = full else {
            return Ok(None);
        };
        // One that was not finished says so, too.
        let later = any.filter(|(a, _)| a.generation > row.generation);
        let used_ms = row.used_ms.or(later.map(|(a, _)| a.rest_ms));
        let r = self.open_record(&row.name, &sealed)?;
        ensure!(r.complete, "an incomplete backup is not restored");
        let missing = self.missing(&r.scope, &r.manifest, &r.packs).await?;
        if !missing.is_empty() {
            let n = missing.len();
            self.mark_bad(db, orb, missing).await?;
            bail!("the store lacks {n} of the backup's objects, or has them damaged");
        }
        Ok(Some(Found {
            access: self.access(&r.scope, &r.key, self.download),
            record: r,
            used_ms,
            deleted_ms: row.deleted_ms,
            later_unreadable: self.later_unreadable(&row.name),
        }))
    }

    /// Which of these objects are not in the store, or have another size.
    async fn missing(&self, scope: &str, manifest: &Ref, packs: &[Pack]) -> Result<Vec<String>> {
        let there = self.remote.list(&format!("data/{scope}/")).await?;
        let there: HashMap<String, u64> = there.into_iter().collect();
        let mut missing = Vec::new();
        for (name, len) in objects(scope, manifest, packs) {
            match there.get(&name) {
                Some(l) if *l == len => continue,
                Some(_) => {}
                // A listing may leave something out: its last byte shows that it is there.
                None if len > 0 => match self.remote.get_range(&name, len - 1..len).await {
                    Ok(_) => continue,
                    Err(e) if e.is::<Damage>() => {}
                    Err(e) => return Err(e),
                },
                None => {}
            }
            missing.push(name);
        }
        Ok(missing)
    }
}

/// Why the orb gets no backup now, though it has been at rest.
fn obstacle(st: &State, orb: &OrbRecord) -> Option<String> {
    let (Location::Fleet { agent_id, .. }, ExecutionTarget::Fleet { runtime }) =
        (&orb.location, &orb.spec.template.target)
    else {
        return Some("it is not on an agent".into());
    };
    let Some(slot) = st.agents.get(agent_id).filter(|s| !s.removed) else {
        return Some(format!("{agent_id} was removed"));
    };
    let kind = pb::RuntimeKind::from(*runtime) as i32;
    let hello = slot.hello.as_ref();
    let info = hello.and_then(|h| h.runtimes.iter().find(|r| r.kind == kind));
    if slot.session.as_ref().is_none_or(|s| s.draining) {
        return Some(format!("{agent_id} is not connected"));
    }
    if !info.is_some_and(|i| i.backs_up) {
        return Some(format!("{} orbs are not backed up", runtime.as_str()));
    }
    let id = orb.id.to_string();
    let used = slot.heartbeat.as_ref().map(|(hb, _)| &hb.orb_disk);
    let used = used.and_then(|u| u.iter().find(|u| u.orb_id == id));
    used.is_some_and(|u| u.archived)
        .then(|| "its disk was archived; it is backed up after its next use".into())
}

fn put_task(c: &Connection, id: &str, sealed: Vec<u8>) -> Result<()> {
    let sql = "INSERT INTO backup_tasks(id, sealed) VALUES (?1, ?2)";
    c.execute(sql, params![id, sealed])?;
    Ok(())
}

fn drop_task(c: &Connection, id: &str) -> Result<()> {
    c.execute("DELETE FROM backup_tasks WHERE id = ?1", [id])?;
    Ok(())
}

/// The orb as it is, if it is at rest at its agent and nothing wants it.
fn resting(c: &Connection, id: OrbId) -> Result<Option<OrbRecord>> {
    let Some(orb) = store::get_orb(c, id)?.filter(|o| at_rest(&o.observation.state)) else {
        return Ok(None);
    };
    let busy = store::open_command(c, id)?.is_some()
        || store::is_tombstoned(c, id)?
        || crate::coordinator::holding_move(c, id)?.is_some()
        || newer(c, id)?.is_some();
    Ok((!busy).then_some(orb))
}

/// Why something is not done.
fn cannot_say(e: &anyhow::Error) -> String {
    format!("it cannot be written to the backup store where the orb will be: {e:#}")
}

fn fine(e: anyhow::Error) -> Status {
    tracing::warn!(error = %format!("{e:#}"), "a backup request failed");
    Status::unavailable("the coordinator cannot do this now")
}

impl Inner {
    /// Makes backups until the coordinator stops.
    pub(super) async fn make_backups(self: Arc<Self>) {
        let Some(b) = &self.backups else { return };
        tokio::join!(self.keep_backing_up(b), self.count_backups(b));
    }

    /// Tells the metrics how the orbs' backups are, also while the store is away.
    async fn count_backups(&self, b: &Backups) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(COUNT) => {}
                _ = self.shutdown.cancelled() => return,
            }
            let read = self.db.call(|c| {
                let orbs = store::live_orbs_created(c)?;
                let orbs: Vec<OrbRecord> = orbs.into_iter().map(|(o, ..)| o).collect();
                Ok((orbs, last_backups(c)?))
            });
            let Ok((orbs, rows)) = read.await else {
                continue;
            };
            let (_, n) = self.backups_of(b, &orbs, &rows);
            for (what, n) in [
                ("current", n.current),
                ("waiting", n.waiting),
                ("failing", n.failing),
                ("running", n.running),
                ("not_covered", n.not_covered),
            ] {
                metrics::gauge!("orbd_backup_orbs", "state" => what).set(n as f64);
            }
            let waits = match n.waiting_since_unix_ms {
                0 => 0,
                at => unix_ms_now().saturating_sub(at) / 1000,
            };
            metrics::gauge!("orbd_backup_oldest_wait_seconds").set(waits as f64);
            let up = b.is_open() && b.now().problem.is_none();
            metrics::gauge!("orbd_backup_store_up").set(up as u8 as f64);
        }
    }

    async fn keep_backing_up(&self, b: &Backups) {
        while self.open_store(b).await {
            let mut compared: Option<Instant> = None;
            if let Err(e) = self.load_tasks(b).await {
                tracing::warn!(error = %format!("{e:#}"), "the backups under way before are given up");
            }
            while b.is_open() {
                tokio::select! {
                    _ = tokio::time::sleep(TICK) => {}
                    _ = self.shutdown.cancelled() => return,
                }
                if !b.is_open() {
                    break; // a request found that it is another coordinator's by now
                }
                let tick = async {
                    self.backup_tick(b).await?;
                    if compared.is_none_or(|t| t.elapsed() > COMPARE) {
                        b.compare(&self.db).await?;
                        compared = Some(Instant::now());
                    }
                    anyhow::Ok(())
                };
                let problem = tick.await.err().map(|e| format!("{e:#}"));
                let mut now = b.now();
                if now.problem != problem {
                    match &problem {
                        Some(e) => tracing::warn!(error = %e, "backups do not go on"),
                        None => {
                            tracing::info!("backups go on");
                            // It may have been the store's fault.
                            now.failed.clear();
                        }
                    }
                    now.problem = problem;
                }
            }
            // They are still in the database.
            b.now().tasks.clear();
        }
    }

    /// Tries until the store is open. False: the coordinator stops.
    async fn open_store(&self, b: &Backups) -> bool {
        let mut wait = Duration::from_secs(5);
        loop {
            let ask = b.now().use_bucket.take();
            let r = tokio::select! {
                r = b.open(&self.db, ask.is_some()) => r.map_err(|e| format!("{e:#}")),
                _ = self.shutdown.cancelled() => return false,
            };
            if let Err(why) = &r
                && b.now().problem.as_ref() != Some(why)
            {
                tracing::error!(error = %why, "there are no backups");
            }
            b.now().problem = r.clone().err();
            let open = r.is_ok();
            if let Some(ask) = ask {
                let _ = ask.send(r);
            }
            if open {
                return true;
            }
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = b.wake.notified() => {}
                _ = self.shutdown.cancelled() => return false,
            }
            wait = (wait * 2).min(Duration::from_secs(300));
        }
    }

    async fn load_tasks(&self, b: &Backups) -> Result<()> {
        let found: Vec<(String, Vec<u8>)> = self
            .db
            .call(|c| {
                let mut st = c.prepare("SELECT id, sealed FROM backup_tasks")?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        for (id, sealed) in found {
            let read = crypto::open_record(b.master()?, &id, &sealed)
                .and_then(|plain| Ok(serde_json::from_slice::<Task>(&plain)?));
            match read {
                Ok(mut t) => {
                    t.heard = Some(Instant::now());
                    b.now().tasks.push(t);
                }
                Err(e) => {
                    tracing::warn!(task = id, error = %format!("{e:#}"), "a backup under way before the restart is given up");
                    self.db.call(move |c| drop_task(c, &id)).await?;
                }
            }
        }
        Ok(())
    }

    /// Ends a task under way, `why` it failed if it did.
    async fn end_task(&self, b: &Backups, t: &Task, why: Option<&str>) -> Result<()> {
        {
            let mut now = b.now();
            let Some(i) = now.tasks.iter().position(|n| n.id == t.id) else {
                return Ok(());
            };
            now.tasks.swap_remove(i);
        }
        if let Some(why) = why {
            tracing::info!(orb = %t.orb.id, agent = %t.agent, reason = why, "backup ended without a result");
            b.failed(t.orb.id, why, self.session_of(&t.agent));
        }
        let id = t.id.clone();
        self.db.call(move |c| drop_task(c, &id)).await
    }

    async fn backup_tick(&self, b: &Backups) -> Result<()> {
        b.still_owns().await?;
        b.say_places(&self.db).await?;
        let tasks = b.now().tasks.clone();
        for t in &tasks {
            self.look_after(b, t).await?;
        }
        self.next_backups(b).await
    }

    async fn look_after(&self, b: &Backups, t: &Task) -> Result<()> {
        let (gone, session) = {
            let st = self.lock();
            let slot = st.agents.get(&t.agent).filter(|s| !s.removed);
            let boot = slot.and_then(|s| s.hello.as_ref()).map(|h| &h.boot_id);
            let session = slot.and_then(|s| s.session.as_ref()).map(|s| s.id);
            let gone = slot.is_none() || boot.is_some_and(|b| *b != t.boot);
            (gone, session)
        };
        if gone {
            return self.end_task(b, t, Some("")).await; // its agent restarted
        }
        let silent = t.heard.is_none_or(|h| h.elapsed() > SILENT);
        if session.is_none() && silent {
            let why = "the agent was away for a long time";
            return self.end_task(b, t, Some(why)).await;
        }
        // It may not have got the order, or be done and not have got to say so. One it is
        // at already it ignores.
        if session.is_some() && (session != t.session || silent) {
            self.order_backup(b, t);
        }
        Ok(())
    }

    fn order_backup(&self, b: &Backups, t: &Task) {
        let definition = OrbDefinition {
            id: t.orb.id,
            identity: t.orb.identity.clone(),
            offering_id: t.orb.offering_id.clone(),
            spec: t.orb.spec.clone(),
            spec_digest: t.orb.spec_digest.clone(),
            egress: None,
        };
        let Ok(orb) = (&definition).try_into() else {
            return;
        };
        let order = pb::BackupOrder {
            task_id: t.id.clone(),
            controller_epoch: self.controller_epoch,
            orb: Some(orb),
            generation: t.orb.last_issued_generation,
            store: Some((&b.access(&t.scope, &t.key, b.upload)).into()),
            base: t
                .base
                .as_ref()
                .map(|r| serde_json::to_string(r).expect("serializes"))
                .unwrap_or_default(),
            bad_packs: t.bad.clone(),
        };
        let event = Some(pb::coordinator_event::Event::Backup(order));
        let session = {
            let st = self.lock();
            let slot = st.agents.get(&t.agent);
            slot.and_then(|s| s.session.as_ref()).map(|s| s.id)
        };
        if self
            .send_to(&t.agent, pb::CoordinatorEvent { event })
            .is_ok()
            && let Some(now) = b.now().tasks.iter_mut().find(|n| n.id == t.id)
        {
            (now.session, now.heard) = (session, Some(Instant::now()));
        }
    }

    /// Starts backups while there is room for more: on each agent of the orb that has been at
    /// rest longest since its last one.
    async fn next_backups(&self, b: &Backups) -> Result<()> {
        if b.now().tasks.len() >= AT_ONCE {
            return Ok(());
        }
        let before = unix_ms_now().saturating_sub(b.after.as_millis() as u64);
        let mut due: Vec<OrbRecord> = self
            .db
            .call(move |c| {
                let last = last_backups(c)?;
                let mut due = Vec::new();
                for (orb, ..) in store::live_orbs_created(c)? {
                    if !last.get(&orb.id).is_some_and(|r| r.is_current(&orb))
                        && orb.observation.observed_at_unix_ms <= before
                        && let Some(orb) = resting(c, orb.id)?
                    {
                        due.push(orb);
                    }
                }
                Ok(due)
            })
            .await?;
        {
            let (st, now) = (self.lock(), b.now());
            let waits = |o: &OrbRecord| {
                let f = now.failed.get(&o.id).filter(|f| f.until > Instant::now());
                let agent = st.agents.get(&AgentId::new(host(&o.location)));
                let session = agent.and_then(|s| s.session.as_ref()).map(|s| s.id);
                f.is_some_and(|f| f.why.is_empty() || f.session == session)
            };
            due.retain(|o| obstacle(&st, o).is_none() && !waits(o));
        }
        due.sort_by_key(|o| o.observation.observed_at_unix_ms);
        for orb in due {
            let Location::Fleet { agent_id, .. } = orb.location.clone() else {
                continue; // never: see `obstacle`
            };
            let (busy, all) = {
                let now = b.now();
                let busy = now.tasks.iter().any(|t| t.agent == agent_id);
                (busy, now.tasks.len() >= AT_ONCE)
            };
            if all {
                break;
            }
            if !busy {
                self.start_backup(b, orb, agent_id).await?;
            }
        }
        Ok(())
    }

    async fn start_backup(&self, b: &Backups, orb: OrbRecord, agent_id: AgentId) -> Result<()> {
        let boot = {
            let st = self.lock();
            let hello = st.agents.get(&agent_id).and_then(|s| s.hello.as_ref());
            hello.map(|h| h.boot_id.clone()).unwrap_or_default()
        };
        let id = orb.id;
        b.owns().await?;
        let by = Some(agent_id.clone());
        let last = self.db.call(last_record(id, false, by)).await?;
        let (mut key, mut base, mut bad) = (crypto::Key::from(crypto::random()?), None, vec![]);
        if let Some((row, sealed)) = last {
            let r = b.open_record(&row.name, &sealed)?;
            let missing = b.missing(&r.scope, &r.manifest, &r.packs).await?;
            b.mark_bad(&self.db, id, missing).await?;
            let known: HashSet<String> = self
                .db
                .call(|c| {
                    let mut st = c.prepare("SELECT name FROM bad_objects")?;
                    let names = st.query_map([], |r| r.get(0))?;
                    Ok(names.collect::<rusqlite::Result<_>>()?)
                })
                .await?;
            let packs = r.packs.iter().filter(|p| known.contains(&p.name(&r.scope)));
            bad = packs.map(|p| hex::encode(p.id)).collect();
            key = r.key;
            base = Some(r.manifest).filter(|m| !known.contains(&m.name(&r.scope)));
        }
        let t = Task {
            id: hex::encode(crypto::random::<16>()?),
            scope: format!("orb-{id}"),
            agent: agent_id,
            boot,
            orb,
            key,
            base,
            bad,
            began_ms: unix_ms_now(),
            session: None,
            heard: Some(Instant::now()),
            trouble: None,
        };
        let sealed = crypto::seal_record(b.master()?, &t.id, &serde_json::to_vec(&t)?)?;
        let tid = t.id.clone();
        self.db.call(move |c| put_task(c, &tid, sealed)).await?;
        b.now().tasks.push(t.clone());
        tracing::info!(orb = %id, agent = %t.agent, again = t.base.is_some(), "backing an orb up");
        self.order_backup(b, &t);
        crate::crash_point!("coordinator::backup::ordered");
        Ok(())
    }

    fn store_open(&self) -> Result<&Backups, Status> {
        let b = self.backups.as_ref();
        b.filter(|b| b.is_open())
            .ok_or_else(|| Status::unavailable("the backup store is not open"))
    }

    /// The orb that `agent` is restoring by the move `id`.
    async fn restoring(&self, agent: &AgentId, id: &str) -> Result<OrbId, Status> {
        let over = || Status::failed_precondition("no such restore is under way");
        let (b, id) = (self.store_open()?, MoveId::parse(id).map_err(|_| over())?);
        let first = || b.restore_progress(id) == 0;
        // One at a time: none that was given up says so after the next.
        let _one = match first() {
            true => Some(b.saving.lock().await),
            false => None,
        };
        let at = self.location(agent);
        let found = self
            .db
            .call(move |c| crate::coordinator::restoring(c, id, &at))
            .await
            .map_err(fine)?;
        let orb = found.ok_or_else(over)?;
        if first() {
            // Without it the agent gets nothing, so there is no commit either.
            let said = b.will_be_on(&self.db, orb, agent).await;
            said.map_err(|e| Status::failed_precondition(cannot_say(&e)))?;
        }
        *b.now().restores.entry(id).or_default() += 1;
        Ok(orb)
    }

    /// Signs one request of `agent`, for its backup, its restore or its check of a backup.
    pub(super) async fn sign_object(
        &self,
        agent: &AgentId,
        r: pb::SignObjectRequest,
    ) -> Result<pb::SignedRequest, Status> {
        let b = self.store_open()?;
        let no = |m: &str| Err(Status::permission_denied(format!("{}: {m}", r.name)));
        let signer = &b.remote.signer;
        let reads = match b.checking(agent, &r.id) {
            Some(scope) => Some(scope?),
            // Tasks have no dashes in their ids, moves do.
            None if r.id.contains('-') => {
                Some(format!("orb-{}", self.restoring(agent, &r.id).await?))
            }
            None => None,
        };
        let signed = if let Some(scope) = reads {
            if r.store.is_some() || object(&r.name, &scope).is_none() {
                return no("not part of the backup");
            }
            signer.get(&r.name).await
        } else {
            let t = b.task_of(agent, &r.id)?;
            if let Some(t) = b.now().tasks.iter_mut().find(|n| n.id == t.id) {
                let why = Some(r.trouble).filter(|w| !w.is_empty());
                t.trouble = why.map(|w| w.chars().take(500).collect());
            }
            match &r.store {
                Some(d) => {
                    let id = object(&r.name, &t.scope).filter(|(task, _)| *task == t.id);
                    let (md5, sha256) =
                        (d.md5.as_slice().try_into(), d.sha256.as_slice().try_into());
                    let (Some(_), Ok(md5), Ok(sha256)) = (id, md5, sha256) else {
                        return no("not for this backup");
                    };
                    if d.length > MAX_OBJECT {
                        return no("too large");
                    }
                    let len = d.length;
                    signer.put(&r.name, &Digests { len, md5, sha256 }).await
                }
                None if t.base.is_some_and(|m| m.name(&t.scope) == r.name) => {
                    signer.get(&r.name).await
                }
                None => return no("not what this backup builds on"),
            }
        };
        let s = signed.map_err(fine)?;
        Ok(pb::SignedRequest {
            url: s.url,
            headers: s
                .headers
                .into_iter()
                .map(|(name, value)| pb::HttpHeader { name, value })
                .collect(),
        })
    }

    pub(super) async fn save_backup(
        &self,
        agent: &AgentId,
        r: pb::SaveBackupRequest,
    ) -> Result<(), Status> {
        let b = self.store_open()?;
        let _one = b.saving.lock().await;
        let bad = |e: serde_json::Error| Status::invalid_argument(e.to_string());
        let manifest: Ref = serde_json::from_str(&r.manifest).map_err(bad)?;
        let packs: Vec<Pack> = serde_json::from_str(&r.packs).map_err(bad)?;
        let id = hex::encode(manifest.id);
        let ending = format!("-{id}-{}", if r.complete { "full" } else { "part" });
        let like = format!("%{ending}");
        // It was, and the answer got lost.
        let done = self
            .db
            .call(move |c| {
                let sql = "SELECT 1 FROM backups WHERE name LIKE ?1";
                Ok(c.prepare(sql)?.exists([like])?)
            })
            .await
            .map_err(fine)?;
        if done {
            return Ok(());
        }
        let t = b.task_of(agent, &r.task_id)?;
        if hex::encode(manifest.task) != t.id {
            return Err(Status::invalid_argument("another backup's manifest"));
        }
        // What a restore of it is allowed to write.
        let most = max_disk(t.orb.spec.template.resources).min(orbd_store::MAX_DISK);
        let whole = r.disk_bytes.next_multiple_of(orbd_store::CHUNK as u64);
        if r.disk_bytes > most || r.used_bytes > whole {
            return Err(Status::invalid_argument(
                "larger than the orb's disk may be",
            ));
        }
        let (orb, at, complete) = (t.orb.id, self.location(agent), r.complete);
        let generation = t.orb.last_issued_generation;
        let (settling, by) = (b.settling(orb), agent.to_string());
        let fits = self
            .db
            .call(move |c| {
                // A record would say that the orb is on this agent.
                if newer(c, orb)?.is_some() {
                    return Ok(false);
                }
                let leaves = "SELECT 1 FROM places WHERE orb_id = ?1 AND agent IS NOT ?2";
                if settling && c.prepare(leaves)?.exists([orb.to_string(), by])? {
                    return Ok(false);
                }
                Ok(match complete {
                    // What it read is this orb as it is.
                    true => resting(c, orb)?.is_some_and(|o| {
                        o.location == at && o.last_issued_generation == generation
                    }),
                    false => store::get_orb(c, orb)?.is_some_and(|o| o.location == at),
                })
            })
            .await
            .map_err(fine)?;
        if !fits {
            return Err(Status::failed_precondition(
                "the orb was used, or moved, meanwhile",
            ));
        }
        let missing = b.missing(&t.scope, &manifest, &packs).await.map_err(fine)?;
        if !missing.is_empty() {
            let n = missing.len();
            tracing::error!(%orb, %agent, ?missing, "an agent says that it stored what is not in the store");
            return Err(Status::invalid_argument(format!(
                "{n} objects are not in the store"
            )));
        }
        b.owns().await.map_err(fine)?;
        // After every one there is, also those that nobody can read.
        let prefix = format!("records/{}/", t.scope);
        let there = b.remote.list(&prefix).await.map_err(fine)?;
        let seqs = there.iter().filter_map(|(n, _)| parse_name(n).map(|p| p.1));
        let seq = b.next_seq(orb, seqs.max().unwrap_or(0)).map_err(fine)?;
        let rest_ms = t.orb.observation.observed_at_unix_ms;
        let record = Record {
            version: RECORD,
            complete,
            made_ms: unix_ms_now(),
            rest_ms,
            synced: r.synced,
            scope: t.scope.clone(),
            key: t.key.clone(),
            manifest,
            packs,
            disk_bytes: r.disk_bytes,
            used_bytes: r.used_bytes,
            orb: t.orb.clone(),
        };
        let name = format!("{prefix}{seq:012}{ending}");
        let save = async {
            let plain = zeroize::Zeroizing::new(serde_json::to_vec(&record)?);
            let sealed = crypto::seal_record(b.master()?, &name, &plain)?;
            b.remote.put(&name, sealed.clone().into()).await?;
            crate::crash_point!("coordinator::backup::recorded");
            let used = record.used_bytes;
            self.db
                .call(move |c| remember(c, &name, seq, &record, &sealed))
                .await?;
            crate::crash_point!("coordinator::backup::saved");
            anyhow::Ok(used)
        };
        let used = save.await.map_err(fine)?;
        metrics::counter!("orbd_backups_total", "kind" => if complete { "full" } else { "part" })
            .increment(1);
        if complete {
            tracing::info!(%orb, %agent, used_bytes = used, secs = unix_ms_now().saturating_sub(t.began_ms) / 1000, "orb backed up");
            b.now().failed.remove(&orb);
            self.end_task(b, &t, None).await.map_err(fine)?;
        }
        Ok(())
    }

    pub(super) async fn end_backup(
        &self,
        agent: &AgentId,
        r: pb::EndBackupRequest,
    ) -> Result<(), Status> {
        let b = self.store_open()?;
        if let Ok(t) = b.task_of(agent, &r.task_id) {
            let why: String = r.error.chars().take(500).collect();
            self.end_task(b, &t, Some(&why)).await.map_err(fine)?;
        }
        Ok(())
    }

    /// Why each of `orbs` that has no current backup has none, and how many are how.
    fn backups_of(
        &self,
        b: &Backups,
        orbs: &[OrbRecord],
        rows: &HashMap<OrbId, Row>,
    ) -> (HashMap<OrbId, String>, pb::BackupStatus) {
        let mut out = HashMap::new();
        let mut n = b.status();
        let (st, now) = (self.lock(), b.now());
        for o in orbs {
            if rows.get(&o.id).is_some_and(|r| r.is_current(o)) {
                n.current += 1;
                continue;
            }
            let task = now.tasks.iter().find(|t| t.orb.id == o.id);
            let failed = now.failed.get(&o.id).filter(|f| !f.why.is_empty());
            let trouble = task.and_then(|t| t.trouble.as_ref());
            let (count, why) = if !store::has_disk(o) {
                continue;
            } else if let Some(w) = obstacle(&st, o) {
                (&mut n.not_covered, w)
            } else if !at_rest(&o.observation.state) {
                let w = "it is running; only orbs at rest are backed up";
                (&mut n.running, w.into())
            } else {
                let at = o.observation.observed_at_unix_ms;
                n.waiting_since_unix_ms = match n.waiting_since_unix_ms {
                    0 => at,
                    first => first.min(at),
                };
                match (trouble, failed) {
                    (Some(w), _) => {
                        let on = &task.expect("has trouble").agent;
                        (&mut n.failing, format!("failing now, on {on}: {w}"))
                    }
                    (_, Some(f)) => (&mut n.failing, format!("the last try failed: {}", f.why)),
                    _ if task.is_some() => (&mut n.waiting, "waiting: it is under way".into()),
                    _ => (&mut n.waiting, "waiting for its turn".into()),
                }
            };
            *count += 1;
            out.insert(o.id, why);
        }
        (out, n)
    }
}

/// The store says where an orb will be. While this is there, nothing else is said of it.
#[derive(Default)]
pub struct Told(Option<(Handle, OrbId)>);

impl Drop for Told {
    fn drop(&mut self) {
        let Some((h, orb)) = &self.0 else { return };
        let Some(b) = h.get() else { return };
        let mut now = b.now();
        if let Some(n) = now.settling.get_mut(orb) {
            *n -= 1;
            if *n == 0 {
                now.settling.remove(orb);
            }
        }
    }
}

/// Err: why the store was not told.
pub type Said = Result<Told, String>;

/// The coordinator's backups, for its operators.
#[derive(Clone)]
pub struct Handle(pub(super) Arc<Inner>);

impl Handle {
    fn get(&self) -> Option<&Backups> {
        self.0.backups.as_ref()
    }
    pub fn is_configured(&self) -> bool {
        self.get().is_some()
    }
    /// There is no store, or this coordinator has read its records.
    pub fn is_ready(&self) -> bool {
        self.get().is_none_or(Backups::is_open)
    }
    /// Why each of `orbs` that has no current backup has none, and how all backups are.
    pub fn status(
        &self,
        orbs: &[OrbRecord],
        rows: &HashMap<OrbId, Row>,
    ) -> (HashMap<OrbId, String>, Option<pb::BackupStatus>) {
        let Some(b) = self.get() else {
            return Default::default();
        };
        let (why, mut n) = self.0.backups_of(b, orbs, rows);
        let bad = rows.values().filter(|r| r.damaged_ms.is_some());
        n.damaged = bad.map(|r| r.amp_orb_id.clone()).collect();
        n.damaged.sort();
        (why, Some(n))
    }
    fn open(&self) -> Result<&Backups, Status> {
        let b = self
            .get()
            .ok_or_else(|| Status::failed_precondition("no backup store is configured"))?;
        if !b.is_open() {
            let why = b.now().problem.clone().unwrap_or_default();
            return Err(Status::unavailable(format!("the store is not open: {why}")));
        }
        Ok(b)
    }
    /// Whether the store has a later record of the orb than `row`, which cannot be read.
    pub fn later_unreadable(&self, row: &Row) -> bool {
        self.get().is_some_and(|b| b.later_unreadable(&row.name))
    }
    /// Reads the last whole backup of `orb` back, on `agent`.
    pub async fn check(&self, orb: OrbId, agent: AgentId) -> Result<Checked, Status> {
        self.open()?;
        self.0.check_backup(orb, agent).await
    }
    /// Has this coordinator use the bucket as it is. Returns where the key is.
    pub async fn use_bucket(&self) -> Result<String, Status> {
        if self.open().is_ok() {
            return Err(Status::failed_precondition(
                "this coordinator uses the bucket already",
            ));
        }
        let b = self
            .get()
            .ok_or_else(|| Status::failed_precondition("no backup store is configured"))?;
        let (tx, rx) = oneshot::channel();
        b.now().use_bucket = Some(tx);
        b.wake.notify_one();
        match rx.await {
            Ok(Ok(())) => Ok(b.key_file.display().to_string()),
            Ok(Err(why)) => Err(Status::unavailable(why)),
            Err(_) => Err(Status::aborted("the coordinator stops")),
        }
    }
    /// Writes to the store that `orb` will be on `agent`. To be kept until the database says so.
    pub async fn will_be_on(&self, orb: OrbId, agent: &AgentId) -> Said {
        if !self.is_configured() {
            return Ok(Told::default());
        }
        let b = match self.open() {
            Ok(b) => b,
            Err(e) => {
                // An orb that never had a backup is not in the store.
                let none = self.0.db.call(move |c| {
                    let has = recorded(c)?.iter().any(|(o, _)| *o == orb);
                    Ok(!has && store::get_orb(c, orb)?.is_some())
                });
                return match none.await {
                    Ok(true) => Ok(Told::default()),
                    _ => Err(cannot_say(&anyhow::anyhow!("{}", e.message()))),
                };
            }
        };
        let _one = b.saving.lock().await;
        *b.now().settling.entry(orb).or_default() += 1;
        let told = Told(Some((self.clone(), orb)));
        let said = b.will_be_on(&self.0.db, orb, agent).await;
        said.map(|()| told).map_err(|e| cannot_say(&e))
    }
    /// Fails, and says why, while the store's records have not been read.
    pub fn read(&self) -> Result<(), Status> {
        self.open().map(|_| ())
    }
    /// The last whole backup of `orb`.
    pub async fn find(&self, orb: OrbId) -> Result<Found, Status> {
        let b = self.open()?;
        match b.find(&self.0.db, orb).await {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err(Status::not_found("the orb has no backup")),
            Err(e) => Err(Status::unavailable(format!("{e:#}"))),
        }
    }
}
