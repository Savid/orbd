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
//! * Where an orb is now (on which agent, in the store as which version, or deleted), and whether
//!   it was used after that version, is one statement in the store ([`Place`]), numbered with the
//!   orb's records: the newest of all these counts, and a whole record says that the orb is in the
//!   store as that. It is made anew, not changed. No use, move or delete of an orb waits for it, and
//!   it follows within seconds of them once the store is there: until then a new coordinator looks
//!   for the orb where it is no more, and asks. So that nothing is said of a use does not mean
//!   that there was none.
//! * A statement has the number of the orb's last command. A database that knows of no such
//!   command is an old one: it neither overrides the statement ([`unsaid`]) nor starts the orb from
//!   an earlier version ([`Handle::later`]).
//! * Where an older copy of the orb may be left on an agent, the statement comes first: `orbd orb
//!   restore`, and `orbd orb locate` without `--force`, change nothing before the store says where
//!   the orb will be. If nothing comes of it, the next one says where it still is.
//! * A few backups at a time in the fleet, one on each agent: there, the orb that has waited
//!   longest first. One that something waits for goes before them all.
//! * An orb is stored once it has been at rest for a while (`backup.after_secs`): most are woken
//!   before, and each backup reads the whole disk. What needs it in the store does not wait for
//!   that ([`Early`]), nor does an orb whose last whole backup is old ([`Pace`]).
//! * An orb that sleeps is stored with its memory ([`Memory`]), which only this coordinator can
//!   read.
//! * What nothing needs any more is deleted from the store ([`clear`]).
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
//! `::saved`; `coordinator::clear::listed`, `::deleted` (from the store, not yet here).

mod check;
mod clear;
mod owner;
pub(crate) mod snapshots;

pub use check::Checked;

use super::{AgentSlot, Inner, State};
use crate::config::coordinator::BackupConfig;
use crate::coordinator::db::Db;
use crate::coordinator::store;
use crate::model::*;
use crate::secrets;
use anyhow::{Context, Result, bail, ensure};
use orbd_proto::control::v1 as pb;
use orbd_store::Damage;
use orbd_store::crypto::{self, ScopeKeys};
use orbd_store::get;
use orbd_store::manifest::{Manifest, Pack, Ref};
use orbd_store::remote::{Digests, Remote, Signer};
use orbd_store::s3::Bucket;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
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
/// How long a start may go unanswered before the store is told that the orb was used.
const MARK_AFTER: Duration = Duration::from_secs(60);
/// How long a fetch may take from one request to the next, and still count as under way.
const FETCHING: Duration = Duration::from_secs(30);
/// How long an upload of one object waits for fetches. Not for ever: it is what orbs are safe by.
const GIVE_WAY: Duration = Duration::from_secs(10);
/// Backups under way in the fleet, of one orb on each agent. One can fill 1 Gbit/s, but most
/// only read a disk of which little has changed.
const AT_ONCE: usize = 4;
/// An agent away this long loses its task. One that is there, but asks for nothing, is told
/// again.
const SILENT: Duration = Duration::from_secs(20 * 60);
/// How long the coordinator's own requests are tried.
const PATIENCE: Duration = Duration::from_secs(20);
/// And at most for a record that is needed to start an orb, and cannot be read here.
const RECORD_WAIT: Duration = Duration::from_secs(5);
/// The next try for an orb whose backup failed, doubling up to a limit. One that was only
/// used meanwhile, or whose agent restarted, waits as after any use.
const RETRY: Duration = Duration::from_secs(300);
const RETRY_MAX: Duration = Duration::from_secs(1800);
/// How long an orb is at rest at most before it is stored, if there is no reason to expect that it
/// is woken soon; and the next try after a backup that ended without an error.
const SOON: Duration = Duration::from_secs(120);
/// [`SOON`] if something waits for it.
const AWAITED: Duration = Duration::from_secs(5);
/// How long a start waits for a backup that gets nowhere.
const TROUBLE: Duration = Duration::from_secs(15);
/// How long room that an orb was refused for is made.
const ROOM: Duration = Duration::from_secs(600);
/// After its start a coordinator first stores what fell due while it was away.
const CAUGHT_UP: Duration = Duration::from_secs(3600);
/// How often what the store has is compared with what the backups need.
const COMPARE: Duration = Duration::from_secs(24 * 3600);
/// How often the orbs' backups are counted for the metrics.
const COUNT: Duration = Duration::from_secs(30);
/// More than any record.
const MAX_RECORD: u64 = 16 << 20;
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
    /// store: it is written only once the coordinator has read and decrypted the manifest and
    /// seen every object that it names in its full size, and the agent has read each new pack
    /// back as it sent it. Else it is not the disk's state at any one time.
    pub complete: bool,
    pub made_ms: u64,
    /// When the orb went to rest in this state.
    pub rest_ms: u64,
    /// Whether its guest had written its files out by then.
    pub synced: bool,
    pub scope: String,
    #[serde(with = "key")]
    pub key: crypto::Key,
    /// What a host needs to boot it.
    pub needs: Needs,
    /// Its disks, in the order its runtime lists them.
    disks: Vec<StoredDisk>,
    pub memory: Option<StoredMemory>,
}

/// One disk, under the record's scope and key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredDisk {
    /// The file it is.
    pub name: String,
    pub manifest: Ref,
    pub packs: Vec<Pack>,
    pub size: u64,
    /// Without what reads as zeros.
    pub used_bytes: u64,
}

/// The memory it sleeps with. The key of that is with the coordinator that wrote this, and
/// nowhere else: for any other the orb boots from its disks.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredMemory {
    pub manifest: Ref,
    pub packs: Vec<Pack>,
    /// [`StoreSupport::memory`] of the host that saved it: what one that restores it needs.
    pub needs: String,
}

impl StoredDisk {
    /// The names and sizes of all that it is made of.
    fn objects<'a>(&'a self, scope: &'a str) -> impl Iterator<Item = (String, u64)> + 'a {
        objects(scope, &self.manifest, &self.packs)
    }
}

impl Record {
    /// Reads what [`Self`] was written as; an unknown version is named as such.
    fn parse(plain: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let v: Version = serde_json::from_slice(plain)?;
        ensure!(
            v.version == RECORD,
            "of version {}, and this orbd knows {RECORD}: a newer one wrote it",
            v.version
        );
        let r: Self = serde_json::from_slice(plain)?;
        // Orbs of all runtimes that can be stored have one.
        ensure!(r.disks.len() == 1, "an orb with {} disks", r.disks.len());
        Ok(r)
    }

    /// The names and sizes of all that the orb is made of as it was: its disk, and the memory it
    /// slept with.
    fn objects(&self) -> impl Iterator<Item = (String, u64)> + '_ {
        let memory = self.memory.iter();
        let memory = memory.flat_map(|m| objects(&self.scope, &m.manifest, &m.packs));
        self.disk().objects(&self.scope).chain(memory)
    }

    pub fn disk(&self) -> &StoredDisk {
        &self.disks[0]
    }

    /// Names this state of the orb: whoever has a record of it gets the same.
    pub fn orb_version(&self) -> OrbVersion {
        use sha2::Digest;
        let disks: Vec<_> = self.disks.iter().map(|d| (&d.name, &d.manifest)).collect();
        let memory = self.memory.as_ref().map(|m| &m.manifest);
        let all = (self.orb.id, self.orb.last_issued_generation, disks, memory);
        let all = serde_json::to_vec(&all).expect("serializes");
        OrbVersion(hex::encode(&sha2::Sha256::digest(all)[..16]))
    }
}

/// Where an orb is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum At {
    /// Its name; empty if that cannot be read.
    Agent(String),
    /// In the store, as this version.
    Store(OrbVersion),
    Deleted,
}

impl At {
    pub(crate) fn of(orb: &OrbRecord) -> Self {
        if matches!(orb.observation.state.last_known(), StableOrbState::Deleted) {
            return Self::Deleted;
        }
        match orb.location.stored() {
            Some(v) => Self::Store(v.clone()),
            None => Self::Agent(host(&orb.location)),
        }
    }

    fn columns(agent: Option<String>, version: Option<String>) -> Self {
        match (agent, version) {
            (Some(a), _) => Self::Agent(a),
            (None, Some(v)) => Self::Store(OrbVersion(v)),
            (None, None) => Self::Deleted,
        }
    }
}

/// What the store is told of where an orb is, sealed as its records are.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    version: u32,
    at_ms: u64,
    at: At,
    /// The orb's last command by then: a database that knows of fewer is an old one.
    generation: u64,
    /// Since when it was used after its last whole backup, if it was.
    used_ms: Option<u64>,
}

/// A whole backup, and what became of the orb since, as far as the store says.
pub struct Found {
    pub record: Record,
    pub used_ms: Option<u64>,
    pub deleted_ms: Option<u64>,
    /// There is a later record, which cannot be read.
    pub later_unreadable: bool,
    /// The orb's last command by then: later ones are uses after it.
    pub counts_from: u64,
    /// The agent that the orb went to after that, which this database does not know of.
    pub on: Option<String>,
    /// The memory it slept with is there too, and this coordinator has its key; or a host has a
    /// copy with it.
    pub memory: bool,
}

/// The store lacks some of an orb's disk, and no host has a copy of it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Lost(String);

/// An orb in the store, for a host that is to have a copy.
pub struct Stored {
    pub record: Record,
    /// The memory that belongs to it, if this coordinator has its key and nothing of it is known to
    /// be lost.
    pub memory: Option<StoredMemory>,
    key: Option<crypto::Key>,
    access: StoreAccess,
}

impl Stored {
    /// How much the host has to write.
    pub fn bytes(&self, with_memory: bool) -> u64 {
        let memory = self.record.orb.spec.template.resources.memory_bytes;
        self.record
            .disk()
            .used_bytes
            .saturating_add(if with_memory { memory } else { 0 })
    }
}

/// `orbd.json`, in the clear.
#[derive(Serialize, Deserialize)]
struct Note {
    version: u32,
    /// Tells the master key from another.
    key: String,
}

/// The memory an orb sleeps with, in the store: under a task and with a key of its own, which is
/// only here, sealed. It is of use for one wake, and goes from the store after it.
#[derive(Clone, Serialize, Deserialize)]
struct Memory {
    task: String,
    #[serde(with = "key")]
    key: crypto::Key,
    /// Once all of it is there.
    stored: Option<Ref>,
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
    /// What that agent stores needs, and [`StoreSupport::memory`] of it.
    needs: Needs,
    memory_needs: String,
    scope: String,
    #[serde(with = "key")]
    key: crypto::Key,
    base: Option<Ref>,
    /// Its packs that must not be built on.
    bad: Vec<String>,
    /// If the orb sleeps.
    memory: Option<Memory>,
    began_ms: u64,
    /// Its last backup is [`Pace::too_old`]: a sleep held in RAM is written for this one.
    #[serde(default)]
    too_old: bool,
    /// The session the order went to.
    #[serde(skip)]
    session: Option<Uuid>,
    #[serde(skip)]
    heard: Option<Instant>,
    /// Why the agent's last request to the store failed, and since when none has worked.
    #[serde(skip)]
    trouble: Option<(String, Instant)>,
    /// Its agent has another to do first, and ends this one once it has said how far it is.
    #[serde(skip)]
    makes_way: bool,
}

struct Backoff {
    /// The orb's last command by then: a failure says nothing of a later sleep.
    generation: u64,
    at: Instant,
    until: Instant,
    wait: Duration,
    why: String,
    /// Another one of the agent, and it is tried at once.
    session: Option<Uuid>,
}

/// Who does not wait for `backup.after_secs`, and since when (ms). Nothing of this is kept: who
/// needs it says so again.
#[derive(Clone, Default)]
struct Early {
    /// Orbs that something waits for. Over with their next command.
    urgent: HashMap<OrbId, Urgent>,
    /// Agents that keep a sleep in RAM if it does not fit on their disk. Older ones end its
    /// programs then, so that only who waits for the orb has it written there.
    keeps: HashSet<String>,
    /// Agents whose disks are to get room, as what is in the store can go from there: soon, or
    /// (true) now, as an orb was refused for want of it.
    full: HashMap<(String, bool), u64>,
    /// No orb runs, and the hosts are about to be put to sleep.
    idle: Option<u64>,
}

/// Something waits for an orb as it is.
#[derive(Clone, Copy)]
struct Urgent {
    /// Its last command by then.
    generation: u64,
    since_ms: u64,
    /// A start does, and with it a person. Drains and moves have time.
    starts: bool,
}

impl Early {
    fn urgent(&self, orb: &OrbRecord) -> Option<Urgent> {
        let u = self.urgent.get(&orb.id).copied();
        u.filter(|u| u.generation == orb.last_issued_generation)
    }

    /// It is stored before others of its host that nothing waits for.
    fn is_urgent(&self, orb: &OrbRecord) -> bool {
        self.urgent(orb).is_some()
    }

    /// Who comes first: what a start waits for (2), then what something else does (1).
    fn rank(&self, orb: &OrbRecord) -> u8 {
        self.urgent(orb).map_or(0, |u| 1 + u8::from(u.starts))
    }

    /// A sleep held in RAM is written to disk for it. `too_old`: its last backup is.
    fn flushes(&self, orb: &OrbRecord, too_old: bool) -> bool {
        let at = host(&orb.location);
        let full = |now| self.full.contains_key(&(at.clone(), now));
        let soon = too_old || self.idle.is_some() || full(false) || full(true);
        self.is_urgent(orb) || soon && self.keeps.contains(&at)
    }

    /// When `orb` is to be stored, if it stays at rest: by what says so first, and not before it
    /// did.
    fn due_ms(&self, orb: &OrbRecord, pace: Pace, saved: Saved, now_ms: u64) -> u64 {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let at = orb.observation.observed_at_unix_ms;
        // The clock was ahead, and nobody knows since when it is at rest.
        let at = match at > now_ms.saturating_add(ms(SOON)) {
            true => now_ms.saturating_sub(ms(pace.after)),
            false => at,
        };
        let soon = at.saturating_add(ms(pace.after.min(SOON)));
        let urgent = self.urgent(orb);
        let stored = orb.location.stored().is_some();
        let full = |now| {
            let since = self.full.get(&(host(&orb.location), now)).copied();
            since.filter(|_| !stored)
        };
        // Orbs on agents sleep. One that stopped has lost its memory: something went wrong there,
        // which is when its disk is worth most in the store.
        let state = orb.observation.state.last_known();
        let stopped = matches!(state, StableOrbState::DiskOnlyStopped { .. });
        let reasons = [
            // Not in the future, if the clock was set back since.
            urgent.map(|u| at.max(u.since_ms.min(now_ms))),
            full(true).map(|since| at.max(since)),
            full(false).map(|since| soon.max(since)),
            self.idle.map(|since| soon.max(since)),
            stopped.then_some(soon),
            // The store has lost some of it, and only a host's copy is whole.
            stored.then_some(soon.max(saved.damaged_ms)),
            (pace.every).map(|every| soon.max(saved.at_ms.saturating_add(ms(every)))),
        ];
        let usual = at.saturating_add(ms(pace.after));
        reasons.into_iter().flatten().fold(usual, u64::min)
    }
}

/// What the store has of an orb.
#[derive(Clone, Copy)]
struct Saved {
    /// As of when it has all of it, by the last whole backup. An orb that has none, or a damaged
    /// one, counts from its creation. By a clock that was ahead: nobody knows, and so for ever.
    at_ms: u64,
    /// When that was found damaged, if it was.
    damaged_ms: u64,
}

impl Saved {
    fn new(last: Option<&Row>, created_ms: u64, now_ms: u64) -> Self {
        let damaged_ms = last.and_then(|r| r.damaged_ms);
        let last = last.filter(|_| damaged_ms.is_none());
        let at_ms = last.map_or(created_ms, |r| r.rest_ms);
        let ahead = at_ms > now_ms.saturating_add(SOON.as_millis() as u64);
        Self {
            at_ms: if ahead { 0 } else { at_ms },
            damaged_ms: damaged_ms.unwrap_or_default(),
        }
    }
}

/// How often orbs are stored if nothing needs it.
#[derive(Clone, Copy)]
struct Pace {
    /// `backup.after_secs`.
    after: Duration,
    /// `backup.at_least_every_secs`: once the last whole backup of an orb shows it as it was this
    /// long ago, the next is due [`SOON`]. One that is always woken within `after` would get none.
    every: Option<Duration>,
}

impl Pace {
    /// Whether not even a sleep held in RAM is waited for any more: an orb may always wake before
    /// that is on disk.
    fn too_old(self, saved: Saved, now_ms: u64) -> bool {
        let age = Duration::from_millis(now_ms.saturating_sub(saved.at_ms));
        self.every.is_some_and(|every| age / 2 >= every)
    }
}

/// [`CAUGHT_UP`], or no time in tests.
fn caught_up() -> Duration {
    fail::fail_point!("coordinator::backup::caught_up", |_| Duration::ZERO);
    CAUGHT_UP
}

#[derive(Default)]
struct Now {
    /// Why there are no backups. None: there are, or the store is being opened for the first time.
    problem: Option<String>,
    /// Under way, of an orb each.
    tasks: Vec<Task>,
    failed: HashMap<OrbId, Backoff>,
    /// Orbs that sleep in RAM, as of which command, until when, and by which session's word.
    held: HashMap<OrbId, (u64, Instant, Option<Uuid>)>,
    /// Records that cannot be read.
    unreadable: Vec<String>,
    /// Requests signed for each trip under way whose agent gets what it asks for, and when the
    /// last was.
    restores: HashMap<FetchId, (u64, Instant)>,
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
    /// Whose word on what nothing needs still counts ([`clear`]): the last claim before this one, if
    /// this database and the store had the same records when it was opened.
    follows: Option<String>,
    /// Since when, first of all.
    opened_ms: u64,
    /// The last one of this process, whatever became of it.
    claimed: Option<owner::Claim>,
    /// An operator says that this coordinator is to use the bucket as it is, and waits for the
    /// answer.
    use_bucket: Option<oneshot::Sender<Result<(), String>>>,
    /// What the store held of each orb when that was last listed, whether it is needed or not: by
    /// the first two parts of the names.
    sizes: HashMap<String, u64>,
    /// Orbs that the store had nothing but records of then.
    empty: HashSet<OrbId>,
    /// Why the credentials may not delete, if so.
    no_delete: Option<String>,
    /// Why the last try to clear the store failed, if it did.
    not_cleared: Option<String>,
    /// How many copies stay on hosts past their time, and why the first does.
    copies_stay: (usize, String),
    early: Early,
    /// How much room orbs were refused for on an agent's disk, and when.
    lacked: HashMap<String, HashMap<u64, Instant>>,
    /// What agents may read for each trip under way.
    trips: HashMap<FetchId, Arc<HashSet<String>>>,
    snapshots: snapshots::Snapshots,
}

impl Now {
    /// The last failure to store `orb` as it is.
    fn failure(&self, orb: &OrbRecord) -> Option<&Backoff> {
        let f = self.failed.get(&orb.id);
        f.filter(|f| f.generation == orb.last_issued_generation)
    }

    /// Why the store cannot be used now, if so.
    fn unusable(&self) -> Option<String> {
        let unopened = || (!self.open).then(|| "the store has not been opened yet".to_owned());
        self.problem.clone().or_else(unopened)
    }
}

pub struct Backups {
    remote: Remote<Bucket>,
    key_file: PathBuf,
    /// Once the store is open.
    master: std::sync::OnceLock<crypto::Key>,
    pace: Pace,
    keep_copy: Duration,
    /// Bytes: more in the store is worth a warning. 0: never.
    warn: u64,
    /// PEM, for the agents too.
    ca: String,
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
    /// Empty if it is not whole.
    pub version: OrbVersion,
    pub rest_ms: u64,
    pub used_bytes: u64,
    /// As the store has it: see [`Found`].
    pub used_ms: Option<u64>,
    pub deleted_ms: Option<u64>,
    /// An operator had it restored: the number of the statement that says so, and the orb's last
    /// command by then. What was before that does not count.
    again: Option<(u64, u64)>,
    /// When it, or something it needs, was found missing or damaged.
    pub damaged_ms: Option<u64>,
    /// When all of it was last read and found right.
    pub checked_ms: Option<u64>,
}

impl Row {
    /// Commands of the orb after this one are uses after it.
    fn counts_from(&self) -> u64 {
        self.again.map_or(0, |(_, g)| g).max(self.generation)
    }
    /// Whether `orb` is this, and nothing more. The store may know of a use that this
    /// coordinator, on an old database, does not.
    pub fn is_current(&self, orb: &OrbRecord) -> bool {
        orb.location.stored() == Some(&self.version)
            && self.damaged_ms.is_none()
            && self.used_ms.is_none()
    }
}

const ROW: &str = "name, orb_id, amp_orb_id, agent, generation, rest_ms, used_bytes, used_ms, \
     (SELECT p.at_ms FROM places p WHERE p.orb_id = backups.orb_id AND p.seq > backups.seq \
         AND p.agent IS NULL AND p.version IS NULL), \
     damaged_ms, checked_ms, version, \
     (SELECT p.seq FROM places p WHERE p.orb_id = backups.orb_id AND p.version = backups.version), \
     (SELECT p.generation FROM places p \
         WHERE p.orb_id = backups.orb_id AND p.version = backups.version)";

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
        version: OrbVersion(r.get::<_, Option<String>>(11)?.unwrap_or_default()),
        again: when(12)?.zip(when(13)?),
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

/// What the store's last word on an orb is.
pub(crate) struct Known {
    pub orb: OrbRecord,
    pub rest_ms: u64,
    pub deleted: bool,
    /// The agent that has it, or stored it last; empty if that cannot be read, or if an operator
    /// had it restored since.
    pub home: String,
    /// As which version it is in the store, if that is where it was last.
    pub stored: Option<OrbVersion>,
    /// The orb's last command by then.
    pub generation: u64,
    /// It was used after this command.
    pub used_after: Option<u64>,
}

/// Of all orbs, or of the thread `amp`: those that this database has backups of, but does not
/// know, or not as they were by then: it is an old one. Also if it has one as deleted that was
/// restored after that.
pub(crate) fn unknown(c: &Connection, amp: Option<&str>) -> Result<HashMap<OrbId, Known>> {
    let mut st = c.prepare_cached(
        "SELECT b.orb_json, b.rest_ms,
            p.seq IS NOT NULL AND p.agent IS NULL AND p.version IS NULL,
            iif(p.seq IS NULL, b.agent, coalesce(p.agent, '')),
            iif(p.seq IS NULL, b.version, p.version), coalesce(p.generation, b.generation),
            (SELECT max(w.generation) FROM backups w
             WHERE w.orb_id = b.orb_id AND w.used_ms IS NOT NULL)
         FROM backups b LEFT JOIN places p ON p.orb_id = b.orb_id AND p.seq > b.seq
         WHERE ?1 IS NULL OR b.amp_orb_id = ?1
         ORDER BY b.seq",
    )?;
    let rows = st.query_map([amp], |r| {
        let used: Option<i64> = r.get(6)?;
        let known = |orb| Known {
            orb,
            rest_ms: r.get::<_, i64>(1).unwrap_or_default() as u64,
            deleted: r.get(2).unwrap_or_default(),
            home: r.get(3).unwrap_or_default(),
            stored: r.get(4).ok().flatten().map(OrbVersion),
            generation: r.get::<_, i64>(5).unwrap_or_default() as u64,
            used_after: used.map(|n| n as u64),
        };
        Ok(serde_json::from_str(&r.get::<_, String>(0)?).map(known))
    })?;
    let mut out = HashMap::new();
    for r in rows {
        let known = r??;
        let here = store::get_orb(c, known.orb.id)?.is_some_and(|o| {
            let restored = At::of(&o) == At::Deleted && !known.deleted;
            o.last_issued_generation >= known.generation + u64::from(restored)
        });
        match here {
            true => out.remove(&known.orb.id),
            false => out.insert(known.orb.id, known),
        };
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

/// The tables here that are made at every start, and may be lost.
pub(crate) fn tables() -> String {
    [snapshots::TABLE, clear::TABLE].concat()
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

/// The names of all records known here, and of what is said of places; and whether they are here
/// as they are in the store.
fn known_records(c: &Connection) -> Result<HashMap<String, bool>> {
    let mut st = c.prepare(
        "SELECT name, 1 FROM backups UNION ALL SELECT name, sealed IS NOT NULL FROM places",
    )?;
    let names = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(names.collect::<rusqlite::Result<_>>()?)
}

/// Whether a host that is not removed has a copy of `orb` as `v`, and keeps it.
fn has_copy(c: &Connection, orb: OrbId, v: &OrbVersion) -> Result<bool> {
    for agent in crate::coordinator::holders(c, orb, v)? {
        if !super::registry::is_removed(c, &agent)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why it is not certain what of an orb is needed.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub(crate) struct Doubt {
    pub why: &'static str,
    /// It is to be expected, and over soon.
    pub passes: bool,
}

/// Whether anything of `orb` may be deleted, in the store or on a host: only while this database
/// and the store have the same of it, all is there, and nothing is under way.
pub(crate) fn doubt(c: &Connection, id: OrbId) -> Result<Option<Doubt>> {
    let doubt = |why, passes| Ok(Some(Doubt { why, passes }));
    if store::open_command(c, id)?.is_some() {
        return doubt("a command of it is under way", true);
    }
    let orb = id.to_string();
    let has = |sql: &str| -> Result<bool> { Ok(c.prepare_cached(sql)?.exists([&orb])?) };
    let (word, here) = (words(c, Some(id))?.remove(&id), store::get_orb(c, id)?);
    // Of a deleted orb nothing is needed, whole or not. That the store says so too is seen below.
    let deleted = match &here {
        Some(o) => At::of(o) == At::Deleted,
        None => word.as_ref().is_some_and(|w| w.at == At::Deleted),
    };
    if !deleted && has("SELECT 1 FROM backups WHERE orb_id = ?1 AND damaged_ms IS NOT NULL")? {
        return doubt("something of it is damaged in the store", false);
    }
    let Some(word) = word else {
        return doubt("the store has no record of it", false);
    };
    if word.at == At::Agent(String::new()) {
        // As `say_place` has it until the store answers; no command has this number.
        if word.generation == 0 {
            return doubt("the store is being told where it is", true);
        }
        return doubt("what the store says of where it is cannot be read", false);
    }
    let Some(o) = here else {
        return match word.at {
            At::Deleted => Ok(None),
            _ => doubt("this coordinator does not know it", false),
        };
    };
    if word.at != At::of(&o) || has("SELECT 1 FROM overruled WHERE orb_id = ?1")? {
        // The store hears of it soon if this database has the later word.
        let later = o.last_issued_generation > word.generation;
        return doubt(
            "this coordinator and the store have it in different places",
            later,
        );
    }
    if o.last_issued_generation < word.generation {
        return doubt("the store knows of later commands of it", false);
    }
    if let Some(v) = o.location.stored()
        && word.at != At::Deleted
    {
        let sql = "SELECT version = ?2 AND used_ms IS NULL FROM backups
                   WHERE orb_id = ?1 AND complete = 1 ORDER BY seq DESC LIMIT 1";
        let get = |r: &rusqlite::Row| r.get::<_, bool>(0);
        let is = c.query_row(sql, params![orb, v.0], get).optional()?;
        if is != Some(true) {
            return doubt("the store's last record of it is of another state", false);
        }
    }
    Ok(None)
}

/// Remembers a record that is in the store, and forgets here those it replaces.
fn remember(c: &Connection, name: &str, seq: u64, r: &Record, sealed: &[u8]) -> Result<()> {
    let orb = r.orb.id.to_string();
    c.execute(
        "INSERT OR REPLACE INTO backups(name, orb_id, amp_orb_id, agent, seq, complete, generation,
            rest_ms, used_bytes, sealed, orb_json, version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            name,
            orb,
            r.orb.identity.amp_orb_id.as_str(),
            host(&r.orb.location),
            seq as i64,
            r.complete,
            r.orb.last_issued_generation as i64,
            r.rest_ms as i64,
            r.disk().used_bytes as i64,
            sealed,
            serde_json::to_string(&r.orb)?,
            r.complete.then(|| r.orb_version().0),
        ],
    )?;
    c.execute(
        "DELETE FROM backups WHERE orb_id = ?1 AND seq < ?2 AND complete <= ?3",
        params![orb, seq as i64, r.complete],
    )?;
    // Found while it was made.
    let bad = "UPDATE backups SET damaged_ms = b.found_ms FROM bad_objects b
         WHERE backups.name = ?1 AND b.name = ?2";
    for (o, _) in r.objects() {
        c.prepare_cached(bad)?.execute([name, &o])?;
    }
    Ok(())
}

/// The orb as it is at `at`, if that is all there is of it: it is there, or in the store, and `at`
/// has a copy.
fn resting_at(c: &Connection, id: OrbId, at: &Location) -> Result<Option<OrbRecord>> {
    let Some(orb) = resting(c, id)? else {
        return Ok(None);
    };
    let there = match orb.location.stored() {
        Some(v) => crate::coordinator::holders(c, id, v)?.contains(&host(at)),
        None => orb.location == *at,
    };
    Ok(there.then_some(orb))
}

/// Where `orb` can be stored from, now that it is at rest. `last`: its last whole backup. One in
/// the store is stored again if that lost something of it, by a host that has a copy.
fn sources(c: &Connection, orb: &OrbRecord, last: Option<&Row>) -> Result<Vec<Location>> {
    let Some(v) = orb.location.stored() else {
        return Ok(vec![orb.location.clone()]);
    };
    // What came later, the store knows, and this database does not.
    if last.is_some_and(|r| r.version != *v || r.used_ms.is_some() || r.damaged_ms.is_none()) {
        return Ok(Vec::new());
    }
    let backend_id = orb.location.backend_id();
    let at = |a| Location::Fleet {
        backend_id: backend_id.clone(),
        agent_id: AgentId::new(a),
    };
    let agents = crate::coordinator::holders(c, orb.id, v)?;
    Ok(agents.into_iter().map(at).collect())
}

/// The orb that `at` stored as `version`, at rest after its command `generation`, is in the store
/// from here on, and `at` has a copy of it. False if it was used, or moved, meanwhile: then the
/// store has what it was, and the orb is where it is.
fn settle(
    c: &Connection,
    orb: OrbId,
    at: &Location,
    generation: u64,
    version: OrbVersion,
    pool: Option<PoolId>,
) -> Result<bool> {
    let is = resting_at(c, orb, at)?.is_some_and(|o| o.last_issued_generation == generation);
    if is {
        crate::coordinator::add_copy(c, orb, at, &version)?;
        c.execute(
            "UPDATE backups SET pool = ?3 WHERE orb_id = ?1 AND version = ?2",
            params![
                orb.to_string(),
                version.0,
                pool.as_ref().map(PoolId::as_str)
            ],
        )?;
        let backend_id = at.backend_id().clone();
        let to = Location::Stored {
            backend_id,
            version,
        };
        store::relocate(c, orb, &to)?;
    }
    Ok(is)
}

fn host(l: &Location) -> String {
    match l {
        Location::Fleet { agent_id, .. } => agent_id.to_string(),
        Location::External { backend_id, .. } => backend_id.to_string(),
        Location::Stored { .. } => "the store".into(),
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

/// The last that the store says of where an orb is.
struct Word {
    at: At,
    generation: u64,
    at_ms: u64,
    used_ms: Option<u64>,
    /// This database has a command of the orb from then, or a later one: it is not an old one.
    known: bool,
}

/// What the newest statement says of each orb (or only of `orb`), or its newest record: whole, it
/// is what the orb is.
fn words(c: &Connection, orb: Option<OrbId>) -> Result<HashMap<OrbId, Word>> {
    let mut st = c.prepare_cached(
        "SELECT b.orb_id, p.seq > max(b.seq), b.agent, b.version, b.generation, b.rest_ms,
            p.agent, p.version, p.generation, p.at_ms, p.used_ms
         FROM backups b LEFT JOIN places p ON p.orb_id = b.orb_id
         WHERE ?1 IS NULL OR b.orb_id = ?1 GROUP BY b.orb_id",
    )?;
    let mut known =
        c.prepare_cached("SELECT 1 FROM commands WHERE orb_id = ?1 AND generation >= ?2")?;
    let rows = st.query_map([orb.map(|o| o.to_string())], |r| {
        let said = r.get::<_, Option<bool>>(1)?.unwrap_or_default();
        let at = if said { 6 } else { 2 };
        let (agent, version): (Option<String>, Option<String>) = (r.get(at)?, r.get(at + 1)?);
        let (orb, generation): (String, i64) = (r.get(0)?, r.get(at + 2)?);
        let used: Option<i64> = r.get(10)?;
        let word = Word {
            at: At::columns(agent.filter(|_| said || version.is_none()), version),
            generation: generation as u64,
            at_ms: r.get::<_, i64>(at + 3)? as u64,
            used_ms: used.filter(|_| said).map(|t| t as u64),
            known: known.exists(params![orb, generation])?,
        };
        Ok((orb, word))
    })?;
    rows.map(|r| {
        let (id, word) = r?;
        Ok((OrbId::parse(&id)?, word))
    })
    .collect()
}

/// Since when `orb` was used after `whole`, its last whole backup, if it has one and was.
fn used_after(c: &Connection, orb: OrbId, whole: Option<&Row>) -> Result<Option<u64>> {
    match whole {
        Some(r) if r.used_ms.is_none() => store::used_since(c, orb, r.counts_from()),
        row => Ok(row.and_then(|r| r.used_ms)),
    }
}

/// The store was read: whether it knows of later commands than this database.
fn compare(c: &Connection) -> Result<()> {
    for (id, word) in words(c, None)? {
        if store::get_orb(c, id)?.is_some_and(|o| o.last_issued_generation < word.generation) {
            return crate::coordinator::clock::behind(c, unix_ms_now());
        }
    }
    Ok(())
}

/// What the store does not say yet of an orb that it has records of.
struct Unsaid {
    orb: OrbId,
    at: At,
    generation: u64,
    at_ms: u64,
    /// The store has it elsewhere; else only the use is new.
    elsewhere: bool,
}

fn unsaid(c: &Connection) -> Result<Vec<Unsaid>> {
    // Where these are is not decided.
    let mut busy = c.prepare_cached(
        "SELECT 1 FROM commands WHERE orb_id = ?1 AND status <> 'terminal' AND accepted_ms IS NULL
            AND json_extract(action_json, '$.kind') IN ('spawn', 'resume') AND created_ms > ?2",
    )?;
    let mut deleting = c.prepare_cached(
        "SELECT 1 FROM commands WHERE orb_id = ?1 AND status <> 'terminal'
            AND json_extract(action_json, '$.kind') = 'delete'",
    )?;
    let mut overruled = c.prepare_cached("SELECT 1 FROM overruled WHERE orb_id = ?1")?;
    let now = unix_ms_now();
    let before = now.saturating_sub(MARK_AFTER.as_millis() as u64) as i64;
    let whole = last_backups(c)?;
    let mut out = Vec::new();
    for (id, last) in words(c, None)? {
        let Some(orb) = store::get_orb(c, id)? else {
            continue;
        };
        let at = At::of(&orb);
        let ours = match at {
            // Or it heard only of the use before. One that was restored since is not at the agent
            // that deleted it, or has had later commands, or was put there after the delete.
            At::Deleted => {
                orb.last_issued_generation > last.generation
                    || last.known
                        && last.at == At::Agent(host(&orb.location))
                        && last.at_ms <= orb.observation.observed_at_unix_ms
            }
            _ => last.known,
        };
        // The store knows of something later than this database, as that a deleted orb was
        // restored, or a host may still refuse a start that is new.
        if !ours && !overruled.exists([id.to_string()])?
            || busy.exists(params![id.to_string(), before])?
        {
            continue;
        }
        let elsewhere = last.at != at;
        let used = matches!(at, At::Agent(_)) && last.used_ms.is_none();
        if elsewhere || (used && used_after(c, id, whole.get(&id))?.is_some()) {
            out.push(Unsaid {
                orb: id,
                at_ms: match at {
                    At::Deleted => orb.observation.observed_at_unix_ms,
                    _ => now,
                },
                at,
                // A delete under way is still to be heard of, as a later one.
                generation: orb.last_issued_generation
                    - u64::from(deleting.exists([id.to_string()])?),
                elsewhere,
            });
        }
    }
    Ok(out)
}

/// An operator chose where `orb` is, and the store could not be told: it is to hear of that
/// later, whatever it says now.
pub(crate) fn overrule(c: &Connection, orb: OrbId) -> Result<()> {
    let sql = "INSERT OR IGNORE INTO overruled(orb_id) VALUES (?1)";
    c.execute(sql, [orb.to_string()])?;
    Ok(())
}

/// What the store says of `orb` that is later than what this database has of it.
fn later_than(c: &Connection, orb: &OrbRecord) -> Result<Option<String>> {
    let (at, issued, orb) = (At::of(orb), orb.last_issued_generation, orb.id);
    let mut overruled = c.prepare("SELECT 1 FROM overruled WHERE orb_id = ?1")?;
    if overruled.exists([orb.to_string()])? {
        return Ok(None); // an operator said so, and the store has yet to hear of it
    }
    drop(overruled);
    let Some(word) = words(c, Some(orb))?.remove(&orb) else {
        return Ok(None); // lost there: a host with a copy stores it again
    };
    let ago = |ms| format!("{} ago", crate::cli::age(unix_ms_now().saturating_sub(ms)));
    if matches!(at, At::Agent(_)) && (word.at == at || issued > word.generation) {
        return Ok(None); // the store has yet to hear what its own agent said
    }
    if word.at == at {
        if at == At::Deleted {
            return Ok(None);
        }
        let last = last_backups(c)?.remove(&orb).and_then(|r| r.used_ms);
        return Ok(last.map(|t| format!("that it was used after that, {}", ago(t))));
    }
    if word.known {
        return Ok(None); // a host refused the start, and the store hears of it soon
    }
    Ok(Some(match (word.at, word.used_ms) {
        (At::Agent(a), _) if a.is_empty() => "something later that cannot be read".into(),
        (At::Agent(a), Some(t)) => format!("that it was used on {a} after that, {}", ago(t)),
        (At::Agent(a), None) => format!("that it went to {a} after that, {}", ago(word.at_ms)),
        (At::Store(_), _) => format!("another state of it, from {}", ago(word.at_ms)),
        (At::Deleted, _) => format!("that it was deleted {}", ago(word.at_ms)),
    }))
}

/// If the store says that `orb`, which this database has there, was deleted: after which of its
/// commands. This database is an old one then.
pub(crate) fn deleted_later(c: &Connection, orb: &OrbRecord) -> Result<Option<u64>> {
    let mut overruled = c.prepare("SELECT 1 FROM overruled WHERE orb_id = ?1")?;
    if orb.location.stored().is_none() || overruled.exists([orb.id.to_string()])? {
        return Ok(None);
    }
    let word = words(c, Some(orb.id))?.remove(&orb.id);
    let later = |w: &Word| w.at == At::Deleted && w.generation >= orb.last_issued_generation;
    Ok(word.filter(later).map(|w| w.generation))
}

/// A host refused to start `orb`, which is in the store as `v`: that was no use.
pub(crate) fn not_used(c: &Connection, orb: OrbId, v: &OrbVersion) -> Result<()> {
    c.execute(
        "UPDATE backups SET used_ms = NULL WHERE orb_id = ?1 AND version = ?2",
        params![orb.to_string(), v.0],
    )?;
    Ok(())
}

fn seq_of(name: &str) -> Option<u64> {
    parse_name(name).map(|p| p.1)
}

/// The orbs with a record here, from when the last one is, and the orb's last command by then.
fn recorded(c: &Connection) -> Result<Vec<(OrbId, u64, u64)>> {
    let mut st =
        c.prepare("SELECT orb_id, max(rest_ms), max(generation) FROM backups GROUP BY orb_id")?;
    let n = |r: &rusqlite::Row, i| r.get::<_, i64>(i).map(|n| n as u64);
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, n(r, 1)?, n(r, 2)?)))?;
    rows.map(|r| {
        let (id, ms, generation) = r?;
        Ok((OrbId::parse(&id)?, ms, generation))
    })
    .collect()
}

/// Remembers the newest statement in the store of where `orb` is. `sealed`: as it is there, if
/// that is known.
fn remember_place(
    c: &mut Connection,
    orb: OrbId,
    name: &str,
    seq: u64,
    p: &Place,
    sealed: Option<&[u8]>,
) -> Result<()> {
    let tx = c.transaction()?;
    let (agent, version) = match &p.at {
        At::Agent(a) => (Some(a), None),
        At::Store(v) => (None, Some(&v.0)),
        At::Deleted => (None, None),
    };
    let id = orb.to_string();
    tx.execute(
        "INSERT OR REPLACE INTO places(orb_id, name, seq, agent, version, generation, at_ms,
            used_ms, sealed)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id,
            name,
            seq as i64,
            agent,
            version,
            p.generation as i64,
            p.at_ms as i64,
            p.used_ms.map(|t| t as i64),
            sealed
        ],
    )?;
    if let Some(at) = p.used_ms {
        tx.execute(
            "UPDATE backups SET used_ms = coalesce(used_ms, ?2)
             WHERE orb_id = ?1 AND complete = 1 AND seq < ?3",
            params![id, at as i64, seq as i64],
        )?;
    }
    if let At::Store(v) = &p.at {
        not_used(&tx, orb, v)?;
    }
    if p.at != At::Agent(String::new()) {
        tx.execute("DELETE FROM overruled WHERE orb_id = ?1", [&id])?;
    }
    tx.commit()?;
    Ok(())
}

/// The memory of `orb` as `v` is not used any more: it boots from its disk.
pub(crate) fn forget_memory(c: &Connection, orb: OrbId, v: &OrbVersion) -> Result<()> {
    c.execute(
        "UPDATE memories SET backup = NULL WHERE backup IN
            (SELECT name FROM backups WHERE orb_id = ?1 AND version = ?2)",
        params![orb.to_string(), v.0],
    )?;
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
        Ok(Self {
            remote: Remote::new(bucket, Default::default(), crate::wait(PATIENCE), &ca)?,
            key_file: c
                .key_file
                .clone()
                .unwrap_or_else(|| state_dir.join("backup.key")),
            master: Default::default(),
            pace: Pace {
                after: Duration::from_secs(c.after_secs),
                every: (c.at_least_every_secs > 0)
                    .then(|| Duration::from_secs(c.at_least_every_secs)),
            },
            keep_copy: Duration::from_secs(c.keep_copy_secs),
            warn: c.warn_gib.saturating_mul(1 << 30),
            ca,
            now: Mutex::default(),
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

    fn access(&self, scope: &str, key: &crypto::Key) -> StoreAccess {
        StoreAccess {
            scope: scope.into(),
            key: key.clone(),
            ca: self.ca.clone(),
        }
    }

    fn open_record(&self, name: &str, sealed: &[u8]) -> Result<Record> {
        let plain = crypto::open_record(self.master()?, name, sealed)
            .with_context(|| format!("record {name}"))?;
        Record::parse(&plain).with_context(|| format!("record {name}"))
    }

    /// The record `name`, `sealed` as this database has it. If that cannot be read, the store's
    /// counts, and is kept here instead. None: that cannot be read either. Only its own orb has to
    /// do with that: the record counts as damaged, so nothing of the orb is deleted before the orb
    /// itself is, and a host that has the orb stores it anew.
    async fn read_record(&self, db: &Db, name: &str, sealed: &[u8]) -> Result<Option<Record>> {
        if let Ok(r) = self.open_record(name, sealed) {
            return Ok(Some(r));
        }
        let read = match self.remote.read(name, MAX_RECORD).await {
            Err(e) if !e.is::<Damage>() => return Err(e),
            read => read.and_then(|sealed| Ok((self.open_record(name, &sealed)?, sealed))),
        };
        let name = name.to_owned();
        let why = match read {
            Ok((r, sealed)) => {
                tracing::warn!(orb = %r.orb.id, record = %name, "this database has a record that cannot be read: it is as the store has it again");
                let keep = move |c: &mut Connection| {
                    let sql = "UPDATE backups SET sealed = ?2 WHERE name = ?1";
                    c.execute(sql, params![name, &sealed[..]])?;
                    check::whole_again(c, &name, &r)?;
                    Ok(r)
                };
                return Ok(Some(db.call(keep).await?));
            }
            Err(e) => format!("{e:#}"),
        };
        let new = db.call(move |c| {
            let sql = "UPDATE backups SET damaged_ms = ?2 WHERE name = ?1 AND damaged_ms IS NULL
                       RETURNING orb_id";
            let orb = c.query_row(sql, params![name, unix_ms_now() as i64], |r| r.get(0));
            Ok(orb.optional()?)
        });
        if let Some(orb) = new.await? {
            let orb: String = orb;
            tracing::error!(%orb, error = %why, "the record of a backup cannot be read, here or in the store: nothing of the orb is deleted, and a host stores it again if one has it");
        }
        Ok(None)
    }

    /// Tries the store out, finds the master key it needs, makes this coordinator the one that
    /// writes to it and reads its records.
    async fn open(&self, db: &Db, use_bucket: bool) -> Result<()> {
        self.now().open = false;
        let by = self.remote.check().await?;
        let no_delete = self.remote.check_delete().await?.err();
        if let Some(why) = &no_delete {
            tracing::error!(error = %why, "the store's credentials may not delete: nothing is cleared, and it grows without end");
        }
        self.now().no_delete = no_delete;
        let master = self.find_key(db, use_bucket).await?;
        let _ = self.master.set(master);
        // Not before the key fits: one that can do nothing there leaves it to the others.
        let others = self.claim(db, use_bucket).await?;
        // What there is now that nobody else adds to it.
        let listed = self.remote.list("records/").await?;
        let first = !others && listed.is_empty();
        let same = self.sync(db, listed, use_bucket).await?;
        db.call(|c| compare(c)).await?;
        if first {
            db.call(|c| store::confirm_hosts(c)).await?;
        }
        self.load_snapshots(db).await?;
        // Agents go on with theirs as soon as it is open.
        let tasks = self.load_tasks(db).await?;
        {
            let mut now = self.now();
            now.tasks = tasks;
            now.follows = now.claim.as_ref().filter(|_| same).map(|c| c.after.clone());
            now.open = true;
            if now.opened_ms == 0 {
                now.opened_ms = unix_ms_now();
            }
        }
        tracing::info!(uploads_bound_by = ?by, "backup store open");
        Ok(())
    }

    /// The backups that were under way before a restart.
    async fn load_tasks(&self, db: &Db) -> Result<Vec<Task>> {
        let found: Vec<(String, Vec<u8>)> = db
            .call(|c| {
                let mut st = c.prepare("SELECT id, sealed FROM backup_tasks")?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        let mut tasks = Vec::new();
        for (id, sealed) in found {
            let read = crypto::open_record(self.master()?, &id, &sealed)
                .and_then(|plain| Ok(serde_json::from_slice::<Task>(&plain)?));
            match read {
                Ok(mut t) => {
                    t.heard = Some(Instant::now());
                    tasks.push(t);
                }
                Err(e) => {
                    tracing::warn!(task = id, error = %format!("{e:#}"), "a backup under way before the restart is given up");
                    db.call(move |c| drop_task(c, &id)).await?;
                }
            }
        }
        Ok(tasks)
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
        if !use_bucket && !known.is_empty() && !listed.iter().any(|(n, _)| known.contains_key(n)) {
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
                let sealed = self.remote.read(name, MAX_RECORD).await?;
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

    /// Makes the rows here say what the store's records do, and has the store have again what it
    /// lost of them. `anew`: an operator begins with a bucket that may have none of them. Whether
    /// both had the same of all orbs before.
    async fn sync(&self, db: &Db, listed: Vec<(String, u64)>, anew: bool) -> Result<bool> {
        let listed: Vec<String> = listed.into_iter().map(|(n, _)| n).collect();
        let have = db.call(|c| known_records(c)).await?;
        let there: HashSet<&String> = listed.iter().collect();
        let anew = anew && !have.keys().any(|n| there.contains(n));
        for (n, whole) in &have {
            if there.contains(n) || (*whole && !anew) {
                continue;
            }
            // A listing may leave something out.
            match self.remote.read(n, MAX_RECORD).await {
                Ok(_) => continue,
                Err(e) if e.is::<Damage>() => {}
                Err(e) => return Err(e),
            }
            tracing::warn!(
                record = n,
                "a record known here is not in the store: forgotten"
            );
            let n = n.clone();
            db.call(move |c| {
                c.execute("DELETE FROM places WHERE name = ?1", [&n])?;
                Ok(c.execute("DELETE FROM backups WHERE name = ?1", [n])?)
            })
            .await?;
        }
        let unreadable = self.read_in(db, &listed).await?;
        let mut same = unreadable.is_empty() && have.keys().all(|n| there.contains(n));
        self.now().unreadable = unreadable;
        // But what was replaced since.
        let known = db.call(|c| known_records(c)).await?;
        same &= known == have;
        for n in known.keys() {
            if !there.contains(n) {
                self.keep_record(db, n).await?;
            }
        }
        Ok(same)
    }

    /// Has the store have the record `name` as it was written, which this database knows: if it
    /// got lost there, or cannot be read, it is written again. It may be all that there is to
    /// know of an orb. False: nobody can read what this database has, which never goes to the store,
    /// nor what the store has.
    async fn keep_record(&self, db: &Db, name: &str) -> Result<bool> {
        let n = name.to_owned();
        let sealed = db.call(move |c| {
            let sql = "SELECT sealed FROM backups WHERE name = ?1
                       UNION ALL SELECT sealed FROM places WHERE name = ?1";
            let sealed = c.query_row(sql, [n], |r| r.get::<_, Option<Vec<u8>>>(0));
            Ok(sealed.optional()?.flatten())
        });
        let Some(sealed) = sealed.await? else {
            return Ok(true); // replaced, or whether it got there is not known
        };
        if parse_name(name).is_none_or(|p| p.2 != Kind::Place) {
            if self.open_record(name, &sealed).is_err() {
                return Ok(self.read_record(db, name, &sealed).await?.is_some());
            }
        } else if let Err(e) = self.open_place(name, &sealed) {
            tracing::error!(record = %name, error = %format!("{e:#}"), "this database has a record that cannot be read: the store's stays as it is");
            return Ok(false);
        }
        for again in [false, true] {
            match self.remote.read(name, MAX_RECORD).await {
                Ok(b) if b == sealed => return Ok(true),
                Err(e) if !e.is::<Damage>() => return Err(e),
                _ if again => break,
                _ => {}
            }
            self.owns().await?;
            tracing::error!(record = %name, "the store has lost or damaged a record: it is written again");
            self.remote.put(name, sealed.clone().into()).await?;
        }
        bail!("the store does not keep its record {name}")
    }

    /// Reads those of the records `listed`, all that there are of some orbs, that are not known
    /// here, and are needed. Returns which of them cannot be read.
    async fn read_in(&self, db: &Db, listed: &[String]) -> Result<Vec<String>> {
        let have = db.call(|c| known_records(c)).await?;
        // Of each orb the last whole one that can be read, and what is newer.
        let mut scopes: BTreeMap<&str, Vec<(u64, Kind, &String)>> = BTreeMap::new();
        for name in listed {
            if let Some((scope, seq, kind @ (Kind::Full | Kind::Part))) = parse_name(name) {
                scopes.entry(scope).or_default().push((seq, kind, name));
            }
        }
        let mut unreadable = Vec::new();
        for names in scopes.values_mut() {
            names.sort_by_key(|(seq, ..)| std::cmp::Reverse(*seq));
            let mut new = Vec::new();
            for (seq, kind, name) in names {
                if !have.contains_key(&**name) {
                    let read = self.remote.read(name, MAX_RECORD).await;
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
                db.call(move |c| {
                    let tx = c.transaction()?;
                    remember(&tx, &name, seq, &r, &sealed)?;
                    Ok(tx.commit()?)
                })
                .await?;
            }
        }
        // Where they are: the newest says it.
        for (orb, rest_ms, generation) in db.call(|c| recorded(c)).await? {
            let scope = format!("orb-{orb}");
            let of_it = listed.iter().filter_map(|n| Some((n, parse_name(n)?)));
            let places = of_it.filter(|(_, (s, _, k))| *k == Kind::Place && *s == scope);
            let Some((name, (_, seq, _))) = places.max_by_key(|(_, (_, seq, _))| *seq) else {
                continue;
            };
            let mine = have.keys().filter_map(|n| parse_name(n));
            let mut mine = mine.filter(|(s, _, k)| *k == Kind::Place && *s == scope);
            if have.get(name) == Some(&true) || mine.any(|(_, n, _)| n > seq) {
                continue;
            }
            let sealed = self.remote.read(name, 1 << 16).await?;
            let read = self.open_place(name, &sealed);
            let sealed = read.is_ok().then(|| sealed.to_vec());
            let place = read.unwrap_or_else(|e| {
                tracing::error!(%orb, error = %format!("{e:#}"), "a record in the store cannot be read");
                unreadable.push(name.clone());
                // On some agent, and used.
                Place {
                    version: RECORD,
                    at_ms: rest_ms,
                    at: At::Agent(String::new()),
                    generation: generation + 1,
                    used_ms: Some(rest_ms),
                }
            });
            let name = name.clone();
            db.call(move |c| remember_place(c, orb, &name, seq, &place, sealed.as_deref()))
                .await?;
        }
        Ok(unreadable)
    }

    /// Whether the store has a later record of the orb than this one, which cannot be read.
    fn later_unreadable(&self, record: &Row) -> bool {
        let Some((scope, seq, _)) = parse_name(&record.name) else {
            return false;
        };
        let seq = record.again.map_or(seq, |(again, _)| again.max(seq));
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
            self.say_place(db, u.orb, u.at, u.generation, u.at_ms)
                .await?;
        }
        Ok(())
    }

    fn settling(&self, orb: OrbId) -> bool {
        self.now().settling.contains_key(&orb)
    }

    /// Writes to the store that `orb` is at `at`, after its command `generation`, if it has
    /// records there. The caller holds `saving`.
    async fn say_place(
        &self,
        db: &Db,
        orb: OrbId,
        at: At,
        generation: u64,
        at_ms: u64,
    ) -> Result<()> {
        let on_agent = matches!(at, At::Agent(_));
        let known = db.call(move |c| {
            let has = recorded(c)?.iter().any(|(o, ..)| *o == orb);
            let used = match on_agent {
                true => used_after(c, orb, last_backups(c)?.get(&orb))?,
                false => None,
            };
            Ok((has, used))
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
            at,
            generation,
            used_ms,
        };
        let sealed = crypto::seal_record(self.master()?, &name, &serde_json::to_vec(&place)?)?;
        // It may get there although the answer does not: until then nobody knows what the store
        // says, and it is said again.
        let unsure = Place {
            version: RECORD,
            at_ms,
            at: At::Agent(String::new()),
            generation: 0,
            used_ms: None,
        };
        let to = name.clone();
        db.call(move |c| remember_place(c, orb, &to, seq, &unsure, None))
            .await?;
        self.remote.put(&name, sealed.clone().into()).await?;
        db.call(move |c| remember_place(c, orb, &name, seq, &place, Some(&sealed)))
            .await
    }

    /// The same, before the database says so.
    async fn will_be(&self, db: &Db, orb: OrbId, generation: u64, at: At) -> Result<()> {
        self.still_owns().await?;
        let last = db.call(move |c| Ok(last_backups(c)?.remove(&orb)));
        let deleted = last.await?.is_some_and(|r| r.deleted_ms.is_some());
        if deleted && matches!(at, At::Store(_)) {
            self.find(db, orb).await?; // it may just have been cleared
        }
        let last = db.call(move |c| {
            let known = store::get_orb(c, orb)?.map(|o| o.last_issued_generation);
            let said = words(c, Some(orb))?.remove(&orb).map(|w| w.generation);
            Ok(known.max(said))
        });
        let generation = last.await?.unwrap_or_default().max(generation);
        self.say_place(db, orb, at, generation, unix_ms_now())
            .await?;
        crate::crash_point!("coordinator::backup::said");
        Ok(())
    }

    fn seal_memory(&self, m: &Memory) -> Result<Vec<u8>> {
        crypto::seal_record(self.master()?, &m.task, &serde_json::to_vec(m)?)
    }

    /// Reads a manifest that an agent says it stored, as a restore would, and looks for every
    /// object it names; not one thing is taken from the agent.
    async fn read_back(
        &self,
        t: &Task,
        key: &crypto::Key,
        manifest: &Ref,
        complete: bool,
    ) -> Result<Manifest, Status> {
        let (orb, agent, scope) = (t.orb.id, &t.agent, &t.scope);
        let (m, missing) = match self.shown(scope, key, manifest).await {
            Ok((m, missing)) if m.complete == complete => (m, missing),
            Ok(_) => return Err(Status::invalid_argument("not what the manifest says")),
            Err(e) if orbd_store::is_damage(&e) => {
                tracing::error!(%orb, %agent, error = %format!("{e:#}"), "a new backup cannot be read back");
                return Err(Status::invalid_argument(format!("its manifest: {e:#}")));
            }
            Err(e) => return Err(fine(e)),
        };
        if !missing.is_empty() {
            let n = missing.len();
            tracing::error!(%orb, %agent, ?missing, "an agent says that it stored what is not in the store");
            return Err(Status::invalid_argument(format!(
                "{n} objects are not in the store"
            )));
        }
        Ok(m)
    }

    /// A manifest as the store has it now, by its hash, and which of the objects it names are not
    /// there in full size.
    async fn shown(
        &self,
        scope: &str,
        key: &crypto::Key,
        manifest: &Ref,
    ) -> Result<(Manifest, Vec<String>)> {
        let keys = ScopeKeys::new(scope, key);
        let m = get::load(&self.remote, scope, &keys, manifest).await?;
        let missing = self.absent(scope, manifest, &m.packs).await?;
        Ok((m, missing))
    }

    /// Has the store show now that `orb`, which is not deleted, can be brought back from it as it
    /// was last stored: that it is still this coordinator's, that the record is there as it was
    /// written, and all that it names. With its memory, unless that was used. What is in the packs
    /// was read back when they were stored ([`Self::read_back`]), or as they were fetched. Of a
    /// deleted one, that the store says so.
    pub(super) async fn prove(&self, db: &Db, orb: &OrbRecord) -> Result<()> {
        self.owns().await?;
        let id = orb.id;
        let (row, place) = db
            .call(move |c| {
                let sql = "SELECT name FROM places WHERE orb_id = ?1";
                let place = c.query_row(sql, [id.to_string()], |r| r.get(0));
                Ok((last_backups(c)?.remove(&id), place.optional()?))
            })
            .await?;
        crate::crash_point!("coordinator::backup::prove");
        self.sure(db, id).await?;
        let row = row.context("the store has no record of it")?;
        let deleted = At::of(orb) == At::Deleted;
        {
            let _one = self.saving.lock().await;
            for name in std::iter::once(row.name.clone()).chain::<Option<String>>(place) {
                // Of a deleted one, what says so is enough.
                let enough = deleted && name == row.name;
                ensure!(
                    self.keep_record(db, &name).await? || enough,
                    "a record of it cannot be read"
                );
            }
        }
        if deleted {
            return Ok(());
        }
        let stored = orb.location.stored();
        ensure!(
            stored.is_none_or(|v| *v == row.version),
            "the store's last record of it is of another version"
        );
        let (scope, ..) = parse_name(&row.name).context("a record without a name")?;
        let s = self.stored(db, id, &row.version).await?;
        let key = &s.access.key;
        let mut all = vec![(key, &s.record.disk().manifest)];
        if let Some(m) = &s.record.memory
            && stored.is_some()
        {
            let key = s.key.as_ref().context("its memory cannot be read")?;
            all.push((key, &m.manifest));
        }
        for (key, manifest) in all {
            let (_, missing) = self.shown(scope, key, manifest).await?;
            ensure!(
                missing.is_empty(),
                "{} objects of it are not in the store",
                missing.len()
            );
        }
        Ok(())
    }

    /// Fails if there is any [`doubt`] about `orb`.
    async fn sure(&self, db: &Db, orb: OrbId) -> Result<()> {
        if let Some(d) = db.call(move |c| doubt(c, orb)).await? {
            return Err(d.into());
        }
        ensure!(
            !self.unreadable(orb),
            "the store has a record of it that cannot be read"
        );
        Ok(())
    }

    /// Whether the store has a record of `orb` that cannot be read.
    fn unreadable(&self, orb: OrbId) -> bool {
        let (now, scope) = (self.now(), format!("orb-{orb}"));
        let mut all = now.unreadable.iter().filter_map(|n| parse_name(n));
        all.any(|(s, ..)| s == scope)
    }

    /// Waits a while as long as agents fetch orbs, unless `orb` is waited for.
    async fn let_fetches_pass(&self, orb: Option<&OrbRecord>) {
        let until = Instant::now() + crate::wait(GIVE_WAY);
        loop {
            {
                let now = self.now();
                let mut all = now.restores.values();
                let busy = all.any(|(_, got)| got.elapsed() < crate::wait(FETCHING))
                    && !orb.is_some_and(|o| now.early.is_urgent(o));
                if !busy || Instant::now() >= until {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn failed(&self, orb: &OrbRecord, why: &str, session: Option<Uuid>) {
        let mut now = self.now();
        let last = now.failure(orb).filter(|b| !b.why.is_empty());
        let at = Instant::now();
        let wait = match (why.is_empty(), last) {
            (true, _) if now.early.is_urgent(orb) => AWAITED,
            (true, _) => self.pace.after.min(SOON),
            (_, None) => RETRY,
            (_, Some(b)) => (b.wait * 2).min(RETRY_MAX),
        };
        let b = Backoff {
            generation: orb.last_issued_generation,
            at,
            until: at + wait,
            wait,
            why: why.to_owned(),
            session,
        };
        now.failed.insert(orb.id, b);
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

    /// Without what only the caller can count.
    fn status(&self) -> pb::BackupStatus {
        let now = self.now();
        let (snapshots, snapshot_bytes, snapshot_failed) = now.snapshots.status();
        pb::BackupStatus {
            snapshots,
            snapshot_bytes,
            snapshot_failed,
            problem: now.unusable().unwrap_or_default(),
            unreadable: now.unreadable.clone(),
            stored_bytes: now.sizes.values().sum(),
            warn_bytes: self.warn,
            copies_stay: now.copies_stay.0 as u32,
            copies_stay_why: now.copies_stay.1.clone(),
            not_cleared: (now.no_delete.as_ref().or(now.not_cleared.as_ref()))
                .cloned()
                .unwrap_or_default(),
            ..Default::default()
        }
    }

    /// The last whole backup of `orb`. All its objects were just seen in the store, or a host has a
    /// copy of it, from which it is stored again.
    async fn find(&self, db: &Db, orb: OrbId) -> Result<Option<Found>> {
        self.owns().await?;
        let full = db.call(last_record(orb, true, None)).await?;
        let any = db.call(last_record(orb, false, None)).await?;
        let Some((row, sealed)) = full else {
            return Ok(None);
        };
        // One that was not finished says so, too.
        let later = any.filter(|(a, _)| a.generation > row.counts_from());
        let used_ms = row.used_ms.or(later.map(|(a, _)| a.rest_ms));
        let word = db
            .call(move |c| Ok(words(c, Some(orb))?.remove(&orb)))
            .await?;
        let on = word.and_then(|w| match w.at {
            At::Agent(a) if !w.known => Some(a),
            _ => None,
        });
        let r = self.read_record(db, &row.name, &sealed).await?;
        let r = r.with_context(|| format!("record {} cannot be read", row.name))?;
        ensure!(r.complete, "an incomplete backup is not restored");
        let missing = self.missing(&r.scope, r.disk()).await?;
        let version = r.orb_version();
        let copy = db.call(move |c| has_copy(c, orb, &version)).await?;
        if !missing.is_empty() {
            let n = missing.len();
            if row.deleted_ms.is_some() {
                let why = "the orb was deleted, and the store has nothing of its disk any more";
                bail!(Lost(why.into()));
            }
            self.mark_bad(db, orb, missing).await?;
            if !copy {
                let why =
                    format!("the store lacks {n} of the backup's objects, or has them damaged");
                bail!(Lost(why));
            }
        }
        let memory = match self.stored(db, orb, &r.orb_version()).await?.memory {
            Some(m) => {
                let missing = self.absent(&r.scope, &m.manifest, &m.packs).await?;
                let whole = missing.is_empty();
                self.mark_bad(db, orb, missing).await?;
                whole
            }
            None => false,
        } || copy && r.memory.is_some();
        Ok(Some(Found {
            record: r,
            used_ms,
            deleted_ms: row.deleted_ms,
            later_unreadable: self.later_unreadable(&row),
            counts_from: row.counts_from(),
            on: on.filter(|a| !a.is_empty()),
            memory,
        }))
    }

    /// The orb as the version `v`. Not from the store: from what is known here of it.
    async fn stored(&self, db: &Db, orb: OrbId, v: &OrbVersion) -> Result<Stored> {
        let v = v.clone();
        let found = db
            .call(move |c| {
                let sql = "SELECT b.name, b.sealed, m.task, m.sealed FROM backups b
                           LEFT JOIN memories m ON m.backup = b.name
                           WHERE b.orb_id = ?1 AND b.version = ?2 ORDER BY b.seq DESC LIMIT 1";
                let get = |r: &rusqlite::Row| {
                    let memory: Option<(String, Vec<u8>)> = match r.get(2)? {
                        Some(task) => Some((task, r.get(3)?)),
                        None => None,
                    };
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, memory))
                };
                Ok(c.query_row(sql, params![orb.to_string(), v.0], get)
                    .optional()?)
            })
            .await?;
        let (name, sealed, memory) = found.context("the store's record of it is not known here")?;
        // The coordinator waits for this: no orb may wait for long for the record of another.
        let read = self.read_record(db, &name, &sealed);
        let read = tokio::time::timeout(crate::wait(RECORD_WAIT), read).await;
        let read =
            read.context("its record is to be read from the store, which does not answer")?;
        let record = read?.with_context(|| format!("record {name} cannot be read"))?;
        let of_memory: Vec<String> = match &record.memory {
            Some(m) => objects(&record.scope, &m.manifest, &m.packs)
                .map(|(n, _)| n)
                .collect(),
            None => Vec::new(),
        };
        let bad = db.call(move |c| {
            let mut st = c.prepare("SELECT 1 FROM bad_objects WHERE name = ?1")?;
            for n in of_memory {
                if st.exists([n])? {
                    return Ok(true);
                }
            }
            Ok(false)
        });
        // Without all of it, the orb boots from its disk.
        let memory = if bad.await? { None } else { memory };
        let key = memory.map(|(task, sealed)| self.open_memory(&task, &sealed));
        let key = key.transpose()?;
        Ok(Stored {
            memory: record.memory.clone().filter(|_| key.is_some()),
            key,
            access: self.access(&record.scope, &record.key),
            record,
        })
    }

    /// Which of these objects are not in the store, or have another size.
    /// All data that the store has of `scope`, and how much each is.
    async fn data_of(&self, scope: &str) -> Result<HashMap<String, u64>> {
        let of = format!("data/{scope}");
        let there = self.remote.list(&format!("{of}/")).await?;
        let there: HashMap<String, u64> = there.into_iter().collect();
        self.now().sizes.insert(of, there.values().sum());
        Ok(there)
    }

    fn open_memory(&self, task: &str, sealed: &[u8]) -> Result<crypto::Key> {
        let plain = crypto::open_record(self.master()?, task, sealed)?;
        Ok(serde_json::from_slice::<Memory>(&plain)?.key)
    }

    /// The key of the memory that belongs to the record `name`, while it is of use.
    async fn memory_key(&self, db: &Db, name: &str) -> Result<Option<crypto::Key>> {
        let name = name.to_owned();
        let found: Option<(String, Vec<u8>)> = db
            .call(move |c| {
                let sql = "SELECT task, sealed FROM memories WHERE backup = ?1";
                let get = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?));
                Ok(c.query_row(sql, [name], get).optional()?)
            })
            .await?;
        let key = found.map(|(task, sealed)| self.open_memory(&task, &sealed));
        key.transpose()
    }

    async fn missing(&self, scope: &str, d: &StoredDisk) -> Result<Vec<String>> {
        self.absent(scope, &d.manifest, &d.packs).await
    }

    async fn absent(&self, scope: &str, manifest: &Ref, packs: &[Pack]) -> Result<Vec<String>> {
        let there = self.data_of(scope).await?;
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
    if slot.session.as_ref().is_none_or(|s| s.draining.is_some()) {
        return Some(format!("{agent_id} is not connected"));
    }
    if info.and_then(super::store_host).is_none() {
        return Some(match info.and_then(|i| i.store.as_ref()) {
            Some(s) => format!("{agent_id} does not use the store: {}", s.refused),
            None => format!("{agent_id} does not run {} orbs", runtime.as_str()),
        });
    }
    None
}

/// `memory`: the task of the orb's memory, and what is known of it.
fn put_task(
    c: &mut Connection,
    id: &str,
    sealed: Vec<u8>,
    orb: OrbId,
    memory: Option<(String, Vec<u8>)>,
) -> Result<()> {
    let tx = c.transaction()?;
    let sql = "INSERT INTO backup_tasks(id, sealed) VALUES (?1, ?2)";
    tx.execute(sql, params![id, sealed])?;
    if let Some((task, sealed)) = memory {
        let sql = "INSERT INTO memories(task, orb_id, backup, sealed) VALUES (?1, ?2, NULL, ?3)";
        tx.execute(sql, params![task, orb.to_string(), sealed])?;
    }
    tx.commit()?;
    Ok(())
}

/// The memory `task` is all there, and belongs to the backup `name`.
fn keep_memory(c: &Connection, task: &str, name: &str, sealed: &[u8]) -> Result<()> {
    let sql = "UPDATE memories SET backup = ?2, sealed = ?3 WHERE task = ?1";
    c.execute(sql, params![task, name, sealed])?;
    Ok(())
}

fn drop_task(c: &Connection, id: &str) -> Result<()> {
    c.execute("DELETE FROM backup_tasks WHERE id = ?1", [id])?;
    Ok(())
}

/// The orb as it is, if it is at rest at its agent and nothing wants it. Not if the store knows of
/// something later: a record of what an old database has would become the store's last word.
fn resting(c: &Connection, id: OrbId) -> Result<Option<OrbRecord>> {
    let Some(orb) = store::get_orb(c, id)?.filter(|o| at_rest(&o.observation.state)) else {
        return Ok(None);
    };
    let busy = store::open_command(c, id)?.is_some()
        || store::is_tombstoned(c, id)?
        || later_than(c, &orb)?.is_some();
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
                _ = tokio::time::sleep(crate::wait(COUNT)) => {}
                _ = self.shutdown.cancelled() => return,
            }
            let read = self
                .db
                .call(|c| Ok((store::live_orbs_created(c)?, last_backups(c)?)));
            let Ok((orbs, rows)) = read.await else {
                continue;
            };
            let (_, n) = self.backups_of(b, &orbs, &rows);
            for (what, n) in [
                ("current", n.current),
                ("resting", n.resting),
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
            metrics::gauge!("orbd_backup_stored_bytes").set(n.stored_bytes as f64);
        }
    }

    async fn keep_backing_up(&self, b: &Backups) {
        while self.open_store(b).await {
            crate::crash_point!("coordinator::backup::opened");
            let mut compared: Option<Instant> = None;
            let mut clearing = match clear::Clearing::begin(b, &self.db).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "what nothing in the store needs is found out anew");
                    clear::Clearing::default()
                }
            };
            while b.is_open() {
                tokio::select! {
                    _ = tokio::time::sleep(crate::wait(TICK)) => {}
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
                if problem.is_none() {
                    let r = self.clear(b, &mut clearing).await;
                    let why = r.err().map(|e| format!("{e:#}"));
                    if let Some(e) = &why {
                        tracing::warn!(error = %e, "the store is not cleared");
                        clearing.give_up();
                    }
                    if clearing.is_done() || why.is_some() {
                        b.now().not_cleared = why;
                    }
                }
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
        let mut wait = crate::wait(Duration::from_secs(5));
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
                // One that came meanwhile.
                if let Some(ask) = b.now().use_bucket.take() {
                    let _ = ask.send(Ok(()));
                }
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
            b.failed(&t.orb, why, self.session_of(&t.agent));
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
        if t.makes_way && (session != t.session || silent) {
            return self.end_task(b, t, Some("")).await; // it may not know of it, or have said so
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
        let hurry = b.now().early.flushes(&t.orb, t.too_old);
        let order = pb::BackupOrder {
            hurry,
            task_id: t.id.clone(),
            controller_epoch: self.controller_epoch,
            orb: Some(orb),
            generation: t.orb.last_issued_generation,
            store: Some((&b.access(&t.scope, &t.key)).into()),
            base: t
                .base
                .as_ref()
                .map(|r| serde_json::to_string(r).expect("serializes"))
                .unwrap_or_default(),
            bad_packs: t.bad.clone(),
            memory: t.memory.as_ref().map(|m| pb::MemoryTask {
                task_id: m.task.clone(),
                key: m.key.to_vec(),
            }),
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
        {
            let now = b.now();
            if now.tasks.len() >= AT_ONCE && now.early.urgent.is_empty() {
                return Ok(());
            }
        }
        let (now_ms, pace) = (unix_ms_now(), b.pace);
        let keeps = {
            let st = self.lock();
            let keep = |s: &AgentSlot| s.hello.as_ref().is_some_and(|h| h.keeps_sleeps);
            let agents = st.agents.iter().filter(|(_, s)| keep(s));
            agents.map(|(id, _)| id.to_string()).collect()
        };
        let early = {
            let mut now = b.now();
            now.early.keeps = keeps;
            now.early.clone()
        };
        let first = early.clone();
        let (mut due, unstored): (Vec<(OrbRecord, bool)>, HashMap<OrbId, u64>) = self
            .db
            .call(move |c| {
                let last = last_backups(c)?;
                let (mut due, mut unstored) = (Vec::new(), HashMap::new());
                for (orb, created_ms, _) in store::live_orbs_created(c)? {
                    let last = last.get(&orb.id);
                    if last.is_some_and(|r| r.is_current(&orb)) {
                        continue;
                    }
                    unstored.insert(orb.id, orb.last_issued_generation);
                    let saved = Saved::new(last, created_ms, now_ms);
                    if early.due_ms(&orb, pace, saved, now_ms) > now_ms {
                        continue;
                    }
                    let too_old = pace.too_old(saved, now_ms);
                    if let Some(orb) = resting(c, orb.id)? {
                        for location in sources(c, &orb, last)? {
                            let orb = OrbRecord {
                                location,
                                ..orb.clone()
                            };
                            due.push((orb, too_old));
                        }
                    }
                }
                Ok((due, unstored))
            })
            .await?;
        {
            let (st, mut now) = (self.lock(), b.now());
            now.held.retain(|_, (_, until, _)| *until > Instant::now());
            // One may have been used since that was read.
            let is =
                |id: &OrbId, generation: u64| unstored.get(id).is_some_and(|g| *g <= generation);
            (now.early.urgent).retain(|id, u| is(id, u.generation));
            now.failed.retain(|id, f| is(id, f.generation));
            let waits = |o: &OrbRecord, too_old| {
                let f = now.failure(o).filter(|f| f.until > Instant::now());
                let agent = st.agents.get(&AgentId::new(host(&o.location)));
                let session = agent.and_then(|s| s.session.as_ref()).map(|s| s.id);
                let held = now.held.get(&o.id).is_some_and(|(generation, _, by)| {
                    *generation == o.last_issued_generation && *by == session
                });
                held && !first.flushes(o, too_old)
                    || f.is_some_and(|f| f.why.is_empty() || f.session == session)
            };
            due.retain(|(o, too_old)| obstacle(&st, o).is_none() && !waits(o, *too_old));
        }
        {
            // Then those that just fell asleep: the others waited longer than anyone will notice.
            let now = b.now();
            due.sort_by_key(|(o, too_old)| {
                let since = o.observation.observed_at_unix_ms;
                let later = since < now.opened_ms || now.failure(o).is_some();
                (Reverse(first.rank(o)), !too_old, later, since)
            });
        }
        for (orb, too_old) in due {
            let Location::Fleet { agent_id, .. } = orb.location.clone() else {
                continue; // never: see `obstacle`
            };
            // Something waits for it: one on its agent that has more time makes way. Its agent
            // stops that as it gets the next, and has what it has sent recorded.
            let rank = first.rank(&orb);
            {
                let mut now = b.now();
                let Now { tasks, early, .. } = &mut *now;
                let under_way = tasks.iter().filter(|t| !t.makes_way).count();
                if under_way >= AT_ONCE && rank == 0 || tasks.iter().any(|t| t.orb.id == orb.id) {
                    continue;
                }
                let mut of_agent = tasks.iter_mut().filter(|t| t.agent == agent_id);
                if let Some(t) = of_agent.find(|t| !t.makes_way) {
                    if early.rank(&t.orb) >= rank {
                        continue;
                    }
                    tracing::info!(orb = %t.orb.id, waits = %orb.id, "a backup makes way for one that is waited for");
                    t.makes_way = true;
                }
            }
            self.start_backup(b, orb, agent_id, too_old).await?;
        }
        Ok(())
    }

    async fn start_backup(
        &self,
        b: &Backups,
        orb: OrbRecord,
        agent_id: AgentId,
        too_old: bool,
    ) -> Result<()> {
        let ExecutionTarget::Fleet { runtime } = orb.spec.template.target else {
            return Ok(()); // never: see `obstacle`
        };
        let (boot, host) = {
            let st = self.lock();
            let Some(hello) = st.agents.get(&agent_id).and_then(|s| s.hello.as_ref()) else {
                return Ok(());
            };
            let kind = pb::RuntimeKind::from(runtime) as i32;
            let info = hello.runtimes.iter().find(|r| r.kind == kind);
            let Some(host) = info.and_then(super::store_host) else {
                return Ok(());
            };
            (hello.boot_id.clone(), host)
        };
        let id = orb.id;
        b.owns().await?;
        let by = Some(agent_id.clone());
        let last = self.db.call(last_record(id, false, by)).await?;
        let (mut key, mut base, mut bad) = (crypto::Key::from(crypto::random()?), None, vec![]);
        let last = match last {
            Some((row, sealed)) => b.read_record(&self.db, &row.name, &sealed).await?,
            None => None,
        };
        if let Some(r) = last {
            let missing = b.missing(&r.scope, r.disk()).await?;
            b.mark_bad(&self.db, id, missing).await?;
            let known: HashSet<String> = self
                .db
                .call(|c| {
                    let mut st = c.prepare("SELECT name FROM bad_objects")?;
                    let names = st.query_map([], |r| r.get(0))?;
                    Ok(names.collect::<rusqlite::Result<_>>()?)
                })
                .await?;
            let packs = r
                .disk()
                .packs
                .iter()
                .filter(|p| known.contains(&p.name(&r.scope)));
            bad = packs.map(|p| hex::encode(p.id)).collect();
            key = r.key.clone();
            base = Some(r.disk().manifest.clone()).filter(|m| !known.contains(&m.name(&r.scope)));
        }
        let asleep = matches!(
            orb.observation.state,
            OrbState::Known {
                state: StableOrbState::Sleeping { .. }
            }
        );
        let memory = match asleep {
            true => Some(Memory {
                task: hex::encode(crypto::random::<16>()?),
                key: crypto::Key::from(crypto::random()?),
                stored: None,
            }),
            false => None,
        };
        let t = Task {
            id: hex::encode(crypto::random::<16>()?),
            memory,
            scope: format!("orb-{id}"),
            agent: agent_id,
            boot,
            needs: host.needs,
            memory_needs: host.memory,
            orb,
            key,
            base,
            bad,
            began_ms: unix_ms_now(),
            too_old,
            session: None,
            heard: Some(Instant::now()),
            trouble: None,
            makes_way: false,
        };
        let sealed = crypto::seal_record(b.master()?, &t.id, &serde_json::to_vec(&t)?)?;
        let tid = t.id.clone();
        let memory = match &t.memory {
            Some(m) => Some((m.task.clone(), b.seal_memory(m)?)),
            None => None,
        };
        self.db
            .call(move |c| put_task(c, &tid, sealed, id, memory))
            .await?;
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

    /// Signs one request of `agent`, for its backup, its restore or its check of a backup.
    pub(super) async fn sign_object(
        &self,
        agent: &AgentId,
        r: pb::SignObjectRequest,
    ) -> Result<pb::SignedRequest, Status> {
        let b = self.store_open()?;
        let no = |m: &str| Err(Status::permission_denied(format!("{}: {m}", r.name)));
        let signer = &b.remote.signer;
        let digests = |d: &pb::ObjectDigests| {
            let (len, md5, sha256) = (d.length, d.md5[..].try_into(), d.sha256[..].try_into());
            let (Ok(md5), Ok(sha256)) = (md5, sha256) else {
                return None;
            };
            (len <= MAX_OBJECT).then_some(Digests { len, md5, sha256 })
        };
        let of_snapshot = b.snapshot_leave(agent, &r);
        let its = match b.checking(agent, &r.id) {
            _ if of_snapshot.is_some() => None,
            Some(scope) => Some(object(&r.name, &scope?).is_some()),
            // Tasks have no dashes in their ids, fetches do.
            None if r.id.contains('-') => {
                let gets = r.trouble.is_empty();
                Some(self.may_read(b, agent, &r.id, gets, &r.name).await?)
            }
            None => None,
        };
        let signed = if let Some(its) = of_snapshot {
            match (&r.store, r.store.as_ref().and_then(digests)) {
                (None, _) if its => signer.get(&r.name).await,
                (Some(_), Some(d)) if its => {
                    b.let_fetches_pass(None).await;
                    signer.put(&r.name, &d).await
                }
                _ => return no("not for this snapshot"),
            }
        } else if let Some(its) = its {
            if r.store.is_some() || !its {
                return no("not part of the backup");
            }
            signer.get(&r.name).await
        } else {
            let t = b.task_of(agent, &r.id)?;
            if let Some(t) = b.now().tasks.iter_mut().find(|n| n.id == t.id) {
                let why = Some(r.trouble).filter(|w| !w.is_empty());
                let since = t.trouble.take().map_or_else(Instant::now, |(_, at)| at);
                t.trouble = why.map(|w| (w.chars().take(500).collect(), since));
            }
            let memory = t.memory.as_ref().map(|m| m.task.as_str());
            let own = object(&r.name, &t.scope)
                .is_some_and(|(task, _)| task == t.id || Some(task) == memory);
            match &r.store {
                Some(d) => {
                    let Some(d) = digests(d).filter(|_| own) else {
                        return no("not for this backup, or too large");
                    };
                    b.let_fetches_pass(Some(&t.orb)).await;
                    signer.put(&r.name, &d).await
                }
                // What it stored it reads back.
                None if own || t.base.is_some_and(|m| m.name(&t.scope) == r.name) => {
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

    /// Whether `agent`, by the trip `id`, may read the object `name`. `gets`: what it asked for
    /// before, it got.
    async fn may_read(
        &self,
        b: &Backups,
        agent: &AgentId,
        id: &str,
        gets: bool,
        name: &str,
    ) -> Result<bool, Status> {
        let (id, orb, v) = self.trip(agent, id).await?;
        if gets {
            let mut now = b.now();
            let (n, got) = now.restores.entry(id).or_insert((0, Instant::now()));
            (*n, *got) = (*n + 1, Instant::now());
        }
        self.of_trip(b, id, orb, &v, name).await.map_err(fine)
    }

    /// The trip `id` of `agent`: which orb it fetches, and as which version.
    async fn trip(
        &self,
        agent: &AgentId,
        id: &str,
    ) -> Result<(FetchId, OrbId, OrbVersion), Status> {
        let over = || Status::failed_precondition("the agent is not to fetch this now");
        let id = FetchId::parse(id).map_err(|_| over())?;
        let a = agent.to_string();
        let t = self
            .db
            .call(move |c| crate::coordinator::trip(c, id, &a))
            .await
            .map_err(fine)?;
        let (orb, v) = t.ok_or_else(over)?;
        Ok((id, orb, v))
    }

    /// Whether the object `name` is of the version of the orb that a trip fetches: its disk, or
    /// the memory it slept with.
    async fn of_trip(
        &self,
        b: &Backups,
        id: FetchId,
        orb: OrbId,
        version: &OrbVersion,
        name: &str,
    ) -> Result<bool> {
        let known = b.now().trips.get(&id).cloned();
        let names = match known {
            Some(n) => n,
            None => {
                let r = b.stored(&self.db, orb, version).await?.record;
                let n: HashSet<String> = r.objects().map(|(n, _)| n).collect();
                let n = Arc::new(n);
                b.now().trips.insert(id, n.clone());
                n
            }
        };
        Ok(names.contains(name))
    }

    pub(super) async fn save_backup(
        &self,
        agent: &AgentId,
        r: pb::SaveBackupRequest,
    ) -> Result<pb::SaveBackupResponse, Status> {
        let b = self.store_open()?;
        let _one = b.saving.lock().await;
        let say = |v: Option<OrbVersion>| pb::SaveBackupResponse {
            version: v.map(|v| v.0).unwrap_or_default(),
        };
        let bad = |e: serde_json::Error| Status::invalid_argument(e.to_string());
        let manifest: Ref = serde_json::from_str(&r.manifest).map_err(bad)?;
        let memory: Option<Ref> = match r.memory.is_empty() {
            true => None,
            false => Some(serde_json::from_str(&r.memory).map_err(bad)?),
        };
        let id = hex::encode(manifest.id);
        let ending = format!("-{id}-{}", if r.complete { "full" } else { "part" });
        let (like, by) = (format!("%{ending}"), self.location(agent));
        // It was, and the answer got lost, or this process ended before it was all written down.
        let done: Option<(Row, bool)> = self
            .db
            .call(move |c| {
                let sql = format!("SELECT {ROW} FROM backups WHERE name LIKE ?1");
                let Some(r) = c.query_row(&sql, [like], row).optional()? else {
                    return Ok(None);
                };
                let settled = store::get_orb(c, r.orb)?.is_some_and(|o| r.is_current(&o));
                if settled {
                    // An agent that was not answered has said since that it has no copy.
                    crate::coordinator::add_copy(c, r.orb, &by, &r.version)?;
                }
                Ok(Some((r, settled)))
            })
            .await
            .map_err(fine)?;
        let t = match (b.task_of(agent, &r.task_id), &done) {
            (Ok(t), Some((r, true))) => {
                self.end_task(b, &t, None).await.map_err(fine)?;
                return Ok(say(Some(r.version.clone())));
            }
            (Err(_), Some((r, settled))) => {
                return Ok(say(settled.then(|| r.version.clone())));
            }
            (t, _) => t?,
        };
        let not_its =
            |m: &Ref, task: &str| hex::encode(m.task) != task || !Manifest::plausible(m.bytes);
        let memory = match (memory, t.memory.clone()) {
            (None, _) => None,
            (Some(m), Some(of)) if r.complete && !not_its(&m, &of.task) => Some(Memory {
                stored: Some(m),
                ..of
            }),
            _ => return Err(Status::invalid_argument("not this backup's memory")),
        };
        // All of it got there.
        if let Some(n) = b.now().tasks.iter_mut().find(|n| n.id == t.id) {
            n.trouble = None;
        }
        if not_its(&manifest, &t.id) {
            return Err(Status::invalid_argument("not this backup's manifest"));
        }
        let (orb, at, complete) = (t.orb.id, self.location(agent), r.complete);
        let generation = t.orb.last_issued_generation;
        let (settling, by) = (b.settling(orb), agent.to_string());
        let fits = self
            .db
            .call(move |c| {
                // A record would say that the orb is on this agent.
                let leaves = "SELECT 1 FROM places WHERE orb_id = ?1 AND agent IS NOT ?2";
                if settling && c.prepare(leaves)?.exists([orb.to_string(), by])? {
                    return Ok(false);
                }
                Ok(match complete {
                    // What it read is this orb as it is.
                    true => resting_at(c, orb, &at)?
                        .is_some_and(|o| o.last_issued_generation == generation),
                    false => match store::get_orb(c, orb)? {
                        Some(o) if o.location == at || o.location.stored().is_some() => {
                            later_than(c, &o)?.is_none()
                        }
                        _ => false,
                    },
                })
            })
            .await
            .map_err(fine)?;
        if !fits {
            return Err(Status::failed_precondition(
                "the orb was used, or moved, meanwhile",
            ));
        }
        let read = b.read_back(&t, &t.key, &manifest, r.complete).await?;
        let mut kept = None;
        let mut memory_packs = Vec::new();
        if let Some(m) = &memory {
            let stored = m.stored.as_ref().expect("just set");
            memory_packs = b.read_back(&t, &m.key, stored, true).await?.packs;
            kept = Some((m.task.clone(), b.seal_memory(m).map_err(fine)?));
        }
        let at = self.location(agent);
        let pool = self.lock().agents.get(agent).and_then(AgentSlot::pool);
        if let Some((row, _)) = done {
            // Recorded in the store, but this process ended before it was here.
            let version = row.version.clone();
            let is = self
                .db
                .call(move |c| {
                    let tx = c.transaction()?;
                    if let Some((task, sealed)) = kept {
                        keep_memory(&tx, &task, &row.name, &sealed)?;
                    }
                    let is = complete && settle(&tx, orb, &at, generation, row.version, pool)?;
                    tx.commit()?;
                    Ok(is)
                })
                .await
                .map_err(fine)?;
            if complete {
                self.end_task(b, &t, None).await.map_err(fine)?;
            }
            return Ok(say(is.then_some(version)));
        }
        let disk = StoredDisk {
            name: "disk.raw".into(),
            manifest,
            used_bytes: (read.entries.len() * orbd_store::CHUNK) as u64,
            packs: read.packs,
            size: read.disk_size,
        };
        // What a restore of it is allowed to write.
        let most = max_disk(t.orb.spec.template.resources).min(orbd_store::MAX_DISK);
        let whole = disk.size.next_multiple_of(orbd_store::CHUNK as u64);
        if disk.size > most || disk.used_bytes > whole {
            return Err(Status::invalid_argument(
                "larger than the orb's disk may be",
            ));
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
            needs: t.needs.clone(),
            disks: vec![disk],
            memory: memory.and_then(|m| m.stored).map(|manifest| StoredMemory {
                manifest,
                packs: memory_packs,
                needs: t.memory_needs.clone(),
            }),
            orb: t.orb.clone(),
        };
        let name = format!("{prefix}{seq:012}{ending}");
        let save = async {
            let plain = zeroize::Zeroizing::new(serde_json::to_vec(&record)?);
            let sealed = crypto::seal_record(b.master()?, &name, &plain)?;
            b.remote.put(&name, sealed.clone().into()).await?;
            crate::crash_point!("coordinator::backup::recorded");
            let (used, version) = (record.disk().used_bytes, record.orb_version());
            let v = version.clone();
            let is = self
                .db
                .call(move |c| {
                    let tx = c.transaction()?;
                    if let Some((task, sealed)) = &kept {
                        keep_memory(&tx, task, &name, sealed)?;
                    }
                    remember(&tx, &name, seq, &record, &sealed)?;
                    let is = complete && settle(&tx, orb, &at, generation, v, pool)?;
                    tx.commit()?;
                    Ok(is)
                })
                .await?;
            crate::crash_point!("coordinator::backup::saved");
            anyhow::Ok((used, version, is))
        };
        let (used, version, is) = save.await.map_err(fine)?;
        metrics::counter!("orbd_backups_total", "kind" => if complete { "full" } else { "part" })
            .increment(1);
        if complete {
            tracing::info!(%orb, %agent, %version, used_bytes = used, secs = unix_ms_now().saturating_sub(t.began_ms) / 1000, "orb backed up");
            b.now().failed.remove(&orb);
            self.end_task(b, &t, None).await.map_err(fine)?;
        }
        Ok(say(is.then_some(version)))
    }

    pub(super) async fn end_backup(
        &self,
        agent: &AgentId,
        r: pb::EndBackupRequest,
    ) -> Result<(), Status> {
        let b = self.store_open()?;
        if let Ok(t) = b.task_of(agent, &r.task_id) {
            if r.held_secs > 0 {
                let until = Instant::now() + Duration::from_secs(r.held_secs.into());
                let held = (t.orb.last_issued_generation, until, self.session_of(agent));
                {
                    let mut now = b.now();
                    if !now.early.flushes(&t.orb, t.too_old) {
                        now.held.insert(t.orb.id, held);
                    }
                }
                return self.end_task(b, &t, None).await.map_err(fine);
            }
            let why: String = r.error.chars().take(500).collect();
            self.end_task(b, &t, Some(&why)).await.map_err(fine)?;
        }
        Ok(())
    }

    /// Why each of `orbs`, with when it was created, that has no current backup has none, and how
    /// many are how.
    fn backups_of(
        &self,
        b: &Backups,
        orbs: &[(OrbRecord, u64, bool)],
        rows: &HashMap<OrbId, Row>,
    ) -> (HashMap<OrbId, String>, pb::BackupStatus) {
        let mut out = HashMap::new();
        let mut n = b.status();
        let (st, now, now_ms) = (self.lock(), b.now(), unix_ms_now());
        for (o, created_ms, _) in orbs {
            // Boat keeps its own disks: nothing is missing.
            if let Location::External { .. } = o.location {
                continue;
            }
            // Nor where a host does without the store: its orbs stay on it, by choice or for
            // now.
            if let Location::Fleet { agent_id, .. } = &o.location
                && let Some(s) = st.agents.get(agent_id)
                && !s.no_store().is_empty()
            {
                continue;
            }
            if rows.get(&o.id).is_some_and(|r| r.is_current(o)) {
                n.current += 1;
                continue;
            }
            let saved = Saved::new(rows.get(&o.id), *created_ms, now_ms);
            let due_ms = now.early.due_ms(o, b.pace, saved, now_ms);
            let task = now.tasks.iter().find(|t| t.orb.id == o.id);
            let failed = now.failure(o).filter(|f| !f.why.is_empty());
            let trouble = task.and_then(|t| t.trouble.as_ref());
            let lasts = |t: &&(String, Instant)| t.1.elapsed() >= crate::wait(TROUBLE);
            let trouble = trouble.filter(lasts);
            let (count, why) = if !store::has_disk(o) {
                continue;
            } else if o.location.stored().is_some() && task.is_none() && failed.is_none() {
                let w = match rows.get(&o.id) {
                    Some(r) if r.used_ms.is_some() || r.damaged_ms.is_none() => {
                        "it was used after it was stored, which this coordinator does not know of"
                    }
                    _ => {
                        "the store has lost some of it: it is stored again once an agent with a \
                         copy is there"
                    }
                };
                (&mut n.failing, w.into())
            } else if o.location.stored().is_none()
                && let Some(w) = obstacle(&st, o)
            {
                (&mut n.not_covered, w)
            } else if !at_rest(&o.observation.state) {
                let w = "it is running; only orbs at rest are backed up";
                (&mut n.running, w.into())
            } else if task.is_none() && failed.is_none() && due_ms > now_ms {
                let min = |ms: u64| ms.div_ceil(60_000);
                let all = min(due_ms - o.observation.observed_at_unix_ms);
                let left = min(due_ms - now_ms);
                let w = format!(
                    "waiting: it is stored once it has been at rest for {all} min, in {left} min"
                );
                (&mut n.resting, w)
            } else {
                n.waiting_since_unix_ms = match n.waiting_since_unix_ms {
                    0 => due_ms,
                    first => first.min(due_ms),
                };
                match (trouble, failed) {
                    (Some((w, _)), _) => {
                        let on = &task.expect("has trouble").agent;
                        (&mut n.failing, format!("failing now, on {on}: {w}"))
                    }
                    (_, Some(f)) => (&mut n.failing, format!("the last try failed: {}", f.why)),
                    _ if task.is_some() => (&mut n.waiting, "waiting: it is under way".into()),
                    _ if now.held.contains_key(&o.id)
                        && !now.early.flushes(o, b.pace.too_old(saved, now_ms)) =>
                    {
                        let w = "waiting: it sleeps in RAM, and is stored once it is on disk";
                        (&mut n.waiting, w.into())
                    }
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
    /// Why the store cannot be used, if so.
    pub fn problem(&self) -> Option<String> {
        self.get()?.now().unusable()
    }
    /// `orb`, at rest on its agent, is to be stored as it is now, or once the store is open. Why it
    /// cannot be, if so, also if that failed since it was first asked for. Over with its next command.
    pub fn hurry(&self, orb: &OrbRecord) -> Option<String> {
        let b = self.get()?;
        if let Some(why) = obstacle(&self.0.lock(), orb) {
            return Some(why);
        }
        let mut now = b.now();
        if let Some(why) = &now.problem {
            return Some(why.clone());
        }
        if !now.early.is_urgent(orb) {
            let u = Urgent {
                generation: orb.last_issued_generation,
                since_ms: unix_ms_now(),
                starts: false,
            };
            now.early.urgent.insert(orb.id, u);
            now.held.remove(&orb.id);
            // Tried anew, and why it failed before says nothing of that. But never at once: who asks
            // again and again would have it fail again and again.
            if let Some(f) = now.failed.get_mut(&orb.id) {
                f.why.clear();
                f.until = f.until.min(f.at + AWAITED);
                if f.until <= Instant::now() {
                    now.failed.remove(&orb.id);
                }
            }
        }
        let f = now.failure(orb).filter(|f| !f.why.is_empty());
        f.map(|f| f.why.clone())
    }
    /// The same for a start that waits for it, which goes before drains and moves: how far that is,
    /// or why it is not to wait. That is also that the store does nothing for a while, of what
    /// this coordinator asks it, or for this orb or another that is stored before it. Then its
    /// backup goes on, but makes way for others that are waited for.
    pub fn want(&self, orb: &OrbRecord) -> Result<&'static str, String> {
        let how = self.wanted(orb);
        if how.is_err() {
            self.no_hurry(orb.id);
        }
        how
    }
    fn wanted(&self, orb: &OrbRecord) -> Result<&'static str, String> {
        if let Some(why) = self.hurry(orb) {
            return Err(why);
        }
        let Some(b) = self.get() else {
            return Err("there is no store".into());
        };
        let (mut now, at) = (b.now(), host(&orb.location));
        if let Some(u) = now.early.urgent.get_mut(&orb.id) {
            u.starts = true;
        }
        let own = now.tasks.iter().find(|t| t.orb.id == orb.id);
        // None begins before this coordinator's own requests are done. Of one that did, its agent
        // says how it gets on.
        let silent = b.remote.silent().filter(|t| *t >= crate::wait(TROUBLE));
        if let (None, Some(t)) = (own, silent) {
            return Err(format!(
                "the store is slow or does not answer: it has done nothing for {} s",
                t.as_secs()
            ));
        }
        // One that no start waits for makes way.
        let mut first = (now.tasks.iter()).filter(|t| t.agent.as_str() == at);
        let first = first.find(|t| now.early.urgent(&t.orb).is_some_and(|u| u.starts));
        let trouble = own.or(first).and_then(|t| t.trouble.as_ref());
        match trouble.filter(|(_, since)| since.elapsed() >= crate::wait(TROUBLE)) {
            Some((why, _)) => Err(format!("its backup gets nowhere now: {why}")),
            None if own.is_some() => Ok("it is being stored"),
            None if first.is_some() => Ok("another orb there is stored first"),
            None => Ok("its turn comes next"),
        }
    }
    /// Whether it is being stored as it is now.
    pub fn is_storing(&self, orb: &OrbRecord) -> bool {
        let its = |t: &Task| {
            t.orb.id == orb.id && t.orb.last_issued_generation == orb.last_issued_generation
        };
        self.get().is_some_and(|b| b.now().tasks.iter().any(its))
    }
    /// The store is still being opened, and nothing has failed.
    pub fn is_opening(&self) -> bool {
        self.get()
            .is_some_and(|b| !b.is_open() && b.now().problem.is_none())
    }
    pub fn no_hurry(&self, orb: OrbId) {
        if let Some(b) = self.get() {
            b.now().early.urgent.remove(&orb);
        }
    }
    /// An orb that needs `bytes` on the disk of `agent` was refused for want of them.
    pub fn lacks_room(&self, agent: String, bytes: u64) {
        if let Some(b) = self.get() {
            let mut now = b.now();
            let of = now.lacked.entry(agent).or_default();
            of.insert(bytes, Instant::now());
        }
    }
    /// The most that was of late, of what its disk could hold at all.
    pub fn lacked(&self, agent: &str, limit: u64) -> u64 {
        let Some(b) = self.get() else { return 0 };
        let mut now = b.now();
        now.lacked.retain(|_, of| {
            of.retain(|_, at| at.elapsed() < ROOM);
            !of.is_empty()
        });
        let of = now.lacked.get(agent);
        let all = of.into_iter().flat_map(|of| of.keys().copied());
        all.filter(|n| *n <= limit).max().unwrap_or(0)
    }
    /// The disks of these agents are to get room: what is at rest there is stored soon, or at once
    /// (true), and can go then.
    pub fn make_room(&self, agents: HashSet<(String, bool)>) {
        let Some(b) = self.get() else { return };
        let full = &mut b.now().early.full;
        full.retain(|a, _| agents.contains(a));
        for agent in agents {
            full.entry(agent).or_insert_with_key(|(agent, now)| {
                tracing::info!(%agent, refused = now, "its disk is nearly full: orbs at rest there are stored early, so that they can go");
                unix_ms_now()
            });
        }
    }
    /// Whether the hosts are about to be put to sleep.
    pub fn idle(&self, idle: bool) {
        if let Some(b) = self.get() {
            let since = &mut b.now().early.idle;
            *since = idle.then(|| since.unwrap_or_else(unix_ms_now));
        }
    }
    /// See [`Backups::stored`].
    pub async fn stored(&self, orb: OrbId, v: &OrbVersion) -> Result<Stored> {
        let b = self.get().context("no backup store is configured")?;
        if b.master.get().is_none() {
            let why = b.now().unusable().unwrap_or_default();
            bail!("it is not open: {why}");
        }
        b.stored(&self.0.db, orb, v).await
    }

    /// How long hosts keep their copies of orbs that are in the store.
    pub fn keep_copy(&self) -> Duration {
        self.get().map_or(Duration::MAX, |b| b.keep_copy)
    }
    /// Copies that should have gone are still there: how many, and why the first is.
    pub fn copies_stay(&self, n: usize, why: Option<String>) {
        if let Some(b) = self.get() {
            b.now().copies_stay = (n, why.unwrap_or_default());
        }
    }
    /// See [`Backups::prove`].
    pub async fn prove(&self, orb: &OrbRecord) -> Result<()> {
        let b = self.get().filter(|b| b.is_open());
        let b = b.context("the store is not open")?;
        b.prove(&self.0.db, orb).await
    }
    /// Whether the store has nothing but records of `orb`, by its last listing.
    pub fn is_empty(&self, orb: OrbId) -> bool {
        self.get().is_some_and(|b| b.now().empty.contains(&orb))
    }
    /// Whether the store has a record of `orb` that cannot be read.
    pub fn unreadable(&self, orb: OrbId) -> bool {
        self.get().is_some_and(|b| b.unreadable(orb))
    }

    /// What a host needs to fetch it; `orb` as it is now, and the room it needs to wake.
    pub fn fetch(
        &self,
        id: FetchId,
        s: &Stored,
        memory: bool,
        orb: &OrbRecord,
        spare: u64,
    ) -> Fetch {
        let memory = match (&s.memory, &s.key) {
            (Some(m), Some(k)) if memory => Some((m.manifest.clone(), k.clone())),
            _ => None,
        };
        let checkpoint = match &orb.observation.state {
            OrbState::Known {
                state: StableOrbState::Sleeping { checkpoint },
            } if memory.is_some() => Some(checkpoint.clone()),
            _ => None,
        };
        let generation = orb.last_issued_generation;
        Fetch {
            id,
            generation,
            next_checkpoint: checkpoint
                .as_ref()
                .map_or(0, |c| c.generation)
                .max(generation)
                + 1,
            bytes: s.bytes(memory.is_some()),
            checkpoint,
            spare,
            from: Box::new(RestoreSource {
                store: s.access.clone(),
                manifest: s.record.disk().manifest.clone(),
                memory,
            }),
        }
    }

    /// How many objects the host of a trip has asked for, and when it did last, both only while it
    /// gets them.
    pub fn progress(&self, id: FetchId) -> (u64, Option<Instant>) {
        let of_it = self.get().and_then(|b| b.now().restores.get(&id).copied());
        of_it.map_or((0, None), |(n, got)| (n, Some(got)))
    }

    /// The trip is over.
    pub fn fetched(&self, id: FetchId) {
        if let Some(b) = self.get() {
            let mut now = b.now();
            now.trips.remove(&id);
            now.restores.remove(&id);
        }
    }

    /// Why each of `orbs` that has no current backup has none, and how all backups are.
    pub fn status(
        &self,
        orbs: &[(OrbRecord, u64, bool)],
        rows: &HashMap<OrbId, Row>,
    ) -> (HashMap<OrbId, String>, Option<pb::BackupStatus>) {
        let Some(b) = self.get() else {
            return Default::default();
        };
        let (why, mut n) = self.0.backups_of(b, orbs, rows);
        let bad = (rows.values()).filter(|r| r.damaged_ms.is_some() && r.deleted_ms.is_none());
        n.damaged = bad.map(|r| r.amp_orb_id.clone()).collect();
        n.damaged.sort();
        (why, Some(n))
    }
    /// Orbs that were used, and not stored since, for twice as long as they may be by
    /// `backup.at_least_every_secs`, by their Amp ids, and how long that is. Also those that run.
    pub async fn overdue(
        &self,
        orbs: &[(OrbRecord, u64, bool)],
        rows: &HashMap<OrbId, Row>,
    ) -> Result<(Vec<String>, Duration)> {
        let most = self
            .get()
            .and_then(|b| b.pace.every)
            .map(|e| e.saturating_mul(2));
        let (Some(b), Some(most)) = (self.get().filter(|b| b.is_open()), most) else {
            return Ok(Default::default());
        };
        let (now_ms, opened_ms) = (unix_ms_now(), b.now().opened_ms);
        if now_ms.saturating_sub(opened_ms) < caught_up().as_millis() as u64 {
            return Ok(Default::default());
        }
        let before = now_ms.saturating_sub(most.as_millis().try_into().unwrap_or(u64::MAX));
        let started = self.0.db.call(move |c| store::last_starts(c, before));
        let started = started.await?;
        let st = self.0.lock();
        let late = orbs.iter().filter(|(o, created_ms, deleting)| {
            let (Location::Fleet { agent_id, .. }, ExecutionTarget::Fleet { runtime }) =
                (&o.location, &o.spec.template.target)
            else {
                return false;
            };
            // Also one that is away now.
            let kind = pb::RuntimeKind::from(*runtime) as i32;
            let hello = st.agents.get(agent_id).and_then(|s| s.hello.as_ref());
            let info = hello.and_then(|h| h.runtimes.iter().find(|r| r.kind == kind));
            let stores = info.and_then(super::store_host).is_some();
            let used = match rows.get(&o.id) {
                // That one is said already.
                Some(r) if r.damaged_ms.is_some() => false,
                Some(r) => started.get(&o.id).is_some_and(|g| *g > r.counts_from()),
                None => *created_ms <= before,
            };
            used && stores && !deleting && store::has_disk(o)
        });
        let mut late: Vec<String> = late
            .map(|(o, ..)| o.identity.amp_orb_id.to_string())
            .collect();
        late.sort();
        Ok((late, most))
    }
    /// Whether `orb` can go to another host now, by way of the store.
    pub fn can_move(&self, orb: &OrbRecord) -> bool {
        self.open().is_ok()
            && (orb.location.stored().is_some() || obstacle(&self.0.lock(), orb).is_none())
    }
    fn open(&self) -> Result<&Backups, Status> {
        let b = self
            .get()
            .ok_or_else(|| Status::failed_precondition("no backup store is configured"))?;
        if !b.is_open() {
            let why = b.now().unusable().unwrap_or_default();
            return Err(Status::unavailable(format!("the store is not open: {why}")));
        }
        Ok(b)
    }
    /// Whether the store has a later record of the orb than `row`, which cannot be read.
    pub fn later_unreadable(&self, row: &Row) -> bool {
        self.get().is_some_and(|b| b.later_unreadable(row))
    }
    /// What the store has of `orb` that is later than what this database has.
    pub async fn later(&self, orb: &OrbRecord) -> Result<Option<String>> {
        let orb = orb.clone();
        let stored = orb.location.stored().is_some();
        let (row, why) = self
            .0
            .db
            .call(move |c| Ok((last_backups(c)?.remove(&orb.id), later_than(c, &orb)?)))
            .await?;
        let unreadable = || {
            let r = row.filter(|r| stored && self.later_unreadable(r));
            r.map(|_| "a later record of it, which cannot be read".into())
        };
        Ok(why.or_else(unreadable))
    }
    /// Reads the last whole backup of `orb` back, on the agent `on`, or if none is named on `own`
    /// or another.
    pub async fn check(
        &self,
        orb: OrbId,
        on: Option<AgentId>,
        own: AgentId,
    ) -> Result<Checked, Status> {
        self.open()?;
        self.0.check_backup(orb, on, own).await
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
        // Opened just before that, it may not look again.
        if self.open().is_ok() {
            return Ok(b.key_file.display().to_string());
        }
        match rx.await {
            Ok(Ok(())) => Ok(b.key_file.display().to_string()),
            Ok(Err(why)) => Err(Status::unavailable(why)),
            Err(_) => Err(Status::aborted("the coordinator stops")),
        }
    }
    /// Writes to the store that `orb` will be at `at`, after its command `generation`. To be kept until the database says so.
    pub async fn will_be(&self, orb: OrbId, generation: u64, at: At) -> Said {
        if !self.is_configured() {
            return Ok(Told::default());
        }
        let b = match self.open() {
            Ok(b) => b,
            Err(e) => {
                // An orb that never had a backup is not in the store.
                let none = self.0.db.call(move |c| {
                    let has = recorded(c)?.iter().any(|(o, ..)| *o == orb);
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
        let said = b.will_be(&self.0.db, orb, generation, at).await;
        said.map(|()| told).map_err(|e| cannot_say(&e))
    }
    /// Fails, and says why, while the store's records have not been read.
    pub fn read(&self) -> Result<(), Status> {
        self.open().map(|_| ())
    }
    /// Whether [`Self::find`] finds something to restore. Err: that cannot be told now.
    pub async fn restorable(&self, orb: OrbId) -> std::result::Result<bool, String> {
        let b = self.open().map_err(|s| s.message().to_owned())?;
        match b.find(&self.0.db, orb).await {
            Ok(found) => Ok(found.is_some()),
            Err(e) if e.is::<Lost>() => Ok(false),
            Err(e) => Err(format!("{e:#}")),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// How long an orb rests before it is stored, and who does not wait that long.
    #[test]
    fn what_is_stored_early() {
        let text = include_str!("testdata/record-1.json");
        let mut orb = Record::parse(text.as_bytes()).unwrap().orb;
        let (hour, now) = (Duration::from_secs(3600), 10_000_000_000_000);
        let state = orb.observation.state.clone();
        assert!(matches!(
            state.last_known(),
            StableOrbState::Sleeping { .. }
        ));
        orb.location = Location::Fleet {
            backend_id: crate::model::BackendId::new("fleet"),
            agent_id: AgentId::new("a"),
        };
        orb.observation.observed_at_unix_ms = now - 60_000;
        let day = Some(Duration::from_secs(24 * 3600));
        let saved = |at_ms| Saved {
            at_ms,
            damaged_ms: 0,
        };
        // In how many seconds it is due.
        let due = |e: &Early, orb: &OrbRecord, after| {
            let due = e.due_ms(orb, Pace { after, every: day }, saved(now), now);
            (due as i64 - now as i64) / 1000
        };
        let usual = Early::default();
        assert_eq!(due(&usual, &orb, hour), 3540);
        assert_eq!(due(&usual, &orb, Duration::ZERO), -60);

        // Its last whole backup shows it as it was so many minutes ago.
        let old = |minutes: u64, every, after| {
            let pace = Pace { after, every };
            let due = usual.due_ms(&orb, pace, saved(now - minutes * 60_000), now);
            (due as i64 - now as i64) / 1000
        };
        assert_eq!(old(23 * 60, day, hour), 3540);
        assert_eq!(old(23 * 60 + 50, day, hour), 600);
        assert_eq!(old(24 * 60, day, hour), 60);
        assert_eq!(old(72 * 60, day, hour), 60);
        // A longer time than a day does not change that.
        assert_eq!(old(24 * 60, day, hour * 100), 60);
        // Another limit, and none.
        let week = day.map(|d| d * 7);
        assert_eq!(old(3 * 24 * 60, week, hour), 3540);
        assert_eq!(old(7 * 24 * 60, week, hour), 60);
        assert_eq!(old(1000 * 24 * 60, None, hour), 3540);
        let too_old = |hours: u64, every| {
            let pace = Pace { after: hour, every };
            pace.too_old(saved(now - hours * 3_600_000), now)
        };
        assert!(!too_old(47, day) && too_old(48, day));
        assert!(!too_old(48, week) && too_old(14 * 24, week) && !too_old(24_000, None));
        // So long that it is never.
        for secs in [1 << 61, u64::MAX] {
            let huge = Duration::from_secs(secs);
            assert_eq!(due(&usual, &orb, huge), 86_400, "by the day's limit");
            let pace = Pace {
                after: huge,
                every: Some(huge),
            };
            assert_eq!(usual.due_ms(&orb, pace, saved(now), now), u64::MAX);
        }

        // What does not wait waits since it may not, and not since the orb fell asleep.
        let mut e = Early::default();
        let since = now - 5_000;
        let mut urgent = Urgent {
            generation: orb.last_issued_generation,
            since_ms: since,
            starts: false,
        };
        assert_eq!(e.rank(&orb), 0);
        e.urgent.insert(orb.id, urgent);
        assert_eq!(due(&e, &orb, hour), -5);
        assert!(e.flushes(&orb, false));
        assert_eq!(e.rank(&orb), 1);
        urgent.starts = true;
        e.urgent.insert(orb.id, urgent);
        assert_eq!(e.rank(&orb), 2);
        // The clock was set back by an hour since.
        urgent.since_ms = now + 3_600_000;
        e.urgent.insert(orb.id, urgent);
        assert_eq!(due(&e, &orb, hour), 0);
        // Only as it was before its next command.
        let mut used = orb.clone();
        used.last_issued_generation += 1;
        assert_eq!(due(&e, &used, hour), 3540);
        assert!(!e.flushes(&used, false) && e.rank(&used) == 0);
        let keeps = HashSet::from(["a".to_owned()]);
        let mut e = Early {
            keeps: keeps.clone(),
            ..Early::default()
        };
        assert!(e.flushes(&orb, true) && !usual.flushes(&orb, true));
        e.full.insert(("b".into(), true), since);
        assert_eq!(due(&e, &orb, hour), 3540);
        assert!(!e.flushes(&orb, false));
        e.full.insert(("a".into(), false), since);
        assert_eq!(due(&e, &orb, hour), 60);
        assert!(e.flushes(&orb, false));
        e.full.insert(("a".into(), true), since);
        assert_eq!(due(&e, &orb, hour), -5);
        assert!(e.flushes(&orb, false));
        // An agent that would end its programs for it.
        e.keeps.clear();
        assert!(!e.flushes(&orb, true));
        let idle = Early {
            idle: Some(since),
            keeps,
            ..Early::default()
        };
        assert_eq!(due(&idle, &orb, hour), 60);
        assert!(idle.flushes(&orb, false));
        let mut long = orb.clone();
        long.observation.observed_at_unix_ms = now - 600_000;
        assert_eq!(due(&idle, &long, hour), -5);

        let mut stopped = orb.clone();
        stopped.observation.state = OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: String::new(),
        });
        assert_eq!(due(&usual, &stopped, hour), 60);
        let mut lost = long.clone();
        lost.location = Location::Stored {
            backend_id: crate::model::BackendId::new("fleet"),
            version: OrbVersion("v".into()),
        };
        let pace = Pace {
            after: hour,
            every: day,
        };
        let damaged = Saved {
            at_ms: now,
            damaged_ms: since,
        };
        assert_eq!(usual.due_ms(&lost, pace, damaged, now), since);

        // A clock that was a day ahead, and one that was set back by a little.
        let mut ahead = orb.clone();
        ahead.observation.observed_at_unix_ms = now + 86_400_000;
        assert_eq!(due(&usual, &ahead, hour), 0);
        ahead.observation.observed_at_unix_ms = now + 5_000;
        assert_eq!(due(&usual, &ahead, hour), 3605);
    }

    /// What is in stores has to stay readable: a build that writes another format reads this one
    /// too, and gets a fixture of its own beside it.
    #[test]
    fn records_of_every_released_format_are_read() {
        let text = include_str!("testdata/record-1.json");
        let r = Record::parse(text.as_bytes()).unwrap();
        let read: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_value(&r).unwrap(), read);
        assert_eq!(r.orb_version().0, "b2616a38d3907e8231c6d5d49d1473f1");

        // What a host that fetches it may read, and nothing else.
        let o: HashSet<String> = r.objects().map(|(n, _)| n).collect();
        let (disk, memory) = (r.disk(), r.memory.as_ref().unwrap());
        let parts = [
            (&disk.manifest, &disk.packs),
            (&memory.manifest, &memory.packs),
        ];
        for (manifest, packs) in parts {
            assert!(!packs.is_empty() && o.contains(&manifest.name(&r.scope)));
            assert!(packs.iter().all(|p| o.contains(&p.name(&r.scope))));
        }
        assert_eq!(o.len(), 2 + disk.packs.len() + memory.packs.len());

        let newer = text.replacen("\"version\": 1", "\"version\": 2, \"new\": true", 1);
        let e = Record::parse(newer.as_bytes()).err().unwrap().to_string();
        assert!(e.contains("of version 2, and this orbd knows 1"), "{e}");
    }
}
