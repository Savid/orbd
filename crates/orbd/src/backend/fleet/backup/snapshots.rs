//! Project snapshots in the store: a host that lacks the one a new orb starts from fetches it.
//!
//! They only save time: without one, an orb starts from its image. So unlike an orb, a snapshot
//! has no record in the store. What is known of it is here, and what is not known here is deleted
//! there. One that is damaged is forgotten, and a host that has it stores it anew.
//!
//! One that was published from an orb that started from another shares that one's scope and key,
//! and stores only what is new. Amp has an orb start from snapshots of its own project alone, so a
//! scope is never of two projects.
//!
//! An agent may store under its own task, and read what a snapshot is made of that one of its orbs
//! is to start from. Leave to do so ends with this process: the agent begins anew.

use super::super::Inner;
use super::{AgentSlot, Backups, MAX_OBJECT, SILENT, State, StoredDisk, clear, fine, key, object};
use crate::coordinator::db::Db;
use crate::coordinator::store;
use crate::model::*;
use crate::runtime::vm::OrbSize;
use anyhow::{Context, Result};
use futures::{StreamExt, TryStreamExt};
use orbd_proto::control::v1 as pb;
use orbd_store::crypto;
use orbd_store::manifest::{Manifest, Ref};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tonic::Status;
use uuid::Uuid;

/// Made at every start, beside the schema.
pub(crate) const TABLE: &str = "CREATE TABLE IF NOT EXISTS snapshots (
    key TEXT PRIMARY KEY, used_ms INTEGER NOT NULL, sealed BLOB NOT NULL);";
/// How exactly it is kept when one was last used.
const USED_EVERY: u64 = 600_000;

/// One is deleted once unused for this long, or for the second if there is a newer one: as on
/// the hosts (`agent::gc`).
fn keeps() -> (Duration, Duration) {
    use crate::agent::gc::{IDLE, SUPERSEDED_IDLE};
    fail::fail_point!("coordinator::snapshots::keep", |v| {
        let v = v.unwrap_or_default();
        let mut v = v.split('/').map(|n| n.parse().expect("seconds"));
        let mut next = || Duration::from_secs(v.next().expect("two numbers"));
        (next(), next())
    });
    (IDLE, SUPERSEDED_IDLE)
}

#[derive(Clone, Serialize, Deserialize)]
struct Origin {
    scope: String,
    #[serde(with = "key")]
    key: crypto::Key,
    arch: Arch,
    /// The snapshot that its source orb started from, and that orb's size.
    parent: Option<String>,
    size: OrbSize,
}

#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    of: Origin,
    disk: StoredDisk,
    stored_ms: u64,
    /// When it was published, or last named for a new orb.
    #[serde(skip)]
    used_ms: u64,
}

impl Snapshot {
    /// The names of all that it is made of.
    fn objects(&self) -> impl Iterator<Item = String> + '_ {
        self.disk.objects(&self.of.scope).map(|(n, _)| n)
    }
}

enum What {
    /// To store it, on top of the manifest `base`.
    Put { of: Origin, base: Option<String> },
    /// To read these.
    Get(HashSet<String>),
}

/// What an agent may do, by its id.
struct Leave {
    agent: AgentId,
    key: String,
    scope: String,
    heard: Instant,
    what: What,
}

#[derive(Default)]
pub(super) struct Snapshots {
    all: HashMap<String, Snapshot>,
    leaves: HashMap<FetchId, Leave>,
}

impl Snapshots {
    /// Those whose agents are at it.
    fn open(&mut self) -> &mut HashMap<FetchId, Leave> {
        self.leaves.retain(|_, l| l.heard.elapsed() < SILENT);
        &mut self.leaves
    }
}

/// The architecture of the agent's orbs, if it can use snapshots of the store.
fn arch_of(slot: &AgentSlot) -> Option<Arch> {
    let hello = slot.hello.as_ref()?;
    let mut with = hello.runtimes.iter().filter(|r| r.project_snapshots);
    with.find_map(super::super::store_host)
        .map(|h| h.needs.arch)
}

fn is_key(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Backups {
    /// What this database knows of them.
    pub(super) async fn load_snapshots(&self, db: &Db) -> Result<()> {
        let rows = db.call(|c| {
            let mut st = c.prepare("SELECT key, used_ms, sealed FROM snapshots")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<(String, i64, Vec<u8>)>>>()?)
        });
        let mut all = HashMap::new();
        for (key, used_ms, sealed) in rows.await? {
            // One that cannot be read counts as unknown.
            let read = crypto::open_record(self.master()?, &key, &sealed);
            if let Some(Ok(mut s)) = read.ok().map(|b| serde_json::from_slice::<Snapshot>(&b)) {
                s.used_ms = used_ms as u64;
                all.insert(key, s);
            }
        }
        self.now().snapshots.all = all;
        Ok(())
    }

    /// Which agents could fetch the snapshot `key`.
    pub(in super::super) fn fetchable(&self, st: &State, key: &str) -> HashSet<AgentId> {
        let now = self.now();
        let Some(s) = now.snapshots.all.get(key) else {
            return HashSet::new();
        };
        if now.unusable().is_some() {
            return HashSet::new();
        }
        let can = st
            .agents
            .iter()
            .filter(|(_, a)| arch_of(a) == Some(s.of.arch));
        can.map(|(id, _)| id.clone()).collect()
    }

    /// Amp named `key` for a new orb.
    pub(in super::super) async fn snapshot_named(&self, db: &Db, key: &str) {
        let at = unix_ms_now();
        match self.now().snapshots.all.get_mut(key) {
            Some(s) if at.saturating_sub(s.used_ms) > USED_EVERY || s.used_ms <= s.stored_ms => {
                s.used_ms = at.max(s.stored_ms + 1);
            }
            _ => return,
        }
        let key = key.to_owned();
        let r = db.call(move |c| {
            let sql = "UPDATE snapshots SET used_ms = ?2 WHERE key = ?1";
            Ok(c.execute(sql, params![key, at as i64])?)
        });
        if let Err(e) = r.await {
            tracing::warn!(error = %format!("{e:#}"), "recording the use of a project snapshot");
        }
    }

    async fn forget_snapshots(&self, db: &Db, keys: Vec<String>, why: &str) -> Result<()> {
        for key in keys {
            tracing::info!(snapshot = %&key[..12], why, "a project snapshot leaves the store");
            self.now().snapshots.all.remove(&key);
            db.call(move |c| Ok(c.execute("DELETE FROM snapshots WHERE key = ?1", [key])?))
                .await?;
        }
        Ok(())
    }

    /// Forgets all that need one of `names`, which are missing or damaged.
    async fn snapshots_damaged(&self, db: &Db, names: &[String]) -> Result<()> {
        let hit = {
            let now = self.now();
            let all = now.snapshots.all.iter();
            let hit = all.filter(|(_, s)| s.objects().any(|n| names.contains(&n)));
            hit.map(|(k, _)| k.clone()).collect()
        };
        self.forget_snapshots(db, hit, "damaged").await
    }

    /// Whether `agent` may send the request `r`, if it is about a snapshot; and whether it stores.
    pub(super) fn snapshot_leave(
        &self,
        agent: &AgentId,
        r: &pb::SignObjectRequest,
    ) -> Option<bool> {
        let id = FetchId::parse(&r.id).ok()?;
        let mut now = self.now();
        let l = now.snapshots.open().get_mut(&id)?;
        l.heard = Instant::now();
        if l.agent != *agent {
            return Some(false);
        }
        let (its, fetches) = match &l.what {
            What::Put { base, .. } => {
                let own =
                    object(&r.name, &l.scope).is_some_and(|(t, _)| t == id.0.simple().to_string());
                let small = r.store.as_ref().is_none_or(|d| d.length <= MAX_OBJECT);
                let its = own && small || r.store.is_none() && base.as_ref() == Some(&r.name);
                (its, false)
            }
            What::Get(names) => (r.store.is_none() && names.contains(&r.name), true),
        };
        if fetches && r.trouble.is_empty() {
            let (n, got) = now.restores.entry(id).or_insert((0, Instant::now()));
            (*n, *got) = (*n + 1, Instant::now());
        }
        Some(its)
    }

    /// Forgets the snapshots that are of no use any more, and returns which of the objects
    /// `listed` since `at` none needs. The caller holds `saving`.
    async fn stale_snapshots(&self, db: &Db, listed: &[String], at: u64) -> Result<Vec<String>> {
        let (idle, superseded) = keeps();
        let there: HashSet<&String> = listed.iter().collect();
        let (mut old, mut lost) = (Vec::new(), Vec::new());
        let busy: HashSet<String> = {
            let mut now = self.now();
            let busy = now.snapshots.open().values().map(|l| l.scope.clone());
            let busy: HashSet<_> = busy.collect();
            let all = &now.snapshots.all;
            for (key, s) in all.iter().filter(|(_, s)| !busy.contains(&s.of.scope)) {
                let unused = Duration::from_millis(unix_ms_now().saturating_sub(s.used_ms));
                let replaced = all.values().any(|c| {
                    c.of.parent.as_ref() == Some(key)
                        && c.of.size == s.of.size
                        && c.used_ms > c.stored_ms
                        && c.stored_ms > s.used_ms
                });
                if unused >= idle || replaced && unused >= superseded {
                    old.push(key.clone());
                } else if s.stored_ms < at && s.objects().any(|n| !there.contains(&n)) {
                    lost.push(key.clone());
                }
            }
            busy
        };
        self.forget_snapshots(db, old, "unused").await?;
        self.forget_snapshots(db, lost, "not all of it is there")
            .await?;
        let now = self.now();
        let all = now.snapshots.all.values();
        let needed: HashSet<String> = all.flat_map(Snapshot::objects).collect();
        let of_busy = |n: &String| n.split('/').nth(1).is_some_and(|s| busy.contains(s));
        let gone = listed
            .iter()
            .filter(|n| !needed.contains(*n) && !of_busy(n));
        Ok(gone.cloned().collect())
    }

    /// Clears the store of snapshots nobody needs: `listed` is all there was of any at `at`.
    pub(super) async fn clear_snapshots(&self, db: &Db, listed: &[String], at: u64) -> Result<()> {
        if listed.is_empty() && self.now().snapshots.all.is_empty() {
            return Ok(());
        }
        let _one = self.saving.lock().await;
        let gone = self.stale_snapshots(db, listed, at).await?;
        if gone.is_empty() || self.now().no_delete.is_some() {
            return Ok(());
        }
        self.still_owns().await?;
        let each = gone
            .iter()
            .cloned()
            .map(|n| async move { self.remote.delete(&n).await });
        futures::stream::iter(each)
            .buffer_unordered(clear::AT_ONCE)
            .try_collect::<Vec<()>>()
            .await
            .context("clearing the store of project snapshots")?;
        tracing::info!(
            objects = gone.len(),
            "deleted from the store what no project snapshot needs"
        );
        metrics::counter!("orbd_backup_objects_deleted_total").increment(gone.len() as u64);
        Ok(())
    }
}

impl Inner {
    pub(in super::super) async fn begin_snapshot(
        &self,
        agent: &AgentId,
        r: pb::BeginSnapshotRequest,
    ) -> Result<pb::BeginSnapshotResponse, Status> {
        let b = self.store_open()?;
        let arch = self.lock().agents.get(agent).and_then(arch_of);
        let arch = arch.ok_or_else(|| Status::failed_precondition("this agent has no store"))?;
        if !is_key(&r.key) || !(r.parent.is_empty() || is_key(&r.parent)) {
            return Err(Status::invalid_argument("not the key of a snapshot"));
        }
        let fetches = !r.orb_id.is_empty();
        if fetches {
            let orb =
                OrbId::parse(&r.orb_id).map_err(|_| Status::invalid_argument("not an orb"))?;
            let orb = self.db.call(move |c| store::get_orb(c, orb)).await;
            let at = self.location(agent);
            let its = orb.map_err(fine)?.is_some_and(|o| {
                let source = &o.spec.initial_disk;
                o.location == at
                    && matches!(o.observation.state.last_known(), StableOrbState::Uncreated)
                    && matches!(source, InitialDiskSource::ProjectSnapshot { snapshot, .. }
                        if snapshot.key.0 == r.key)
            });
            if !its {
                return Err(Status::permission_denied(
                    "no new orb of this agent is to have it",
                ));
            }
        }
        let secret = crypto::Key::from(crypto::random().map_err(fine)?);
        let mut now = b.now();
        let of_arch = |k: &str| now.snapshots.all.get(k).filter(|s| s.of.arch == arch);
        let (found, parent) = (of_arch(&r.key).cloned(), of_arch(&r.parent).cloned());
        let nothing = pb::BeginSnapshotResponse {
            stored: found.is_some(),
            ..Default::default()
        };
        let (access, manifest, bytes, what) = match found {
            Some(s) if fetches => {
                let access = b.access(&s.of.scope, &s.of.key);
                let what = What::Get(s.objects().collect());
                (access, Some(s.disk.manifest), s.disk.used_bytes, what)
            }
            Some(_) => return Ok(nothing),
            None if fetches || r.only_ask => return Ok(nothing),
            None => {
                let leaves = now.snapshots.open();
                let puts = |l: &Leave| l.key == r.key && matches!(l.what, What::Put { .. });
                // Its own last try is over, if it asks again.
                leaves.retain(|_, l| l.agent != *agent || !puts(l));
                if leaves.values().any(puts) {
                    return Ok(nothing);
                }
                let mut of = Origin {
                    scope: format!("snap-{}", Uuid::new_v4().simple()),
                    key: secret,
                    arch,
                    parent: Some(r.parent).filter(|p| !p.is_empty()),
                    size: OrbSize {
                        vcpus: r.vcpus,
                        memory_bytes: r.memory_bytes,
                    },
                };
                let base = parent.map(|p| {
                    (of.scope, of.key) = (p.of.scope, p.of.key);
                    p.disk.manifest
                });
                let access = b.access(&of.scope, &of.key);
                let name = base.as_ref().map(|m| m.name(&of.scope));
                (access, base, 0, What::Put { of, base: name })
            }
        };
        let id = FetchId::generate();
        let leave = Leave {
            agent: agent.clone(),
            key: r.key,
            scope: access.scope.clone(),
            heard: Instant::now(),
            what,
        };
        now.snapshots.leaves.insert(id, leave);
        let manifest = manifest.map(|m| serde_json::to_string(&m).expect("serializes"));
        Ok(pb::BeginSnapshotResponse {
            id: id.to_string(),
            store: Some((&access).into()),
            manifest: manifest.unwrap_or_default(),
            bytes,
            ..nothing
        })
    }

    pub(in super::super) async fn end_snapshot(
        &self,
        agent: &AgentId,
        r: pb::EndSnapshotRequest,
    ) -> Result<(), Status> {
        let b = self.store_open()?;
        let id = FetchId::parse(&r.id).map_err(|_| Status::invalid_argument("not an id"))?;
        let manifest: Option<Ref> = match r.manifest.is_empty() {
            true => None,
            false => serde_json::from_str(&r.manifest)
                .map_err(|e| Status::invalid_argument(e.to_string()))?,
        };
        let _one = b.saving.lock().await;
        let (key, put, damaged) = {
            let mut now = b.now();
            let leave = now.snapshots.open().get_mut(&id);
            let Some(l) = leave.filter(|l| l.agent == *agent) else {
                let done = |s: &Snapshot| Some(&s.disk.manifest) == manifest.as_ref();
                return match manifest.is_none() || now.snapshots.all.values().any(done) {
                    true => Ok(()), // the answer got lost
                    false => Err(Status::failed_precondition("no such snapshot is under way")),
                };
            };
            l.heard = Instant::now();
            let its = |m: &Ref| m.task == *id.0.as_bytes() && Manifest::plausible(m.bytes);
            let (put, damaged) = match (&l.what, manifest) {
                (What::Get(names), _) => {
                    let damaged = r.damaged.into_iter().filter(|n| names.contains(n));
                    (None, damaged.collect())
                }
                (What::Put { .. }, None) => (None, Vec::new()),
                (What::Put { of, .. }, Some(m)) if its(&m) => (Some((of.clone(), m)), Vec::new()),
                _ => return Err(Status::invalid_argument("not this snapshot's manifest")),
            };
            (l.key.clone(), put, damaged)
        };
        if let Some((of, manifest)) = put {
            self.keep_snapshot(b, agent, key, of, manifest).await?;
        } else {
            let marked = b.snapshots_damaged(&self.db, &damaged).await;
            marked.map_err(fine)?;
            if r.fetched
                && let Some(slot) = self.lock().agents.get_mut(agent)
            {
                slot.snapshots.insert(key);
            }
        }
        let mut now = b.now();
        now.snapshots.leaves.remove(&id);
        now.restores.remove(&id);
        Ok(())
    }

    /// All of it was stored as `manifest`, its agent says.
    async fn keep_snapshot(
        &self,
        b: &Backups,
        agent: &AgentId,
        key: String,
        of: Origin,
        manifest: Ref,
    ) -> Result<(), Status> {
        let (m, missing) = match b.shown(&of.scope, &of.key, &manifest).await {
            Ok(r) => r,
            Err(e) if orbd_store::is_damage(&e) => {
                return Err(Status::invalid_argument(format!("its manifest: {e:#}")));
            }
            Err(e) => return Err(fine(e)),
        };
        if !missing.is_empty() || !m.complete || m.disk_size > orbd_store::MAX_DISK {
            // Perhaps of the one it was built on.
            let marked = b.snapshots_damaged(&self.db, &missing).await;
            marked.map_err(fine)?;
            return Err(Status::invalid_argument("not all of it is in the store"));
        }
        let at = unix_ms_now();
        let s = Snapshot {
            of,
            disk: StoredDisk {
                name: "disk.raw".into(),
                manifest,
                used_bytes: (m.entries.len() * orbd_store::CHUNK) as u64,
                packs: m.packs,
                size: m.disk_size,
            },
            stored_ms: at,
            used_ms: at,
        };
        let sealed = || {
            let plain = zeroize::Zeroizing::new(serde_json::to_vec(&s)?);
            crypto::seal_record(b.master()?, &key, &plain)
        };
        let (sealed, k) = (sealed().map_err(fine)?, key.clone());
        let put = self.db.call(move |c| {
            let sql = "INSERT OR REPLACE INTO snapshots(key, used_ms, sealed) VALUES (?1, ?2, ?3)";
            Ok(c.execute(sql, params![k, at as i64, sealed])?)
        });
        put.await.map_err(fine)?;
        tracing::info!(
            snapshot = %&key[..12],
            %agent,
            used_bytes = s.disk.used_bytes,
            packs = s.disk.packs.len(),
            "a project snapshot is in the store"
        );
        b.now().snapshots.all.insert(key, s);
        Ok(())
    }
}
