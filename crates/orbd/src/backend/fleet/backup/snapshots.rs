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
//! An agent may store one that it was told to publish, under its own task, and read what one is
//! made of that an orb of its is to start from. Leave to do so ends with this process: the agent
//! begins anew.

use super::super::Inner;
use super::{Backups, MAX_OBJECT, SILENT, State, StoredDisk, clear, fine, key, object};
use crate::coordinator::db::Db;
use crate::coordinator::store;
use crate::model::*;
use crate::runtime::vm::OrbSize;
use anyhow::{Context, Result};
use orbd_proto::control::v1 as pb;
use orbd_store::crypto;
use orbd_store::manifest::{Manifest, Ref};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tonic::Status;
use uuid::Uuid;

/// Made at every start, beside the schema. One that was replaced stays, with nothing in `sealed`.
pub(crate) const TABLE: &str = "CREATE TABLE IF NOT EXISTS snapshots (
    key TEXT PRIMARY KEY, used_ms INTEGER NOT NULL, sealed BLOB NOT NULL);";
/// One is deleted once no spawn named it for this long, or for the second if it was replaced.
fn keeps() -> (Duration, Duration) {
    fail::fail_point!("coordinator::snapshots::keep", |v| {
        let v = v.unwrap_or_default();
        let mut v = v.split('/').map(|n| n.parse().expect("seconds"));
        let mut next = || Duration::from_secs(v.next().expect("two numbers"));
        (next(), next())
    });
    (Duration::from_secs(24 * 3600), Duration::from_secs(3600))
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
    /// How much of what its packs hold is of it. The rest is of those before it.
    needs: u64,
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

    /// One published from it stores only what is new, unless most of what it would build on is
    /// of no use: then it stores all, and the old goes with those that need it.
    fn is_base(&self) -> bool {
        let held: u64 = self.disk.packs.iter().map(|p| p.len).sum();
        held <= self.needs.saturating_mul(2)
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
    /// Those that were replaced and deleted, and what these were made from: not to be stored again.
    past: HashSet<String>,
    /// Why the last try to store one failed, if it did.
    failed: String,
}

impl Snapshots {
    /// Those whose agents are at it.
    fn open(&mut self) -> &mut HashMap<FetchId, Leave> {
        self.leaves.retain(|_, l| l.heard.elapsed() < SILENT);
        &mut self.leaves
    }

    /// Whether there is one that was made from an orb of `size` that started from `key`, and that
    /// was named since. It was stored later than `after`.
    fn is_past(&self, key: &str, size: &OrbSize, after: u64) -> bool {
        self.all.values().any(|c| {
            c.of.parent.as_deref() == Some(key)
                && c.of.size == *size
                && c.used_ms > c.stored_ms
                && c.stored_ms > after
        })
    }

    /// Whether there is a newer one of the family and size of `s`, since when no orb started from
    /// it.
    fn is_replaced(&self, key: &str, s: &Snapshot) -> bool {
        self.all.values().any(|c| {
            (c.of.scope == s.of.scope || c.of.parent.as_deref() == Some(key))
                && c.of.size == s.of.size
                && c.stored_ms > s.stored_ms.max(s.used_ms)
        })
    }

    /// How many there are, how large, and why the last was not stored.
    pub(super) fn status(&self) -> (u32, u64, String) {
        let all = self.all.values();
        let objects: HashMap<_, _> = all.flat_map(|s| s.disk.objects(&s.of.scope)).collect();
        let size = objects.values().sum();
        (self.all.len() as u32, size, self.failed.clone())
    }
}

/// The architecture of the agent's orbs of `runtime`, or of any, if these can start from
/// snapshots of the store.
fn arch_of(hello: &pb::Hello, runtime: Option<RuntimeKind>) -> Option<Arch> {
    let can = |r: &&pb::RuntimeInfo| r.store.as_ref().is_some_and(|s| s.fetches_snapshots);
    let mut hosts = hello.runtimes.iter().filter(can);
    let mut hosts = hosts.by_ref().filter_map(super::super::store_host);
    let host = hosts.find(|h| runtime.is_none_or(|r| h.needs.runtime == r));
    host.map(|h| h.needs.arch)
}

/// What the snapshot `key` was made of, if the agent at `at` was told to publish it: what its orb
/// started from, and the orb's size.
fn told_to_publish(
    c: &Connection,
    at: &Location,
    key: &str,
) -> Result<Option<(Option<String>, OrbSize)>> {
    let sql = "SELECT orb_id FROM commands
               WHERE json_extract(action_json, '$.publish_snapshot') = ?1 AND location_json = ?2
               ORDER BY created_ms DESC LIMIT 1";
    let row = c.query_row(sql, params![key, serde_json::to_string(at)?], |r| {
        r.get::<_, String>(0)
    });
    let Some(orb) = row.optional()? else {
        return Ok(None);
    };
    let orb = store::get_orb(c, OrbId::parse(&orb)?)?.context("a command of no orb")?;
    let parent = match &orb.spec.initial_disk {
        InitialDiskSource::ProjectSnapshot { snapshot, .. } => Some(snapshot.key.0.clone()),
        InitialDiskSource::Image { .. } => None,
    };
    let of = orb.spec.template.resources;
    let size = OrbSize {
        vcpus: of.vcpus,
        memory_bytes: of.memory_bytes,
    };
    Ok(Some((parent, size)))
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
        let (mut all, mut past) = (HashMap::new(), HashSet::new());
        for (key, used_ms, sealed) in rows.await? {
            if sealed.is_empty() {
                past.insert(key);
                continue;
            }
            // One that cannot be read counts as unknown.
            let read = crypto::open_record(self.master()?, &key, &sealed);
            if let Some(Ok(mut s)) = read.ok().map(|b| serde_json::from_slice::<Snapshot>(&b)) {
                s.used_ms = used_ms as u64;
                all.insert(key, s);
            }
        }
        let mut now = self.now();
        (now.snapshots.all, now.snapshots.past) = (all, past);
        Ok(())
    }

    /// Which agents could fetch the snapshot `key` for an orb of `runtime`.
    pub(in super::super) fn fetchable(
        &self,
        st: &State,
        key: &str,
        runtime: RuntimeKind,
    ) -> HashSet<AgentId> {
        let now = self.now();
        let Some(s) = now.snapshots.all.get(key) else {
            return HashSet::new();
        };
        if now.unusable().is_some() {
            return HashSet::new();
        }
        let can = st.agents.iter().filter(|(_, a)| {
            let arch = a.hello.as_ref().and_then(|h| arch_of(h, Some(runtime)));
            arch == Some(s.of.arch)
        });
        can.map(|(id, _)| id.clone()).collect()
    }

    /// Amp named `key` for a new orb.
    pub(in super::super) async fn snapshot_named(&self, db: &Db, key: &str) {
        let at = unix_ms_now();
        match self.now().snapshots.all.get_mut(key) {
            Some(s) => s.used_ms = at.max(s.stored_ms + 1),
            None => return,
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

    /// Forgets those that were replaced, but not that they were.
    async fn snapshots_past(&self, db: &Db, keys: Vec<String>) -> Result<()> {
        let mut past = Vec::new();
        for key in keys {
            tracing::info!(snapshot = %&key[..12], why = "replaced", "a project snapshot leaves the store");
            let mut now = self.now();
            let s = now.snapshots.all.remove(&key);
            // What it replaced itself may never have been stored.
            let before = s.and_then(|s| s.of.parent);
            past.extend(before.filter(|p| !now.snapshots.all.contains_key(p)));
            past.push(key);
            now.snapshots.past.extend(past.iter().cloned());
        }
        db.call(move |c| {
            let sql = "INSERT OR REPLACE INTO snapshots(key, used_ms, sealed) VALUES (?1, 0, x'')";
            for key in past {
                c.execute(sql, [key])?;
            }
            Ok(())
        })
        .await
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
        let (mut old, mut past, mut lost) = (Vec::new(), Vec::new(), Vec::new());
        {
            let mut now = self.now();
            // Those that are being fetched, or built on.
            let busy = now.snapshots.open().values().map(|l| l.scope.clone());
            let busy: HashSet<_> = busy.collect();
            let all = &now.snapshots.all;
            for (key, s) in all.iter().filter(|(_, s)| !busy.contains(&s.of.scope)) {
                let unused = Duration::from_millis(unix_ms_now().saturating_sub(s.used_ms));
                if unused >= superseded && now.snapshots.is_past(key, &s.of.size, s.used_ms) {
                    past.push(key.clone());
                } else if unused >= idle {
                    old.push(key.clone());
                } else if s.stored_ms < at && s.objects().any(|n| !there.contains(&n)) {
                    lost.push(key.clone());
                }
            }
        }
        self.snapshots_past(db, past).await?;
        self.forget_snapshots(db, old, "unused").await?;
        self.forget_snapshots(db, lost, "not all of it is there")
            .await?;
        // By now, as a fetch may have begun meanwhile. What an upload under way has sent stays,
        // and not what one that failed left.
        let mut now = self.now();
        let mut needed: HashSet<String> = HashSet::new();
        let mut tasks = HashSet::new();
        for (id, l) in now.snapshots.open() {
            match &l.what {
                What::Get(names) => needed.extend(names.iter().cloned()),
                What::Put { .. } => drop(tasks.insert(id.0.simple().to_string())),
            }
        }
        let all = now.snapshots.all.values();
        needed.extend(all.flat_map(Snapshot::objects));
        let sent = |n: &String| n.split('/').nth(2).is_some_and(|t| tasks.contains(t));
        let gone = listed.iter().filter(|n| !needed.contains(*n) && !sent(n));
        Ok(gone.cloned().collect())
    }

    /// Clears the store of snapshots nobody needs: `listed` is all there was of any at `at`.
    /// Returns what is still to be looked at.
    pub(super) async fn clear_snapshots(
        &self,
        db: &Db,
        mut listed: Vec<String>,
        at: u64,
    ) -> Result<Vec<String>> {
        if listed.is_empty() && self.now().snapshots.all.is_empty() {
            return Ok(Vec::new());
        }
        let _one = self.saving.lock().await;
        let mut gone = self.stale_snapshots(db, &listed, at).await?;
        if gone.is_empty() || self.now().no_delete.is_some() {
            return Ok(Vec::new());
        }
        let all = gone.len() <= clear::IN_A_ROW;
        gone.truncate(clear::IN_A_ROW);
        self.still_owns().await?;
        self.delete_all(gone.clone()).await?;
        tracing::info!(
            objects = gone.len(),
            "deleted from the store what no project snapshot needs"
        );
        metrics::counter!("orbd_backup_objects_deleted_total").increment(gone.len() as u64);
        let gone: HashSet<String> = gone.into_iter().collect();
        listed.retain(|n| !all && !gone.contains(n));
        Ok(listed)
    }
}

impl Inner {
    pub(in super::super) async fn begin_snapshot(
        &self,
        agent: &AgentId,
        r: pb::BeginSnapshotRequest,
    ) -> Result<pb::BeginSnapshotResponse, Status> {
        let b = self.store_open()?;
        let arch = {
            let st = self.lock();
            let hello = st.agents.get(agent).and_then(|a| a.hello.as_ref());
            hello.and_then(|h| arch_of(h, None))
        };
        let arch = arch.ok_or_else(|| Status::failed_precondition("this agent has no store"))?;
        if !is_key(&r.key) {
            return Err(Status::invalid_argument("not the key of a snapshot"));
        }
        let fetches = !r.orb_id.is_empty();
        let (at, mut published) = (self.location(agent), None);
        if !fetches && !r.only_ask {
            let key = r.key.clone();
            let told = self.db.call(move |c| told_to_publish(c, &at, &key));
            published = told.await.map_err(fine)?;
        } else if fetches {
            let orb =
                OrbId::parse(&r.orb_id).map_err(|_| Status::invalid_argument("not an orb"))?;
            let orb = self.db.call(move |c| store::get_orb(c, orb)).await;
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
        let found = of_arch(&r.key).cloned();
        let nothing = pb::BeginSnapshotResponse {
            stored: found.is_some(),
            replaced: found
                .as_ref()
                .is_some_and(|s| now.snapshots.is_replaced(&r.key, s)),
            ..Default::default()
        };
        let (access, manifest, bytes, what) = match found {
            Some(s) if fetches => {
                let access = b.access(&s.of.scope, &s.of.key);
                let what = What::Get(s.objects().collect());
                (access, Some(s.disk.manifest), s.disk.used_bytes, what)
            }
            Some(_) => return Ok(nothing),
            None => {
                // Not one of this agent.
                let Some((parent, size)) = published else {
                    return Ok(nothing);
                };
                let past = &now.snapshots;
                if past.past.contains(&r.key) || past.is_past(&r.key, &size, 0) {
                    return Ok(nothing);
                }
                let base = parent.as_deref().and_then(of_arch).cloned();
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
                    parent,
                    size,
                };
                let base = base.filter(Snapshot::is_base).map(|p| {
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
            b.now().snapshots.failed.clear();
        } else {
            if !r.error.is_empty() {
                let failed = format!("{agent}: {}", r.error);
                b.now().snapshots.failed = failed;
            }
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
            needs: m.distinct_bytes(),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What builds on one again and again would keep more and more that nothing uses.
    #[test]
    fn a_family_starts_anew() {
        let snapshot = |packs: usize, needs| {
            let pack = orbd_store::manifest::Pack {
                task: [0; 16],
                id: [0; 16],
                len: 10,
            };
            Snapshot {
                of: Origin {
                    scope: String::new(),
                    key: crypto::Key::from([0; 32]),
                    arch: Arch::Amd64,
                    parent: None,
                    size: OrbSize {
                        vcpus: 1,
                        memory_bytes: 1,
                    },
                },
                disk: StoredDisk {
                    name: String::new(),
                    manifest: Ref {
                        task: [0; 16],
                        id: [0; 16],
                        bytes: 0,
                        hash: String::new(),
                    },
                    packs: vec![pack; packs],
                    size: 0,
                    used_bytes: 0,
                },
                needs,
                stored_ms: 0,
                used_ms: 0,
            }
        };
        assert!(snapshot(1, 10).is_base());
        assert!(snapshot(4, 20).is_base());
        assert!(!snapshot(5, 20).is_base());
    }

    /// Only agents that say so fetch, and only for a runtime of theirs that starts from what they
    /// fetch: neither one of an older version, nor QEMU.
    #[test]
    fn not_every_agent_fetches() {
        let runtime = |kind: pb::RuntimeKind, refused: &str, fetches| pb::RuntimeInfo {
            kind: kind.into(),
            arch: pb::Arch::Amd64.into(),
            project_snapshots: true,
            store: Some(pb::StoreSupport {
                refused: refused.into(),
                fetches_snapshots: fetches,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (fc, qemu) = (pb::RuntimeKind::Firecracker, pb::RuntimeKind::Qemu);
        let of = |runtimes: Vec<_>, of| {
            let hello = pb::Hello {
                runtimes,
                ..Default::default()
            };
            arch_of(&hello, of).is_some()
        };
        let both = || vec![runtime(qemu, "it cannot", false), runtime(fc, "", true)];
        assert!(of(both(), Some(RuntimeKind::Firecracker)));
        assert!(!of(both(), Some(RuntimeKind::Qemu)));
        assert!(of(both(), None));
        let older = vec![runtime(fc, "", false)];
        assert!(!of(older, Some(RuntimeKind::Firecracker)));
    }
}
