//! Backing the disks of orbs at rest up, and fetching one: the agent's part.
//!
//! The coordinator says which orb (`backend::fleet::backup`), and signs each request to the
//! store; the objects go from here to the store directly ([`super::objects`]). A backup only reads. It takes no
//! lock and no turn on the orb's actor, so nothing waits for it: whatever is queued for the
//! orb cancels it first (`executor::enqueue_work`), and the threads that read run at idle
//! priority. What was read by then is still sent, and recorded as incomplete, for the next
//! backup to build on.
//!
//! A backup is what [`crate::runtime::Runtime::export`] lists: the disk and, as the manifest's
//! `meta`, the runtime's description and the small files beside it. The memory of an orb that
//! sleeps is a second object of the same kind, with a key of its own, sent after the disk and
//! recorded with it. A sleep held in RAM is not backed up before it is written. A restore puts
//! the same files into the move's directory, and from there on is a move.

use super::objects::{self, Contact, PATIENCE, Version, within};
use super::{Shared, copies, db, executor};
use crate::model::*;
use crate::runtime::{Export, FileEntry, Header, Runtime, RuntimeError};
use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine;
use orbd_proto::control::v1 as pb;
use orbd_store::crypto::ScopeKeys;
use orbd_store::manifest::Ref;
use orbd_store::put::{Job, PutReport, Recorder, Saved};
use orbd_store::remote::Final;
use orbd_store::{Bad, CHUNK, Cancel, Cancelled, Id};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Version of [`Meta`].
const FORMAT: u32 = 1;
/// How long a fetch may get no answer of the coordinator while the agent's session does. A wake
/// that waits for it has five minutes, and the coordinator asks the same agent once more before it
/// starts the orb without its programs.
const UNHEARD: Duration = Duration::from_secs(60);
const DISK: &str = "disk.raw";
const MEMORY: &str = "memory";
/// All files beside the disk.
const MAX_SMALL: u64 = 1 << 20;

/// A backup running here.
pub(crate) struct Running {
    task: String,
    pub cancel: Cancel,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    version: u32,
    runtime: RuntimeKind,
    /// [`crate::runtime::Export::meta`].
    export: serde_json::Value,
    /// All but the disk, or the memory, in the export's order, as base64.
    files: Vec<(String, String)>,
}

struct Order {
    task: String,
    orb: OrbDefinition,
    generation: u64,
    store: StoreAccess,
    base: Option<Ref>,
    bad: HashSet<Id>,
    /// The task and key of its memory.
    memory: Option<(Id, orbd_store::crypto::Key)>,
    hurry: bool,
}

/// The orb sleeps in RAM for this much longer: its memory is no file yet.
#[derive(Debug, thiserror::Error)]
#[error("the orb sleeps in RAM for {} s more", .0.as_secs())]
struct Held(Duration);

fn id(hex: &str) -> Result<Id> {
    let b = hex::decode(hex)?;
    b.try_into().map_err(|_| anyhow!("an id is 16 bytes"))
}

fn parse(o: &pb::BackupOrder) -> Result<Order> {
    let orb = OrbDefinition::try_from(o.orb.as_ref().context("no orb")?)?;
    ensure!(orb.spec.digest() == orb.spec_digest, "bad spec digest");
    Ok(Order {
        task: o.task_id.clone(),
        orb,
        generation: o.generation,
        store: crate::model::wire::store_access(o.store.as_ref())?,
        base: match o.base.is_empty() {
            true => None,
            false => Some(serde_json::from_str(&o.base)?),
        },
        hurry: o.hurry,
        bad: o.bad_packs.iter().map(|p| id(p)).collect::<Result<_>>()?,
        memory: match &o.memory {
            Some(m) => Some((id(&m.task_id)?, crate::model::wire::store_key(&m.key)?)),
            None => None,
        },
    })
}

pub(super) async fn handle(sh: &Arc<Shared>, o: pb::BackupOrder) -> Result<()> {
    if o.controller_epoch < sh.db.call(|c| db::highest_epoch(c)).await? {
        tracing::warn!("ignoring a backup ordered by an earlier coordinator");
        return Ok(());
    }
    let order = match parse(&o) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "ignoring a malformed backup order");
            return Ok(());
        }
    };
    let cancel = Cancel::default();
    {
        // Registered before the orb is looked at: what is accepted for it later cancels.
        let mut running = sh.backing_up.lock().unwrap_or_else(|e| e.into_inner());
        let id = order.orb.id;
        if running.get(&id).is_some_and(|r| r.task == order.task) {
            return Ok(());
        }
        // It has one under way on each agent, and is done with any other.
        for r in running.values() {
            r.cancel.cancel();
        }
        let new = Running {
            task: order.task.clone(),
            cancel: cancel.clone(),
        };
        running.insert(id, new);
    }
    let sh2 = sh.clone();
    sh.tasks.spawn(async move {
        let sh = sh2;
        let watch = tokio::spawn({
            let (sh, cancel) = (sh.clone(), cancel.clone());
            async move {
                sh.draining.cancelled().await;
                cancel.cancel();
            }
        });
        tokio::select! {
            () = run(&sh, &order, &cancel) => {}
            () = sh.shutdown.cancelled() => {}
        }
        watch.abort();
        cancel.cancel();
        let mut running = sh.backing_up.lock().unwrap_or_else(|e| e.into_inner());
        let id = order.orb.id;
        if running.get(&id).is_some_and(|r| r.task == order.task) {
            running.remove(&id);
        }
    });
    Ok(())
}

async fn run(sh: &Arc<Shared>, o: &Order, cancel: &Cancel) {
    let started = Instant::now();
    let r = back_up(sh, o, cancel).await;
    let mut held = None;
    let error = match r {
        Ok(r) => {
            tracing::info!(
                orb = %o.orb.id,
                stored_bytes = r.stored_bytes,
                read_bytes = r.read_bytes,
                secs = started.elapsed().as_secs(),
                "orb backed up"
            );
            String::new()
        }
        Err(e) if e.is::<Held>() => {
            let left = e.downcast_ref::<Held>().map_or(Duration::ZERO, |h| h.0);
            tracing::debug!(orb = %o.orb.id, secs = left.as_secs(), "no backup yet: it sleeps in RAM");
            held = Some(Instant::now() + left.min(Duration::from_secs(24 * 3600)));
            String::new()
        }
        Err(e) if e.is::<Cancelled>() || cancel.is_cancelled() => {
            tracing::info!(orb = %o.orb.id, "backup stopped: the orb, or another backup, is wanted");
            String::new()
        }
        Err(e) => {
            tracing::warn!(orb = %o.orb.id, error = %format!("{e:#}"), "backup failed");
            format!("{e:#}")
        }
    };
    report_end(sh, o, error, held).await;
}

/// The coordinator has only so many backups under way, and none else of this orb. If it does not
/// hear of the end, it asks only an agent that has connected anew, or was silent for long.
/// `held`: until when the orb sleeps in RAM.
async fn report_end(sh: &Shared, o: &Order, error: String, held: Option<Instant>) {
    let started = Instant::now();
    let mut wait = Duration::from_millis(500);
    loop {
        // 0 says that it is not held.
        let left = held.map(|h| h.saturating_duration_since(Instant::now()).as_secs().max(1));
        let end = pb::EndBackupRequest {
            task_id: o.task.clone(),
            error: error.clone(),
            held_secs: left.unwrap_or(0) as u32,
        };
        let say = async { within(objects::client(sh).await?.end_backup(end)).await };
        let Err(e) = say.await else { return };
        let replaced = {
            let running = sh.backing_up.lock().unwrap_or_else(|e| e.into_inner());
            running.get(&o.orb.id).is_none_or(|r| r.task != o.task)
        };
        if e.is::<Final>()
            || replaced
            || started.elapsed() > PATIENCE
            || !objects::again(sh, wait).await
        {
            tracing::debug!(error = %format!("{e:#}"), "the end of a backup was not reported");
            return;
        }
        wait = (wait * 2).min(Duration::from_secs(20));
    }
}

/// Whether the orb is as the order says, with nothing under way for it.
async fn unused(sh: &Shared, o: &Order) -> Result<Option<OrbState>> {
    let (id, generation) = (o.orb.id, o.generation);
    let (row, copy) = sh
        .db
        .call(move |c| {
            let copy = !db::copies(c, Some(id))?.is_empty();
            Ok((db::get_orb_claimed(c, id)?, copy))
        })
        .await?;
    // A copy is claimed as one, and by nothing else: it may be stored again.
    let free = |(r, claimed): &(db::OrbRow, bool)| {
        (!claimed || copy) && r.highest_generation <= generation
    };
    Ok(row.filter(free).and_then(|(r, _)| r.last_state))
}

async fn back_up(sh: &Arc<Shared>, o: &Order, cancel: &Cancel) -> Result<PutReport> {
    let id = o.orb.id;
    // Nothing is lost by it: only the next wake takes longer. With no room for it on the disk, it
    // stays in RAM.
    if o.hurry && super::hold::left(sh, id).is_some() && unused(sh, o).await?.is_some() {
        super::hold::flush(sh, id, "store").await;
    }
    let checkpoint = match unused(sh, o).await? {
        Some(OrbState::Known { state }) => match state {
            StableOrbState::Sleeping { checkpoint } => Some(checkpoint),
            StableOrbState::DiskOnlyStopped { .. } => None,
            _ => return Err(Cancelled.into()),
        },
        _ => return Err(Cancelled.into()),
    };
    let rt = executor::runtime_for(sh, &o.orb).context("no such runtime here")?;
    // A stopped orb boots from its disk as it is; one asleep would not.
    let synced = match &checkpoint {
        None => true,
        Some(cp) => rt.checkpoint_info(id, cp).await?.is_some_and(|i| i.synced),
    };
    let soon = Instant::now() + Duration::from_secs(60);
    let ctx = super::maintenance::context(id, o.generation, soon, soon);
    if let Some(left) = super::hold::left(sh, id) {
        ensure!(
            !o.hurry,
            "it sleeps in RAM, and its memory could not be written to the host's disk: it stays there"
        );
        return Err(Held(left).into());
    }
    let disk = rt.export(&o.orb, None, &ctx).await?;
    let mut memory = None;
    if let (Some(cp), Some((task, key))) = (&checkpoint, &o.memory) {
        match rt.export(&o.orb, Some(cp), &ctx).await {
            Ok(mut all) => {
                all.files
                    .retain(|f| !disk.files.iter().any(|d| d.name == f.name));
                let keys = ScopeKeys::new(&o.store.scope, key);
                memory = Some(job(o, &*rt, all, MEMORY, *task, keys, None).await?);
            }
            // Nobody could: the disk is all there is to save.
            Err(RuntimeError::CheckpointIncompatible(e)) => {
                tracing::warn!(orb = %id, error = %e, "the memory of an orb asleep cannot be restored, and is not backed up");
            }
            Err(e) => return Err(e.into()),
        }
    }
    let keys = ScopeKeys::new(&o.store.scope, &o.store.key);
    let base = o.base.clone();
    let job = job(o, &*rt, disk, DISK, self::id(&o.task)?, keys, base).await?;
    let contact = objects::Contact::new(sh).await?;
    let rec = Records {
        sh,
        contact: contact.clone(),
        order: o,
        synced,
        memory,
        cancel,
    };
    objects::upload(sh, &contact, &o.task, &job, &o.store, cancel, &rec).await
}

/// What it takes to store the files of `export`: `large` by itself, the others with it.
async fn job(
    o: &Order,
    rt: &dyn Runtime,
    export: Export,
    large: &str,
    task: orbd_store::Id,
    keys: ScopeKeys,
    base: Option<Ref>,
) -> Result<Job> {
    let (mut path, mut files, mut small) = (None, Vec::new(), 0);
    for f in export.files {
        if f.name == large {
            path = Some(f.path);
            continue;
        }
        small += tokio::fs::metadata(&f.path).await?.len();
        ensure!(small <= MAX_SMALL, "{} is too large", f.name);
        let data = tokio::fs::read(&f.path).await?;
        let data = base64::engine::general_purpose::STANDARD.encode(data);
        files.push((f.name, data));
    }
    let meta = Meta {
        version: FORMAT,
        runtime: rt.capabilities().kind,
        export: export.meta,
        files,
    };
    Ok(Job {
        scope: o.store.scope.clone(),
        keys,
        task,
        base,
        bad: o.bad.clone(),
        disk: path.with_context(|| format!("the orb has no {large} of its own"))?,
        meta: serde_json::to_vec(&meta)?,
    })
}

/// Only the whole counts, and it is recorded later: of memory, with the disk.
#[derive(Default)]
pub(super) struct Whole(pub Mutex<Option<Ref>>);
#[async_trait::async_trait]
impl Recorder for Whole {
    async fn save(&self, s: Saved) -> Result<()> {
        if s.complete {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.manifest);
        }
        Ok(())
    }
}

struct Records<'a> {
    sh: &'a Shared,
    contact: Arc<Contact>,
    order: &'a Order,
    synced: bool,
    /// Sent once all of the disk is stored: what is stored of a disk serves the next backup if
    /// this one is cut short, but memory changes with every sleep.
    memory: Option<Job>,
    cancel: &'a Cancel,
}

#[async_trait::async_trait]
impl Recorder for Records<'_> {
    async fn save(&self, s: Saved) -> Result<()> {
        let mut memory = String::new();
        if let Some(job) = self.memory.as_ref().filter(|_| s.complete) {
            let (o, whole) = (self.order, Whole::default());
            let contact = &self.contact;
            objects::upload(
                self.sh,
                contact,
                &o.task,
                job,
                &o.store,
                self.cancel,
                &whole,
            )
            .await?;
            let stored = whole.0.into_inner().unwrap_or_else(|e| e.into_inner());
            memory = serde_json::to_string(&stored.context("the memory was not stored")?)?;
        }
        // Each command cancels, too. This is the word of the database.
        if s.complete && unused(self.sh, self.order).await?.is_none() {
            return Err(Cancelled.into());
        }
        let ask = pb::SaveBackupRequest {
            task_id: self.order.task.clone(),
            complete: s.complete,
            manifest: serde_json::to_string(&s.manifest)?,
            synced: self.synced,
            memory,
        };
        let started = Instant::now();
        let mut wait = Duration::from_millis(500);
        loop {
            let e = match within(self.contact.client.clone().save_backup(ask.clone())).await {
                Ok(r) if r.version.is_empty() => return Ok(()),
                Ok(r) => {
                    crate::crash_point!("agent::backup::stored");
                    let o = self.order;
                    let version = r.version;
                    // Else it is fetched again when it is wanted here: worth no failure.
                    if let Err(e) = copies::record(self.sh, &o.orb, o.generation, version).await {
                        tracing::warn!(orb = %o.orb.id, error = %format!("{e:#}"), "recording what this host has of an orb");
                    }
                    return Ok(());
                }
                Err(e) => e,
            };
            if e.is::<Final>() || started.elapsed() > PATIENCE {
                return Err(e);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(20));
        }
    }
}

/// Reads a backup back for the coordinator, whichever orb it is of.
pub(super) fn check(sh: &Arc<Shared>, o: pb::CheckOrder) {
    let sh2 = sh.clone();
    sh.tasks.spawn(async move {
        let sh = sh2;
        let token = CancellationToken::new();
        let read = async {
            let store = crate::model::wire::store_access(o.store.as_ref())?;
            let manifest = serde_json::from_str(&o.manifest)?;
            let contact = Contact::new(&sh).await?;
            let v = Version::open(&sh, &contact, &o.id, &store, &manifest, &token).await?;
            v.check().await
        };
        let r = tokio::select! {
            r = read => r,
            () = sh.shutdown.cancelled() => return,
        };
        let mut said = pb::CheckReport {
            id: o.id.clone(),
            ..Default::default()
        };
        match r {
            Ok((bytes, damaged)) => (said.bytes, said.damaged) = (bytes, damaged),
            Err(e) => match e.downcast_ref::<Bad>() {
                Some(b) => said.damaged.push(b.0.clone()),
                None => said.error = format!("{e:#}"),
            },
        }
        report_check(&sh, said).await;
    });
}

async fn report_check(sh: &Shared, said: pb::CheckReport) {
    let started = Instant::now();
    loop {
        let say = async { within(objects::client(sh).await?.report_check(said.clone())).await };
        let Err(e) = say.await else { return };
        if e.is::<Final>()
            || started.elapsed() > Duration::from_secs(120)
            || !objects::again(sh, Duration::from_secs(2)).await
        {
            tracing::warn!(error = %format!("{e:#}"), "what a check of the store found was not reported");
            return;
        }
    }
}

/// Fetches a backup into `files`, a new directory. If something of it is damaged, the
/// coordinator hears of it.
pub(super) async fn fetch(
    sh: &Shared,
    rt: &Arc<dyn Runtime>,
    orb: &OrbDefinition,
    f: &Fetch,
    files: &Path,
    written: &Arc<AtomicU64>,
    token: &CancellationToken,
) -> Result<Header> {
    let contact = Contact::new(sh).await?;
    let has_session = || {
        let session = sh.session.lock().unwrap_or_else(|e| e.into_inner());
        session.is_some()
    };
    let step = crate::wait(UNHEARD) / STEPS;
    let r = tokio::select! {
        r = fetch_all(sh, rt, orb, f, files, written, &contact, token) => r,
        // Nothing is being written yet.
        () = is_unheard(&contact.heard, step, has_session) => {
            let why = contact.trouble().clone().unwrap_or_default();
            Err(anyhow!(
                "the coordinator answers this agent, but no connection made for the fetch: {why}"
            ))
        }
    };
    if let Err(e) = &r
        && let Some(bad) = e.downcast_ref::<Bad>()
    {
        let said = pb::CheckReport {
            id: f.id.to_string(),
            damaged: vec![bad.0.clone()],
            ..Default::default()
        };
        report_check(sh, said).await;
    }
    r
}

const STEPS: u32 = 100;
/// Ends once a fetch was not `heard` for [`STEPS`] in which this agent had a session: the network
/// is there, and yet the fetch may never begin. The coordinator then has time left to start the orb
/// elsewhere. Counted in steps, as all of the agent may have stood still.
async fn is_unheard(heard: &AtomicBool, step: Duration, has_session: impl Fn() -> bool) {
    let mut steps = 0;
    while steps < STEPS {
        tokio::time::sleep(step).await;
        if heard.load(Ordering::Relaxed) {
            return std::future::pending().await;
        }
        steps = if has_session() { steps + 1 } else { 0 };
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_all(
    sh: &Shared,
    rt: &Arc<dyn Runtime>,
    orb: &OrbDefinition,
    f: &Fetch,
    files: &Path,
    written: &Arc<AtomicU64>,
    contact: &Arc<Contact>,
    token: &CancellationToken,
) -> Result<Header> {
    let (id, from) = (f.id.to_string(), &f.from);
    let mut parts = vec![(DISK, from.store.clone(), &from.manifest)];
    if let Some((memory, key)) = &from.memory {
        let store = StoreAccess {
            key: key.clone(),
            ..from.store.clone()
        };
        parts.push((MEMORY, store, memory));
    }
    let (mut small, mut large, mut entries, mut about) = (vec![], vec![], vec![], None);
    let mut holds = 0;
    for (name, store, which) in parts {
        let v = Version::open(sh, contact, &id, &store, which, token).await?;
        holds += v.manifest.entries.len() as u64 * CHUNK as u64;
        let meta: Meta =
            serde_json::from_slice(&v.manifest.meta).context("the backup's description")?;
        ensure!(
            meta.version == FORMAT,
            "it is not a backup that this orbd knows: update it"
        );
        for (n, data) in meta.files {
            ensure!(n != DISK && n != MEMORY, "two of {n}");
            let data = base64::engine::general_purpose::STANDARD.decode(data)?;
            entries.push(FileEntry {
                name: n.clone(),
                size: data.len() as u64,
            });
            small.push((n, data));
        }
        large.push((name, v));
        // The disk's says what the orb is.
        about.get_or_insert((meta.runtime, meta.export));
    }
    // What this host made room for. No chunk is written twice.
    ensure!(
        holds <= f.bytes,
        "it holds {holds} bytes, and {} were announced",
        f.bytes
    );
    let size: usize = small.iter().map(|(_, d)| d.len()).sum();
    ensure!(size as u64 <= MAX_SMALL, "its small files are too large");
    entries.extend(large.iter().map(|(name, v)| FileEntry {
        name: name.to_string(),
        size: v.manifest.disk_size,
    }));
    let (runtime, meta) = about.expect("at least a disk");
    let header = Header {
        orb: orb.id,
        runtime,
        meta,
        files: entries,
    };
    // It allows only names it knows, so all of them are files in `files`.
    rt.check_import(orb, f.checkpoint.as_ref(), &header)
        .map_err(|e| anyhow!(e))?;
    for (name, data) in small {
        let path = files.join(name);
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut f = std::fs::File::create_new(&path)?;
            f.write_all(&data)?;
            f.sync_all()
        })
        .await??;
    }
    for (name, v) in large {
        v.download(&files.join(name), written, token).await?;
    }
    orbd_vm::fsutil::fsync_dir(files)?;
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The time without a session does not count, nor what came before it.
    #[tokio::test]
    async fn a_fetch_is_given_up_only_while_there_is_a_session() {
        let (heard, asked) = (AtomicBool::new(false), Cell::new(0));
        let step = Duration::from_micros(10);
        is_unheard(&heard, step, || {
            asked.set(asked.get() + 1);
            !(50..250).contains(&asked.get())
        })
        .await;
        assert_eq!(asked.get(), 249 + STEPS);
        heard.store(true, Ordering::Relaxed);
        let ends = is_unheard(&heard, step, || true);
        let ends = tokio::time::timeout(Duration::from_millis(200), ends);
        assert!(ends.await.is_err(), "once heard, it has its time");
    }
}
