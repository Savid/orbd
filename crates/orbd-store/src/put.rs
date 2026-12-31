//! Stores a disk nobody writes to: reads all of it, uploads what is new.
//!
//! What was sent is not lost when a put ends early. Now and then, and when it is cancelled,
//! it saves an incomplete manifest of what is stored by then, for the next put to build on.

use crate::crypto::{self, ScopeKeys, TAG};
use crate::disk::{Buf, Disk, is_zero};
use crate::manifest::{Entry, Loc, Manifest, Pack, Ref};
use crate::remote::Objects;
use crate::{CHUNK, Cancel, Cancelled, Damage, Id, MAX_DISK, PACK, Pace, blocking, data_name};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

pub const PACK_MAGIC: &[u8; 8] = b"ORBDPAK1";
/// The magic and the pack's id.
pub const PACK_HEADER: usize = 24;
/// Chunks a thread takes and reads at a time.
const BATCH: usize = 16;

pub struct PutOptions {
    pub threads: usize,
    pub level: i32,
    pub uploads: usize,
    /// Size at which a pack is closed.
    pub pack: usize,
    /// Of the disk.
    pub read: Arc<Pace>,
    /// Called first on each thread that reads and compresses, to lower its priority.
    pub on_thread: fn(),
    /// Bytes sent between incomplete manifests, at least.
    pub save_every: u64,
    /// Ends the reading at once. What was read is still sent.
    pub cancel: Cancel,
}
impl Default for PutOptions {
    fn default() -> Self {
        Self {
            threads: 2,
            level: 3,
            // With three, a line of 1 Gbit/s is idle a third of the time: the store answers
            // for a pack only once it has written it.
            uploads: 6,
            pack: PACK,
            read: Arc::new(Pace::new(0)),
            on_thread: || {},
            save_every: 1 << 30,
            cancel: Cancel::default(),
        }
    }
}

pub struct Job {
    pub scope: String,
    pub keys: ScopeKeys,
    /// The names of all it writes are under this: never used before.
    pub task: Id,
    /// Whose chunks are used again. Nothing here checks that they are there, so it is one
    /// whose chunks this host stored itself, or has read.
    pub base: Option<Ref>,
    /// Packs of `base` that are missing or damaged: what they held is stored again.
    pub bad: HashSet<Id>,
    pub disk: PathBuf,
    /// Kept with the disk.
    pub meta: Vec<u8>,
}

/// What was stored, to be recorded.
#[derive(Clone, Debug)]
pub struct Saved {
    pub manifest: Ref,
    pub complete: bool,
    pub packs: Vec<Pack>,
    pub disk_size: u64,
    /// The disk's bytes that are not zero, in whole chunks.
    pub used: u64,
}

/// Makes a record of what was stored: until then, nobody finds it.
/// [`Cancelled`] says that a complete one comes too late; it is then offered as incomplete.
#[async_trait]
pub trait Recorder: Send + Sync {
    async fn save(&self, s: Saved) -> Result<()>;
}

#[derive(Debug, Default)]
pub struct PutReport {
    pub read_bytes: u64,
    pub kept_chunks: u64,
    pub new_chunks: u64,
    pub packs: usize,
    /// In packs.
    pub stored_bytes: u64,
}

enum Found {
    Kept(Id, Loc),
    New(Id, Vec<u8>),
}

/// What is sealed: a byte for the codec, then the data, compressed if that helps.
fn pack_body(data: &[u8], zstd: &mut zstd::bulk::Compressor) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(data.len() / 2 + 64);
    body.push(1);
    body.extend_from_slice(&zstd.compress(data)?);
    if body.len() > data.len() {
        body.clear();
        body.push(0);
        body.extend_from_slice(data);
    }
    Ok(body)
}

/// Reads and sorts the disk's chunks on `threads` threads, until the receiver is gone.
struct Scan {
    disk: Disk,
    keys: ScopeKeys,
    known: HashMap<Id, Loc>,
    read: Arc<Pace>,
    level: i32,
    cancel: Cancel,
    on_thread: fn(),
    bytes: AtomicU64,
}
impl Scan {
    fn run(&self, threads: usize, tx: mpsc::Sender<(u32, Found)>) -> Result<()> {
        let todo = self.disk.allocated()?;
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            let ts: Vec<_> = (0..threads.max(1))
                .map(|_| {
                    let (tx, todo, next) = (tx.clone(), &todo, &next);
                    s.spawn(move || self.work(todo, next, tx))
                })
                .collect();
            drop(tx);
            ts.into_iter()
                .try_for_each(|t| t.join().expect("a scan thread panicked"))
        })
    }
    fn work(&self, todo: &[u32], next: &AtomicUsize, tx: mpsc::Sender<(u32, Found)>) -> Result<()> {
        (self.on_thread)();
        let mut buf = Buf::new(BATCH * CHUNK);
        // Making one takes longer than a chunk does.
        let mut zstd = zstd::bulk::Compressor::new(self.level)?;
        loop {
            let from = next.fetch_add(BATCH, Ordering::Relaxed);
            let Some(batch) = todo.get(from..(from + BATCH).min(todo.len())) else {
                return Ok(());
            };
            for run in batch.chunk_by(|a, b| a + 1 == *b) {
                let len: usize = run.iter().map(|i| self.disk.chunk_len(*i)).sum();
                self.read.take(len, &self.cancel)?;
                self.disk
                    .read(&mut buf.get_mut()[..len], run[0] as u64 * CHUNK as u64)?;
                self.bytes.fetch_add(len as u64, Ordering::Relaxed);
                for (i, data) in run.iter().zip(buf.get()[..len].chunks(CHUNK)) {
                    if is_zero(data) {
                        continue;
                    }
                    self.cancel.check()?;
                    let id = self.keys.chunk_id(data);
                    let f = match self.known.get(&id) {
                        Some(loc) => Found::Kept(id, *loc),
                        None => Found::New(id, pack_body(data, &mut zstd)?),
                    };
                    if tx.blocking_send((*i, f)).is_err() {
                        bail!("the upload stopped");
                    }
                }
            }
        }
    }
}

/// Stores the disk and has `rec` record it. Fails with [`Cancelled`] if it was cancelled
/// before all of the disk was read; what was sent by then is recorded as incomplete.
/// Dropping the future gives everything up.
pub async fn put(
    store: Arc<dyn Objects>,
    job: &Job,
    o: PutOptions,
    rec: &dyn Recorder,
) -> Result<PutReport> {
    crate::check_scope(&job.scope)?;
    let mut rep = PutReport::default();
    let mut base = match &job.base {
        None => Manifest::default(),
        Some(r) => {
            // Nothing was sent yet that would be worth recording.
            let load = crate::get::load(&*store, &job.scope, &job.keys, r);
            match o.cancel.or(load).await {
                Ok(m) => m,
                // Not built on what cannot be read: everything is sent again.
                Err(e) if e.is::<Damage>() => {
                    tracing::warn!(scope = job.scope, error = %format!("{e:#}"), "storing the whole disk again");
                    Manifest::default()
                }
                Err(e) => return Err(e),
            }
        }
    };
    let packs = base.packs.clone();
    base.entries
        .retain(|e| !job.bad.contains(&packs[e.loc.pack as usize].id));
    let path = job.disk.clone();
    let disk = blocking(move || {
        let d = Disk::open(&path)?;
        d.sync()?;
        Ok(d)
    })
    .await?;
    let disk_size = disk.size;
    ensure!(disk_size <= MAX_DISK, "the disk is too large to be stored");
    let mut w = Writer {
        job,
        rec,
        base: &base,
        disk_size,
        entries: Vec::new(),
        packer: Packer {
            store: store.clone(),
            keys: job.keys.clone(),
            scope: job.scope.clone(),
            task: job.task,
            packs: base.packs.clone(),
            open: None,
            seen: HashMap::new(),
            slots: Arc::new(Semaphore::new(o.uploads.max(1))),
            uploads: JoinSet::new(),
            uploaded: 0,
            limit: o.pack.min(PACK),
            bytes: 0,
        },
    };
    let scan = Arc::new(Scan {
        disk,
        keys: job.keys.clone(),
        known: base.entries.iter().map(|e| (e.id, e.loc)).collect(),
        read: o.read.clone(),
        level: o.level,
        cancel: o.cancel.clone(),
        on_thread: o.on_thread,
        bytes: 0.into(),
    });
    let (tx, mut rx) = mpsc::channel(32);
    let running = {
        let (scan, threads) = (scan.clone(), o.threads);
        tokio::task::spawn_blocking(move || scan.run(threads, tx))
    };
    let (mut saved_at, mut save_every) = (0, o.save_every.max(1));
    let sent = async {
        while let Some((index, f)) = rx.recv().await {
            let (id, loc) = match f {
                Found::Kept(id, loc) => {
                    rep.kept_chunks += 1;
                    (id, loc)
                }
                Found::New(id, body) => {
                    rep.new_chunks += 1;
                    (id, w.packer.add(id, body).await?)
                }
            };
            w.entries.push(Entry { index, id, loc });
            if w.packer.bytes - saved_at >= save_every {
                saved_at = w.packer.bytes;
                let bytes = w.save(false).await?;
                // They stay in the store, so they must be few beside the data.
                save_every = save_every.max(20 * bytes);
            }
        }
        anyhow::Ok(())
    }
    .await;
    drop(rx);
    let scanned = running.await.context("the scan panicked")?;
    rep.read_bytes = scan.bytes.load(Ordering::Relaxed);
    sent?;
    // Whoever cancels does so before the disk is written to, and all of it was read by now.
    let whole = match scanned.and_then(|()| o.cancel.check()) {
        Ok(()) => {
            w.packer.flush().await?;
            crash_point!("put::after_packs");
            w.save(true).await.map(|_| ())
        }
        Err(e) => Err(e),
    };
    let r = match whole {
        Ok(()) => Ok(()),
        Err(e) => {
            if e.is::<Cancelled>() && w.packer.bytes + w.packer.pending() > saved_at {
                w.save(false).await?;
            }
            Err(e)
        }
    };
    rep.packs = w.packer.uploaded;
    rep.stored_bytes = w.packer.bytes;
    r.map(|()| rep)
}

struct Writer<'a> {
    job: &'a Job,
    rec: &'a dyn Recorder,
    base: &'a Manifest,
    disk_size: u64,
    entries: Vec<Entry>,
    packer: Packer,
}
impl Writer<'_> {
    /// Returns the size of the manifest it stored.
    async fn save(&mut self, complete: bool) -> Result<u64> {
        self.packer.flush().await?;
        let mut m = Manifest {
            complete,
            disk_size: self.disk_size,
            meta: self.job.meta.clone(),
            packs: self.packer.packs.clone(),
            entries: self.entries.clone(),
        };
        if !complete {
            // What the last one had elsewhere, so that this one can take its place.
            let read: HashSet<u32> = m.entries.iter().map(|e| e.index).collect();
            let fits = |e: &&Entry| {
                !read.contains(&e.index) && crate::disk::chunk_len(m.disk_size, e.index) > 0
            };
            m.entries.extend(self.base.entries.iter().filter(fits));
        }
        let job = self.job;
        let (keys, task) = (job.keys.clone(), job.task);
        let (m, (r, obj)) = blocking(move || {
            m.entries.sort_unstable_by_key(|e| e.index);
            m.drop_unused_packs();
            let sealed = m.seal(&keys, task, crypto::random()?)?;
            Ok((m, sealed))
        })
        .await?;
        self.packer.store.put(&r.name(&job.scope), obj).await?;
        crash_point!("put::after_manifest");
        let bytes = r.bytes;
        let s = Saved {
            manifest: r,
            complete,
            used: (m.entries.len() * CHUNK) as u64,
            packs: m.packs,
            disk_size: m.disk_size,
        };
        self.rec.save(s).await?;
        Ok(bytes)
    }
}

struct Open {
    pack: u32,
    slot: u32,
    id: Id,
    sealer: crypto::Sealer,
    buf: Vec<u8>,
}

struct Packer {
    store: Arc<dyn Objects>,
    keys: ScopeKeys,
    scope: String,
    task: Id,
    packs: Vec<Pack>,
    open: Option<Open>,
    /// Chunks written by this put, by id: one copy each.
    seen: HashMap<Id, Loc>,
    slots: Arc<Semaphore>,
    uploads: JoinSet<Result<()>>,
    uploaded: usize,
    limit: usize,
    bytes: u64,
}
impl Packer {
    fn pending(&self) -> u64 {
        self.open.as_ref().map_or(0, |p| p.buf.len() as u64)
    }
    async fn add(&mut self, chunk: Id, mut body: Vec<u8>) -> Result<Loc> {
        if let Some(l) = self.seen.get(&chunk) {
            return Ok(*l);
        }
        if self.open.is_none() {
            // A fresh random id, and so a fresh key, for every pack ever written.
            let id = crypto::random()?;
            let task = self.task;
            self.packs.push(Pack { task, id, len: 0 });
            self.open = Some(Open {
                pack: self.packs.len() as u32 - 1,
                slot: 0,
                id,
                sealer: self.keys.pack(&id),
                buf: [PACK_MAGIC.as_slice(), &id].concat(),
            });
        }
        let p = self.open.as_mut().expect("just opened");
        let aad = self.keys.chunk_aad(&p.id, p.slot, &chunk);
        let loc = Loc {
            pack: p.pack,
            slot: p.slot,
            off: p.buf.len() as u32,
            len: (body.len() + TAG) as u32,
        };
        p.sealer.seal(p.slot, &aad, &mut body)?;
        p.buf.extend_from_slice(&body);
        p.slot += 1;
        self.seen.insert(chunk, loc);
        if p.buf.len() >= self.limit {
            self.close().await?;
        }
        Ok(loc)
    }
    async fn close(&mut self) -> Result<()> {
        let Some(p) = self.open.take() else {
            return Ok(());
        };
        self.packs[p.pack as usize].len = p.buf.len() as u64;
        self.uploaded += 1;
        self.bytes += p.buf.len() as u64;
        // Waits for a free slot, so at most `uploads` + 1 packs are in memory.
        let slot = self.slots.clone().acquire_owned().await?;
        while let Some(r) = self.uploads.try_join_next() {
            r??;
        }
        let store = self.store.clone();
        let name = data_name(&self.scope, &self.task, &p.id);
        self.uploads.spawn(async move {
            let _slot = slot;
            // Read back while what was sent is still here to compare with: once a manifest
            // names the pack, this may be the only copy of what is in it.
            let sent = bytes::Bytes::from(p.buf);
            store.put(&name, sent.clone()).await?;
            let there = store.get_range(&name, 0..sent.len() as u64).await?;
            ensure!(
                there == sent,
                "the store does not give {name} back as it was sent"
            );
            crash_point!("put::after_pack");
            Ok(())
        });
        Ok(())
    }
    /// All that was added is stored after this.
    async fn flush(&mut self) -> Result<()> {
        self.close().await?;
        while let Some(r) = self.uploads.join_next().await {
            r??;
        }
        Ok(())
    }
}
