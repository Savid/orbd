//! Rebuilds a disk from the store: neighbouring chunks in one request, each opened and
//! checked against its id before it is written.

use crate::crypto::ScopeKeys;
use crate::disk::{Buf, Sink, chunk_len};
use crate::manifest::{Loc, Manifest, Pack, Ref};
use crate::remote::Objects;
use crate::{CHUNK, Cancel, Damage, Id, blocking};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use futures::TryStreamExt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Unwanted bytes read rather than starting another request.
const GAP: u64 = 256 << 10;
const SPAN: u64 = 4 << 20;

pub struct GetOptions {
    pub downloads: usize,
    /// Bytes of the disk written so far.
    pub done: Arc<AtomicU64>,
    pub cancel: Cancel,
}
impl Default for GetOptions {
    fn default() -> Self {
        Self {
            downloads: 8,
            done: Arc::default(),
            cancel: Cancel::default(),
        }
    }
}

pub async fn load(store: &dyn Objects, scope: &str, keys: &ScopeKeys, r: &Ref) -> Result<Manifest> {
    ensure!(Manifest::plausible(r.bytes), "a manifest of {}", r.bytes);
    let name = r.name(scope);
    let load = async {
        let obj = store.get_range(&name, 0..r.bytes).await?;
        let (scope, keys, r) = (scope.to_owned(), keys.clone(), r.clone());
        blocking(move || Manifest::open(&keys, &scope, &r, &obj)).await
    };
    load.await.map_err(|e| crate::bad(e, &name))
}

/// A stored chunk and the disk's chunks that hold it.
struct Want {
    loc: Loc,
    id: Id,
    indexes: Vec<u32>,
}
struct Span {
    pack: Pack,
    range: std::ops::Range<u64>,
    chunks: Vec<Want>,
}

fn spans(m: &Manifest) -> Vec<Span> {
    let mut by: BTreeMap<(u32, u32), Want> = BTreeMap::new();
    for e in &m.entries {
        by.entry((e.loc.pack, e.loc.off))
            .or_insert(Want {
                loc: e.loc,
                id: e.id,
                indexes: vec![],
            })
            .indexes
            .push(e.index);
    }
    let mut out: Vec<Span> = Vec::new();
    let mut last = None;
    for w in by.into_values() {
        let (a, b) = (w.loc.off as u64, w.loc.off as u64 + w.loc.len as u64);
        if last == Some(w.loc.pack)
            && let Some(s) = out.last_mut()
            && a >= s.range.end
            && a - s.range.end <= GAP
            && b - s.range.start <= SPAN
        {
            s.range.end = b;
            s.chunks.push(w);
            continue;
        }
        last = Some(w.loc.pack);
        out.push(Span {
            pack: m.packs[w.loc.pack as usize].clone(),
            range: a..b,
            chunks: vec![w],
        });
    }
    out
}

fn unpack(b: &[u8], zstd: &mut zstd::bulk::Decompressor) -> Result<Vec<u8>> {
    match b.split_first() {
        Some((0, d)) => Ok(d.to_vec()),
        Some((1, d)) => Ok(zstd.decompress(d, CHUNK)?),
        _ => bail!("unknown codec"),
    }
}

/// Opens the chunks of `s`, whose bytes are `b`, and hands each to `f` once it is certain to
/// be the one that was stored.
fn open_span(
    keys: &ScopeKeys,
    s: &Span,
    name: &str,
    disk_size: u64,
    b: Bytes,
    mut f: impl FnMut(&Want, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut b = Vec::from(b);
    let sealer = keys.pack(&s.pack.id);
    let mut zstd = zstd::bulk::Decompressor::new()?;
    for w in &s.chunks {
        let at = (w.loc.off as u64 - s.range.start) as usize;
        let data = &mut b[at..at + w.loc.len as usize];
        let aad = keys.chunk_aad(&s.pack.id, w.loc.slot, &w.id);
        let plain = sealer
            .open(w.loc.slot, &aad, data)
            .and_then(|b| unpack(b, &mut zstd))
            .and_then(|p| {
                ensure!(keys.chunk_id(&p) == w.id, "other content than its id");
                let fits = |i: &u32| chunk_len(disk_size, *i) == p.len();
                ensure!(w.indexes.iter().all(fits), "another length");
                Ok(p)
            })
            .context(Damage)
            .with_context(|| format!("chunk {}", w.loc.slot))
            .map_err(|e| crate::bad(e, name))?;
        f(w, &plain)?;
    }
    Ok(())
}

/// Reads everything `m` needs and checks it as [`get`] does, writing nothing. Returns the
/// bytes read, and the packs that are missing or damaged.
pub async fn check(
    store: &dyn Objects,
    scope: &str,
    keys: &ScopeKeys,
    m: &Manifest,
    o: GetOptions,
) -> Result<(u64, BTreeSet<Id>)> {
    let total = AtomicU64::new(0);
    let damaged: Mutex<BTreeSet<Id>> = Mutex::default();
    futures::stream::iter(spans(m).into_iter().map(Ok))
        .try_for_each_concurrent(o.downloads.max(1), |s| {
            let (keys, size, id) = (keys.clone(), m.disk_size, s.pack.id);
            let (cancel, done, name) = (o.cancel.clone(), o.done.clone(), s.pack.name(scope));
            let (total, damaged) = (&total, &damaged);
            let bad = || damaged.lock().unwrap_or_else(|e| e.into_inner());
            async move {
                cancel.check()?;
                if bad().contains(&id) {
                    return Ok(());
                }
                let r = async {
                    let b = cancel.or(store.get_range(&name, s.range.clone())).await?;
                    total.fetch_add(b.len() as u64, Ordering::Relaxed);
                    done.fetch_add(b.len() as u64, Ordering::Relaxed);
                    blocking(move || open_span(&keys, &s, &name, size, b, |_, _| cancel.check()))
                        .await
                };
                match r.await {
                    Err(e) if e.is::<Damage>() => {
                        tracing::warn!(error = %format!("{e:#}"), "a stored object is damaged");
                        bad().insert(id);
                        Ok(())
                    }
                    r => r,
                }
            }
        })
        .await?;
    let damaged = damaged.into_inner().unwrap_or_else(|e| e.into_inner());
    Ok((total.into_inner(), damaged))
}

/// Writes the disk to `dest`, a new file: complete, checked and on disk, or an error and no
/// file. Returns the bytes read from the store.
pub async fn get(
    store: &dyn Objects,
    scope: &str,
    keys: &ScopeKeys,
    m: &Manifest,
    dest: &Path,
    o: GetOptions,
) -> Result<u64> {
    ensure!(m.complete, "an incomplete backup is no disk");
    let sink = {
        let (p, size) = (dest.to_owned(), m.disk_size);
        Arc::new(blocking(move || Sink::create(&p, size)).await?)
    };
    let r = fill(store, scope, keys, m, &sink, &o).await;
    if r.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    r
}

async fn fill(
    store: &dyn Objects,
    scope: &str,
    keys: &ScopeKeys,
    m: &Manifest,
    sink: &Arc<Sink>,
    o: &GetOptions,
) -> Result<u64> {
    let total = AtomicU64::new(0);
    // Each is written exactly once.
    let mut flags: Vec<AtomicBool> = Vec::new();
    flags.resize_with(
        m.disk_size.div_ceil(CHUNK as u64) as usize,
        Default::default,
    );
    let written = Arc::new(flags);
    // Aligned buffers for writes past the page cache, reused.
    let bufs: Arc<Mutex<Vec<Buf>>> = Arc::default();
    futures::stream::iter(spans(m).into_iter().map(Ok))
        .try_for_each_concurrent(o.downloads.max(1), |s| {
            let (sink, keys, written, bufs) =
                (sink.clone(), keys.clone(), written.clone(), bufs.clone());
            let (cancel, done) = (o.cancel.clone(), o.done.clone());
            let (total, name) = (&total, s.pack.name(scope));
            async move {
                cancel.check()?;
                let b = cancel.or(store.get_range(&name, s.range.clone())).await;
                let b = b.map_err(|e| crate::bad(e, &name))?;
                total.fetch_add(b.len() as u64, Ordering::Relaxed);
                blocking(move || {
                    let bufs = || bufs.lock().unwrap_or_else(|e| e.into_inner());
                    let spare = bufs().pop();
                    let mut buf = spare.unwrap_or_else(|| Buf::new(CHUNK));
                    open_span(&keys, &s, &name, sink.size, b, |w, plain| {
                        let buf = &mut buf.get_mut()[..plain.len()];
                        buf.copy_from_slice(plain);
                        for i in &w.indexes {
                            cancel.check()?;
                            sink.write_chunk(*i, buf)?;
                            let before = written[*i as usize].swap(true, Ordering::SeqCst);
                            ensure!(!before, "chunk {i} was written twice");
                            done.fetch_add(buf.len() as u64, Ordering::Relaxed);
                        }
                        Ok(())
                    })?;
                    bufs().push(buf);
                    crash_point!("get::during_download");
                    Ok(())
                })
                .await
            }
        })
        .await?;
    let count = written.iter().filter(|w| w.load(Ordering::SeqCst)).count();
    ensure!(count == m.entries.len(), "chunks are missing");
    o.cancel.check()?;
    let sink = sink.clone();
    blocking(move || sink.sync()).await?;
    crash_point!("get::after_sync");
    Ok(total.into_inner())
}
