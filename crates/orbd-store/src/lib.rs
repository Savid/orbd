//! Disks in an S3-compatible object store: incremental, compressed and encrypted.
//!
//! * A disk is cut into fixed 64 KiB chunks. Each [`put`] reads every allocated chunk and
//!   compares its keyed BLAKE3 id with those stored before, so nothing has to track writes.
//! * Chunks not stored yet are compressed (zstd), sealed (AES-256-GCM) and grouped into
//!   packs of about 16 MiB. A pack's name is used once.
//! * A sealed [`manifest`] says which chunk is where. It means something only once the
//!   caller has written a record that names it by its hash ([`manifest::Ref`]).
//! * A *scope* is what shares a key and chunks: one orb.
//!
//! Whoever reads and writes needs no credentials: [`remote::Remote`] asks a
//! [`remote::Signer`] for a signed request for each object. [`s3::Bucket`] is the one that
//! has them.
//!
//! Object names, all that the store's owner can read besides sizes and times:
//!
//! ```text
//! data/<scope>/<task>/<id>     packs and manifests; <task> is who wrote them
//! records/<scope>/...          the caller's
//! ```

/// Crash-test hook, as in orbd: `FAILPOINTS="name=return"` aborts the process here.
macro_rules! crash_point {
    ($name:literal) => {
        fail::fail_point!($name, |_| std::process::abort())
    };
}

pub mod crypto;
pub mod disk;
pub mod get;
pub mod manifest;
pub mod put;
pub mod remote;
pub mod s3;

use anyhow::{Context, Result, bail};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const CHUNK: usize = 64 << 10;
/// A pack is closed once it holds this much.
pub const PACK: usize = 16 << 20;
/// Larger disks are not stored: it bounds the memory a manifest takes.
pub const MAX_DISK: u64 = 256 << 30;

pub type Id = [u8; 16];

/// The name of a pack or manifest.
pub fn data_name(scope: &str, task: &Id, id: &Id) -> String {
    format!("data/{scope}/{}/{}", hex::encode(task), hex::encode(id))
}

pub fn check_scope(s: &str) -> Result<()> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    if s.is_empty() || s.len() > 100 || !s.bytes().all(ok) {
        bail!("bad scope name {s:?}");
    }
    Ok(())
}

/// Stops an operation at its next step.
#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);
impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    pub fn check(&self) -> Result<()> {
        match self.is_cancelled() {
            true => Err(Cancelled.into()),
            false => Ok(()),
        }
    }
    pub async fn cancelled(&self) {
        while !self.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    /// `f`, which is dropped once this is cancelled: a request may be tried again for long.
    pub(crate) async fn or<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            r = f => r,
            () = self.cancelled() => Err(Cancelled.into()),
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("cancelled")]
pub struct Cancelled;

/// Spreads bytes over time, for everyone who shares it.
pub struct Pace {
    /// 0: no limit.
    bytes_per_sec: AtomicU64,
    next: std::sync::Mutex<Instant>,
}
impl Default for Pace {
    /// No limit.
    fn default() -> Self {
        Self::new(0)
    }
}
impl Pace {
    pub fn new(bytes_per_sec: u64) -> Self {
        Self {
            bytes_per_sec: bytes_per_sec.into(),
            next: std::sync::Mutex::new(Instant::now()),
        }
    }
    /// How long to wait before `bytes` more may go.
    pub fn wait(&self, bytes: usize) -> Duration {
        let rate = self.bytes_per_sec.load(Ordering::Relaxed);
        if rate == 0 {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let start = (*next).max(now);
        *next = start + Duration::from_secs_f64(bytes as f64 / rate as f64);
        start - now
    }
    /// The same on a blocking thread, which waits here.
    pub fn take(&self, bytes: usize, cancel: &Cancel) -> Result<()> {
        cancel.check()?;
        let until = Instant::now() + self.wait(bytes);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return cancel.check();
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
            cancel.check()?;
        }
    }
}

pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .context("a worker panicked")?
}

/// In errors about what is stored (missing, cut short, altered), not about the way to it.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("not as it was stored")]
pub struct Damage;

pub fn is_damage(e: &anyhow::Error) -> bool {
    e.is::<Damage>()
}

/// In errors with [`Damage`]: which object it is.
#[derive(Clone, Debug, thiserror::Error)]
#[error("the stored object {0} is damaged")]
pub struct Bad(pub String);

/// Names the object in `e`, if it is about what is stored in it.
fn bad(e: anyhow::Error, name: &str) -> anyhow::Error {
    match e.is::<Damage>() {
        true => e.context(Bad(name.to_owned())),
        false => e,
    }
}
