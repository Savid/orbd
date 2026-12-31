//! Project snapshots and the store. What was published here goes there, whenever the disk and
//! the line have time; what a new orb starts from and this host lacks is fetched. From then on
//! the snapshot here is a copy, which [`super::gc`] deletes sooner.
//!
//! Nothing waits for an upload, and none of this can fail a spawn: an orb whose snapshot does not
//! arrive, or not in time, starts from its image. The coordinator knows who published what, and
//! takes a snapshot only from that host.

use super::arrivals::{make_dir, remove_dir, track};
use super::objects::{self, Unheard, within};
use super::{Shared, backup::Whole, db, gc, session::shares_snapshots};
use crate::model::{
    FetchId, InitialDiskSource, OrbDefinition, OrbId, ProjectSnapshotKey, unix_ms_now,
};
use crate::runtime::{OpContext, Runtime, vm};
use anyhow::{Context, Result, ensure};
use orbd_proto::control::v1 as pb;
use orbd_store::crypto::ScopeKeys;
use orbd_store::put::Job;
use orbd_store::{Bad, Cancel, Cancelled};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// How often what is here is offered to the store, which also says what was replaced.
const EVERY: Duration = Duration::from_secs(300);
/// How soon again one that could not be stored: later each time, as with orbs.
const RETRY: Duration = Duration::from_secs(300);
const RETRY_MAX: Duration = Duration::from_secs(1800);
/// Only what was used within this is offered: the store deletes nothing sooner, so that what it
/// deleted does not come back.
const LATELY: Duration = Duration::from_secs(3600);
/// Of a spawn's time, what is kept for copying the disk and booting.
const SPARE: Duration = Duration::from_secs(60);
/// A fetch goes on this long before it is judged by its speed.
const JUDGE_AFTER: Duration = Duration::from_secs(15);
/// An orb no longer waits once nothing more has arrived for this long.
const STALLED: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct Snapshots {
    /// Those here that the store has, as the coordinator said last, and whether there is a newer
    /// one of the family.
    stored: Mutex<HashMap<String, bool>>,
    /// It could not be asked since.
    unsure: AtomicBool,
    fetches: Mutex<HashMap<String, Arc<Arrival>>>,
    /// The one that each new orb is about to start from.
    wanted: Mutex<HashMap<OrbId, String>>,
    /// Those that could not be stored: until when they are not tried again, and how long that is.
    failed: Mutex<HashMap<String, (Instant, Duration)>>,
    /// There is a new one.
    pub published: Notify,
    /// The coordinator said which are stored.
    pub asked: Notify,
    /// Held by [`gc::make_room`].
    pub making_room: tokio::sync::Mutex<()>,
}

/// The snapshot `orb` is to start from is not deleted before this is dropped.
pub(super) struct Wanted(Arc<Shared>, OrbId);
impl Drop for Wanted {
    fn drop(&mut self) {
        lock(&self.0.snapshots.wanted).remove(&self.1);
        let sh = self.0.clone();
        tokio::spawn(async move { gc::count_cache(&sh).await });
    }
}
pub(super) async fn want(sh: &Arc<Shared>, orb: &OrbDefinition) -> Wanted {
    if let InitialDiskSource::ProjectSnapshot { snapshot, .. } = &orb.spec.initial_disk {
        lock(&sh.snapshots.wanted).insert(orb.id, snapshot.key.0.clone());
        gc::count_cache(sh).await;
    }
    Wanted(sh.clone(), orb.id)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Snapshots {
    /// None while the coordinator cannot be asked.
    pub(super) fn stored(&self) -> HashMap<String, bool> {
        match self.unsure.load(Relaxed) {
            true => HashMap::new(),
            false => self.last_stored(),
        }
    }

    /// The same as it was when the coordinator last answered.
    pub(super) fn last_stored(&self) -> HashMap<String, bool> {
        lock(&self.stored).clone()
    }

    /// As [`gc`] names what an orb is built on.
    pub(super) fn wanted(&self) -> HashSet<String> {
        self.with_wanted(|w| w)
    }

    /// No orb begins to want one before `f` is done.
    pub(super) fn with_wanted<T>(&self, f: impl FnOnce(HashSet<String>) -> T) -> T {
        let wanted = lock(&self.wanted);
        f(wanted.values().map(|k| format!("projects/{k}")).collect())
    }

    pub(super) fn set_stored(&self, key: &str, replaced: Option<bool>) {
        let mut stored = lock(&self.stored);
        match replaced {
            Some(r) => stored.insert(key.into(), r),
            None => stored.remove(key),
        };
    }

    /// Whether `key` may be tried now.
    fn is_due(&self, key: &str) -> bool {
        let failed = lock(&self.failed);
        failed
            .get(key)
            .is_none_or(|(until, _)| *until <= Instant::now())
    }

    fn note(&self, key: &str, worked: bool) {
        let mut failed = lock(&self.failed);
        let last = failed.remove(key);
        if !worked {
            let wait = last.map_or(RETRY, |(_, w)| (w * 2).min(RETRY_MAX));
            failed.insert(key.into(), (Instant::now() + crate::wait(wait), wait));
        }
    }
}

/// One that is being fetched, for all orbs that wait for it.
struct Arrival {
    /// All bytes, and those written, once that is known.
    bytes: OnceLock<(u64, Arc<AtomicU64>)>,
    over: CancellationToken,
}

fn dir(sh: &Shared, key: &str) -> PathBuf {
    sh.config.agent.state_dir.join("projects").join(key)
}

/// Whether the last `rest` bytes arrive within `left`, if `got` did in `elapsed`.
fn in_time(rest: u64, got: u64, elapsed: Duration, left: Duration) -> bool {
    rest as f64 * elapsed.as_secs_f64() <= got as f64 * left.as_secs_f64()
}

/// Whether one of `all` bytes is not worth waiting for any longer, `elapsed` after the orb began
/// to, when `before` had arrived, and `quiet` after anything did since.
fn is_too_slow(
    (all, written, before): (u64, u64, u64),
    elapsed: Duration,
    quiet: Duration,
    left: Duration,
) -> bool {
    let (rest, got) = (all.saturating_sub(written), written.saturating_sub(before));
    left.is_zero()
        || (1..all).contains(&written) && quiet > crate::wait(STALLED)
        || elapsed > crate::wait(JUDGE_AFTER) && !in_time(rest, got, elapsed, left)
}

/// Sees to it that the project snapshot `orb` is to start from is here, if that can be in time.
/// Returns why it gave up, if it did.
pub(super) async fn have(
    sh: &Arc<Shared>,
    rt: &dyn Runtime,
    orb: &OrbDefinition,
    ctx: &OpContext,
) -> Option<&'static str> {
    let InitialDiskSource::ProjectSnapshot {
        snapshot,
        image_ref,
    } = &orb.spec.initial_disk
    else {
        return None;
    };
    let key = &snapshot.key;
    let is_here = || dir(sh, key.as_str()).join("disk.raw").is_file();
    if !shares_snapshots(sh, rt) {
        return None;
    }
    if is_here() {
        return None;
    }
    // Prepares the image if it is not: the orb may need it yet.
    let _ = sh.images.as_ref().map(|i| i.get(image_ref));
    let arrival = {
        let mut now = lock(&sh.snapshots.fetches);
        // One that just ended: it is placed before it leaves the list.
        if is_here() {
            return None;
        }
        now.entry(key.0.clone())
            .or_insert_with(|| start_fetch(sh, orb, key, image_ref))
            .clone()
    };
    let until = ctx.work_deadline.checked_sub(SPARE);
    let mut said = false;
    // Others may have waited for it before this one, and in vain.
    let joined = Instant::now();
    let arrived = || {
        let bytes = arrival.bytes.get();
        bytes.map_or((1, 0), |(all, written)| (*all, written.load(Relaxed)))
    };
    let (_, before) = arrived();
    let mut last = (before, joined);
    loop {
        tokio::select! {
            () = arrival.over.cancelled() => return None,
            () = ctx.cancel.cancelled() => return None,
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        sh.still_starting(orb.id);
        let left = until.map_or(Duration::ZERO, |u| {
            u.saturating_duration_since(Instant::now())
        });
        let elapsed = joined.elapsed();
        let (all, written) = arrived();
        if written > last.0 {
            last = (written, Instant::now());
        }
        if !said && written > 0 {
            said = true;
            vm::log(
                ctx,
                &format!("fetching the project's snapshot, {} MiB", all >> 20),
            );
        }
        if is_too_slow((all, written, before), elapsed, last.1.elapsed(), left) {
            vm::log(ctx, "the project's snapshot does not arrive in time");
            tracing::warn!(orb = %orb.id, %key, mib = written >> 20, of_mib = all >> 20,
                "a new orb does not wait for its project snapshot any longer");
            return Some("too_slow");
        }
    }
}

fn start_fetch(
    sh: &Arc<Shared>,
    orb: &OrbDefinition,
    key: &ProjectSnapshotKey,
    image_ref: &str,
) -> Arc<Arrival> {
    let arrival = Arc::new(Arrival {
        bytes: OnceLock::new(),
        over: CancellationToken::new(),
    });
    let (sh2, a) = (sh.clone(), arrival.clone());
    let (orb, key, image) = (orb.id.to_string(), key.clone(), image_ref.to_owned());
    sh.tasks.spawn(async move {
        let sh = sh2;
        let began = Instant::now();
        let result = match fetch(&sh, orb, &key, &image, &a).await {
            Ok(true) => {
                tracing::info!(%key, secs = began.elapsed().as_secs(), "fetched a project snapshot from the store");
                "fetched"
            }
            Ok(false) => "not_wanted",
            Err(e) => {
                tracing::warn!(%key, error = %format!("{e:#}"), "fetching a project snapshot");
                "failed"
            }
        };
        metrics::counter!("orbd_project_snapshot_fetches_total", "result" => result).increment(1);
        lock(&sh.snapshots.fetches).remove(key.as_str());
        a.over.cancel();
    });
    arrival
}

/// False: there is none, or it would be passed over.
async fn fetch(
    sh: &Arc<Shared>,
    orb_id: String,
    key: &ProjectSnapshotKey,
    image_ref: &str,
    a: &Arrival,
) -> Result<bool> {
    let ask = pb::BeginSnapshotRequest {
        key: key.0.clone(),
        orb_id,
        ..Default::default()
    };
    // A new orb waits for this, or else runs the project's setup.
    let mut tries = 5;
    let leave = loop {
        tries -= 1;
        match within(objects::client(sh).await?.begin_snapshot(ask.clone())).await {
            Err(e) if tries > 0 && e.downcast_ref() == Some(&Unheard::Silent) => {
                tracing::debug!(%key, error = %format!("{e:#}"), "asking for a project snapshot again");
                if !objects::again(sh, Duration::from_secs(1)).await {
                    return Err(e);
                }
            }
            said => break said?,
        }
    };
    if leave.id.is_empty() {
        return Ok(false);
    }
    let id = FetchId::parse(&leave.id)?;
    let r = bring(sh, id, &leave, key, image_ref, a).await;
    if !matches!(r, Ok(true)) {
        let _ = remove_dir(sh, Some(id)).await;
    }
    let bad = r.as_ref().err().and_then(|e| e.downcast_ref::<Bad>());
    let end = pb::EndSnapshotRequest {
        id: leave.id,
        fetched: matches!(r, Ok(true)),
        damaged: bad.map(|b| b.0.clone()).into_iter().collect(),
        ..Default::default()
    };
    if let Err(e) = within(objects::client(sh).await?.end_snapshot(end)).await {
        tracing::debug!(error = %format!("{e:#}"), "the end of a fetch was not reported");
    }
    r
}

async fn bring(
    sh: &Arc<Shared>,
    id: FetchId,
    leave: &pb::BeginSnapshotResponse,
    key: &ProjectSnapshotKey,
    image_ref: &str,
    a: &Arrival,
) -> Result<bool> {
    let store = crate::model::wire::store_access(leave.store.as_ref())?;
    let manifest = serde_json::from_str(&leave.manifest)?;
    // The orb gets a copy of it.
    let both = leave.bytes.saturating_mul(2);
    gc::make_room(sh, both).await;
    let room = sh.disk_room().saturating_sub(sh.disk_reserve);
    ensure!(
        room >= both,
        "it takes twice {} MiB, {} MiB are free above the agent's reserve",
        leave.bytes >> 20,
        room >> 20
    );
    let (written, _end) = track(sh, id, leave.bytes).context("it is being fetched")?;
    let token = sh.draining.child_token();
    let contact = objects::Contact::new(sh).await?;
    let v = objects::Version::open(sh, &contact, &leave.id, &store, &manifest, &token).await?;
    let raw = &v.manifest.meta;
    let meta: serde_json::Value = serde_json::from_slice(raw)?;
    ensure!(meta["key"] == key.as_str(), "it is another snapshot");
    let image = sh.images.as_ref().and_then(|i| i.get(image_ref).ok());
    if let Some(current) = image.and_then(|i| i.lineage)
        && meta["lineage"] != *current
    {
        tracing::info!(%key, "a project snapshot of another image lineage is not fetched");
        return Ok(false);
    }
    let _ = a.bytes.set((leave.bytes, written.clone()));
    let dir = make_dir(sh, id)?;
    let disk = dir.join("disk.raw");
    v.download(&disk, &written, &token).await?;
    // As `vm::publish_project` leaves them: jailed VMMs read through to it.
    let f = std::fs::File::open(&disk)?;
    f.set_permissions(PermissionsExt::from_mode(0o444))?;
    tokio::task::spawn_blocking(move || f.sync_all()).await??;
    std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755))?;
    vm::fsutil::write_json_atomic(&dir.join("meta.json"), &meta)?;
    vm::fsutil::fsync_dir(&dir)?;
    crate::crash_point!("agent::snapshot::fetched");
    let state = &sh.config.agent.state_dir;
    {
        let _bases = vm::BASES.read().await;
        vm::fsutil::create_private_dir(&state.join("projects"))?;
        vm::place_project(state, key, &dir)?;
        vm::mark_used(&self::dir(sh, key.as_str()));
        let k = key.clone();
        let record = move |c: &mut _| db::record_project_snapshot(c, &k, unix_ms_now());
        sh.db.call(record).await?;
    }
    sh.snapshot_published(key.as_str());
    sh.snapshots.set_stored(key.as_str(), Some(false));
    Ok(true)
}

/// Offers the store what is here, whenever there is more, until the agent stops.
pub(super) async fn run_loop(sh: Arc<Shared>) {
    if !sh.runtimes.values().any(|r| shares_snapshots(&sh, &**r)) {
        return;
    }
    loop {
        match offer_all(&sh).await {
            // One that it is built on may be replaced now.
            Ok(true) => continue,
            Ok(false) => {}
            // The coordinator is away, too old, or has no store: that is said elsewhere.
            Err(e) => {
                sh.snapshots.unsure.store(true, Relaxed);
                gc::count_cache(&sh).await;
                tracing::debug!(error = %format!("{e:#}"), "offering project snapshots to the store");
            }
        }
        tokio::select! {
            () = sh.draining.cancelled() => return,
            () = tokio::time::sleep(crate::wait(EVERY)) => {}
            () = sh.snapshots.published.notified() => {}
        }
    }
}

/// Whether one was stored, and there may be more. Fails if none can be offered now.
async fn offer_all(sh: &Arc<Shared>) -> Result<bool> {
    let ask = async |key: &str, only_ask| {
        let ask = pb::BeginSnapshotRequest {
            key: key.into(),
            only_ask,
            ..Default::default()
        };
        within(objects::client(sh).await?.begin_snapshot(ask)).await
    };
    // About all of them before the first upload, which may take long.
    let mut new = Vec::new();
    for key in sh.db.call(|c| db::list_project_snapshots(c)).await? {
        let said = ask(&key, true).await?;
        let stored = said.stored.then_some(said.replaced);
        sh.snapshots.set_stored(&key, stored);
        let dir = dir(sh, &key);
        if let (None, Ok(m), Ok(used)) = (stored, gc::read_meta(&dir), vm::last_used(&dir))
            && used.elapsed().unwrap_or_default() < LATELY
            && sh.snapshots.is_due(&key)
        {
            new.push((m.created, key));
        }
    }
    sh.snapshots.unsure.store(false, Relaxed);
    gc::count_cache(sh).await;
    sh.snapshots.asked.notify_one();
    // Parents first: what builds on them shares what they have.
    new.sort();
    for (_, key) in new {
        if sh.draining.is_cancelled() {
            break;
        }
        let leave = ask(&key, false).await?;
        if leave.id.is_empty() {
            continue;
        }
        let result = match put(sh, &key, leave).await {
            Ok(()) => "stored",
            Err(e) if e.is::<Cancelled>() => break,
            Err(e) => {
                tracing::warn!(key, error = %format!("{e:#}"), "storing a project snapshot");
                "failed"
            }
        };
        metrics::counter!("orbd_project_snapshot_uploads_total", "result" => result).increment(1);
        let worked = result == "stored";
        sh.snapshots.note(&key, worked);
        if worked {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Stores one that the coordinator takes, and tells it how that ended.
async fn put(sh: &Arc<Shared>, key: &str, leave: pb::BeginSnapshotResponse) -> Result<()> {
    let began = Instant::now();
    let r = store(sh, key, &leave).await;
    let (manifest, error) = match &r {
        Ok((m, _)) => (serde_json::to_string(m)?, String::new()),
        Err(e) if e.is::<Cancelled>() => Default::default(),
        Err(e) => (String::new(), format!("{e:#}")),
    };
    let end = pb::EndSnapshotRequest {
        id: leave.id,
        manifest,
        error,
        ..Default::default()
    };
    let mut tries = 5;
    let said = loop {
        tries -= 1;
        match within(objects::client(sh).await?.end_snapshot(end.clone())).await {
            Err(e) if tries > 0 && !e.is::<orbd_store::remote::Final>() => {
                if !objects::again(sh, Duration::from_secs(5)).await {
                    break Err(e);
                }
            }
            said => break said,
        }
    };
    let (_, report) = r?;
    said?;
    tracing::info!(
        key,
        stored_bytes = report.stored_bytes,
        read_bytes = report.read_bytes,
        secs = began.elapsed().as_secs(),
        "project snapshot stored"
    );
    Ok(())
}

async fn store(
    sh: &Arc<Shared>,
    key: &str,
    leave: &pb::BeginSnapshotResponse,
) -> Result<(orbd_store::manifest::Ref, orbd_store::put::PutReport)> {
    let access = crate::model::wire::store_access(leave.store.as_ref())?;
    let dir = dir(sh, key);
    let job = Job {
        scope: access.scope.clone(),
        keys: ScopeKeys::new(&access.scope, &access.key),
        task: *FetchId::parse(&leave.id)?.0.as_bytes(),
        base: match leave.manifest.is_empty() {
            true => None,
            false => Some(serde_json::from_str(&leave.manifest)?),
        },
        bad: HashSet::new(),
        disk: dir.join("disk.raw"),
        meta: tokio::fs::read(dir.join("meta.json")).await?,
    };
    let (cancel, whole) = (Cancel::default(), Whole::default());
    let contact = objects::Contact::new(sh).await?;
    let report = tokio::select! {
        r = objects::upload(sh, &contact, &leave.id, &job, &access, &cancel, &whole) => r,
        () = sh.draining.cancelled() => {
            cancel.cancel();
            Err(Cancelled.into())
        }
    }?;
    let stored = whole.0.into_inner().unwrap_or_else(|e| e.into_inner());
    Ok((stored.context("not all of it was stored")?, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fetch_is_judged_by_its_speed() {
        let s = Duration::from_secs;
        // A quarter in 20 s: the rest takes 60.
        assert!(in_time(750, 250, s(20), s(60)));
        assert!(!in_time(750, 250, s(20), s(59)));
        // Nothing came: it never ends. All came: it is as good as there.
        assert!(!in_time(1000, 0, s(20), s(180)));
        assert!(in_time(0, 1000, s(20), s(1)));

        // Silence counts only in the middle.
        let slow = |all, written, elapsed| is_too_slow((all, written, 0), s(elapsed), s(11), s(60));
        assert!(slow(1000, 999, 14));
        assert!(!slow(1000, 0, 14) && slow(1000, 0, 16));
        assert!(!slow(1000, 1000, 100));
        assert!(
            is_too_slow((1000, 1000, 0), s(1), s(0), s(0)),
            "no time is left"
        );
        // What came before the orb waited says nothing of the speed now.
        assert!(is_too_slow((1000, 900, 900), s(16), s(1), s(60)));
        assert!(!is_too_slow((1000, 950, 900), s(16), s(1), s(60)));
    }
}
