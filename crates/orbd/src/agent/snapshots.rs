//! Project snapshots and the store. What was published here goes there, whenever the disk and
//! the line have time; what a new orb starts from and this host lacks is fetched. From then on
//! the snapshot here is a copy, which [`super::gc`] deletes sooner.
//!
//! Nothing waits for an upload, and none of this can fail a spawn: an orb whose snapshot does not
//! arrive, or not in time, starts from its image.

use super::arrivals::{make_dir, remove_dir, track};
use super::objects::{self, within};
use super::{Shared, backup::Whole, db, gc, session::store_support};
use crate::model::{FetchId, InitialDiskSource, OrbDefinition, ProjectSnapshotKey, unix_ms_now};
use crate::runtime::{OpContext, Runtime, vm};
use anyhow::{Context, Result, ensure};
use orbd_proto::control::v1 as pb;
use orbd_store::crypto::ScopeKeys;
use orbd_store::put::Job;
use orbd_store::{Bad, Cancel, Cancelled};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// How often what is here is offered to the store, and how soon again if that failed.
const EVERY: Duration = Duration::from_secs(3600);
const RETRY: Duration = Duration::from_secs(300);
/// Of a spawn's time, what is kept for copying the disk and booting.
const SPARE: Duration = Duration::from_secs(60);
/// A fetch goes on this long before it is judged by its speed.
const JUDGE_AFTER: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(crate) struct Snapshots {
    /// Those here that the store has, as the coordinator said last.
    stored: Mutex<HashSet<String>>,
    fetches: Mutex<HashMap<String, Arc<Arrival>>>,
    /// There is a new one.
    pub published: Notify,
}

impl Snapshots {
    pub(super) fn stored(&self) -> HashSet<String> {
        let stored = self.stored.lock().unwrap_or_else(|e| e.into_inner());
        stored.clone()
    }

    fn set_stored(&self, key: &str, is: bool) {
        let mut stored = self.stored.lock().unwrap_or_else(|e| e.into_inner());
        match is {
            true => stored.insert(key.into()),
            false => stored.remove(key),
        };
    }
}

/// One that is being fetched, for all orbs that wait for it.
struct Arrival {
    began: Instant,
    /// All bytes, and those written, once that is known.
    bytes: OnceLock<(u64, Arc<AtomicU64>)>,
    over: CancellationToken,
}

fn dir(sh: &Shared, key: &str) -> PathBuf {
    sh.config.agent.state_dir.join("projects").join(key)
}

/// Whether the rest of `all` bytes arrives within `left`, at the speed of the first `elapsed`.
fn in_time(all: u64, written: u64, elapsed: Duration, left: Duration) -> bool {
    let rest = all.saturating_sub(written) as f64;
    rest * elapsed.as_secs_f64() <= written as f64 * left.as_secs_f64()
}

/// Sees to it that the project snapshot `orb` is to start from is here, if that can be in time.
pub(super) async fn have(sh: &Arc<Shared>, rt: &dyn Runtime, orb: &OrbDefinition, ctx: &OpContext) {
    let InitialDiskSource::ProjectSnapshot {
        snapshot,
        image_ref,
    } = &orb.spec.initial_disk
    else {
        return;
    };
    let key = &snapshot.key;
    if dir(sh, key.as_str()).join("disk.raw").is_file() || store_support(sh, rt).is_err() {
        return;
    }
    let arrival = {
        let mut now = sh
            .snapshots
            .fetches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        now.entry(key.0.clone())
            .or_insert_with(|| start_fetch(sh, orb, key, image_ref))
            .clone()
    };
    let until = ctx.work_deadline.checked_sub(SPARE);
    let mut said = false;
    loop {
        tokio::select! {
            () = arrival.over.cancelled() => return,
            () = ctx.cancel.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        let left = until.map_or(Duration::ZERO, |u| {
            u.saturating_duration_since(Instant::now())
        });
        let elapsed = arrival.began.elapsed();
        let (all, written) = match arrival.bytes.get() {
            Some((all, written)) => (*all, written.load(Relaxed)),
            None => (1, 0),
        };
        if !said && written > 0 {
            said = true;
            vm::log(
                ctx,
                &format!("fetching the project's snapshot, {} MiB", all >> 20),
            );
        }
        if left.is_zero()
            || elapsed > crate::wait(JUDGE_AFTER) && !in_time(all, written, elapsed, left)
        {
            vm::log(ctx, "the project's snapshot does not arrive in time");
            tracing::warn!(orb = %orb.id, %key, mib = written >> 20, of_mib = all >> 20,
                "a new orb does not wait for its project snapshot any longer");
            return;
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
        began: Instant::now(),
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
        let mut now = sh.snapshots.fetches.lock().unwrap_or_else(|e| e.into_inner());
        now.remove(key.as_str());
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
    let leave = within(objects::client(sh).await?.begin_snapshot(ask)).await?;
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
    let room = sh.disk_room().saturating_sub(sh.disk_reserve);
    ensure!(
        room >= leave.bytes.saturating_mul(2),
        "it takes twice {} MiB, {} MiB are free above the agent's reserve",
        leave.bytes >> 20,
        room >> 20
    );
    let (written, _end) = track(sh, id, leave.bytes).context("it is being fetched")?;
    let token = sh.draining.child_token();
    let v = objects::Version::open(sh, &leave.id, &store, &manifest, &token).await?;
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
    std::fs::set_permissions(&disk, PermissionsExt::from_mode(0o444))?;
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
    sh.snapshots.set_stored(key.as_str(), true);
    Ok(true)
}

/// Offers the store what is here, whenever there is more, until the agent stops.
pub(super) async fn run_loop(sh: Arc<Shared>) {
    if sh
        .runtimes
        .values()
        .all(|r| store_support(&sh, &**r).is_err())
    {
        return;
    }
    loop {
        let wait = match offer_all(&sh).await {
            Ok(true) => EVERY,
            Ok(false) => RETRY,
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "offering project snapshots to the store");
                RETRY
            }
        };
        tokio::select! {
            () = sh.draining.cancelled() => return,
            () = tokio::time::sleep(crate::wait(wait)) => {}
            () = sh.snapshots.published.notified() => {}
        }
    }
}

/// False: some are to be offered again soon.
async fn offer_all(sh: &Arc<Shared>) -> Result<bool> {
    let mut all = Vec::new();
    for key in sh.db.call(|c| db::list_project_snapshots(c)).await? {
        if let (Ok(m), Ok(used)) = (gc::read_meta(&dir(sh, &key)), vm::last_used(&dir(sh, &key))) {
            all.push((m.created, key, m, used));
        }
    }
    // Parents first: what builds on them shares what they have.
    all.sort_by_key(|(created, ..)| *created);
    let mut done = true;
    for (_, key, meta, used) in all {
        if sh.draining.is_cancelled() {
            break;
        }
        let unused = SystemTime::now().duration_since(used).unwrap_or_default();
        // One that is about to go is not worth it.
        let only_ask = unused >= gc::SUPERSEDED_IDLE;
        match offer(sh, &key, meta, only_ask).await {
            Ok(stored) => {
                sh.snapshots.set_stored(&key, stored);
                done &= stored || only_ask;
            }
            Err(e) if e.is::<Cancelled>() => break,
            Err(e) => {
                tracing::warn!(key, error = %format!("{e:#}"), "storing a project snapshot");
                sh.snapshots.set_stored(&key, false);
                done = false;
            }
        }
    }
    Ok(done)
}

/// Whether the store has it, now.
async fn offer(sh: &Arc<Shared>, key: &str, meta: gc::Meta, only_ask: bool) -> Result<bool> {
    let size = meta.size.context("its orb's size is not known")?;
    let ask = pb::BeginSnapshotRequest {
        key: key.into(),
        only_ask,
        parent: meta.parent.unwrap_or_default(),
        vcpus: size.vcpus,
        memory_bytes: size.memory_bytes,
        ..Default::default()
    };
    let leave = within(objects::client(sh).await?.begin_snapshot(ask)).await?;
    if leave.id.is_empty() {
        return Ok(leave.stored);
    }
    let began = Instant::now();
    let r = store(sh, key, &leave).await;
    // Said also if there is none, so that another host may store it.
    let manifest = match &r {
        Ok((m, _)) => serde_json::to_string(m)?,
        Err(_) => String::new(),
    };
    let end = pb::EndSnapshotRequest {
        id: leave.id,
        manifest,
        ..Default::default()
    };
    let mut tries = 5;
    let said = loop {
        tries -= 1;
        match within(objects::client(sh).await?.end_snapshot(end.clone())).await {
            Err(e) if tries > 0 && !e.is::<orbd_store::remote::Final>() => {
                tokio::time::sleep(Duration::from_secs(5)).await;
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
    Ok(true)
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
    let report = tokio::select! {
        r = objects::upload(sh, &leave.id, &job, &access, &cancel, &whole) => r,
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
        assert!(in_time(1000, 250, s(20), s(60)));
        assert!(!in_time(1000, 250, s(20), s(59)));
        // Nothing came: it never ends. All came: it is as good as there.
        assert!(!in_time(1000, 0, s(20), s(180)));
        assert!(in_time(1000, 1000, s(20), s(1)));
    }
}
