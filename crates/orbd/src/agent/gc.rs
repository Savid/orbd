//! Garbage collection of base disks (VM runtimes). Amp never deletes a project snapshot:
//! it reuses one for at most 72 hours, then names a new `ORB_SNAPSHOT_ID`. Image tags
//! move on to new digests, and each orbd build bakes a new guest integration. So
//! snapshots and prepared images pile up unless the agent deletes them.
//!
//! A project snapshot or prepared image is deleted once no orb on this host is built on
//! it (a QEMU orb's `vm.json` names it: its disk reads through to its base; a
//! Firecracker orb's disk is a standalone copy, so it pins nothing) and nothing has
//! used it for [`IDLE`]; a prepared image its reference moved on from (a tag now
//! resolved to a newer digest) already after [`STALE_IMAGE_IDLE`]. A spawn that creates
//! a disk from it counts as a use, and so does publishing it. The current image of a
//! prewarmed reference is kept. A project snapshot goes sooner when no image here can
//! use it any more (see [`DEAD_IDLE`]), or when Amp moved on to a newer one published
//! from it (see [`SUPERSEDED_IDLE`]). Collection runs at startup, hourly and after every
//! orb delete, under
//! [`crate::runtime::vm::BASES`], so no disk is created from a base while it runs.
//!
//! What the store has too is but a cache here. It goes after `ORBD_SNAPSHOT_CACHE_HOURS`
//! unused, or [`REPLACED_IDLE`] if there is a newer one, which is looked at every
//! [`LOOK`], and at once when the host needs the room ([`make_room`]).

use super::{Shared, db};
use crate::model::{GIB, unix_ms_now};
use crate::runtime::vm::{self, BASES, OrbSize, reflink};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long an unused base is kept: Amp names a project snapshot for at most 72 hours.
const IDLE: Duration = Duration::from_secs(72 * 3600);
/// How long a prepared image no reference resolves to any more (its tag moved on to a
/// newer digest) is kept once unused: spawns of the tag now get the newer one.
pub const STALE_IMAGE_IDLE: Duration = Duration::from_secs(6 * 3600);
/// How long an unused project snapshot is kept once Amp moved on to a newer one
/// published from it (see [`doomed_projects`]). Amp may still name the old one (it keeps
/// one per member on some repositories, which nothing here can tell); an orb it names
/// it for after it went fetches it from the store, or starts from its image.
const SUPERSEDED_IDLE: Duration = Duration::from_secs(12 * 3600);
/// The same for one that the store has, with a newer one of its family: no longer than a spawn
/// under way may name it. No sooner does any make room for what can do without.
const REPLACED_IDLE: Duration = Duration::from_secs(600);
/// How long an unused project snapshot is kept once its lineage is none of those the
/// images here resolve to ([`vm::initial_source`] passes it over for each of them). A
/// publication counts as a use, so the hour also keeps one from going before the pause
/// that published it has recorded it.
pub const DEAD_IDLE: Duration = Duration::from_secs(3600);
/// How long every image's lineage must have held before snapshots of other lineages
/// count as dead: an image pushed by mistake, or an orbd upgrade that changes the guest
/// lineage, rolled back within it keeps the projects' snapshots. Half a day leaves time
/// to notice and roll back, against the 72 hours they would otherwise wait.
pub const LINEAGE_SETTLE: Duration = Duration::from_secs(12 * 3600);
const EVERY: Duration = Duration::from_secs(3600);
/// How often in between, for what the store has too.
const LOOK: Duration = Duration::from_secs(120);
/// What a new orb should find free above the agent's reserve: the headroom that the coordinator
/// counts on by default.
pub(super) fn orb_room() -> u64 {
    fail::fail_point!("agent::gc::orb_room", |mib| mib
        .and_then(|m| m.parse::<u64>().ok())
        .expect("MiB")
        << 20);
    10 * GIB
}

/// Collects now, then hourly, whenever an orb was deleted, and as soon as a snapshot that the
/// store has too is due, until shutdown.
pub(super) async fn run_loop(sh: Arc<Shared>) {
    loop {
        collect(&sh).await;
        let next = tokio::time::Instant::now() + EVERY;
        loop {
            tokio::select! {
                _ = sh.shutdown.cancelled() => return,
                _ = tokio::time::sleep_until(next) => break,
                _ = sh.orb_deleted.notified() => break,
                _ = tokio::time::sleep(LOOK) => {}
                _ = sh.snapshots.asked.notified() => {}
            }
            if is_due(&sh) {
                break;
            }
        }
    }
}

/// How long one that the store has stays unused.
fn stays(replaced: bool, cache: Duration) -> Duration {
    match replaced {
        true => REPLACED_IDLE.min(cache),
        false => cache,
    }
}

/// Since when nothing used the base at `path`; zero if that is not known.
fn unused(path: &Path) -> Duration {
    let used = vm::last_used(path).ok();
    used.and_then(|t| t.elapsed().ok()).unwrap_or_default()
}

/// Whether one that the store has was unused for long enough, and no orb is built on it.
fn is_due(sh: &Shared) -> bool {
    let projects = sh.config.agent.state_dir.join("projects");
    let mut due = sh.snapshots.stored();
    due.retain(|key, replaced| {
        unused(&projects.join(key)) >= stays(*replaced, sh.config.agent.snapshot_cache)
    });
    if due.is_empty() {
        return false;
    }
    let mut in_use = sh.snapshots.wanted();
    in_use.extend(orb_bases(&sh.config.agent.state_dir).unwrap_or_default());
    let free = |key: &String| !in_use.contains(&format!("projects/{key}"));
    due.keys().any(free)
}

async fn collect(sh: &Arc<Shared>) {
    let state = sh.config.agent.state_dir.clone();
    if !state.join("orbs").is_dir() {
        return; // No VM runtime has run here.
    }
    // Under the lock, doomed bases are only renamed into the trash; deleting them (some
    // GiB each) waits until disk creation may go on.
    let bases = BASES.write().await;
    // Only a publication the agent recorded counts as evidence that a snapshot replaced
    // its parent; without the records, none does.
    let recorded: HashSet<String> = match sh.db.call(|c| db::list_project_snapshots(c)).await {
        Ok(keys) => keys.into_iter().collect(),
        Err(e) => {
            tracing::warn!(error = %e, "garbage collection: listing project snapshots");
            HashSet::new()
        }
    };
    let found = {
        let (state, images) = (state.clone(), sh.images.clone());
        let stored = (sh.snapshots.stored(), sh.config.agent.snapshot_cache);
        let wanted = sh.snapshots.wanted();
        tokio::task::spawn_blocking(move || {
            let mut in_use = orb_bases(&state)?;
            in_use.extend(wanted);
            let lineages = images
                .as_ref()
                .and_then(|s| s.current_lineages(IDLE, LINEAGE_SETTLE));
            let doomed = doomed_projects(
                &state,
                &in_use,
                &stored,
                lineages.as_ref(),
                &recorded,
                SystemTime::now(),
            );
            let images = match &images {
                Some(store) => {
                    let keys = in_use
                        .iter()
                        .filter_map(|b| b.strip_prefix("images/"))
                        .map(str::to_owned)
                        .collect();
                    store.collect_garbage(&keys, IDLE, STALE_IMAGE_IDLE)
                }
                None => Vec::new(),
            };
            Ok::<_, String>((doomed, images))
        })
        .await
    };
    let (doomed, images) = match found {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::warn!("garbage collection skipped: {e}");
            return;
        }
        Err(e) => {
            tracing::warn!("garbage collection failed: {e}");
            return;
        }
    };
    let projects = take_away(sh, doomed).await;
    drop(bases);

    let mut trashed: Vec<_> = projects
        .iter()
        .map(|p| p.trashed.clone())
        .chain(images.iter().map(|(_, t)| t.clone()))
        .collect();
    if let Some(store) = sh.images.clone() {
        trashed.extend(
            tokio::task::spawn_blocking(move || store.collect_blobs(IDLE))
                .await
                .unwrap_or_default(),
        );
    }
    remove(trashed).await;
    let projects_for = |why: Why| {
        projects
            .iter()
            .filter(|p| p.why == why)
            .map(|p| p.key.clone())
            .collect::<Vec<_>>()
    };
    if !projects.is_empty() || !images.is_empty() {
        tracing::info!(
            projects = ?projects_for(Why::Idle),
            stored_projects = ?projects_for(Why::Stored),
            superseded_projects = ?projects_for(Why::Superseded),
            dead_lineage_projects = ?projects_for(Why::DeadLineage),
            images = ?images.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
            "deleted project snapshots and images no orb is built on: unused for {}h ({}h if the \
             store has it), superseded and unused for {}h ({} min), or of a lineage no image here \
             has and unused for {}h",
            IDLE.as_secs() / 3600,
            sh.config.agent.snapshot_cache.as_secs() / 3600,
            SUPERSEDED_IDLE.as_secs() / 3600,
            REPLACED_IDLE.as_secs() / 60,
            DEAD_IDLE.as_secs() / 3600,
        );
    }
}

/// Forgets `doomed` and moves them into the trash, but none that an orb came to need meanwhile.
async fn take_away(sh: &Arc<Shared>, doomed: Vec<Doomed>) -> Vec<Trashed> {
    // Forgotten first, so the agent never records (or tells the coordinator it holds) a
    // snapshot that is gone; one forgotten but not moved (a crash between) is still
    // collected later.
    let mut forgotten = Vec::new();
    for d in doomed {
        let key = d.key.clone();
        match sh
            .db
            .call(move |c| db::forget_project_snapshot(c, &key))
            .await
        {
            Ok(()) => forgotten.push(d),
            Err(e) => tracing::warn!(error = %e, "forgetting a project snapshot; keeping it"),
        }
    }
    let (state, sh2) = (sh.config.agent.state_dir.clone(), sh.clone());
    let trash = move || {
        // A new orb wants its snapshot before it looks whether that is here, and until its disk
        // is made: from then on its recipe names what it is built on.
        sh2.snapshots.with_wanted(|mut in_use| {
            let bases = orb_bases(&state);
            let known = bases.map(|b| in_use.extend(b)).is_ok();
            let free = |d: &Doomed| known && !in_use.contains(&format!("projects/{}", d.key));
            let (go, stay): (Vec<_>, Vec<_>) = forgotten.into_iter().partition(free);
            (trash_projects(&state, go), stay)
        })
    };
    let (gone, stay) = tokio::task::spawn_blocking(trash).await.unwrap_or_default();
    for d in stay {
        let key = crate::model::ProjectSnapshotKey(d.key);
        let again = move |c: &mut _| db::record_project_snapshot(c, &key, unix_ms_now());
        if let Err(e) = sh.db.call(again).await {
            tracing::warn!(error = %e, "recording a project snapshot that stays");
        }
    }
    for t in &gone {
        sh.snapshots.set_stored(&t.key, None);
        metrics::counter!("orbd_project_snapshots_deleted_total", "reason" => t.why.label())
            .increment(1);
    }
    sh.snapshots_deleted(gone.iter().map(|t| t.key.clone()));
    gone
}

async fn remove(trashed: Vec<PathBuf>) {
    let removed = tokio::task::spawn_blocking(move || {
        for t in &trashed {
            if let Err(e) = vm::fsutil::remove(t) {
                tracing::warn!(path = %t.display(), error = %e, "deleting from the trash");
            }
        }
    });
    if let Err(e) = removed.await {
        tracing::warn!("garbage collection failed: {e}");
    }
}

/// A project snapshot that may go whenever its room is needed.
#[derive(Debug)]
struct Cached {
    key: String,
    path: PathBuf,
    unused: Duration,
    bytes: u64,
}

/// Those that the store has too, which no orb is built on or about to start from; the least
/// recently used first.
fn cached(
    state: &Path,
    stored: &HashMap<String, bool>,
    wanted: HashSet<String>,
) -> Result<Vec<Cached>, String> {
    let mut in_use = wanted;
    in_use.extend(orb_bases(state)?);
    let free = stored
        .keys()
        .filter(|k| !in_use.contains(&format!("projects/{k}")));
    let mut all: Vec<_> = free
        .map(|key| {
            let path = state.join("projects").join(key);
            Cached {
                unused: unused(&path),
                bytes: super::measure(&path).total,
                key: key.clone(),
                path,
            }
        })
        .collect();
    all.sort_by_key(|c| std::cmp::Reverse(c.unused));
    Ok(all)
}

/// The first of `all` that free `short` bytes. None if all of them do not.
fn enough(mut all: Vec<Cached>, short: u64) -> Vec<Cached> {
    let mut freed = 0;
    let n = all.iter().take_while(|c| {
        let more = freed < short;
        freed += c.bytes;
        more
    });
    let n = n.count();
    all.truncate(if freed >= short { n } else { 0 });
    all
}

async fn cached_here(sh: &Shared, stored: HashMap<String, bool>) -> Vec<Cached> {
    let state = sh.config.agent.state_dir.clone();
    let wanted = sh.snapshots.wanted();
    if stored.is_empty() {
        return Vec::new();
    }
    match tokio::task::spawn_blocking(move || cached(&state, &stored, wanted)).await {
        Ok(Ok(all)) => all,
        Ok(Err(e)) => {
            tracing::warn!("no project snapshot makes room: {e}");
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
}

/// Counts what [`need`] could free now, which the coordinator is told is free. That is nothing
/// where disks share blocks (reflinks), or while nobody says what the store has.
pub(super) async fn count_cache(sh: &Shared) {
    let bytes = match reflink::expected() {
        true => 0,
        false => {
            let all = cached_here(sh, sh.snapshots.stored()).await;
            all.iter().map(|c| c.bytes).sum()
        }
    };
    sh.disk_cached.store(bytes, Relaxed);
}

/// Deletes project snapshots that the store has too, so that `want` bytes are free above the
/// agent's reserve. None that was used lately.
pub(super) async fn make_room(sh: &Arc<Shared>, want: u64) {
    give_way(sh, false, move |sh| sh.room_short(want)).await;
}

/// The same so that `bytes` are free in all, for what cannot do without: any goes for that, also
/// while nobody says whether the store still has it. At worst an orb starts from its image then.
pub(super) async fn need(sh: &Arc<Shared>, bytes: u64) {
    let short = move |sh: &Shared| bytes.saturating_sub(sh.disk_stats().0);
    give_way(sh, true, short).await;
}

/// Frees `bytes` in all for one who writes them now, or better what all running orbs need to be
/// saved, as they may be at once. Returns what is free then.
pub(super) async fn room_to_write(sh: &Arc<Shared>, bytes: u64) -> u64 {
    need(sh, bytes.max(to_save(sh))).await;
    need(sh, bytes).await;
    sh.disk_stats().0
}

/// What saving all running orbs, and what is committed, takes.
fn to_save(sh: &Shared) -> u64 {
    let running = sh.reserved_total().memory_bytes;
    running.saturating_add(sh.disk_committed())
}

/// Whether one more orb may be built on the snapshot `key`, which then stays as long as the orb.
/// Not if its room was counted as free, and all running orbs could not be saved without that.
pub(super) async fn may_stay(sh: &Arc<Shared>, key: &str) -> bool {
    let all = to_save(sh).saturating_add(crate::runtime::qemu::CHECKPOINT_MARGIN);
    need(sh, all).await;
    sh.disk_stats().0 >= all
        || reflink::expected()
        || !sh.snapshots.last_stored().contains_key(key)
        || orb_bases(&sh.config.agent.state_dir)
            .is_ok_and(|b| b.contains(&format!("projects/{key}")))
}

/// Deletes the least recently used first until nothing is `short`; none if that is not enough, or
/// frees nothing. Those used lately, or stored for all that is known, only if it is a `must`.
async fn give_way(sh: &Arc<Shared>, must: bool, short: impl Fn(&Shared) -> u64 + Send + 'static) {
    if short(sh) == 0 || reflink::expected() {
        return;
    }
    let sh = sh.clone();
    // Goes on if nobody waits for it any more: what is in the trash must go.
    let made = sh.tasks.clone().spawn(async move {
        let _one = sh.snapshots.making_room.lock().await;
        let stored = match must {
            true => sh.snapshots.last_stored(),
            false => sh.snapshots.stored(),
        };
        let mut all = cached_here(&sh, stored).await;
        all.retain(|c| must || c.unused >= REPLACED_IDLE);
        let doomed = enough(all, short(&sh));
        if doomed.is_empty() {
            return;
        }
        let bytes: HashMap<_, _> = doomed.iter().map(|c| (c.key.clone(), c.bytes)).collect();
        let doomed = doomed.into_iter().map(|c| Doomed {
            key: c.key,
            path: c.path,
            why: Why::Room,
        });
        let gone = take_away(&sh, doomed.collect()).await;
        tracing::info!(projects = ?gone.iter().map(|t| &t.key).collect::<Vec<_>>(),
            "deleted project snapshots that the store has too: the host needs the room");
        let freed: u64 = gone.iter().map(|t| bytes[&t.key]).sum();
        remove(gone.into_iter().map(|t| t.trashed).collect()).await;
        let n = &sh.disk_allocated;
        n.fetch_sub(freed.min(n.load(Relaxed)), Relaxed);
        count_cache(&sh).await;
    });
    let _ = made.await;
}

/// Every base directory (`images/<key>`, `projects/<key>`) an orb in `<state>/orbs`
/// is built on (QEMU orbs only). Fails, so nothing is deleted, if any orb's recipe cannot be read.
fn orb_bases(state: &Path) -> Result<HashSet<String>, String> {
    let dir = state.join("orbs");
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut bases = HashSet::new();
    for e in entries {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        if crate::model::OrbId::parse(&e.file_name().to_string_lossy()).is_err() {
            continue;
        }
        let path = e.path().join("vm.json");
        let json = match std::fs::read(&path) {
            Ok(j) => j,
            // Deleted since the listing (orb deletes do not wait for this lock).
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && !e.path().exists() => {
                continue;
            }
            Err(err) => return Err(format!("{}: {err}", path.display())),
        };
        let found = crate::runtime::qemu::recipe_bases(&json)
            .or_else(|| crate::runtime::firecracker::recipe_bases(&json))
            .ok_or_else(|| format!("{}: not a recipe this agent knows", path.display()))?;
        bases.extend(found);
    }
    Ok(bases)
}

/// Why a project snapshot was deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// Unused for [`IDLE`].
    Idle,
    /// In the store, and unused for `ORBD_SNAPSHOT_CACHE_HOURS`.
    Stored,
    /// Superseded and unused for [`SUPERSEDED_IDLE`], or [`REPLACED_IDLE`].
    Superseded,
    /// In the store, and the host needed the room.
    Room,
    /// Of a lineage no image here has, and unused for [`DEAD_IDLE`].
    DeadLineage,
}

impl Why {
    fn label(self) -> &'static str {
        match self {
            Why::Idle => "idle",
            Why::Stored => "stored",
            Why::Superseded => "superseded",
            Why::Room => "room",
            Why::DeadLineage => "dead_lineage",
        }
    }
}

/// A project snapshot to delete.
#[derive(Debug)]
struct Doomed {
    key: String,
    path: PathBuf,
    why: Why,
}

/// A project snapshot moved into the trash.
#[derive(Debug)]
struct Trashed {
    key: String,
    trashed: PathBuf,
    why: Why,
}

/// What a project snapshot's `meta.json` says about it.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Meta {
    /// The image lineage it descends from.
    pub lineage: Option<String>,
    /// The snapshot its source orb's disk was created from (None: an image, or not known).
    pub parent: Option<String>,
    /// When it was published.
    pub created: Option<SystemTime>,
    /// Its source orb's size (None: not known).
    pub size: Option<OrbSize>,
}

/// Reads a project snapshot's `meta.json`. A missing or unparsable one says nothing
/// (no lineage); any other error is Err, and the snapshot is only collected once idle.
pub(super) fn read_meta(dir: &Path) -> std::io::Result<Meta> {
    let bytes = match std::fs::read(dir.join("meta.json")) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Meta::default()),
        Err(e) => return Err(e),
    };
    let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(Meta::default());
    };
    let str_of = |k: &str| meta.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    Ok(Meta {
        lineage: str_of("lineage"),
        parent: str_of("parent"),
        created: meta
            .get("created_unix_ms")
            .and_then(|v| v.as_u64())
            .map(|ms| UNIX_EPOCH + Duration::from_millis(ms)),
        size: meta
            .get("size")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
    })
}

/// The project snapshots to delete, none of them in `in_use`:
/// - unused for [`IDLE`];
/// - among `stored`, which can be fetched again and may be replaced, and unused for as long as
///   [`stays`] says;
/// - dead: with `lineages` (see [`crate::image::ImageStore::current_lineages`]) known,
///   of none of them (or of no recorded lineage), and unused for [`DEAD_IDLE`];
/// - superseded and unused for [`SUPERSEDED_IDLE`]. P is superseded by C when C was
///   published later from an orb created from P, of P's size, and nothing used P since;
///   C stays (it is not deleted here, nor dead), was recorded (`recorded`), and was used
///   since its publication (Amp names it).
fn doomed_projects(
    state: &Path,
    in_use: &HashSet<String>,
    stored: &(HashMap<String, bool>, Duration),
    lineages: Option<&HashSet<String>>,
    recorded: &HashSet<String>,
    now: SystemTime,
) -> Vec<Doomed> {
    struct Snap {
        key: String,
        path: PathBuf,
        /// None: unreadable; only the idle rule applies.
        meta: Option<Meta>,
        last_used: SystemTime,
        marked_used: Option<SystemTime>,
        dead: bool,
    }
    let mut snaps = Vec::new();
    for e in std::fs::read_dir(state.join("projects"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let (key, path) = (e.file_name().to_string_lossy().into_owned(), e.path());
        let last_used = match vm::last_used(&path) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(key, error = %e, "garbage collection: no use time; keeping it");
                continue;
            }
        };
        let meta = match read_meta(&path) {
            Ok(m) => Some(m),
            Err(e) => {
                tracing::warn!(key, error = %e, "garbage collection: unreadable meta.json");
                None
            }
        };
        let dead = match (&meta, lineages) {
            (Some(m), Some(ls)) => m.lineage.as_ref().is_none_or(|l| !ls.contains(l)),
            _ => false,
        };
        snaps.push(Snap {
            marked_used: vm::marked_used(&path),
            key,
            path,
            meta,
            last_used,
            dead,
        });
    }
    let unused = |s: &Snap| now.duration_since(s.last_used).unwrap_or_default();
    let mut doomed: HashMap<&str, Why> = HashMap::new();
    for s in &snaps {
        if in_use.contains(&format!("projects/{}", s.key)) {
            continue;
        }
        let replaced = stored.0.get(&s.key).copied();
        if unused(s) >= IDLE {
            doomed.insert(&s.key, Why::Idle);
        } else if let Some(r) = replaced
            && unused(s) >= stays(r, stored.1)
        {
            doomed.insert(&s.key, if r { Why::Superseded } else { Why::Stored });
        } else if s.dead && unused(s) >= DEAD_IDLE {
            doomed.insert(&s.key, Why::DeadLineage);
        }
    }
    let by_key: HashMap<&str, &Snap> = snaps.iter().map(|s| (s.key.as_str(), s)).collect();
    let superseded: HashSet<&str> = snaps
        .iter()
        .filter(|c| !c.dead && !doomed.contains_key(c.key.as_str()))
        .filter(|c| recorded.contains(&c.key))
        .filter_map(|c| {
            let cm = c.meta.as_ref()?;
            let created = cm.created?;
            // Used since it was published: Amp names it.
            c.marked_used.filter(|t| *t > created)?;
            let p = by_key.get(cm.parent.as_deref()?)?;
            let pm = p.meta.as_ref()?;
            let later = pm.created.is_some_and(|t| t < created);
            let unused_since = p.last_used < created;
            let same_size = cm.size.is_some() && cm.size == pm.size;
            (later && unused_since && same_size).then_some(p.key.as_str())
        })
        .collect();
    for s in &snaps {
        if superseded.contains(s.key.as_str())
            && !doomed.contains_key(s.key.as_str())
            && !in_use.contains(&format!("projects/{}", s.key))
            && unused(s) >= SUPERSEDED_IDLE
        {
            doomed.insert(&s.key, Why::Superseded);
        }
    }
    snaps
        .iter()
        .filter_map(|s| {
            Some(Doomed {
                why: *doomed.get(s.key.as_str())?,
                key: s.key.clone(),
                path: s.path.clone(),
            })
        })
        .collect()
}

/// Moves `doomed` into the trash; returns where each one went.
fn trash_projects(state: &Path, doomed: Vec<Doomed>) -> Vec<Trashed> {
    let mut trashed = Vec::new();
    for d in doomed {
        match vm::fsutil::move_to_trash(&d.path, &state.join("trash")) {
            Ok(Some(t)) => trashed.push(Trashed {
                key: d.key,
                trashed: t,
                why: d.why,
            }),
            Ok(None) => {}
            Err(e) => {
                let key = &d.key;
                tracing::warn!(key, error = %e, "deleting an unused project snapshot");
            }
        }
    }
    trashed
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);
    const SIZE: OrbSize = OrbSize {
        vcpus: 2,
        memory_bytes: 1 << 31,
    };

    fn ago(path: &Path, by: Duration) {
        let t = SystemTime::now() - by;
        std::fs::File::open(path).unwrap().set_modified(t).unwrap();
    }

    fn unix_ms(by: Duration) -> u64 {
        (SystemTime::now() - by)
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    /// A project snapshot `key` published `published` ago with `meta` (to which its
    /// `created_unix_ms` is added unless given), last marked used `used` ago.
    fn snapshot(
        state: &Path,
        key: &str,
        mut meta: serde_json::Value,
        published: Duration,
        used: Option<Duration>,
    ) {
        let dir = state.join("projects").join(key);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(m) = meta.as_object_mut() {
            m.entry("created_unix_ms")
                .or_insert_with(|| unix_ms(published).into());
        }
        std::fs::write(dir.join("meta.json"), meta.to_string()).unwrap();
        if let Some(used) = used {
            vm::mark_used(&dir);
            ago(&dir.join("last_used"), used);
        }
        ago(&dir, published);
    }

    /// A snapshot of lineage "new" published with `parent` from an orb of `size`.
    fn child(parent: Option<&str>, size: OrbSize) -> serde_json::Value {
        serde_json::json!({"lineage": "new", "parent": parent, "size": size})
    }

    /// An orb directory `n` with `recipe` as its `vm.json`; returns the orb id.
    fn orb(state: &Path, n: u8, recipe: String) -> String {
        let id = format!("01a17b00-0000-7000-8000-0000000000{n:02}");
        let dir = state.join("orbs").join(&id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vm.json"), recipe).unwrap();
        id
    }

    /// What collection would delete, sorted, with why.
    fn doomed(state: &Path, lineages: Option<&[&str]>, recorded: &[&str]) -> Vec<(String, Why)> {
        let in_use = orb_bases(state).unwrap();
        let lineages: Option<HashSet<String>> =
            lineages.map(|l| l.iter().map(|s| s.to_string()).collect());
        let recorded: HashSet<String> = recorded.iter().map(|s| s.to_string()).collect();
        let mut d: Vec<_> = doomed_projects(
            state,
            &in_use,
            &(
                [("p-stored", false), ("p-replaced", true)]
                    .map(|(k, r)| (k.to_owned(), r))
                    .into(),
                4 * HOUR,
            ),
            lineages.as_ref(),
            &recorded,
            SystemTime::now(),
        )
        .into_iter()
        .map(|d| (d.key, d.why))
        .collect();
        d.sort_by(|a, b| a.0.cmp(&b.0));
        d
    }

    fn of(keys: &[(&str, Why)]) -> Vec<(String, Why)> {
        keys.iter().map(|(k, w)| (k.to_string(), *w)).collect()
    }

    /// A QEMU orb's `vm.json` as the runtime writes it, built on `base` (`images/<key>`
    /// or `projects/<key>`).
    fn qemu_recipe(state: &Path, base: &str) -> String {
        let (kind, key) = base.split_once('/').unwrap();
        let (source, file) = match kind {
            "images" => (
                serde_json::json!({"kind": "image", "image_ref": "r", "key": key, "manifest_digest": "d"}),
                "rootfs.ext4",
            ),
            _ => (
                serde_json::json!({"kind": "project_snapshot", "key": key}),
                "disk.raw",
            ),
        };
        serde_json::json!({
            "orb": crate::model::OrbId::generate(),
            "vcpus": 2, "memory_bytes": 1u64 << 31, "disk_bytes": 1u64 << 32,
            "base": {
                "source": source.to_string(),
                "path": state.join(base).join(file),
                "size": 1, "inode": 1, "mtime_ns": 1,
            },
            "net": {"backend": {"kind": "user"}, "mac": "m", "ipv4_cidr": "c",
                    "ipv4_gateway": "g", "mtu": 1500},
            "created_unix_ms": 1,
        })
        .to_string()
    }

    /// A Firecracker orb's `vm.json` as the runtime writes it, copied from `base`.
    fn firecracker_recipe(base: &str) -> String {
        let (kind, key) = base.split_once('/').unwrap();
        let source = match kind {
            "images" => {
                serde_json::json!({"kind": "image", "image_ref": "r", "key": key, "manifest_digest": "d"})
            }
            _ => serde_json::json!({"kind": "project_snapshot", "key": key}),
        };
        let orb = crate::model::OrbId::generate();
        serde_json::json!({
            "orb": orb,
            "vcpus": 2, "memory_bytes": 1u64 << 31, "disk_bytes": 1u64 << 32,
            "source": source,
            "net": {"backend": {"kind": "tap", "netns": format!("orbd-{orb}"), "index": 1},
                    "mac": "m", "ipv4_cidr": "c", "ipv4_gateway": "g", "mtu": 1500},
            "created_unix_ms": 1,
        })
        .to_string()
    }

    /// A Firecracker orb's disk is a standalone copy: the base it was copied from goes
    /// once idle, like one no orb was ever built on; deleting moves it into the trash.
    #[test]
    fn firecracker_orbs_pin_no_base() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        orb(state, 0, firecracker_recipe("projects/copied"));
        orb(state, 1, firecracker_recipe("images/k1"));
        snapshot(state, "copied", serde_json::json!({}), 96 * HOUR, None);

        let in_use = orb_bases(state).unwrap();
        assert!(in_use.is_empty(), "{in_use:?}");
        let d = doomed_projects(
            state,
            &in_use,
            &Default::default(),
            None,
            &HashSet::new(),
            SystemTime::now(),
        );
        let trashed = trash_projects(state, d);
        assert_eq!(trashed.len(), 1);
        assert_eq!(
            (trashed[0].key.as_str(), trashed[0].why),
            ("copied", Why::Idle)
        );
        assert!(
            trashed[0].trashed.join("meta.json").is_file(),
            "moved, not deleted"
        );
        assert!(!state.join("projects/copied").exists());
    }

    /// Only a project snapshot that no orb is built on and nothing used for the idle
    /// time is deleted; an orb recipe that cannot be read stops all deletion.
    #[test]
    fn deletes_only_unused_idle_project_snapshots() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        orb(state, 0, qemu_recipe(state, "projects/built-on"));
        orb(state, 1, qemu_recipe(state, "images/k1"));
        let none = serde_json::json!({});
        snapshot(state, "built-on", none.clone(), 96 * HOUR, None);
        snapshot(state, "idle", none.clone(), 96 * HOUR, None);
        snapshot(state, "fresh", none.clone(), HOUR, None);
        // One can be fetched again.
        snapshot(state, "p-stored", none.clone(), 5 * HOUR, None);
        snapshot(state, "p-only-here", none.clone(), 30 * HOUR, None);
        snapshot(state, "p-replaced", none.clone(), HOUR / 4, None);
        snapshot(state, "used-lately", none, 96 * HOUR, Some(HOUR));

        assert_eq!(
            orb_bases(state).unwrap(),
            HashSet::from(["projects/built-on".to_owned(), "images/k1".to_owned()])
        );
        assert_eq!(
            doomed(state, None, &[]),
            of(&[
                ("idle", Why::Idle),
                ("p-replaced", Why::Superseded),
                ("p-stored", Why::Stored)
            ])
        );
        vm::mark_used(&state.join("projects/p-replaced"));
        vm::mark_used(&state.join("projects/p-stored"));
        assert_eq!(doomed(state, None, &[]), of(&[("idle", Why::Idle)]));

        let broken = state.join("orbs/01a17b00-0000-7000-8000-000000000009");
        std::fs::create_dir_all(&broken).unwrap();
        assert!(
            orb_bases(state).is_err(),
            "an orb directory without vm.json"
        );
        std::fs::write(broken.join("vm.json"), b"{").unwrap();
        assert!(orb_bases(state).is_err(), "an unreadable vm.json");
    }

    /// What makes room is in the store, and no orb is built on it or about to start from it. The
    /// least recently used goes first, and no more than it takes. If all are too few, none goes.
    #[test]
    fn the_least_recently_used_make_room() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        orb(state, 0, qemu_recipe(state, "projects/built-on"));
        let none = serde_json::json!({});
        let ages = [("built-on", 9), ("b", 3), ("a", 5), ("wanted", 8), ("c", 1)];
        for (key, hours) in ages.into_iter().chain([("only-here", 9)]) {
            snapshot(state, key, none.clone(), hours * HOUR, None);
        }
        let stored = ages.map(|(k, _)| (k.to_owned(), false)).into();
        let wanted = HashSet::from(["projects/wanted".to_owned()]);
        let mut all = cached(state, &stored, wanted).unwrap();
        assert!(all.iter().all(|c| c.bytes > 0));
        all.iter_mut().for_each(|c| c.bytes = 10);
        let keys = |all: Vec<Cached>| all.into_iter().map(|c| c.key).collect::<Vec<_>>();
        let again = || {
            all.iter().map(|c| Cached {
                key: c.key.clone(),
                path: c.path.clone(),
                ..*c
            })
        };
        assert_eq!(keys(enough(again().collect(), 0)), [""; 0]);
        assert_eq!(keys(enough(again().collect(), 10)), ["a"]);
        assert_eq!(keys(enough(again().collect(), 11)), ["a", "b"]);
        assert_eq!(keys(enough(again().collect(), 30)), ["a", "b", "c"]);
        assert_eq!(keys(enough(again().collect(), 31)), [""; 0], "not enough");
    }

    /// With the current lineages known, a snapshot of none of them (or of no recorded
    /// lineage, or with a meta.json that does not parse) goes once unused for an hour,
    /// unless a QEMU orb is built on it or its meta.json cannot be read; with them not
    /// known, only idle ones go.
    #[test]
    fn dead_lineage_snapshots_go_after_an_hour() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        orb(state, 1, qemu_recipe(state, "projects/old-built-on"));
        let old = serde_json::json!({"lineage": "old"});
        snapshot(state, "old-built-on", old.clone(), 2 * HOUR, None);
        snapshot(state, "old-unused", old.clone(), 2 * HOUR, None);
        snapshot(
            state,
            "old-just-published",
            old,
            Duration::from_secs(600),
            None,
        );
        snapshot(state, "unrecorded", serde_json::json!({}), 2 * HOUR, None);
        snapshot(
            state,
            "current",
            serde_json::json!({"lineage": "new"}),
            2 * HOUR,
            None,
        );
        let garbled = state.join("projects/garbled");
        std::fs::create_dir_all(&garbled).unwrap();
        std::fs::write(garbled.join("meta.json"), b"{not json").unwrap();
        ago(&garbled, 2 * HOUR);
        // meta.json a directory: reading it fails, not with NotFound.
        let unreadable = state.join("projects/unreadable");
        std::fs::create_dir_all(unreadable.join("meta.json")).unwrap();
        ago(&unreadable, 2 * HOUR);

        assert_eq!(
            doomed(state, None, &[]),
            [],
            "lineages not known: nothing is dead"
        );
        assert_eq!(
            doomed(state, Some(&["new"]), &[]),
            of(&[
                ("garbled", Why::DeadLineage),
                ("old-unused", Why::DeadLineage),
                ("unrecorded", Why::DeadLineage),
            ])
        );
        assert_eq!(
            doomed(state, Some(&["new", "old"]), &[]),
            of(&[
                ("garbled", Why::DeadLineage),
                ("unrecorded", Why::DeadLineage)
            ]),
            "a lineage one image has is alive"
        );
        ago(&unreadable, 96 * HOUR);
        assert!(
            doomed(state, Some(&["new"]), &[]).contains(&("unreadable".into(), Why::Idle)),
            "the idle rule still applies"
        );
    }

    /// P is superseded by C (and goes once unused for 12 hours) only when C was published
    /// from an orb created from P, later than P, of P's size, nothing used P since, and
    /// C stays, was recorded and was used since its publication.
    #[test]
    fn superseded_needs_a_later_adopted_child_of_its_size() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        std::fs::create_dir_all(state.join("orbs")).unwrap();
        let image = || child(None, SIZE);
        let big = OrbSize {
            vcpus: 8,
            memory_bytes: 1 << 34,
        };
        // P published 40h ago, last used (an orb created from it) 30h ago; C published
        // from that orb 29h ago, named since (used 1h ago).
        let family = |p: &str, c: &str, p_used: Duration, c_meta: serde_json::Value, c_used| {
            snapshot(state, p, image(), 40 * HOUR, Some(p_used));
            snapshot(state, c, c_meta, 29 * HOUR, c_used);
        };
        family("p", "c", 30 * HOUR, child(Some("p"), SIZE), Some(HOUR));
        // Amp named P again after C was published: P is live.
        family(
            "p-named-again",
            "c2",
            2 * HOUR,
            child(Some("p-named-again"), SIZE),
            Some(HOUR),
        );
        // C never used since its publication: not adopted.
        family(
            "p-unadopted",
            "c3",
            30 * HOUR,
            child(Some("p-unadopted"), SIZE),
            None,
        );
        // C not recorded (see below).
        family(
            "p-unrecorded",
            "c4",
            30 * HOUR,
            child(Some("p-unrecorded"), SIZE),
            Some(HOUR),
        );
        // A large orb created from a small snapshot: another size.
        family(
            "p-small",
            "c5",
            30 * HOUR,
            child(Some("p-small"), big),
            Some(HOUR),
        );
        // C's size not known (no size, no source orb).
        family(
            "p-unsized",
            "c6",
            30 * HOUR,
            serde_json::json!({"lineage": "new", "parent": "p-unsized"}),
            Some(HOUR),
        );
        // Published earlier than its "parent" (a republished key, or a cycle).
        snapshot(state, "p-later", image(), 20 * HOUR, Some(20 * HOUR));
        snapshot(
            state,
            "c7",
            child(Some("p-later"), SIZE),
            29 * HOUR,
            Some(HOUR),
        );
        // C is of a dead lineage, deleted in this same pass.
        snapshot(state, "p-dead-child", image(), 40 * HOUR, Some(30 * HOUR));
        snapshot(
            state,
            "c8",
            serde_json::json!({"lineage": "old", "parent": "p-dead-child", "size": SIZE}),
            29 * HOUR,
            Some(2 * HOUR),
        );
        // Its own parent.
        snapshot(
            state,
            "self",
            child(Some("self"), SIZE),
            29 * HOUR,
            Some(HOUR),
        );
        // P used 6 hours ago, before C: superseded, but not unused for long enough.
        snapshot(state, "p-recent", image(), 8 * HOUR, Some(6 * HOUR));
        snapshot(
            state,
            "c9",
            child(Some("p-recent"), SIZE),
            5 * HOUR,
            Some(HOUR),
        );

        let recorded = ["c", "c2", "c3", "c5", "c6", "c7", "c8", "c9", "self"];
        assert_eq!(
            doomed(state, Some(&["new"]), &recorded),
            of(&[("c8", Why::DeadLineage), ("p", Why::Superseded)])
        );
        assert_eq!(
            doomed(state, None, &recorded),
            of(&[("p", Why::Superseded), ("p-dead-child", Why::Superseded)]),
            "with lineages not known, nothing is dead: c8 supersedes its parent"
        );
    }
}
