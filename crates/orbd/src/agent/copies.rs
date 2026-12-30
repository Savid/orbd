//! Which version of an orb this host holds.
//!
//! An orb that sleeps in the store has a version there, and hosts may hold copies of it. That
//! the files here are such a copy, and of which version, is a row in the agent's database
//! ([`db::Copy`]): written once they are complete and the version is recorded, and deleted in
//! the transaction that accepts a command for the orb, before anything can write to them
//! ([`db::decide_delivery`]). A start names the version it means; it is accepted only if the row
//! names the same and the files are as they were then, by their sizes and times. So whatever a
//! host missed while it was away, or a crash left behind, never starts as something it is not.

use super::arrivals::{failed, make_dir, remove_dir, runtime_failure, track, would_take};
use super::{Shared, db, executor, maintenance};
use crate::model::{
    CommandFailure, FailureCode, Fetch, FetchId, OrbDefinition, OrbId, OrbState, StableOrbState,
    wire,
};
use anyhow::{Context, Result, ensure};
use orbd_proto::control::v1 as pb;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// How long deleting a copy may take.
const DELETE_BUDGET: Duration = Duration::from_secs(900);

/// An order about this host's copy of an orb.
pub(crate) struct Order {
    orb: OrbDefinition,
    generation: u64,
    version: String,
    /// To have a copy of that, and what ends it; else it is to go.
    fetch: Option<(Fetch, CancellationToken)>,
}

/// By orb: which version, by which fetch, and what ends it.
pub(crate) type Fetching = Mutex<HashMap<OrbId, (String, FetchId, CancellationToken)>>;

/// The files a wake of the orb would read, as they are now: names, sizes and times of change.
async fn stamp(sh: &Shared, orb: &OrbDefinition) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let id = orb.id;
    let row = sh.db.call(move |c| db::get_orb(c, id)).await?;
    let checkpoint = match row.and_then(|r| r.last_state) {
        Some(OrbState::Known { state }) => match state {
            StableOrbState::Sleeping { checkpoint } => Some(checkpoint),
            StableOrbState::DiskOnlyStopped { .. } => None,
            other => anyhow::bail!("the orb is {other:?}"),
        },
        other => anyhow::bail!("the orb is {other:?}"),
    };
    let rt = executor::runtime_for(sh, orb).context("no such runtime here")?;
    let soon = Instant::now() + Duration::from_secs(20);
    let ctx = maintenance::context(id, 0, soon, soon);
    let mut files = Vec::new();
    for f in rt.export(orb, checkpoint.as_ref(), &ctx).await?.files {
        let m = tokio::fs::metadata(&f.path)
            .await
            .with_context(|| f.name.clone())?;
        files.push((f.name, m.len(), m.mtime(), m.mtime_nsec()));
    }
    Ok(serde_json::to_string(&files)?)
}

/// What the orb's files are, if they are `version`, for [`db::decide_delivery`] to compare. If
/// they can't be read, also not a moment later, they are nothing.
pub(super) async fn named(sh: &Shared, orb: &OrbDefinition, version: String) -> db::Copy {
    let mut tries = 3;
    let stamp = loop {
        tries -= 1;
        match stamp(sh, orb).await {
            Ok(s) => break s,
            Err(e) => {
                tracing::warn!(orb = %orb.id, error = %format!("{e:#}"), tries, "reading what this host has of an orb");
            }
        }
        if tries == 0 {
            break String::new(); // as no row has it
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    db::Copy { version, stamp }
}

/// The orb's files, not used since its command `generation`, were stored as `version`.
pub(super) async fn record(
    sh: &Shared,
    orb: &OrbDefinition,
    generation: u64,
    version: String,
) -> Result<()> {
    let stamp = stamp(sh, orb).await?;
    let (id, copy) = (orb.id, db::Copy { version, stamp });
    let is = sh
        .db
        .call(move |c| db::record_copy(c, id, generation, &copy))
        .await?;
    if !is {
        tracing::debug!(orb = %id, "used while it was stored: no copy of that");
    }
    Ok(())
}

/// Tells the coordinator which copies are here: of `orb`, or all of them.
pub(super) async fn report(sh: &Shared, orb: Option<OrbId>) -> Result<()> {
    report_with(sh, orb, None).await
}

/// `not`: why that fetch did not bring it.
async fn report_with(
    sh: &Shared,
    orb: Option<OrbId>,
    not: Option<(FetchId, CommandFailure)>,
) -> Result<()> {
    let copies = sh.db.call(move |c| db::copies(c, orb)).await?;
    let ev = pb::agent_event::Event::Copies(pb::Copies {
        orb_id: orb.map(|o| o.to_string()).unwrap_or_default(),
        copies: copies
            .into_iter()
            .map(|(orb_id, version)| pb::Copy { orb_id, version })
            .collect(),
        failure: not.as_ref().map(|(_, f)| f.into()),
        failed_fetch_id: not.map(|(id, _)| id.to_string()).unwrap_or_default(),
    });
    sh.send_control_wait(pb::AgentEvent { event: Some(ev) })
        .await;
    Ok(())
}

pub(super) async fn handle(sh: &Arc<Shared>, o: pb::CopyOrder) -> Result<()> {
    if o.controller_epoch < sh.db.call(|c| db::highest_epoch(c)).await? {
        tracing::warn!("ignoring an order from an earlier coordinator");
        return Ok(());
    }
    let read = || {
        let orb = OrbDefinition::try_from(o.orb.as_ref().context("no orb")?)?;
        let fetch = o.fetch.as_ref().map(|f| wire::fetch(f, o.generation));
        let fetch = fetch.transpose()?;
        ensure!(!o.version.is_empty(), "no version");
        anyhow::Ok((orb, fetch))
    };
    let (orb, fetch) = match read() {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "ignoring a malformed order about a copy");
            return Ok(());
        }
    };
    let (id, generation, version) = (orb.id, o.generation, o.version);
    let fetch = {
        let mut now = sh.fetching.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(f), Some((_, of, _))) = (&fetch, now.get(&id))
            && *of == f.id
        {
            return Ok(()); // said again
        }
        // To delete an older copy says nothing of the version that is just arriving.
        let ends = fetch.is_some() || now.get(&id).is_some_and(|(v, ..)| *v == version);
        if ends && let Some((.., cancel)) = now.remove(&id) {
            cancel.cancel();
        }
        fetch.map(|f| {
            let cancel = sh.draining.child_token();
            now.insert(id, (version.clone(), f.id, cancel.clone()));
            (f, cancel)
        })
    };
    let order = Box::new(Order {
        orb,
        generation,
        version,
        fetch,
    });
    executor::enqueue_work(sh, id, executor::Work::Copy(order));
    Ok(())
}

/// On the orb's actor: never beside one of its commands.
pub(super) async fn run(sh: &Arc<Shared>, o: &Order) {
    let id = o.orb.id;
    let r = match &o.fetch {
        Some((f, cancel)) => {
            let r = have(sh, o, f, cancel).await;
            let mut now = sh.fetching.lock().unwrap_or_else(|e| e.into_inner());
            if !cancel.is_cancelled() {
                now.remove(&id);
            }
            r
        }
        None => match give_up(sh, o).await {
            Ok(true) => {
                tracing::info!(orb = %id, "deleted this host's copy of an orb");
                Ok(())
            }
            Ok(false) => {
                tracing::warn!(orb = %id, "told to delete a copy of an orb that this host does not have, or used since");
                Ok(())
            }
            // Told again.
            Err(e) => {
                tracing::warn!(orb = %id, error = %format!("{e:#}"), "deleting this host's copy of an orb");
                return;
            }
        },
    };
    if let Err(e) = &r {
        tracing::warn!(orb = %id, error = %e.message, "fetching an orb from the store");
    }
    // First what is free now: a wake that waited for this is placed by it.
    super::measure_disk(sh).await;
    sh.send_control_wait(super::session::heartbeat(sh)).await;
    let fetch = o.fetch.as_ref().map(|(f, _)| f.id);
    if let Err(e) = report_with(sh, Some(id), fetch.zip(r.err())).await {
        tracing::warn!(orb = %id, error = %format!("{e:#}"), "reading which copies are here");
    }
}

/// Sees to it that this host has a copy of the orb as `o.version`.
async fn have(
    sh: &Arc<Shared>,
    o: &Order,
    f: &Fetch,
    cancel: &CancellationToken,
) -> Result<(), CommandFailure> {
    let (orb, id) = (&o.orb, o.orb.id);
    let there = sh.db.call(move |c| db::copies(c, Some(id))).await;
    if there.map_err(failed)?.iter().any(|(_, v)| *v == o.version) {
        return Ok(());
    }
    if !give_up(sh, o).await.map_err(|e| failed(format!("{e:#}")))? {
        return Err(failed("this agent used the orb since"));
    }
    let rt = would_take(sh, orb, f.bytes, f.spare).await?;
    let d = orb.clone();
    sh.db
        .call(move |c| db::begin_fetch(c, &d))
        .await
        .map_err(failed)?;
    let r = fetch(sh, &rt, o, f, cancel).await;
    if r.is_err() {
        clear(sh, orb).await.map_err(|e| failed(format!("{e:#}")))?;
    }
    // Empty, or of no use.
    let _ = remove_dir(sh, Some(f.id)).await;
    r
}

async fn fetch(
    sh: &Arc<Shared>,
    rt: &Arc<dyn crate::runtime::Runtime>,
    o: &Order,
    f: &Fetch,
    cancel: &CancellationToken,
) -> Result<(), CommandFailure> {
    let orb = &o.orb;
    // The room to wake it is held with the rest while it arrives.
    let bytes = f.bytes.saturating_add(f.spare);
    let Some((written, _end)) = track(sh, f.id, bytes) else {
        return Err(failed("it is being fetched"));
    };
    let dir = make_dir(sh, f.id).map_err(failed)?;
    let files = dir.join("files");
    orbd_vm::fsutil::create_private_dir(&files).map_err(failed)?;
    let started = Instant::now();
    let cp = f.checkpoint.as_ref();
    let header = super::backup::fetch(sh, rt, orb, f, &files, &written, cancel)
        .await
        .map_err(|e| failed(format!("{e:#}")))?;
    crate::crash_point!("agent::copy::fetched");
    rt.stage_import(orb, cp, header, &dir)
        .await
        .map_err(runtime_failure)?;
    crate::crash_point!("agent::copy::staged");
    if cancel.is_cancelled() {
        return Err(CommandFailure {
            code: FailureCode::Cancelled,
            message: "cancelled".into(),
        });
    }
    rt.publish_import(orb.id, &dir)
        .await
        .map_err(runtime_failure)?;
    crate::crash_point!("agent::copy::published");
    let (d, now) = (orb.clone(), crate::model::unix_ms_now());
    let (generation, checkpoint, next) = (f.generation, f.checkpoint.clone(), f.next_checkpoint);
    sh.db
        .call(move |c| db::put_fetched(c, &d, generation, checkpoint.as_ref(), next, now))
        .await
        .map_err(failed)?;
    let version = o.version.clone();
    let stamp = stamp(sh, orb).await.map_err(|e| failed(format!("{e:#}")))?;
    let (id, generation) = (orb.id, o.generation);
    let is = sh
        .db
        .call(move |c| db::end_fetch(c, id, Some((generation, &db::Copy { version, stamp }))))
        .await
        .map_err(failed)?;
    if !is {
        return Err(failed("this agent used the orb since"));
    }
    crate::crash_point!("agent::copy::taken");
    // Every chunk of it was checked against its hash as it was written.
    tracing::info!(
        orb = %id,
        version = %o.version,
        mib = written.load(std::sync::atomic::Ordering::Relaxed) >> 20,
        secs = started.elapsed().as_secs(),
        memory = cp.is_some(),
        "fetched an orb from the store; every chunk of it was checked"
    );
    Ok(())
}

/// Removes all that is left of a copy that was being fetched, or given up.
async fn clear(sh: &Arc<Shared>, orb: &OrbDefinition) -> Result<()> {
    let id = orb.id;
    let rt = executor::runtime_for(sh, orb).context("no such runtime here")?;
    let until = Instant::now() + DELETE_BUDGET;
    rt.delete(id, &maintenance::context(id, 0, until, until))
        .await?;
    // Last: it says what is to be removed.
    sh.db.call(move |c| db::end_fetch(c, id, None)).await?;
    Ok(())
}

/// At startup, before any order: nothing stays of what was being fetched or deleted. The
/// coordinator says it again if it still wants it.
pub(super) async fn recover(sh: &Arc<Shared>) -> Result<()> {
    for orb in sh.db.call(|c| db::fetches(c)).await? {
        if let Err(e) = clear(sh, &orb).await {
            tracing::warn!(orb = %orb.id, error = %format!("{e:#}"), "removing part of a copy");
        }
    }
    let _ = remove_dir(sh, None).await;
    Ok(())
}

/// Deletes what this host has of the orb, as `o` says, unless it may be more than a copy.
async fn give_up(sh: &Arc<Shared>, o: &Order) -> Result<bool> {
    let (orb, generation, version) = (o.orb.clone(), o.generation, o.version.clone());
    let all = o.fetch.is_some();
    // First, so that what a crash leaves half deleted is known as no copy.
    let gives = sh
        .db
        .call(move |c| db::give_up_copy(c, &orb, generation, &version, all));
    if !gives.await? {
        return Ok(false);
    }
    crate::crash_point!("agent::copy::given_up");
    clear(sh, &o.orb).await?;
    sh.orb_deleted.notify_one();
    Ok(true)
}
