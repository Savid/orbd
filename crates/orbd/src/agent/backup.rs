//! Backing the disks of orbs at rest up, and fetching one: the agent's part.
//!
//! The coordinator says which orb (`backend::fleet::backup`), and signs each request to the
//! store; the objects go from here to the store directly ([`super::objects`]). A backup only reads. It takes no
//! lock and no turn on the orb's actor, so nothing waits for it: whatever is queued for the
//! orb cancels it first (`executor::enqueue_work`), and the threads that read run at idle
//! priority. What was read by then is still sent, and recorded as incomplete, for the next
//! backup to build on.
//!
//! A backup is the disk and, as the manifest's `meta`, the runtime's description and the
//! small files beside it: what [`crate::bundle`] carries in a move, without the memory. A
//! restore puts the same files into the move's directory, and from there on is a move.

use super::objects::{self, PATIENCE, within};
use super::{Shared, db, executor};
use crate::bundle;
use crate::model::*;
use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine;
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::agent_control_client::AgentControlClient;
use orbd_store::crypto::ScopeKeys;
use orbd_store::manifest::Ref;
use orbd_store::put::{Job, PutReport, Recorder, Saved};
use orbd_store::remote::Final;
use orbd_store::{Bad, CHUNK, Cancel, Cancelled, Id};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tonic::transport::Channel;

/// Version of [`Meta`].
const FORMAT: u32 = 1;
const DISK: &str = "disk.raw";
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
    /// All but the disk, in the export's order, as base64.
    files: Vec<(String, String)>,
}

struct Order {
    task: String,
    orb: OrbDefinition,
    generation: u64,
    store: StoreAccess,
    base: Option<Ref>,
    bad: HashSet<Id>,
}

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
        bad: o.bad_packs.iter().map(|p| id(p)).collect::<Result<_>>()?,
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
        // The coordinator is done with that one.
        let new = Running {
            task: order.task.clone(),
            cancel: cancel.clone(),
        };
        if let Some(r) = running.insert(id, new) {
            r.cancel.cancel();
        }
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
        Err(e) if e.is::<Cancelled>() || cancel.is_cancelled() => {
            tracing::info!(orb = %o.orb.id, "backup stopped: the orb is wanted");
            String::new()
        }
        Err(e) => {
            tracing::warn!(orb = %o.orb.id, error = %format!("{e:#}"), "backup failed");
            format!("{e:#}")
        }
    };
    // If this gets lost, the coordinator asks again.
    let end = async {
        let task_id = o.task.clone();
        let ask = pb::EndBackupRequest { task_id, error };
        within(objects::client(sh).await?.end_backup(ask)).await
    };
    if let Err(e) = end.await {
        tracing::debug!(error = %format!("{e:#}"), "the end of a backup was not reported");
    }
}

/// Whether the orb is as the order says, with nothing under way for it.
async fn unused(sh: &Shared, o: &Order) -> Result<Option<OrbState>> {
    let (id, generation) = (o.orb.id, o.generation);
    let (row, moving) = sh
        .db
        .call(move |c| Ok((db::get_orb_claimed(c, id)?, db::open_move_of(c, id)?)))
        .await?;
    Ok(row
        .filter(|(r, claimed)| !claimed && moving.is_none() && r.highest_generation <= generation)
        .and_then(|(r, _)| r.last_state))
}

async fn back_up(sh: &Arc<Shared>, o: &Order, cancel: &Cancel) -> Result<PutReport> {
    let id = o.orb.id;
    let checkpoint = match unused(sh, o).await? {
        Some(OrbState::Known { state }) => match state {
            StableOrbState::Sleeping { checkpoint } => Some(checkpoint),
            StableOrbState::DiskOnlyStopped { .. } => None,
            _ => return Err(Cancelled.into()),
        },
        _ => return Err(Cancelled.into()),
    };
    let archiving = {
        let a = sh.archiving.lock().unwrap_or_else(|e| e.into_inner());
        a.contains_key(&id)
    };
    let rt = executor::runtime_for(sh, &o.orb).context("no such runtime here")?;
    ensure!(
        !archiving && rt.archived(id).is_none(),
        "the orb's disk is being archived, or was"
    );
    // A stopped orb boots from its disk as it is; one asleep would not.
    let synced = match &checkpoint {
        None => true,
        Some(cp) => rt.checkpoint_info(id, cp).await?.is_some_and(|i| i.synced),
    };
    let soon = Instant::now() + Duration::from_secs(60);
    let ctx = super::maintenance::context(id, o.generation, soon, soon);
    let export = rt.export_disk(&o.orb, &ctx).await?;
    let mut disk = None;
    let mut files = Vec::new();
    let mut small = 0;
    for f in export.files {
        if f.name == DISK {
            disk = Some(f.path);
            continue;
        }
        small += tokio::fs::metadata(&f.path).await?.len();
        ensure!(small <= MAX_SMALL, "{} is too large", f.name);
        let data = tokio::fs::read(&f.path).await?;
        files.push((
            f.name,
            base64::engine::general_purpose::STANDARD.encode(data),
        ));
    }
    let meta = Meta {
        version: FORMAT,
        runtime: rt.capabilities().kind,
        export: export.meta,
        files,
    };
    let job = Job {
        scope: o.store.scope.clone(),
        keys: ScopeKeys::new(&o.store.scope, &o.store.key),
        task: self::id(&o.task)?,
        base: o.base.clone(),
        bad: o.bad.clone(),
        disk: disk.context("the orb has no disk of its own")?,
        meta: serde_json::to_vec(&meta)?,
    };
    let rec = Records {
        sh,
        client: objects::client(sh).await?,
        order: o,
        synced,
    };
    objects::upload(sh, &o.task, &job, &o.store, cancel, &rec).await
}

struct Records<'a> {
    sh: &'a Shared,
    client: AgentControlClient<Channel>,
    order: &'a Order,
    synced: bool,
}

#[async_trait::async_trait]
impl Recorder for Records<'_> {
    async fn save(&self, s: Saved) -> Result<()> {
        // Each command cancels, too. This is the word of the database.
        if s.complete && unused(self.sh, self.order).await?.is_none() {
            return Err(Cancelled.into());
        }
        let ask = pb::SaveBackupRequest {
            task_id: self.order.task.clone(),
            complete: s.complete,
            manifest: serde_json::to_string(&s.manifest)?,
            packs: serde_json::to_string(&s.packs)?,
            disk_bytes: s.disk_size,
            used_bytes: s.used,
            synced: self.synced,
        };
        let started = Instant::now();
        let mut wait = Duration::from_millis(500);
        loop {
            let Err(e) = within(self.client.clone().save_backup(ask.clone())).await else {
                return Ok(());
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
            let v = objects::Version::open(&sh, &o.id, &store, &manifest, &token).await?;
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
        if e.is::<Final>() || started.elapsed() > Duration::from_secs(120) {
            tracing::warn!(error = %format!("{e:#}"), "what a check of the store found was not reported");
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Fetches a backup into `files`, a new directory, as [`bundle::read`] does an orb from
/// another agent. If something of it is damaged, the coordinator hears of it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch(
    sh: &Shared,
    rt: &Arc<dyn crate::runtime::Runtime>,
    id: MoveId,
    orb: &OrbDefinition,
    import: &Import,
    from: &RestoreSource,
    files: &Path,
    written: &Arc<AtomicU64>,
    token: &CancellationToken,
) -> Result<bundle::Header> {
    let r = fetch_all(sh, rt, id, orb, import, from, files, written, token).await;
    if let Err(e) = &r
        && let Some(bad) = e.downcast_ref::<Bad>()
    {
        let said = pb::CheckReport {
            id: id.to_string(),
            damaged: vec![bad.0.clone()],
            ..Default::default()
        };
        report_check(sh, said).await;
    }
    r
}

#[allow(clippy::too_many_arguments)]
async fn fetch_all(
    sh: &Shared,
    rt: &Arc<dyn crate::runtime::Runtime>,
    id: MoveId,
    orb: &OrbDefinition,
    import: &Import,
    from: &RestoreSource,
    files: &Path,
    written: &Arc<AtomicU64>,
    token: &CancellationToken,
) -> Result<bundle::Header> {
    let (id, which) = (id.to_string(), &from.manifest);
    let v = objects::Version::open(sh, &id, &from.store, which, token).await?;
    let m = &v.manifest;
    // What this host made room for. No chunk is written twice.
    let holds = m.entries.len() as u64 * CHUNK as u64;
    ensure!(
        holds <= import.bytes,
        "it holds {holds} bytes, and {} were announced",
        import.bytes
    );
    let meta: Meta = serde_json::from_slice(&m.meta).context("the backup's description")?;
    ensure!(
        meta.version == FORMAT,
        "it is not a backup that this orbd knows: update it"
    );
    let mut small = Vec::new();
    for (name, data) in &meta.files {
        ensure!(name != DISK, "two disks");
        let data = base64::engine::general_purpose::STANDARD.decode(data)?;
        small.push((name, data));
    }
    let size: usize = small.iter().map(|(_, d)| d.len()).sum();
    ensure!(size as u64 <= MAX_SMALL, "its small files are too large");
    let mut entries: Vec<_> = small
        .iter()
        .map(|(n, d)| bundle::FileEntry {
            name: n.to_string(),
            size: d.len() as u64,
        })
        .collect();
    entries.push(bundle::FileEntry {
        name: DISK.into(),
        size: m.disk_size,
    });
    let header = bundle::Header {
        orb: orb.id,
        runtime: meta.runtime,
        meta: meta.export,
        files: entries,
    };
    // It allows only names it knows, so all of them are files in `files`.
    rt.check_import(orb, None, &header)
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
    v.download(&files.join(DISK), written, token).await?;
    orbd_vm::fsutil::fsync_dir(files)?;
    Ok(header)
}
