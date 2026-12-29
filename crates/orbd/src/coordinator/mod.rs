//! Coordinator core: admission, durable request queue, command journal and outbox,
//! result application, recovery, and the local `Dispatch` service. Backend-neutral:
//! everything backend-specific lives behind [`crate::backend::ComputeBackend`].
//!
//! * `db` — SQLite on one dedicated thread. One schema version and no upgrade paths: a
//!   database with another one is refused, unchanged.
//! * `store` — typed queries and the multi-statement transactions.
//! * `core` — the single actor owning admission, queueing, delivery and results.
//! * `hosts` — what is asked of the hosts of orbs.
//! * `found` — orbs that agents have and this database does not know, or has elsewhere.
//! * `errand` — orbs that an operator sends to an agent, through the store.
//! * `restore` — which stored version of an orb counts, on an operator's word.
//! * `service` — the tonic `Dispatch` service (validation only).
//! * `orbs` — the tonic `Orbs` admin service and the `orbd orb` CLI.

pub(crate) mod clock;
mod core;
pub(crate) mod db;
pub(crate) mod epoch;
mod errand;
mod found;
mod freeing;
mod hosts;
mod logs;
pub mod orbs;
mod pull;
pub(crate) mod removal;
mod restore;
mod service;
pub(crate) mod store;
mod stored;
mod types;
mod wake;

pub(crate) use pull::trip;
pub(crate) use stored::{add_copy, holders};

use crate::backend::{BackendHandle, ComputeBackend};
use crate::config::coordinator::CoordinatorConfig;
use crate::model::{BackendId, GIB, Offering, OfferingId, OrbRecord};
use crate::secrets::SecretKey;
use anyhow::{Context, Result, bail};
use futures::StreamExt;
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Exclusive process lock; held for the life of the coordinator.
fn lock_state_dir(dir: &std::path::Path) -> Result<nix::fcntl::Flock<std::fs::File>> {
    let path = dir.join("coordinator.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(|(_, e)| {
        anyhow::anyhow!(
            "another coordinator holds {} ({e}); refusing to start",
            path.display()
        )
    })
}

fn not_configured(backend: &BackendId) -> String {
    format!(
        "the orb lives on {backend}, which is not in the coordinator's configuration \
         (`{backend}:`); put it back"
    )
}

/// The Amp orb ids of the live orbs on backends that are not `configured`, by backend.
fn on_missing_backends(
    live: &[(OrbRecord, u64, bool)],
    configured: impl Fn(&BackendId) -> bool,
) -> BTreeMap<String, Vec<String>> {
    let mut missing: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (orb, ..) in live {
        let backend = orb.location.backend_id();
        if !configured(backend) {
            let ids = missing.entry(backend.to_string()).or_default();
            ids.push(orb.identity.amp_orb_id.to_string());
        }
    }
    missing
}

/// Serves gRPC services on a fresh unix socket (mode 0600) until `shutdown`.
fn serve_unix(
    socket: &std::path::Path,
    routes: tonic::service::Routes,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    match std::fs::remove_file(socket) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing stale {}", socket.display())),
    }
    let listener = tokio::net::UnixListener::bind(socket)
        .with_context(|| format!("binding {}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    let path = socket.to_owned();
    Ok(tokio::spawn(async move {
        let r = tonic::transport::Server::builder()
            .add_routes(routes)
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::UnixListenerStream::new(listener),
                shutdown.cancelled(),
            )
            .await;
        if let Err(e) = r {
            tracing::error!(socket = %path.display(), error = %e, "local server failed");
        }
        let _ = std::fs::remove_file(&path);
    }))
}

/// Runs the coordinator until `shutdown` is cancelled.
pub async fn run(config: CoordinatorConfig, shutdown: CancellationToken) -> Result<()> {
    let state_dir = config.state_dir.clone();
    crate::pki::private_dir(&state_dir)?;
    let _lock = lock_state_dir(&state_dir)?;

    // Keys and the CA are created on first start only; afterwards they must exist.
    let first_init = !config.db_path().exists();
    let key = Arc::new(SecretKey::load_or_create(
        &state_dir.join("secret.key"),
        first_init,
    )?);
    let ca = crate::pki::Ca::load_or_create(&state_dir.join("pki"), first_init)?;
    let db = db::Db::open(&config.db_path())?;
    let epoch = db
        .call(|c| epoch::bump(c, crate::model::unix_ms_now()))
        .await?;
    tracing::info!(epoch, "coordinator controller epoch");

    if let Some(listen) = config.metrics_listen {
        crate::telemetry::init_metrics(listen).context("starting metrics listener")?;
    }

    let mut offerings: HashMap<OfferingId, Offering> = HashMap::new();
    for o in &config.offerings {
        offerings.insert(o.id.clone(), o.to_offering()?);
    }

    // Start the agent fleet.
    let (core_tx, core_rx) = mpsc::channel::<core::Msg>(4096);
    let mut backends: HashMap<BackendId, Arc<dyn ComputeBackend>> = HashMap::new();
    let (handle, admin) = crate::backend::fleet::FleetBackend::start(
        &config,
        ca,
        db.clone(),
        epoch,
        shutdown.clone(),
    )
    .await
    .context("starting agent fleet")?;
    let mut handles = vec![handle];
    if let Some(boat) = &config.boat {
        let boat = crate::backend::boat::BoatBackend::start(
            boat,
            config.idle_orb_ttl_days,
            &state_dir,
            key.clone(),
            db.call(|c| store::cancelled(c)).await?,
        );
        handles.push(boat.await);
    }
    for BackendHandle {
        backend,
        mut events,
    } in handles
    {
        backends.insert(backend.id().clone(), backend);
        let tx = core_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = events.next().await {
                if tx.send(core::Msg::Backend(ev)).await.is_err() {
                    break;
                }
            }
        });
    }

    // Every offering must be satisfiable by its backend's capabilities.
    for (id, offering) in &offerings {
        let Some(backend) = backends.get(&offering.backend_id) else {
            bail!(
                "offering {id}: backend {} was not started",
                offering.backend_id
            );
        };
        let caps = backend
            .capabilities(&offering.spec.target)
            .map_err(|e| anyhow::anyhow!("offering {id}: {e}"))?;
        let mismatches = caps.check(&offering.spec);
        if !mismatches.is_empty() {
            let list: Vec<String> = mismatches.iter().map(|m| m.to_string()).collect();
            bail!(
                "offering {id} does not match backend capabilities: {}",
                list.join("; ")
            );
        }
    }

    let offerings_arc = Arc::new(offerings.clone());
    let policy = core::Policy {
        wake_room_orbs: config.wake_room_orbs,
        running_orb_disk_headroom: config.running_orb_disk_headroom_gib.saturating_mul(GIB),
        idle_orb_ttl: (config.idle_orb_ttl_days > 0).then(|| {
            std::time::Duration::from_secs(config.idle_orb_ttl_days.saturating_mul(86_400))
        }),
    };
    tracing::info!(
        running_orb_disk_headroom_gib = config.running_orb_disk_headroom_gib,
        idle_orb_ttl_days = config.idle_orb_ttl_days,
        wake_room_orbs = config.wake_room_orbs,
        "placement policy"
    );
    let live = db.call(|c| store::live_orbs_created(c)).await?;
    for (backend, orbs) in on_missing_backends(&live, |b| backends.contains_key(b)) {
        tracing::error!(
            orbs = %orbs.join(", "),
            "{} orbs live on {backend}, which is not configured: they can neither wake, pause \
             nor be deleted, and what runs there goes on. Put its section (`{backend}:`) \
             back until they are deleted; `orbd orb delete --force --give-up` frees a thread \
             of its orb before that",
            orbs.len()
        );
    }
    let db_for_admin = db.clone();
    let backends_for_admin = backends.clone();
    let mut core = core::Core::new(
        db,
        key.clone(),
        epoch,
        offerings,
        backends,
        core_tx.clone(),
        policy,
    )
    .with_waker(
        config
            .wake
            .clone()
            .map(|w| wake::Waker::start(w, core_tx.clone())),
    );
    core.backups = Some(admin.backups());
    if config.backup.is_some() {
        core.hold_jobs = Some(std::time::Instant::now() + core::HOLD_JOBS);
        let begin = |c: &mut _| store::expect_hosts(c, crate::model::unix_ms_now());
        db_for_admin.call(begin).await?;
    }
    core.recover().await.context("recovering commands")?;
    let moves = core.move_views.clone();
    let unknown = core.unknown_views.clone();

    let threads = match &config.amp_api_token_file {
        Some(f) => Some(crate::amp::threads::spawn(
            &config.amp_url,
            f.clone(),
            db_for_admin.clone(),
            shutdown.clone(),
        )?),
        None => None,
    };
    let core_task = tokio::spawn(core.run(core_rx, shutdown.clone()));
    let socket = config.dispatch_socket();
    let down = crate::amp::provider::Down::default();
    let orbs = orbd_proto::control::v1::orbs_server::OrbsServer::new(orbs::OrbsService {
        providers_down: down.clone(),
        core: core_tx.clone(),
        db: db_for_admin,
        backends: backends_for_admin,
        policy,
        offerings: offerings_arc.clone(),
        threads,
        moves,
        unknown,
        backups: admin.backups(),
        state_dir: state_dir.clone(),
    });
    // The admin socket first: once the dispatch socket exists, both accept.
    let admin = serve_unix(
        &config.admin_socket(),
        tonic::service::Routes::new(admin.into_server()).add_service(orbs),
        shutdown.clone(),
    )?;
    let dispatch = serve_unix(
        &socket,
        tonic::service::Routes::new(
            orbd_proto::control::v1::dispatch_server::DispatchServer::new(
                service::DispatchService {
                    core: core_tx,
                    offerings: offerings_arc,
                    providers: Arc::new(
                        config
                            .providers
                            .iter()
                            .map(|p| (p.id.clone(), p.orb_types.clone()))
                            .collect(),
                    ),
                    key,
                },
            ),
        ),
        shutdown.clone(),
    )?;
    tracing::info!(socket = %socket.display(), "dispatch socket ready");

    // Providers poll Amp only after recovery and with the socket accepting.
    let providers = crate::amp::provider::spawn_all(&config, &socket, down, shutdown.clone())?;

    shutdown.cancelled().await;
    let _ = dispatch.await;
    let _ = admin.await;
    let _ = core_task.await;
    let _ = providers.await;
    Ok(())
}
