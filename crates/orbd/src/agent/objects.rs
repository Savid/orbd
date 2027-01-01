//! Large files between this host and the object store: sent as chunks that the store does not
//! have yet, and fetched ([`orbd_store`]). The coordinator signs each request, for whoever has
//! a task to store something or leave to read it; no content passes through it.
//!
//! What is stored is one sparse file and, as the manifest's `meta`, what its writer says of
//! it. The reader need not be the agent that wrote it.

use super::Shared;
use crate::model::StoreAccess;
use anyhow::{Result, anyhow};
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::agent_control_client::AgentControlClient;
use orbd_store::crypto::ScopeKeys;
use orbd_store::manifest::{Manifest, Ref};
use orbd_store::put::{Job, PutOptions, PutReport, Recorder};
use orbd_store::remote::{Digests, Final, Remote, Signed, Signer};
use orbd_store::{Cancel, Cancelled, Pace, get, put};
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tonic::transport::Channel;
use tonic::{Code, Status};

/// How long the store, or the coordinator, may be away before a transfer is given up.
pub(super) const PATIENCE: Duration = Duration::from_secs(15 * 60);
const CALL: Duration = Duration::from_secs(30);
/// How long a fetch waits at most before it tries a request again. Orbs wait for it, a new one
/// that joins the fetch of its project snapshot for 15 s.
const FETCH_AGAIN: Duration = Duration::from_secs(5);
/// Bytes read of a file a second, at most: more than 1 Gbit/s takes compressed, and a part of
/// what an SSD gives, for the orbs that run.
const READ: u64 = 800 << 20;

/// The connection to the coordinator that all parts of a transfer share.
pub(super) struct Contact {
    pub client: AgentControlClient<Channel>,
    /// Set once the coordinator said anything to a request to sign.
    pub heard: AtomicBool,
    /// Why the last request failed, if none has worked since. The coordinator hears of it with
    /// the next one, long before it is given up.
    trouble: Mutex<Option<String>>,
}

impl Contact {
    /// It connects at the first request.
    pub async fn new(sh: &Shared) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            client: client(sh).await?,
            heard: AtomicBool::new(false),
            trouble: Mutex::default(),
        }))
    }

    pub fn trouble(&self) -> MutexGuard<'_, Option<String>> {
        self.trouble.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The coordinator signs what the task or move `id` needs.
struct Signs {
    contact: Arc<Contact>,
    id: String,
}

/// In errors of requests that the coordinator did not answer.
#[derive(Clone, Copy, Debug, PartialEq, thiserror::Error)]
pub(super) enum Unheard {
    /// The connection could not be made, or broke, or nothing came over it.
    #[error("no answer")]
    Silent,
    /// What answers there is not the coordinator.
    #[error("it is not the coordinator that answers")]
    Impostor,
}

/// Whether `s` says that this agent refused what the other side is: that is no matter of the
/// network. If the coordinator refuses this agent's certificate, a client of TLS 1.3 believes to be
/// connected by then, and mostly sees only that the connection breaks: that is tried again.
fn is_refused(s: &Status) -> bool {
    use rustls::Error::{InvalidCertificate, NoCertificatesPresented, PeerIncompatible};
    let mut next = std::error::Error::source(s);
    while let Some(e) = next {
        // An `io::Error` does not name what it wraps as its source.
        let io = e.downcast_ref::<std::io::Error>();
        let e = match io.and_then(|e| e.get_ref()) {
            Some(inner) => inner as &(dyn std::error::Error + 'static),
            None => e,
        };
        if let Some(e) = e.downcast_ref::<rustls::Error>() {
            return matches!(
                e,
                InvalidCertificate(_) | NoCertificatesPresented | PeerIncompatible(_)
            );
        }
        next = e.source();
    }
    false
}

/// An answer that will not change is not asked for again.
fn answer(s: Status) -> anyhow::Error {
    let e = anyhow!("the coordinator: {}", s.message());
    match s.code() {
        _ if is_refused(&s) => e.context(Unheard::Impostor),
        // Made here, of an error of the connection.
        _ if std::error::Error::source(&s).is_some() => e.context(Unheard::Silent),
        Code::Unauthenticated
        | Code::NotFound
        | Code::PermissionDenied
        | Code::FailedPrecondition
        | Code::InvalidArgument
        | Code::Unimplemented => e.context(Final),
        _ => e,
    }
}

pub(super) async fn within<T>(
    call: impl Future<Output = Result<tonic::Response<T>, Status>>,
) -> anyhow::Result<T> {
    match tokio::time::timeout(CALL, call).await {
        Ok(r) => r.map(tonic::Response::into_inner).map_err(answer),
        Err(_) => Err(anyhow!("the coordinator did not answer").context(Unheard::Silent)),
    }
}

/// Waits before something is tried again. False: it is not, as the agent stops.
pub(super) async fn again(sh: &Shared, wait: Duration) -> bool {
    tokio::select! {
        () = tokio::time::sleep(wait) => !sh.draining.is_cancelled(),
        () = sh.draining.cancelled() => false,
    }
}

const NO_PROGRESS: &str = "the store is slow or does not answer: nothing got there for a while";

impl Signs {
    fn new(contact: &Arc<Contact>, id: &str) -> Self {
        Self {
            contact: contact.clone(),
            id: id.into(),
        }
    }

    async fn sign(&self, name: &str, store: Option<&Digests>) -> Result<Signed> {
        let ask = pb::SignObjectRequest {
            id: self.id.clone(),
            name: name.into(),
            trouble: self.contact.trouble().clone().unwrap_or_default(),
            store: store.map(|d| pb::ObjectDigests {
                length: d.len,
                md5: d.md5.to_vec(),
                sha256: d.sha256.to_vec(),
            }),
        };
        let s = match within(self.contact.client.clone().sign_object(ask)).await {
            Err(e) => match e.downcast_ref::<Unheard>() {
                // Once the coordinator was there, it is a proxy's word while that is away.
                Some(Unheard::Impostor) if !self.contact.heard.load(Ordering::Relaxed) => {
                    return Err(e.context(Final));
                }
                Some(_) => return Err(e),
                None => Err(e),
            },
            said => said,
        };
        self.contact.heard.store(true, Ordering::Relaxed);
        let s = s?;
        Ok(Signed {
            url: s.url,
            headers: s.headers.into_iter().map(|h| (h.name, h.value)).collect(),
        })
    }
}

#[async_trait::async_trait]
impl Signer for Signs {
    async fn put(&self, name: &str, what: &Digests) -> Result<Signed> {
        self.sign(name, Some(what)).await
    }
    async fn get(&self, name: &str) -> Result<Signed> {
        self.sign(name, None).await
    }
    fn tried(&self, error: Option<&anyhow::Error>) {
        let mut trouble = self.contact.trouble();
        let why = error.filter(|e| !e.is::<Final>()).map(|e| format!("{e:#}"));
        match &why {
            Some(e) if trouble.is_none() => {
                tracing::warn!(id = self.id, error = %e, "a request to the backup store failed; trying again");
            }
            None if trouble.is_some() && error.is_none() => {
                tracing::info!(id = self.id, "the backup store answers again");
            }
            _ => {}
        }
        *trouble = why;
    }
    /// Nothing else would tell the coordinator, as a request that hangs asks for no other.
    async fn still(&self, name: &str, what: &Digests) {
        let why = || NO_PROGRESS.to_owned();
        self.contact.trouble().get_or_insert_with(why);
        // The coordinator hears of it with the next one otherwise.
        let _ = self.sign(name, Some(what)).await;
    }
    async fn moves(&self, name: &str, what: &Digests) {
        self.contact.trouble().take_if(|w| w == NO_PROGRESS);
        let _ = self.sign(name, Some(what)).await;
    }
}

/// What all transfers of this host keep to together.
pub(crate) struct HostPace {
    upload: Arc<Pace>,
    download: Arc<Pace>,
}
impl HostPace {
    pub fn new(c: &crate::config::agent::AgentSection) -> Self {
        let of = |mbit: Option<NonZeroU64>| {
            let mbit = mbit.map_or(0, NonZeroU64::get);
            Arc::new(Pace::new(mbit.saturating_mul(1_000_000 / 8)))
        };
        Self {
            upload: of(c.store_upload_mbit),
            download: of(c.store_download_mbit),
        }
    }
}

/// It connects at the first request.
pub(super) async fn client(sh: &Shared) -> Result<AgentControlClient<Channel>> {
    let channel = sh.identity.lazy_mtls_channel().await?;
    Ok(AgentControlClient::new(channel))
}

/// In tests, an upload of a few MiB is to have many packs, and manifests in between.
fn small() -> bool {
    fail::fail_point!("agent::upload::small", |_| true);
    false
}

/// Stores what is new of `job`'s file, for the task `id`, reading only when nobody else wants
/// the disk or the CPU.
pub(super) async fn upload(
    sh: &Shared,
    contact: &Arc<Contact>,
    id: &str,
    job: &Job,
    access: &StoreAccess,
    cancel: &Cancel,
    rec: &dyn Recorder,
) -> Result<PutReport> {
    let signs = Signs::new(contact, id);
    let pace = sh.store_pace.upload.clone();
    let store = Remote::new(signs, pace, PATIENCE, &access.ca)?;
    let mut options = PutOptions {
        read: Arc::new(Pace::new(READ)),
        on_thread: crate::runtime::vm::idle_thread,
        cancel: cancel.clone(),
        ..PutOptions::default()
    };
    if small() {
        (options.pack, options.save_every) = (1, 1);
    }
    put::put(Arc::new(store), job, options, rec).await
}

/// A stored version, open for reading.
pub(super) struct Version {
    store: Remote<Signs>,
    access: StoreAccess,
    keys: ScopeKeys,
    pub manifest: Manifest,
}

impl Version {
    /// `id`: what gives this agent leave to read it.
    pub async fn open(
        sh: &Shared,
        contact: &Arc<Contact>,
        id: &str,
        access: &StoreAccess,
        which: &Ref,
        token: &CancellationToken,
    ) -> Result<Self> {
        let signs = Signs::new(contact, id);
        let pace = sh.store_pace.download.clone();
        let store = Remote::new(signs, pace, PATIENCE, &access.ca)?;
        let store = store.waiting_at_most(crate::wait(FETCH_AGAIN));
        let (access, scope) = (access.clone(), &access.scope);
        let keys = ScopeKeys::new(scope, &access.key);
        let manifest = tokio::select! {
            m = get::load(&store, scope, &keys, which) => m?,
            () = token.cancelled() => return Err(Cancelled.into()),
        };
        Ok(Self {
            store,
            access,
            keys,
            manifest,
        })
    }

    /// Reads all of it and checks it, writing nothing. Returns the bytes read and the names of
    /// the objects that are missing or damaged.
    pub async fn check(&self) -> Result<(u64, Vec<String>)> {
        let (scope, m) = (&self.access.scope, &self.manifest);
        let (bytes, bad) = get::check(
            &self.store,
            scope,
            &self.keys,
            m,
            get::GetOptions::default(),
        )
        .await?;
        let bad = m.packs.iter().filter(|p| bad.contains(&p.id));
        Ok((bytes, bad.map(|p| p.name(scope)).collect()))
    }

    /// Writes the file to `dest`, new, counting the bytes in `written`. Nothing writes to it
    /// any more once this returns, cancelled or not.
    pub async fn download(
        &self,
        dest: &Path,
        written: &Arc<AtomicU64>,
        token: &CancellationToken,
    ) -> Result<u64> {
        let cancel = Cancel::default();
        let options = get::GetOptions {
            done: written.clone(),
            cancel: cancel.clone(),
            ..get::GetOptions::default()
        };
        let (keys, m) = (&self.keys, &self.manifest);
        let get = get::get(&self.store, &self.access.scope, keys, m, dest, options);
        tokio::pin!(get);
        tokio::select! {
            r = &mut get => r,
            () = token.cancelled() => {
                cancel.cancel();
                get.await
            }
        }
    }
}
