//! Objects over HTTP, by signed requests somebody else makes ([`Signer`]).
//!
//! A request to store covers the bytes it is for: by their MD5 (`Content-MD5`), or their
//! SHA-256 where the store does not check that. So it can store nothing else, and the same
//! again does no harm.
//!
//! Every request is signed just before it is sent, again for each try. One that makes no
//! progress for [`STALL`] is given up, however large its object; tries go on for
//! [`Remote::patience`] after the last success of any.

use crate::{Damage, Pace};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use reqwest::{Method, StatusCode};
use sha2::{Digest, Sha256};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

/// Without a byte in either direction.
const STALL: Duration = Duration::from_secs(120);
const CONNECT: Duration = Duration::from_secs(20);
/// After this long without one, whoever signs is told ([`Signer::still`]).
const STILL: Duration = Duration::from_secs(10);
/// How a body is cut up, so that it can be paced.
const PIECE: usize = 32 << 10;
/// Tries that are refused, not failed, before it is given up.
const REFUSALS: u32 = 4;

/// What identifies the bytes to store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digests {
    pub len: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
}
impl Digests {
    pub fn of(data: &[u8]) -> Self {
        Self {
            len: data.len() as u64,
            md5: md5::Md5::digest(data).into(),
            sha256: Sha256::digest(data).into(),
        }
    }
    pub fn content_md5(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.md5)
    }
}

/// A request that may be sent for a while by whoever has it.
#[derive(Clone, PartialEq, Eq)]
pub struct Signed {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

#[async_trait]
pub trait Signer: Send + Sync {
    async fn put(&self, name: &str, what: &Digests) -> Result<Signed>;
    async fn get(&self, name: &str) -> Result<Signed>;
    /// How each request ended.
    fn tried(&self, _error: Option<&anyhow::Error>) {}
    /// This one, to store something, has made no progress for a while. It goes on.
    async fn still(&self, _name: &str, _what: &Digests) {}
}

/// The store's answer to a request it did not do.
#[derive(Debug, thiserror::Error)]
#[error("the store answered {status}{why}")]
pub struct Refused {
    pub status: StatusCode,
    pub why: String,
}

/// `ca`: the certificates (PEM) of the only authorities whose word counts for an `https`
/// store; empty: the host's own.
pub fn client(ca: &str) -> Result<reqwest::Client> {
    // reqwest is built without one and panics; that there is one already is fine.
    #[allow(deprecated)] // as `orbd::pki::crypto_provider`
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut b = reqwest::Client::builder()
        .connect_timeout(CONNECT)
        .redirect(reqwest::redirect::Policy::none())
        .http1_only();
    if !ca.is_empty() {
        let certs = reqwest::Certificate::from_pem_bundle(ca.as_bytes())?;
        ensure!(!certs.is_empty(), "there is no certificate in the CA file");
        b = b.tls_certs_only(certs);
    }
    Ok(b.build()?)
}

/// When something last moved.
#[derive(Clone)]
struct Beat(Arc<Mutex<Instant>>);
impl Beat {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }
    fn beat(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
    /// Once nothing has moved for so long.
    async fn still(&self, time: Duration) {
        loop {
            let since = self.0.lock().unwrap_or_else(|e| e.into_inner()).elapsed();
            let Some(left) = time.checked_sub(since) else {
                return;
            };
            tokio::time::sleep(left + Duration::from_millis(1)).await;
        }
    }
    /// `f`, unless nothing moves for `stall`.
    async fn during<T>(&self, stall: Duration, f: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            r = f => r,
            () = self.still(stall) => anyhow::bail!("nothing moved for {} seconds", stall.as_secs()),
        }
    }
}

/// A body of known length that goes out as `pace` allows.
struct Paced {
    data: Bytes,
    pace: Arc<Pace>,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
    beat: Beat,
    sent: Arc<AtomicU64>,
}
impl http_body::Body for Paced {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if self.data.is_empty() {
            return Poll::Ready(None);
        }
        let n = self.data.len().min(PIECE);
        if self.wait.is_none() {
            let wait = self.pace.wait(n);
            self.wait = Some(Box::pin(tokio::time::sleep(wait)));
        }
        std::task::ready!(self.wait.as_mut().expect("just set").as_mut().poll(cx));
        self.wait = None;
        self.beat.beat();
        self.sent.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Some(Ok(http_body::Frame::data(self.data.split_to(n)))))
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.data.len() as u64)
    }
}

/// Reads and writes objects by the requests `signer` makes.
pub struct Remote<S> {
    pub signer: S,
    http: reqwest::Client,
    /// Shared by everything sent and received.
    pace: Arc<Pace>,
    /// How long tries go on after the last success.
    pub patience: Duration,
    /// The longest wait before one.
    most_wait: Duration,
    stall: Duration,
    last_success: Mutex<Instant>,
    pub sent: Arc<AtomicU64>,
}

impl<S: Signer> Remote<S> {
    /// `pace`: what it keeps to, with everyone else who has the same. `ca`: see [`client`].
    pub fn new(signer: S, pace: Arc<Pace>, patience: Duration, ca: &str) -> Result<Self> {
        Ok(Self {
            signer,
            http: client(ca)?,
            pace,
            patience,
            most_wait: Duration::from_secs(20),
            stall: STALL,
            last_success: Mutex::new(Instant::now()),
            sent: Arc::default(),
        })
    }

    pub fn waiting_at_most(self, most_wait: Duration) -> Self {
        Self { most_wait, ..self }
    }

    /// Sends one request, once. Ok only if the store did it.
    pub async fn send(
        &self,
        method: Method,
        s: &Signed,
        range: Option<Range<u64>>,
        body: Option<Bytes>,
        most: u64,
    ) -> Result<Bytes> {
        self.send_by(&Beat::new(), method, s, range, body, most)
            .await
    }

    async fn send_by(
        &self,
        beat: &Beat,
        method: Method,
        s: &Signed,
        range: Option<Range<u64>>,
        body: Option<Bytes>,
        most: u64,
    ) -> Result<Bytes> {
        let mut r = self.http.request(method, &s.url);
        for (k, v) in &s.headers {
            r = r.header(k, v);
        }
        if let Some(r2) = &range {
            r = r.header("range", format!("bytes={}-{}", r2.start, r2.end - 1));
        }
        if let Some(data) = body {
            r = r.header("content-length", data.len());
            r = r.body(reqwest::Body::wrap(Paced {
                data,
                pace: self.pace.clone(),
                wait: None,
                beat: beat.clone(),
                sent: self.sent.clone(),
            }));
        }
        // Without the URL, which whoever has it may use.
        let bare = |e: reqwest::Error| anyhow::Error::from(e.without_url());
        let talk = async {
            let mut a = r.send().await.map_err(bare)?;
            beat.beat();
            let ok = a.status().is_success();
            let most = if ok { most } else { 8 << 10 };
            let mut got = BytesMut::new();
            while let Some(b) = a.chunk().await.map_err(bare)? {
                tokio::time::sleep(self.pace.wait(b.len())).await;
                beat.beat();
                if got.len() as u64 + b.len() as u64 > most {
                    ensure!(!ok, "more than was asked for");
                    break;
                }
                got.extend_from_slice(&b);
            }
            if !ok {
                let text = String::from_utf8_lossy(&got);
                let tag = |t| crate::s3::tag(&text, t).unwrap_or_default();
                let why = match (tag("Code"), tag("Message")) {
                    (c, m) if c.is_empty() && m.is_empty() => String::new(),
                    (c, m) => format!(": {c} {m}"),
                };
                let status = a.status();
                return Err(Refused { status, why }.into());
            }
            Ok(got.freeze())
        };
        beat.during(self.stall, talk).await
    }

    /// `f` until it works, its failure is final or patience ends.
    pub(crate) async fn retried<T, F: Future<Output = Result<T>>>(
        &self,
        f: impl Fn() -> F,
    ) -> Result<T> {
        let started = Instant::now();
        let mut wait = Duration::from_millis(250);
        let mut refusals = 0;
        loop {
            let e = match f().await {
                Ok(t) => {
                    *self.last() = Instant::now();
                    self.signer.tried(None);
                    return Ok(t);
                }
                Err(e) => e,
            };
            self.signer.tried(Some(&e));
            if let Some(r) = e.downcast_ref::<Refused>() {
                // Not there, or shorter than it was.
                if matches!(r.status.as_u16(), 404 | 416) {
                    return Err(e.context(Damage));
                }
                // Too many requests, or too slow a one, is no refusal.
                if r.status.is_client_error() && !matches!(r.status.as_u16(), 408 | 429) {
                    refusals += 1;
                }
            }
            let since = (*self.last()).max(started);
            if e.is::<Final>()
                || e.is::<Damage>()
                || refusals >= REFUSALS
                || since.elapsed() + wait > self.patience
            {
                return Err(e);
            }
            tracing::debug!(error = %format!("{e:#}"), "a request to the store failed; trying again");
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(self.most_wait);
        }
    }

    fn last(&self) -> std::sync::MutexGuard<'_, Instant> {
        self.last_success.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub async fn put(&self, name: &str, data: Bytes) -> Result<()> {
        let d = data.clone();
        // Tens of milliseconds for a pack, in which nothing else may have to wait.
        let what = crate::blocking(move || Ok(Digests::of(&d))).await?;
        self.retried(|| async {
            let s = self.signer.put(name, &what).await?;
            let data = Some(data.clone());
            let beat = Beat::new();
            let tell = async {
                beat.still(STILL).await;
                self.signer.still(name, &what).await;
                std::future::pending().await
            };
            tokio::select! {
                r = self.send_by(&beat, Method::PUT, &s, None, data, 1 << 20) => r,
                never = tell => never,
            }
        })
        .await
        .map(|_| ())
        .with_context(|| format!("storing {name}"))
    }

    /// Exactly these bytes.
    pub async fn get_range(&self, name: &str, range: Range<u64>) -> Result<Bytes> {
        let want = range.end - range.start;
        self.retried(|| async {
            let s = self.signer.get(name).await?;
            let r = Some(range.clone());
            let b = self.send(Method::GET, &s, r, None, want).await?;
            ensure!(b.len() as u64 == want, Damage);
            Ok(b)
        })
        .await
        .with_context(|| format!("reading {name}"))
    }
}

/// In errors that trying again does not change.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("not tried again")]
pub struct Final;

/// The same without its signer's type.
#[async_trait]
pub trait Objects: Send + Sync {
    async fn put(&self, name: &str, data: Bytes) -> Result<()>;
    async fn get_range(&self, name: &str, range: Range<u64>) -> Result<Bytes>;
}
#[async_trait]
impl<S: Signer> Objects for Remote<S> {
    async fn put(&self, name: &str, data: Bytes) -> Result<()> {
        Self::put(self, name, data).await
    }
    async fn get_range(&self, name: &str, range: Range<u64>) -> Result<Bytes> {
        Self::get_range(self, name, range).await
    }
}
