//! The agent's identity: enrollment with a join token, the mTLS credentials it yields,
//! and certificate renewal.
//!
//! Files live in `<state_dir>/identity/` (0700, files 0600): `enrollment.json` (agent id
//! and coordinator URL), `ca.pem`, `agent.key`, `agent.csr` and, once enrolled,
//! `agent.pem`. The key and CSR are written before the CSR is sent, so a retry after a
//! lost response presents the same CSR and gets the same certificate.
//!
//! A join token of another coordinator, which is one with another CA, enrolls the agent
//! anew, in `identity-new/`, for a coordinator that was lost and set up again. Until that is
//! done the old identity stays as it is; then it is kept as `identity-old/`.
//!
//! `ORBD_COORDINATOR_URL` overrides the stored coordinator URL while it is set (e.g. to
//! move an agent to one of the coordinator's `extra_urls`); `enrollment.json` is left as
//! is, so without it the agent dials the enrolled URL again.

use super::Shared;
use crate::model::AgentId;
use crate::pki::{self, JoinToken};
use anyhow::{Context, Result, bail};
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::agent_control_client::AgentControlClient;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity as TlsIdentity};

/// How long the coordinator may take for a TLS handshake: as long as it lets one take.
const HANDSHAKE: Duration = Duration::from_secs(10);
const RENEW_RETRY: Duration = Duration::from_secs(600);
/// The same once the certificate has expired, so that no session can be had.
const RENEW_SOON: Duration = Duration::from_secs(10);
/// How often to look whether it is time: sleeping does not count time that the host was
/// suspended, nor a clock that is set.
const RENEW_CHECK: Duration = Duration::from_secs(300);

#[derive(Serialize, Deserialize)]
struct Enrollment {
    agent_id: String,
    coordinator_url: String,
}

pub(crate) struct Identity {
    pub agent_id: AgentId,
    pub coordinator_url: String,
    dir: PathBuf,
}

fn ca_pem(token: &JoinToken) -> String {
    pki::der_to_pem("CERTIFICATE", &token.ca_der)
}

impl Identity {
    fn enrollment(dir: &Path) -> Result<Option<Enrollment>> {
        match std::fs::read(dir.join("enrollment.json")) {
            Ok(b) => Ok(Some(
                serde_json::from_slice(&b).context("reading enrollment.json")?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("reading enrollment.json"),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Loads the enrolled identity, or enrolls with `join`, dialing `url_override` if
    /// given instead of the enrolled (or token's) URL. Returns `None` if shut down while
    /// waiting for the coordinator.
    pub async fn establish(
        state_dir: &Path,
        join: Option<&str>,
        url_override: Option<&str>,
        shutdown: &CancellationToken,
    ) -> Result<Option<Self>> {
        // An empty value (e.g. compose's `${VAR:-}`) means unset.
        let url_override = url_override.filter(|u| !u.is_empty());
        if let Some(u) = url_override {
            pki::url_host(u).map_err(|e| anyhow::anyhow!("ORBD_COORDINATOR_URL: {e}"))?;
        }
        let dial = |enrolled: &str| -> String {
            match url_override {
                Some(u) if u != enrolled => {
                    tracing::info!(
                        enrolled,
                        url = u,
                        "dialing the coordinator at an override URL"
                    );
                    u.to_owned()
                }
                _ => enrolled.to_owned(),
            }
        };
        let dir = state_dir.join("identity");
        let (new, old) = (
            state_dir.join("identity-new"),
            state_dir.join("identity-old"),
        );
        // It stopped between the two renames below.
        if !dir.exists() && new.join("agent.pem").exists() {
            std::fs::rename(&new, &dir)?;
        }
        let meta = Self::enrollment(&dir)?;
        let token = join.map(JoinToken::decode).transpose()?;
        if let Some(m) = &meta
            && dir.join("agent.pem").exists()
        {
            let mut now = Self {
                agent_id: AgentId::new(m.agent_id.clone()),
                coordinator_url: dial(&m.coordinator_url),
                dir: dir.clone(),
            };
            let Some(t) = token else {
                return Ok(Some(now));
            };
            if std::fs::read(dir.join("ca.pem"))? == ca_pem(&t).as_bytes() {
                tracing::info!(
                    agent = %m.agent_id,
                    token_agent = %t.agent_id,
                    "already enrolled; ignoring the join token"
                );
                return Ok(Some(now));
            }
            tracing::warn!(coordinator = %t.coordinator_url, "the join token is of another coordinator; enrolling there");
            let url = dial(&t.coordinator_url);
            match Self::enroll(new.clone(), t, url, shutdown).await {
                Ok(Some(id)) => {
                    if old.exists() {
                        std::fs::remove_dir_all(&old)?;
                    }
                    std::fs::rename(&dir, &old)?;
                    std::fs::rename(&new, &dir)?;
                    now = Self { dir, ..id };
                }
                Ok(None) => return Ok(None),
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "not enrolled there; staying with the coordinator it had");
                }
            }
            return Ok(Some(now));
        }
        let Some(token) = token else {
            bail!(
                "this agent is not enrolled: start it with ORBD_JOIN=<token> \
                 (run `orbd join-token <agent-id>` on the coordinator)"
            );
        };
        let url = dial(&token.coordinator_url);
        Self::enroll(dir, token, url, shutdown).await
    }

    /// Enrolls with `token` at `url`, or goes on with that, keeping everything in `dir`.
    async fn enroll(
        dir: PathBuf,
        token: JoinToken,
        url: String,
        shutdown: &CancellationToken,
    ) -> Result<Option<Self>> {
        match &Self::enrollment(&dir)? {
            // An unfinished enrollment (key and CSR persisted, no certificate): retry it.
            Some(m) => {
                if m.agent_id != token.agent_id || m.coordinator_url != token.coordinator_url {
                    bail!(
                        "{} holds an unfinished enrollment as {} at {}; use a token for that \
                         agent, or delete the directory to start over",
                        dir.display(),
                        m.agent_id,
                        m.coordinator_url
                    );
                }
            }
            None => {
                pki::private_dir(&dir)?;
                let (key, csr) = pki::new_agent_key(&token.agent_id)?;
                pki::write_private(&dir.join("agent.key"), key.as_bytes())?;
                pki::write_private(&dir.join("agent.csr"), &csr)?;
                let meta = Enrollment {
                    agent_id: token.agent_id.clone(),
                    coordinator_url: token.coordinator_url.clone(),
                };
                pki::write_private(&dir.join("enrollment.json"), &serde_json::to_vec(&meta)?)?;
            }
        }
        pki::write_private(&dir.join("ca.pem"), ca_pem(&token).as_bytes())?;
        let id = Self {
            agent_id: AgentId::new(token.agent_id.clone()),
            coordinator_url: url,
            dir,
        };
        let csr = std::fs::read(id.path("agent.csr")).context("reading agent.csr")?;
        let request = pb::EnrollRequest {
            token_id: token.token_id.clone(),
            secret: token.secret.to_vec(),
            csr_der: csr,
        };
        let mut delay = Duration::from_secs(1);
        let chain = loop {
            let attempt = async {
                let channel = id.channel(None).await?;
                let r = AgentControlClient::new(channel)
                    .enroll(request.clone())
                    .await?;
                anyhow::Ok(r.into_inner().certificate_chain)
            };
            let err = tokio::select! {
                _ = shutdown.cancelled() => return Ok(None),
                r = attempt => match r {
                    Ok(chain) => break chain,
                    Err(e) => e,
                },
            };
            // The coordinator refused the token: retrying cannot help.
            if let Some(s) = err.downcast_ref::<tonic::Status>()
                && !matches!(
                    s.code(),
                    tonic::Code::Unavailable | tonic::Code::ResourceExhausted
                )
            {
                bail!("enrollment as {} refused: {}", id.agent_id, s.message());
            }
            tracing::warn!(
                coordinator = %id.coordinator_url,
                error = %format!("{err:#}"),
                "enrollment failed; retrying"
            );
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(None),
                _ = tokio::time::sleep(delay) => {}
            }
            delay = (delay * 2).min(Duration::from_secs(30));
        };
        id.install(&chain, &request.csr_der)?;
        tracing::info!(agent = %id.agent_id, "enrolled");
        Ok(Some(id))
    }

    /// Checks an issued chain against our id and key and saves the leaf.
    fn install(&self, chain: &[Vec<u8>], csr: &[u8]) -> Result<()> {
        let leaf = chain.first().context("empty certificate chain")?;
        let info = pki::cert_info(leaf)?;
        if !info.names.iter().any(|n| n == self.agent_id.as_str())
            || info.key_sha256 != pki::csr_key_sha256(csr)?
        {
            bail!("coordinator issued a certificate for another identity");
        }
        pki::write_private(
            &self.path("agent.pem"),
            pki::der_to_pem("CERTIFICATE", leaf).as_bytes(),
        )
    }

    /// A TLS channel to the coordinator, verifying it against our CA and the URL host;
    /// presenting `identity` (cert PEM, key PEM) when given.
    async fn channel(&self, identity: Option<(Vec<u8>, Vec<u8>)>) -> Result<Channel> {
        Ok(self.endpoint(identity).await?.connect().await?)
    }

    async fn endpoint(&self, identity: Option<(Vec<u8>, Vec<u8>)>) -> Result<Endpoint> {
        let ca = tokio::fs::read(self.path("ca.pem"))
            .await
            .context("reading ca.pem")?;
        let host = pki::url_host(&self.coordinator_url).map_err(anyhow::Error::msg)?;
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca))
            .domain_name(host)
            .timeout(HANDSHAKE);
        if let Some((cert, key)) = identity {
            tls = tls.identity(TlsIdentity::from_pem(cert, key));
        }
        Ok(Endpoint::from_shared(self.coordinator_url.clone())?
            .tls_config(tls)?
            .connect_timeout(Duration::from_secs(5))
            .tcp_nodelay(true)
            .http2_keep_alive_interval(Duration::from_secs(10))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true))
    }

    /// An mTLS channel with the current certificate.
    pub async fn mtls_channel(&self) -> Result<Channel> {
        Ok(self.mtls_endpoint().await?.connect().await?)
    }

    /// The same, connecting at the first request, and again at any later one if need be. So a
    /// connection that cannot be made fails a request, which can be tried again, and not all that
    /// was to be done over it.
    pub async fn lazy_mtls_channel(&self) -> Result<Channel> {
        Ok(self.mtls_endpoint().await?.connect_lazy())
    }

    async fn mtls_endpoint(&self) -> Result<Endpoint> {
        let cert = tokio::fs::read(self.path("agent.pem"))
            .await
            .context("reading agent.pem")?;
        let key = tokio::fs::read(self.path("agent.key"))
            .await
            .context("reading agent.key")?;
        self.endpoint(Some((cert, key))).await
    }

    /// When to renew: two thirds into the certificate's life, ± 1/18 of it (about day 60 ± 5 of
    /// 90), or None: at once, as it has expired.
    /// `spot` in 0..1 is where in that spread.
    fn renew_at_ms(&self, spot: f64) -> Result<Option<u64>> {
        let pem = std::fs::read_to_string(self.path("agent.pem"))?;
        let der = pki::pem_body(&pem)?;
        let info = pki::cert_info(&der)?;
        let now = crate::model::unix_ms_now();
        if now >= info.not_after_ms {
            return Ok(None);
        }
        let life = info.not_after_ms.saturating_sub(info.not_before_ms);
        let spread = life / 9;
        let jitter = (spread as f64 * spot) as u64;
        Ok(Some(
            info.not_before_ms + life * 2 / 3 - spread / 2 + jitter,
        ))
    }

    /// Without the certificate, which may have expired: the request proves the key.
    async fn renew(&self) -> Result<()> {
        let key = std::fs::read_to_string(self.path("agent.key"))?;
        let csr = pki::agent_csr(&key, self.agent_id.as_str())?;
        let mut client = AgentControlClient::new(self.channel(None).await?);
        let chain = client
            .renew(pb::RenewRequest {
                csr_der: csr.clone(),
                agent_id: self.agent_id.to_string(),
            })
            .await?
            .into_inner()
            .certificate_chain;
        self.install(&chain, &csr)
    }
}

/// Renews the certificate around day 60, or at once if it has expired, then drops the session so
/// it reconnects with the new one. Failures are retried every [`RENEW_RETRY`], or
/// [`RENEW_SOON`] while no session can be had.
pub(crate) async fn renew_loop(sh: Arc<Shared>) {
    let id = &sh.identity;
    let sleep = |d: Duration| {
        let shutdown = sh.shutdown.clone();
        async move {
            tokio::select! {
                _ = shutdown.cancelled() => false,
                _ = tokio::time::sleep(d) => true,
            }
        }
    };
    // `agent::renew_check_ms=return(<ms>)`, for tests.
    let check = fail::eval("agent::renew_check_ms", |ms| ms?.parse().ok())
        .flatten()
        .map_or(RENEW_CHECK, Duration::from_millis);
    let spot = rand::random();
    loop {
        let at = match id.renew_at_ms(spot) {
            Ok(at) => at,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "reading agent certificate");
                if !sleep(RENEW_RETRY).await {
                    return;
                }
                continue;
            }
        };
        let retry = match at {
            Some(_) => RENEW_RETRY,
            None => RENEW_SOON,
        };
        let now = crate::model::unix_ms_now();
        let wait = Duration::from_millis(at.unwrap_or_default().saturating_sub(now));
        if !wait.is_zero() {
            if !sleep(wait.min(check)).await {
                return;
            }
            continue;
        }
        match id.renew().await {
            Ok(()) => {
                tracing::info!("agent certificate renewed; reconnecting");
                if let Some(s) = sh
                    .session
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                {
                    s.kill.cancel();
                }
                // By a clock that is far ahead, the new one is due as well.
                if !sleep(RENEW_RETRY).await {
                    return;
                }
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "certificate renewal failed; retrying");
                if !sleep(retry).await {
                    return;
                }
            }
        }
    }
}
