//! The few Boat API calls orbd makes (<https://docs.boat.dev/api/v1>). Responses are
//! parsed only as far as orbd reads them; the API key never appears in errors or logs.

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// Requests that do not run a command finish well within this.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Boat's API counts as down after this many calls in a row that it did not answer.
const DOWN_AFTER: u32 = 3;

#[derive(Debug, Clone, thiserror::Error)]
pub enum ApiError {
    /// No answer (connect, TLS, timeout, unreadable body). The request may have run.
    #[error("boat API unreachable: {0}")]
    Transport(String),
    #[error("boat API {status} {code}: {message}")]
    Http {
        status: u16,
        code: String,
        message: String,
        /// `error.details.retryable` (502 `sandbox_direct_failed`): true when the call
        /// provably did not run.
        retryable: bool,
        /// How long Boat says to wait (a 429 or 503): `retryAfterSeconds` or `retryAfter`
        /// in the body, else the `Retry-After` header in seconds.
        retry_after: Option<Duration>,
    },
}

impl ApiError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            Self::Transport(_) => None,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Http { code, .. } => code,
            Self::Transport(_) => "",
        }
    }

    /// Boat gave no answer, or none that says whether the call took effect.
    pub fn unanswered(&self) -> bool {
        self.status().is_none_or(|s| s >= 500)
    }

    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Http { retry_after, .. } => *retry_after,
            Self::Transport(_) => None,
        }
    }

    /// Worth repeating as is: the call did not take effect, or repeating it is harmless
    /// (every call orbd retries is idempotent or reports `retryable`).
    pub fn transient(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Http {
                status,
                code,
                retryable,
                ..
            } => {
                *retryable
                    || matches!(*status, 500 | 502 | 503 | 504)
                    || matches!(
                        code.as_str(),
                        "sandbox_starting"
                            | "boat_starting"
                            | "sandbox_resuming"
                            | "sandbox_stopping"
                            | "sandbox_securing"
                            | "sandbox_restoring"
                            | "idempotency_in_progress"
                    )
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sandbox {
    pub id: String,
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
    /// Set once Boat deleted the disk of a sandbox stopped for at least 14 days.
    #[serde(default)]
    pub data_expired_at: Option<String>,
    /// The account that made it.
    #[serde(default)]
    pub created_by_id: Option<String>,
    #[serde(default)]
    labels: Option<HashMap<String, String>>,
}

impl Sandbox {
    pub fn label(&self, name: &str) -> Option<&str> {
        self.labels.as_ref()?.get(name).map(String::as_str)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResult {
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub timed_out: bool,
}

/// What a new sandbox is created with. The same value must be sent on every retry of
/// one idempotency key.
pub struct CreateSandbox<'a> {
    pub size: &'a str,
    pub name: &'a str,
    pub labels: &'a [(&'a str, String)],
    pub auto_stop_secs: Option<u64>,
}

pub struct Client {
    http: reqwest::Client,
    base: String,
    key: SecretString,
    health: Mutex<Health>,
}

/// Whether Boat's API answers at all, and takes the key.
#[derive(Default)]
struct Health {
    /// Calls in a row without an answer.
    unanswered: u32,
    /// Why no sandbox can start there now.
    down: Option<String>,
}

impl Client {
    pub fn new(base: &str, key: SecretString) -> anyhow::Result<Self> {
        // reqwest is built without a bundled provider; use ring like the rest of orbd.
        let _ = crate::pki::crypto_provider().install_default();
        let http = reqwest::Client::builder()
            .user_agent(concat!("orbd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            key,
            health: Mutex::default(),
        })
    }

    /// Why no sandbox can start now, while the API is down or refuses the key.
    pub fn down(&self) -> Option<String> {
        let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        h.down.clone()
    }

    fn note(&self, outcome: Result<(), &ApiError>) {
        let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        let down = match outcome {
            Err(e) if e.status() == Some(401) => Some(format!(
                "Boat refuses the API key ({e}): put a valid one in `api_key_file` and restart \
                 the coordinator (Boat's keys expire after 30 days unless made otherwise)"
            )),
            // It answers, though it has no machine free.
            Err(e) if e.unanswered() && e.code() != "no_ready_machine" => {
                h.unanswered += 1;
                if h.unanswered < DOWN_AFTER {
                    return;
                }
                Some(format!("Boat's API is down ({e})"))
            }
            _ => None,
        };
        if !outcome.is_err_and(ApiError::unanswered) {
            h.unanswered = 0;
        }
        match (&h.down, &down) {
            (None, Some(why)) => tracing::warn!("{why}; new orbs avoid Boat meanwhile"),
            (Some(_), None) => tracing::info!("Boat's API answers again"),
            _ => {}
        }
        h.down = down;
    }

    /// Asks for next to nothing, to learn whether the API answers and takes the key.
    pub async fn probe(&self) -> Result<(), ApiError> {
        let limit = [("limit", "1".to_owned())];
        let get = reqwest::Method::GET;
        self.call(get, "/sandboxes", &limit, &[], None, REQUEST_TIMEOUT)
            .await
            .map(drop)
    }

    /// The id of the key's account. None if Boat does not tell, e.g. as the key may not ask.
    pub async fn account(&self) -> Result<Option<String>, ApiError> {
        let get = reqwest::Method::GET;
        let r = self.call(get, "/me", &[], &[], None, REQUEST_TIMEOUT).await;
        match r {
            Ok(v) => Ok(v
                .pointer("/user/id")
                .and_then(Value::as_str)
                .map(String::from)),
            Err(e) if matches!(e.status(), Some(403 | 404)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        headers: &[(&str, String)],
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, ApiError> {
        // Calls to a sandbox's machine say how that machine is, not the API.
        let to_machine = path.ends_with("/commands") || path.ends_with("/files");
        let r = self
            .request(method, path, query, headers, body, timeout)
            .await;
        if !to_machine {
            self.note(r.as_ref().map(drop));
        }
        r
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        headers: &[(&str, String)],
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, ApiError> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(self.key.expose_secret())
            .query(query)
            .timeout(timeout);
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        let retry_after_header = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let text = resp
            .text()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(value);
        }
        let str_at = |p: &str| value.pointer(p).and_then(Value::as_str);
        Err(ApiError::Http {
            status: status.as_u16(),
            code: str_at("/code")
                .or(str_at("/error/code"))
                .unwrap_or("")
                .to_owned(),
            message: str_at("/message")
                .or(str_at("/error/message"))
                .map(str::to_owned)
                .unwrap_or_else(|| text.chars().take(300).collect()),
            retryable: value
                .pointer("/error/details/retryable")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            retry_after: [
                "/retryAfterSeconds",
                "/retryAfter",
                "/error/retryAfterSeconds",
                "/error/retryAfter",
                "/error/details/retryAfterSeconds",
            ]
            .iter()
            .find_map(|p| value.pointer(p).and_then(Value::as_u64))
            .or(retry_after_header)
            .map(Duration::from_secs),
        })
    }

    fn parse<T: for<'de> Deserialize<'de>>(v: Value, field: Option<&str>) -> Result<T, ApiError> {
        let v = match field {
            Some(f) => v.get(f).cloned().unwrap_or(Value::Null),
            None => v,
        };
        serde_json::from_value(v)
            .map_err(|e| ApiError::Transport(format!("unexpected boat API response: {e}")))
    }

    /// Every sandbox carrying all of `labels`, in any state.
    pub async fn list(&self, labels: &[(&str, String)]) -> Result<Vec<Sandbox>, ApiError> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut query: Vec<(&str, String)> = labels
                .iter()
                .map(|(k, v)| ("label", format!("{k}={v}")))
                .collect();
            query.push(("limit", "200".into()));
            if let Some(c) = &cursor {
                query.push(("cursor", c.clone()));
            }
            let v = self
                .call(
                    reqwest::Method::GET,
                    "/sandboxes",
                    &query,
                    &[],
                    None,
                    REQUEST_TIMEOUT,
                )
                .await?;
            cursor = v
                .pointer("/pageInfo/nextCursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let more = v
                .pointer("/pageInfo/hasMore")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            out.extend(Self::parse::<Vec<Sandbox>>(v, Some("sandboxes"))?);
            if !more || cursor.is_none() {
                return Ok(out);
            }
        }
    }

    /// None when Boat does not know the sandbox, or this key's account cannot see it.
    pub async fn get(&self, id: &str) -> Result<Option<Sandbox>, ApiError> {
        match self
            .call(
                reqwest::Method::GET,
                &format!("/sandboxes/{id}"),
                &[],
                &[],
                None,
                REQUEST_TIMEOUT,
            )
            .await
        {
            Ok(v) => Self::parse(v, Some("sandbox")).map(Some),
            Err(e) if e.status() == Some(404) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Creates a sandbox with no account secrets. Retrying with the same
    /// `idempotency_key` and request returns the same sandbox.
    pub async fn create(
        &self,
        idempotency_key: &str,
        req: &CreateSandbox<'_>,
    ) -> Result<Sandbox, ApiError> {
        let labels: serde_json::Map<String, Value> = req
            .labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Value::String(v.clone())))
            .collect();
        let body = json!({
            "type": req.size,
            "name": req.name,
            "labels": labels,
            "noEnv": true,
            // Refused where a stop would erase the disk (zero data retention, snapshots off).
            "requireDiskRetention": true,
            "ttlSeconds": req.auto_stop_secs,
        });
        let v = self
            .call(
                reqwest::Method::POST,
                "/sandboxes",
                &[],
                &[("Idempotency-Key", idempotency_key.to_owned())],
                Some(body),
                REQUEST_TIMEOUT,
            )
            .await?;
        Self::parse(v, Some("sandbox"))
    }

    pub async fn resume(&self, id: &str, auto_stop_secs: Option<u64>) -> Result<(), ApiError> {
        self.call(
            reqwest::Method::POST,
            &format!("/sandboxes/{id}/resume"),
            &[],
            &[],
            Some(json!({ "ttlSeconds": auto_stop_secs })),
            REQUEST_TIMEOUT,
        )
        .await
        .map(drop)
    }

    /// Starts (or joins the pending) stop: Boat saves the disk, then removes the machine.
    /// `exact`: it freezes the programs and compares every file. A plain stop goes by
    /// size and time, and so brings back a database written through memory (SQLite) corrupt.
    /// It is refused if it would erase the disk (zero data retention).
    pub async fn stop(&self, id: &str) -> Result<(), ApiError> {
        self.call(
            reqwest::Method::POST,
            &format!("/sandboxes/{id}/stop"),
            &[],
            &[],
            Some(json!({ "exact": true, "requireDiskRetention": true })),
            REQUEST_TIMEOUT,
        )
        .await
        .map(drop)
    }

    /// Irreversibly deletes the sandbox and its snapshots. False if Boat does not know it, or
    /// this key's account cannot see it.
    pub async fn delete(&self, id: &str) -> Result<bool, ApiError> {
        match self
            .call(
                reqwest::Method::DELETE,
                &format!("/sandboxes/{id}"),
                &[],
                &[("X-Ascii-Confirm-Delete", id.to_owned())],
                None,
                REQUEST_TIMEOUT,
            )
            .await
        {
            Err(e) if e.status() == Some(404) => Ok(false),
            r => r.map(|_| true),
        }
    }

    /// Writes `content` to `path` (under /home/user or /tmp).
    pub async fn write_file(&self, id: &str, path: &str, content: &[u8]) -> Result<(), ApiError> {
        use base64::Engine;
        let body = json!({
            "path": path,
            "content": base64::engine::general_purpose::STANDARD.encode(content),
            "encoding": "base64",
        });
        self.call(
            reqwest::Method::PUT,
            &format!("/sandboxes/{id}/files"),
            &[],
            &[],
            Some(body),
            Duration::from_secs(90),
        )
        .await
        .map(drop)
    }

    /// Runs `command` to completion (at most `timeout_secs`, up to 600).
    pub async fn run(
        &self,
        id: &str,
        command: &str,
        timeout_secs: u64,
    ) -> Result<CommandResult, ApiError> {
        let timeout_secs = timeout_secs.clamp(1, 600);
        let v = self
            .call(
                reqwest::Method::POST,
                &format!("/sandboxes/{id}/commands"),
                &[],
                &[],
                Some(json!({ "command": command, "timeoutSeconds": timeout_secs })),
                // A starting sandbox makes the call wait up to 60 s first.
                Duration::from_secs(timeout_secs + 75),
            )
            .await?;
        Self::parse(v, None)
    }
}
