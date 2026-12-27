//! Which sleeping orbs' threads are archived, read from the Amp External API
//! (<https://ampcode.com/api/external>). Amp sends a `pause` for an idle thread and an
//! archived one alike, so only the API tells them apart. Nothing is deleted on what it
//! says: `orbd orb list` and `orbd status` show it.

use crate::coordinator::db::Db;
use crate::coordinator::store;
use crate::model::{OrbRecord, StableOrbState, unix_ms_now};
use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const CHECK_EVERY: Duration = Duration::from_secs(15 * 60);
/// An answer older than this is not shown: Amp stopped answering, and the thread may
/// have been unarchived since.
const MAX_AGE_MS: u64 = 60 * 60 * 1000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest wait a rate limit may ask for within one pass; past it, the pass ends.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(120);
/// Failures in a row that end a pass: Amp is likely down.
const MAX_FAILURES: usize = 3;

#[derive(Clone, Copy, Debug, Default)]
struct Answer {
    /// None: Amp did not say.
    archived: Option<bool>,
    checked_ms: u64,
}

#[derive(Default)]
struct State {
    /// By Amp orb id.
    answers: HashMap<String, Answer>,
    /// Why the last pass did not get an answer for every orb.
    error: Option<String>,
}

/// The latest answers. In memory only: a restart asks again.
#[derive(Clone, Default)]
pub struct Threads(Arc<Mutex<State>>);

impl Threads {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Why the last check failed, if it did.
    pub fn error(&self) -> Option<String> {
        self.lock().error.clone()
    }

    /// Whether the thread of `orb` is archived. None when that is not known: never
    /// asked, no answer lately, or the orb ran since.
    pub fn archived(&self, orb: &OrbRecord) -> Option<bool> {
        let id = orb.identity.amp_orb_id.as_str();
        let answer = self.lock().answers.get(id).copied()?;
        answer
            .archived
            .filter(|_| usable(answer.checked_ms, orb, unix_ms_now()))
    }
}

fn asleep(orb: &OrbRecord) -> bool {
    matches!(
        orb.observation.state.last_known(),
        StableOrbState::Sleeping { .. } | StableOrbState::DiskOnlyStopped { .. }
    )
}

fn usable(checked_ms: u64, orb: &OrbRecord, now: u64) -> bool {
    asleep(orb)
        && checked_ms >= orb.observation.observed_at_unix_ms
        && now.saturating_sub(checked_ms) <= MAX_AGE_MS
}

/// The thread of an Amp orb id: `T-<uuid>` for `amp-<uuid>`, and for `amp-<uuid>-tools`,
/// the sandbox of the same thread's agent tools. None for any other id.
fn thread_id(amp_orb_id: &str) -> Option<String> {
    let id = amp_orb_id.strip_prefix("amp-")?;
    let id = id.strip_suffix("-tools").unwrap_or(id);
    let uuid = uuid::Uuid::try_parse(id).ok()?;
    Some(format!("T-{}", uuid.hyphenated()))
}

#[derive(Deserialize)]
struct Metadata {
    /// Optional in Amp's API.
    archived: Option<bool>,
}

enum Reply {
    /// None: Amp does not say, knows no such thread, or the token may not read it.
    Archived(Option<bool>),
    Wait(Duration),
    /// The token is no good: no other thread would be answered for either.
    Refused(&'static str),
}

struct Client {
    http: reqwest::Client,
    base: String,
}

impl Client {
    fn new(amp_url: &str) -> Result<Self> {
        // reqwest is built without a bundled provider; use ring like the rest of orbd.
        let _ = crate::pki::crypto_provider().install_default();
        let http = reqwest::Client::builder()
            .user_agent(concat!("orbd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            base: format!("{}/api/v2/threads", amp_url.trim_end_matches('/')),
        })
    }

    async fn metadata(&self, token: &SecretString, thread: &str) -> Result<Reply> {
        let resp = self
            .http
            .get(format!("{}/{thread}/metadata", self.base))
            .bearer_auth(token.expose_secret())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("the Amp API did not answer")?;
        match resp.status() {
            StatusCode::OK => {
                let m: Metadata = resp
                    .json()
                    .await
                    .map_err(reqwest::Error::without_url)
                    .context("unexpected answer from the Amp API")?;
                Ok(Reply::Archived(m.archived))
            }
            StatusCode::NOT_FOUND => Ok(Reply::Archived(None)),
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                let secs = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(60);
                Ok(Reply::Wait(Duration::from_secs(secs)))
            }
            StatusCode::UNAUTHORIZED => Ok(Reply::Refused(
                "the Amp API refused the token (401): expired, revoked or disabled",
            )),
            StatusCode::FORBIDDEN => Ok(Reply::Refused(
                "the Amp API refused the token (403): it needs the scope \
                 amp.api:threads.meta:read",
            )),
            s => bail!("the Amp API answered {s}"),
        }
    }
}

/// Asks about every sleeping orb's thread now and then every [`CHECK_EVERY`], until
/// `shutdown`.
pub fn spawn(
    amp_url: &str,
    token_file: PathBuf,
    db: Db,
    shutdown: CancellationToken,
) -> Result<Threads> {
    let client = Client::new(amp_url)?;
    let threads = Threads::default();
    let known = threads.clone();
    tokio::spawn(async move {
        // When each orb was last asked about, answered or not.
        let mut asked = HashMap::new();
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                r = check(&client, &token_file, &db, &known, &mut asked) => {
                    let result = if r.is_ok() { "ok" } else { "failed" };
                    metrics::counter!("orbd_thread_checks_total", "result" => result).increment(1);
                    let error = r.err().map(|e| format!("{e:#}"));
                    if let Some(error) = &error {
                        tracing::warn!(%error, "could not check which threads are archived");
                    }
                    known.lock().error = error;
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(CHECK_EVERY) => {}
            }
        }
    });
    Ok(threads)
}

/// One pass over the sleeping orbs, one request at a time, those asked about longest ago
/// first: a pass that ends early is taken up by the next. It goes on past an orb Amp
/// fails to answer for, but not past [`MAX_FAILURES`] in a row, and returns the first
/// error. Answers already held stay until they are too old.
async fn check(
    client: &Client,
    token_file: &Path,
    db: &Db,
    known: &Threads,
    asked: &mut HashMap<String, u64>,
) -> Result<()> {
    let mut orbs: Vec<OrbRecord> = db
        .call(|c| store::live_orbs_created(c))
        .await?
        .into_iter()
        .filter(|(o, _, deleting)| asleep(o) && !deleting)
        .map(|(o, _, _)| o)
        .collect();
    let ids: HashSet<&str> = orbs
        .iter()
        .map(|o| o.identity.amp_orb_id.as_str())
        .collect();
    known
        .lock()
        .answers
        .retain(|id, _| ids.contains(id.as_str()));
    asked.retain(|id, _| ids.contains(id.as_str()));
    orbs.sort_by_key(|o| asked.get(o.identity.amp_orb_id.as_str()).copied());
    if orbs.is_empty() {
        return Ok(());
    }
    // Read each pass, so a replaced token needs no restart.
    let token = crate::amp::provider::read_token(token_file)?;
    let mut first_error = None;
    let mut in_a_row = 0;
    for orb in &orbs {
        let id = orb.identity.amp_orb_id.as_str();
        let Some(thread) = thread_id(id) else {
            continue;
        };
        // Before the request: the orb may be woken while Amp answers.
        let checked_ms = unix_ms_now();
        asked.insert(id.to_owned(), checked_ms);
        let mut reply = client.metadata(&token, &thread).await;
        if let Ok(Reply::Wait(d)) = reply {
            if d > MAX_RETRY_AFTER {
                bail!("the Amp API asks to wait {} s", d.as_secs());
            }
            tokio::time::sleep(d).await;
            reply = client.metadata(&token, &thread).await;
        }
        match reply {
            Err(e) => {
                first_error.get_or_insert(e.context(thread));
                in_a_row += 1;
                if in_a_row == MAX_FAILURES {
                    break;
                }
            }
            Ok(Reply::Archived(archived)) => {
                in_a_row = 0;
                let answer = Answer {
                    archived,
                    checked_ms,
                };
                known.lock().answers.insert(id.to_owned(), answer);
            }
            Ok(Reply::Refused(why)) => bail!(why),
            Ok(Reply::Wait(_)) => bail!("the Amp API is still rate limiting"),
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ids_of_threads_are_asked_about() {
        let uuid = "01a206eb-5d0f-72f0-9616-b74d438e2fa5";
        let thread = Some(format!("T-{uuid}"));
        assert_eq!(thread_id(&format!("amp-{uuid}")), thread);
        assert_eq!(thread_id(&format!("amp-{uuid}-tools")), thread);
        for id in [uuid, "amp-", "amp-1", "amp-../../actor", "amp-x-tools"] {
            assert_eq!(thread_id(id), None, "{id}");
        }
    }

    /// An Amp API that answers its nth request `answers(n)`: status, headers, body.
    fn amp(
        answers: fn(usize) -> (u16, &'static str, &'static str),
    ) -> (Client, Arc<Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for (n, mut conn) in listener.incoming().flatten().enumerate() {
                let mut lines = BufReader::new(conn.try_clone().unwrap())
                    .lines()
                    .map_while(Result::ok)
                    .take_while(|l| !l.is_empty());
                let path = lines.next().unwrap_or_default();
                lines.for_each(drop);
                let thread = path.split('/').nth(4).unwrap_or_default();
                log.lock().unwrap().push(thread.replacen("T-", "amp-", 1));
                let (status, headers, body) = answers(n);
                let _ = write!(
                    conn,
                    "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (client, asked)
    }

    /// `n` sleeping orbs in a new database, and a token.
    async fn sleeping(dir: &Path, n: usize) -> (Db, PathBuf) {
        let db = Db::open(&dir.join("c.sqlite")).unwrap();
        let state = crate::model::OrbState::known(StableOrbState::DiskOnlyStopped {
            reason: "test".into(),
        });
        db.call(move |c| {
            for _ in 0..n {
                store::tests::orb(c, &state, 1);
            }
            Ok(())
        })
        .await
        .unwrap();
        let token = dir.join("token");
        std::fs::write(&token, "secret").unwrap();
        (db, token)
    }

    /// Threads Amp always fails for must not keep it from being asked about the others.
    #[tokio::test]
    async fn a_pass_that_ends_early_is_taken_up_by_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let (db, token) = sleeping(dir.path(), 5).await;
        let (client, log) = amp(|n| match n {
            0..3 => (500, "", ""),
            _ => (200, "", r#"{"archived":true}"#),
        });
        let (known, mut asked) = (Threads::default(), HashMap::new());
        let e = check(&client, &token, &db, &known, &mut asked)
            .await
            .unwrap_err();
        let first = log.lock().unwrap().clone();
        assert_eq!(first.len(), MAX_FAILURES);
        let e = format!("{e:#}");
        assert!(
            e.contains(&first[0].replacen("amp-", "T-", 1)) && e.contains("500"),
            "{e}"
        );
        check(&client, &token, &db, &known, &mut asked)
            .await
            .unwrap();
        let second = log.lock().unwrap()[3..].to_vec();
        assert_eq!(second.len(), 5);
        assert!(
            second[..2].iter().all(|id| !first.contains(id)),
            "{first:?} {second:?}"
        );
        assert_eq!(known.lock().answers.len(), 5);
    }

    #[tokio::test]
    async fn rate_limits_are_waited_out_and_a_silent_answer_is_no_error() {
        let dir = tempfile::tempdir().unwrap();
        let (db, token) = sleeping(dir.path(), 2).await;
        let (client, log) = amp(|n| match n {
            0 => (429, "Retry-After: 1\r\n", ""),
            1 => (200, "", r#"{"archived":true}"#),
            _ => (200, "", r#"{"id":"T"}"#),
        });
        let known = Threads::default();
        check(&client, &token, &db, &known, &mut HashMap::new())
            .await
            .unwrap();
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0], log[1], "asked again after the wait");
        let known = known.lock();
        assert_eq!(known.answers[&log[1]].archived, Some(true));
        assert_eq!(known.answers[&log[2]].archived, None);
    }

    #[tokio::test]
    async fn a_refused_token_ends_the_pass() {
        let dir = tempfile::tempdir().unwrap();
        let (db, token) = sleeping(dir.path(), 3).await;
        let (client, log) = amp(|_| (403, "", ""));
        let e = check(
            &client,
            &token,
            &db,
            &Threads::default(),
            &mut HashMap::new(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("amp.api:threads.meta:read"), "{e}");
        assert_eq!(log.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn answers_expire_and_do_not_outlive_a_wake() {
        let dir = tempfile::tempdir().unwrap();
        let (db, _) = sleeping(dir.path(), 1).await;
        let (mut orb, _, _) = db
            .call(|c| store::live_orbs_created(c))
            .await
            .unwrap()
            .remove(0);
        orb.observation.observed_at_unix_ms = 1000;
        assert!(usable(1000, &orb, 1000 + MAX_AGE_MS));
        assert!(!usable(1000, &orb, 1001 + MAX_AGE_MS), "too old");
        assert!(
            !usable(999, &orb, 1000),
            "asked before the orb last changed"
        );
    }
}
