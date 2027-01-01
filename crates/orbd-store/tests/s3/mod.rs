//! An S3 server in this process, as much of one as orbd uses, that can misbehave.
#![allow(dead_code)]

use base64::Engine;
use bytes::Bytes;
use sha2::Digest;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
pub struct State {
    pub objects: BTreeMap<String, Bytes>,
    /// `METHOD name`, of all requests.
    pub log: Vec<String>,
    /// Takes any body, whatever the request says of it.
    pub ignores_md5: bool,
    pub ignores_sha256: bool,
    /// Answers every request with this.
    pub fail: Option<u16>,
    /// Takes no data (nothing under `data/`).
    pub fail_data: bool,
    /// Takes no word of where an orb is (`records/...-place`).
    pub fail_marks: bool,
    /// The credentials may not delete.
    pub keeps_all: bool,
    /// Answers nothing, whatever it is asked.
    pub silent: bool,
    /// Takes the bodies of all requests together at so many bytes a second.
    pub rate: Option<u64>,
    /// When the next may go on by that.
    next: Option<std::time::Instant>,
    /// Closes connections without an answer.
    pub cut: bool,
    /// Damages objects of these lengths, once their hash was checked.
    pub rots: std::ops::Range<usize>,
    /// Before the answer to each PUT, also to those that wait already.
    pub slow_put: Duration,
    /// Before the answer to each GET of data.
    pub slow_get: Duration,
    /// GETs of what has this in its name wait.
    pub hold: Option<String>,
    /// How many do now.
    pub held: usize,
    /// Listings leave these out.
    pub hide: Vec<String>,
}

#[derive(Clone)]
pub struct S3 {
    pub url: String,
    pub state: Arc<Mutex<State>>,
}

impl S3 {
    pub async fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = Self {
            url: format!("http://{}", l.local_addr().unwrap()),
            state: Arc::default(),
        };
        let state = s.state.clone();
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = serve(c, state).await;
                });
            }
        });
        s
    }
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }
    pub fn names(&self, prefix: &str) -> Vec<String> {
        self.with(|s| {
            let names = s.objects.keys().filter(|k| k.starts_with(prefix));
            names.cloned().collect()
        })
    }
    pub fn puts(&self, prefix: &str) -> usize {
        let p = format!("PUT {prefix}");
        self.with(|s| s.log.iter().filter(|l| l.starts_with(&p)).count())
    }
}

fn unescape(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

async fn serve(c: TcpStream, state: Arc<Mutex<State>>) -> std::io::Result<()> {
    let mut c = BufReader::new(c);
    loop {
        let mut line = String::new();
        if c.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let mut parts = line.split(' ');
        let (method, target) = (
            parts.next().unwrap().to_owned(),
            parts.next().unwrap().to_owned(),
        );
        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut h = String::new();
            c.read_line(&mut h).await?;
            let Some((k, v)) = h.trim_end().split_once(':') else {
                break;
            };
            headers.insert(k.to_lowercase(), v.trim().to_owned());
        }
        let len = headers
            .get("content-length")
            .map_or(0, |l| l.parse().unwrap());
        let mut body = vec![0; len];
        let whole = state.lock().unwrap().rate.is_none();
        for part in body.chunks_mut(if whole { usize::MAX } else { 16 << 10 }) {
            let at = {
                let mut s = state.lock().unwrap();
                let now = std::time::Instant::now();
                let at = s
                    .next
                    .filter(|_| s.rate.is_some())
                    .map_or(now, |n| n.max(now));
                let each = |r| Duration::from_secs_f64(part.len() as f64 / r as f64);
                s.next = s.rate.map(|r| at + each(r));
                at
            };
            while at > std::time::Instant::now() && state.lock().unwrap().rate.is_some() {
                let left = at - std::time::Instant::now();
                tokio::time::sleep(left.min(Duration::from_millis(20))).await;
            }
            c.read_exact(part).await?;
        }
        if state.lock().unwrap().cut {
            return Ok(());
        }
        let began = std::time::Instant::now();
        let slow = || {
            let s = state.lock().unwrap();
            match method.as_str() {
                "PUT" => s.slow_put,
                "GET" if target.contains("/data/") => s.slow_get,
                _ => Duration::ZERO,
            }
        };
        let held = || {
            let s = state.lock().unwrap();
            s.silent
                || method == "GET" && s.hold.as_ref().is_some_and(|h| target.contains(h.as_str()))
        };
        let holds = held();
        state.lock().unwrap().held += usize::from(holds);
        while began.elapsed() < slow() || held() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        state.lock().unwrap().held -= usize::from(holds);
        let (status, body) = {
            let mut s = state.lock().unwrap();
            answer(&mut s, &method, &target, &headers, body.into())
        };
        let head = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        c.write_all(head.as_bytes()).await?;
        c.write_all(&body).await?;
        c.flush().await?;
    }
}

fn error(status: u16, code: &str) -> (u16, Bytes) {
    let e = format!("<Error><Code>{code}</Code><Message>no</Message></Error>");
    (status, e.into())
}

fn answer(
    s: &mut State,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: Bytes,
) -> (u16, Bytes) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query: HashMap<_, _> = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_owned(), unescape(v)))
        .collect();
    // `/bucket/name`
    let name = unescape(path.trim_start_matches('/'));
    let name = name.split_once('/').map_or("", |n| n.1).to_owned();
    s.log.push(format!("{method} {name}"));
    if let Some(f) = s.fail {
        return error(f, "Broken");
    }
    let refused =
        s.fail_data && name.starts_with("data/") || s.fail_marks && name.ends_with("-place");
    if refused && method == "PUT" {
        return error(507, "InsufficientStorage");
    }
    let signed = query.contains_key("X-Amz-Signature") || headers.contains_key("authorization");
    if !signed {
        return error(403, "AccessDenied");
    }
    match method {
        "PUT" => {
            if let Some(m) = headers.get("content-md5") {
                let b64 = base64::engine::general_purpose::STANDARD;
                if !s.ignores_md5 && *m != b64.encode(md5::Md5::digest(&body)) {
                    return error(400, "BadDigest");
                }
            }
            if let Some(h) = headers.get("x-amz-content-sha256")
                && !s.ignores_sha256
                && *h != hex::encode(sha2::Sha256::digest(&body))
            {
                return error(400, "XAmzContentSHA256Mismatch");
            }
            let mut body = Vec::from(body);
            if s.rots.contains(&body.len()) {
                *body.last_mut().unwrap() ^= 1;
            }
            s.objects.insert(name, body.into());
            (200, Bytes::new())
        }
        "GET" if name.is_empty() => {
            let (prefix, after) = (&query["prefix"], query.get("continuation-token"));
            let mut found = s
                .objects
                .iter()
                .filter(|(k, _)| !s.hide.contains(k))
                .filter(|(k, _)| k.starts_with(prefix) && after.is_none_or(|a| *k > a));
            let mut x = String::from("<ListBucketResult>");
            let mut last = String::new();
            // In several parts, but not in hundreds.
            let part = (s.objects.len() / 10).max(3);
            for (k, v) in found.by_ref().take(part) {
                x += &format!(
                    "<Contents><Key>{k}</Key><Size>{}</Size></Contents>",
                    v.len()
                );
                last = k.clone();
            }
            if found.next().is_some() {
                x += "<IsTruncated>true</IsTruncated>";
                x += &format!("<NextContinuationToken>{last}</NextContinuationToken>");
            }
            (200, (x + "</ListBucketResult>").into())
        }
        "GET" => {
            let Some(o) = s.objects.get(&name) else {
                return error(404, "NoSuchKey");
            };
            let Some(r) = headers.get("range") else {
                return (200, o.clone());
            };
            let (a, b) = r["bytes=".len()..].split_once('-').unwrap();
            let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
            if a >= o.len() {
                return error(416, "InvalidRange");
            }
            (206, o.slice(a..(b + 1).min(o.len())))
        }
        "DELETE" if s.keeps_all => error(403, "AccessDenied"),
        "DELETE" => {
            s.objects.remove(&name);
            (204, Bytes::new())
        }
        _ => error(405, "MethodNotAllowed"),
    }
}
