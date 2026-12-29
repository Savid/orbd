//! The one who holds the store's credentials: signs requests (AWS Signature Version 4),
//! lists objects, and tries out whether the store checks what it is sent.
//!
//! Only what S3-compatible stores have in common is used: PUT, GET, DELETE and ListObjectsV2, with
//! the bucket in the path. Nothing relies on conditional requests or multipart uploads.

use crate::remote::{Digests, Refused, Remote, Signed, Signer};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Method, Url};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// How long a signed request may be used.
pub const VALID: Duration = Duration::from_secs(3600);
/// Largest answer to a listing.
const MAX_LIST: u64 = 8 << 20;

/// What a signed upload is bound to its bytes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundBy {
    Md5 = 1,
    Sha256 = 2,
}

pub struct Bucket {
    endpoint: Url,
    host: String,
    bucket: String,
    region: String,
    access_key_id: String,
    secret: Zeroizing<String>,
    /// 0 until [`check`] found one.
    bound_by: AtomicU8,
}

struct When {
    day: String,
    time: String,
}
impl When {
    fn at(t: OffsetDateTime) -> Self {
        let day = format!("{:04}{:02}{:02}", t.year(), t.month() as u8, t.day());
        let time = format!("{day}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second());
        Self { day, time }
    }
    fn now() -> Self {
        Self::at(OffsetDateTime::now_utc())
    }
}

/// As the signature wants it: everything but letters, digits and `-._~`, and `/` in paths.
fn encode(s: &str, path: bool) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'-' | b'.' | b'_' | b'~' => o.push(b as char),
            b'/' if path => o.push('/'),
            b if b.is_ascii_alphanumeric() => o.push(b as char),
            b => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn hmac(key: &[u8], data: &str) -> Zeroizing<[u8; 32]> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any length");
    m.update(data.as_bytes());
    Zeroizing::new(m.finalize().into_bytes().into())
}

impl Bucket {
    /// `endpoint` as every host reaches the store: a signature covers its name.
    pub fn new(
        endpoint: &str,
        bucket: &str,
        region: &str,
        access_key_id: &str,
        secret: Zeroizing<String>,
    ) -> Result<Self> {
        let url = Url::parse(endpoint).with_context(|| format!("endpoint {endpoint:?}"))?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "the endpoint must be an http:// or https:// URL"
        );
        ensure!(
            url.path() == "/" && url.query().is_none() && url.username().is_empty(),
            "the endpoint must be a host with nothing after it"
        );
        let host = url.host_str().context("the endpoint has no host")?;
        let host = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.into(),
        };
        let ok = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
        ensure!(
            !bucket.is_empty() && !bucket.starts_with('.') && bucket.bytes().all(ok),
            "bad bucket name {bucket:?}"
        );
        ensure!(
            !access_key_id.is_empty() && !secret.is_empty(),
            "the store's credentials are empty"
        );
        Ok(Self {
            endpoint: url,
            host,
            bucket: bucket.into(),
            region: region.into(),
            access_key_id: access_key_id.into(),
            secret,
            bound_by: 0.into(),
        })
    }

    pub fn bound_by(&self) -> Option<BoundBy> {
        match self.bound_by.load(Ordering::Relaxed) {
            1 => Some(BoundBy::Md5),
            2 => Some(BoundBy::Sha256),
            _ => None,
        }
    }

    fn scope(&self, w: &When) -> String {
        format!("{}/{}/s3/aws4_request", w.day, self.region)
    }

    /// `headers` in order, with lower-case names; `query` in order, encoded.
    fn signature(
        &self,
        w: &When,
        method: &str,
        path: &str,
        query: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> String {
        let names: Vec<_> = headers.iter().map(|h| h.0).collect();
        let lines: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let what = format!(
            "{method}\n{path}\n{query}\n{lines}\n{}\n{body}",
            names.join(";")
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            w.time,
            self.scope(w),
            hex::encode(Sha256::digest(what))
        );
        let first = Zeroizing::new(format!("AWS4{}", *self.secret));
        let mut key = hmac(first.as_bytes(), &w.day);
        for part in [self.region.as_str(), "s3", "aws4_request"] {
            key = hmac(&*key, part);
        }
        hex::encode(*hmac(&*key, &to_sign))
    }

    fn path(&self, name: &str) -> String {
        match name {
            "" => format!("/{}", self.bucket),
            n => format!("/{}/{}", self.bucket, encode(n, true)),
        }
    }

    fn url(&self, path: &str, query: &str) -> String {
        let base = self.endpoint.as_str().trim_end_matches('/');
        match query {
            "" => format!("{base}{path}"),
            q => format!("{base}{path}?{q}"),
        }
    }

    /// A URL that does `method` until it expires. `headers` (besides the host) must be sent
    /// with it.
    fn presigned(
        &self,
        w: &When,
        method: &str,
        name: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> Signed {
        let mut all = vec![("host", self.host.as_str())];
        all.extend(headers);
        all.sort_unstable();
        let names: Vec<_> = all.iter().map(|h| h.0).collect();
        let (names, expires) = (names.join(";"), VALID.as_secs().to_string());
        let credential = format!("{}/{}", self.access_key_id, self.scope(w));
        let mut q = vec![
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            ("X-Amz-Credential", &credential),
            ("X-Amz-Date", &w.time),
            ("X-Amz-Expires", &expires),
            ("X-Amz-SignedHeaders", &names),
        ];
        q.extend(query);
        q.sort_unstable();
        let q: Vec<_> = q
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k, false), encode(v, false)))
            .collect();
        let (path, q) = (self.path(name), q.join("&"));
        let sig = self.signature(w, method, &path, &q, &all, "UNSIGNED-PAYLOAD");
        Signed {
            url: self.url(&path, &format!("{q}&X-Amz-Signature={sig}")),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// A request to store exactly what `what` describes.
    pub fn sign_put(&self, name: &str, what: &Digests, by: BoundBy) -> Signed {
        let w = When::now();
        if by == BoundBy::Md5 {
            let md5 = what.content_md5();
            return self.presigned(&w, "PUT", name, &[], &[("content-md5", &md5)]);
        }
        let sha = hex::encode(what.sha256);
        let headers = [
            ("host", self.host.as_str()),
            ("x-amz-content-sha256", &sha),
            ("x-amz-date", &w.time),
        ];
        let path = self.path(name);
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, \
             SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={}",
            self.access_key_id,
            self.scope(&w),
            self.signature(&w, "PUT", &path, "", &headers, &sha)
        );
        let mut headers: Vec<_> = headers[1..]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        headers.push(("authorization".into(), auth));
        Signed {
            url: self.url(&path, ""),
            headers,
        }
    }

    pub fn sign_get(&self, name: &str) -> Signed {
        self.presigned(&When::now(), "GET", name, &[], &[])
    }

    fn sign_delete(&self, name: &str) -> Signed {
        self.presigned(&When::now(), "DELETE", name, &[], &[])
    }
}

#[async_trait]
impl Signer for Bucket {
    async fn put(&self, name: &str, what: &Digests) -> Result<Signed> {
        let by = self.bound_by().context("the store was not checked yet")?;
        Ok(self.sign_put(name, what, by))
    }
    async fn get(&self, name: &str) -> Result<Signed> {
        Ok(self.sign_get(name))
    }
}

/// The text of the first element `t` in `xml`.
pub(crate) fn tag(xml: &str, t: &str) -> Option<String> {
    let a = xml.find(&format!("<{t}>"))? + t.len() + 2;
    let b = a + xml[a..].find(&format!("</{t}>"))?;
    let (mut o, mut rest) = (String::new(), &xml[a..b]);
    while let Some(i) = rest.find('&') {
        let end = i + rest[i..].find(';')?;
        o.push_str(&rest[..i]);
        o.push(match &rest[i + 1..end] {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            n => {
                let n = n.strip_prefix('#')?;
                let n = match n.strip_prefix('x') {
                    Some(h) => u32::from_str_radix(h, 16).ok()?,
                    None => n.parse().ok()?,
                };
                char::from_u32(n)?
            }
        });
        rest = &rest[end + 1..];
    }
    o.push_str(rest);
    Some(o)
}

impl Remote<Bucket> {
    /// All objects whose names start with `prefix`, with their sizes.
    pub async fn list(&self, prefix: &str) -> Result<Vec<(String, u64)>> {
        let mut out = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let page = self
                .retried(|| async {
                    let mut q = vec![("list-type", "2"), ("prefix", prefix)];
                    if let Some(t) = &next {
                        q.push(("continuation-token", t));
                    }
                    let s = self.signer.presigned(&When::now(), "GET", "", &q, &[]);
                    let b = self.send(Method::GET, &s, None, None, MAX_LIST).await?;
                    Ok(String::from_utf8(b.into())?)
                })
                .await
                .with_context(|| format!("listing {prefix}"))?;
            ensure!(page.contains("<ListBucketResult"), "not a listing");
            for c in page.split("<Contents>").skip(1) {
                let name = tag(c, "Key").context("a listed object has no name")?;
                let size = tag(c, "Size").context("a listed object has no size")?;
                out.push((name, size.parse()?));
            }
            if tag(&page, "IsTruncated").as_deref() != Some("true") {
                return Ok(out);
            }
            let t = tag(&page, "NextContinuationToken").context("a listing without an end")?;
            ensure!(next.as_ref() != Some(&t), "a listing without an end");
            next = Some(t);
        }
    }

    /// All of an object of at most `most` bytes.
    pub async fn read(&self, name: &str, most: u64) -> Result<Bytes> {
        self.retried(|| async {
            let s = self.signer.sign_get(name);
            self.send(Method::GET, &s, None, None, most).await
        })
        .await
        .with_context(|| format!("reading {name}"))
    }

    /// One that is not there is no error.
    pub async fn delete(&self, name: &str) -> Result<()> {
        let r = self.retried(|| async {
            let s = self.signer.sign_delete(name);
            self.send(Method::DELETE, &s, None, None, 1 << 20).await
        });
        match r.await {
            Ok(_) => Ok(()),
            Err(e) if e.is::<crate::Damage>() => Ok(()),
            Err(e) => Err(e.context(format!("deleting {name}"))),
        }
    }

    /// Whether the credentials may delete, by trying; after [`check`](Self::check). The inner
    /// error is the store's refusal.
    pub async fn check_delete(&self) -> Result<Result<(), String>> {
        match self.delete("check/md5").await {
            Ok(()) => Ok(Ok(())),
            Err(e)
                if e.downcast_ref::<Refused>()
                    .is_some_and(|r| r.status.is_client_error()) =>
            {
                Ok(Err(format!("{e:#}")))
            }
            Err(e) => Err(e),
        }
    }

    /// Finds how uploads can be bound to their bytes, by trying: the store must keep the
    /// right ones and refuse others sent with the same signature. Without that a host could
    /// be given no signed request that stores only what it was made for, so an error that
    /// holds a [`Final`] means that this store must not be used.
    pub async fn check(&self) -> Result<BoundBy> {
        let mut why = Vec::new();
        for by in [BoundBy::Md5, BoundBy::Sha256] {
            match self.try_out(by).await? {
                Ok(()) => {
                    self.signer.bound_by.store(by as u8, Ordering::Relaxed);
                    return Ok(by);
                }
                Err(e) => why.push(format!("{by:?}: {e}")),
            }
        }
        bail!(
            "the store does not check the content of uploads ({})",
            why.join("; ")
        )
    }

    /// The inner error is the store's fault, the outer one the way's to it.
    async fn try_out(&self, by: BoundBy) -> Result<Result<(), String>> {
        let name = match by {
            BoundBy::Md5 => "check/md5",
            BoundBy::Sha256 => "check/sha256",
        };
        let right = Bytes::from(crate::crypto::random::<64>()?.to_vec());
        let mut wrong = right.to_vec();
        wrong[0] ^= 1;
        let s = self.signer.sign_put(name, &Digests::of(&right), by);
        let put = async |b: Bytes| match self.send(Method::PUT, &s, None, Some(b), 1 << 20).await {
            Ok(_) => Ok(None),
            Err(e) => match e.downcast_ref::<Refused>() {
                Some(r) if r.status.is_client_error() => Ok(Some(e)),
                _ => Err(e),
            },
        };
        if let Some(e) = put(right.clone()).await? {
            return match by {
                BoundBy::Md5 => Ok(Err(format!("{e:#}"))),
                // Neither way in: rather the credentials or the bucket's name.
                BoundBy::Sha256 => Err(e.context("a test object was not taken")),
            };
        }
        if put(wrong.into()).await?.is_none() {
            return Ok(Err("it took other bytes than were signed".into()));
        }
        if self.read(name, 1 << 10).await? != right {
            bail!("a test object did not come back as it was stored");
        }
        Ok(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aws() -> Bucket {
        Bucket::new(
            "https://s3.amazonaws.com",
            "examplebucket",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
        )
        .unwrap()
    }
    fn when() -> When {
        When::at(OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap())
    }

    /// AWS's published examples (with its virtual-host URLs): "Signature Calculations for
    /// the Authorization Header", GET Object and GET Bucket lifecycle.
    #[test]
    fn signs_as_aws_documents() {
        let empty = hex::encode(Sha256::digest(b""));
        assert_eq!(when().time, "20130524T000000Z");
        let host = ("host", "examplebucket.s3.amazonaws.com");
        let (sha, date) = (
            ("x-amz-content-sha256", empty.as_str()),
            ("x-amz-date", "20130524T000000Z"),
        );
        let h = [host, ("range", "bytes=0-9"), sha, date];
        assert_eq!(
            aws().signature(&when(), "GET", "/test.txt", "", &h, &empty),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            aws().signature(
                &when(),
                "GET",
                "/",
                "lifecycle=",
                &[host, sha, date],
                &empty
            ),
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        );
    }

    #[test]
    fn urls_name_the_bucket_and_no_secret() {
        let s = aws().presigned(&when(), "PUT", "data/a b", &[], &[("content-md5", "x+/=")]);
        let (path, q) = s.url.split_once('?').unwrap();
        assert_eq!(path, "https://s3.amazonaws.com/examplebucket/data/a%20b");
        assert!(q.contains("X-Amz-SignedHeaders=content-md5%3Bhost"), "{q}");
        assert!(q.contains("us-east-1%2Fs3%2Faws4_request"), "{q}");
        assert!(!q.contains("wJalr"));
        assert_eq!(s.headers, [("content-md5".into(), "x+/=".into())]);
    }

    #[test]
    fn endpoints_are_hosts() {
        let b = |e| Bucket::new(e, "b", "r", "k", Zeroizing::new("s".into()));
        assert_eq!(b("http://[::1]:9000").unwrap().host, "[::1]:9000");
        assert_eq!(
            b("https://store.example:443/").unwrap().host,
            "store.example"
        );
        for bad in [
            "store.example",
            "ftp://x",
            "http://x/bucket",
            "http://u@x",
            "",
        ] {
            assert!(b(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_tags() {
        let x = "<A><Key>a&amp;b&#43;&#x2F;</Key><Key>2</Key></A>";
        assert_eq!(tag(x, "Key").unwrap(), "a&b+/");
        assert_eq!(tag(x, "Size"), None);
    }
}
