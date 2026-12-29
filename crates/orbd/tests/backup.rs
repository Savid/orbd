//! Backups in an S3-compatible store and restores from it, through real processes. The
//! store is one in this process, or with `ORBD_TEST_S3=url,bucket,region,key,secret` a real
//! one (`orbd-store/tests/stores.sh`): the tests under `real_stores` work with both, each in
//! an empty bucket of its own, `<bucket>-<test>`. Needs `--features failpoints`.
#![cfg(feature = "failpoints")]

mod common;
#[path = "../../orbd-store/tests/s3/mod.rs"]
mod s3;
use common::*;
use orbd::model::OrbId;
use orbd::runtime::fake::{load_orb_state, payload_file};
use orbd_proto::control::v1 as pb;
use orbd_store::manifest::{Pack, Ref};
use orbd_store::remote::Remote;
use orbd_store::s3::Bucket;
use s3::S3;
use std::collections::BTreeMap;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const A: &str = "agent-a";
const B: &str = "agent-b";
const MIB: u64 = 1 << 20;
/// In the disk: nothing in the store may show it.
const SECRET: &[u8] = b"content-that-must-never-be-readable";
const DISK: u64 = 128 * MIB;
const LONG: Duration = Duration::from_secs(60);

struct Store {
    rt: tokio::runtime::Runtime,
    fake: Option<S3>,
    settings: Vec<String>,
}

/// The way to the store.
#[derive(Default)]
struct Line {
    /// Bytes a second towards the store, all connections together; 0: no limit.
    rate: AtomicU64,
    /// Every connection is cut once this many bytes went to the store over it; 0: never.
    cut_after: AtomicU64,
    cuts: AtomicU64,
    /// Bytes sent to the store.
    sent: AtomicU64,
}

impl Line {
    async fn pass(
        self: Arc<Self>,
        c: impl AsyncRead + AsyncWrite + Send + 'static,
        to: String,
    ) -> std::io::Result<()> {
        let s = TcpStream::connect(to).await?;
        let (mut cr, mut cw) = tokio::io::split(c);
        let (mut sr, mut sw) = s.into_split();
        let back = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut cw).await });
        let (mut buf, mut n) = (vec![0; 16 << 10], 0);
        loop {
            let len = cr.read(&mut buf).await?;
            if len == 0 {
                break;
            }
            let rate = self.rate.load(SeqCst);
            if rate > 0 {
                // About as many connections send at once.
                tokio::time::sleep(Duration::from_secs_f64(5.0 * len as f64 / rate as f64)).await;
            }
            sw.write_all(&buf[..len]).await?;
            self.sent.fetch_add(len as u64, SeqCst);
            n += len as u64;
            let most = self.cut_after.load(SeqCst);
            if most > 0 && n >= most {
                self.cuts.fetch_add(1, SeqCst);
                back.abort();
                return Ok(());
            }
        }
        drop(sw);
        let _ = back.await;
        Ok(())
    }
}

impl Store {
    /// Puts a line between everyone and the store.
    fn line(&mut self) -> Arc<Line> {
        self.line_with(None)
    }

    /// The same, which speaks TLS. Returns its authority's certificate.
    fn private_ca(&mut self) -> String {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let (ca_key, key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let pem = ca.self_signed(&ca_key).unwrap().pem();
        let leaf = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let leaf = leaf.signed_by(&key, &Issuer::new(ca, ca_key)).unwrap();
        #[allow(deprecated)] // as `orbd::pki::crypto_provider`
        let ring = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(ring)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        self.line_with(Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))));
        self.settings[0] = self.settings[0].replace("http://127.0.0.1", "https://localhost");
        pem
    }

    fn line_with(&mut self, tls: Option<tokio_rustls::TlsAcceptor>) -> Arc<Line> {
        let (line, to) = (Arc::new(Line::default()), self.settings[0].clone());
        let to = to.strip_prefix("http://").unwrap().to_owned();
        let l = self.rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        self.settings[0] = format!("http://{}", l.local_addr().unwrap());
        let line2 = line.clone();
        self.rt.spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                let (line, to, tls) = (line2.clone(), to.clone(), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        Some(t) => line.pass(t.accept(c).await?, to).await,
                        None => line.pass(c, to).await,
                    }
                });
            }
        });
        line
    }

    fn remote(&self) -> Remote<Bucket> {
        let [url, bucket, region, id, secret] = &self.settings[..] else {
            panic!("five settings");
        };
        let b = Bucket::new(url, bucket, region, id, secret.clone().into()).unwrap();
        Remote::new(b, 0, LONG, "").unwrap()
    }

    /// Opens every record, as a new coordinator would: each names only objects that are
    /// there, whole. Returns the names of the records.
    fn check(&self, c: &Cluster) -> Vec<String> {
        let key = std::fs::read_to_string(c.root().join("coordinator/backup.key")).unwrap();
        let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
        let remote = self.remote();
        self.rt.block_on(async {
            let records = remote.list("records/").await.unwrap();
            // After the records: what a record names was there before it.
            let there: BTreeMap<_, _> = remote.list("data/").await.unwrap().into_iter().collect();
            for (name, _) in &records {
                let sealed = remote.read(name, 16 << 20).await.unwrap();
                let plain = orbd_store::crypto::open_record(&key, name, &sealed).unwrap();
                if !(name.ends_with("-full") || name.ends_with("-part")) {
                    continue;
                }
                let v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
                assert_eq!(v["complete"], name.ends_with("-full"));
                let scope = v["scope"].as_str().unwrap();
                let manifest: Ref = serde_json::from_value(v["manifest"].clone()).unwrap();
                let packs: Vec<Pack> = serde_json::from_value(v["packs"].clone()).unwrap();
                assert_eq!(there.get(&manifest.name(scope)), Some(&manifest.bytes));
                for p in &packs {
                    assert_eq!(there.get(&p.name(scope)), Some(&p.len), "{name}");
                }
            }
            records.into_iter().map(|(n, _)| n).collect()
        })
    }

    /// The newest statement of where the one orb is; null: there is none.
    fn place(&self, c: &Cluster) -> serde_json::Value {
        let names = self.check(c).into_iter();
        // Numbers come first in the names of one orb's.
        let Some(name) = names.filter(|n| n.ends_with("-place")).max() else {
            return serde_json::Value::Null;
        };
        let key = std::fs::read_to_string(c.root().join("coordinator/backup.key")).unwrap();
        let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
        let remote = self.remote();
        let sealed = self.rt.block_on(remote.read(&name, 1 << 16)).unwrap();
        let plain = orbd_store::crypto::open_record(&key, &name, &sealed).unwrap();
        serde_json::from_slice(&plain).unwrap()
    }

    fn deleted(&self, c: &Cluster) -> bool {
        let p = self.place(c);
        p.is_object() && p["agent"].is_null()
    }

    /// `test`: the end of its bucket's name in a real store.
    fn new(test: &str) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        if let Ok(at) = std::env::var("ORBD_TEST_S3") {
            let mut settings: Vec<_> = at.split(',').map(str::to_owned).collect();
            settings[1] += &format!("-{test}");
            return Self {
                rt,
                fake: None,
                settings,
            };
        }
        let s = rt.block_on(S3::start());
        let settings = [&s.url, "bucket", "us-east-1", "id", "secret"];
        Self {
            settings: settings.map(str::to_owned).to_vec(),
            fake: Some(s),
            rt,
        }
    }

    /// Has the coordinator back up here from its next start on.
    fn configure(&self, c: &Cluster, extra: &str) {
        let [url, bucket, region, id, secret] = &self.settings[..] else {
            panic!("five settings");
        };
        let file = c.root().join("s3-secret");
        std::fs::write(&file, secret).unwrap();
        let path = c.root().join("coordinator.yaml");
        let yaml = std::fs::read_to_string(&path).unwrap();
        let backup = format!(
            "backup:\n  endpoint: {url}\n  bucket: {bucket}\n  region: {region}\n  \
             access_key_id: {id}\n  secret_access_key_file: {}\n  after_secs: 1\n{extra}",
            file.display()
        );
        std::fs::write(&path, format!("{yaml}{backup}")).unwrap();
    }
}

fn state_dir(c: &Cluster, agent: &str) -> PathBuf {
    c.root().join("agents").join(agent).join("state")
}

fn disk(c: &Cluster, agent: &str) -> PathBuf {
    payload_file(&state_dir(c, agent), c.orb_id("amp-1"))
}

/// A sparse disk with `mib` of data that does not compress.
fn make_disk(path: &Path, mib: u64) {
    let f = std::fs::File::create(path).unwrap();
    f.set_len(DISK).unwrap();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    for i in 0..mib {
        let block: Vec<u8> = (0..MIB / 8)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()
            })
            .collect();
        f.write_all_at(&block, (i * 3 + 1) * MIB).unwrap();
    }
    f.write_all_at(SECRET, DISK - SECRET.len() as u64).unwrap();
}

/// The orb `amp-1` asleep on agent-a with a disk, backups on; no backup of it yet, perhaps.
fn asleep(store: &Store, agents: &[&str], mib: u64) -> Cluster {
    asleep_with(store, agents, mib, "")
}
/// `extra`: more lines of `backup:`.
fn asleep_with(store: &Store, agents: &[&str], mib: u64, extra: &str) -> Cluster {
    let mut c = Cluster::new(agents, 4);
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    make_disk(&disk(&c, A), mib);
    c.kill_coordinator();
    store.configure(&c, extra);
    c.start_coordinator("");
    for a in agents.iter().filter(|a| **a != A) {
        c.start_agent(a, "");
    }
    c.wait_connected(agents.len());
    // A new bucket: only on an operator's word.
    c.admin(&["orb", "backups", "--use-bucket"]);
    c
}

/// Waits until the coordinator knows what the store has.
fn store_open(c: &Cluster) {
    wait_until(LONG, "the store open", || {
        let status = c.admin(&["status"]);
        status.code == 0 && !status.stdout.contains("orbs are not backed up")
    });
}

/// A new coordinator with nothing but the bucket and the key of `c`.
fn new_coordinator(store: &Store, c: &Cluster, agents: &[&str]) -> Cluster {
    let mut n = Cluster::new(agents, 4);
    store.configure(&n, "");
    std::fs::create_dir_all(n.root().join("coordinator")).unwrap();
    let key = "coordinator/backup.key";
    std::fs::copy(c.root().join(key), n.root().join(key)).unwrap();
    n.start_all();
    n
}

/// 20 MiB of new data in place of old, other for each `n`.
fn change_disk(path: &Path, n: u64) {
    let f = std::fs::File::options().write(true).open(path).unwrap();
    let mut x = 0xdead_beef_cafe_f00d_u64 ^ (n + 1);
    for i in 0..20 {
        let block: Vec<u8> = (0..MIB / 8)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()
            })
            .collect();
        f.write_all_at(&block, (i * 3 + 1) * MIB).unwrap();
    }
}

/// The agent's host is gone for good.
fn lose(c: &mut Cluster, agent: &str) {
    c.kill_agent(agent);
    let removed = c.admin(&["agent", "remove", agent, "--force"]);
    assert_ok(&removed, "agent remove");
}

fn info(c: &Cluster) -> serde_json::Value {
    let l = c.admin(&["orb", "list", "--json"]);
    assert_ok(&l, "orb list");
    let v: serde_json::Value = serde_json::from_str(&l.stdout).unwrap();
    v["orbs"][0].clone()
}

fn wait_backup(c: &Cluster) {
    wait_until(LONG, "a current backup", || {
        info(c)["backup_current"] == true
    });
}

fn restore(c: &Cluster, extra: &[&str]) -> Job {
    let args = ["orb", "restore", "amp-1", "--to", B];
    c.admin(&[args.as_slice(), extra].concat())
}

#[track_caller]
fn refused(j: &Job, why: &str) {
    assert_ne!(j.code, 0, "{}", j.stdout);
    assert!(j.stderr.contains(why), "{:?} is not in {}", why, j.stderr);
}

fn has_orb(c: &Cluster, agent: &str, id: OrbId) -> bool {
    let s = load_orb_state(&state_dir(c, agent), id).unwrap();
    s.is_some_and(|s| s.disk)
}

mod real_stores {
    use super::*;

    #[test]
    fn a_lost_host() {
        let store = Store::new("lost-host");
        let mut c = asleep(&store, &[A, B], 24);
        wait_backup(&c);

        // Used again: the next backup sends only what changed.
        let first = store.fake.as_ref().map(|s| s.puts("data/"));
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_eq!(info(&c)["backup_current"], false);
        let f = std::fs::File::options().write(true).open(disk(&c, A));
        f.unwrap().write_all_at(b"changed", 100 * MIB).unwrap();
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        wait_backup(&c);
        if let (Some(s), Some(first)) = (&store.fake, first) {
            // A pack and a manifest.
            assert_eq!(s.puts("data/") - first, 2);
            s.with(|s| {
                for (name, data) in &s.objects {
                    assert!(!data.windows(SECRET.len()).any(|w| w == SECRET), "{name}");
                }
            });
        }
        let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());

        // Nothing to restore while its agent has it, or may.
        refused(&restore(&c, &[]), "agent-a has the orb");
        c.kill_agent(A);
        c.wait_connected(1);
        refused(&restore(&c, &["--lose-changes"]), "may still be running it");
        assert!(!has_orb(&c, B, id));

        refused(&c.admin(&["agent", "remove", A]), "its last backup is from");
        assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "agent remove");
        let r = restore(&c, &[]);
        assert_ok(&r, "restore");
        for says in ["restored on agent-b", "No use of it after that is recorded"] {
            assert!(r.stdout.contains(says), "{}", r.stdout);
        }
        assert_eq!(info(&c)["agent_id"], B);
        assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
        assert_ok(
            &c.dispatch("spawn", "amp-1", &[]),
            "spawn after the restore",
        );
        assert_ok(
            &c.dispatch("pause", "amp-1", &[]),
            "pause after the restore",
        );
        wait_backup(&c);
    }

    /// All that is left is the bucket and the key.
    #[test]
    fn a_lost_coordinator() {
        let store = Store::new("lost-coordinator");
        let c = asleep(&store, &[A], 12);
        wait_backup(&c);
        let was = std::fs::read(disk(&c, A)).unwrap();
        // It runs when all is lost.
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        wait_until(LONG, "that it is used, in the store", || {
            store.place(&c)["used_ms"].is_u64()
        });
        let key = c.root().join("coordinator/backup.key");

        let mut n = Cluster::new(&[B], 4);
        store.configure(&n, "");
        n.start_coordinator("");
        n.start_agent(B, "");
        n.wait_connected(1);
        // Without the key it says so, and touches nothing.
        let status = || n.admin(&["status"]).stdout;
        wait_until(LONG, "the reason in the status", || {
            status().contains("the key they are encrypted with is not at")
        });
        refused(&restore(&n, &[]), "no orb and no backup is named");
        std::fs::copy(&key, n.root().join("coordinator/backup.key")).unwrap();
        store_open(&n);
        refused(&restore(&n, &[]), "--old-host-off");
        refused(&restore(&n, &["--old-host-off"]), "it was used again");
        // Amp is faster: no new orb for the thread.
        refused(&n.dispatch("spawn", "amp-1", &[]), "orb was on agent-a");
        let l = n.admin(&["orb", "backups"]);
        assert!(l.stdout.contains("used since"), "{}", l.stdout);
        let r = restore(&n, &["--old-host-off", "--lose-changes"]);
        assert_ok(&r, "restore");
        assert!(std::fs::read(disk(&n, B)).unwrap() == was, "the same disk");
        assert_ok(
            &n.dispatch("spawn", "amp-1", &[]),
            "spawn after the restore",
        );
        drop(c);
        store.rt.shutdown_background();
    }

    /// The agent and the coordinator die at each step of a backup.
    #[test]
    fn a_backup_and_kills() {
        let store = Store::new("backup-kills");
        let mut c = asleep(&store, &[A, B], 20);
        wait_backup(&c);
        let agent = ["put::after_pack", "put::after_packs", "put::after_manifest"];
        let coordinator = ["ordered", "recorded", "saved"];
        let points = agent.map(|p| (true, p.to_owned())).into_iter();
        let points =
            points.chain(coordinator.map(|p| (false, format!("coordinator::backup::{p}"))));
        for (i, (at_agent, point)) in points.enumerate() {
            eprintln!("{point}");
            let fail = format!("{point}=return");
            assert_ok(&c.dispatch("spawn", "amp-1", &[]), &point);
            change_disk(&disk(&c, A), i as u64);
            match at_agent {
                true => {
                    c.kill_agent(A);
                    c.start_agent(A, &fail);
                    c.wait_connected(2);
                    // The orb stopped with its agent, unless it is told to.
                    assert_ok(&c.dispatch("pause", "amp-1", &[]), &point);
                    c.wait_agent_crash(A, LONG);
                }
                false => {
                    c.kill_coordinator();
                    c.start_coordinator(&fail);
                    c.wait_connected(2);
                    assert_ok(&c.dispatch("pause", "amp-1", &[]), &point);
                    c.wait_coordinator_crash(LONG);
                }
            }
            store.check(&c);
            match at_agent {
                true => c.start_agent(A, ""),
                false => c.start_coordinator(""),
            }
            c.wait_connected(2);
            wait_backup(&c);
            store.check(&c);
        }
        let was = std::fs::read(disk(&c, A)).unwrap();
        lose(&mut c, A);
        assert_ok(&restore(&c, &[]), "restore");
        assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
    }

    /// A slow line that is cut again and again: backups and restores get there all the same, and
    /// a wake waits for neither.
    #[test]
    fn a_bad_line() {
        let mut store = Store::new("bad-line");
        let line = store.line();
        let mut c = asleep(&store, &[A, B], 2);
        wait_backup(&c);

        // 40 MiB at 4 MB/s, and then so slowly that a wake which waits for it is noticed.
        line.rate.store(4_000_000, SeqCst);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        make_disk(&disk(&c, A), 40);
        let before = line.sent.load(SeqCst);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        wait_until(LONG, "some of it sent", || {
            line.sent.load(SeqCst) > before + 5 * MIB
        });
        line.rate.store(100_000, SeqCst);
        let t = Instant::now();
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn during a backup");
        assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
        assert_eq!(info(&c)["backup_current"], false);

        // Every connection is good for one pack and a half.
        line.rate.store(0, SeqCst);
        line.cut_after.store(24 * MIB, SeqCst);
        make_disk(&disk(&c, A), 41);
        let cuts = line.cuts.load(SeqCst);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        wait_backup(&c);
        store.check(&c);
        // And one that is cut within the first pack, until it is not.
        line.cut_after.store(3 * MIB, SeqCst);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        change_disk(&disk(&c, A), 9);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        wait_until(LONG, "cuts", || line.cuts.load(SeqCst) > cuts + 3);
        assert_eq!(info(&c)["backup_current"], false);
        line.cut_after.store(24 * MIB, SeqCst);
        wait_backup(&c);
        store.check(&c);

        let was = std::fs::read(disk(&c, A)).unwrap();
        lose(&mut c, A);
        assert_ok(&restore(&c, &[]), "restore over a bad line");
        assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
    }
}

/// A wake neither waits for a backup nor for the store; what was sent by then is not sent
/// again.
#[test]
fn a_wake_goes_first() {
    let store = Store::new("");
    let s = store
        .fake
        .as_ref()
        .expect("needs the store of this process");
    s.with(|s| s.slow_put = Duration::from_millis(700));
    let c = asleep(&store, &[A], 40);
    wait_until(LONG, "a first pack", || !s.names("data/").is_empty());
    s.with(|s| s.slow_put = 2 * LONG);
    let began = Instant::now();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert!(began.elapsed() < LONG / 2, "{:?}", began.elapsed());
    s.with(|s| s.slow_put = Duration::ZERO);
    wait_until(LONG, "what was sent, in a record", || {
        s.names("records/").iter().any(|n| n.ends_with("-part"))
    });
    let is = info(&c);
    assert!(is["backup_unix_ms"].is_null(), "incomplete: {is}");
    refused(&restore(&c, &["--lose-changes"]), "has no backup");
    // The store is away: nothing is held up.
    s.with(|s| s.cut = true);
    let sent = |s: &S3| s.with(|s| s.objects.values().map(|o| o.len() as u64).sum::<u64>());
    let before = sent(s);
    assert_ok(
        &c.dispatch("pause", "amp-1", &[]),
        "pause without the store",
    );
    std::thread::sleep(Duration::from_secs(4));
    assert_ok(
        &c.dispatch("spawn", "amp-1", &[]),
        "spawn without the store",
    );
    assert_ok(
        &c.dispatch("pause", "amp-1", &[]),
        "pause without the store",
    );
    s.with(|s| s.cut = false);
    wait_until(LONG * 2, "a current backup", || {
        info(&c)["backup_current"] == true
    });
    assert!(sent(s) < 42 * MIB, "{before}, then {}", sent(s));
}

/// Whatever dies in a restore, the orb is restored whole or not at all, and the next try
/// brings it.
#[test]
fn a_restore_and_kills() {
    let agent = [
        "get::during_download",
        "get::after_sync",
        "agent::move::received",
        "agent::move::staged",
        "agent::move::published",
        "agent::move::activated",
    ];
    let coordinator = [
        "coordinator::restore::begun",
        "coordinator::move::staged",
        "coordinator::move::committed",
        "coordinator::move::activated",
    ];
    let points: Vec<_> = agent
        .map(|p| (true, p))
        .into_iter()
        .chain(coordinator.map(|p| (false, p)))
        .collect();
    let next = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                while let Some(p) = points.get(next.fetch_add(1, SeqCst) as usize) {
                    restore_and_kill(p.0, p.1);
                }
            });
        }
    });
}

fn restore_and_kill(at_agent: bool, point: &str) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    wait_backup(&c);
    let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());
    lose(&mut c, A);
    let fail = format!("{point}=return");
    match at_agent {
        true => {
            c.kill_agent(B);
            c.start_agent(B, &fail);
        }
        false => {
            c.kill_coordinator();
            c.start_coordinator(&fail);
        }
    }
    c.wait_connected(1);
    if !at_agent {
        store_open(&c);
    }
    let first = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["orb", "restore", "amp-1", "--to", B, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let mut first = first.unwrap();
    match at_agent {
        true => c.wait_agent_crash(B, LONG),
        false => c.wait_coordinator_crash(LONG),
    }
    match at_agent {
        true => c.start_agent(B, ""),
        false => c.start_coordinator(""),
    }
    c.wait_connected(1);
    let mut said = String::new();
    wait_until(LONG * 2, &format!("[{point}] the orb on agent-b"), || {
        if let Ok(Some(_)) = first.try_wait()
            && info(&c)["agent_id"] != B
        {
            said = restore(&c, &[]).stderr;
        }
        info(&c)["agent_id"] == B && has_orb(&c, B, id)
    });
    eprintln!("[{point}] {said}");
    let _ = first.kill();
    let _ = first.wait();
    assert!(
        std::fs::read(disk(&c, B)).unwrap() == was,
        "[{point}] the same disk"
    );
    wait_until(LONG, &format!("[{point}] a wake"), || {
        c.dispatch("spawn", "amp-1", &[]).code == 0
    });
    let left = std::fs::read_dir(state_dir(&c, B).join("moves"));
    assert_eq!(left.map_or(0, |d| d.count()), 0, "[{point}] left behind");
}

/// Agents could write what they like: no backups there, and nothing else suffers.
#[test]
fn a_store_that_checks_nothing() {
    let store = Store::new("");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| (s.ignores_md5, s.ignores_sha256) = (true, true));
    let c = asleep(&store, &[A], 2);
    wait_until(LONG, "the reason in the status", || {
        let status = c.admin(&["status"]).stdout;
        status.contains("orbs are not backed up")
    });
    std::thread::sleep(Duration::from_secs(4));
    assert!(s.names("data/").is_empty() && s.names("records/").is_empty());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    refused(&restore(&c, &[]), "the store is not open");
}

/// Deleted here, and for a coordinator that has only the bucket and the key.
#[test]
fn a_deleted_orb() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    c.kill_coordinator();
    let n = new_coordinator(&store, &c, &[B]);
    wait_until(LONG, "the backup in the list", || {
        let l = n.admin(&["orb", "backups"]).stdout;
        l.contains("amp-1") && l.contains("deleted")
    });
    store_open(&n);
    refused(
        &restore(&n, &["--old-host-off", "--lose-changes"]),
        "--deleted",
    );
    // Its thread starts over there, once no host can have another orb of it.
    assert_ok(&n.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    assert_ok(&n.dispatch("spawn", "amp-1", &[]), "spawn");
    drop(n);

    // The bucket was the other one's meanwhile.
    c.start_coordinator("");
    c.wait_connected(2);
    wait_until(LONG, "the reason in the status", || {
        c.admin(&["status"]).stdout.contains("another coordinator")
    });
    assert_ok(&c.admin(&["orb", "backups", "--use-bucket"]), "use it");
    refused(&restore(&c, &[]), "was deleted");
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    assert_eq!(c.orb_id("amp-1"), id);
    assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
    assert_ok(
        &c.dispatch("spawn", "amp-1", &[]),
        "spawn after the restore",
    );
    assert!(!has_orb(&c, A, id));
    assert_ok(
        &c.dispatch("pause", "amp-1", &[]),
        "pause after the restore",
    );
    wait_backup(&c);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete again");
}

/// A move is followed by a record that names the orb's new agent; a record that cannot be
/// read is shown, and followed by one that can.
#[test]
fn records_that_do_not_fit() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let stored = store.fake.as_ref().unwrap().names("data/").len();
    assert_ok(&c.admin(&["orb", "move", "amp-1", "--to", B]), "move");
    wait_until(LONG, "a second record", || {
        let names = store.check(&c).into_iter();
        let backups = names.filter(|n| !n.ends_with("-place")).count();
        info(&c)["backup_current"] == true && backups == 2
    });
    let l = c.admin(&["orb", "backups"]).stdout;
    assert!(l.contains("on agent-b"), "{l}");
    // Built on nothing that another agent stored: a pack and a manifest again.
    let s = store.fake.as_ref().unwrap();
    assert_eq!(s.names("data/").len(), 2 * stored);

    c.kill_coordinator();
    s.with(|s| {
        let name = s.objects.keys().rfind(|n| n.ends_with("-full")).unwrap();
        s.objects
            .insert(name.clone(), b"nonsense".as_slice().into());
    });
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite"));
    db.unwrap().execute("DELETE FROM backups", []).unwrap();
    c.start_coordinator("");
    c.wait_connected(2);
    wait_until(LONG, "a third record", || {
        info(&c)["backup_current"] == true
    });
    let status = c.admin(&["status"]).stdout;
    assert!(status.contains("1 records in the backup store"), "{status}");
    let mut names = s.names("records/");
    names.retain(|n| !n.ends_with("-place"));
    let last = |n: &String| n.split(['/', '-']).rev().nth(2).map(str::to_owned);
    assert!(last(&names[1]) < last(&names[2]), "{names:?}");
}

/// An agent gets requests signed for its own backup only, and records only that.
#[test]
fn agents_that_ask_for_more() {
    use orbd_proto::control::v1::agent_control_client::AgentControlClient;
    use tonic::Code;
    use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
    let store = Store::new("");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_millis(1500));
    let c = asleep(&store, &[A, B], 60);
    wait_until(LONG, "a first pack", || !s.names("data/").is_empty());
    let first = s.names("data/")[0].clone();
    let [_, scope, task, _] = first.split('/').collect::<Vec<_>>()[..] else {
        panic!("{first}");
    };
    let connect = |agent: &str| {
        let pki =
            |a: &str, f: &str| std::fs::read(state_dir(&c, a).join("identity").join(f)).unwrap();
        let tls = ClientTlsConfig::new()
            .domain_name("localhost")
            .ca_certificate(Certificate::from_pem(pki(agent, "ca.pem")))
            .identity(Identity::from_pem(
                pki(agent, "agent.pem"),
                pki(agent, "agent.key"),
            ));
        let to = Channel::from_shared(format!("https://127.0.0.1:{}", c.control_port())).unwrap();
        let channel = store
            .rt
            .block_on(to.tls_config(tls).unwrap().connect())
            .unwrap();
        AgentControlClient::new(channel)
    };
    let (mut a, mut b) = (connect(A), connect(B));
    let sign = |name: String, put: bool| pb::SignObjectRequest {
        id: task.into(),
        name,
        trouble: String::new(),
        store: put.then(|| pb::ObjectDigests {
            length: 1,
            md5: vec![0; 16],
            sha256: vec![0; 32],
        }),
    };
    let new = format!("data/{scope}/{task}/{}", "0".repeat(32));
    let ask = |a: &mut AgentControlClient<Channel>, r| store.rt.block_on(a.sign_object(r));
    assert!(ask(&mut a, sign(new.clone(), true)).is_ok(), "its own");
    // Not its backup.
    let e = ask(&mut b, sign(new.clone(), true)).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    let other = "0".repeat(32);
    for (name, put) in [
        ("orbd.json".to_owned(), true),
        ("orbd.json".to_owned(), false),
        (format!("records/{scope}/0000000009-{other}-full"), true),
        (format!("data/{scope}/{other}/{other}"), true),
        (format!("data/orb-{other}/{task}/{other}"), true),
        (format!("data/{scope}/{task}/../{other}"), true),
        (format!("data/{scope}/{task}/{other}/x"), true),
        (new, false),
        (first.clone(), false),
    ] {
        let e = ask(&mut a, sign(name.clone(), put)).unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{name}: {e}");
    }
    // Records of what is not there, or not its own.
    let save = |id: &str| {
        let m = serde_json::json!({"task": id, "id": other, "bytes": 5, "hash": "x"});
        pb::SaveBackupRequest {
            task_id: task.into(),
            complete: true,
            manifest: m.to_string(),
            packs: "[]".into(),
            disk_bytes: 1,
            used_bytes: 1,
            synced: true,
        }
    };
    for (who, id) in [(&a, task), (&a, other.as_str()), (&b, task)] {
        let mut who = who.clone();
        let e = store.rt.block_on(who.save_backup(save(id))).unwrap_err();
        let refused = [Code::InvalidArgument, Code::FailedPrecondition];
        assert!(refused.contains(&e.code()), "{e}");
    }
    assert!(s.names("records/").is_empty());
    s.with(|s| s.slow_put = Duration::ZERO);
    wait_backup(&c);
    store.check(&c);
}

/// Orbs of several agents are backed up at the same time, each on with its own after the
/// coordinator died.
#[test]
fn several_at_once() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 40);
    wait_backup(&c);
    let s = store.fake.as_ref().unwrap();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    make_disk(&disk(&c, A), 41);
    // The second one on the other agent, wherever it was put.
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    let id = c.orb_id("amp-2");
    if has_orb(&c, A, id) {
        assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
        assert_ok(&c.admin(&["orb", "move", "amp-2", "--to", B]), "move");
        assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    }
    let other = payload_file(&state_dir(&c, B), id);
    make_disk(&other, 60);
    let before = s.names("data/").len();
    s.with(|s| s.slow_put = Duration::from_millis(1500));
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    let tasks = || {
        let sealed = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite"));
        let count = "SELECT count(*) FROM backup_tasks";
        sealed
            .unwrap()
            .query_row(count, [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    wait_until(LONG, "two backups under way", || {
        tasks() == 2 && s.names("data/").len() > before
    });
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(2);
    s.with(|s| s.slow_put = Duration::ZERO);
    wait_until(LONG, "both current", || {
        let l = c.admin(&["orb", "list", "--json"]).stdout;
        l.matches("\"backup_current\": true").count() == 2
    });
    store.check(&c);
    // In one go each: nothing was begun anew.
    let of = |scope: &str| {
        let names = s.names(&format!("data/{scope}/"));
        let tasks: std::collections::BTreeSet<_> = names
            .iter()
            .map(|n| n.split('/').nth(2).unwrap().to_owned())
            .collect();
        tasks.len()
    };
    assert_eq!(of(&format!("orb-{}", c.orb_id("amp-1"))), 2);
    assert!(of(&format!("orb-{id}")) <= 2);
}

/// `https` with an authority of one's own: agents need nothing set for it. Without
/// `ca_file` there are no backups, and the status says why.
#[test]
fn a_private_ca() {
    let mut store = Store::new("");
    let pem = store.private_ca();
    let file = store.rt.block_on(async { tempfile::tempdir() }).unwrap();
    let ca = file.path().join("ca.pem");
    std::fs::write(&ca, pem).unwrap();
    let c = asleep(&store, &[A], 2);
    wait_until(LONG, "the reason in the status", || {
        c.admin(&["status"]).stdout.contains("certificate")
    });
    drop(c);

    let extra = format!("  ca_file: {}\n", ca.display());
    let mut c = asleep_with(&store, &[A, B], 2, &extra);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    lose(&mut c, A);
    assert_ok(&restore(&c, &[]), "restore");
    assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
}

/// The limit of moves is not the store's, which has its own.
#[test]
fn limits() {
    let store = Store::new("");
    let mut c = asleep_with(&store, &[A], 40, "  upload_mbit: 80\n");
    c.start_agent_with(B, "", &[("ORBD_MOVE_MIB_S", "1")]);
    c.wait_connected(2);
    wait_backup(&c);
    let mut secs = None;
    wait_until(LONG, "how long it took, in the log", || {
        let log = std::fs::read_to_string(c.root().join("agent-agent-a.log")).unwrap();
        let line = log.split("orb backed up").nth(1);
        secs = line.and_then(|l| Some(l.split("secs=").nth(1)?.to_owned()));
        secs.is_some()
    });
    let secs: u64 = secs
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(secs >= 3, "40 MiB at 10 MB/s took {secs} s");
    lose(&mut c, A);
    let t = Instant::now();
    assert_ok(&restore(&c, &[]), "restore");
    // It takes 40 s at the limit of moves.
    assert!(t.elapsed() < Duration::from_secs(35), "{:?}", t.elapsed());
}

fn db_files(c: &Cluster) -> [PathBuf; 3] {
    ["", "-wal", "-shm"].map(|e| c.root().join(format!("coordinator/coordinator.sqlite{e}")))
}

/// The coordinator's database as it is now. It is restarted for that.
fn keep_db(c: &mut Cluster, agents: usize) -> Vec<Option<Vec<u8>>> {
    c.kill_coordinator();
    let kept = db_files(c).iter().map(|f| std::fs::read(f).ok()).collect();
    c.start_coordinator("");
    c.wait_connected(agents);
    kept
}

fn put_db_back(c: &Cluster, kept: &[Option<Vec<u8>>]) {
    for (f, data) in db_files(c).iter().zip(kept) {
        let _ = std::fs::remove_file(f);
        if let Some(d) = data {
            std::fs::write(f, d).unwrap();
        }
    }
}

fn use_it(c: &Cluster, n: u8) {
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let agent = info(c)["agent_id"].as_str().unwrap().to_owned();
    let f = std::fs::File::options().write(true).open(disk(c, &agent));
    f.unwrap().write_all_at(&[n + 1; 9], 100 * MIB).unwrap();
}

/// The database is from before the orb was used again, which the store says.
#[test]
fn an_old_database_and_a_used_orb() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    use_it(&c, 1);
    wait_until(LONG, "that it is used, in the store", || {
        store.place(&c)["used_ms"].is_u64()
    });
    c.kill_coordinator();
    c.kill_agent(A);
    put_db_back(&c, &kept);
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "remove");
    // Which orbs went with it, and the way back.
    let status = c.admin(&["status"]).stdout;
    assert!(status.contains("was removed with these orbs"), "{status}");
    refused(&restore(&c, &[]), "it was used again");
    assert_ok(&restore(&c, &["--lose-changes"]), "restore");
}

/// The database is from before the orb went to an agent that is cut off now, and runs it.
#[test]
fn an_old_database_and_a_moved_orb() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B, C], 3);
    wait_backup(&c);
    let kept = keep_db(&mut c, 3);
    assert_ok(&c.admin(&["orb", "move", "amp-1", "--to", C]), "move");
    use_it(&c, 1);
    c.kill_coordinator();
    c.signal_agent(C, "STOP");
    put_db_back(&c, &kept);
    c.start_coordinator("");
    c.wait_connected(2);
    store_open(&c);
    let r = restore(&c, &["--lose-changes"]);
    c.signal_agent(C, "CONT");
    refused(&r, C);
    assert!(!has_orb(&c, B, c.orb_id("amp-1")));
}

/// What rots in the store is found by reading it, and what is missing without; either is
/// stored again by the next backup.
#[test]
fn damage_in_the_store() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 24);
    wait_backup(&c);
    let s = store.fake.as_ref().unwrap();
    let check = || c.admin(&["orb", "check-backup", "--all"]);
    assert_ok(&check(), "check");
    let before = s.names("data/");
    s.with(|s| {
        let big = |n: &&String| n.starts_with("data/") && s.objects[*n].len() as u64 > 8 * MIB;
        let name = s.objects.keys().find(big).unwrap().clone();
        let mut d = s.objects[&name].to_vec();
        let at = d.len() / 2;
        d[at] ^= 1;
        s.objects.insert(name, d.into());
    });
    let r = check();
    assert_eq!(
        (r.code, r.stdout.contains("1 objects")),
        (6, true),
        "{}",
        r.stdout
    );
    // Damage is one thing, a store that does not answer another.
    s.with(|s| s.fail = Some(503));
    let r = check();
    s.with(|s| s.fail = None);
    assert_eq!((r.code, r.stdout.contains("not checked")), (5, true));
    // It repairs itself, though the orb was not used.
    wait_backup(&c);
    assert_ok(&check(), "check of the next one");

    let new = |n: &&String| !before.contains(n);
    let name = s.names("data/").iter().find(new).unwrap().clone();
    c.kill_coordinator();
    let puts = s.puts("data/");
    s.with(|s| s.objects.remove(&name));
    c.start_coordinator("");
    c.wait_connected(2);
    wait_until(LONG, "it stored again", || s.puts("data/") > puts);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    lose(&mut c, A);
    assert_ok(&restore(&c, &[]), "restore");
    assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
}

/// A new coordinator restores the one before the last if the last record cannot be read.
#[test]
fn the_newest_record_is_damaged() {
    let store = Store::new("");
    let c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| {
        let last = s.objects.keys().rfind(|n| n.ends_with("-full")).unwrap();
        s.objects
            .insert(last.clone(), b"nonsense".as_slice().into());
    });
    let n = new_coordinator(&store, &c, &[B]);
    store_open(&n);
    let l = n.admin(&["orb", "backups"]).stdout;
    assert!(l.contains("a later one that cannot be read"), "{l}");
    refused(&restore(&n, &["--old-host-off"]), "which cannot be read");
    assert_ok(
        &restore(&n, &["--old-host-off", "--lose-changes"]),
        "restore",
    );
    assert!(std::fs::read(disk(&n, B)).unwrap() == was, "the same disk");
}

/// The bucket is the new coordinator's. The old one lives on, and writes nothing there.
#[test]
fn two_coordinators() {
    let store = Store::new("");
    let c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let n = new_coordinator(&store, &c, &[B]);
    store_open(&n);
    assert_ok(
        &restore(&n, &["--old-host-off", "--lose-changes"]),
        "restore",
    );
    use_it(&n, 1);
    assert_ok(&n.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&n);
    let records = store.check(&n);

    use_it(&c, 2);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_until(LONG, "the reason in the status", || {
        let j = c.admin(&["status", "--check"]);
        j.code == 6
            && j.stdout
                .contains("another coordinator has written to this bucket")
    });
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(store.check(&n), records);
    assert_eq!(info(&c)["backup_current"], false);
    // Unless an operator says that it is the one, and which of the two orbs is.
    assert_ok(&c.admin(&["orb", "backups", "--use-bucket"]), "use it");
    let newer = "the backup store says that the orb is on agent-b";
    refused(&c.dispatch("spawn", "amp-1", &[]), newer);
    let locate = ["orb", "locate", "amp-1", "--on", A];
    refused(&c.admin(&locate), newer);
    assert_ok(&c.admin(&[&locate[..], &["--force"]].concat()), "locate");
    wait_backup(&c);
    assert!(store.check(&n).len() > records.len());
}

/// No more is written than was announced, and room was found for.
#[test]
fn a_backup_bigger_than_it_says() {
    use std::os::unix::fs::MetadataExt;
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 40);
    wait_backup(&c);
    c.kill_coordinator();
    let key = std::fs::read_to_string(c.root().join("coordinator/backup.key")).unwrap();
    let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
    let db = rusqlite::Connection::open(&db_files(&c)[0]).unwrap();
    let get = "SELECT name, sealed FROM backups WHERE complete = 1";
    let (name, sealed): (String, Vec<u8>) = db
        .query_row(get, [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    // As an agent would have it that says so of its own backup.
    let plain = orbd_store::crypto::open_record(&key, &name, &sealed).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    v["used_bytes"] = 4096.into();
    let sealed = orbd_store::crypto::seal_record(&key, &name, v.to_string().as_bytes()).unwrap();
    db.execute("UPDATE backups SET sealed = ?1", [sealed])
        .unwrap();
    drop(db);
    c.start_coordinator("");
    c.wait_connected(2);
    store_open(&c);
    let id = c.orb_id("amp-1");
    lose(&mut c, A);
    assert_ne!(restore(&c, &[]).code, 0);
    let wrote = std::fs::metadata(payload_file(&state_dir(&c, B), id));
    assert_eq!(wrote.map_or(0, |m| m.blocks()), 0);
}

/// The steps of docs/operations.md for a lost coordinator, on hosts that kept their state: every orb is
/// where it was, and no thread gets another one.
#[test]
fn a_lost_coordinator_and_its_hosts() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    // One used after its backup, and one that never had any.
    let give_disk = |c: &Cluster, orb: &str| {
        let on = |a: &&str| has_orb(c, a, c.orb_id(orb));
        let agent = [A, B].into_iter().find(on).unwrap();
        make_disk(&payload_file(&state_dir(c, agent), c.orb_id(orb)), 1);
    };
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    give_disk(&c, "amp-2");
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
    wait_until(LONG, "both current", || {
        let l = c.admin(&["orb", "list", "--json"]).stdout;
        l.matches("\"backup_current\": true").count() == 2
    });
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "spawn");
    give_disk(&c, "amp-3");
    let ids = ["amp-1", "amp-2", "amp-3"].map(|o| c.orb_id(o));

    c.kill_coordinator();
    let state = c.root().join("coordinator");
    let key = std::fs::read(state.join("backup.key")).unwrap();
    std::fs::remove_dir_all(&state).unwrap();
    std::fs::create_dir(&state).unwrap();
    std::fs::write(state.join("backup.key"), key).unwrap();
    c.start_coordinator("");
    // Amp does not wait until all is set up.
    refused(&c.dispatch("spawn", "amp-1", &[]), "");
    store_open(&c);
    refused(&c.dispatch("spawn", "amp-1", &[]), "orb was on agent-a");
    for a in [A, B] {
        c.kill_agent(a);
        c.start_agent_with(a, "", &[]); // with a new token
    }
    c.wait_connected(2);

    wait_until(LONG, "those with a backup here", || c.orb_rows().len() == 2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    assert!(std::fs::read(disk(&c, A)).unwrap() == was, "the same disk");
    let r = c.dispatch("spawn", "amp-3", &[]);
    refused(&r, "orbd orb locate amp-3 --on agent-");
    refused(
        &c.admin(&["orb", "move", "amp-3", "--to", B]),
        "orb locate amp-3",
    );
    let on = match r.stderr.contains("--on agent-a") {
        true => A,
        false => B,
    };
    refused(&c.dispatch("spawn", "amp-4", &[]), "confirm-hosts");
    let status = c.admin(&["status"]).stdout;
    let lists = format!("{on} has orbs that the coordinator does not know: amp-3");
    for says in ["it makes no new orbs", &lists] {
        assert!(status.contains(says), "{status}");
    }
    let l = c.admin(&["orb", "locate", "amp-3", "--on", on]);
    assert_ok(&l, "locate");
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "spawn");
    assert_eq!(ids, ["amp-1", "amp-2", "amp-3"].map(|o| c.orb_id(o)));
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    assert_ok(&c.dispatch("spawn", "amp-4", &[]), "a new orb");
    for orb in ["amp-1", "amp-2", "amp-3"] {
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    wait_until(LONG, "all current", || {
        let l = c.admin(&["orb", "list", "--json"]).stdout;
        l.matches("\"backup_current\": true").count() == 3
    });
    store.check(&c);
}

/// A host that is gone, and a thread that need not have its orb back.
#[test]
fn a_thread_starts_over() {
    let store = Store::new("");
    let c = asleep(&store, &[A], 2);
    wait_backup(&c);
    let n = new_coordinator(&store, &c, &[B]);
    store_open(&n);
    refused(
        &n.dispatch("spawn", "amp-1", &[]),
        "orb delete --force amp-1",
    );
    assert_ok(&n.admin(&["orb", "delete", "amp-1", "--force"]), "delete");
    assert_ok(&n.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    assert_ok(&n.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ne!(n.orb_id("amp-1"), c.orb_id("amp-1"));
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&n)
    });
}

/// An empty bucket, or one that lost everything, is used only on an operator's word; the
/// status says how the backups are, whatever happens to the store.
#[test]
fn a_store_that_is_not_as_it_was() {
    let store = Store::new("");
    let s = store.fake.as_ref().unwrap();
    let mut c = asleep(&store, &[A], 2);
    wait_backup(&c);
    let status = |c: &Cluster| c.admin(&["status", "--check"]);
    let says = |c: &Cluster, code: i32, what: &str| {
        wait_until(LONG, what, || {
            let j = status(c);
            j.code == code && j.stdout.contains(what)
        })
    };
    says(&c, 0, "backups: 1 orbs stored as they are, 0 waiting");
    // Away while nothing is to be stored.
    s.with(|s| s.cut = true);
    says(&c, 6, "orbs are not backed up: ");
    let up = |n: u8| {
        let m = c.metrics().unwrap_or_default();
        m.contains(&format!("orbd_backup_store_up {n}"))
    };
    wait_until(LONG, "the metric", || up(0));
    s.with(|s| s.cut = false);
    says(&c, 0, "no problems");
    // It takes no data, though it answers: said while the agent goes on trying.
    use_it(&c, 1);
    s.with(|s| s.fail_data = true);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    says(&c, 6, "failing now, on agent-a: ");
    let log = std::fs::read_to_string(c.root().join("agent-agent-a.log")).unwrap();
    assert!(log.contains("a request to the backup store failed"));
    s.with(|s| s.fail_data = false);
    wait_backup(&c);

    c.kill_coordinator();
    s.with(|s| s.objects.clear());
    c.start_coordinator("");
    c.wait_connected(1);
    says(&c, 6, "the bucket has none of the ");
    let names = s.names("");
    assert!(names.iter().all(|n| n.starts_with("check")), "{names:?}");
    let r = c.admin(&["orb", "backups", "--use-bucket"]);
    assert_ok(&r, "use it");
    assert!(r.stdout.contains("Keep a copy of"), "{}", r.stdout);
    wait_backup(&c);
    store.check(&c);
}

/// A restore stays in the pool of the orb's agent, or of its type if that agent is not known,
/// unless told otherwise, and does not go to a closed agent.
#[test]
fn a_restore_heeds_pools_and_closed_agents() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 2);
    c.start_agent_with(B, "", &[("ORBD_POOL", "spot")]);
    c.wait_connected(2);
    wait_backup(&c);
    lose(&mut c, A);
    let why = "agent-b is in pool spot, and the orb in pool default on agent-a";
    refused(&restore(&c, &[]), why);
    let mut n = new_coordinator(&store, &c, &[]);
    n.start_agent_with(B, "", &[("ORBD_POOL", "spot")]);
    n.wait_connected(1);
    store_open(&n);
    let flags = ["--old-host-off", "--lose-changes", "--change-pool"];
    refused(&restore(&n, &flags[..2]), why);
    assert_ok(&n.admin(&["agent", "close", B]), "close");
    refused(&restore(&n, &flags), "agent-b is closed since ");
    assert_ok(&n.admin(&["agent", "open", B]), "open");
    assert_ok(&restore(&n, &flags), "restore");
}

/// Loses the coordinator's state but for the key (if `key`), and starts a new one.
fn new_state(c: &mut Cluster, key: bool) {
    c.kill_coordinator();
    let state = c.root().join("coordinator");
    let k = std::fs::read(state.join("backup.key")).unwrap();
    std::fs::remove_dir_all(&state).unwrap();
    std::fs::create_dir(&state).unwrap();
    if key {
        std::fs::write(state.join("backup.key"), k).unwrap();
    }
    c.start_coordinator("");
}

/// With a token of the new coordinator.
fn rejoin(c: &mut Cluster, agent: &str) {
    c.kill_agent(agent);
    c.start_agent_with(agent, "", &[]);
}

fn runs(c: &Cluster, agent: &str, id: OrbId) -> bool {
    let s = load_orb_state(&state_dir(c, agent), id).unwrap();
    s.is_some_and(|s| s.running)
}

/// agent-a was off, its orb was restored on agent-b and used there. Then the coordinator is
/// lost, and agent-a is back first. `used`: the orb was also used on agent-a after its backup.
/// `at_once`: the coordinator is lost before anything else happens.
fn a_stale_host_is_back(used: bool, at_once: bool) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    if used {
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-a");
    }
    lose(&mut c, A);
    assert_ok(&restore(&c, &["--lose-changes"]), "restore");
    if !at_once {
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
        wait_until(LONG, "that it is used, in the store", || {
            store.place(&c)["used_ms"].is_u64()
        });
    }
    new_state(&mut c, true); // agent-b does not get in with its old identity
    store_open(&c);
    rejoin(&mut c, A);
    c.wait_connected(1);
    let listed = |c: &Cluster| c.admin(&["status"]).stdout;
    wait_until(LONG, "what agent-a has", || {
        listed(&c).contains("agent-a has orbs that the coordinator does not know: amp-1")
    });
    let old = "the backup store says that the orb is on agent-b";
    refused(&c.dispatch("spawn", "amp-1", &[]), old);
    refused(&c.admin(&["orb", "locate", "amp-1", "--on", A]), old);
    assert!(c.orb_rows().is_empty() && runs(&c, B, id) != at_once);

    rejoin(&mut c, B);
    c.wait_connected(2);
    wait_until(LONG, "agent-b's taken over", || info(&c)["agent_id"] == B);
    let copy = "agent-a also has a copy of it";
    wait_until(LONG, "the copy in the status", || listed(&c).contains(copy));
    assert!(!listed(&c).contains("delete-copy"), "{}", listed(&c));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), runs(&c, B, id)), (id, true));
}

#[test]
fn a_stale_host_is_back_before_the_orbs_own() {
    a_stale_host_is_back(false, false);
}

#[test]
fn a_stale_host_that_used_the_orb_is_back_first() {
    a_stale_host_is_back(true, false);
}

#[test]
fn a_coordinator_lost_right_after_a_restore() {
    a_stale_host_is_back(false, true);
}

/// A restore that cannot be noted in the store fails and says so. One that comes to nothing
/// after that is in nobody's way, and what counts is the last one.
#[test]
fn restores_that_come_to_nothing() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B, C], 3);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    lose(&mut c, A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_marks = true);
    refused(
        &restore(&c, &[]),
        "written to the backup store where the orb will be",
    );
    // It is noted, and then the data is no good.
    let good = s.with(|s| {
        s.fail_marks = false;
        let good = s.objects.clone();
        for (_, v) in s.objects.iter_mut().filter(|(n, _)| n.starts_with("data/")) {
            *v = vec![0xAA; v.len()].into();
        }
        good
    });
    assert_ne!(restore(&c, &[]).code, 0);
    s.with(|s| {
        let data = good.into_iter().filter(|(n, _)| n.starts_with("data/"));
        s.objects.extend(data);
    });
    assert_eq!(store.place(&c)["agent"], B);
    let to_c = c.admin(&["orb", "restore", "amp-1", "--to", C]);
    assert_ok(&to_c, "restore on another agent");
    assert!(std::fs::read(disk(&c, C)).unwrap() == was, "the same disk");
    let id = c.orb_id("amp-1");

    // By the store it is on agent-c, and then by its next backup.
    assert_eq!(store.place(&c)["agent"], C);
    for backed_up in [false, true] {
        if backed_up {
            use_it(&c, 1);
            assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
            wait_backup(&c);
        }
        new_state(&mut c, true);
        store_open(&c);
        rejoin(&mut c, C);
        c.wait_connected(1);
        wait_until(LONG, "agent-c's taken over", || c.orb_rows().len() == 1);
        assert_eq!(
            (c.orb_id("amp-1"), info(&c)["agent_id"].as_str()),
            (id, Some(C))
        );
    }
}

/// Puts `kept`, a database from before the orb went to agent-b, back: the store knows better,
/// and nothing is done with the orb, nor said of it there, until an operator says where it is.
fn an_older_database(store: &Store, c: &mut Cluster, kept: &[Option<Vec<u8>>], here: &str) {
    let id = c.orb_id("amp-1");
    c.kill_coordinator();
    c.signal_agent(B, "STOP"); // cut off; its orb runs
    put_db_back(c, kept);
    c.start_coordinator("");
    c.kill_agent(A);
    c.start_agent(A, "");
    c.wait_connected(1);
    store_open(c);
    let why = format!(
        "the backup store says that the orb is on agent-b, and this database, which may be an \
         old one, that it {here}"
    );
    refused(&c.dispatch("spawn", "amp-1", &[]), &why);
    // Longer than it takes to write to the store, or to back an orb up.
    std::thread::sleep(Duration::from_secs(6));
    refused(&c.dispatch("spawn", "amp-1", &[]), &why);
    assert_eq!(store.place(c)["agent"], B);
    let locate = |on| c.admin(&["orb", "locate", "amp-1", "--on", on]);
    assert_ne!(locate(A).code, 0);
    if here.contains(A) {
        let status = c.admin(&["status"]).stdout;
        assert!(status.contains(&why), "{status}");
    }
    c.signal_agent(B, "CONT");
    c.wait_connected(2);
    assert_ne!(locate(A).code, 0);
    assert_ok(&locate(B), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((runs(c, A, id), runs(c, B, id)), (false, true));
    assert_eq!((c.orb_id("amp-1"), &info(c)["agent_id"]), (id, &B.into()));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(c);
}

#[test]
fn an_old_database_and_a_restored_orb() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    lose(&mut c, A);
    assert_ok(&restore(&c, &[]), "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    an_older_database(&store, &mut c, &kept, "is on agent-a");
}

#[test]
fn an_old_database_and_an_orb_that_was_brought_back() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    an_older_database(&store, &mut c, &kept, "was deleted");
}

/// The database is from before agent-a was removed and its orb restored on agent-b, agent-a is
/// back, the store does not answer, and a job for the orb is there at once.
fn an_old_database_and_a_job_at_once(during: impl FnOnce(&Store)) -> (Cluster, Job) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    lose(&mut c, A);
    assert_ok(&restore(&c, &[]), "restore");
    c.kill_coordinator();
    c.kill_agent(B);
    put_db_back(&c, &kept);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    c.start_coordinator("");
    c.start_agent(A, "");
    let job = std::thread::scope(|t| {
        let job = t.spawn(|| c.dispatch("spawn", "amp-1", &[]));
        c.wait_connected(1);
        during(&store);
        job.join().unwrap()
    });
    (c, job)
}

/// It waits for the store, which is back soon.
#[test]
fn a_job_at_the_start_waits_for_the_store() {
    let (c, job) = an_old_database_and_a_job_at_once(|store| {
        store.fake.as_ref().unwrap().with(|s| s.fail = None);
    });
    refused(&job, "the backup store says that the orb is on agent-b");
    assert!(!runs(&c, A, c.orb_id("amp-1")));
}

/// It does not wait long for a store that is away: here for the old copy, but nobody can know.
#[test]
fn a_job_at_the_start_does_not_wait_long() {
    let (c, job) = an_old_database_and_a_job_at_once(|_| {});
    assert_ok(&job, "spawn");
    assert!(runs(&c, A, c.orb_id("amp-1")));
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    assert!(log.contains("jobs go on without it"), "{log}");
}

/// Its agent says so too: the thread starts over.
#[test]
fn an_old_database_and_a_deleted_orb() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let old = c.orb_id("amp-1");
    let kept = keep_db(&mut c, 1);
    store_open(&c);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    c.kill_coordinator();
    put_db_back(&c, &kept);
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    let spawn = || c.dispatch("spawn", "amp-1", &[]).code == 0;
    wait_until(LONG, "a new orb", spawn);
    assert_ne!(c.orb_id("amp-1"), old);
    assert!(store.deleted(&c));
}

/// A statement whose answer did not come may get there after the next one.
#[test]
fn no_number_is_used_twice() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B, C], 3);
    wait_backup(&c);
    lose(&mut c, A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_marks = true);
    assert_ne!(restore(&c, &[]).code, 0);
    s.with(|s| s.fail_marks = false);
    let to_c = c.admin(&["orb", "restore", "amp-1", "--to", C]);
    assert_ok(&to_c, "restore on another agent");
    let log = s.with(|s| s.log.clone());
    let puts = log.iter().filter_map(|l| l.strip_prefix("PUT records/"));
    let numbers: Vec<_> = puts.map(|n| n.split(['/', '-']).nth_back(2)).collect();
    let mut once = numbers.clone();
    // One that is sent again has its name.
    once.dedup();
    assert!(
        once.len() > 2 && once.is_sorted_by(|a, b| a < b),
        "{numbers:?}"
    );
}

/// Without a store: an operator takes over the orbs of the hosts that joined again.
#[test]
fn a_lost_coordinator_without_a_store() {
    let mut c = Cluster::new(&[A], 4);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    make_disk(&disk(&c, A), 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());
    c.kill_coordinator();
    let state = c.root().join("coordinator");
    std::fs::remove_dir_all(&state).unwrap();
    std::fs::create_dir(&state).unwrap();
    c.start_coordinator("");
    rejoin(&mut c, A);
    c.wait_connected(1);
    wait_until(LONG, "what agent-a has", || {
        c.admin(&["status"]).stdout.contains("agent-a has orbs")
    });
    let locate = "orbd orb locate amp-1 --on agent-a";
    refused(&c.dispatch("spawn", "amp-1", &[]), locate);
    assert_ok(&c.admin(&["orb", "locate", "amp-1", "--on", A]), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), runs(&c, A, id)), (id, true));
    assert!(std::fs::read(disk(&c, A)).unwrap() == was, "the same disk");
}

/// The coordinator is lost, and `first` is the first host to be back. It has a copy of the orb
/// that is on `on` by the store: nothing runs, and nothing is taken over.
fn an_old_copy_is_back(c: &mut Cluster, first: &str, on: &str) {
    new_state(c, true);
    store_open(c);
    rejoin(c, first);
    c.wait_connected(1);
    wait_until(LONG, "what the first host has", || {
        let has = format!("{first} has orbs that the coordinator does not know: amp-1");
        c.admin(&["status"]).stdout.contains(&has)
    });
    let why = format!("the backup store says that the orb is on {on}");
    refused(&c.dispatch("spawn", "amp-1", &[]), &why);
    refused(&c.admin(&["orb", "locate", "amp-1", "--on", first]), &why);
    assert!(c.orb_rows().is_empty());
}

/// Restored on agent-b, and from the same backup on agent-c.
#[test]
fn two_restores_of_one_backup() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B, C], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    lose(&mut c, A);
    assert_ok(&restore(&c, &[]), "restore on agent-b");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    wait_until(LONG, "that it is used, in the store", || {
        store.place(&c)["used_ms"].is_u64()
    });
    lose(&mut c, B);
    let to_c = ["orb", "restore", "amp-1", "--to", C, "--lose-changes"];
    assert_ok(&c.admin(&to_c), "restore on agent-c");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-c");
    an_old_copy_is_back(&mut c, B, C);
    rejoin(&mut c, C);
    c.wait_connected(2);
    wait_until(LONG, "agent-c's taken over", || c.orb_rows().len() == 1);
    assert_eq!((c.orb_id("amp-1"), runs(&c, C, id)), (id, true));
}

/// Restored on agent-b, and then an operator settles for the copy that agent-a still has.
#[test]
fn back_to_the_first_host() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    c.kill_agent(A);
    new_state(&mut c, true);
    store_open(&c);
    rejoin(&mut c, B);
    c.wait_connected(1);
    let flags = ["--old-host-off", "--lose-changes"];
    assert_ok(&restore(&c, &flags), "restore on agent-b");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    rejoin(&mut c, A);
    c.wait_connected(2);
    c.kill_agent(B);
    c.wait_connected(1);
    let locate = ["orb", "locate", "amp-1", "--on", A, "--force"];
    // `--force` goes ahead also where the store cannot be told first; it hears of it later.
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_marks = true);
    assert_ok(&c.admin(&locate), "locate");
    assert_eq!(store.place(&c)["agent"], B);
    s.with(|s| s.fail_marks = false);
    wait_until(LONG, "where it is, in the store", || {
        store.place(&c)["agent"] == A
    });
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-a");
    assert!(runs(&c, A, id));
    an_old_copy_is_back(&mut c, B, A);
}

/// Deleted, brought back and used: the store no longer says that it is deleted.
#[test]
fn a_deleted_orb_that_came_back() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    assert_eq!(store.place(&c)["agent"], B);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    new_state(&mut c, true);
    store_open(&c);
    rejoin(&mut c, A);
    c.wait_connected(1);
    refused(&c.dispatch("spawn", "amp-1", &[]), "");
    rejoin(&mut c, B);
    c.wait_connected(2);
    wait_until(LONG, "agent-b's taken over", || c.orb_rows().len() == 1);
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), runs(&c, B, id)), (id, true));
}

/// A move waits for no store. If the coordinator is lost before the store hears of it, the next
/// one asks; else it takes the orb over where it went.
#[test]
fn moves_and_the_store() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    assert_ok(&c.admin(&["orb", "move", "amp-1", "--to", B]), "move");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    c.kill_coordinator();
    s.with(|s| s.fail = None);
    an_old_copy_is_back(&mut c, B, A);
    rejoin(&mut c, A);
    c.wait_connected(2);
    // Agent-a gave it away: it has none to take over.
    refused(&c.dispatch("spawn", "amp-1", &[]), "");
    assert!(c.orb_rows().is_empty() && !runs(&c, A, id));
    let locate = ["orb", "locate", "amp-1", "--on", B, "--force"];
    assert_ok(&c.admin(&locate), "locate");
    assert_eq!(store.place(&c)["agent"], B);

    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&c.admin(&["orb", "move", "amp-1", "--to", A]), "move back");
    wait_backup(&c);
    new_state(&mut c, true);
    store_open(&c);
    rejoin(&mut c, A);
    c.wait_connected(1);
    wait_until(LONG, "agent-a's taken over", || c.orb_rows().len() == 1);
    assert_eq!(c.orb_id("amp-1"), id);
}

/// The same, and agent-a stopped before it gave its copy up: the store still has the orb there.
#[test]
fn a_copy_that_was_moved_away_is_back_first() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    c.kill_agent(A);
    c.start_agent(A, "agent::move::releasing=return");
    c.wait_connected(2);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    assert_ok(&c.admin(&["orb", "move", "amp-1", "--to", B]), "move");
    c.wait_agent_crash(A, LONG);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    c.kill_coordinator();
    s.with(|s| s.fail = None);
    new_state(&mut c, true);
    store_open(&c);
    rejoin(&mut c, A);
    c.wait_connected(1);
    wait_until(LONG, "what agent-a has", || {
        c.admin(&["status"]).stdout.contains("agent-a has orbs")
    });
    refused(&c.dispatch("spawn", "amp-1", &[]), "moving to agent-b");
    let locate = |on| c.admin(&["orb", "locate", "amp-1", "--on", on]);
    refused(&locate(A), "moving to agent-b");
    assert!(c.orb_rows().is_empty());
    rejoin(&mut c, B);
    c.wait_connected(2);
    let locate = ["orb", "locate", "amp-1", "--on", B, "--force"];
    wait_until(LONG, "agent-b's taken over", || c.admin(&locate).code == 0);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((runs(&c, A, id), runs(&c, B, id)), (false, true));
}

/// The key is not there yet and one orb is taken over: other threads still get no new orbs, nor
/// before all hosts are back.
#[test]
fn no_new_orbs_before_all_hosts_are_back() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    // An empty bucket holds nothing up once it is to be used.
    assert_ok(&c.admin(&["agent", "close", A]), "close");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "a new orb");
    wait_backup(&c);
    let old = c.orb_id("amp-2");
    assert!(runs(&c, B, old));
    let key = std::fs::read(c.root().join("coordinator/backup.key")).unwrap();
    new_state(&mut c, false);
    rejoin(&mut c, A);
    c.wait_connected(1);
    wait_until(LONG, "what agent-a has", || {
        let status = c.admin(&["status"]).stdout;
        status.contains("agent-a has orbs")
    });
    let locate = ["orb", "locate", "amp-1", "--on", A];
    refused(&c.admin(&locate), "--force goes ahead");
    assert_ok(&c.admin(&[&locate[..], &["--force"]].concat()), "locate");
    refused(&c.dispatch("spawn", "amp-3", &[]), "has yet to read");
    refused(&c.admin(&["agent", "confirm-hosts"]), "is not open");

    std::fs::write(c.root().join("coordinator/backup.key"), key).unwrap();
    store_open(&c);
    // Also after a restart.
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    refused(&c.dispatch("spawn", "amp-3", &[]), "");
    store_open(&c);
    refused(&c.dispatch("spawn", "amp-3", &[]), "confirm-hosts");

    // Said too early: the thread gets another orb, and its old one is not forgotten.
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    rejoin(&mut c, B);
    c.wait_connected(2);
    let another = "amp-2 (whose thread has another orb by now)";
    wait_until(LONG, "the old one in the status", || {
        c.admin(&["status"]).stdout.contains(another)
    });
    let locate = ["orb", "locate", "amp-2", "--on", B];
    refused(&c.admin(&locate), "has another orb by now");
    assert_ok(&c.admin(&["orb", "delete", "amp-2", "--force"]), "delete");
    assert_ok(&c.admin(&locate), "locate");
    assert_eq!(c.orb_id("amp-2"), old);
}

/// The bucket loses what says who wrote to it: the numbers go on after those of its records.
#[test]
fn the_owners_objects_are_gone() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    c.kill_coordinator();
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.objects.retain(|n, _| !n.starts_with("owners/")));
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    use_it(&c, 2);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
}
