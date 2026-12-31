//! Backups in an S3-compatible store and restores from it, through real processes. The
//! store is one in this process, or with `ORBD_TEST_S3=url,bucket,region,key,secret` a real
//! one (`orbd-store/tests/stores.sh`): the tests under `real_stores` work with both, each in
//! an empty bucket of its own, `<bucket>-<test>`. Needs `--features failpoints`.
#![cfg(feature = "failpoints")]

mod common;
#[path = "backup/deletions.rs"]
mod deletions;
#[path = "backup/model.rs"]
mod model;
#[path = "../../orbd-store/tests/s3/mod.rs"]
mod s3;
#[path = "backup/snapshots.rs"]
mod snapshots;
use common::*;
use orbd::model::OrbId;
use orbd::runtime::fake::{load_orb_state, payload_file};
use orbd_proto::control::v1 as pb;
use orbd_store::manifest::{Pack, Ref};
use orbd_store::remote::Remote;
use orbd_store::s3::Bucket;
use s3::S3;
use std::collections::{BTreeMap, BTreeSet};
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
/// Clears every second what nothing needed for two.
const TIMES: &str = "coordinator::clear::times=return(1/2)";
/// Longer than that takes.
const CLEARED: Duration = Duration::from_secs(4);
/// Longer than orbd takes to begin anything that it may do.
const A_WHILE: Duration = Duration::from_secs(2);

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
        Remote::new(b, Default::default(), LONG, "").unwrap()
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
                let manifest: Ref =
                    serde_json::from_value(v["disks"][0]["manifest"].clone()).unwrap();
                let packs: Vec<Pack> =
                    serde_json::from_value(v["disks"][0]["packs"].clone()).unwrap();
                assert_eq!(there.get(&manifest.name(scope)), Some(&manifest.bytes));
                for p in &packs {
                    assert_eq!(there.get(&p.name(scope)), Some(&p.len), "{name}");
                }
            }
            records.into_iter().map(|(n, _)| n).collect()
        })
    }

    fn names(&self, prefix: &str) -> Vec<String> {
        let all = self.rt.block_on(self.remote().list(prefix)).unwrap();
        all.into_iter().map(|(n, _)| n).collect()
    }

    fn put(&self, name: &str) {
        let remote = self.remote();
        self.rt.block_on(async {
            remote.check().await.unwrap();
            remote.put(name, vec![7; 99].into()).await.unwrap();
        });
    }

    /// Whether `orbd status` says that nothing is cleared.
    #[track_caller]
    fn check_status(&self, c: &Cluster, wrong: bool) {
        store_open(c);
        let status = c.admin(&["status"]).stdout;
        let says = status.contains("nothing is deleted from the store, which grows");
        assert_eq!(says, wrong, "{status}");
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
        p["at"] == "deleted"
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

/// The tasks that stored what is there of orbs.
fn tasks(store: &Store) -> std::collections::BTreeSet<String> {
    let names = store.names("data/").into_iter();
    names
        .map(|n| n.split('/').nth(2).unwrap().to_owned())
        .collect()
}

/// Another start of the coordinator, with these failpoints; `agents`: waits for that many.
fn restart(c: &mut Cluster, failpoints: &str, agents: usize) {
    c.kill_coordinator();
    c.start_coordinator(failpoints);
    if agents > 0 {
        c.wait_connected(agents);
        store_open(c);
    }
}

/// Starts the coordinator, with `agents` there, and it cannot read the store for longer than jobs
/// wait for that.
fn start_unread(c: &mut Cluster, store: &Store, agents: usize) {
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hold = Some(String::new()));
    let unread = |c: &Cluster| c_log(c).matches("jobs go on without it").count();
    let before = unread(c);
    c.start_coordinator("");
    c.wait_connected(agents);
    wait_until(LONG, "jobs to go on", || unread(c) > before);
    s.with(|s| s.hold = None);
}

fn c_log(c: &Cluster) -> String {
    std::fs::read_to_string(c.root().join("coordinator.log")).unwrap()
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
    asleep_in(Cluster::new(agents, 4), store, agents, mib, extra)
}
fn asleep_in(mut c: Cluster, store: &Store, agents: &[&str], mib: u64, extra: &str) -> Cluster {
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
    begin(&c);
    c
}

/// A new bucket: only on an operator's word.
fn begin(c: &Cluster) {
    c.admin(&["orb", "backups", "--use-bucket"]);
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
    listed(c).into_iter().next().unwrap_or_default()
}
fn info_of(c: &Cluster, orb: &str) -> serde_json::Value {
    let mut all = listed(c).into_iter();
    all.find(|o| o["amp_orb_id"] == orb).unwrap()
}
fn listed(c: &Cluster) -> Vec<serde_json::Value> {
    let l = c.admin(&["orb", "list", "--json"]);
    assert_ok(&l, "orb list");
    let mut v: serde_json::Value = serde_json::from_str(&l.stdout).unwrap();
    serde_json::from_value(v["orbs"].take()).unwrap()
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

/// The orb goes to agent-b, through the store.
fn move_to_b(c: &Cluster, extra: &[&str]) -> Job {
    let args = ["orb", "move", "amp-1", "--to", B];
    c.admin(&[args.as_slice(), extra].concat())
}

/// `agent` has it as `was`, as a copy of what is stored.
#[track_caller]
fn has_it(c: &Cluster, agent: &str, was: &[u8]) {
    let i = info(c);
    let on = i["copies_on"]
        .as_array()
        .is_some_and(|a| a.contains(&agent.into()));
    assert!(on, "{i}");
    assert!(
        std::fs::read(disk(c, agent)).unwrap() == was,
        "the same disk"
    );
}

fn said(j: &Job) -> String {
    format!("{}{}", j.stdout, j.stderr)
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
            // A pack and a manifest, of the disk and of the memory.
            assert_eq!(s.puts("data/") - first, 4);
            s.with(|s| {
                for (name, data) in &s.objects {
                    assert!(!data.windows(SECRET.len()).any(|w| w == SECRET), "{name}");
                }
            });
        }
        let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());

        // Nothing to restore while the store has it as it is, or its agent has it, or may.
        refused(&restore(&c, &[]), "nothing is to be restored");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        let f = std::fs::File::options().write(true).open(disk(&c, A));
        f.unwrap().write_all_at(b"lost", 100 * MIB).unwrap();
        refused(&restore(&c, &["--lose-changes"]), "agent-a has the orb");
        c.kill_agent(A);
        c.wait_connected(1);
        refused(&restore(&c, &["--lose-changes"]), "may still be running it");
        assert!(!has_orb(&c, B, id));

        refused(&c.admin(&["agent", "remove", A]), "its last backup is from");
        assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "agent remove");
        // Its thread does not start over while there is this.
        let delete = c.admin(&["orb", "delete", "amp-1", "--force"]);
        refused(&delete, "`orbd orb restore amp-1`");
        refused(&restore(&c, &[]), "it was used again");
        let r = restore(&c, &["--lose-changes"]);
        assert_ok(&r, "restore");
        for says in ["What it did after that is lost", "it is on agent-b"] {
            assert!(r.stdout.contains(says), "{}", r.stdout);
        }
        has_it(&c, B, &was);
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

    /// What nothing needs any more goes from the store: memory that was used, what later states
    /// replaced, and what no record names. All that is needed stays, also if the coordinator dies
    /// in between.
    #[test]
    fn a_store_is_cleared() {
        let store = Store::new("cleared");
        let mut c = asleep(&store, &[A, B], 24);
        wait_backup(&c);
        restart(&mut c, TIMES, 2);
        let first = store.names("data/");
        assert_eq!(
            tasks(&store).len(),
            2,
            "of the disk and the memory: {first:?}"
        );
        std::thread::sleep(CLEARED);
        assert_eq!(store.names("data/"), first, "all is needed while it sleeps");
        store.check(&c);

        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        wait_until(LONG, "the used memory to go", || tasks(&store).len() == 1);
        store.check(&c);
        change_disk(&disk(&c, A), 1);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        wait_backup(&c);
        let id = c.orb_id("amp-1");
        let stray = format!("data/orb-{id}/{0}/{0}", "ab".repeat(16));
        store.put(&stray);
        let dies = format!("{TIMES};coordinator::clear::deleted=1*return");
        restart(&mut c, &dies, 0);
        c.wait_coordinator_crash(LONG);
        restart(&mut c, TIMES, 2);
        wait_until(LONG, "what is replaced to go", || {
            let records = store.names("records/");
            let full = records.iter().filter(|n| n.ends_with("-full")).count();
            full == 1 && !store.names("data/").contains(&stray)
        });
        std::thread::sleep(CLEARED);
        store.check(&c);
        assert_eq!(info(&c)["backup_current"], true);

        // It is whole, with its memory.
        let was = std::fs::read(disk(&c, A)).unwrap();
        c.kill_agent(A);
        c.wait_connected(1);
        let j = c.dispatch("spawn", "amp-1", &[]);
        assert_ok(&j, "spawn elsewhere");
        assert!(said(&j).contains("the orb woke from memory, with its programs"));
        assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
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
        assert!(r.stdout.contains("Its processes are gone"), "{}", r.stdout);
        has_it(&n, B, &was);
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
        assert_ok(&move_to_b(&c, &[]), "fetch it");
        has_it(&c, B, &was);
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
        assert_ok(&move_to_b(&c, &[]), "fetch it over a bad line");
        has_it(&c, B, &was);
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
    std::thread::sleep(A_WHILE);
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
        "agent::copy::fetched",
        "agent::copy::staged",
        "agent::copy::published",
    ];
    let coordinator = [
        "coordinator::restore::recorded",
        "coordinator::errand::begun",
        "coordinator::pull::begun",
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
    let was = std::fs::read(disk(&c, A)).unwrap();
    use_it(&c, 1);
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
        .args(["orb", "restore", "amp-1", "--to", B, "--lose-changes"])
        .arg("--config")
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
        let there = info(&c)["copies_on"] == serde_json::json!([B]);
        if let Ok(Some(_)) = first.try_wait()
            && !there
        {
            let again = restore(&c, &["--lose-changes"]);
            said = again.stderr;
            if said.contains("nothing is to be restored") {
                said += &move_to_b(&c, &[]).stderr;
            }
        }
        there
    });
    eprintln!("[{point}] {said}");
    let _ = first.kill();
    let _ = first.wait();
    has_it(&c, B, &was);
    wait_until(LONG, &format!("[{point}] a wake"), || {
        c.dispatch("spawn", "amp-1", &[]).code == 0
    });
    let left = std::fs::read_dir(state_dir(&c, B).join("arriving"));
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
    std::thread::sleep(A_WHILE);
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
    wait_until(LONG, "agent-a's copy to go", || !has_orb(&c, A, id));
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
    has_it(&c, B, &was);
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

/// A deleted orb can be brought back for a while. Then its disk goes from the store, and what says
/// that it was deleted stays.
#[test]
fn a_deleted_orb_is_cleared() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    restart(&mut c, "coordinator::clear::times=return(1/4)", 2);
    let disk_of = || store.names("data/").len();
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    std::thread::sleep(Duration::from_secs(6));
    assert!(!tasks(&store).is_empty());
    store.check(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete again");
    wait_until(LONG, "its disk to go", || disk_of() == 0);
    assert!(
        store
            .names("records/")
            .iter()
            .any(|n| n.ends_with("-place"))
    );
    let gone = "the store has nothing of its disk any more";
    refused(&restore(&c, &["--deleted"]), gone);
    assert!(!c.admin(&["orb", "backups"]).stdout.contains("amp-1"));
    let status = c.admin(&["status"]).stdout;
    assert!(!status.contains("damaged"), "{status}");
    // A new coordinator does not take it for lost.
    c.kill_coordinator();
    let n = new_coordinator(&store, &c, &[]);
    store_open(&n);
    assert!(!n.admin(&["status"]).stdout.contains("damaged"));
    refused(&restore(&n, &["--deleted"]), gone);
}

/// While an orb is restored, the store does not show it whole. That is over soon, and no reason to
/// keep a host's copy for long, or to warn of it.
#[test]
fn what_was_found_during_a_restore_does_not_count() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    // One look at it ends while the store is told of the restore, and another begins between that
    // and when the database knows.
    let slow = "coordinator::backup::prove=1*sleep(4000);coordinator::backup::said=1*sleep(3000)";
    c.patient(); // these hold up threads that may be the ones that hear the agent
    restart(&mut c, slow, 1);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    std::thread::sleep(A_WHILE);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_secs(5));
    let r = c.admin(&["orb", "restore", "amp-1", "--deleted"]);
    s.with(|s| s.slow_put = Duration::ZERO);
    assert_ok(&r, "restore");
    std::thread::sleep(A_WHILE);
    let (status, log) = (c.admin(&["status"]).stdout, c_log(&c));
    assert!(!status.contains("stay on their hosts"), "{status}\n{log}");
    let told = |l: &str| l.contains("a copy of an orb stays") && l.contains("is being told");
    assert!(!log.lines().any(told), "{log}");
}

/// What is not known here may need anything: nothing of the orb goes then. Nor does anything where
/// the store does not allow it, which the status says.
#[test]
fn what_is_not_cleared() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    let stray = format!("data/orb-{id}/{0}/{0}", "ab".repeat(16));
    let unknown = format!("records/orb-{id}/999999999999-{}-full", "cd".repeat(16));
    let goes = |c: &Cluster, what: &str| {
        store.check_status(c, false);
        wait_until(LONG, what, || !store.names("data/").contains(&stray));
    };
    store.put(&stray);
    store.fake.as_ref().unwrap().with(|s| s.keeps_all = true);
    restart(&mut c, TIMES, 1);
    store.check_status(&c, true);
    std::thread::sleep(CLEARED);
    assert!(store.names("data/").contains(&stray));
    assert_eq!(info(&c)["backup_current"], true, "it does without");
    store.fake.as_ref().unwrap().with(|s| s.keeps_all = false);
    restart(&mut c, TIMES, 1);
    goes(&c, "the stray object");

    store.put(&stray);
    store.put(&unknown);
    std::thread::sleep(CLEARED);
    assert!(store.names("data/").contains(&stray));
    store
        .fake
        .as_ref()
        .unwrap()
        .with(|s| s.objects.remove(&unknown));
    goes(&c, "the stray object once nothing is unknown");
    store.check(&c);
}

/// An orb that was fetched is stored from there with little that is new. A record that cannot be
/// read is shown, and the orb does not wake from the one before it; a new coordinator restores that
/// only if told to.
#[test]
fn records_that_do_not_fit() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    let stored = store.fake.as_ref().unwrap().names("data/").len();
    assert_ok(&move_to_b(&c, &[]), "move");
    use_it(&c, 1);
    assert_eq!(info(&c)["agent_id"], B);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, B);
    let l = c.admin(&["orb", "backups"]).stdout;
    assert!(l.contains("on agent-b"), "{l}");
    // A pack and a manifest, of the disk and of the memory.
    let s = store.fake.as_ref().unwrap();
    assert_eq!(s.names("data/").len(), stored + 4);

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
    store_open(&c);
    let status = c.admin(&["status"]).stdout;
    assert!(status.contains("1 records in the backup store"), "{status}");
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(&j, "a later record of it, which cannot be read");

    c.kill_coordinator();
    let n = new_coordinator(&store, &c, &[B]);
    store_open(&n);
    refused(&restore(&n, &["--old-host-off"]), "which cannot be read");
    let r = restore(&n, &["--old-host-off", "--lose-changes"]);
    assert_ok(&r, "restore");
    has_it(&n, B, &was);
}

/// An agent gets requests signed for its own backup only, and records only that.
#[test]
fn agents_that_ask_for_more() {
    use orbd_proto::control::v1::agent_control_client::AgentControlClient;
    use tonic::Code;
    use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
    let store = Store::new("");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_millis(700));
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
    assert!(ask(&mut a, sign(first.clone(), false)).is_ok(), "its own");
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
        (format!("data/{scope}/{other}/{other}"), false),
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
            synced: true,
            memory: String::new(),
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

/// The memory an orb sleeps with is stored beside its disk, and only the coordinator that had it
/// stored has the key.
#[test]
fn an_orb_asleep_is_stored_with_its_memory() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let memories = |c: &Cluster| -> Vec<(String, bool)> {
        let db = c.root().join("coordinator/coordinator.sqlite");
        let db = rusqlite::Connection::open(db).unwrap();
        let sql = "SELECT task, backup IS (SELECT name FROM backups WHERE complete = 1)
                   FROM memories";
        let mut st = db.prepare(sql).unwrap();
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        rows.map(Result::unwrap).collect()
    };
    let [(task, true)] = &memories(&c)[..] else {
        panic!("{:?}", memories(&c));
    };
    let s = store.fake.as_ref().unwrap();
    let mine = |n: &&String| n.split('/').nth(2) == Some(task);
    let all = s.names("data/");
    assert_eq!(all.iter().filter(mine).count(), 2, "{all:?}");

    // Another coordinator has the disk alone.
    c.kill_coordinator();
    let db = c.root().join("coordinator/coordinator.sqlite");
    rusqlite::Connection::open(db)
        .unwrap()
        .execute_batch("DELETE FROM backups; DELETE FROM memories")
        .unwrap();
    c.start_coordinator("");
    c.wait_connected(1);
    wait_backup(&c);
    assert!(memories(&c).is_empty());
    store.check(&c);
}

/// An orb that was pushed is in the store, and on no host: one with a copy starts it, as long as
/// the copy is what was pushed. Once it is deleted, a host's copy goes when the host is back.
#[test]
fn an_orb_that_was_pushed_is_in_the_store() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    let id = c.orb_id("amp-1");
    let stored = |c: &Cluster| {
        wait_until(LONG, "the orb to be in the store, with a copy", || {
            let i = info(c);
            i["stored"] == true && i["copies_on"] == serde_json::json!([A])
        })
    };
    stored(&c);
    assert_eq!(info(&c)["agent_id"], serde_json::Value::Null);

    // It starts from the copy, on that host from then on, and is stored again when it sleeps.
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn from the copy");
    let i = info(&c);
    assert_eq!((&i["agent_id"], &i["stored"]), (&A.into(), &false.into()));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored(&c);

    // Both know that after they started again.
    c.kill_agent(A);
    c.kill_coordinator();
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    stored(&c);

    // Files that are not what was pushed are no copy.
    change_disk(&disk(&c, A), 1);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "{}", j.stdout);
    let i = info(&c);
    assert_eq!(i["stored"], true, "{i}");
    assert_eq!(i["copies_on"], serde_json::json!([]));
    // The next try fetches them.
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn from the store");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored(&c);

    // Deleted while no host is there.
    c.kill_agent(A);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "the store to know", || store.deleted(&c));
    assert!(has_orb(&c, A, id));
    // Also if the agent dies halfway: it was no copy any more by then.
    c.start_agent(A, "agent::copy::given_up=1*return");
    c.wait_agent_crash(A, LONG);
    assert!(has_orb(&c, A, id));
    c.start_agent(A, "");
    wait_until(LONG, "the copy to go", || !has_orb(&c, A, id));
}

/// A backup whose manifest does not come back as it was sent is none, and an operator is told.
#[test]
fn a_manifest_that_does_not_come_back() {
    let store = Store::new("");
    let s = store.fake.as_ref().unwrap();
    // The packs are larger, records smaller.
    s.with(|s| s.rots = 8 << 10..1 << 20);
    let c = asleep(&store, &[A], 60);
    wait_until(LONG, "the backup to fail", || {
        let why = info(&c)["no_backup"].to_string();
        why.contains("the last try failed") && why.contains("its manifest")
    });
    assert!(!s.names("data/").is_empty());
    assert!(s.names("records/").is_empty());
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
    // The agents go on asking as soon as the store is open.
    c.start_coordinator("coordinator::backup::opened=1*sleep(1000)");
    c.wait_connected(2);
    s.with(|s| s.slow_put = Duration::ZERO);
    wait_until(LONG, "both current", || {
        let l = c.admin(&["orb", "list", "--json"]).stdout;
        l.matches("\"backup_current\": true").count() == 2
    });
    for agent in [A, B] {
        let log = std::fs::read_to_string(c.root().join(format!("agent-{agent}.log"))).unwrap();
        assert!(!log.contains("no such backup is under way"), "{log}");
    }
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
    assert_eq!(
        of(&format!("orb-{}", c.orb_id("amp-1"))),
        4,
        "two disks, two memories"
    );
    assert!(of(&format!("orb-{id}")) <= 4);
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
    assert_ok(&move_to_b(&c, &[]), "fetch it");
    has_it(&c, B, &was);
}

/// The limit of what a host sends to the store holds: without one this takes a second.
#[test]
fn limits() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A], 4);
    let limit = ("ORBD_STORE_UPLOAD_MBIT".into(), "24".into());
    c.agent_env.push(limit);
    let c = asleep_in(c, &store, &[A], 20, "");
    wait_backup(&c);
    let mut secs = None;
    wait_until(LONG, "how long it took, in the log", || {
        let log = std::fs::read_to_string(c.root().join("agent-agent-a.log")).unwrap();
        let line = log.split("orb backed up").nth(1);
        let its = line.and_then(|l| l.split("secs=").nth(1)?.split_whitespace().next());
        secs = its.map(|s| s.parse::<u64>().unwrap());
        secs.is_some()
    });
    assert!(secs >= Some(6), "20 MiB at 3 MB/s took {secs:?} s");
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
    // It does not wake as it was, by itself: here it could.
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(&j, "knows an older state of the orb than the store");
    refused(&move_to_b(&c, &[]), "knows an older state of the orb");
    let status = c.admin(&["status"]).stdout;
    assert!(
        status.contains("it was used after it was stored"),
        "{status}"
    );
    refused(
        &restore(&c, &["--lose-changes"]),
        "agent-a, which has the orb",
    );
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "remove");
    let on = "on agent-a, by what the store says";
    refused(&restore(&c, &["--lose-changes"]), on);
    let off = ["--old-host-off", "--lose-changes"];
    refused(&restore(&c, &off[..1]), "it was used again");
    assert_ok(&restore(&c, &off), "restore");
    // That was the decision: also after a restart, which reads the store again.
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// The database is from before the orb went to an agent that is cut off now, and runs it.
#[test]
fn an_old_database_and_a_moved_orb() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B, C], 3);
    wait_backup(&c);
    let kept = keep_db(&mut c, 3);
    store_open(&c);
    assert_ok(&c.admin(&["orb", "move", "amp-1", "--to", C]), "move");
    use_it(&c, 1);
    wait_until(LONG, "that it is used, in the store", || {
        store.place(&c)["used_ms"].is_u64()
    });
    c.kill_coordinator();
    c.signal_agent(C, "STOP");
    put_db_back(&c, &kept);
    c.start_coordinator("");
    c.wait_connected(2);
    store_open(&c);
    let r = restore(&c, &["--lose-changes"]);
    c.signal_agent(C, "CONT");
    refused(&r, C);
    let id = c.orb_id("amp-1");
    assert!(!has_orb(&c, B, id));
    // Once that one is back, the store's word that it is there is enough.
    wait_until(LONG, "the orb to be found", || info(&c)["agent_id"] == C);
    use_it(&c, 2);
    assert!(!has_orb(&c, B, id));
}

/// A backup is read back on an agent that is there and can use the store: not on one that was
/// removed, though the orb was on it.
#[test]
fn a_check_after_its_agent_was_removed() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let check = |on: &[&str]| c.admin(&[&["orb", "check-backup", "--all"], on].concat());
    let own = check(&[]);
    assert_ok(&own, "check");
    assert!(own.stdout.contains("read on agent-a"), "{}", own.stdout);
    assert_ok(&c.admin(&["agent", "remove", A]), "remove");
    let other = check(&[]);
    assert_ok(&other, "check on another");
    assert!(other.stdout.contains("read on agent-b"), "{}", other.stdout);
    let named = check(&["--on", A]);
    assert_eq!(named.code, 5, "{}", named.stdout);
    c.kill_agent(B);
    wait_until(LONG, "agent-b away", || c.connected_agents() == Some(0));
    let none = c.admin(&["orb", "check-backup", "--all"]);
    assert_eq!(none.code, 5, "{}", none.stdout);
    assert!(
        none.stdout.contains("no agent is connected"),
        "{}",
        none.stdout
    );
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
    assert_ok(&move_to_b(&c, &[]), "fetch it");
    has_it(&c, B, &was);
}

/// Nobody can read any more what the coordinator's database has of the last whole record of amp-1.
/// Returns the record's name.
fn spoil_row(c: &Cluster) -> String {
    let id = info_of(c, "amp-1")["orb_id"].as_str().unwrap().to_owned();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.busy_timeout(LONG).unwrap();
    let sql = "UPDATE backups SET sealed = x'00' WHERE orb_id = ?1 AND complete RETURNING name";
    db.query_row(sql, [id], |r| r.get(0)).unwrap()
}
fn spoil_object(store: &Store, name: &str) {
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.objects.insert(name.into(), vec![0].into()).unwrap());
}
const DAMAGED: &str = "the last backup of amp-1 is missing something in the store, or damaged";

/// A record that cannot be read, here or in the store, is no business of other orbs: they are
/// backed up, and the store is cleared. Its own orb is backed up anew.
#[test]
fn a_record_that_cannot_be_read_holds_up_nothing() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), "spawn");
    }
    let other = payload_file(&state_dir(&c, A), c.orb_id("amp-2"));
    make_disk(&other, 3);
    let id = c.orb_id("amp-1");
    let name = spoil_row(&c);
    c.kill_coordinator();
    spoil_object(&store, &name);
    let stray = format!("data/orb-{id}/{0}/{0}", "ab".repeat(16));
    store.put(&stray);
    c.start_coordinator(TIMES);
    c.wait_connected(1);
    store_open(&c);
    wait_until(LONG, "that the status names it", || {
        c.admin(&["status"]).stdout.contains(DAMAGED)
    });
    // The bad one is first.
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    for orb in ["amp-1", "amp-2"] {
        wait_until(LONG, orb, || info_of(&c, orb)["backup_current"] == true);
    }
    wait_until(LONG, "the stray object to go", || {
        !store.names("data/").contains(&stray)
    });
    let log = c_log(&c);
    let said = |l: &&str| l.contains("cannot be read, here or in the store") && l.contains(&name);
    assert_eq!(log.lines().filter(said).count(), 1, "{log}");
    for wrong in ["backups do not go on", "the store is not cleared"] {
        assert!(!log.contains(wrong), "{log}");
    }
    let status = c.admin(&["status"]).stdout;
    assert!(status.contains("no problems"), "{status}");
    store.check(&c);
}

/// Such a record may need anything of its orb: nothing of that is cleared, also if the record is
/// found so only then.
#[test]
fn nothing_goes_that_a_record_may_need() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    // What is not needed goes as soon as that is seen.
    restart(&mut c, "coordinator::clear::times=return(1/0)", 1);
    // By now all was compared, which is done once a day.
    std::thread::sleep(A_WHILE);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_data = true);
    let name = spoil_row(&c);
    spoil_object(&store, &name);
    let data = store.names("data/");
    wait_until(LONG, "that it is found", || {
        c.admin(&["status"]).stdout.contains(DAMAGED)
    });
    std::thread::sleep(A_WHILE);
    assert_eq!(store.names("data/"), data);
    assert!(!c_log(&c).contains("the store is not cleared"));
    // Then a host stores it anew, and the rest goes.
    s.with(|s| s.fail_data = false);
    wait_backup(&c);
    wait_until(LONG, "what is not needed to go", || {
        store.names("data/").iter().all(|n| !data.contains(n))
    });
    store.check(&c);
}

/// One that is bad does not keep another of the same orb from being found damaged, or whole again.
#[test]
fn a_bad_record_beside_a_good_one() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let bad = format!("records/orb-{id}/{:012}-{}-part", 900, "ab".repeat(16));
    c.kill_coordinator();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    let sql = "INSERT INTO backups(name, orb_id, amp_orb_id, agent, seq, complete, generation,
                   rest_ms, used_bytes, sealed, orb_json)
               SELECT ?1, orb_id, amp_orb_id, 'another', 900, 0, generation, rest_ms, 0, x'00', orb_json
               FROM backups WHERE orb_id = ?2";
    assert_eq!(db.execute(sql, [&bad, &id.to_string()]).unwrap(), 1);
    drop(db);
    store.put(&bad);
    let s = store.fake.as_ref().unwrap();
    let pack = store.names("data/").remove(0);
    let was = s.with(|s| {
        s.fail_data = true;
        s.objects.remove(&pack).unwrap()
    });
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    wait_until(LONG, "that it is damaged", || {
        c.admin(&["status"]).stdout.contains(DAMAGED)
    });
    s.with(|s| s.objects.insert(pack, was));
    assert_ok(&c.admin(&["orb", "check-backup", "amp-1"]), "check-backup");
    let status = c.admin(&["status"]).stdout;
    assert!(!status.contains(DAMAGED), "{status}");
}

/// What the database has of a record cannot be read: the store's counts, and is not overwritten,
/// also if a listing lacks it. The orb, of which no host has a copy, wakes from it.
#[test]
fn the_record_in_the_store_is_the_truth() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    // Else the bucket looks empty.
    for job in ["spawn", "pause"] {
        assert_ok(&c.dispatch(job, "amp-2", &[]), job);
    }
    make_disk(&payload_file(&state_dir(&c, A), c.orb_id("amp-2")), 3);
    wait_until(LONG, "its backup", || {
        info_of(&c, "amp-2")["stored"] == true
    });
    let name = spoil_row(&c);
    c.kill_coordinator();
    let s = store.fake.as_ref().unwrap();
    let was = s.with(|s| {
        s.hide = Some(name.clone());
        s.objects[&name].clone()
    });
    c.start_coordinator("");
    c.wait_connected(2);
    store_open(&c);
    s.with(|s| s.hide = None);
    assert!(s.with(|s| s.objects[&name] == was), "as it was");
    let status = c.admin(&["status"]).stdout;
    assert!(status.contains("no problems"), "{status}");
    lose(&mut c, A);
    // It goes bad again while the coordinator runs, and for a while in the store too.
    assert_eq!(spoil_row(&c), name);
    spoil_object(&store, &name);
    let check = c.admin(&["orb", "check-backup", "amp-1"]);
    assert_eq!(check.code, 6, "{}", said(&check));
    assert!(said(&check).contains(&name), "{}", said(&check));
    assert!(c.admin(&["status"]).stdout.contains(DAMAGED));
    s.with(|s| s.objects.insert(name, was));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(info_of(&c, "amp-1")["agent_id"], B);
    let status = c.admin(&["status"]).stdout;
    assert!(!status.contains(DAMAGED), "{status}");
}

/// Nothing of a deleted orb is needed, so it goes from the store also if something of it is damaged.
#[test]
fn a_damaged_orb_is_cleared_once_it_is_deleted() {
    std::thread::scope(|s| {
        for what in ["a pack", "its record", "its record, which is gone"] {
            s.spawn(move || delete_damaged(what));
        }
    });
}

fn delete_damaged(what: &str) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let s = store.fake.as_ref().unwrap();
    // Nor is it stored again.
    s.with(|s| s.fail_data = true);
    let gone = what == "its record, which is gone";
    match what {
        "a pack" => {
            let data = store.names("data/");
            s.with(|s| s.objects.remove(&data[0]).unwrap());
        }
        "its record" => spoil_object(&store, &spoil_row(&c)),
        _ => {}
    }
    restart(&mut c, TIMES, 1);
    if gone {
        // By now all was compared.
        std::thread::sleep(A_WHILE);
        let name = spoil_row(&c);
        s.with(|s| s.objects.remove(&name).unwrap());
    }
    wait_until(LONG, what, || c.admin(&["status"]).stdout.contains(DAMAGED));
    // Nothing goes while it is not deleted.
    let data = store.names("data/");
    std::thread::sleep(2 * A_WHILE);
    assert_eq!(store.names("data/"), data, "{what}");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    s.with(|s| s.fail_data = false);
    wait_until(LONG, "its disk to go", || store.names("data/").is_empty());
    wait_until(LONG, "that nothing is wrong", || {
        c.admin(&["status"]).stdout.contains("no problems")
    });
    assert_ok(&c.admin(&["orb", "check-backup", "--all"]), "check-backup");
    // A month later nothing is left of it, here or there.
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.busy_timeout(LONG).unwrap();
    db.execute("UPDATE places SET at_ms = 1", []).unwrap();
    wait_until(LONG, "all of it to go", || {
        store.names("records/").is_empty()
    });
    wait_until(LONG, "its rows to go", || {
        let sql = "SELECT count(*) FROM backups";
        db.query_row(sql, [], |r| r.get::<_, u32>(0)).unwrap() == 0
    });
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
    std::thread::sleep(A_WHILE);
    assert_eq!(store.check(&n), records);
    assert_eq!(info(&c)["backup_current"], false);
    // Unless an operator says that it is the one, and which of the two orbs is.
    assert_ok(&c.admin(&["orb", "backups", "--use-bucket"]), "use it");
    let newer = "this coordinator knows an older state of the orb than the store";
    refused(&c.dispatch("spawn", "amp-1", &[]), newer);
    let locate = ["orb", "locate", "amp-1", "--on", A];
    refused(&c.admin(&locate), "--force goes on with that");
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
    let used = &mut v["disks"][0]["used_bytes"];
    assert!(used.as_u64().unwrap() > 40 * MIB, "{used}");
    *used = 4096.into();
    let sealed = orbd_store::crypto::seal_record(&key, &name, v.to_string().as_bytes()).unwrap();
    db.execute("UPDATE backups SET sealed = ?1", [sealed])
        .unwrap();
    // With its memory there would be room enough.
    db.execute("DELETE FROM memories", []).unwrap();
    drop(db);
    c.start_coordinator("");
    c.wait_connected(2);
    store_open(&c);
    let id = c.orb_id("amp-1");
    lose(&mut c, A);
    refused(&restore(&c, &[]), "and 4096 were announced");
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
        c.start_agent_with_env(a, &[]); // with a new token
    }
    c.wait_connected(2);

    wait_until(LONG, "the one that ran, and what else they have", || {
        let status = c.admin(&["status"]).stdout;
        let lists = |orb: &str| {
            let mut lines = status.lines();
            lines.any(|l| l.contains("orbs that the coordinator does not know") && l.contains(orb))
        };
        c.orb_rows().len() == 1 && lists("amp-1") && lists("amp-3")
    });
    // A copy of what is stored: another agent might have used the orb since.
    let l = "orbd orb locate amp-1 --on agent-a";
    refused(&c.dispatch("spawn", "amp-1", &[]), l);
    assert_ok(&c.admin(&["orb", "locate", "amp-1", "--on", A]), "locate");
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
    let lists = format!("{on} has orbs that the coordinator does not know: amp-3");
    // The agent says what it has a moment after it is connected.
    wait_until(LONG, "a status that says so", || {
        let status = c.admin(&["status"]).stdout;
        status.contains("it makes no new orbs") && status.contains(&lists)
    });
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
    // The agent knows it too. Else it asks the next coordinator, which has nothing of it, and that
    // one tries again only after minutes.
    wait_until(LONG, "the agent to hear of its second backup", || {
        let log = std::fs::read_to_string(c.root().join("agent-agent-a.log")).unwrap();
        log.matches("orb backed up").count() == 2
    });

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
    let why = "agent-b is in pool spot, and the orb in pool default in the store";
    refused(&move_to_b(&c, &[]), why);
    assert_ok(&move_to_b(&c, &["--change-pool"]), "move to the other pool");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn there");
    assert_eq!(info(&c)["agent_id"], B);
    drop(c);

    let store = Store::new("");
    let c = asleep(&store, &[A], 2);
    wait_backup(&c);
    let mut n = new_coordinator(&store, &c, &[]);
    n.start_agent_with(B, "", &[("ORBD_POOL", "spot")]);
    n.wait_connected(1);
    store_open(&n);
    let flags = ["--old-host-off", "--lose-changes", "--change-pool"];
    let why = "agent-b is in pool spot, and the orb in pool default on agent-a";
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
    c.start_agent_with_env(agent, &[]);
}

fn runs(c: &Cluster, agent: &str, id: OrbId) -> bool {
    let s = load_orb_state(&state_dir(c, agent), id).unwrap();
    s.is_some_and(|s| s.running)
}

/// Waits until the store says that the orb is used on `agent`.
fn used_on(c: &Cluster, store: &Store, agent: &str) {
    wait_until(LONG, "where it is used, in the store", || {
        let p = store.place(c);
        p["at"]["agent"] == agent && p["used_ms"].is_u64()
    });
}

/// agent-a was off, and its orb, also used there after it was stored, was restored and woke on
/// agent-b. Then the coordinator is lost, and agent-a is back first. `at_once`: the coordinator is
/// lost right after the restore.
fn a_stale_host_is_back(at_once: bool) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    let id = c.orb_id("amp-1");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-a");
    used_on(&c, &store, A);
    lose(&mut c, A);
    assert_ok(&restore(&c, &["--lose-changes"]), "restore");
    if !at_once {
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
        used_on(&c, &store, B);
    }
    new_state(&mut c, true); // agent-b does not get in with its old identity
    store_open(&c);
    rejoin(&mut c, A);
    c.wait_connected(1);
    let listed = |c: &Cluster| c.admin(&["status"]).stdout;
    wait_until(LONG, "what agent-a has", || {
        listed(&c).contains("agent-a has orbs that the coordinator does not know: amp-1")
    });
    let old = match at_once {
        true => "an operator had the orb restored after that",
        false => "the backup store says that the orb is on agent-b",
    };
    refused(&c.dispatch("spawn", "amp-1", &[]), old);
    refused(&c.admin(&["orb", "locate", "amp-1", "--on", A]), old);
    assert!(c.orb_rows().is_empty() && runs(&c, B, id) != at_once);

    rejoin(&mut c, B);
    c.wait_connected(2);
    if at_once {
        // That is a copy: it may have woken elsewhere.
        wait_until(LONG, "what agent-b has", || {
            listed(&c).contains("agent-b has orbs")
        });
        refused(&c.dispatch("spawn", "amp-1", &[]), "as it was once stored");
        assert_ok(&c.admin(&["orb", "locate", "amp-1", "--on", B]), "locate");
        assert_eq!(info(&c)["stored"], true);
    } else {
        wait_until(LONG, "agent-b's taken over", || info(&c)["agent_id"] == B);
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), runs(&c, B, id)), (id, true));
}

#[test]
fn a_stale_host_that_used_the_orb_is_back_first() {
    a_stale_host_is_back(false);
}

#[test]
fn a_coordinator_lost_right_after_a_restore() {
    a_stale_host_is_back(true);
}

/// A restore that cannot be noted in the store fails and says so. One whose data is no good is
/// in nobody's way once it is there again, and wherever the orb is used then counts.
#[test]
fn restores_that_come_to_nothing() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B, C], 3);
    wait_backup(&c);
    let was = std::fs::read(disk(&c, A)).unwrap();
    use_it(&c, 1);
    used_on(&c, &store, A);
    lose(&mut c, A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_marks = true);
    refused(
        &restore(&c, &["--lose-changes"]),
        "written to the backup store where the orb will be",
    );
    assert_eq!(store.place(&c)["at"]["agent"], A);
    // It is noted, and then the data is no good.
    let good = s.with(|s| {
        s.fail_marks = false;
        let good = s.objects.clone();
        for (_, v) in s.objects.iter_mut().filter(|(n, _)| n.starts_with("data/")) {
            *v = vec![0xAA; v.len()].into();
        }
        good
    });
    let r = restore(&c, &["--lose-changes"]);
    refused(&r, "it did not get to agent-b");
    assert!(store.place(&c)["at"]["store"].is_string());
    s.with(|s| {
        let data = good.into_iter().filter(|(n, _)| n.starts_with("data/"));
        s.objects.extend(data);
    });
    let to_c = c.admin(&["orb", "move", "amp-1", "--to", C]);
    assert_ok(&to_c, "move to another agent");
    assert!(std::fs::read(disk(&c, C)).unwrap() == was, "the same disk");
    let id = c.orb_id("amp-1");
    // A statement whose answer did not come may get there after the next one: no number is used
    // twice, but for one that is sent again.
    let log = s.with(|s| s.log.clone());
    let puts = log.iter().filter_map(|l| l.strip_prefix("PUT records/"));
    let mut names: Vec<&str> = puts.collect();
    names.dedup();
    let number = |n: &&str| n.split(['/', '-']).nth_back(2).map(str::to_owned);
    let rise = names.is_sorted_by(|a, b| number(a) < number(b));
    assert!(names.len() > 2 && rise, "{names:?}");

    use_it(&c, 1);
    used_on(&c, &store, C);
    new_state(&mut c, true);
    store_open(&c);
    rejoin(&mut c, C);
    c.wait_connected(1);
    wait_until(LONG, "agent-c's taken over", || c.orb_rows().len() == 1);
    let there = info(&c)["agent_id"].as_str().map(str::to_owned);
    assert_eq!((c.orb_id("amp-1"), there.as_deref()), (id, Some(C)));
}

/// Puts `kept`, a database from before the orb went to agent-b, back: the store knows better,
/// and nothing is done with the orb, nor said of it there, until agent-b says that it has it.
fn an_older_database(store: &Store, c: &mut Cluster, kept: &[Option<Vec<u8>>]) {
    let why = "which has that it was used on agent-b after that";
    let id = c.orb_id("amp-1");
    used_on(c, store, B);
    c.kill_coordinator();
    c.signal_agent(B, "STOP"); // cut off; its orb runs
    put_db_back(c, kept);
    c.start_coordinator("");
    c.kill_agent(A);
    c.start_agent(A, "");
    c.wait_connected(1);
    store_open(c);
    refused(&c.dispatch("spawn", "amp-1", &[]), why);
    // Longer than it takes to write to the store, or to back an orb up.
    std::thread::sleep(A_WHILE);
    refused(&c.dispatch("spawn", "amp-1", &[]), why);
    assert_eq!(store.place(c)["at"]["agent"], B);
    let locate = c.admin(&["orb", "locate", "amp-1", "--on", A]);
    assert_ne!(locate.code, 0, "{}", locate.stdout);
    c.signal_agent(B, "CONT");
    wait_until(LONG, "the orb to be found", || info(c)["agent_id"] == B);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((runs(c, A, id), runs(c, B, id)), (false, true));
    assert_eq!(c.orb_id("amp-1"), id);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(c);
}

/// The database is from when the orb ran on agent-a.
#[test]
fn an_old_database_and_an_orb_that_ran() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    wait_backup(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-a");
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    change_disk(&disk(&c, A), 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    lose(&mut c, A);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    an_older_database(&store, &mut c, &kept);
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
    lose(&mut c, A);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    an_older_database(&store, &mut c, &kept);
}

/// The database is from when the orb ran on agent-a, which is back; the orb woke on agent-b, the
/// store does not answer, and a job for the orb is there at once.
fn an_old_database_and_a_job_at_once(during: impl FnOnce(&Store)) -> (Cluster, Job) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    c.waits = 2; // 5 s for the agent to connect and the store to be back
    wait_backup(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-a");
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    change_disk(&disk(&c, A), 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    lose(&mut c, A);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    used_on(&c, &store, B);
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
    refused(&job, "which has that it was used on agent-b");
    assert!(!runs(&c, A, c.orb_id("amp-1")));
}

/// It does not wait long for a store that is away. The agent itself does not start a copy.
#[test]
fn a_job_at_the_start_does_not_wait_long() {
    let (c, job) = an_old_database_and_a_job_at_once(|_| {});
    refused(&job, "this agent has only a copy of the orb");
    assert!(!runs(&c, A, c.orb_id("amp-1")));
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    assert!(log.contains("jobs go on without it"), "{log}");
}

/// The store says so, or the agent that the database has it on: the thread starts over.
#[test]
fn an_old_database_and_a_deleted_orb() {
    for ran in [false, true] {
        let store = Store::new("");
        let mut c = asleep(&store, &[A], 3);
        wait_backup(&c);
        if ran {
            assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        }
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

/// Restored on agent-b and used there, and then again from what agent-a still has.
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
    // It does not wake by itself as the store has it, whether all hosts are back or not.
    let restore_it = "`orbd orb restore amp-1";
    refused(&c.dispatch("spawn", "amp-1", &[]), restore_it);
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    refused(&c.dispatch("spawn", "amp-1", &[]), restore_it);
    let flags = ["--old-host-off", "--lose-changes"];
    assert_ok(&restore(&c, &flags), "restore on agent-b");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    used_on(&c, &store, B);
    rejoin(&mut c, A);
    c.wait_connected(2);
    lose(&mut c, B);
    refused(&c.admin(&["orb", "restore", "amp-1"]), "it was used again");
    let again = c.admin(&["orb", "restore", "amp-1", "--lose-changes"]);
    assert_ok(&again, "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-a");
    used_on(&c, &store, A);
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
    // Away, so it keeps its copy.
    c.kill_agent(A);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    assert!(store.place(&c)["at"]["store"].is_string());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    // Before that, a copy elsewhere may be as good as what agent-b has.
    used_on(&c, &store, B);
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

/// While the store is away an orb that runs is not moved, and goes on.
#[test]
fn a_move_without_the_store() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    // Looked at more often, the store may count as back while the orb resumes.
    c.waits = 1;
    c = asleep_in(c, &store, &[A, B], 3, "");
    wait_backup(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let id = c.orb_id("amp-1");
    let s = store.fake.as_ref().unwrap();
    for already in [false, true] {
        s.with(|s| s.fail = Some(503));
        let r = move_to_b(&c, &[]);
        assert_ne!(r.code, 0, "{}", r.stdout);
        if already {
            refused(&r, "orbs move only through the store");
        }
        wait_until(LONG, "it to run", || runs(&c, A, id));
        if already {
            s.with(|s| s.fail = None);
        }
    }
    wait_until(LONG, "the move, once the store is back", || {
        move_to_b(&c, &[]).code == 0
    });
    assert!(runs(&c, B, id) && !runs(&c, A, id));
}

/// A coordinator that has not read the store since its start may have an old database: an orb in
/// the store does not wake, although a host has a copy. One that has read it does not need it for
/// that.
#[test]
fn a_store_that_was_not_read() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 2);
    stored_on(&c, A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    restart(&mut c, "", 0);
    c.wait_connected(1);
    refused(
        &c.dispatch("spawn", "amp-1", &[]),
        "the orb is in the store, which this coordinator has not read",
    );
    s.with(|s| s.fail = None);
    wait_until(LONG, "it to wake, once the store is back", || {
        c.dispatch("spawn", "amp-1", &[]).code == 0
    });
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    s.with(|s| s.fail = Some(503));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "with the store away");
}

/// The store is away, and so is the host with a copy: the thread and `orb show` say so. The orb
/// wakes once the store is back.
#[test]
fn a_wake_while_the_store_is_away() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    restart(&mut c, "", 2);
    store_open(&c);
    c.kill_agent(A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    let why = "it cannot be used now: ";
    wait_until(2 * LONG, "the coordinator to find out", || {
        c.admin(&["orb", "show", "amp-1"]).stdout.contains(why)
    });
    let wake = c.dispatch("spawn", "amp-1", &SOON);
    let told = said(&wake);
    assert_ne!(wake.code, 0, "{told}");
    let why = "deadline exceeded: the orb is in the store, which cannot be used now: ";
    assert!(told.contains(why), "{told}");
    assert!(told.contains("503"), "{told}");
    let copy = "agent-a, which has a copy, is not connected";
    assert!(told.contains(copy), "{told}");
    s.with(|s| s.fail = None);
    wait_until(LONG, "it to wake, once the store is back", || {
        c.dispatch("spawn", "amp-1", &[]).code == 0
    });
}

/// An operator says that the bucket is to be used while it is being opened anyway.
#[test]
fn a_bucket_that_is_being_opened() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 2);
    stored_on(&c, A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_millis(500));
    restart(&mut c, "", 0);
    let j = c.admin_bg(&["orb", "backups", "--use-bucket"]);
    wait_until(LONG, "an answer", || j.is_finished());
    assert_ok(&j.join().unwrap(), "--use-bucket");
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

/// An agent whose hosts restore no memory from the others.
const OTHER_CPU: &str = "runtime:\n  fake:\n    \
     restore_identity: another-cpu\n    disk: { free_gib: 1000, total_gib: 2000 }\n";

/// An orb that an operator sends to another agent: one that sleeps goes on sleeping there, one
/// that runs goes on running, also if Amp wants it meanwhile. What cannot be done is refused, and
/// changes nothing.
#[test]
fn a_move_goes_through_the_store() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B, C], 4);
    c = asleep_in(c, &store, &[A], 6, "");
    // Its log does not decide what is said of the wake.
    c.start_agent(B, "agent::log_lost=return");
    std::fs::write(c.root().join("other-cpu.yaml"), OTHER_CPU).unwrap();
    c.start_agent_with(C, "", &OFF);
    c.wait_connected(3);
    stored_on(&c, A);
    let was = std::fs::read(disk(&c, A)).unwrap();
    let to = |a: &str| c.admin(&["orb", "move", "amp-1", "--to", a]);
    refused(&to(C), "agent-c does without the store");
    refused(&to("agent-x"), "no agent agent-x");
    assert_ok(&c.admin(&["agent", "close", B]), "close");
    refused(&to(B), "agent-b is closed since");
    assert_ok(&c.admin(&["agent", "open", B]), "open");

    let r = to(B);
    assert_ok(&r, "move while it sleeps");
    assert!(r.stdout.contains("where it sleeps"), "{}", r.stdout);
    has_it(&c, B, &was);
    // Both have it, and it wakes where it was sent.
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    assert!(said(&j).contains("the orb woke from memory, with its programs"));
    assert_eq!(info(&c)["agent_id"], B);

    // It runs, and Amp asks for it on its way.
    let mover = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["orb", "move", "amp-1", "--to", A, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_until(LONG, "it to be on its way", || info(&c)["move"]["to"] == A);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn on the way");
    let out = mover.wait_with_output().unwrap();
    let out = format!("{out:?}");
    assert!(out.contains("agent-a, and runs"), "{out}");
    let i = info(&c);
    assert_eq!(
        (&i["agent_id"], &i["state"]),
        (&A.into(), &"running".into())
    );

    // The same without Amp.
    assert_ok(&to(B), "move while it runs");
    let i = info(&c);
    assert_eq!(
        (&i["agent_id"], &i["state"]),
        (&B.into(), &"running".into())
    );
    refused(&to(B), "on agent-b already");
}

/// A move of a running orb that cannot be finished: the orb goes on where it was, also if the
/// coordinator dies as it gives up.
#[test]
fn a_move_that_fails_wakes_the_orb() {
    std::thread::scope(|s| {
        s.spawn(|| move_and_fail(false));
        s.spawn(|| move_and_fail(true));
    });
}

fn move_and_fail(crash: bool) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    if crash {
        restart(&mut c, "coordinator::errand::ended=return", 2);
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_secs(5));
    let mover = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["orb", "move", "amp-1", "--to", B, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_until(LONG, "it to be asleep", || info(&c)["state"] == "asleep");
    c.kill_agent(B);
    let out = format!("{:?}", mover.wait_with_output().unwrap());
    if crash {
        c.wait_coordinator_crash(LONG);
        c.start_coordinator("");
        c.wait_connected(1);
    } else {
        assert!(
            out.contains("agent-b is not connected") && out.contains("is woken"),
            "{out}"
        );
    }
    wait_until(LONG, "it to run again", || info(&c)["state"] == "running");
    assert_eq!(info(&c)["agent_id"], A);
}

/// The host that an orb went to sleep on is away: the orb wakes on another one, with its memory.
/// Once it is stored again, the first host's copy is an old one, and goes when that host is back.
/// Then the same the other way round.
#[test]
fn an_orb_wakes_on_another_host() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    wait_backup(&c);
    let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());
    for (n, (from, to)) in [(A, B), (B, A)].into_iter().enumerate() {
        c.kill_agent(from);
        c.wait_connected(1);
        // As with any host away; the other one has no copy.
        assert_eq!(info(&c)["wake_blockers"], serde_json::json!([]));
        let j = c.dispatch("spawn", "amp-1", &[]);
        assert_ok(&j, "spawn with the orb's host away");
        for says in [
            "fetches the orb from the store",
            "the orb woke from memory, with its programs",
        ] {
            assert!(said(&j).contains(says), "{says}: {}", said(&j));
        }
        assert_eq!(
            (info(&c)["agent_id"].as_str(), c.orb_id("amp-1")),
            (Some(to), id)
        );
        if n == 0 {
            assert!(std::fs::read(disk(&c, to)).unwrap() == was, "the same disk");
        }
        if n == 1 {
            c.start_agent(from, "");
            c.wait_connected(2);
        }
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause where it is");
        wait_backup(&c);
        if n == 0 {
            // The old copy goes all the same if the store takes a while to be read.
            c.kill_coordinator();
            c.start_agent(from, "");
            start_unread(&mut c, &store, 2);
        }
        wait_until(LONG, "the old copy gone, and the new one there", || {
            !has_orb(&c, from, id) && info(&c)["copies_on"] == serde_json::json!([to])
        });
        assert_eq!(info(&c)["stored"], true);
    }
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "nothing left", || {
        !has_orb(&c, A, id) && !has_orb(&c, B, id)
    });
}

/// The coordinator dies as it has written a backup down, and its agent says which copies it has
/// before it hears of that: the coordinator knows of the copy all the same.
#[test]
fn a_backup_whose_agent_was_not_answered() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let copies = |c: &Cluster| info(c)["copies_on"].clone();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    restart(&mut c, "coordinator::backup::saved=return", 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.wait_coordinator_crash(LONG);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hold = Some(String::new()));
    c.start_coordinator("");
    c.wait_connected(1);
    wait_until(LONG, "agent-a's word", || {
        copies(&c) == serde_json::json!([])
    });
    assert_eq!(info(&c)["stored"], true);
    s.with(|s| s.hold = None);
    wait_until(LONG, "the copy", || copies(&c) == serde_json::json!([A]));
}

/// Whatever dies in a wake elsewhere, the job that waits for it gets its orb, with its memory,
/// and nothing is left but that.
#[test]
fn a_wake_elsewhere_and_kills() {
    let agent = [
        "get::during_download",
        "agent::copy::fetched",
        "agent::copy::staged",
        "agent::copy::published",
        "agent::copy::taken",
    ];
    let coordinator = ["coordinator::pull::begun", "coordinator::command_committed"];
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
                    wake_elsewhere_and_kill(p.0, p.1);
                }
            });
        }
    });
}

fn wake_elsewhere_and_kill(at_agent: bool, point: &str) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    wait_backup(&c);
    let (id, was) = (c.orb_id("amp-1"), std::fs::read(disk(&c, A)).unwrap());
    c.kill_agent(A);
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
    let first = c.dispatch_bg("spawn", "amp-1", &[]);
    match at_agent {
        true => {
            c.wait_agent_crash(B, LONG);
            c.start_agent(B, "");
        }
        false => {
            c.wait_coordinator_crash(LONG);
            c.start_coordinator("");
        }
    }
    c.wait_connected(1);
    let j = first.join().unwrap();
    assert_eq!(j.code, 0, "[{point}] {}", said(&j));
    let how = "the orb woke from memory, with its programs";
    assert!(said(&j).contains(how), "[{point}] {}", said(&j));
    assert_eq!(info(&c)["agent_id"], B, "[{point}]");
    let same = std::fs::read(disk(&c, B)).unwrap() == was;
    assert!(same, "[{point}] the same disk");
    assert!(has_orb(&c, B, id), "[{point}]");
    let left = std::fs::read_dir(state_dir(&c, B).join("arriving"));
    assert_eq!(left.map_or(0, |d| d.count()), 0, "[{point}] left behind");
}

/// The coordinator restarts while an agent fetches an orb, and the store takes a while to be read:
/// the fetch goes on after that. No other host starts the orb, without its programs.
#[test]
fn a_fetch_goes_on_once_the_store_is_read() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let agents = [A, B, C];
    let mut c = Cluster::new(&agents, 4);
    c.set_agent_yaml(C, OTHER_CPU);
    let mut c = asleep_in(c, &store, &agents, 2, "");
    wait_backup(&c);
    for agent in [A, B] {
        c.kill_agent(agent);
    }
    // What it has on its disk it says late.
    c.start_agent(B, "agent::session::before_heartbeat=sleep(2000)");
    c.kill_coordinator();
    c.start_coordinator("coordinator::pull::begun=return");
    c.wait_connected(2);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    c.wait_coordinator_crash(LONG);
    start_unread(&mut c, &store, 2);
    let j = job.join().unwrap();
    assert_ok(&j, "spawn");
    let how = "the orb woke from memory, with its programs";
    assert!(said(&j).contains(how), "{}", said(&j));
    assert_eq!(info(&c)["agent_id"], B);
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    assert!(!log.contains("could not fetch an orb"), "{log}");
}

/// If the store cannot be read after a restart, a fetch ends as its job does, and no room is held
/// for it. The agent still tries; that does not count against the next fetch, once the store is
/// back.
#[test]
fn a_fetch_ends_with_its_job() {
    let store = Store::new("");
    let mut c = asleep_in(Cluster::new(&[A, B], 1), &store, &[A, B], 2, "");
    wait_backup(&c);
    c.kill_agent(A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hold = Some("/data/".into()));
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    wait_until(LONG, "the agent to fetch it", || {
        std::fs::read_dir(state_dir(&c, B).join("arriving")).is_ok_and(|d| d.count() > 0)
    });
    std::thread::sleep(Duration::from_secs(1));
    c.kill_coordinator();
    s.with(|s| (s.fail, s.hold) = (Some(503), None));
    c.start_coordinator("");
    c.wait_connected(1);
    refused(&c.dispatch("spawn", "amp-2", &[]), "");
    refused(&job.join().unwrap(), "503");
    wait_until(LONG / 4, "its room", || {
        c.dispatch("spawn", "amp-2", &[]).code == 0
    });
    assert_ok(&c.dispatch("delete", "amp-2", &[]), "delete");
    s.with(|s| s.fail = None);
    store_open(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// A move goes on after a restart of the coordinator, and the orb runs there: what has not been
/// heard yet, of the store or of an agent, is no failure.
#[test]
fn a_move_goes_on_after_a_restart() {
    std::thread::scope(|s| {
        for at in ["stored", "unread", "fetched", "arrived"] {
            s.spawn(move || move_and_restart(at));
        }
    });
}

fn move_and_restart(at: &str) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    match at {
        "fetched" => restart(&mut c, "coordinator::pull::begun=return", 2),
        "arrived" => restart(&mut c, "coordinator::pull::ended=return", 2),
        _ => {}
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let s = store.fake.as_ref().unwrap();
    if at == "stored" || at == "unread" {
        s.with(|s| s.slow_put = Duration::from_secs(1));
    }
    let mut mover = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["orb", "move", "amp-1", "--to", B, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    if at == "stored" {
        wait_until(LONG, "it to be asleep", || info(&c)["state"] == "asleep");
        assert_eq!(info(&c)["stored"], false);
        c.kill_coordinator();
        c.kill_agent(B);
        c.start_coordinator("");
        store_open(&c);
        c.wait_connected(1);
        std::thread::sleep(A_WHILE);
        c.start_agent(B, "");
    } else if at == "unread" {
        wait_until(LONG, "it to be asleep", || info(&c)["state"] == "asleep");
        assert_eq!(info(&c)["stored"], false);
        c.kill_coordinator();
        start_unread(&mut c, &store, 2);
    } else {
        c.wait_coordinator_crash(LONG);
        start_unread(&mut c, &store, 2);
    }
    let _ = mover.wait();
    wait_until(LONG, &format!("[{at}] it to run"), || {
        info(&c)["state"] == "running"
    });
    assert_eq!(info(&c)["agent_id"], B, "[{at}]");
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    assert!(!log.contains("an orb was not moved"), "[{at}] {log}");
}

/// The store accepts requests after a restart, and never answers: an orb that has yet to be stored
/// does not wait for it for long.
#[test]
fn a_move_and_a_silent_store() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = LONG * 10);
    let mut mover = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["orb", "move", "amp-1", "--to", B, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    wait_until(LONG, "it to be asleep", || info(&c)["state"] == "asleep");
    assert_eq!(info(&c)["stored"], false);
    s.with(|s| s.hold = Some(String::new()));
    c.kill_coordinator();
    let _ = mover.wait();
    c.start_coordinator("");
    wait_until(LONG * 3 / 2, "it to run again", || {
        info(&c)["state"] == "running"
    });
    assert_eq!(info(&c)["agent_id"], A);
}

/// The agent that has it by then does not come back: the orb is woken elsewhere, and nobody is
/// told that it was moved.
#[test]
fn a_move_to_an_agent_that_stays_away() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    restart(&mut c, "coordinator::pull::ended=return", 2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ne!(move_to_b(&c, &[]).code, 0);
    c.wait_coordinator_crash(LONG);
    c.kill_agent(B);
    c.start_coordinator("");
    wait_until(LONG * 2, "it to run", || info(&c)["state"] == "running");
    assert_eq!(info(&c)["agent_id"], A);
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    assert!(!log.contains("moved an orb"), "{log}");
}

/// No other host may have what is not in the store: the orb waits for its own.
#[test]
fn an_orb_that_is_not_stored_stays() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 2);
    wait_backup(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    store.fake.as_ref().unwrap().with(|s| s.fail = Some(503));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let id = c.orb_id("amp-1");
    c.kill_agent(A);
    c.wait_connected(1);
    refused(
        &c.dispatch("spawn", "amp-1", &[]),
        "the orb's host agent-a is unavailable",
    );
    assert!(!has_orb(&c, B, id));
    c.start_agent(A, "");
    c.wait_connected(2);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn at home");
    assert!(
        said(&j).contains("the orb woke from memory, with its programs"),
        "{}",
        said(&j)
    );
}

/// Hosts that cannot restore its memory take the orb only if none that can is there.
#[test]
fn memory_decides_which_host() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let agents = [A, B, C];
    let mut c = Cluster::new(&agents, 4);
    c.set_agent_yaml(B, OTHER_CPU);
    let mut c = asleep_in(c, &store, &agents, 2, "");
    wait_backup(&c);
    c.kill_agent(A);
    c.wait_connected(2);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn on agent-c");
    assert!(
        said(&j).contains("the orb woke from memory, with its programs"),
        "{}",
        said(&j)
    );
    assert_eq!(info(&c)["agent_id"], C);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on agent-c");
    wait_backup(&c);
    // For good: one that only restarts is waited for.
    lose(&mut c, C);
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "agent remove");
    c.wait_connected(1);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn on agent-b");
    assert!(said(&j).contains("it boots from its disk"), "{}", said(&j));
    assert!(
        !said(&j).contains("the orb woke from memory, with its programs"),
        "{}",
        said(&j)
    );
    assert_eq!(info(&c)["agent_id"], B);
}

/// The only host that can restore its memory is full: the orb does not lose its programs by
/// itself, and the refusal names the ways out.
#[test]
fn a_full_host_costs_no_programs() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let agents = [A, B, C];
    let mut c = Cluster::new(&agents, 4);
    c.set_agent_yaml(C, OTHER_CPU);
    let mut c = asleep_in(c, &store, &agents, 2, "");
    wait_backup(&c);
    lose(&mut c, A);
    assert_ok(&c.admin(&["agent", "close", C]), "close");
    let full = (2..20).any(|n| c.dispatch("spawn", &format!("amp-{n}"), &[]).code != 0);
    assert!(full, "agent-b takes any number of orbs");
    assert_ok(&c.admin(&["agent", "open", C]), "open");
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(
        &j,
        "pause something there, or wake it elsewhere without its programs",
    );
    let to = |extra: &[&str]| {
        let args = ["orb", "move", "amp-1", "--to", C];
        c.admin(&[args.as_slice(), extra].concat())
    };
    refused(&to(&[]), "Pass --lose-processes");
    let r = to(&["--lose-processes"]);
    assert_ok(&r, "move without its programs");
    assert!(r.stdout.contains("boots from its disk"), "{}", r.stdout);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn there");
}

/// An agent that restarts while it is the only one that can restore an orb's memory is waited
/// for, so that the orb keeps its programs.
#[test]
fn a_host_that_restarts_is_waited_for() {
    let store = Store::new("");
    let agents = [A, B];
    let mut c = Cluster::new(&agents, 4);
    c.set_agent_yaml(B, OTHER_CPU);
    let mut c = asleep_in(c, &store, &agents, 2, "");
    wait_backup(&c);
    c.kill_agent(A);
    c.wait_connected(1);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    std::thread::sleep(A_WHILE);
    assert!(!has_orb(&c, B, c.orb_id("amp-1")), "not fetched");
    c.start_agent(A, "");
    let j = job.join().unwrap();
    assert_ok(&j, "spawn once it is back");
    assert!(
        said(&j).contains("the orb woke from memory, with its programs"),
        "{}",
        said(&j)
    );
    assert_eq!(info(&c)["agent_id"], A);
}

/// A wake that would not be through before its job ends is not begun. An agent takes the next one,
/// runs the orb, and is cut off. The job's deadline passes, and an operator removes the agent: what
/// the orb did there is given up only on the operator's word.
#[test]
fn a_wake_that_was_taken_is_not_undone() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 2);
    stored_on(&c, A);
    // It has 3 s, and needs 4.
    let j = c.dispatch("spawn", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "11000")]);
    refused(&j, "the orb is on agent-a now, but this job has only");
    assert!(!c.fake_orb(A, "amp-1").running);
    c.kill_agent(A);
    c.start_agent(A, "agent::spawn::after_start=return");
    c.wait_connected(2);
    let job = c.dispatch_bg("spawn", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "16000")]);
    c.wait_agent_crash(A, LONG);
    assert!(c.fake_orb(A, "amp-1").running, "it ran there");
    assert_ne!(job.join().unwrap().code, 0);
    let last = |c: &Cluster| {
        let show = c.admin(&["orb", "show", "amp-1", "--json"]);
        let v: serde_json::Value = serde_json::from_str(&show.stdout).unwrap();
        v["commands"][0].clone()
    };
    wait_until(LONG, "its deadline", || last(&c)["status"] == "unknown");
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "remove");
    wait_until(LONG, "its end", || last(&c)["status"] == "terminal");
    assert_eq!(info(&c)["agent_id"], A);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0, "not as it was");
    refused(&restore(&c, &[]), "--lose-changes");
    assert_ok(&restore(&c, &["--lose-changes"]), "the operator's word");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(info(&c)["agent_id"], B);
}

/// The agent with the copy got another VMM, and dropped the memory: the orb wakes on one that can
/// restore it.
#[test]
fn a_copy_whose_host_cannot_restore_it_any_more() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 2);
    stored_on(&c, A);
    c.kill_agent(A);
    c.lose_checkpoints(A, "amp-1");
    c.set_agent_yaml(A, OTHER_CPU);
    c.start_agent(A, "");
    c.wait_connected(2);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    let how = "the orb woke from memory, with its programs";
    assert!(said(&j).contains(how), "{}", said(&j));
    assert_eq!(info(&c)["agent_id"], B);
}

/// A copy without memory, from a move that an operator took back, does not win over the agent
/// with the memory, which only restarts. One that the operator chose for good does.
#[test]
fn a_copy_without_memory() {
    const C: &str = "agent-c";
    for back in [true, false] {
        let store = Store::new("");
        let agents = [A, C];
        let mut c = Cluster::new(&agents, 4);
        c.set_agent_yaml(C, OTHER_CPU);
        let mut c = asleep_in(c, &store, &agents, 2, "");
        stored_on(&c, A);
        let to = |c: &Cluster, h: &str, extra: &[&str]| {
            let args = ["orb", "move", "amp-1", "--to", h];
            assert_ok(&c.admin(&[args.as_slice(), extra].concat()), "move");
        };
        to(&c, C, &["--lose-processes"]);
        assert_eq!(info(&c)["sent_to"], C);
        let list = c.admin(&["orb", "list"]).stdout;
        assert!(list.contains("the store, for agent-c"), "{list}");
        if !back {
            let j = c.dispatch("spawn", "amp-1", &[]);
            assert_ok(&j, "spawn where it was sent");
            assert_eq!(info(&c)["agent_id"], C);
            assert!(said(&j).contains("boots from its disk"), "{}", said(&j));
            continue;
        }
        to(&c, A, &[]);
        c.kill_agent(A);
        c.wait_connected(1);
        let job = c.dispatch_bg("spawn", "amp-1", &[]);
        std::thread::sleep(A_WHILE);
        c.start_agent(A, "");
        let j = job.join().unwrap();
        assert_ok(&j, "spawn");
        assert_eq!(info(&c)["agent_id"], A);
        let how = "the orb woke from memory, with its programs";
        assert!(said(&j).contains(how), "{}", said(&j));
    }
}

/// The whole bucket of a coordinator with one orb, asleep, and the key to it.
fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/backup/stored-1")
}

fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        match p.is_dir() {
            true => out.extend(files_below(&p)),
            false => out.push(p),
        }
    }
    out
}

/// The disk of the orb in [`fixture`].
fn small_disk(path: &Path) {
    let f = std::fs::File::create(path).unwrap();
    f.set_len(DISK).unwrap();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let part: Vec<u8> = std::iter::from_fn(|| {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        Some((x >> 56) as u8)
    })
    .take(20_000)
    .collect();
    f.write_all_at(&part, 5 * MIB + 100).unwrap();
    f.write_all_at(SECRET, DISK - SECRET.len() as u64).unwrap();
}

/// What is in stores has to stay readable, as it may be the only copy of an orb. A build that
/// stores in another way reads this too, and gets a fixture of its own beside it, made by
/// [`make_the_fixture`].
#[test]
fn what_earlier_builds_stored_is_readable() {
    let store = Store::new("");
    let bucket = fixture().join("bucket");
    let s = store.fake.as_ref().unwrap();
    for f in files_below(&bucket) {
        let name = f.strip_prefix(&bucket).unwrap().to_str().unwrap();
        let body = std::fs::read(&f).unwrap();
        s.with(|s| s.objects.insert(name.to_owned(), body.into()));
    }
    let mut c = Cluster::new(&[B], 4);
    store.configure(&c, "");
    let state = c.root().join("coordinator");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::copy(fixture().join("backup.key"), state.join("backup.key")).unwrap();
    c.start_coordinator("");
    c.start_agent(B, "");
    c.wait_connected(1);
    store_open(&c);
    let r = restore(&c, &["--old-host-off", "--lose-changes"]);
    assert_ok(&r, "restore");
    let want = c.root().join("want");
    small_disk(&want);
    has_it(&c, B, &std::fs::read(want).unwrap());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// Writes [`fixture`], of the format that this build stores.
#[test]
#[ignore = "makes a fixture"]
fn make_the_fixture() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A], 4);
    store.configure(&c, "");
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    begin(&c);
    store_open(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    small_disk(&disk(&c, A));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    c.kill_coordinator();
    let s = store.fake.as_ref().unwrap();
    for (name, body) in s.with(|s| s.objects.clone()) {
        let to = fixture().join("bucket").join(name);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(to, body).unwrap();
    }
    let key = c.root().join("coordinator/backup.key");
    std::fs::copy(key, fixture().join("backup.key")).unwrap();
}

const AGAIN: &str = "coordinator::freeing::again=return(2)";

/// After its time a host's copy goes, and the store has the only one. One that a host fetched
/// stays until it was of use, however short that time is.
#[test]
fn a_copy_goes_after_a_while() {
    let store = Store::new("");
    let mut c = asleep_with(&store, &[A, B], 6, "  keep_copy_secs: 0\n");
    let was = std::fs::read(disk(&c, A)).unwrap();
    let id = c.orb_id("amp-1");
    let gone = |c: &Cluster| {
        wait_until(LONG, "no copy to be left", || {
            let i = info(c);
            i["stored"] == true
                && i["copies_on"] == serde_json::json!([])
                && !has_orb(c, A, id)
                && !has_orb(c, B, id)
        });
    };
    gone(&c);
    store.check(&c);
    let to = c.admin(&["orb", "move", "amp-1", "--to", B]);
    assert_ok(&to, "sent to agent-b while it sleeps");
    std::thread::sleep(A_WHILE);
    assert_eq!(info(&c)["copies_on"], serde_json::json!([B]));
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    assert!(!said(&j).contains("fetches the orb"), "{}", said(&j));
    assert_eq!(info(&c)["agent_id"], B);
    assert!(std::fs::read(disk(&c, B)).unwrap() == was, "the same disk");
    // The same for one that is fetched for a wake; its agent is stopped at the worst time.
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.kill_agent(B);
    c.start_agent(B, "agent::copy::given_up=return");
    c.wait_agent_crash(B, LONG);
    c.start_agent(B, "");
    c.wait_connected(2);
    gone(&c);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn from the store alone");
    assert!(said(&j).contains("the orb woke from memory, with its programs"));
}

/// The store lacks something of the orb, or does not answer: the host's copy stays past its time,
/// and status says so. The orb still wakes from it.
#[test]
fn a_copy_stays_if_the_store_has_less() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 6);
    stored_on(&c, A);
    let s = store.fake.as_ref().unwrap();
    // It would be stored again at once.
    s.with(|s| s.fail_data = true);
    let lost = store.names("data/").pop().unwrap();
    let was = s.with(|s| s.objects.remove(&lost)).unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{yaml}  keep_copy_secs: 0\n")).unwrap();
    restart(&mut c, AGAIN, 1);
    let status = |c: &Cluster| c.admin(&["status"]).stdout;
    let says = "copies of orbs stay on their hosts";
    wait_until(LONG, "status to say so", || status(&c).contains(says));
    s.with(|s| s.fail = Some(503));
    std::thread::sleep(Duration::from_secs(4));
    assert!(status(&c).contains(says), "{}", status(&c));
    assert!(has_orb(&c, A, c.orb_id("amp-1")));
    s.with(|s| {
        s.objects.insert(lost, was);
        (s.fail, s.fail_data) = (None, false);
    });
    wait_until(LONG, "the copy to go once the store has all", || {
        info(&c)["stored"] == true && !has_orb(&c, A, c.orb_id("amp-1"))
    });
    wait_until(LONG, "nothing more to say", || !status(&c).contains(says));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// Many wakes at once are fetched two at a time, and those that wait say so. What falls asleep
/// meanwhile is stored after them.
#[test]
fn fetches_go_before_uploads() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 6);
    c.waits = 2; // an upload gives way for five of the slow requests below
    c = asleep_in(c, &store, &[A, B], 6, "");
    let orbs = ["amp-1", "amp-2", "amp-3"];
    for orb in &orbs[1..] {
        assert_ok(&c.dispatch("spawn", orb, &[]), "spawn");
        let agent = info_of(&c, orb)["agent_id"].as_str().unwrap().to_owned();
        make_disk(&payload_file(&state_dir(&c, &agent), c.orb_id(orb)), 6);
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    wait_until(LONG, "all stored", || {
        orbs.iter().all(|o| info_of(&c, o)["stored"] == true)
    });
    for a in [A, B] {
        c.kill_agent(a);
    }
    c.start_agent("agent-c", "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-4", &[]), "a new orb");
    make_disk(
        &payload_file(&state_dir(&c, "agent-c"), c.orb_id("amp-4")),
        6,
    );
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_get = Duration::from_secs(1));
    let from = s.with(|s| s.log.len());
    let jobs = orbs.map(|o| c.dispatch_bg("spawn", o, &[]));
    let fetched = |log: &[String]| -> BTreeSet<String> {
        let names = log.iter().filter_map(|l| l.strip_prefix("GET data/"));
        names
            .map(|n| n.split('/').next().unwrap().to_owned())
            .collect()
    };
    let mut first = BTreeSet::new();
    wait_until(LONG, "two fetches", || {
        first = s.with(|s| fetched(&s.log[from..]));
        first.len() == 2
    });
    assert_ok(&c.dispatch("pause", "amp-4", &[]), "pause");
    let mut waited = 0;
    for j in jobs {
        let j = j.join().unwrap();
        assert_ok(&j, "spawn");
        waited += said(&j).contains("after 2 others") as u32;
    }
    assert_eq!(waited, 1);
    wait_until(LONG, "amp-4 stored", || {
        info_of(&c, "amp-4")["stored"] == true
    });
    let (its, log) = (c.orb_id("amp-4").to_string(), s.with(|s| s.log.clone()));
    let put = |l: &String| l.starts_with("PUT data/") && l.contains(&its);
    let put = from + log[from..].iter().position(put).unwrap();
    // The third may have begun by then.
    assert!(first.is_disjoint(&fetched(&log[put..])), "{log:?}");
}

/// Where a test may put what counts as `amp-1`'s files on `agent`.
fn other_file(c: &Cluster, agent: &str) -> PathBuf {
    let id = c.orb_id("amp-1").to_string();
    let dir = state_dir(c, agent).join("orbs").join(id);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("file")
}

/// A host that has files of an orb, and nobody knows why, deletes them only for a copy from the
/// store, and once that has shown that it has all of the orb.
#[test]
fn files_go_for_what_the_store_has() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let file = other_file(&c, B);
    std::fs::write(&file, "older").unwrap();
    c.kill_agent(B);
    c.start_agent(B, "");
    c.wait_connected(2);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_data = true);
    let lost = store.names("data/").pop().unwrap();
    let was = s.with(|s| s.objects.remove(&lost)).unwrap();
    let to = || c.admin(&["orb", "move", "amp-1", "--to", B]);
    let j = to();
    assert_ne!(j.code, 0, "{}", said(&j));
    assert!(file.exists(), "{}", said(&j));
    s.with(|s| {
        s.objects.insert(lost, was);
        s.fail_data = false;
    });
    wait_until(LONG, "the orb on agent-b", || to().code == 0);
    assert!(!file.exists());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// It has to be fetched wherever it goes, so it goes where it runs best; at home it need not be.
#[test]
fn a_stored_orb_wakes_on_the_less_busy_of_other_hosts() {
    let store = Store::new("");
    let all = [A, B, "agent-c"];
    let mut c = Cluster::new(&all, 4);
    for (id, busy) in all.into_iter().zip([95, 90, 10]) {
        c.set_agent_yaml(id, &with_load(16, busy));
    }
    let mut c = asleep_in(c, &store, &all, 6, "");
    wait_backup(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn at home");
    assert_eq!(info(&c)["agent_id"], A);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    c.kill_agent(A);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn elsewhere");
    assert_eq!(info(&c)["agent_id"], "agent-c");
}

/// Copies count as free space: a new orb that needs it gets it, if the store shows that it has all
/// of theirs; else the orb is refused, and no copy goes. Needs util-linux's `fallocate`.
#[test]
#[cfg(target_os = "linux")]
fn copies_make_room() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A], 4);
    c.agent_env
        .push(("ORBD_CAPACITY_DISK_GIB".into(), "9".into()));
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    make_disk(&disk(&c, A), 6);
    let file = other_file(&c, A);
    // Blocks that hold nothing.
    let mut large = std::process::Command::new("fallocate");
    large.args(["-l", "6500MiB"]).arg(&file);
    assert!(large.status().unwrap().success());
    c.kill_agent(A);
    c.start_agent(A, "");
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    refused(&c.dispatch("spawn", "amp-2", &[]), "disk");
    c.kill_coordinator();
    store.configure(&c, "");
    c.start_coordinator(AGAIN);
    c.wait_connected(1);
    begin(&c);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    refused(&c.dispatch("spawn", "amp-2", &[]), "disk");
    assert!(has_orb(&c, A, id));
    // Nor is it waited for longer than for the store.
    c.kill_coordinator();
    c.start_coordinator(AGAIN);
    c.wait_connected(1);
    let began = Instant::now();
    refused(&c.dispatch("spawn", "amp-2", &[]), "disk");
    assert!(began.elapsed() < LONG / 2, "{:?}", began.elapsed());
    s.with(|s| s.fail = None);
    wait_until(LONG, "a new orb", || {
        c.dispatch("spawn", "amp-2", &[]).code == 0
    });
    assert!(!has_orb(&c, A, id) && !file.exists());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "from the store");
}

const OFF: [(&str, &str); 1] = [("ORBD_STORE", "off")];

/// The agent knows it too, which it hears a moment later: before that, it would start the orb.
fn stored_on(c: &Cluster, agent: &str) {
    let db = rusqlite::Connection::open(state_dir(c, agent).join("agent.sqlite")).unwrap();
    db.busy_timeout(LONG).unwrap();
    wait_until(LONG, "the orb to be stored, with a copy", || {
        let i = info(c);
        let id = i["orb_id"].as_str().unwrap_or_default();
        let sql = "SELECT COUNT(*) FROM copies WHERE orb_id = ?1";
        let knows = || db.query_row(sql, [id], |r| r.get::<_, u32>(0)).unwrap() == 1;
        i["stored"] == true && i["copies_on"] == serde_json::json!([agent]) && knows()
    });
}

/// Orbs of an agent that does without the store sleep and wake there as if there were none,
/// and that is no fault. Once it is switched on, they are stored.
#[test]
fn an_agent_without_the_store() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    store.configure(&c, "");
    c.start_coordinator("");
    c.start_agent_with(B, "", &OFF);
    c.wait_connected(1);
    begin(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb goes there");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    std::thread::sleep(A_WHILE);
    let i = info(&c);
    assert_eq!((&i["agent_id"], &i["stored"]), (&B.into(), &false.into()));
    assert_eq!(i["no_backup"], serde_json::Value::Null, "{i}");
    let why = "switched off there (ORBD_STORE=off)";
    let list = c.admin(&["agent", "list"]).stdout;
    assert!(list.contains(why), "{list}");
    let status = c.admin(&["status", "--json"]);
    assert_eq!(status.code, 0, "{}", status.stdout);
    let v: serde_json::Value = serde_json::from_str(&status.stdout).unwrap();
    let kinds: Vec<_> = v["problems"].as_array().unwrap().iter().collect();
    assert!(
        kinds
            .iter()
            .any(|p| p["kind"] == "agent_without_store" && p["severity"] == "info"),
        "{kinds:?}"
    );
    assert!(!kinds.iter().any(|p| p["kind"] == "not_backed_up"));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "it wakes there");
    assert_eq!(info(&c)["agent_id"], B);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert!(store.fake.as_ref().unwrap().names("data/").is_empty());

    c.start_agent(A, "");
    c.wait_connected(2);
    let j = c.admin(&["orb", "move", "amp-1", "--to", A]);
    refused(&j, "stays on agent-b, which does without the store");
    refused(&j, why);
    refused(&j, "Change Orb");
    let j = c.admin(&["agent", "drain", B]);
    refused(&j, "agent-b is not empty");
    let stays = "amp-1: agent-b does not use the store: ";
    assert!(j.stdout.contains(stays), "{}", j.stdout);
    assert_ok(&c.admin(&["agent", "open", B]), "open");

    // Away: the orb is there, and nowhere else.
    c.kill_agent(B);
    c.wait_connected(1);
    refused(
        &c.dispatch("spawn", "amp-1", &[]),
        "the orb's host agent-b is unavailable",
    );

    make_disk(&disk(&c, B), 2);
    c.start_agent(B, "");
    c.wait_connected(2);
    stored_on(&c, B);
}

/// A stored orb goes to no agent that does without the store, unless that has a copy from
/// before and nobody else can take the orb.
#[test]
fn a_stored_orb_avoids_agents_without_the_store() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B, C], 4);
    c = asleep_in(c, &store, &[A], 2, "");
    stored_on(&c, A);
    let id = c.orb_id("amp-1");

    // Switched off with a copy of a stored orb: another agent takes that.
    c.kill_agent(A);
    c.start_agent_with(A, "", &OFF);
    c.start_agent(B, "");
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn elsewhere");
    assert_eq!(info(&c)["agent_id"], B);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, B);
    wait_until(LONG, "the old copy to go", || !has_orb(&c, A, id));

    // Its only copy is on an agent that is gone, and the only other one does without.
    lose(&mut c, B);
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(&j, "no agent is there that can fetch it");
    assert!(!has_orb(&c, A, id));
    c.start_agent(C, "");
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on the third");
    assert_eq!(info(&c)["agent_id"], C);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, C);

    // Nobody else is there: better on the agent that has it than not at all.
    lose(&mut c, A);
    c.kill_agent(C);
    c.start_agent_with(C, "", &OFF);
    c.wait_connected(1);
    assert_ok(
        &c.dispatch("spawn", "amp-1", &[]),
        "spawn where the copy is",
    );
    assert_eq!(info(&c)["agent_id"], C);
}

/// A stored orb keeps to its pool, goes to no closed agent, and wakes on a closed one that has it
/// only if no open one can take it.
#[test]
fn a_stored_orb_heeds_pools_and_closed_agents() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B, C], 4);
    c = asleep_in(c, &store, &[A], 2, "");
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let on = |c: &Cluster| info(c)["agent_id"].as_str().unwrap().to_owned();

    // The only open agent is in another pool: better the closed one that has the orb.
    c.start_agent_with(B, "", &[("ORBD_POOL", "spot")]);
    c.wait_connected(2);
    assert_ok(&c.admin(&["agent", "close", A]), "close");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn where it is");
    assert_eq!(on(&c), A);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);

    // An open one in its pool comes first, though it has to fetch the orb.
    c.start_agent(C, "");
    c.wait_connected(3);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on the open one");
    assert_eq!(on(&c), C);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, C);

    // Its agent is gone, and the others are not for it.
    lose(&mut c, C);
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(&j, "agent-a is closed since ");
    assert!(!has_orb(&c, B, id));
    assert_ok(&c.admin(&["agent", "open", A]), "open");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(on(&c), A);
}

/// A stored orb whose own pool is full wakes in the pool that this overflows into: with its
/// programs if they can be restored there, else from its files. After its next sleep it wakes in
/// its own again. If the agent that it slept on is away, it does not wait for it there if the other
/// pool keeps its programs.
#[test]
fn a_stored_orb_overflows_into_another_pool_and_comes_back() {
    for same_cpu in [true, false] {
        let store = Store::new("");
        let mut c = Cluster::new(&[A, B], 2);
        c.overflow_into("spot");
        c.pools.insert(B.into(), "spot".into());
        if !same_cpu {
            c.set_agent_yaml(B, OTHER_CPU);
        }
        let mut c = asleep_in(c, &store, &[A, B], 2, "");
        stored_on(&c, A);
        let restores = "the orb woke from memory, with its programs";
        let wake = |c: &Cluster, at: &str, with_programs: bool| {
            // Its work ends after 12 s: an agent that is away is waited for longer.
            let j = c.dispatch("spawn", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "20000")]);
            assert_ok(&j, at);
            let i = info_of(c, "amp-1");
            assert_eq!(
                (&i["agent_id"], &i["overflow_agent"]),
                (&at.into(), &(at == B).into())
            );
            assert_eq!(said(&j).contains(restores), with_programs, "{}", said(&j));
            assert_eq!(said(&j).contains("boots from its disk"), !with_programs);
            said(&j)
        };
        let sleep = |c: &Cluster| {
            assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
            wait_until(LONG, "stored", || info_of(c, "amp-1")["stored"] == true);
        };
        if !same_cpu {
            // Better a closed agent that has it than to lose its programs.
            assert_ok(&c.admin(&["agent", "close", A]), "close");
            wake(&c, A, true);
            sleep(&c);
            assert_ok(&c.admin(&["agent", "open", A]), "open");
        }
        assert_ok(&c.admin(&["agent", "close", B]), "close");
        for orb in ["amp-2", "amp-3"] {
            assert_ok(&c.dispatch("spawn", orb, &[]), orb);
        }
        assert_ne!(info_of(&c, "amp-1")["wake_blockers"], serde_json::json!([]));
        assert_ok(&c.admin(&["agent", "open", B]), "open");
        assert_eq!(info_of(&c, "amp-1")["wake_blockers"], serde_json::json!([]));
        let why = wake(&c, B, same_cpu);
        assert!(
            why.contains("the orb goes to agent-b of pool spot, as no agent of"),
            "{why}"
        );
        sleep(&c);
        // Its own pool is still full: where it slept, and nothing is fetched.
        wake(&c, B, true);
        sleep(&c);
        assert_ok(&c.dispatch("delete", "amp-2", &[]), "delete");
        wake(&c, A, same_cpu);
        if same_cpu {
            sleep(&c);
            stored_on(&c, A);
            c.kill_agent(A);
            wake(&c, B, true);
        }
    }
}

/// Of pool `spot` an agent keeps room to wake the largest orb of its own, asleep there or in the
/// store, when it is to fetch one from another pool. One that slept there may wake, and one that
/// an operator sends may come.
#[test]
fn an_overflow_leaves_room_for_the_pools_own_orbs() {
    const SPOT: [(&str, &str); 1] = [("ORB_TYPE", "fake-4vcpu-4gb")];
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    c.serve_orb_types("    pool: spot\n");
    c.overflow_into("spot");
    c.pools.insert(B.into(), "spot".into());
    let c = asleep_in(c, &store, &[A, B], 2, "");
    stored_on(&c, A);
    assert_ok(&c.admin(&["agent", "close", A]), "close");
    let at = |orb: &str| info_of(&c, orb)["agent_id"].clone();
    // B has room for 8 vCPUs: 4 of `own` and 2 of `more`, and none for amp-1 besides `own`.
    for orb in ["own", "more"] {
        assert_ok(&c.dispatch("spawn", orb, &SPOT), orb);
    }
    assert_ok(&c.dispatch("pause", "own", &[]), "pause");
    let kept = "with room kept to wake an orb of its own pool";
    assert_ok(&c.admin(&["agent", "open", A]), "open");
    let full = |n: u32| {
        for i in 0..n {
            let orb = format!("amp-{}", i + 2);
            assert_ok(&c.dispatch("spawn", &orb, &[]), &orb);
            assert_eq!(at(&orb), A);
        }
    };
    full(4);
    refused(&c.dispatch("spawn", "amp-1", &[]), kept);
    assert_ok(&c.dispatch("pause", "more", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "one of them may wake");
    assert_eq!(at("amp-1"), B);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_until(LONG, "stored", || info_of(&c, "amp-1")["stored"] == true);
    assert_ok(&c.dispatch("spawn", "own", &SPOT), "own");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "again");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_until(LONG, "stored", || info_of(&c, "amp-1")["stored"] == true);
    refused(&c.dispatch("spawn", "amp-6", &[]), kept);
    make_disk(&payload_file(&state_dir(&c, A), c.orb_id("amp-2")), 2);
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
    wait_until(LONG, "stored", || info_of(&c, "amp-2")["stored"] == true);
    let to_b = ["orb", "move", "amp-2", "--to", B, "--change-pool"];
    assert_ok(&c.admin(&to_b), "move");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "sent there");
    assert_eq!(at("amp-2"), B);
}

/// The agent that fetches an orb dies. A closed one has it, with its programs: it wakes there, as
/// it would have if the other had never been.
#[test]
fn a_closed_copy_does_for_a_fetch_that_died() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    c.waits = 10;
    let mut c = asleep_in(c, &store, &[A, B], 2, "");
    stored_on(&c, A);
    assert_ok(&c.admin(&["agent", "close", A]), "close");
    c.kill_agent(B);
    c.start_agent(B, "agent::copy::fetched=return");
    c.wait_connected(2);
    let t = Instant::now();
    woke_with_its_programs(&c, &c.dispatch("spawn", "amp-1", &[]), A);
    // 15 s for the other to come back; after 90 s it is given up in any case.
    assert!(t.elapsed() < Duration::from_secs(70), "{:?}", t.elapsed());
}

/// amp-1 ran on A, of the pool that its own overflows into. Its own has C, which cannot restore
/// what slept there: A may always wake it.
fn on_overflow(agents: &[&str]) -> Cluster {
    let mut c = Cluster::new(agents, 4);
    c.overflow_into("spot");
    for a in [A, B] {
        c.pools.insert(a.into(), "spot".into());
    }
    c.set_agent_yaml(C, OTHER_CPU);
    c
}

/// Its move within that pool, which is no change of pool, fails: it goes on where it was.
#[test]
fn a_failed_move_in_the_overflow_pool() {
    let store = Store::new("");
    let mut c = asleep_in(on_overflow(&[A, B, C]), &store, &[A, B, C], 2, "");
    stored_on(&c, A);
    for agent in [B, C] {
        assert_ok(&c.admin(&["agent", "close", agent]), "close");
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(info(&c)["agent_id"], A);
    for agent in [B, C] {
        assert_ok(&c.admin(&["agent", "open", agent]), "open");
    }
    c.kill_agent(B);
    c.start_agent(B, "agent::copy::fetched=return");
    c.wait_connected(3);
    let to_b = c.admin_bg(&["orb", "move", "amp-1", "--to", B]);
    c.wait_agent_crash(B, LONG);
    assert_ne!(to_b.join().unwrap().code, 0);
    wait_until(LONG, "it to run", || info(&c)["state"] == "running");
    assert_eq!(info(&c)["agent_id"], A);
}

/// Agents of pool `default`, and C, which it overflows into and which cannot restore their orbs'
/// memory. The coordinator has yet to start.
fn with_another_cpu_beside(agents: &[&str], orbs: u64) -> Cluster {
    let mut c = Cluster::new(agents, orbs);
    c.overflow_into("spot");
    c.pools.insert(C.into(), "spot".into());
    c.set_agent_yaml(C, OTHER_CPU);
    c
}
const C: &str = "agent-c";

#[track_caller]
fn woke_with_its_programs(c: &Cluster, j: &Job, at: &str) {
    assert_ok(j, "wake");
    assert_eq!(info_of(c, "amp-1")["agent_id"], at, "{}", said(j));
    let how = "the orb woke from memory, with its programs";
    assert!(said(j).contains(how), "{}", said(j));
}

/// The other agent of its own pool is full, and its own restarts, or stops for that: it is waited
/// for.
#[test]
fn an_orb_waits_for_its_programs_rather_than_overflow() {
    let store = Store::new("");
    let agents = [A, B, C];
    let c = with_another_cpu_beside(&agents, 2);
    let mut c = asleep_in(c, &store, &agents, 2, "");
    stored_on(&c, A);
    assert_ok(&c.admin(&["agent", "close", A]), "close");
    for orb in ["amp-2", "amp-3"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    assert_ok(&c.admin(&["agent", "open", A]), "open");

    // Also if it is closed, as it has the orb. Not back in time, the job says what it waited for.
    assert_ok(&c.admin(&["agent", "close", A]), "close");
    c.kill_agent(A);
    c.wait_connected(2);
    let why =
        "deadline exceeded: the orb waited for agent-a, which can restore its memory and is away";
    refused(&c.dispatch("spawn", "amp-1", &SOON), why);
    c.start_agent(A, "fake::checkpoint_and_stop::delay=return(6000)");
    c.wait_connected(3);
    woke_with_its_programs(&c, &c.dispatch("spawn", "amp-1", &[]), A);
    assert_ok(&c.admin(&["agent", "open", A]), "open");

    // It stops, is away, and comes back.
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    assert_ok(&c.dispatch("spawn", "amp-4", &[]), "amp-4");
    assert_eq!(info_of(&c, "amp-4")["agent_id"], A);
    c.signal_agent(A, "TERM");
    std::thread::sleep(Duration::from_secs(2));
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    std::thread::sleep(Duration::from_secs(1));
    assert!(c.agent_runs(A), "it saves amp-4");
    wait_until(LONG, "the agent to stop", || !c.agent_runs(A));
    std::thread::sleep(Duration::from_secs(1));
    c.start_agent(A, "");
    woke_with_its_programs(&c, &job.join().unwrap(), A);
}

/// The network of the agent that fetches an orb drops out for longer than another would wait:
/// it stays that agent's. No other takes the orb, without its programs. Nor if the agent is back
/// just as the coordinator looks for another.
#[test]
fn a_fetch_outlives_a_network_that_drops_out() {
    std::thread::scope(|s| {
        s.spawn(|| fetch_and_drop_out(""));
        s.spawn(|| fetch_and_drop_out("coordinator::pull::gone=1*sleep(10000)"));
    });
}

fn fetch_and_drop_out(failpoints: &str) {
    let store = Store::new("");
    let c = with_another_cpu_beside(&[A, C], 2);
    let mut c = asleep_in(c, &store, &[A, C], 20, "");
    stored_on(&c, A);
    // About 2 MiB/s: 10 s.
    c.start_agent_with(B, "", &[("ORBD_STORE_DOWNLOAD_MBIT", "17")]);
    restart(&mut c, failpoints, 3);
    lose(&mut c, A);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    let arriving = state_dir(&c, B).join("arriving");
    wait_until(LONG, "the fetch to begin", || {
        std::fs::read_dir(&arriving).is_ok_and(|d| d.count() > 0)
    });
    c.signal_agent(B, "STOP");
    // In its first 12 s the coordinator waits for everyone.
    std::thread::sleep(Duration::from_secs(16));
    c.signal_agent(B, "CONT");
    woke_with_its_programs(&c, &job.join().unwrap(), B);
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    let begun = log
        .matches("an agent fetches an orb from the store")
        .count();
    assert_eq!(begun, 1, "{log}");
}

/// The overflow pool fetched an orb to start it without its programs, too late for the job. The
/// next one starts it in its own pool, which has room by now.
#[test]
fn a_copy_in_the_overflow_pool_is_no_reason_to_lose_programs() {
    let store = Store::new("");
    let c = with_another_cpu_beside(&[A], 1);
    let mut c = asleep_in(c, &store, &[A], 20, "  keep_copy_secs: 0\n");
    wait_until(LONG, "no copy to be left", || {
        let i = info(&c);
        i["stored"] == true && i["copies_on"] == serde_json::json!([])
    });
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "amp-2");
    c.start_agent_with(C, "", &[("ORBD_STORE_DOWNLOAD_MBIT", "17")]);
    c.wait_connected(2);
    // The fetch takes 10 s.
    let why = "deadline exceeded: agent-c still fetches the orb from the store";
    refused(&c.dispatch("spawn", "amp-1", &SOON), why);
    wait_until(LONG, "the fetch to end, which goes on", || {
        info_of(&c, "amp-1")["copies_on"] == serde_json::json!([C])
    });
    assert_ok(&c.dispatch("delete", "amp-2", &[]), "delete");
    woke_with_its_programs(&c, &c.dispatch("spawn", "amp-1", &[]), A);
}

/// An agent without the store takes new orbs that overflow, and none from the store.
#[test]
fn an_overflow_pool_without_the_store_takes_only_new_orbs() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A], 1);
    c.overflow_into("spot");
    c.pools.insert(B.into(), "spot".into());
    let mut c = asleep_in(c, &store, &[A], 2, "");
    stored_on(&c, A);
    c.start_agent_with(
        B,
        "",
        &[("ORBD_STORE", "off"), ("ORBD_CAPACITY_VCPUS", "8")],
    );
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "amp-2");
    assert_ne!(info_of(&c, "amp-1")["wake_blockers"], serde_json::json!([]));
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "amp-3");
    assert_eq!(info_of(&c, "amp-3")["agent_id"], B);
}

/// The store's data is all there, only not for an agent that cannot get at it. Two wakes went there;
/// one on another agent is none of their business, and then that one takes them, too.
#[test]
fn an_agent_cut_off_from_the_store_holds_up_no_others() {
    const C: &str = "agent-c";
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 2);
    let orbs = ["amp-1", "amp-2", "amp-3"];
    for orb in &orbs[1..] {
        assert_ok(&c.dispatch("spawn", orb, &[]), "spawn");
        make_disk(&payload_file(&state_dir(&c, A), c.orb_id(orb)), 2);
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    wait_until(LONG, "all stored", || {
        orbs.iter().all(|o| info_of(&c, o)["stored"] == true)
    });
    lose(&mut c, A);
    let cut = [
        ("HTTP_PROXY", "http://127.0.0.1:1"),
        ("http_proxy", "http://127.0.0.1:1"),
    ];
    c.start_agent_with_env(B, &cut);
    c.wait_connected(1);
    let budget = [("ORBD_DISPATCH_BUDGET_MS", "170000")];
    let jobs = ["amp-1", "amp-2"].map(|o| c.dispatch_bg("spawn", o, &budget));
    std::thread::sleep(A_WHILE);
    c.start_agent(C, "");
    c.wait_connected(2);
    assert_ok(&c.admin(&["agent", "close", B]), "close");
    let began = Instant::now();
    assert_ok(&c.dispatch("spawn", "amp-3", &budget), "spawn on agent-c");
    assert!(began.elapsed() < Duration::from_secs(30));
    for (j, orb) in jobs.into_iter().zip(orbs) {
        let j = j.join().unwrap();
        assert_ok(&j, "spawn");
        let why = "it got nothing from the store for";
        assert!(said(&j).contains(why), "{}", said(&j));
        assert_eq!(info_of(&c, orb)["agent_id"], C);
    }
}

/// The agent took the wake and ran the orb, but the word that it did was lost with the connection.
/// Then the agent is removed: only an operator gives up what the orb did.
#[test]
fn a_wake_that_was_taken_without_a_word() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 2);
    stored_on(&c, A);
    c.kill_agent(A);
    c.start_agent(A, "agent::accepted_committed=return");
    c.wait_connected(2);
    let job = c.dispatch_bg("spawn", "amp-1", &SOON);
    c.wait_agent_crash(A, LONG);
    c.kill_coordinator();
    c.start_agent(A, "");
    wait_until(LONG, "it to run", || {
        c.fake_orbs(A).iter().any(|o| o.running)
    });
    c.kill_agent(A);
    restart(&mut c, "", 1);
    job.join().unwrap();
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "remove");
    wait_until(LONG, "the wake to end", || {
        info(&c)["state"].as_str().unwrap() == "lost"
    });
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    let delete = c.admin(&["orb", "delete", "amp-1", "--force"]);
    refused(&delete, "`orbd orb restore amp-1`");
    refused(&restore(&c, &[]), "--lose-changes");
    assert_ok(&restore(&c, &["--lose-changes"]), "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(info(&c)["agent_id"], B);
}

/// A sleep that its agent holds in RAM is no failed backup: it is stored when it is on disk.
#[test]
fn a_sleep_held_in_ram_is_stored_later() {
    let store = Store::new("");
    let mut c = asleep_in(Cluster::new(&[A], 2), &store, &[A], 2, "");
    wait_backup(&c);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    c.kill_agent(A);
    c.start_agent(A, "agent::hold::left=1*return(3)");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn again");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let paused = Instant::now();
    wait_until(LONG, "that it is held", || {
        let s = c.admin(&["orb", "show", "amp-1"]).stdout;
        s.contains("it sleeps in RAM")
    });
    wait_backup(&c);
    assert!(paused.elapsed() > Duration::from_secs(2));
}

#[path = "backup/kept.rs"]
mod kept;
#[path = "backup/mixed.rs"]
mod mixed;

/// `orbd agent drain agent-a`, in the background.
fn drain(c: &Cluster) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["agent", "drain", A, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}

fn done(child: std::process::Child) -> Job {
    let out = child.wait_with_output().unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    Job {
        code: out.status.code().unwrap_or(-1),
        stdout: text(out.stdout),
        stderr: text(out.stderr),
    }
}

/// amp-1 asleep on A, and these run there; `others` are open.
fn running_beside(mut c: Cluster, store: &Store, others: &[&str], orbs: &[&str]) -> Cluster {
    c = asleep_in(c, store, &[&[A], others].concat(), 2, "");
    let all = |c: &Cluster, what: &str| {
        for a in others {
            assert_ok(&c.admin(&["agent", what, a]), what);
        }
    };
    all(&c, "close");
    for orb in orbs {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
        assert_eq!(info_of(&c, orb)["agent_id"], A);
        make_disk(&payload_file(&state_dir(&c, A), c.orb_id(orb)), 2);
    }
    all(&c, "open");
    c
}

/// An agent is emptied: an orb asleep is stored, one that runs moves with its programs, and one
/// that would lose them stays, until it may. Then the agent can go, and nothing is lost.
#[test]
fn an_agent_is_drained() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B, C], 4);
    c.set_agent_yaml(C, OTHER_CPU);
    let mut c = running_beside(c, &store, &[B, C], &["amp-2", "amp-3"]);
    // It measures what orbs have on its disk as it starts. What fakes have is elsewhere.
    c.kill_agent(A);
    let its = state_dir(&c, A)
        .join("orbs")
        .join(c.orb_id("amp-1").to_string());
    std::fs::create_dir_all(&its).unwrap();
    make_disk(&its.join("disk"), 2);
    c.start_agent(A, "");
    // Room for one more there.
    c.kill_agent(B);
    c.start_agent_with(B, "", &[("ORBD_CAPACITY_VCPUS", "2")]);
    c.wait_connected(3);
    let j = done(drain(&c));
    println!("{}{}", j.stdout, j.stderr);
    refused(&j, "agent-a is not empty");
    for what in [
        "agent-a is closed since",
        " of 3: amp-1 (0.0G) is off agent-a\n",
        " of 3: amp-2 is off agent-a\n",
        "amp-3 stays: no other agent can take it: no host has capacity",
        "  amp-3: no other agent can take it",
        "--lose-processes",
    ] {
        assert!(j.stdout.contains(what), "{what}: {}", j.stdout);
    }
    let at = |c: &Cluster, orb: &str| {
        let i = info_of(c, orb);
        let text = |k: &str| i[k].as_str().unwrap_or_default().to_owned();
        (text("agent_id"), text("state"))
    };
    let on = |a: &str| (a.to_owned(), "running".to_owned());
    assert_eq!((at(&c, "amp-2"), at(&c, "amp-3")), (on(B), on(A)));
    assert_ne!(c.admin(&["agent", "remove", A]).code, 0);

    let j = c.admin(&["agent", "drain", A, "--lose-processes"]);
    println!("{}{}", j.stdout, j.stderr);
    assert_ok(&j, "drain");
    let next = "agent-a is empty. Before you switch it off:";
    assert!(j.stdout.contains(next), "{}", j.stdout);
    // Nothing is left there that could wake.
    for orb in ["amp-1", "amp-2", "amp-3"] {
        let copies = info_of(&c, orb)["copies_on"].to_string();
        assert!(!copies.contains(A), "{orb}: {copies}");
    }
    assert_ok(&c.admin(&["agent", "remove", A]), "remove");
    c.kill_agent(A);
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "it runs, or wakes");
    assert_eq!(at(&c, "amp-3").0, C);
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "make room");
    woke_with_its_programs(&c, &c.dispatch("spawn", "amp-1", &[]), B);
}

/// Ctrl-C stops it after the present move, and `agent open` at once. Run again, it goes on, also
/// when the coordinator died in between. There is only the pool that its own overflows into.
#[test]
fn a_drain_goes_on() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    c.overflow_into("spot");
    c.pools.insert(B.into(), "spot".into());
    let mut c = running_beside(c, &store, &[B], &["amp-2", "amp-3"]);
    stored_on(&c, A);
    let slow = |by| (store.fake.as_ref().unwrap()).with(|s| s.slow_put = Duration::from_secs(by));
    let moves = |c: &Cluster| {
        let mut all = listed(c).into_iter();
        all.find(|o| !o["move"].is_null())
            .map(|o| o["amp_orb_id"].as_str().unwrap().to_owned())
    };
    slow(1);
    let first = drain(&c);
    wait_until(LONG, "a move", || moves(&c).is_some());
    let pid = nix::unistd::Pid::from_raw(first.id() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGINT).unwrap();
    let j = done(first);
    refused(&j, "still on agent-a");
    assert_eq!(j.code, 130);
    let on = |c: &Cluster| ["amp-2", "amp-3"].map(|o| info_of(c, o)["agent_id"].clone());
    assert_eq!(on(&c), [B, A], "{}", j.stdout);

    let second = drain(&c);
    wait_until(LONG, "another move", || moves(&c).is_some());
    assert_ok(&c.admin(&["agent", "open", A]), "open");
    refused(&done(second), "agent-a was opened meanwhile");
    let list = c.admin(&["agent", "list"]).stdout;
    assert!(!list.contains("closed"), "{list}");

    let third = drain(&c);
    wait_until(LONG, "closed", || {
        c.admin(&["agent", "list"]).stdout.contains("closed")
    });
    std::thread::sleep(Duration::from_secs(1));
    c.kill_coordinator();
    let j = done(third);
    refused(&j, "`orbd agent drain agent-a` goes on");
    assert!(!j.stdout.contains("stays"), "{}", j.stdout);
    // It waits until the store says where the orb went.
    slow(2);
    c.start_coordinator("");
    let j = done(drain(&c));
    assert_ok(&j, "drain");
    slow(0);
    assert_eq!(on(&c), [B, B], "{}", j.stdout);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert_eq!(info(&c)["agent_id"], B);
}

/// The settings of an agent that offers more memory than it has.
const MORE: [(&str, &str); 2] = [
    ("ORBD_MEMORY_OVERBOOK", "1.25"),
    ("ORBD_MEMORY_RESERVE_GIB", "4"),
];

/// Has the host of `agent` say so much available memory, and this pressure.
fn memory(c: &Cluster, agent: &str, mib: u64, pressure: u32) {
    let path = c.root().join(format!("memory-{agent}"));
    // At once, as the agent reads it at any time.
    std::fs::write(path.with_extension("new"), format!("{mib} {pressure}")).unwrap();
    std::fs::rename(path.with_extension("new"), path).unwrap();
}

/// Agents A, where `orbs` run, B, and C, which offers what it has and is of another pool. A
/// and B offer 50 GiB: one with plenty has 15 of them left, besides the orb's 2.
fn overbooked(store: &Store, orbs: &[&str]) -> Cluster {
    let mut c = Cluster::new(&[A, B, C], 20);
    c.waits = 20;
    c.pools.insert(C.into(), "other".into());
    for (agent, mib, pressure) in [(A, 40_000, 0), (B, 9_000, 0), (C, 6_500, 50)] {
        memory(&c, agent, mib, pressure);
        let path = c.root().join(format!("memory-{agent}"));
        let yaml = format!(
            "runtime:\n  fake:\n    disk: {{ free_gib: 1000, total_gib: 2000 }}\n    memory: {}\n",
            path.display()
        );
        c.set_agent_yaml(agent, &yaml);
    }
    store.configure(&c, "");
    c.start_coordinator("");
    c.start_agent_with(A, "", &MORE);
    c.wait_connected(1);
    begin(&c);
    store_open(&c);
    for orb in orbs {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    c.start_agent_with(B, "", &MORE);
    c.start_agent_with(C, "", &MORE[1..]);
    c.wait_connected(3);
    c
}

/// A host that is short of memory gets no orbs, and one of its orbs goes, with its programs, to a
/// host with plenty; the next stays, as the host rests. One that offers what it has is never
/// short.
#[test]
fn a_host_short_of_memory_gives_an_orb_away() {
    let store = Store::new("");
    let c = overbooked(&store, &["amp-1", "amp-2"]);
    make_disk(&disk(&c, A), 1);
    let short = || {
        let s = c.admin(&["status", "--json"]);
        let s: serde_json::Value = serde_json::from_str(&s.stdout).unwrap();
        let all = s["problems"].as_array().unwrap().iter();
        let all = all.filter(|p| p["kind"] == "agent_memory_short");
        all.map(|p| p["agent_id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };

    // An orb would fit, were it not for the pressure.
    memory(&c, A, 6_500, 50);
    wait_until(LONG, "it to be short", || !short().is_empty());
    assert_eq!(short(), [A]);
    assert_ok(&c.admin(&["agent", "close", B]), "close");
    refused(
        &c.dispatch("spawn", "amp-3", &[]),
        "the host is short of it",
    );
    assert_ok(&c.admin(&["agent", "open", B]), "open");
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "spawn");
    assert_eq!(info_of(&c, "amp-3")["agent_id"], B);
    let none = "no orb there can be moved to a host with plenty";
    wait_until(LONG, "it to look for a host", || c_log(&c).contains(none));

    memory(&c, B, 40_000, 0);
    let runs_on = |orb: &str, agent: &str| {
        let i = info_of(&c, orb);
        i["agent_id"] == agent && i["state"] == "running"
    };
    wait_until(LONG, "an orb to be moved", || runs_on("amp-1", B));
    let orb = c.fake_orb(B, "amp-1");
    assert_eq!(orb.counters.restores, 1, "with its programs");
    // It is still short, and has another orb.
    std::thread::sleep(Duration::from_secs(5));
    assert!(runs_on("amp-2", A));
    assert_eq!(short(), [A]);
    memory(&c, A, 40_000, 0);
    wait_until(LONG, "it to be over", || short().is_empty());
}

/// It cannot be stored, and its host has no room for it any more once it sleeps.
#[test]
fn an_orb_that_could_not_be_given_away_runs_again() {
    let store = Store::new("");
    let c = overbooked(&store, &["amp-1"]);
    memory(&c, B, 40_000, 0);
    memory(&c, A, 3_000, 0);
    wait_until(LONG, "the move to fail", || {
        c_log(&c).contains("an orb was not moved")
    });
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(info(&c)["state"], "asleep");
    memory(&c, A, 40_000, 0);
    wait_until(LONG, "it to run again", || info(&c)["state"] == "running");
}
