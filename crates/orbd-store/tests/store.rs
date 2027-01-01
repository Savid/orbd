mod s3;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use orbd_store::crypto::ScopeKeys;
use orbd_store::get::{GetOptions, check, get, load};
use orbd_store::manifest::Ref;
use orbd_store::put::{Job, PutOptions, PutReport, Recorder, Saved, put};
use orbd_store::remote::{Digests, Remote, Signed, Signer};
use orbd_store::s3::{BoundBy, Bucket};
use orbd_store::{CHUNK, Cancel, Cancelled, Id, Pace, is_damage};
use rand::RngExt;
use s3::S3;
use std::collections::HashSet;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SCOPE: &str = "orb-1";

#[derive(Default)]
struct Records(Mutex<Vec<Saved>>, Option<Cancel>);
#[async_trait]
impl Recorder for Records {
    async fn save(&self, s: Saved) -> Result<()> {
        self.0.lock().unwrap().push(s);
        // To stop it in the middle.
        self.1.iter().for_each(Cancel::cancel);
        Ok(())
    }
}
impl Records {
    fn last(&self) -> Saved {
        self.0.lock().unwrap().last().unwrap().clone()
    }
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

struct Env {
    dir: tempfile::TempDir,
    s3: S3,
    remote: Arc<Remote<Bucket>>,
    task: AtomicU8,
}
fn remote(s3: &S3) -> Remote<Bucket> {
    let b = Bucket::new(&s3.url, "b", "r", "key", "secret".to_owned().into()).unwrap();
    Remote::new(b, Default::default(), Duration::from_secs(5), "").unwrap()
}
fn keys() -> ScopeKeys {
    ScopeKeys::new(SCOPE, &[7; 32])
}
impl Env {
    async fn new() -> Self {
        let s3 = S3::start().await;
        let remote = remote(&s3);
        remote.check().await.unwrap();
        Self {
            dir: tempfile::tempdir().unwrap(),
            s3,
            remote: Arc::new(remote),
            task: 0.into(),
        }
    }
    fn p(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    async fn put(&self, base: Option<Ref>, o: PutOptions, r: &Records) -> Result<PutReport> {
        self.put_but(base, Default::default(), o, r).await
    }
    async fn put_but(
        &self,
        base: Option<Ref>,
        bad: HashSet<Id>,
        o: PutOptions,
        r: &Records,
    ) -> Result<PutReport> {
        let job = Job {
            scope: SCOPE.into(),
            keys: keys(),
            task: [self.task.fetch_add(1, Ordering::Relaxed); 16],
            base,
            bad,
            disk: self.p("disk"),
            meta: b"recipe".to_vec(),
        };
        put(self.remote.clone(), &job, o, r).await
    }
    async fn get(&self, r: &Ref) -> Result<u64> {
        let _ = std::fs::remove_file(self.p("back"));
        let m = load(&*self.remote, SCOPE, &keys(), r).await?;
        assert_eq!(m.meta, b"recipe");
        let (k, to) = (keys(), self.p("back"));
        get(&*self.remote, SCOPE, &k, &m, &to, GetOptions::default()).await
    }
    async fn comes_back(&self, r: &Ref) {
        self.get(r).await.unwrap();
        let read = |n| std::fs::read(self.p(n)).unwrap();
        assert!(read("disk") == read("back"), "another disk came back");
    }
}
fn small() -> PutOptions {
    PutOptions {
        pack: 1 << 20,
        ..Default::default()
    }
}
fn noise(len: usize) -> Vec<u8> {
    let mut b = vec![0; len];
    rand::rng().fill(&mut b[..]);
    b
}
fn chunk_at(p: &Path, i: u64, data: &[u8]) {
    let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.write_all_at(data, i * CHUNK as u64).unwrap();
}
/// Random, compressible, repeated, zeros and a hole, with an odd end.
fn make_disk(e: &Env) {
    let f = std::fs::File::create(e.p("disk")).unwrap();
    f.set_len(200 * CHUNK as u64 + 777).unwrap();
    let p = e.p("disk");
    chunk_at(&p, 0, &noise(40 * CHUNK));
    chunk_at(&p, 40, &vec![b'x'; 10 * CHUNK]);
    chunk_at(&p, 60, &vec![0; 10 * CHUNK]);
    chunk_at(&p, 200, &noise(777));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disk_comes_back_and_only_changes_are_sent() {
    let e = Env::new().await;
    make_disk(&e);
    let r = Records::default();
    let p = e.put(None, small(), &r).await.unwrap();
    assert_eq!((p.new_chunks, p.kept_chunks), (51, 0));
    let first = r.last();
    assert!(first.complete && first.packs.len() == p.packs && p.packs > 1);
    assert_eq!(first.used, 51 * CHUNK as u64);
    e.comes_back(&first.manifest).await;
    // On Linux only: on a macOS runner the file took 13,111,296 bytes, all 200 chunks and the odd
    // end rounded up to 4 KiB, so nothing stayed a hole there. Orbs on a Mac are not backed up.
    if cfg!(target_os = "linux") {
        let took = std::fs::metadata(e.p("back")).unwrap().blocks() * 512;
        assert!(took < 60 * CHUNK as u64, "zeros stay holes: {took}");
    }
    // The store is given nothing readable.
    e.s3.with(|s| {
        for o in s.objects.values() {
            assert!(!o.windows(32).any(|w| w == [b'x'; 32]));
        }
    });

    chunk_at(&e.p("disk"), 3, &noise(CHUNK));
    chunk_at(&e.p("disk"), 5, &vec![0; CHUNK]);
    let base = Some(first.manifest.clone());
    let p = e.put(base, small(), &r).await.unwrap();
    assert_eq!((p.new_chunks, p.kept_chunks, p.packs), (1, 49, 1));
    e.comes_back(&r.last().manifest).await;
    // The names are those the packs have in the store.
    let names = e.s3.names("data/orb-1/");
    let last = r.last();
    assert!(last.packs.iter().all(|p| names.contains(&p.name(SCOPE))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_cancelled_put_sent_is_used_again() {
    let e = Env::new().await;
    std::fs::write(e.p("disk"), noise(300 * CHUNK)).unwrap();
    let cancel = Cancel::default();
    let r = Records(Mutex::default(), Some(cancel.clone()));
    let o = PutOptions {
        save_every: 5 << 20,
        cancel,
        threads: 1,
        ..small()
    };
    let err = e.put(None, o, &r).await.unwrap_err();
    assert!(err.is::<Cancelled>(), "{err:#}");
    let part = r.last();
    assert!(!part.complete && r.count() == 2, "one more as it ended");
    let err = e.get(&part.manifest).await.unwrap_err();
    assert!(err.to_string().contains("incomplete"), "{err:#}");

    let r = Records::default();
    let p = e.put(Some(part.manifest), small(), &r).await.unwrap();
    assert!(p.kept_chunks >= 80 && p.kept_chunks + p.new_chunks == 300);
    assert_eq!(r.count(), 1);
    e.comes_back(&r.last().manifest).await;
}

/// Also while it cannot read what to build on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_that_has_yet_to_begin_is_cancelled_at_once() {
    let e = Env::new().await;
    make_disk(&e);
    let r = Records::default();
    e.put(None, small(), &r).await.unwrap();
    let base = r.last().manifest;
    e.s3.with(|s| s.fail = Some(500));
    let cancel = Cancel::default();
    let o = PutOptions {
        cancel: cancel.clone(),
        ..small()
    };
    let r = Records::default();
    let began = std::time::Instant::now();
    let (x, ()) = tokio::join!(e.put(Some(base), o, &r), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        cancel.cancel();
    });
    assert!(x.unwrap_err().is::<Cancelled>());
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(r.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_put_keeps_what_the_last_one_had() {
    let e = Env::new().await;
    make_disk(&e);
    let r = Records::default();
    e.put(None, small(), &r).await.unwrap();
    let full = r.last().manifest;
    chunk_at(&e.p("disk"), 0, &noise(CHUNK));
    let r = Records::default();
    let cancel = Cancel::default();
    // The first 16 chunks are read at once, the next after 1024 s.
    let read = Arc::new(Pace::new(1024));
    let o = PutOptions {
        read: read.clone(),
        threads: 1,
        cancel: cancel.clone(),
        ..small()
    };
    let (x, ()) = tokio::join!(e.put(Some(full), o, &r), async {
        // It asks for the next ones when it has handed on the first, with the new chunk.
        while read.wait(0) < Duration::from_secs(1500) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cancel.cancel();
    });
    assert!(x.unwrap_err().is::<Cancelled>());
    assert!(!r.last().complete && r.count() == 1);
    let p = e.put(Some(r.last().manifest), small(), &r).await.unwrap();
    assert_eq!(p.new_chunks, 0);
    e.comes_back(&r.last().manifest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_away_for_a_while_is_waited_for() {
    let e = Env::new().await;
    make_disk(&e);
    e.s3.with(|s| s.cut = true);
    let s3 = e.s3.clone();
    let back = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        s3.with(|s| {
            s.cut = false;
            s.fail = Some(503);
        });
        tokio::time::sleep(Duration::from_millis(700)).await;
        s3.with(|s| s.fail = None);
    });
    let r = Records::default();
    e.put(None, small(), &r).await.unwrap();
    back.await.unwrap();
    e.comes_back(&r.last().manifest).await;
    // But a refusal is not argued with for long.
    e.s3.with(|s| s.fail = Some(403));
    let err = e.put(None, small(), &r).await.unwrap_err();
    assert!(format!("{err:#}").contains("403"), "{err:#}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damage_is_found() {
    let e = Env::new().await;
    make_disk(&e);
    let r = Records::default();
    e.put(None, small(), &r).await.unwrap();
    let v = r.last();
    let names = [v.packs[0].name(SCOPE), v.manifest.name(SCOPE)];
    for name in &names {
        let right = e.s3.with(|s| s.objects[name].clone());
        let mut flipped = right.to_vec();
        flipped[right.len() / 2] ^= 1;
        for bad in [
            Some(Bytes::from(flipped)),
            Some(right.slice(..right.len() / 2)),
            None,
        ] {
            e.s3.with(|s| match bad {
                Some(b) => drop(s.objects.insert(name.clone(), b)),
                None => drop(s.objects.remove(name)),
            });
            let err = e.get(&v.manifest).await.unwrap_err();
            assert!(is_damage(&err), "{err:#}");
            assert!(!e.p("back").exists());
        }
        // A base that cannot be read is not built on.
        if *name == names[1] {
            let p = e.put(Some(v.manifest.clone()), small(), &r).await.unwrap();
            assert_eq!(p.kept_chunks, 0);
            e.comes_back(&r.last().manifest).await;
        }
        e.s3.with(|s| s.objects.insert(name.clone(), right));
    }
    e.comes_back(&v.manifest).await;
}

/// A pack that is missing and one that rotted are found, and sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_bad_is_sent_again() {
    let e = Env::new().await;
    make_disk(&e);
    let r = Records::default();
    e.put(None, small(), &r).await.unwrap();
    let first = r.last();
    let find = async |r: &Ref| {
        let m = load(&*e.remote, SCOPE, &keys(), r).await.unwrap();
        let o = GetOptions::default();
        check(&*e.remote, SCOPE, &keys(), &m, o).await.unwrap()
    };
    let (all, bad) = find(&first.manifest).await;
    assert!(bad.is_empty() && all > 0);
    let (gone, rotten) = (&first.packs[0], &first.packs[1]);
    e.s3.with(|s| {
        s.objects.remove(&gone.name(SCOPE)).unwrap();
        let mut d = s.objects[&rotten.name(SCOPE)].to_vec();
        d[100] ^= 1;
        s.objects.insert(rotten.name(SCOPE), d.into());
    });
    let (_, bad) = find(&first.manifest).await;
    assert_eq!(bad, [gone.id, rotten.id].into());

    let base = Some(first.manifest.clone());
    let p = e.put_but(base, bad.into_iter().collect(), small(), &r);
    let p = p.await.unwrap();
    assert!(p.new_chunks > 0 && p.kept_chunks > 0, "{p:?}");
    let next = r.last();
    assert!(
        !next
            .packs
            .iter()
            .any(|p| [gone.id, rotten.id].contains(&p.id))
    );
    e.comes_back(&next.manifest).await;
}

/// A store that checks what it gets and then loses some of it: that is seen before anything
/// says that the disk is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pack_that_does_not_come_back_is_not_recorded() {
    let e = Env::new().await;
    make_disk(&e);
    let r = Records::default();
    e.s3.with(|s| s.rots = 1..usize::MAX);
    let err = e.put(None, small(), &r).await.unwrap_err();
    assert!(err.to_string().contains("as it was sent"), "{err:#}");
    assert_eq!(r.count(), 0);
    e.s3.with(|s| s.rots = 0..0);
    e.put(None, small(), &r).await.unwrap();
    e.comes_back(&r.last().manifest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_must_check_what_it_is_sent() {
    let s3 = S3::start().await;
    let with = |md5, sha256| {
        s3.with(|s| (s.ignores_md5, s.ignores_sha256) = (md5, sha256));
        remote(&s3)
    };
    assert_eq!(with(false, false).check().await.unwrap(), BoundBy::Md5);
    assert_eq!(with(true, false).check().await.unwrap(), BoundBy::Sha256);
    let err = with(true, true).check().await.unwrap_err();
    assert!(format!("{err:#}").contains("does not check"), "{err:#}");
    // Of one that is away nothing is said.
    s3.with(|s| s.fail = Some(500));
    let err = with(false, false).check().await.unwrap_err();
    assert!(!format!("{err:#}").contains("does not check"), "{err:#}");
}

#[tokio::test]
async fn long_listings_are_read_to_the_end() {
    let e = Env::new().await;
    for i in 0..8 {
        let name = format!("records/{i}");
        e.remote.put(&name, Bytes::from(vec![1; i])).await.unwrap();
    }
    let all = e.remote.list("records/").await.unwrap();
    assert_eq!(all.len(), 8);
    assert_eq!(all[7], ("records/7".into(), 7));
    assert!(e.remote.list("none/").await.unwrap().is_empty());
}

/// Against real servers: `ORBD_TEST_S3=http://host:port,bucket,region,key,secret`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_store() {
    let Ok(at) = std::env::var("ORBD_TEST_S3") else {
        return;
    };
    let v: Vec<_> = at.split(',').collect();
    let b = Bucket::new(v[0], v[1], v[2], v[3], v[4].to_owned().into()).unwrap();
    let remote = Remote::new(b, Default::default(), Duration::from_secs(20), "").unwrap();
    println!("bound by {:?}", remote.check().await.unwrap());
    let e = Env {
        remote: Arc::new(remote),
        task: rand::rng().random::<u8>().into(),
        ..Env::new().await
    };
    make_disk(&e);
    let r = Records::default();
    e.put(None, small(), &r).await.unwrap();
    e.comes_back(&r.last().manifest).await;
    let listed = e.remote.list("data/orb-1/").await.unwrap();
    for p in &r.last().packs {
        assert!(listed.contains(&(p.name(SCOPE), p.len)));
    }
    let gone = Ref {
        id: [0; 16],
        ..r.last().manifest
    };
    assert!(is_damage(&e.get(&gone).await.unwrap_err()));

    e.remote.check_delete().await.unwrap().unwrap();
    for _ in 0..2 {
        e.remote
            .delete(&r.last().manifest.name(SCOPE))
            .await
            .unwrap();
    }
    assert!(is_damage(&e.get(&r.last().manifest).await.unwrap_err()));
}

/// Not a test: prints how fast the file `ORBD_TEST_DISK` goes to the store in `ORBD_TEST_S3`
/// (else to one in this process) and back; all of it, and then with little of it changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn how_fast() {
    let mut e = Env::new().await;
    if let Ok(at) = std::env::var("ORBD_TEST_S3") {
        let v: Vec<_> = at.split(',').collect();
        let b = Bucket::new(v[0], v[1], v[2], v[3], v[4].to_owned().into()).unwrap();
        let remote = Remote::new(b, Default::default(), Duration::from_secs(20), "").unwrap();
        remote.check().await.unwrap();
        e.remote = Arc::new(remote);
        e.task = rand::rng().random::<u8>().into();
    }
    std::fs::copy(std::env::var("ORBD_TEST_DISK").unwrap(), e.p("disk")).unwrap();
    let r = Records::default();
    let say = |what: &str, t: Instant, disk: u64, wire: u64| {
        let s = t.elapsed().as_secs_f64();
        let (disk, wire) = (disk as f64 / s / 1e6, wire as f64 / s / 1e6);
        println!("{what}: {s:.1} s, {disk:.0} MB/s of the disk, {wire:.0} MB/s sent or received");
    };
    let t = Instant::now();
    let p = e.put(None, PutOptions::default(), &r).await.unwrap();
    say("all", t, p.read_bytes, p.stored_bytes);
    let first = r.last().manifest;
    for i in 0..200 {
        chunk_at(&e.p("disk"), i * 97, &noise(CHUNK));
    }
    let t = Instant::now();
    let p = e.put(Some(first), PutOptions::default(), &r).await.unwrap();
    say("13 MB changed", t, p.read_bytes, p.stored_bytes);
    let last = r.last();
    let t = Instant::now();
    let n = e.get(&last.manifest).await.unwrap();
    say("back", t, last.used, n);
}

/// Signs as the bucket does, and notes when it is told that nothing gets on, and that something does.
struct Told(Bucket, Mutex<Vec<(bool, Instant)>>);
#[async_trait]
impl Signer for Told {
    async fn put(&self, name: &str, what: &Digests) -> Result<Signed> {
        self.0.put(name, what).await
    }
    async fn get(&self, name: &str) -> Result<Signed> {
        self.0.get(name).await
    }
    async fn still(&self, _: &str, _: &Digests) {
        self.1.lock().unwrap().push((true, Instant::now()));
    }
    async fn moves(&self, _: &str, _: &Digests) {
        self.1.lock().unwrap().push((false, Instant::now()));
    }
}
async fn told(s3: &S3, still: Duration) -> Arc<Remote<Told>> {
    let b = remote(s3);
    b.check().await.unwrap();
    let told = Told(b.signer, Mutex::default());
    let r = Remote::new(told, Default::default(), Duration::from_secs(5), "").unwrap();
    Arc::new(r.still_after(still))
}
impl Told {
    /// For how long at most it stood that nothing gets on.
    fn longest(&self, end: Instant) -> Duration {
        let (mut since, mut longest) = (None, Duration::ZERO);
        for (still, at) in self.1.lock().unwrap().iter().copied() {
            match still {
                true => _ = since.get_or_insert(at),
                false => longest = longest.max(since.take().map_or(Duration::ZERO, |s| at - s)),
            }
        }
        longest.max(since.map_or(Duration::ZERO, |s| end - s))
    }
}

/// A slow line takes six packs at once. Most of the time none of them shows that it gets on, as they
/// wait in the host's buffers. That is no store that does not answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_line_is_no_dead_store() {
    let s3 = S3::start().await;
    let r = told(&s3, Duration::from_secs(1)).await;
    s3.with(|s| s.rate = Some(5 << 20));
    let puts = (0..6).map(|i| {
        let (r, data) = (r.clone(), Bytes::from(noise(16 << 20)));
        tokio::spawn(async move { r.put(&format!("data/{i}"), data).await })
    });
    for p in puts.collect::<Vec<_>>() {
        p.await.unwrap().unwrap();
    }
    let longest = r.signer.longest(Instant::now());
    eprintln!("{longest:?}: {:?}", r.signer.1.lock().unwrap().len());
    assert!(longest < Duration::from_millis(1500), "{longest:?}");
}

/// The store stops for a while in the middle: that is told once, and taken back.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_stops_and_goes_on() {
    let s3 = S3::start().await;
    let r = told(&s3, Duration::from_millis(300)).await;
    s3.with(|s| s.rate = Some(1));
    let (r2, data) = (r.clone(), Bytes::from(noise(64 << 20)));
    let put = tokio::spawn(async move { r2.put("data/1", data).await });
    let told = |n: usize| {
        let r = r.clone();
        async move {
            let began = Instant::now();
            while r.signer.1.lock().unwrap().len() < n {
                assert!(began.elapsed() < Duration::from_secs(20), "told {n} times");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    told(1).await;
    assert!(r.silent().unwrap() > Duration::from_millis(250));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(r.signer.1.lock().unwrap().len(), 1, "told again");
    s3.with(|s| s.rate = None);
    told(2).await;
    put.await.unwrap().unwrap();
    let told = r.signer.1.lock().unwrap().clone();
    assert!(told[0].0 && !told[1].0, "{told:?}");
    assert_eq!(r.silent(), None);
}
