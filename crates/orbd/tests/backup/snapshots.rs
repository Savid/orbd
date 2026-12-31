//! Project snapshots in the store.
use super::*;
use sha2::Digest;

const SNAP: [(&str, &str); 1] = [("ORB_SNAPSHOT_ID", "snap-1")];
const SNAP2: [(&str, &str); 1] = [("ORB_SNAPSHOT_ID", "snap-2")];
/// As much as Amp gives: the last minute is not for fetching.
const TIME: (&str, &str) = ("ORBD_DISPATCH_BUDGET_MS", "300000");
/// Clears every second, keeps snapshots for `idle` seconds unused, and those with a newer one
/// for `superseded`.
fn keep(idle: u64, superseded: u64) -> String {
    format!("{TIMES};coordinator::snapshots::keep=return({idle}/{superseded})")
}

fn snapshot_dir(c: &Cluster, agent: &str, snap: [(&str, &str); 1]) -> PathBuf {
    let key = hex::encode(sha2::Sha256::digest(snap[0].1));
    state_dir(c, agent).join("projects").join(key)
}

fn payload(c: &Cluster, agent: &str, orb: &str) -> PathBuf {
    payload_file(&state_dir(c, agent), c.orb_id(orb))
}

fn same(a: &Path, b: &Path) -> bool {
    std::fs::read(a).unwrap() == std::fs::read(b).unwrap()
}

fn stored(c: &Cluster) -> usize {
    c_log(c)
        .matches("a project snapshot is in the store")
        .count()
}

fn agent_log(c: &Cluster, agent: &str) -> String {
    std::fs::read_to_string(c.root().join(format!("agent-{agent}.log"))).unwrap()
}

/// How many snapshots `agent` fetched.
fn fetched(c: &Cluster, agent: &str) -> usize {
    let log = agent_log(c, agent);
    log.matches("fetched a project snapshot from the store")
        .count()
}

/// The families of snapshots that the store has anything of.
fn families(store: &Store) -> BTreeSet<String> {
    let names = store.names("data/snap-").into_iter();
    names
        .map(|n| n.split('/').nth(1).unwrap().to_owned())
        .collect()
}

fn publish(c: &Cluster, orb: &str, snap: &[(&str, &str)]) {
    let before = stored(c);
    assert_ok(&c.dispatch("pause", orb, snap), "pause with a snapshot");
    wait_until(LONG, "the snapshot in the store", || stored(c) > before);
}

/// The snapshot `SNAP` of `mib` MiB, published on agent-a from `amp-1` and stored. Agent-b is
/// there too.
fn published(store: &Store, mib: u64) -> Cluster {
    published_in(Cluster::new(&[A, B], 4), store, &[A, B], mib)
}
fn published_in(c: Cluster, store: &Store, agents: &[&str], mib: u64) -> Cluster {
    let c = asleep_in(c, store, agents, mib, "");
    for a in agents {
        // Where VMs have theirs: without it nothing is known to be unused.
        std::fs::create_dir_all(state_dir(&c, a).join("orbs")).unwrap();
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    publish(&c, "amp-1", &SNAP);
    c
}

/// The MiB that the disk of the snapshot at `dir` takes: how sparse it is, is up to the filesystem.
fn takes(dir: &Path) -> u64 {
    let disk = std::fs::metadata(dir.join("disk.raw")).unwrap();
    std::os::unix::fs::MetadataExt::blocks(&disk) * 512 / MIB
}

/// The last use of the snapshot at `dir` was that many minutes ago.
fn unused_for(dir: &Path, minutes: u64) {
    let used = dir.join("last_used");
    std::fs::File::create(&used).unwrap();
    let t = std::time::SystemTime::now() - Duration::from_secs(minutes * 60);
    for f in [&used, dir] {
        std::fs::File::open(f).unwrap().set_modified(t).unwrap();
    }
}

/// Agent-a is away, so that new orbs go to agent-b.
fn only_b(c: &mut Cluster) {
    c.kill_agent(A);
    c.wait_connected(1);
}

/// A snapshot published on one host starts orbs on another, which fetches it once for all of them.
/// What is published from one of those takes only the space of what is new.
#[test]
fn a_snapshot_starts_orbs_on_another_host() {
    let store = Store::new("");
    let mut c = published(&store, 24);
    let first = snapshot_dir(&c, A, SNAP);
    only_b(&mut c);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_get = Duration::from_millis(300));
    let jobs = ["amp-2", "amp-3"].map(|o| c.dispatch_bg("spawn", o, &[SNAP[0], TIME]));
    for j in jobs {
        assert_ok(&j.join().unwrap(), "spawn from the snapshot");
    }
    s.with(|s| s.slow_get = Duration::ZERO);
    for orb in ["amp-2", "amp-3"] {
        assert!(same(&payload(&c, B, orb), &first.join("disk.raw")), "{orb}");
    }
    let there = snapshot_dir(&c, B, SNAP);
    let meta = |d: &Path| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(d.join("meta.json")).unwrap()).unwrap()
    };
    assert_eq!(meta(&there), meta(&first));
    assert_eq!(fetched(&c, B), 1);
    let counted = "orbd_project_snapshot_placements_total{result=\"fetch\"}";
    assert!(c.metrics().unwrap().contains(counted));

    let size = || {
        let all = s.with(|s| s.objects.clone());
        let of = all.iter().filter(|(n, _)| n.starts_with("data/snap-"));
        of.map(|(_, o)| o.len() as u64).sum::<u64>()
    };
    let one = size();
    assert!(one > 24 * MIB);
    let f = std::fs::File::options()
        .write(true)
        .open(payload(&c, B, "amp-2"))
        .unwrap();
    f.write_all_at(&vec![9; 3 << 20], 7 * MIB).unwrap();
    publish(&c, "amp-2", &SNAP2);
    assert!(size() < one + MIB, "{one} and then {}", size());
    assert_eq!(families(&store).len(), 1);

    // The first is replaced: it leaves the host ten minutes after its last use.
    let of_second = snapshot_dir(&c, B, SNAP2);
    for dir in [&there, &of_second] {
        unused_for(dir, 11);
    }
    assert_ok(&c.dispatch("delete", "amp-3", &[]), "delete");
    wait_until(LONG, "the first to go", || !there.exists());
    assert!(of_second.exists());

    // The same on the first host, which has what the new one is built on.
    c.start_agent(A, "");
    c.wait_connected(2);
    c.kill_agent(B);
    c.wait_connected(1);
    assert_ok(
        &c.dispatch("spawn", "amp-4", &SNAP2),
        "spawn from the second",
    );
    let second = snapshot_dir(&c, B, SNAP2).join("disk.raw");
    assert!(same(&payload(&c, A, "amp-4"), &second));
    for (name, o) in s.with(|s| s.objects.clone()) {
        assert!(!o.windows(SECRET.len()).any(|w| w == SECRET), "{name}");
    }
}

/// What the agent has yet to say or ask about snapshots keeps no stop waiting.
#[test]
fn a_stop_waits_for_no_word_about_snapshots() {
    use super::connections::{Door, Next::*};
    let mut store = Store::new("");
    let line = store.line();
    let mut c = published_in(Cluster::new(&[A], 4), &store, &[A], 2);
    let door = Door::new(&store, &c);
    door.start(&mut c, B, "");
    c.wait_connected(2);
    only_b(&mut c);
    door.then(&[Breaks; 99]);
    // It asks however little time the orb has.
    let job = c.dispatch_bg("spawn", "amp-2", &[SNAP[0], SOON[0]]);
    wait_until(LONG, "it to ask", || door.left() < 99);
    c.terminate_agent(B, LONG);
    assert!(door.left() > 95, "it asked on: {}", door.left());
    job.join().unwrap();

    c.start_agent(A, "agent::upload::small=return");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "spawn");
    make_disk(&payload(&c, A, "amp-3"), 20);
    line.rate.store(2 << 20, SeqCst);
    let before = families(&store).len();
    assert_ok(&c.dispatch("pause", "amp-3", &SNAP2), "pause");
    wait_until(LONG, "an upload", || families(&store).len() > before);
    c.kill_coordinator();
    let t = Instant::now();
    c.terminate_agent(A, LONG);
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
}

/// An orb is not to do without its snapshot because others waited for that in vain.
#[test]
fn an_orb_that_joins_a_fetch_waits_as_long_as_the_first() {
    let store = Store::new("");
    let mut c = published_in(Cluster::new(&[A, B], 4), &store, &[A], 2);
    c.start_agent(B, "waits=return(2)"); // 7.5 s
    c.wait_connected(2);
    only_b(&mut c);
    let s = store.fake.as_ref().unwrap();
    let pack = largest(s);
    s.with(|s| s.hold = Some(pack));
    assert_ok(&c.dispatch("spawn", "amp-2", &[SNAP[0], TIME]), "spawn");
    assert!(!payload(&c, B, "amp-2").exists());
    let job = c.dispatch_bg("spawn", "amp-3", &[SNAP[0], TIME]);
    std::thread::sleep(Duration::from_secs(3));
    s.with(|s| s.hold = None);
    assert_ok(&job.join().unwrap(), "spawn");
    assert!(payload(&c, B, "amp-3").exists());
    assert_eq!(fetched(&c, B), 1);
}

/// Nor because that fetch waits before it tries again, however long the way was broken.
#[test]
fn an_orb_joins_a_fetch_after_an_outage() {
    use super::connections::{Door, Next::*};
    let store = Store::new("");
    let mut c = published_in(Cluster::new(&[A], 4), &store, &[A], 2);
    let door = Door::new(&store, &c);
    door.start(&mut c, B, "");
    c.wait_connected(2);
    only_b(&mut c);
    // The question passes, what follows does not.
    door.then(&[&[Passes][..], &[Breaks; 999]].concat());
    assert_ok(&c.dispatch("spawn", "amp-2", &[SNAP[0], TIME]), "spawn");
    assert!(!payload(&c, B, "amp-2").exists());
    // Without a limit it would wait for 16 s by now.
    std::thread::sleep(Duration::from_secs(18));
    door.then(&[]);
    assert_ok(&c.dispatch("spawn", "amp-3", &[SNAP[0], TIME]), "spawn");
    assert!(payload(&c, B, "amp-3").exists());
    assert_eq!(fetched(&c, B), 1);
}

/// A new orb gets its snapshot though each connection that takes breaks once.
#[test]
fn a_snapshot_arrives_over_connections_that_break() {
    use super::connections::{Door, Next::*};
    let store = Store::new("");
    let mut c = published_in(Cluster::new(&[A], 4), &store, &[A], 2);
    let door = Door::new(&store, &c);
    door.start(&mut c, B, "");
    c.wait_connected(2);
    let first = snapshot_dir(&c, A, SNAP);
    only_b(&mut c);
    // To ask for it, and to fetch it.
    door.then(&[Breaks, Passes, Breaks]);
    assert_ok(&c.dispatch("spawn", "amp-2", &[SNAP[0], TIME]), "spawn");
    door.all_came();
    let its = payload(&c, B, "amp-2");
    assert!(same(&its, &first.join("disk.raw")));
    assert_eq!(fetched(&c, B), 1);
}

/// While the store is away orbs start from their image, at once. Later ones have the snapshot.
#[test]
fn without_the_store_orbs_start_from_their_image() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    only_b(&mut c);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    let t = Instant::now();
    let job = c.dispatch("spawn", "amp-2", &[SNAP[0], TIME]);
    assert_ok(&job, "spawn without the store");
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    assert!(!payload(&c, B, "amp-2").exists());
    s.with(|s| s.fail = None);
    store_open(&c);
    wait_until(LONG, "the snapshot after all", || {
        c.dispatch("spawn", "amp-4", &SNAP);
        let there = payload(&c, B, "amp-4").exists();
        c.dispatch("delete", "amp-4", &[]);
        there
    });
}

/// An orb does not wait for a fetch of which nothing more arrives, but the fetch goes on.
#[test]
fn a_fetch_that_stalls_holds_no_orb_up() {
    let store = Store::new("");
    let mut c = published(&store, 40);
    only_b(&mut c);
    let s = store.fake.as_ref().unwrap();
    let pack = largest(s);
    s.with(|s| s.hold = Some(pack));
    let job = c.dispatch_bg("spawn", "amp-2", &[SNAP[0], TIME]);
    wait_until(LONG, "the fetch to hang", || s.with(|s| s.held > 0));
    let t = Instant::now();
    assert_ok(&job.join().unwrap(), "spawn");
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    assert!(!payload(&c, B, "amp-2").exists());
    let log = agent_log(&c, B);
    let gave_up = log.lines().find(|l| l.contains("does not wait for its"));
    let arrived = gave_up.unwrap().split(" mib=").nth(1).unwrap();
    assert!(!arrived.starts_with("0 "), "some of it had: {arrived}");
    s.with(|s| s.hold = None);
    let there = snapshot_dir(&c, B, SNAP);
    wait_until(LONG, "the snapshot after all", || there.exists());
}

/// The name of the largest object of any snapshot.
fn largest(s: &S3) -> String {
    s.with(|s| {
        let all = s.objects.iter();
        let all = all.filter(|(n, _)| n.starts_with("data/snap-"));
        all.max_by_key(|(_, o)| o.len()).unwrap().0.clone()
    })
}

/// A host that needs the room gives up what the store has too: if that is enough, if nothing used
/// it lately, and not what the orb starts from.
#[test]
fn snapshots_make_room() {
    let store = Store::new("");
    let mut c = published(&store, 24);
    c.kill_agent(B);
    let here = snapshot_dir(&c, A, SNAP);
    // Beside the snapshot there is the disk that it is of, with 24 MiB or more.
    let its = takes(&here);
    let limit = [("ORBD_CAPACITY_DISK_GIB", "100")];
    let start = |c: &mut Cluster, less: u64| {
        c.kill_agent(A);
        let room = format!("agent::gc::orb_room=return({})", 100 * 1024 - less);
        c.start_agent_with(A, &room, &limit);
        c.wait_connected(1);
        std::thread::sleep(A_WHILE); // it has asked what the store has
    };
    let spawn = |c: &Cluster, env: &[(&str, &str)]| {
        assert_ok(&c.dispatch("spawn", "amp-2", env), "spawn");
        assert_ok(&c.dispatch("delete", "amp-2", &[]), "delete");
    };
    start(&mut c, 10);
    unused_for(&here, 11);
    spawn(&c, &[]);
    assert!(here.exists(), "it is not enough");
    start(&mut c, its + 16);
    unused_for(&here, 9);
    spawn(&c, &[]);
    assert!(here.exists(), "it was used lately");
    unused_for(&here, 11);
    spawn(&c, &SNAP);
    assert!(here.exists(), "the orb started from it");
    unused_for(&here, 11);
    spawn(&c, &[]);
    assert!(!here.exists());
    assert_eq!(fetched(&c, A), 0);
    spawn(&c, &[SNAP[0], TIME]);
    assert_eq!(fetched(&c, A), 1);
}

/// The memory of an orb on a host that [`full_of_cache`] made, and what is free there beside the
/// snapshot, in MiB: too little to save the orb. The snapshot has room for two.
const MEMORY: u64 = 12;
const FREE: u64 = 8;

/// Agent-a alone, on a disk with so many MiB free beside the snapshot, which takes 20 or a little
/// more. `first` runs while there is room, and before agent-a has `failpoints`.
fn full_of_cache(
    store: &Store,
    free: u64,
    reserve_gib: &str,
    failpoints: &str,
    first: impl FnOnce(&Cluster),
) -> Cluster {
    let c = Cluster::new(&[A], 4);
    let path = c.root().join("coordinator.yaml");
    let mut yaml = std::fs::read_to_string(&path).unwrap();
    for (from, to) in [
        ("memory_mib: 2048", &*format!("memory_mib: {MEMORY}")),
        ("headroom_gib: 1", "headroom_gib: 0"),
    ] {
        assert!(yaml.contains(from));
        yaml = yaml.replace(from, to);
    }
    std::fs::write(&path, yaml).unwrap();
    let mut c = published_in(c, store, &[A], 20);
    first(&c);
    c.kill_agent(A);
    let all = free + takes(&snapshot_dir(&c, A, SNAP));
    let failpoints = format!("agent::disk_free=return({all});{failpoints}");
    c.start_agent_with(A, &failpoints, &[("ORBD_DISK_RESERVE_GIB", reserve_gib)]);
    c.wait_connected(1);
    wait_until(LONG, "the snapshot to count as free", || {
        reported_free(&c) >= all - 1
    });
    c
}

/// The MiB that agent-a last said are free; 0 if it did not yet.
fn reported_free(c: &Cluster) -> u64 {
    let metrics = c.metrics().unwrap_or_default();
    let name = "orbd_agent_disk_free_bytes{agent=\"agent-a\"} ";
    let bytes = metrics.lines().find_map(|l| l.strip_prefix(name));
    bytes.map_or(0, |b| b.parse::<f64>().unwrap() as u64 / MIB)
}

/// `amp-2` on agent-a keeps its memory, for which the snapshot goes.
fn sleeps_and_wakes(c: &Cluster) {
    let here = snapshot_dir(c, A, SNAP);
    assert!(here.exists());
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
    assert!(!here.exists());
    let orb = || {
        load_orb_state(&state_dir(c, A), c.orb_id("amp-2"))
            .unwrap()
            .unwrap()
    };
    let was = orb().counters;
    assert_eq!((was.checkpoints, was.cold_stops), (1, 0));
    // The coordinator hears of the room within a second.
    let wake = || c.dispatch("spawn", "amp-2", &[]).code == 0;
    wait_until(LONG, "the wake", wake);
    assert_eq!(orb().counters.boots, was.boots, "its programs go on");
}

/// Where cache fills the disk, orbs keep their memory as they go to sleep, also while nobody says
/// what the store has. Only for that does the copy go then, and no new orb is placed on its room.
#[test]
fn cache_yields_to_a_sleep() {
    let store = Store::new("");
    // Asks every second.
    let mut c = full_of_cache(&store, FREE, "0", "waits=return(300)", |c| {
        assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    });
    store.fake.as_ref().unwrap().with(|s| s.fail = Some(503));
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    unused_for(&snapshot_dir(&c, A, SNAP), 300);
    wait_until(LONG, "the snapshot to count no more", || {
        (1..=FREE).contains(&reported_free(&c))
    });
    std::thread::sleep(A_WHILE); // it is looked for what is due
    let job = c.dispatch("spawn", "amp-3", &[]);
    assert!(job.stderr.contains("disk: needs"), "{}", job.stderr);
    sleeps_and_wakes(&c);
}

/// An orb that would need its snapshot for as long as it lives (QEMU) starts from its image if
/// running orbs can only be saved in the snapshot's room.
#[test]
fn no_orb_is_built_on_what_sleeps_need() {
    let store = Store::new("");
    let c = full_of_cache(
        &store,
        FREE,
        "0",
        "fake::builds_on_snapshots=return",
        |_| {},
    );
    assert_ok(&c.dispatch("spawn", "amp-2", &[SNAP[0], TIME]), "spawn");
    assert!(!payload(&c, A, "amp-2").exists());
    sleeps_and_wakes(&c);
}

/// Nor is a wake refused there, just below the reserve.
#[test]
fn cache_yields_to_a_wake() {
    let store = Store::new("");
    let c = full_of_cache(&store, 1024 - 2, "1", "", |_| {});
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert!(!snapshot_dir(&c, A, SNAP).exists());
}

/// Nor a new orb, though it is its own snapshot that takes the room: it starts from its image.
#[test]
fn cache_yields_to_a_new_orb() {
    let store = Store::new("");
    let c = full_of_cache(&store, 1024 - 2, "1", "", |_| {});
    // Not to be fetched again, should it have gone before.
    store.fake.as_ref().unwrap().with(|s| s.fail = Some(503));
    assert_ok(&c.dispatch("spawn", "amp-2", &[SNAP[0], TIME]), "spawn");
    assert!(!snapshot_dir(&c, A, SNAP).exists());
    assert!(!payload(&c, A, "amp-2").exists());
}

/// What the coordinator does not say any more is not taken for stored: the copy stays.
#[test]
fn only_what_is_stored_now_leaves_the_host() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    c.kill_agent(B);
    c.kill_agent(A);
    c.start_agent(A, "waits=return(100)"); // asks every 3 s
    c.wait_connected(1);
    std::thread::sleep(A_WHILE);
    let here = snapshot_dir(&c, A, SNAP);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(4));
    unused_for(&here, 300);
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    assert_ok(&c.dispatch("delete", "amp-2", &[]), "delete");
    std::thread::sleep(A_WHILE);
    assert!(here.exists());
    s.with(|s| s.fail = None);
    store_open(&c);
    wait_until(LONG, "the copy to go", || !here.exists());
}

/// A host that cannot take the orb says so before it fetches anything.
#[test]
fn a_full_host_fetches_nothing() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    c.kill_agent(B);
    only_b_with(&mut c, "agent::admit=return");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.log.clear());
    let job = c.dispatch("spawn", "amp-2", &[SNAP[0], SOON[0]]);
    assert_ne!(job.code, 0, "{}", job.stderr);
    assert!(job.stderr.contains("memory: injected"), "{}", job.stderr);
    assert!(!s.with(|s| s.log.iter().any(|l| l.starts_with("GET data/snap-"))));
}

/// Without a store at the coordinator agents say nothing of it.
#[test]
fn no_store_is_no_trouble() {
    let mut c = Cluster::new(&[A], 4);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    make_disk(&payload(&c, A, "amp-1"), 1);
    assert_ok(&c.dispatch("pause", "amp-1", &SNAP), "pause");
    assert!(snapshot_dir(&c, A, SNAP).exists());
    std::thread::sleep(A_WHILE);
    let log = agent_log(&c, A);
    let said = log.lines().find(|l| l.contains("orbd::agent::snapshots"));
    assert!(said.is_none_or(|l| l.contains("DEBUG")), "{said:?}");
}

/// A damaged snapshot is not used, and is forgotten. The host that has it stores it anew.
#[test]
fn a_damaged_snapshot_is_stored_anew() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    let s = store.fake.as_ref().unwrap();
    let pack = largest(s);
    s.with(|s| {
        let mut b = s.objects[&pack].to_vec();
        let half = b.len() / 2;
        b[half] ^= 1;
        s.objects.insert(pack.clone(), b.into());
    });
    only_b(&mut c);
    assert_ok(&c.dispatch("spawn", "amp-2", &SNAP), "spawn");
    assert!(!payload(&c, B, "amp-2").exists(), "from {pack}");
    let arriving = state_dir(&c, B).join("arriving");
    assert_eq!(std::fs::read_dir(arriving).unwrap().count(), 0);
    let gone = "a project snapshot leaves the store";
    wait_until(LONG, "it to be forgotten", || c_log(&c).contains(gone));

    c.start_agent(A, "");
    wait_until(LONG, "it in the store again", || stored(&c) == 2);
    only_b(&mut c);
    assert_ok(&c.dispatch("spawn", "amp-3", &SNAP), "spawn");
    let was = snapshot_dir(&c, A, SNAP).join("disk.raw");
    assert!(same(&payload(&c, B, "amp-3"), &was));
}

/// An agent that ends in the middle of a fetch, or right after it, starts the orb from the
/// snapshot once it is back, and leaves nothing half fetched.
#[test]
fn a_fetch_survives_its_agent() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    c.kill_agent(B);
    only_b_with(&mut c, "agent::snapshot::fetched=return");
    let job = c.dispatch_bg("spawn", "amp-2", &[SNAP[0], TIME]);
    c.wait_agent_crash(B, LONG);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hold = Some("/data/".into()));
    c.start_agent(B, "");
    wait_until(LONG, "the fetch to hang", || s.with(|s| s.held > 0));
    c.kill_agent(B);
    s.with(|s| s.hold = None);
    c.start_agent(B, "");
    assert_ok(&job.join().unwrap(), "spawn");
    let was = snapshot_dir(&c, A, SNAP).join("disk.raw");
    assert!(same(&payload(&c, B, "amp-2"), &was));
    let arriving = state_dir(&c, B).join("arriving");
    assert!(std::fs::read_dir(arriving).unwrap().next().is_none());
}

fn only_b_with(c: &mut Cluster, failpoints: &str) {
    c.kill_agent(A);
    c.start_agent(B, failpoints);
    c.wait_connected(1);
}

/// What nobody uses leaves the store, also what a new one replaced, and what was never whole;
/// what the new one shares with it stays, and so does all that a fetch needs.
#[test]
fn unused_snapshots_leave_the_store() {
    let store = Store::new("");
    let mut c = published(&store, 24);
    assert_ok(&c.dispatch("spawn", "amp-2", &SNAP), "spawn");
    let on = [A, B]
        .into_iter()
        .find(|a| payload(&c, a, "amp-2").exists());
    let f = std::fs::File::options()
        .write(true)
        .open(payload(&c, on.unwrap(), "amp-2"))
        .unwrap();
    f.write_all_at(&vec![9; 3 << 20], 7 * MIB).unwrap();
    publish(&c, "amp-2", &SNAP2);
    store.put("data/snap-0123/00112233445566778899aabbccddeeff/00112233445566778899aabbccddeeff");
    assert_eq!(families(&store).len(), 2);
    let all = store.names("data/snap-").len();
    // Neither is the first replaced, as nobody used the second yet, nor is the second.
    restart(&mut c, &keep(3600, 1), 2);
    wait_until(LONG, "the stray to go", || families(&store).len() == 1);
    std::thread::sleep(CLEARED);
    assert_eq!(store.names("data/snap-").len(), all - 1);
    assert_ok(&c.dispatch("spawn", "amp-3", &SNAP2), "spawn");
    wait_until(LONG, "the first to go", || {
        store.names("data/snap-").len() < all - 1
    });

    // A fetch goes on, however long nobody named it.
    let second = snapshot_dir(&c, on.unwrap(), SNAP2).join("disk.raw");
    let other = [A, B].into_iter().find(|a| Some(*a) != on).unwrap();
    assert_ok(&c.dispatch("spawn", "amp-4", &SNAP2), "spawn");
    c.kill_agent(on.unwrap());
    c.kill_agent(other);
    let _ = std::fs::remove_dir_all(state_dir(&c, other).join("projects"));
    c.start_agent(other, "");
    restart(&mut c, &keep(8, 8), 1);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hold = Some("/data/snap-".into()));
    let job = c.dispatch_bg("spawn", "amp-5", &[SNAP2[0], TIME]);
    wait_until(LONG, "the fetch to hang", || s.with(|s| s.held > 0));
    std::thread::sleep(Duration::from_secs(10));
    assert!(!families(&store).is_empty());
    s.with(|s| s.hold = None);
    assert_ok(&job.join().unwrap(), "spawn");
    let there = snapshot_dir(&c, other, SNAP2);
    wait_until(LONG, "the snapshot", || there.exists());
    assert!(same(&there.join("disk.raw"), &second));
    wait_until(LONG, "all of them to go", || families(&store).is_empty());
    assert!(!store.names("records/").is_empty(), "orbs stay");
}

/// One that was replaced goes from the store and stays away, though a host has it still.
#[test]
fn replaced_snapshots_stay_away() {
    let store = Store::new("");
    let mut c = published(&store, 4);
    assert_ok(&c.dispatch("spawn", "amp-2", &SNAP), "spawn");
    publish(&c, "amp-2", &SNAP2);
    assert_ok(&c.dispatch("spawn", "amp-3", &SNAP2), "spawn");
    let count = |c: &Cluster, n: u32| {
        let line = format!("project snapshots in the store: {n},");
        c.admin(&["status"]).stdout.contains(&line)
    };
    assert!(count(&c, 2));
    c.kill_coordinator();
    c.start_coordinator(&keep(3600, 1));
    wait_until(LONG, "one to go", || count(&c, 1));
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.log.clear());
    for a in [A, B] {
        c.kill_agent(a);
        c.start_agent(a, "");
    }
    c.wait_connected(2);
    std::thread::sleep(A_WHILE);
    assert!([A, B].iter().any(|a| snapshot_dir(&c, a, SNAP).exists()));
    assert!(count(&c, 1));
    assert!(!s.with(|s| s.log.iter().any(|l| l.starts_with("PUT data/snap-"))));
}

/// Of two hosts with the same snapshot one stores it, and an agent that does not use the store
/// neither stores nor fetches.
#[test]
fn one_of_two_stores_it_and_none_without_the_store() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 8);
    c.kill_agent(B);
    c.start_agent_with(B, "", &[("ORBD_STORE", "off")]);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    // On the agent without.
    c.kill_agent(A);
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn on agent-b");
    make_disk(&payload(&c, B, "amp-2"), 8);
    assert_ok(&c.dispatch("pause", "amp-2", &SNAP), "pause");
    c.start_agent(A, "");
    c.wait_connected(2);
    std::thread::sleep(A_WHILE);
    assert_eq!(stored(&c), 0);
    // Now it does, while the other publishes the same.
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_millis(300));
    c.kill_agent(B);
    c.start_agent(B, "");
    assert_ok(&c.dispatch("pause", "amp-1", &SNAP), "pause");
    wait_until(LONG, "it in the store", || stored(&c) > 0);
    s.with(|s| s.slow_put = Duration::ZERO);
    std::thread::sleep(CLEARED);
    assert_eq!((stored(&c), families(&store).len()), (1, 1));
}
