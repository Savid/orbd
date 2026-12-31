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
    let c = asleep(store, &[A, B], mib);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    publish(&c, "amp-1", &SNAP);
    c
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

/// While the store is away orbs start from their image, at once, or soon if it goes away in the
/// middle of a fetch. Later ones have the snapshot.
#[test]
fn without_the_store_orbs_start_from_their_image() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    c.kill_agent(A);
    c.kill_agent(B);
    c.start_agent(B, "");
    c.wait_connected(1);
    let s = store.fake.as_ref().unwrap();
    for (n, hold) in [(2, None), (3, Some("/data/".to_owned()))] {
        s.with(|s| (s.fail, s.hold) = (hold.is_none().then_some(503), hold));
        let orb = format!("amp-{n}");
        let t = Instant::now();
        let job = c.dispatch("spawn", &orb, &[SNAP[0], TIME]);
        assert_ok(&job, "spawn without the store");
        assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
        assert!(!payload(&c, B, &orb).exists());
        s.with(|s| (s.fail, s.hold) = (None, None));
        store_open(&c);
    }
    wait_until(LONG, "the snapshot after all", || {
        c.dispatch("spawn", "amp-4", &SNAP);
        let there = payload(&c, B, "amp-4").exists();
        c.dispatch("delete", "amp-4", &[]);
        there
    });
}

/// A damaged snapshot is not used, and is forgotten. The host that has it stores it anew.
#[test]
fn a_damaged_snapshot_is_stored_anew() {
    let store = Store::new("");
    let mut c = published(&store, 8);
    let s = store.fake.as_ref().unwrap();
    let pack = s.with(|s| {
        let packs = s.objects.iter_mut();
        let (name, o) = packs
            .filter(|(n, _)| n.starts_with("data/snap-"))
            .max_by_key(|(_, o)| o.len())
            .unwrap();
        let mut b = o.to_vec();
        let half = b.len() / 2;
        b[half] ^= 1;
        *o = b.into();
        name.clone()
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
    let gets = || s.with(|s| s.log.iter().filter(|l| l.starts_with("GET data/")).count());
    let before = gets();
    c.start_agent(B, "");
    c.wait_connected(1);
    std::thread::sleep(A_WHILE);
    assert_eq!(gets(), before);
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
    c.kill_agent(on.unwrap());
    let other = [A, B].into_iter().find(|a| Some(*a) != on).unwrap();
    c.kill_agent(other);
    let _ = std::fs::remove_dir_all(state_dir(&c, other).join("projects"));
    c.start_agent(other, "waits=return(1)"); // it may take its time
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_get = Duration::from_secs(3)); // the manifest, and then the rest
    restart(&mut c, &keep(4, 4), 1);
    let second = snapshot_dir(&c, on.unwrap(), SNAP2).join("disk.raw");
    assert_ok(&c.dispatch("spawn", "amp-4", &[SNAP2[0], TIME]), "spawn");
    // Unless it was gone by then.
    let began = "orbd_project_snapshot_placements_total{result=\"fetch\"} 1";
    if c.metrics().unwrap().contains(began) {
        assert!(same(&payload(&c, other, "amp-4"), &second));
    }
    wait_until(LONG, "all of them to go", || families(&store).is_empty());
    assert!(!store.names("records/").is_empty(), "orbs stay");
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
