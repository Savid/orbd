//! What must never be deleted, in the store or on a host: anything of an orb about which there is
//! any doubt.
use super::*;

fn last_full(store: &Store) -> String {
    let names = store.names("records/").into_iter();
    names.filter(|n| n.ends_with("-full")).max().unwrap()
}

fn record(store: &Store, c: &Cluster) -> serde_json::Value {
    let key = std::fs::read_to_string(c.root().join("coordinator/backup.key")).unwrap();
    let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
    let name = last_full(store);
    let remote = store.remote();
    let sealed = store.rt.block_on(remote.read(&name, 16 << 20)).unwrap();
    let plain = orbd_store::crypto::open_record(&key, &name, &sealed).unwrap();
    serde_json::from_slice(&plain).unwrap()
}

/// The copies' time is over from the next start on.
fn keep_no_copies(c: &Cluster) {
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{yaml}  keep_copy_secs: 0\n")).unwrap();
}

/// The coordinator lost all but the key.
fn wipe(c: &mut Cluster, failpoints: &str) {
    c.kill_coordinator();
    let state = c.root().join("coordinator");
    let key = std::fs::read(state.join("backup.key")).unwrap();
    std::fs::remove_dir_all(&state).unwrap();
    std::fs::create_dir(&state).unwrap();
    std::fs::write(state.join("backup.key"), key).unwrap();
    c.start_coordinator(failpoints);
}

/// A record that rots, or that is lost, is written again before the last copy of the orb goes.
#[test]
fn a_record_that_rots_is_written_again() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let s = store.fake.as_ref().unwrap();
    let name = last_full(&store);
    let was = s.with(|s| {
        s.objects
            .insert(name.clone(), b"nonsense".as_slice().into())
    });
    keep_no_copies(&c);
    restart(&mut c, AGAIN, 2);
    wait_until(LONG, "its copy to go", || !has_orb(&c, A, id));
    assert!(s.with(|s| s.objects.get(&name).cloned()) == was);
    wipe(&mut c, "");
    rejoin(&mut c, A);
    rejoin(&mut c, B);
    c.wait_connected(2);
    store_open(&c);
    let r = restore(&c, &["--old-host-off", "--lose-changes"]);
    assert_ok(&r, "restore from what the store has");
}

/// The store lost the record, of an orb that no host has any more: this database has it, too.
#[test]
fn a_lost_record_is_written_again() {
    let store = Store::new("");
    let mut c = asleep_with(&store, &[A], 3, "  keep_copy_secs: 0\n");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    let (id, other) = (c.orb_id("amp-1"), c.orb_id("amp-2"));
    make_disk(&payload_file(&state_dir(&c, A), other), 1);
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
    for o in [id, other] {
        wait_until(LONG, "no copy", || !has_orb(&c, A, o));
    }
    let s = store.fake.as_ref().unwrap();
    let of = |what: &str| store.names(&format!("{what}/orb-{id}/"));
    let lose = || {
        let name = of("records").into_iter().rfind(|n| n.ends_with("-full"));
        s.with(|s| s.objects.remove(&name.unwrap()).unwrap())
    };
    let data = of("data");
    lose();
    restart(&mut c, TIMES, 1);
    assert!(of("records").iter().any(|n| n.ends_with("-full")));
    // And as it runs.
    lose();
    wait_until(LONG, "the record", || {
        of("records").iter().any(|n| n.ends_with("-full"))
    });
    std::thread::sleep(CLEARED);
    assert_eq!(of("data"), data);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// A check finds damage while the store is asked whether a copy may go.
#[test]
fn damage_that_is_found_as_a_copy_goes() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 6);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let r = record(&store, &c);
    let scope = r["scope"].as_str().unwrap();
    let packs: Vec<Pack> = serde_json::from_value(r["disks"][0]["packs"].clone()).unwrap();
    let memory: Ref = serde_json::from_value(r["memory"]["manifest"].clone()).unwrap();
    let s = store.fake.as_ref().unwrap();
    s.with(|s| {
        s.fail_data = true;
        let name = packs[0].name(scope);
        let mut data = s.objects[&name].to_vec();
        let at = data.len() / 2;
        data[at] ^= 1;
        s.objects.insert(name, data.into());
        s.hold = Some(memory.name(scope));
    });
    keep_no_copies(&c);
    restart(&mut c, AGAIN, 1);
    std::thread::sleep(A_WHILE);
    let check = c.admin_bg(&["orb", "check-backup", "--all"]);
    wait_until(LONG, "the damage to its disk to be known", || {
        let status = c.admin(&["status"]).stdout;
        status.contains("missing something in the store")
    });
    assert!(has_orb(&c, A, id), "not yet");
    s.with(|s| s.hold = None);
    let j = check.join().unwrap();
    assert_eq!(j.code, 6, "{}", said(&j));
    std::thread::sleep(CLEARED);
    assert!(has_orb(&c, A, id), "the whole copy");
    s.with(|s| s.fail_data = false);
    wait_until(LONG, "its copy to go once the store has it all", || {
        !has_orb(&c, A, id)
    });
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// `orbd status` counts all that the store holds: what was stored a moment ago, and what nothing
/// needs any more until it is deleted.
#[test]
fn the_size_counts_what_is_still_to_go() {
    let store = Store::new("");
    let c = asleep(&store, &[A], 24);
    stored_on(&c, A);
    let held = || {
        store.fake.as_ref().unwrap().with(|s| {
            let data = s.objects.iter().filter(|(n, _)| n.starts_with("data/"));
            data.map(|(_, d)| d.len() as u64).sum::<u64>()
        })
    };
    let said = || {
        let j: serde_json::Value =
            serde_json::from_str(&c.admin(&["status", "--json"]).stdout).unwrap();
        j["backups"]["stored_bytes"].as_u64().unwrap()
    };
    // Records are small, and counted with the next listing of all.
    let right = || said().abs_diff(held()) < 64 << 10;
    wait_until(LONG, "the first count", right);
    let before = held();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    make_disk(&disk(&c, A), 40);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    assert!(held() > before + 10 * MIB, "{} {before}", held());
    assert!(right(), "{} is said, {} are there", said(), held());
}

/// The memory stays while a host may still take a wake, or not.
#[test]
fn memory_stays_while_a_wake_is_open() {
    let store = Store::new("");
    let c = Cluster::new(&[A, B], 4);
    c.patient(); // the wake is sent before A is found to be silent
    let mut c = asleep_in(c, &store, &[A, B], 6, "");
    stored_on(&c, A);
    restart(&mut c, TIMES, 2);
    assert_eq!(tasks(&store).len(), 2);
    c.signal_agent(A, "STOP");
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    wait_until(LONG, "the wake", || info(&c)["agent_id"] == A);
    wait_until(LONG, "A found silent", || c.connected_agents() == Some(1));
    std::thread::sleep(CLEARED);
    assert_eq!(tasks(&store).len(), 2);
    c.signal_agent(A, "CONT");
    assert_ok(&job.join().unwrap(), "spawn");
    assert_eq!(c.fake_orb(A, "amp-1").counters.restores, 1);
}

/// The first listing of a new coordinator lacks the last whole record, but not the part that came
/// after it.
#[test]
fn a_whole_record_that_a_listing_lacked() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 6);
    stored_on(&c, A);
    let s = store.fake.as_ref().unwrap();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    change_disk(&disk(&c, A), 1);
    let before = store.names("data/").len();
    s.with(|s| s.slow_put = Duration::from_millis(700));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_until(LONG, "a first pack", || store.names("data/").len() > before);
    s.with(|s| s.slow_put = 2 * LONG);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    s.with(|s| s.slow_put = Duration::ZERO);
    wait_until(LONG, "a part", || {
        store.names("records/").iter().any(|n| n.ends_with("-part"))
    });
    let whole = last_full(&store);
    c.kill_agent(A);
    s.with(|s| s.hide = vec![whole.clone()]);
    wipe(&mut c, TIMES);
    store_open(&c);
    s.with(|s| s.hide.clear());
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    std::thread::sleep(CLEARED);
    assert!(store.names("records/").contains(&whole));
    let l = c.admin(&["orb", "backups"]).stdout;
    assert!(l.contains("amp-1"), "it was read in: {l}");
}

/// An orb was deleted, and brought back; then the database from in between is put back. The
/// store's later word counts.
#[test]
fn a_database_from_before_a_deleted_orb_was_restored() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "deleted, in the store", || store.deleted(&c));
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    assert!(!store.deleted(&c));
    c.kill_coordinator();
    put_db_back(&c, &kept);
    c.start_coordinator(TIMES);
    c.wait_connected(2);
    store_open(&c);
    std::thread::sleep(CLEARED);
    assert!(!store.deleted(&c));
    let data = store.names("data/").len();
    assert!(data >= 2, "its disk: {data}");
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "no new orb hides it: {}", said(&j));
    assert_ok(&restore(&c, &["--deleted", "--lose-changes"]), "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// An old database is back for a while, then the newer one: no memory went meanwhile.
#[test]
fn an_old_database_clears_nothing() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    let kept = keep_db(&mut c, 2);
    store_open(&c);
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    c.kill_coordinator();
    let newer: Vec<_> = db_files(&c).iter().map(|f| std::fs::read(f).ok()).collect();
    put_db_back(&c, &kept);
    c.start_coordinator(TIMES);
    c.wait_connected(2);
    store_open(&c);
    std::thread::sleep(CLEARED);
    c.kill_coordinator();
    put_db_back(&c, &newer);
    c.kill_agent(A);
    c.start_coordinator("");
    c.wait_connected(1);
    let j = c.admin(&["orb", "backups", "--use-bucket"]);
    store_open(&c);
    let j = (said(&j), c.dispatch("spawn", "amp-1", &[]));
    assert_ok(&j.1, &j.0);
    assert!(said(&j.1).contains("the orb woke from memory, with its programs"));
}

/// Nobody has the orb after the coordinator was lost, and an operator said that all hosts are
/// back: the store keeps it.
#[test]
fn an_orb_that_nobody_claims_stays() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    c.kill_agent(A);
    let data = store.names("data/");
    wipe(&mut c, TIMES);
    store_open(&c);
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    std::thread::sleep(CLEARED);
    assert_eq!(store.names("data/"), data);
}

/// A host is back with an older copy of an orb, which may go, and the orb is to go there.
#[test]
fn a_fetch_replaces_an_older_copy() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let to = |c: &Cluster, on: &str| c.admin(&["orb", "move", "amp-1", "--to", on]);
    assert_ok(&to(&c, B), "move");
    c.kill_agent(A);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    change_disk(&disk(&c, B), 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, B);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_get = Duration::from_secs(1));
    c.start_agent(A, "");
    c.wait_connected(2);
    assert_ok(&to(&c, A), "move");
    // When that was last logged.
    let last = |log: &str, what: &str| {
        let log = std::fs::read_to_string(c.root().join(log)).unwrap();
        let line = log.lines().rfind(|l| l.contains(what))?;
        Some(line.split(' ').next().unwrap().to_owned())
    };
    assert_eq!(last("coordinator.log", "could not fetch"), None);
    let began = last("coordinator.log", "an agent fetches an orb").unwrap();
    let gone = last("agent-agent-a.log", "deleted this host's copy");
    assert!(gone.is_none_or(|at| at < began));
}

/// The store hears of an orb's use only while the delete runs: it hears of that too, and the
/// thread starts over at once. Earlier builds gave the use the number of the delete.
#[test]
fn a_use_that_the_store_hears_of_during_the_delete() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    wait_backup(&c);
    let old = c.orb_id("amp-1");
    c.kill_agent(A);
    c.start_agent(A, "fake::delete::delay=return(600000)");
    c.wait_connected(1);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail_marks = true);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let delete = c.dispatch_bg("delete", "amp-1", &[]);
    c.wait_open_command("amp-1");
    // It forgets what it was about to say.
    c.kill_coordinator();
    s.with(|s| s.fail_marks = false);
    c.start_coordinator("");
    used_on(&c, &store, A);
    let mut used = store.place(&c);
    c.kill_agent(A);
    c.start_agent(A, "");
    assert_ok(&delete.join().unwrap(), "delete");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb");
    assert_ne!(c.orb_id("amp-1"), old);
    let deleted = |c: &Cluster| {
        wait_until(LONG, "that it is deleted, in the store", || {
            store.deleted(c)
        });
    };
    deleted(&c);

    c.kill_coordinator();
    used["generation"] = store.place(&c)["generation"].clone();
    let key = std::fs::read_to_string(c.root().join("coordinator/backup.key")).unwrap();
    let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
    let of_it = format!("records/orb-{old}/");
    let last = store.names(&of_it).into_iter().max().unwrap();
    let last: u64 = last[of_it.len()..][..12].parse().unwrap();
    let name = format!("{of_it}{:012}-{}-place", last + 1, "ab".repeat(16));
    let plain = serde_json::to_vec(&used).unwrap();
    let sealed = orbd_store::crypto::seal_record(&key, &name, &plain).unwrap();
    s.with(|s| s.objects.insert(name, sealed.into()));
    assert!(!store.deleted(&c));
    c.start_coordinator("");
    deleted(&c);
}

/// Compares every second. Of what nothing needs, only memory that was replaced goes meanwhile.
const SOON: &str = "coordinator::clear::times=return(1/1000/2)";

/// An orb asleep, and an object of it that nothing needs.
fn with_stray(store: &Store) -> (Cluster, String) {
    let c = asleep(store, &[A], 3);
    stored_on(&c, A);
    let stray = format!("data/orb-{}/{1}/{1}", c.orb_id("amp-1"), "ab".repeat(16));
    store.put(&stray);
    (c, stray)
}

fn db(c: &Cluster) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.busy_timeout(LONG).unwrap();
    db
}

fn unneeded(c: &Cluster) -> Vec<String> {
    let db = db(c);
    let mut st = db.prepare("SELECT name FROM unneeded").unwrap();
    let names = st.query_map([], |r| r.get(0)).unwrap();
    names.collect::<rusqlite::Result<_>>().unwrap()
}

/// The coordinator runs until it has written down that nothing needs `stray`, and ends. Then it had
/// seen that for a day.
fn a_day_passes(c: &mut Cluster, stray: &String, agents: usize) {
    restart(c, SOON, agents);
    wait_until(LONG, "what nothing needs, written down", || {
        unneeded(c).contains(stray)
    });
    end_between_listings(c, stray);
    let sql = "UPDATE unneeded SET for_ms = 1000000";
    assert!(db(c).execute(sql, []).unwrap() > 0);
}

/// Kills the coordinator while it does not compare.
fn end_between_listings(c: &mut Cluster, stray: &String) {
    for _ in 0..20 {
        c.kill_coordinator();
        if unneeded(c).contains(stray) {
            return;
        }
        restart(c, SOON, 1);
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("it always compares");
}

/// Memory that a later sleep replaced goes soon. That of the last sleep does not, though the orb
/// woke: its host may be lost. Nor does anything else.
#[test]
fn replaced_memory_goes_soon() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    restart(&mut c, SOON, 2);
    let first = store.names("data/");
    let stray = format!("data/orb-{}/{1}/{1}", c.orb_id("amp-1"), "ab".repeat(16));
    store.put(&stray);
    assert_eq!(tasks(&store).len(), 3, "disk, memory and the stray object");
    use_it(&c, 1);
    std::thread::sleep(CLEARED);
    let there = |names: &[String]| {
        let now = store.names("data/");
        names.iter().filter(|n| now.contains(n)).count()
    };
    assert_eq!(there(&first), first.len(), "it was only used");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    wait_until(LONG, "the replaced memory to go", || {
        there(&first) < first.len()
    });
    std::thread::sleep(CLEARED);
    // The first disk, the stray object, what is new of the disk, and the last memory.
    let left = tasks(&store);
    assert_eq!(left.len(), 4, "{left:?}");
    assert!(left.contains(&"ab".repeat(16)));
    assert!(there(&first) > 0);
    let full = |n: &&String| n.ends_with("-full");
    assert_eq!(store.names("records/").iter().filter(full).count(), 2);
    store.check(&c);
    let on = info(&c)["copies_on"][0].as_str().unwrap().to_owned();
    c.kill_agent(if on == A { A } else { B });
    c.wait_connected(1);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn elsewhere");
    assert!(said(&j).contains("the orb woke from memory, with its programs"));
}

/// The day goes on after a restart, but only for what is still not needed.
#[test]
fn the_day_goes_on_after_a_restart() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    let needed = store.names("data/");
    let needed: Vec<_> = needed.into_iter().filter(|n| *n != stray).collect();
    a_day_passes(&mut c, &stray, 1);
    // Whatever the database says of what is needed.
    let (now, claim) = (db(&c), "SELECT DISTINCT claim FROM unneeded");
    let claim: String = now.query_row(claim, [], |r| r.get(0)).unwrap();
    for n in &needed {
        let sql = "INSERT INTO unneeded(name, claim, for_ms) VALUES (?1, ?2, 9000000000000000000)";
        now.execute(sql, [n, &claim]).unwrap();
    }
    drop(now);
    restart(&mut c, SOON, 1);
    wait_until(LONG, "the stray object to go", || {
        !store.names("data/").contains(&stray)
    });
    std::thread::sleep(CLEARED);
    assert_eq!(store.names("data/"), needed);
    assert!(!unneeded(&c).iter().any(|n| needed.contains(n)));
    store.check(&c);
}

/// Somebody else had the store in between: an orbd that knows nothing of this leaves nothing but
/// its claim.
#[test]
fn the_day_begins_anew_after_another_owner() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    a_day_passes(&mut c, &stray, 1);
    let last = store.names("owners/").pop().unwrap();
    let mut p: Vec<&str> = last["owners/".len()..].split('-').collect();
    let number = format!("{:06}", p[0].parse::<u64>().unwrap() + 1);
    p[0] = &number;
    store.put(&format!("owners/{}", p.join("-")));
    stays(&mut c, &store, &stray);
}

/// The coordinator ended while it compared: it may just have seen that something was needed.
#[test]
fn the_day_begins_anew_after_a_listing_cut_short() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    a_day_passes(&mut c, &stray, 1);
    // At the first listing, and at one after what the first showed was written down.
    for nth in ["1*return", "1*off->1*return"] {
        let dies = format!("{SOON};coordinator::clear::listed={nth}");
        restart(&mut c, &dies, 0);
        c.wait_coordinator_crash(LONG);
        assert!(unneeded(&c).is_empty(), "{nth}");
        stays(&mut c, &store, &stray);
    }
}

/// The database lacks what the store has, as an old copy of it does.
#[test]
fn the_day_begins_anew_with_an_old_database() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    a_day_passes(&mut c, &stray, 1);
    let sql = "DELETE FROM places";
    db(&c).execute(sql, []).unwrap();
    let sql = "DELETE FROM backups";
    assert!(db(&c).execute(sql, []).unwrap() > 0);
    stays(&mut c, &store, &stray);
}

/// Nothing goes that was to go within a few seconds if the day went on.
fn stays(c: &mut Cluster, store: &Store, stray: &String) {
    restart(c, SOON, 1);
    wait_until(LONG, "what nothing needs, written down", || {
        unneeded(c).contains(stray)
    });
    std::thread::sleep(2 * CLEARED);
    assert!(store.names("data/").contains(stray));
    store.check(c);
}

/// Nor is anything written down of a listing after which not all could be compared.
#[test]
fn a_failure_while_it_compares_is_not_written_down() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    // So long that it does something else before the next listing.
    restart(&mut c, "coordinator::clear::times=return(6/6)", 1);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.keeps_all = true);
    // It may have been cleared before that.
    store.put(&stray);
    wait_until(LONG, "a failure", || {
        c_log(&c).contains("the store is not cleared")
    });
    for _ in 0..40 {
        assert!(unneeded(&c).is_empty());
        std::thread::sleep(Duration::from_millis(100));
    }
    s.with(|s| s.keeps_all = false);
    wait_until(LONG, "the stray object to go", || {
        !store.names("data/").contains(&stray)
    });
    store.check(&c);
}

/// For how long nothing needed the object, as it is written down.
fn seen_for(c: &Cluster, name: &String) -> Option<Duration> {
    let sql = "SELECT for_ms FROM unneeded WHERE name = ?1";
    let ms = db(c).query_row(sql, [name], |r| r.get::<_, i64>(0)).ok()?;
    Some(Duration::from_millis(ms as u64))
}

/// What one process saw counts for the next one, and the time between them does not.
#[test]
fn only_what_was_seen_counts_after_a_restart() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    restart(&mut c, SOON, 1);
    let before = loop {
        wait_until(LONG, "it to be seen for a while", || {
            seen_for(&c, &stray).is_some_and(|t| t > Duration::from_secs(5))
        });
        c.kill_coordinator();
        // Not if it was just comparing.
        if let Some(t) = seen_for(&c, &stray) {
            break t;
        }
        restart(&mut c, SOON, 1);
    };
    std::thread::sleep(Duration::from_secs(20));
    let again = Instant::now();
    restart(&mut c, SOON, 1);
    let mut now = None;
    wait_until(LONG, "it to be written down again", || {
        now = seen_for(&c, &stray);
        now.is_some()
    });
    let now = now.unwrap();
    assert!(now >= before, "{now:?} after {before:?}");
    assert!(now <= before + again.elapsed(), "{now:?} after {before:?}");
}

fn tasks_of_memory(c: &Cluster, which: &str) -> Vec<String> {
    let db = db(c);
    let sql = format!("SELECT task FROM memories WHERE {which}");
    let mut st = db.prepare(&sql).unwrap();
    let tasks = st.query_map([], |r| r.get(0)).unwrap();
    tasks.collect::<rusqlite::Result<_>>().unwrap()
}

/// Memory that was replaced has not been needed for a while before it goes.
#[test]
fn replaced_memory_waits() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let [memory] = &tasks_of_memory(&c, "backup IS NOT NULL")[..] else {
        panic!("one sleep");
    };
    restart(&mut c, "coordinator::clear::times=return(1/1000/15)", 1);
    let woke = Instant::now();
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    wait_until(LONG, "the replaced memory to go", || {
        !tasks(&store).contains(memory)
    });
    assert!(woke.elapsed() >= Duration::from_secs(15));
    store.check(&c);
}

/// All of a large memory goes soon, though not at once: also if the store refuses to delete, or the
/// coordinator dies, after its key is gone.
#[test]
fn large_memory_goes_soon() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let [memory] = &tasks_of_memory(&c, "backup IS NOT NULL")[..] else {
        panic!("one sleep");
    };
    let of_it = format!("data/orb-{}/{memory}/", c.orb_id("amp-1"));
    let s = store.fake.as_ref().unwrap();
    s.with(|s| {
        for n in 0..450 {
            s.objects.insert(format!("{of_it}{n:032x}"), "x".into());
        }
    });
    let all = s.names(&of_it).len();
    let dies = format!("{SOON};coordinator::clear::deleted=1*return");
    restart(&mut c, &dies, 1);
    s.with(|s| s.keeps_all = true);
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_until(LONG, "a failure", || {
        c_log(&c).contains("the store is not cleared")
    });
    assert_eq!(s.names(&of_it).len(), all);
    // Nobody is to wake the orb from what may be gone in part.
    let without = tasks_of_memory(&c, "length(sealed) = 0");
    assert_eq!(without, std::slice::from_ref(memory));
    s.with(|s| s.keeps_all = false);
    c.wait_coordinator_crash(LONG);
    let left = s.names(&of_it).len();
    assert!(0 < left && left < all, "{left} of {all}");
    restart(&mut c, SOON, 1);
    wait_until(LONG, "all of it to go", || s.names(&of_it).is_empty());
    wait_until(LONG, "nothing to be known of it", || {
        !tasks_of_memory(&c, "1").contains(memory)
    });
    wait_backup(&c);
    store.check(&c);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    assert!(said(&j).contains("the orb woke from memory, with its programs"));
}

/// What nothing needs cannot be written down, nor what was be deleted: the store is cleared all the
/// same, of snapshots too.
#[test]
fn it_clears_what_it_cannot_write_down() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    c.kill_coordinator();
    let sql = "CREATE TABLE IF NOT EXISTS unneeded (
                   name TEXT PRIMARY KEY, claim TEXT NOT NULL, for_ms INTEGER NOT NULL);
               INSERT INTO unneeded VALUES ('before', 'a claim', 1);
               CREATE TRIGGER no BEFORE INSERT ON unneeded
               BEGIN SELECT RAISE(ABORT, 'no room'); END;
               CREATE TRIGGER nor BEFORE DELETE ON unneeded
               BEGIN SELECT RAISE(ABORT, 'no room'); END;";
    db(&c).execute_batch(sql).unwrap();
    let snapshot = format!("data/snap-{0}/{0}/{0}", "ab".repeat(16));
    store.put(&snapshot);
    c.start_coordinator(TIMES);
    c.wait_connected(1);
    store_open(&c);
    wait_until(LONG, "all that nothing needs to go", || {
        let names = store.names("data/");
        !names.contains(&stray) && !names.contains(&snapshot)
    });
    assert!(c_log(&c).contains("cannot be written down"));
    assert!(!c_log(&c).contains("the store is not cleared"));
    store.check(&c);

    // What is from before goes as soon as it can, long before the next listing.
    c.kill_coordinator();
    assert!(unneeded(&c).contains(&"before".to_owned()));
    let failed = |c: &Cluster| c_log(c).matches("needed before cannot be deleted").count();
    let before = failed(&c);
    c.start_coordinator("coordinator::clear::times=return(1000/1000)");
    wait_until(LONG, "a listing", || failed(&c) > before);
    std::thread::sleep(CLEARED);
    db(&c).execute_batch("DROP TRIGGER nor;").unwrap();
    wait_until(LONG, "that to go", || unneeded(&c).is_empty());
}

/// The store lacks a record that this database has. A try to open it sees that, writes the record
/// again, and fails; the next one finds nothing amiss. The day does not go on.
#[test]
fn the_day_begins_anew_though_the_next_try_finds_nothing() {
    let store = Store::new("");
    let (mut c, stray) = with_stray(&store);
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    a_day_passes(&mut c, &stray, 1);
    let mut full = store.names("records/");
    full.retain(|n| n.ends_with("-full"));
    let lost = full.pop().unwrap();
    let s = store.fake.as_ref().unwrap();
    let owners = store.names("owners/").len();
    s.with(|s| {
        s.objects.remove(&lost).unwrap();
        s.log.clear();
        s.slow_put = Duration::from_secs(2);
    });
    let failed = |c: &Cluster| c_log(c).matches("there are no backups").count();
    let before = failed(&c);
    c.start_coordinator(SOON);
    let has = |what: String| s.with(|s| s.log.contains(&what));
    // It is not there. Then it is written, and to be read again.
    wait_until(LONG, "the record to be missed", || {
        has(format!("GET {lost}"))
    });
    s.with(|s| s.hold = Some(lost.clone()));
    wait_until(LONG, "it to be read again", || {
        s.with(|s| s.held > 0) && has(format!("PUT {lost}"))
    });
    s.with(|s| {
        s.fail = Some(500);
        s.hold = None;
        s.slow_put = Duration::ZERO;
    });
    wait_until(LONG, "the try to fail", || failed(&c) > before);
    assert!(s.with(|s| s.objects.contains_key(&lost)));
    s.with(|s| s.fail = None);
    c.wait_connected(1);
    store_open(&c);
    wait_until(LONG, "what nothing needs, written down", || {
        unneeded(&c).contains(&stray)
    });
    std::thread::sleep(2 * CLEARED);
    assert_eq!(store.names("owners/").len(), owners + 1, "one process");
    assert!(store.names("data/").contains(&stray));
    store.check(&c);
}

/// An orb is deleted, and nothing needs its data for a day. A copy of the database is made then, and
/// the orb is restored. The copy is put back, and listings lack the one statement that says that the
/// orb was restored. The coordinator looks for a while itself before anything goes, and so finds it.
#[test]
fn an_old_database_and_a_listing_that_lacks_a_statement() {
    const LOOKS: &str = "coordinator::clear::times=return(1/1000/2/25)";
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    restart(&mut c, LOOKS, 2);
    let data = store.names("data/");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    wait_until(LONG, "that it is deleted, in the store", || {
        store.deleted(&c)
    });
    wait_until(LONG, "its data not to be needed", || {
        let now = unneeded(&c);
        data.iter().all(|n| now.contains(n))
    });
    let copy = c.root().join("copy.sqlite");
    let into = [copy.to_str().unwrap()];
    db(&c).execute("VACUUM INTO ?1", into).unwrap();
    let old = rusqlite::Connection::open(&copy).unwrap();
    let sql = "UPDATE unneeded SET for_ms = 1000000";
    assert!(old.execute(sql, []).unwrap() > 0, "copied as it compared");
    drop(old);
    assert_ok(&restore(&c, &["--deleted"]), "restore");
    assert!(!store.deleted(&c));
    let mut places = store.names("records/");
    places.retain(|n| n.ends_with("-place"));
    c.kill_coordinator();
    c.kill_agent(A);
    c.kill_agent(B);
    put_db_back(&c, &[Some(std::fs::read(&copy).unwrap()), None, None]);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hide = places.into_iter().max().into_iter().collect());
    c.start_coordinator(LOOKS);
    store_open(&c);
    wait_until(LONG, "what the old database says, to count", || {
        seen_for(&c, &data[0]).is_some_and(|t| t > Duration::from_secs(900))
    });
    std::thread::sleep(2 * CLEARED);
    assert_eq!(store.names("data/"), data);
    // Another listing has it.
    s.with(|s| s.hide.clear());
    wait_until(LONG, "its data to be needed again", || {
        !unneeded(&c).contains(&data[0])
    });
    std::thread::sleep(CLEARED);
    assert!(
        !unneeded(&c).contains(&data[0]),
        "not only while it compares"
    );
    assert_eq!(store.names("data/"), data);
}

/// All that is stored under the task of the memory that the orb sleeps with, or did last.
fn of_memory(store: &Store, c: &Cluster) -> (String, Vec<String>) {
    let memory = &record(store, c)["memory"]["manifest"];
    let memory: Ref = serde_json::from_value(memory.clone()).unwrap();
    let task = hex::encode(memory.task);
    let of_it = format!("data/orb-{}/{task}/", c.orb_id("amp-1"));
    let names = store.fake.as_ref().unwrap().names(&of_it);
    (of_it, names)
}

fn with_its_programs(c: &Cluster) {
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    let says = "the orb woke from memory, with its programs";
    assert!(said(&j).contains(says), "{}", said(&j));
}

/// The upload of large memory writes manifests on the way, which no record names. After a day the
/// orb still wakes with its programs on another host.
#[test]
fn memory_stays_with_what_its_upload_left() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 3);
    stored_on(&c, A);
    for a in [A, B] {
        c.kill_agent(a);
        c.start_agent(a, "agent::upload::small=return");
    }
    c.wait_connected(2);
    use_it(&c, 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    wait_backup(&c);
    let (_, names) = of_memory(&store, &c);
    let packs = record(&store, &c)["memory"]["packs"]
        .as_array()
        .unwrap()
        .len();
    assert!(names.len() > packs + 1, "manifests between: {names:?}");
    restart(&mut c, TIMES, 2);
    std::thread::sleep(2 * CLEARED);
    store.check(&c);
    let on = info(&c)["copies_on"][0].as_str().unwrap().to_owned();
    c.kill_agent(if on == A { A } else { B });
    c.wait_connected(1);
    with_its_programs(&c);
}

/// An orb asleep for a day with one more object beside its memory, as an earlier try leaves it, and
/// a restart late in that day. `lacks`: listings leave out the memory itself.
fn a_day_beside_memory(store: &Store, lacks: bool) -> Cluster {
    let mut c = asleep(store, &[A, B], 3);
    stored_on(&c, A);
    let s = store.fake.as_ref().unwrap();
    let (of_it, named) = of_memory(store, &c);
    if lacks {
        s.with(|s| s.hide = named);
    }
    let left = format!("{of_it}{}", "ab".repeat(16));
    // That a day passes is seen by this one.
    let stray = format!("data/orb-{}/{1}/{1}", c.orb_id("amp-1"), "cd".repeat(16));
    store.put(&left);
    store.put(&stray);
    a_day_passes(&mut c, &stray, 2);
    restart(&mut c, SOON, 2);
    wait_until(LONG, "the stray object to go", || {
        !store.names("data/").contains(&stray)
    });
    std::thread::sleep(CLEARED);
    s.with(|s| s.hide.clear());
    c
}

#[test]
fn memory_stays_with_what_was_left_beside_it() {
    std::thread::scope(|s| {
        for lacks in [false, true] {
            s.spawn(move || {
                let store = Store::new("");
                let mut c = a_day_beside_memory(&store, lacks);
                store.check(&c);
                c.kill_agent(A);
                c.wait_connected(1);
                with_its_programs(&c);
            });
        }
    });
}

/// After that day the orb wakes and its host is lost, or it is deleted: it can still be restored with
/// its memory. A day begins then for all of that.
#[test]
fn memory_has_a_day_of_its_own() {
    std::thread::scope(|s| {
        for deleted in [false, true] {
            s.spawn(move || {
                let store = Store::new("");
                let mut c = a_day_beside_memory(&store, false);
                let (of_it, names) = of_memory(&store, &c);
                let what = if deleted { "delete" } else { "spawn" };
                assert_ok(&c.dispatch(what, "amp-1", &[]), what);
                wait_until(LONG, "its memory not to be needed", || {
                    let now = unneeded(&c);
                    names.iter().all(|n| now.contains(n))
                });
                std::thread::sleep(CLEARED);
                assert_eq!(store.fake.as_ref().unwrap().names(&of_it), names);
                let how = if deleted {
                    "--deleted"
                } else {
                    "--lose-changes"
                };
                if !deleted {
                    let on = info(&c)["agent_id"].as_str().unwrap().to_owned();
                    lose(&mut c, if on == A { A } else { B });
                }
                assert_ok(&c.admin(&["orb", "restore", "amp-1", how]), "restore");
                with_its_programs(&c);
            });
        }
    });
}
