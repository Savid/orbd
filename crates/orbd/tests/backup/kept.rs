//! What is not deleted although it looks as if it could be: the only whole copy of an orb, one that
//! slept long by a wrong clock or an old database, one that another bucket does not have.

use super::*;

/// Idle orbs are looked for every 6 s then ...
const OFTEN: u32 = 10;
/// ... and longer than that.
const A_LOOK: Duration = Duration::from_secs(9);

/// A pack of the last backup's `of`: its disk or its memory.
pub(super) fn a_pack(store: &Store, c: &Cluster, of: &str) -> String {
    let key = std::fs::read_to_string(c.root().join("coordinator/backup.key")).unwrap();
    let key: [u8; 32] = hex::decode(key.trim()).unwrap().try_into().unwrap();
    let full = store.names("records/").into_iter();
    let name = full.filter(|n| n.ends_with("-full")).max().unwrap();
    let sealed = store
        .rt
        .block_on(store.remote().read(&name, 16 << 20))
        .unwrap();
    let plain = orbd_store::crypto::open_record(&key, &name, &sealed).unwrap();
    let r: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    let packs = match of {
        "memory" => &r["memory"]["packs"],
        _ => &r["disks"][0]["packs"],
    };
    let packs: Vec<Pack> = serde_json::from_value(packs.clone()).unwrap();
    packs.last().unwrap().name(r["scope"].as_str().unwrap())
}

/// The store loses `pack`, and takes no data until [`takes_data`].
pub(super) fn loses(store: &Store, c: &mut Cluster, pack: &str, agents: usize) {
    store.fake.as_ref().unwrap().with(|s| {
        s.fail_data = true;
        s.objects.remove(pack).unwrap();
    });
    restart(c, "", agents);
    wait_until(LONG, "that it is damaged", || {
        let status = c.admin(&["status"]).stdout;
        status.contains("missing something in the store")
    });
}
pub(super) fn takes_data(store: &Store) {
    store.fake.as_ref().unwrap().with(|s| s.fail_data = false);
}

/// The store lost some of an orb, and the host that is to go has the only whole copy.
#[test]
fn a_host_with_the_last_whole_copy() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let pack = a_pack(&store, &c, "disk");
    loses(&store, &mut c, &pack, 2);
    let only = "amp-1: this agent has a copy, and maybe the only whole one";
    let closed = c.admin(&["agent", "close", A]);
    assert!(said(&closed).contains(only), "{}", said(&closed));
    refused(&c.admin(&["agent", "remove", A]), only);
    // It is stored again from there, and then the host is empty.
    takes_data(&store);
    wait_until(Duration::from_secs(180), "the host to be empty", || {
        c.admin(&["agent", "remove", A]).code == 0
    });
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(info(&c)["agent_id"], B);
}

/// By force it goes, and what may be lost is said.
#[test]
fn a_host_with_the_last_whole_copy_by_force() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let pack = a_pack(&store, &c, "disk");
    loses(&store, &mut c, &pack, 1);
    let r = c.admin(&["agent", "remove", A, "--force"]);
    assert_ok(&r, "remove");
    let only = "amp-1: this agent has a copy, and maybe the only whole one";
    assert!(said(&r).contains(only), "{}", said(&r));
}

/// The orb's agent was removed, the store lost some of the orb, and another agent has a copy: it
/// is not given up, and wakes from there.
#[test]
fn an_orb_that_lacks_some_of_its_disk_is_not_given_up() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let pack = a_pack(&store, &c, "disk");
    assert_ok(&move_to_b(&c, &[]), "move");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    assert_eq!(info(&c)["agent_id"], B);
    loses(&store, &mut c, &pack, 2);
    lose(&mut c, B);
    refused(
        &c.admin(&["orb", "delete", "--force", "amp-1"]),
        "`orbd orb restore amp-1`",
    );
    assert!(has_orb(&c, A, id));
    assert_ok(&restore_any(&c), "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), runs(&c, A, id)), (id, true));
}
/// The orb's agent was removed while the coordinator runs without `backup:`. What it has a backup
/// of is not given up, and is all there once the store is back. Then it can be deleted.
#[test]
fn without_its_store_nothing_that_is_in_it_is_given_up() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    assert_ok(&move_to_b(&c, &[]), "move");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    c.kill_coordinator();
    std::fs::write(&path, yaml.split("backup:").next().unwrap()).unwrap();
    c.start_coordinator("");
    c.wait_connected(2);
    lose(&mut c, B);
    refused(
        &c.admin(&["orb", "delete", "--force", "amp-1"]),
        "put `backup:` back",
    );
    std::fs::write(&path, yaml).unwrap();
    restart(&mut c, "", 1);
    let delete = ["orb", "delete", "--force", "amp-1"];
    refused(&c.admin(&delete), "delete it after that");
    assert!(has_orb(&c, A, id));
    assert_ok(&restore_any(&c), "restore");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), runs(&c, A, id)), (id, true));
    assert_ok(&c.admin(&delete), "delete");
    wait_until(LONG, "deleted, in the store", || store.deleted(&c));
}

fn restore_any(c: &Cluster) -> Job {
    c.admin(&["orb", "restore", "amp-1", "--lose-changes"])
}

/// The orb went to sleep `days` ago, by the coordinator's database, which is `age` days old.
fn slept_ago(c: &Cluster, days: u64, age: f64) {
    let db = rusqlite::Connection::open(&db_files(c)[0]).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.unwrap().as_millis() as i64;
    let ms = now - days as i64 * 86_400_000;
    let slept = "UPDATE orbs SET observation_json =
                 json_set(observation_json, '$.observed_at_unix_ms', ?1)";
    assert_eq!(db.execute(slept, [ms]).unwrap(), 1);
    let noted = "INSERT OR REPLACE INTO meta(key, value) VALUES ('clock_noted_ms', ?1)";
    db.execute(noted, [now - (age * 86_400_000.0) as i64])
        .unwrap();
    db.execute("DELETE FROM requests", []).unwrap();
    let _ = db.pragma_update(None, "wal_checkpoint", "TRUNCATE");
}
fn asks(c: &Cluster) -> bool {
    let status = c.admin(&["status"]).stdout;
    status.contains("no orb is deleted for sleeping long")
}

/// The coordinator's database is put back from a copy of `age` days ago, when the orb slept. It was
/// used since. `away`: its agent is back only later.
fn an_old_database(age: f64, with_store: bool, away: bool) {
    let store = Store::new("");
    let mut c = Cluster::new(&[A], 4);
    c.waits = OFTEN;
    if with_store {
        c = asleep_in(c, &store, &[A], 3, "");
        stored_on(&c, A);
    } else {
        c.start_all();
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        make_disk(&disk(&c, A), 1);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    }
    let id = c.orb_id("amp-1");
    c.kill_coordinator();
    slept_ago(&c, 31, age);
    let kept: Vec<_> = db_files(&c).iter().map(|f| std::fs::read(f).ok()).collect();
    c.start_coordinator("");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    change_disk(&disk(&c, A), 1);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    if with_store {
        stored_on(&c, A);
    }
    let was = std::fs::read(disk(&c, A)).unwrap();
    c.kill_coordinator();
    if away {
        c.kill_agent(A);
    }
    put_db_back(&c, &kept);
    c.start_coordinator("");
    std::thread::sleep(A_LOOK);
    // One of less than a day shows by what others know: nobody is there yet.
    assert_eq!(asks(&c), age > 1.0 || with_store || !away);
    if away {
        c.start_agent(A, "");
        c.wait_connected(1);
        std::thread::sleep(A_LOOK);
        assert!(asks(&c));
    }
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    assert!(!log.contains("idle TTL"));
    let path = payload_file(&state_dir(&c, A), id);
    assert!(has_orb(&c, A, id) && std::fs::read(path).unwrap() == was);
}
#[test]
fn an_old_database_deletes_no_orb_that_was_used() {
    an_old_database(31.0, false, true);
}
#[test]
fn a_database_of_yesterday_deletes_no_orb_of_an_agent_that_is_away() {
    an_old_database(0.8, false, true);
}
#[test]
fn a_database_of_yesterday_deletes_no_stored_orb_that_was_used() {
    an_old_database(0.8, true, false);
}

/// The clock is far from what the database says: nothing goes until an operator has looked. Then
/// what slept long does.
#[test]
fn a_clock_that_jumped() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    c.kill_coordinator();
    slept_ago(&c, 2000, 2000.0);
    c.waits = OFTEN;
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    std::thread::sleep(A_LOOK);
    assert!(asks(&c) && has_orb(&c, A, id));
    assert_ok(&c.admin(&["agent", "confirm-hosts"]), "confirm-hosts");
    assert!(!asks(&c));
    wait_until(2 * A_LOOK, "it to be deleted", || !has_orb(&c, A, id));
}

/// Nor does an operator's delete go by such a clock, unless it is forced.
#[test]
fn a_clock_in_doubt_deletes_only_by_force() {
    let mut c = Cluster::new(&[A], 4);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.kill_coordinator();
    slept_ago(&c, 31, 31.0);
    c.start_coordinator("");
    c.wait_connected(1);
    refused(&c.admin(&["orb", "delete", "amp-1"]), "is not certain");
    assert!(has_orb(&c, A, c.orb_id("amp-1")));
    assert_ok(&c.admin(&["orb", "delete", "--force", "amp-1"]), "delete");
}

/// Another bucket is configured by mistake, and an operator has it used. Once the right one is
/// back, it has all of both orbs: one of which a host has a copy, and one that is only there.
#[test]
fn another_bucket_for_a_while() {
    let (store, other) = (Store::new(""), Store::new(""));
    let keep_none = "  keep_copy_secs: 0\n";
    let mut c = asleep_with(&store, &[A, B], 6, keep_none);
    let none = serde_json::json!([]);
    wait_until(LONG, "no copy", || {
        let i = info(&c);
        i["stored"] == true && i["copies_on"] == none
    });
    let path = c.root().join("coordinator.yaml");
    let right = std::fs::read_to_string(&path).unwrap();
    let right = right.replace(keep_none, "");
    std::fs::write(&path, &right).unwrap();
    restart(&mut c, "", 2);
    store_open(&c);
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    let agent = info_of(&c, "amp-2")["agent_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let orbs = ["amp-1", "amp-2"];
    let ids = orbs.map(|o| c.orb_id(o));
    make_disk(&payload_file(&state_dir(&c, &agent), ids[1]), 6);
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
    wait_until(LONG, "a copy", || {
        let i = info_of(&c, "amp-2");
        i["stored"] == true && i["copies_on"] == serde_json::json!([agent])
    });
    assert_eq!(info(&c)["copies_on"], none);
    let data = store.names("data/");
    let wrong = right.replace(&store.settings[0], &other.settings[0]);
    let fast = format!("{TIMES};{AGAIN}");
    for yaml in [&wrong, &right] {
        c.kill_coordinator();
        std::fs::write(&path, yaml).unwrap();
        c.start_coordinator(&fast);
        c.wait_connected(2);
        std::thread::sleep(A_WHILE);
        let _ = c.admin(&["orb", "backups", "--use-bucket"]);
        // Time to clear what looks unneeded.
        std::thread::sleep(CLEARED * 3 / 2);
    }
    let left = store.names("data/");
    assert!(data.iter().all(|n| left.contains(n)), "{data:?} {left:?}");
    for (orb, id) in orbs.into_iter().zip(ids) {
        if c.dispatch("spawn", orb, &[]).code != 0 {
            let restore = ["orb", "restore", orb, "--lose-changes"];
            assert_ok(&c.admin(&restore), "restore");
            assert_ok(&c.dispatch("spawn", orb, &[]), "spawn");
        }
        assert_eq!(c.orb_id(orb), id);
    }
}

/// A check reads the memory too, and says which of the two is damaged. What was read wrong once and
/// is whole when a later check reads all of it is good.
#[test]
fn damage_that_a_later_check_does_not_find() {
    let store = Store::new("");
    let mut c = asleep_with(&store, &[A, B], 6, "  keep_copy_secs: 0\n");
    let id = c.orb_id("amp-1");
    wait_until(LONG, "no copy to be left", || {
        info(&c)["stored"] == true && !has_orb(&c, A, id)
    });
    restart(&mut c, "", 2);
    let s = store.fake.as_ref().unwrap();
    let check = |code| {
        let j = c.admin(&["orb", "check-backup", "--all", "--json"]);
        assert_eq!(j.code, code, "{}", said(&j));
        let mut r: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
        r["checked"][0].take()
    };
    let damaged = || {
        let j = c.admin(&["orb", "backups"]);
        j.stdout.contains("found damaged")
    };
    for of in ["disk", "memory"] {
        let pack = a_pack(&store, &c, of);
        let whole = s.with(|s| s.objects[&pack].clone());
        let mut rotten = whole.to_vec();
        let middle = rotten.len() / 2;
        rotten[middle] ^= 1;
        s.with(|s| s.objects.insert(pack.clone(), rotten.into()));
        let r = check(6);
        let (bad, good) = match of {
            "disk" => ("damaged", "damaged_memory"),
            _ => ("damaged_memory", "damaged"),
        };
        let none = serde_json::json!([]);
        assert_eq!((&r[bad], &r[good]), (&serde_json::json!([pack]), &none));
        assert!(damaged(), "{of}");
        s.with(|s| s.objects.insert(pack, whole));
        check(0);
        assert!(!damaged(), "{of}");
    }
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    assert!(!said(&j).contains("boots from its disk"), "{}", said(&j));
}
