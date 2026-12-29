//! What is not deleted although it looks as if it could be: the only whole copy of an orb, one that
//! slept long by a wrong clock or an old database, one that another bucket does not have.

use super::*;

/// Longer than idle orbs are looked for in.
const A_LOOK: Duration = Duration::from_secs(70);

/// A pack of the last backup's `of`: its disk or its memory.
fn a_pack(store: &Store, c: &Cluster, of: &str) -> String {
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
fn loses(store: &Store, c: &mut Cluster, pack: &str, agents: usize) {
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
fn takes_data(store: &Store) {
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

/// A check reads the memory too, and says which of the two is damaged.
#[test]
fn damaged_memory_is_told_from_a_damaged_disk() {
    let store = Store::new("");
    let mut c = asleep_with(&store, &[A, B], 6, "  keep_copy_secs: 0\n");
    let id = c.orb_id("amp-1");
    wait_until(LONG, "no copy to be left", || {
        info(&c)["stored"] == true && !has_orb(&c, A, id)
    });
    restart(&mut c, "", 2);
    let check = |json: &[&str]| c.admin(&[&["orb", "check-backup", "--all"], json].concat());
    let whole = check(&[]);
    assert_ok(&whole, "check");
    let rot = |name: &str| {
        store.fake.as_ref().unwrap().with(|s| {
            let mut d = s.objects[name].to_vec();
            let at = d.len() / 2;
            d[at] ^= 1;
            s.objects.insert(name.into(), d.into());
        })
    };
    let (disk, memory) = (a_pack(&store, &c, "disk"), a_pack(&store, &c, "memory"));
    rot(&memory);
    for _ in 0..2 {
        let j = check(&[]);
        assert_eq!(j.code, 6, "{}", j.stdout);
        assert!(
            j.stdout.contains("its memory is damaged: 1 objects"),
            "{}",
            j.stdout
        );
    }
    rot(&disk);
    let j = check(&["--json"]);
    assert_eq!(j.code, 6, "{}", j.stdout);
    let r: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    let r = &r["checked"][0];
    assert_eq!(r["damaged"], serde_json::json!([disk]));
    assert_eq!(r["damaged_memory"], serde_json::json!([memory]));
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
    assert!(
        said(&r).contains("amp-1: this agent has a copy"),
        "{}",
        said(&r)
    );
}

/// The orb's agent was removed, the store lost some of the orb, and another agent has a copy: it
/// is not given up, and wakes from there.
fn given_up(lost: &str) {
    let store = Store::new("");
    let mut c = asleep(&store, &[A, B], 6);
    stored_on(&c, A);
    let id = c.orb_id("amp-1");
    let pack = a_pack(&store, &c, lost);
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
#[test]
fn an_orb_that_lacks_some_of_its_disk_is_not_given_up() {
    given_up("disk");
}
#[test]
fn an_orb_that_lacks_some_of_its_memory_is_not_given_up() {
    given_up("memory");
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
    if with_store {
        c = asleep(&store, &[A], 3);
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
fn a_database_of_yesterday_deletes_no_orb_that_was_used() {
    an_old_database(0.8, false, false);
}
#[test]
fn a_database_of_yesterday_deletes_no_orb_of_an_agent_that_is_away() {
    an_old_database(0.8, false, true);
}
#[test]
fn a_database_of_yesterday_deletes_no_stored_orb_that_was_used() {
    an_old_database(0.8, true, false);
}
#[test]
fn an_old_database_deletes_no_stored_orb_that_was_used() {
    an_old_database(31.0, true, false);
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
/// back, it has all of the orb. `copy`: whether a host has a copy by then.
fn another_bucket(copy: bool) {
    let (store, other) = (Store::new(""), Store::new(""));
    let more = if copy { "" } else { "  keep_copy_secs: 0\n" };
    let mut c = asleep_with(&store, &[A, B], 6, more);
    let id = c.orb_id("amp-1");
    match copy {
        true => stored_on(&c, A),
        false => wait_until(LONG, "no copy", || {
            info(&c)["stored"] == true && !has_orb(&c, A, id)
        }),
    }
    let data = store.names("data/");
    let path = c.root().join("coordinator.yaml");
    let right = std::fs::read_to_string(&path).unwrap();
    let wrong = right.replace(&store.settings[0], &other.settings[0]);
    let fast = "coordinator::clear::times=return(1/2);coordinator::freeing::again=return(2)";
    for yaml in [&wrong, &right] {
        c.kill_coordinator();
        std::fs::write(&path, yaml).unwrap();
        c.start_coordinator(fast);
        c.wait_connected(2);
        std::thread::sleep(Duration::from_secs(3));
        let _ = c.admin(&["orb", "backups", "--use-bucket"]);
        // Time to clear what looks unneeded.
        std::thread::sleep(Duration::from_secs(12));
    }
    let left = store.names("data/");
    assert!(data.iter().all(|n| left.contains(n)), "{data:?} {left:?}");
    if c.dispatch("spawn", "amp-1", &[]).code != 0 {
        assert_ok(&restore_any(&c), "restore");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    }
    assert_eq!(c.orb_id("amp-1"), id);
}
#[test]
fn another_bucket_for_a_while() {
    another_bucket(false);
}
#[test]
fn another_bucket_for_a_while_beside_a_copy() {
    another_bucket(true);
}

/// Some of an orb's memory was read wrong once. A later check reads all of it: the memory is good.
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
        let j = c.admin(&["orb", "check-backup", "--all"]);
        assert_eq!(j.code, code, "{}", said(&j));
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
        check(6);
        assert!(damaged(), "{of}");
        s.with(|s| s.objects.insert(pack, whole));
        check(0);
        assert!(!damaged(), "{of}");
    }
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    assert!(!said(&j).contains("boots from its disk"), "{}", said(&j));
}

/// The orb's copy is on a host that is off, and the store is away too: its thread hears of both.
#[test]
fn neither_the_store_nor_the_copy() {
    let store = Store::new("");
    let mut c = asleep(&store, &[A], 3);
    stored_on(&c, A);
    let path = c.root().join("coordinator.yaml");
    let mut yaml = std::fs::read_to_string(&path).unwrap();
    yaml += "wake:\n  command: [/bin/true]\n  timeout_secs: 60\n";
    std::fs::write(&path, yaml).unwrap();
    restart(&mut c, "", 1);
    store_open(&c);
    c.kill_agent(A);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    let why = "it cannot be used now: ";
    wait_until(2 * LONG, "the coordinator to find out", || {
        c.admin(&["orb", "show", "amp-1"]).stdout.contains(why)
    });
    let j = c.dispatch("spawn", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "60000")]);
    let told = said(&j);
    assert_ne!(j.code, 0, "{told}");
    for part in [
        "deadline exceeded: the orb is in the store, which cannot be used now: ",
        "agent-a, which has a copy, is not connected",
    ] {
        assert!(told.contains(part), "{told}");
    }
}
