//! An orb is stored once it has been at rest for a while, and what needs it in the store does not
//! wait for that. The time is an hour here: a test that waited it out would fail.

use super::*;

const HOUR: &str = "  after_secs: 3600\n";

/// amp-1 asleep on A, not stored for the next hour.
fn resting(store: &Store, agents: &[&str]) -> Cluster {
    resting_with(store, agents, "")
}
/// `extra`: more lines of `backup:`.
fn resting_with(store: &Store, agents: &[&str], extra: &str) -> Cluster {
    let c = asleep_with(store, agents, 2, &format!("{HOUR}{extra}"));
    store_open(&c);
    c
}

/// Since when amp-1 is as it is.
fn since(c: &Cluster) -> u64 {
    info(c)["state_since_unix_ms"].as_u64().unwrap()
}

/// As if the orbs had been at rest since `secs` earlier than they were, while the coordinator is away.
fn longer(c: &mut Cluster, secs: i64, agents: usize) {
    c.kill_coordinator();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    let sql = "UPDATE orbs SET observation_json = json_set(observation_json,
               '$.observed_at_unix_ms', json_extract(observation_json, '$.observed_at_unix_ms') - ?1)";
    assert!(db.execute(sql, [secs * 1000]).unwrap() > 0);
    drop(db);
    c.start_coordinator("");
    c.wait_connected(agents);
}

fn status(c: &Cluster) -> serde_json::Value {
    serde_json::from_str(&c.admin(&["status", "--json"]).stdout).unwrap()
}

const BEGINS: &str = "backing an orb up";

fn backing_up(c: &Cluster) {
    wait_until(LONG, "a backup under way", || c_log(c).contains(BEGINS));
}

/// A takes no more orbs, and the others are open.
fn fill(c: &Cluster, others: &[&str]) {
    for a in others {
        assert_ok(&c.admin(&["agent", "close", a]), "close");
    }
    let full = (2..20).any(|n| c.dispatch("spawn", &format!("amp-{n}"), &[]).code != 0);
    assert!(full, "agent-a takes any number of orbs");
    for a in others {
        assert_ok(&c.admin(&["agent", "open", a]), "open");
    }
}

/// It waits, which is no problem, but is said. Restarts change nothing about since when it does,
/// and then it is stored.
#[test]
fn an_orb_at_rest_waits_and_restarts_do_not_matter() {
    let store = Store::new("");
    let mut c = resting(&store, &[A]);
    let began = since(&c);
    let waits = |c: &Cluster| {
        let (i, s) = (info(c), status(c));
        assert_eq!(
            (&i["stored"], i["backup_current"] == true),
            (&false.into(), false)
        );
        let why = i["no_backup"].as_str().unwrap();
        let says = "waiting: it is stored once it has been at rest for 60 min";
        assert!(why.starts_with(says), "{why}");
        let b = &s["backups"];
        let n = ["resting", "waiting", "failing"].map(|k| b[k].as_u64().unwrap());
        assert_eq!(n, [1, 0, 0], "{b}");
        assert!(b["waiting_since_unix_ms"].is_null(), "{b}");
        let problems = s["problems"].as_array().unwrap();
        assert!(
            !problems.iter().any(|p| p["kind"] == "not_backed_up"),
            "{s}"
        );
        let text = c.admin(&["status"]).stdout;
        assert!(
            text.contains("1 not stored yet as they fell asleep lately"),
            "{text}"
        );
    };
    std::thread::sleep(A_WHILE * 2);
    waits(&c);
    restart(&mut c, "", 1);
    c.kill_agent(A);
    c.start_agent(A, "");
    c.wait_connected(1);
    std::thread::sleep(A_WHILE * 2);
    waits(&c);
    assert_eq!(since(&c), began);
    assert!(
        store
            .names("records/")
            .iter()
            .all(|n| !n.ends_with("-full"))
    );

    longer(&mut c, 3590, 1);
    wait_backup(&c);
    assert_eq!(since(&c), began - 3_590_000);
}

/// A move takes it at once.
#[test]
fn a_move_does_not_wait() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    assert_ok(&move_to_b(&c, &[]), "move");
    assert_eq!(info(&c)["copies_on"], serde_json::json!([A, B]));
}

/// So does a drain, also if the agent restarts in the middle of the backup.
#[test]
fn a_drain_does_not_wait() {
    let store = Store::new("");
    let mut c = resting(&store, &[A, B]);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_secs(3));
    let drains = drain(&c);
    backing_up(&c);
    c.kill_agent(A);
    s.with(|s| s.slow_put = Duration::ZERO);
    c.start_agent(A, "");
    let began = Instant::now();
    wait_backup(&c);
    assert!(began.elapsed() < LONG, "{:?}", began.elapsed());
    drop(done(drains));
}

/// Its host is full: it is stored and wakes on another one with its programs, also if the
/// coordinator restarts meanwhile.
#[test]
fn a_start_from_a_full_host_does_not_wait() {
    std::thread::scope(|s| {
        s.spawn(|| start_from_a_full_host(false));
        s.spawn(|| start_from_a_full_host(true));
    });
}

fn start_from_a_full_host(restarts: bool) {
    let store = Store::new("");
    let mut c = resting(&store, &[A, B]);
    fill(&c, &[B]);
    let s = store.fake.as_ref().unwrap();
    if restarts {
        s.with(|s| s.slow_put = Duration::from_secs(2));
    }
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    if restarts {
        backing_up(&c);
        s.with(|s| s.slow_put = Duration::ZERO);
        restart(&mut c, "", 2);
    }
    let j = job.join().unwrap();
    assert_ok(&j, "spawn elsewhere");
    let woke = "the orb woke from memory, with its programs";
    assert!(said(&j).contains(woke), "{}", said(&j));
    assert!(
        said(&j).contains("agent-a has no room for it now"),
        "{}",
        said(&j)
    );
    assert_eq!(info_of(&c, "amp-1")["agent_id"], B);
    // Only what was needed.
    let fulls = store.names("records/").into_iter();
    assert_eq!(fulls.filter(|n| n.ends_with("-full")).count(), 1);
}

/// Its host gets room while it waits: it starts there.
#[test]
fn a_start_from_a_host_that_gets_room() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    fill(&c, &[B]);
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_put = Duration::from_secs(600));
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    backing_up(&c);
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause another");
    assert_ok(&job.join().unwrap(), "spawn at home");
    assert_eq!(info_of(&c, "amp-1")["agent_id"], A);
    s.with(|s| s.slow_put = Duration::ZERO);
}

/// It is refused as ever if no other host could take it or the store takes nothing, and not only
/// when its job ends.
#[test]
fn a_start_from_a_full_host_that_can_go_nowhere() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    fill(&c, &[B]);
    assert_ok(&c.admin(&["agent", "close", B]), "close");
    let refuses = || {
        let began = Instant::now();
        refused(
            &c.dispatch("spawn", "amp-1", &[]),
            "lacks capacity to run it",
        );
        assert!(began.elapsed() < LONG, "{:?}", began.elapsed());
    };
    refuses();
    assert!(!c_log(&c).contains(BEGINS));
    assert_ok(&c.admin(&["agent", "open", B]), "open");
    store.fake.as_ref().unwrap().with(|s| s.fail_data = true);
    refuses();
}

/// Its agent would not start it although the coordinator thought so: it is stored, for others.
#[test]
fn an_orb_that_its_agent_refuses_does_not_wait() {
    let store = Store::new("");
    let mut c = resting(&store, &[A, B]);
    c.kill_agent(A);
    c.start_agent(A, "agent::admit=return");
    c.wait_connected(2);
    refused(&c.dispatch("spawn", "amp-1", &[]), "capacity exceeded");
    wait_backup(&c);
}

/// A new orb needs the room that it takes: it is stored, and goes.
#[test]
#[cfg(target_os = "linux")]
fn a_full_disk_does_not_wait() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A], 4);
    c.agent_env
        .push(("ORBD_CAPACITY_DISK_GIB".into(), "9".into()));
    let mut c = asleep_in(c, &store, &[A], 2, HOUR);
    std::thread::sleep(A_WHILE * 2);
    assert_eq!(status(&c)["backups"]["resting"], 1, "there is room");
    let mut large = std::process::Command::new("fallocate");
    large.args(["-l", "6500MiB"]).arg(other_file(&c, A));
    assert!(large.status().unwrap().success());
    c.kill_agent(A);
    c.start_agent(A, "");
    restart(&mut c, AGAIN, 1);
    wait_until(LONG, "a new orb", || {
        c.dispatch("spawn", "amp-2", &[]).code == 0
    });
    assert!(!has_orb(&c, A, c.orb_id("amp-1")));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "from the store");
}

/// The store lost some of an orb that it had: that is stored again after two minutes.
#[test]
fn a_damaged_orb_does_not_wait() {
    let store = Store::new("");
    let mut c = resting(&store, &[A]);
    longer(&mut c, 3600, 1);
    stored_on(&c, A);
    let pack = kept::a_pack(&store, &c, "disk");
    // Ten minutes at rest, not an hour.
    longer(&mut c, -3000, 1);
    kept::loses(&store, &mut c, &pack, 1);
    kept::takes_data(&store);
    wait_until(Duration::from_secs(400), "it to be whole", || {
        let status = c.admin(&["status"]).stdout;
        !status.contains("missing something in the store")
    });
}

/// `amp-1`, which this agent puts to sleep with `failpoints`, was created so many hours ago.
fn created(c: &mut Cluster, hours: i64, failpoints: &str) {
    c.kill_agent(A);
    c.kill_coordinator();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    let sql = "UPDATE orbs SET created_ms = created_ms - ?1";
    assert_eq!(db.execute(sql, [hours * 3_600_000]).unwrap(), 1);
    drop(db);
    c.start_coordinator("");
    c.start_agent(A, failpoints);
    c.wait_connected(1);
}

/// One that is always woken within the hour is stored once a day all the same, after two minutes.
/// Then the day begins anew, also for a coordinator that restarts.
#[test]
fn an_orb_is_stored_once_a_day() {
    let store = Store::new("");
    let mut c = resting(&store, &[A]);
    created(&mut c, 23, "");
    longer(&mut c, 180, 1);
    std::thread::sleep(A_WHILE * 2);
    assert_eq!(status(&c)["backups"]["resting"], 1);
    created(&mut c, 2, "");
    wait_backup(&c);

    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    longer(&mut c, 180, 1);
    std::thread::sleep(A_WHILE * 2);
    assert_eq!(status(&c)["backups"]["resting"], 1, "stored a moment ago");
    // That was yesterday.
    c.kill_coordinator();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    let sql = "UPDATE backups SET rest_ms = rest_ms - 86400000";
    assert!(db.execute(sql, []).unwrap() > 0);
    drop(db);
    c.start_coordinator("");
    c.wait_connected(1);
    wait_backup(&c);
}

/// For that, a sleep held in RAM is not written to disk before its time, until two days have
/// passed.
#[test]
fn a_held_sleep_is_written_after_two_days() {
    let store = Store::new("");
    let mut c = resting(&store, &[A]);
    longer(&mut c, 180, 1);
    // It says once that it is held, for another ten minutes: an order to write it asks that first.
    let held = "agent::hold::left=1*return(600)";
    created(&mut c, 25, held);
    wait_until(LONG, "that it is held", || {
        let why = info(&c)["no_backup"].to_string();
        why.contains("it sleeps in RAM")
    });
    std::thread::sleep(A_WHILE * 2);
    assert_ne!(info(&c)["backup_current"], true);
    created(&mut c, 24, held);
    wait_backup(&c);
}

/// As often as the setting says, or never.
#[test]
fn how_often_at_least_is_a_setting() {
    std::thread::scope(|s| {
        s.spawn(|| {
            let store = Store::new("");
            let mut c = resting_with(&store, &[A], "  at_least_every_secs: 604800\n");
            longer(&mut c, 180, 1);
            created(&mut c, 6 * 24, "");
            std::thread::sleep(A_WHILE * 2);
            assert_eq!(status(&c)["backups"]["resting"], 1);
            created(&mut c, 24, "");
            wait_backup(&c);
        });
        s.spawn(|| {
            let store = Store::new("");
            let mut c = resting_with(&store, &[A], "  at_least_every_secs: 0\n");
            longer(&mut c, 180, 1);
            created(&mut c, 1000 * 24, "");
            std::thread::sleep(A_WHILE * 2);
            assert_eq!(status(&c)["backups"]["resting"], 1);
        });
    });
}
