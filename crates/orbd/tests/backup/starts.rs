//! Starts of orbs that are not stored yet, and their own host has no room: they wait for their backup,
//! while the store fails, others want the orb or its hosts, or something crashes.

use super::rest::{BEGINS, HOUR, backing_up, resting};
use super::*;

fn all(c: &Cluster, what: &str, agents: &[&str]) {
    for a in agents {
        assert_ok(&c.admin(&["agent", what, a]), what);
    }
}
/// These orbs, with disks, asleep on A; `others` stay out of it.
fn more_asleep(c: &Cluster, others: &[&str], orbs: &[&str]) {
    all(c, "close", others);
    for o in orbs {
        assert_ok(&c.dispatch("spawn", o, &[]), "spawn");
        assert_eq!(info_of(c, o)["agent_id"], A);
        make_disk(&payload_file(&state_dir(c, A), c.orb_id(o)), 2);
        assert_ok(&c.dispatch("pause", o, &[]), "pause");
    }
    all(c, "open", others);
}
/// A runs as many orbs as it takes: amp-50, amp-51...
fn fill(c: &Cluster, others: &[&str]) {
    all(c, "close", others);
    let full = (50..70).any(|n| c.dispatch("spawn", &format!("amp-{n}"), &[]).code != 0);
    assert!(full);
    all(c, "open", others);
}
fn fulls(store: &Store) -> usize {
    let names = store.names("records/").into_iter();
    names.filter(|n| n.ends_with("-full")).count()
}
fn begun(c: &Cluster) -> usize {
    c_log(c).matches(BEGINS).count()
}
fn runs_on(c: &Cluster, orb: &str, agents: &[&str]) -> Vec<String> {
    let id = c.orb_id(orb);
    let on = agents.iter().filter(|a| {
        let s = load_orb_state(&state_dir(c, a), id).unwrap();
        s.is_some_and(|s| s.running)
    });
    on.map(|a| (*a).to_owned()).collect()
}
fn mark(c: &Cluster, orb: &str, on: &str, what: &[u8]) {
    let p = payload_file(&state_dir(c, on), c.orb_id(orb));
    let f = std::fs::File::options().write(true).open(p).unwrap();
    f.write_all_at(what, 100 * MIB).unwrap();
}
fn marked(c: &Cluster, orb: &str, on: &str) -> Vec<u8> {
    let p = payload_file(&state_dir(c, on), c.orb_id(orb));
    let mut b = vec![0; 8];
    std::fs::File::open(p)
        .unwrap()
        .read_exact_at(&mut b, 100 * MIB)
        .unwrap();
    b
}
fn fake(store: &Store) -> &S3 {
    store.fake.as_ref().unwrap()
}

/// The store takes nothing, and two threads send a message. Both are to be refused soon.
#[test]
fn two_starts_and_a_store_that_takes_nothing() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    more_asleep(&c, &[B], &["amp-21"]);
    fill(&c, &[B]);
    fake(&store).with(|s| s.fail_data = true);
    let began = Instant::now();
    let jobs = ["amp-1", "amp-21"].map(|o| c.dispatch_bg("spawn", o, &[]));
    for j in jobs {
        let j = j.join().unwrap();
        refused(&j, "lacks capacity to run it");
        assert!(began.elapsed() < LONG, "{:?}", began.elapsed());
    }
}

/// One after the other: the first is refused, and its backup still holds the host.
#[test]
fn a_start_after_one_that_was_refused() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    more_asleep(&c, &[B], &["amp-21"]);
    fill(&c, &[B]);
    fake(&store).with(|s| s.fail_data = true);
    refused(
        &c.dispatch("spawn", "amp-1", &[]),
        "lacks capacity to run it",
    );
    let began = Instant::now();
    let j = c.dispatch("spawn", "amp-21", &[]);
    refused(&j, "lacks capacity to run it");
    assert!(began.elapsed() < LONG, "{:?}", began.elapsed());
}

/// The store takes connections and never answers: no request fails for two minutes.
#[test]
fn a_store_that_never_answers() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    fill(&c, &[B]);
    fake(&store).with(|s| s.slow_put = Duration::from_secs(3600));
    let began = Instant::now();
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(&j, "lacks capacity to run it");
    assert!(began.elapsed() < LONG, "{:?}", began.elapsed());
}

/// It takes nothing for a while, and then does: the next message works soon.
#[test]
fn a_store_that_recovers() {
    let store = Store::new("");
    let c = resting(&store, &[A, B]);
    fill(&c, &[B]);
    fake(&store).with(|s| s.fail_data = true);
    refused(
        &c.dispatch("spawn", "amp-1", &[]),
        "lacks capacity to run it",
    );
    fake(&store).with(|s| s.fail_data = false);
    wait_within(LONG, "it to start elsewhere", || {
        c.dispatch("spawn", "amp-1", &[]).code == 0
    });
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [B]);
}

/// `meanwhile` happens while a start of amp-1 waits for a slow backup.
fn meanwhile(agents: &[&str], f: impl FnOnce(&mut Cluster, &Store)) -> (Store, Cluster, Job) {
    let store = Store::new("");
    let mut c = resting(&store, agents);
    mark(&c, "amp-1", A, b"newest-1");
    fill(&c, &agents[1..]);
    fake(&store).with(|s| s.slow_put = Duration::from_secs(3));
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    backing_up(&c);
    f(&mut c, &store);
    fake(&store).with(|s| s.slow_put = Duration::ZERO);
    let j = job.join().unwrap();
    (store, c, j)
}

#[test]
fn two_starts_of_one_orb() {
    let mut other = None;
    let (_s, c, j) = meanwhile(&[A, B], |c, _| {
        other = Some(c.dispatch_bg("spawn", "amp-1", &[]));
    });
    assert_ok(&j, "first");
    assert_ok(&other.unwrap().join().unwrap(), "second");
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [B]);
    assert_eq!(marked(&c, "amp-1", B), b"newest-1");
}

#[test]
fn a_pause_while_a_start_waits() {
    let mut other = None;
    let (_s, c, _) = meanwhile(&[A, B], |c, _| {
        other = Some(c.dispatch_bg("pause", "amp-1", &[]));
    });
    assert_ok(&other.unwrap().join().unwrap(), "pause");
    assert!(runs_on(&c, "amp-1", &[A, B]).is_empty());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let on = runs_on(&c, "amp-1", &[A, B]);
    assert_eq!(on.len(), 1);
    assert_eq!(marked(&c, "amp-1", &on[0]), b"newest-1");
}

#[test]
fn a_delete_while_a_start_waits() {
    let mut id = None;
    let mut other = None;
    let (_s, c, _) = meanwhile(&[A, B], |c, _| {
        id = Some(c.orb_id("amp-1"));
        other = Some(c.dispatch_bg("delete", "amp-1", &[]));
    });
    assert_ok(&other.unwrap().join().unwrap(), "delete");
    let id = id.unwrap();
    wait_until(LONG, "no host to have it", || {
        !has_orb(&c, A, id) && !has_orb(&c, B, id)
    });
}

#[test]
fn a_move_while_a_start_waits() {
    let mut other = None;
    let (_s, c, j) = meanwhile(&[A, B, C], |c, _| {
        other = Some(c.admin_bg(&["orb", "move", "amp-1", "--to", C]));
    });
    drop(other.unwrap().join().unwrap());
    if j.code != 0 {
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn after");
    }
    let on = runs_on(&c, "amp-1", &[A, B, C]);
    assert_eq!(on.len(), 1, "{on:?}");
    assert_eq!(marked(&c, "amp-1", &on[0]), b"newest-1");
}

/// The one host that could take it is closed while it is stored.
#[test]
fn the_other_host_is_closed_meanwhile() {
    let (_s, c, j) = meanwhile(&[A, B], |c, _| all(c, "close", &[B]));
    assert_ne!(j.code, 0);
    assert!(runs_on(&c, "amp-1", &[A, B]).is_empty());
    assert_ok(&c.dispatch("pause", "amp-50", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn at home");
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [A]);
    assert_eq!(marked(&c, "amp-1", A), b"newest-1");
}

/// It is gone for good.
#[test]
fn the_other_host_vanishes_meanwhile() {
    let (_s, mut c, j) = meanwhile(&[A, B], |c, _| c.kill_agent(B));
    assert_ne!(j.code, 0);
    c.start_agent(B, "");
    c.wait_connected(2);
    wait_within(LONG, "a start", || {
        c.dispatch("spawn", "amp-1", &[]).code == 0
    });
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [B]);
    assert_eq!(marked(&c, "amp-1", B), b"newest-1");
}

/// It has no room any more once the orb is stored.
#[test]
fn the_other_host_fills_up_meanwhile() {
    let (_s, c, j) = meanwhile(&[A, B], |c, _| {
        let full = (80..99).any(|n| c.dispatch("spawn", &format!("amp-{n}"), &[]).code != 0);
        assert!(full);
    });
    assert_ne!(j.code, 0);
    assert_ok(&c.dispatch("pause", "amp-50", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn at home");
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [A]);
    assert_eq!(marked(&c, "amp-1", A), b"newest-1");
}

/// The agent restarts again and again.
#[test]
fn a_flapping_agent() {
    let (_s, c, j) = meanwhile(&[A, B], |c, _| {
        for _ in 0..4 {
            c.kill_agent(A);
            c.start_agent(A, "");
            std::thread::sleep(Duration::from_millis(2500));
        }
    });
    assert!(begun(&c) < 8);
    if j.code != 0 {
        wait_within(LONG, "a start", || {
            c.dispatch("spawn", "amp-1", &[]).code == 0
        });
    }
    let on = runs_on(&c, "amp-1", &[A, B]);
    assert_eq!(on.len(), 1, "{on:?}");
    assert_eq!(marked(&c, "amp-1", &on[0]), b"newest-1");
}

fn crash(coordinator: &str, agent: &str) {
    let store = Store::new("");
    let mut c = resting(&store, &[A, B]);
    mark(&c, "amp-1", A, b"newest-1");
    fill(&c, &[B]);
    if !coordinator.is_empty() {
        restart(&mut c, coordinator, 2);
    }
    if !agent.is_empty() {
        c.kill_agent(A);
        c.start_agent(A, agent);
        c.wait_connected(2);
        // Its VMs ended with it, or not: full it has to be.
        fill(&c, &[B]);
    }
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    if !coordinator.is_empty() {
        c.wait_coordinator_crash(LONG);
        c.start_coordinator("");
    }
    if !agent.is_empty() {
        c.wait_agent_crash(A, LONG);
        c.start_agent(A, "");
    }
    let j = job.join().unwrap();
    if j.code != 0 {
        wait_within(LONG, "a start", || {
            c.dispatch("spawn", "amp-1", &[]).code == 0
        });
    }
    let on = runs_on(&c, "amp-1", &[A, B]);
    assert_eq!(on.len(), 1, "{on:?}");
    assert_eq!(marked(&c, "amp-1", &on[0]), b"newest-1");
}
#[test]
fn crash_coordinator_ordered() {
    crash("coordinator::backup::ordered=return", "");
}
#[test]
fn crash_coordinator_recorded() {
    crash("coordinator::backup::recorded=return", "");
}
#[test]
fn crash_coordinator_saved() {
    crash("coordinator::backup::saved=return", "");
}
#[test]
fn crash_coordinator_pull_begun() {
    crash("coordinator::pull::begun=return", "");
}
#[test]
fn crash_agent_stored() {
    crash("", "agent::backup::stored=return");
}

/// Many at once on one host, all of which have to go by the store.
#[test]
fn many_starts_from_one_host() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    c.agent_env.push(("ORBD_CAPACITY_VCPUS".into(), "8".into()));
    let c = asleep_in(c, &store, &[A, B], 2, HOUR);
    store_open(&c);
    more_asleep(&c, &[B], &["amp-21", "amp-22", "amp-23"]);
    fill(&c, &[B]);
    let orbs = ["amp-1", "amp-21", "amp-22", "amp-23"];
    let jobs = orbs.map(|o| c.dispatch_bg("spawn", o, &[]));
    for (j, o) in jobs.into_iter().zip(orbs) {
        assert_ok(&j.join().unwrap(), o);
        assert_eq!(runs_on(&c, o, &[A, B]), [B]);
    }
    assert_eq!(fulls(&store), 4);
}

#[test]
fn after_secs_zero() {
    let store = Store::new("");
    let c = asleep_with(&store, &[A, B], 2, "  after_secs: 0\n");
    wait_backup(&c);
    std::thread::sleep(A_WHILE * 2);
    assert_eq!(begun(&c), 1);
}

/// As long as can be: never, but for what needs it.
#[test]
fn after_secs_huge() {
    for secs in [u64::MAX, u64::MAX / 1000, i64::MAX as u64] {
        let store = Store::new("");
        let c = asleep_with(&store, &[A, B], 2, &format!("  after_secs: {secs}\n"));
        store_open(&c);
        std::thread::sleep(A_WHILE * 2);
        assert_eq!(begun(&c), 0, "{secs}");
        let s = c.admin(&["status"]);
        assert_ok(&s, "status");
        // A backup under way or failed, not hurried any more.
        fake(&store).with(|s| s.fail_data = true);
        let m = c.admin_bg(&["orb", "move", "amp-1", "--to", B]);
        backing_up(&c);
        for _ in 0..20 {
            c.admin(&["status", "--json"]);
            std::thread::sleep(Duration::from_millis(100));
        }
        // The agent's restart ends the backup, which is tried again. Then nobody asks for it.
        let mut c = c;
        c.kill_agent(A);
        fake(&store).with(|s| s.fail_data = false);
        c.start_agent(A, "");
        m.join().unwrap();
        for _ in 0..5 {
            assert_ok(&c.admin(&["status", "--json"]), "status");
        }
        wait_within(LONG, "a move", || move_to_b(&c, &[]).code == 0);
        assert!(!c_log(&c).contains("panicked"), "{secs}: {}", c_log(&c));
    }
}

/// The clock was a day ahead as it fell asleep, and was set right since.
#[test]
fn a_clock_that_was_ahead() {
    let store = Store::new("");
    let mut c = asleep_with(&store, &[A], 2, "  after_secs: 2\n");
    c.kill_coordinator();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.execute_batch(
        "UPDATE orbs SET observation_json = json_set(observation_json, '$.observed_at_unix_ms',
           json_extract(observation_json, '$.observed_at_unix_ms') + 86400000);
         DELETE FROM backups;",
    )
    .unwrap();
    drop(db);
    let before = fulls(&store);
    c.start_coordinator("");
    c.wait_connected(1);
    store_open(&c);
    if before == 0 {
        wait_backup(&c);
    }
}

/// The disk of A never gets room. Nothing is stored twice as it was, and the store is not asked
/// again and again.
#[test]
#[cfg(target_os = "linux")]
fn a_disk_that_stays_full() {
    let store = Store::new("");
    let mut c = Cluster::new(&[A, B], 4);
    c.agent_env
        .push(("ORBD_CAPACITY_DISK_GIB".into(), "9".into()));
    let c = asleep_in(c, &store, &[A, B], 2, HOUR);
    store_open(&c);
    more_asleep(&c, &[B], &["amp-21", "amp-22"]);
    // What is there does not go: it is no copy.
    let file = state_dir(&c, A)
        .join("orbs")
        .join(OrbId::generate().to_string());
    std::fs::create_dir_all(&file).unwrap();
    let mut large = std::process::Command::new("fallocate");
    large.args(["-l", "7500MiB"]).arg(file.join("file"));
    assert!(large.status().unwrap().success());
    let mut c = c;
    c.kill_agent(A);
    c.start_agent(A, "");
    restart(&mut c, AGAIN, 2);
    super::rest::longer(&mut c, 180, 2);
    let orbs = ["amp-1", "amp-21", "amp-22"];
    wait_until(LONG, "all to be stored", || {
        orbs.iter()
            .all(|o| info_of(&c, o)["backup_current"] == true)
    });
    std::thread::sleep(Duration::from_secs(15));
    assert_eq!((begun(&c), fulls(&store)), (3, 3));
    let b = c_log(&c).matches("its disk is nearly full").count();
    assert!(b <= 3, "said {b} times");
}

/// Room comes at any time before, while and after the orb is stored and fetched.
#[test]
fn room_at_any_moment() {
    std::thread::scope(|s| {
        for n in 0..10_u64 {
            s.spawn(move || {
                let store = Store::new("");
                let c = resting(&store, &[A, B]);
                mark(&c, "amp-1", A, b"newest-1");
                fill(&c, &[B]);
                fake(&store).with(|s| s.slow_put = Duration::from_millis(250));
                fake(&store).with(|s| s.slow_get = Duration::from_millis(250));
                let job = c.dispatch_bg("spawn", "amp-1", &[]);
                backing_up(&c);
                std::thread::sleep(Duration::from_millis(1500 * n));
                assert_ok(&c.dispatch("pause", "amp-50", &[]), "pause");
                assert_ok(&job.join().unwrap(), "spawn");
                let on = runs_on(&c, "amp-1", &[A, B]);
                assert_eq!(on.len(), 1, "{on:?}");
                assert_eq!(marked(&c, "amp-1", &on[0]), b"newest-1");
                // And once more round: what it does now is what counts.
                mark(&c, "amp-1", &on[0], b"newest-2");
                assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
                assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
                let on = runs_on(&c, "amp-1", &[A, B]);
                assert_eq!(on.len(), 1, "{on:?}");
                assert_eq!(marked(&c, "amp-1", &on[0]), b"newest-2");
            });
        }
    });
}

/// Backups under way on four other hosts get nowhere. A start that waits for its own, which cannot
/// begin, is to be refused as if its own got nowhere.
#[test]
fn four_other_hosts_whose_backups_are_stuck() {
    const MORE: [&str; 4] = ["agent-c", "agent-d", "agent-e", "agent-f"];
    let all_of = [A, B, MORE[0], MORE[1], MORE[2], MORE[3]];
    let store = Store::new("");
    let c = resting(&store, &all_of);
    for (n, at) in MORE.iter().enumerate() {
        let others: Vec<_> = all_of.iter().filter(|a| *a != at).copied().collect();
        all(&c, "close", &others);
        let orb = format!("amp-{}", 30 + n);
        assert_ok(&c.dispatch("spawn", &orb, &[]), "spawn");
        assert_eq!(info_of(&c, &orb)["agent_id"], *at);
        make_disk(&payload_file(&state_dir(&c, at), c.orb_id(&orb)), 2);
        assert_ok(&c.dispatch("pause", &orb, &[]), "pause");
        all(&c, "open", &others);
    }
    fill(&c, &all_of[1..]);
    fake(&store).with(|s| s.fail_data = true);
    let moves: Vec<_> = (30..34)
        .map(|n| c.admin_bg(&["orb", "move", &format!("amp-{n}"), "--to", B]))
        .collect();
    wait_until(LONG, "four backups", || begun(&c) == 4);
    let began = Instant::now();
    let j = c.dispatch("spawn", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "120000")]);
    let took = began.elapsed();
    fake(&store).with(|s| s.fail_data = false);
    drop(moves);
    refused(&j, "lacks capacity to run it");
    assert!(took < LONG, "{took:?}");
}

/// It sleeps in RAM on a host that is full: a start of it elsewhere has it written first.
#[test]
fn a_start_of_one_held_in_ram() {
    let store = Store::new("");
    let mut c = resting(&store, &[A, B]);
    c.kill_agent(A);
    c.start_agent(A, "agent::hold::left=1*return(600)");
    c.wait_connected(2);
    mark(&c, "amp-1", A, b"newest-1");
    fill(&c, &[B]);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn elsewhere");
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [B]);
    assert_eq!(marked(&c, "amp-1", B), b"newest-1");
}

/// Nor can it be written, as on a disk without room: it stays as it is, and whoever wanted it in the
/// store hears why.
#[test]
fn what_is_held_in_ram_and_cannot_be_written() {
    const WHY: &str = "its memory could not be written to the host's disk: it stays there";
    let store = Store::new("");
    let mut c = resting(&store, &[A, B]);
    c.kill_agent(A);
    c.start_agent(A, "agent::hold::left=return(600)");
    c.wait_connected(2);
    fill(&c, &[B]);
    let began = Instant::now();
    let j = c.dispatch("spawn", "amp-1", &[]);
    refused(&j, "lacks capacity to run it");
    refused(&j, WHY);
    refused(&move_to_b(&c, &[]), WHY);
    assert!(began.elapsed() < LONG, "{:?}", began.elapsed());
    assert_eq!(fulls(&store), 0);
    assert_ok(&c.dispatch("pause", "amp-50", &[]), "pause");
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn at home");
    assert_eq!(runs_on(&c, "amp-1", &[A, B]), [A]);

    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    for n in 51..70 {
        c.dispatch("delete", &format!("amp-{n}"), &[]);
    }
    let j = done(drain(&c));
    refused(&j, "agent-a is not empty");
    assert!(said(&j).contains(WHY), "{}", said(&j));
}
