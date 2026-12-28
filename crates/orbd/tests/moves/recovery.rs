//! What the reviews of moves found (backups put back, orders that fail, targets lost).
use super::*;

pub fn db_of(c: &Cluster, who: &str) -> PathBuf {
    match who {
        "coordinator" => c.root().join("coordinator/coordinator.sqlite"),
        a => state_dir(c, a).join("agent.sqlite"),
    }
}
pub fn sql(c: &Cluster, who: &str, sql: &str) {
    let db = rusqlite::Connection::open(db_of(c, who)).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(sql).unwrap();
}
/// A consistent copy of a live database, as a backup job makes it.
pub fn backup(c: &Cluster, who: &str) -> PathBuf {
    let to = c.root().join(format!("{who}.backup"));
    let _ = std::fs::remove_file(&to);
    sql(c, who, &format!("VACUUM INTO '{}'", to.display()));
    to
}
/// Puts a backup back; its process must be stopped.
pub fn restore(c: &Cluster, who: &str, from: &PathBuf) {
    let db = db_of(c, who);
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", db.display()));
    }
    std::fs::copy(from, &db).unwrap();
}
pub const WORK: &[u8] = b"work done after the move";
pub fn write_work(c: &Cluster, agent: &str, id: OrbId) {
    let p = payload_file(&state_dir(c, agent), id);
    let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.write_all_at(WORK, 4096).unwrap();
}

pub fn has_work(c: &Cluster, agent: &str, id: OrbId) -> bool {
    let mut got = [0; WORK.len()];
    let f = std::fs::File::open(payload_file(&state_dir(c, agent), id)).unwrap();
    f.read_exact_at(&mut got, 4096).unwrap();
    got == WORK
}

pub fn running(c: &Cluster, id: OrbId) -> Vec<&'static str> {
    let runs = |a: &&str| {
        let s = load_orb_state(&state_dir(c, a), id).unwrap();
        s.is_some_and(|s| s.running)
    };
    [A, B].into_iter().filter(runs).collect()
}

/// The files of the fake runtime on `agent`.
pub fn files_of(c: &Cluster, agent: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let Ok(dir) = std::fs::read_dir(state_dir(c, agent).join("fake")) else {
        return Vec::new();
    };
    dir.map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect()
}

pub fn delete_files(c: &Cluster, agent: &str) {
    for (p, _) in files_of(c, agent) {
        std::fs::remove_file(p).unwrap();
    }
}

/// The problems `orbd status` names, as (kind, message).
pub fn problems(c: &Cluster) -> Vec<(String, String)> {
    let j = c.admin(&["status", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&j.stdout).expect(&j.stderr);
    let text = |p: &serde_json::Value, k: &str| p[k].as_str().unwrap().to_owned();
    let all = v["problems"].as_array().unwrap().iter();
    all.map(|p| (text(p, "kind"), text(p, "message"))).collect()
}

pub fn wait_problem(c: &Cluster, kind: &str) -> String {
    let mut found = None;
    wait_until(Duration::from_secs(20), kind, || {
        found = problems(c).into_iter().find(|(k, _)| k == kind);
        found.is_some()
    });
    found.unwrap().1
}

pub fn locate(c: &Cluster, on: &str, force: bool) -> Job {
    let args = ["orb", "locate", "amp-1", "--on", on, "--force"];
    c.admin(&args[..if force { 6 } else { 5 }])
}

pub fn delete_copy(c: &Cluster, on: &str, force: bool) -> Job {
    let args = ["orb", "delete-copy", "amp-1", "--on", on, "--force"];
    c.admin(&args[..if force { 6 } else { 5 }])
}

/// The orb is not started, whatever is asked: `orbd` says why and which command settles it.
pub fn refused(c: &Cluster) -> String {
    // The first may only find it out.
    let first = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(first.code, 0, "started");
    let what = wait_problem(c, "orb_move_stuck");
    assert!(what.contains("orbd orb locate"), "{what}");
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "started");
    assert!(j.stderr.contains("orbd orb locate"), "{}", j.stderr);
    assert!(running(c, c.orb_id("amp-1")).is_empty());
    what
}

/// A coordinator restored from a backup older than a move does not know where the orb is, and
/// says so; an operator says it.
#[test]
fn a_restored_coordinator_finds_a_moved_orb() {
    let mut c = asleep_on_a("", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let old = backup(&c, "coordinator");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    write_work(&c, B, id);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(2);
    let what = refused(&c);
    assert!(what.contains("moved the orb to agent-b"), "{what}");
    assert_eq!(agent_of(&c), A, "nothing follows it by itself");
    let j = locate(&c, A, true);
    assert_eq!(j.code, 4, "A has none of it: {}", j.stderr);
    let j = locate(&c, B, false);
    assert_ok(&j, "locate");
    for part in ["agent-a moved the orb", "agent-b has the orb"] {
        assert!(j.stdout.contains(part), "{}", j.stdout);
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(c.orb_id("amp-1"), id, "the same orb");
    assert_eq!((running(&c, id), holders(&c, id)), (vec![B], vec![B]));
    assert!(has_work(&c, B, id));
}

/// The same while the source still has its copy: it is not used, whether the target can be
/// asked or not, and is deleted only when an operator says so.
#[test]
fn a_restored_coordinator_does_not_use_the_old_copy() {
    each(&[true, false], |target_there| {
        let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
        give_payload(&c, 1);
        let id = c.orb_id("amp-1");
        let old = backup(&c, "coordinator");
        let job = move_bg(&c, B);
        wait_phase(&c, "committed");
        c.kill_agent(A);
        assert_ok(&job.join().unwrap(), "move");
        c.wait_connected(1);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
        write_work(&c, B, id);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
        c.kill_coordinator();
        restore(&c, "coordinator", &old);
        if !target_there {
            c.kill_agent(B);
        }
        c.start_coordinator("");
        c.start_agent(A, "");
        c.wait_connected(if *target_there { 2 } else { 1 });
        let what = refused(&c);
        assert!(what.contains("set aside to move to agent-b"), "{what}");
        assert_eq!(move_to(&c, B, &[]).code, 4);
        // The older copy is taken only by force, and not deleted while this is open.
        let j = locate(&c, A, false);
        assert_eq!(j.code, 4, "{}", j.stderr);
        let why = match target_there {
            true => "agent-b has a newer copy",
            false => "agent-b cannot be asked",
        };
        assert!(j.stderr.contains(why), "{}", j.stderr);
        assert_ne!(delete_copy(&c, B, true).code, 0);
        assert_eq!(holders(&c, id), [A, B]);
        if !target_there {
            c.start_agent(B, "");
            c.wait_connected(2);
        }
        assert_ok(&locate(&c, B, false), "locate");
        assert_eq!(holders(&c, id), [A, B], "nothing is deleted by itself");
        let what = wait_problem(&c, "orb_copy");
        assert!(what.contains("agent-a also has a copy"), "{what}");
        // The two name each other and the move: no force.
        assert_ok(&delete_copy(&c, A, false), "delete the copy");
        assert_eq!(holders(&c, id), [B]);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_eq!(running(&c, id), [B]);
        assert!(has_work(&c, B, id));
        wait_until(Duration::from_secs(5), "no problem left", || {
            problems(&c).iter().all(|(k, _)| k != "orb_move_stuck")
        });
    });
}

/// A backup from during the copy: the move was committed since.
#[test]
fn a_coordinator_restored_to_during_the_copy_does_not_go_back() {
    let mut c = asleep_on_a("agent::move::part_ms=return(150)", "");
    give_payload(&c, 20);
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    let old = backup(&c, "coordinator");
    assert_ok(&job.join().unwrap(), "move");
    settle(&c, "moved");
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(2);
    refused(&c);
    assert_ok(&locate(&c, B, false), "locate");
    settle(&c, "restored");
    assert_only_on(&c, B, true, None, "restored");
}

/// Moves that wait for an agent that is away keep no other move from starting.
#[test]
fn committed_moves_take_no_slots() {
    const C: &str = "agent-c";
    let mut c = Cluster::new(&[A, B, C], 8);
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    for n in 1..=5 {
        let o = format!("amp-{n}");
        assert_ok(&c.dispatch("spawn", &o, &[]), "spawn");
        assert_ok(&c.dispatch("pause", &o, &[]), "pause");
    }
    c.start_agent(B, "fake::publish_import=return(broken)");
    c.start_agent(C, "");
    c.wait_connected(3);
    let jobs: Vec<_> = (1..=4)
        .map(|n| {
            std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
                .args(["orb", "move", &format!("amp-{n}"), "--to", B, "--config"])
                .arg(c.root().join("coordinator.yaml"))
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    wait_until(Duration::from_secs(20), "4 committed", || {
        moves(&c).iter().filter(|(_, p)| p == "committed").count() == 4
    });
    for mut j in jobs {
        j.kill().unwrap(); // whoever asked has given up
        j.wait().unwrap();
    }
    c.kill_agent(B);
    c.wait_connected(2);
    let j = c.admin(&["orb", "move", "amp-5", "--to", C]);
    assert_eq!(j.code, 0, "{}", j.stderr);
}

/// A target that could not throw its copy away does so later.
#[test]
fn a_failed_discard_is_repeated() {
    let mut c = asleep_on_a("", "");
    give_payload(&c, 20);
    c.kill_coordinator();
    c.start_coordinator("coordinator::move::staged=return");
    c.wait_connected(2);
    let job = move_bg(&c, B);
    c.wait_coordinator_crash(CRASH);
    let _ = job.join();
    sql(
        &c,
        B,
        "CREATE TRIGGER broken BEFORE UPDATE ON moves WHEN NEW.state = 'discarded'
        BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END",
    );
    c.start_coordinator("");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(3));
    sql(&c, B, "DROP TRIGGER broken");
    wait_until(Duration::from_secs(100), "the discard repeated", || {
        moves(&c).is_empty()
    });
    let j = move_to(&c, B, &[]);
    assert_eq!(j.code, 0, "{}", j.stderr);
    settle(&c, "moved");
}

/// A job does not wait for the next regular try.
#[test]
fn a_spawn_hurries_the_activation() {
    let c = asleep_on_a("", "fake::publish_import=3*return(No space left on device)");
    let started = std::time::Instant::now();
    let _job = move_bg(&c, B);
    wait_phase(&c, "committed");
    let j = c.dispatch("spawn", "amp-1", &[]);
    let took = started.elapsed();
    assert_ok(&j, "spawn");
    assert!(took < Duration::from_secs(30), "after {took:?}");
}

/// The target is removed before the source deleted its copy: that is the orb again if it was
/// not used since, else it is kept until an operator chooses it.
#[test]
fn the_last_copy_outlives_a_removed_target() {
    each(&[false, true], |used| {
        let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
        give_payload(&c, 1);
        let id = c.orb_id("amp-1");
        let job = move_bg(&c, B);
        wait_phase(&c, "committed");
        c.kill_agent(A);
        assert_ok(&job.join().unwrap(), "move");
        c.wait_connected(1);
        if *used {
            assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
        }
        c.kill_agent(B);
        std::fs::remove_dir_all(state_dir(&c, B)).unwrap();
        c.wait_connected(0);
        std::thread::sleep(Duration::from_secs(2));
        let removed = c.admin(&["agent", "remove", B, "--force"]);
        assert_ok(&removed, "agent remove");
        assert!(
            removed.stderr.contains("amp-1") && removed.stderr.contains("may still have a copy"),
            "{}",
            removed.stderr
        );
        c.start_agent(A, "");
        c.wait_connected(1);
        if *used {
            std::thread::sleep(Duration::from_secs(4));
            assert_eq!(holders(&c, id), [A]);
            assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
            assert!(running(&c, id).is_empty());
            let j = c.admin(&["orb", "move", "amp-1", "--cancel"]);
            assert_eq!(j.code, 4, "{}", j.stderr);
            assert!(j.stderr.contains("--old-copy"), "{}", j.stderr);
            let j = c.admin(&["orb", "move", "amp-1", "--cancel", "--old-copy"]);
            assert_ok(&j, "back to the old copy");
        }
        wait_until(Duration::from_secs(20), "the move to end", || {
            moves(&c).is_empty()
        });
        assert_only_on(&c, A, true, None, "back");
    });
}

/// A target restored from a backup from before it was told that it has the orb.
#[test]
fn a_restored_target_still_has_the_orb() {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    let old = backup(&c, B);
    assert_ok(&job.join().unwrap(), "move");
    settle(&c, "moved");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    write_work(&c, B, id);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
    c.kill_agent(B);
    restore(&c, B, &old);
    c.start_agent(B, "");
    c.wait_connected(2);
    refused(&c);
    assert_ok(&locate(&c, B, false), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(running(&c, id), [B]);
    assert!(has_work(&c, B, id));
}

/// A committed move the target cannot finish: whoever asked hears so soon, `orb show` says
/// why, and an operator can have the orb back, whatever the target has got to.
#[test]
fn a_committed_move_can_be_cancelled() {
    // The orb never put in place; and put in place, but never recorded as this agent's.
    each(&["publish", "record"], |stuck| {
        let points = match *stuck {
            "publish" => "fake::publish_import=return(broken)",
            _ => "",
        };
        let c = asleep_on_a("", points);
        give_payload(&c, 1);
        let id = c.orb_id("amp-1");
        if *stuck == "record" {
            sql(
                &c,
                B,
                "CREATE TRIGGER broken BEFORE UPDATE ON moves WHEN NEW.state = 'active'
                 BEGIN SELECT RAISE(ABORT, 'broken'); END",
            );
        }
        let started = std::time::Instant::now();
        let j = move_to(&c, B, &[]);
        assert_ok(&j, "committed");
        assert!(started.elapsed() < Duration::from_secs(20));
        for part in ["committed", "waiting for agent-b", "broken"] {
            assert!(j.stdout.contains(part), "[{stuck}] {}", j.stdout);
        }
        let shown = c.admin(&["orb", "show", "amp-1"]).stdout;
        for part in ["waiting for agent-b", "broken", "next try in"] {
            assert!(shown.contains(part), "[{stuck}] {shown}");
        }
        assert_eq!(holders(&c, id).contains(&B), *stuck == "record");
        let j = c.admin(&["orb", "move", "amp-1", "--cancel"]);
        assert_ok(&j, "cancel");
        assert!(j.stdout.contains("agent-a again"), "{}", j.stdout);
        settle(&c, stuck);
        assert_only_on(&c, A, true, None, stuck);
        let j = c.admin(&["orb", "move", "amp-1", "--cancel"]);
        assert_eq!(j.code, 4, "nothing to cancel: {}", j.stderr);
    });
}

/// Processes may be lost, data not: a memory that holds writes the disk lacks stays.
#[test]
fn an_unsynced_memory_is_not_left_behind() {
    let mut c = Cluster::new(&[A, B], 4);
    c.set_agent_yaml(B, OTHER_CPU);
    let c = asleep_on_a_with(c, "", "");
    let id = c.orb_id("amp-1");
    let file = state_dir(&c, A).join(format!("fake/{id}.json"));
    let mut st: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    st["checkpoints_unsynced"] = st["checkpoints"].clone();
    std::fs::write(&file, st.to_string()).unwrap();
    let j = move_to(&c, B, &["--lose-processes"]);
    assert_eq!(j.code, 1, "{}{}", j.stdout, j.stderr);
    assert!(j.stderr.contains("only in its memory"), "{}", j.stderr);
    settle(&c, "unsynced");
    assert_only_on(&c, A, true, None, "unsynced");
}

/// An agent can be told to restore no memory from others: it says so before anything moves.
#[test]
fn an_agent_may_refuse_memory_from_others() {
    let mut c = Cluster::new(&[A, B], 4);
    c.start_coordinator("");
    c.start_agent(A, "");
    c.start_agent_with_env(B, &[("ORBD_MOVE_MEMORY", "refuse")]);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let (from, to) = match agent_of(&c).as_str() {
        A => (A, B),
        _ => {
            // It started on the one that refuses, and may leave it.
            assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
            assert_ok(&move_to(&c, A, &[]), "away");
            settle(&c, "away");
            assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
            (A, B)
        }
    };
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let j = move_to(&c, to, &[]);
    assert_eq!(j.code, 4, "{}{}", j.stdout, j.stderr);
    assert!(j.stderr.contains("ORBD_MOVE_MEMORY"), "{}", j.stderr);
    assert!(moves(&c).is_empty());
    assert_only_on(&c, from, true, None, "refused");
}

/// The source is restored, state and all, from before the move: its copy is never used,
/// `orbd status` names it, and it goes only when the orb's agent says that it has the orb.
#[test]
fn a_copy_from_a_backup_is_shown_and_deleted_on_request() {
    let mut c = asleep_on_a("", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let old = backup(&c, A);
    let files = files_of(&c, A);
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    write_work(&c, B, id);
    c.kill_agent(A);
    restore(&c, A, &old);
    for (path, bytes) in &files {
        std::fs::write(path, bytes).unwrap();
    }
    c.start_agent(A, "");
    c.wait_connected(2);
    let what = wait_problem(&c, "orb_copy");
    assert!(what.contains("agent-a also has a copy"), "{what}");
    assert_eq!(holders(&c, id), [A, B]);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(running(&c, id), [B]);

    let j = delete_copy(&c, B, false);
    assert_eq!(j.code, 4, "the orb itself: {}", j.stderr);
    c.kill_agent(B);
    c.wait_connected(1);
    let j = delete_copy(&c, A, false);
    assert_eq!(j.code, 5, "nobody to ask: {}", j.stderr);
    assert_eq!(holders(&c, id), [A, B]);
    c.start_agent(B, "");
    c.wait_connected(2);
    let j = delete_copy(&c, A, false);
    assert_eq!(j.code, 4, "nothing says that it left: {}", j.stderr);
    assert!(j.stderr.contains("the only copy"), "{}", j.stderr);
    assert_eq!(holders(&c, id), [A, B]);
    assert_ok(&delete_copy(&c, A, true), "delete the copy");
    assert_eq!(holders(&c, id), [B]);
    assert!(has_work(&c, B, id));
    wait_until(Duration::from_secs(10), "no copy named", || {
        problems(&c).iter().all(|(k, _)| k != "orb_copy")
    });
}

/// A move whose rows cannot be written keeps no other from finishing.
#[test]
fn one_failing_move_does_not_stop_the_others() {
    let mut c = Cluster::new(&[A, B], 8);
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    for o in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", o, &[]), "spawn");
        assert_ok(&c.dispatch("pause", o, &[]), "pause");
    }
    c.start_agent(B, "");
    c.wait_connected(2);
    let broken = format!(
        "CREATE TRIGGER broken BEFORE UPDATE ON moves
         WHEN OLD.orb_id = '{}' AND NEW.phase = 'releasing'
         BEGIN SELECT RAISE(ABORT, 'broken'); END",
        c.orb_id("amp-1")
    );
    sql(&c, "coordinator", &broken);
    assert_ok(&move_to(&c, B, &[]), "committed");
    assert_eq!(moves(&c)[0].1, "committed");
    let j = c.admin(&["orb", "move", "amp-2", "--to", B]);
    assert_ok(&j, "the other");
    assert!(j.stdout.contains("with its memory"), "{}", j.stdout);
    sql(&c, "coordinator", "DROP TRIGGER broken");
    settle(&c, "both");
    assert_only_on(&c, B, true, None, "repaired");
}

/// The orb went on to B, back to A and is on its way to B again, when the coordinator is set
/// back to during the first copy. What the agents say of the later moves is not mistaken for
/// the first.
#[test]
fn a_restored_coordinator_and_an_orb_that_came_back() {
    let mut c = asleep_on_a("agent::move::part_ms=return(100)", "");
    give_payload(&c, 10);
    let id = c.orb_id("amp-1");
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    let old = backup(&c, "coordinator");
    assert_ok(&job.join().unwrap(), "to B");
    settle(&c, "to B");
    assert_ok(&move_to(&c, A, &[]), "back to A");
    settle(&c, "back to A");
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    c.kill_agent(A);
    c.kill_coordinator();
    let _ = job.join().unwrap();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(1);
    // A has the orb, fenced; B, which answers, had it.
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert!(running(&c, id).is_empty());
    c.start_agent(A, "");
    c.wait_connected(2);
    refused(&c);
    assert_ok(&locate(&c, A, false), "locate");
    settle(&c, "restored");
    assert_only_on(&c, A, true, None, "restored");
}

/// The same with an older move that was being given up: that its fence is lifted says nothing
/// about the later one.
#[test]
fn a_restored_coordinator_learns_of_a_later_fence() {
    let mut c = asleep_on_a("agent::move::part_ms=return(100)", "");
    give_payload(&c, 10);
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    c.kill_agent(A);
    assert_ne!(job.join().unwrap().code, 0);
    assert_eq!(moves(&c)[0].1, "aborting");
    let old = backup(&c, "coordinator");
    c.start_agent(A, "agent::move::part_ms=return(100)");
    c.wait_connected(2);
    settle(&c, "given up");
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    c.kill_coordinator();
    let _ = job.join().unwrap();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(2);
    refused(&c);
    assert_ok(&locate(&c, A, false), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    settle(&c, "restored");
    assert_eq!(running(&c, c.orb_id("amp-1")), [A]);
}

/// A fence the coordinator does not know of, whatever the reason, is no dead end: the agent
/// says so when it refuses a command, and an operator lifts it.
#[test]
fn an_unknown_fence_is_found_by_the_next_spawn() {
    let c = asleep_on_a("agent::move::damage=1*return(cut)", "");
    assert_eq!(move_to(&c, B, &[]).code, 1);
    settle(&c, "given up");
    sql(
        &c,
        A,
        "UPDATE moves SET state = 'fenced' WHERE state = 'unfenced'",
    );
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert!(j.stderr.contains("being moved"), "{}", j.stderr);
    assert!(running(&c, c.orb_id("amp-1")).is_empty());
    refused(&c);
    assert_ok(&locate(&c, A, false), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "the next spawn");
    assert_eq!(running(&c, c.orb_id("amp-1")), [A]);
}

const C: &str = "agent-c";

/// An orb asleep on agent-a that agent-c, which never had it, claims to have too: whole in
/// its runtime, by a move nobody ordered, after `generation` commands.
fn claimed(generation: u64) -> (Cluster, OrbId) {
    let mut c = asleep_on_a_with(Cluster::new(&[A, B, C], 4), "", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    write_work(&c, A, id);
    c.start_agent(C, "");
    c.wait_connected(3);
    c.kill_agent(C);
    sql(
        &c,
        C,
        &format!(
            "ATTACH '{}' AS a;
             INSERT INTO imported_orbs SELECT orb_id, orb_json, 0 FROM a.receipts LIMIT 1;
             INSERT INTO orbs SELECT orb_id, {generation}, 1, last_state_json, 9, NULL
                FROM a.orbs;
             INSERT INTO moves SELECT '{}', orb_id, 'active', 'null', '\"none\"', 0 FROM a.orbs",
            db_of(&c, A).display(),
            uuid::Uuid::now_v7()
        ),
    );
    for (p, bytes) in files_of(&c, A) {
        let to = state_dir(&c, C).join("fake");
        std::fs::create_dir_all(&to).unwrap();
        std::fs::write(to.join(p.file_name().unwrap()), bytes).unwrap();
    }
    let f = payload_file(&state_dir(&c, C), id);
    let f = std::fs::OpenOptions::new().write(true).open(f).unwrap();
    f.write_all_at(&[0; WORK.len()], 4096).unwrap();
    c.start_agent(C, "");
    c.wait_connected(3);
    (c, id)
}

fn runs_on(c: &Cluster, agent: &str, id: OrbId) -> bool {
    let s = load_orb_state(&state_dir(c, agent), id).unwrap();
    s.is_some_and(|s| s.running)
}

/// An agent cannot take an orb over by saying that it has it, however many commands it says
/// it took: the orb wakes where it is, and the claim is shown. Nor does it get the orb's own
/// agent to delete anything.
#[test]
fn a_claim_changes_nothing() {
    each(&[3, 1000, i64::MAX as u64], |generation| {
        let (mut c, id) = claimed(*generation);
        let what = wait_problem(&c, "orb_copy");
        assert!(what.contains("agent-c also has a copy"), "{what}");
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(agent_of(&c), A);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert!(runs_on(&c, A, id) && !runs_on(&c, C, id));
        assert!(has_work(&c, A, id));
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");

        let j = delete_copy(&c, A, true);
        assert_eq!(j.code, 4, "that is the orb: {}", j.stderr);
        let j = locate(&c, C, false);
        assert_eq!(j.code, 4, "{}", j.stderr);
        assert!(j.stderr.contains("agent-a"), "{}", j.stderr);
        // Silent, or away: it blocks nothing.
        c.kill_agent(C);
        c.wait_connected(2);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn without it");
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        c.start_agent(C, "");
        c.wait_connected(3);
        wait_problem(&c, "orb_copy");
        let j = delete_copy(&c, C, false);
        assert_eq!(j.code, 4, "{}", j.stderr);
        assert!(j.stderr.contains("the only copy"), "{}", j.stderr);
        assert!(load_orb_state(&state_dir(&c, C), id).unwrap().is_some());
        let j = delete_copy(&c, C, true);
        // One that claims to be newer than the orb is not thrown away for the orb.
        assert_eq!(
            j.code,
            if *generation > 100 { 4 } else { 0 },
            "{}",
            j.stderr
        );
        assert_ok(&move_to(&c, B, &[]), "it still moves");
        settle(&c, "moved");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
        assert!(runs_on(&c, B, id) && has_work(&c, B, id));
    });
}

/// While the orb's agent is away, or removed, a claim is shown with both agents, and only an
/// operator's order follows it.
#[test]
fn a_claim_is_followed_only_by_order() {
    each(&[false, true], |removed| {
        let (mut c, id) = claimed(1000);
        wait_problem(&c, "orb_copy");
        c.kill_agent(A);
        c.wait_connected(2);
        std::thread::sleep(Duration::from_secs(2));
        if *removed {
            assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "agent remove");
        }
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(agent_of(&c), A);
        let what = wait_problem(&c, "orb_copy");
        assert!(
            what.contains("recorded on agent-a") && what.contains("agent-c has the orb"),
            "{what}"
        );
        assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
        assert!(!runs_on(&c, C, id));
        let j = locate(&c, C, false);
        assert_eq!(j.code, 4, "{}", j.stderr);
        assert!(j.stderr.contains("may have a newer copy"), "{}", j.stderr);
        assert_ok(&locate(&c, C, true), "locate");
        assert_eq!(agent_of(&c), C);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert!(runs_on(&c, C, id));
        if !removed {
            // What the old agent has is a copy now.
            c.start_agent(A, "");
            c.wait_connected(3);
            let what = wait_problem(&c, "orb_copy");
            assert!(what.contains("agent-a also has a copy"), "{what}");
            assert!(!runs_on(&c, A, id) && has_work(&c, A, id));
        }
    });
}

/// The orb's own agent says that it took more commands than there can have been: the orb
/// does not get numbers no agent takes, and can be used once that agent is right again.
#[test]
fn an_absurd_generation_does_not_stick() {
    let mut c = asleep_on_a("", "");
    let set = |c: &mut Cluster, g: i64| {
        c.kill_agent(A);
        sql(c, A, &format!("UPDATE orbs SET highest_generation = {g}"));
        c.start_agent(A, "");
        c.wait_connected(2);
        std::thread::sleep(Duration::from_secs(2));
    };
    set(&mut c, i64::MAX);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    set(&mut c, 2);
    assert_only_on(&c, A, true, None, "right again");
    // One a backup explains is caught up with.
    set(&mut c, 500);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}
