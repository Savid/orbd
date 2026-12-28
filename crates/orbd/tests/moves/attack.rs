//! Ways back that are none, and answers that go missing (from a review of #98).
use super::recovery::*;
use super::*;

fn show(what: &str, j: &Job) {
    eprintln!(
        "{what}: code {} out={:?} err={:?}",
        j.code,
        j.stdout.trim(),
        j.stderr.trim()
    );
}

#[test]
fn y1_cancel_answer_lost_then_coordinator_restarts() {
    let mut c = asleep_on_a(
        "",
        "fake::publish_import=return(broken);agent::move::discarded=return",
    );
    give_payload(&c, 1);
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    std::thread::scope(|s| {
        s.spawn(|| show("cancel", &c.admin(&["orb", "move", "amp-1", "--cancel"])));
        // B: the discard is durable, its answer is not sent.
        wait_until(Duration::from_secs(20), "discarded", || {
            let db = rusqlite::Connection::open(db_of(&c, B)).unwrap();
            db.query_row(
                "SELECT count(*) FROM moves WHERE state = 'discarded'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
                == 1
        });
        std::thread::sleep(Duration::from_millis(300));
        // Only this test's coordinator: its config path is unique.
        let cfg = c.root().join("coordinator.yaml");
        let _ = std::process::Command::new("pkill")
            .args([
                "-9",
                "-f",
                &format!("coordinator --config {}", cfg.display()),
            ])
            .status();
    });
    c.wait_agent_crash(B, CRASH);
    c.kill_coordinator();
    let _ = job.join();
    c.start_coordinator("");
    c.start_agent(B, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(8));
    let _ = c.dispatch("spawn", "amp-1", &[]);
    std::thread::sleep(Duration::from_secs(20));
    let k = c.dispatch("spawn", "amp-1", &[]);
    assert_eq!(k.code, 0, "{}", k.stderr);
}

/// By Amp and by an operator alike.
#[test]
fn y2_a_missing_disk_after_locate_can_still_be_deleted() {
    each(&[false, true], |forced| {
        let mut c = asleep_on_a("", "");
        c.kill_agent(A);
        delete_files(&c, A);
        c.start_agent(A, "");
        c.wait_connected(2);
        show("spawn", &c.dispatch("spawn", "amp-1", &[]));
        let j = locate(&c, A, false);
        let what = "has a record of the orb, but not its disk";
        assert!(j.stderr.contains(what), "{}", j.stderr);
        std::thread::sleep(Duration::from_secs(2));
        let j = match *forced {
            true => c.admin(&["orb", "delete", "amp-1", "--force"]),
            false => c.dispatch("delete", "amp-1", &[]),
        };
        assert_ok(&j, "delete");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    });
}

#[test]
fn y3_an_agent_that_lost_everything_and_amps_own_delete() {
    let mut c = asleep_on_a("", "");
    c.kill_agent(A);
    delete_files(&c, A);
    sql(&c, A, "DELETE FROM orbs; DELETE FROM receipts");
    c.start_agent(A, "");
    c.wait_connected(2);
    let _ = c.dispatch("spawn", "amp-1", &[]);
    let j = c.dispatch("delete", "amp-1", &[]);
    let k = c.dispatch("spawn", "amp-1", &[]);
    assert_eq!((j.code, k.code), (0, 0), "{} {}", j.stderr, k.stderr);
}

#[test]
fn y4_delete_copy_of_a_move_not_released_yet_answers() {
    let mut c = asleep_on_a("", "");
    c.kill_agent(A);
    c.wait_connected(1);
    c.start_agent(A, "fake::delete=2*return(busy)");
    c.wait_connected(2);
    assert_ok(&move_to(&c, B, &[]), "move");
    std::thread::sleep(Duration::from_secs(4));
    let t = std::time::Instant::now();
    let j = delete_copy(&c, A, false);
    show("delete-copy", &j);
    assert!(j.code == 0 || j.stderr.contains("busy"), "{}", j.stderr);
    assert!(t.elapsed() < Duration::from_secs(60), "{:?}", t.elapsed());
}

#[test]
fn y5_a_third_agent_that_fails_to_answer_blocks_locate() {
    const C: &str = "agent-c";
    let mut c = asleep_on_a_with(Cluster::new(&[A, B, C], 4), "", "");
    let old = backup(&c, "coordinator");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(2);
    c.start_agent(C, "fake::inspect=return(I/O error)");
    c.wait_connected(3);
    refused(&c);
    show("locate", &locate(&c, B, false));
    let k = locate(&c, B, true);
    assert_eq!(k.code, 0, "{}", k.stderr);
}

/// The source has deleted its copy and goes down before it says so; the target, where the orb
/// was not used yet, is removed.
#[test]
fn y13_target_removed_after_the_source_deleted_its_copy() {
    let mut c = asleep_on_a("agent::move::deleted=return", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    c.wait_agent_crash(A, CRASH);
    c.wait_connected(1);
    assert_eq!(holders(&c, id), [B], "A's copy is deleted");
    std::thread::sleep(Duration::from_secs(3));
    show("remove B", &c.admin(&["agent", "remove", B, "--force"]));
    std::thread::sleep(Duration::from_secs(2));
    let at = agent_of(&c);
    c.start_agent(A, "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(4));
    show("spawn", &c.dispatch("spawn", "amp-1", &[]));
    show(
        "old copy",
        &c.admin(&["orb", "move", "amp-1", "--cancel", "--old-copy"]),
    );
    show("locate B", &locate(&c, B, true));
    assert!(
        holders(&c, id).contains(&if at == A { A } else { B }),
        "orbd says that it went back to {at}, which has nothing of it"
    );
}

#[test]
fn y14_target_removed_while_the_source_deletes_its_copy() {
    let c = asleep_on_a("agent::move::releasing=1*sleep(1500)", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    std::thread::sleep(Duration::from_millis(300));
    show("remove B", &c.admin(&["agent", "remove", B, "--force"]));
    std::thread::sleep(Duration::from_secs(4));
    let on_a = holders(&c, id).contains(&A);
    assert!(
        agent_of(&c) != A || on_a,
        "said to be back on A, whose copy was deleted after that"
    );
}

/// The same after a coordinator restart: `--old-copy` succeeds with no copy there.
#[test]
fn y21_old_copy_that_is_not_there() {
    let mut c = asleep_on_a("agent::move::deleted=return", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    c.wait_agent_crash(A, CRASH);
    c.wait_connected(1);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(2));
    show("remove B", &c.admin(&["agent", "remove", B, "--force"]));
    c.start_agent(A, "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(3));
    let j = c.admin(&["orb", "move", "amp-1", "--cancel", "--old-copy"]);
    show("old copy", &j);
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        j.code != 0 || holders(&c, id).contains(&A),
        "said to be back on A, which has none"
    );
}

const OLD: [&str; 5] = ["orb", "move", "amp-1", "--cancel", "--old-copy"];

/// B's last move: its state, and whether its files are there.
fn staged_on_b(c: &Cluster) -> (String, bool) {
    let db = rusqlite::Connection::open(db_of(c, B)).unwrap();
    let (id, st): (String, String) = db
        .query_row(
            "SELECT move_id, state FROM moves ORDER BY rowid DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    (st, state_dir(c, B).join("moves").join(id).is_dir())
}

#[test]
fn z1_target_copy_kept_until_the_source_took_the_orb_back() {
    let mut c = asleep_on_a(
        "agent::move::unfenced=return",
        "fake::publish_import=return(broken)",
    );
    give_payload(&c, 1);
    let _job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(B);
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(1));
    let _ = c.admin(&OLD);
    c.wait_agent_crash(A, CRASH);
    delete_files(&c, A);
    c.start_agent(B, "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(
        staged_on_b(&c),
        ("staged".to_string(), true),
        "the only copy was thrown away"
    );
}

#[test]
fn z2_a_cancel_overtaken_by_locate_is_answered() {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    assert_ok(&job.join().unwrap(), "move");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    c.kill_agent(B);
    c.wait_connected(0);
    std::thread::sleep(Duration::from_secs(2));
    assert_ok(&c.admin(&["agent", "remove", B, "--force"]), "agent remove");
    c.start_agent(A, "fake::inspect=sleep(2500)");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(4));
    let mut done = false;
    std::thread::scope(|s| {
        s.spawn(|| locate(&c, A, true));
        std::thread::sleep(Duration::from_millis(700));
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
            .args(OLD)
            .arg("--config")
            .arg(c.root().join("coordinator.yaml"))
            .spawn()
            .unwrap();
        for _ in 0..450 {
            if child.try_wait().unwrap().is_some() {
                done = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
    });
    assert!(done, "no answer within 45 s");
}

#[test]
fn z4_nobody_has_it_and_the_thread_can_start_over() {
    let mut c = asleep_on_a("", "fake::publish_import=return(broken)");
    give_payload(&c, 1);
    let _job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    c.wait_connected(1);
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "remove A");
    c.kill_agent(B);
    delete_files(&c, B);
    let _ = std::fs::remove_dir_all(state_dir(&c, B).join("moves"));
    sql(
        &c,
        B,
        "DELETE FROM moves; DELETE FROM orbs; DELETE FROM imported_orbs",
    );
    c.start_agent(B, "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(5));
    let d = c.admin(&["orb", "delete", "amp-1", "--force"]);
    let k = c.dispatch("spawn", "amp-1", &[]);
    assert_eq!((d.code, k.code), (0, 0), "{} {}", d.stderr, k.stderr);
}

#[test]
fn z7_a_failing_target_left_behind_is_cleaned_up() {
    let c = asleep_on_a("", "fake::publish_import=2*return(broken)");
    give_payload(&c, 1);
    let _job = move_bg(&c, B);
    wait_phase(&c, "committed");
    std::thread::sleep(Duration::from_secs(1));
    assert_ok(&c.admin(&OLD), "old copy");
    wait_until(Duration::from_secs(40), "B's copy to go", || {
        !staged_on_b(&c).1
    });
    assert_eq!(agent_of(&c), A);
}

#[test]
fn z8_old_copy_waits_behind_a_release() {
    let c = asleep_on_a("agent::move::releasing=1*sleep(5000)", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    std::thread::sleep(Duration::from_millis(300));
    assert_ok(&c.admin(&["agent", "remove", B, "--force"]), "remove B");
    let j = c.admin(&OLD);
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(holders(&c, id), [B], "A has deleted its copy");
    assert_ne!(j.code, 0, "said to be back on A, which has none");
    assert_eq!(agent_of(&c), B);
}
