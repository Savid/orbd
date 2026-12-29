//! Where an orb is is not certain, or an agent only seems to confirm that it has it: nothing
//! is lost, never two agents run it, and what is refused says how to settle it.
use super::recovery::*;
use super::*;

/// A→B committed and finished at B while A, which keeps its fenced copy, is away.
fn moved_while_a_is_away() -> (Cluster, OrbId) {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    finish(&c, job, "move");
    c.wait_connected(1);
    assert_eq!(moves(&c)[0].1, "releasing");
    (c, id)
}

fn move_orb(c: &Cluster, to: &str) {
    assert_ok(&move_to(c, to, &[]), to);
    wait_until(Duration::from_secs(20), "moved", || moves(c).is_empty());
}

/// The target lost the orb's files, not its records: what it says of itself as it connects does
/// not delete the source's copy.
#[test]
fn records_alone_confirm_nothing() {
    let (mut c, id) = moved_while_a_is_away();
    c.kill_agent(B);
    delete_files(&c, B);
    c.start_agent(A, "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(holders(&c, id), [A], "before B is back");
    c.start_agent(B, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(holders(&c, id), [A], "the last copy");
}

/// Nor does it if what it finds is not the disk.
#[test]
fn an_orb_without_its_disk_confirms_nothing() {
    let (mut c, id) = moved_while_a_is_away();
    c.kill_agent(B);
    c.start_agent(B, "fake::has_disk=return");
    c.start_agent(A, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(holders(&c, id), [A, B]);
}

/// Nothing of the target is thrown away before the source has shown that it has the orb.
#[test]
fn a_cancel_asks_the_source_first() {
    let mut c = asleep_on_a("", "fake::publish_import=3*return(broken)");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let _job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    c.wait_connected(1);
    let cancel = ["orb", "move", "amp-1", "--cancel", "--old-copy"];
    for args in [&cancel[..4], &cancel[..]] {
        let j = c.admin(args);
        assert_eq!(j.code, 4, "{}", j.stdout);
        assert!(
            j.stderr.contains("agent-a is not connected"),
            "{}",
            j.stderr
        );
    }
    delete_files(&c, A);
    c.start_agent(A, "");
    c.wait_connected(2);
    for args in [&cancel[..4], &cancel[..]] {
        let j = c.admin(args);
        assert_eq!(j.code, 4, "{}", j.stdout);
        assert!(j.stderr.contains("move not cancelled"), "{}", j.stderr);
    }
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "the target finishes");
    assert_eq!(running(&c, id), [B]);
}

/// While the source is asked, the target takes the orb over: it keeps it.
#[test]
fn a_cancel_that_comes_too_late_changes_nothing() {
    each(&[false, true], |old_copy| {
        let mut c = asleep_on_a("", "fake::publish_import=1*return(broken)->1*sleep(1500)");
        give_payload(&c, 1);
        let id = c.orb_id("amp-1");
        let _job = move_bg(&c, B);
        wait_phase(&c, "committed");
        c.kill_agent(A);
        c.start_agent(A, "fake::inspect=sleep(3000)");
        c.wait_connected(2);
        std::thread::scope(|s| {
            // Makes the target try again.
            let spawn = s.spawn(|| c.dispatch("spawn", "amp-1", &[]));
            std::thread::sleep(Duration::from_millis(700));
            let args = ["orb", "move", "amp-1", "--cancel", "--old-copy"];
            let j = c.admin(&args[..if *old_copy { 5 } else { 4 }]);
            assert_eq!(j.code, 4, "{}{}", j.stdout, j.stderr);
            assert_ok(&spawn.join().unwrap(), "spawn");
        });
        assert_eq!(running(&c, id), [B]);
        assert_eq!(agent_of(&c), B);
    });
}

/// A target removed after a plain restart of the coordinator: whoever asks hears what to do.
/// So does whoever removes the source, whose copy is the only other one.
#[test]
fn what_removing_an_agent_does_is_said() {
    each(&[A, B], |gone| {
        let mut c = asleep_on_a("", "fake::publish_import=return(broken)");
        give_payload(&c, 1);
        let job = move_bg(&c, B);
        wait_phase(&c, "committed");
        c.kill_coordinator();
        let _ = job.join();
        c.start_coordinator("");
        c.kill_agent(gone);
        c.wait_connected(1);
        let j = c.admin(&["agent", "remove", gone, "--force"]);
        assert_ok(&j, "agent remove");
        if *gone == A {
            assert!(j.stderr.contains("is given up"), "{}", j.stderr);
            return;
        }
        assert!(j.stderr.contains("--cancel --old-copy"), "{}", j.stderr);
        let show = c.admin(&["orb", "show", "amp-1"]).stdout;
        assert_ne!(c.orb_rows()[0].1, "lost");
        assert!(!show.contains("cannot go on"), "{show}");
        let j = c.dispatch("spawn", "amp-1", &[]);
        assert_ne!(j.code, 0);
        for part in ["agent-b was removed", "--cancel --old-copy"] {
            assert!(j.stderr.contains(part), "{}", j.stderr);
        }
        let j = c.admin(&["orb", "move", "amp-1", "--cancel", "--old-copy"]);
        assert_ok(&j, "back");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_eq!(running(&c, c.orb_id("amp-1")), [A]);
    });
}

/// Nor what it says as it refuses a command, while it cannot read the files.
#[test]
fn a_refusal_confirms_nothing() {
    let (mut c, id) = moved_while_a_is_away();
    c.kill_agent(B);
    let max = i64::MAX;
    sql(
        &c,
        B,
        &format!("UPDATE orbs SET highest_generation = {max}"),
    );
    let file = state_dir(&c, B).join(format!("fake/{id}.json"));
    std::fs::write(file, b"{").unwrap();
    c.start_agent(B, "");
    c.start_agent(A, "");
    c.wait_connected(2);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    std::thread::sleep(Duration::from_secs(4));
    let a = load_orb_state(&state_dir(&c, A), id).unwrap();
    assert!(a.is_some_and(|s| s.disk), "the last copy");
}

/// Nor does its answer to an activation it had already done.
#[test]
fn a_repeated_activation_confirms_nothing() {
    let mut c = asleep_on_a("", "agent::move::activated=return");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let job = move_bg(&c, B);
    c.wait_agent_crash(B, CRASH);
    assert_eq!(moves(&c)[0].1, "committed");
    delete_files(&c, B);
    c.start_agent(B, "");
    let _ = job.join();
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(holders(&c, id), [A], "the last copy");
}

/// A target put back, files and all, to before it got the orb.
#[test]
fn a_known_orb_gets_no_empty_disk() {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let old = backup(&c, B);
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    finish(&c, job, "move");
    c.wait_connected(1);
    c.kill_agent(B);
    restore(&c, B, &old);
    delete_files(&c, B);
    c.start_agent(B, "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(2));
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "the thread got an empty orb");
    assert!(holders(&c, id) == [A], "a new disk");
    c.start_agent(A, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(holders(&c, id), [A], "the copy with the data");
    refused(&c);
    assert_ok(&locate(&c, A, false), "locate");
    settle(&c, "back");
    assert_only_on(&c, A, true, None, "back");
}

/// The same without any move: the agent lost everything it had. An operator can have the
/// thread start over.
#[test]
fn an_agent_that_lost_everything_makes_no_empty_orb() {
    let mut c = asleep_on_a("", "");
    let old = c.orb_id("amp-1");
    c.kill_agent(A);
    delete_files(&c, A);
    sql(&c, A, "DELETE FROM orbs; DELETE FROM receipts");
    c.start_agent(A, "");
    c.wait_connected(2);
    let what = refused(&c);
    assert!(what.contains("has nothing of the orb"), "{what}");
    let way_out = "orbd orb delete --force";
    assert!(what.contains(way_out), "{what}");
    let j = locate(&c, A, true);
    assert_eq!(j.code, 4, "{}", j.stderr);
    assert!(j.stderr.contains(way_out), "{}", j.stderr);
    let shown = c.admin(&["orb", "show", "amp-1", "--json"]).stdout;
    let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
    let blockers = shown["wake_blockers"].to_string();
    assert!(blockers.contains("has nothing of the orb"), "{shown}");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "Amp's delete");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb");
    assert_ne!(c.orb_id("amp-1"), old);
}

/// An order that failed is over: it does not delete the orb once that has moved there.
#[test]
fn delete_copy_leaves_nothing_for_later() {
    let c = asleep_on_a("", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let file = state_dir(&c, A).join(format!("fake/{id}.json"));
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"{").unwrap(); // one read of A's state fails
    std::thread::scope(|s| {
        s.spawn(|| {
            let j = c.admin(&["orb", "delete-copy", "amp-1", "--on", B]);
            assert_ne!(j.code, 0, "A cannot say that it has the orb: {}", j.stdout);
        });
        std::thread::sleep(Duration::from_millis(1500));
        std::fs::write(&file, &good).unwrap();
        assert_ok(&move_to(&c, B, &[]), "move");
        settle(&c, "moved");
        assert_eq!(holders(&c, id), [B]);
    });
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(holders(&c, id), [B], "the only copy");
}

/// The coordinator set back, and the target, where the orb worked since, removed.
#[test]
fn an_old_coordinator_never_takes_the_old_copy_by_itself() {
    each(&["copying", "committed", "releasing"], |phase| {
        let slow = "agent::move::part_ms=return(150)";
        let mut c = asleep_on_a(slow, "fake::publish_import=1*sleep(3000)");
        give_payload(&c, 10);
        let id = c.orb_id("amp-1");
        let job = move_bg(&c, B);
        let mut old = None;
        if *phase == "copying" {
            wait_phase(&c, "copying");
            old = Some(backup(&c, "coordinator"));
        }
        wait_phase(&c, "committed");
        if *phase == "committed" {
            old = Some(backup(&c, "coordinator"));
        }
        c.kill_agent(A);
        finish(&c, job, "move");
        c.wait_connected(1);
        let old = old.unwrap_or_else(|| backup(&c, "coordinator"));
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
        write_work(&c, B, id);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
        c.kill_coordinator();
        c.kill_agent(B);
        restore(&c, "coordinator", &old);
        c.start_coordinator("");
        c.wait_connected(0);
        assert_ok(&c.admin(&["agent", "remove", B, "--force"]), "agent remove");
        c.start_agent(A, "");
        c.wait_connected(1);
        std::thread::sleep(Duration::from_secs(4));
        let _ = c.dispatch("spawn", "amp-1", &[]);
        assert!(
            running(&c, id).is_empty(),
            "[{phase}] old data runs unasked"
        );
        let cancel = ["orb", "move", "amp-1", "--cancel", "--old-copy"];
        let j = c.admin(&cancel[..4]);
        assert_eq!(j.code, 4, "[{phase}] {}{}", j.stdout, j.stderr);
        assert!(j.stderr.contains("--old-copy"), "[{phase}] {}", j.stderr);
        assert_ok(&c.admin(&cancel), phase);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), phase);
        assert_eq!(running(&c, id), [A], "[{phase}]");
    });
}

/// The coordinator is set back to the commit of a move that the orb has come back from since;
/// and to the commit of one whose target was wiped.
#[test]
fn a_target_that_does_not_know_the_move_is_not_the_last_word() {
    each(&["came back", "wiped"], |then| {
        let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
        give_payload(&c, 1);
        let id = c.orb_id("amp-1");
        let job = move_bg(&c, B);
        wait_phase(&c, "committed");
        let old = backup(&c, "coordinator");
        if *then == "wiped" {
            c.kill_agent(A);
        }
        finish(&c, job, "to B");
        if *then == "came back" {
            settle(&c, "to B");
            move_orb(&c, A);
            settle(&c, "back to A");
            write_work(&c, A, id);
        }
        c.kill_coordinator();
        c.kill_agent(B);
        restore(&c, "coordinator", &old);
        if *then == "wiped" {
            delete_files(&c, B);
            sql(
                &c,
                B,
                "DELETE FROM orbs; DELETE FROM moves; DELETE FROM imported_orbs",
            );
            c.start_agent(A, "");
        }
        c.start_coordinator("");
        c.start_agent(B, "");
        c.wait_connected(2);
        refused(&c);
        assert_ok(&locate(&c, A, false), then);
        settle(&c, then);
        assert_only_on(&c, A, true, None, then);
        assert!(*then == "wiped" || has_work(&c, A, id));
    });
}

/// The coordinator and the target's records are set back, not the target's disk.
#[test]
fn files_without_records_are_kept_and_said() {
    each(&["copying", "committed"], |phase| {
        let slow = "agent::move::part_ms=return(150)";
        let mut c = asleep_on_a(slow, "fake::publish_import=1*sleep(3000)");
        give_payload(&c, 10);
        let id = c.orb_id("amp-1");
        let old_b = backup(&c, B);
        let job = move_bg(&c, B);
        wait_phase(&c, phase);
        let old = backup(&c, "coordinator");
        wait_phase(&c, "committed");
        c.kill_agent(A);
        finish(&c, job, "move");
        c.wait_connected(1);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
        write_work(&c, B, id);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
        c.kill_coordinator();
        c.kill_agent(B);
        restore(&c, "coordinator", &old);
        restore(&c, B, &old_b);
        c.start_coordinator("");
        c.start_agent(A, "");
        c.start_agent(B, "");
        c.wait_connected(2);
        std::thread::sleep(Duration::from_secs(4));
        refused(&c);
        assert_eq!(holders(&c, id), [A, B], "[{phase}]");
        assert!(has_work(&c, B, id), "[{phase}] the work is gone from B too");
        assert_ne!(
            running(&c, id),
            [A],
            "[{phase}] old data runs, B has the newer"
        );
    });
}

/// The coordinator set back to two moves ago, and the agent in between is gone.
#[test]
fn an_orb_that_went_through_a_retired_agent() {
    const C: &str = "agent-c";
    let mut c = Cluster::new(&[A, B, C], 4);
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.start_agent(B, "");
    c.start_agent(C, "");
    c.wait_connected(3);
    let old = backup(&c, "coordinator");
    move_orb(&c, B);
    move_orb(&c, C);
    c.kill_agent(B); // decommissioned
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(5));
    refused(&c);
    assert_ok(&c.admin(&["agent", "remove", B, "--force"]), "remove");
    let j = locate(&c, C, false);
    assert_ok(&j, "locate");
    assert!(j.stdout.contains("agent-c has the orb"), "{}", j.stdout);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(agent_of(&c), C);
}

/// The coordinator is set back to before the orb left A, which is getting it back just now.
/// That A deleted its copy then does not mean that the orb is deleted.
#[test]
fn an_orb_on_its_way_back_is_not_deleted() {
    let mut c = asleep_on_a("", "");
    give_payload(&c, 8);
    let id = c.orb_id("amp-1");
    let old = backup(&c, "coordinator");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    c.kill_agent(B);
    c.wait_connected(1);
    c.start_agent(B, "agent::move::part_ms=return(1000)");
    c.wait_connected(2);
    let job = move_bg(&c, A);
    wait_phase(&c, "copying");
    c.kill_coordinator();
    let _ = job.join();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(2);
    refused(&c);
    assert_eq!(c.orb_id("amp-1"), id, "the same orb");
    assert_ok(&locate(&c, B, true), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!((c.orb_id("amp-1"), running(&c, id)), (id, vec![B]));
}

/// The orb's agent is asked while it deletes the orb.
#[test]
fn a_question_during_a_delete_blocks_nothing() {
    let mut c = asleep_on_a("", "");
    c.kill_agent(A);
    c.wait_connected(1);
    c.start_agent(A, "fake::delete::after_effect=1*sleep(3000)");
    c.wait_connected(2);
    std::thread::scope(|s| {
        let d = s.spawn(|| c.dispatch("delete", "amp-1", &[]));
        std::thread::sleep(Duration::from_millis(1500));
        s.spawn(|| {
            let j = c.admin(&["orb", "delete-copy", "amp-1", "--on", B]);
            assert_ne!(j.code, 0, "{}", j.stdout);
        });
        assert_ok(&d.join().unwrap(), "delete");
        let j = c.dispatch("spawn", "amp-1", &[]);
        assert_eq!(j.code, 0, "{}", j.stderr);
    });
}

/// The source and the coordinator are set back while the target, which has newer work, is away.
#[test]
fn a_newer_copy_does_not_run_beside_the_older() {
    let mut c = asleep_on_a("", "");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let (old, old_a, files) = (backup(&c, "coordinator"), backup(&c, A), files_of(&c, A));
    move_orb(&c, B);
    for _ in 0..2 {
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
        write_work(&c, B, id);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
    }
    c.kill_coordinator();
    c.kill_agent(A);
    c.kill_agent(B);
    restore(&c, "coordinator", &old);
    restore(&c, A, &old_a);
    for (p, b) in &files {
        std::fs::write(p, b).unwrap();
    }
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    assert_ok(
        &c.dispatch("spawn", "amp-1", &[]),
        "spawn on A, nobody knows better",
    );
    c.start_agent(B, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(4));
    let _ = c.dispatch("spawn", "amp-1", &[]);
    assert_eq!(running(&c, id), [A]);
    let what = wait_problem(&c, "orb_copy");
    assert!(what.contains("agent-b also has a copy"), "{what}");
    let j = locate(&c, B, true);
    assert_eq!(j.code, 4, "two would run it: {}", j.stdout);
    assert!(
        j.stderr.contains("agent-a runs the orb now"),
        "{}",
        j.stderr
    );
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&locate(&c, B, true), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    assert_eq!(running(&c, id), [B]);
    assert!(has_work(&c, B, id));
}

/// Only the target's records are set back, to during the copy; its disk is not.
#[test]
fn an_import_set_back_touches_no_orb() {
    let mut c = asleep_on_a("agent::move::part_ms=return(150)", "");
    give_payload(&c, 20);
    let id = c.orb_id("amp-1");
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    std::thread::sleep(Duration::from_millis(500));
    let old = backup(&c, B);
    assert_ok(&job.join().unwrap(), "move");
    settle(&c, "moved");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    write_work(&c, B, id);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
    c.kill_agent(B);
    restore(&c, B, &old);
    assert_eq!(holders(&c, id), [B]);
    c.start_agent(B, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(holders(&c, id), [B], "the only copy");
    assert!(has_work(&c, B, id));
    refused(&c);
}

/// The source is set back, disk and all, to before the move; the target's records to before
/// its activation. The coordinator is not, and has issued newer commands to the target.
#[test]
fn both_agents_set_back() {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let id = c.orb_id("amp-1");
    let (old_a, files) = (backup(&c, A), files_of(&c, A));
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    let old_b = backup(&c, B);
    assert_ok(&job.join().unwrap(), "move");
    settle(&c, "moved");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    write_work(&c, B, id);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
    c.kill_agent(A);
    c.kill_agent(B);
    restore(&c, A, &old_a);
    for (p, b) in &files {
        std::fs::write(p, b).unwrap();
    }
    restore(&c, B, &old_b);
    c.wait_connected(0);
    c.start_agent(A, "");
    c.start_agent(B, "");
    c.wait_connected(2);
    std::thread::sleep(Duration::from_secs(5));
    refused(&c);
    assert!(
        holders(&c, id).contains(&B) && has_work(&c, B, id),
        "the work is gone"
    );
    assert_ok(&locate(&c, B, true), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(running(&c, id), [B]);
    assert!(has_work(&c, B, id));
}

/// An agent with thousands of moves, finished and not, still connects, and stays.
#[test]
fn an_agent_with_many_moves_stays_connected() {
    let mut c = asleep_on_a("", "");
    c.kill_agent(A);
    let rows: String = (0..6000)
        .map(|n| {
            let (id, orb) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
            let state = if n % 2 == 0 { "released" } else { "fenced" };
            format!("INSERT INTO moves VALUES ('{id}', '{orb}', '{state}', 'null', '\"none\"', 0);")
        })
        .collect();
    sql(&c, A, &format!("BEGIN; {rows} COMMIT;"));
    c.start_agent(A, "");
    c.wait_connected(2);
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(c.connected_agents(), Some(2));
    }
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// The target is away after the commit, or the coordinator restarted during the copy while it
/// is: an operator who is told what may be lost can go back, and what the target has goes.
#[test]
fn an_operator_can_go_back_while_the_target_is_away() {
    each(&["copying", "committed"], |phase| {
        let slow = "agent::move::part_ms=return(150)";
        let mut c = asleep_on_a(slow, "fake::publish_import=return(broken)");
        give_payload(&c, 10);
        let job = move_bg(&c, B);
        wait_phase(&c, phase);
        c.kill_coordinator();
        c.kill_agent(B);
        let _ = job.join();
        c.start_coordinator("");
        c.wait_connected(1);
        let cancel = ["orb", "move", "amp-1", "--cancel", "--old-copy"];
        let j = c.admin(&cancel[..4]);
        assert_eq!(j.code, 4, "[{phase}] nothing was done: {}", j.stdout);
        assert_eq!(moves(&c)[0].1, *phase);
        let j = c.admin(&cancel);
        assert_ok(&j, phase);
        assert!(j.stdout.contains("is lost"), "{}", j.stdout);
        wait_until(Duration::from_secs(20), "given up", || moves(&c).is_empty());
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on A");
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        c.start_agent(B, "");
        c.wait_connected(2);
        settle(&c, phase);
        assert_only_on(&c, A, true, None, phase);
    });
}

/// `--old-copy` where it is refused changes nothing, now or later.
#[test]
fn a_refused_old_copy_leaves_nothing_behind() {
    let (mut c, id) = moved_while_a_is_away();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    write_work(&c, B, id);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on B");
    let j = c.admin(&["orb", "move", "amp-1", "--cancel", "--old-copy"]);
    assert_eq!(j.code, 4, "{}", j.stdout);
    c.kill_agent(B);
    c.start_agent(A, "");
    std::thread::sleep(Duration::from_secs(3));
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert!(running(&c, id).is_empty(), "the old copy runs");
    c.start_agent(B, "");
    c.wait_connected(2);
    settle(&c, "moved");
    assert_only_on(&c, B, true, None, "moved");
    assert!(has_work(&c, B, id));
}
