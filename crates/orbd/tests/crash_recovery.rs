//! Milestone-1 gate: at-least-once delivery, serialization, crashes around durable
//! boundaries and deadlines, through real processes. Needs `--features failpoints`.
#![cfg(feature = "failpoints")]

mod common;
use common::*;
use sha2::Digest;
use std::time::Duration;

fn db(c: &Cluster) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db
}

/// The delete commands the coordinator ever made, of old incarnations too.
fn deletes(c: &Cluster) -> u32 {
    db(c)
        .query_row(
            "SELECT COUNT(*) FROM commands WHERE json_extract(action_json, '$.kind') = 'delete'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// A coordinator serving two orb types and an agent whose fake runtime has `failpoints`,
/// with amp-1 running on it.
fn one_orb(failpoints: &str) -> Cluster {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.serve_orb_types("");
    c.start_coordinator("");
    c.start_agent("agent-a", failpoints);
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    c
}

/// The type amp-1 is swapped to.
const BIG: [(&str, &str); 1] = [("ORB_TYPE", "fake-4vcpu-4gb")];

/// amp-1 was swapped: a new orb of the new type runs, and the old one's disk is gone.
fn assert_swapped(c: &Cluster, old: orbd::model::OrbId) {
    assert_ne!(c.orb_id("amp-1"), old);
    let disks = c.fake_orbs("agent-a").iter().filter(|o| o.disk).count();
    assert_eq!(disks, 1, "the old disk is gone");
    let new = c.fake_orb("agent-a", "amp-1");
    assert!(new.running && new.counters.disk_creates == 1);
    assert_eq!(c.orb_rows()[0].3, "fake-4vcpu-4gb");
}

/// Identical spawn retries (Amp re-claims a job when a provider dies) attach to one
/// operation; a different command for the same orb waits its turn instead of
/// overlapping.
#[test]
fn duplicate_spawns_attach_and_conflicting_commands_serialize() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::start::delay=return(2000)");
    c.wait_connected(1);

    let first = c.dispatch_bg("spawn", "amp-1", &[]);
    c.wait_open_command("amp-1");
    let retry = c.dispatch_bg("spawn", "amp-1", &[]);
    let pause = c.dispatch_bg("pause", "amp-1", &[]);

    for (name, j) in [("first", first), ("retry", retry), ("pause", pause)] {
        assert_ok(&j.join().unwrap(), name);
    }
    let s = c.only_orb("agent-a");
    assert_eq!((s.counters.disk_creates, s.counters.boots), (1, 1));
    assert_eq!(
        s.bootstraps.len(),
        1,
        "the retry must attach, not bootstrap again"
    );
    assert!(
        !s.running,
        "pause must run after the spawn, not before or alongside it"
    );
    assert_eq!(s.counters.checkpoints, 1);
}

/// The agent is killed at every durable boundary of a spawn; after it restarts, the same
/// job finishes successfully with exactly one disk and one boot.
#[test]
fn agent_crash_at_each_boundary_converges_without_duplicates() {
    for point in [
        "agent::accepted_committed",
        "fake::start::after_effect",
        "agent::spawn::after_start",
        "fake::bootstrap::after_effect",
        "agent::terminal_committed",
    ] {
        let mut c = Cluster::new(&["agent-a"], 2);
        c.start_coordinator("");
        c.start_agent("agent-a", &format!("{point}=return"));
        c.wait_connected(1);

        let job = c.dispatch_bg("spawn", "amp-1", &[]);
        c.wait_agent_crash("agent-a", Duration::from_secs(20));
        c.start_agent("agent-a", "");
        let job = job.join().unwrap();
        assert_eq!(
            job.code, 0,
            "[{point}] spawn should succeed after agent restart: {}",
            job.stderr
        );

        let s = c.only_orb("agent-a");
        assert!(s.running, "[{point}]");
        assert_eq!(
            (s.counters.disk_creates, s.counters.boots),
            (1, 1),
            "[{point}]"
        );
    }
}

/// The coordinator is killed after committing a command but before sending it, and after
/// committing a result but before acknowledging it. The dispatch client reconnects with
/// the same invocation, and the work happens exactly once.
#[test]
fn coordinator_crash_resumes_the_same_operation() {
    for point in [
        "coordinator::command_committed",
        "coordinator::result_committed",
    ] {
        let mut c = Cluster::new(&["agent-a"], 2);
        c.start_coordinator(&format!("{point}=return"));
        c.start_agent("agent-a", "");
        c.wait_connected(1);

        let job = c.dispatch_bg("spawn", "amp-1", &[]);
        c.wait_coordinator_crash(Duration::from_secs(20));
        c.start_coordinator("");
        let job = job.join().unwrap();
        assert_eq!(
            job.code, 0,
            "[{point}] spawn should complete after coordinator restart: {}",
            job.stderr
        );

        let s = c.only_orb("agent-a");
        assert_eq!(
            (s.counters.disk_creates, s.counters.boots),
            (1, 1),
            "[{point}]"
        );
        assert_eq!(s.bootstraps.len(), 1, "[{point}]");

        // The orb remains usable afterwards, once the agent is back (a result committed
        // before the crash is answered without it).
        c.wait_connected(1);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause after recovery");
    }
}

/// A command that outlives its work budget is cancelled and reported as a deadline
/// failure; a request queued behind it that expires is never executed; and the orb is
/// usable again afterwards.
#[test]
fn deadlines_cancel_work_and_expire_queued_requests() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::start::delay=return(60000)");
    c.wait_connected(1);

    // 46 s dispatch budget → work deadline 6 s after start.
    let budget = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    let slow = c.dispatch_bg("spawn", "amp-1", &budget);
    c.wait_open_command("amp-1");
    // 43 s budget → work deadline 3 s after it, while the spawn holds the orb until 6 s.
    let queued = c.dispatch_bg("pause", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "43000")]);

    let slow = slow.join().unwrap();
    assert_ne!(slow.code, 0, "spawn past its deadline must fail");
    assert!(slow.stderr.contains("DeadlineExceeded"), "{}", slow.stderr);
    let queued = queued.join().unwrap();
    assert_ne!(
        queued.code, 0,
        "queued pause must expire: {}",
        queued.stderr
    );

    let s = c.fake_orbs("agent-a");
    assert!(
        s.iter()
            .all(|o| o.counters.checkpoints == 0 && o.counters.cold_stops == 0),
        "the expired pause must never run"
    );

    c.kill_agent("agent-a");
    c.start_agent("agent-a", "");
    c.wait_connected(1);
    assert_ok(
        &c.dispatch("spawn", "amp-1", &[]),
        "spawn after deadline failure",
    );
    assert!(c.only_orb("agent-a").running);
}

/// A pause saving a project snapshot may outlast the standard work budget, but not while
/// another job waits for the orb: then it is cancelled, and the waiting wake runs.
#[test]
fn a_long_snapshot_pause_yields_to_a_waiting_job() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::clone_disk::delay=return(120000)");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let pause = c.dispatch_bg("pause", "amp-1", &[("ORB_SNAPSHOT_ID", "snap-1")]);
    wait_until(
        Duration::from_secs(10),
        "the orb asleep, its disk being copied",
        || c.only_orb("agent-a").counters.checkpoints == 1,
    );

    // As if it had run for 5 minutes.
    c.kill_coordinator();
    let aged = db(&c)
        .execute(
            "UPDATE commands SET work_deadline_ms = work_deadline_ms - 300000
             WHERE status <> 'terminal'",
            [],
        )
        .unwrap();
    assert_eq!(aged, 1);
    c.start_coordinator("");
    c.wait_connected(1);
    // Longer than a few of the coordinator's checks for overdue work.
    std::thread::sleep(Duration::from_secs(3));
    assert!(!pause.is_finished(), "nothing waits: it goes on");
    let log = std::fs::read_to_string(c.root().join("coordinator.log")).unwrap();
    let ahead = log.contains("is ahead of this database");
    assert!(!ahead, "the agent has no command but the open one");

    // 165 s budget → work deadline 125 s after its start, 2 minutes of which are its own:
    // the pause ends after 5 s.
    let budget = [("ORBD_DISPATCH_BUDGET_MS", "165000")];
    let wake = c.dispatch_bg("spawn", "amp-1", &budget);
    std::thread::sleep(Duration::from_secs(2));
    assert!(!pause.is_finished(), "the job can still wait");
    assert_ok(&wake.join().unwrap(), "the waiting wake");
    let pause = pause.join().unwrap();
    assert_ne!(
        pause.code, 0,
        "its snapshot was not saved: {}",
        pause.stderr
    );
    let s = c.only_orb("agent-a");
    assert!(s.running);
    assert_eq!((s.counters.disk_creates, s.counters.clones), (1, 0));
    assert_eq!(s.counters.cold_stops, 0, "it slept with its memory");
}

/// A delete that failed on the agent leaves the orb tombstoned but not deleted; `orbd orb
/// delete --force` still reaches it.
#[test]
fn forced_delete_finishes_an_orb_whose_delete_failed() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::delete=return");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let failed = c.dispatch("delete", "amp-1", &[]);
    assert_ne!(
        failed.code, 0,
        "delete fails on the agent: {}",
        failed.stdout
    );
    assert!(c.only_orb("agent-a").disk, "not deleted");
    let plain = c.admin(&["orb", "delete", "amp-1"]);
    assert!(plain.stderr.contains("no orb amp-1"), "{}", plain.stderr);

    c.kill_agent("agent-a");
    c.wait_connected(0);
    c.start_agent("agent-a", "");
    c.wait_connected(1);
    let forced = c.admin(&["orb", "delete", "amp-1", "--force"]);
    assert_ok(&forced, "forced delete of a tombstoned orb");
    let s = c.only_orb("agent-a");
    assert!(!s.running && !s.disk, "deleted");
}

/// The spawn of a swapped orb that arrives while the old one is still being deleted waits
/// for the delete, also through a crash of the agent in the middle of it, and then starts a
/// new orb of the new type. The two never exist together.
#[test]
fn a_swaps_spawn_waits_for_the_delete() {
    for crash in [false, true] {
        let mut c = Cluster::new(&["agent-a"], 2);
        c.serve_orb_types("");
        c.start_coordinator("");
        c.start_agent("agent-a", "fake::delete::delay=return(3000)");
        c.wait_connected(1);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        let old = c.orb_id("amp-1");
        let delete = c.dispatch_bg("delete", "amp-1", &[]);
        c.wait_open_command("amp-1");
        let swap = c.dispatch_bg("spawn", "amp-1", &[("ORB_TYPE", "fake-4vcpu-4gb")]);
        wait_until(Duration::from_secs(10), "the spawn queued", || {
            c.admin(&["orb", "show", "amp-1", "--json"])
                .stdout
                .contains("\"queued\"")
        });
        assert!(c.only_orb("agent-a").disk, "still being deleted");
        assert_eq!(c.orb_id("amp-1"), old);
        if crash {
            c.kill_agent("agent-a");
            c.start_agent("agent-a", "");
        }
        assert_ok(&delete.join().unwrap(), "delete");
        assert_ok(&swap.join().unwrap(), "swap");
        assert_ne!(c.orb_id("amp-1"), old);
        let orbs = c.fake_orbs("agent-a");
        assert_eq!(orbs.len(), 2);
        assert_eq!(orbs.iter().filter(|o| o.disk).count(), 1, "one disk left");
        let new = c.fake_orb("agent-a", "amp-1");
        assert!(new.running);
        assert_eq!((new.counters.disk_creates, new.counters.boots), (1, 1));
    }
}

/// A spawn that follows a failed delete of Amp's deletes the old orb first, once, and only
/// then starts a new one: the thread is not stuck, and while the old orb cannot be deleted
/// nothing else starts. The job's log and its refusal say so.
#[test]
fn a_spawn_after_a_failed_delete_deletes_the_old_orb_first() {
    let c = one_orb("fake::delete=3*return");
    let old = c.orb_id("amp-1");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");
    assert_eq!(deletes(&c), 1);

    for sent in [2, 3] {
        let refused = c.dispatch("spawn", "amp-1", &BIG);
        assert_eq!(refused.code, 1, "{}", refused.stderr);
        for part in [
            "OrbDeleted",
            "could not be deleted (",
            "injected",
            "orbd orb show amp-1",
        ] {
            assert!(refused.stderr.contains(part), "{part}: {}", refused.stderr);
        }
        assert_eq!(deletes(&c), sent, "one delete per spawn");
        assert_eq!(c.orb_id("amp-1"), old);
        assert!(c.only_orb("agent-a").disk, "nothing new beside the old orb");
    }

    let swap = c.dispatch("spawn", "amp-1", &BIG);
    assert_ok(&swap, "swap");
    let told = "deleting: Amp deleted this thread's old orb, but that failed";
    assert!(swap.stderr.contains(told), "{}", swap.stderr);
    assert_swapped(&c, old);
}

/// One delete per spawn whatever the clock says: here every command looks older than the
/// spawn, as after the clock stepped back.
#[test]
fn a_spawn_sends_one_delete_whatever_the_clock_says() {
    let c = one_orb("fake::delete=return;fake::delete::delay=1*off->return(1500)");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");
    let budget = [("ORBD_DISPATCH_BUDGET_MS", "50000")];
    let spawn = c.dispatch_bg("spawn", "amp-1", &budget);
    c.wait_open_command("amp-1");
    db(&c)
        .execute("UPDATE commands SET created_ms = 1", [])
        .unwrap();
    let refused = spawn.join().unwrap();
    assert_eq!(deletes(&c), 2, "{}", refused.stderr);
    assert!(refused.stderr.contains("OrbDeleted"), "{}", refused.stderr);
}

/// The spawn was sent before the delete ahead of it in the queue started. When that delete
/// fails, the spawn still tries its own.
#[test]
fn a_spawn_queued_behind_a_delete_that_fails_sends_its_own() {
    let c = one_orb("fake::delete=1*return;fake::checkpoint_and_stop::delay=return(3000)");
    let old = c.orb_id("amp-1");
    let pause = c.dispatch_bg("pause", "amp-1", &[]);
    c.wait_open_command("amp-1");
    let queued = |n: u32| {
        wait_until(Duration::from_secs(2), "the job queued", || {
            let sql = "SELECT COUNT(*) FROM requests WHERE status = 'queued'";
            db(&c).query_row(sql, [], |r| r.get::<_, u32>(0)).unwrap() == n
        });
    };
    let delete = c.dispatch_bg("delete", "amp-1", &[]);
    queued(1);
    let swap = c.dispatch_bg("spawn", "amp-1", &BIG);
    queued(2);
    assert_ok(&pause.join().unwrap(), "pause");
    assert_ne!(delete.join().unwrap().code, 0, "delete fails");
    assert_ok(&swap.join().unwrap(), "swap");
    assert_eq!(deletes(&c), 2);
    assert_swapped(&c, old);
}

/// An orb that may still be in use is not deleted by its thread's next message: one paused
/// since Amp's delete failed, and one whose failed delete an operator asked for. The spawn is
/// refused, says why, and the disk stays until a forced delete.
#[test]
fn a_spawn_keeps_an_orb_whose_failed_delete_is_not_amps_last_word() {
    // The agent that returns late gets the delete, or before it the coordinator's cancel.
    let late = ["work deadline exceeded", "cancelled"];
    let injected = ["injected"; 2];
    for (case, why, causes) in [
        ("paused since", "it was paused after that", late),
        ("operator", "nothing says that Amp asked", injected),
    ] {
        let failpoints = ["", "fake::delete=1*return"][usize::from(causes == injected)];
        let mut c = one_orb(failpoints);
        let old = c.orb_id("amp-1");
        let failed = match case {
            // The agent is gone before it gets the delete, and stays away past its work
            // deadline (3 s after its start): the orb runs on, untouched.
            "paused since" => {
                c.signal_agent("agent-a", "STOP");
                let budget = [("ORBD_DISPATCH_BUDGET_MS", "43000")];
                let delete = c.dispatch_bg("delete", "amp-1", &budget);
                c.wait_open_command("amp-1");
                c.kill_agent("agent-a");
                wait_until(Duration::from_secs(20), "the deadline to pass", || {
                    c.logs().contains("cancel failed; will retry")
                });
                c.start_agent("agent-a", "");
                c.wait_connected(1);
                delete.join().unwrap()
            }
            _ => c.admin(&["orb", "delete", "amp-1", "--force"]),
        };
        assert_ne!(failed.code, 0, "{case}: delete fails");
        if case == "paused since" {
            assert!(c.only_orb("agent-a").running, "{}", failed.stderr);
            assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
            assert_eq!(c.only_orb("agent-a").counters.checkpoints, 1);
        }
        let before = c.only_orb("agent-a");
        for _ in 0..2 {
            let refused = c.dispatch("spawn", "amp-1", &BIG);
            assert_eq!(refused.code, 1, "{case}: {}", refused.stderr);
            let said = |part: &str| refused.stderr.contains(part);
            assert!(causes.iter().any(|c| said(c)), "{case}: {}", refused.stderr);
            for part in [why, "orbd orb delete --force amp-1"] {
                assert!(said(part), "{case}: {part}: {}", refused.stderr);
            }
        }
        assert_eq!(deletes(&c), 1, "{case}: no further delete");
        assert_eq!(c.orb_id("amp-1"), old);
        let after = c.only_orb("agent-a");
        assert!(after.disk, "{case}: the disk is still there");
        assert_eq!(after.running, before.running, "{case}");

        let forced = c.admin(&["orb", "delete", "amp-1", "--force"]);
        assert_ok(&forced, "forced delete");
        assert_ok(&c.dispatch("spawn", "amp-1", &BIG), "spawn after it");
        assert_swapped(&c, old);
    }
}

/// The coordinator dies once the spawn's own delete is recorded. Restarted, it finishes
/// that delete and does not send another for the same spawn: that one fails, so the spawn
/// is refused; the next spawn's succeeds.
#[test]
fn a_spawns_own_delete_survives_a_coordinator_crash() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.serve_orb_types("");
    c.start_coordinator("coordinator::old_orb_delete_committed=return");
    c.start_agent("agent-a", "fake::delete=2*return");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let old = c.orb_id("amp-1");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");

    let spawn = c.dispatch_bg("spawn", "amp-1", &BIG);
    c.wait_coordinator_crash(Duration::from_secs(20));
    c.start_coordinator("");
    c.wait_connected(1);
    let refused = spawn.join().unwrap();
    assert!(refused.stderr.contains("OrbDeleted"), "{}", refused.stderr);
    assert_eq!(deletes(&c), 2);
    assert!(c.only_orb("agent-a").disk);

    assert_ok(&c.dispatch("spawn", "amp-1", &BIG), "the next spawn");
    assert_eq!(deletes(&c), 3);
    assert_swapped(&c, old);
}

/// A spawn that runs out of time while its own delete of the old orb runs says that, not
/// that nothing was started.
#[test]
fn a_spawn_that_expires_during_its_own_delete_says_so() {
    let c = one_orb("fake::delete=1*return;fake::delete::delay=1*off->return(60000)");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");
    // 46 s dispatch budget: work deadline 6 s after its start.
    let budget = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    let late = c.dispatch("spawn", "amp-1", &budget);
    assert_ne!(late.code, 0);
    let told = "while the thread's old orb was being deleted; no new one was started";
    assert!(late.stderr.contains(told), "{}", late.stderr);
}

/// `orbd orb delete --force` that arrives while a spawn deletes the thread's old orb is for
/// that orb: the new one, which starts first, is left alone.
#[test]
fn a_forced_delete_does_not_reach_the_orb_that_replaced_its_own() {
    let c = one_orb("fake::delete=1*return;fake::delete::delay=1*off->return(3000)");
    let old = c.orb_id("amp-1");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");
    let swap = c.dispatch_bg("spawn", "amp-1", &BIG);
    c.wait_open_command("amp-1");
    let forced = c.admin(&["orb", "delete", "amp-1", "--force"]);
    assert_ok(&swap.join().unwrap(), "swap");
    assert_ok(&forced, "forced delete");
    let said = format!("{}{}", forced.stdout, forced.stderr);
    assert!(said.contains("was left alone"), "{said}");
    assert_eq!(deletes(&c), 2);
    assert_swapped(&c, old);
}

/// With `wake:`, a spawn that has to delete its thread's old orb first waits for a host
/// that is going to sleep and wakes it, like any other spawn, before it sends the delete.
#[test]
fn a_spawn_wakes_the_host_to_delete_the_old_orb_first() {
    let mut c = Cluster::new(&["agent-a"], 2);
    let log = c.root().join("hooks.log");
    // Not before the test is there: with no agent yet, the coordinator counts as idle too.
    let ready = c.root().join("ready");
    let config = c.root().join("coordinator.yaml");
    let mut yaml = std::fs::read_to_string(&config).unwrap();
    yaml += &format!(
        "wake:\n  command: [sh, -c, \"echo wake >> {log}\"]\n  timeout_secs: 60\n  \
         sleep_command: [sh, -c, \"test -e {ready} && echo sleep >> {log}\"]\n  sleep_after_idle_secs: 2\n",
        log = log.display(),
        ready = ready.display()
    );
    std::fs::write(&config, yaml).unwrap();
    let hooks = |want: &str| {
        wait_until(Duration::from_secs(30), want, || {
            std::fs::read_to_string(&log).unwrap_or_default() == want
        });
    };
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::delete=1*return");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let old = c.orb_id("amp-1");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");
    std::fs::write(&ready, "").unwrap();
    hooks("sleep\n");

    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    std::thread::sleep(Duration::from_secs(1));
    assert!(!job.is_finished(), "waits while the agent is going down");
    assert_eq!(deletes(&c), 1, "no delete sent to it");
    c.terminate_agent("agent-a", Duration::from_secs(30));
    hooks("sleep\nwake\n");
    assert!(!job.is_finished(), "waits for the agent to connect");
    c.start_agent("agent-a", "");
    let job = job.join().unwrap();
    assert_ok(&job, "spawn after the host came back");
    assert!(job.stderr.contains("waking"), "stderr:\n{}", job.stderr);
    assert_eq!(deletes(&c), 2);
    assert_ne!(c.orb_id("amp-1"), old);
    let disks = c.fake_orbs("agent-a").iter().filter(|o| o.disk).count();
    assert_eq!(disks, 1, "the old disk is gone");
}

/// An orb whose first spawn failed for no reason of its host's (here the start itself
/// failed, nothing created) is retried on that host while the host can take it: no new
/// incarnation. A host that is gone is waited for (it may be restarting); once it is
/// removed, nothing ties the orb there and its next spawn places it anew.
#[test]
fn an_orb_that_never_started_moves_only_when_its_host_cannot_take_it() {
    let mut c = Cluster::new(&["agent-a", "agent-b"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::start=2*return(boom)");
    c.wait_connected(1);
    for orb in ["amp-1", "amp-2"] {
        let failed = c.dispatch("spawn", orb, &[]);
        assert_ne!(failed.code, 0, "{orb}: {}", failed.stdout);
    }
    assert!(c.fake_orbs("agent-a").iter().all(|o| !o.disk));
    c.start_agent("agent-b", "");
    c.wait_connected(2);

    // agent-a can take amp-1 now: it is retried there.
    let first = c.orb_id("amp-1");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1 on agent-a");
    assert_eq!(c.orb_id("amp-1"), first);
    assert!(c.fake_orb("agent-a", "amp-1").running);

    // agent-a is gone, maybe restarting: amp-2 waits for it.
    c.terminate_agent("agent-a", Duration::from_secs(30));
    c.wait_connected(1);
    let waiting = c.dispatch("spawn", "amp-2", &[]);
    assert_eq!(waiting.code, 75, "{}", waiting.stderr);
    assert!(c.fake_orbs("agent-b").is_empty());
    // Removed for good: amp-2, never started, is placed on agent-b.
    assert_ok(
        &c.admin(&["agent", "remove", "agent-a", "--force"]),
        "agent remove",
    );
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "amp-2 placed anew");
    assert!(c.fake_orb("agent-b", "amp-2").running);
    assert_eq!(
        c.logs()
            .matches("spawn of an orb that never started: placing it anew")
            .count(),
        1
    );
}

/// An agent's refusal for want of room may pass (room admitted lately frees up): while
/// the coordinator finds room there, the orb is retried on that agent, not moved.
#[test]
fn a_passing_refusal_for_room_retries_the_orb_where_it_is() {
    let mut c = Cluster::new(&["agent-a", "agent-b"], 2);
    c.start_coordinator("");
    c.start_agent("agent-b", "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-0", &[]), "amp-0 on agent-b");
    c.start_agent_with(
        "agent-a",
        "agent::admit=1*return",
        &[
            ("ORBD_CAPACITY_VCPUS", "16"),
            ("ORBD_CAPACITY_MEMORY_MIB", "16384"),
        ],
    );
    c.wait_connected(2);
    // agent-a has more room: amp-1 goes there, refused once for want of memory.
    let refused = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(refused.code, 0);
    assert!(
        refused.stderr.contains("InsufficientMemory"),
        "{}",
        refused.stderr
    );
    let first = c.orb_id("amp-1");
    assert_ok(
        &c.dispatch("spawn", "amp-1", &[]),
        "amp-1 retried on agent-a",
    );
    assert_eq!(c.orb_id("amp-1"), first, "the same incarnation");
    assert!(c.fake_orb("agent-a", "amp-1").running);
}

/// A spawn sent to an agent that is then removed for good ends (failed: the agent will
/// never answer), and the orb, never started, is placed anew on its next spawn.
#[test]
fn a_removed_agents_commands_end_and_its_unstarted_orbs_move() {
    let mut c = Cluster::new(&["agent-a", "agent-b"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "fake::start::delay=return(600000)");
    c.wait_connected(1);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    c.wait_open_command("amp-1");
    c.kill_agent("agent-a");
    c.start_agent("agent-b", "");
    c.wait_connected(1);
    assert_ok(
        &c.admin(&["agent", "remove", "agent-a", "--force"]),
        "agent remove",
    );
    let ended = job.join().unwrap();
    assert_ne!(ended.code, 0, "{}", ended.stdout);
    assert!(ended.stderr.contains("removed"), "{}", ended.stderr);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1 placed anew");
    assert!(c.fake_orb("agent-b", "amp-1").running);
}

/// The only agent, stopping, has saved all of `orbs` for its restart but one, which takes
/// it seconds.
fn half_drained(orbs: &[&str]) -> Cluster {
    let mut c = Cluster::new(&["agent-a"], orbs.len() as u64);
    c.start_coordinator("");
    let quick = orbs.len() - 1;
    let slow = format!("fake::checkpoint_and_stop::delay={quick}*return(100)->return(8000)");
    c.start_agent("agent-a", &slow);
    c.wait_connected(1);
    for orb in orbs {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    c.signal_agent("agent-a", "TERM");
    wait_until(Duration::from_secs(5), "all but one are saved", || {
        c.fake_orbs("agent-a").iter().filter(|o| o.running).count() == 1
    });
    c
}

/// The coordinator hears of the orbs while the agent still saves one.
fn reconnect_while_draining(c: &mut Cluster) {
    c.start_coordinator("");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(1));
    assert!(c.agent_runs("agent-a"), "it still saves the last");
}

fn restart_drained(c: &mut Cluster) {
    wait_until(Duration::from_secs(20), "the agent stopped", || {
        !c.agent_runs("agent-a")
    });
    c.start_agent("agent-a", "");
    c.wait_connected(1);
}

fn states(c: &Cluster) -> Vec<String> {
    c.orb_rows().into_iter().map(|r| r.1).collect()
}

/// What is booked on the agent: vCPUs.
fn booked(c: &Cluster) -> i64 {
    db(c)
        .query_row(
            "SELECT coalesce(sum(vcpus), 0) FROM reservations",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// A coordinator that comes back while an agent saves its orbs for a restart hears that
/// the saved ones sleep. They run again after it, so they count as running all along.
#[test]
fn orbs_saved_by_a_draining_agent_are_not_taken_for_asleep() {
    let mut c = half_drained(&["amp-1", "amp-2"]);
    c.kill_coordinator();
    reconnect_while_draining(&mut c);
    assert_eq!((states(&c), booked(&c)), (vec!["running".into(); 2], 4));
    restart_drained(&mut c);
    assert_eq!((states(&c), booked(&c)), (vec!["running".into(); 2], 4));
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("pause", orb, &[]), orb);
        assert!(!c.fake_orb("agent-a", orb).running, "{orb} was paused");
    }
}

/// The same with a coordinator restored from a backup, which knows none of the orbs' last
/// commands: it takes over their numbers while the agent drains, and what the orbs are
/// once it is back, also of one that slept when the backup was made.
#[test]
fn a_restored_coordinator_does_not_take_saved_orbs_for_asleep() {
    let orbs = ["amp-1", "amp-2", "amp-3"];
    let mut c = half_drained(&orbs);
    let saved: Vec<_> = orbs
        .into_iter()
        .filter(|o| !c.fake_orb("agent-a", o).running)
        .collect();
    c.kill_coordinator();
    db(&c)
        .execute_batch(&format!(
            r#"UPDATE orbs SET last_issued_generation = 0, observation_generation = 0,
                   observation_json = json_set(observation_json, '$.generation', 0);
               UPDATE orbs SET observation_json = json_set(observation_json, '$.state',
                   json('{ASLEEP}'))
               WHERE amp_orb_id = '{0}';
               UPDATE reservations SET vcpus = 0, memory_bytes = 0, disk_bytes = 0,
                   kind = 'stopped'
               WHERE orb_id = (SELECT id FROM orbs WHERE amp_orb_id = '{0}');"#,
            saved[1]
        ))
        .unwrap();
    reconnect_while_draining(&mut c);
    let state = |c: &Cluster, orb: &str| {
        let row = c.orb_rows().into_iter().find(|r| r.0 == orb);
        row.unwrap().1
    };
    assert_eq!(
        (state(&c, saved[0]), state(&c, saved[1])),
        ("running".into(), "asleep".into()),
        "as in the backup"
    );
    let behind: i64 = db(&c)
        .query_row(
            "SELECT count(*) FROM orbs WHERE last_issued_generation = 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        behind, 0,
        "the next command is newer than any the agent took"
    );
    restart_drained(&mut c);
    wait_until(Duration::from_secs(10), "all count as running", || {
        (states(&c), booked(&c)) == (vec!["running".into(); 3], 6)
    });
    for orb in orbs {
        assert_ok(&c.dispatch("pause", orb, &[]), orb);
        assert!(!c.fake_orb("agent-a", orb).running, "{orb} was paused");
    }
}

/// One orb, saved by its agent, which has stopped.
fn saved_orb() -> Cluster {
    let mut c = Cluster::new(&["agent-a", "agent-b"], 2);
    c.start_coordinator("");
    c.start_agent("agent-a", "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert!(
        c.terminate_agent("agent-a", Duration::from_secs(20))
            .success()
    );
    assert!(!c.fake_orb("agent-a", "amp-1").running);
    c
}

/// An agent that is back starts no orb that ran before until the coordinator lets it, which
/// may take a while.
#[test]
fn saved_orbs_wait_for_the_coordinator() {
    let mut c = saved_orb();
    c.kill_coordinator();
    c.start_agent("agent-a", "");
    std::thread::sleep(Duration::from_secs(3));
    assert!(!c.only_orb("agent-a").running, "nobody said so");
    // Killed while it waits, it asks again.
    c.kill_agent("agent-a");
    c.start_agent("agent-a", "");
    c.start_coordinator("");
    c.wait_connected(1);
    wait_until(Duration::from_secs(10), "the orb runs again", || {
        c.fake_orb("agent-a", "amp-1").running
    });
    assert_eq!((states(&c), booked(&c)), (vec!["running".into()], 2));
    let orb = c.fake_orb("agent-a", "amp-1");
    assert_eq!(orb.counters.restores, 1, "with its processes");
    assert_eq!(orb.bootstraps.len(), 1, "without a spawn");
}

/// An orb that lives on another host by now does not run a second time where it was.
#[test]
fn a_saved_orb_that_is_elsewhere_stays_asleep() {
    let mut c = saved_orb();
    c.kill_coordinator();
    db(&c)
        .execute_batch(
            "UPDATE orbs SET location_json = replace(location_json, 'agent-a', 'agent-b');",
        )
        .unwrap();
    c.start_coordinator("");
    c.start_agent("agent-a", "");
    c.wait_connected(1);
    let mut stays = || c.logs().contains("stays asleep") && c.agent_runs("agent-a");
    wait_until(Duration::from_secs(10), "the agent is told", &mut stays);
    std::thread::sleep(Duration::from_secs(2));
    assert!(!c.fake_orb("agent-a", "amp-1").running);
    // Nor after another restart.
    c.kill_agent("agent-a");
    c.start_agent("agent-a", "");
    c.wait_connected(1);
    std::thread::sleep(Duration::from_secs(2));
    assert!(!c.fake_orb("agent-a", "amp-1").running);
}

/// A command decides about an orb that waits for the coordinator's word.
#[test]
fn a_command_goes_before_the_word_on_a_saved_orb() {
    for (op, runs) in [("pause", false), ("spawn", true), ("delete", false)] {
        let mut c = saved_orb();
        c.kill_coordinator();
        c.start_coordinator("coordinator::saved_orb=return");
        c.start_agent("agent-a", "");
        c.wait_connected(1);
        assert_ok(&c.dispatch(op, "amp-1", &[]), op);
        // Answered from now on, but nothing is asked any more.
        c.kill_coordinator();
        c.start_coordinator("");
        c.wait_connected(1);
        std::thread::sleep(Duration::from_secs(2));
        let on: Vec<_> = c.fake_orbs("agent-a").iter().map(|o| o.running).collect();
        assert!(on.iter().all(|r| *r == runs), "{op}: {on:?}");
        assert_eq!(booked(&c), if runs { 2 } else { 0 }, "{op}");
    }
}

const ASLEEP: &str =
    r#"{"kind":"known","state":{"kind":"sleeping","checkpoint":{"generation":1}}}"#;

/// An orb recorded asleep that its agent says runs is recorded running, and booked even
/// where that is more than the agent has: nothing more starts there until there is room.
#[test]
fn an_orb_recorded_asleep_that_runs_is_corrected() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_all();
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    c.kill_coordinator();
    db(&c)
        .execute_batch(&format!(
            r#"UPDATE orbs SET observation_json = json_set(observation_json, '$.state',
                   json('{ASLEEP}'))
               WHERE amp_orb_id = 'amp-1';
               UPDATE reservations SET vcpus = 0, memory_bytes = 0, disk_bytes = 0,
                   kind = 'stopped'
               WHERE orb_id = (SELECT id FROM orbs WHERE amp_orb_id = 'amp-1');
               UPDATE reservations SET vcpus = 4 WHERE kind = 'running';"#
        ))
        .unwrap();
    assert_eq!(booked(&c), 4);
    c.start_coordinator("");
    c.wait_connected(1);
    wait_until(Duration::from_secs(5), "it is recorded running", || {
        states(&c) == ["running", "running"]
    });
    assert_eq!(booked(&c), 6, "of 4");
    let j = c.dispatch("spawn", "amp-3", &[]);
    assert_ne!(j.code, 0);
    assert!(j.stderr.contains("0 free of 4"), "{}", j.stderr);
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("pause", orb, &[]), orb);
        assert!(!c.fake_orb("agent-a", orb).running, "{orb} was paused");
    }
    assert_eq!(booked(&c), 0);
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "there is room again");
}

/// Queues a job for `orb` that is not Amp's, as the coordinator itself does, which finds it at
/// its next tick. It has `secs` seconds, and as many again to clean up.
fn queue(c: &Cluster, orb: &str, action: &str, secs: i64) {
    c.wait_connected(1);
    let now = orbd::model::unix_ms_now() as i64;
    let n = db(c)
        .execute(
            "INSERT INTO requests(invocation_id, offering_id, amp_endpoint, amp_orb_id,
                action_json, status, start_ms, work_deadline_ms, cleanup_deadline_ms,
                dispatch_deadline_ms)
             SELECT ?1, offering_id, amp_endpoint, amp_orb_id, ?2, 'queued', ?3, ?3 + ?4,
                ?3 + 2 * ?4, ?3 + 2 * ?4 + 1000
             FROM orbs WHERE amp_orb_id = ?5",
            rusqlite::params![
                uuid::Uuid::new_v4().to_string(),
                action,
                now,
                secs * 1000,
                orb
            ],
        )
        .unwrap();
    assert_eq!(n, 1);
}

/// The outcome of the `n`th command of a `kind`, once it has one.
fn outcome(c: &Cluster, kind: &str, n: i64) -> String {
    let mut outcome = None;
    wait_until(Duration::from_secs(30), "the command to end", || {
        outcome = db(c)
            .query_row(
                "SELECT outcome_json FROM commands
                 WHERE json_extract(action_json, '$.kind') = ?1
                 ORDER BY generation LIMIT 1 OFFSET ?2",
                rusqlite::params![kind, n - 1],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten();
        outcome.is_some()
    });
    outcome.unwrap()
}

const RESUME: &str = r#"{"kind":"resume"}"#;

/// An orb can wake without a spawn from Amp: it goes on as it slept, with its clock and network
/// set and no bootstrap, also if its agent dies in the middle of it.
#[test]
fn an_orb_wakes_without_a_spawn() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    for (n, points, crashes, warns) in [
        (1, "", false, false),
        (2, "agent::spawn::after_start=return", true, false),
        (3, "fake::resync=return", false, true),
    ] {
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        c.kill_agent("agent-a");
        c.start_agent("agent-a", points);
        let before = c.only_orb("agent-a");
        queue(&c, "amp-1", RESUME, 15);
        if crashes {
            c.wait_agent_crash("agent-a", Duration::from_secs(10));
            c.start_agent("agent-a", "");
        }
        let outcome = outcome(&c, "resume", n);
        assert!(outcome.contains(r#""Ok""#), "{points}: {outcome}");
        assert_eq!(outcome.contains("could not be set"), warns, "{outcome}");
        let now = c.only_orb("agent-a");
        assert!(now.running, "{points}");
        assert_eq!(now.counters.restores, before.counters.restores + 1);
        let resyncs = before.counters.resyncs + if warns { 0 } else { 1 };
        assert_eq!(now.counters.resyncs, resyncs, "{points}");
        assert_eq!(
            now.bootstraps, before.bootstraps,
            "{points}: Amp did nothing"
        );
        assert_eq!((states(&c), booked(&c)), (vec!["running".into()], 2));
    }
    // Amp finds it running.
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(c.only_orb("agent-a").bootstraps.len(), 2);
}

/// Without its memory only a spawn can start it, as a booted guest needs what that brings.
#[test]
fn an_orb_without_memory_waits_for_its_spawn() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.lose_checkpoints("agent-a", "amp-1");
    queue(&c, "amp-1", RESUME, 15);
    let outcome = outcome(&c, "resume", 1);
    assert!(outcome.contains("boots on its next spawn"), "{outcome}");
    assert!(!c.only_orb("agent-a").running);
    assert_eq!(booked(&c), 0);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert!(c.only_orb("agent-a").running);
}

/// An orb that is put to sleep only to go on elsewhere never pays for it with its processes:
/// if its memory cannot be saved, or not in time, or the save hears nothing until long after
/// every deadline, it runs on, and the command ends only then.
#[test]
fn a_sleep_that_must_not_lose_processes_lets_the_orb_run_on() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let before = c.only_orb("agent-a").counters;
    let sleep = r#"{"kind":"pause","snapshot_id":null,"keep_running":true}"#;
    for (n, points) in [
        (1, "fake::checkpoint_and_stop=return"),
        (2, "fake::checkpoint_and_stop::late=return"),
        (3, "fake::checkpoint_and_stop::stuck=return(6000)"),
    ] {
        c.kill_agent("agent-a");
        c.start_agent("agent-a", points);
        queue(&c, "amp-1", sleep, 2);
        let outcome = outcome(&c, "pause", n);
        assert!(outcome.contains(r#""Err""#), "{points}: {outcome}");
        let now = c.only_orb("agent-a");
        assert!(now.running, "{points}: {outcome}");
        assert_eq!(now.counters.cold_stops, before.cold_stops, "{points}");
        assert_eq!((states(&c), booked(&c)), (vec!["running".into()], 2));
    }
    // One that works puts it to sleep as any other does.
    c.kill_agent("agent-a");
    c.start_agent("agent-a", "");
    queue(&c, "amp-1", sleep, 15);
    let outcome = outcome(&c, "pause", 4);
    assert!(outcome.contains(r#""Ok""#), "{outcome}");
    assert!(!c.only_orb("agent-a").running);
    assert_eq!((states(&c), booked(&c)), (vec!["asleep".into()], 0));
}

/// Orbs that old builds ran in Docker containers: the rows of deleted ones stay for good, and stop
/// neither the coordinator nor the agent. One that is not deleted does not start.
#[test]
fn rows_of_docker_orbs_are_read_and_nothing_starts_them() {
    let mut c = Cluster::new(&["agent-a"], 4);
    c.start_all();
    for orb in ["amp-deleted", "amp-retired", "amp-there", "amp-1"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
        assert_ok(&c.dispatch("pause", orb, &[]), orb);
    }
    for orb in ["amp-deleted", "amp-retired"] {
        assert_ok(&c.dispatch("delete", orb, &[]), orb);
    }
    assert_ok(&c.dispatch("spawn", "amp-retired", &[]), "a new orb");
    c.kill_agent("agent-a");
    c.kill_coordinator();
    let d = db(&c);
    let triggers: Vec<(String, String)> = d
        .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'orbs'")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (name, _) in &triggers {
        d.execute(&format!("DROP TRIGGER {name}"), []).unwrap();
    }
    let old: Vec<[String; 4]> = d
        .prepare(
            "SELECT id, spec_json, spec_digest, amp_orb_id FROM orbs
             WHERE amp_orb_id IN ('amp-deleted', 'amp-there')
                OR (amp_orb_id = 'amp-retired' AND retired_ms IS NOT NULL)",
        )
        .unwrap()
        .query_map([], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(old.len(), 3);
    let (fake, docker) = (r#""runtime":"fake""#, r#""runtime":"docker""#);
    let file = c.root().join("agents/agent-a/state/agent.sqlite");
    let to_docker = |values: [String; 5]| {
        let sql = "UPDATE receipts SET orb_json = replace(replace(orb_json, ?2, ?3), ?4, ?5)
                   WHERE orb_id = ?1";
        let agent = rusqlite::Connection::open(&file).unwrap();
        assert!(agent.execute(sql, values).unwrap() > 0);
    };
    let mut there = None;
    for [id, spec, digest, thread] in old {
        let spec = spec.replace(fake, docker);
        let new = hex::encode(sha2::Sha256::digest(&spec));
        let sql = "UPDATE orbs SET spec_json = ?2, spec_digest = ?3 WHERE id = ?1";
        assert_eq!(d.execute(sql, [&id, &spec, &new]).unwrap(), 1);
        let on_agent = [id, fake.into(), docker.into(), digest, new];
        if thread == "amp-there" {
            there = Some(on_agent);
        } else {
            to_docker(on_agent);
        }
    }
    for (_, sql) in &triggers {
        d.execute(sql, []).unwrap();
    }
    drop(d);

    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "another orb");
    assert_ok(&c.admin(&["status"]), "status");
    let list = c.admin(&["orb", "list"]).stdout;
    assert!(list.contains("amp-there"), "{list}");
    let refused = c.dispatch("spawn", "amp-there", &[]);
    assert_eq!(refused.code, 1, "{}", refused.stdout);
    let why = "this orb ran in a Docker container, and orbd no longer runs those: it cannot start";
    assert!(refused.stderr.contains(why), "{}", refused.stderr);

    // Its agent does not start either, and says what to do.
    c.kill_agent("agent-a");
    to_docker(there.unwrap());
    c.start_agent("agent-a", "");
    c.wait_agent_crash("agent-a", Duration::from_secs(20));
    let log = std::fs::read_to_string(c.root().join("agent-agent-a.log")).unwrap();
    let why = "runs on docker, and this build has no Docker runtime: start the build that ran the \
               orb, delete it there, then update";
    assert!(log.contains(why), "{log}");
    assert!(!log.contains("enable that runtime"), "{log}");
}

/// While an agent that stops saves one orb, those that wait stand still. If it ends before all
/// are saved, by itself in the time it has (`ORBD_STOP_SECS`) or killed, it leaves them alone:
/// where their VMs outlive it, they run on with the next agent, with their clocks set.
#[test]
fn orbs_stand_still_until_they_are_saved_or_the_next_agent_comes() {
    // (each save takes ms, the agent is killed, saves)
    for (ms, killed, saves) in [(1500, false, 1), (100_000, true, 0), (100_000, false, 0)] {
        let mut c = Cluster::new(&["agent-a"], 4);
        c.start_coordinator("");
        let slow = format!("fake::checkpoint_and_stop::delay=1*off->return({ms})");
        c.start_agent_with("agent-a", &slow, &[("ORBD_STOP_SECS", "30")]);
        c.wait_connected(1);
        assert_ok(&c.dispatch("spawn", "amp-0", &[]), "amp-0");
        assert_ok(&c.dispatch("pause", "amp-0", &[]), "amp-0");
        let asleep = c.fake_orb("agent-a", "amp-0");
        let orbs = ["amp-1", "amp-2", "amp-3"];
        for orb in orbs {
            assert_ok(&c.dispatch("spawn", orb, &[]), orb);
        }
        c.signal_agent("agent-a", "TERM");
        wait_until(Duration::from_millis(1400), "all stand still", || {
            c.fake_orbs("agent-a").iter().filter(|o| o.still).count() == 3
        });
        if killed {
            c.kill_agent("agent-a");
        }
        wait_until(Duration::from_secs(29), "the agent stopped", || {
            !c.agent_runs("agent-a")
        });
        for orb in orbs {
            let o = c.fake_orb("agent-a", orb);
            assert_eq!((o.running, o.still), (saves == 0, saves == 0), "{orb}");
        }
        c.start_agent("agent-a", "");
        c.wait_connected(1);
        for orb in orbs {
            wait_until(
                Duration::from_secs(10),
                "it runs with its clock set",
                || {
                    let o = c.fake_orb("agent-a", orb);
                    o.running && !o.still && o.counters.resyncs == 1
                },
            );
            let o = c.fake_orb("agent-a", orb).counters;
            let did = (o.boots, o.checkpoints, o.restores, o.cold_stops);
            assert_eq!(did, (1, saves, saves, 0), "{orb}");
        }
        assert_eq!(c.fake_orb("agent-a", "amp-0"), asleep);
    }
}
