//! What an operator is refused, or told, where something could be lost: removing agents,
//! deleting copies and orbs that are elsewhere, coordinators that agents refuse.
use super::recovery::*;
use super::*;

const REMOVE: [&str; 2] = ["agent", "remove"];
const SLOW: &str = "agent::move::part_ms=return(150)";

fn remove(c: &Cluster, agent: &str, extra: &[&str]) -> Job {
    c.admin(&[&REMOVE[..], &[agent], extra].concat())
}

/// It is refused, names the orb and says `part`; the agent is as before.
fn kept(c: &Cluster, agent: &str, part: &str) {
    let j = remove(c, agent, &[]);
    assert_ne!(j.code, 0, "{agent} was removed");
    for p in ["amp-1: ", part, "--force", "Move or delete them first"] {
        assert!(j.stderr.contains(p), "{agent}, {p}: {}", j.stderr);
    }
    let list = c.admin(&["agent", "list"]).stdout;
    assert!(!list.contains(&format!("{agent}\tremoved")), "{list}");
}

/// An agent goes only if no orb goes with it, wherever a move of one is; else by force.
#[test]
fn an_agent_with_orbs_is_not_removed() {
    // (phase, at the source, at the target, removing the source or the target says)
    let gone = ("", "is given up");
    let cases = [
        (
            "asleep",
            "",
            "",
            "`orbd orb move amp-1 --to <agent>` moves it",
            gone,
        ),
        (
            "running",
            "",
            "",
            "`orbd orb pause amp-1`, then `orbd orb move amp-1",
            gone,
        ),
        (
            "fencing",
            "agent::move::fenced=1*sleep(4000)",
            "",
            "is given up",
            gone,
        ),
        ("copying", SLOW, "", "is given up", gone),
        (
            "committed",
            "",
            "fake::publish_import=return(broken)",
            "which has not taken it over yet",
            ("it goes back to agent-a", ""),
        ),
        (
            "releasing",
            "agent::move::releasing=1*sleep(4000)",
            "",
            "",
            (
                "it is on this agent",
                "this agent may still have an old copy",
            ),
        ),
    ];
    each(&cases, |(phase, at_a, at_b, source, target)| {
        let c = asleep_on_a(at_a, at_b);
        give_payload(&c, if *phase == "copying" { 10 } else { 1 });
        let job = match *phase {
            "asleep" => None,
            "running" => {
                assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
                None
            }
            p => {
                let job = move_bg(&c, B);
                wait_phase(&c, p);
                Some(job)
            }
        };
        if !source.is_empty() {
            kept(&c, A, source);
        }
        if !target.0.is_empty() {
            kept(&c, B, target.0);
        }
        // The other one can go, and the orb is where it was.
        let (other, left) = match *phase {
            "committed" => return,
            "releasing" => (A, B),
            _ => (B, A),
        };
        let j = remove(&c, other, &[]);
        assert_ok(&j, phase);
        if let Some(job) = job {
            assert!(j.stderr.contains(target.1), "[{phase}] {}", j.stderr);
            let _ = job.join();
        }
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), phase);
        assert_eq!(running(&c, c.orb_id("amp-1")), [left], "[{phase}]");
    });
}

/// Of a move given up, the source has the orb though it has yet to say so. An agent that is
/// away cannot hand over anything, and goes by force.
#[test]
fn an_agent_that_is_dead_is_removed_by_force() {
    let mut c = asleep_on_a(
        "agent::move::unfenced=return",
        "agent::move::staged=1*sleep(3000)",
    );
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    let _ = c.admin(&["orb", "move", "amp-1", "--cancel"]);
    let _ = job.join();
    c.wait_agent_crash(A, CRASH);
    assert_eq!(moves(&c)[0].1, "aborting");
    kept(&c, A, "it was to stay on this agent");
    c.start_agent(A, "");
    c.wait_connected(2);
    settle(&c, "given up");
    c.kill_agent(A);
    c.wait_connected(1);
    kept(&c, A, "cannot be moved while its agent is not connected");
    let j = remove(&c, A, &["--force"]);
    assert_ok(&j, "by force");
    assert!(
        j.stderr.contains("amp-1: lost with this agent (asleep"),
        "{}",
        j.stderr
    );
    assert_ok(&remove(&c, A, &[]), "again");
    // An id with a token only.
    c.join_token("agent-x");
    assert_ok(&remove(&c, "agent-x", &[]), "a token");
    assert_ne!(remove(&c, "agent-y", &[]).code, 0);
}

/// Removals and moves at once: one that is not forced never costs the orb.
#[test]
fn a_move_does_not_slip_past_a_removal() {
    let waits: Vec<u64> = (0..12).map(|n| 60 * n).collect();
    each(&waits, |ms| {
        let c = asleep_on_a("agent::move::part_ms=return(30)", "");
        give_payload(&c, 4);
        let id = c.orb_id("amp-1");
        let job = move_bg(&c, B);
        std::thread::sleep(Duration::from_millis(500 + ms));
        let (gone, left) = if ms % 120 == 0 { (B, A) } else { (A, B) };
        let j = remove(&c, gone, &[]);
        let _ = job.join();
        let s = c.dispatch("spawn", "amp-1", &[]);
        eprintln!("{ms} ms: {} {}", j.code, j.stderr.trim());
        assert_eq!(s.code, 0, "{ms} ms: {}\n{}", j.stderr, s.stderr);
        assert!(j.code != 0 || running(&c, id) == [left]);
    });
}

/// By a database from before, the orb is on A, which says that B has it. B being gone for
/// good, only an operator's delete lets the thread start over.
#[test]
fn an_orb_that_went_with_its_agent_can_be_given_up() {
    let mut c = asleep_on_a("", "");
    let old = backup(&c, "coordinator");
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    c.kill_agent(B);
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    c.wait_connected(1);
    refused(&c);
    let delete = ["orb", "delete", "amp-1", "--force"];
    let j = c.admin(&delete);
    assert_ne!(j.code, 0, "B is only away: {}", j.stdout);
    assert_eq!(c.orb_id("amp-1"), id);
    assert_ok(&remove(&c, B, &["--force"]), "remove");
    wait_show(&c, "`orbd orb delete --force <orb>` lets");
    // Not by Amp: it does not know that the orb may be elsewhere.
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0);
    let j = c.admin(&delete);
    assert_ok(&j, "delete");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ne!(c.orb_id("amp-1"), id, "a new orb");
    assert_eq!(running(&c, c.orb_id("amp-1")), [A]);
}

fn wait_show(c: &Cluster, part: &str) {
    wait_until(Duration::from_secs(20), part, || {
        c.admin(&["orb", "show", "amp-1"]).stdout.contains(part)
    });
}

const DELETE: [&str; 5] = ["orb", "delete", "amp-1", "--force", "--give-up"];
const C: &str = "agent-c";

/// The coordinator is put back to `old`, and `connect` agents come back.
fn set_back(c: &mut Cluster, old: &PathBuf, connect: usize) {
    c.kill_coordinator();
    restore(c, "coordinator", old);
    c.start_coordinator("");
    c.wait_connected(connect);
}

/// By a database from before the move the orb is on A; B has the only copy, and says so.
#[test]
fn an_agent_that_says_it_has_an_orb_is_not_removed() {
    let mut c = asleep_on_a("", "");
    let old = backup(&c, "coordinator");
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    set_back(&mut c, &old, 2);
    refused(&c);
    assert_eq!(holders(&c, id), [B]);
    kept(&c, B, "`orbd orb locate amp-1 --on <agent>` settles");
    // The orb itself is not in the database either.
    c.kill_coordinator();
    let forget = "PRAGMA foreign_keys = OFF; DELETE FROM commands; DELETE FROM orbs";
    sql(&c, "coordinator", forget);
    c.start_coordinator("");
    c.wait_connected(2);
    wait_until(Duration::from_secs(10), "it to be said", || {
        let j = remove(&c, B, &[]);
        assert_ne!(j.code, 0, "removed with the only copy");
        j.stderr.contains(&id.to_string()) && j.stderr.contains("not known in this database")
    });
}

/// The orb went from A to B, which is removed, and by then on to C.
#[test]
fn an_orb_that_another_agent_may_have_is_not_given_up() {
    each(&[false, true], |&there| {
        let mut c = asleep_on_a_with(Cluster::new(&[A, B, C], 4), "", "");
        c.start_agent(C, "");
        c.wait_connected(3);
        let id = c.orb_id("amp-1");
        let old = backup(&c, "coordinator");
        for to in [B, C] {
            assert_ok(&move_to(&c, to, &[]), "move");
            settle(&c, "moved");
        }
        c.kill_agent(B);
        if !there {
            c.kill_agent(C);
        }
        set_back(&mut c, &old, 1 + usize::from(there));
        refused(&c);
        assert_ok(&remove(&c, B, &["--force"]), "remove B");
        if there {
            std::thread::sleep(Duration::from_secs(2));
            for n in [4, 5] {
                let j = c.admin(&DELETE[..n]);
                assert_ne!(j.code, 0, "agent-c has it: {}", j.stdout);
            }
            assert_eq!(c.orb_id("amp-1"), id);
            return;
        }
        wait_show(&c, "agent-c is not connected, and may have it");
        let j = c.admin(&DELETE[..4]);
        assert_ne!(j.code, 0, "agent-c was not asked: {}", j.stdout);
        assert!(
            j.stderr.contains("agent-c is not connected"),
            "{}",
            j.stderr
        );
        assert!(j.stderr.contains("--give-up"), "{}", j.stderr);
        // Back, it says that it has the orb.
        c.start_agent(C, "");
        c.wait_connected(2);
        assert_ok(&locate(&c, C, true), "locate");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_eq!(agent_of(&c), C);
        assert_eq!(c.orb_id("amp-1"), id);
    });
}

/// Amp deleted the orb where it went, after the backup: nobody has it, and all say so.
#[test]
fn an_orb_deleted_where_it_went_can_be_given_up() {
    each(&[false, true], |&third| {
        let mut c = asleep_on_a_with(Cluster::new(&[A, B, C], 4), "", "");
        if third {
            c.start_agent(C, "");
            c.wait_connected(3);
        }
        let id = c.orb_id("amp-1");
        let old = backup(&c, "coordinator");
        for to in &[B, C][..1 + usize::from(third)] {
            assert_ok(&move_to(&c, to, &[]), "move");
            settle(&c, "moved");
        }
        assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
        if third {
            c.kill_agent(B);
        }
        set_back(&mut c, &old, 2);
        refused(&c);
        if third {
            assert_ok(&remove(&c, B, &["--force"]), "remove B");
        }
        wait_show(&c, "`orbd orb delete --force <orb>` lets");
        assert_ok(&c.admin(&DELETE[..4]), "delete");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_ne!(c.orb_id("amp-1"), id, "a new orb");
        assert_eq!(agent_of(&c), A);
    });
}

/// The agent that the orb went to has it: while that one is there nothing gives the orb up, and
/// while it is away only `--give-up` would.
#[test]
fn an_orb_is_not_given_up_while_it_is_where_it_went() {
    let mut c = asleep_on_a("", "");
    let old = backup(&c, "coordinator");
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    set_back(&mut c, &old, 2);
    let kept = |c: &Cluster, args: &[&str]| {
        let j = c.admin(args);
        assert_ne!(j.code, 0, "{args:?}: {}", j.stdout);
        assert_eq!(c.orb_id("amp-1"), id);
        assert_eq!(holders(c, id), [B]);
        j.stderr
    };
    // From the start, before anyone was asked.
    for _ in 0..10 {
        kept(&c, &DELETE[..4]);
        kept(&c, &DELETE);
        std::thread::sleep(Duration::from_millis(200));
    }
    c.kill_agent(B);
    c.wait_connected(1);
    wait_show(&c, "agent-b is not connected, and may have it");
    let why = kept(&c, &DELETE[..4]);
    assert!(why.contains("went to agent-b, but agent-b is not"), "{why}");
    c.start_agent(B, "");
    c.wait_connected(2);
    kept(&c, &DELETE[..4]);
    assert_ok(&locate(&c, B, true), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(running(&c, id), [B]);
}

/// B was enrolled after the backup: this database does not know it, but it runs the orb.
#[test]
fn an_unknown_agent_is_not_taken_for_gone() {
    let mut c = asleep_on_a("", "");
    let old = backup(&c, "coordinator");
    let id = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    assert_eq!(running(&c, id), [B]);
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    let unknown = "DELETE FROM agents WHERE id = 'agent-b';
                   DELETE FROM join_tokens WHERE agent_id = 'agent-b'";
    sql(&c, "coordinator", unknown);
    c.start_coordinator("");
    c.wait_connected(1);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    let said = "agent-b is not known in this database, so it may be alive";
    wait_show(&c, said);
    let j = c.admin(&DELETE[..4]);
    assert_ne!(j.code, 0, "agent-b is alive and runs the orb");
    assert!(j.stderr.contains(said), "{}", j.stderr);
    assert_eq!(c.orb_id("amp-1"), id);
    // It cannot be removed either: an operator who knows that it is dead says so.
    assert_ok(&c.admin(&DELETE), "given up");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ne!(c.orb_id("amp-1"), id, "a new orb");
}

/// The orb was used on B, which was removed: what A has left is all there is.
#[test]
fn the_old_copy_of_a_removed_target_is_the_only_one() {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    finish(&c, job, "move");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on B");
    c.kill_agent(B);
    c.wait_connected(0);
    assert_ok(&remove(&c, B, &["--force"]), "agent remove");
    kept(
        &c,
        A,
        "the copy here is the only one left. `orbd orb move amp-1 --cancel --old-copy`",
    );
}

/// Nothing there, or only files that no record explains: neither is said to be deleted.
#[test]
fn a_copy_that_is_not_there_is_not_deleted() {
    let c = asleep_on_a("", "");
    let j = delete_copy(&c, B, true);
    assert_eq!(j.code, 4, "{}{}", j.stdout, j.stderr);
    assert!(j.stderr.contains("has nothing of the orb"), "{}", j.stderr);
    let id = c.orb_id("amp-1");
    let file = |a| state_dir(&c, a).join(format!("fake/{id}.json"));
    std::fs::copy(file(A), file(B)).unwrap();
    let j = delete_copy(&c, B, true);
    assert_eq!(j.code, 4, "{}{}", j.stdout, j.stderr);
    assert!(j.stderr.contains("do not explain"), "{}", j.stderr);
    assert!(file(B).is_file());
}

fn kinds(c: &Cluster) -> Vec<String> {
    problems(c).into_iter().map(|p| p.0).collect()
}

/// A database that is not from the last start is said to be a backup until all agents have
/// connected. After a plain restart nothing is said.
#[test]
fn a_restored_database_is_shown() {
    let mut c = asleep_on_a("", "");
    let restored = || "database_restored".to_owned();
    c.kill_agent(B);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    assert!(!kinds(&c).contains(&restored()), "a plain restart");
    let old = backup(&c, "coordinator");
    c.start_agent(B, "");
    c.wait_connected(2);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(2);
    assert!(!kinds(&c).contains(&restored()), "a plain restart");
    c.kill_agent(B);
    for again in [false, true] {
        c.kill_coordinator();
        if !again {
            restore(&c, "coordinator", &old);
        }
        c.start_coordinator("");
        c.wait_connected(1);
        let text = wait_problem(&c, "database_restored");
        for part in ["put back from a backup", "since: agent-b"] {
            assert!(text.contains(part), "{text}");
        }
        // Only that one's word, until it has taken this start for the last one.
        assert!(text.contains("own record is wrong"), "{text}");
        let j = remove(&c, B, &[]);
        assert_ne!(j.code, 0, "what it has is not known");
        assert!(j.stderr.contains("not known: "), "{}", j.stderr);
        assert!(j.stderr.contains("Connect it first"), "{}", j.stderr);
    }
    // Shown, not blocked.
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    c.start_agent(B, "");
    c.wait_connected(2);
    assert!(!kinds(&c).contains(&restored()));
}

/// Agents refuse a coordinator older than one they have seen, also when that is because its
/// clock was ahead before a backup was put back; it says so, and does not go above them by
/// itself: another one may be running.
#[test]
fn an_operator_settles_which_coordinator_agents_obey() {
    let mut c = asleep_on_a("", "");
    let old = backup(&c, "coordinator");
    let none = c.admin(&["agent", "take-over"]);
    assert_ne!(none.code, 0, "{}", none.stdout);
    c.kill_coordinator();
    let ahead = "UPDATE meta SET value = value + 10000000000 WHERE key = 'controller_epoch'";
    sql(&c, "coordinator", ahead);
    c.start_coordinator("");
    c.wait_connected(2);
    c.kill_coordinator();
    restore(&c, "coordinator", &old);
    c.start_coordinator("");
    wait_until(Duration::from_secs(20), "the coordinator", || {
        c.admin(&["orb", "list"]).code == 0
    });
    let text = wait_problem(&c, "agent_refuses");
    assert!(text.contains("a higher epoch"), "{text}");
    // Those that refuse it have not said what they have.
    let text = wait_problem(&c, "database_restored");
    assert!(text.contains("since: agent-a, agent-b"), "{text}");
    assert!(text.contains("another coordinator runs"), "{text}");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(c.connected_agents(), Some(0), "it overtook the other one");
    let j = c.admin(&["agent", "take-over"]);
    assert_ok(&j, "take-over");
    assert!(j.stdout.contains("restart the coordinator"), "{}", j.stdout);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(2);
    assert!(!kinds(&c).contains(&"agent_refuses".to_owned()));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// While a move is not finished, `orb show` does not say that a wake fits now.
#[test]
fn a_wake_that_waits_for_a_move_is_said_to() {
    let c = asleep_on_a("", "fake::publish_import=1*sleep(4000)");
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    // Shown from the next tick on.
    wait_until(Duration::from_secs(3), "the wait to be said", || {
        let show = c.admin(&["orb", "show", "amp-1"]).stdout;
        show.contains("waits for agent-b to take the orb over")
    });
    let _ = job.join();
    wait_until(Duration::from_secs(10), "it to fit", || {
        let show = c.admin(&["orb", "show", "amp-1"]).stdout;
        show.contains("fits on its agent now")
    });
}

/// The coordinator restarted during a copy: a job that waited hears which copy it gets.
#[test]
fn a_job_hears_that_the_coordinator_restarted_during_a_copy() {
    let mut c = asleep_on_a(SLOW, "");
    give_payload(&c, 10);
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    // The coordinator first: it would give the move up once it saw the agent go.
    c.kill_coordinator();
    c.kill_agent(B);
    let _ = job.join();
    c.start_coordinator("");
    // It may not have got any of the orb yet: its answer is late either way.
    c.start_agent(B, "agent::move::discarded=1*sleep(2500)");
    c.wait_connected(2);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ok(&j, "spawn");
    let said = "agent-b, which says that it has nothing of it: it stays on agent-a";
    assert!(
        j.stderr.contains(said) || j.stdout.contains(said),
        "{}{}",
        j.stdout,
        j.stderr
    );
}

/// One wrong number does not use up the epochs for the other agents.
#[test]
fn an_epoch_that_cannot_be_is_left_out() {
    let mut c = asleep_on_a("", "");
    c.kill_agent(B);
    let wrong = "UPDATE meta SET value = '4611686018427387903' WHERE key = 'controller_epoch'";
    sql(&c, B, wrong);
    c.start_agent(B, "");
    let text = wait_problem(&c, "agent_refuses");
    assert!(text.contains("its own record is wrong"), "{text}");
    assert!(!kinds(&c).contains(&"database_restored".to_owned()));
    let j = c.admin(&["agent", "take-over"]);
    assert_ne!(j.code, 0, "{}", j.stdout);
    assert!(j.stderr.contains("only agent-b refuses"), "{}", j.stderr);
    // With another that refuses for a clock that was ahead, only that one counts.
    c.kill_agent(A);
    let ahead = "UPDATE meta SET value = value + 10000000000 WHERE key = 'controller_epoch'";
    sql(&c, A, ahead);
    c.start_agent(A, "");
    wait_until(Duration::from_secs(20), "agent-a refuses", || {
        problems(&c)
            .iter()
            .filter(|p| p.0 == "agent_refuses")
            .count()
            == 2
    });
    let j = c.admin(&["agent", "take-over"]);
    assert_ok(&j, "take-over");
    assert!(j.stdout.contains("Still not: agent-b"), "{}", j.stdout);
    assert!(j.stdout.contains("sqlite3 agent.sqlite"), "{}", j.stdout);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    // As `take-over` says.
    c.kill_agent(B);
    sql(
        &c,
        B,
        "UPDATE meta SET value = '0' WHERE key = 'controller_epoch'",
    );
    c.start_agent(B, "");
    c.wait_connected(2);
}
