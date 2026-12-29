//! `orbd agent close`: nothing new goes to the agent, and what is there works and can leave.
use super::recovery::{db_of, sql};
use super::*;

fn close(c: &Cluster, agent: &str) -> String {
    let j = c.admin(&["agent", "close", agent]);
    assert_ok(&j, "close");
    j.stdout
}

fn open(c: &Cluster, agent: &str) {
    assert_ok(&c.admin(&["agent", "open", agent]), "open");
}

/// Also of a coordinator that is just starting.
fn agent_list(c: &Cluster) -> String {
    let mut j = c.admin(&["agent", "list"]);
    wait_until(Duration::from_secs(20), "the list", || {
        j = c.admin(&["agent", "list"]);
        j.code == 0
    });
    j.stdout
}

/// Refused for that, naming the agent and the way out.
fn refused(j: &Job, agent: &str) {
    assert_eq!(j.code, 4, "{}{}", j.stdout, j.stderr);
    let (closed, open) = (
        format!("{agent} is closed since "),
        format!("`orbd agent open {agent}`"),
    );
    for part in [&closed, &open] {
        assert!(j.stderr.contains(part), "{part}: {}", j.stderr);
    }
}

#[test]
fn no_orb_moves_to_a_closed_agent() {
    let mut c = asleep_on_a("", "");
    assert!(close(&c, B).contains("nothing is on it"));
    refused(&move_to(&c, B, &[]), B);
    assert!(moves(&c).is_empty());

    // Also once both have restarted, and while it is away.
    c.kill_agent(B);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    refused(&move_to(&c, B, &[]), B);
    c.start_agent(B, "");
    c.wait_connected(2);
    refused(&move_to(&c, B, &[]), B);

    open(&c, B);
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    assert_only_on(&c, B, true, None, "moved");
}

#[test]
fn orbs_work_on_a_closed_agent_and_leave_it() {
    let c = asleep_on_a("", "");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "amp-2");
    let said = close(&c, A);
    assert!(
        said.contains("amp-1: asleep; `orbd orb move amp-1 --to <agent>` moves it"),
        "{said}"
    );
    assert!(said.contains("not empty"), "{said}");

    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert!(c.fake_orb(A, "amp-1").running);
    let said = close(&c, A);
    assert!(
        said.contains("amp-1: running; `orbd orb pause amp-1`, then `orbd orb move amp-1"),
        "{said}"
    );
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    assert!(!close(&c, A).contains("amp-1"));
    refused_back(&c);
    assert_only_on(&c, B, true, None, "moved");
}

fn refused_back(c: &Cluster) {
    let j = move_to(c, A, &[]);
    assert_eq!(j.code, 4, "{}", j.stderr);
    assert!(j.stderr.contains("agent-a is closed since"), "{}", j.stderr);
}

/// Whichever end is closed.
#[test]
fn a_move_that_has_begun_goes_on() {
    let cases = [
        ("fencing", "agent::move::fenced=1*sleep(3000)", ""),
        ("copying", "agent::move::part_ms=return(150)", ""),
        ("committed", "", "fake::publish_import=1*sleep(3000)"),
    ];
    each(&cases, |(phase, at_a, at_b)| {
        let c = asleep_on_a(at_a, at_b);
        give_payload(&c, if *phase == "copying" { 10 } else { 1 });
        let job = move_bg(&c, B);
        wait_phase(&c, phase);
        let (to, from) = (close(&c, B), close(&c, A));
        let on = "amp-1: its move from agent-a to agent-b goes on; if this agent is removed now, ";
        assert!(to.contains(on), "[{phase}] {to}");
        assert!(
            from.contains("not empty") && from.contains(on),
            "[{phase}] {from}"
        );
        assert_ok(&job.join().unwrap(), phase);
        settle(&c, phase);
        assert_only_on(&c, B, true, None, phase);
    });
}

/// The agent has yet to say whether it takes the orb: nothing has begun.
#[test]
fn a_move_that_is_only_checked_is_refused() {
    let c = Cluster::new(&[A, B], 4);
    // An agent that is stopped for a moment stays connected.
    c.patient();
    let c = asleep_on_a_with(c, "", "");
    c.signal_agent(B, "STOP");
    let job = move_bg(&c, B);
    std::thread::sleep(Duration::from_millis(500));
    close(&c, B);
    c.signal_agent(B, "CONT");
    let j = job.join().unwrap();
    refused(&j, B);
    assert!(moves(&c).is_empty());
    assert_only_on(&c, A, true, None, "stays");
}

/// Nothing of such an orb is on its agent: it starts on another, or not yet.
#[test]
fn an_orb_that_never_started_does_not_start_on_a_closed_agent() {
    let mut c = Cluster::new(&[A, B], 4);
    c.start_coordinator("");
    c.start_agent(A, "agent::admit=1*return");
    c.wait_connected(1);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0, "no room");
    let said = close(&c, A);
    let clear = "amp-1: never started: no work of it is there. `orbd orb delete --force amp-1`";
    assert!(said.contains(clear), "{said}");

    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "{}", j.stdout);
    let all = "every connected agent that can run this offering is closed";
    for part in [all, "agent-a is closed since", "`orbd agent open agent-a`"] {
        assert!(j.stderr.contains(part), "{part}: {}", j.stderr);
    }
    // Nor do operators read that it does.
    for args in [&["orb", "show", "amp-1"][..], &["status"]] {
        let out = c.admin(args).stdout;
        let why = "its agent is closed since";
        assert!(
            out.contains(why) == (args[0] == "orb") && !out.contains("fits"),
            "{out}"
        );
    }
    assert!(c.fake_orbs(A).iter().all(|o| !o.disk), "nothing began");

    c.start_agent(B, "");
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "elsewhere");
    assert!(c.fake_orb(B, "amp-1").running);
}

/// It cannot stay, so it may go back to an agent that refused it before.
#[test]
fn an_orb_that_never_started_leaves_a_closed_agent_for_one_that_refused_it() {
    let mut c = Cluster::new(&[A, B], 4);
    c.start_coordinator("");
    c.start_agent(B, "agent::admit=3*return");
    c.wait_connected(1);
    for _ in 0..3 {
        assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    }
    c.start_agent(A, "agent::admit=1*return");
    c.wait_connected(2);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert_eq!(agent_of(&c), A);
    close(&c, A);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "on agent-b");
    assert!(c.fake_orb(B, "amp-1").running);
}

/// Of an orb that has moved, the copy here may be the only one until its new agent has it.
#[test]
fn an_agent_is_not_said_to_be_empty_too_early() {
    let mut c = asleep_on_a("", "fake::publish_import=return(broken)");
    close(&c, A);
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    let said = close(&c, A);
    let what = "the copy here is given up, the only other one while agent-b has not taken it over";
    assert!(said.contains(what), "{said}");
    c.kill_agent(B);
    c.start_agent(B, "");
    let _ = job.join();
    settle(&c, "moved");
    // The coordinator hears a moment later that nothing is left there.
    wait_until(Duration::from_secs(20), "empty", || {
        close(&c, A).contains("nothing is on it")
    });

    // What it holds is not known before it has said so.
    c.kill_agent(A);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    let said = close(&c, A);
    assert!(
        said.contains("there may be more on it than is said here: it has not connected since"),
        "{said}"
    );
    assert!(!said.contains("nothing is on it"), "{said}");
    let j = c.admin(&["agent", "open", A]);
    assert_ok(&j, "open");
    assert!(j.stdout.contains("not connected"), "{}", j.stdout);
}

/// An agent that has connected has not yet said what it has: until its list is in, asked for again
/// if need be, it is not called empty, nor removed unless forced. Here the database is older than
/// the orb.
#[test]
fn an_agent_that_has_not_listed_its_orbs_is_not_called_empty() {
    let mut c = Cluster::new(&[A], 4);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.kill_coordinator();
    let forget = "PRAGMA foreign_keys = OFF; DELETE FROM commands; DELETE FROM orbs;
                  DELETE FROM reservations;";
    sql(&c, "coordinator", forget);
    c.start_coordinator("coordinator::list_orbs=3*return->off");
    c.wait_connected(1);
    let said = close(&c, A);
    let unknown = "it has not said yet, since the coordinator started, which it has";
    assert!(said.contains(unknown), "{said}");
    assert!(!said.contains("nothing is on it"), "{said}");
    let j = c.admin(&["agent", "remove", A]);
    assert!(j.code != 0 && j.stderr.contains(unknown), "{}", j.stderr);
    assert!(
        j.stderr.contains("try again a moment later"),
        "{}",
        j.stderr
    );

    let has = "it has this orb, which is not known in this database";
    wait_until(Duration::from_secs(60), "the list", || {
        close(&c, A).contains(has)
    });
    assert!(!close(&c, A).contains(unknown));
    let j = c.admin(&["agent", "remove", A]);
    assert!(j.code != 0 && j.stderr.contains(has), "{}", j.stderr);
}

/// It cannot be opened any more, so nobody is told to.
#[test]
fn a_removed_agent_is_not_closed() {
    let mut c = Cluster::new(&[A, B], 4);
    c.start_coordinator("");
    c.start_agent(A, "agent::admit=1*return");
    c.wait_connected(1);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    close(&c, A);
    assert_ok(&c.admin(&["agent", "remove", A, "--force"]), "remove");
    for restarted in [false, true] {
        if restarted {
            c.kill_coordinator();
            c.start_coordinator("");
        }
        let j = c.dispatch("spawn", "amp-1", &[]);
        assert_ne!(j.code, 0, "{}", j.stdout);
        assert!(!j.stderr.contains("closed"), "{restarted}: {}", j.stderr);
    }
    let db = rusqlite::Connection::open(db_of(&c, "coordinator")).unwrap();
    let rows = "SELECT count(*) FROM closed_agents";
    let n: u32 = db.query_row(rows, [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
}

/// Its agent has it, or will in a moment.
#[test]
fn an_orb_that_is_starting_is_not_called_never_started() {
    let mut c = Cluster::new(&[A], 4);
    c.start_coordinator("");
    c.start_agent(A, "fake::start=1*sleep(4000)");
    c.wait_connected(1);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    c.wait_open_command("amp-1");
    let said = close(&c, A);
    let what = "amp-1: being started there now; once it runs, `orbd orb pause amp-1`, then `orbd";
    assert!(said.contains(what), "{said}");
    assert_ok(&job.join().unwrap(), "spawn");
    assert!(close(&c, A).contains("amp-1: running; "));
}

#[test]
fn an_orb_that_is_pausing_is_not_said_to_run() {
    let mut c = Cluster::new(&[A], 4);
    c.start_coordinator("");
    c.start_agent(A, "fake::checkpoint_and_stop=1*sleep(4000)");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let job = c.dispatch_bg("pause", "amp-1", &[]);
    c.wait_open_command("amp-1");
    let said = close(&c, A);
    let what = "amp-1: being paused there now; once it is, `orbd orb move amp-1 --to <agent>`";
    assert!(said.contains(what), "{said}");
    assert_ok(&job.join().unwrap(), "pause");
}

/// By an operator, orbd keeps it; by Amp, the next spawn finishes it.
#[test]
fn an_orb_whose_delete_failed_is_not_said_to_be_useless() {
    let mut c = Cluster::new(&[A], 4);
    c.start_coordinator("");
    c.start_agent(A, "fake::delete=2*return(broken)");
    c.wait_connected(1);
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), "spawn");
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    let delete = ["orb", "delete", "amp-1", "--force"];
    assert_eq!(c.admin(&delete).code, 1);
    assert_ne!(c.dispatch("delete", "amp-2", &[]).code, 0);
    let said = close(&c, A);
    for (orb, next) in [
        (
            "amp-1",
            "until then orbd keeps it, and refuses its thread's messages",
        ),
        (
            "amp-2",
            "Amp asked for that, so its thread's next message does too",
        ),
    ] {
        let line = said.lines().find(|l| l.contains(&format!("{orb}: ")));
        let line = line.unwrap_or_else(|| panic!("{orb}: {said}"));
        let way = format!("`orbd orb delete --force {orb}` deletes it");
        for part in ["its delete failed (", "broken", way.as_str(), next] {
            assert!(line.contains(part), "{part}: {line}");
        }
    }
    assert_ok(&c.admin(&delete), "as it says");
    assert!(!close(&c, A).contains("amp-1: "));
}

/// An orb that an agent has and the database does not know, being from a backup.
#[test]
fn an_unknown_orb_is_listed() {
    let mut c = asleep_on_a("", "");
    let id = c.orb_id("amp-1");
    c.kill_agent(A);
    c.kill_coordinator();
    let forget = "PRAGMA foreign_keys = OFF; DELETE FROM commands; DELETE FROM orbs";
    sql(&c, "coordinator", forget);
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(2);
    wait_until(Duration::from_secs(15), "the orb to be listed", || {
        close(&c, A).contains(&format!("{id}: it has this orb"))
    });
}

/// The old copy of an orb that has moved is listed, and as the only one once the agent that
/// took the orb is gone.
#[test]
fn an_old_copy_is_listed() {
    let mut c = asleep_on_a("", "fake::publish_import=1*sleep(3000)");
    give_payload(&c, 1);
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    assert_ok(&job.join().unwrap(), "move");
    wait_phase(&c, "releasing");
    let (from, to) = (close(&c, A), close(&c, B));
    let old = "amp-1: it is on agent-b; this agent may still have an old copy";
    assert!(from.contains(old), "{from}");
    let new = "amp-1: it is on this agent; agent-a may still have a copy";
    assert!(to.contains("not empty") && to.contains(new), "{to}");

    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on agent-b");
    c.kill_agent(B);
    std::fs::remove_dir_all(state_dir(&c, B)).unwrap();
    c.wait_connected(0);
    assert_ok(&c.admin(&["agent", "remove", B, "--force"]), "remove");
    // The old copy is on an agent that is away: the orb is not lost.
    let show = c.admin(&["orb", "show", "amp-1"]).stdout;
    assert_ne!(c.orb_rows()[0].1, "lost");
    assert!(!show.contains("cannot go on"), "{show}");
    c.start_agent(A, "");
    c.wait_connected(1);
    let said = close(&c, A);
    let only = "amp-1: it went to agent-b, which was removed: the copy here is the only one left";
    assert!(said.contains("not empty") && said.contains(only), "{said}");
    assert_eq!(holders(&c, c.orb_id("amp-1")), [A]);
}

/// Refused by both in turn, it goes back to the first once that is open.
#[test]
fn an_orb_that_both_agents_refused_starts_on_the_open_one() {
    let mut c = Cluster::new(&[A, B], 4);
    c.start_coordinator("");
    c.start_agent(A, "agent::admit=1*return");
    c.wait_connected(1);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    close(&c, A);
    c.start_agent(B, "agent::admit=1*return");
    c.wait_connected(2);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert_eq!(agent_of(&c), B);
    open(&c, A);
    close(&c, B);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "on agent-a");
    assert!(c.fake_orb(A, "amp-1").running);
}

#[test]
fn an_agent_closed_as_it_enrolls_is_closed() {
    let mut c = Cluster::new(&[A], 4);
    c.start_coordinator("coordinator::enrolled=1*sleep(3000)");
    c.start_agent(A, "");
    wait_until(Duration::from_secs(20), "it to be closed", || {
        c.admin(&["agent", "close", A]).code == 0
    });
    c.wait_connected(1);
    let list = agent_list(&c);
    assert!(list.contains("closed since"), "{list}");
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
}

/// Of a coordinator that does not get to say what is on the agent.
fn busy_coordinator() -> Cluster {
    let mut c = Cluster::new(&[A], 4);
    c.start_coordinator("coordinator::before_submit=1*sleep(16000)");
    c.start_agent(A, "");
    c.wait_connected(1);
    let _ = c.dispatch_bg("spawn", "amp-1", &[]);
    let db = rusqlite::Connection::open(db_of(&c, "coordinator")).unwrap();
    wait_until(Duration::from_secs(10), "the command", || {
        let n: u32 = db
            .query_row("SELECT count(*) FROM commands", [], |r| r.get(0))
            .unwrap();
        n == 1
    });
    c
}

#[test]
fn a_list_that_may_lack_orbs_says_so() {
    let c = busy_coordinator();
    let said = close(&c, A);
    let what = "there may be more on it than is said here: the coordinator does not say";
    assert!(said.contains(what), "{said}");
}

#[test]
fn a_close_that_was_cut_off_is_not_said_to_have_failed() {
    let mut c = busy_coordinator();
    let args = ["agent", "close", A, "--config"];
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(args)
        .arg(c.root().join("coordinator.yaml"))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let db = rusqlite::Connection::open(db_of(&c, "coordinator")).unwrap();
    wait_until(Duration::from_secs(8), "the flag", || {
        let sql = "SELECT count(*) FROM closed_agents";
        db.query_row(sql, [], |r| r.get::<_, u32>(0)).unwrap() == 1
    });
    c.kill_coordinator();
    let out = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    for part in [
        "it is not known whether agent-a was closed",
        "`orbd agent list`",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    c.start_coordinator("");
    let list = agent_list(&c);
    assert!(list.contains("closed since"), "{list}");
}
