//! Agents that are closed, removed, or stop, and databases that do not agree with them: nothing
//! is lost, and operators are told what would be. There is no store here; `backup.rs` has it.
//! Some tests need `--features failpoints`.
#![cfg(feature = "failpoints")]

mod common;
#[path = "hosts/drain.rs"]
mod drain;
use common::*;
use orbd::model::OrbId;
use orbd::runtime::fake::{load_orb_state, payload_file};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::Duration;

const A: &str = "agent-a";
const B: &str = "agent-b";

fn state_dir(c: &Cluster, agent: &str) -> PathBuf {
    c.root().join("agents").join(agent).join("state")
}

/// A cluster whose orb `amp-1` sleeps on agent-a, agent-b being connected too.
fn asleep_on_a(a: &str, b: &str) -> Cluster {
    asleep_on_a_with(Cluster::new(&[A, B], 4), a, b)
}

fn asleep_on_a_with(mut c: Cluster, a: &str, b: &str) -> Cluster {
    c.start_coordinator("");
    c.start_agent(A, a);
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.start_agent(B, b);
    c.wait_connected(2);
    c
}

fn agent_of(c: &Cluster) -> String {
    c.orb_rows()
        .into_iter()
        .find(|r| r.0 == "amp-1")
        .expect("the orb is listed")
        .2
}

/// Runs `f` for each case at once: each has a cluster of its own.
fn each<T: Sync>(cases: &[T], f: impl Fn(&T) + Sync) {
    std::thread::scope(|s| {
        for c in cases {
            let f = &f;
            s.spawn(move || f(c));
        }
    });
}

fn db_of(c: &Cluster, who: &str) -> PathBuf {
    match who {
        "coordinator" => c.root().join("coordinator/coordinator.sqlite"),
        a => state_dir(c, a).join("agent.sqlite"),
    }
}

fn sql(c: &Cluster, who: &str, sql: &str) {
    let db = rusqlite::Connection::open(db_of(c, who)).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(sql).unwrap();
}

/// A consistent copy of a live database, as a backup job makes it.
fn backup(c: &Cluster, who: &str) -> PathBuf {
    let to = c.root().join(format!("{who}.backup"));
    let _ = std::fs::remove_file(&to);
    sql(c, who, &format!("VACUUM INTO '{}'", to.display()));
    to
}

/// Puts a backup back; its process must be stopped.
fn restore(c: &Cluster, who: &str, from: &PathBuf) {
    let db = db_of(c, who);
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", db.display()));
    }
    std::fs::copy(from, &db).unwrap();
}

const WORK: &[u8] = b"work that must not be lost";

fn write_work(c: &Cluster, agent: &str, id: OrbId) {
    let p = payload_file(&state_dir(c, agent), id);
    let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.write_all_at(WORK, 4096).unwrap();
}

fn has_work(c: &Cluster, agent: &str, id: OrbId) -> bool {
    let mut got = [0; WORK.len()];
    let f = std::fs::File::open(payload_file(&state_dir(c, agent), id)).unwrap();
    f.read_exact_at(&mut got, 4096).unwrap();
    got == WORK
}

fn running(c: &Cluster, id: OrbId) -> Vec<&'static str> {
    let runs = |a: &&str| {
        let s = load_orb_state(&state_dir(c, a), id).unwrap();
        s.is_some_and(|s| s.running)
    };
    [A, B].into_iter().filter(runs).collect()
}

/// The files of the fake runtime on `agent`.
fn files_of(c: &Cluster, agent: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let Ok(dir) = std::fs::read_dir(state_dir(c, agent).join("fake")) else {
        return Vec::new();
    };
    dir.map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect()
}

fn delete_files(c: &Cluster, agent: &str) {
    for (p, _) in files_of(c, agent) {
        std::fs::remove_file(p).unwrap();
    }
}

/// The problems `orbd status` names, as (kind, message).
fn problems(c: &Cluster) -> Vec<(String, String)> {
    let j = c.admin(&["status", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&j.stdout).expect(&j.stderr);
    let text = |p: &serde_json::Value, k: &str| p[k].as_str().unwrap().to_owned();
    let all = v["problems"].as_array().unwrap().iter();
    all.map(|p| (text(p, "kind"), text(p, "message"))).collect()
}

fn wait_problem(c: &Cluster, kind: &str) -> String {
    let mut found = None;
    wait_until(Duration::from_secs(20), kind, || {
        found = problems(c).into_iter().find(|(k, _)| k == kind);
        found.is_some()
    });
    found.unwrap().1
}

fn kinds(c: &Cluster) -> Vec<String> {
    problems(c).into_iter().map(|p| p.0).collect()
}

fn locate(c: &Cluster, on: &str, force: bool) -> Job {
    let args = ["orb", "locate", "amp-1", "--on", on, "--force"];
    c.admin(&args[..if force { 6 } else { 5 }])
}

fn remove(c: &Cluster, agent: &str, extra: &[&str]) -> Job {
    c.admin(&[&["agent", "remove", agent], extra].concat())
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

#[test]
fn orbs_work_on_a_closed_agent() {
    let c = asleep_on_a("", "");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "amp-2");
    let said = close(&c, A);
    assert!(
        said.contains("amp-1: asleep; it cannot be moved: orbs move only through the store"),
        "{said}"
    );
    assert!(said.contains("not empty"), "{said}");

    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert!(c.fake_orb(A, "amp-1").running);
    let said = close(&c, A);
    assert!(
        said.contains("amp-1: running; it cannot be moved: orbs move only through the store"),
        "{said}"
    );
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    // Without a store it stays.
    let j = c.admin(&["orb", "move", "amp-1", "--to", B]);
    assert_eq!(j.code, 4, "{}", j.stderr);
    assert!(
        j.stderr.contains("orbs move only through the store"),
        "{}",
        j.stderr
    );
    assert_eq!(running(&c, c.orb_id("amp-1")), [A; 0]);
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

/// What it holds is not known before it has said so.
#[test]
fn an_agent_is_not_said_to_be_empty_too_early() {
    let mut c = asleep_on_a("", "");
    assert!(close(&c, B).contains("nothing is on it"));
    c.kill_agent(B);
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    let said = close(&c, B);
    assert!(
        said.contains("there may be more on it than is said here: it has not connected since"),
        "{said}"
    );
    assert!(!said.contains("nothing is on it"), "{said}");
    let j = c.admin(&["agent", "open", B]);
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
    let what = "amp-1: being started there now; it cannot be moved";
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
    let what = "amp-1: being paused there now; it cannot be moved";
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

/// An agent goes only if no orb goes with it; else by force. One that is away cannot hand over
/// anything.
#[test]
fn an_agent_with_orbs_is_not_removed() {
    let mut c = asleep_on_a("", "");
    kept(&c, A, "asleep");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    kept(&c, A, "running");
    assert_ok(&remove(&c, B, &[]), "the other one");
    assert_eq!(running(&c, c.orb_id("amp-1")), [A]);
    c.kill_agent(A);
    c.wait_connected(0);
    kept(&c, A, "cannot be moved while its agent is not connected");
    let j = remove(&c, A, &["--force"]);
    assert_ok(&j, "by force");
    assert!(j.stderr.contains("amp-1: "), "{}", j.stderr);
    assert_ok(&remove(&c, A, &[]), "again");
    // An id with a token only.
    c.join_token("agent-x");
    assert_ok(&remove(&c, "agent-x", &[]), "a token");
    assert_ne!(remove(&c, "agent-y", &[]).code, 0);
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

/// The agent lost everything it had: the thread gets no empty orb, unless Amp or an operator has
/// it start over.
#[test]
fn an_agent_that_lost_everything_makes_no_empty_orb() {
    let mut c = asleep_on_a("", "");
    let old = c.orb_id("amp-1");
    c.kill_agent(A);
    delete_files(&c, A);
    sql(&c, A, "DELETE FROM orbs; DELETE FROM receipts");
    c.start_agent(A, "");
    c.wait_connected(2);
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "the thread got an empty orb");
    assert!(c.fake_orbs(A).iter().all(|o| !o.disk));
    let j = locate(&c, A, true);
    assert_eq!(j.code, 4, "{}", j.stderr);
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "Amp's delete");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb");
    assert_ne!(c.orb_id("amp-1"), old);
}

/// An orb asleep on agent-a that agent-b, which never had it, claims to have too, after
/// `generation` commands: whole, but without the work done on agent-a.
fn claimed(generation: u64) -> (Cluster, OrbId) {
    let mut c = asleep_on_a("", "");
    let id = c.orb_id("amp-1");
    let payload = payload_file(&state_dir(&c, A), id);
    let f = std::fs::File::create(payload).unwrap();
    f.set_len(1 << 20).unwrap();
    c.kill_agent(B);
    sql(
        &c,
        B,
        &format!(
            "ATTACH '{}' AS a;
             INSERT INTO receipts SELECT * FROM a.receipts;
             INSERT INTO orbs SELECT orb_id, {generation}, 1, last_state_json, 9, NULL
                FROM a.orbs",
            db_of(&c, A).display(),
        ),
    );
    for (p, bytes) in files_of(&c, A) {
        let to = state_dir(&c, B).join("fake");
        std::fs::create_dir_all(&to).unwrap();
        std::fs::write(to.join(p.file_name().unwrap()), bytes).unwrap();
    }
    write_work(&c, A, id);
    c.start_agent(B, "");
    c.wait_connected(2);
    (c, id)
}

/// An agent cannot take an orb over by saying that it has it, however many commands it says it
/// took: the orb wakes where it is, and the claim is shown.
#[test]
fn a_claim_changes_nothing() {
    each(&[3, 1000, i64::MAX as u64], |generation| {
        let (mut c, id) = claimed(*generation);
        let what = wait_problem(&c, "orbs_elsewhere");
        assert!(what.contains("agent-b has orbs"), "{what}");
        assert_eq!(agent_of(&c), A);
        let j = locate(&c, B, false);
        assert_eq!(j.code, 4, "{}", j.stderr);
        assert!(
            j.stderr.contains("this coordinator has the orb on agent-a"),
            "{}",
            j.stderr
        );
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_eq!(running(&c, id), [A]);
        // Two would run it.
        let j = locate(&c, B, true);
        assert_eq!(j.code, 4, "{}", j.stderr);
        assert!(j.stderr.contains("amp-1 runs on agent-a"), "{}", j.stderr);
        assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
        // Silent, or away: it blocks nothing.
        c.kill_agent(B);
        c.wait_connected(1);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn without it");
        assert!(running(&c, id) == [A] && has_work(&c, A, id));
        assert!(load_orb_state(&state_dir(&c, B), id).unwrap().is_some());
    });
}

/// A new coordinator hears of the orb from both: neither is taken over, and its thread gets no
/// other one, until an operator chooses.
#[test]
fn of_two_that_have_an_orb_an_operator_chooses() {
    let (mut c, id) = claimed(1000);
    c.kill_coordinator();
    let forget = "PRAGMA foreign_keys = OFF; DELETE FROM commands; DELETE FROM reservations;
                  DELETE FROM orbs;";
    sql(&c, "coordinator", forget);
    c.start_coordinator("");
    c.wait_connected(2);
    wait_until(Duration::from_secs(20), "both to be listed", || {
        let all = problems(&c);
        let of = |a: &str| {
            let what = format!("{a} has orbs that the coordinator does not know: amp-1");
            all.iter()
                .any(|(k, w)| k == "orbs_unknown" && w.contains(&what))
        };
        of(A) && of(B)
    });
    let j = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(j.code, 0, "another orb");
    assert!(j.stderr.contains("orbd orb locate amp-1"), "{}", j.stderr);
    for (on, other) in [(A, B), (B, A)] {
        let j = locate(&c, on, false);
        assert_eq!(j.code, 4, "{}", j.stderr);
        let why = format!("{other} has it too");
        assert!(j.stderr.contains(&why), "{}", j.stderr);
        let j = c.admin(&["orb", "locate", "--all", "--on", on]);
        assert_eq!(j.code, 4, "{}", j.stderr);
        assert!(j.stdout.contains(&why), "{}", j.stdout);
    }
    assert!(c.orb_rows().is_empty());
    assert_ok(&locate(&c, A, true), "locate");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(running(&c, id), [A]);
    assert!(has_work(&c, A, id));
    let what = wait_problem(&c, "orbs_elsewhere");
    assert!(what.contains("agent-b has orbs"), "{what}");
}

/// The coordinator lost its database: one command takes over all that an agent has.
#[test]
fn all_orbs_of_an_agent_are_taken_over() {
    let mut c = asleep_on_a("", "");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn");
    let before = c.orb_rows();
    assert_eq!(before.len(), 2);
    c.kill_coordinator();
    let forget = "PRAGMA foreign_keys = OFF; DELETE FROM commands; DELETE FROM reservations;
                  DELETE FROM orbs;";
    sql(&c, "coordinator", forget);
    c.start_coordinator("");
    c.wait_connected(2);
    wait_problem(&c, "orbs_unknown");
    let all = |on: &str| c.admin(&["orb", "locate", "--all", "--on", on]);
    for a in [A, B] {
        wait_until(Duration::from_secs(20), "all of the agent's", || {
            let j = all(a);
            // At first the coordinator may not know yet whose they are.
            let early = j.code == 4 && j.stdout.contains("has not said whose orb it is");
            assert!(j.code == 0 || early, "{}{}", j.stdout, j.stderr);
            j.stdout
                .contains("has no orb that the coordinator does not know")
        });
    }
    let sorted = |mut rows: Vec<_>| {
        rows.sort();
        rows
    };
    assert_eq!(sorted(c.orb_rows()), sorted(before));
    assert!(!kinds(&c).contains(&"orbs_unknown".to_owned()));
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
}

/// Files of an orb that its agent has no record of are shown, and neither used nor deleted.
#[test]
fn files_without_a_record_stay() {
    let mut c = asleep_on_a("", "");
    let dir = state_dir(&c, A).join("orbs");
    let id = OrbId::generate();
    let left = dir.join(id.to_string()).join("disk.raw");
    std::fs::create_dir_all(left.parent().unwrap()).unwrap();
    std::fs::write(&left, WORK).unwrap();
    c.kill_agent(A);
    c.start_agent(A, "");
    c.wait_connected(2);
    let what = wait_problem(&c, "orb_files_unrecorded");
    let says = format!("agent-a has files of orbs that it has no record of: {id} (");
    assert!(what.starts_with(&says) && !what.contains("amp-1"), "{what}");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_eq!(std::fs::read(&left).unwrap(), WORK);
}

/// While the orb's agent is away, or removed, only an operator's order follows the claim. What
/// the old agent has is then what nothing explains: it is shown, and stays.
#[test]
fn a_claim_is_followed_only_by_order() {
    each(&["here", "away", "removed"], |then| {
        let (mut c, id) = claimed(1000);
        wait_problem(&c, "orbs_elsewhere");
        if *then != "here" {
            c.kill_agent(A);
            c.wait_connected(1);
            assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
        }
        if *then == "removed" {
            assert_ok(&remove(&c, A, &["--force"]), "remove");
        }
        let j = locate(&c, B, false);
        assert_eq!(j.code, 4, "[{then}] {}", j.stderr);
        assert_eq!(agent_of(&c), A);
        assert!(running(&c, id).is_empty());
        assert_ok(&locate(&c, B, true), then);
        assert_eq!(agent_of(&c), B);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), then);
        assert_eq!(running(&c, id), [B], "[{then}]");
        if *then == "removed" {
            return;
        }
        if *then == "away" {
            c.start_agent(A, "");
            c.wait_connected(2);
        }
        wait_until(Duration::from_secs(20), "what is left there", || {
            let all = problems(&c);
            all.iter()
                .any(|(k, what)| k == "orbs_elsewhere" && what.contains("agent-a has orbs"))
        });
        assert_eq!(running(&c, id), [B], "[{then}]");
        assert!(has_work(&c, A, id), "[{then}]");
        // And it is no dead end.
        assert_ok(&c.dispatch("pause", "amp-1", &[]), then);
        assert_ok(&locate(&c, A, true), then);
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), then);
        assert_eq!(running(&c, id), [A], "[{then}]");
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
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "right again");
    // One a backup explains is caught up with.
    set(&mut c, 500);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
}

/// An agent that connects while the coordinator still starts is counted.
#[test]
fn an_agent_that_connects_during_the_start_is_counted() {
    let mut c = Cluster::new(&[A], 4);
    c.start_all();
    c.kill_coordinator();
    c.start_coordinator("coordinator::agents_served=1*sleep(3000)");
    c.wait_connected(1);
}
