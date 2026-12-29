//! The operator CLI on the coordinator (`orbd status`, `orbd orb list|show`): what an
//! operator or a coding agent needs to see why an orb is stuck, as text and as JSON,
//! with stable exit codes.

mod common;
use common::*;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn json(job: &Job, what: &str) -> Value {
    assert_ok(job, what);
    serde_json::from_str(&job.stdout).unwrap_or_else(|e| panic!("{what}: {e}: {}", job.stdout))
}

fn orb<'a>(list: &'a Value, id: &str) -> &'a Value {
    list["orbs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["amp_orb_id"] == id)
        .unwrap_or_else(|| panic!("{id} not in {list}"))
}

/// An asleep orb whose agent is full cannot wake: `status`, `orb list` and `orb show`
/// say so with the numbers and what to do, and stop saying so once it woke.
#[test]
fn a_stuck_orb_is_visible_and_explained() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn 1");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause 1");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "spawn 2");
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "spawn 3");
    let refused = c.dispatch("spawn", "amp-1", &[]);
    assert_eq!(refused.code, 1, "agent-a is full: {}", refused.stderr);

    let list = json(&c.admin(&["orb", "list", "--json"]), "orb list --json");
    assert_eq!(list["orbs"].as_array().unwrap().len(), 3);
    let one = orb(&list, "amp-1");
    assert_eq!(one["state"], "asleep");
    assert_eq!(one["thread_id"], "T-1");
    assert_eq!(one["agent_id"], "agent-a");
    assert_eq!(one["orb_type"], OFFERING);
    assert_eq!(
        (one["arch"].as_str(), one["runtime"].as_str()),
        (Some("amd64"), Some("fake"))
    );
    assert_eq!(one["memory_bytes"], 2u64 << 30);
    assert_eq!(one["failures_since_success"], 1);
    assert_eq!(one["failures"][0]["action"], "spawn");
    assert_eq!(one["failures"][0]["code"], "insufficient_memory");
    assert!(one["failures"][0]["operation_id"].is_null(), "{one}");
    let blocker = &one["wake_blockers"][0];
    assert_eq!(blocker["code"], "insufficient_memory");
    let msg = blocker["message"].as_str().unwrap();
    assert!(
        msg.starts_with("memory: needs 2.0 GiB, 0.0 GiB free of 4.0 GiB"),
        "{msg}"
    );
    let two = orb(&list, "amp-2");
    assert_eq!(two["state"], "running");
    assert_eq!(two["wake_blockers"].as_array().unwrap().len(), 0);
    assert_eq!(two["failures_since_success"], 0);
    assert!(two["last_active_unix_ms"].as_u64().unwrap() > 0);

    let text = c.admin(&["orb", "list"]);
    assert_ok(&text, "orb list");
    let lines: Vec<&str> = text.stdout.lines().collect();
    assert!(lines[0].starts_with("ORB    STATE"), "{}", text.stdout);
    assert!(
        lines[1].starts_with("amp-1  asleep") && lines[1].ends_with("can't wake: memory, vCPUs"),
        "{}",
        text.stdout
    );

    let problems = json(
        &c.admin(&["orb", "list", "--problems", "--json"]),
        "--problems",
    );
    let ids: Vec<&str> = problems["orbs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["amp_orb_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["amp-1"]);
    let running = json(
        &c.admin(&[
            "orb", "list", "--state", "running", "--agent", "agent-a", "--json",
        ]),
        "--state running",
    );
    assert_eq!(running["orbs"].as_array().unwrap().len(), 2);

    let show = c.admin(&["orb", "show", "amp-1"]);
    assert_ok(&show, "orb show");
    for want in [
        "thread      T-1",
        "wake check  would be refused: memory: needs 2.0 GiB",
        "failing     1 spawn failures since its last successful spawn:",
        "COMMANDS (latest first)",
        "AMP REQUESTS",
        "spawn failed: InsufficientMemory",
        "NEXT",
        // Without a store it cannot be moved.
        "which is full. Make room there: ",
    ] {
        assert!(
            show.stdout.contains(want),
            "{want:?} missing:\n{}",
            show.stdout
        );
    }
    // By thread id, as JSON.
    let one = json(&c.admin(&["orb", "show", "T-1", "--json"]), "orb show T-1");
    assert_eq!(one["amp_orb_id"], "amp-1");
    let actions: Vec<&str> = one["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["pause", "spawn"], "latest first");
    assert_eq!(one["commands"][0]["result"], "paused (memory checkpoint)");
    assert_eq!(one["requests"][0]["result"], "failed");
    assert!(!one["hints"].as_array().unwrap().is_empty());

    // Errors: exit code by kind; JSON on stderr with --json.
    let ambiguous = c.admin(&["orb", "show", "amp-"]);
    assert_eq!(ambiguous.code, 2, "{}", ambiguous.stderr);
    assert!(
        ambiguous.stderr.contains("names no orb"),
        "{}",
        ambiguous.stderr
    );
    let missing = c.admin(&["orb", "show", "amp-9", "--json"]);
    assert_eq!(missing.code, 3, "{}", missing.stderr);
    let err: Value = serde_json::from_str(missing.stderr.trim()).unwrap();
    assert_eq!(err["error"]["kind"], "not_found");
    assert_eq!(err["error"]["exit_code"], 3);
    let empty = c.admin(&["orb", "show", "T-"]);
    assert_eq!(
        empty.code, 2,
        "a bare prefix names no orb: {}",
        empty.stderr
    );
    // --json goes after the command; elsewhere it is a usage error, as JSON.
    let misplaced = c.admin(&["--json", "status"]);
    assert_eq!(misplaced.code, 2, "{}", misplaced.stderr);
    let err: Value = serde_json::from_str(misplaced.stderr.trim()).unwrap();
    assert_eq!(err["error"]["kind"], "usage");
    let in_use = c.admin(&["orb", "delete", "amp-2", "--min-asleep-mins", "0"]);
    assert_eq!(
        in_use.code, 4,
        "a running orb is refused: {}",
        in_use.stderr
    );
    assert!(in_use.stderr.contains("hint: "), "{}", in_use.stderr);

    let status = json(&c.admin(&["status", "--json"]), "status --json");
    assert_eq!(status["healthy"], false);
    assert_eq!(status["orb_counts"]["running"], 2);
    assert_eq!(status["orb_counts"]["asleep"], 1);
    let agent = &status["agents"][0];
    assert_eq!(
        (agent["agent_id"].as_str(), agent["state"].as_str()),
        (Some("agent-a"), Some("connected"))
    );
    assert_eq!(agent["memory_booked_bytes"], 4u64 << 30);
    let kinds: Vec<(&str, &Value)> = status["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["kind"].as_str().unwrap(), &p["amp_orb_ids"]))
        .collect();
    assert_eq!(kinds[0].0, "orb_cannot_wake", "{kinds:?}");
    assert_eq!(kinds[0].1, &serde_json::json!(["amp-1"]));
    assert_eq!(status["problems"][0]["agent_id"], "agent-a");
    let check = c.admin(&["status", "--check"]);
    assert_eq!(check.code, 6, "{}", check.stderr);
    assert!(
        check.stdout.contains("PROBLEMS") && check.stdout.contains("amp-1 cannot wake on agent-a"),
        "{}",
        check.stdout
    );
    let agents = json(&c.admin(&["agent", "list", "--json"]), "agent list --json");
    assert_eq!(agents["agents"][0]["running_orbs"], 2);

    // Room made (pausing by thread id, as an operator would): it wakes, and nothing is
    // wrong any more.
    let paused = json(
        &c.admin(&["orb", "pause", "T-2", "--json"]),
        "orb pause T-2",
    );
    assert_eq!(paused["result"], "paused");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake 1");
    let status = json(&c.admin(&["status", "--json"]), "status after wake");
    assert_eq!(status["healthy"], true, "{status}");
    let list = json(&c.admin(&["orb", "list", "--json"]), "orb list after wake");
    assert_eq!(orb(&list, "amp-1")["failures_since_success"], 0);
    assert_ok(&c.admin(&["status", "--check"]), "status --check");
}

/// A disconnected agent is an error in `status`, and its orbs say why they cannot wake.
#[test]
fn a_disconnected_agent_is_reported() {
    let mut c = Cluster::new(&["agent-a"], 2);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.kill_agent("agent-a");
    wait_until(
        std::time::Duration::from_secs(10),
        "agent marked disconnected",
        || {
            let s = c.admin(&["status", "--json"]);
            s.stdout.contains("agent_disconnected")
        },
    );
    let one = json(&c.admin(&["orb", "show", "amp-1", "--json"]), "orb show");
    let blocker = &one["wake_blockers"][0];
    assert_eq!(blocker["code"], "backend_unavailable");
    let msg = blocker["message"].as_str().unwrap();
    assert!(msg.starts_with("agent-a is unavailable"), "{msg}");
}

const API_TOKEN: &str = "amp-api-test-token";

/// Answers one `GET /api/v2/threads/<id>/metadata`: thread ids starting `T-a` are
/// archived, `T-b` are not, `T-c` make Amp fail, and any other is not found.
fn answer_metadata(conn: &mut TcpStream, asked: &Mutex<Vec<String>>) {
    let mut lines = BufReader::new(conn.try_clone().unwrap()).lines();
    let request = lines.next().unwrap().unwrap();
    let headers: Vec<String> = lines
        .map(Result::unwrap)
        .take_while(|l| !l.is_empty())
        .collect();
    let authorized = headers.iter().any(|h| {
        h.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("authorization") && v.trim() == format!("Bearer {API_TOKEN}")
        })
    });
    let thread = request
        .strip_prefix("GET /api/v2/threads/")
        .and_then(|r| r.strip_suffix("/metadata HTTP/1.1"))
        .unwrap_or_else(|| panic!("unexpected request {request:?}"));
    asked.lock().unwrap().push(thread.to_owned());
    let (status, body) = match thread.as_bytes()[2] {
        _ if !authorized => (401, "{}"),
        b'a' => (200, r#"{"id":"T","archived":true}"#),
        b'b' => (200, r#"{"id":"T","archived":false}"#),
        b'c' => (500, "{}"),
        _ => (404, "{}"),
    };
    let _ = write!(
        conn,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

/// With a token for Amp's API the coordinator shows which sleeping orbs' threads are
/// archived, and only for those Amp answered; it forgets once the orb is woken, and
/// deletes nothing. Without one, `--archived` is refused rather than empty.
#[test]
fn orbs_of_archived_threads_are_marked() {
    let id = |first: char| format!("amp-{first}1a206eb-5d0f-72f0-9616-b74d438e2fa5");
    let (archived, open, broken, hidden, busy) = (id('a'), id('b'), id('c'), id('d'), id('e'));
    let mut c = Cluster::new(&["agent-a"], 8);
    c.start_all();
    for orb in [&broken, &archived, &open, &hidden, &busy] {
        assert_ok(&c.dispatch("spawn", orb, &[]), "spawn");
    }
    for orb in [&broken, &archived, &open, &hidden] {
        assert_ok(&c.dispatch("pause", orb, &[]), "pause");
    }
    let refused = c.admin(&["orb", "list", "--archived"]);
    assert_eq!(refused.code, 2, "{}", refused.stderr);
    assert!(refused.stderr.contains("amp_api_token_file"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            answer_metadata(&mut conn, &log);
        }
    });
    c.kill_coordinator();
    let token = c.root().join("amp-api-token");
    std::fs::write(&token, format!("{API_TOKEN}\n")).unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    assert!(!yaml.contains("amp_url:"), "{yaml}");
    std::fs::write(
        &path,
        format!(
            "amp_url: {url}\namp_api_token_file: {}\n{yaml}",
            token.display()
        ),
    )
    .unwrap();
    c.start_coordinator("");
    c.wait_connected(1);

    let ids = |c: &Cluster, args: &[&str]| -> Vec<String> {
        let list = json(&c.admin(args), "orb list");
        let orbs = list["orbs"].as_array().unwrap();
        orbs.iter()
            .map(|o| o["amp_orb_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let by_archived = ["orb", "list", "--archived", "--json"];
    wait_until(Duration::from_secs(20), "the last thread checked", || {
        asked.lock().unwrap().len() == 4
    });
    wait_until(Duration::from_secs(5), "the archived thread", || {
        ids(&c, &by_archived) == [archived.clone()]
    });
    let list = json(&c.admin(&["orb", "list", "--json"]), "orb list --json");
    assert_eq!(orb(&list, &archived)["thread_archived"], true);
    assert_eq!(orb(&list, &open)["thread_archived"], false);
    for unknown in [&broken, &hidden, &busy] {
        assert!(orb(&list, unknown)["thread_archived"].is_null(), "{list}");
    }
    let threads: Vec<String> = [&broken, &archived, &open, &hidden]
        .iter()
        .map(|o| o.replacen("amp-", "T-", 1))
        .collect();
    assert_eq!(
        *asked.lock().unwrap(),
        threads,
        "only sleeping orbs' threads"
    );

    // One thread failed and one is hidden: neither reads as "not archived".
    let text = c.admin(&["orb", "list", "--archived"]).stdout;
    assert!(text.contains("not known for 2 other asleep orbs"), "{text}");
    assert!(text.contains("the last check failed: T-c1a206eb"), "{text}");
    let text = c.admin(&["orb", "list"]).stdout;
    let line = text.lines().find(|l| l.starts_with(&archived)).unwrap();
    assert!(line.ends_with("thread archived"), "{text}");
    let show = c.admin(&["orb", "show", &archived]).stdout;
    assert!(show.contains("(archived)"), "{show}");
    assert!(
        show.contains(&format!("`orbd orb delete {archived}`")),
        "{show}"
    );
    let status = json(&c.admin(&["status", "--json"]), "status --json");
    let problem = status["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["kind"] == "orbs_archived")
        .unwrap_or_else(|| panic!("{status}"));
    assert_eq!(problem["severity"], "info");
    let problems = status["problems"].as_array().unwrap();
    assert!(
        problems
            .iter()
            .any(|p| p["kind"] == "thread_checks_failing"),
        "{status}"
    );
    assert_eq!(problem["amp_orb_ids"], serde_json::json!([archived]));

    // Used again: what Amp said before the wake no longer counts, even once asleep.
    assert_ok(&c.dispatch("spawn", &archived, &[]), "wake");
    assert!(ids(&c, &by_archived).is_empty());
    assert_ok(&c.dispatch("pause", &archived, &[]), "pause again");
    assert!(ids(&c, &by_archived).is_empty());
    assert_eq!(ids(&c, &["orb", "list", "--json"]).len(), 5, "none deleted");
    assert!(!c.logs().contains(API_TOKEN));
}
