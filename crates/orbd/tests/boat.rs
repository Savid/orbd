//! Boat backend through real processes: a coordinator with `runtime: boat` against a
//! fake Boat API, jobs run through `orbd dispatch`.

mod common;
#[path = "../../orbd-store/tests/s3/mod.rs"]
mod s3;
use common::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const API_KEY: &str = "boat_test-key";

#[derive(Default)]
struct Sandbox {
    state: String,
    create_body: Value,
    /// Boat deleted its disk after a long stop: what `GET` says, unless `hidden`.
    expired: bool,
    /// Only a resume tells that it expired.
    hidden: bool,
    /// Boat goes on trying a stop that it had to refuse.
    stop_pending: bool,
    machine: Machine,
    /// The account that made it.
    account: u32,
}

/// What the bootstrap script meets in a sandbox, in a directory: `run/` and `etc/`, the active
/// `units/`, and the credentials (`creds`) that amp-headless runs with. `late`: how many more
/// looks until Boat starts the enabled amp-headless.
struct Machine(tempfile::TempDir);

const HEADLESS: &str = "amp-headless.service";

impl Default for Machine {
    fn default() -> Self {
        let m = Self(tempfile::tempdir().unwrap());
        for dir in ["run", "etc", "units", "bin"] {
            std::fs::create_dir(m.path(dir)).unwrap();
        }
        let tools = [
            ("sudo", r#"shift; exec "$@""#),
            ("sleep", "exec /bin/sleep 0.02"),
            ("flock", ""),
            ("journalctl", "echo the journal"),
            (
                "systemctl",
                r#"unit=${*: -1}
state() { [ -e "$M/units/$unit" ] && echo active || echo inactive; }
case "$1" in
stop) rm -f "$M/units/$unit" ;;
is-enabled) [ -e "$M/enabled" ] ;;
show) echo 0 ;;
is-active)
  if [ "$unit" = amp-headless.service ] && [ -e "$M/late" ]; then
    left=$(cat "$M/late")
    if [ "$left" = 0 ]; then rm "$M/late"; touch "$M/units/$unit"; else echo $((left - 1)) >"$M/late"; fi
  fi
  [ "$2" = --quiet ] || state
  [ "$(state)" = active ]
  ;;
esac"#,
            ),
            // `amp orb bootstrap` leaves a running amp-headless alone, and else starts it.
            (
                "systemd-run",
                r#"for a; do case "$a" in --unit=*) unit=${a#--unit=} ;; esac; done
[ ! -e "$M/units/$unit" ] || exit 1
touch "$M/units/$unit"
if [ -e "$M/late" ]; then rm "$M/late"; touch "$M/units/amp-headless.service"; fi
if [ ! -e "$M/units/amp-headless.service" ]; then
  cp "$M/env" "$M/creds"
  touch "$M/units/amp-headless.service" "$M/enabled"
fi"#,
            ),
        ];
        for (name, script) in tools {
            use std::os::unix::fs::PermissionsExt;
            let tool = m.path("bin").join(name);
            std::fs::write(&tool, format!("#!/bin/bash\n{script}\n")).unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        m
    }
}

impl Machine {
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.path().join(name)
    }

    /// A new machine with the same disk: Boat starts the enabled services after a while.
    fn reboot(&self) {
        for dir in ["run", "units"] {
            std::fs::remove_dir_all(self.path(dir)).unwrap();
            std::fs::create_dir(self.path(dir)).unwrap();
        }
        if self.path("enabled").exists() {
            std::fs::write(self.path("late"), "3").unwrap();
        }
    }

    /// Runs the bootstrap script: exit code and output. It is written for Boat's Linux machine,
    /// so elsewhere only what comes of it is put in place.
    fn run(&self, script: &str) -> (Option<i32>, String) {
        if !cfg!(target_os = "linux") {
            let booted = self.path("run/orbd-booted");
            let boot = ["new boot\n", "same boot\n"][usize::from(booted.exists())];
            std::fs::write(booted, "").unwrap();
            for unit in ["orbd-amp-bootstrap.service", HEADLESS] {
                std::fs::write(self.path("units").join(unit), "").unwrap();
            }
            std::fs::copy(self.path("env"), self.path("creds")).unwrap();
            return (Some(0), boot.into());
        }
        let dir = self.0.path().display();
        let script = script
            .replace("/run/", &format!("{dir}/run/"))
            .replace("/etc/", &format!("{dir}/etc/"));
        let path = std::env::var("PATH").unwrap();
        let out = std::process::Command::new("bash")
            .args(["-c", &script])
            .env("PATH", format!("{dir}/bin:{path}"))
            .env("M", self.0.path())
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    }

    fn bootstrapped(&self) -> bool {
        self.path("units/orbd-amp-bootstrap.service").exists()
    }

    /// amp-headless runs with the credentials that were written last.
    fn is_current(&self) -> bool {
        let read = |p: &Path| std::fs::read_to_string(p).unwrap();
        self.path("units").join(HEADLESS).exists()
            && read(&self.path("creds")) == read(&self.path("env"))
    }
}

#[derive(Default)]
struct FakeBoat {
    sandboxes: BTreeMap<String, Sandbox>,
    /// Idempotency key -> sandbox id.
    keys: BTreeMap<String, String>,
    /// Every request: "METHOD /path".
    calls: Vec<String>,
    /// (sandbox, path, content) of every file write.
    files: Vec<(String, String, String)>,
    /// (sandbox, command) of every command.
    commands: Vec<(String, String)>,
    /// Close the connection instead of answering the next create, or the next start of the
    /// bootstrap (it still happens).
    lose_next_create_response: bool,
    lose_next_bootstrap_response: bool,
    /// Refuse every create and resume, of `refuse_size` only if set: status and code.
    refuse_starts: Option<(u16, &'static str)>,
    refuse_size: Option<&'static str>,
    /// Another key than the coordinator's is the valid one.
    key_revoked: bool,
    /// Close every connection unanswered.
    down: bool,
    /// The next sandbox gets no machine, or fails to start.
    cancel_next_create: bool,
    fail_next_create: bool,
    /// Creates take this long, whoever still waits for them.
    slow_create: Duration,
    /// Sandboxes are said not to exist, though they do.
    hide: bool,
    hide_only: Option<String>,
    /// Reads of this sandbox take so long.
    slow_get: Option<(String, Duration)>,
    /// Resumes are answered 500.
    fail_resumes: bool,
    /// Stops are accepted, but the disk cannot be saved yet: the sandbox runs on.
    refuse_stops: bool,
    /// So many stops are answered 502.
    lose_stops: u32,
    /// A resume gives back the same machine with its programs running, as within minutes
    /// of the stop.
    quick_resume: bool,
    /// The key's account. It sees no sandboxes of others: they do not exist.
    account: u32,
    /// Deletes are answered 409.
    refuse_deletes: bool,
    /// The key lacks `account.read`: `/me` is answered 403.
    hide_me: bool,
}

fn respond(s: &mut TcpStream, status: u16, body: Value) {
    let body = body.to_string();
    let _ = write!(
        s,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

/// Boat's error envelope (<https://docs.boat.dev/api/v1>).
fn error(status: u16, code: &str) -> Value {
    json!({ "ok": false, "type": "sandbox.error", "status": status, "code": code,
            "message": code, "error": { "code": code, "message": code, "status": status,
            "details": {} }, "requestId": "req_1" })
}

fn refuse(conn: &mut TcpStream, status: u16, code: &str) {
    let mut body = error(status, code);
    if code == "rate_limited" {
        body["retryAfterSeconds"] = json!(3600);
        body["message"] = json!("You used your 200 starts for the last 24 hours");
    }
    respond(conn, status, body);
}

fn sandbox_json(id: &str, sb: &Sandbox) -> Value {
    if sb.state == "cancelled" {
        return json!({ "id": id, "state": "cancelled", "error": "no machine" });
    }
    let expired = (sb.expired && !sb.hidden).then_some("2026-01-01T00:00:00Z");
    let error = (sb.state == "error").then_some("lost contact with the machine");
    json!({ "id": id, "name": id, "state": sb.state, "error": error,
            "dataExpiredAt": expired, "createdById": format!("acc_{}", sb.account),
            "labels": sb.create_body["labels"] })
}

impl FakeBoat {
    /// Serves the fake API on a free port; returns its base URL.
    fn start() -> (Arc<Mutex<FakeBoat>>, String) {
        let fake = Arc::new(Mutex::new(FakeBoat::default()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/api/v1", listener.local_addr().unwrap());
        let f = fake.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let f = f.clone();
                std::thread::spawn(move || handle(&f, conn));
            }
        });
        (fake, url)
    }

    fn count(&self, call: &str) -> usize {
        self.calls.iter().filter(|c| c.ends_with(call)).count()
    }

    fn creates(&self) -> usize {
        self.count("POST /sandboxes")
    }

    fn only(&mut self) -> &mut Sandbox {
        assert_eq!(self.sandboxes.len(), 1);
        self.sandboxes.values_mut().next().unwrap()
    }

    /// The sandbox of an Amp orb.
    fn of(&mut self, amp_orb: &str) -> &mut Sandbox {
        self.sandboxes
            .values_mut()
            .find(|sb| sb.create_body["labels"]["amp-orb"] == amp_orb)
            .unwrap()
    }
}

fn handle(fake: &Mutex<FakeBoat>, mut conn: TcpStream) {
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let (method, target) = (
        parts.next().unwrap_or("").to_owned(),
        parts.next().unwrap_or("").to_owned(),
    );
    let mut headers = BTreeMap::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        if h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let path = path.strip_prefix("/api/v1").unwrap_or(path).to_owned();
    let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let mut f = fake.lock().unwrap();
    if f.down {
        return;
    }
    let bearer = format!("Bearer {API_KEY}");
    if f.key_revoked || headers.get("authorization") != Some(&bearer) {
        return refuse(&mut conn, 401, "unauthorized");
    }
    f.calls.push(format!("{method} {path}"));
    let size = match seg.as_slice() {
        ["sandboxes"] => body["type"].clone(),
        ["sandboxes", id, ..] => f
            .sandboxes
            .get(*id)
            .map_or(Value::Null, |sb| sb.create_body["type"].clone()),
        _ => Value::Null,
    };
    let refused = f
        .refuse_starts
        .filter(|_| f.refuse_size.is_none_or(|s| size == s));
    let account = f.account;
    let theirs = |id: &str| f.sandboxes.get(id).is_some_and(|sb| sb.account != account);
    match (method.as_str(), seg.as_slice()) {
        ("GET", ["me"]) if f.hide_me => refuse(&mut conn, 403, "api_key_action_forbidden"),
        ("GET", ["me"]) => {
            let id = format!("acc_{account}");
            respond(&mut conn, 200, json!({ "ok": true, "user": { "id": id } }));
        }
        (_, ["sandboxes", id, ..]) if theirs(id) => refuse(&mut conn, 404, "not_found"),
        ("DELETE", ["sandboxes", _]) if f.refuse_deletes => refuse(&mut conn, 409, "conflict"),
        ("POST", ["sandboxes"] | ["sandboxes", _, "resume"]) if refused.is_some() => {
            let (status, code) = refused.unwrap();
            refuse(&mut conn, status, code);
        }
        ("POST", ["sandboxes"]) => {
            let key = headers.get("idempotency-key").cloned().unwrap_or_default();
            assert!(!key.is_empty(), "create without an idempotency key");
            if !f.slow_create.is_zero() {
                let wait = f.slow_create;
                drop(f);
                std::thread::sleep(wait);
                f = fake.lock().unwrap();
            }
            assert_eq!(body["requireDiskRetention"], true);
            let id = match f.keys.get(&key) {
                Some(id) => id.clone(),
                None => {
                    let id = format!("bx_{:08}", f.keys.len() + 2);
                    let state = if std::mem::take(&mut f.cancel_next_create) {
                        "cancelled"
                    } else if std::mem::take(&mut f.fail_next_create) {
                        "error"
                    } else {
                        "provisioning"
                    };
                    f.sandboxes.insert(
                        id.clone(),
                        Sandbox {
                            state: state.into(),
                            create_body: body,
                            account,
                            ..Sandbox::default()
                        },
                    );
                    f.keys.insert(key, id.clone());
                    id
                }
            };
            if std::mem::take(&mut f.lose_next_create_response) {
                return; // connection closes unanswered
            }
            let sb = sandbox_json(&id, &f.sandboxes[&id]);
            respond(&mut conn, 202, json!({ "ok": true, "sandbox": sb }));
        }
        ("GET", ["sandboxes"]) => {
            let want: Vec<(String, String)> = query
                .split('&')
                .filter_map(|kv| kv.strip_prefix("label="))
                .map(|l| {
                    let l = l.replace("%3D", "=").replace("%3d", "=");
                    let (k, v) = l.split_once('=').unwrap();
                    (k.to_owned(), v.to_owned())
                })
                .collect();
            let list: Vec<Value> = f
                .sandboxes
                .iter()
                .filter(|(_, sb)| {
                    sb.account == account
                        && want
                            .iter()
                            .all(|(k, v)| sb.create_body["labels"][k].as_str() == Some(v.as_str()))
                })
                .map(|(id, sb)| sandbox_json(id, sb))
                .collect();
            respond(
                &mut conn,
                200,
                json!({ "ok": true, "sandboxes": list, "pageInfo": { "hasMore": false } }),
            );
        }
        ("GET" | "DELETE", ["sandboxes", _]) | ("POST", ["sandboxes", _, "stop"]) if f.hide => {
            refuse(&mut conn, 404, "not_found")
        }
        ("GET", ["sandboxes", id]) if f.hide_only.as_deref() == Some(*id) => {
            refuse(&mut conn, 404, "not_found")
        }
        ("POST", ["sandboxes", _, "resume"]) if f.fail_resumes => {
            refuse(&mut conn, 500, "http_500")
        }
        ("GET", ["sandboxes", id]) => {
            if let Some((_, d)) = f.slow_get.clone().filter(|(slow, _)| slow == id) {
                drop(f);
                std::thread::sleep(d);
                f = fake.lock().unwrap();
            }
            let saves = !f.refuse_stops;
            let Some(sb) = f.sandboxes.get_mut(*id) else {
                return refuse(&mut conn, 404, "not_found");
            };
            let shown = sandbox_json(id, sb);
            // Each state in progress is seen once, then completes.
            sb.state = match sb.state.as_str() {
                "provisioning" => "ready".into(),
                "ready" if sb.stop_pending && saves => "archiving".into(),
                "archiving" => "archived".into(),
                // Said once; then Boat no longer knows it.
                "cancelled" => {
                    f.sandboxes.remove(*id);
                    return respond(&mut conn, 200, json!({ "ok": true, "sandbox": shown }));
                }
                s => s.into(),
            };
            respond(&mut conn, 200, json!({ "ok": true, "sandbox": shown }));
        }
        ("POST", ["sandboxes", id, "stop"]) => {
            assert_eq!(body, json!({ "exact": true, "requireDiskRetention": true }));
            if f.lose_stops > 0 {
                f.lose_stops -= 1;
                return refuse(&mut conn, 502, "");
            }
            let saves = !f.refuse_stops;
            let Some(sb) = f.sandboxes.get_mut(*id) else {
                return refuse(&mut conn, 404, "not_found");
            };
            if sb.state == "archived" {
                return respond(&mut conn, 200, json!({ "ok": true, "id": id }));
            }
            match saves {
                true => sb.state = "archiving".into(),
                false => sb.stop_pending = true,
            }
            respond(&mut conn, 202, json!({ "ok": true, "id": id }));
        }
        ("POST", ["sandboxes", id, "resume"]) => {
            let quick = f.quick_resume;
            let Some(sb) = f.sandboxes.get_mut(*id) else {
                return refuse(&mut conn, 404, "not_found");
            };
            if sb.expired {
                return refuse(&mut conn, 409, "snapshot_data_expired");
            }
            sb.stop_pending = false;
            if sb.state != "ready" {
                assert!(matches!(sb.state.as_str(), "archived" | "error"));
                if !quick {
                    sb.machine.reboot();
                }
                sb.state = "provisioning".into();
            }
            respond(&mut conn, 202, json!({ "ok": true, "id": id }));
        }
        ("POST", ["sandboxes", id, "commands"]) => {
            let Some(sb) = f.sandboxes.get_mut(*id) else {
                return refuse(&mut conn, 404, "not_found");
            };
            if sb.state != "ready" {
                return refuse(&mut conn, 409, "machine_not_running");
            }
            let cmd = body["command"].as_str().unwrap().to_owned();
            let starts = cmd.contains("amp orb bootstrap");
            let (code, stdout) = match starts {
                false => (Some(0), "0.0.1 (fake)\n".into()),
                true => sb.machine.run(&cmd),
            };
            f.commands.push((id.to_string(), cmd));
            if starts && std::mem::take(&mut f.lose_next_bootstrap_response) {
                return;
            }
            respond(
                &mut conn,
                200,
                json!({ "ok": true, "exitCode": code, "stdout": stdout, "stderr": "",
                        "timedOut": false }),
            );
        }
        ("PUT", ["sandboxes", id, "files"]) => {
            use base64::Engine;
            let content = base64::engine::general_purpose::STANDARD
                .decode(body["content"].as_str().unwrap())
                .unwrap();
            let entry = (
                id.to_string(),
                body["path"].as_str().unwrap().to_owned(),
                String::from_utf8(content).unwrap(),
            );
            if let Some(sb) = f.sandboxes.get(*id) {
                std::fs::write(sb.machine.path("env"), &entry.2).unwrap();
            }
            f.files.push(entry);
            respond(&mut conn, 200, json!({ "ok": true }));
        }
        ("DELETE", ["sandboxes", id]) => {
            assert_eq!(
                headers.get("x-ascii-confirm-delete").map(String::as_str),
                Some(*id)
            );
            if f.sandboxes.remove(*id).is_none() {
                return refuse(&mut conn, 404, "not_found");
            }
            respond(&mut conn, 202, json!({ "ok": true }));
        }
        _ => refuse(&mut conn, 404, "not_found"),
    }
}

/// A cluster with no agents whose only offering runs on the fake Boat at `url`.
fn boat_cluster(url: &str) -> Cluster {
    let mut c = Cluster::new(&[], 0);
    let key = c.root().join("boat-key");
    std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    let head = yaml.split("offerings:").next().unwrap();
    std::fs::write(
        &path,
        format!(
            "{head}boat:\n  api_key_file: {}\n  capacity: {{ vcpus: 4, memory_mib: 8192 }}\n  \
             auto_stop_secs: 7200\n  api_url: {url}\n\
             offerings:\n  - id: boat-2vcpu-4gb\n    runtime: boat\n    \
             resources: {{ vcpus: 2, memory_mib: 4096, disk_gib: 51 }}\n",
            key.display()
        ),
    )
    .unwrap();
    c.offering = "boat-2vcpu-4gb".into();
    c
}

/// Spawn (create, with its response lost once) → spawn again → pause → spawn
/// (resume) → delete, and the orb token reaches the sandbox only in its env file.
#[test]
fn boat_orb_lifecycle() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().lose_next_create_response = true;

    let first = c.dispatch("spawn", "amp-boat-1", &[]);
    assert_ok(&first, "first spawn");
    assert!(
        first.stdout.contains("creating a small Boat sandbox"),
        "no setup log:\n{}",
        first.stdout
    );
    {
        let f = fake.lock().unwrap();
        assert_eq!(
            f.sandboxes.len(),
            1,
            "a lost create response made a second sandbox"
        );
        let (id, sb) = f.sandboxes.iter().next().unwrap();
        assert_eq!(sb.state, "ready");
        let b = &sb.create_body;
        assert_eq!(b["type"], "small");
        assert_eq!(b["noEnv"], true);
        assert_eq!(b["ttlSeconds"], 7200);
        assert_eq!(b["labels"]["amp-orb"], "amp-boat-1");
        let env: Vec<_> = f.files.iter().filter(|(s, _, _)| s == id).collect();
        assert_eq!(env.len(), 1);
        assert_eq!(env[0].1, "/home/user/.config/amp/orbd-bootstrap.env");
        assert!(env[0].2.contains(&format!("ORB_TOKEN=\"{TOKEN}\"")));
        assert!(sb.machine.bootstrapped());
    }

    assert_ok(
        &c.dispatch("spawn", "amp-boat-1", &[]),
        "spawn of a running orb",
    );
    assert_ok(&c.dispatch("pause", "amp-boat-1", &[]), "pause");
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.sandboxes.values().next().unwrap().state, "archived");
        assert_eq!(f.calls.iter().filter(|c| c.ends_with("/stop")).count(), 1);
    }

    assert_ok(&c.dispatch("spawn", "amp-boat-1", &[]), "spawn after pause");
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.sandboxes.len(), 1);
        assert_eq!(f.sandboxes.values().next().unwrap().state, "ready");
        // The spawn of the running orb was one too: it ends a stop that Boat may still try.
        assert_eq!(f.count("/resume"), 2);
        assert_eq!(
            f.calls.iter().filter(|c| *c == "POST /sandboxes").count(),
            2
        );
        assert!(f.sandboxes.values().next().unwrap().machine.is_current());
    }

    assert_ok(&c.dispatch("delete", "amp-boat-1", &[]), "delete");
    let f = fake.lock().unwrap();
    assert!(f.sandboxes.is_empty());
    for (_, cmd) in &f.commands {
        assert!(!cmd.contains(TOKEN), "orb token in a command line");
    }
    assert!(!c.logs().contains(TOKEN), "orb token in a log");
}

/// An agent with room for one orb, and the offering spills to Boat: the second new orb
/// goes to Boat, and wakes there again after a pause even once the agent has room.
#[test]
fn new_orbs_spill_to_boat_only_when_the_agents_are_full() {
    let (fake, url) = FakeBoat::start();
    let mut c = Cluster::new(&["agent-a"], 1);
    let key = c.root().join("boat-key");
    std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    let offering = c.offering.clone();
    let head = yaml.split("offerings:").next().unwrap();
    std::fs::write(
        &path,
        format!(
            "{head}boat:\n  api_key_file: {}\n  capacity: {{ vcpus: 4, memory_mib: 8192 }}\n  \
             auto_stop_secs: 7200\n  api_url: {url}\n\
             offerings:\n  - id: {offering}\n    runtime: fake\n    \
             resources: {{ vcpus: 2, memory_mib: 2048, disk_gib: 4 }}\n    \
             spill_to: [boat-2vcpu-4gb]\n  - id: boat-2vcpu-4gb\n    runtime: boat\n    \
             resources: {{ vcpus: 2, memory_mib: 4096, disk_gib: 51 }}\n",
            key.display()
        ),
    )
    .unwrap();
    c.start_all();

    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "first spawn");
    assert_eq!(
        c.fake_orbs("agent-a").len(),
        1,
        "the first orb is on the agent"
    );
    assert!(fake.lock().unwrap().sandboxes.is_empty());

    let second = c.dispatch("spawn", "amp-2", &[]);
    assert_ok(&second, "second spawn");
    assert!(
        second.stdout.contains("creating a small Boat sandbox"),
        "the second orb did not spill:\n{}{}",
        second.stdout,
        second.stderr
    );
    assert_eq!(c.fake_orbs("agent-a").len(), 1);
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);

    // Room on the agent again; the spilled orb still lives on Boat.
    assert_ok(
        &c.dispatch("delete", "amp-1", &[]),
        "delete the agent's orb",
    );
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause the spilled orb");
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "wake the spilled orb");
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.sandboxes.values().next().unwrap().state, "ready");
        assert_eq!(f.calls.iter().filter(|c| c.ends_with("/resume")).count(), 1);
    }
    assert!(
        c.fake_orbs("agent-a").iter().all(|o| !o.running),
        "the spilled orb woke on the agent"
    );
    assert_ok(
        &c.dispatch("delete", "amp-2", &[]),
        "delete the spilled orb",
    );
    assert!(fake.lock().unwrap().sandboxes.is_empty());

    // The agent leaves for another pool: the type is not without a host.
    c.terminate_agent("agent-a", std::time::Duration::from_secs(30));
    c.pools.insert("agent-a".into(), "spot".into());
    c.start_agent("agent-a", "");
    c.wait_connected(1);
    let status = c.admin(&["status", "--json"]).stdout;
    assert!(
        status.contains("pool_unused") && !status.contains("no_agent_for_type"),
        "{status}"
    );
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "third spawn");
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);
}

/// Orbs on Boat stay there, and a backup store changes nothing for them: it gets nothing of
/// them, nobody is told that something is missing, and they wake on Boat or not at all.
#[test]
fn a_store_changes_nothing_for_boat_orbs() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let store = rt.block_on(s3::S3::start());
    let (fake, url) = FakeBoat::start();
    let mut c = Cluster::new(&["agent-a"], 4);
    let (key, secret) = (c.root().join("boat-key"), c.root().join("s3-secret"));
    std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
    std::fs::write(&secret, "secret").unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        format!(
            "{}\n  - id: boat-2vcpu-4gb\n    runtime: boat\n    \
             resources: {{ vcpus: 2, memory_mib: 4096, disk_gib: 51 }}\n\
             boat:\n  api_key_file: {}\n  capacity: {{ vcpus: 4, memory_mib: 8192 }}\n  \
             auto_stop_secs: 7200\n  api_url: {url}\n\
             backup:\n  endpoint: {}\n  bucket: bucket\n  region: us-east-1\n  \
             access_key_id: id\n  secret_access_key_file: {}\n  after_secs: 1\n",
            yaml.trim_end(),
            key.display(),
            store.url,
            secret.display(),
        ),
    )
    .unwrap();
    c.start_all();
    assert_ok(&c.admin(&["orb", "backups", "--use-bucket"]), "begin");
    // One on the agent, which is backed up after the other could have been.
    let own = std::mem::replace(&mut c.offering, "boat-2vcpu-4gb".into());
    assert_ok(&c.dispatch("spawn", "amp-boat-1", &[]), "spawn on Boat");
    assert_ok(&c.dispatch("pause", "amp-boat-1", &[]), "pause on Boat");
    c.offering = own;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on the agent");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause on the agent");
    let id = c.orb_id("amp-1");
    let disk = orbd::runtime::fake::payload_file(&c.root().join("agents/agent-a/state"), id);
    std::fs::write(disk, vec![7; 1 << 20]).unwrap();
    let orb = |amp: &str| {
        let l = c.admin(&["orb", "list", "--json"]);
        assert_ok(&l, "orb list");
        let v: Value = serde_json::from_str(&l.stdout).unwrap();
        let orbs = v["orbs"].as_array().unwrap();
        orbs.iter()
            .find(|o| o["amp_orb_id"] == amp)
            .unwrap()
            .clone()
    };
    wait_until(Duration::from_secs(60), "the agent's orb backed up", || {
        orb("amp-1")["backup_current"] == true
    });

    let boat = orb("amp-boat-1");
    assert!(boat["no_backup"].is_null(), "{boat}");
    assert!(boat["backup_unix_ms"].is_null(), "{boat}");
    let status = c.admin(&["status"]).stdout;
    assert!(!status.contains("not backed up"), "{status}");
    let scope = format!("records/orb-{}/", c.orb_id("amp-boat-1"));
    assert!(store.names(&scope).is_empty());

    for args in [
        &["orb", "move", "amp-boat-1", "--to", "agent-a"][..],
        &["orb", "move", "amp-boat-1", "--cancel"],
        &["orb", "restore", "amp-boat-1", "--to", "agent-a"],
        &["orb", "locate", "amp-boat-1", "--on", "agent-a"],
    ] {
        let j = c.admin(args);
        assert_ne!(j.code, 0, "{args:?}: {}", j.stdout);
        assert!(
            j.stderr.contains("amp-boat-1 is on Boat, and stays there"),
            "{args:?}: {}",
            j.stderr
        );
    }

    let calls = |end: &str| {
        fake.lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.ends_with(end))
            .count()
    };
    assert_ok(&c.dispatch("spawn", "amp-boat-1", &[]), "wake on Boat");
    assert_eq!(calls("/resume"), 1);
    assert_eq!(c.fake_orbs("agent-a").len(), 1);

    // Given up: the thread's next orb is one of the agent's, and is stored like any other. The
    // store hears nothing of the old one, not even when it is dropped.
    fake.lock().unwrap().refuse_deletes = true;
    let give_up = ["orb", "delete", "--force", "--give-up", "amp-boat-1"];
    assert_ok(&c.admin(&give_up), "give up");
    assert_ok(&c.dispatch("spawn", "amp-boat-1", &[]), "a new orb");
    let id = c.orb_id("amp-boat-1");
    let disk = orbd::runtime::fake::payload_file(&c.root().join("agents/agent-a/state"), id);
    std::fs::write(disk, vec![9; 1 << 20]).unwrap();
    assert_ok(&c.dispatch("pause", "amp-boat-1", &[]), "pause");
    wait_until(Duration::from_secs(60), "the new orb stored", || {
        orb("amp-boat-1")["stored"] == true
    });
    let listed = |c: &Cluster| problem(&status_of(c), "orb_given_up").is_some();
    assert!(listed(&c));
    let drop = ["orb", "delete", "--drop-given-up", "amp-boat-1"];
    assert_ok(&c.admin(&drop), "drop");
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    assert!(!listed(&c));
    assert_ok(&c.dispatch("spawn", "amp-boat-1", &[]), "wake on the agent");
    assert_eq!(c.orb_id("amp-boat-1"), id);
    assert!(store.names(&scope).is_empty());
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);
}

/// Agent "agent-a" and Boat, whose sizes `small` and `default` new orbs prefer; they spill
/// to the agent. Not started.
fn boat_first(url: &str) -> (Cluster, String) {
    let mut c = Cluster::new(&["agent-a"], 8);
    let key = c.root().join("boat-key");
    std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    let on_agent = c.offering.clone();
    let head = yaml.split("offerings:").next().unwrap();
    std::fs::write(
        &path,
        format!(
            "{head}boat:\n  api_key_file: {}\n  capacity: {{ vcpus: 32, memory_mib: 65536 }}\n  \
             auto_stop_secs: 7200\n  api_url: {url}\n\
             offerings:\n  - id: boat-small\n    runtime: boat\n    \
             resources: {{ vcpus: 2, memory_mib: 4096, disk_gib: 51 }}\n    \
             spill_to: [{on_agent}]\n  - id: boat-default\n    runtime: boat\n    \
             resources: {{ vcpus: 4, memory_mib: 8192, disk_gib: 51 }}\n    \
             spill_to: [agent-big]\n  - id: agent-big\n    runtime: fake\n    \
             resources: {{ vcpus: 4, memory_mib: 8192, disk_gib: 4 }}\n  - id: {on_agent}\n    runtime: fake\n    \
             resources: {{ vcpus: 2, memory_mib: 4096, disk_gib: 4 }}\n",
            key.display()
        ),
    )
    .unwrap();
    c.offering = "boat-small".into();
    (c, on_agent)
}

fn output(j: &Job) -> String {
    format!("{}{}", j.stdout, j.stderr)
}

/// Boat refuses a start: the orb that hit it fails with `says`, the next new orb goes to
/// the agent without trying Boat, and a retry of the first asks Boat again.
fn new_orbs_avoid_boat_after(status: u16, code: &'static str, says: &str) {
    let (fake, url) = FakeBoat::start();
    let (mut c, _) = boat_first(&url);
    c.start_all();
    fake.lock().unwrap().refuse_starts = Some((status, code));

    let first = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(first.code, 0, "a spawn Boat refused succeeded");
    let out = output(&first);
    assert!(
        out.contains(says),
        "the failure does not say {says:?}:\n{out}"
    );
    assert_eq!(fake.lock().unwrap().creates(), 1);
    assert!(c.fake_orbs("agent-a").is_empty());

    let second = c.dispatch("spawn", "amp-2", &[]);
    assert_ok(&second, "a new orb while Boat refuses starts");
    assert_eq!(c.fake_orbs("agent-a").len(), 1, "it did not spill");
    assert_eq!(fake.lock().unwrap().creates(), 1, "it tried Boat again");

    let retry = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(retry.code, 0);
    let out = output(&retry);
    assert!(
        out.contains(says),
        "the retry does not say {says:?}:\n{out}"
    );
    assert_eq!(fake.lock().unwrap().creates(), 2);
}

#[test]
fn new_orbs_avoid_boat_while_its_start_quota_is_full() {
    new_orbs_avoid_boat_after(429, "rate_limited", "Boat's sandbox start quota is full");
}

/// It would erase the files of every orb that pauses.
#[test]
fn new_orbs_avoid_boat_while_it_keeps_no_disks() {
    new_orbs_avoid_boat_after(409, "snapshots_disabled", "does not keep the disks");
}

#[test]
fn new_orbs_avoid_boat_while_the_trial_wants_an_auto_stop() {
    new_orbs_avoid_boat_after(400, "trial_auto_stop_required", "wants `auto_stop_secs`");
}

#[test]
fn new_orbs_avoid_boat_while_the_wallet_is_empty() {
    new_orbs_avoid_boat_after(
        402,
        "billing_required",
        "Boat's wallet does not cover a start",
    );
}

/// A size the plan lacks keeps only orbs of that size away.
#[test]
fn new_orbs_avoid_a_boat_size_that_the_plan_lacks() {
    let (fake, url) = FakeBoat::start();
    let (mut c, _) = boat_first(&url);
    c.start_all();
    {
        let mut f = fake.lock().unwrap();
        f.refuse_starts = Some((403, "trial_machine_class_not_allowed"));
        f.refuse_size = Some("default");
    }
    c.offering = "boat-default".into();
    let first = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(first.code, 0);
    let out = output(&first);
    assert!(out.contains("does not include default sandboxes"), "{out}");
    assert_ok(
        &c.dispatch("spawn", "amp-2", &[]),
        "another orb of that size",
    );
    assert_eq!(c.fake_orbs("agent-a").len(), 1);

    c.offering = "boat-small".into();
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "a small orb");
    assert_eq!(c.fake_orbs("agent-a").len(), 1);
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);
}

/// With no orb having tried: the coordinator notices by itself that Boat cannot be used,
/// and that it can again.
fn new_orbs_avoid_boat_while(broken: fn(&mut FakeBoat, bool), says: &str) {
    let (fake, url) = FakeBoat::start();
    broken(&mut fake.lock().unwrap(), true);
    let (mut c, _) = boat_first(&url);
    c.start_all();
    wait_until(Duration::from_secs(20), says, || c.logs().contains(says));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb without Boat");
    assert_eq!(c.fake_orbs("agent-a").len(), 1, "it did not spill");

    broken(&mut fake.lock().unwrap(), false);
    wait_until(Duration::from_secs(40), "Boat's return", || {
        c.logs().contains("Boat's API answers again")
    });
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "a new orb on Boat");
    assert_eq!(c.fake_orbs("agent-a").len(), 1);
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);
}

#[test]
fn new_orbs_avoid_boat_while_it_refuses_the_key() {
    new_orbs_avoid_boat_while(|f, on| f.key_revoked = on, "Boat refuses the API key");
}

#[test]
fn new_orbs_avoid_boat_while_its_api_is_down() {
    new_orbs_avoid_boat_while(|f, on| f.down = on, "Boat's API is down");
}

/// Within minutes of a stop Boat gives the same machine back, its programs running: the
/// bootstrap there is replaced, not joined by a second one, also when Boat's answer to its
/// start is lost. It gets the new credentials.
#[cfg(target_os = "linux")] // about the script itself
#[test]
fn a_quick_resume_leaves_one_bootstrap() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().quick_resume = true;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "first spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert!(fake.lock().unwrap().only().machine.bootstrapped());
    fake.lock().unwrap().lose_next_bootstrap_response = true;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "quick resume");
    let mut f = fake.lock().unwrap();
    assert!(f.only().machine.bootstrapped());
    assert!(!f.lose_next_bootstrap_response);
    assert_eq!(f.files.len(), 2, "the new credentials were not written");
}

/// An orb whose sandbox or disk is gone is not started empty; its spawn says why and what
/// to do, which then works.
fn gone_is_refused(lose: fn(&mut FakeBoat), says: &str) {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "first spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    lose(&mut fake.lock().unwrap());

    for _ in 0..2 {
        let j = c.dispatch("spawn", "amp-1", &[]);
        assert_ne!(j.code, 0, "an orb whose files are gone started");
        let out = output(&j);
        for want in [
            says,
            "not starting an empty orb",
            "orbd orb delete --force amp-1",
        ] {
            assert!(out.contains(want), "no {want:?} in:\n{out}");
        }
    }
    assert_eq!(
        fake.lock().unwrap().creates(),
        1,
        "an empty sandbox was made"
    );
    // It holds no capacity (there is room for two).
    for orb in ["amp-2", "amp-3"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
        assert_ok(&c.dispatch("delete", orb, &[]), orb);
    }

    assert_ok(&c.admin(&["orb", "delete", "--force", "amp-1"]), "way out");
    assert!(fake.lock().unwrap().sandboxes.is_empty());
}

#[test]
fn an_orb_whose_sandbox_is_gone_is_not_started_empty() {
    gone_is_refused(|f| f.sandboxes.clear(), "no longer exists");
}

#[test]
fn an_orb_whose_disk_expired_is_not_started_empty() {
    gone_is_refused(|f| f.only().expired = true, "Boat deleted the disk");
}

#[test]
fn an_orb_whose_resume_says_expired_is_not_started_empty() {
    gone_is_refused(
        |f| (f.only().expired, f.only().hidden) = (true, true),
        "Boat deleted the disk",
    );
}

/// A sandbox that never got a machine had no files: another takes its place.
#[test]
fn a_sandbox_that_never_ran_is_replaced() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().cancel_next_create = true;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let mut f = fake.lock().unwrap();
    assert_eq!(f.creates(), 2);
    assert_eq!(f.only().state, "ready");
}

/// Nor had one that failed to start; it is deleted, in case Boat repairs it.
#[test]
fn a_sandbox_that_failed_to_start_is_replaced() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().fail_next_create = true;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let mut f = fake.lock().unwrap();
    assert_eq!(f.creates(), 2);
    assert_eq!(f.only().state, "ready");
}

/// A new machine starts amp-headless late, with the credentials from before the stop.
#[cfg(target_os = "linux")] // about the script itself
#[test]
fn a_wake_does_not_leave_old_credentials_running() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let new = [("ORB_TOKEN", "orb-token-of-the-wake")];
    assert_ok(&c.dispatch("spawn", "amp-1", &new), "wake");
    let mut f = fake.lock().unwrap();
    assert!(f.files[1].2.contains(new[0].1));
    assert!(f.only().machine.is_current(), "it runs with the old ones");
}

fn running(c: &Cluster) -> usize {
    let list = c.admin(&["orb", "list", "--json", "--state", "running"]);
    let v: Value = serde_json::from_str(&list.stdout).unwrap();
    v["orbs"].as_array().unwrap().len()
}

/// Boat says in passing that a sandbox is in error or does not exist. The orb still counts as
/// running, and a pause or delete meanwhile takes effect once the sandbox is back.
#[test]
fn a_passing_error_or_404_loses_no_sandbox() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().only().state = "error".into();
    std::thread::sleep(Duration::from_secs(33));
    assert_eq!(running(&c), 1, "one look at an error was believed");
    fake.lock().unwrap().only().state = "ready".into();

    fake.lock().unwrap().hide = true;
    std::thread::sleep(Duration::from_secs(33));
    assert_eq!(running(&c), 1, "one 404 was believed");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_eq!(running(&c), 0);
    let mut f = fake.lock().unwrap();
    assert_eq!(f.only().state, "ready");
    f.hide = false;
    drop(f);
    wait_until(Duration::from_secs(90), "the stop that was owed", || {
        fake.lock().unwrap().only().state == "archived"
    });
    assert_eq!(running(&c), 0);

    fake.lock().unwrap().hide = true;
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    fake.lock().unwrap().hide = false;
    wait_until(Duration::from_secs(90), "its delete", || {
        fake.lock().unwrap().sandboxes.is_empty()
    });
}

/// An orb recorded as stopped whose sandbox runs is taken back, and a pause before that stops
/// it all the same.
#[test]
fn a_sandbox_that_runs_after_all_is_taken_back() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    fake.lock().unwrap().only().state = "ready".into();
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause again");
    assert_eq!(fake.lock().unwrap().only().state, "archived");

    c.kill_coordinator();
    fake.lock().unwrap().only().state = "ready".into();
    c.start_coordinator("");
    wait_until(Duration::from_secs(45), "it to be taken back", || {
        running(&c) == 1
    });
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause of the returned");
    assert_eq!(fake.lock().unwrap().only().state, "archived");
}

/// The spawn's deadline passes while Boat still makes the sandbox, and a delete finds none.
#[test]
fn a_sandbox_made_after_its_orb_was_deleted_is_deleted() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().slow_create = Duration::from_secs(15);
    let short = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    let spawn = c.dispatch("spawn", "amp-1", &short);
    assert_ne!(spawn.code, 0, "no deadline passed:\n{}", output(&spawn));
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    let made = || fake.lock().unwrap().keys.len();
    wait_until(Duration::from_secs(20), "the sandbox", || made() == 1);
    wait_until(Duration::from_secs(45), "its delete", || {
        fake.lock().unwrap().sandboxes.is_empty()
    });
}

/// Boat cannot save the disk, so the pause times out while it goes on trying. A spawn after
/// that ends the stop.
#[test]
fn a_spawn_ends_a_stop_that_boat_still_tries() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().refuse_stops = true;
    let short = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    let pause = c.dispatch("pause", "amp-1", &short);
    assert_ne!(pause.code, 0, "{}", output(&pause));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn after it");
    let mut f = fake.lock().unwrap();
    f.refuse_stops = false;
    assert!(!f.only().stop_pending, "Boat will stop the orb in use");
}

#[test]
fn a_stop_is_repeated_after_a_502() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().lose_stops = 2;
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_eq!(fake.lock().unwrap().only().state, "archived");
}

/// `boat.sqlite` is lost: an orb is found by its labels, also on its second sandbox.
#[test]
fn an_orb_is_found_again_without_the_store() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().cancel_next_create = true;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.kill_coordinator();
    lose_store(&c);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert_eq!(fake.lock().unwrap().creates(), 2);
}

fn lose_store(c: &Cluster) {
    for f in ["boat.sqlite", "boat.sqlite-wal", "boat.sqlite-shm"] {
        let _ = std::fs::remove_file(c.root().join("coordinator").join(f));
    }
}

/// Nor is a sandbox in `error` then taken for one that never ran, and deleted, however often
/// it is looked at before the spawn.
#[test]
fn a_sandbox_in_error_is_kept_without_the_store() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    c.kill_coordinator();
    lose_store(&c);
    let id = {
        let mut f = fake.lock().unwrap();
        f.only().state = "error".into();
        f.fail_resumes = true;
        f.sandboxes.keys().next().unwrap().clone()
    };
    c.start_coordinator("");
    let short = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    assert_ne!(c.dispatch("spawn", "amp-1", &short).code, 0);
    fake.lock().unwrap().fail_resumes = false;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    let f = fake.lock().unwrap();
    assert_eq!(f.creates(), 1, "an empty orb");
    assert!(f.sandboxes.contains_key(&id), "its files were deleted");
}

/// Nor with an old copy of it, from before the sandbox ran: the coordinator knows of the disk.
#[test]
fn a_sandbox_in_error_is_kept_with_an_old_store() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    c.kill_coordinator();
    let db = rusqlite::Connection::open(c.root().join("coordinator/boat.sqlite")).unwrap();
    let old = "UPDATE sandboxes SET unused = 1";
    assert_eq!(db.execute(old, []).unwrap(), 1);
    drop(db);
    fake.lock().unwrap().only().state = "error".into();
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    let f = fake.lock().unwrap();
    assert_eq!(f.creates(), 1, "an empty orb");
    assert_eq!(f.count("DELETE /sandboxes/bx_00000002"), 0);
}

/// Boat does not know a new sandbox for a while, so that another takes its place. It runs after
/// all: it is stopped, and goes with its orb.
#[test]
fn a_replaced_sandbox_that_comes_back_is_stopped() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    let first = "bx_00000002";
    fake.lock().unwrap().hide_only = Some(first.into());
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    {
        let mut f = fake.lock().unwrap();
        assert_eq!(f.creates(), 2);
        f.hide_only = None;
    }
    wait_until(Duration::from_secs(120), "its stop", || {
        fake.lock().unwrap().sandboxes[first].state == "archived"
    });
    assert_eq!(running(&c), 1);
    assert_eq!(fake.lock().unwrap().sandboxes["bx_00000003"].state, "ready");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    assert!(fake.lock().unwrap().sandboxes.is_empty());
}

/// The spawn's deadline passes while Boat still makes the sandbox, and nothing else is asked
/// for: it is stopped once it runs. The next spawn takes it.
#[test]
fn a_sandbox_made_after_its_spawn_failed_is_stopped() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().slow_create = Duration::from_secs(15);
    let short = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    assert_ne!(c.dispatch("spawn", "amp-1", &short).code, 0);
    wait_until(Duration::from_secs(150), "its stop", || {
        let f = fake.lock().unwrap();
        f.sandboxes.values().any(|sb| sb.state == "archived")
    });
    assert_eq!(running(&c), 0);
    fake.lock().unwrap().slow_create = Duration::ZERO;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "the next spawn");
    assert_eq!(running(&c), 1);
    assert_eq!(fake.lock().unwrap().only().state, "ready");
}

/// The coordinator looks at another sandbox while an orb whose stop was owed is woken.
#[test]
fn a_woken_orb_is_not_stopped_for_an_old_pause() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    let mut ids = Vec::new();
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
        let f = fake.lock().unwrap();
        let new = f.sandboxes.keys().find(|id| !ids.contains(*id)).unwrap();
        ids.push(new.clone());
    }
    let (other, id) = (&ids[0], &ids[1]);
    fake.lock().unwrap().hide_only = Some(id.clone());
    fake.lock().unwrap().refuse_stops = true;
    assert_ok(&c.dispatch("pause", "amp-2", &[]), "pause");
    let look = format!("GET /sandboxes/{other}");
    let looks = {
        let mut f = fake.lock().unwrap();
        f.slow_get = Some((other.clone(), Duration::from_secs(20)));
        f.count(&look)
    };
    wait_until(Duration::from_secs(60), "a look at the other", || {
        fake.lock().unwrap().count(&look) > looks
    });
    fake.lock().unwrap().hide_only = None;
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "wake");
    let stop = format!("{id}/stop");
    let stops = fake.lock().unwrap().count(&stop);
    std::thread::sleep(Duration::from_secs(30));
    let f = fake.lock().unwrap();
    assert_eq!(f.count(&stop), stops, "a woken orb was stopped");
}

/// Boat refused its start, and a pause in between does not make it one that started.
#[test]
fn an_unstarted_orb_leaves_boat_also_after_a_pause() {
    let (fake, url) = FakeBoat::start();
    let (mut c, _) = boat_first(&url);
    c.start_all();
    fake.lock().unwrap().refuse_starts = Some((402, "billing_required"));
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    for _ in 0..2 {
        assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    }
    // Refused three times in a row.
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "elsewhere");
    assert_eq!(c.fake_orbs("agent-a").len(), 1);
}

/// Its type gets a pool, which Boat is not in: it goes there, or nowhere.
#[test]
fn an_unstarted_orb_follows_its_type_off_boat() {
    let (fake, url) = FakeBoat::start();
    let (mut c, on_agent) = boat_first(&url);
    c.start_all();
    fake.lock().unwrap().refuse_starts = Some((429, "rate_limited"));
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);

    c.kill_coordinator();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    let on_boat = "id: boat-small\n    runtime: boat\n";
    assert!(yaml.contains(on_boat));
    let yaml = yaml
        .replace(
            on_boat,
            "id: boat-small\n    runtime: fake\n    pool: spot\n",
        )
        .replace(&format!("    spill_to: [{on_agent}]\n"), "");
    std::fs::write(&path, yaml).unwrap();
    c.start_coordinator("");
    c.wait_connected(1);
    let refused = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(refused.code, 0);
    let why = "no agent in pool spot runs fake orbs";
    assert!(refused.stderr.contains(why), "{}", refused.stderr);
    c.pools.insert("spot-1".into(), "spot".into());
    c.start_agent("spot-1", "");
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1 in its pool");
    assert!(c.fake_orb("spot-1", "amp-1").running);
    assert_eq!(fake.lock().unwrap().creates(), 1, "Boat was asked again");
}

/// What orbd can do without does not hold a command up: Boat's word on an orb that was stopped
/// when last seen, and a resume of one that runs.
#[test]
fn a_command_goes_on_without_what_it_can_spare() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().fail_resumes = true;
    let short = [("ORBD_DISPATCH_BUDGET_MS", "90000")];
    assert_ok(&c.dispatch("spawn", "amp-1", &short), "a running orb");
    fake.lock().unwrap().fail_resumes = false;

    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    fake.lock().unwrap().down = true;
    assert_ok(&c.dispatch("pause", "amp-1", &short), "pause again");
    // Should it run after all, it is stopped.
    fake.lock().unwrap().only().state = "ready".into();
    fake.lock().unwrap().down = false;
    wait_until(Duration::from_secs(90), "the stop that was owed", || {
        fake.lock().unwrap().only().state == "archived"
    });
}

/// Boat cannot be started (here for a store of another version): the coordinator runs without
/// it, and says so.
#[test]
fn boat_that_cannot_start_stops_nothing_else() {
    let (fake, url) = FakeBoat::start();
    let (mut c, _) = boat_first(&url);
    let dir = c.root().join("coordinator");
    std::fs::create_dir_all(&dir).unwrap();
    let db = rusqlite::Connection::open(dir.join("boat.sqlite")).unwrap();
    db.execute_batch("PRAGMA user_version = 1").unwrap();
    drop(db);
    c.start_all();
    assert!(c.logs().contains("Boat is not started"));
    let status = c.admin(&["status", "--json"]);
    let v: Value = serde_json::from_str(&status.stdout).unwrap();
    let problems = v["problems"].as_array().unwrap();
    let p = problems.iter().find(|p| p["kind"] == "backend_not_started");
    let what = p.expect("status does not say it")["message"].to_string();
    assert!(what.contains("schema version 1"), "{what}");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb");
    assert_eq!(c.fake_orbs("agent-a").len(), 1);
    assert_eq!(fake.lock().unwrap().creates(), 0);
}

/// Boat's auto-stop ends an orb without a word: its capacity is given back, and it wakes
/// from its disk later.
#[test]
fn a_sandbox_that_boat_stopped_gives_its_capacity_back() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    assert_eq!(running(&c), 2);
    fake.lock().unwrap().of("amp-1").state = "archived".into();
    wait_until(Duration::from_secs(45), "the stop to be noticed", || {
        running(&c) == 1
    });
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "an orb in its room");
    assert_ok(&c.dispatch("delete", "amp-3", &[]), "delete");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "its wake");
    let mut f = fake.lock().unwrap();
    assert_eq!(f.of("amp-1").state, "ready");
    assert_eq!(f.creates(), 3);
}

/// `boat:` taken out of the configuration while orbs live there: the log says so at the
/// start, and `orbd status` for as long as it lasts.
#[test]
fn a_missing_boat_section_is_reported() {
    let (fake, url) = FakeBoat::start();
    let (mut c, on_agent) = boat_first(&url);
    c.start_all();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn on Boat");
    let status = c.admin(&["status", "--json"]);
    assert!(!status.stdout.contains("backend_not_configured"));

    let path = c.root().join("coordinator.yaml");
    let with = std::fs::read_to_string(&path).unwrap();
    let head = with.split("boat:").next().unwrap();
    std::fs::write(
        &path,
        format!(
            "{head}offerings:\n  - id: {on_agent}\n    runtime: fake\n    \
             resources: {{ vcpus: 2, memory_mib: 4096, disk_gib: 4 }}\n"
        ),
    )
    .unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
    assert!(
        c.logs()
            .contains("1 orbs live on boat, which is not configured")
    );
    let status = c.admin(&["status", "--json"]);
    let v: Value = serde_json::from_str(&status.stdout).unwrap();
    assert_eq!(v["healthy"], false);
    let p = v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["kind"] == "backend_not_configured")
        .expect("status does not say it");
    assert_eq!(p["severity"], "error");
    assert_eq!(p["amp_orb_ids"], json!(["amp-1"]));
    let j = c.dispatch("delete", "amp-1", &[("AMP_ORB_JOB_TIMEOUT", "5")]);
    assert_ne!(j.code, 0, "a delete that nobody carried out succeeded");
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);

    std::fs::write(&path, with).unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
    wait_until(Duration::from_secs(20), "the delete", || {
        c.dispatch("delete", "amp-1", &[]).code == 0
    });
    assert!(fake.lock().unwrap().sandboxes.is_empty());
}

/// The coordinator's configuration with `from` replaced, after a restart.
fn change_config(c: &mut Cluster, from: &str, to: &str) {
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    assert!(yaml.contains(from), "{yaml}");
    std::fs::write(&path, yaml.replace(from, to)).unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
}

fn status_of(c: &Cluster) -> Value {
    serde_json::from_str(&c.admin(&["status", "--json"]).stdout).unwrap()
}

fn problem<'a>(status: &'a Value, kind: &str) -> Option<&'a Value> {
    let all = status["problems"].as_array().unwrap();
    all.iter().find(|p| p["kind"] == kind)
}

/// A v2 file whose orb types `on` and `off` differ only in their pool, with Boat in the pool
/// `cloud`, where no agent is.
fn cloud(url: &str) -> Cluster {
    let mut c = Cluster::new(&[], 0);
    let (key, token) = (c.root().join("boat-key"), c.root().join("token"));
    std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
    std::fs::write(&token, "aop_test\n").unwrap();
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    let head = yaml.split("offerings:").next().unwrap();
    std::fs::write(
        &path,
        format!(
            "config_version: v2\namp_cli: /nonexistent/amp\namp_cli_update_interval_secs: 0\n\
             {head}boat:\n  api_key_file: {}\n  capacity: {{ vcpus: 4, memory_mib: 8192 }}\n  \
             auto_stop_secs: 7200\n  api_url: {url}\n  pool: cloud\n\
             provider: {{ token_file: {} }}\norb_types:\n  \
             - {{ id: on, vcpus: 2, memory_mib: 4096, disk_gib: 20, pool: cloud }}\n  \
             - {{ id: off, vcpus: 2, memory_mib: 4096, disk_gib: 20 }}\n  \
             - {{ id: nested, vcpus: 2, memory_mib: 4096, disk_gib: 20, pool: cloud, kvm: true }}\n",
            key.display(),
            token.display()
        ),
    )
    .unwrap();
    c.offering = "on".into();
    c
}

/// Only the orb types of Boat's pool go there, of those only what it can run, and a pool with
/// nothing but Boat in it needs no agent. Then Boat is retired: its pool gets no new orbs,
/// the orb there still wakes and is deleted, and `boat:` can go.
#[test]
fn boat_takes_the_orbs_of_its_pool_until_it_is_retired() {
    let (fake, url) = FakeBoat::start();
    let mut c = cloud(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "in Boat's pool");
    for (offering, orb) in [("off", "amp-2"), ("nested", "amp-3")] {
        c.offering = offering.into();
        assert_ne!(c.dispatch("spawn", orb, &[]).code, 0, "{offering}");
    }
    assert_eq!(fake.lock().unwrap().creates(), 1);
    let status = status_of(&c);
    let place = &status["places"][0];
    for (key, want) in [
        ("id", json!("boat")),
        ("pool", json!("cloud")),
        ("running_orbs", json!(1)),
        ("vcpus_booked", json!(2)),
        ("orb_types", json!(["on"])),
        ("other_types", json!(["nested"])),
    ] {
        assert_eq!(place[key], want, "{key} in {place}");
    }
    assert!(problem(&status, "pool_unused").is_none());
    let lacks = problem(&status, "no_agent_for_type").unwrap()["message"].to_string();
    assert!(!lacks.contains("type on"), "{lacks}");
    let text = c.admin(&["status"]).stdout;
    let line = "boat (pool cloud): 1 of 1 orbs run, with 2 of 4 vCPUs";
    assert!(text.contains(line), "{text}");

    change_config(
        &mut c,
        "  pool: cloud\nprovider",
        "  pool: retired\nprovider",
    );
    c.offering = "on".into();
    let new = c.dispatch("spawn", "amp-4", &[]);
    assert_ne!(new.code, 0);
    assert!(output(&new).contains("pool cloud"), "{}", output(&new));
    let status = status_of(&c);
    let unused = problem(&status, "pool_unused").expect("status does not say it");
    assert!(unused["message"].to_string().contains("1 live there"));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    assert_eq!(fake.lock().unwrap().creates(), 1);

    remove_boat(&mut c);
    let status = status_of(&c);
    assert!(status["places"].is_null());
    assert!(problem(&status, "backend_not_configured").is_none());
}

const GIVE_UP: [&str; 5] = ["orb", "delete", "--force", "--give-up", "amp-1"];
const DROP: [&str; 4] = ["orb", "delete", "--drop-given-up", "amp-1"];

/// The configuration without its `boat:` section, after a restart. Returns the old one.
fn remove_boat(c: &mut Cluster) -> String {
    let yaml = std::fs::read_to_string(c.root().join("coordinator.yaml")).unwrap();
    let from = yaml.find("boat:\n").unwrap();
    let boat = yaml[from..yaml.find("provider:").unwrap()].to_owned();
    change_config(c, &boat, "");
    yaml
}

/// What `orbd status` says of the given-up amp-1.
fn given_up(c: &Cluster) -> Option<String> {
    let status = status_of(c);
    let p = problem(&status, "orb_given_up")?;
    assert_eq!(p["amp_orb_ids"], json!(["amp-1"]));
    Some(p["message"].as_str().unwrap().to_owned())
}

fn wait_deleted(fake: &Mutex<FakeBoat>, c: &Cluster) {
    wait_until(Duration::from_secs(60), "the delete", || {
        fake.lock().unwrap().sandboxes.is_empty() && given_up(c).is_none()
    });
}

/// Boat refuses the key: the thread is free at once, and the sandbox is listed until Boat has
/// deleted it, also after a restart.
#[test]
fn a_given_up_orb_is_listed_until_boat_has_deleted_it() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let id = fake
        .lock()
        .unwrap()
        .sandboxes
        .keys()
        .next()
        .unwrap()
        .clone();
    fake.lock().unwrap().key_revoked = true;
    let failed = c.dispatch("delete", "amp-1", &[]);
    assert_ne!(failed.code, 0);
    assert!(!output(&failed).contains("quota"), "{}", output(&failed));

    let said = c.admin(&GIVE_UP);
    assert_ok(&said, "give up");
    for part in ["amp-1 given up", "lost its files", "cost money"] {
        assert!(said.stdout.contains(part), "{part}: {}", said.stdout);
    }
    assert!(!c.admin(&["orb", "list"]).stdout.contains("amp-1"));
    wait_until(Duration::from_secs(20), "Boat's refusal", || {
        given_up(&c).unwrap().contains("(last: ")
    });
    let listed = given_up(&c).unwrap();
    for part in [&id, "cost money", "goes on trying"] {
        assert!(listed.contains(part), "{part}: {listed}");
    }
    let again = output(&c.admin(&GIVE_UP));
    assert!(again.contains("given up or deleted already"), "{again}");

    c.kill_coordinator();
    fake.lock().unwrap().key_revoked = false;
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// Boat says of another account's sandbox that it does not exist: with the key of another
/// account no delete succeeds, given up or not, and the right key ends it.
#[test]
fn another_accounts_key_confirms_no_delete() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    c.kill_coordinator();
    fake.lock().unwrap().account = 1;
    c.start_coordinator("");
    let deleted = c.dispatch("delete", "amp-1", &[]);
    assert_ne!(deleted.code, 0, "{}", output(&deleted));
    assert_ok(&c.admin(&GIVE_UP), "give up");
    wait_until(Duration::from_secs(20), "why it stays", || {
        given_up(&c).unwrap().contains("does not know bx_")
    });
    c.kill_coordinator();
    fake.lock().unwrap().account = 0;
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// The sandbox was deleted at Boat by hand: the key of its own account confirms that, once Boat
/// has had the time to know better.
#[test]
fn a_404_for_the_right_account_confirms_the_delete() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    fake.lock().unwrap().sandboxes.clear();
    assert_ok(&c.dispatch("delete", "amp-2", &[]), "delete");
    assert_ok(&c.admin(&GIVE_UP), "give up");
    let listed = |c: &Cluster| {
        let status = status_of(c);
        let all = status["problems"].as_array().unwrap();
        all.iter().filter(|p| p["kind"] == "orb_given_up").count()
    };
    let boat = rusqlite::Connection::open(c.root().join("coordinator/boat.sqlite")).unwrap();
    let sql = "SELECT count(*) FROM sandboxes WHERE sandbox_id IS NULL AND asked_ms IS NOT NULL";
    wait_until(Duration::from_secs(20), "the deletes", || {
        boat.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() == 2
    });
    assert_eq!(listed(&c), 2);
    c.kill_coordinator();
    let sql = "UPDATE sandboxes SET asked_ms = asked_ms - 600000";
    boat.execute(sql, []).unwrap();
    drop(boat);
    c.start_coordinator("");
    wait_until(Duration::from_secs(60), "the deletes to be sure", || {
        listed(&c) == 0
    });
}

/// A scoped key without `account.read` made the orb, whose sandbox is gone; a full one of that
/// account confirms it.
#[test]
fn a_full_key_confirms_what_a_scoped_one_could_not() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    fake.lock().unwrap().hide_me = true;
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().sandboxes.clear();
    let scoped = c.dispatch("delete", "amp-1", &[]);
    assert_ne!(scoped.code, 0);
    for part in ["`account.read`", "--drop-given-up amp-1"] {
        assert!(output(&scoped).contains(part), "{}", output(&scoped));
    }
    c.kill_coordinator();
    fake.lock().unwrap().hide_me = false;
    c.start_coordinator("");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "with a full key");
}

/// An ordinary delete succeeds while a create is under way, and the orb stays listed.
#[test]
fn a_deleted_orb_is_listed_while_its_create_is_under_way() {
    let (fake, url) = FakeBoat::start();
    let mut c = cloud(&url);
    c.start_coordinator("");
    fake.lock().unwrap().slow_create = Duration::from_secs(60);
    let short = [("ORBD_DISPATCH_BUDGET_MS", "46000")];
    assert_ne!(c.dispatch("spawn", "amp-1", &short).code, 0);
    assert_ok(&c.admin(&["orb", "delete", "--force", "amp-1"]), "delete");
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 0);
    assert!(given_up(&c).is_some());
    let with = remove_boat(&mut c);
    wait_until(Duration::from_secs(70), "the sandbox", || {
        fake.lock().unwrap().sandboxes.len() == 1
    });
    assert!(given_up(&c).is_some());
    std::fs::write(c.root().join("coordinator.yaml"), with).unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// Boat lists the sandbox, and says in passing that it does not know it when it is to be deleted.
#[test]
fn a_doubted_404_keeps_the_orb_listed() {
    let (fake, url) = FakeBoat::start();
    let mut c = cloud(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().hide = true;
    assert_ok(&c.admin(&GIVE_UP), "give up");
    // Long enough for a look, too.
    std::thread::sleep(Duration::from_secs(40));
    assert!(given_up(&c).is_some());
    assert_eq!(fake.lock().unwrap().only().state, "ready");
    fake.lock().unwrap().hide = false;
    c.kill_coordinator();
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// A thread gave up two orbs, and the operator deleted one of the sandboxes.
#[test]
fn a_drop_takes_one_orb_off_the_list() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    fake.lock().unwrap().refuse_deletes = true;
    for _ in 0..2 {
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
        assert_ok(&c.admin(&GIVE_UP), "give up");
    }
    let ids: Vec<String> = fake.lock().unwrap().sandboxes.keys().cloned().collect();
    let drop = c.admin(&DROP);
    assert_ne!(drop.code, 0);
    assert!(
        ids.iter().all(|id| drop.stderr.contains(id)),
        "{}",
        drop.stderr
    );
    let one = c.admin(&["orb", "delete", "--drop-given-up", &ids[0]]);
    assert_ok(&one, "drop one");
    assert!(given_up(&c).unwrap().contains(&ids[1]));
    assert_ok(&c.admin(&DROP), "the only one left");
    assert_eq!(given_up(&c), None);
}

/// A create is still under way when the orb is given up: the delete finds no sandbox yet, and
/// `orbd status` does not say that all is gone. `boat:` goes before the sandbox comes.
#[test]
fn a_given_up_orb_is_listed_while_its_create_is_under_way() {
    let (fake, url) = FakeBoat::start();
    let mut c = cloud(&url);
    c.start_coordinator("");
    fake.lock().unwrap().slow_create = Duration::from_secs(30);
    let spawn = c.dispatch_bg("spawn", "amp-1", &[]);
    wait_until(Duration::from_secs(20), "the create", || {
        fake.lock().unwrap().creates() == 1
    });
    assert_ok(&c.admin(&GIVE_UP), "give up");
    spawn.join().unwrap();
    let ended = || {
        let db = c.root().join("coordinator/coordinator.sqlite");
        let sql = "SELECT COUNT(*) FROM commands WHERE action_json LIKE '%delete%'
                   AND status = 'terminal'";
        let db = rusqlite::Connection::open(db).unwrap();
        db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() == 1
    };
    wait_until(Duration::from_secs(20), "the delete's end", ended);
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 0);
    assert!(given_up(&c).is_some());
    let with = remove_boat(&mut c);
    wait_until(Duration::from_secs(60), "the sandbox", || {
        fake.lock().unwrap().sandboxes.len() == 1
    });
    assert!(given_up(&c).is_some());
    std::fs::write(c.root().join("coordinator.yaml"), with).unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// The thread starts over while the old sandbox is deleted, and only that one.
#[test]
fn a_thread_that_gave_its_orb_up_starts_an_empty_one() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let old = fake
        .lock()
        .unwrap()
        .sandboxes
        .keys()
        .next()
        .unwrap()
        .clone();
    assert_ok(&c.admin(&GIVE_UP), "give up");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "a new orb");
    wait_until(Duration::from_secs(20), "the delete", || {
        !fake.lock().unwrap().sandboxes.contains_key(&old)
    });
    assert_eq!(fake.lock().unwrap().only().state, "ready");
    assert_ne!(c.admin(&DROP).code, 0, "nothing is given up any more");
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);
}

/// `boat:` is gone: the sandbox stays listed until it is back, or the operator drops it.
#[test]
fn a_given_up_orb_waits_for_boat_to_be_configured() {
    let (fake, url) = FakeBoat::start();
    let mut c = cloud(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let with = remove_boat(&mut c);
    assert!(problem(&status_of(&c), "backend_not_configured").is_some());
    assert_ne!(c.admin(&DROP).code, 0, "it is not given up");
    assert_ok(&c.admin(&GIVE_UP), "give up");
    assert!(problem(&status_of(&c), "backend_not_configured").is_none());
    let listed = given_up(&c).unwrap();
    let id = fake
        .lock()
        .unwrap()
        .sandboxes
        .keys()
        .next()
        .unwrap()
        .clone();
    assert!(listed.contains(&id), "{listed}");
    assert!(
        listed.contains("`boat:` is in the configuration again"),
        "{listed}"
    );

    std::fs::write(c.root().join("coordinator.yaml"), with).unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
    wait_deleted(&fake, &c);

    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    remove_boat(&mut c);
    assert_ok(&c.admin(&GIVE_UP), "give up");
    assert!(given_up(&c).is_some());
    assert_ok(&c.admin(&DROP), "drop");
    assert_eq!(given_up(&c), None);
    assert_eq!(fake.lock().unwrap().sandboxes.len(), 1);
}

/// Without its key Boat is configured but not started, and no command says otherwise.
#[test]
fn an_orb_on_a_boat_without_its_key_says_so() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    c.kill_coordinator();
    let key = c.root().join("boat-key");
    std::fs::remove_file(&key).unwrap();
    c.start_coordinator("");
    let show = output(&c.admin(&["orb", "show", "amp-1"]));
    assert!(show.contains("Boat was not started"), "{show}");
    for said in [&show, &output(&c.admin(&["orb", "list"]))] {
        assert!(!said.contains("configur"), "{said}");
    }
    assert_ok(&c.admin(&GIVE_UP), "give up");
    let listed = given_up(&c).unwrap();
    assert!(listed.contains("once boat is started"), "{listed}");

    std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
    c.kill_coordinator();
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// The coordinator stops while Boat is down, until the delete's deadline has passed.
#[test]
fn a_given_up_orb_outlives_its_deadlines() {
    let (fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    fake.lock().unwrap().down = true;
    assert_ok(&c.admin(&GIVE_UP), "give up");
    std::thread::sleep(Duration::from_secs(2));
    c.kill_coordinator();
    let dir = c.root().join("coordinator");
    for (db, table) in [("coordinator", "commands"), ("boat", "receipts")] {
        let db = rusqlite::Connection::open(dir.join(format!("{db}.sqlite"))).unwrap();
        let sql = format!(
            "UPDATE {table} SET work_deadline_ms = work_deadline_ms - 600000,
                 cleanup_deadline_ms = cleanup_deadline_ms - 600000"
        );
        assert!(db.execute(&sql, []).unwrap() > 0);
    }
    c.start_coordinator("");
    assert!(given_up(&c).is_some());
    c.kill_coordinator();
    fake.lock().unwrap().down = false;
    c.start_coordinator("");
    wait_deleted(&fake, &c);
}

/// A spawn is under way when its orb is given up: it fails at once, and never starts the orb,
/// whether Boat is there or comes back later.
#[test]
fn a_given_up_orb_does_not_start() {
    for lose_key in [false, true] {
        let (fake, url) = FakeBoat::start();
        let mut c = boat_cluster(&url);
        c.start_coordinator("");
        fake.lock().unwrap().slow_create = Duration::from_secs(4);
        let spawn = c.dispatch_bg("spawn", "amp-1", &[]);
        wait_until(Duration::from_secs(20), "the create", || {
            fake.lock().unwrap().creates() == 1
        });
        let key = c.root().join("boat-key");
        if lose_key {
            c.kill_coordinator();
            std::fs::remove_file(&key).unwrap();
            c.start_coordinator("");
        }
        let began = std::time::Instant::now();
        assert_ok(&c.admin(&GIVE_UP), "give up");
        assert!(began.elapsed() < Duration::from_secs(3), "it waited");
        if lose_key {
            assert!(given_up(&c).is_some());
            c.kill_coordinator();
            std::fs::write(&key, format!("{API_KEY}\n")).unwrap();
            c.start_coordinator("");
        }
        assert_ne!(spawn.join().unwrap().code, 0);
        wait_until(Duration::from_secs(60), "the delete", || {
            let f = fake.lock().unwrap();
            f.keys.len() == 1 && f.sandboxes.is_empty()
        });
        let f = fake.lock().unwrap();
        assert_eq!(f.count("/exec"), 0, "it was started: {:?}", f.calls);
    }
}

/// Closing the last agent of an orb type sends its new orbs to Boat, which costs money.
#[test]
fn closing_an_agent_says_that_new_orbs_go_to_boat() {
    let (_fake, url) = FakeBoat::start();
    let (mut c, on_agent) = boat_first(&url);
    c.start_all();
    c.wait_connected(1);
    let closed = c.admin(&["agent", "close", "agent-a"]);
    assert_ok(&closed, "close");
    let says = "go to Boat now, if it takes them (`orbd status` says so), and it bills for them";
    assert!(closed.stdout.contains(says), "{}", closed.stdout);
    assert!(closed.stdout.contains(&on_agent), "{}", closed.stdout);
}

/// An orb that never started follows its type out of Boat's pool, and in again.
#[test]
fn an_unstarted_orb_leaves_boat_with_its_type() {
    let (fake, url) = FakeBoat::start();
    let (mut c, _) = boat_first(&url);
    c.start_all();
    fake.lock().unwrap().refuse_starts = Some((429, "rate_limited"));
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert_eq!(fake.lock().unwrap().creates(), 1);

    // Boat leaves the pool: the type's other place, on the agent, takes the orb.
    change_config(
        &mut c,
        "  auto_stop_secs: 7200\n",
        "  auto_stop_secs: 7200\n  pool: retired\n",
    );
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1 in its pool");
    assert!(c.fake_orb("agent-a", "amp-1").running);
    assert_eq!(fake.lock().unwrap().creates(), 1, "Boat was asked again");
}

/// `wake_room_orbs` is for agents: Boat's room is only a quota, and its new orbs may use
/// all of it.
#[test]
fn boat_keeps_no_room_for_wakes_from_new_orbs() {
    let (_fake, url) = FakeBoat::start();
    let mut c = boat_cluster(&url);
    let path = c.root().join("coordinator.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("wake_room_orbs: 1\n{yaml}")).unwrap();
    c.start_coordinator("");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "amp-1 sleeps");
    for orb in ["amp-2", "amp-3"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
}
