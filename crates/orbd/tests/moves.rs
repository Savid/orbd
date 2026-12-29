//! `orbd orb move`: stopped orbs handed from one agent to another, through real
//! processes. Whatever fails, exactly one agent has the orb afterwards and it wakes there
//! with everything it had. The tests that stop a process halfway need
//! `--features failpoints`.
#![cfg(feature = "failpoints")]

#[path = "moves/attack.rs"]
mod attack;
#[path = "moves/close.rs"]
mod close;
mod common;
#[path = "moves/doubt.rs"]
mod doubt;
#[path = "moves/drain.rs"]
mod drain;
#[path = "moves/model.rs"]
mod model;
#[path = "moves/operator.rs"]
mod operator;
#[path = "moves/pools.rs"]
mod pools;
#[path = "moves/recovery.rs"]
mod recovery;
use common::*;
use orbd::model::OrbId;
use orbd::runtime::fake::{load_orb_state, payload_file};
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::agent_control_client::AgentControlClient;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;
use std::time::Duration;

const A: &str = "agent-a";
const B: &str = "agent-b";
/// In the payload: disks hold what nobody but the orb may see.
const SECRET: &[u8] = b"content-that-must-never-be-logged";
const MIB: u64 = 1 << 20;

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

/// The apparent size of [`give_payload`]'s.
const PAYLOAD: u64 = 128 * MIB;

/// A sparse 128 MiB payload for the orb on agent-a, `mib` of it data that does not
/// compress.
fn give_payload(c: &Cluster, mib: u64) {
    let f = std::fs::File::create(payload_file(&state_dir(c, A), c.orb_id("amp-1"))).unwrap();
    f.set_len(PAYLOAD).unwrap();
    f.write_all_at(SECRET, 0).unwrap();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    for i in 0..mib {
        let block: Vec<u8> = (0..MIB / 8)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()
            })
            .collect();
        f.write_all_at(&block, (i * 3 + 1) * MIB).unwrap();
    }
    f.write_all_at(SECRET, PAYLOAD - SECRET.len() as u64)
        .unwrap();
    f.sync_all().unwrap();
}

fn digest(path: &PathBuf) -> String {
    use sha2::Digest;
    use std::io::Read;
    let (mut f, mut h) = (std::fs::File::open(path).unwrap(), sha2::Sha256::new());
    let mut buf = vec![0; 1 << 20];
    loop {
        match f.read(&mut buf).unwrap() {
            0 => return hex::encode(h.finalize()),
            n => h.update(&buf[..n]),
        }
    }
}

fn move_to(c: &Cluster, to: &str, extra: &[&str]) -> Job {
    let args = ["orb", "move", "amp-1", "--to", to];
    c.admin(&[args.as_slice(), extra].concat())
}

/// The same in the background: the CLI needs the coordinator only as it starts.
fn move_bg(c: &Cluster, to: &str) -> std::thread::JoinHandle<Job> {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
        .args(["orb", "move", "amp-1", "--to", to, "--config"])
        .arg(c.root().join("coordinator.yaml"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::spawn(move || {
        let out = child.wait_with_output().unwrap();
        Job {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into(),
            stderr: String::from_utf8_lossy(&out.stderr).into(),
        }
    })
}

/// Waits for a move's job to end well and the orb to be at its new host. A job also ends
/// well when that takes more than 10 s: the move goes on by itself.
fn finish(c: &Cluster, job: std::thread::JoinHandle<Job>, what: &str) {
    assert_ok(&job.join().unwrap(), what);
    wait_until(Duration::from_secs(45), "the orb at its new host", || {
        moves(c).iter().all(|(_, phase)| phase != "committed")
    });
}

/// The agents that have the orb `id`, as their runtimes see it.
fn holders(c: &Cluster, id: OrbId) -> Vec<&'static str> {
    [A, B]
        .into_iter()
        .filter(|a| {
            load_orb_state(&state_dir(c, a), id)
                .unwrap()
                .is_some_and(|s| s.disk)
        })
        .collect()
}

fn agent_of(c: &Cluster) -> String {
    c.orb_rows()
        .into_iter()
        .find(|r| r.0 == "amp-1")
        .expect("the orb is listed")
        .2
}

/// The coordinator's moves as (id, phase).
fn moves(c: &Cluster) -> Vec<(String, String)> {
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let mut st = db.prepare("SELECT id, phase FROM moves").unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn wait_phase(c: &Cluster, phase: &str) {
    wait_until(Duration::from_secs(20), phase, || {
        moves(c).iter().any(|(_, p)| p == phase)
    });
}

/// Waits until no move is under way and nothing of one is left anywhere.
fn settle(c: &Cluster, what: &str) {
    wait_until(
        Duration::from_secs(45),
        &format!("[{what}] the move to settle"),
        || {
            moves(c).is_empty()
                && [A, B].iter().all(|a| {
                    std::fs::read_dir(state_dir(c, a).join("moves"))
                        .into_iter()
                        .flatten()
                        .count()
                        == 0
                })
        },
    );
}

/// The orb is on `agent` and nowhere else, and wakes there: with its memory if
/// `memory`, on the disk it was created with, holding `payload`.
fn assert_only_on(c: &Cluster, agent: &str, memory: bool, payload: Option<&str>, what: &str) {
    let id = c.orb_id("amp-1");
    assert_eq!(holders(c, id), [agent], "[{what}]");
    assert_eq!(agent_of(c), agent, "[{what}]");
    let before = c.fake_orb(agent, "amp-1").counters;
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), what);
    let s = c.fake_orb(agent, "amp-1");
    assert!(s.running, "[{what}]");
    assert_eq!(s.counters.disk_creates, 1, "[{what}] a new disk");
    let woke = (
        s.counters.restores - before.restores,
        s.counters.boots - before.boots,
    );
    assert_eq!(woke, if memory { (1, 0) } else { (0, 1) }, "[{what}]");
    if let Some(want) = payload {
        let got = digest(&payload_file(&state_dir(c, agent), id));
        assert_eq!(got, want, "[{what}] the disk's contents");
    }
    assert_eq!(holders(c, id), [agent], "[{what}]");
}

#[test]
fn an_orb_moves_with_its_memory_and_back() {
    let c = asleep_on_a("", "");
    give_payload(&c, 5);
    let id = c.orb_id("amp-1");
    let want = digest(&payload_file(&state_dir(&c, A), id));

    let moved = move_to(&c, B, &["--json"]);
    assert_ok(&moved, "move");
    assert!(moved.stdout.contains("with its memory"), "{}", moved.stdout);
    settle(&c, "there");
    let there = std::fs::metadata(payload_file(&state_dir(&c, B), id)).unwrap();
    assert_eq!((there.len(), there.mode() & 0o777), (PAYLOAD, 0o600));
    // APFS allocates holes as it likes.
    assert!(
        there.blocks() * 512 < 8 * MIB || cfg!(target_os = "macos"),
        "holes stay holes"
    );
    assert!(!payload_file(&state_dir(&c, A), id).exists());
    assert_only_on(&c, B, true, Some(&want), "there");

    // And back to an agent that had it before, after more jobs.
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&move_to(&c, A, &[]), "back");
    settle(&c, "back");
    assert_only_on(&c, A, true, Some(&want), "back");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_ok(&move_to(&c, B, &[]), "there again");
    settle(&c, "there again");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    assert!(holders(&c, id).is_empty());
    let logs = c.logs();
    assert!(!logs.contains(std::str::from_utf8(SECRET).unwrap()));
    assert!(!logs.contains(TOKEN));
}

/// An agent restarted after a move knows the orb it got, and one that gave it away does
/// not have it.
#[test]
fn a_moved_orb_survives_restarts() {
    let mut c = asleep_on_a("", "");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    for a in [A, B] {
        c.kill_agent(a);
    }
    c.kill_coordinator();
    c.start_coordinator("");
    for a in [A, B] {
        c.start_agent(a, "");
    }
    c.wait_connected(2);
    assert_only_on(&c, B, true, None, "after restarts");
}

const OTHER_CPU: &str = "runtime:\n  fake:\n    memory_preserving_sleep: true\n    \
     restore_identity: another-cpu\n    disk: { free_gib: 1000, total_gib: 2000 }\n";

/// A target that cannot restore the orb's memory gets it only if its processes may be
/// lost, and that is said before anything happens.
#[test]
fn memory_is_left_behind_only_when_told_to() {
    let mut c = Cluster::new(&[A, B], 4);
    c.set_agent_yaml(B, OTHER_CPU);
    let c = asleep_on_a_with(c, "", "");
    let refused = move_to(&c, B, &[]);
    assert_eq!(refused.code, 4, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("loses them") && refused.stderr.contains("--lose-processes"),
        "{}",
        refused.stderr
    );
    assert!(moves(&c).is_empty());
    assert_eq!(holders(&c, c.orb_id("amp-1")), [A]);

    let moved = move_to(&c, B, &["--lose-processes"]);
    assert_ok(&moved, "move");
    assert!(moved.stdout.contains("without memory"), "{}", moved.stdout);
    settle(&c, "disk only");
    assert_only_on(&c, B, false, None, "disk only");
}

/// Everything that makes a move impossible is refused with nothing changed.
#[test]
fn impossible_moves_are_refused() {
    const C: &str = "agent-c";
    const D: &str = "agent-d";
    const E: &str = "agent-e";
    const F: &str = "agent-f";
    const G: &str = "agent-g";
    let fake = |extra: &str| {
        format!(
            "runtime:\n  fake:\n    memory_preserving_sleep: true\n{extra}\n    \
             disk: {{ free_gib: 1000, total_gib: 2000 }}\n"
        )
    };
    let mut c = Cluster::new(&[A, B, C, D, E, F, G], 4);
    c.set_agent_yaml(C, &fake("    no_moves: true"));
    c.set_agent_yaml(D, &fake("    arch: arm64"));
    c.set_agent_yaml(
        G,
        "runtime:\n  fake:\n    memory_preserving_sleep: true\n    \
         disk: { free_gib: 1, total_gib: 2000 }\n",
    );
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    for a in [B, C, D, G] {
        c.start_agent(a, "");
    }
    c.start_agent_with_env(E, &[("ORBD_IMAGE_ALLOW", "registry.example/other/*")]);
    c.start_agent_with_env(F, &[("ORBD_CAPACITY_MEMORY_MIB", "1024")]);
    c.wait_connected(7);

    let refused = |to: &str, code: i32, why: &str| {
        let j = move_to(&c, to, &["--lose-processes"]);
        assert_eq!(j.code, code, "{to}: {}{}", j.stdout, j.stderr);
        assert!(j.stderr.contains(why), "{to}: {}", j.stderr);
        assert!(moves(&c).is_empty(), "{to}");
    };
    refused(B, 4, "is running: only a paused orb");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    refused(A, 4, "already");
    refused("nobody", 3, "no agent");
    refused(C, 4, "cannot move fake orbs");
    refused(D, 4, "arm64");
    refused(E, 4, "ORBD_IMAGE_ALLOW");
    refused(F, 4, "too small");
    refused(G, 4, "more to wake");
    let j = c.admin(&["orb", "move", "amp-2", "--to", B]);
    assert_eq!(j.code, 3, "{}", j.stderr);
    c.kill_agent(B);
    c.wait_connected(6);
    let j = move_to(&c, B, &[]);
    assert_eq!(j.code, 5, "{}", j.stderr);
    assert_only_on(&c, A, true, None, "after refusals");
}

/// An orb with a job under way, or one being deleted, stays where it is.
#[test]
fn a_busy_orb_is_not_moved() {
    let c = asleep_on_a("fake::delete::delay=return(3000)", "");
    let id = c.orb_id("amp-1");
    let delete = c.dispatch_bg("delete", "amp-1", &[]);
    c.wait_open_command("amp-1");
    let j = move_to(&c, B, &[]);
    assert_eq!(j.code, 4, "{}{}", j.stdout, j.stderr);
    assert!(j.stderr.contains("being deleted"), "{}", j.stderr);
    assert_ok(&delete.join().unwrap(), "delete");
    assert!(moves(&c).is_empty());
    assert!(holders(&c, id).is_empty());
}

/// An agent gets at the data of a move only as the source or target the coordinator
/// chose, once.
#[test]
fn only_the_two_agents_of_a_move_reach_its_data() {
    const C: &str = "agent-c";
    let mut c = asleep_on_a("agent::move::part_ms=return(200)", "");
    give_payload(&c, 40);
    c.start_agent(C, "");
    c.wait_connected(3);
    let want = digest(&payload_file(&state_dir(&c, A), c.orb_id("amp-1")));
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    // Both ends are taken by now.
    std::thread::sleep(Duration::from_secs(1));
    let id = moves(&c)[0].0.clone();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let port = c.control_port();
    let channel = |agent: Option<&str>| {
        use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
        let read =
            |a: &str, f: &str| std::fs::read(state_dir(&c, a).join("identity").join(f)).unwrap();
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(read(A, "ca.pem")))
            .domain_name("localhost");
        if let Some(a) = agent {
            tls = tls.identity(Identity::from_pem(
                read(a, "agent.pem"),
                read(a, "agent.key"),
            ));
        }
        let to = Channel::from_shared(format!("https://127.0.0.1:{port}")).unwrap();
        rt.block_on(to.tls_config(tls).unwrap().connect()).unwrap()
    };
    for (agent, code) in [
        (None, tonic::Code::Unauthenticated),
        (Some(A), tonic::Code::PermissionDenied),
        (Some(B), tonic::Code::PermissionDenied),
        (Some(C), tonic::Code::PermissionDenied),
    ] {
        let mut client = AgentControlClient::new(channel(agent));
        let fetched = rt.block_on(client.fetch_orb(pb::FetchOrbRequest {
            move_id: id.clone(),
        }));
        assert_eq!(fetched.unwrap_err().code(), code, "fetch as {agent:?}");
        let part = pb::OrbPart {
            move_id: id.clone(),
            data: b"mine".to_vec(),
        };
        let sent = rt.block_on(client.send_orb(tokio_stream::iter([part])));
        assert_eq!(sent.unwrap_err().code(), code, "send as {agent:?}");
    }
    assert_ok(&job.join().unwrap(), "the move, undisturbed");
    settle(&c, "undisturbed");
    assert_only_on(&c, B, true, Some(&want), "undisturbed");
}

/// Amp's spawn never waits for a copy: it cancels the move and wakes the orb where it
/// was. The orb can be moved later.
#[test]
fn a_spawn_during_the_copy_cancels_the_move() {
    let c = asleep_on_a("agent::move::part_ms=return(1000)", "");
    give_payload(&c, 40);
    let want = digest(&payload_file(&state_dir(&c, A), c.orb_id("amp-1")));
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    let shown = c.admin(&["orb", "show", "amp-1", "--json"]);
    assert!(
        shown.stdout.contains(r#""moving_to": "agent-b""#),
        "{}",
        shown.stdout
    );
    let again = move_to(&c, B, &[]);
    assert_eq!(again.code, 4, "{}", again.stderr);
    // A pause has nothing to do and does not disturb the move.
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    assert_eq!(moves(&c)[0].1, "copying");

    let started = std::time::Instant::now();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn during the copy");
    assert!(started.elapsed() < Duration::from_secs(10));
    let cancelled = job.join().unwrap();
    assert_eq!(cancelled.code, 1, "{}", cancelled.stderr);
    assert!(
        cancelled.stderr.contains("stays on agent-a") && cancelled.stderr.contains("a job for it"),
        "{}",
        cancelled.stderr
    );
    settle(&c, "cancelled");
    let id = c.orb_id("amp-1");
    assert_eq!(holders(&c, id), [A]);
    let s = c.fake_orb(A, "amp-1");
    assert!(s.running);
    assert_eq!((s.counters.restores, s.counters.disk_creates), (1, 1));
    assert_eq!(digest(&payload_file(&state_dir(&c, A), id)), want);
}

/// The type amp-1 is swapped to.
const BIG: [(&str, &str); 1] = [("ORB_TYPE", "fake-4vcpu-4gb")];

/// amp-1 asleep on agent-a, for orb types.
fn typed_asleep_on_a(a: &str, b: &str) -> Cluster {
    let mut c = Cluster::new(&[A, B], 4);
    c.serve_orb_types("");
    asleep_on_a_with(c, a, b)
}

/// The old orb is gone from both agents, and a new one of the new type runs.
fn assert_swapped(c: &Cluster, old: OrbId) {
    settle(c, "swapped");
    assert_ne!(c.orb_id("amp-1"), old);
    assert!(holders(c, old).is_empty());
    assert_eq!(holders(c, c.orb_id("amp-1")).len(), 1);
    assert_eq!(c.orb_rows()[0].3, "fake-4vcpu-4gb");
}

/// Amp changes an orb's size with a delete and a spawn: during a copy the delete cancels
/// the move and deletes the orb where it was; if that fails, the spawn finishes it.
#[test]
fn a_swap_during_the_copy_cancels_the_move() {
    for (fails, failpoint) in [(false, ""), (true, ";fake::delete=1*return")] {
        let c = typed_asleep_on_a(&format!("agent::move::part_ms=return(1000){failpoint}"), "");
        give_payload(&c, 40);
        let old = c.orb_id("amp-1");
        let job = move_bg(&c, B);
        wait_phase(&c, "copying");
        let delete = c.dispatch("delete", "amp-1", &[]);
        assert_eq!(delete.code != 0, fails, "{}", delete.stderr);
        let cancelled = job.join().unwrap();
        assert!(
            cancelled.stderr.contains("a job for it"),
            "{}",
            cancelled.stderr
        );
        if fails {
            assert_eq!(holders(&c, old), [A]);
            let j = move_to(&c, B, &[]);
            assert_eq!(j.code, 4, "an orb whose delete failed: {}", j.stderr);
        }
        assert_ok(&c.dispatch("spawn", "amp-1", &BIG), "swap");
        assert_swapped(&c, old);
    }
}

/// A delete that fails on an orb's new agent is finished there by the next spawn.
#[test]
fn a_failed_delete_after_a_move_is_finished_by_the_next_spawn() {
    let c = typed_asleep_on_a("", "fake::delete=1*return");
    let old = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    settle(&c, "moved");
    assert_ne!(c.dispatch("delete", "amp-1", &[]).code, 0, "delete fails");
    assert_eq!(holders(&c, old), [B]);
    assert_ok(&c.dispatch("spawn", "amp-1", &BIG), "swap");
    assert_swapped(&c, old);
}

/// The old agent goes away before it deleted its copy: the orb is swapped on its new agent
/// meanwhile, and the copy still goes when the old one is back.
#[test]
fn a_swap_does_not_wait_for_the_old_agent() {
    let mut c = typed_asleep_on_a("agent::move::released=return", "");
    let old = c.orb_id("amp-1");
    assert_ok(&move_to(&c, B, &[]), "move");
    c.wait_agent_crash(A, Duration::from_secs(20));
    c.wait_connected(1);
    assert_eq!(moves(&c)[0].1, "releasing");
    assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");
    assert_ok(&c.dispatch("spawn", "amp-1", &BIG), "swap");
    assert_eq!(holders(&c, c.orb_id("amp-1")), [B]);
    c.start_agent(A, "");
    c.wait_connected(2);
    assert_swapped(&c, old);
}

/// An operator's forced delete does not wait for a move either.
#[test]
fn a_forced_delete_during_the_copy_deletes_the_orb() {
    let c = asleep_on_a("agent::move::part_ms=return(1000)", "");
    give_payload(&c, 40);
    let id = c.orb_id("amp-1");
    let job = move_bg(&c, B);
    wait_phase(&c, "copying");
    assert_ok(
        &c.admin(&["orb", "delete", "amp-1", "--force"]),
        "forced delete",
    );
    assert_ne!(job.join().unwrap().code, 0);
    settle(&c, "deleted");
    assert!(holders(&c, id).is_empty());
}

/// Once the orb is recorded on its new agent, a spawn waits until that agent has put it
/// in place, and runs there.
#[test]
fn a_spawn_after_the_commit_wakes_the_orb_on_its_new_agent() {
    let c = asleep_on_a("", "fake::publish_import=sleep(3000)");
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    assert_only_on_after_spawn(&c, B);
    assert_ok(&job.join().unwrap(), "move");
    settle(&c, "committed");
}

fn assert_only_on_after_spawn(c: &Cluster, agent: &str) {
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "spawn");
    let s = c.fake_orb(agent, "amp-1");
    assert!(s.running);
    assert_eq!((s.counters.restores, s.counters.disk_creates), (1, 1));
}

/// A stream cut short, or with one bit changed, is never taken for the orb.
#[test]
fn damaged_transfers_leave_the_orb_where_it_was() {
    for damage in ["cut", "flip"] {
        let c = asleep_on_a(&format!("agent::move::damage=1*return({damage})"), "");
        give_payload(&c, 3);
        let want = digest(&payload_file(&state_dir(&c, A), c.orb_id("amp-1")));
        let j = move_to(&c, B, &[]);
        assert_eq!(j.code, 1, "[{damage}] {}{}", j.stdout, j.stderr);
        assert!(j.stderr.contains("stays on agent-a"), "{}", j.stderr);
        settle(&c, damage);
        assert_eq!(holders(&c, c.orb_id("amp-1")), [A], "[{damage}]");
        // The next try is not affected.
        assert_ok(&move_to(&c, B, &[]), damage);
        settle(&c, damage);
        assert_only_on(&c, B, true, Some(&want), damage);
    }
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

const CRASH: Duration = Duration::from_secs(30);

/// The source stops at every step. Before the target has everything, the orb stays; after
/// that it has moved and the source's copy goes once it is back.
#[test]
fn a_source_crash_at_each_step_leaves_one_orb() {
    let cases = [
        ("agent::move::fenced=return", A),
        ("agent::move::part_sent=2*off->return", A),
        (
            "agent::move::damage=return(cut);agent::move::unfenced=return",
            A,
        ),
        ("agent::move::deleted=return", B),
        ("agent::move::released=return", B),
    ];
    each(&cases, |(points, survivor)| {
        let mut c = asleep_on_a(points, "");
        give_payload(&c, 5);
        let want = digest(&payload_file(&state_dir(&c, A), c.orb_id("amp-1")));
        let job = move_bg(&c, B);
        c.wait_agent_crash(A, CRASH);
        let job = job.join().unwrap();
        assert_eq!(job.code == 0, *survivor == B, "[{points}] {}", job.stderr);
        c.start_agent(A, "");
        c.wait_connected(2);
        settle(&c, points);
        assert_only_on(&c, survivor, true, Some(&want), points);
    });
}

/// The target stops at every step: the orb stays, or, once it is recorded there, waits
/// for the target to come back and is there.
#[test]
fn a_target_crash_at_each_step_leaves_one_orb() {
    let cases = [
        ("", "agent::move::part_received=2*off->return", A),
        ("", "agent::move::received=return", A),
        ("", "agent::move::staged=return", A),
        (
            "agent::move::damage=return(cut)",
            "agent::move::discarded=return",
            A,
        ),
        ("", "agent::move::published=return", B),
        ("", "agent::move::activated=return", B),
    ];
    each(&cases, |(a, points, survivor)| {
        let mut c = asleep_on_a(a, points);
        give_payload(&c, 5);
        let want = digest(&payload_file(&state_dir(&c, A), c.orb_id("amp-1")));
        let job = move_bg(&c, B);
        c.wait_agent_crash(B, CRASH);
        if *survivor == B {
            // Its host is away: refused as for any orb, and not started at the source.
            let early = c.dispatch("spawn", "amp-1", &[]);
            assert_ne!(early.code, 0, "[{points}]");
            assert!(!c.fake_orb(A, "amp-1").running, "[{points}]");
        }
        c.start_agent(B, "");
        c.wait_connected(2);
        let job = job.join().unwrap();
        assert_eq!(job.code == 0, *survivor == B, "[{points}] {}", job.stderr);
        settle(&c, points);
        assert_only_on(&c, survivor, true, Some(&want), points);
    });
}

/// The coordinator stops at every step: a move not committed is given up, a committed one
/// finished.
#[test]
fn a_coordinator_crash_at_each_step_leaves_one_orb() {
    let cases = [
        ("", "coordinator::move::fencing=return", A),
        ("", "coordinator::move::copying=return", A),
        ("", "coordinator::move::staged=return", A),
        (
            "agent::move::damage=return(cut)",
            "coordinator::move::aborting=return",
            A,
        ),
        (
            "agent::move::damage=return(cut)",
            "coordinator::move::ending=return",
            A,
        ),
        ("", "coordinator::move::committed=return", B),
        ("", "coordinator::move::activated=return", B),
        ("", "coordinator::move::ending=return", B),
    ];
    each(&cases, |(a, points, survivor)| {
        let mut c = asleep_on_a(a, "");
        give_payload(&c, 5);
        let want = digest(&payload_file(&state_dir(&c, A), c.orb_id("amp-1")));
        c.kill_coordinator();
        c.start_coordinator(points);
        c.wait_connected(2);
        // A coordinator that has just started may refuse it until it has heard all of both
        // agents: "retry later" (5), which is also the answer of one that crashed.
        let start = std::time::Instant::now();
        let mut job = move_to(&c, B, &[]);
        while job.code == 5 && c.coordinator_runs() && start.elapsed() < CRASH {
            std::thread::sleep(Duration::from_millis(100));
            job = move_to(&c, B, &[]);
        }
        println!("[{points}] exit {}: {}{}", job.code, job.stdout, job.stderr);
        c.wait_coordinator_crash(CRASH);
        c.start_coordinator("");
        c.wait_connected(2);
        settle(&c, points);
        assert_only_on(&c, survivor, true, Some(&want), points);
    });
}

/// Both agents and the coordinator stop at once, right after the commit.
#[test]
fn everything_stops_after_the_commit() {
    let mut c = asleep_on_a("", "fake::publish_import=sleep(600000)");
    let job = move_bg(&c, B);
    wait_phase(&c, "committed");
    c.kill_agent(A);
    c.kill_agent(B);
    c.kill_coordinator();
    let _ = job.join().unwrap();
    c.start_coordinator("");
    c.start_agent(A, "");
    c.wait_connected(1);
    // The source is back first: it still has the orb and must not start it.
    let early = c.dispatch("spawn", "amp-1", &[]);
    assert_ne!(early.code, 0);
    assert!(!c.fake_orb(A, "amp-1").running);
    c.start_agent(B, "");
    c.wait_connected(2);
    settle(&c, "all stopped");
    assert_only_on(&c, B, true, None, "all stopped");
}

/// A target that is lost for good before it had the orb in place, or comes back without
/// its state: the source's copy is the orb again.
#[test]
fn a_lost_target_gives_the_orb_back() {
    each(&["removed", "wiped"], |how| {
        let mut c = asleep_on_a("", "fake::publish_import=sleep(600000)");
        let job = move_bg(&c, B);
        wait_phase(&c, "committed");
        c.kill_agent(B);
        c.wait_connected(1);
        if *how == "removed" {
            assert_ok(&c.admin(&["agent", "remove", B, "--force"]), "agent remove");
        } else {
            let state = state_dir(&c, B);
            for f in ["agent.sqlite", "agent.sqlite-wal", "agent.sqlite-shm"] {
                let _ = std::fs::remove_file(state.join(f));
            }
            std::fs::remove_dir_all(state.join("moves")).unwrap();
            c.start_agent(B, "");
        }
        let job = job.join().unwrap();
        assert_eq!(job.code, 1, "[{how}] {}", job.stderr);
        wait_until(Duration::from_secs(30), "the move to end", || {
            moves(&c).is_empty()
        });
        assert_only_on(&c, A, true, None, how);
    });
}

/// A checkpoint the target finds it cannot restore after all, or a target that fails to
/// take the orb: nothing moves.
#[test]
fn a_failed_import_leaves_nothing_behind() {
    let c = asleep_on_a("", "fake::stage_import=1*return(no-such-luck)");
    let j = move_to(&c, B, &[]);
    assert_eq!(j.code, 1, "{}", j.stderr);
    assert!(j.stderr.contains("no-such-luck"), "{}", j.stderr);
    settle(&c, "failed import");
    assert_only_on(&c, A, true, None, "failed import");
}
