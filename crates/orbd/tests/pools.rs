//! Pools of agents (`ORBD_POOL`, an orb type's `pool`), through real processes: which agents a
//! new orb may go to, that an orb stays where it is, and what operators see. Moves between
//! agents are in `moves/pools.rs`.
#![cfg(feature = "failpoints")]
mod common;
use common::*;
use orbd_proto::control::v1 as pb;
use orbd_proto::control::v1::agent_control_client::AgentControlClient;
use std::time::Duration;

/// The orb type of pool `spot` ([`Cluster::serve_orb_types`]); the default one names no pool.
const SPOT: [(&str, &str); 1] = [("ORB_TYPE", "fake-4vcpu-4gb")];

/// Agents by id and `ORBD_POOL`, each with room for `vcpus`, all connected.
fn cluster(agents: &[(&str, &str, u64)]) -> Cluster {
    let mut c = Cluster::new(&[], 1);
    c.patient();
    c.serve_orb_types("    pool: spot\n");
    c.start_coordinator("");
    for (id, pool, vcpus) in agents {
        start(&mut c, id, pool, *vcpus, &[]);
    }
    c.wait_connected(agents.len());
    c
}

fn start(c: &mut Cluster, id: &str, pool: &str, vcpus: u64, env: &[(&str, &str)]) {
    if !pool.is_empty() {
        c.pools.insert(id.into(), pool.into());
    }
    let (v, m) = (vcpus.to_string(), (vcpus * 1024).to_string());
    let room = [
        ("ORBD_CAPACITY_VCPUS", v.as_str()),
        ("ORBD_CAPACITY_MEMORY_MIB", m.as_str()),
    ];
    c.start_agent_with_env(id, &[&room, env].concat());
}

fn configure(c: &Cluster, from: &str, to: &str) {
    let path = c.root().join("coordinator.yaml");
    let old = std::fs::read_to_string(&path).unwrap();
    assert!(old.contains(from), "{old}");
    std::fs::write(&path, old.replace(from, to)).unwrap();
}

/// The agent of each orb.
fn places(c: &Cluster) -> Vec<(String, String)> {
    c.orb_rows().into_iter().map(|r| (r.0, r.2)).collect()
}

fn on(orb: &str, agent: &str) -> (String, String) {
    (orb.into(), agent.into())
}

fn refused(c: &Cluster, orb: &str, extra: &[(&str, &str)], why: &str) {
    let j = c.dispatch("spawn", orb, extra);
    assert_ne!(j.code, 0, "{orb} was placed: {:?}", places(c));
    assert!(j.stderr.contains(why), "{orb}, {why}: {}", j.stderr);
}

fn json(c: &Cluster, args: &[&str]) -> serde_json::Value {
    let j = c.admin(args);
    serde_json::from_str(&j.stdout).unwrap_or_else(|e| panic!("{e}: {} {}", j.stdout, j.stderr))
}

/// The problems of `orbd status` about pools and agents for orb types: severity and message.
fn pool_problems(c: &Cluster) -> Vec<(String, String)> {
    let v = json(c, &["status", "--json"]);
    let all = v["problems"].as_array().unwrap().iter();
    let mine = all.filter(|p| p["kind"] == "no_agent_for_type" || p["kind"] == "pool_unused");
    let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
    mine.map(|p| (text(&p["severity"]), text(&p["message"])))
        .collect()
}

/// Of new orbs of type `ty`.
fn none_for(severity: &str, pool: &str, ty: &str, why: &str) -> (String, String) {
    let what = format!("no agent of pool {pool} can take new orbs of type {ty} now: {why}");
    problem(severity, &what)
}

/// However much room the other pool has.
#[test]
fn new_orbs_go_only_to_their_pool() {
    let c = cluster(&[("base", "", 2), ("spot-1", "spot", 8), ("big", "other", 64)]);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1");
    assert_ok(&c.dispatch("spawn", "amp-2", &SPOT), "amp-2");
    assert_ok(&c.dispatch("spawn", "amp-3", &SPOT), "amp-3");
    let all = [
        on("amp-1", "base"),
        on("amp-2", "spot-1"),
        on("amp-3", "spot-1"),
    ];
    assert_eq!(places(&c), all);
    refused(&c, "amp-4", &[], "no host in pool default has capacity");
    refused(&c, "amp-5", &SPOT, "no host in pool spot has capacity");
    // Nor when the pool's agents are away.
    let mut c = c;
    c.terminate_agent("spot-1", Duration::from_secs(30));
    c.wait_connected(2);
    refused(&c, "amp-5", &SPOT, "no available host in pool spot can run");
    assert_eq!(places(&c), all);
}

/// Overflow agents are the last choice among those of the pool, and no choice for another.
#[test]
fn overflow_applies_within_a_pool() {
    let mut c = cluster(&[("spot-1", "spot", 4)]);
    let overflow = [("ORBD_OVERFLOW", "true")];
    start(&mut c, "base-spare", "", 64, &overflow);
    start(&mut c, "spot-spare", "spot", 4, &overflow);
    c.wait_connected(3);
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &SPOT), orb);
    }
    assert_eq!(
        places(&c),
        [on("amp-1", "spot-1"), on("amp-2", "spot-spare")]
    );
    refused(&c, "amp-3", &SPOT, "no host in pool spot has capacity");
    assert_ok(&c.dispatch("spawn", "amp-4", &[]), "amp-4");
    assert_eq!(places(&c)[2], on("amp-4", "base-spare"));
}

fn problem(severity: &str, what: &str) -> (String, String) {
    (severity.into(), what.into())
}

/// Room kept for wakes (`wake_room_orbs`) in one pool concerns no other: neither do its new
/// orbs go to another, nor are agents of another judged by them, or named.
#[test]
fn room_kept_for_wakes_stays_within_a_pool() {
    let mut c = Cluster::new(&[], 1);
    c.patient();
    c.serve_orb_types("    pool: spot\n");
    configure(&c, "amp_cli:", "wake_room_orbs: 1\namp_cli:");
    c.start_coordinator("");
    // Room for the sleeper and an orb of the default type, not for another of spot's.
    start(&mut c, "spot-1", "spot", 6, &[]);
    start(&mut c, "base", "", 64, &[]);
    start(&mut c, "base-spare", "", 64, &[("ORBD_OVERFLOW", "true")]);
    c.wait_connected(3);
    assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "amp-1 sleeps");
    c.terminate_agent("base-spare", Duration::from_secs(30));
    c.wait_connected(2);

    let full = |c: &Cluster, orb: &str| {
        let j = c.dispatch("spawn", orb, &SPOT);
        assert_ne!(j.code, 0, "{orb} was placed: {:?}", places(c));
        let why = "spot-1: keeps room to wake orbs asleep there";
        assert!(j.stderr.contains(why), "{}", j.stderr);
        assert!(
            j.stderr.contains("no host in pool spot has"),
            "{}",
            j.stderr
        );
        assert!(!j.stderr.contains("base"), "{}", j.stderr);
    };
    full(&c, "amp-2");
    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "amp-3");
    let there = [on("amp-1", "spot-1"), on("amp-3", "base")];
    assert_eq!(places(&c), there);
    let status = json(&c, &["status", "--json"]);
    let all = status["problems"].as_array().unwrap().iter();
    let keeps: Vec<_> = all.filter(|p| p["kind"] == "agent_keeps_room").collect();
    assert_eq!(keeps.len(), 1, "{status}");
    let says = "spot-1: takes no new orbs";
    assert!(keeps[0]["message"].as_str().unwrap().contains(says));

    // Nor does one go there that never started.
    let picky = [("ORBD_IMAGE_ALLOW", "example.invalid/tools/*")];
    start(&mut c, "spot-2", "spot", 4, &picky);
    c.wait_connected(3);
    assert_ne!(c.dispatch("spawn", "amp-4", &SPOT).code, 0);
    assert_eq!(places(&c)[2], on("amp-4", "spot-2"));
    full(&c, "amp-4");
    assert_eq!(places(&c)[2], on("amp-4", "spot-2"));
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1 wakes");
}

/// A pool no agent is in, such as a misspelt one, is said by the refusal and by `orbd status`;
/// so are agents that are away, and those of a pool that no type uses.
#[test]
fn a_pool_without_agents_is_reported() {
    let mut c = cluster(&[("base", "sopt", 8)]);
    refused(&c, "amp-1", &SPOT, "no agent in pool spot runs fake orbs");
    refused(&c, "amp-2", &[], "no agent in pool default runs fake orbs");
    refused(&c, "amp-2", &[], ". Ask the operator of these agents (");
    let (spot, nobody) = ("fake-4vcpu-4gb", "no agent is known to be in it; ");
    let astray = "base is in pool sopt, which no orb type uses";
    let why = format!("{nobody}{astray}");
    let default = none_for("error", "default", OFFERING, &why);
    let misspelt = none_for("error", "spot", spot, &why);
    assert_eq!(pool_problems(&c), [default.clone(), misspelt]);
    assert_eq!(c.admin(&["status", "--check"]).code, 6);
    start(&mut c, "spot-1", "spot", 8, &[]);
    c.wait_connected(2);
    assert_eq!(pool_problems(&c), std::slice::from_ref(&default));
    c.terminate_agent("spot-1", Duration::from_secs(30));
    c.wait_connected(1);
    let away = format!("{astray}; not connected: spot-1");
    let away = none_for("error", "spot", spot, &away);
    assert_eq!(pool_problems(&c), [default, away]);
    // After a restart it is not known which it was in.
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    let why = format!(
        "{why}; not connected since the coordinator started, so their pool is not known: spot-1"
    );
    let lacks = |pool, ty| none_for("error", pool, ty, &why);
    assert_eq!(
        pool_problems(&c),
        [lacks("default", OFFERING), lacks("spot", spot)]
    );
    refused(&c, "amp-1", &SPOT, "so their pool is not known: spot-1)");
}

/// Nor does an agent in the pool help that cannot run the type.
#[test]
fn a_pool_whose_agents_cannot_run_a_type_is_reported() {
    let mut c = Cluster::new(&[], 1);
    c.patient();
    c.serve_orb_types("    arch: arm64\n    pool: spot\n");
    c.start_coordinator("");
    start(&mut c, "base", "", 8, &[]);
    start(&mut c, "spot-1", "spot", 8, &[]);
    c.wait_connected(2);
    let unable = none_for("warning", "spot", "fake-4vcpu-4gb", "none can run them");
    assert_eq!(pool_problems(&c), [unable]);
    let arm = "runtime:\n  fake:\n    memory_preserving_sleep: true\n    arch: arm64\n";
    c.set_agent_yaml("arm", arm);
    start(&mut c, "arm", "spot", 8, &[]);
    c.wait_connected(3);
    assert_eq!(pool_problems(&c), []);
    assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
    c.terminate_agent("arm", Duration::from_secs(30));
    c.wait_connected(2);
    let away = none_for("warning", "spot", "fake-4vcpu-4gb", "not connected: arm");
    assert_eq!(pool_problems(&c), [away]);
}

/// An orb wakes where it is, whichever pools its agent and its type are in by then.
#[test]
fn an_orb_stays_when_pools_change() {
    let mut c = cluster(&[("base", "", 8), ("spot-1", "spot", 8)]);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1");
    assert_ok(&c.dispatch("spawn", "amp-2", &SPOT), "amp-2");
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("pause", orb, &[]), orb);
    }
    let ids = [c.orb_id("amp-1"), c.orb_id("amp-2")];
    c.terminate_agent("base", Duration::from_secs(30));
    c.kill_coordinator();
    configure(&c, "pool: spot", "pool: other");
    c.start_coordinator("");
    c.wait_connected(1);
    c.pools.insert("base".into(), "moved".into());
    c.start_agent("base", "");
    start(&mut c, "third", "other", 8, &[]);
    c.wait_connected(3);
    for orb in ["amp-1", "amp-2"] {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    assert_eq!(places(&c), [on("amp-1", "base"), on("amp-2", "spot-1")]);
    assert_eq!([c.orb_id("amp-1"), c.orb_id("amp-2")], ids);
    assert_eq!(c.fake_orb("spot-1", "amp-2").counters.restores, 1);

    // New ones follow the configuration.
    assert_ok(&c.dispatch("spawn", "amp-3", &SPOT), "amp-3");
    assert_eq!(places(&c)[2], on("amp-3", "third"));
}

/// An orb that never started has nothing on its agent: placed anew, it goes to its type's pool.
#[test]
fn an_unstarted_orb_is_placed_anew_in_its_types_pool() {
    let picky = [("ORBD_IMAGE_ALLOW", "example.invalid/tools/*")];
    let mut c = cluster(&[("base", "", 64)]);
    start(&mut c, "spot-1", "spot", 8, &picky);
    c.wait_connected(2);
    assert_ne!(c.dispatch("spawn", "amp-1", &SPOT).code, 0);
    assert_eq!(places(&c), [on("amp-1", "spot-1")]);
    let first = c.orb_id("amp-1");
    assert_ne!(c.dispatch("spawn", "amp-1", &SPOT).code, 0);
    assert_eq!(
        c.orb_id("amp-1"),
        first,
        "base could take it, but is not in the pool"
    );
    start(&mut c, "spot-2", "spot", 4, &[]);
    c.wait_connected(3);
    assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
    assert_eq!(places(&c), [on("amp-1", "spot-2")]);
}

/// Such an orb does not start on its agent once that, or its type, is in another pool, though
/// the agent would take it now; it is refused while nobody in the pool can.
#[test]
fn an_unstarted_orb_does_not_start_outside_its_types_pool() {
    let once = [("FAILPOINTS", "agent::admit=1*return")];
    for agent_changes in [true, false] {
        let mut c = cluster(&[]);
        start(&mut c, "x", "spot", 8, &once);
        c.wait_connected(1);
        assert_ne!(c.dispatch("spawn", "amp-1", &SPOT).code, 0);
        assert_eq!(places(&c), [on("amp-1", "x")]);
        let pool = if agent_changes {
            c.terminate_agent("x", Duration::from_secs(30));
            c.pools.insert("x".into(), "other".into());
            let room = [("VCPUS", "8"), ("MEMORY_MIB", "8192")];
            c.agent_env = room
                .map(|(k, v)| (format!("ORBD_CAPACITY_{k}"), v.into()))
                .into();
            c.start_agent("x", "");
            "spot"
        } else {
            c.kill_coordinator();
            configure(&c, "pool: spot", "pool: other");
            c.start_coordinator("");
            "other"
        };
        c.wait_connected(1);
        // Nothing promises that it starts there.
        let host = if agent_changes { "other" } else { "spot" };
        let leaves = format!("its host is in pool {host}, its type in {pool}");
        for args in [&["orb", "show", "amp-1"][..], &["status"], &["orb", "list"]] {
            let out = c.admin(args).stdout;
            assert!(!out.contains("fits"), "{args:?}: {out}");
            assert!(
                args.contains(&"list") || out.contains(&leaves),
                "{args:?}: {out}"
            );
        }
        let shown = json(&c, &["orb", "show", "amp-1", "--json"]);
        assert_eq!(shown["placed_anew"], leaves, "{shown}");
        let why = format!("no agent in pool {pool} runs fake orbs");
        refused(&c, "amp-1", &SPOT, &why);
        assert!(c.fake_orbs("x").iter().all(|o| !o.disk), "started on x");
        start(&mut c, "y", pool, 4, &[]);
        c.wait_connected(2);
        assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
        assert_eq!(places(&c), [on("amp-1", "y")]);
    }
}

/// The same for one whose first start failed while its agent could not look at what is there. Its
/// agent then says whether its guest may have worked: such an orb stays, whatever its pool.
#[test]
fn a_faulted_orb_is_placed_anew_only_if_nothing_of_it_ran() {
    for ran in [false, true] {
        let fails = if ran { "bootstrap" } else { "start" };
        let looks = if ran { 1 } else { 2 };
        let points =
            format!("fake::{fails}=1*return(x);fake::inspect={looks}*off->1*return(busy)->off");
        let mut c = cluster(&[]);
        start(&mut c, "x", "", 8, &[("FAILPOINTS", &points)]);
        c.wait_connected(1);
        assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
        let shown = json(&c, &["orb", "show", "amp-1", "--json"]);
        assert_eq!(shown["state"], "faulted (uncreated)", "{shown}");
        assert!(shown["fault"].as_str().unwrap().contains("busy"), "{shown}");
        c.terminate_agent("x", Duration::from_secs(30));
        start(&mut c, "y", "", 4, &[]);
        c.pools.insert("x".into(), "spot".into());
        c.start_agent("x", "");
        c.wait_connected(2);
        let shown = json(&c, &["orb", "show", "amp-1", "--json"]);
        assert_eq!(shown["placed_anew"].is_null(), ran, "{shown}");
        let out = c.admin(&["orb", "show", "amp-1"]).stdout;
        assert_eq!(
            out.contains("it never started, and does not"),
            !ran,
            "{out}"
        );
        let removal = c.admin(&["agent", "remove", "x"]).stderr;
        assert_eq!(removal.contains("never started"), !ran, "{removal}");
        assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1");
        assert_eq!(places(&c), [on("amp-1", if ran { "x" } else { "y" })]);
        // Its old host is told to delete what it has of it.
        let deleted = || {
            let db = c.root().join("coordinator/coordinator.sqlite");
            let db = rusqlite::Connection::open(db).unwrap();
            db.busy_timeout(Duration::from_secs(5)).unwrap();
            let sql = "SELECT COUNT(*) FROM orbs WHERE retired_ms IS NOT NULL
                       AND json_extract(observation_json, '$.state.state.kind') = 'deleted'";
            db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap()
        };
        if !ran {
            wait_until(Duration::from_secs(20), "the delete on x", || {
                deleted() == 1
            });
        }
        assert_eq!(c.fake_orbs("x").iter().any(|o| o.disk), ran);
    }
}

/// Nor is it sure after a restart within the start, here right after the guest got its work.
#[test]
fn an_orb_whose_agent_died_while_starting_it_may_have_run() {
    let mut c = cluster(&[("y", "", 4)]);
    let dies = [("FAILPOINTS", "agent::spawn::after_bootstrap=return")];
    start(&mut c, "x", "", 8, &dies);
    c.wait_connected(2);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    let bootstrapped = |o: &orbd::runtime::fake::FakeOrbState| !o.bootstraps.is_empty();
    wait_until(Duration::from_secs(30), "the bootstrap", || {
        c.fake_orbs("x").iter().any(bootstrapped)
    });
    c.kill_agent("x");
    c.pools.insert("x".into(), "spot".into());
    c.start_agent("x", "fake::inspect=return(busy)");
    assert_ne!(job.join().unwrap().code, 0);
    let shown = json(&c, &["orb", "show", "amp-1", "--json"]);
    assert_eq!(shown["state"], "faulted (uncreated)", "{shown}");
    assert!(shown["placed_anew"].is_null(), "{shown}");
    assert_eq!(places(&c), [on("amp-1", "x")]);
}

/// The same if the VM ran already, after a first start whose answer was lost: only the agent's
/// record says that it gave the guest its work.
#[test]
fn an_orb_found_running_may_have_run() {
    let mut c = cluster(&[]);
    let points = "fake::start=1*return(x);fake::inspect=1*off->2*return(busy)->off;\
                  agent::spawn::after_bootstrap=return";
    start(&mut c, "x", "", 8, &[("FAILPOINTS", points)]);
    c.wait_connected(1);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    let file = format!("agents/x/state/fake/{}.json", c.orb_id("amp-1"));
    let file = c.root().join(file);
    let runs = orbd::runtime::fake::FakeOrbState {
        disk: true,
        running: true,
        ..Default::default()
    };
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, serde_json::to_vec(&runs).unwrap()).unwrap();
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    c.wait_agent_crash("x", Duration::from_secs(20));
    c.start_agent("x", "fake::inspect=return(busy)");
    assert_ne!(job.join().unwrap().code, 0);
    c.terminate_agent("x", Duration::from_secs(30));
    c.pools.insert("x".into(), "spot".into());
    c.start_agent("x", "");
    start(&mut c, "y", "", 4, &[]);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1");
    assert_eq!(places(&c), [on("amp-1", "x")]);
}

/// A project snapshot does not draw an orb into another pool; it counts as one that is
/// elsewhere.
#[test]
fn a_snapshot_in_another_pool_is_not_used() {
    let snap = [("ORB_SNAPSHOT_ID", "project-1")];
    let c = cluster(&[("base", "", 8), ("spot-1", "spot", 8)]);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1");
    assert_ok(&c.dispatch("pause", "amp-1", &snap), "publish project-1");
    assert_ok(&c.dispatch("spawn", "amp-2", &[snap[0], SPOT[0]]), "amp-2");
    assert_eq!(places(&c)[1], on("amp-2", "spot-1"));
    let m = c.metrics().unwrap();
    let elsewhere = "orbd_project_snapshot_placements_total{result=\"elsewhere\"} 1";
    assert!(m.contains(elsewhere), "{m}");
}

/// Where nobody names a pool nothing is said of them; `default` is not one of its own.
#[test]
fn pools_are_shown_only_where_one_is_named() {
    for explicit in [false, true] {
        let mut c = Cluster::new(&[], 1);
        c.patient();
        c.serve_orb_types(if explicit { "    pool: default\n" } else { "" });
        c.start_coordinator("");
        let none = "no agent can take new orbs of type fake-2vcpu-2gb, fake-4vcpu-4gb now: none \
                    can run them";
        let none = problem("warning", none);
        assert_eq!(pool_problems(&c), [none], "no agents at all");
        start(
            &mut c,
            "base",
            if explicit { "default" } else { "" },
            4,
            &[],
        );
        c.wait_connected(1);
        assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
        refused(
            &c,
            "amp-2",
            &[],
            "no host has capacity for this orb (2 vCPUs",
        );
        let mut said = String::new();
        for args in [&["agent", "list"][..], &["status"]] {
            said += &c.admin(args).stdout;
        }
        assert!(
            said.contains("base") && !said.to_lowercase().contains("pool"),
            "{said}"
        );
        assert!(said.contains("base\tconnected\t1 orbs"), "{said}");
        let agents = json(&c, &["agent", "list", "--json"]);
        assert_eq!(agents["agents"][0]["pool"], "default", "{agents}");
        assert_ok(&c.dispatch("delete", "amp-1", &[]), "delete");

        start(&mut c, "spot-1", "spot", 4, &[]);
        c.wait_connected(2);
        assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
        for (args, says) in [
            (
                &["agent", "list"][..],
                "base\tconnected (pool default)\t1 orbs",
            ),
            (&["agent", "list"], "spot-1\tconnected (pool spot)\t0 orbs"),
            (&["status"], "connected (pool spot)"),
        ] {
            let out = c.admin(args).stdout;
            assert!(out.contains(says), "{args:?}: {out}");
        }
    }
}

#[test]
fn an_agent_with_an_invalid_pool_does_not_start() {
    let c = Cluster::new(&[], 1);
    for bad in ["Spot", "a b", "-a", "a,b"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_orbd"))
            .args(["agent", "--state-dir"])
            .arg(c.root().join("bad"))
            .env("ORBD_POOL", bad)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains("invalid pool"),
            "{bad}: {err}"
        );
    }
}

/// Nor is one let in that says such a name.
#[test]
fn an_invalid_pool_in_a_hello_is_refused() {
    use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
    let mut c = cluster(&[("base", "", 2)]);
    c.terminate_agent("base", Duration::from_secs(30));
    let dir = c.root().join("agents/base/state/identity");
    let read = |f: &str| std::fs::read(dir.join(f)).unwrap();
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(read("ca.pem")))
        .domain_name("localhost")
        .identity(Identity::from_pem(read("agent.pem"), read("agent.key")));
    let to = Channel::from_shared(format!("https://127.0.0.1:{}", c.control_port())).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let hello = |pool: &str| {
        let hello = pb::Hello {
            agent_id: "base".into(),
            protocol_versions: vec![orbd_proto::CONTROL_PROTOCOL_VERSION],
            pool: pool.into(),
            ..Default::default()
        };
        let event = Some(pb::agent_event::Event::Hello(hello));
        let first = tokio_stream::iter([pb::AgentEvent { event }]);
        let to = to.clone().tls_config(tls.clone()).unwrap();
        rt.block_on(async {
            let mut client = AgentControlClient::new(to.connect().await.unwrap());
            client.session(first).await.map(|_| ())
        })
    };
    let e = hello("Spot").unwrap_err();
    assert_eq!(e.code(), tonic::Code::InvalidArgument, "{e}");
    assert!(e.message().contains("invalid pool"), "{e}");
    hello("spot").unwrap();
}

fn close(c: &Cluster, agent: &str) {
    assert_ok(&c.admin(&["agent", "close", agent]), agent);
}

/// The refusal of a new orb of pool `spot`: it has all of `says`, and nothing of `never`.
fn refused_in_spot(c: &Cluster, orb: &str, says: &[&str], never: &[&str]) {
    let j = c.dispatch("spawn", orb, &SPOT);
    assert_ne!(j.code, 0, "{orb} was placed: {:?}", places(c));
    for part in says {
        assert!(j.stderr.contains(part), "{part}: {}", j.stderr);
    }
    for part in never {
        assert!(!j.stderr.contains(part), "{part}: {}", j.stderr);
    }
}

/// The only agent of a pool is closed (`orbd agent close`), with `wake_room_orbs`: the pool's new
/// orbs are refused for that and nothing else, its sleepers wake, and the other pool is as before.
#[test]
fn closing_the_only_agent_of_a_pool() {
    let mut c = Cluster::new(&[], 1);
    c.patient();
    c.serve_orb_types("    pool: spot\n");
    configure(&c, "amp_cli:", "wake_room_orbs: 1\namp_cli:");
    c.start_coordinator("");
    // Room for the sleeper, not for another besides.
    start(&mut c, "spot-1", "spot", 6, &[]);
    start(&mut c, "base", "", 64, &[]);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "amp-1 sleeps");
    let keeps = "spot-1: keeps room to wake orbs asleep there";
    refused_in_spot(&c, "amp-2", &[keeps], &["closed"]);
    let keeps_room = |c: &Cluster| {
        c.admin(&["status", "--json"])
            .stdout
            .contains("agent_keeps_room")
    };
    assert!(keeps_room(&c));
    assert_eq!(pool_problems(&c), []);

    close(&c, "spot-1");
    let closed = "every connected agent in pool spot that can run this offering is closed (spot-1 \
                  is closed since";
    let never = ["keeps room", "make room", "base"];
    refused_in_spot(&c, "amp-2", &[closed], &never);
    let spot = "fake-4vcpu-4gb";
    assert_eq!(
        pool_problems(&c),
        [none_for("error", "spot", spot, "spot-1 is closed")]
    );
    assert!(!keeps_room(&c));
    let kept = &json(&c, &["status", "--json"])["kept_for_wakes"];
    assert!(kept["spot-1"].is_null(), "{kept}");

    assert_ok(&c.dispatch("spawn", "amp-3", &[]), "the other pool");
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "amp-1 wakes");
    let there = [on("amp-1", "spot-1"), on("amp-3", "base")];
    assert_eq!(places(&c), there);

    // Down for the work, and the coordinator restarts: its pool is not known.
    c.terminate_agent("spot-1", Duration::from_secs(30));
    c.kill_coordinator();
    c.start_coordinator("");
    c.wait_connected(1);
    let started = "since the coordinator started";
    let unsure = format!("spot-1 is closed, pool not known: it has not connected {started}");
    refused_in_spot(
        &c,
        "amp-2",
        &["(no agent in pool spot runs", &unsure],
        &never,
    );
    let nobody = "no agent is known to be in it";
    let closed = format!("spot-1 is closed (not connected {started}, pool not known)");
    let why = format!("{nobody}; {closed}");
    let lacks = none_for("error", "spot", spot, &why);
    assert_eq!(pool_problems(&c), std::slice::from_ref(&lacks));
    assert_eq!(c.admin(&["status", "--check"]).code, 6);
    close(&c, "base");
    let base = none_for(
        "error",
        "default",
        OFFERING,
        &format!("base is closed; {closed}"),
    );
    assert_eq!(
        pool_problems(&c),
        [base.clone(), lacks],
        "one for each pool"
    );

    // An agent that joins the pool takes them.
    start(&mut c, "spot-2", "spot", 4, &[]);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-2", &SPOT), "amp-2");
    assert_eq!(places(&c)[2], on("amp-2", "spot-2"));
    c.terminate_agent("spot-2", Duration::from_secs(30));
    c.wait_connected(1);
    let away = format!("{closed}; not connected: spot-2");
    let away = none_for("warning", "spot", spot, &away);
    assert_eq!(pool_problems(&c), [base, away], "spot-1 may be of any pool");
}

/// While another agent keeps its room for wakes, a closed overflow agent is said to be closed, and
/// not to be one that would take the orb once it is back.
#[test]
fn a_closed_overflow_agent_is_not_waited_for() {
    let mut c = Cluster::new(&[], 1);
    c.patient();
    c.serve_orb_types("    pool: spot\n");
    configure(&c, "amp_cli:", "wake_room_orbs: 1\namp_cli:");
    c.start_coordinator("");
    start(&mut c, "spot-1", "spot", 6, &[]);
    start(&mut c, "spare", "spot", 64, &[("ORBD_OVERFLOW", "true")]);
    c.wait_connected(2);
    assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "amp-1");
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "amp-1 sleeps");
    assert_eq!(places(&c), [on("amp-1", "spot-1")]);
    let keeps = "spot-1: keeps room to wake orbs asleep there";
    for away in [false, true] {
        if away {
            assert_ok(&c.admin(&["agent", "open", "spare"]), "open");
            c.terminate_agent("spare", Duration::from_secs(30));
            c.wait_connected(1);
            let waited = "spare: an overflow agent, not available now";
            refused_in_spot(&c, "amp-2", &[keeps, waited], &["closed"]);
        }
        close(&c, "spare");
        let says = [keeps, "spare is closed since"];
        refused_in_spot(&c, "amp-2", &says, &["an overflow agent"]);
    }
}

/// An orb that never started leaves a closed agent for one of its type's pool that would take a
/// new orb, though that refused it before, and is refused while there is none.
#[test]
fn an_unstarted_orb_leaves_a_closed_agent_within_its_pool() {
    let once = [("FAILPOINTS", "agent::admit=1*return")];
    let mut c = Cluster::new(&[], 1);
    c.patient();
    c.serve_orb_types("    pool: spot\n");
    configure(&c, "amp_cli:", "wake_room_orbs: 1\namp_cli:");
    c.start_coordinator("");
    start(&mut c, "base", "", 64, &[]);
    start(&mut c, "x", "spot", 6, &[]);
    c.wait_connected(2);
    // x keeps its room for this one.
    assert_ok(&c.dispatch("spawn", "amp-s", &SPOT), "amp-s");
    assert_ok(&c.dispatch("pause", "amp-s", &[]), "amp-s sleeps");

    start(&mut c, "y", "spot", 8, &once);
    c.wait_connected(3);
    assert_ne!(c.dispatch("spawn", "amp-1", &SPOT).code, 0);
    assert_eq!(places(&c)[1], on("amp-1", "y"));
    close(&c, "y");
    let says = ["in pool spot", "x: keeps room", "y is closed since"];
    refused_in_spot(&c, "amp-1", &says, &["base"]);
    assert_eq!(places(&c)[1], on("amp-1", "y"));

    start(&mut c, "z", "spot", 8, &once);
    c.wait_connected(4);
    assert_ne!(c.dispatch("spawn", "amp-1", &SPOT).code, 0);
    assert_eq!(places(&c)[1], on("amp-1", "z"));
    close(&c, "z");
    assert_ok(&c.admin(&["agent", "open", "y"]), "open");
    assert_ok(&c.dispatch("spawn", "amp-1", &SPOT), "back to y");
    assert_eq!(places(&c)[1], on("amp-1", "y"));
    assert!(c.fake_orbs("z").iter().all(|o| !o.disk), "started on z");
}
