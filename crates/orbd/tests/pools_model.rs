//! Random jobs, moves, pools, closed agents and restarts, against what must always hold: a new
//! orb starts only on an open agent of its type's pool, no orb is moved to a closed agent or,
//! unasked, to another pool, `orbd agent close` names every orb on its agent, and none runs
//! twice. In the end, with all agents open and as they were at first, every orb starts.
//!
//! `ORBD_POOL_MODEL_SEEDS=100..200` runs others than the usual ones; a failure names its seed and
//! what was done. Timing is not fixed, so a seed may need a few runs to fail again.
#![cfg(feature = "failpoints")]
mod common;
use common::*;
use std::time::Duration;

const AGENTS: [&str; 5] = ["base-1", "base-2", "spot-1", "spot-2", "spare"];
/// The pools they are in at first and in the end; "": `default`.
const POOLS: [&str; 5] = ["", "", "spot", "spot", "spot"];
/// Every other one is of the type of pool `spot`.
const ORBS: [&str; 6] = ["amp-1", "amp-2", "amp-3", "amp-4", "amp-5", "amp-6"];
const STEPS: usize = 45;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 20) % n as u64) as usize
    }
}

/// A disk of an orb on an agent, each by its index.
#[derive(Clone, Copy, Debug)]
struct Disk {
    orb: usize,
    agent: usize,
    running: bool,
}

struct World {
    c: Cluster,
    r: Random,
    pool: [&'static str; 5],
    closed: [bool; 5],
    up: [bool; 5],
    log: Vec<String>,
}

fn pool_of(orb: usize) -> &'static str {
    ["", "spot"][orb % 2]
}

fn type_of(orb: usize) -> &'static [(&'static str, &'static str)] {
    match pool_of(orb) {
        "" => &[],
        _ => &[("ORB_TYPE", "fake-4vcpu-4gb")],
    }
}

impl World {
    fn new(seed: u64) -> Self {
        let mut c = Cluster::new(&[], 1);
        c.patient();
        c.serve_orb_types("    pool: spot\n");
        let path = c.root().join("coordinator.yaml");
        let yaml = std::fs::read_to_string(&path).unwrap();
        let yaml = format!("wake_room_orbs: {}\n{yaml}", seed % 2);
        std::fs::write(&path, yaml).unwrap();
        c.start_coordinator("");
        let mut w = Self {
            c,
            r: Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            pool: POOLS,
            closed: [false; 5],
            up: [false; 5],
            log: vec![format!("seed {seed}")],
        };
        for i in 0..AGENTS.len() {
            w.start(i, "");
        }
        w.connected();
        w
    }

    fn fail(&self, why: &str) -> ! {
        panic!("{why}\n{}", self.log.join("\n"))
    }

    fn start(&mut self, i: usize, points: &str) {
        match self.pool[i] {
            "" => self.c.pools.remove(AGENTS[i]),
            p => self.c.pools.insert(AGENTS[i].into(), p.into()),
        };
        let overflow = if AGENTS[i] == "spare" {
            "true"
        } else {
            "false"
        };
        let env = [
            ("ORBD_CAPACITY_VCPUS", "10"),
            ("ORBD_CAPACITY_MEMORY_MIB", "10240"),
            ("ORBD_OVERFLOW", overflow),
        ];
        self.c.agent_env = env.map(|(k, v)| (k.into(), v.into())).into();
        self.c.start_agent(AGENTS[i], points);
        self.up[i] = true;
    }

    fn stop(&mut self, i: usize) {
        if self.up[i] {
            self.c.terminate_agent(AGENTS[i], Duration::from_secs(30));
            self.up[i] = false;
        }
    }

    fn connected(&self) {
        self.c
            .wait_connected(self.up.iter().filter(|up| **up).count());
    }

    /// All disks of the present orbs, not of ones that were deleted or placed anew.
    fn disks(&self) -> Vec<Disk> {
        let db = self.c.root().join("coordinator/coordinator.sqlite");
        let db = rusqlite::Connection::open(db).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let sql = "SELECT amp_orb_id, id FROM orbs WHERE retired_ms IS NULL";
        let mut st = db.prepare(sql).unwrap();
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let ids: Vec<(String, String)> = rows.map(Result::unwrap).collect();
        let mut all = Vec::new();
        for (amp, id) in ids {
            let id = orbd::model::OrbId::parse(&id).unwrap();
            let orb = ORBS.iter().position(|o| *o == amp).unwrap();
            for (agent, name) in AGENTS.iter().enumerate() {
                let state = self.c.root().join(format!("agents/{name}/state"));
                let s = orbd::runtime::fake::load_orb_state(&state, id).unwrap();
                if let Some(s) = s.filter(|s| s.disk) {
                    all.push(Disk {
                        orb,
                        agent,
                        running: s.running,
                    });
                }
            }
        }
        for (orb, name) in ORBS.iter().enumerate() {
            if all.iter().filter(|d| d.orb == orb && d.running).count() > 1 {
                self.fail(&format!("{name} runs twice: {all:?}"));
            }
        }
        all
    }

    fn job(&mut self, action: &str, orb: usize) -> Job {
        let env = if action == "spawn" { type_of(orb) } else { &[] };
        let j = self.c.dispatch(action, ORBS[orb], env);
        let said = j.stderr.trim().lines().last().unwrap_or_default();
        self.log
            .push(format!("{action} {}: {} {said}", ORBS[orb], j.code));
        j
    }

    /// `closing`: the agent that was closed meanwhile, where it may have started or not.
    fn started_well(&self, orb: usize, before: &[Disk], closing: Option<usize>) {
        if before.iter().any(|d| d.orb == orb) {
            return;
        }
        for d in self.disks().iter().filter(|d| d.orb == orb) {
            let shut = self.closed[d.agent] && closing != Some(d.agent);
            if self.pool[d.agent] != pool_of(orb) || shut {
                self.fail(&format!("{} started on {}", ORBS[orb], AGENTS[d.agent]));
            }
        }
    }

    fn spawn(&mut self, orb: usize) -> Job {
        let before = self.disks();
        let j = self.job("spawn", orb);
        self.started_well(orb, &before, None);
        j
    }

    fn close(&mut self, i: usize) {
        let there = self.disks();
        let j = self.c.admin(&["agent", "close", AGENTS[i]]);
        assert_ok(&j, "close");
        self.closed[i] = true;
        self.log.push(format!("close {}", AGENTS[i]));
        for d in there.iter().filter(|d| d.agent == i) {
            if !j.stdout.contains(ORBS[d.orb]) {
                let orb = ORBS[d.orb];
                self.fail(&format!("closing does not name {orb}: {}", j.stdout));
            }
        }
    }

    fn open(&mut self, i: usize) {
        assert_ok(&self.c.admin(&["agent", "open", AGENTS[i]]), "open");
        self.closed[i] = false;
        self.log.push(format!("open {}", AGENTS[i]));
    }

    fn change_pool_of_orb(&mut self, orb: usize, to: usize) {
        self.job("pause", orb);
        let before = self.disks();
        let asked = self.r.below(2) == 0;
        let mut args = vec!["orb", "move", ORBS[orb], "--to", AGENTS[to]];
        args.extend(asked.then_some("--change-pool"));
        let j = self.c.admin(&args);
        self.log.push(format!(
            "{}: {} {}",
            args.join(" "),
            j.code,
            j.stderr.trim()
        ));
        let from = before.iter().find(|d| d.orb == orb).map(|d| d.agent);
        if j.code != 0 || from.is_none_or(|from| from == to) {
            return;
        }
        if self.closed[to] {
            self.fail("moved to a closed agent");
        }
        if !asked && from.is_some_and(|from| self.pool[from] != self.pool[to]) {
            self.fail("moved to another pool, unasked");
        }
    }

    fn restart(&mut self, i: usize) {
        self.stop(i);
        self.log.push(format!("stop {}", AGENTS[i]));
        if self.r.below(2) == 0 {
            return;
        }
        if self.r.below(2) == 0 {
            self.pool[i] = ["", "spot"][self.r.below(2)];
        }
        let points = [
            "",
            "",
            "agent::admit=60%return",
            "agent::admit=3*return",
            "fake::start=60%return(x)",
            // First starts that end in a fault, before anything ran or perhaps after.
            "fake::start=50%return(x);fake::inspect=30%return(busy)",
            "fake::bootstrap=50%return(x);fake::inspect=30%return(busy)",
            "fake::publish_import=50%return(broken)",
        ];
        let points = points[self.r.below(points.len())];
        self.start(i, points);
        self.log.push(format!(
            "start {} in {:?} {points}",
            AGENTS[i], self.pool[i]
        ));
    }

    /// Starts an orb and closes an agent at once.
    fn race(&mut self, orb: usize, i: usize) {
        let before = self.disks();
        let job = self.c.dispatch_bg("spawn", ORBS[orb], type_of(orb));
        std::thread::sleep(Duration::from_millis(self.r.below(60) as u64));
        let was = std::mem::replace(&mut self.closed[i], true);
        assert_ok(&self.c.admin(&["agent", "close", AGENTS[i]]), "close");
        let j = job.join().unwrap();
        let what = format!("spawn {} while closing {}", ORBS[orb], AGENTS[i]);
        self.log.push(format!("{what}: {}", j.code));
        self.started_well(orb, &before, (!was).then_some(i));
        self.close(i); // what it lists now that it is over
    }

    fn step(&mut self) {
        let (orb, i) = (self.r.below(ORBS.len()), self.r.below(AGENTS.len()));
        match self.r.below(20) {
            0..=5 => drop(self.spawn(orb)),
            6 | 7 => drop(self.job("pause", orb)),
            8 => drop(self.job("delete", orb)),
            9 | 10 if self.closed[i] => self.open(i),
            9 | 10 => self.close(i),
            11..=13 => self.change_pool_of_orb(orb, i),
            14 | 15 => self.restart(i),
            16 => {
                self.c.kill_coordinator();
                self.c.start_coordinator("");
                self.log.push("coordinator restarted".into());
            }
            _ => self.race(orb, i),
        }
        self.connected();
        self.disks();
    }

    /// Everything as at first, and nothing fails any more.
    fn heal(&mut self) {
        self.log.push("heal".into());
        self.pool = POOLS;
        for i in 0..AGENTS.len() {
            self.stop(i);
            self.start(i, "");
            if self.closed[i] {
                self.open(i);
            }
        }
        self.connected();
        for orb in 0..ORBS.len() {
            self.job("pause", orb);
        }
        for (orb, name) in ORBS.iter().enumerate() {
            if self.spawn(orb).code != 0 {
                self.fail(&format!("{name} does not start any more"));
            }
            self.job("pause", orb);
        }
    }
}

#[test]
fn orbs_start_and_move_only_where_they_may() {
    let seeds = std::env::var("ORBD_POOL_MODEL_SEEDS").unwrap_or_else(|_| "1..9".into());
    let (from, to) = seeds.split_once("..").expect("a range, as 1..9");
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
    let next = std::sync::atomic::AtomicU64::new(from);
    let run = || {
        loop {
            let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if seed >= to {
                return;
            }
            eprintln!("seed {seed}");
            let mut w = World::new(seed);
            if seed % 3 > 0 {
                (0..ORBS.len()).for_each(|orb| drop(w.spawn(orb)));
            }
            (0..STEPS).for_each(|_| w.step());
            w.heal();
        }
    };
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(run);
        }
    });
}
