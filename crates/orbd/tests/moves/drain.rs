//! Agents that stop, save their orbs for it and come back, as the coordinator restarts and
//! jobs and moves go on, in random order: whatever was heard of the orbs meanwhile, they end
//! as their agents have them. `ORBD_DRAIN_MODEL_SEEDS=1..200` runs more of them.

use super::model::Random;
use super::*;

const ORBS: [&str; 3] = ["amp-1", "amp-2", "amp-3"];

/// The agents that have `orb`, and whether it runs there.
fn truth(c: &Cluster, orb: &str) -> Vec<(&'static str, bool)> {
    let id = c.orb_id(orb);
    let on = |a| load_orb_state(&state_dir(c, a), id).unwrap();
    [A, B]
        .into_iter()
        .filter_map(|a| on(a).filter(|o| o.disk).map(|o| (a, o.running)))
        .collect()
}

/// Each orb is recorded, and booked, as the one agent that has it has it.
fn recorded_right(c: &Cluster) -> bool {
    let rows = c.orb_rows();
    let db = rusqlite::Connection::open(c.root().join("coordinator/coordinator.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let booked: i64 = db
        .query_row("SELECT total(vcpus) FROM reservations", [], |r| {
            r.get::<_, f64>(0).map(|v| v as i64)
        })
        .unwrap();
    let mut vcpus = 0;
    let same = ORBS.iter().all(|orb| {
        let row = rows.iter().find(|r| r.0 == *orb).unwrap();
        let [(agent, runs)] = truth(c, orb)[..] else {
            return false;
        };
        vcpus += if runs { 2 } else { 0 };
        agent == row.2 && runs == (row.1 == "running")
    });
    same && booked == vcpus
}

fn start(c: &mut Cluster, r: &mut Random, agent: &str) {
    let ms = r.of(&[0, 300, 1200]);
    c.start_agent(
        agent,
        &format!("fake::checkpoint_and_stop::delay=return({ms})"),
    );
}

fn run(seed: u64) {
    let mut c = Cluster::new(&[A, B], 4);
    let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut log = vec![format!("seed {seed}")];
    let mut jobs = Vec::new();
    let mut stopping = [false; 2];
    c.start_all();
    for orb in ORBS {
        assert_ok(&c.dispatch("spawn", orb, &[]), orb);
    }
    for _ in 0..30 {
        let (n, orb) = (r.below(2) as usize, r.of(&ORBS));
        let agent = [A, B][n];
        match r.below(16) {
            what @ 0..=5 => {
                let op = if what < 3 { "spawn" } else { "pause" };
                log.push(format!("{op} {orb}"));
                jobs.push(c.dispatch_bg(op, orb, &[]));
            }
            6..=8 => {
                let to = r.of(&[A, B]);
                let j = c.admin(&["orb", "move", orb, "--to", to]);
                log.push(format!(
                    "move {orb} to {to}: {} {}",
                    j.code,
                    j.stderr.trim()
                ));
            }
            9..=11 if !c.agent_runs(agent) => {
                log.push(format!("start {agent}"));
                start(&mut c, &mut r, agent);
                stopping[n] = false;
            }
            9..=11 => {
                log.push(format!("stop {agent}"));
                c.signal_agent(agent, "TERM");
                stopping[n] = true;
            }
            12 => {
                log.push(format!("kill {agent}"));
                c.kill_agent(agent);
                start(&mut c, &mut r, agent);
                stopping[n] = false;
            }
            13 | 14 => {
                log.push("coordinator".into());
                c.kill_coordinator();
                c.start_coordinator("");
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(r.of(&[0, 50, 200, 700])));
        for orb in ORBS {
            let on = truth(&c, orb);
            let runs = on.iter().filter(|(_, runs)| *runs).count();
            assert!(runs < 2, "{orb} runs twice\n{}", log.join("\n"));
        }
    }
    for (n, agent) in [A, B].into_iter().enumerate() {
        if stopping[n] {
            wait_until(Duration::from_secs(20), "an agent stopped", || {
                !c.agent_runs(agent)
            });
            c.start_agent(agent, "");
        }
    }
    c.wait_connected(2);
    for job in jobs {
        job.join().unwrap();
    }
    let what = format!("what is recorded to be right\n{}", log.join("\n"));
    wait_until(Duration::from_secs(20), &what, || recorded_right(&c));
    for (op, runs) in [("pause", 0), ("spawn", 1)] {
        for orb in ORBS {
            assert_ok(&c.dispatch(op, orb, &[]), &log.join("\n"));
            let on = truth(&c, orb);
            assert_eq!(
                on.iter().filter(|(_, runs)| *runs).count(),
                runs,
                "{orb} after a {op}\n{}",
                log.join("\n")
            );
        }
    }
    assert!(recorded_right(&c), "at the end\n{}", log.join("\n"));
}

#[test]
fn random_drains_leave_no_wrong_record() {
    let seeds = std::env::var("ORBD_DRAIN_MODEL_SEEDS").unwrap_or_else(|_| "1..9".into());
    let (from, to) = seeds.split_once("..").expect("a range, as 1..9");
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
    let next = std::sync::atomic::AtomicU64::new(from);
    each(&[0; 4], |_| {
        loop {
            let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if seed >= to {
                return;
            }
            eprintln!("seed {seed}");
            run(seed);
        }
    });
}
