//! Random jobs, moves, crashes and an unreliable store, against what must always hold: at most
//! one agent runs an orb, never with anything but what was last written to it, and in the end each
//! orb wakes with that, though agents hardly keep copies.
//!
//! `ORBD_STORE_MODEL_SEEDS=100..200` runs others than the usual ones; a failure names its seed.
//! With an even seed agent-c does without the store. Timing is not fixed, so a seed may need a few runs to fail again.
use super::*;

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % n
    }
    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }
}

const AGENTS: [&str; 3] = [A, B, "agent-c"];
const ORBS: [&str; 2] = ["amp-1", "amp-2"];
/// Most of the time none.
const CRASHES: [&str; 16] = [
    "",
    "",
    "",
    "",
    "agent::accepted_committed=20%return",
    "agent::backup::stored=50%return",
    "agent::copy::fetched=50%return",
    "agent::copy::given_up=50%return",
    "agent::copy::published=50%return",
    "agent::copy::staged=50%return",
    "agent::copy::taken=50%return",
    "agent::pause::after_stop=30%return",
    "agent::spawn::after_start=30%return",
    "get::during_download=20%return",
    "put::after_manifest=50%return",
    "put::after_pack=30%return",
];
const COORDINATOR_CRASHES: [&str; 14] = [
    "",
    "",
    "",
    "coordinator::backup::ordered=30%return",
    "coordinator::backup::recorded=30%return",
    "coordinator::backup::saved=30%return",
    "coordinator::clear::deleted=30%return",
    "coordinator::command_committed=20%return",
    "coordinator::errand::begun=50%return",
    "coordinator::errand::ended=50%return",
    "coordinator::errand::told=30%return",
    "coordinator::freeing::told=30%return",
    "coordinator::pull::begun=30%return",
    "coordinator::result_committed=20%return",
];
/// Clears the store all the time, and asks it soon again after it did not show an orb.
const OFTEN: &str = "coordinator::clear::times=return(1/2);coordinator::freeing::again=return(1)";

fn begin_agent(c: &mut Cluster, mixed: bool, a: &str, points: &str) {
    match mixed && a == "agent-c" {
        true => c.start_agent_with(a, points, &OFF),
        false => c.start_agent(a, points),
    }
}

struct Orb {
    amp: &'static str,
    id: OrbId,
    /// What may be in it. More than one value only if it was being put to sleep as it was
    /// written: then either is right.
    may: Vec<u64>,
    /// Whether it began on agent-c, which it cannot leave or get to if that is without the store.
    on_c: Option<bool>,
}

struct World<'a> {
    /// agent-c does without the store: in every other seed.
    mixed: bool,
    c: Cluster,
    store: &'a Store,
    r: Random,
    orbs: Vec<Orb>,
    written: u64,
    moves: Vec<std::thread::JoinHandle<Job>>,
    up: [bool; 3],
    log: Vec<String>,
    begun: Instant,
}

impl World<'_> {
    fn new(store: &Store, seed: u64) -> World<'_> {
        let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        for _ in 0..8 {
            r.below(2);
        }
        let mixed = seed.is_multiple_of(2);
        let mut c = Cluster::new(&AGENTS, 4);
        c.patient();
        let keep = r.of(&[0, 0, 4, 3600]);
        store.configure(&c, &format!("  keep_copy_secs: {keep}\n"));
        c.start_coordinator(OFTEN);
        for a in AGENTS {
            begin_agent(&mut c, mixed, a, "");
        }
        c.wait_connected(3);
        begin(&c);
        store_open(&c);
        let mut w = World {
            mixed,
            c,
            store,
            r,
            orbs: Vec::new(),
            written: 0,
            moves: Vec::new(),
            up: [true; 3],
            log: vec![format!("copies stay {keep} s")],
            begun: Instant::now(),
        };
        for amp in ORBS {
            assert_ok(&w.c.dispatch("spawn", amp, &[]), "the first spawn");
            let id = w.c.orb_id(amp);
            let on = w.running(id)[0];
            make_disk(&w.file(on, id), 1);
            w.orbs.push(Orb {
                amp,
                id,
                may: vec![0],
                on_c: None,
            });
            let i = w.orbs.len() - 1;
            w.write(i);
        }
        w
    }

    fn note(&mut self, what: String) {
        let at = self.begun.elapsed().as_secs_f32();
        self.log.push(format!("{at:5.1} {what}"));
    }

    fn file(&self, agent: &str, id: OrbId) -> PathBuf {
        payload_file(&state_dir(&self.c, agent), id)
    }

    fn running(&self, id: OrbId) -> Vec<&'static str> {
        let runs = |a: &&str| {
            let s = load_orb_state(&state_dir(&self.c, a), id).unwrap();
            s.is_some_and(|s| s.running)
        };
        AGENTS.into_iter().filter(runs).collect()
    }

    fn value(&self, agent: &str, id: OrbId) -> Option<u64> {
        let mut b = [0; 8];
        let f = std::fs::File::open(self.file(agent, id)).ok()?;
        f.read_exact_at(&mut b, 4096).ok()?;
        Some(u64::from_le_bytes(b))
    }

    /// What must hold at any time.
    fn check(&mut self, after: &str) {
        for i in 0..self.orbs.len() {
            let (id, amp) = (self.orbs[i].id, self.orbs[i].amp);
            let on = self.running(id);
            let log = || self.log.join("\n");
            assert!(on.len() < 2, "{after}: {amp} runs on {on:?}\n{}", log());
            let [on] = on[..] else { continue };
            if self.mixed {
                let c = on == "agent-c";
                let was = *self.orbs[i].on_c.get_or_insert(c);
                assert!(was == c, "{after}: {amp} runs on {on} now\n{}", log());
            }
            let has = self.value(on, id);
            // It may just have been put to sleep, and its files gone.
            if self.running(id) != [on] {
                continue;
            }
            let may = &self.orbs[i].may;
            assert!(
                has.is_some_and(|v| may.contains(&v)),
                "{after}: {amp} runs on {on} with {has:?}, not {may:?}\n{}",
                log()
            );
            self.orbs[i].may = vec![has.unwrap()];
        }
    }

    /// The orb, if it runs, does some work.
    fn write(&mut self, i: usize) {
        let id = self.orbs[i].id;
        let [on] = self.running(id)[..] else { return };
        let Ok(f) = std::fs::OpenOptions::new()
            .write(true)
            .open(self.file(on, id))
        else {
            return;
        };
        self.written += 1;
        f.write_all_at(&self.written.to_le_bytes(), 4096).unwrap();
        let stays = self.running(id) == [on];
        let o = &mut self.orbs[i];
        if stays {
            o.may.clear();
        }
        o.may.push(self.written);
        let amp = o.amp;
        self.note(format!("write {} to {amp} on {on}", self.written));
    }

    fn restart_crashed(&mut self) {
        if !self.c.coordinator_runs() {
            self.note("the coordinator crashed".into());
            self.c.start_coordinator(OFTEN);
        }
        for (i, a) in AGENTS.iter().enumerate() {
            if self.up[i] && !self.c.agent_runs(a) {
                self.note(format!("{a} crashed"));
                begin_agent(&mut self.c, self.mixed, a, "");
            }
        }
    }

    /// Everything is there again.
    fn heal(&mut self) {
        self.note("all is there again".into());
        let s = self.store.fake.as_ref().unwrap();
        s.with(|s| (s.fail, s.fail_data) = (None, false));
        self.up = [true; 3];
        self.restart_crashed();
    }

    fn job(&mut self, op: &str, i: usize) -> bool {
        let amp = self.orbs[i].amp;
        let job = self.c.dispatch_bg(op, amp, &[]);
        let begun = Instant::now();
        let mut healed = false;
        while !job.is_finished() {
            self.restart_crashed();
            // With all there it comes to an end.
            if !healed && begun.elapsed() > Duration::from_secs(5) {
                self.heal();
                healed = true;
            }
            assert!(
                begun.elapsed() < Duration::from_secs(120),
                "{op} {amp} does not end\n{}",
                self.log.join("\n")
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let j = job.join().unwrap();
        let why = j.stderr.trim().lines().last().unwrap_or_default();
        self.note(format!("{op} {amp}: {} {why}", j.code));
        assert!(j.code == 0 || !why.is_empty(), "{op} does not say why");
        j.code == 0
    }

    fn join_moves(&mut self, all: bool) {
        for m in std::mem::take(&mut self.moves) {
            if !all && !m.is_finished() {
                self.moves.push(m);
                continue;
            }
            let j = m.join().unwrap();
            self.note(format!("a move ended: {} {}", j.code, said(&j).trim()));
        }
    }

    fn step(&mut self) {
        self.join_moves(false);
        let i = self.r.below(2) as usize;
        let mut agent = self.r.below(3) as usize;
        let mut n = self.r.below(24);
        // What is away comes back soon, as most of the time all is there.
        if self.r.below(2) == 0 {
            let fails = |s: &mut s3::State| s.fail.is_some() || s.fail_data;
            if let Some(down) = self.up.iter().position(|up| !up) {
                (agent, n) = (down, 14);
            } else if self.store.fake.as_ref().unwrap().with(fails) {
                self.heal();
            }
        }
        let (amp, name) = (self.orbs[i].amp, AGENTS[agent]);
        let did = match n {
            0..=4 => {
                self.job("spawn", i);
                format!("spawn {amp}")
            }
            5..=9 => {
                self.job("pause", i);
                format!("pause {amp}")
            }
            10..=12 => {
                let job = self.c.admin_bg(&["orb", "move", amp, "--to", name]);
                self.moves.push(job);
                let ms: u64 = self.r.of(&[0, 300, 1000, 5000, 10_000]);
                let until = Instant::now() + Duration::from_millis(ms);
                while Instant::now() < until && !self.moves.last().unwrap().is_finished() {
                    std::thread::sleep(Duration::from_millis(20));
                    self.restart_crashed();
                }
                format!("move {amp} to {name}, {ms} ms")
            }
            13 => {
                let j = self.c.admin(&["orb", "move", amp, "--cancel"]);
                format!("cancel {amp}: {}", j.code)
            }
            14 | 15 => {
                self.c.kill_agent(name);
                self.up[agent] = !self.up[agent];
                if self.up[agent] {
                    let points = self.r.of(&CRASHES);
                    begin_agent(&mut self.c, self.mixed, name, points);
                    format!("start {name} with {points}")
                } else {
                    format!("stop {name}")
                }
            }
            16 | 17 => {
                self.c.kill_coordinator();
                let points = self.r.of(&COORDINATOR_CRASHES);
                self.c.start_coordinator(&format!("{OFTEN};{points}"));
                format!("the coordinator with {points}")
            }
            18 => {
                let (fail, fail_data) =
                    self.r
                        .of(&[(None, false), (Some(503), false), (None, true)]);
                let s = self.store.fake.as_ref().unwrap();
                s.with(|s| (s.fail, s.fail_data) = (fail, fail_data));
                format!("the store fails: {fail:?}, takes no data: {fail_data}")
            }
            // It wakes on another agent, if it gets to the store first.
            19..=22 => {
                self.job("pause", i);
                let (begun, id) = (Instant::now(), self.orbs[i].id);
                let on = AGENTS.iter().position(|a| has_orb(&self.c, a, id));
                let mut stored = false;
                while begun.elapsed() < Duration::from_secs(6) && !stored {
                    std::thread::sleep(Duration::from_millis(100));
                    // It may have crashed.
                    self.restart_crashed();
                    let l = self.c.admin(&["orb", "list", "--json"]);
                    let l: serde_json::Value = serde_json::from_str(&l.stdout).unwrap_or_default();
                    let mut all = l["orbs"].as_array().into_iter().flatten();
                    stored = all.any(|o| o["amp_orb_id"] == amp && o["stored"] == true);
                }
                if let Some(on) = on.filter(|_| self.r.below(3) > 0) {
                    self.c.kill_agent(AGENTS[on]);
                    self.up[on] = false;
                }
                self.restart_crashed();
                self.job("spawn", i);
                format!("{amp}, stored: {stored}, was on {on:?}")
            }
            _ => {
                let ms = 200 * (1 + self.r.below(15));
                std::thread::sleep(Duration::from_millis(ms));
                format!("wait {ms} ms")
            }
        };
        self.note(did.clone());
        self.restart_crashed();
        self.check(&did);
        let i = self.r.below(2) as usize;
        self.write(i);
    }

    fn finish(&mut self) {
        self.heal();
        // Without what may still end them.
        self.c.kill_coordinator();
        self.c.start_coordinator(OFTEN);
        for a in AGENTS {
            self.c.kill_agent(a);
            begin_agent(&mut self.c, self.mixed, a, "");
        }
        self.c.wait_connected(3);
        store_open(&self.c);
        self.join_moves(true);
        self.check("in the end");
        for i in 0..self.orbs.len() {
            let until = Instant::now() + Duration::from_secs(90);
            while !self.job("spawn", i) {
                let log = || self.log.join("\n");
                assert!(Instant::now() < until, "it does not wake\n{}", log());
                std::thread::sleep(Duration::from_millis(500));
            }
            let (id, amp) = (self.orbs[i].id, self.orbs[i].amp);
            assert_eq!(self.running(id).len(), 1, "{amp}\n{}", self.log.join("\n"));
            self.check("woken in the end");
        }
        self.store.check(&self.c);
    }
}

#[test]
fn random_orbs_through_the_store() {
    let seeds = std::env::var("ORBD_STORE_MODEL_SEEDS").unwrap_or_else(|_| "1..7".into());
    let (from, to) = seeds.split_once("..").expect("FROM..TO");
    let seeds = AtomicU64::new(from.parse().unwrap());
    let to: u64 = to.parse().unwrap();
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                loop {
                    let seed = seeds.fetch_add(1, SeqCst);
                    if seed >= to {
                        return;
                    }
                    eprintln!("seed {seed}");
                    let store = Store::new("");
                    let mut w = World::new(&store, seed);
                    for _ in 0..30 {
                        w.step();
                    }
                    w.finish();
                    eprintln!("{}", w.log.join("\n"));
                    let n = |s: &str| w.log.iter().filter(|l| l.contains(s)).count();
                    eprintln!(
                        "seed {seed} holds: {} wakes, {} sleeps, {} moves done, {} crashes",
                        w.log
                            .iter()
                            .filter(|l| l.contains(" spawn ") && l.contains(": 0 "))
                            .count(),
                        w.log
                            .iter()
                            .filter(|l| l.contains(" pause ") && l.contains(": 0 "))
                            .count(),
                        n("a move ended: 0"),
                        n("crashed"),
                    );
                }
            });
        }
    });
}
