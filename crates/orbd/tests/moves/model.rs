//! Random moves, jobs, crashes and restored backups, against what must always hold: at most
//! one agent runs the orb, never with anything but what was last written to it, and in the
//! end it runs, with that.
//!
//! `ORBD_MOVE_MODEL_SEEDS=100..200` runs others than the usual ones; a failure names its
//! seed. Timing is not fixed, so a seed may need a few runs to fail again.
use super::recovery::{
    backup, delete_copy, delete_files, files_of, locate, problems, restore, running,
};
use super::*;

pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % n
    }

    pub fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }
}

/// An agent's database and the orbs it had.
type AgentBackup = (PathBuf, Vec<(PathBuf, Vec<u8>)>);

struct World {
    c: Cluster,
    r: Random,
    id: OrbId,
    /// How often the running orb wrote.
    written: u64,
    moves: Vec<std::thread::JoinHandle<Job>>,
    coordinator: Option<PathBuf>,
    agents: [Option<AgentBackup>; 2],
    up: [bool; 2],
    /// The moves that had begun to an agent when it was closed.
    closed: [Option<Vec<String>>; 2],
    log: Vec<String>,
}

const AGENTS: [&str; 2] = [A, B];
const CRASHES: [&str; 14] = [
    "",
    "",
    "",
    "agent::move::fenced=30%return",
    "agent::move::part_sent=20%return",
    "agent::move::damage=30%return(cut)",
    "agent::move::damage=30%return(flip)",
    "agent::move::unfenced=50%return",
    "agent::move::deleted=50%return",
    "agent::move::part_received=20%return",
    "agent::move::staged=50%return",
    "agent::move::published=50%return",
    "agent::move::activated=50%return",
    "fake::publish_import=50%return(broken)",
];
const COORDINATOR_CRASHES: [&str; 8] = [
    "",
    "",
    "",
    "coordinator::move::fencing=30%return",
    "coordinator::move::staged=30%return",
    "coordinator::move::committed=30%return",
    "coordinator::move::activated=30%return",
    "coordinator::move::ending=30%return",
];

impl World {
    /// None if it has no disk, or is just deleting it.
    fn value(&self, agent: &str) -> Option<u64> {
        let mut b = [0; 8];
        let f = std::fs::File::open(payload_file(&state_dir(&self.c, agent), self.id)).ok()?;
        f.read_exact_at(&mut b, 4096).unwrap();
        Some(u64::from_le_bytes(b))
    }

    /// Whether `agent` has the orb as it was last written.
    fn has_all(&self, agent: &str) -> bool {
        holders(&self.c, self.id).contains(&agent) && self.value(agent) == Some(self.written)
    }

    /// The moves to `agent`, as the coordinator's database has them.
    fn moves_to(&self, agent: usize) -> Vec<String> {
        let db = rusqlite::Connection::open(super::recovery::db_of(&self.c, "coordinator"));
        let db = db.unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let mut st = db
            .prepare("SELECT id FROM moves WHERE target_json LIKE '%' || ?1 || '%'")
            .unwrap();
        let ids = st.query_map([AGENTS[agent]], |r| r.get(0)).unwrap();
        ids.collect::<Result<_, _>>().unwrap()
    }

    /// Closes an open agent, and opens a closed one.
    fn close_or_open(&mut self, agent: usize) -> String {
        let op = if self.closed[agent].is_some() {
            "open"
        } else {
            "close"
        };
        let name = AGENTS[agent];
        // It may just be starting, or a failpoint may have ended it.
        for _ in 0..200 {
            self.restart_crashed();
            let j = self.c.admin(&["agent", op, name]);
            if j.code == 0 {
                self.see_closed(&[agent]);
                assert_eq!(self.closed[agent].is_some(), op == "close");
                return format!("{op} {name}");
            }
            // 1: it ended meanwhile, and may have saved that.
            let unknown = j.code == 1 && j.stderr.contains("it is not known whether");
            assert!(
                j.code == 5 || unknown,
                "{op} {name}: {} {}",
                j.code,
                j.stderr
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("{op} {name}: the coordinator is not there");
    }

    /// Which of `agents` are closed now, by the coordinator's database.
    fn see_closed(&mut self, agents: &[usize]) {
        let db = super::recovery::db_of(&self.c, "coordinator");
        let db = rusqlite::Connection::open(db).unwrap();
        for &i in agents {
            let sql = "SELECT count(*) FROM closed_agents WHERE agent_id = ?1";
            let n: u32 = db.query_row(sql, [AGENTS[i]], |r| r.get(0)).unwrap();
            self.closed[i] = (n > 0).then(|| self.moves_to(i));
        }
    }

    /// What must hold at any time.
    fn check(&self, after: &str) {
        for (i, a) in AGENTS.iter().enumerate() {
            let Some(before) = &self.closed[i] else {
                continue;
            };
            assert!(
                self.moves_to(i).iter().all(|m| before.contains(m)),
                "{after}: a move began to {a}, which is closed\n{}",
                self.log.join("\n")
            );
        }
        let r = running(&self.c, self.id);
        assert!(
            r.len() < 2,
            "{after}: runs on both\n{}",
            self.log.join("\n")
        );
        if let [on] = r[..] {
            let has = self.value(on);
            assert_eq!(
                has,
                Some(self.written),
                "{after}: old data runs on {on}\n{}",
                self.log.join("\n")
            );
        }
    }

    /// What a failpoint ended is started again, as a service manager does.
    fn restart_crashed(&mut self) {
        if !self.c.coordinator_runs() {
            self.log.push("the coordinator crashed".into());
            self.c.start_coordinator("");
        }
        for (i, a) in AGENTS.iter().enumerate() {
            if self.up[i] && !self.c.agent_runs(a) {
                self.log.push(format!("{a} crashed"));
                self.c.start_agent(a, "");
            }
        }
    }

    fn job(&mut self, op: &str) -> Job {
        let job = self.c.dispatch_bg(op, "amp-1", &[]);
        while !job.is_finished() {
            self.restart_crashed();
            std::thread::sleep(Duration::from_millis(20));
        }
        let j = job.join().unwrap();
        let why = j
            .stderr
            .trim()
            .lines()
            .last()
            .unwrap_or_default()
            .to_owned();
        self.log.push(format!("{op}: {} {why}", j.code));
        assert!(
            j.code == 0 || !why.is_empty(),
            "{op} failed and does not say why"
        );
        j
    }

    fn step(&mut self) {
        let mut agent = self.r.below(2) as usize;
        let mut n = self.r.below(24);
        if let (Some(down), 0) = (self.up.iter().position(|up| !up), self.r.below(3)) {
            (agent, n) = (down, 13);
        }
        let name = AGENTS[agent];
        let did = match n {
            0..=2 => {
                self.job("spawn");
                return self.check("spawn");
            }
            3..=5 => {
                self.job("pause");
                return self.check("pause");
            }
            // Mostly paused before, to the other agent, and left alone for a while.
            6..=10 => {
                if self.r.below(5) > 0 {
                    self.job("pause");
                }
                let to = if self.has_all(A) { B } else { A };
                let job = move_bg(&self.c, to);
                let ms = self.r.of(&[0, 100, 300, 1000, 3000]);
                let until = std::time::Instant::now() + Duration::from_millis(ms);
                while !job.is_finished() && std::time::Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if job.is_finished() {
                    let j = job.join().unwrap();
                    format!(
                        "move to {to}: {} {}{}",
                        j.code,
                        j.stdout.trim(),
                        j.stderr.trim()
                    )
                } else {
                    self.moves.push(job);
                    format!("move to {to}, {ms} ms")
                }
            }
            11 => {
                let j = self.c.admin(&["orb", "move", "amp-1", "--cancel"]);
                format!("cancel: {} {}{}", j.code, j.stdout.trim(), j.stderr.trim())
            }
            12 => {
                let args = ["orb", "delete-copy", "amp-1", "--on", name, "--force"];
                let n = 5 + self.r.below(2) as usize;
                let j = self.c.admin(&args[..n]);
                format!("delete-copy on {name}: {} {}", j.code, j.stderr.trim())
            }
            13 | 14 => {
                self.c.kill_agent(name);
                self.up[agent] = !self.up[agent];
                if self.up[agent] {
                    let points = self.r.of(&CRASHES);
                    self.c
                        .start_agent(name, &format!("agent::move::part_ms=return(20);{points}"));
                    format!("start {name} with {points}")
                } else {
                    format!("stop {name}")
                }
            }
            15 | 16 => {
                self.c.kill_coordinator();
                let old = self.coordinator.clone().filter(|_| self.r.below(3) > 0);
                if let Some(old) = &old {
                    restore(&self.c, "coordinator", old);
                    self.see_closed(&[0, 1]);
                }
                let points = self.r.of(&COORDINATOR_CRASHES);
                self.c.start_coordinator(points);
                format!("coordinator with {points}, restored: {}", old.is_some())
            }
            17 => {
                self.coordinator = Some(backup(&self.c, "coordinator"));
                "backup of the coordinator".into()
            }
            18 => {
                self.agents[agent] = Some((backup(&self.c, name), files_of(&self.c, name)));
                format!("backup of {name}")
            }
            19 => return self.restore_agent(agent),
            20 | 21 => self.close_or_open(agent),
            22 | 23 => return self.forget_a_commit(),
            _ => {
                let pause = 100 * (1 + self.r.below(15));
                std::thread::sleep(Duration::from_millis(pause));
                format!("wait {pause} ms")
            }
        };
        self.log.push(did.clone());
        self.check(&did);
        self.write();
    }

    /// The orb, if it runs, does some work.
    fn write(&mut self) {
        if let [on] = running(&self.c, self.id)[..] {
            self.written += 1;
            let p = payload_file(&state_dir(&self.c, on), self.id);
            let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.write_all_at(&self.written.to_le_bytes(), 4096).unwrap();
            self.log.push(format!("write {} on {on}", self.written));
        }
    }

    /// The coordinator is set back to before a move, or only restarted, while the source, away
    /// for now, still has its copy.
    fn forget_a_commit(&mut self) {
        self.heal();
        self.job("pause");
        let from = agent_of(&self.c);
        let source = AGENTS.iter().position(|a| *a == from).unwrap();
        let old = backup(&self.c, "coordinator");
        self.c.kill_agent(&from);
        self.c.start_agent(&from, "agent::move::releasing=return");
        self.c.wait_connected(2);
        self.log
            .push(format!("{from} stops before it deletes its copy"));
        let job = move_bg(&self.c, AGENTS[1 - source]);
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while self.c.agent_runs(&from) && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.c.kill_agent(&from);
        self.up[source] = false;
        self.moves.push(job);
        if self.r.below(2) == 0 {
            self.job("spawn");
            self.write();
        }
        if self.r.below(4) > 0 {
            self.log.push("the coordinator forgets the move".into());
            self.c.kill_coordinator();
            restore(&self.c, "coordinator", &old);
            self.see_closed(&[0, 1]);
            self.c.start_coordinator("");
        }
        // The source may be back alone: it must not run the orb.
        if self.r.below(2) == 0 {
            let target = 1 - source;
            self.log.push(format!("stop {}", AGENTS[target]));
            self.c.kill_agent(AGENTS[target]);
            self.up[target] = false;
        }
        if self.r.below(3) > 0 {
            self.c.start_agent(&from, "");
            self.up[source] = true;
            self.job("spawn");
        }
        self.check("a forgotten commit");
    }

    /// Everything runs again without failures, and the orb works, with its data.
    fn heal(&mut self) {
        self.log.push("heal".into());
        self.c.kill_coordinator();
        self.c.start_coordinator("");
        for a in AGENTS {
            self.c.kill_agent(a);
            self.c.start_agent(a, "");
        }
        self.up = [true; 2];
        self.c.wait_connected(2);
        for m in self.moves.drain(..) {
            let _ = m.join().unwrap();
        }
        self.quiet();
        let mut j = self.job("spawn");
        self.check("spawn after everything is back");
        if j.code != 0 {
            j = self.job("spawn"); // the first may only find out that the orb is not there
        }
        // After a restored database: an operator, who sees which copy is the newest, says so.
        if j.code != 0 && j.stderr.contains("orbd orb locate") {
            let on = AGENTS.into_iter().find(|a| self.has_all(a));
            let on = on.unwrap_or_else(|| panic!("the work is gone\n{}", self.log.join("\n")));
            let l = locate(&self.c, on, true);
            self.log
                .push(format!("locate {on}: {} {}", l.code, l.stderr.trim()));
            assert_eq!(l.code, 0, "{}", self.log.join("\n"));
            j = self.job("spawn");
            self.check("spawn where it was located");
        }
        assert_eq!(j.code, 0, "{}\n{}", j.stderr, self.log.join("\n"));
        let on = agent_of(&self.c);
        assert_eq!(running(&self.c, self.id), [on.as_str()]);
        for other in AGENTS.into_iter().filter(|a| *a != on) {
            if holders(&self.c, self.id).contains(&other) {
                let mut d = delete_copy(&self.c, other, true);
                // On a busy machine an agent may miss its heartbeats just then.
                for _ in 0..3 {
                    let away = ["does not say", "not connected", "disconnected"];
                    if d.code == 0 || !away.iter().any(|w| d.stderr.contains(w)) {
                        break;
                    }
                    self.c.wait_connected(2);
                    d = delete_copy(&self.c, other, true);
                }
                self.log.push(format!(
                    "delete-copy on {other}: {} {}",
                    d.code,
                    d.stderr.trim()
                ));
            }
        }
        settle(&self.c, &self.log.join("\n"));
        assert_eq!(
            holders(&self.c, self.id),
            [on.as_str()],
            "{}",
            self.log.join("\n")
        );
        // Closed until here: its orb woke there all the same.
        for a in 0..2 {
            if self.closed[a].is_some() {
                let did = self.close_or_open(a);
                self.log.push(did);
            }
        }
    }

    /// Waits until the moves are over, or say that they need an operator.
    fn quiet(&self) {
        wait_until(Duration::from_secs(60), &self.log.join("\n"), || {
            moves(&self.c).is_empty() || problems(&self.c).iter().any(|p| p.0 == "orb_move_stuck")
        });
    }

    /// An agent restored from a backup from before the orb left it. (One from before the
    /// orb's last work there would lose that work, whatever orbd does; and with the
    /// coordinator restored to before that too, nobody would know.)
    fn restore_agent(&mut self, agent: usize) {
        let Some((db, files)) = self.agents[agent].take() else {
            return;
        };
        self.heal();
        let name = AGENTS[agent];
        if agent_of(&self.c) == name {
            return;
        }
        self.log.push(format!("restore {name}"));
        self.c.kill_agent(name);
        restore(&self.c, name, &db);
        delete_files(&self.c, name);
        for (path, bytes) in files {
            std::fs::write(path, bytes).unwrap();
        }
        self.coordinator = None;
        // The backup may be from while it ran there; its VM is not restored.
        stopped(&self.c, name, self.id);
        self.c.start_agent(name, "");
        self.check("restore");
    }
}

const HOLDS: [(&str, &str); 8] = [
    ("", ""),
    ("agent::move::fenced=1*sleep(1500)", ""),
    ("", "agent::move::staged=1*sleep(1500)"),
    ("", "fake::publish_import=return(broken)"),
    ("agent::move::releasing=1*sleep(1500)", ""),
    ("agent::move::releasing=return", ""),
    ("agent::move::deleted=return", ""),
    ("fake::delete=return(busy)", ""),
];

impl World {
    /// One of the agents is removed for good somewhere in a move. The orb is never said to be
    /// where it is not, and what the other one has can still be had.
    fn remove_one(&mut self) {
        self.job("pause");
        let from = agent_of(&self.c);
        let source = AGENTS.iter().position(|a| *a == from).unwrap();
        let (at_source, at_target) = self.r.of(&HOLDS);
        for (a, points) in [(source, at_source), (1 - source, at_target)] {
            self.c.kill_agent(AGENTS[a]);
            self.c.start_agent(
                AGENTS[a],
                &format!("agent::move::part_ms=return(20);{points}"),
            );
        }
        self.c.wait_connected(2);
        let job = move_bg(&self.c, AGENTS[1 - source]);
        let ms = self.r.of(&[0, 100, 300, 600, 1000, 2000, 3500]);
        std::thread::sleep(Duration::from_millis(ms));
        let (gone, left) = match self.r.below(3) {
            0 => (source, 1 - source),
            _ => (1 - source, source),
        };
        let restarted = self.r.below(3) == 0;
        if restarted {
            self.c.kill_coordinator();
            self.c.start_coordinator("");
            // Not for the agents: a failpoint may have ended one.
            wait_until(Duration::from_secs(20), "the coordinator", || {
                self.c.admin(&["orb", "list"]).code == 0
            });
        }
        let phases: Vec<_> = moves(&self.c).into_iter().map(|m| m.1).collect();
        let mut j = self.c.admin(&["agent", "remove", AGENTS[gone]]);
        // Without force only if the orb is not lost by that.
        let by_force = j.code != 0;
        if by_force {
            let why = ["amp-1: ", "not known: "];
            assert!(why.iter().any(|w| j.stderr.contains(w)), "{}", j.stderr);
            j = self.c.admin(&["agent", "remove", AGENTS[gone], "--force"]);
        }
        self.log.push(format!(
            "{from} with {at_source}, the other with {at_target}, {ms} ms: remove {} in {phases:?}, by force: {by_force}, restarted: {restarted}: {} {}",
            AGENTS[gone],
            j.code,
            j.stderr.trim()
        ));
        assert_eq!(j.code, 0, "{}", self.log.join("\n"));
        self.c.kill_agent(AGENTS[gone]);
        let _ = job.join().unwrap();
        self.c.kill_agent(AGENTS[left]);
        self.c.start_agent(AGENTS[left], "");
        self.c.wait_connected(1);
        std::thread::sleep(Duration::from_secs(3));

        let left = AGENTS[left];
        let has = self.has_all(left);
        assert!(has || by_force, "lost\n{}", self.log.join("\n"));
        let mut spawn = self.job("spawn");
        if spawn.code != 0 && has {
            let args = ["orb", "move", "amp-1", "--cancel", "--old-copy"];
            let j = self.c.admin(&args);
            let said = format!(
                "old copy: {} {}{}",
                j.code,
                j.stdout.trim(),
                j.stderr.trim()
            );
            self.log.push(said);
            if j.code != 0 {
                let j = locate(&self.c, left, true);
                self.log
                    .push(format!("locate: {} {}", j.code, j.stderr.trim()));
            }
            spawn = self.job("spawn");
        }
        let log = self.log.join("\n");
        self.check("spawn with one agent left");
        assert_eq!(spawn.code == 0, has, "{left} has it: {has}\n{log}");
        if !has {
            assert_ne!(agent_of(&self.c), left, "nothing of it is there\n{log}");
        }
    }
}

fn stopped(c: &Cluster, agent: &str, id: OrbId) {
    let file = state_dir(c, agent).join(format!("fake/{id}.json"));
    if let Ok(b) = std::fs::read(&file) {
        let mut st: serde_json::Value = serde_json::from_slice(&b).unwrap();
        st["running"] = false.into();
        std::fs::write(&file, st.to_string()).unwrap();
    }
}

#[test]
fn random_moves_keep_one_orb() {
    let seeds = std::env::var("ORBD_MOVE_MODEL_SEEDS").unwrap_or_else(|_| "1..16".into());
    let (from, to) = seeds.split_once("..").expect("a range, as 1..13");
    let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
    let next = std::sync::atomic::AtomicU64::new(from);
    each(&[0; 4], |_| {
        loop {
            let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if seed >= to {
                return;
            }
            eprintln!("seed {seed}");
            let slow = "agent::move::part_ms=return(20)";
            let c = asleep_on_a(slow, slow);
            give_payload(&c, 8);
            let id = c.orb_id("amp-1");
            let p = payload_file(&state_dir(&c, A), id);
            let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.write_all_at(&0u64.to_le_bytes(), 4096).unwrap();
            let mut w = World {
                c,
                r: Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
                id,
                written: 0,
                moves: Vec::new(),
                coordinator: None,
                agents: [None, None],
                up: [true; 2],
                closed: [None, None],
                log: vec![format!("seed {seed}")],
            };
            for _ in 0..30 {
                w.step();
            }
            w.heal();
            eprintln!("{}\nends on {}", w.log.join("\n"), agent_of(&w.c));
            let n = w.log.len();
            w.remove_one();
            eprintln!("removal: {}", w.log[n..].join(" | "));
        }
    });
}
