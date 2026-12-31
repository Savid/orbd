//! An agent opens a connection of its own to the coordinator for each transfer. One that breaks
//! as it is made is made again, while the agent's session, which goes on, hears nothing of it.
use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Copy, PartialEq)]
pub enum Next {
    Passes,
    /// It ends in its handshake.
    Breaks,
    /// Another than the coordinator answers.
    Impostor,
}
use Next::{Breaks, Impostor, Passes};

/// The way from an agent to the coordinator.
pub struct Door {
    url: String,
    next: Arc<Mutex<VecDeque<Next>>>,
    /// How many connections were made.
    came: Arc<AtomicUsize>,
    shut: Arc<AtomicBool>,
    /// Connections from that one on are cut.
    cut: watch::Sender<usize>,
}

impl Door {
    pub fn new(store: &Store, c: &Cluster) -> Self {
        let l = store.rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("https://localhost:{}", l.local_addr().unwrap().port());
        let to = format!("127.0.0.1:{}", c.control_port());
        let next = Arc::new(Mutex::new(VecDeque::new()));
        let (_, tls) = private_tls();
        let (came, shut) = <(Arc<AtomicUsize>, Arc<AtomicBool>)>::default();
        let (cut, _) = watch::channel(usize::MAX);
        let (now, n, no, cuts) = (next.clone(), came.clone(), shut.clone(), cut.clone());
        store.rt.spawn(async move {
            while let Ok((mut from, _)) = l.accept().await {
                let (to, tls): (_, TlsAcceptor) = (to.clone(), tls.clone());
                if no.load(SeqCst) {
                    continue;
                }
                let what = now.lock().unwrap().pop_front().unwrap_or(Passes);
                let its = n.fetch_add(1, SeqCst);
                let mut cuts = cuts.subscribe();
                cuts.mark_unchanged();
                tokio::spawn(async move {
                    match what {
                        Passes => {
                            let mut c = TcpStream::connect(to).await?;
                            let cut = async {
                                while cuts.changed().await.is_ok() && its < *cuts.borrow() {}
                            };
                            tokio::select! {
                                r = tokio::io::copy_bidirectional(&mut from, &mut c) => drop(r?),
                                () = cut => {}
                            }
                        }
                        // The agent has begun to say who it is.
                        Breaks => drop(from.read(&mut [0; 1]).await?),
                        Impostor => drop(tls.accept(from).await?),
                    }
                    std::io::Result::Ok(())
                });
            }
        });
        Self {
            url,
            next,
            came,
            shut,
            cut,
        }
    }

    /// What becomes of the next connections; any later ones pass.
    pub fn then(&self, next: &[Next]) {
        *self.next.lock().unwrap() = next.iter().copied().collect();
    }

    /// No connection passes, also none that did, until it is opened.
    fn shut(&self) {
        self.shut.store(true, SeqCst);
        self.cut.send_replace(0);
    }
    fn open(&self) {
        self.shut.store(false, SeqCst);
    }

    /// Waits for `n` more connections than `before`.
    fn wait(&self, before: usize, n: usize) {
        wait_until(LONG, "the connections", || {
            self.came.load(SeqCst) >= before + n
        });
    }

    pub fn left(&self) -> usize {
        self.next.lock().unwrap().len()
    }

    #[track_caller]
    pub fn all_came(&self) {
        assert_eq!(self.left(), 0, "fewer connections");
    }

    pub fn start(&self, c: &mut Cluster, agent: &str, failpoints: &str) {
        self.start_with(c, agent, failpoints, &[]);
    }
    fn start_with(&self, c: &mut Cluster, agent: &str, failpoints: &str, env: &[(&str, &str)]) {
        let url = [("ORBD_COORDINATOR_URL", self.url.as_str())];
        c.start_agent_with(agent, failpoints, &[&url, env].concat());
    }
}

fn agent_log(c: &Cluster, agent: &str) -> String {
    std::fs::read_to_string(c.root().join(format!("agent-{agent}.log"))).unwrap()
}

/// The orb sleeps in the store, agent-b can bring its programs back, and agent-c cannot.
fn to_be_fetched(store: &Store, failpoints: &str) -> (Cluster, Door) {
    to_be_fetched_of(store, 2, failpoints, &[])
}
fn to_be_fetched_of(
    store: &Store,
    mib: u64,
    failpoints: &str,
    env: &[(&str, &str)],
) -> (Cluster, Door) {
    let c = with_another_cpu_beside(&[A, C], 2);
    let mut c = asleep_in(c, store, &[A, C], mib, "");
    stored_on(&c, A);
    let door = Door::new(store, &c);
    door.start_with(&mut c, B, failpoints, env);
    c.wait_connected(3);
    lose(&mut c, A);
    (c, door)
}

/// It is not made at once.
#[test]
fn a_fetch_makes_its_connections_again() {
    let store = Store::new("");
    let (c, door) = to_be_fetched(&store, "");
    door.then(&[Breaks, Breaks]);
    woke_with_its_programs(&c, &c.dispatch("spawn", "amp-1", &[]), B);
    door.all_came();
    fetched_once(&c);
}

/// What works for the orb's disk serves its memory, too: no other connection could be made.
#[test]
fn a_fetch_needs_one_connection() {
    let store = Store::new("");
    let (c, door) = to_be_fetched(&store, "");
    door.then(&[&[Passes][..], &[Breaks; 999]].concat());
    let job = c.dispatch("spawn", "amp-1", &[("ORBD_DISPATCH_BUDGET_MS", "60000")]);
    woke_with_its_programs(&c, &job, B);
    assert_eq!(door.left(), 999);
}

#[track_caller]
fn fetched_once(c: &Cluster) {
    let log = c_log(c);
    let begun = log
        .matches("an agent fetches an orb from the store")
        .count();
    assert_eq!(begun, 1, "{log}");
}

/// Another answers for a moment while a fetch is under way, as a proxy does whose coordinator is
/// away: that is no reason to give up what works.
#[test]
fn a_fetch_outlives_an_impostor() {
    let store = Store::new("");
    let slow = [("ORBD_STORE_DOWNLOAD_MBIT", "34")];
    let (c, door) = to_be_fetched_of(&store, 40, "", &slow);
    let before = door.came.load(SeqCst);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    wait_until(LONG, "its disk to arrive", || arrives(&c, B));
    door.then(&[Impostor; 99]);
    door.cut.send_replace(before);
    wait_until(LONG, "it to ask the other", || door.left() < 98);
    door.then(&[]);
    woke_with_its_programs(&c, &job.join().unwrap(), B);
    fetched_once(&c);
}

/// The disk of an orb is being fetched.
fn arrives(c: &Cluster, agent: &str) -> bool {
    let arriving = std::fs::read_dir(state_dir(c, agent).join("arriving"));
    let mut all = arriving.into_iter().flatten().flatten();
    all.any(|d| d.path().join("files/disk.raw").exists())
}

/// The host has its session and gets no other connection: there is time to start the orb elsewhere.
#[test]
fn a_fetch_that_is_never_heard_leaves_the_orb_to_others() {
    let store = Store::new("");
    let (c, door) = to_be_fetched(&store, "waits=return(15)"); // after 4 s
    door.then(&[Breaks; 999]);
    let t = Instant::now();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert!(t.elapsed() < Duration::from_secs(40), "{:?}", t.elapsed());
    assert_eq!(info_of(&c, "amp-1")["agent_id"], C);
    let why = "but no connection made for the fetch: no answer: the coordinator: ";
    assert!(c_log(&c).contains(why), "{}", c_log(&c));
}

/// Without a session it is the network, however long: the host goes on once that is back.
#[test]
fn a_fetch_that_was_never_heard_outlives_the_network() {
    let store = Store::new("");
    let (c, door) = to_be_fetched(&store, "waits=return(15)");
    let before = door.came.load(SeqCst);
    door.then(&[Breaks; 2]);
    let job = c.dispatch_bg("spawn", "amp-1", &[]);
    door.wait(before, 1);
    door.shut();
    std::thread::sleep(Duration::from_secs(10));
    door.then(&[]);
    door.open();
    woke_with_its_programs(&c, &job.join().unwrap(), B);
    fetched_once(&c);
}

/// An orb is woken during its backup, and the word that this ended is lost: the next one does not
/// wait for the coordinator to wonder.
#[test]
fn the_end_of_a_backup_is_said_again() {
    let store = Store::new("");
    let mut c = asleep_in(Cluster::new(&[A], 1), &store, &[A], 2, "");
    stored_on(&c, A);
    let door = Door::new(&store, &c);
    c.kill_agent(A);
    c.wait_connected(0);
    door.start(&mut c, A, "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    let before = door.came.load(SeqCst);
    // It cannot read what it is to build on.
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.hold = Some("data/".into()));
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    door.wait(before, 1);
    wait_until(LONG, "it to be held", || s.with(|s| s.held > 0));
    door.then(&[Breaks; 3]);
    let t = Instant::now();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake during the backup");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    wait_until(LONG, "the end to be said", || door.left() == 0);
    assert!(agent_log(&c, A).contains("backup stopped: the orb is wanted"));
    s.with(|s| s.hold = None);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause again");
    stored_on(&c, A);
}

/// It sleeps in RAM for a while yet: until then, however late the coordinator hears of it.
#[test]
fn a_late_word_of_a_held_sleep_counts_from_when_it_was_true() {
    let store = Store::new("");
    let mut c = asleep_in(Cluster::new(&[A], 1), &store, &[A], 2, "");
    stored_on(&c, A);
    let door = Door::new(&store, &c);
    c.kill_agent(A);
    c.wait_connected(0);
    door.start(&mut c, A, "agent::hold::left=1*return(20)");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    // It is said after 15.5 s.
    door.then(&[Breaks; 5]);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let paused = Instant::now();
    stored_on(&c, A);
    let after = paused.elapsed().as_secs();
    assert!((19..30).contains(&after), "{after} s");
}

/// Requests of a fetch are tried again for long. An agent that stops meanwhile has its time for the
/// orbs that run: also if the orb that arrives was here before, and the stop looks at it first.
#[test]
fn a_fetch_leaves_a_stop_its_time() {
    let store = Store::new("");
    let none = "  keep_copy_secs: 0\n";
    let mut c = asleep_in(Cluster::new(&[A], 4), &store, &[A], 60, none);
    wait_until(LONG, "no copy to be left", || {
        let i = info(&c);
        i["stored"] == true && i["copies_on"] == serde_json::json!([])
    });
    c.kill_agent(A);
    c.wait_connected(0);
    c.start_agent_with(A, "", &[("ORBD_STOP_SECS", "30")]);
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-2", &[]), "amp-2");
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.slow_get = Duration::from_secs(3));
    let job = c.dispatch_bg("spawn", "amp-1", &SOON);
    wait_until(LONG, "its disk to arrive", || arrives(&c, A));
    // What is under way arrives. Then all that is left waits for the coordinator.
    std::thread::sleep(Duration::from_millis(500));
    c.kill_coordinator();
    std::thread::sleep(Duration::from_secs(5));
    c.terminate_agent(A, Duration::from_secs(40));
    // One that is not saved is left running.
    let runs = c.fake_orbs(A).iter().any(|o| o.running);
    assert!(!runs, "amp-2 was not saved");
    job.join().unwrap();
}

/// Though each request is tried again for long, that is not: the coordinator hears of it, and the
/// orb wakes elsewhere.
#[test]
fn a_fetch_from_an_impostor_ends() {
    let store = Store::new("");
    let (c, door) = to_be_fetched(&store, "");
    door.then(&[Impostor; 9]);
    let t = Instant::now();
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
    assert_eq!(info_of(&c, "amp-1")["agent_id"], C);
    let log = c_log(&c);
    let why = "invalid peer certificate";
    let failed = log
        .lines()
        .filter(|l| l.contains("an agent could not fetch"));
    let failed: Vec<_> = failed.collect();
    assert!(!failed.is_empty() && failed.iter().all(|l| l.contains(why)));
    // One connection each.
    assert_eq!(door.left(), 9 - failed.len(), "{log}");
}

/// Nor does an orb wait for its next backup because of that, and what is stored can be checked.
#[test]
fn a_backup_makes_its_connections_again() {
    let store = Store::new("");
    let c = Cluster::new(&[A], 1);
    let mut c = asleep_in(c, &store, &[A], 2, "");
    stored_on(&c, A);
    let door = Door::new(&store, &c);
    c.kill_agent(A);
    c.wait_connected(0);
    door.start(&mut c, A, "");
    c.wait_connected(1);
    assert_ok(&c.dispatch("spawn", "amp-1", &[]), "wake");
    // One for the disk, the memory and the record of both, and one to say that it ended.
    door.then(&[Breaks, Breaks, Passes, Impostor]);
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    stored_on(&c, A);
    wait_until(LONG, "the end to be said", || door.left() == 0);
    let log = agent_log(&c, A);
    assert!(!log.contains("backup failed"), "{log}");

    door.then(&[Breaks, Breaks]);
    assert_ok(&c.admin(&["orb", "check-backup", "amp-1"]), "check-backup");
    door.all_came();
}
