//! Some agents use the store, and one does without: its orbs stay on it.

use super::*;

const C: &str = "agent-c";

/// agent-c, without the store, is there first and gets an orb; then it is closed.
fn begun(store: &Store, agents: &[&str]) -> Cluster {
    let mut c = Cluster::new(agents, 8);
    store.configure(&c, "");
    c.start_coordinator("");
    c.start_agent_with(C, "", &OFF);
    c.wait_connected(1);
    begin(&c);
    store_open(&c);
    assert_ok(&c.dispatch("spawn", "amp-c", &[]), "spawn");
    assert_eq!(info_of(&c, "amp-c")["agent_id"], C);
    c
}

/// An orb that cannot leave its full host is not advised to.
#[test]
fn no_advice_to_move_what_cannot_move() {
    let store = Store::new("");
    let mut c = begun(&store, &[A, C]);
    assert_ok(&c.dispatch("pause", "amp-c", &[]), "pause");
    let mut n = 0;
    while c.dispatch("spawn", &format!("amp-full{n}"), &[]).code == 0 {
        n += 1;
        assert!(n < 20, "never full");
    }
    c.start_agent(A, "");
    c.wait_connected(2);
    let show = said(&c.admin(&["orb", "show", "amp-c"]));
    assert!(show.contains("which is full. Make room there"), "{show}");
    let status = c.admin(&["status"]).stdout;
    assert!(status.contains("memory booked"), "{status}");
    assert!(!(show + &status).contains("orbd orb move"), "{status}");
}

fn writes(c: &Cluster, orb: &str, n: u8) {
    let on = info_of(c, orb)["agent_id"].as_str().unwrap().to_owned();
    let path = payload_file(&state_dir(c, &on), c.orb_id(orb));
    if !path.exists() {
        make_disk(&path, 2);
    }
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.write_all_at(&[n; 9], 4096).unwrap();
}
fn reads(c: &Cluster, orb: &str, on: &str) -> u8 {
    let path = payload_file(&state_dir(c, on), c.orb_id(orb));
    let mut b = [0; 1];
    let f = std::fs::File::open(path).unwrap();
    f.read_exact_at(&mut b, 4096).unwrap();
    b[0]
}

/// The store is away for minutes, while orbs sleep and wake, and the coordinator and agents
/// restart. Once it is back, those of agents that use it are stored, and never get to the other.
#[test]
fn the_store_is_away_for_long() {
    let store = Store::new("");
    let mut c = begun(&store, &[A, B, C]);
    let wake = |c: &Cluster, o: &str| assert_ok(&c.dispatch("spawn", o, &[]), "spawn");
    let sleep = |c: &Cluster, o: &str| assert_ok(&c.dispatch("pause", o, &[]), "pause");
    let all_stored = |c: &Cluster| {
        let mut all = ["amp-1", "amp-2"].iter();
        all.all(|o| info_of(c, o)["stored"] == true)
    };
    let used = |c: &Cluster, n: u8| {
        for o in ["amp-c", "amp-2", "amp-1"] {
            wake(c, o);
            writes(c, o, n);
            sleep(c, o);
        }
    };
    assert_ok(&c.admin(&["agent", "close", C]), "close");
    c.start_agent(A, "");
    c.wait_connected(2);
    for o in ["amp-1", "amp-2"] {
        wake(&c, o);
        assert_eq!(info_of(&c, o)["agent_id"], A);
        writes(&c, o, 1);
    }
    assert_ok(&c.admin(&["agent", "open", C]), "open");
    c.start_agent(B, "");
    c.wait_connected(3);
    sleep(&c, "amp-1");
    wait_until(LONG, "one stored", || {
        info_of(&c, "amp-1")["stored"] == true
    });
    let s = store.fake.as_ref().unwrap();
    s.with(|s| s.fail = Some(503));
    sleep(&c, "amp-2");
    sleep(&c, "amp-c");
    used(&c, 2);
    restart(&mut c, "", 0);
    c.wait_connected(3);
    used(&c, 3);
    c.kill_agent(A);
    c.kill_agent(C);
    c.start_agent(A, "");
    c.start_agent_with(C, "", &OFF);
    c.wait_connected(3);
    used(&c, 4);
    s.with(|s| s.fail = None);
    wait_until(Duration::from_secs(400), "both stored", || all_stored(&c));
    assert_eq!(info_of(&c, "amp-c")["stored"], false);

    lose(&mut c, A);
    for o in ["amp-1", "amp-2"] {
        wake(&c, o);
        assert_eq!(info_of(&c, o)["agent_id"], B);
        assert_eq!(reads(&c, o, B), 4);
        sleep(&c, o);
    }
    wait_until(LONG, "both stored again", || all_stored(&c));
    lose(&mut c, B);
    assert_ne!(c.dispatch("spawn", "amp-1", &[]).code, 0);
    assert!(!has_orb(&c, C, c.orb_id("amp-1")));
    wake(&c, "amp-c");
    assert_eq!(reads(&c, "amp-c", C), 4);
}
