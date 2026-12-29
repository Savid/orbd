//! Moves and pools (`ORBD_POOL`): an orb goes to another pool only when told to.
use super::*;

#[test]
fn an_orb_moves_to_another_pool_only_with_the_flag() {
    let mut c = Cluster::new(&[A, B], 4);
    c.patient();
    c.pools.insert(B.into(), "spot".into());
    let c = asleep_on_a_with(c, "", "");
    let j = move_to(&c, B, &[]);
    assert_ne!(j.code, 0, "moved");
    let why = "agent-b is in pool spot, and the orb in pool default on agent-a";
    assert!(j.stderr.contains(why), "{}", j.stderr);
    assert!(j.stderr.contains("--change-pool"), "{}", j.stderr);
    assert!(moves(&c).is_empty());

    assert_ok(&move_to(&c, B, &["--change-pool"]), "with the flag");
    settle(&c, "moved");
    assert_only_on(&c, B, true, None, "moved");
    // It is of that pool now.
    assert_ok(&c.dispatch("pause", "amp-1", &[]), "pause");
    let j = move_to(&c, A, &[]);
    let why = "agent-a is in pool default, and the orb in pool spot";
    assert!(j.stderr.contains(why), "{}", j.stderr);
}

/// What a move needs to be told is said at once.
#[test]
fn a_move_that_needs_both_flags_says_so() {
    let mut c = Cluster::new(&[A, B], 4);
    c.patient();
    c.set_agent_yaml(B, OTHER_CPU);
    c.pools.insert(B.into(), "spot".into());
    let c = asleep_on_a_with(c, "", "");
    let j = move_to(&c, B, &[]);
    assert_eq!(j.code, 4, "{}", j.stderr);
    for flag in ["--change-pool", "--lose-processes"] {
        assert!(j.stderr.contains(flag), "{}", j.stderr);
        let one = move_to(&c, B, &[flag]);
        assert_eq!(one.code, 4, "{}", one.stderr);
        assert!(!one.stderr.contains(flag), "{}", one.stderr);
    }
    let both = ["--change-pool", "--lose-processes"];
    assert_ok(&move_to(&c, B, &both), "with both");
}

/// Whatever the pool, and the flag.
#[test]
fn no_orb_moves_to_a_closed_agent_of_another_pool() {
    let mut c = Cluster::new(&[A, B], 4);
    c.patient();
    c.pools.insert(B.into(), "spot".into());
    let c = asleep_on_a_with(c, "", "");
    assert_ok(&c.admin(&["agent", "close", B]), "close");
    for flags in [&[][..], &["--change-pool"]] {
        let j = move_to(&c, B, flags);
        assert_eq!(j.code, 4, "{flags:?}: {}", j.stderr);
        assert!(j.stderr.contains("agent-b is closed since"), "{}", j.stderr);
        assert!(!j.stderr.contains("--change-pool"), "{}", j.stderr);
    }
    assert!(moves(&c).is_empty());
}
