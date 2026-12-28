//! The controller epoch: a number that each start of a coordinator raises. Agents remember
//! the highest they accepted and refuse any lower one, so that of two coordinators with one
//! identity (the state directory was copied, or put back elsewhere) an agent obeys only the
//! one that started last.
//!
//! An agent says the highest it has seen as it connects. Two things follow from that:
//!
//! * If it is one that this database never gave out ([`heard`]), then a later start of the
//!   coordinator is missing here: the database was put back from a backup, and orbs may have
//!   moved since. `orbd status` says so until every agent has connected; nothing is blocked
//!   by that, as each agent's own word about its orbs is what counts (`super::strays`). A
//!   backup from the coordinator's last run has every start: that is not noticed.
//! * If it is above this coordinator's own, the agent refuses. That is so when the clock was
//!   ahead before the backup was put back, but also when another coordinator is alive, and
//!   the number does not tell which. A coordinator that went above it by itself would undo
//!   the only thing that stops the older of two: they would overtake each other in turn, and
//!   both send commands for the same orbs. So it is shown, and an operator, who can see
//!   whether another one runs, says to go above it ([`take_over`], `orbd agent take-over`).

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// How many starts are remembered.
const KEPT: u32 = 1000;
/// How far ahead of this clock another start's may have been.
const AHEAD_MS: u64 = 366 * 86_400_000;

/// Whether a coordinator's clock can have given `epoch`. One wrong number of one agent must
/// not take every later one from the fleet.
pub fn plausible(epoch: u64, now: u64) -> bool {
    epoch <= now.saturating_add(AHEAD_MS)
}

fn get(c: &Connection, key: &str) -> Result<Option<i64>> {
    let sql = "SELECT value FROM meta WHERE key = ?1";
    Ok(c.query_row(sql, [key], |r| r.get(0)).optional()?)
}

fn set(c: &Connection, key: &str, value: i64) -> Result<()> {
    c.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, value],
    )?;
    Ok(())
}

/// Durably raises and returns the epoch, at the coordinator's start. At least the time in
/// ms, so that this database put back from a backup, started fewer times since than before,
/// is still taken for the latest.
pub fn bump(c: &mut Connection, now: u64) -> Result<u64> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let last = get(&tx, "controller_epoch")?;
    let above = get(&tx, "epoch_above")?;
    let next = last.max(above).map_or(0, |e| e + 1).max(now as i64);
    if let Some(last) = last {
        // An orbd that keeps no list has run in between: what is in it is not all.
        let listed = "SELECT 1 FROM epochs WHERE epoch = ?1";
        if !tx.prepare(listed)?.exists([last])? {
            tx.execute("DELETE FROM epochs", [])?;
            tx.execute("INSERT INTO epochs(epoch) VALUES (?1)", [last])?;
        }
    }
    set(&tx, "controller_epoch", next)?;
    tx.execute("INSERT INTO epochs(epoch) VALUES (?1)", [next])?;
    tx.execute(
        "DELETE FROM epochs WHERE epoch NOT IN
            (SELECT epoch FROM epochs ORDER BY epoch DESC LIMIT ?1)",
        [KEPT],
    )?;
    tx.commit()?;
    Ok(next as u64)
}

/// An agent has seen `epoch`. True if a start of the coordinator is missing in this database,
/// which is recorded.
pub fn heard(c: &mut Connection, epoch: u64, now: u64) -> Result<bool> {
    if !plausible(epoch, now) {
        return Ok(false); // shown as refused
    }
    let epoch = epoch as i64;
    // One from before the list says nothing.
    let missing: bool = c.query_row(
        "SELECT coalesce(?1 > min(epoch), 0) AND NOT coalesce(max(epoch = ?1), 0) FROM epochs",
        [epoch],
        |r| r.get(0),
    )?;
    if missing && restored(c)?.is_none() {
        set(c, "restored_ms", now as i64)?;
    }
    Ok(missing)
}

/// When it was noticed that this database was put back from a backup, if agents are still to
/// connect since.
pub fn restored(c: &Connection) -> Result<Option<u64>> {
    Ok(get(c, "restored_ms")?.map(|ms| ms as u64))
}

/// Every agent has connected since.
pub fn all_heard(c: &Connection) -> Result<()> {
    c.execute("DELETE FROM meta WHERE key = 'restored_ms'", [])?;
    Ok(())
}

/// The next start goes above `seen`, the highest epoch an agent refuses this coordinator for.
pub fn take_over(c: &Connection, seen: u64, now: u64) -> Result<()> {
    if !plausible(seen, now) {
        bail!("{seen} is no epoch that a coordinator can have had");
    }
    let above = get(c, "epoch_above")?.unwrap_or(0);
    set(c, "epoch_above", above.max(seen as i64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::db::test_connection;

    /// Whatever the clock says, no start gets an epoch an earlier one had.
    #[test]
    fn epochs_only_rise() {
        let mut c = test_connection();
        assert_eq!(bump(&mut c, 1_000).unwrap(), 1_000);
        assert_eq!(bump(&mut c, 900).unwrap(), 1_001);
        assert_eq!(bump(&mut c, 2_000).unwrap(), 2_000);
    }

    /// Only a start this database does not know of shows that it is a backup.
    #[test]
    fn a_missing_start_is_noticed() {
        let mut c = test_connection();
        // The last start of an orbd that kept no list.
        set(&c, "controller_epoch", 500).unwrap();
        bump(&mut c, 1_000).unwrap();
        bump(&mut c, 2_000).unwrap();
        for known in [0, 499, 500, 1_000, 2_000] {
            assert!(!heard(&mut c, known, 9).unwrap(), "{known}");
        }
        assert_eq!(restored(&c).unwrap(), None);
        for wrong in [1 << 62, i64::MAX as u64, u64::MAX] {
            assert!(!heard(&mut c, wrong, 9).unwrap(), "{wrong}");
        }
        assert_eq!(restored(&c).unwrap(), None);
        for missing in [501, 1_500, 3_000] {
            assert!(heard(&mut c, missing, 9).unwrap(), "{missing}");
        }
        assert_eq!(restored(&c).unwrap(), Some(9));
        heard(&mut c, 1_500, 10).unwrap();
        assert_eq!(restored(&c).unwrap(), Some(9), "noticed once");
        all_heard(&c).unwrap();
        assert_eq!(restored(&c).unwrap(), None);
        // An older orbd ran in between: its starts are not known here.
        set(&c, "controller_epoch", 4_000).unwrap();
        bump(&mut c, 5_000).unwrap();
        assert!(!heard(&mut c, 3_500, 9).unwrap());
    }

    #[test]
    fn an_operator_goes_above_what_agents_have_seen() {
        let mut c = test_connection();
        assert_eq!(bump(&mut c, 1_000).unwrap(), 1_000);
        take_over(&c, 9_000, 1_000).unwrap();
        take_over(&c, 8_000, 1_000).unwrap();
        assert_eq!(bump(&mut c, 2_000).unwrap(), 9_001);
        assert_eq!(bump(&mut c, 3_000).unwrap(), 9_002);
        // The start that had the 9000 is still missing here.
        assert!(heard(&mut c, 9_000, 9).unwrap());
        for wrong in [1_001 + AHEAD_MS, 1 << 62, u64::MAX] {
            assert!(take_over(&c, wrong, 1_000).is_err(), "{wrong}");
        }
        assert_eq!(bump(&mut c, 3_000).unwrap(), 9_003);
    }
}
