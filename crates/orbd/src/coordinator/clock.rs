//! Whether this host's clock, and the database's age, are to be believed where orbs are deleted
//! for having slept long.
//!
//! The time is noted in the database every minute. Where the clock says something else than that
//! note and the time that passed since, one of the two is wrong: the clock was set, the database is
//! from an old copy, or the coordinator was off for long. A copy of less than a day shows as soon as
//! an agent or the store knows of later commands than the database. By any of these, an orb that was
//! used today can look as if it had slept for a month. So none is deleted for that until an operator
//! has looked (`orbd agent confirm-hosts`).

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::time::{Duration, Instant};

/// By how much they may differ.
const DAY: Duration = Duration::from_secs(24 * 3600);
/// The time as it was last noted.
const NOTED: &str = "clock_noted_ms";
/// Since when nothing is deleted for sleeping long; 0: it is.
const HELD: &str = "idle_held_ms";

/// The last look at the clock, by what it said and by what counts on whatever is done to it.
#[derive(Clone, Copy)]
pub(super) struct Look(u64, Instant);

impl Look {
    pub fn now(now: u64) -> Self {
        Self(now, Instant::now())
    }
    /// What the clock should say.
    pub fn expects(&self) -> u64 {
        self.0 + self.1.elapsed().as_millis() as u64
    }
}

fn get(c: &Connection, key: &str) -> Result<Option<u64>> {
    let sql = "SELECT value FROM meta WHERE key = ?1";
    let v: Option<i64> = c.query_row(sql, [key], |r| r.get(0)).optional()?;
    Ok(v.map(|v| v as u64))
}

fn set(c: &Connection, key: &str, ms: u64) -> Result<()> {
    let sql = "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)";
    c.execute(sql, params![key, ms as i64])?;
    Ok(())
}

/// Notes the time. `expected`: what the clock should say; None at the start, where only the last
/// note tells. True: nothing is to be deleted for having slept long.
pub(super) fn look(c: &mut Connection, expected: Option<u64>, now: u64) -> Result<bool> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let expected = match expected {
        Some(e) => Some(e),
        None => get(&tx, NOTED)?,
    };
    let right = match expected {
        Some(e) => e.abs_diff(now) <= DAY.as_millis() as u64,
        // Without a note, there is nothing that could be too old only if there are no orbs.
        None => !tx.prepare("SELECT 1 FROM orbs")?.exists([])?,
    };
    if !right && held(&tx)?.is_none() {
        tracing::warn!(
            expected,
            now,
            "the clock is more than a day from what this database expects: no orb is deleted for \
             sleeping long until `orbd agent confirm-hosts`"
        );
        set(&tx, HELD, now)?;
    }
    set(&tx, NOTED, now)?;
    let is = held(&tx)?.is_some();
    tx.commit()?;
    Ok(is)
}

/// An agent or the store knows of later commands than this database: it is an old copy.
pub(crate) fn behind(c: &Connection, now: u64) -> Result<()> {
    if held(c)?.is_none() {
        tracing::warn!(
            "this database is an old copy: no orb is deleted for sleeping long until `orbd agent \
             confirm-hosts`"
        );
        set(c, HELD, now)?;
    }
    Ok(())
}

/// Since when nothing is deleted for sleeping long, if so.
pub(super) fn held(c: &Connection) -> Result<Option<u64>> {
    Ok(get(c, HELD)?.filter(|t| *t > 0))
}

/// An operator has looked.
pub(super) fn confirm(c: &Connection) -> Result<()> {
    set(c, HELD, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_is_off_deletes_nothing() {
        const HOUR: u64 = 3_600_000;
        let mut c = crate::coordinator::db::test_connection();
        let t = 1_800_000_000_000;
        assert!(!look(&mut c, None, t).unwrap(), "a new database");
        assert!(!look(&mut c, Some(t + 60_000), t + 60_000).unwrap());
        // Off for some hours, and then for two days.
        assert!(!look(&mut c, None, t + 20 * HOUR).unwrap());
        assert!(look(&mut c, None, t + 68 * HOUR).unwrap());
        assert!(
            look(&mut c, None, t + 69 * HOUR).unwrap(),
            "until confirmed"
        );
        confirm(&c).unwrap();
        assert!(!look(&mut c, None, t + 70 * HOUR).unwrap());
        // It is set while the coordinator runs, forth and back.
        assert!(look(&mut c, Some(t + 71 * HOUR), t + 1000 * HOUR).unwrap());
        confirm(&c).unwrap();
        assert!(look(&mut c, Some(t + 1001 * HOUR), t + 72 * HOUR).unwrap());
    }

    #[test]
    fn an_old_database_without_a_note_deletes_nothing() {
        let mut c = crate::coordinator::db::test_connection();
        let asleep = crate::model::OrbState::known(crate::model::StableOrbState::Sleeping {
            checkpoint: crate::model::SleepCheckpointRef { generation: 1 },
        });
        crate::coordinator::store::tests::orb(&c, &asleep, 0);
        assert!(look(&mut c, None, 1_800_000_000_000).unwrap());
    }
}
