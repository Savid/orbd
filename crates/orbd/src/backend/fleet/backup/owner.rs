//! Which coordinator writes to the bucket: the one that opened it last.
//!
//! Each time one opens the store it leaves an object there that nobody ever changes, with a
//! number one above all the others: `owners/<number>-<coordinator>-<ms>-<nonce>`. The highest
//! is the owner. A coordinator looks before every record it writes, before it restores
//! anything and twice a minute, and stops once there is a higher one than its own.
//!
//! The store cannot be asked to write only if one is still the owner (Garage ignores
//! `If-None-Match`), so one that is just being replaced may write a record after that. The
//! numbers of an owner's records begin at its own times [`SPAN`], so such a record is never
//! taken for later than what the new owner wrote.
//!
//! A coordinator that knows from the bucket that it had it, and that another one has it since,
//! does not take it back by itself: an operator says so (`orbd orb backups --use-bucket`). One
//! that was never there takes it over, as a new coordinator has to. Two that run on copies of
//! one database are the same one to the bucket: the one that started last has it.

use super::Backups;
use crate::coordinator::db::Db;
use crate::model::OrbId;
use crate::model::unix_ms_now;
use anyhow::{Context, Result};
use orbd_store::crypto;
use rusqlite::OptionalExtension;
use std::time::{Duration, Instant};

const PREFIX: &str = "owners/";
/// How many records of one orb an owner can write.
const SPAN: u64 = 1_000_000;
/// How long the last look counts where nothing is written.
const LOOK: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct Claim {
    number: u64,
    name: String,
    seen: Instant,
    /// The name of the claim before this one, whoever's. Empty if there is none, or if the same
    /// process opens the store again: what an earlier try found, or changed, is not known then.
    pub(super) after: String,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "another coordinator has written to this bucket since {0}, and only one may: this one has \
     stopped. If the other is gone for good, `orbd orb backups --use-bucket` gives the bucket \
     back to this one"
)]
struct Displaced(String);

struct Owner {
    number: u64,
    who: String,
    ms: u64,
    name: String,
}

fn parse(name: &str) -> Option<Owner> {
    let mut p = name.strip_prefix(PREFIX)?.split('-');
    let o = Owner {
        number: p.next()?.parse().ok()?,
        who: p.next()?.to_owned(),
        ms: p.next()?.parse().ok()?,
        name: name.to_owned(),
    };
    (p.next().is_some() && p.next().is_none()).then_some(o)
}

fn displaced(by: &Owner) -> anyhow::Error {
    Displaced(crate::cli::utc(by.ms)).into()
}

/// Of the next record of an orb whose last one has the number `last`, by the owner `number`.
fn next(number: u64, last: u64) -> Option<u64> {
    let first = number * SPAN;
    (last + 1 < first + SPAN).then(|| (last + 1).max(first + 1))
}

impl Backups {
    /// All that ever were, the present one last.
    async fn owners(&self) -> Result<Vec<Owner>> {
        let listed = self.remote.list(PREFIX).await?;
        let mut all: Vec<_> = listed.iter().filter_map(|(n, _)| parse(n)).collect();
        all.sort_by(|a, b| (a.number, &a.name).cmp(&(b.number, &b.name)));
        Ok(all)
    }

    /// Makes this coordinator the owner. `use_bucket`: though another one is since it was.
    /// Whether any other ever was.
    pub(super) async fn claim(&self, db: &Db, use_bucket: bool) -> Result<bool> {
        let new = hex::encode(crypto::random::<16>()?);
        let me: String = db
            .call(move |c| {
                let get = "SELECT id FROM backup_owner";
                if let Some(id) = c.query_row(get, [], |r| r.get(0)).optional()? {
                    return Ok(id);
                }
                c.execute("INSERT INTO backup_owner(id) VALUES (?1)", [&new])?;
                Ok(new)
            })
            .await?;
        let all = self.owners().await?;
        let others = all.iter().any(|o| o.who != me);
        let mine = self.now().claimed.clone();
        if let Some(last) = all.last() {
            if let Some(mut mine) = mine.clone().filter(|m| m.name == last.name) {
                mine.after.clear();
                self.now().claim = Some(mine);
                return Ok(others);
            }
            let was = mine.is_some() || (last.who != me && all.iter().any(|o| o.who == me));
            if was && !use_bucket {
                return Err(displaced(last));
            }
        }
        // The owners' objects may be lost: the records say, too, who was there.
        let records = self.remote.list("records/").await?;
        let seqs = records.iter().filter_map(|(n, _)| super::parse_name(n));
        let wrote = seqs.map(|(_, seq, _)| seq / SPAN).max();
        let number = all.last().map(|o| o.number).max(wrote).unwrap_or(0) + 1;
        let nonce = hex::encode(crypto::random::<8>()?);
        let name = format!("{PREFIX}{number:06}-{me}-{}-{nonce}", unix_ms_now());
        self.remote.put(&name, b"{}".as_slice().into()).await?;
        // Another may have done the same.
        let all = self.owners().await?;
        let last = all.last().context("the store does not list what it has")?;
        let before = all.iter().rev().find(|o| o.name != name && mine.is_none());
        let claim = Claim {
            number,
            seen: Instant::now(),
            after: before.map(|o| o.name.clone()).unwrap_or_default(),
            name,
        };
        self.now().claimed = Some(claim.clone());
        if last.name != claim.name {
            return Err(displaced(last));
        }
        self.now().claim = Some(claim);
        tracing::info!(number, "this coordinator writes to the backup store");
        Ok(others)
    }

    /// The name of the claim that this coordinator has, as far as it knows.
    pub(super) fn claimed(&self) -> Option<String> {
        self.now().claim.as_ref().map(|c| c.name.clone())
    }

    /// Whether the store is open, and this coordinator the one that writes to it as far as it
    /// knows.
    pub(super) fn is_open(&self) -> bool {
        {
            let now = self.now();
            now.open && now.claim.is_some()
        }
    }

    /// Fails, and closes the store here, if another coordinator has it by now.
    pub(super) async fn owns(&self) -> Result<()> {
        let claim = self.now().claim.clone().context("the store is not open")?;
        let all = self.owners().await?;
        let r = match all.last() {
            Some(l) if l.name == claim.name => Ok(()),
            Some(l) => Err(displaced(l)),
            None => Err(anyhow::anyhow!("the store is empty")),
        };
        let mut now = self.now();
        match &r {
            Ok(()) => now.claim.iter_mut().for_each(|c| c.seen = Instant::now()),
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "there are no more backups");
                now.problem = Some(format!("{e:#}"));
                now.claim = None;
            }
        }
        r
    }

    pub(super) async fn still_owns(&self) -> Result<()> {
        let seen = self.now().claim.as_ref().map(|c| c.seen);
        match seen.is_some_and(|s| s.elapsed() < LOOK) {
            true => Ok(()),
            false => self.owns().await,
        }
    }

    /// The number of the next record of `orb`, whose last one in the store has `last`. None is
    /// used twice.
    pub(super) fn next_seq(&self, orb: OrbId, last: u64) -> Result<u64> {
        let mut now = self.now();
        let number = now.claim.as_ref().map(|c| c.number);
        let last = last.max(now.numbers.get(&orb).copied().unwrap_or(0));
        let next = next(number.context("the store is not open")?, last);
        let next = next.context("a later coordinator has written records")?;
        now.numbers.insert(orb, next);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whenever a replaced owner writes, it is not later than what its successor wrote.
    #[test]
    fn numbers_follow_the_owner() {
        assert_eq!(next(1, 0), Some(1_000_001));
        assert_eq!(next(1, 1_000_001), Some(1_000_002));
        assert_eq!(next(2, 1_000_002), Some(2_000_001));
        assert!(next(1, 2_000_001).is_none());
        assert!(next(1, 1_000_000 + SPAN - 1).is_none());
    }

    #[test]
    fn names() {
        let o = parse("owners/000012-ab-34-cd").unwrap();
        assert_eq!((o.number, &*o.who, o.ms), (12, "ab", 34));
        for bad in [
            "owners/x-ab-34-cd",
            "owners/1-ab-34",
            "owners/1-a-3-c-d",
            "x",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }
}
