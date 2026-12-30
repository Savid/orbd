//! Orbs in the store ([`Location::Stored`]): which hosts have a copy of them, and where one is
//! started.
//!
//! A copy is no orb: an agent starts it only when told which version it is, and only if it still
//! is that one. Which hosts have one is what they say ([`BackendEvent::Copies`]). That may be
//! out of date, so nothing rests on it but the choice of a host. How long they stay is decided in
//! [`super::freeing`].
//!
//! [`BackendEvent::Copies`]: crate::backend::BackendEvent::Copies

use super::core::{Core, Refusal, refuse};
use super::store;
use super::types::*;
use crate::backend::PlacementCandidate;
use crate::model::*;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;

/// `at` has this copy of `orb`.
pub(crate) fn add_copy(c: &Connection, orb: OrbId, at: &Location, v: &OrbVersion) -> Result<()> {
    c.execute(
        "INSERT INTO copies(orb_id, agent, version, since_ms) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(orb_id, agent) DO UPDATE SET told_ms = NULL,
            since_ms = iif(version = excluded.version, since_ms, excluded.since_ms),
            fetched = iif(version = excluded.version, fetched, 0),
            version = excluded.version",
        params![
            orb.to_string(),
            super::hosts::name(at),
            v.0,
            unix_ms_now() as i64
        ],
    )?;
    Ok(())
}

pub(super) fn has_copy(c: &Connection, orb: OrbId, at: &Location) -> Result<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (SELECT 1 FROM copies WHERE orb_id = ?1 AND agent = ?2)",
        params![orb.to_string(), super::hosts::name(at)],
        |r| r.get(0),
    )?)
}

/// Whether this database knows of a backup of `orb`, or of a copy of one on a host.
pub(super) fn is_backed_up(c: &Connection, orb: OrbId) -> Result<bool> {
    let sql = "SELECT EXISTS (SELECT 1 FROM backups WHERE orb_id = ?1)
                   OR EXISTS (SELECT 1 FROM copies WHERE orb_id = ?1)";
    Ok(c.query_row(sql, [orb.to_string()], |r| r.get(0))?)
}

/// A host took a command: what it had was a copy until then, all of which it had stored itself or
/// checked.
pub(super) fn taken(c: &Connection, cmd: &CmdRow) -> Result<()> {
    if let Some(v) = &cmd.version {
        c.execute(
            "UPDATE backups SET restored_on = ?3 WHERE orb_id = ?1 AND version = ?2",
            params![
                cmd.orb_id.to_string(),
                v.0,
                super::hosts::name(&cmd.location)
            ],
        )?;
    }
    c.execute(
        "DELETE FROM copies WHERE orb_id = ?1 AND agent = ?2",
        params![cmd.orb_id.to_string(), super::hosts::name(&cmd.location)],
    )?;
    Ok(())
}

/// `at` says which copies it has: all of them, or that of `only`.
fn replace(
    c: &mut Connection,
    at: &Location,
    only: Option<OrbId>,
    copies: &[(OrbId, OrbVersion)],
) -> Result<()> {
    let tx = c.transaction()?;
    let there: Vec<String> = copies.iter().map(|(o, _)| o.to_string()).collect();
    tx.execute(
        "DELETE FROM copies WHERE agent = ?1 AND (?2 IS NULL OR orb_id = ?2)
            AND orb_id NOT IN (SELECT value FROM json_each(?3))",
        params![
            super::hosts::name(at),
            only.map(|o| o.to_string()),
            serde_json::to_string(&there)?
        ],
    )?;
    for (orb, v) in copies {
        add_copy(&tx, *orb, at, v)?;
    }
    tx.commit()?;
    Ok(())
}

/// The agents with a copy of `orb` as `v`, but those that were told to delete it.
pub(crate) fn holders(c: &Connection, orb: OrbId, v: &OrbVersion) -> Result<Vec<String>> {
    let mut st = c.prepare_cached(
        "SELECT agent FROM copies WHERE orb_id = ?1 AND version = ?2 AND told_ms IS NULL
             ORDER BY 1",
    )?;
    let rows = st.query_map(params![orb.to_string(), v.0], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Who has a copy of each orb in the store, as it is there.
pub(super) fn all_holders(c: &Connection) -> Result<HashMap<OrbId, Vec<String>>> {
    as_stored(
        c,
        "SELECT orb_id, agent, version FROM copies ORDER BY agent",
    )
}

/// Where an operator sent each orb in the store ([`Core::preferred`]).
pub(super) fn all_sent(c: &Connection) -> Result<HashMap<OrbId, Vec<String>>> {
    let sql = "SELECT orb_id, prefer, version FROM backups WHERE prefer IS NOT NULL";
    as_stored(c, sql)
}

/// By orb: the agents that `sql` has for the version it is stored as.
fn as_stored(c: &Connection, sql: &str) -> Result<HashMap<OrbId, Vec<String>>> {
    let mut st = c.prepare(sql)?;
    let rows: Vec<(String, String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out: HashMap<OrbId, Vec<String>> = HashMap::new();
    for (orb, agent, version) in rows {
        let id = OrbId::parse(&orb)?;
        let orb = store::get_orb(c, id)?;
        if orb.is_some_and(|o| o.location.stored().is_some_and(|v| v.0 == version)) {
            out.entry(id).or_default().push(agent);
        }
    }
    Ok(out)
}

impl Core {
    /// The pool that `orb`, stored as `v`, wakes in: that of its last agent, as [`Self::belongs`]
    /// has it. None: any.
    pub(super) async fn home_pool(
        &self,
        orb: &OrbRecord,
        v: &OrbVersion,
    ) -> Result<Option<PoolId>> {
        Ok(self.belongs(orb, self.last_pool(orb, v).await?))
    }

    /// The pool of the agent that stored `orb` as `v`, if that is known.
    pub(super) async fn last_pool(
        &self,
        orb: &OrbRecord,
        v: &OrbVersion,
    ) -> Result<Option<PoolId>> {
        let (id, version) = (orb.id, v.clone());
        let was = self.db.call(move |c| {
            let sql = "SELECT pool FROM backups WHERE orb_id = ?1 AND version = ?2";
            let get = |r: &rusqlite::Row| r.get::<_, Option<String>>(0);
            Ok(c.query_row(sql, params![id.to_string(), version.0], get)
                .optional()?)
        });
        Ok(was.await?.flatten().map(PoolId::new))
    }

    /// The pool of `orb`, whose last agent is in `last`: that one, or its type's if that is not
    /// known, or is only where its type's overflows into.
    pub(super) fn belongs(&self, orb: &OrbRecord, last: Option<PoolId>) -> Option<PoolId> {
        match self.offerings.get(&orb.offering_id) {
            Some(t) if last.is_none() || last == t.overflow => Some(t.pool.clone()),
            _ => last,
        }
    }

    /// The pool that `orb`, which belongs to `pool`, goes to if nobody there takes it.
    pub(super) fn overflow_of(&self, orb: &OrbRecord, pool: Option<&PoolId>) -> Option<PoolId> {
        let t = self.offerings.get(&orb.offering_id)?;
        t.overflow.clone().filter(|_| pool == Some(&t.pool))
    }

    /// The agent that an operator sent it to, and whether also at the price of its programs.
    pub(super) async fn preferred(
        &self,
        orb: &OrbRecord,
        v: &OrbVersion,
    ) -> Result<Option<(String, bool)>> {
        let (id, version) = (orb.id, v.clone());
        let get = move |c: &mut Connection| {
            let sql = "SELECT prefer, prefer_loses FROM backups
                       WHERE orb_id = ?1 AND version = ?2 AND prefer IS NOT NULL";
            let get = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?));
            Ok(c.query_row(sql, params![id.to_string(), version.0], get)
                .optional()?)
        };
        self.db.call(get).await
    }

    /// Whether the copy at `at` was fetched there, and the orb not used since.
    pub(super) async fn was_fetched(&self, orb: OrbId, at: &Location) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM copies
                   WHERE orb_id = ?1 AND agent = ?2 AND fetched = 1)";
        let ids = [orb.to_string(), super::hosts::name(at)];
        let get = move |c: &mut Connection| Ok(c.query_row(sql, ids, |r| r.get(0))?);
        self.db.call(get).await
    }

    pub(super) async fn copies_reported(
        &mut self,
        at: Location,
        only: Option<OrbId>,
        copies: Vec<(OrbId, OrbVersion)>,
        failure: Option<(Option<FetchId>, CommandFailure)>,
    ) -> Result<()> {
        let (l, v) = (at.clone(), copies.clone());
        self.db.call(move |c| replace(c, &l, only, &v)).await?;
        self.copies_said(&at, only);
        self.trips_reported(&at, only, &copies, failure).await
    }

    /// Where a copy of `orb` as `v` is that is to stay.
    pub(super) async fn copies_of(&self, orb: &OrbRecord, v: &OrbVersion) -> Result<Vec<Location>> {
        let (id, version) = (orb.id, v.clone());
        let agents = self.db.call(move |c| holders(c, id, &version)).await?;
        let backend_id = orb.location.backend_id();
        let stay = agents.into_iter().filter(|a| !self.goes(orb.id, a));
        Ok(stay
            .map(|a| Location::Fleet {
                backend_id: backend_id.clone(),
                agent_id: AgentId::new(a),
            })
            .collect())
    }

    /// A host with a copy of `orb`, stored as `v`, that can run a command for it that does not
    /// start it.
    pub(super) async fn at_a_copy(
        &self,
        orb: &OrbRecord,
        v: &OrbVersion,
    ) -> Result<std::result::Result<PlacementCandidate, Refusal>> {
        let mut found = Err(refuse(
            FailureCode::BackendUnavailable,
            "the orb is in the store, and no host has a copy of it",
        ));
        for at in self.copies_of(orb, v).await? {
            if found.is_err() {
                found = self.room_at(orb, &at, false).await?;
            }
        }
        Ok(found)
    }
}
