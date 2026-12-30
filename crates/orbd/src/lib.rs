//! orbd: a self-hosted backend for Amp orbs.
//!
//! * [`coordinator`] wraps `amp orb provider` (one per provider) and owns orb identity,
//!   placement, admission and the durable command journal. Backend-neutral.
//! * [`backend`] is the compute-backend seam; [`backend::fleet`] are the agents that
//!   dial the coordinator over gRPC, [`backend::boat`] is the Boat API.
//! * [`agent`] executes commands on a host with a [`runtime::Runtime`].

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
compile_error!("orbd runs on macOS only on Apple Silicon (Hypervisor.framework, arm64 guests)");

pub mod agent;
pub mod amp;
pub mod backend;
pub mod cli;
pub mod config;
pub mod coordinator;
pub mod doctor;
#[cfg(target_os = "linux")]
pub mod host_kernel;
pub mod image;
pub mod model;
pub mod pki;
pub mod runtime;
pub mod seccomp;
pub mod secrets;
pub mod telemetry;

/// Why a database with another schema version is refused, and what to do. Not to delete it:
/// it is the record of the orbs, and beside an agent's are their disks.
pub(crate) fn other_schema(found: i64, own: i64) -> String {
    format!(
        "this database has schema version {found}, this orbd uses {own}. Nothing was changed. \
         Start the orbd build that wrote it, or update this one; keep the state directory, \
         the orbs are lost without it"
    )
}

/// Crash-test hook. Built with the `failpoints` feature, setting
/// `FAILPOINTS="<name>=return"` aborts the process at this point (no cleanup, like a
/// power cut); `<name>=sleep(ms)` / `pause` delay it. Compiles to nothing otherwise.
#[macro_export]
macro_rules! crash_point {
    ($name:literal) => {
        fail::fail_point!($name, |_| std::process::abort())
    };
}

/// How long to wait where that is `usual`: `FAILPOINTS="waits=return(<n>)"` divides it by `n`,
/// as tests cannot wait for minutes.
pub(crate) fn wait(usual: std::time::Duration) -> std::time::Duration {
    #[cfg(feature = "failpoints")]
    fail::fail_point!("waits", |n| usual
        / n.and_then(|n| n.parse().ok()).unwrap_or(1));
    usual
}

/// Applies `FAILPOINTS="name=actions;name2=actions"` (feature `failpoints` only).
pub fn configure_failpoints() {
    #[cfg(feature = "failpoints")]
    if let Ok(spec) = std::env::var("FAILPOINTS") {
        for part in spec.split(';').filter(|p| !p.is_empty()) {
            if let Some((name, actions)) = part.split_once('=')
                && let Err(e) = fail::cfg(name.trim(), actions.trim())
            {
                tracing::warn!(failpoint = name, error = %e, "bad failpoint");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// A database of another version is left as it is, and nobody is told to delete it.
    #[test]
    fn a_database_of_another_version_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let version = |set: Option<i64>| -> (i64, i64) {
            let c = rusqlite::Connection::open(&path).unwrap();
            if let Some(v) = set {
                c.pragma_update(None, "user_version", v).unwrap();
            }
            let tables = "SELECT count(*) FROM sqlite_master";
            (
                c.pragma_query_value(None, "user_version", |r| r.get(0))
                    .unwrap(),
                c.query_row(tables, [], |r| r.get(0)).unwrap(),
            )
        };
        for found in [1, 2, 99] {
            version(Some(found));
            for (who, err) in [
                (
                    "agent",
                    crate::agent::db::Db::open(&path).map(|_| ()).unwrap_err(),
                ),
                (
                    "coordinator",
                    crate::coordinator::db::Db::open(&path)
                        .map(|_| ())
                        .unwrap_err(),
                ),
            ] {
                let text = format!("{err:#}");
                for says in [
                    path.to_str().unwrap(),
                    &format!("has schema version {found}, this orbd uses 3"),
                    "Nothing was changed",
                    "Start the orbd build that wrote it, or update this one",
                    "keep the state directory",
                ] {
                    assert!(text.contains(says), "{who}: {text}");
                }
                assert!(!text.contains("delete"), "{who}: {text}");
                assert_eq!(version(None), (found, 0), "{who} changed it");
            }
        }
    }
}
