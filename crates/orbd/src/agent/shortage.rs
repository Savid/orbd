//! Whether the host is short of memory, which one that offers more of it than it has
//! (`ORBD_MEMORY_OVERBOOK`) can become as its orbs grow. The coordinator places no orbs there
//! then. Orbs that sleep there may wake if their memory fits, as ever.

use super::{Shared, detect};
use orbd_proto::control::v1::MemoryShortage;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(5);
/// How long the host must lack memory to be short of it, and have enough not to be.
const BEGINS: Duration = Duration::from_secs(60);
const ENDS: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Shortage {
    short: bool,
    /// Since when all readings speak for the opposite.
    since: Option<Instant>,
}

impl Shortage {
    /// Whether that changes with this reading: `pressure` is that of a minute already, and counts
    /// only while less than twice the reserve is available. Otherwise it is an orb at its own limit.
    /// What is between the limits changes nothing.
    fn note(&mut self, now: Instant, available: Option<u64>, reserve: u64, pressure: f32) -> bool {
        let plenty = available.is_some_and(|a| a >= reserve.saturating_mul(2));
        let presses = |limit| pressure >= limit && !plenty;
        let lacks = available.is_some_and(|a| a < reserve);
        let enough = available.is_none_or(|a| a >= reserve / 4 * 5);
        let (opposite, lasts) = match self.short {
            false if presses(10.0) => (true, Duration::ZERO),
            false => (lacks, BEGINS),
            true => (enough && !presses(5.0), ENDS),
        };
        if !opposite {
            self.since = None;
            return false;
        }
        let changes = now - *self.since.get_or_insert(now) >= crate::wait(lasts);
        if changes {
            (self.short, self.since) = (!self.short, None);
        }
        changes
    }
}

/// Looks at the host until shutdown, if it offers more memory than it has.
pub(super) async fn run_loop(sh: Arc<Shared>) {
    if !sh.config.agent.capacity.overbooks() {
        return;
    }
    let fake = sh.config.runtime.fake.as_ref();
    let pressure = fake.and_then(|f| f.pressure.as_deref());
    let pressure = pressure.unwrap_or(Path::new("/proc/pressure/memory"));
    if detect::pressure(pressure).is_none() {
        tracing::warn!(path = %pressure.display(), "the host's memory pressure cannot be read: only its available memory says when it is short");
    }
    let mut state = Shortage::default();
    while !sh.shutdown.is_cancelled() {
        let (available, reserve) = (sh.memory_available(), sh.memory_reserve);
        let now = detect::pressure(pressure).unwrap_or(0.0);
        let r = MemoryShortage {
            pressure_percent: now as u32,
            swap_used_bytes: detect::swap().map_or(0, |(total, free)| total.saturating_sub(free)),
        };
        if state.note(Instant::now(), available, reserve, now) {
            match state.short {
                true => {
                    tracing::warn!(?available, reserve, now = ?r, "the host is short of memory: it gets no orbs")
                }
                false => {
                    tracing::info!(?available, reserve, now = ?r, "the host is not short of memory any more")
                }
            }
        }
        *sh.shortage.lock().unwrap_or_else(|e| e.into_inner()) = state.short.then_some(r);
        tokio::time::sleep(crate::wait(EVERY)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shortage_begins_and_ends_only_if_it_lasts() {
        let (mut s, t0) = (Shortage::default(), Instant::now());
        let mut at = |secs, available, pressure| {
            s.note(
                t0 + Duration::from_secs(secs),
                Some(available),
                100,
                pressure,
            );
            s.short
        };
        assert!(!at(0, 0, 0.0));
        assert!(!at(50, 100, 9.0), "enough again");
        assert!(!at(100, 99, 0.0));
        assert!(!at(150, 99, 0.0));
        assert!(at(161, 99, 0.0));
        assert!(at(200, 124, 0.0));
        assert!(at(300, 125, 5.0), "not clearly over");
        assert!(at(400, 125, 4.0));
        assert!(!at(431, 125, 4.0));
        // Pressure is that of a minute.
        assert!(!at(500, 200, 90.0), "it has plenty");
        assert!(at(501, 199, 10.0));
        assert!(at(502, 200, 90.0));
        assert!(!at(533, 200, 90.0));
    }
}
