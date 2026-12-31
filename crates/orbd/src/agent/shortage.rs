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
    /// Whether that changes with this reading. What is between the limits changes nothing.
    fn note(&mut self, now: Instant, r: &MemoryShortage, reserve: u64) -> bool {
        let (opposite, lasts) = match self.short {
            false => {
                let lacks = r.available_bytes < reserve || r.pressure_percent >= 10;
                (lacks, BEGINS)
            }
            true => {
                let enough = r.available_bytes >= reserve / 4 * 5 && r.pressure_percent < 5;
                (enough, ENDS)
            }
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
        // The kernel counts the checkpoints that VMs were restored from, and still use, as
        // available.
        let available = detect::mem_available().unwrap_or(u64::MAX);
        let r = MemoryShortage {
            available_bytes: available.saturating_sub(detect::mapped_files("firecracker")),
            pressure_percent: detect::pressure(pressure).unwrap_or(0.0) as u32,
            swap_used_bytes: detect::swap().map_or(0, |(total, free)| total.saturating_sub(free)),
        };
        if state.note(Instant::now(), &r, sh.memory_reserve) {
            match state.short {
                true => {
                    tracing::warn!(reserve = sh.memory_reserve, now = ?r, "the host is short of memory: it gets no orbs")
                }
                false => tracing::info!(now = ?r, "the host is not short of memory any more"),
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
        let mut at = |secs, available_bytes, pressure_percent| {
            let r = MemoryShortage {
                available_bytes,
                pressure_percent,
                swap_used_bytes: 0,
            };
            s.note(t0 + Duration::from_secs(secs), &r, 100);
            s.short
        };
        assert!(!at(0, 0, 0));
        assert!(!at(50, 100, 9), "enough again");
        assert!(!at(100, 99, 0));
        assert!(!at(150, 500, 10), "it lacks some for either reason");
        assert!(at(161, 99, 0));
        assert!(at(200, 124, 0));
        assert!(at(300, 125, 5), "not clearly over");
        assert!(at(400, 125, 4));
        assert!(!at(431, 125, 4));
    }
}
