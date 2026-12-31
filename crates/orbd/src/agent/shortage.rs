//! Whether the host is short of memory: only looked at where `ORBD_MEMORY_OVERBOOK` offers more
//! of it than there is. While it is, its orbs' sleeps are not held in RAM (`super::hold`), and
//! the coordinator places nothing there and moves an orb away (`coordinator/guard.rs`).

use super::{Shared, detect};
use std::time::{Duration, Instant};

/// It counts once it has lasted this long.
const LASTS: Duration = Duration::from_secs(60);
/// Pressure from which on it counts: the percentage of the last minute in which something waited
/// for memory.
const PRESSURE: f32 = 10.0;

#[derive(Default)]
pub(crate) struct Shortage {
    since: Option<Instant>,
    said: bool,
}

/// What is missing for `available` to be the reserve again, at least 1; None if nothing is.
/// Pressure with much available is that of an orb at its own limit: no other host helps it.
fn lacks(available: u64, reserve: u64, pressure: f32) -> Option<u64> {
    let presses = pressure >= PRESSURE && available < reserve.saturating_mul(2);
    (available < reserve || presses).then(|| reserve.saturating_sub(available).max(1))
}

impl Shared {
    /// The bytes that the host has been short of for [`LASTS`]; None if it is not short.
    pub(super) fn memory_short(&self) -> Option<u64> {
        if !self.config.agent.capacity.overbooks() {
            return None;
        }
        let pressure = match &self.config.runtime.fake {
            Some(fake) => fake.memory().map(|(_, p)| p),
            None => detect::memory_pressure(),
        };
        let available = self.memory_available()?;
        let lacks = lacks(available, self.memory_reserve, pressure.unwrap_or(0.0));
        let mut s = self.shortage.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bytes) = lacks else {
            if std::mem::take(&mut *s).said {
                tracing::info!("the host is not short of memory any more");
            }
            return None;
        };
        let since = *s.since.get_or_insert_with(Instant::now);
        if since.elapsed() < crate::wait(LASTS) {
            return None;
        }
        if !std::mem::replace(&mut s.said, true) {
            let mib = |b: u64| b >> 20;
            tracing::warn!(
                available_mib = mib(available),
                reserve_mib = mib(self.memory_reserve),
                pressure_percent = pressure,
                "the host is short of memory: it gets no orbs until that is over"
            );
        }
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_short_below_its_reserve_or_under_pressure() {
        assert_eq!(lacks(3, 4, 0.0), Some(1));
        assert_eq!(lacks(1, 4, 50.0), Some(3));
        assert_eq!(lacks(4, 4, 9.9), None);
        assert_eq!(lacks(7, 4, 10.0), Some(1));
        assert_eq!(lacks(8, 4, 90.0), None, "an orb at its own limit");
    }
}
