//! Time as the kernel itself counts it.

use std::time::Duration;

/// Time since boot, for how long a message waited. A tick or so behind.
///
/// Not [`Instant`](std::time::Instant), which adds what the CPU's counter says since the last
/// tick: once, just after a memory restore, a helper that used it had a message wait for as
/// long as the VM had been saved, and set the clock ahead by that. The kernel's own count,
/// which this is, had no such leap: it went on from where it was before the save.
pub fn ticks() -> Duration {
    read(libc::CLOCK_MONOTONIC_COARSE)
}

pub fn read(clock: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock, and a timespec to write to.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}
