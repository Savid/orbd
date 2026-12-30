//! How busy the host's CPUs are: what the coordinator orders hosts by that have room for an orb.
//! Averaged over [`LOAD_WINDOW`], so that a short burst does not count for much.

use crate::model::{LOAD_WINDOW, LoadReport};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Nothing is said before this much has been seen: a host just started is not known to be idle.
const MIN_SEEN: Duration = Duration::from_secs(60);

/// CPU time since boot, summed over all CPUs, in ticks. They wrap, as macOS's do after some weeks.
/// On Linux work at low priority (nice, as orbd's own uploads) counts as idle: it gives way to
/// orbs. macOS does not tell it apart, so there it counts as busy.
#[derive(Clone, Copy)]
struct Ticks {
    busy: u32,
    idle: u32,
}

#[derive(Default)]
pub(crate) struct Load {
    /// The first is the last one from before the window, if there is any.
    seen: VecDeque<(Instant, Ticks)>,
}

impl Load {
    /// Reads the host's CPU time; its load, if enough has been seen.
    pub fn read(&mut self) -> Option<LoadReport> {
        let (threads, ticks) = host_cpu()?;
        let busy_percent = self.note(Instant::now(), ticks)?;
        Some(LoadReport {
            threads,
            busy_percent,
        })
    }

    fn note(&mut self, now: Instant, ticks: Ticks) -> Option<u32> {
        // Without readings in between, the average would be that of a longer time.
        let last = self.seen.back();
        if last.is_some_and(|(at, _)| now.duration_since(*at) > LOAD_WINDOW) {
            self.seen.clear();
        }
        self.seen.push_back((now, ticks));
        while self
            .seen
            .get(1)
            .is_some_and(|(at, _)| now.duration_since(*at) >= LOAD_WINDOW)
        {
            self.seen.pop_front();
        }
        let (since, first) = *self.seen.front()?;
        if now.duration_since(since) < MIN_SEEN {
            return None;
        }
        // Linux's time waiting for disks may go back a little: that is no wrap.
        let passed = |now: u32, then: u32| {
            let ticks = now.wrapping_sub(then);
            (ticks <= u32::MAX / 2).then_some(u64::from(ticks))
        };
        let busy = passed(ticks.busy, first.busy)?;
        let all = busy + passed(ticks.idle, first.idle)?;
        (all > 0).then(|| (busy * 100 / all) as u32)
    }
}

/// The host's CPU threads and their time (`/proc/stat`, in a container too the whole host's).
#[cfg(not(target_os = "macos"))]
fn host_cpu() -> Option<(u32, Ticks)> {
    parse_stat(&std::fs::read_to_string("/proc/stat").ok()?)
}

#[cfg(any(not(target_os = "macos"), test))]
fn parse_stat(stat: &str) -> Option<(u32, Ticks)> {
    let all = stat.lines().next()?.strip_prefix("cpu ")?;
    let t: Vec<u64> = all
        .split_whitespace()
        .map(|v| v.parse().ok())
        .collect::<Option<_>>()?;
    // user nice system idle iowait irq softirq steal; guests' time is in user and nice.
    let [user, nice, system, idle, iowait, irq, softirq, steal] = *t.first_chunk()?;
    let threads = stat
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with("cpu"))
        .count();
    let ticks = Ticks {
        busy: (user + system + irq + softirq + steal) as u32,
        idle: (nice + idle + iowait) as u32,
    };
    Some((u32::try_from(threads).ok().filter(|n| *n > 0)?, ticks))
}

#[cfg(target_os = "macos")]
fn host_cpu() -> Option<(u32, Ticks)> {
    let [user, system, idle, _] = orbd_vm::sysctl::cpu_ticks()?;
    let threads = u32::try_from(orbd_vm::sysctl::u64("hw.logicalcpu")?).ok()?;
    let ticks = Ticks {
        busy: user.wrapping_add(system),
        idle,
    };
    Some((threads, ticks))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(busy: u32, idle: u32) -> Ticks {
        Ticks { busy, idle }
    }

    /// A load is the average over the window: not known in the first minute, not that of the
    /// last reading, and what came before the window is forgotten.
    #[test]
    fn a_load_is_the_average_over_the_window() {
        let (mut l, t0) = (Load::default(), Instant::now());
        let s = |n| t0 + Duration::from_secs(n);
        assert_eq!(l.note(s(0), at(0, 0)), None);
        assert_eq!(l.note(s(59), at(5900, 0)), None, "not known yet");
        assert_eq!(l.note(s(60), at(6000, 0)), Some(100));
        // Idle from here on.
        assert_eq!(l.note(s(120), at(6000, 6000)), Some(50));
        assert_eq!(l.note(s(180), at(6000, 12000)), Some(0));
        // The coordinator was away for long: what was before says nothing about now.
        assert_eq!(l.note(s(1180), at(6000, 112000)), None);
        assert_eq!(l.note(s(1240), at(12000, 112000)), Some(100));
        assert_eq!(l.seen.len(), 2);
    }

    /// Counters may wrap; one that goes back a little did not.
    #[test]
    fn counters_may_wrap_or_go_back() {
        let minute = |idle: [u32; 2]| {
            let (mut l, t0) = (Load::default(), Instant::now());
            l.note(t0, at(u32::MAX - 100, idle[0]));
            l.note(t0 + MIN_SEEN, at(899, idle[1]))
        };
        assert_eq!(minute([5, 3005]), Some(25));
        assert_eq!(minute([5, 4]), None);
    }

    #[test]
    fn the_hosts_cpu_time_is_read() {
        let stat = "cpu  10 900 20 60 5 1 2 3 7 8\ncpu0 1 1\ncpu1 1 1\nintr 5\n";
        let (threads, t) = parse_stat(stat).unwrap();
        assert_eq!((threads, t.busy, t.idle), (2, 36, 965));
        assert!(parse_stat("cpu  1 2 3\ncpu0 1\n").is_none());
        let (threads, t) = host_cpu().unwrap();
        assert!(threads > 0 && t.busy > 0 && t.idle > 0);
    }
}
