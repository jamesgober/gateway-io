//! How saves and publishes spend their time, counted since the process
//! started, for the status reading (`wasp status`, the admin socket): where
//! a save waits (the writer's lock, the store, going live) and how many
//! saves each publish takes, so a capacity run can see whether saves still
//! go live together under load. Counters only: nothing here changes what a
//! save does.
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// A total, a count and a largest, in microseconds.
#[derive(Debug)]
pub(crate) struct Timer {
    count: AtomicU64,
    total_us: AtomicU64,
    max_us: AtomicU64,
}

impl Timer {
    const fn new() -> Timer {
        Timer {
            count: AtomicU64::new(0),
            total_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }

    pub(crate) fn add(&self, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    fn total_us(&self) -> u64 {
        self.total_us.load(Ordering::Relaxed)
    }

    fn max_us(&self) -> u64 {
        self.max_us.load(Ordering::Relaxed)
    }
}

/// Waiting for the writer's lock, per save.
pub(crate) static LOCK_WAIT: Timer = Timer::new();
/// The store's write (the database commit), per save.
pub(crate) static STORE: Timer = Timer::new();
/// From the store's write until the save is live, per save.
pub(crate) static LIVE: Timer = Timer::new();
/// Each publish, whole.
pub(crate) static PUBLISH: Timer = Timer::new();
/// The documents made again at each publish (feed, sitemap).
pub(crate) static BUILT: Timer = Timer::new();
/// Saves and removals the publishes took, together (a publish takes every one made by then).
pub(crate) static PUBLISHED_SAVES: AtomicU64 = AtomicU64::new(0);

/// The readings, named for the status line: saves and publishes counted,
/// and the microseconds each part took, all together (a mean is a total
/// over its count).
#[cfg_attr(not(all(unix, feature = "store-nex")), allow(dead_code))]
pub(crate) fn fields() -> [(&'static str, u64); 9] {
    [
        ("saves", LOCK_WAIT.count()),
        ("save_lock_wait_us", LOCK_WAIT.total_us()),
        ("save_store_us", STORE.total_us()),
        ("save_live_us", LIVE.total_us()),
        ("save_live_us_max", LIVE.max_us()),
        ("publishes", PUBLISH.count()),
        ("publish_us", PUBLISH.total_us()),
        ("publish_built_us", BUILT.total_us()),
        ("publish_saves", PUBLISHED_SAVES.load(Ordering::Relaxed)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timer_counts_totals_and_keeps_the_largest() {
        let t = Timer::new();
        t.add(Duration::from_micros(30));
        t.add(Duration::from_micros(10));
        assert_eq!((t.count(), t.total_us(), t.max_us()), (2, 40, 30));
    }
}
