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

    // Read by the admin socket, which only Unix builds with nex-db have.
    #[cfg_attr(not(all(unix, feature = "store-nex")), allow(dead_code))]
    fn fields(&self, name: &'static str) -> [(String, u64); 3] {
        [
            (format!("{name}s"), self.count.load(Ordering::Relaxed)),
            (
                format!("{name}_us_total"),
                self.total_us.load(Ordering::Relaxed),
            ),
            (
                format!("{name}_us_max"),
                self.max_us.load(Ordering::Relaxed),
            ),
        ]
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

/// The readings, named for the status line.
#[cfg_attr(not(all(unix, feature = "store-nex")), allow(dead_code))]
pub(crate) fn fields() -> Vec<(String, u64)> {
    let mut all = Vec::with_capacity(16);
    for (timer, name) in [
        (&LOCK_WAIT, "save_lock_wait"),
        (&STORE, "save_store"),
        (&LIVE, "save_live"),
        (&PUBLISH, "publish"),
        (&BUILT, "publish_built"),
    ] {
        all.extend(timer.fields(name));
    }
    all.push((
        "publish_saves_total".to_owned(),
        PUBLISHED_SAVES.load(Ordering::Relaxed),
    ));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timer_counts_totals_and_keeps_the_largest() {
        let t = Timer::new();
        t.add(Duration::from_micros(30));
        t.add(Duration::from_micros(10));
        let f = t.fields("x");
        assert_eq!(f[0], ("xs".to_owned(), 2));
        assert_eq!(f[1], ("x_us_total".to_owned(), 40));
        assert_eq!(f[2], ("x_us_max".to_owned(), 30));
    }
}
