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

    pub(crate) fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    pub(crate) fn total_us(&self) -> u64 {
        self.total_us.load(Ordering::Relaxed)
    }

    pub(crate) fn max_us(&self) -> u64 {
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
/// Each publish's wait for the writer's lock.
pub(crate) static PUB_WRITER: Timer = Timer::new();
/// Each publish's copy of the content (and the public view moved on).
pub(crate) static PUB_COPY: Timer = Timer::new();
/// Each publish's search index, changed or built whole.
pub(crate) static PUB_INDEX: Timer = Timer::new();
/// Time a publish spends changing the listing search indexes.
pub(crate) static PUB_LISTINGS: Timer = Timer::new();
/// What each site's listing searches hold now, by site: set when its
/// content is made and at each publish, and summed for `wasp status`, so a
/// start reports them before any save and one site never hides another's.
static LISTING_SITES: std::sync::Mutex<std::collections::BTreeMap<u64, ListingCounts>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
/// The next site number for [`LISTING_SITES`].
static LISTING_SITE: AtomicU64 = AtomicU64::new(0);

/// One site's listing searches, for [`listing_counts`].
#[derive(Clone, Debug, Default)]
pub(crate) struct ListingCounts {
    /// Entries they hold.
    pub(crate) entries: u64,
    /// Entries they had to leave out.
    pub(crate) refused: u64,
    /// The first slugs left out, comma separated.
    pub(crate) first: String,
}

/// A number for a new site's content, for [`listing_counts`].
pub(crate) fn listing_site() -> u64 {
    LISTING_SITE.fetch_add(1, Ordering::Relaxed)
}

/// Sets what site `site`'s listing searches hold, or forgets the site
/// (`None`, when its content is dropped).
pub(crate) fn listing_counts(site: u64, counts: Option<ListingCounts>) {
    let mut sites = LISTING_SITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match counts {
        Some(c) => {
            sites.insert(site, c);
        }
        None => {
            sites.remove(&site);
        }
    }
}

/// What site `site`'s listing searches were last said to hold (tests).
#[cfg(test)]
pub(crate) fn listing_site_counts(site: u64) -> Option<ListingCounts> {
    LISTING_SITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&site)
        .cloned()
}

/// Every site's listing searches together: entries held, entries left
/// out, and the first [`LISTING_REFUSED_NAMED`] slugs left out.
pub(crate) fn listing_totals() -> ListingCounts {
    let sites = LISTING_SITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut all = ListingCounts::default();
    let mut named = 0;
    for c in sites.values() {
        all.entries = all.entries.saturating_add(c.entries);
        all.refused = all.refused.saturating_add(c.refused);
        for slug in c.first.split(", ").filter(|s| !s.is_empty()) {
            if named < LISTING_REFUSED_NAMED {
                if named > 0 {
                    all.first.push_str(", ");
                }
                all.first.push_str(slug);
                named += 1;
            }
        }
    }
    all
}
/// Listing search rebuilds swapped in.
pub(crate) static LISTING_REBUILDS: AtomicU64 = AtomicU64::new(0);
/// How many left-out slugs `wasp status` names.
pub(crate) const LISTING_REFUSED_NAMED: usize = 10;
/// Listing search rebuild threads that failed (panicked).
pub(crate) static LISTING_REBUILD_FAILED: AtomicU64 = AtomicU64::new(0);
/// Each listing search answered.
pub(crate) static LISTING_SEARCH: Timer = Timer::new();
/// Listing searches stopped by their time budget (answered "busy").
pub(crate) static LISTING_TOO_MUCH: AtomicU64 = AtomicU64::new(0);
/// Listing searches that found no free lane in time (answered "busy").
pub(crate) static LISTING_LANE_FULL: AtomicU64 = AtomicU64::new(0);
/// Listing searches over their address's limit.
pub(crate) static LISTING_LIMITED: AtomicU64 = AtomicU64::new(0);
/// Listing search hits the content beside the index didn't have (never
/// expected: both come from one publish).
pub(crate) static LISTING_MISSING: AtomicU64 = AtomicU64::new(0);
/// Search indexes built whole (a scheduled entry came due, or a restart).
pub(crate) static PUB_INDEX_WHOLE: AtomicU64 = AtomicU64::new(0);
/// Each publish's swap of the live content and index (waits for readers).
pub(crate) static PUB_SWAP: Timer = Timer::new();
/// What runs after each publish (the change hooks, the waiting saves woken).
pub(crate) static PUB_AFTER: Timer = Timer::new();
/// Entries in the content and words in the search index, at the last publish.
pub(crate) static PUB_ENTRIES: AtomicU64 = AtomicU64::new(0);
pub(crate) static PUB_WORDS: AtomicU64 = AtomicU64::new(0);
/// Saves and removals the publishes took, together (a publish takes every one made by then).
pub(crate) static PUBLISHED_SAVES: AtomicU64 = AtomicU64::new(0);

/// Each batch of saves stored, and how long storing it took (one commit,
/// or each save alone after a commit refused one).
pub(crate) static BATCH: Timer = Timer::new();
/// The saves all batches held.
pub(crate) static BATCH_SAVES_TOTAL: AtomicU64 = AtomicU64::new(0);
/// The most saves one batch held.
pub(crate) static BATCH_SAVES: AtomicU64 = AtomicU64::new(0);
/// Saves waiting to be stored now.
pub(crate) static LANE_WAITING: AtomicU64 = AtomicU64::new(0);
/// The most saves that waited at once.
pub(crate) static LANE_WAITING_MAX: AtomicU64 = AtomicU64::new(0);
/// Saves refused because too many were waiting.
pub(crate) static LANE_REFUSED: AtomicU64 = AtomicU64::new(0);

/// The readings, named for the status line: saves and publishes counted,
/// and the microseconds each part took, all together (a mean is a total
/// over its count).
#[cfg_attr(not(all(unix, feature = "store-nex")), allow(dead_code))]
pub(crate) fn fields() -> [(&'static str, u64); 38] {
    let listing = listing_totals();
    [
        ("saves", LOCK_WAIT.count()),
        ("save_lock_wait_us", LOCK_WAIT.total_us()),
        ("save_store_us", STORE.total_us()),
        ("save_live_us", LIVE.total_us()),
        ("save_live_us_max", LIVE.max_us()),
        ("save_batches", BATCH.count()),
        ("save_batch_us", BATCH.total_us()),
        ("save_batch_us_max", BATCH.max_us()),
        (
            "save_batch_saves",
            BATCH_SAVES_TOTAL.load(Ordering::Relaxed),
        ),
        ("save_batch_saves_max", BATCH_SAVES.load(Ordering::Relaxed)),
        ("save_lane_waiting", LANE_WAITING.load(Ordering::Relaxed)),
        (
            "save_lane_waiting_max",
            LANE_WAITING_MAX.load(Ordering::Relaxed),
        ),
        ("save_lane_refused", LANE_REFUSED.load(Ordering::Relaxed)),
        ("publishes", PUBLISH.count()),
        ("publish_us", PUBLISH.total_us()),
        ("publish_built_us", BUILT.total_us()),
        ("publish_saves", PUBLISHED_SAVES.load(Ordering::Relaxed)),
        ("publish_writer_us", PUB_WRITER.total_us()),
        ("publish_copy_us", PUB_COPY.total_us()),
        ("publish_index_us", PUB_INDEX.total_us()),
        (
            "publish_index_whole",
            PUB_INDEX_WHOLE.load(Ordering::Relaxed),
        ),
        ("publish_swap_us", PUB_SWAP.total_us()),
        ("publish_after_us", PUB_AFTER.total_us()),
        ("publish_entries", PUB_ENTRIES.load(Ordering::Relaxed)),
        ("publish_words", PUB_WORDS.load(Ordering::Relaxed)),
        ("publish_us_max", PUBLISH.max_us()),
        ("publish_listings_us", PUB_LISTINGS.total_us()),
        ("listing_entries", listing.entries),
        ("listing_refused", listing.refused),
        ("listing_rebuilds", LISTING_REBUILDS.load(Ordering::Relaxed)),
        (
            "listing_rebuild_failed",
            LISTING_REBUILD_FAILED.load(Ordering::Relaxed),
        ),
        ("listing_searches", LISTING_SEARCH.count()),
        ("listing_search_us", LISTING_SEARCH.total_us()),
        ("listing_search_us_max", LISTING_SEARCH.max_us()),
        ("listing_too_much", LISTING_TOO_MUCH.load(Ordering::Relaxed)),
        (
            "listing_lane_full",
            LISTING_LANE_FULL.load(Ordering::Relaxed),
        ),
        ("listing_limited", LISTING_LIMITED.load(Ordering::Relaxed)),
        ("listing_missing", LISTING_MISSING.load(Ordering::Relaxed)),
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
