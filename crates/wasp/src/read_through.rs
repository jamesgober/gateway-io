//! A map of values read from a store on first use and kept, where a change
//! made while a reader was loading is never covered by the reader's older
//! copy.
//!
//! A reader that misses notes the map's change count, loads without holding
//! the lock, and keeps what it loaded only if the count is unchanged. Every
//! writer changes the store first and then tells the map ([`forget`],
//! [`put`] or [`clear`]), each of which moves the count on. So a value
//! loaded before a change is either kept before the writer tells the map,
//! and dropped by it, or refused.
//!
//! [`forget`]: ReadThrough::forget
//! [`put`]: ReadThrough::put
//! [`clear`]: ReadThrough::clear

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};

/// The change count a reader noted when it missed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark(u64);

struct Inner<K, V> {
    map: HashMap<K, V>,
    changes: u64,
    /// Keys whose last load failed, and when: never a value, only a wait
    /// before the next load (see [`ReadThrough::get_or_load_spaced`]).
    failed: HashMap<K, std::time::Instant>,
}

/// See the module documentation. At most `cap` values are kept; past it the
/// map starts again empty.
pub(crate) struct ReadThrough<K, V> {
    inner: Mutex<Inner<K, V>>,
    cap: usize,
}

impl<K: Eq + Hash + Clone, V: Clone> ReadThrough<K, V> {
    /// An empty map keeping at most `cap` values.
    pub(crate) fn new(cap: usize) -> ReadThrough<K, V> {
        ReadThrough {
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                changes: 0,
                failed: HashMap::new(),
            }),
            cap: cap.max(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<K, V>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The kept value, or the mark to keep a loaded one with.
    pub(crate) fn get(&self, key: &K) -> Result<V, Mark> {
        let inner = self.lock();
        inner.map.get(key).cloned().ok_or(Mark(inner.changes))
    }

    /// Keeps `value`, loaded after `mark` was taken, unless the map changed
    /// since. Says whether it was kept.
    pub(crate) fn keep(&self, mark: Mark, key: K, value: V) -> bool {
        let mut inner = self.lock();
        if inner.changes != mark.0 {
            return false;
        }
        if inner.map.len() >= self.cap && !inner.map.contains_key(&key) {
            inner.map.clear();
        }
        inner.map.insert(key, value);
        true
    }

    /// The kept value, or `load`'s, kept unless the map changed meanwhile.
    /// `load` runs without the lock held.
    pub(crate) fn get_or_load<E>(
        &self,
        key: &K,
        load: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E> {
        match self.get(key) {
            Ok(v) => Ok(v),
            Err(mark) => {
                let v = load()?;
                self.keep(mark, key.clone(), v.clone());
                Ok(v)
            }
        }
    }

    /// As [`get_or_load`](Self::get_or_load), except that a key whose load
    /// failed less than `wait` ago is not loaded again: `Err(None)` at once,
    /// so a store that keeps failing is asked at most once per `wait` for
    /// each key. A failed load is kept only as that wait, never as a value,
    /// and a change to the key ends it.
    pub(crate) fn get_or_load_spaced<E>(
        &self,
        key: &K,
        wait: std::time::Duration,
        load: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, Option<E>> {
        let mark = {
            let mut inner = self.lock();
            if let Some(v) = inner.map.get(key) {
                return Ok(v.clone());
            }
            match inner.failed.get(key) {
                Some(at) if at.elapsed() < wait => return Err(None),
                Some(_) => {
                    inner.failed.remove(key);
                }
                None => {}
            }
            Mark(inner.changes)
        };
        match load() {
            Ok(v) => {
                self.keep(mark, key.clone(), v.clone());
                Ok(v)
            }
            Err(e) => {
                let mut inner = self.lock();
                if inner.failed.len() >= self.cap {
                    inner.failed.clear();
                }
                inner.failed.insert(key.clone(), std::time::Instant::now());
                Err(Some(e))
            }
        }
    }

    /// The store's value for `key` changed: the kept one goes, and nothing
    /// loaded before now is kept.
    pub(crate) fn forget(&self, key: &K) {
        let mut inner = self.lock();
        inner.changes += 1;
        inner.map.remove(key);
        inner.failed.remove(key);
    }

    /// The store now holds `value` for `key`, written by a writer that
    /// changes `key` one at a time: it is kept, and nothing loaded before
    /// now is.
    pub(crate) fn put(&self, key: K, value: V) {
        let mut inner = self.lock();
        inner.changes += 1;
        inner.failed.remove(&key);
        if inner.map.len() >= self.cap && !inner.map.contains_key(&key) {
            inner.map.clear();
        }
        inner.map.insert(key, value);
    }

    /// Everything may have changed: nothing kept, nothing loaded before now
    /// kept.
    pub(crate) fn clear(&self) {
        let mut inner = self.lock();
        inner.changes += 1;
        inner.map.clear();
        inner.failed.clear();
    }

    /// The kept value, without loading.
    pub(crate) fn peek(&self, key: &K) -> Option<V> {
        self.lock().map.get(key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::ReadThrough;

    #[test]
    fn a_failed_load_waits_and_is_never_kept() {
        use std::time::Duration;
        let m: ReadThrough<u8, &str> = ReadThrough::new(10);
        let wait = Duration::from_secs(60);
        let asked = std::cell::Cell::new(0);
        let fail = || {
            asked.set(asked.get() + 1);
            Err::<&str, ()>(())
        };
        assert_eq!(m.get_or_load_spaced(&1, wait, fail), Err(Some(())));
        assert_eq!(m.get_or_load_spaced(&1, wait, fail), Err(None));
        assert_eq!(asked.get(), 1, "asked once in the wait");
        assert_eq!(m.peek(&1), None, "nothing kept");
        // A change ends the wait.
        m.forget(&1);
        assert_eq!(
            m.get_or_load_spaced(&1, wait, || Ok::<_, ()>("new")),
            Ok("new")
        );
        assert_eq!(m.peek(&1), Some("new"));
        // Past the wait it loads again.
        assert_eq!(
            m.get_or_load_spaced(&2, Duration::ZERO, fail),
            Err(Some(()))
        );
        assert_eq!(
            m.get_or_load_spaced(&2, Duration::ZERO, fail),
            Err(Some(()))
        );
        assert_eq!(asked.get(), 3);
    }

    #[test]
    fn a_value_loaded_before_a_change_is_not_kept() {
        let m: ReadThrough<u8, &str> = ReadThrough::new(10);
        let got = m.get_or_load(&1, || {
            // The writer changes the store and tells the map while this
            // reader still holds the older value.
            m.forget(&1);
            Ok::<_, ()>("old")
        });
        assert_eq!(got, Ok("old"), "the reader still answers with what it read");
        assert_eq!(m.peek(&1), None, "but it is not kept");
        assert_eq!(m.get_or_load(&1, || Ok::<_, ()>("new")), Ok("new"));
        assert_eq!(m.peek(&1), Some("new"));
    }

    #[test]
    fn a_put_or_clear_while_loading_wins() {
        let m: ReadThrough<u8, &str> = ReadThrough::new(10);
        let _ = m.get_or_load(&1, || {
            m.put(1, "written");
            Ok::<_, ()>("old")
        });
        assert_eq!(m.peek(&1), Some("written"));
        let _ = m.get_or_load(&2, || {
            m.clear();
            Ok::<_, ()>("old")
        });
        assert_eq!(m.peek(&2), None);
    }

    #[test]
    fn a_change_to_another_key_also_refuses_and_costs_one_load() {
        let m: ReadThrough<u8, u8> = ReadThrough::new(10);
        let _ = m.get_or_load(&1, || {
            m.forget(&2);
            Ok::<_, ()>(1)
        });
        assert_eq!(m.peek(&1), None);
        let _ = m.get_or_load(&1, || Ok::<_, ()>(1));
        assert_eq!(m.peek(&1), Some(1));
    }

    #[test]
    fn it_keeps_to_its_cap() {
        let m: ReadThrough<u8, u8> = ReadThrough::new(2);
        for k in 0..3 {
            let _ = m.get_or_load(&k, || Ok::<_, ()>(k));
        }
        assert_eq!((m.peek(&0), m.peek(&2)), (None, Some(2)));
    }

    #[test]
    fn a_failed_load_keeps_nothing() {
        let m: ReadThrough<u8, u8> = ReadThrough::new(2);
        assert_eq!(m.get_or_load(&1, || Err("down")), Err("down"));
        assert_eq!(m.peek(&1), None);
    }

    /// Many readers and one writer per key: once all is quiet, nothing kept
    /// differs from the store.
    #[test]
    fn nothing_kept_ever_differs_from_the_store_at_rest() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
        for round in 0..200u64 {
            let store: [AtomicU64; 4] = Default::default();
            let m: ReadThrough<usize, u64> = ReadThrough::new(3);
            let stop = AtomicBool::new(false);
            std::thread::scope(|s| {
                for r in 0..3usize {
                    let (m, store, stop) = (&m, &store, &stop);
                    s.spawn(move || {
                        let mut n = r;
                        while !stop.load(SeqCst) {
                            n += 1;
                            let k = n % 4;
                            let _ = m.get_or_load_spaced(&k, std::time::Duration::ZERO, || {
                                let v = store[k].load(SeqCst);
                                std::thread::yield_now();
                                if n % 13 == 0 { Err(()) } else { Ok(v) }
                            });
                        }
                    });
                }
                let writers: Vec<_> = (0..4usize)
                    .map(|k| {
                        let (m, store) = (&m, &store);
                        s.spawn(move || {
                            for v in 1..200u64 {
                                store[k].store(v, SeqCst);
                                if (v + round) % 2 == 0 {
                                    m.forget(&k)
                                } else {
                                    m.put(k, v)
                                }
                                if v % 97 == 0 {
                                    m.clear()
                                }
                            }
                        })
                    })
                    .collect();
                writers.into_iter().for_each(|w| w.join().expect("writer"));
                stop.store(true, SeqCst);
            });
            for k in 0..4 {
                let kept = m.peek(&k);
                assert!(kept.is_none_or(|v| v == 199), "key {k}: {kept:?}");
            }
        }
    }
}
