//! A map from text keys split into a fixed number of parts by key hash,
//! each part shared until it changes. A copy of the map shares every part
//! with the original, and a change copies only the part its key is in, so
//! copying the content and its search index for each publish costs what
//! changed, not what the site holds.

#![allow(dead_code)] // diagnostic build

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// Parts of a map. A part holds about one in this many of the keys.
pub(crate) const PARTS: usize = 1024;

/// A map from text keys to `V`, in [`PARTS`] shared parts.
#[derive(Clone)]
pub(crate) struct Shards<V> {
    parts: Vec<Arc<BTreeMap<String, V>>>,
    len: usize,
}

impl<V> Default for Shards<V> {
    fn default() -> Self {
        Shards {
            parts: (0..PARTS).map(|_| Arc::new(BTreeMap::new())).collect(),
            len: 0,
        }
    }
}

impl<V> std::fmt::Debug for Shards<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shards").field("len", &self.len).finish()
    }
}

/// The part `key` is in. The hash has fixed keys, so a key's part is the
/// same in every run; each part is ordered, so keys chosen to collide
/// only make one part longer, never slower to search than a tree.
fn part(key: &str) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    usize::try_from(h.finish() % PARTS as u64).unwrap_or(0)
}

impl<V: Clone> Shards<V> {
    /// How many keys there are.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The value for `key`.
    pub(crate) fn get(&self, key: &str) -> Option<&V> {
        self.parts[part(key)].get(key)
    }

    /// Whether `key` is there.
    pub(crate) fn contains_key(&self, key: &str) -> bool {
        self.parts[part(key)].contains_key(key)
    }

    /// Puts `value` under `key`, copying that key's part if it is shared;
    /// the value it replaced, if any.
    pub(crate) fn insert(&mut self, key: String, value: V) -> Option<V> {
        let at = part(&key);
        let old = Arc::make_mut(&mut self.parts[at]).insert(key, value);
        if old.is_none() {
            self.len += 1;
        }
        old
    }

    /// Takes `key` out, copying its part if it is shared.
    pub(crate) fn remove(&mut self, key: &str) -> Option<V> {
        let at = part(key);
        if !self.parts[at].contains_key(key) {
            return None;
        }
        let old = Arc::make_mut(&mut self.parts[at]).remove(key);
        if old.is_some() {
            self.len -= 1;
        }
        old
    }

    /// Every value, in no set order (cheaper than [`values`](Self::values)).
    pub(crate) fn values_unordered(&self) -> impl Iterator<Item = &V> {
        self.parts.iter().flat_map(|p| p.values())
    }

    /// Every value, in the order of their keys, as one ordered map gives.
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        Ordered::new(&self.parts).map(|(_, v)| v)
    }
}

/// The parts' keys merged in order.
struct Ordered<'a, V> {
    iters: Vec<std::collections::btree_map::Iter<'a, String, V>>,
    /// The next key of each part still holding some, smallest on top.
    heads: std::collections::BinaryHeap<std::cmp::Reverse<(&'a str, usize)>>,
    values: Vec<Option<&'a V>>,
}

impl<'a, V> Ordered<'a, V> {
    fn new(parts: &'a [Arc<BTreeMap<String, V>>]) -> Self {
        let mut iters: Vec<_> = parts.iter().map(|p| p.iter()).collect();
        let mut heads = std::collections::BinaryHeap::new();
        let mut values = Vec::with_capacity(iters.len());
        for (i, it) in iters.iter_mut().enumerate() {
            match it.next() {
                Some((k, v)) => {
                    heads.push(std::cmp::Reverse((k.as_str(), i)));
                    values.push(Some(v));
                }
                None => values.push(None),
            }
        }
        Ordered {
            iters,
            heads,
            values,
        }
    }
}

impl<'a, V> Iterator for Ordered<'a, V> {
    type Item = (&'a str, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        let std::cmp::Reverse((key, i)) = self.heads.pop()?;
        let value = self.values[i].take()?;
        if let Some((k, v)) = self.iters[i].next() {
            self.heads.push(std::cmp::Reverse((k.as_str(), i)));
            self.values[i] = Some(v);
        }
        Some((key, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_like_one_ordered_map() {
        let mut s: Shards<u32> = Shards::default();
        let mut m: BTreeMap<String, u32> = BTreeMap::new();
        let mut x = 0x9E37_79B9_u32;
        for i in 0..5_000u32 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let key = format!("k{}", x % 3_000);
            if i % 3 == 0 {
                assert_eq!(s.remove(&key), m.remove(&key));
            } else {
                assert_eq!(s.insert(key.clone(), i), m.insert(key, i));
            }
            assert_eq!(s.len(), m.len());
        }
        assert!(s.values().eq(m.values()), "same values in key order");
        let mut a: Vec<u32> = s.values_unordered().copied().collect();
        let mut b: Vec<u32> = m.values().copied().collect();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b);
        for k in m.keys() {
            assert!(s.contains_key(k));
            assert_eq!(s.get(k), m.get(k));
        }
        assert!(s.get("absent").is_none());
    }

    #[test]
    fn a_copy_shares_every_part_until_one_changes() {
        let mut s: Shards<u32> = Shards::default();
        for i in 0..2_000u32 {
            s.insert(format!("slug-{i}"), i);
        }
        let mut c = s.clone();
        let shared = |a: &Shards<u32>, b: &Shards<u32>| {
            a.parts
                .iter()
                .zip(&b.parts)
                .filter(|(x, y)| Arc::ptr_eq(x, y))
                .count()
        };
        assert_eq!(shared(&s, &c), PARTS);
        c.insert("slug-7".into(), 70);
        assert_eq!(shared(&s, &c), PARTS - 1, "one part copied");
        assert_eq!(s.get("slug-7"), Some(&7), "the original is untouched");
        assert_eq!(c.get("slug-7"), Some(&70));
        assert_eq!(c.remove("absent"), None);
        assert_eq!(shared(&s, &c), PARTS - 1, "a miss copies nothing");
    }
}
