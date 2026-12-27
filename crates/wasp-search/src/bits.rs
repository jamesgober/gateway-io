//! A set of row numbers, compressed in blocks of [`BLOCK`] rows.
//!
//! A block with few rows is a sorted list of 16-bit offsets; one with many
//! is a 4,096-bit map. Each block is shared between copies of a set until
//! one of them changes it, so copying a set for a publish copies a list of
//! pointers, and a change copies only the block it touches (at most 512
//! bytes). The same shape as a roaring bitmap, kept here so a copy shares
//! its blocks and the crate needs nothing outside the standard library.

use std::sync::Arc;

/// Rows per block.
pub(crate) const BLOCK: u32 = 4096;

/// 64-bit words in a full block.
const WORDS: usize = (BLOCK / 64) as usize;

/// The most rows a list block holds; one more makes it a map.
const LIST_MAX: usize = 128;

/// A map block that falls below this many rows after a removal becomes a
/// list (lower than [`LIST_MAX`], so a block near the line doesn't flip at
/// every change).
const MAP_MIN: usize = 64;

/// One block's rows, as offsets within the block.
#[derive(Clone, Debug)]
enum Block {
    /// Sorted, no repeats, at most [`LIST_MAX`] long once built by an
    /// operation (a removal may leave a map's worth fewer).
    List(Vec<u16>),
    /// One bit per row, with how many are set.
    Map(Box<[u64; WORDS]>, u16),
}

impl Block {
    fn len(&self) -> usize {
        match self {
            Block::List(v) => v.len(),
            Block::Map(_, n) => usize::from(*n),
        }
    }

    fn contains(&self, at: u16) -> bool {
        match self {
            Block::List(v) => v.binary_search(&at).is_ok(),
            Block::Map(w, _) => w[usize::from(at / 64)] >> (at % 64) & 1 == 1,
        }
    }

    /// Adds `at`; whether it was new.
    fn insert(&mut self, at: u16) -> bool {
        match self {
            Block::List(v) => match v.binary_search(&at) {
                Ok(_) => false,
                Err(i) => {
                    v.insert(i, at);
                    if v.len() > LIST_MAX {
                        *self = Block::map_of(v);
                    }
                    true
                }
            },
            Block::Map(w, n) => {
                let word = &mut w[usize::from(at / 64)];
                let bit = 1u64 << (at % 64);
                if *word & bit != 0 {
                    return false;
                }
                *word |= bit;
                *n += 1;
                true
            }
        }
    }

    /// Takes `at` out; whether it was there.
    fn remove(&mut self, at: u16) -> bool {
        match self {
            Block::List(v) => match v.binary_search(&at) {
                Ok(i) => {
                    v.remove(i);
                    true
                }
                Err(_) => false,
            },
            Block::Map(w, n) => {
                let word = &mut w[usize::from(at / 64)];
                let bit = 1u64 << (at % 64);
                if *word & bit == 0 {
                    return false;
                }
                *word &= !bit;
                *n -= 1;
                if usize::from(*n) < MAP_MIN {
                    *self = Block::List(Block::list_of(w));
                }
                true
            }
        }
    }

    fn map_of(list: &[u16]) -> Block {
        let mut w = Box::new([0u64; WORDS]);
        for &at in list {
            w[usize::from(at / 64)] |= 1u64 << (at % 64);
        }
        // A block holds at most 4,096 rows, which fits.
        Block::Map(w, list.len() as u16)
    }

    fn list_of(w: &[u64; WORDS]) -> Vec<u16> {
        let mut out = Vec::new();
        for (i, &word) in w.iter().enumerate() {
            let mut rest = word;
            while rest != 0 {
                let bit = rest.trailing_zeros();
                out.push((i as u16) * 64 + bit as u16);
                rest &= rest - 1;
            }
        }
        out
    }

    /// The block of `w`, or `None` when no bit is set.
    fn of_words(w: [u64; WORDS]) -> Option<Block> {
        let n: u32 = w.iter().map(|x| x.count_ones()).sum();
        match n as usize {
            0 => None,
            n if n <= LIST_MAX => Some(Block::List(Block::list_of(&w))),
            n => Some(Block::Map(Box::new(w), n as u16)),
        }
    }

    fn and(&self, other: &Block) -> Option<Block> {
        match (self, other) {
            (Block::Map(a, _), Block::Map(b, _)) => {
                let mut w = [0u64; WORDS];
                for (i, x) in w.iter_mut().enumerate() {
                    *x = a[i] & b[i];
                }
                Block::of_words(w)
            }
            (Block::List(l), m @ Block::Map(..)) | (m @ Block::Map(..), Block::List(l)) => {
                let v: Vec<u16> = l.iter().copied().filter(|&at| m.contains(at)).collect();
                (!v.is_empty()).then_some(Block::List(v))
            }
            (Block::List(a), Block::List(b)) => {
                let mut v = Vec::new();
                let (mut i, mut j) = (0, 0);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        std::cmp::Ordering::Less => i += 1,
                        std::cmp::Ordering::Greater => j += 1,
                        std::cmp::Ordering::Equal => {
                            v.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                (!v.is_empty()).then_some(Block::List(v))
            }
        }
    }

    fn and_len(&self, other: &Block) -> u64 {
        match (self, other) {
            (Block::Map(a, _), Block::Map(b, _)) => a
                .iter()
                .zip(b.iter())
                .map(|(x, y)| u64::from((x & y).count_ones()))
                .sum(),
            (Block::List(l), m @ Block::Map(..)) | (m @ Block::Map(..), Block::List(l)) => {
                l.iter().filter(|&&at| m.contains(at)).count() as u64
            }
            (Block::List(a), Block::List(b)) => {
                let (mut i, mut j, mut n) = (0, 0, 0u64);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        std::cmp::Ordering::Less => i += 1,
                        std::cmp::Ordering::Greater => j += 1,
                        std::cmp::Ordering::Equal => {
                            n += 1;
                            i += 1;
                            j += 1;
                        }
                    }
                }
                n
            }
        }
    }

    fn or(&self, other: &Block) -> Block {
        match (self, other) {
            (Block::Map(a, _), Block::Map(b, _)) => {
                let mut w = [0u64; WORDS];
                for (i, x) in w.iter_mut().enumerate() {
                    *x = a[i] | b[i];
                }
                // At least one bit is set: both inputs held rows.
                Block::of_words(w).unwrap_or(Block::List(Vec::new()))
            }
            (Block::List(l), Block::Map(m, _)) | (Block::Map(m, _), Block::List(l)) => {
                let mut w = **m;
                for &at in l {
                    w[usize::from(at / 64)] |= 1u64 << (at % 64);
                }
                Block::of_words(w).unwrap_or(Block::List(Vec::new()))
            }
            (Block::List(a), Block::List(b)) => {
                let mut v = Vec::with_capacity(a.len() + b.len());
                let (mut i, mut j) = (0, 0);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        std::cmp::Ordering::Less => {
                            v.push(a[i]);
                            i += 1;
                        }
                        std::cmp::Ordering::Greater => {
                            v.push(b[j]);
                            j += 1;
                        }
                        std::cmp::Ordering::Equal => {
                            v.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                v.extend_from_slice(&a[i..]);
                v.extend_from_slice(&b[j..]);
                if v.len() > LIST_MAX {
                    Block::map_of(&v)
                } else {
                    Block::List(v)
                }
            }
        }
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Block::List(v) => v.capacity() * 2,
            Block::Map(..) => WORDS * 8,
        }
    }
}

/// The rows of one block in order.
enum BlockRows<'a> {
    List(std::slice::Iter<'a, u16>),
    Map {
        words: &'a [u64; WORDS],
        at: usize,
        rest: u64,
    },
}

impl Iterator for BlockRows<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        match self {
            BlockRows::List(it) => it.next().copied(),
            BlockRows::Map { words, at, rest } => loop {
                if *rest != 0 {
                    let bit = rest.trailing_zeros() as u16;
                    *rest &= *rest - 1;
                    return Some((*at as u16 - 1) * 64 + bit);
                }
                if *at >= WORDS {
                    return None;
                }
                *rest = words[*at];
                *at += 1;
            },
        }
    }
}

/// A set of row numbers. Cloning it shares every block.
#[derive(Clone, Debug, Default)]
pub(crate) struct Bits {
    /// Blocks by block number; `None` holds no rows. No trailing `None`.
    blocks: Vec<Option<Arc<Block>>>,
    len: u64,
}

impl Bits {
    /// How many rows it holds.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// Whether it holds no rows.
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether it holds `row`.
    pub(crate) fn contains(&self, row: u32) -> bool {
        let (b, at) = split(row);
        self.blocks
            .get(b)
            .and_then(Option::as_ref)
            .is_some_and(|block| block.contains(at))
    }

    /// Adds `row`; whether it was new. Copies the block if it is shared.
    pub(crate) fn insert(&mut self, row: u32) -> bool {
        let (b, at) = split(row);
        if self.blocks.len() <= b {
            self.blocks.resize(b + 1, None);
        }
        let new = match &mut self.blocks[b] {
            Some(block) => {
                if block.contains(at) {
                    false
                } else {
                    Arc::make_mut(block).insert(at)
                }
            }
            slot @ None => {
                *slot = Some(Arc::new(Block::List(vec![at])));
                true
            }
        };
        if new {
            self.len += 1;
        }
        new
    }

    /// Takes `row` out; whether it was there. Copies the block if it is
    /// shared.
    pub(crate) fn remove(&mut self, row: u32) -> bool {
        let (b, at) = split(row);
        let Some(Some(block)) = self.blocks.get_mut(b) else {
            return false;
        };
        if !block.contains(at) {
            return false;
        }
        let block = Arc::make_mut(block);
        block.remove(at);
        if block.len() == 0 {
            self.blocks[b] = None;
            while matches!(self.blocks.last(), Some(None)) {
                self.blocks.pop();
            }
        }
        self.len -= 1;
        true
    }

    /// The rows in both.
    pub(crate) fn and(&self, other: &Bits) -> Bits {
        let mut out = Bits::default();
        for (b, (x, y)) in self.blocks.iter().zip(other.blocks.iter()).enumerate() {
            let (Some(x), Some(y)) = (x, y) else {
                continue;
            };
            let block = if Arc::ptr_eq(x, y) {
                Some(x.clone())
            } else {
                x.and(y).map(Arc::new)
            };
            if let Some(block) = block {
                out.len += block.len() as u64;
                if out.blocks.len() < b {
                    out.blocks.resize(b, None);
                }
                out.blocks.push(Some(block));
            }
        }
        out
    }

    /// How many rows are in both, without making the set.
    pub(crate) fn and_len(&self, other: &Bits) -> u64 {
        self.blocks
            .iter()
            .zip(other.blocks.iter())
            .map(|(x, y)| match (x, y) {
                (Some(x), Some(y)) if Arc::ptr_eq(x, y) => x.len() as u64,
                (Some(x), Some(y)) => x.and_len(y),
                _ => 0,
            })
            .sum()
    }

    /// Adds every row of `other`.
    pub(crate) fn or_assign(&mut self, other: &Bits) {
        if self.blocks.len() < other.blocks.len() {
            self.blocks.resize(other.blocks.len(), None);
        }
        for (mine, theirs) in self.blocks.iter_mut().zip(other.blocks.iter()) {
            let Some(theirs) = theirs else {
                continue;
            };
            match mine {
                None => *mine = Some(theirs.clone()),
                Some(m) if Arc::ptr_eq(m, theirs) => {}
                Some(m) => *m = Arc::new(m.or(theirs)),
            }
        }
        self.len = self.blocks.iter().flatten().map(|b| b.len() as u64).sum();
    }

    /// The rows in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.blocks.iter().enumerate().flat_map(|(b, block)| {
            let base = (b as u32) * BLOCK;
            let rows = match block.as_deref() {
                None => BlockRows::List([].iter()),
                Some(Block::List(v)) => BlockRows::List(v.iter()),
                Some(Block::Map(w, _)) => BlockRows::Map {
                    words: w,
                    at: 0,
                    rest: 0,
                },
            };
            rows.map(move |at| base + u32::from(at))
        })
    }

    /// About how many bytes it holds on the heap, counting shared blocks
    /// in full.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.blocks.capacity() * std::mem::size_of::<Option<Arc<Block>>>()
            + self
                .blocks
                .iter()
                .flatten()
                .map(|b| b.heap_bytes() + 16)
                .sum::<usize>()
    }
}

/// The block number of `row` and its place in the block.
fn split(row: u32) -> (usize, u16) {
    ((row / BLOCK) as usize, (row % BLOCK) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// A small, fixed random source, so a failure repeats.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn same(bits: &Bits, set: &BTreeSet<u32>) {
        assert_eq!(bits.len(), set.len() as u64, "len");
        assert!(bits.iter().eq(set.iter().copied()), "rows");
        assert!(
            matches!(bits.blocks.last(), None | Some(Some(_))),
            "trailing empty block"
        );
    }

    /// Rows drawn from a few dense areas and a sparse spread, so blocks of
    /// both kinds and the switches between them are all exercised.
    fn row(rng: &mut Rng) -> u32 {
        match rng.below(3) {
            0 => rng.below(300) as u32,
            1 => 8192 + rng.below(4096) as u32,
            _ => rng.below(40_000) as u32,
        }
    }

    #[test]
    fn inserts_and_removals_match_a_plain_set() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20 {
            let mut bits = Bits::default();
            let mut set = BTreeSet::new();
            for _ in 0..6_000 {
                let r = row(&mut rng);
                if rng.below(3) == 0 {
                    assert_eq!(bits.remove(r), set.remove(&r));
                } else {
                    assert_eq!(bits.insert(r), set.insert(r));
                }
                assert_eq!(bits.contains(r), set.contains(&r));
            }
            same(&bits, &set);
        }
    }

    #[test]
    fn and_or_and_counts_match_a_plain_set() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for _ in 0..40 {
            let (mut a, mut b) = (Bits::default(), Bits::default());
            let (mut sa, mut sb) = (BTreeSet::new(), BTreeSet::new());
            let n = rng.below(5_000) as usize;
            for _ in 0..n {
                let r = row(&mut rng);
                a.insert(r);
                sa.insert(r);
                let r = row(&mut rng);
                b.insert(r);
                sb.insert(r);
            }
            let both: BTreeSet<u32> = sa.intersection(&sb).copied().collect();
            same(&a.and(&b), &both);
            assert_eq!(a.and_len(&b), both.len() as u64);
            let mut either = a.clone();
            either.or_assign(&b);
            same(&either, &sa.union(&sb).copied().collect());
            // The inputs are unchanged.
            same(&a, &sa);
            same(&b, &sb);
        }
    }

    #[test]
    fn a_copy_shares_blocks_until_one_changes() {
        let mut a = Bits::default();
        for r in 0..10_000 {
            a.insert(r);
        }
        let mut b = a.clone();
        b.insert(10_001);
        b.remove(5);
        assert!(
            a.contains(5) && !a.contains(10_001),
            "the original is unchanged"
        );
        assert!(!b.contains(5) && b.contains(10_001));
        // Only the touched blocks were copied.
        let shared = a
            .blocks
            .iter()
            .zip(b.blocks.iter())
            .filter(|(x, y)| matches!((x, y), (Some(x), Some(y)) if Arc::ptr_eq(x, y)))
            .count();
        assert_eq!(shared, 1, "block 1 shared, blocks 0 and 2 copied");
        same(&a.and(&b), &(0..10_000).filter(|&r| r != 5).collect());
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use std::collections::BTreeSet;

    fn of(rows: impl IntoIterator<Item = u32>) -> (Bits, BTreeSet<u32>) {
        let set: BTreeSet<u32> = rows.into_iter().collect();
        let mut bits = Bits::default();
        for &r in &set {
            assert!(bits.insert(r));
        }
        (bits, set)
    }

    fn same(bits: &Bits, set: &BTreeSet<u32>, what: &str) {
        assert_eq!(bits.len(), set.len() as u64, "{what}");
        assert!(bits.iter().eq(set.iter().copied()), "{what}");
        assert_eq!(bits.is_empty(), set.is_empty(), "{what}");
        assert!(!matches!(bits.blocks.last(), Some(None)), "{what}");
        for b in bits.blocks.iter().flatten() {
            let n = match &**b {
                Block::List(v) => {
                    assert!(v.len() <= LIST_MAX, "{what}: a long list");
                    v.len()
                }
                Block::Map(w, n) => {
                    assert_eq!(w.iter().map(|x| x.count_ones()).sum::<u32>(), u32::from(*n));
                    usize::from(*n)
                }
            };
            assert!(n > 0, "{what}: an empty block kept");
        }
    }

    /// Every pair of the shapes a block can have, on both sides of each
    /// edge, against a plain set.
    #[test]
    fn every_pair_of_shapes_matches_a_plain_set() {
        let shapes: Vec<(&str, Vec<u32>)> = vec![
            ("empty", vec![]),
            ("first", vec![0]),
            ("block ends", vec![4095, 4096, 8191, 8192]),
            ("word ends", vec![63, 64, 127, 128, 4032, 4095]),
            ("far", vec![1_000_000]),
            ("full block", (0..4096).collect()),
            ("second full", (4096..8192).collect()),
            ("full and one", (0..4097).collect()),
            ("two full", (0..8192).collect()),
            ("list at most", (0..128).map(|x| x * 32).collect()),
            ("list past", (0..129).map(|x| x * 31).collect()),
            ("even", (0..12_288).step_by(2).collect()),
            ("odd", (0..12_288).map(|x| x | 1).collect()),
            ("top", (3968..4096).collect()),
            ("gap", (0..200).chain(20_000..20_200).collect()),
        ];
        for (na, a) in &shapes {
            for (nb, b) in &shapes {
                let what = format!("{na} / {nb}");
                let ((x, sx), (y, sy)) = (of(a.iter().copied()), of(b.iter().copied()));
                let both: BTreeSet<u32> = sx.intersection(&sy).copied().collect();
                same(&x.and(&y), &both, &what);
                assert_eq!(x.and_len(&y), both.len() as u64, "{what}");
                let kept = x.clone();
                let mut either = x.clone();
                either.or_assign(&y);
                same(&either, &sx.union(&sy).copied().collect(), &what);
                // Take b out of the union again, one by one.
                for &r in &sy {
                    assert!(either.remove(r));
                    assert!(!either.remove(r), "{what}");
                }
                same(&either, &sx.difference(&sy).copied().collect(), &what);
                same(&kept, &sx, &what);
                same(&y, &sy, &what);
            }
        }
    }

    /// Chains of operations on sets that share blocks.
    #[test]
    fn shared_sets_stay_apart_through_random_operations() {
        let mut s = 0x1234_5678_9abc_def1u64;
        let mut r = move |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        };
        let mut sets: Vec<(Bits, BTreeSet<u32>)> = (0..6).map(|_| of([])).collect();
        for step in 0..6_000 {
            let (i, j) = (r(6) as usize, r(6) as usize);
            match r(12) {
                0 => sets[i] = sets[j].clone(),
                1 => {
                    let b = sets[j].clone();
                    sets[i].0.or_assign(&b.0);
                    sets[i].1.extend(&b.1);
                }
                2 => {
                    let (x, sx) = &sets[i];
                    let (y, sy) = &sets[j];
                    sets[i] = (x.and(y), sx.intersection(sy).copied().collect());
                }
                3 => {
                    let from = r(20_000) as u32;
                    for x in from..from + r(6_000) as u32 {
                        assert_eq!(sets[i].0.remove(x), sets[i].1.remove(&x));
                    }
                }
                k => {
                    let from = r(20_000) as u32;
                    let by = if k % 2 == 0 { 1 } else { 1 + r(90) as u32 };
                    for x in (0..r(400) as u32).map(|x| from + x * by) {
                        assert_eq!(sets[i].0.insert(x), sets[i].1.insert(x));
                    }
                }
            }
            if step % 20 == 0 {
                for (b, s) in &sets {
                    same(b, s, "random");
                }
            }
        }
    }
}
