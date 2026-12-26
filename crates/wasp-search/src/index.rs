//! The index: one row per entry, a set of rows per filter value, value
//! bands per range field, and the entry keys. Every part is shared between
//! copies until one of them changes it, so a publish clones the index,
//! applies its changes to the clone and swaps it in, paying for what
//! changed, not for what the index holds.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::bits::Bits;
use crate::cursor::{BY_KEY, Cursor};
use crate::limits;
use crate::query::{Pick, Query};
use crate::schema::Schema;

/// Rows per shared part of the row list and of each range column.
const CHUNK: usize = 1024;

/// Parts of the key map: a change copies one part, so a part should stay
/// small (about 120 keys at 500,000 entries).
const KEY_PARTS: usize = 4096;

/// One entry to put in the index: its key and its field values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Doc {
    key: String,
    texts: Vec<(String, String)>,
    numbers: Vec<(String, i64)>,
}

impl Doc {
    /// An entry with the key `key` (unique in the index, such as a slug)
    /// and no values yet.
    #[must_use]
    pub fn new(key: &str) -> Doc {
        Doc {
            key: key.to_owned(),
            ..Doc::default()
        }
    }

    /// Adds `value` to the filter field `field`. A field may hold several;
    /// an empty one is skipped, and one longer than
    /// [`limits::VALUE_CHARS`] is not indexed.
    #[must_use]
    pub fn value(mut self, field: &str, value: &str) -> Doc {
        self.texts.push((field.to_owned(), value.to_owned()));
        self
    }

    /// Sets the range field `field` to `n`. A field not set has no value.
    #[must_use]
    pub fn number(mut self, field: &str, n: i64) -> Doc {
        self.numbers.push((field.to_owned(), n));
        self
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
}

/// An entry refused, with why. Nothing in the index changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocError(String);

impl fmt::Display for DocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DocError {}

/// One entry's place and values, as the index keeps them.
#[derive(Debug)]
struct Row {
    /// Shared with the key map.
    key: Arc<str>,
    /// One list for every filter field, in one allocation: first where
    /// each field's value numbers end (one per field), then the numbers.
    values: Box<[u32]>,
}

impl Row {
    /// The value numbers of filter field `f`, of `fields`.
    fn field(&self, f: usize, fields: usize) -> &[u32] {
        let start = if f == 0 {
            0
        } else {
            self.values[f - 1] as usize
        };
        let end = self.values[f] as usize;
        &self.values[fields + start..fields + end]
    }
}

/// A document checked against the schema, ready to put in.
struct Checked {
    key: Arc<str>,
    values: Vec<Vec<String>>,
    numbers: Vec<Option<i64>>,
}

/// One filter field: its values, numbered, and each value's rows.
#[derive(Clone, Debug, Default)]
struct FilterIndex {
    numbers: Arc<HashMap<Box<str>, u32>>,
    rows: Vec<Arc<Bits>>,
}

/// One range field: rows by value band, rows without a value, and the
/// value of each row.
#[derive(Clone, Debug)]
struct RangeIndex {
    /// Band edges, rising: band `b` holds values from `cuts[b - 1]` up to
    /// but not including `cuts[b]` (the first band has no floor and the
    /// last no ceiling). Set when the index is built and kept until the
    /// next build, so changes never move a row between bands.
    cuts: Arc<[i64]>,
    bands: Vec<Arc<Bits>>,
    missing: Arc<Bits>,
    /// Values by row, [`CHUNK`] rows to a shared part (0 where none).
    column: Vec<Arc<Vec<i64>>>,
}

impl RangeIndex {
    fn new(cuts: Vec<i64>) -> RangeIndex {
        let bands = (0..=cuts.len())
            .map(|_| Arc::new(Bits::default()))
            .collect();
        RangeIndex {
            cuts: cuts.into(),
            bands,
            missing: Arc::new(Bits::default()),
            column: Vec::new(),
        }
    }

    fn band_of(&self, v: i64) -> usize {
        self.cuts.partition_point(|&c| c <= v)
    }

    /// The least value band `b` holds, and the least it can't.
    fn band_span(&self, b: usize) -> (i128, i128) {
        let lo = if b == 0 {
            i128::from(i64::MIN)
        } else {
            i128::from(self.cuts[b - 1])
        };
        let hi = self
            .cuts
            .get(b)
            .map_or(i128::from(i64::MAX) + 1, |&c| i128::from(c));
        (lo, hi)
    }

    fn value(&self, row: u32) -> i64 {
        let row = row as usize;
        self.column[row / CHUNK][row % CHUNK]
    }

    fn set_value(&mut self, row: u32, v: i64) {
        let row = row as usize;
        Arc::make_mut(&mut self.column[row / CHUNK])[row % CHUNK] = v;
    }
}

/// An index of entries for one schema. Clone it to change a copy: the
/// copy shares everything until it changes.
#[derive(Clone, Debug)]
pub struct Index {
    schema: Arc<Schema>,
    /// Rows by number, [`CHUNK`] to a shared part.
    rows: Vec<Arc<Vec<Option<Arc<Row>>>>>,
    /// Row numbers handed out, empty ones too.
    slots: u32,
    /// Empty row numbers, reused before new ones.
    free: Vec<u32>,
    /// Each key's row, in [`KEY_PARTS`] shared parts.
    keys: Vec<Arc<HashMap<Arc<str>, u32>>>,
    /// Every row holding an entry.
    live: Bits,
    filters: Vec<FilterIndex>,
    ranges: Vec<RangeIndex>,
}

/// What a search found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// How many entries match.
    pub total: u64,
    /// The keys on this page, in order.
    pub hits: Vec<String>,
    /// The cursor for the next page; `None` on the last page, or once
    /// paging has gone [`limits::DEPTH`] results deep.
    pub next: Option<String>,
    /// Paging stopped at [`limits::DEPTH`] results, not at the end.
    pub too_deep: bool,
    /// For each range asked: its field, and how many entries matched
    /// everything else but were left out for having no value in it.
    pub left_out: Vec<(String, u64)>,
}

impl Index {
    /// An empty index. Range bands are spread evenly over each range's
    /// limits; [`build`](Self::build) fits them to the entries instead.
    #[must_use]
    pub fn new(schema: Schema) -> Index {
        let ranges = schema
            .ranges
            .iter()
            .map(|r| RangeIndex::new(even_cuts(r.min, r.max)))
            .collect();
        Index::with_ranges(schema, ranges)
    }

    fn with_ranges(schema: Schema, ranges: Vec<RangeIndex>) -> Index {
        let filters = vec![FilterIndex::default(); schema.filters.len()];
        Index {
            schema: Arc::new(schema),
            rows: Vec::new(),
            slots: 0,
            free: Vec::new(),
            keys: (0..KEY_PARTS).map(|_| Arc::new(HashMap::new())).collect(),
            live: Bits::default(),
            filters,
            ranges,
        }
    }

    /// An index of `docs`, with range bands fitted to their values. A key
    /// given twice keeps its last entry.
    ///
    /// # Errors
    ///
    /// The first entry [`upsert`](Self::upsert) would refuse.
    pub fn build(schema: Schema, docs: &[Doc]) -> Result<Index, DocError> {
        let probe = Index::new(schema.clone());
        let checked: Vec<Checked> = docs
            .iter()
            .map(|d| probe.check(d))
            .collect::<Result<_, _>>()?;
        let ranges = (0..schema.ranges.len())
            .map(|r| {
                let mut vals: Vec<i64> = checked.iter().filter_map(|c| c.numbers[r]).collect();
                vals.sort_unstable();
                let cuts = if vals.is_empty() {
                    even_cuts(schema.ranges[r].min, schema.ranges[r].max)
                } else {
                    fitted_cuts(&vals)
                };
                RangeIndex::new(cuts)
            })
            .collect();
        let mut index = Index::with_ranges(schema, ranges);
        for c in checked {
            index.remove(&c.key);
            index.put(c);
        }
        Ok(index)
    }

    /// The schema.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// How many entries it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.live.len() as usize
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Whether it holds the entry `key`.
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.keys[part(key)].contains_key(key)
    }

    /// Puts `doc` in, in place of any entry with its key.
    ///
    /// # Errors
    ///
    /// An empty key or one longer than [`limits::KEY_BYTES`], a field the
    /// schema doesn't declare (or a number for a filter, or text for a
    /// range), a range set twice, or more than [`limits::ENTRY_VALUES`]
    /// values in one field. The index is unchanged.
    pub fn upsert(&mut self, doc: &Doc) -> Result<(), DocError> {
        let c = self.check(doc)?;
        self.remove(&c.key);
        self.put(c);
        Ok(())
    }

    /// Takes the entry `key` out; whether it was there.
    pub fn remove(&mut self, key: &str) -> bool {
        let p = part(key);
        let Some(&row) = self.keys[p].get(key) else {
            return false;
        };
        Arc::make_mut(&mut self.keys[p]).remove(key);
        let slot = &mut Arc::make_mut(&mut self.rows[row as usize / CHUNK])[row as usize % CHUNK];
        let Some(old) = slot.take() else {
            return false;
        };
        let fields = self.filters.len();
        for (f, fi) in self.filters.iter_mut().enumerate() {
            for &v in old.field(f, fields) {
                Arc::make_mut(&mut fi.rows[v as usize]).remove(row);
            }
        }
        for r in &mut self.ranges {
            if r.missing.contains(row) {
                Arc::make_mut(&mut r.missing).remove(row);
            } else {
                let b = r.band_of(r.value(row));
                Arc::make_mut(&mut r.bands[b]).remove(row);
            }
        }
        self.live.remove(row);
        self.free.push(row);
        true
    }

    fn check(&self, doc: &Doc) -> Result<Checked, DocError> {
        let err = |m: String| Err(DocError(m));
        if doc.key.is_empty() || doc.key.len() > limits::KEY_BYTES {
            return err(format!(
                "key `{}`: 1 to {} bytes",
                doc.key,
                limits::KEY_BYTES
            ));
        }
        let mut values = vec![Vec::new(); self.schema.filters.len()];
        for (field, value) in &doc.texts {
            let Some(f) = self.schema.filter_index(field) else {
                return err(format!("`{}`: `{field}` is not a filter field", doc.key));
            };
            let Some(v) = self.schema.filters[f].value(value) else {
                continue;
            };
            let list: &mut Vec<String> = &mut values[f];
            if !list.contains(&v) {
                if list.len() >= limits::ENTRY_VALUES {
                    return err(format!(
                        "`{}`: more than {} values in `{field}`",
                        doc.key,
                        limits::ENTRY_VALUES
                    ));
                }
                list.push(v);
            }
        }
        let mut numbers = vec![None; self.schema.ranges.len()];
        for (field, n) in &doc.numbers {
            let Some(r) = self.schema.range_index(field) else {
                return err(format!("`{}`: `{field}` is not a range field", doc.key));
            };
            if numbers[r].replace(*n).is_some() {
                return err(format!("`{}`: `{field}` is set twice", doc.key));
            }
        }
        Ok(Checked {
            key: doc.key.as_str().into(),
            values,
            numbers,
        })
    }

    /// Puts a checked entry whose key is not in the index.
    fn put(&mut self, c: Checked) {
        let row = self.free.pop().unwrap_or_else(|| {
            let row = self.slots;
            self.slots += 1;
            if (row as usize).is_multiple_of(CHUNK) {
                self.rows.push(Arc::new(Vec::with_capacity(CHUNK)));
                for r in &mut self.ranges {
                    r.column.push(Arc::new(Vec::with_capacity(CHUNK)));
                }
            }
            if let Some(last) = self.rows.last_mut() {
                Arc::make_mut(last).push(None);
            }
            for r in &mut self.ranges {
                if let Some(last) = r.column.last_mut() {
                    Arc::make_mut(last).push(0);
                }
            }
            row
        });
        let fields = c.values.len();
        let count: usize = c.values.iter().map(Vec::len).sum();
        let mut numbered: Vec<u32> = Vec::with_capacity(fields + count);
        let mut end = 0u32;
        for values in &c.values {
            end += values.len() as u32;
            numbered.push(end);
        }
        for (f, values) in c.values.into_iter().enumerate() {
            let fi = &mut self.filters[f];
            for v in values {
                let id = match fi.numbers.get(v.as_str()) {
                    Some(&id) => id,
                    None => {
                        let id = fi.rows.len() as u32;
                        Arc::make_mut(&mut fi.numbers).insert(v.into_boxed_str(), id);
                        fi.rows.push(Arc::new(Bits::default()));
                        id
                    }
                };
                Arc::make_mut(&mut fi.rows[id as usize]).insert(row);
                numbered.push(id);
            }
        }
        for (r, n) in self.ranges.iter_mut().zip(c.numbers) {
            match n {
                Some(v) => {
                    r.set_value(row, v);
                    let b = r.band_of(v);
                    Arc::make_mut(&mut r.bands[b]).insert(row);
                }
                None => {
                    r.set_value(row, 0);
                    Arc::make_mut(&mut r.missing).insert(row);
                }
            }
        }
        Arc::make_mut(&mut self.keys[part(&c.key)]).insert(c.key.clone(), row);
        Arc::make_mut(&mut self.rows[row as usize / CHUNK])[row as usize % CHUNK] =
            Some(Arc::new(Row {
                key: c.key,
                values: numbered.into_boxed_slice(),
            }));
        self.live.insert(row);
    }

    fn key_of(&self, row: u32) -> &str {
        self.rows[row as usize / CHUNK][row as usize % CHUNK]
            .as_ref()
            .map_or("", |r| &r.key)
    }

    /// The rows of `cand` whose value in range `r` is within `lo..=hi`.
    fn in_range(&self, r: usize, lo: Option<i64>, hi: Option<i64>, cand: &Bits) -> Bits {
        let ri = &self.ranges[r];
        let lo = i128::from(lo.unwrap_or(i64::MIN));
        let hi = i128::from(hi.unwrap_or(i64::MAX));
        let mut whole = Bits::default();
        let mut out = Bits::default();
        for b in 0..ri.bands.len() {
            let (from, to) = ri.band_span(b);
            if to - 1 < lo || from > hi {
                continue;
            }
            if from >= lo && to - 1 <= hi {
                whole.or_assign(&ri.bands[b]);
            } else {
                for row in cand.and(&ri.bands[b]).iter() {
                    let v = i128::from(ri.value(row));
                    if lo <= v && v <= hi {
                        out.insert(row);
                    }
                }
            }
        }
        let mut inside = cand.and(&whole);
        inside.or_assign(&out);
        inside
    }

    /// Searches: every filter picked (or defaulted) and every range asked
    /// must match; results in the sort asked, after the query's cursor.
    #[must_use]
    pub fn search(&self, q: &Query) -> Answer {
        let mut cand = self.live.clone();
        for (f, spec) in self.schema.filters.iter().enumerate() {
            let picked: Option<&[String]> = match q.filters.iter().find(|(n, _)| *n == f) {
                Some((_, Pick::Any)) => None,
                Some((_, Pick::Values(v))) => Some(v),
                None if spec.defaults.is_empty() => None,
                None => Some(&spec.defaults),
            };
            let Some(picked) = picked else {
                continue;
            };
            let fi = &self.filters[f];
            let mut any = Bits::default();
            for v in picked {
                if let Some(&id) = fi.numbers.get(v.as_str()) {
                    any.or_assign(&fi.rows[id as usize]);
                }
            }
            cand = cand.and(&any);
        }
        let ranged: Vec<(usize, Bits)> = q
            .ranges
            .iter()
            .map(|&(r, lo, hi)| (r, self.in_range(r, lo, hi, &cand)))
            .collect();
        let mut matches = cand.clone();
        for (_, set) in &ranged {
            matches = matches.and(set);
        }
        let left_out = ranged
            .iter()
            .enumerate()
            .map(|(i, (r, _))| {
                let mut rest = cand.clone();
                for (j, (_, set)) in ranged.iter().enumerate() {
                    if j != i {
                        rest = rest.and(set);
                    }
                }
                (
                    self.schema.ranges[*r].name.clone(),
                    rest.and_len(&self.ranges[*r].missing),
                )
            })
            .collect();
        let size = q.page_size();
        let sort = if self.schema.sorts.is_empty() {
            None
        } else {
            Some(q.sort.unwrap_or(0))
        };
        let sort_code = sort.map_or(BY_KEY, |s| s as u8);
        let after = q.after.as_ref().filter(|c| c.sort == sort_code);
        let depth = after.map_or(0, |c| c.depth);
        let mut page: Vec<(Option<i64>, u32)> = Vec::with_capacity(size + 1);
        match sort {
            Some(s) => self.page_sorted(s, &matches, after, size + 1, &mut page),
            None => self.page_by_key(&matches, after, size + 1, &mut page),
        }
        let more = page.len() > size;
        page.truncate(size);
        let shown = depth.saturating_add(page.len() as u32);
        let too_deep = more && shown >= limits::DEPTH;
        let next = match page.last() {
            Some(&(value, row)) if more && !too_deep => Some(
                Cursor {
                    sort: sort_code,
                    value,
                    key: self.key_of(row).to_owned(),
                    depth: shown,
                }
                .encode(),
            ),
            _ => None,
        };
        Answer {
            total: matches.len(),
            hits: page
                .iter()
                .map(|&(_, row)| self.key_of(row).to_owned())
                .collect(),
            next,
            too_deep,
            left_out,
        }
    }

    /// Up to `want` rows of `matches` in sort `s`, after `after`.
    fn page_sorted(
        &self,
        s: usize,
        matches: &Bits,
        after: Option<&Cursor>,
        want: usize,
        page: &mut Vec<(Option<i64>, u32)>,
    ) {
        let spec = &self.schema.sorts[s];
        let ri = &self.ranges[spec.field];
        let desc = spec.descending;
        // Rows with a value come first, in bands; rows without come last.
        let after_value = after.map(|c| (c.value, c.key.as_str()));
        if !matches!(after_value, Some((None, _))) {
            let bands: Box<dyn Iterator<Item = usize>> = if desc {
                Box::new((0..ri.bands.len()).rev())
            } else {
                Box::new(0..ri.bands.len())
            };
            for b in bands {
                if let Some((Some(cv), _)) = after_value {
                    let (from, to) = ri.band_span(b);
                    let cv = i128::from(cv);
                    // Bands wholly before the cursor hold nothing after it.
                    if (!desc && to - 1 < cv) || (desc && from > cv) {
                        continue;
                    }
                }
                let rows = matches.and(&ri.bands[b]);
                if rows.is_empty() {
                    continue;
                }
                let mut here: Vec<(i64, &str, u32)> = rows
                    .iter()
                    .map(|row| (ri.value(row), self.key_of(row), row))
                    .collect();
                here.sort_unstable_by(|a, b| {
                    let by_value = if desc { b.0.cmp(&a.0) } else { a.0.cmp(&b.0) };
                    by_value.then_with(|| a.1.cmp(b.1))
                });
                for (v, key, row) in here {
                    if let Some((Some(cv), ck)) = after_value {
                        let past = match v.cmp(&cv) {
                            Ordering::Equal => key > ck,
                            o => (o == Ordering::Greater) != desc,
                        };
                        if !past {
                            continue;
                        }
                    }
                    page.push((Some(v), row));
                    if page.len() == want {
                        return;
                    }
                }
            }
        }
        let rows = matches.and(&ri.missing);
        let mut here: Vec<(&str, u32)> = rows.iter().map(|row| (self.key_of(row), row)).collect();
        here.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for (key, row) in here {
            if let Some((None, ck)) = after_value
                && key <= ck
            {
                continue;
            }
            page.push((None, row));
            if page.len() == want {
                return;
            }
        }
    }

    /// Up to `want` rows of `matches` in key order, after `after`.
    fn page_by_key(
        &self,
        matches: &Bits,
        after: Option<&Cursor>,
        want: usize,
        page: &mut Vec<(Option<i64>, u32)>,
    ) {
        let mut here: Vec<(&str, u32)> = matches
            .iter()
            .map(|row| (self.key_of(row), row))
            .filter(|(k, _)| after.is_none_or(|c| *k > c.key.as_str()))
            .collect();
        here.sort_unstable_by(|a, b| a.0.cmp(b.0));
        page.extend(here.into_iter().take(want).map(|(_, row)| (None, row)));
    }

    /// About how many bytes the index holds on the heap, counting parts it
    /// shares with other copies in full.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        let rows: usize = self
            .rows
            .iter()
            .map(|c| {
                c.capacity() * 8
                    + c.iter()
                        .flatten()
                        .map(|r| 48 + r.key.len() + r.values.len() * 4)
                        .sum::<usize>()
            })
            .sum();
        let keys: usize = self.keys.iter().map(|p| p.capacity() * 32).sum();
        let filters: usize = self
            .filters
            .iter()
            .map(|f| {
                f.numbers.capacity() * 32
                    + f.numbers.keys().map(|k| k.len()).sum::<usize>()
                    + f.rows.iter().map(|b| b.heap_bytes() + 32).sum::<usize>()
            })
            .sum();
        let ranges: usize = self
            .ranges
            .iter()
            .map(|r| {
                r.cuts.len() * 8
                    + r.bands.iter().map(|b| b.heap_bytes() + 32).sum::<usize>()
                    + r.missing.heap_bytes()
                    + r.column.iter().map(|c| c.capacity() * 8).sum::<usize>()
            })
            .sum();
        rows + keys + filters + ranges + self.live.heap_bytes() + self.free.capacity() * 4
    }

    /// Every entry with its filter values and range values, sorted by
    /// key: two indexes holding the same entries give the same list,
    /// however each was made.
    #[cfg(test)]
    pub(crate) fn contents(&self) -> Vec<Contents> {
        let mut out: Vec<_> = self
            .live
            .iter()
            .map(|row| {
                let r = self.rows[row as usize / CHUNK][row as usize % CHUNK]
                    .as_ref()
                    .expect("live row");
                let fields = self.filters.len();
                let values: Vec<Vec<String>> = (0..fields)
                    .map(|f| {
                        let mut names: Vec<String> = r
                            .field(f, fields)
                            .iter()
                            .map(|&id| {
                                let fi = &self.filters[f];
                                assert!(fi.rows[id as usize].contains(row), "value set lost a row");
                                fi.numbers
                                    .iter()
                                    .find(|(_, n)| **n == id)
                                    .map(|(k, _)| k.to_string())
                                    .expect("value name")
                            })
                            .collect();
                        names.sort();
                        names
                    })
                    .collect();
                let numbers: Vec<Option<i64>> = self
                    .ranges
                    .iter()
                    .map(|ri| {
                        if ri.missing.contains(row) {
                            None
                        } else {
                            let v = ri.value(row);
                            assert!(ri.bands[ri.band_of(v)].contains(row), "band lost a row");
                            Some(v)
                        }
                    })
                    .collect();
                assert_eq!(self.keys[part(&r.key)].get(&r.key), Some(&row), "key map");
                (r.key.to_string(), values, numbers)
            })
            .collect();
        // Nothing is counted twice: each set holds only live rows.
        let held: u64 = self
            .filters
            .iter()
            .flat_map(|f| f.rows.iter())
            .map(|b| b.len())
            .sum();
        let named: u64 = out
            .iter()
            .map(|(_, v, _)| v.iter().map(Vec::len).sum::<usize>() as u64)
            .sum();
        assert_eq!(held, named, "a value set holds a row no entry names");
        for ri in &self.ranges {
            let n: u64 = ri.bands.iter().map(|b| b.len()).sum::<u64>() + ri.missing.len();
            assert_eq!(n, self.live.len(), "range rows");
        }
        let keys: usize = self.keys.iter().map(|p| p.len()).sum();
        assert_eq!(keys as u64, self.live.len(), "key count");
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// One entry as [`Index::contents`] lists it: key, filter values per
/// field (sorted), range values.
#[cfg(test)]
pub(crate) type Contents = (String, Vec<Vec<String>>, Vec<Option<i64>>);

/// The key-map part `key` is in. The hasher has fixed keys, so a key's
/// part is the same in every copy and run.
fn part(key: &str) -> usize {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    (h.finish() % KEY_PARTS as u64) as usize
}

/// Band edges spread evenly from `min` to `max`.
fn even_cuts(min: i64, max: i64) -> Vec<i64> {
    let (lo, hi) = (i128::from(min), i128::from(max));
    let bands = limits::BANDS as i128;
    let mut cuts: Vec<i64> = (1..bands)
        .map(|i| (lo + (hi - lo) * i / bands) as i64)
        .collect();
    cuts.dedup();
    cuts.retain(|&c| i128::from(c) > lo);
    cuts
}

/// Band edges at even shares of `sorted` (rising, not empty), so each
/// band holds about as many rows as the others when built.
fn fitted_cuts(sorted: &[i64]) -> Vec<i64> {
    let mut cuts: Vec<i64> = (1..limits::BANDS)
        .map(|i| sorted[i * sorted.len() / limits::BANDS])
        .collect();
    cuts.dedup();
    // The first band holds what is below the first edge: the least value
    // starts a band of its own only when it is not the first edge.
    cuts.retain(|&c| c > sorted[0]);
    cuts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Filter, Range, Sort};

    fn schema() -> Schema {
        Schema::builder()
            .filter(Filter::new("class"))
            .filter(Filter::new("make").alias("merc", "mercury"))
            .range(Range::new("price").limits(0, 1_000_000))
            .range(Range::new("hours"))
            .sort(Sort::ascending("price", "price"))
            .sort(Sort::descending("-price", "price"))
            .sort(Sort::ascending("hours", "hours"))
            .build()
            .expect("schema")
    }

    fn q(s: &Schema, params: &[(&str, &str)]) -> Query {
        Query::parse(s, params.iter().copied())
    }

    fn boats() -> Vec<Doc> {
        vec![
            Doc::new("a")
                .value("class", "race")
                .value("make", "Merc")
                .number("price", 300)
                .number("hours", 10),
            Doc::new("b")
                .value("class", "race")
                .value("make", "Yamaha")
                .number("price", 100),
            Doc::new("c")
                .value("class", "cruiser")
                .value("make", "Mercury")
                .number("price", 200)
                .number("hours", 5),
            Doc::new("d").value("class", "race").number("hours", 1),
            Doc::new("e")
                .value("class", "race")
                .value("make", "mercury")
                .number("price", 300),
        ]
    }

    #[test]
    fn filters_ranges_and_sorts_answer_as_written() {
        let s = schema();
        let index = Index::build(s.clone(), &boats()).expect("build");
        let a = index.search(&q(&s, &[("class", "race"), ("make", "merc")]));
        assert_eq!(a.hits, ["a", "e"], "aliases apply to entries and queries");
        assert_eq!(a.total, 2);

        let a = index.search(&q(&s, &[("sort", "-price")]));
        assert_eq!(
            a.hits,
            ["a", "e", "c", "b", "d"],
            "equal values by key, no value last"
        );
        let a = index.search(&q(&s, &[("sort", "price")]));
        assert_eq!(a.hits, ["b", "c", "a", "e", "d"], "no value last both ways");

        let a = index.search(&q(&s, &[("price.min", "150"), ("price.max", "300")]));
        assert_eq!(a.hits, ["c", "a", "e"]);
        assert_eq!(a.left_out, [("price".to_owned(), 1)], "d has no price");
        let a = index.search(&q(
            &s,
            &[("class", "race"), ("hours.max", "100"), ("price.min", "1")],
        ));
        assert_eq!(a.hits, ["a"]);
        assert_eq!(
            a.left_out,
            [("hours".to_owned(), 2), ("price".to_owned(), 1)]
        );
    }

    #[test]
    fn pages_follow_on_through_the_entries_without_a_value() {
        let s = schema();
        let index = Index::build(s.clone(), &boats()).expect("build");
        let mut seen = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut params = vec![("sort", "hours"), ("n", "1")];
            if let Some(c) = &after {
                params.push(("after", c.as_str()));
            }
            let a = index.search(&q(&s, &params));
            seen.extend(a.hits);
            match a.next {
                Some(c) => after = Some(c),
                None => break,
            }
        }
        assert_eq!(seen, ["d", "c", "a", "b", "e"]);
    }

    #[test]
    fn a_cursor_holds_while_entries_come_and_go() {
        let s = schema();
        let mut index = Index::build(s.clone(), &boats()).expect("build");
        let a = index.search(&q(&s, &[("sort", "price"), ("n", "2")]));
        assert_eq!(a.hits, ["b", "c"]);
        let next = a.next.expect("more");
        // The first page's entries go, a new one lands before the cursor
        // and one after it.
        index.remove("b");
        index.remove("c");
        index
            .upsert(&Doc::new("aa").number("price", 150))
            .expect("upsert");
        index
            .upsert(&Doc::new("f").number("price", 250))
            .expect("upsert");
        let a = index.search(&q(
            &s,
            &[("sort", "price"), ("n", "10"), ("after", next.as_str())],
        ));
        assert_eq!(
            a.hits,
            ["f", "a", "e", "d"],
            "nothing repeated, nothing after the cursor missed"
        );
    }

    #[test]
    fn a_default_value_keeps_entries_out_until_asked_for() {
        let s = Schema::builder()
            .filter(Filter::new("status").default_value("live"))
            .build()
            .expect("schema");
        let docs = [
            Doc::new("x").value("status", "live"),
            Doc::new("y").value("status", "sold"),
        ];
        let index = Index::build(s.clone(), &docs).expect("build");
        assert_eq!(index.search(&q(&s, &[])).hits, ["x"]);
        assert_eq!(index.search(&q(&s, &[("status", "sold")])).hits, ["y"]);
        assert_eq!(index.search(&q(&s, &[("status", "*")])).hits, ["x", "y"]);
    }

    #[test]
    fn paging_stops_at_its_depth() {
        let s = schema();
        let docs: Vec<Doc> = (0..1_100)
            .map(|i| Doc::new(&format!("k{i:05}")).number("price", i))
            .collect();
        let index = Index::build(s.clone(), &docs).expect("build");
        let mut after: Option<String> = None;
        let mut pages = 0;
        loop {
            let mut params = vec![("n", "48")];
            if let Some(c) = &after {
                params.push(("after", c.as_str()));
            }
            let a = index.search(&q(&s, &params));
            pages += 1;
            match a.next {
                Some(c) => after = Some(c),
                None => {
                    assert!(a.too_deep, "stopped by depth, not the end");
                    break;
                }
            }
        }
        assert_eq!(pages, (limits::DEPTH as usize).div_ceil(48));
    }

    #[test]
    fn every_part_matches_a_fresh_build_after_any_changes() {
        let s = schema();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let makes = ["Mercury", "merc", "Yamaha", "Sea Ray", ""];
        let mut index = Index::new(s.clone());
        let mut docs: std::collections::BTreeMap<String, Doc> = std::collections::BTreeMap::new();
        let mut copy: Option<(Index, Vec<Contents>)> = None;
        for step in 0..20_000 {
            let key = format!("k{}", next(3_000));
            if next(3) == 0 {
                index.remove(&key);
                docs.remove(&key);
            } else {
                let mut d = Doc::new(&key).value("make", makes[next(5) as usize]);
                if next(2) == 0 {
                    d = d.value("class", if next(2) == 0 { "race" } else { "jet" });
                }
                if next(5) > 0 {
                    d = d.number("price", next(1_200_000) as i64 - 100_000);
                }
                if next(2) == 0 {
                    d = d.number("hours", next(10) as i64);
                }
                index.upsert(&d).expect("upsert");
                docs.insert(key, d);
            }
            if step == 9_000 {
                copy = Some((index.clone(), index.contents()));
            }
        }
        let all: Vec<Doc> = docs.into_values().collect();
        assert_eq!(
            index.contents(),
            Index::build(s, &all).expect("build").contents()
        );
        let (copy, then) = copy.expect("copy");
        assert_eq!(
            copy.contents(),
            then,
            "a copy is untouched by changes to its original"
        );
    }

    #[test]
    fn bad_entries_change_nothing() {
        let s = schema();
        let mut index = Index::build(s.clone(), &boats()).expect("build");
        let before = index.contents();
        for bad in [
            Doc::new(""),
            Doc::new(&"k".repeat(limits::KEY_BYTES + 1)),
            Doc::new("a").value("nope", "x"),
            Doc::new("a").number("class", 1),
            Doc::new("a").value("price", "1"),
            Doc::new("a").number("price", 1).number("price", 2),
        ] {
            assert!(index.upsert(&bad).is_err(), "{bad:?}");
        }
        let many = (0..=limits::ENTRY_VALUES)
            .fold(Doc::new("a"), |d, i| d.value("make", &format!("m{i}")));
        assert!(index.upsert(&many).is_err());
        assert_eq!(index.contents(), before);
    }
}
