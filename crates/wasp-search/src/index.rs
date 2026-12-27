//! The index: one row per entry, a set of rows per filter value, value
//! bands per range field, and the entry keys. Every part is shared between
//! copies until one of them changes it, so a publish clones the index,
//! applies its changes to the clone and swaps it in, paying for what
//! changed, not for what the index holds.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::Arc;

use crate::bits::Bits;
use crate::cursor::{BY_KEY, Cursor};
use crate::limits;
use crate::query::{Pick, Query};
use crate::schema::Schema;

/// Rows per shared part of the row list and of each range column; value
/// numbers per shared part of a filter's value list.
const CHUNK: usize = 1024;

/// Parts of the key map: a change copies one part, so a part should stay
/// small (about 120 keys at 500,000 entries).
const KEY_PARTS: usize = 4096;

/// Parts of each filter field's map from value to number.
const VALUE_PARTS: usize = 64;

/// Rows a search looks at between two asks of its budget.
const ROWS_PER_ASK: usize = 4096;

/// Below this many row or value numbers, a rebuild is never due.
const REBUILD_FLOOR: usize = 4096;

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

/// An entry refused: its key and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocError {
    key: String,
    why: String,
}

impl DocError {
    fn new(key: &str, why: String) -> DocError {
        let mut end = key.len().min(limits::KEY_BYTES);
        while !key.is_char_boundary(end) {
            end -= 1;
        }
        DocError {
            key: key[..end].to_owned(),
            why,
        }
    }

    /// The entry's key, cut at [`limits::KEY_BYTES`] bytes.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Why it was refused.
    #[must_use]
    pub fn why(&self) -> &str {
        &self.why
    }
}

impl fmt::Display for DocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}`: {}", self.key, self.why)
    }
}

impl std::error::Error for DocError {}

/// The entries a build left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    /// How many were left out.
    pub count: usize,
    /// The first [`limits::REFUSED_LISTED`] of them, in the order given.
    pub listed: Vec<DocError>,
}

impl Refused {
    /// Whether none was left out.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// A search stopped because its caller said so between two steps. No
/// part of an answer is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMuch;

impl fmt::Display for TooMuch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the search was stopped before it finished")
    }
}

impl std::error::Error for TooMuch {}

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

/// One value of a filter field and the rows holding it (never none: a
/// value no row holds is let go).
#[derive(Clone, Debug)]
struct Value {
    name: Arc<str>,
    rows: Bits,
}

/// One filter field: its values, numbered, and each value's rows.
#[derive(Clone, Debug)]
struct FilterIndex {
    /// Each value's number, in [`VALUE_PARTS`] shared parts.
    numbers: Vec<Arc<HashMap<Arc<str>, u32>>>,
    /// Values by number, [`CHUNK`] to a shared part; `None` for a number
    /// let go.
    values: Vec<Arc<Vec<Option<Arc<Value>>>>>,
    /// Numbers handed out, free ones too.
    handed: u32,
    /// Numbers let go, reused before new ones.
    free: Vec<u32>,
}

impl FilterIndex {
    fn new() -> FilterIndex {
        FilterIndex {
            numbers: (0..VALUE_PARTS).map(|_| Arc::new(HashMap::new())).collect(),
            values: Vec::new(),
            handed: 0,
            free: Vec::new(),
        }
    }

    fn value(&self, id: u32) -> Option<&Value> {
        let id = id as usize;
        self.values[id / CHUNK][id % CHUNK].as_deref()
    }

    /// The rows holding `name`, whose map part is `part`.
    fn rows_of(&self, part: usize, name: &str) -> Option<&Bits> {
        let id = *self.numbers[part].get(name)?;
        self.value(id).map(|v| &v.rows)
    }

    /// Adds `row` to the value `name` (map part `part`), numbering the
    /// value if it is new; its number.
    fn add(&mut self, part: usize, name: String, row: u32) -> u32 {
        if let Some(&id) = self.numbers[part].get(name.as_str()) {
            let slot =
                &mut Arc::make_mut(&mut self.values[id as usize / CHUNK])[id as usize % CHUNK];
            if let Some(v) = slot {
                Arc::make_mut(v).rows.insert(row);
            }
            return id;
        }
        let id = self.free.pop().unwrap_or_else(|| {
            let id = self.handed;
            self.handed += 1;
            if (id as usize).is_multiple_of(CHUNK) {
                self.values.push(Arc::new(Vec::with_capacity(CHUNK)));
            }
            if let Some(last) = self.values.last_mut() {
                Arc::make_mut(last).push(None);
            }
            id
        });
        let name: Arc<str> = name.into();
        Arc::make_mut(&mut self.numbers[part]).insert(name.clone(), id);
        let mut rows = Bits::default();
        rows.insert(row);
        Arc::make_mut(&mut self.values[id as usize / CHUNK])[id as usize % CHUNK] =
            Some(Arc::new(Value { name, rows }));
        id
    }

    /// Takes `row` out of value `id`, and lets the value go when no row
    /// holds it any more.
    fn take(&mut self, id: u32, row: u32, hasher: &RandomState) {
        let slot = &mut Arc::make_mut(&mut self.values[id as usize / CHUNK])[id as usize % CHUNK];
        let Some(v) = slot else {
            return;
        };
        if v.rows.len() == 1 && v.rows.contains(row) {
            let name = v.name.clone();
            *slot = None;
            Arc::make_mut(&mut self.numbers[part_of(hasher, &name, VALUE_PARTS)]).remove(&*name);
            self.free.push(id);
        } else {
            Arc::make_mut(v).rows.remove(row);
        }
    }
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

/// The caller's word on going on, asked between the steps of a search.
struct Budget<'a> {
    go_on: &'a mut dyn FnMut() -> bool,
    rows: usize,
}

impl Budget<'_> {
    fn step(&mut self) -> Result<(), TooMuch> {
        if (self.go_on)() { Ok(()) } else { Err(TooMuch) }
    }

    /// One more row looked at; asks every [`ROWS_PER_ASK`] rows.
    fn row(&mut self) -> Result<(), TooMuch> {
        self.rows += 1;
        if self.rows < ROWS_PER_ASK {
            return Ok(());
        }
        self.rows = 0;
        self.step()
    }
}

/// An index of entries for one schema. Clone it to change a copy: the
/// copy shares everything until it changes.
#[derive(Clone, Debug)]
pub struct Index {
    schema: Arc<Schema>,
    /// Picks map parts. Random for each build, so nobody can choose keys
    /// or values that crowd one part.
    hasher: RandomState,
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// How many entries match.
    pub total: u64,
    /// The keys on this page, in order.
    pub hits: Vec<String>,
    /// The cursor for the next page; `None` on the last page.
    pub next: Option<String>,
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
        Index::with_ranges(Arc::new(schema), ranges)
    }

    fn with_ranges(schema: Arc<Schema>, ranges: Vec<RangeIndex>) -> Index {
        let filters = (0..schema.filters.len())
            .map(|_| FilterIndex::new())
            .collect();
        Index {
            schema,
            hasher: RandomState::new(),
            rows: Vec::new(),
            slots: 0,
            free: Vec::new(),
            keys: (0..KEY_PARTS).map(|_| Arc::new(HashMap::new())).collect(),
            live: Bits::default(),
            filters,
            ranges,
        }
    }

    /// An index of `docs`, with range bands fitted to their values, and
    /// the entries it left out. It holds what putting each entry in, in
    /// order, would leave: a key given twice keeps its last entry, and a
    /// refused entry leaves its key out (see [`upsert`](Self::upsert)).
    #[must_use]
    pub fn build(schema: Schema, docs: &[Doc]) -> (Index, Refused) {
        let mut refused = Refused::default();
        let steps: Vec<Result<Checked, Arc<str>>> = docs
            .iter()
            .map(|d| {
                check(&schema, d).map_err(|e| {
                    refused.count += 1;
                    if refused.listed.len() < limits::REFUSED_LISTED {
                        refused.listed.push(e);
                    }
                    Arc::from(d.key.as_str())
                })
            })
            .collect();
        (Index::from_steps(Arc::new(schema), steps), refused)
    }

    /// A fresh index made by putting in each checked entry, or taking out
    /// each refused key, in order.
    fn from_steps(schema: Arc<Schema>, steps: Vec<Result<Checked, Arc<str>>>) -> Index {
        let ranges = (0..schema.ranges.len())
            .map(|r| {
                let mut vals: Vec<i64> = steps
                    .iter()
                    .filter_map(|s| s.as_ref().ok().and_then(|c| c.numbers[r]))
                    .collect();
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
        for s in steps {
            match s {
                Ok(c) => {
                    index.remove(&c.key);
                    index.put(c);
                }
                Err(key) => {
                    index.remove(&key);
                }
            }
        }
        index
    }

    /// The same entries in a fresh index: no empty row or value numbers,
    /// and range bands fitted to the values held now. It answers every
    /// query as this one does, cursors included.
    #[must_use]
    pub fn compacted(&self) -> Index {
        let fields = self.filters.len();
        let steps = self
            .live
            .iter()
            .filter_map(|row| {
                let r = self.row(row)?;
                let values = (0..fields)
                    .map(|f| {
                        r.field(f, fields)
                            .iter()
                            .filter_map(|&id| self.filters[f].value(id))
                            .map(|v| v.name.to_string())
                            .collect()
                    })
                    .collect();
                let numbers = self
                    .ranges
                    .iter()
                    .map(|ri| (!ri.missing.contains(row)).then(|| ri.value(row)))
                    .collect();
                Some(Ok(Checked {
                    key: r.key.clone(),
                    values,
                    numbers,
                }))
            })
            .collect();
        Index::from_steps(self.schema.clone(), steps)
    }

    /// Whether a rebuild with [`compacted`](Self::compacted) is due: a
    /// quarter or more of the row numbers are empty, or half or more of
    /// some filter field's value numbers are free. Never for fewer than
    /// 4,096 numbers. Changes reuse empty numbers first, so this happens
    /// only after the index shrinks a lot.
    #[must_use]
    pub fn rebuild_due(&self) -> bool {
        let slots = self.slots as usize;
        let rows = slots >= REBUILD_FLOOR && self.free.len() * 4 >= slots;
        let values = self.filters.iter().any(|f| {
            let handed = f.handed as usize;
            handed >= REBUILD_FLOOR && f.free.len() * 2 >= handed
        });
        rows || values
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
        self.keys[self.key_part(key)].contains_key(key)
    }

    fn key_part(&self, key: &str) -> usize {
        part_of(&self.hasher, key, KEY_PARTS)
    }

    /// Puts `doc` in, in place of any entry with its key.
    ///
    /// # Errors
    ///
    /// An empty key or one longer than [`limits::KEY_BYTES`], a field the
    /// schema doesn't declare (or a number for a filter, or text for a
    /// range), a range set twice, or more than [`limits::ENTRY_VALUES`]
    /// values in one field. The entry with its key is then taken out, so
    /// an old version is never found in place of the one refused.
    pub fn upsert(&mut self, doc: &Doc) -> Result<(), DocError> {
        match check(&self.schema, doc) {
            Ok(c) => {
                self.remove(&c.key);
                self.put(c);
                Ok(())
            }
            Err(e) => {
                self.remove(&doc.key);
                Err(e)
            }
        }
    }

    /// Whether [`upsert`](Self::upsert) would take `doc`, without
    /// changing anything: to refuse an entry before it is stored.
    ///
    /// # Errors
    ///
    /// What [`upsert`](Self::upsert) would refuse it for.
    pub fn check(&self, doc: &Doc) -> Result<(), DocError> {
        check(&self.schema, doc).map(|_| ())
    }

    /// Takes the entry `key` out; whether it was there.
    pub fn remove(&mut self, key: &str) -> bool {
        let p = self.key_part(key);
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
                fi.take(v, row, &self.hasher);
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
                let p = part_of(&self.hasher, &v, VALUE_PARTS);
                numbered.push(fi.add(p, v, row));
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
        let p = self.key_part(&c.key);
        Arc::make_mut(&mut self.keys[p]).insert(c.key.clone(), row);
        Arc::make_mut(&mut self.rows[row as usize / CHUNK])[row as usize % CHUNK] =
            Some(Arc::new(Row {
                key: c.key,
                values: numbered.into_boxed_slice(),
            }));
        self.live.insert(row);
    }

    fn row(&self, row: u32) -> Option<&Row> {
        self.rows[row as usize / CHUNK][row as usize % CHUNK].as_deref()
    }

    fn key_of(&self, row: u32) -> &str {
        self.row(row).map_or("", |r| &r.key)
    }

    /// The rows of `cand` whose value in range `r` is within `lo..=hi`.
    fn in_range(
        &self,
        r: usize,
        lo: Option<i64>,
        hi: Option<i64>,
        cand: &Bits,
        budget: &mut Budget<'_>,
    ) -> Result<Bits, TooMuch> {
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
                    budget.row()?;
                    let v = i128::from(ri.value(row));
                    if lo <= v && v <= hi {
                        out.insert(row);
                    }
                }
            }
        }
        let mut inside = cand.and(&whole);
        inside.or_assign(&out);
        budget.step()?;
        Ok(inside)
    }

    /// Searches: every filter picked (or defaulted) and every range asked
    /// must match; results in the sort asked, after the query's cursor.
    #[must_use]
    pub fn search(&self, q: &Query) -> Answer {
        self.search_within(q, &mut || true).unwrap_or_default()
    }

    /// Searches as [`search`](Self::search) does, asking `go_on` between
    /// steps (after each filter and range, and every few thousand rows
    /// looked at) whether to go on. The crate keeps no clock: a caller
    /// with a deadline passes a check of its own, such as
    /// `&mut || Instant::now() < deadline`.
    ///
    /// # Errors
    ///
    /// [`TooMuch`] as soon as `go_on` says no. No part of an answer is
    /// given.
    pub fn search_within(
        &self,
        q: &Query,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<Answer, TooMuch> {
        let mut budget = Budget { go_on, rows: 0 };
        budget.step()?;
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
                if let Some(rows) = fi.rows_of(part_of(&self.hasher, v, VALUE_PARTS), v) {
                    any.or_assign(rows);
                }
            }
            cand = cand.and(&any);
            budget.step()?;
        }
        let mut ranged: Vec<(usize, Bits)> = Vec::with_capacity(q.ranges.len());
        for &(r, lo, hi) in &q.ranges {
            ranged.push((r, self.in_range(r, lo, hi, &cand, &mut budget)?));
        }
        let mut matches = cand.clone();
        for (_, set) in &ranged {
            matches = matches.and(set);
        }
        let mut left_out = Vec::with_capacity(ranged.len());
        for (i, (r, _)) in ranged.iter().enumerate() {
            let mut rest = cand.clone();
            for (j, (_, set)) in ranged.iter().enumerate() {
                if j != i {
                    rest = rest.and(set);
                }
            }
            left_out.push((
                self.schema.ranges[*r].name.clone(),
                rest.and_len(&self.ranges[*r].missing),
            ));
            budget.step()?;
        }
        let size = q.page_size();
        let sort = if self.schema.sorts.is_empty() {
            None
        } else {
            Some(q.sort.unwrap_or(0))
        };
        let sort_code = sort.map_or(BY_KEY, |s| s as u8);
        let after = q.after.as_ref().filter(|c| c.sort == sort_code);
        let mut page: Vec<(Option<i64>, u32)> = Vec::with_capacity(size + 1);
        match sort {
            Some(s) => self.page_sorted(s, &matches, after, size + 1, &mut page, &mut budget)?,
            None => self.page_by_key(&matches, after, size + 1, &mut page, &mut budget)?,
        }
        let more = page.len() > size;
        page.truncate(size);
        let next = match page.last() {
            Some(&(value, row)) if more => Some(
                Cursor {
                    sort: sort_code,
                    value,
                    key: self.key_of(row).to_owned(),
                }
                .encode(),
            ),
            _ => None,
        };
        Ok(Answer {
            total: matches.len(),
            hits: page
                .iter()
                .map(|&(_, row)| self.key_of(row).to_owned())
                .collect(),
            next,
            left_out,
        })
    }

    /// Up to `want` rows of `matches` in sort `s`, after `after`.
    fn page_sorted(
        &self,
        s: usize,
        matches: &Bits,
        after: Option<&Cursor>,
        want: usize,
        page: &mut Vec<(Option<i64>, u32)>,
        budget: &mut Budget<'_>,
    ) -> Result<(), TooMuch> {
        let spec = &self.schema.sorts[s];
        let ri = &self.ranges[spec.field];
        let desc = spec.descending;
        let order = |a: &(i64, &str, u32), b: &(i64, &str, u32)| {
            let by_value = if desc { b.0.cmp(&a.0) } else { a.0.cmp(&b.0) };
            by_value.then_with(|| a.1.cmp(b.1))
        };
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
                let mut here: Vec<(i64, &str, u32)> = Vec::with_capacity(rows.len() as usize);
                for row in rows.iter() {
                    budget.row()?;
                    let (v, key) = (ri.value(row), self.key_of(row));
                    if let Some((Some(cv), ck)) = after_value {
                        let past = match v.cmp(&cv) {
                            Ordering::Equal => key > ck,
                            o => (o == Ordering::Greater) != desc,
                        };
                        if !past {
                            continue;
                        }
                    }
                    here.push((v, key, row));
                }
                keep_first(&mut here, want - page.len(), order);
                page.extend(here.into_iter().map(|(v, _, row)| (Some(v), row)));
                if page.len() == want {
                    return Ok(());
                }
            }
        }
        let rows = matches.and(&ri.missing);
        let mut here: Vec<(&str, u32)> = Vec::with_capacity(rows.len() as usize);
        for row in rows.iter() {
            budget.row()?;
            let key = self.key_of(row);
            if let Some((None, ck)) = after_value
                && key <= ck
            {
                continue;
            }
            here.push((key, row));
        }
        keep_first(&mut here, want - page.len(), |a, b| a.0.cmp(b.0));
        page.extend(here.into_iter().map(|(_, row)| (None, row)));
        Ok(())
    }

    /// Up to `want` rows of `matches` in key order, after `after`.
    fn page_by_key(
        &self,
        matches: &Bits,
        after: Option<&Cursor>,
        want: usize,
        page: &mut Vec<(Option<i64>, u32)>,
        budget: &mut Budget<'_>,
    ) -> Result<(), TooMuch> {
        let mut here: Vec<(&str, u32)> = Vec::new();
        for row in matches.iter() {
            budget.row()?;
            let key = self.key_of(row);
            if after.is_none_or(|c| key > c.key.as_str()) {
                here.push((key, row));
            }
        }
        keep_first(&mut here, want, |a, b| a.0.cmp(b.0));
        page.extend(here.into_iter().map(|(_, row)| (None, row)));
        Ok(())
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
                f.numbers.iter().map(|p| p.capacity() * 32).sum::<usize>()
                    + f.values
                        .iter()
                        .map(|c| {
                            c.capacity() * 8
                                + c.iter()
                                    .flatten()
                                    .map(|v| 64 + v.name.len() + v.rows.heap_bytes())
                                    .sum::<usize>()
                        })
                        .sum::<usize>()
                    + f.free.capacity() * 4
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
    /// however each was made. Checks every inner part on the way.
    #[cfg(test)]
    pub(crate) fn contents(&self) -> Vec<Contents> {
        let fields = self.filters.len();
        let mut out: Vec<_> = self
            .live
            .iter()
            .map(|row| {
                let r = self.row(row).expect("live row");
                let values: Vec<Vec<String>> = (0..fields)
                    .map(|f| {
                        let mut names: Vec<String> = r
                            .field(f, fields)
                            .iter()
                            .map(|&id| {
                                let v = self.filters[f].value(id).expect("value held");
                                assert!(v.rows.contains(row), "value set lost a row");
                                v.name.to_string()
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
                assert_eq!(
                    self.keys[self.key_part(&r.key)].get(&r.key),
                    Some(&row),
                    "key map"
                );
                (r.key.to_string(), values, numbers)
            })
            .collect();
        // Nothing is counted twice: each set holds only live rows, and
        // every value kept is held by some row and named in its map.
        let mut held = 0u64;
        for f in &self.filters {
            let kept: Vec<&Value> = f
                .values
                .iter()
                .flat_map(|c| c.iter().flatten())
                .map(|v| &**v)
                .collect();
            for v in &kept {
                assert!(!v.rows.is_empty(), "a value no row holds was kept");
                let id = f.numbers[part_of(&self.hasher, &v.name, VALUE_PARTS)][&v.name];
                assert_eq!(f.value(id).map(|x| &*x.name), Some(&*v.name), "value map");
                held += v.rows.len();
            }
            let mapped: usize = f.numbers.iter().map(|p| p.len()).sum();
            assert_eq!(mapped, kept.len(), "value map size");
            assert_eq!(
                kept.len() + f.free.len(),
                f.handed as usize,
                "value numbers"
            );
        }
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
        assert_eq!(
            self.live.len() + self.free.len() as u64,
            u64::from(self.slots),
            "row numbers"
        );
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// `doc` checked against `schema`.
fn check(schema: &Schema, doc: &Doc) -> Result<Checked, DocError> {
    let err = |m: String| Err(DocError::new(&doc.key, m));
    if doc.key.is_empty() || doc.key.len() > limits::KEY_BYTES {
        return err(format!("a key is 1 to {} bytes", limits::KEY_BYTES));
    }
    let mut values = vec![Vec::new(); schema.filters.len()];
    for (field, value) in &doc.texts {
        let Some(f) = schema.filter_index(field) else {
            return err(format!("`{field}` is not a filter field"));
        };
        let Some(v) = schema.filters[f].value(value) else {
            continue;
        };
        let list: &mut Vec<String> = &mut values[f];
        if !list.contains(&v) {
            if list.len() >= limits::ENTRY_VALUES {
                return err(format!(
                    "more than {} values in `{field}`",
                    limits::ENTRY_VALUES
                ));
            }
            list.push(v);
        }
    }
    let mut numbers = vec![None; schema.ranges.len()];
    for (field, n) in &doc.numbers {
        let Some(r) = schema.range_index(field) else {
            return err(format!("`{field}` is not a range field"));
        };
        if numbers[r].replace(*n).is_some() {
            return err(format!("`{field}` is set twice"));
        }
    }
    Ok(Checked {
        key: doc.key.as_str().into(),
        values,
        numbers,
    })
}

/// Keeps the first `n` of `v` in `order`, sorted, without sorting the
/// rest.
fn keep_first<T>(v: &mut Vec<T>, n: usize, order: impl Fn(&T, &T) -> Ordering) {
    if n == 0 {
        v.clear();
        return;
    }
    if v.len() > n {
        v.select_nth_unstable_by(n - 1, &order);
        v.truncate(n);
    }
    v.sort_unstable_by(order);
}

/// The part, of `parts`, that `s` is kept in.
fn part_of(hasher: &RandomState, s: &str, parts: usize) -> usize {
    (hasher.hash_one(s) % parts as u64) as usize
}

/// One entry as [`Index::contents`] lists it: key, filter values per
/// field (sorted), range values.
#[cfg(test)]
pub(crate) type Contents = (String, Vec<Vec<String>>, Vec<Option<i64>>);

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
        let index = Index::build(s.clone(), &boats()).0;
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
        let index = Index::build(s.clone(), &boats()).0;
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
        let mut index = Index::build(s.clone(), &boats()).0;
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
        let index = Index::build(s.clone(), &docs).0;
        assert_eq!(index.search(&q(&s, &[])).hits, ["x"]);
        assert_eq!(index.search(&q(&s, &[("status", "sold")])).hits, ["y"]);
        assert_eq!(index.search(&q(&s, &[("status", "*")])).hits, ["x", "y"]);
    }

    #[test]
    fn paging_walks_every_entry_once_in_order() {
        let s = schema();
        let docs: Vec<Doc> = (0..1_100)
            .map(|i| Doc::new(&format!("k{i:05}")).number("price", i % 7))
            .collect();
        let index = Index::build(s.clone(), &docs).0;
        let mut after: Option<String> = None;
        let mut seen: Vec<String> = Vec::new();
        loop {
            let mut params = vec![("n", "48")];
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
        let mut want: Vec<(i64, String)> =
            (0..1_100).map(|i| (i % 7, format!("k{i:05}"))).collect();
        want.sort();
        assert_eq!(seen, want.into_iter().map(|w| w.1).collect::<Vec<_>>());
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
        assert_eq!(index.contents(), Index::build(s, &all).0.contents());
        let (copy, then) = copy.expect("copy");
        assert_eq!(
            copy.contents(),
            then,
            "a copy is untouched by changes to its original"
        );
    }

    #[test]
    fn a_refused_change_takes_the_entry_out() {
        let s = schema();
        let all = Index::build(s.clone(), &boats()).0.contents();
        let without_a: Vec<Contents> = all.iter().filter(|c| c.0 != "a").cloned().collect();
        let many = (0..=limits::ENTRY_VALUES)
            .fold(Doc::new("a"), |d, i| d.value("make", &format!("m{i}")));
        for bad in [
            Doc::new("a").value("nope", "x"),
            Doc::new("a").number("class", 1),
            Doc::new("a").value("price", "1"),
            Doc::new("a").number("price", 1).number("price", 2),
            many,
        ] {
            let mut index = Index::build(s.clone(), &boats()).0;
            let e = index.upsert(&bad).expect_err("refused");
            assert_eq!(e.key(), "a");
            assert!(!index.contains("a"), "{bad:?}");
            assert_eq!(index.contents(), without_a, "{bad:?}");
            assert!(
                index
                    .search(&q(&s, &[("make", "mercury")]))
                    .hits
                    .iter()
                    .all(|h| h != "a")
            );
        }
        // A key no entry could have: refused, and nothing changes.
        let mut index = Index::build(s.clone(), &boats()).0;
        for bad in [Doc::new(""), Doc::new(&"k".repeat(limits::KEY_BYTES + 1))] {
            let e = index.upsert(&bad).expect_err("refused");
            assert!(e.key().len() <= limits::KEY_BYTES);
        }
        assert_eq!(index.contents(), all);
    }

    #[test]
    fn a_check_says_what_an_upsert_would_and_changes_nothing() {
        let s = schema();
        let index = Index::build(s, &boats()).0;
        let before = index.contents();
        assert_eq!(index.check(&Doc::new("a").number("price", 1)), Ok(()));
        let bad = Doc::new("a").value("nope", "x");
        let mut copy = index.clone();
        assert_eq!(index.check(&bad), copy.upsert(&bad));
        assert_eq!(index.contents(), before);
    }

    #[test]
    fn a_build_leaves_refused_entries_out_and_says_which() {
        let s = schema();
        let mut docs = boats();
        // A refused entry after a good one with its key takes the key out,
        // as two upserts in a row would.
        docs.push(Doc::new("b").value("nope", "x"));
        for i in 0..limits::REFUSED_LISTED + 50 {
            docs.push(
                Doc::new(&format!("bad{i}"))
                    .number("price", 1)
                    .number("price", 2),
            );
        }
        let (index, refused) = Index::build(s.clone(), &docs);
        assert_eq!(refused.count, limits::REFUSED_LISTED + 51);
        assert_eq!(refused.listed.len(), limits::REFUSED_LISTED);
        assert_eq!(refused.listed[0].key(), "b");
        assert_eq!(refused.listed[1].why(), "`price` is set twice");
        assert_eq!(index.len(), 4);
        assert!(!index.contains("b"));
        let mut one_by_one = Index::new(s);
        for d in &docs {
            let _ = one_by_one.upsert(d);
        }
        assert_eq!(index.contents(), one_by_one.contents());
    }

    #[test]
    fn values_and_rows_nobody_uses_are_let_go() {
        let s = schema();
        let mut index = Index::new(s.clone());
        index
            .upsert(&Doc::new("a").value("make", "x"))
            .expect("upsert");
        let before = index.heap_bytes();
        for i in 0..50_000 {
            let mut next = index.clone();
            next.upsert(&Doc::new("a").value("make", &format!("{i:0>90}")))
                .expect("upsert");
            index = next;
        }
        assert!(
            index.heap_bytes() < before + 64 * 1024,
            "{before} -> {}",
            index.heap_bytes()
        );
        assert_eq!(index.slots, 1, "one row, used again each time");
        assert_eq!(index.filters[1].handed, 1, "one value number, used again");
        index.contents();
        // Only values some entry holds can be asked for.
        assert!(
            index.filters[1]
                .rows_of(part_of(&index.hasher, "x", VALUE_PARTS), "x")
                .is_none()
        );
        let a = index.search(&q(&s, &[("make", &format!("{:0>90}", 49_999))]));
        assert_eq!(a.hits, ["a"]);
    }

    #[test]
    fn a_rebuild_is_due_after_the_index_shrinks_and_answers_the_same() {
        let s = schema();
        let docs: Vec<Doc> = (0..10_000)
            .map(|i| {
                Doc::new(&format!("k{i:05}"))
                    .value("make", &format!("m{}", i % 6_000))
                    .number("price", i64::from(i) * 37 % 9_000)
            })
            .collect();
        let mut index = Index::build(s.clone(), &docs).0;
        assert!(!index.rebuild_due());
        for i in 0..2_000 {
            index.remove(&format!("k{i:05}"));
        }
        assert!(!index.rebuild_due(), "a fifth empty");
        for i in 2_000..3_000 {
            index.remove(&format!("k{i:05}"));
        }
        assert!(index.rebuild_due(), "three tenths empty");
        let fresh = index.compacted();
        assert!(!fresh.rebuild_due());
        assert_eq!(fresh.contents(), index.contents());
        assert_eq!(u64::from(fresh.slots), fresh.live.len());
        for params in [
            vec![("sort", "-price"), ("n", "48")],
            vec![("make", "m4"), ("make", "m77"), ("price.max", "800")],
        ] {
            let (a, b) = (index.search(&q(&s, &params)), fresh.search(&q(&s, &params)));
            assert_eq!(a, b);
            let mut p = params.clone();
            let next = a.next.clone().unwrap_or_default();
            p.push(("after", &next));
            assert_eq!(index.search(&q(&s, &p)), fresh.search(&q(&s, &p)));
        }
    }

    #[test]
    fn a_search_stops_when_told_and_gives_nothing() {
        let s = schema();
        let docs: Vec<Doc> = (0..20_000)
            .map(|i| Doc::new(&format!("k{i:05}")).number("price", 5))
            .collect();
        let index = Index::build(s.clone(), &docs).0;
        let query = q(&s, &[("price.min", "1"), ("sort", "price")]);
        let mut asks = 0;
        let whole = index.search_within(&query, &mut || {
            asks += 1;
            true
        });
        assert_eq!(whole, Ok(index.search(&query)));
        assert!(asks > 4, "asked between steps: {asks}");
        for stop_at in 1..=asks {
            let mut n = 0;
            let cut = index.search_within(&query, &mut || {
                n += 1;
                n < stop_at
            });
            assert_eq!(cut, Err(TooMuch), "stopped at ask {stop_at}");
        }
    }

    #[test]
    fn a_bound_past_the_limit_finds_entries_past_it() {
        let s = schema();
        let index = Index::build(
            s.clone(),
            &[
                Doc::new("big").number("price", 5_000_000),
                Doc::new("small").number("price", -5),
                Doc::new("none"),
            ],
        )
        .0;
        let find = |p: &[(&str, &str)]| index.search(&q(&s, p)).hits;
        assert_eq!(find(&[("price.max", "6000000")]), ["small", "big"]);
        assert_eq!(find(&[("price.min", "-10")]), ["small", "big"]);
        // At the limit itself, the limit holds.
        assert_eq!(find(&[("price.max", "1000000")]), ["small"]);
        assert_eq!(find(&[("price.min", "0")]), ["big"]);
    }
}
