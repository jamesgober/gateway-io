//! A search as asked: read from query parameters against a schema, with
//! every bound in [`limits`] applied. Reading never fails: a parameter
//! that can't be used is left out and counted, so a page always answers.

use crate::cursor::{BY_KEY, Cursor};
use crate::limits;
use crate::schema::{Param, Schema};

/// What a query picks in one filter field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    /// These values (normalized, aliases applied), any of them.
    Values(Vec<String>),
    /// Every value, the field's default set aside (`*`).
    Any,
}

/// A search as asked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Filter field number and what it picks, in the order first asked.
    pub(crate) filters: Vec<(usize, Pick)>,
    /// Range field number, least and most (both inclusive).
    pub(crate) ranges: Vec<(usize, Option<i64>, Option<i64>)>,
    /// Sort number; `None` for the schema's first.
    pub(crate) sort: Option<usize>,
    pub(crate) after: Option<Cursor>,
    pub(crate) page: Option<usize>,
    pub(crate) text: String,
    pub(crate) ignored: usize,
    /// Where in the parameters each one that was used stands.
    pub(crate) used: Vec<usize>,
}

impl Query {
    /// The query that `params` (names and values, already URL-decoded)
    /// ask of `schema`.
    ///
    /// A filter value of `*` asks for every value. `<range>.min` and
    /// `<range>.max` take whole numbers, read against the range's limits
    /// as [`Range::limits`](crate::Range::limits) says; a least above the
    /// most is read the other way round. `sort` names a sort, `after` is a
    /// cursor from an earlier answer in the same sort, and `n` is the page
    /// size. Empty values are skipped. Anything else that can't be used
    /// (an unknown name, a bad number, a repeat, a value past a limit, a
    /// cursor of another sort) is left out and counted in
    /// [`ignored`](Self::ignored).
    pub fn parse<'a>(
        schema: &Schema,
        params: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Query {
        let mut q = Query::default();
        let mut values = 0usize;
        let mut sort_seen = false;
        let mut after_at = None;
        for (read, (name, value)) in params.into_iter().enumerate() {
            if read >= limits::QUERY_PARAMS {
                q.ignored += 1;
                continue;
            }
            if value.trim().is_empty() {
                continue;
            }
            let used = match schema.param(name) {
                Some(Param::Filter(f)) => q.pick(schema, f, value, &mut values),
                Some(Param::Min(r)) => q.bound(schema, r, value, true),
                Some(Param::Max(r)) => q.bound(schema, r, value, false),
                Some(Param::Sort) if !sort_seen => {
                    sort_seen = true;
                    q.sort = schema.sorts.iter().position(|s| s.name == value);
                    q.sort.is_some()
                }
                Some(Param::After) if q.after.is_none() => {
                    q.after = Cursor::decode(value);
                    after_at = Some(read);
                    q.after.is_some()
                }
                Some(Param::Page) if q.page.is_none() => {
                    q.page = value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=limits::PAGE_MAX).contains(n));
                    q.page.is_some()
                }
                Some(Param::Text) if q.text.is_empty() => {
                    q.text = value
                        .chars()
                        .take(limits::TEXT_CHARS)
                        .collect::<String>()
                        .trim()
                        .to_owned();
                    true
                }
                _ => false,
            };
            if used {
                q.used.push(read);
            } else {
                q.ignored += 1;
            }
        }
        // A cursor made for another order names no place in this one.
        let sort_code = if schema.sorts.is_empty() {
            BY_KEY
        } else {
            q.sort.unwrap_or(0) as u8
        };
        if q.after.as_ref().is_some_and(|c| c.sort != sort_code) {
            q.after = None;
            q.ignored += 1;
            q.used.retain(|i| Some(*i) != after_at);
        }
        for (_, lo, hi) in &mut q.ranges {
            if let (Some(a), Some(b)) = (*lo, *hi)
                && a > b
            {
                *lo = Some(b);
                *hi = Some(a);
            }
        }
        q
    }

    /// Fields this query restricts.
    fn fields(&self) -> usize {
        self.filters.len() + self.ranges.len()
    }

    fn pick(&mut self, schema: &Schema, f: usize, value: &str, values: &mut usize) -> bool {
        let at = self.filters.iter().position(|(n, _)| *n == f);
        if at.is_none() && self.fields() >= limits::QUERY_FIELDS {
            return false;
        }
        if value.trim() == "*" {
            match at {
                Some(i) => self.filters[i].1 = Pick::Any,
                None => self.filters.push((f, Pick::Any)),
            }
            return true;
        }
        let Some(v) = schema.filters[f].value(value) else {
            return false;
        };
        let i = match at {
            Some(i) => i,
            None => {
                self.filters.push((f, Pick::Values(Vec::new())));
                self.filters.len() - 1
            }
        };
        let Pick::Values(list) = &mut self.filters[i].1 else {
            // `*` already asked for every value.
            return true;
        };
        if list.contains(&v) {
            return false;
        }
        if list.len() >= limits::FIELD_VALUES || *values >= limits::QUERY_VALUES {
            if list.is_empty() {
                self.filters.pop();
            }
            return false;
        }
        list.push(v);
        *values += 1;
        true
    }

    fn bound(&mut self, schema: &Schema, r: usize, value: &str, least: bool) -> bool {
        let Some(n) = whole_number(value) else {
            return false;
        };
        let spec = &schema.ranges[r];
        // Past the limit on its own side, a bound is no bound: entries may
        // hold any value. Past the other end, it stops there.
        let n = match (least, n < spec.min, n > spec.max) {
            (true, true, _) => i64::MIN,
            (false, _, true) => i64::MAX,
            _ => n.clamp(spec.min, spec.max),
        };
        let at = match self.ranges.iter().position(|(x, _, _)| *x == r) {
            Some(i) => i,
            None if self.fields() >= limits::QUERY_FIELDS => return false,
            None => {
                self.ranges.push((r, None, None));
                self.ranges.len() - 1
            }
        };
        let slot = if least {
            &mut self.ranges[at].1
        } else {
            &mut self.ranges[at].2
        };
        if slot.is_some() {
            return false;
        }
        *slot = Some(n);
        true
    }

    /// Where each parameter that was used stands among those given (counted
    /// from 0, empty ones included), in order: what a link that keeps this
    /// search should repeat, and nothing else.
    #[must_use]
    pub fn used(&self) -> &[usize] {
        &self.used
    }

    /// Parameters left out because they couldn't be used.
    #[must_use]
    pub fn ignored(&self) -> usize {
        self.ignored
    }

    /// The text asked for, trimmed and cut at [`limits::TEXT_CHARS`]
    /// characters. Kept for the page to show; this version of the index
    /// matches no text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The values picked in the filter `name` (normalized), for the page
    /// to show as chosen; `None` when it picks none, or `Some(&[])` for
    /// `*`.
    #[must_use]
    pub fn picked(&self, schema: &Schema, name: &str) -> Option<&[String]> {
        let f = schema.filter_index(name)?;
        self.filters
            .iter()
            .find(|(n, _)| *n == f)
            .map(|(_, p)| match p {
                Pick::Values(v) => v.as_slice(),
                Pick::Any => &[],
            })
    }

    /// The least and most asked of the range `name`, as the search uses
    /// them: `None` on a side not asked, and `i64::MIN` or `i64::MAX` on
    /// a side asked past the range's limit (no bound there, though the
    /// range is still asked, so entries without a value stay out).
    #[must_use]
    pub fn bounds(&self, schema: &Schema, name: &str) -> (Option<i64>, Option<i64>) {
        let Some(r) = schema.range_index(name) else {
            return (None, None);
        };
        self.ranges
            .iter()
            .find(|(n, _, _)| *n == r)
            .map_or((None, None), |&(_, lo, hi)| (lo, hi))
    }

    /// The name of the sort asked, or `None` when none was (the first
    /// declared is used).
    #[must_use]
    pub fn sort_name<'s>(&self, schema: &'s Schema) -> Option<&'s str> {
        schema.sorts.get(self.sort?).map(|s| s.name.as_str())
    }

    /// The page size: the one asked, or [`limits::PAGE_DEFAULT`].
    #[must_use]
    pub fn page_size(&self) -> usize {
        self.page.unwrap_or(limits::PAGE_DEFAULT)
    }
}

/// A whole number written plainly: an optional `-`, then 1 to 19 digits.
fn whole_number(v: &str) -> Option<i64> {
    let v = v.trim();
    let digits = v.strip_prefix('-').unwrap_or(v);
    if digits.is_empty() || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Filter, Range, Sort};

    fn schema() -> Schema {
        Schema::builder()
            .filter(Filter::new("class"))
            .filter(Filter::new("make").alias("merc", "mercury"))
            .filter(Filter::new("status").default_value("live"))
            .range(Range::new("price").limits(500, 20_000_000))
            .range(Range::new("year"))
            .sort(Sort::descending("newest", "year"))
            .sort(Sort::ascending("price", "price"))
            .param("cls", "class")
            .param("max", "price.max")
            .build()
            .expect("schema")
    }

    #[test]
    fn a_query_says_which_parameters_it_used() {
        let s = schema();
        let q = Query::parse(
            &s,
            [
                ("cls", "Race"),
                ("junk", "\"\"\""),
                ("make", "Yamaha"),
                ("make", "Yamaha"),
                ("", "x"),
                ("max", "100"),
                ("price.max", "200"),
                ("q", "hull"),
                ("sort", "nope"),
                ("empty", ""),
                ("after", "not-a-cursor"),
            ],
        );
        // An unknown name, a repeat, a second bound, an unknown sort, an
        // empty value and a bad cursor are not used.
        assert_eq!(q.used(), &[0, 2, 5, 7]);
        let past = (0..150).map(|_| ("make", "Yamaha"));
        assert!(Query::parse(&s, past).used().len() <= 1);
    }

    #[test]
    fn parameters_become_a_query() {
        let s = schema();
        let q = Query::parse(
            &s,
            [
                ("cls", "Race"),
                ("make", " MERC "),
                ("make", "Yamaha"),
                ("max", "100"),
                ("price.min", "30000000"),
                ("year.min", "1999"),
                ("sort", "price"),
                ("n", "12"),
                ("q", "  step hull  "),
                ("empty", ""),
            ],
        );
        assert_eq!(q.picked(&s, "class"), Some(&["race".to_owned()][..]));
        assert_eq!(
            q.picked(&s, "make"),
            Some(&["mercury".to_owned(), "yamaha".to_owned()][..])
        );
        // A most below the floor stops at the floor; a least above the
        // ceiling at the ceiling; then they are put the right way round.
        assert_eq!(q.bounds(&s, "price"), (Some(500), Some(20_000_000)));
        let past = Query::parse(&s, [("price.min", "1"), ("price.max", "99000000")]);
        assert_eq!(
            past.bounds(&s, "price"),
            (Some(i64::MIN), Some(i64::MAX)),
            "no bound either side"
        );
        assert_eq!(q.bounds(&s, "year"), (Some(1999), None));
        assert_eq!(q.sort, Some(1));
        assert_eq!(q.page_size(), 12);
        assert_eq!(q.text(), "step hull");
        assert_eq!(q.ignored(), 0);
    }

    #[test]
    fn what_cant_be_used_is_counted_not_refused() {
        let s = schema();
        let q = Query::parse(
            &s,
            [
                ("nope", "1"),
                ("price.min", "12k"),
                ("price.min", "5,000"),
                ("year.max", "2000"),
                ("year.max", "2001"),
                ("sort", "cheapest"),
                ("sort", "price"),
                ("after", "!!"),
                ("n", "0"),
                ("n", "49"),
                ("make", "mercury"),
                ("make", "merc"),
            ],
        );
        // Unknown name, two bad numbers, a repeated bound, an unknown sort
        // (and the sort after it: the first one counts), a bad cursor, two
        // bad page sizes, and a repeated value.
        assert_eq!(q.ignored(), 10);
        assert_eq!(q.sort, None);
        assert_eq!(q.bounds(&s, "year"), (None, Some(2000)));
        assert_eq!(q.page_size(), limits::PAGE_DEFAULT);
    }

    #[test]
    fn limits_hold_whatever_is_asked() {
        let s = schema();
        let many: Vec<String> = (0..200).map(|i| format!("v{i}")).collect();
        let params: Vec<(&str, &str)> = many.iter().map(|v| ("make", v.as_str())).collect();
        let q = Query::parse(&s, params);
        assert_eq!(
            q.picked(&s, "make").map(<[String]>::len),
            Some(limits::FIELD_VALUES)
        );
        assert_eq!(q.ignored(), 200 - limits::FIELD_VALUES);

        let star = Query::parse(&s, [("status", "*"), ("status", "sold")]);
        assert_eq!(star.picked(&s, "status"), Some(&[][..]));
        let long = "x".repeat(limits::VALUE_CHARS + 1);
        assert_eq!(Query::parse(&s, [("make", long.as_str())]).ignored(), 1);
    }
}
