//! The checks the fuzz targets run, kept here so the tests run them too.
//! Not part of the API.

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::{Doc, Filter, Index, Query, Range, Schema, Sort, TooMuch, limits};

/// A small index with every kind of field, ties, and entries without
/// values.
fn index() -> &'static Index {
    static INDEX: OnceLock<Index> = OnceLock::new();
    INDEX.get_or_init(|| {
        let schema = Schema::builder()
            .filter(Filter::new("class"))
            .filter(Filter::new("make").alias("merc", "mercury"))
            .filter(Filter::new("status").default_value("live"))
            .range(Range::new("price").limits(500, 20_000_000))
            .range(Range::new("year").limits(1960, 2030))
            .sort(Sort::descending("newest", "year"))
            .sort(Sort::ascending("price", "price"))
            .sort(Sort::descending("-price", "price"))
            .param("cls", "class")
            .param("max", "price.max")
            .build()
            .unwrap_or_else(|e| panic!("fuzz schema: {e}"));
        let classes = ["race", "jet", "cruiser"];
        let makes = ["Mercury", "Yamaha", "Fountain", "Sea Ray"];
        let status = ["live", "sold"];
        let docs: Vec<Doc> = (0..400i64)
            .map(|i| {
                let i_us = i as usize;
                let mut d = Doc::new(&format!("{}-{}", 1990 + i % 35, i))
                    .value("class", classes[i_us % 3])
                    .value("make", makes[i_us % 4])
                    .value("status", status[i_us % 7 / 6]);
                if i % 9 != 0 {
                    d = d.number("price", 500 + (i * 7919) % 400 * 1_000);
                }
                if i % 5 != 0 {
                    d = d.number("year", 1990 + i % 35);
                }
                d
            })
            .collect();
        let (index, refused) = Index::build(schema, &docs);
        assert!(refused.is_empty(), "fuzz index: {:?}", refused.listed);
        index
    })
}

/// `data` read as a query string (`a=b&c=d`, not URL-decoded), searched,
/// then followed page by page: bounds hold on every answer, every next
/// cursor is taken back, no entry shows twice, and a search told to stop
/// gives nothing.
pub fn query(data: &[u8]) {
    let index = index();
    let text = String::from_utf8_lossy(data);
    let pairs: Vec<(&str, &str)> = text
        .split('&')
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    let q = Query::parse(index.schema(), pairs.iter().copied());
    assert!(q.page_size() >= 1 && q.page_size() <= limits::PAGE_MAX);
    assert!(q.text().chars().count() <= limits::TEXT_CHARS);
    let mut seen = HashSet::new();
    let mut params = pairs.clone();
    params.retain(|(n, _)| *n != "after");
    let unpaged = Query::parse(index.schema(), params.iter().copied()).ignored();
    let mut after: Option<String> = pairs
        .iter()
        .find(|(n, _)| *n == "after")
        .map(|(_, v)| (*v).to_owned());
    // More pages than entries means the cursor stopped moving.
    for page in 0..=index.len() + 1 {
        assert!(page <= index.len(), "paging never ends");
        let mut p = params.clone();
        if let Some(c) = &after {
            p.insert(0, ("after", c.as_str()));
        }
        let q = Query::parse(index.schema(), p.iter().copied());
        let a = index.search(&q);
        if page == 0 {
            let mut asks = 0usize;
            let counted = index.search_within(&q, &mut || {
                asks += 1;
                true
            });
            assert_eq!(counted.as_ref(), Ok(&a), "asking changes the answer");
            let mut n = 0usize;
            let stop = data.len() % asks.max(1) + 1;
            let cut = index.search_within(&q, &mut || {
                n += 1;
                n < stop
            });
            assert_eq!(cut, Err(TooMuch), "told to stop at ask {stop} of {asks}");
        }
        assert!(a.hits.len() <= q.page_size());
        assert!(a.hits.len() as u64 <= a.total && a.total <= index.len() as u64);
        assert!(a.next.is_none() || a.hits.len() == q.page_size());
        for h in &a.hits {
            assert!(seen.insert(h.clone()), "{h} shown twice");
        }
        // A cursor the index gave is taken back in the same query.
        if page > 0 && params.len() < limits::QUERY_PARAMS {
            assert_eq!(q.ignored(), unpaged, "a cursor the index gave is refused");
        }
        match a.next {
            Some(c) => after = Some(c),
            None => break,
        }
    }
}

/// `data` as a cursor, alone and with each sort: refused or used, never a
/// panic, and an accepted one gives a page within bounds.
pub fn cursor(data: &[u8]) {
    let index = index();
    let Ok(c) = std::str::from_utf8(data) else {
        return;
    };
    for sort in ["", "newest", "price", "-price"] {
        let q = Query::parse(index.schema(), [("sort", sort), ("after", c)]);
        let a = index.search(&q);
        assert!(a.hits.len() <= q.page_size());
        if let Some(next) = a.next {
            assert_eq!(
                Query::parse(index.schema(), [("sort", sort), ("after", next.as_str())]).ignored(),
                0
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Answer, Query};

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
        fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
            from[self.below(from.len())]
        }
    }

    /// A query string made of the index's own names and values, with a
    /// few wrong ones mixed in, so most get through the reader.
    fn made_up(r: &mut Rng, cursors: &[String]) -> String {
        let numbers = [
            "0",
            "1",
            "-1",
            "499",
            "500",
            "1999",
            "2010",
            "90000",
            "300000",
            "20000000",
            "20000001",
            "9223372036854775807",
            "-9223372036854775808",
            "12k",
            "",
        ];
        let mut parts = Vec::new();
        for _ in 0..1 + r.below(7) {
            let (name, value): (&str, String) = match r.below(11) {
                0 | 1 => (
                    r.pick(&["class", "cls"]),
                    r.pick(&["race", "jet", "cruiser", "RACE", "*", "boat"])
                        .into(),
                ),
                2 | 3 => (
                    "make",
                    r.pick(&["merc", "Mercury", "Yamaha", " fountain ", "Sea  Ray", "*"])
                        .into(),
                ),
                4 => ("status", r.pick(&["live", "sold", "*", "gone"]).into()),
                5 | 6 => (
                    r.pick(&["price.min", "price.max", "max", "year.min", "year.max"]),
                    r.pick(&numbers).into(),
                ),
                7 => (
                    "sort",
                    r.pick(&["newest", "price", "-price", "cheapest"]).into(),
                ),
                8 => ("n", r.pick(&["1", "3", "24", "48", "49", "0"]).into()),
                9 if !cursors.is_empty() => {
                    let c = &cursors[r.below(cursors.len())];
                    let v = if r.below(4) == 0 {
                        // One character changed.
                        let at = r.below(c.len());
                        let mut b = c.clone().into_bytes();
                        b[at] = b"AZaz09-_!"[r.below(9)];
                        String::from_utf8_lossy(&b).into_owned()
                    } else {
                        c.clone()
                    };
                    ("after", v)
                }
                _ => (r.pick(&["q", "nope", "class.min", ""]), "step hull".into()),
            };
            parts.push(format!("{name}={value}"));
        }
        parts.join("&")
    }

    #[test]
    fn made_up_queries_and_cursors_hold_their_bounds() {
        let index = super::index();
        let mut r = Rng(0x0123_4567_89ab_cdef);
        let mut cursors: Vec<String> = Vec::new();
        let (mut used, mut found, mut sorted, mut paged) = (0, 0, 0, 0);
        for _ in 0..3_000 {
            let text = made_up(&mut r, &cursors);
            super::query(text.as_bytes());
            let pairs: Vec<(&str, &str)> = text
                .split('&')
                .map(|p| p.split_once('=').unwrap_or((p, "")))
                .collect();
            let q = Query::parse(index.schema(), pairs.iter().copied());
            let a: Answer = index.search(&q);
            used += usize::from(q.ignored() == 0);
            found += usize::from(a.total > 0);
            sorted += usize::from(q.sort.is_some());
            paged += usize::from(q.after.is_some());
            if let Some(c) = a.next {
                super::cursor(c.as_bytes());
                if cursors.len() < 200 {
                    cursors.push(c);
                }
            }
        }
        // The inputs reach the search, not only the reader's refusals.
        println!("{used} read whole, {found} found, {sorted} sorted, {paged} paged");
        assert!(used > 1_000, "{used} of 3,000 fully read");
        assert!(found > 1_000, "{found} of 3,000 found something");
        assert!(sorted > 300, "{sorted} sorted");
        assert!(paged > 100, "{paged} followed a cursor");
        super::query(b"sort=price&n=1&status=*");
        super::query(b"cls=race&max=100000&sort=-price&n=48");
        // Bytes of any kind, too.
        for i in 0..500usize {
            let b: Vec<u8> = (0..i % 90).map(|_| r.below(256) as u8).collect();
            super::query(&b);
            super::cursor(&b);
        }
    }
}
