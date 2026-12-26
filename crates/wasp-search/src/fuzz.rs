//! The checks the fuzz targets run, kept here so the tests run them too.
//! Not part of the API.

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::{Doc, Filter, Index, Query, Range, Schema, Sort, limits};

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
        Index::build(schema, &docs).unwrap_or_else(|e| panic!("fuzz index: {e}"))
    })
}

/// `data` read as a query string (`a=b&c=d`, not URL-decoded), searched,
/// then followed page by page: bounds hold on every answer, every next
/// cursor is taken back, and no entry shows twice.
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
    let mut after: Option<String> = pairs
        .iter()
        .find(|(n, _)| *n == "after")
        .map(|(_, v)| (*v).to_owned());
    for _ in 0..=limits::DEPTH {
        let mut p = params.clone();
        if let Some(c) = &after {
            p.insert(0, ("after", c.as_str()));
        }
        let q = Query::parse(index.schema(), p.iter().copied());
        let a = index.search(&q);
        assert!(a.hits.len() <= q.page_size());
        assert!(a.hits.len() as u64 <= a.total && a.total <= index.len() as u64);
        assert!(a.next.is_none() || a.hits.len() == q.page_size());
        for h in &a.hits {
            assert!(seen.insert(h.clone()), "{h} shown twice");
        }
        match a.next {
            Some(c) => {
                let back = Query::parse(index.schema(), [("after", c.as_str())]);
                assert_eq!(back.ignored(), 0, "a cursor the index gave is refused");
                after = Some(c);
            }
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
                Query::parse(index.schema(), [("after", next.as_str())]).ignored(),
                0
            );
        }
    }
}

#[cfg(test)]
mod tests {
    /// A small, fixed random source.
    fn bytes(seed: &mut u64, len: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..len)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                alphabet[(*seed % alphabet.len() as u64) as usize]
            })
            .collect()
    }

    #[test]
    fn random_queries_and_cursors_hold_their_bounds() {
        let mut seed = 0x0123_4567_89ab_cdefu64;
        let words: &[u8] =
            b"&&==classmakestatuspricemaxminyearnewestsortafternq.*-0123456789 MercYamahaliveosld";
        for i in 0..3_000 {
            let len = (i % 120) + 1;
            super::query(&bytes(&mut seed, len, words));
            let all: Vec<u8> = (0..=255).collect();
            super::query(&bytes(&mut seed, len, &all));
            super::cursor(&bytes(
                &mut seed,
                len % 60,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
            ));
        }
        super::query(b"sort=price&n=1&status=*");
        super::query(b"cls=race&max=100000&sort=-price&n=48");
    }
}
