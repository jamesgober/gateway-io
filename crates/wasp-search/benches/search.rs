//! Search costs at a chosen size, on made-up listings shaped like real
//! ones (a few classes holding most entries, makes from very common to
//! rare, prices spread over four orders of magnitude, some fields empty).
//!
//! ```text
//! cargo bench -p wasp-search --bench search
//! SEARCH_BENCH_N=500000 SEARCH_BENCH_THREADS=2 cargo bench -p wasp-search --bench search
//! ```
//!
//! Prints the build time and size, search latency on one thread and on
//! several at once, and what a publish's change costs (clone, change,
//! search the copy). std only; seeded, so every run searches the same.

use std::hint::black_box;
use std::time::{Duration, Instant};

use wasp_search::{Doc, Filter, Index, Query, Range, Schema, Sort};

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
    /// 0..1, uniform.
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// 0..n, most draws near 0.
    fn skewed(&mut self, n: u64) -> u64 {
        ((self.unit().powf(2.2)) * n as f64) as u64 % n
    }
}

const CLASSES: [&str; 6] = [
    "center-console",
    "offshore-catamaran",
    "go-fast-v-bottom",
    "performance-bowrider",
    "race",
    "jet-ski",
];
const STATES: [&str; 12] = [
    "FL", "TX", "MO", "AZ", "MI", "NY", "SC", "CA", "LA", "AL", "GA", "NC",
];

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn schema() -> Schema {
    Schema::builder()
        .filter(Filter::new("class"))
        .filter(Filter::new("make"))
        .filter(Filter::new("state"))
        .filter(Filter::new("fuel"))
        .filter(Filter::new("engine_count"))
        .filter(Filter::new("trailer"))
        .filter(Filter::new("status").default_value("live"))
        .range(Range::new("price").limits(500, 20_000_000))
        .range(Range::new("year").limits(1960, 2030))
        .range(Range::new("length_ft").limits(8, 80))
        .range(Range::new("hp_total").limits(20, 12_000))
        .range(Range::new("hours").limits(0, 20_000))
        .range(Range::new("published"))
        .sort(Sort::descending("newest", "published"))
        .sort(Sort::ascending("price", "price"))
        .sort(Sort::descending("-price", "price"))
        .sort(Sort::descending("-hp_total", "hp_total"))
        .sort(Sort::descending("-year", "year"))
        .sort(Sort::descending("-length_ft", "length_ft"))
        .build()
        .expect("schema")
}

/// One made-up listing, with its values kept for building queries.
struct Listing {
    class: usize,
    make: u64,
    state: usize,
    price: i64,
    year: i64,
    length: i64,
}

fn listing(rng: &mut Rng, i: usize) -> (Doc, Listing) {
    let class = rng.skewed(CLASSES.len() as u64) as usize;
    let make = rng.skewed(120);
    let state = rng.skewed(STATES.len() as u64) as usize;
    let year = 2027 - rng.skewed(43) as i64;
    let length = 18 + rng.below(43) as i64;
    let engines = 1 + rng.skewed(4) as i64;
    let hp = engines * (150 + rng.below(1200) as i64);
    // Log-spread price, larger and newer boats dearer.
    let price = ((10f64).powf(4.2 + rng.unit() * 1.9) * (length as f64 / 30.0)) as i64;
    let price = price.clamp(500, 20_000_000);
    let mut d = Doc::new(&format!("{year}-make{make}-model{}-{i}", rng.below(1500)))
        .value("class", CLASSES[class])
        .value("make", &format!("make {make}"))
        .value("state", STATES[state])
        .value("fuel", if rng.below(10) == 0 { "diesel" } else { "gas" })
        .value("engine_count", &engines.to_string())
        .value("trailer", if rng.below(3) == 0 { "true" } else { "false" })
        .value("status", if rng.below(10) == 0 { "sold" } else { "live" })
        .number("price", price)
        .number("year", year)
        .number("length_ft", length)
        .number("hp_total", hp)
        .number("published", i as i64);
    if rng.below(5) > 0 {
        d = d.number("hours", rng.below(3000) as i64);
    }
    (
        d,
        Listing {
            class,
            make,
            state,
            price,
            year,
            length,
        },
    )
}

/// A query built around one listing, so most come back non-empty: 1-4
/// filters, 0-2 ranges, one of the sorts, and a fifth of them a second
/// page.
fn query(rng: &mut Rng, l: &Listing) -> Vec<(String, String)> {
    let mut p: Vec<(String, String)> = Vec::new();
    let filters = 1 + rng.below(4);
    for k in 0..filters {
        match (k + rng.below(4)) % 4 {
            0 => p.push(("class".into(), CLASSES[l.class].into())),
            1 => p.push(("make".into(), format!("make {}", l.make))),
            2 => p.push(("state".into(), STATES[l.state].into())),
            _ => p.push(("trailer".into(), "true".into())),
        }
    }
    for _ in 0..rng.below(3) {
        match rng.below(3) {
            0 => {
                p.push(("price.min".into(), (l.price / 2).to_string()));
                p.push(("price.max".into(), (l.price * 2).to_string()));
            }
            1 => p.push(("year.min".into(), (l.year - 5).to_string())),
            _ => p.push(("length_ft.min".into(), (l.length - 4).to_string())),
        }
    }
    let sorts = [
        "newest",
        "price",
        "-price",
        "-hp_total",
        "-year",
        "-length_ft",
    ];
    p.push(("sort".into(), sorts[rng.below(6) as usize].into()));
    p
}

fn pct(v: &mut [Duration], p: f64) -> f64 {
    v.sort_unstable();
    v[((v.len() as f64 * p) as usize).min(v.len() - 1)].as_secs_f64() * 1e6
}

fn report(label: &str, v: &mut [Duration], took: Duration) {
    let n = v.len();
    println!(
        "| {label} | {n} | {:.0} | {:.0} | {:.0} | {:.0} |",
        pct(v, 0.5),
        pct(v, 0.95),
        pct(v, 0.99),
        n as f64 / took.as_secs_f64()
    );
}

fn main() {
    let n = env("SEARCH_BENCH_N", 50_000);
    let nq = env("SEARCH_BENCH_QUERIES", 10_000);
    let threads = env("SEARCH_BENCH_THREADS", 2);
    let mut rng = Rng(0x5eed_0000_0000_0001);
    let (docs, listings): (Vec<Doc>, Vec<Listing>) = (0..n).map(|i| listing(&mut rng, i)).unzip();

    let t = Instant::now();
    let (index, refused) = Index::build(schema(), &docs);
    assert!(refused.is_empty());
    let build = t.elapsed();
    println!("## {n} entries, {nq} queries, {threads} threads");
    println!(
        "build {:.3} s, about {:.1} MB on the heap",
        build.as_secs_f64(),
        index.heap_bytes() as f64 / 1e6
    );

    // Queries, with a fifth of them asking for the page after the first.
    let mut queries: Vec<Query> = Vec::with_capacity(nq);
    for _ in 0..nq {
        let l = &listings[rng.below(n as u64) as usize];
        let p = query(&mut rng, l);
        let q = Query::parse(
            index.schema(),
            p.iter().map(|(a, b)| (a.as_str(), b.as_str())),
        );
        if rng.below(5) == 0
            && let Some(next) = index.search(&q).next
        {
            let mut p2 = p.clone();
            p2.push(("after".into(), next));
            queries.push(Query::parse(
                index.schema(),
                p2.iter().map(|(a, b)| (a.as_str(), b.as_str())),
            ));
        } else {
            queries.push(q);
        }
    }
    let empty = queries
        .iter()
        .filter(|q| index.search(q).total == 0)
        .count();
    println!("queries with no result: {empty}");

    println!("\n| what | n | p50 us | p95 us | p99 us | per second |\n|---|---|---|---|---|---|");
    for q in queries.iter().take(1_000) {
        black_box(index.search(q));
    }
    let mut lat = Vec::with_capacity(nq);
    let t = Instant::now();
    for q in &queries {
        let s = Instant::now();
        black_box(index.search(q));
        lat.push(s.elapsed());
    }
    report("search, 1 thread", &mut lat, t.elapsed());

    let t = Instant::now();
    let mut all: Vec<Duration> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads)
            .map(|k| {
                let (index, queries) = (&index, &queries);
                s.spawn(move || {
                    let mut v = Vec::with_capacity(queries.len());
                    let off = k * queries.len() / threads.max(1);
                    for j in 0..queries.len() {
                        let q = &queries[(off + j) % queries.len()];
                        let s = Instant::now();
                        black_box(index.search(q));
                        v.push(s.elapsed());
                    }
                    v
                })
            })
            .collect();
        hs.into_iter()
            .flat_map(|h| h.join().expect("thread"))
            .collect()
    });
    report(&format!("search, {threads} threads"), &mut all, t.elapsed());

    // A publish: clone, change one entry, search the copy.
    let mut lat = Vec::with_capacity(2_000);
    let t = Instant::now();
    let mut current = index.clone();
    for i in 0..2_000 {
        let s = Instant::now();
        let mut next = current.clone();
        let at = rng.below(n as u64) as usize;
        let (d, _) = listing(&mut rng, at);
        let key = docs[rng.below(n as u64) as usize].key().to_owned();
        next.remove(&key);
        next.upsert(&d).expect("upsert");
        lat.push(s.elapsed());
        black_box(next.search(&queries[i % queries.len()]));
        current = next;
    }
    report(
        "publish of 1 change (clone + remove + upsert)",
        &mut lat,
        t.elapsed(),
    );

    let mut lat = Vec::with_capacity(500);
    let t = Instant::now();
    for _ in 0..500 {
        let s = Instant::now();
        let mut next = current.clone();
        for _ in 0..20 {
            let at = rng.below(n as u64) as usize;
            let (d, _) = listing(&mut rng, at);
            next.upsert(&d).expect("upsert");
        }
        lat.push(s.elapsed());
        current = next;
    }
    report("publish of 20 changes", &mut lat, t.elapsed());
}
