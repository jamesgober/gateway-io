//! An index changed entry by entry answers every query exactly as one
//! built fresh from the same entries does, and as a plain scan of those
//! entries says it should. Seeded, so a failure repeats; `SEARCH_SEEDS`
//! runs more seeds.

use std::collections::{BTreeMap, HashSet};

use wasp_search::{Doc, Filter, Index, Query, Range, Schema, Sort, normalize};

/// A small, fixed random source.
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
    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len() as u64) as usize]
    }
}

const CLASSES: [&str; 5] = [
    "race",
    "cruiser",
    "jet",
    "Center Console",
    "  center   console ",
];
const MAKES: [&str; 6] = [
    "Mercury",
    "merc",
    "Yamaha",
    "Fountain",
    "Cigarette",
    "Sea Ray",
];
const STATUS: [&str; 3] = ["live", "sold", "pending"];

fn schema() -> Schema {
    Schema::builder()
        .filter(Filter::new("class"))
        .filter(Filter::new("make").alias("merc", "mercury"))
        .filter(Filter::new("status").default_value("live"))
        .range(Range::new("price").limits(0, 2_000))
        .range(Range::new("year").limits(1990, 2030))
        .sort(Sort::ascending("price", "price"))
        .sort(Sort::descending("-price", "price"))
        .sort(Sort::descending("newest", "year"))
        .build()
        .expect("schema")
}

/// The entries as the test holds them, by key.
type Model = BTreeMap<String, (Entry, Doc)>;

/// One entry as the scan sees it.
#[derive(Clone, Debug)]
struct Entry {
    class: Vec<String>,
    make: Vec<String>,
    status: Vec<String>,
    price: Option<i64>,
    year: Option<i64>,
}

fn make_of(v: &str) -> String {
    let v = normalize(v).expect("value");
    if v == "merc" { "mercury".into() } else { v }
}

fn random_entry(rng: &mut Rng) -> (Entry, Vec<(&'static str, String)>) {
    let mut texts = Vec::new();
    let mut e = Entry {
        class: Vec::new(),
        make: Vec::new(),
        status: Vec::new(),
        price: None,
        year: None,
    };
    for _ in 0..rng.below(3) {
        let c = rng.pick(&CLASSES);
        texts.push(("class", c.to_owned()));
        let n = normalize(c).expect("class");
        if !e.class.contains(&n) {
            e.class.push(n);
        }
    }
    if rng.below(5) > 0 {
        let m = rng.pick(&MAKES);
        texts.push(("make", m.to_owned()));
        e.make.push(make_of(m));
    }
    let s = rng.pick(&STATUS);
    texts.push(("status", s.to_owned()));
    e.status.push(s.to_owned());
    if rng.below(6) > 0 {
        // Few distinct prices, so ties are common.
        e.price = Some(rng.below(40) as i64 * 50);
    }
    if rng.below(4) > 0 {
        e.year = Some(1990 + rng.below(41) as i64);
    }
    (e, texts)
}

fn doc(key: &str, e: &Entry, texts: &[(&str, String)]) -> Doc {
    let mut d = Doc::new(key);
    for (f, v) in texts {
        d = d.value(f, v);
    }
    if let Some(p) = e.price {
        d = d.number("price", p);
    }
    if let Some(y) = e.year {
        d = d.number("year", y);
    }
    d
}

/// A random query's parameters.
fn random_params(rng: &mut Rng) -> Vec<(String, String)> {
    let mut p = Vec::new();
    for _ in 0..rng.below(3) {
        p.push(("class".into(), rng.pick(&CLASSES).into()));
    }
    for _ in 0..rng.below(2) {
        p.push(("make".into(), rng.pick(&MAKES).into()));
    }
    match rng.below(4) {
        0 => p.push(("status".into(), "*".into())),
        1 => p.push(("status".into(), rng.pick(&STATUS).into())),
        _ => {}
    }
    if rng.below(2) == 0 {
        p.push((
            "price.min".into(),
            (rng.below(2_100) as i64 - 50).to_string(),
        ));
    }
    if rng.below(2) == 0 {
        p.push((
            "price.max".into(),
            (rng.below(2_100) as i64 - 50).to_string(),
        ));
    }
    if rng.below(3) == 0 {
        p.push(("year.min".into(), (1985 + rng.below(50)).to_string()));
    }
    p.push((
        "sort".into(),
        rng.pick(&["price", "-price", "newest"]).into(),
    ));
    p.push(("n".into(), (1 + rng.below(10)).to_string()));
    p
}

fn parse(s: &Schema, p: &[(String, String)]) -> Query {
    Query::parse(s, p.iter().map(|(a, b)| (a.as_str(), b.as_str())))
}

/// What the scan says the whole ordered result is, and the left-out
/// counts, for `q`'s parameters (read the same way the index reads them).
fn scan(
    model: &BTreeMap<String, Entry>,
    s: &Schema,
    p: &[(String, String)],
) -> (Vec<String>, Vec<(String, u64)>) {
    let q = parse(s, p);
    let picked = |name: &str, default: Option<&str>| -> Option<Vec<String>> {
        match q.picked(s, name) {
            Some([]) => None,
            Some(v) => Some(v.to_vec()),
            None => default.map(|d| vec![d.to_owned()]),
        }
    };
    let class = picked("class", None);
    let make = picked("make", None);
    let status = picked("status", Some("live"));
    let holds = |have: &[String], want: &Option<Vec<String>>| {
        want.as_ref()
            .is_none_or(|w| have.iter().any(|h| w.contains(h)))
    };
    let price = q.bounds(s, "price");
    let year = q.bounds(s, "year");
    let asked_price = price != (None, None);
    let asked_year = year != (None, None);
    let within = |v: Option<i64>, (lo, hi): (Option<i64>, Option<i64>)| {
        v.is_some_and(|v| lo.is_none_or(|l| v >= l) && hi.is_none_or(|h| v <= h))
    };
    let base: Vec<(&String, &Entry)> = model
        .iter()
        .filter(|(_, e)| {
            holds(&e.class, &class) && holds(&e.make, &make) && holds(&e.status, &status)
        })
        .collect();
    let mut left_out = Vec::new();
    // The index lists left-out counts in the order the ranges were asked.
    for (name, _) in p {
        let field = name.split('.').next().unwrap_or("");
        if !(name.ends_with(".min") || name.ends_with(".max"))
            || left_out.iter().any(|(f, _)| f == field)
        {
            continue;
        }
        let n = base
            .iter()
            .filter(|(_, e)| match field {
                "price" => e.price.is_none() && (!asked_year || within(e.year, year)),
                _ => e.year.is_none() && (!asked_price || within(e.price, price)),
            })
            .count() as u64;
        left_out.push((field.to_owned(), n));
    }
    let mut hits: Vec<(&String, &Entry)> = base
        .into_iter()
        .filter(|(_, e)| {
            (!asked_price || within(e.price, price)) && (!asked_year || within(e.year, year))
        })
        .collect();
    let sort = p
        .iter()
        .find(|(n, _)| n == "sort")
        .map_or("price", |(_, v)| v.as_str());
    let (desc, of): (bool, fn(&Entry) -> Option<i64>) = match sort {
        "-price" => (true, |e| e.price),
        "newest" => (true, |e| e.year),
        _ => (false, |e| e.price),
    };
    hits.sort_by(|a, b| {
        let (va, vb) = (of(a.1), of(b.1));
        let by_value = match (va, vb) {
            (Some(x), Some(y)) => {
                if desc {
                    y.cmp(&x)
                } else {
                    x.cmp(&y)
                }
            }
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        by_value.then_with(|| a.0.cmp(b.0))
    });
    (hits.into_iter().map(|(k, _)| k.clone()).collect(), left_out)
}

/// Every page of `p`, following cursors; with the answers' totals.
fn walk(index: &Index, p: &[(String, String)]) -> (Vec<String>, u64, Vec<(String, u64)>) {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    let s = index.schema();
    let (mut total, mut left) = (0, Vec::new());
    // More pages than entries means the cursor stopped moving.
    for _ in 0..=index.len() + 1 {
        let mut params = p.to_vec();
        if let Some(c) = &after {
            params.push(("after".into(), c.clone()));
        }
        let a = index.search(&parse(s, &params));
        total = a.total;
        left = a.left_out;
        out.extend(a.hits);
        match a.next {
            Some(c) => after = Some(c),
            None => break,
        }
    }
    (out, total, left)
}

fn seeds() -> u64 {
    std::env::var("SEARCH_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12)
}

#[test]
fn a_changed_index_answers_as_a_fresh_one_and_as_a_scan() {
    let s = schema();
    for seed in 1..=seeds() {
        let mut rng = Rng(0x51_7cc1_b727_220a ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // Every fourth seed starts from 6,000 entries and changes keys
        // among 9,000, so rows reach past the first 4,096-row block of
        // every set; it compares less often, being larger.
        let large = seed % 4 == 0;
        let (space, every, queries) = if large {
            (9_000, 500, 8)
        } else {
            (250, 150, 40)
        };
        let mut model: Model = BTreeMap::new();
        if large {
            for i in 0..6_000 {
                let key = format!("k{i:04}");
                let (e, texts) = random_entry(&mut rng);
                let d = doc(&key, &e, &texts);
                model.insert(key, (e, d));
            }
        }
        let docs: Vec<Doc> = model.values().map(|(_, d)| d.clone()).collect();
        let (mut index, refused) = Index::build(s.clone(), &docs);
        assert!(refused.is_empty());
        // A copy taken part-way, and what it held then.
        let mut kept: Option<(Index, Model)> = None;
        for step in 0..1_500 {
            let key = format!("k{:04}", rng.below(space));
            if rng.below(4) == 0 {
                assert_eq!(
                    index.remove(&key),
                    model.remove(&key).is_some(),
                    "remove {key}"
                );
            } else {
                let (e, texts) = random_entry(&mut rng);
                let d = doc(&key, &e, &texts);
                index.upsert(&d).expect("upsert");
                model.insert(key, (e, d));
            }
            if step == 700 {
                kept = Some((index.clone(), model.clone()));
            }
            if step % every == every - 1 {
                let docs: Vec<Doc> = model.values().map(|(_, d)| d.clone()).collect();
                let fresh = Index::build(s.clone(), &docs).0;
                let entries: BTreeMap<String, Entry> = model
                    .iter()
                    .map(|(k, (e, _))| (k.clone(), e.clone()))
                    .collect();
                assert_eq!(index.len(), model.len());
                for _ in 0..queries {
                    let p = random_params(&mut rng);
                    let q = parse(&s, &p);
                    assert_eq!(
                        index.search(&q),
                        fresh.search(&q),
                        "seed {seed} step {step} {p:?}"
                    );
                    let (want, want_left) = scan(&entries, &s, &p);
                    let (got, total, left) = walk(&index, &p);
                    assert_eq!(got, want, "seed {seed} step {step} {p:?}");
                    assert_eq!(
                        total,
                        want.len() as u64,
                        "total, seed {seed} step {step} {p:?}"
                    );
                    assert_eq!(left, want_left, "left out, seed {seed} step {step} {p:?}");
                }
            }
        }
        // The copy still answers as it did when taken.
        let (copy, then) = kept.expect("copy");
        let docs: Vec<Doc> = then.values().map(|(_, d)| d.clone()).collect();
        let fresh = Index::build(s.clone(), &docs).0;
        for _ in 0..40 {
            let q = parse(&s, &random_params(&mut rng));
            assert_eq!(
                copy.search(&q),
                fresh.search(&q),
                "seed {seed}: a copy changed with its original"
            );
        }
    }
}

#[test]
fn paging_through_changes_never_repeats_and_never_skips_what_stayed() {
    let s = schema();
    for seed in 1..=seeds() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d ^ seed);
        let mut index = Index::new(s.clone());
        for i in 0..300 {
            let (e, texts) = random_entry(&mut rng);
            index
                .upsert(&doc(&format!("k{i:03}"), &e, &texts))
                .expect("upsert");
        }
        let p: Vec<(String, String)> = vec![
            ("status".into(), "*".into()),
            (
                "sort".into(),
                rng.pick(&["price", "-price", "newest"]).into(),
            ),
            ("n".into(), "7".into()),
        ];
        let before: HashSet<String> = walk(&index, &p).0.into_iter().collect();
        // Keys touched while paging: they may move, so only the others are
        // held to "exactly once".
        let mut touched: HashSet<String> = HashSet::new();
        let mut seen: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut params = p.clone();
            if let Some(c) = &after {
                params.push(("after".into(), c.clone()));
            }
            let a = index.search(&parse(&s, &params));
            seen.extend(a.hits);
            for _ in 0..3 {
                let key = format!("k{:03}", rng.below(400));
                touched.insert(key.clone());
                if rng.below(3) == 0 {
                    index.remove(&key);
                } else {
                    let (e, texts) = random_entry(&mut rng);
                    index.upsert(&doc(&key, &e, &texts)).expect("upsert");
                }
            }
            match a.next {
                Some(c) => after = Some(c),
                None => break,
            }
        }
        let mut once = HashSet::new();
        for k in &seen {
            assert!(
                once.insert(k.clone()) || touched.contains(k),
                "seed {seed}: {k} shown twice"
            );
        }
        for k in before.difference(&touched) {
            assert!(
                once.contains(k),
                "seed {seed}: {k} never changed and was skipped"
            );
        }
    }
}
