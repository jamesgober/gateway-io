//! Changed index against a fresh build and a plain scan, at sizes that
//! cross every block and chunk edge, with copies kept along the way.
use std::collections::{BTreeMap, BTreeSet};
use wasp_search::{Doc, Filter, Index, Query, Range, Schema, Sort, limits};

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

#[derive(Clone, Debug, PartialEq)]
struct E {
    tags: BTreeSet<u64>,
    a: Option<i64>,
    b: Option<i64>,
}

fn schema() -> Schema {
    Schema::builder()
        .filter(Filter::new("tag"))
        .range(Range::new("a").limits(-1000, 1000))
        .range(Range::new("b"))
        .sort(Sort::ascending("a", "a"))
        .sort(Sort::descending("-a", "a"))
        .sort(Sort::ascending("b", "b"))
        .sort(Sort::descending("-b", "b"))
        .build()
        .expect("schema")
}

fn doc(k: &str, e: &E) -> Doc {
    let mut d = Doc::new(k);
    for t in &e.tags {
        d = d.value("tag", &format!("t{t}"));
    }
    if let Some(a) = e.a {
        d = d.number("a", a);
    }
    if let Some(b) = e.b {
        d = d.number("b", b);
    }
    d
}

fn entry(r: &mut Rng) -> E {
    let mut tags = BTreeSet::new();
    for _ in 0..r.below(4) {
        // Dense and rare tags.
        tags.insert(if r.below(2) == 0 {
            r.below(2)
        } else {
            2 + r.below(400)
        });
    }
    let edge = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    E {
        tags,
        a: (r.below(5) > 0).then(|| r.below(2001) as i64 - 1000),
        b: match r.below(4) {
            0 => None,
            1 => Some(edge[r.below(7) as usize]),
            _ => Some(r.next() as i64),
        },
    }
}

/// The expected order, total and left-out counts, straight from the model.
#[allow(clippy::type_complexity)]
fn scan(
    m: &BTreeMap<String, E>,
    tags: &[u64],
    a: (Option<i64>, Option<i64>),
    b: (Option<i64>, Option<i64>),
    sort: &str,
) -> (Vec<String>, BTreeMap<String, u64>) {
    let within = |v: Option<i64>, r: (Option<i64>, Option<i64>)| {
        r == (None, None)
            || v.is_some_and(|v| r.0.is_none_or(|l| v >= l) && r.1.is_none_or(|h| v <= h))
    };
    let base: Vec<_> = m
        .iter()
        .filter(|(_, e)| tags.is_empty() || tags.iter().any(|t| e.tags.contains(t)))
        .collect();
    let mut left = BTreeMap::new();
    if a != (None, None) {
        let n = base
            .iter()
            .filter(|(_, e)| e.a.is_none() && within(e.b, b))
            .count();
        left.insert("a".to_owned(), n as u64);
    }
    if b != (None, None) {
        let n = base
            .iter()
            .filter(|(_, e)| e.b.is_none() && within(e.a, a))
            .count();
        left.insert("b".to_owned(), n as u64);
    }
    let mut hits: Vec<_> = base
        .into_iter()
        .filter(|(_, e)| within(e.a, a) && within(e.b, b))
        .map(|(k, e)| {
            let v = if sort.ends_with('a') { e.a } else { e.b };
            let v = v
                .map(i128::from)
                .map(|v| if sort.starts_with('-') { -v } else { v });
            (v.is_none(), v, k.clone())
        })
        .collect();
    hits.sort();
    (hits.into_iter().map(|h| h.2).collect(), left)
}

fn compare(index: &Index, m: &BTreeMap<String, E>, r: &mut Rng, rounds: usize, what: &str) {
    let docs: Vec<Doc> = m.iter().map(|(k, e)| doc(k, e)).collect();
    let fresh = Index::build(schema(), &docs).0;
    assert_eq!(index.len(), m.len(), "{what}");
    for _ in 0..rounds {
        let tags: Vec<u64> = (0..r.below(3))
            .map(|_| {
                if r.below(2) == 0 {
                    r.below(2)
                } else {
                    r.below(410)
                }
            })
            .collect();
        let mut bound = |n: u64, small: bool| {
            (r.below(n) == 0).then(|| {
                if small {
                    r.below(2001) as i64 - 1000
                } else {
                    [i64::MIN, i64::MAX, 0, r.next() as i64][r.below(4) as usize]
                }
            })
        };
        let fix = |(l, h): (Option<i64>, Option<i64>)| match (l, h) {
            (Some(l), Some(h)) if l > h => (Some(h), Some(l)),
            x => x,
        };
        let a = fix((bound(2, true), bound(2, true)));
        let b = fix((bound(3, false), bound(3, false)));
        let sort = ["a", "-a", "b", "-b"][r.below(4) as usize];
        let mut p: Vec<(String, String)> = tags
            .iter()
            .map(|t| ("tag".into(), format!("T{t}")))
            .collect();
        for (n, v) in [
            ("a.min", a.0),
            ("a.max", a.1),
            ("b.min", b.0),
            ("b.max", b.1),
        ] {
            if let Some(v) = v {
                p.push((n.into(), v.to_string()));
            }
        }
        p.push(("sort".into(), sort.into()));
        p.push(("n".into(), "48".into()));
        let (want, left) = scan(m, &tags, a, b, sort);
        let mut got = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut all = p.clone();
            if let Some(c) = &after {
                all.push(("after".into(), c.clone()));
            }
            let q = Query::parse(
                index.schema(),
                all.iter().map(|(a, b)| (a.as_str(), b.as_str())),
            );
            let ans = index.search(&q);
            assert_eq!(ans, fresh.search(&q), "{what} {all:?}");
            assert_eq!(ans.total, want.len() as u64, "{what} {all:?}");
            assert_eq!(
                ans.left_out.iter().cloned().collect::<BTreeMap<_, _>>(),
                left,
                "{what} {all:?}"
            );
            got.extend(ans.hits);
            match ans.next {
                Some(c) => after = Some(c),
                None => {
                    assert_eq!(got.len(), want.len(), "{what} {p:?}");
                    break;
                }
            }
        }
        assert_eq!(got, want, "{what} {p:?}");
    }
}

#[test]
fn a_changed_index_past_every_block_edge_answers_as_a_scan_does() {
    let n: u64 = 14_000;
    for seed in [1u64, 2, 3] {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15 ^ (seed << 20));
        let mut index = Index::new(schema());
        let mut m = BTreeMap::new();
        let mut kept: Vec<(Index, BTreeMap<String, E>)> = Vec::new();
        // Grow, shrink to nearly nothing, grow again: rows are used again.
        for (phase, (steps, gone)) in [(20_000, 1), (40_000, 9), (15_000, 2)]
            .into_iter()
            .enumerate()
        {
            for _ in 0..steps {
                let k = format!("k{}", r.below(n));
                // Every step changes a copy, as a publish does.
                if r.below(10) < gone {
                    assert_eq!(index.remove(&k), m.remove(&k).is_some());
                    assert!(!index.contains(&k));
                } else {
                    let e = entry(&mut r);
                    index.upsert(&doc(&k, &e)).expect("upsert");
                    m.insert(k, e);
                }
                if r.below(4_000) == 0 {
                    kept.push((index.clone(), m.clone()));
                }
            }
            compare(
                &index,
                &m,
                &mut r,
                40,
                &format!("seed {seed} phase {phase}"),
            );
        }
        assert!(kept.len() > 4);
        for (i, (c, was)) in kept.iter().enumerate() {
            compare(c, was, &mut r, 6, &format!("seed {seed} copy {i}"));
        }
        // Emptied and filled again.
        for k in m.keys() {
            assert!(index.remove(k));
        }
        assert!(index.is_empty());
        compare(&index, &BTreeMap::new(), &mut r, 10, "empty");
    }
}

/// Every entry a cursor could name, and cursors nobody was given.
#[test]
fn a_made_up_cursor_reads_a_page_of_the_same_order_and_nothing_else() {
    let mut r = Rng(77);
    let s = schema();
    let m: BTreeMap<String, E> = (0..900).map(|i| (format!("k{i}"), entry(&mut r))).collect();
    let docs: Vec<Doc> = m.iter().map(|(k, e)| doc(k, e)).collect();
    let index = Index::build(s.clone(), &docs).0;
    for (code, sort) in ["a", "-a", "b", "-b"].into_iter().enumerate() {
        let (want, _) = scan(&m, &[], (None, None), (None, None), sort);
        let place = |v: Option<i64>, k: &str| {
            let v = v
                .map(i128::from)
                .map(|v| if sort.starts_with('-') { -v } else { v });
            (v.is_none(), v, k.to_owned())
        };
        for _ in 0..400 {
            let v = [
                None,
                Some(i64::MIN),
                Some(i64::MAX),
                Some(r.below(2001) as i64 - 1000),
                Some(r.next() as i64),
            ][r.below(5) as usize];
            let key = ["a", "k5", "z", "k899", "\u{10ffff}"][r.below(5) as usize];
            let c = written(code as u8, v, key);
            let ans = index.search(&Query::parse(&s, [("sort", sort), ("after", c.as_str())]));
            let at = place(v, key);
            let rest: Vec<&String> = want
                .iter()
                .filter(|k| {
                    let e = &m[*k];
                    place(if sort.ends_with('a') { e.a } else { e.b }, k) > at
                })
                .take(limits::PAGE_DEFAULT)
                .collect();
            assert_eq!(
                ans.hits.iter().collect::<Vec<_>>(),
                rest,
                "{sort} {v:?} {key}"
            );
            assert_eq!(ans.total, 900);
        }
    }
}

/// The written form of a cursor, made without the crate.
fn written(sort: u8, value: Option<i64>, key: &str) -> String {
    let mut b = vec![1, sort];
    match value {
        Some(v) => {
            b.push(1);
            b.extend(v.to_le_bytes());
        }
        None => b.push(0),
    }
    b.extend(key.as_bytes());
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: Vec<u8> = b
        .iter()
        .flat_map(|x| (0..8).rev().map(move |i| x >> i & 1))
        .collect();
    bits.chunks(6)
        .map(|c| {
            let n = (0..6).fold(0, |n, i| n << 1 | c.get(i).copied().unwrap_or(0));
            char::from(abc[n as usize])
        })
        .collect()
}

// ---- Refused entries, bounds, cursors and growth. Each test says what holds.

/// One entry with too many values doesn't stop the others being found.
#[test]
fn one_refused_entry_does_not_stop_the_build() {
    let bad =
        (0..=limits::ENTRY_VALUES).fold(Doc::new("bad"), |d, i| d.value("tag", &format!("m{i}")));
    let (index, refused) = Index::build(schema(), &[Doc::new("good").value("tag", "x"), bad]);
    assert_eq!(index.len(), 1);
    assert!(index.contains("good"));
    assert_eq!(refused.count, 1);
    assert_eq!(refused.listed[0].key(), "bad");
}

/// A limit on what may be asked doesn't hide an entry beyond it.
#[test]
fn a_bound_past_the_limits_keeps_entries_past_them() {
    let s = schema();
    let index = Index::build(s.clone(), &[Doc::new("big").number("a", 5_000)]).0;
    let a = index.search(&Query::parse(&s, [("a.max", "6000")]));
    assert_eq!(a.hits, ["big"], "5000 is not above 6000");
}

/// A cursor written by hand reads the page after its place and no
/// further: there is no depth to rewrite, and walking every page reads
/// each entry once.
#[test]
fn a_cursor_written_by_hand_reads_one_page() {
    let s = schema();
    let docs: Vec<Doc> = (0..3_000)
        .map(|i| Doc::new(&format!("k{i:05}")).number("a", 1))
        .collect();
    let index = Index::build(s.clone(), &docs).0;
    let mut seen = 0;
    let mut last = String::new();
    loop {
        let c = written(0, Some(1), &last);
        let mut p = vec![("n", "48")];
        if !last.is_empty() {
            p.push(("after", c.as_str()));
        }
        let a = index.search(&Query::parse(&s, p));
        if a.hits.is_empty() {
            break;
        }
        assert!(a.hits.len() <= 48);
        assert!(a.hits[0] > last);
        seen += a.hits.len();
        last = a.hits[a.hits.len() - 1].clone();
    }
    assert_eq!(seen, 3_000);
}

/// Values nobody holds any more don't stay.
#[test]
fn values_no_entry_holds_are_let_go() {
    let s = schema();
    let mut index = Index::new(s);
    index
        .upsert(&Doc::new("a").value("tag", "x"))
        .expect("upsert");
    let before = index.heap_bytes();
    for i in 0..50_000 {
        index
            .upsert(&Doc::new("a").value("tag", &format!("{i:0>90}")))
            .expect("upsert");
    }
    let after = index.heap_bytes();
    let t = std::time::Instant::now();
    for i in 0..20 {
        let mut next = index.clone();
        next.upsert(&Doc::new("a").value("tag", &format!("new{i}")))
            .expect("upsert");
        index = next;
    }
    println!(
        "one entry: {before} -> {after} bytes; a publish with a new value: {:?}",
        t.elapsed() / 20
    );
    assert!(
        after < before + 64 * 1024,
        "{before} -> {after} bytes for one entry"
    );
    assert!(!index.rebuild_due());
}

#[test]
fn a_key_given_twice_leaves_one_entry_behind() {
    let s = schema();
    let twice = [
        Doc::new("k").value("tag", "old").number("a", 1),
        Doc::new("k").value("tag", "new").number("a", 2),
    ];
    let mut index = Index::build(s.clone(), &twice).0;
    assert_eq!(index.len(), 1);
    let find = |i: &Index, t: &str| i.search(&Query::parse(&s, [("tag", t)])).hits;
    assert!(find(&index, "old").is_empty());
    assert_eq!(find(&index, "new"), ["k"]);
    assert!(index.remove("k"));
    assert_eq!(index.search(&Query::default()).total, 0);
}

#[test]
fn every_bound_on_a_query_holds() {
    let mut b = Schema::builder();
    for i in 0..20 {
        b = b.filter(Filter::new(&format!("f{i}")));
    }
    let s = b
        .range(Range::new("a"))
        .sort(Sort::ascending("a", "a"))
        .sort(Sort::descending("-a", "a"))
        .build()
        .expect("schema");
    let used = |p: &[(String, String)]| {
        let q = Query::parse(&s, p.iter().map(|(a, b)| (a.as_str(), b.as_str())));
        let each: Vec<usize> = (0..20)
            .filter_map(|i| q.picked(&s, &format!("f{i}")).map(<[String]>::len))
            .collect();
        (each, q.bounds(&s, "a"), q.ignored())
    };
    // 90 values over five fields: 64 are kept.
    let p: Vec<_> = (0..90)
        .map(|i| (format!("f{}", i / 18), format!("v{i}")))
        .collect();
    let (each, _, ignored) = used(&p);
    assert_eq!(each.iter().sum::<usize>(), limits::QUERY_VALUES);
    assert_eq!(ignored, 26);
    // Twenty fields and a range: twelve are kept.
    let mut p: Vec<_> = (0..20).map(|i| (format!("f{i}"), "v".to_owned())).collect();
    p.push(("a.min".into(), "1".into()));
    let (each, a, _) = used(&p);
    assert_eq!((each.len(), a), (limits::QUERY_FIELDS, (None, None)));
    // Past a hundred parameters nothing is read.
    let mut p: Vec<_> = (0..100)
        .map(|i| (format!("x{i}"), "v".to_owned()))
        .collect();
    p.push(("f0".into(), "v".into()));
    assert_eq!(used(&p).0.len(), 0);
    // A cursor of another order is not used in this one.
    let docs: Vec<Doc> = (0..60)
        .map(|i| Doc::new(&format!("k{i:02}")).number("a", i))
        .collect();
    let index = Index::build(s.clone(), &docs).0;
    let next = index
        .search(&Query::parse(&s, [("sort", "a")]))
        .next
        .expect("more");
    let other = index.search(&Query::parse(
        &s,
        [("sort", "-a"), ("after", next.as_str())],
    ));
    assert_eq!(other.hits[0], "k59");
}
