//! Listing search (`[content.search.<kind>]`): browse, filter, sort and
//! page one declared kind's entries at its own path, from an index kept
//! beside the content and changed with each publish.
//!
//! What goes in is decided in one place, [`SearchDecl::doc`]: an entry of
//! the kind that the public site shows, whose status the search finds.
//! Drafts, entries waiting for review, removed and scheduled ones, and
//! statuses not found never go in, so nothing about them can show
//! through results, totals or order. Only public field values go in.

use std::collections::BTreeMap;
use std::sync::Arc;

use wasp_core::suite::config::Config;
use wasp_search::{Doc, Filter, Index, Range, Schema, Sort};

use crate::content::{Entry, FieldDecl, FieldType, Fields, Kind, KindDecl, Manifest};

/// The keys of a `[content.search.<kind>]` table.
const KEYS: [&str; 9] = [
    "aliases", "defaults", "filters", "found", "params", "path", "ranges", "sorts", "template",
];

/// Where a search field's value comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    /// A declared field of the kind, with its type.
    Field(String, FieldType),
    /// The entry's status (a kind with owners).
    Status,
}

/// One declared search, checked against the kind's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchDecl {
    /// The kind it searches.
    pub kind: &'static KindDecl,
    /// Its path, such as `/boats/`.
    pub path: String,
    /// The theme template that shows it.
    pub template: String,
    /// The statuses it finds (a kind with owners).
    found: Vec<String>,
    schema: Schema,
    /// Each filter's source, in the schema's order.
    filters: Vec<(String, Source)>,
    /// Each range's source, in the schema's order.
    ranges: Vec<(String, Source)>,
}

impl SearchDecl {
    /// The schema queries are read against.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// The document `e` puts in this search, or `None` when it stays out:
    /// not of the kind, not live on the public site (`live`), or a status
    /// not found. `Err` says why an entry that should be found can't be:
    /// a value that no longer fits (it stays out, and the reason is shown).
    ///
    /// # Errors
    ///
    /// A range value that isn't a whole number (or a valid date).
    pub fn doc(&self, e: &Entry, live: bool) -> Result<Option<Doc>, String> {
        if e.kind != self.kind.name || !live || e.draft {
            return Ok(None);
        }
        if self.kind.owners && !self.found.contains(&e.status) {
            return Ok(None);
        }
        let value_of = |source: &Source| -> String {
            match source {
                Source::Status => e.status.clone(),
                Source::Field(name, _) => e
                    .fields
                    .iter()
                    .find(|f| f.name == *name)
                    .map(|f| f.value.clone())
                    .unwrap_or_default(),
            }
        };
        let mut d = Doc::new(&e.slug);
        for (name, source) in &self.filters {
            let v = value_of(source);
            if !v.is_empty() {
                d = d.value(name, &v);
            }
        }
        for (name, source) in &self.ranges {
            let v = value_of(source);
            if v.is_empty() {
                continue;
            }
            let n = match source {
                Source::Field(_, FieldType::Date) => days(&v),
                _ => v.parse::<i64>().ok(),
            };
            match n {
                Some(n) => d = d.number(name, n),
                None => return Err(format!("`{name}` is `{v}`, not a whole number")),
            }
        }
        Ok(Some(d))
    }
}

/// `YYYY-MM-DD` as days since 1970-01-01.
fn days(v: &str) -> Option<i64> {
    let mut parts = v.splitn(3, '-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// The searches `[content.search.*]` declares for `fields`' kinds. A bad
/// declaration is refused with its key.
pub fn from_config(config: &Config, fields: &Fields) -> Result<Vec<Arc<SearchDecl>>, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let mut out: Vec<Arc<SearchDecl>> = Vec::new();
    for name in config.keys("content.search") {
        let at = format!("content.search.{name}");
        let Some(Kind::Declared(kind)) = fields.kind(name) else {
            return Err(format!("{at}: `{name}` is not a kind in [content.kind]"));
        };
        if let Some(k) = config.keys(&at).into_iter().find(|k| !KEYS.contains(k)) {
            return Err(format!(
                "unknown key `{at}.{k}`: the keys of a search are {}",
                KEYS.join(", ")
            ));
        }
        let decls = fields.of(Kind::Declared(kind));
        let path: String = config
            .get(&format!("{at}.path"))
            .map_err(e)?
            .ok_or_else(|| format!("{at}.path: a search needs a path, like `/boats/`"))?;
        let path_ok = path.len() >= 3
            && path.len() <= 40
            && path.starts_with('/')
            && path.ends_with('/')
            && !path.contains("//")
            && path[1..path.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/');
        if !path_ok {
            return Err(format!(
                "{at}.path is `{path}`: a path like `/boats/`, lower case letters, digits, `-` and `/`, starting and ending with `/`"
            ));
        }
        if let Some(t) = crate::content::TAKEN_PATHS
            .iter()
            .find(|t| path.starts_with(**t) && **t != "/")
        {
            return Err(format!("{at}.path: `{path}` is under the site's own `{t}`"));
        }
        if let Some(k) = fields.declared().find_map(|k| match k {
            Kind::Declared(d) if d.path == path => Some(d),
            _ => None,
        }) {
            return Err(format!("{at}.path: `{path}` is kind `{}`'s path", k.name));
        }
        if let Some(o) = out.iter().find(|o| o.path == path) {
            return Err(format!(
                "{at}.path: `{path}` is the search of `{}` already",
                o.kind.name
            ));
        }
        let template: String = config
            .get_or(&format!("{at}.template"), format!("search_{name}"))
            .map_err(e)?;
        if template.is_empty()
            || !template
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "{at}.template is `{template}`: a template's name, like `boats`"
            ));
        }
        let found: Vec<String> = config
            .get_or(&format!("{at}.found"), vec!["live".to_owned()])
            .map_err(e)?;
        if kind.owners {
            if found.is_empty() {
                return Err(format!("{at}.found: at least one status"));
            }
            if let Some(s) = found.iter().find(|s| !crate::content::status_public(s)) {
                return Err(format!(
                    "{at}.found: `{s}` is not on the public site (live, pending or sold)"
                ));
            }
        } else if config.contains(&format!("{at}.found")) {
            return Err(format!(
                "{at}.found: `{name}` has no statuses (owners = true)"
            ));
        }
        let field = |list: &str, f: &str| -> Result<Source, String> {
            if f == "status" {
                return if kind.owners {
                    Ok(Source::Status)
                } else {
                    Err(format!("{at}.{list}: `status` needs a kind with owners"))
                };
            }
            let Some(d) = decls.iter().find(|d| d.name == f) else {
                return Err(format!("{at}.{list}: `{f}` is not a field of `{name}`"));
            };
            if d.owner_only {
                return Err(format!(
                    "{at}.{list}: `{f}` is owner-only; search can't use it"
                ));
            }
            Ok(Source::Field(f.to_owned(), d.kind))
        };
        let filter_names: Vec<String> = config
            .get_or(&format!("{at}.filters"), Vec::new())
            .map_err(e)?;
        let range_names: Vec<String> = config
            .get_or(&format!("{at}.ranges"), Vec::new())
            .map_err(e)?;
        let sort_names: Vec<String> = config
            .get_or(&format!("{at}.sorts"), Vec::new())
            .map_err(e)?;
        let mut b = Schema::builder();
        let mut filters = Vec::new();
        for f in &filter_names {
            let source = field("filters", f)?;
            if let Source::Field(_, t) = &source
                && !matches!(
                    t,
                    FieldType::Text
                        | FieldType::Select
                        | FieldType::Bool
                        | FieldType::Number
                        | FieldType::State
                )
            {
                return Err(format!(
                    "{at}.filters: `{f}` is a {} field; a filter is on text, select, bool, number or state",
                    t.as_str()
                ));
            }
            // A value search can't hold would leave its entry out: refuse
            // the declaration instead, so every saved value fits.
            let long = wasp_search::limits::VALUE_CHARS;
            if let Some(d) = decls.iter().find(|d| d.name == *f) {
                if d.kind == FieldType::Text && d.max_len.is_none_or(|m| m > long) {
                    return Err(format!(
                        "{at}.filters: `{f}` is a text filter; give it `max_len` of at most {long}"
                    ));
                }
                if let Some(o) = d.options.iter().find(|o| o.chars().count() > long) {
                    return Err(format!(
                        "{at}.filters: `{f}` has the option `{o}`, longer than {long} characters"
                    ));
                }
            }
            let mut filter = Filter::new(f);
            if let Some(v) = config
                .get::<String>(&format!("{at}.defaults.{f}"))
                .map_err(e)?
            {
                filter = filter.default_value(&v);
            }
            for from in config.keys(&format!("{at}.aliases.{f}")) {
                let to: String = config
                    .get(&format!("{at}.aliases.{f}.{from}"))
                    .map_err(e)?
                    .unwrap_or_default();
                filter = filter.alias(from, &to);
            }
            b = b.filter(filter);
            filters.push((f.to_string(), source));
        }
        for k in config.keys(&format!("{at}.defaults")) {
            if !filter_names.iter().any(|f| f == k) {
                return Err(format!(
                    "{at}.defaults.{k}: `{k}` is not one of the filters"
                ));
            }
        }
        for k in config.keys(&format!("{at}.aliases")) {
            if !filter_names.iter().any(|f| f == k) {
                return Err(format!("{at}.aliases.{k}: `{k}` is not one of the filters"));
            }
        }
        let mut ranges = Vec::new();
        for r in &range_names {
            let source = field("ranges", r)?;
            let decl: Option<&FieldDecl> = decls.iter().find(|d| d.name == *r);
            let range = match decl {
                Some(d) if d.kind == FieldType::Number && d.whole => {
                    Range::new(r).limits(d.min.unwrap_or(i64::MIN), d.max.unwrap_or(i64::MAX))
                }
                Some(d) if d.kind == FieldType::Date => Range::new(r),
                _ => {
                    return Err(format!(
                        "{at}.ranges: `{r}` must be a whole number (`whole = true`) or a date"
                    ));
                }
            };
            b = b.range(range);
            ranges.push((r.to_string(), source));
        }
        for s in &sort_names {
            // `price`, `-price`, or a name for one: `newest=-listed`.
            let (label, on) = s.split_once('=').unwrap_or((s, s));
            let field = on.strip_prefix('-').unwrap_or(on);
            if !range_names.iter().any(|r| r == field) {
                return Err(format!(
                    "{at}.sorts: `{s}`: `{field}` is not one of the ranges"
                ));
            }
            b = b.sort(if on.starts_with('-') {
                Sort::descending(label, field)
            } else {
                Sort::ascending(label, field)
            });
        }
        for p in config.keys(&format!("{at}.params")) {
            let target: String = config
                .get(&format!("{at}.params.{p}"))
                .map_err(e)?
                .unwrap_or_default();
            b = b.param(p, &target);
        }
        let schema = b.build().map_err(|err| format!("{at}: {err}"))?;
        out.push(Arc::new(SearchDecl {
            kind,
            path,
            template,
            found,
            schema,
            filters,
            ranges,
        }));
    }
    Ok(out)
}

/// One search's index, and the entries it had to leave out (by slug, why).
#[derive(Clone, Debug)]
pub struct Listing {
    /// The declaration.
    pub decl: Arc<SearchDecl>,
    /// Its index.
    pub index: Index,
    /// Entries that should be found but can't be, by slug.
    pub refused: Arc<BTreeMap<String, String>>,
}

/// Every declared search's index, from one publish.
#[derive(Clone, Debug, Default)]
pub struct Listings {
    each: Vec<Listing>,
}

impl Listings {
    /// The indexes of `decls` over `manifest`'s entries.
    #[must_use]
    pub fn build(decls: &[Arc<SearchDecl>], manifest: &Manifest) -> Listings {
        let all = manifest.all_any();
        let each = decls
            .iter()
            .map(|decl| {
                let mut refused = BTreeMap::new();
                let mut docs = Vec::new();
                for e in all.iter().filter(|e| e.kind == decl.kind.name) {
                    match decl.doc(e, manifest.live(e)) {
                        Ok(Some(d)) => docs.push(d),
                        Ok(None) => {}
                        Err(why) => {
                            refused.insert(e.slug.clone(), why);
                        }
                    }
                }
                let (index, out) = Index::build(decl.schema.clone(), &docs);
                // The crate lists the first ones; the rest are counted.
                for r in out.listed {
                    refused.insert(r.key().to_owned(), r.why().to_owned());
                }
                Listing {
                    decl: decl.clone(),
                    index,
                    refused: Arc::new(refused),
                }
            })
            .collect();
        Listings { each }
    }

    /// The same indexes with the entries `touched` read again from
    /// `next` (put in, changed or taken out by [`SearchDecl::doc`]).
    #[must_use]
    pub fn change(&self, touched: &[&str], next: &Manifest) -> Listings {
        let mut out = self.clone();
        for l in &mut out.each {
            let mut refused: Option<BTreeMap<String, String>> = None;
            for slug in touched {
                let entry = next.find_any(slug);
                let doc = match &entry {
                    Some(e) => l.decl.doc(e, next.live(e)),
                    None => Ok(None),
                };
                let why = match doc {
                    Ok(Some(d)) => l.index.upsert(&d).err().map(|r| r.why().to_owned()),
                    Ok(None) => {
                        l.index.remove(slug);
                        None
                    }
                    Err(why) => {
                        l.index.remove(slug);
                        Some(why)
                    }
                };
                let had = l.refused.contains_key(*slug);
                if had || why.is_some() {
                    let r = refused.get_or_insert_with(|| (*l.refused).clone());
                    match why {
                        Some(w) => {
                            r.insert((*slug).to_owned(), w);
                        }
                        None => {
                            r.remove(*slug);
                        }
                    }
                }
            }
            if let Some(r) = refused {
                l.refused = Arc::new(r);
            }
        }
        out
    }

    /// The search at `path`.
    #[must_use]
    pub fn at(&self, path: &str) -> Option<&Listing> {
        self.each.iter().find(|l| l.decl.path == path)
    }

    /// Every search.
    pub fn iter(&self) -> impl Iterator<Item = &Listing> {
        self.each.iter()
    }

    /// Whether any index would gain from a rebuild.
    #[must_use]
    pub fn rebuild_due(&self) -> bool {
        self.each.iter().any(|l| l.index.rebuild_due())
    }

    /// The same, each index compacted (off the request path: it reads
    /// only this copy).
    #[must_use]
    pub fn compacted(&self) -> Listings {
        Listings {
            each: self
                .each
                .iter()
                .map(|l| Listing {
                    index: l.index.compacted(),
                    ..l.clone()
                })
                .collect(),
        }
    }

    /// Whether `e` would be refused by a search: why, for the editor.
    #[must_use]
    pub fn refusal(&self, e: &Entry) -> Option<String> {
        self.each.iter().find_map(|l| match l.decl.doc(e, true) {
            Ok(Some(d)) => l.index.check(&d).err().map(|r| r.why().to_owned()),
            Ok(None) => None,
            Err(why) => Some(why),
        })
    }

    /// How many entries all searches hold.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.each.iter().map(|l| l.index.len()).sum()
    }

    /// How many entries all searches had to leave out.
    #[must_use]
    pub fn refused_count(&self) -> usize {
        self.each.iter().map(|l| l.refused.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    use crate::content::{Content, ContentStore, Draft, MemoryStore, Meta, Publish};
    use wasp_search::Query;

    const CONF: &str = r#"
[content.kind.listing]
owners = true
path = "/boat/"

[content.fields.listing.make]
type = "select"
options = ["Mercury", "Yamaha", "Fountain"]

[content.fields.listing.price]
type = "number"
whole = true
min = 500
max = 20000000

[content.fields.listing.hours]
type = "number"
whole = true

[content.fields.listing.title2]
type = "text"

[content.fields.listing.hin]
type = "text"
visible = "owner"

[content.search.listing]
path = "/boats/"
filters = ["make", "status"]
ranges = ["price", "hours"]
sorts = ["price", "-price", "worn=-hours"]
found = ["live", "pending"]

[content.search.listing.defaults]
status = "live"

[content.search.listing.aliases.make]
merc = "mercury"
"#;

    fn fields(text: &str) -> Result<Fields, String> {
        Fields::from_config(&Config::from_text(text).expect("toml"))
    }

    fn kind(f: &Fields) -> Kind {
        f.kind("listing").expect("kind")
    }

    fn draft<'a>(
        k: Kind,
        slug: &'a str,
        status: &str,
        fields: Vec<(String, String)>,
        at: &str,
    ) -> Draft<'a> {
        Draft {
            kind: k,
            slug,
            title: "A boat",
            summary: "",
            body: "x",
            date: "",
            meta: Meta::default(),
            fields,
            publish: Publish {
                status: status.to_owned(),
                owner: "42".to_owned(),
                at: at.to_owned(),
                ..Publish::default()
            },
        }
    }

    fn content(f: &Fields, clock: Arc<AtomicI64>) -> Content {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let m = Manifest::open_with(store, "", false, f.clone()).expect("open");
        Content::new(m).with_clock(move || clock.load(Ordering::Relaxed))
    }

    /// The search holds exactly the entries the public site shows with a
    /// status it finds (worked out here, not by [`SearchDecl::doc`]), a
    /// price range finds exactly those priced in it, and order and totals
    /// equal a fresh build's. How many it holds.
    fn holds_exactly_what_is_found(c: &Content, k: Kind, what: &str) -> usize {
        let v = c.listing_view();
        let l = v.listings.at("/boats/").expect("search");
        let mut want = Vec::new();
        for e in v.manifest.all_any() {
            let public = v.manifest.get(k, &e.slug).is_some();
            let found = public && matches!(e.status.as_str(), "live" | "pending");
            assert_eq!(l.index.contains(&e.slug), found, "{what}: {} {e:?}", e.slug);
            if found {
                want.push(e);
            }
        }
        assert_eq!(l.index.len(), want.len(), "{what}");
        let price = |e: &Entry| {
            e.fields
                .iter()
                .find(|f| f.name == "price")
                .and_then(|f| f.value.parse::<i64>().ok())
        };
        let mut priced: Vec<&str> = want
            .iter()
            .filter(|e| price(e).is_some_and(|p| (100_000..=600_000).contains(&p)))
            .map(|e| e.slug.as_str())
            .collect();
        priced.sort_unstable();
        let q = Query::parse(
            l.decl.schema(),
            [
                ("status", "*"),
                ("price.min", "100000"),
                ("price.max", "600000"),
            ],
        );
        let a = l.index.search(&q);
        assert_eq!(a.total, priced.len() as u64, "{what}: priced total");
        let all = Query::parse(
            l.decl.schema(),
            [
                ("status", "*"),
                ("price.min", "100000"),
                ("price.max", "600000"),
                ("n", "48"),
            ],
        );
        if priced.len() <= 48 {
            let got = l.index.search(&all).hits;
            let mut hits: Vec<&str> = got.iter().map(String::as_str).collect();
            hits.sort_unstable();
            assert_eq!(hits, priced, "{what}: priced");
        }
        let fresh = Listings::build(v.manifest.fields().searches(), &v.manifest);
        let fl = fresh.at("/boats/").expect("search");
        for p in [
            vec![("status", "*"), ("sort", "price"), ("n", "48")],
            vec![("sort", "worn"), ("n", "48")],
            vec![("make", "merc"), ("price.max", "300000"), ("status", "*")],
        ] {
            let q = Query::parse(l.decl.schema(), p.iter().copied());
            assert_eq!(l.index.search(&q), fl.index.search(&q), "{what} {p:?}");
        }
        want.len()
    }

    #[test]
    fn a_search_finds_exactly_the_public_entries_it_declares() {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let clock = Arc::new(AtomicI64::new(1_800_000_000));
        let c = content(&f, clock.clone());
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let statuses = [
            "draft", "review", "live", "live", "pending", "sold", "removed",
        ];
        let mut came_due = 0;
        let mut other = false;
        let mut held = 0;
        let makes = ["Mercury", "Yamaha", "Fountain", ""];
        for step in 0..600 {
            let slug = format!("boat-{}", next(40));
            match next(10) {
                0 => {
                    c.remove(&slug).expect("remove");
                }
                1 | 2 => {
                    // Time moves on: scheduled entries come due, found by
                    // the scheduler's refresh or by the next save.
                    let v = c.listing_view();
                    let waiting = v
                        .manifest
                        .all_any()
                        .iter()
                        .filter(|e| !e.draft && v.manifest.get(k, &e.slug).is_none())
                        .count();
                    clock.fetch_add(3_600 * (1 + next(48) as i64), Ordering::Relaxed);
                    if next(2) == 0 {
                        c.refresh();
                    } else {
                        // A draft saved: a publish of its own.
                        let values = vec![("price".to_owned(), "900".to_owned())];
                        let was = other.then_some("other");
                        c.save(&draft(k, "other", "draft", values, ""), was)
                            .expect("save");
                        other = true;
                    }
                    let v = c.listing_view();
                    let still = v
                        .manifest
                        .all_any()
                        .iter()
                        .filter(|e| !e.draft && v.manifest.get(k, &e.slug).is_none())
                        .count();
                    came_due += waiting - still;
                }
                _ => {
                    let mut values = vec![("hin".to_owned(), "SECRET".to_owned())];
                    let make = makes[next(4) as usize];
                    if !make.is_empty() {
                        values.push(("make".to_owned(), make.to_owned()));
                    }
                    if next(5) > 0 {
                        values.push(("price".to_owned(), (500 + next(900_000)).to_string()));
                    }
                    if next(2) == 0 {
                        values.push(("hours".to_owned(), next(3_000).to_string()));
                    }
                    // Some go live later.
                    let at = if next(6) == 0 {
                        let t = clock.load(Ordering::Relaxed) + 3_600 * (1 + next(72) as i64);
                        format_at(t)
                    } else {
                        String::new()
                    };
                    let status = statuses[next(statuses.len() as u64) as usize];
                    c.save(&draft(k, &slug, status, values, &at), Some(&slug))
                        .expect("save");
                }
            }
            held = held.max(holds_exactly_what_is_found(&c, k, &format!("step {step}")));
        }
        // The walk went where it should.
        assert!(came_due >= 10, "only {came_due} came due");
        assert!(held >= 10, "at most {held} held");
        // Owner-only values never reach the index.
        let v = c.listing_view();
        let l = v.listings.at("/boats/").expect("search");
        assert!(l.decl.schema().sort_names().all(|s| !s.contains("hin")));
    }

    /// `YYYY-MM-DDTHH:MM` for seconds since 1970.
    fn format_at(t: i64) -> String {
        let (d, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
        let mut y = 1970;
        let mut left = d;
        loop {
            let len = if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                366
            } else {
                365
            };
            if left < len {
                break;
            }
            left -= len;
            y += 1;
        }
        let mut m = 1;
        loop {
            let len = days(&format!("{y}-{:02}-01", m % 12 + 1)).unwrap_or(0)
                - days(&format!("{y}-{m:02}-01")).unwrap_or(0);
            let len = if m == 12 { 31 } else { len };
            if left < len {
                break;
            }
            left -= len;
            m += 1;
        }
        format!(
            "{y}-{m:02}-{:02}T{:02}:{:02}",
            left + 1,
            secs / 3_600,
            secs % 3_600 / 60
        )
    }

    /// 4,200 live boats priced 1,000 up, `boat-0000` to `boat-4199`.
    fn many(f: &Fields) -> Manifest {
        let k = kind(f);
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open_with(store, "", false, f.clone()).expect("open");
        for i in 0..4_200 {
            let slug = format!("boat-{i:04}");
            m.save(&draft(k, &slug, "live", priced(1_000 + i), ""))
                .expect("save");
        }
        m
    }

    fn priced(p: i64) -> Vec<(String, String)> {
        vec![
            ("make".to_owned(), "Mercury".to_owned()),
            ("price".to_owned(), p.to_string()),
        ]
    }

    /// Removes a quarter: the publish that crosses it starts a rebuild,
    /// held before it hands its result over.
    fn start_a_held_rebuild(c: &Content) {
        c.hold_rebuilds(true);
        for i in 0..1_060 {
            c.remove(&format!("boat-{i:04}")).expect("remove");
        }
        assert_eq!(c.rebuild_state(), (true, false), "a rebuild runs, held");
    }

    /// The slugs priced exactly `p`.
    fn priced_at(c: &Content, p: &str) -> Vec<String> {
        let v = c.listing_view();
        let l = v.listings.at("/boats/").expect("search");
        let q = Query::parse(l.decl.schema(), [("price.min", p), ("price.max", p)]);
        l.index.search(&q).hits
    }

    fn wait_for(c: &Content, state: (bool, bool)) {
        let t = std::time::Instant::now();
        while c.rebuild_state() != state {
            assert!(
                t.elapsed() < std::time::Duration::from_secs(30),
                "rebuild stuck"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn an_entry_hidden_while_a_rebuild_runs_is_never_found_again() {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let c = Content::new(many(&f));
        start_a_held_rebuild(&c);
        let target = "boat-4100";
        let found = |c: &Content| priced_at(c, "5100");
        assert_eq!(found(&c), [target]);
        // Hidden while the rebuild holds a copy that still has it.
        c.save(&draft(k, target, "review", priced(5_100), ""), Some(target))
            .expect("hide");
        assert!(found(&c).is_empty(), "gone when the save returns");
        c.hold_rebuilds(false);
        wait_for(&c, (false, true));
        assert!(found(&c).is_empty(), "still gone while the result waits");
        // The next publish swaps the rebuilt index in, replaying the hide.
        c.remove("boat-4199").expect("remove");
        assert_eq!(c.rebuild_state(), (false, false), "swapped in");
        assert!(found(&c).is_empty(), "never back after the swap");
        let v = c.listing_view();
        let l = v.listings.at("/boats/").expect("search");
        assert!(!l.index.rebuild_due());
        assert_eq!(l.index.len(), 4_200 - 1_060 - 2);
    }

    #[test]
    fn a_rebuild_begun_before_a_publish_panicked_is_dropped() {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let trip = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fails = trip.clone();
        let c = Content::new(many(&f)).on_publish(move |_, _| {
            let now = fails.swap(false, Ordering::SeqCst);
            assert!(!now, "this publish fails part way");
        });
        start_a_held_rebuild(&c);
        // Hidden by a publish that panics after the rebuild's copy was
        // taken: the next publish is whole and hides it.
        trip.store(true, Ordering::SeqCst);
        let hide = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.save(
                &draft(k, "boat-4100", "review", priced(5_100), ""),
                Some("boat-4100"),
            )
        }));
        assert!(hide.is_err(), "the publish panicked");
        c.save(
            &draft(k, "boat-4101", "live", priced(9_999), ""),
            Some("boat-4101"),
        )
        .expect("save");
        assert!(priced_at(&c, "5100").is_empty());
        // The rebuild's copy still has it: its result is let go.
        c.hold_rebuilds(false);
        wait_for(&c, (false, false));
        c.remove("boat-4199").expect("remove");
        assert!(priced_at(&c, "5100").is_empty(), "never back");
        assert_eq!(priced_at(&c, "9999"), ["boat-4101"]);
    }

    #[test]
    fn an_entry_saved_before_the_rules_changed_is_left_out_and_listed() {
        // `hours` was a decimal when the entries were saved; now search
        // needs it whole.
        let before = fields(
            &CONF
                .replace(
                    "[content.fields.listing.hours]\ntype = \"number\"\nwhole = true\n",
                    "[content.fields.listing.hours]\ntype = \"number\"\n",
                )
                .split("[content.search.listing]")
                .next()
                .unwrap_or("")
                .to_owned(),
        )
        .expect("fields");
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open_with(store.clone(), "", false, before.clone()).expect("open");
        let k = kind(&before);
        let hours = |h: &str| vec![("hours".to_owned(), h.to_owned())];
        m.save(&draft(k, "worn", "live", hours("1200.5"), ""))
            .expect("save");
        m.save(&draft(k, "fine", "live", hours("80"), ""))
            .expect("save");
        m.save(&draft(k, "hidden", "review", hours("3.5"), ""))
            .expect("save");
        let now = fields(CONF).expect("fields");
        let m = Manifest::open_with(store, "", false, now.clone()).expect("open");
        let l = Listings::build(now.searches(), &m);
        let one = l.at("/boats/").expect("search");
        assert!(one.index.contains("fine") && !one.index.contains("worn"));
        // Listed with why; a hidden entry is never looked at.
        assert_eq!(
            one.refused.iter().collect::<Vec<_>>(),
            [(
                &"worn".to_owned(),
                &"`hours` is `1200.5`, not a whole number".to_owned()
            )]
        );
        let worn = m.find_any("worn").expect("worn");
        assert!(l.refusal(&worn).is_some_and(|w| w.contains("hours")));
        // Fixed by its seller: out of the list, into search.
        let c = Content::new(m);
        let k = kind(&now);
        c.save(&draft(k, "worn", "live", hours("1200"), ""), Some("worn"))
            .expect("save");
        let v = c.listing_view();
        let one = v.listings.at("/boats/").expect("search");
        assert!(one.index.contains("worn") && one.refused.is_empty());
    }

    #[test]
    fn search_declarations_are_checked() {
        let base = CONF
            .split("[content.search.listing]")
            .next()
            .unwrap_or("")
            .to_owned();
        for (search, says) in [
            ("path = \"/boats/\"\nfilters = [\"hin\"]\n", "owner-only"),
            ("path = \"/boats/\"\nfilters = [\"nope\"]\n", "not a field"),
            ("path = \"/boats/\"\nranges = [\"make\"]\n", "whole number"),
            (
                "path = \"/boats/\"\nranges = [\"price\"]\nsorts = [\"-hours\"]\n",
                "not one of the ranges",
            ),
            ("path = \"/boat/\"\n", "kind `listing`'s path"),
            ("path = \"/admin/x/\"\n", "site's own"),
            (
                "path = \"/boats/\"\nfound = [\"review\"]\n",
                "not on the public site",
            ),
            ("path = \"/boats/\"\ncolour = 1\n", "unknown key"),
            ("path = \"/boats/\"\nfilters = [\"title2\"]\n", "max_len"),
            ("filters = [\"make\"]\n", "needs a path"),
            (
                "path = \"/boats/\"\n[content.search.listing.defaults]\nprice = \"1\"\n",
                "not one of the filters",
            ),
        ] {
            let text = format!("{base}[content.search.listing]\n{search}");
            let e = fields(&text).expect_err(says);
            assert!(e.contains(says), "{says}: {e}");
        }
        let e = fields("[content.search.nothing]\npath = \"/x/\"\n").expect_err("no kind");
        assert!(e.contains("not a kind"), "{e}");
        assert!(fields(CONF).is_ok());
    }

    #[test]
    fn days_count_from_1970() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(days("2000-03-01"), Some(11_017));
        assert_eq!(days("1969-12-31"), Some(-1));
        assert_eq!(days("2026-13-01"), None);
        assert_eq!(days("soon"), None);
        assert_eq!(format_at(0), "1970-01-01T00:00");
        assert_eq!(format_at(1_800_000_000), "2027-01-15T08:00");
    }
}
