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
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use wasp_core::suite::config::Config;
use wasp_search::{Doc, Filter, Index, Query, Range, Schema, Sort};

use crate::content::{Entry, FieldDecl, FieldType, Fields, Kind, KindDecl, ListingView, Manifest};
use crate::theme::{Bound, Choice, LeftOut, ListingsView, Picked, SortLink};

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

/// First parts of a path the site answers itself, beyond
/// [`TAKEN_PATHS`](crate::content::TAKEN_PATHS): a search can't start with
/// one.
const SITE_OWN: [&str; 19] = [
    "about", "assets", "contact", "forgot", "health", "healthz", "home", "me", "media", "push",
    "ready", "register", "reset", "sign-in", "sign-out", "static", "theme", "wpush", "ws",
];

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
        let first = path[1..].split('/').next().unwrap_or("");
        if SITE_OWN.contains(&first) {
            return Err(format!(
                "{at}.path: `{path}` starts with `/{first}`, which the site answers itself"
            ));
        }
        if let Some(k) = fields.declared().find_map(|k| match k {
            Kind::Declared(d) if path.starts_with(d.path.as_str()) => Some(d),
            _ => None,
        }) {
            return Err(format!(
                "{at}.path: `{path}` is kind `{}`'s path or under it, where its entries are",
                k.name
            ));
        }
        if let Some(o) = out.iter().find(|o| o.path == path) {
            return Err(format!(
                "{at}.path: `{path}` is the search of `{}` already",
                o.kind.name
            ));
        }
        let template: String = config
            .get_or(&format!("{at}.template"), "listings".to_owned())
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
            // Only a filter or a range bound gets a name of the site's own:
            // the page's own links write `sort`, `after`, `n` and `q`.
            let bound = target.rsplit_once('.').filter(|(r, end)| {
                matches!(*end, "min" | "max") && range_names.iter().any(|n| n == r)
            });
            if !filter_names.contains(&target) && bound.is_none() {
                return Err(format!(
                    "{at}.params.{p}: `{target}` is not a filter or a range's `.min` or `.max`"
                ));
            }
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
        if decls.is_empty() {
            return Listings::default();
        }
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

    /// The first `n` slugs the searches had to leave out, comma
    /// separated (empty when none).
    #[must_use]
    pub fn refused_first(&self, n: usize) -> String {
        self.each
            .iter()
            .flat_map(|l| l.refused.keys())
            .take(n)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// How many entries all searches had to leave out.
    #[must_use]
    pub fn refused_count(&self) -> usize {
        self.each.iter().map(|l| l.refused.len()).sum()
    }
}

/// How long one listing search may run before it answers "busy".
pub(crate) const BUDGET: Duration = Duration::from_millis(50);
/// The same with a single connection worker, which a search holds while it
/// runs: kept short, since nothing else on the site is answered meanwhile.
pub(crate) const ONE_WORKER_BUDGET: Duration = Duration::from_millis(10);
/// Listing searches per address per minute unless
/// `site.listing_searches_per_minute` says otherwise.
pub(crate) const PER_MINUTE: u32 = 120;
/// The fewest `site.listing_searches_per_minute` may be.
pub(crate) const PER_MINUTE_LEAST: u32 = 10;
/// The most `site.listing_searches_per_minute` may be.
pub(crate) const PER_MINUTE_MOST: u32 = 100_000;

/// The longest query a listing search reads, in bytes; a longer one is
/// answered `414` before anything is read from it.
pub(crate) const QUERY_BYTES: usize = 4_096;

/// The most the sort links of one page repeat of the query, in bytes.
const SORT_LINKS_BYTES: usize = 16_384;

/// What every listing search shares: the per-address limit and the lanes
/// that hold how many search at once. A search runs on the connection
/// worker that read its request, so the lanes are counted in workers (see
/// [`searchers`]), shared by every site of the process, and a search that
/// finds none free answers "busy" at once: the other workers stay free for
/// saves, sign-ins and every other page. A connection stays on the worker
/// it was given, though, so a request on a connection whose worker is
/// searching waits for the searches ahead of it there, each up to its
/// budget.
#[derive(Debug)]
pub(crate) struct Searching {
    limiter: crate::site_search::Limiter,
    per_minute: u32,
    lanes: Arc<Lanes>,
    budget: Duration,
    /// The folder the site lives under (`/blog`), or empty.
    base: String,
}

/// How many listing searches may run at once with `workers` connection
/// workers: half of them, so at least one never searches (a request on a
/// searching worker's own connections still waits for the searches ahead
/// of it). With one worker
/// there is nothing to keep free: one search runs at a time, within
/// [`ONE_WORKER_BUDGET`], and the site's other pages wait for it.
#[must_use]
pub(crate) fn searchers(workers: u16) -> usize {
    usize::from(workers / 2).max(1)
}

#[derive(Debug)]
struct Lanes {
    busy: AtomicUsize,
    most: usize,
}

/// A lane held; given back when dropped.
struct Lane<'a>(&'a Lanes);

impl Drop for Lane<'_> {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Lanes {
    fn new(most: usize) -> Lanes {
        Lanes {
            busy: AtomicUsize::new(0),
            most: most.max(1),
        }
    }

    /// A free lane, or `None` at once when every one is taken.
    fn enter(&self) -> Option<Lane<'_>> {
        // Taken first and given back when it was the one too many: a
        // search that loses the race answers "busy", never one over.
        if self.busy.fetch_add(1, Ordering::AcqRel) < self.most {
            Some(Lane(self))
        } else {
            self.busy.fetch_sub(1, Ordering::AcqRel);
            None
        }
    }
}

/// The lanes every site of this process shares: the workers are the
/// process's, not one site's. Sized by the first site made.
fn process_lanes(workers: u16) -> Arc<Lanes> {
    LANES
        .get_or_init(|| Arc::new(Lanes::new(searchers(workers))))
        .clone()
}

static LANES: std::sync::OnceLock<Arc<Lanes>> = std::sync::OnceLock::new();

/// Lets `n` searches run at once in this process, in place of half the
/// workers, when called before the first site is made: for a measurement
/// that compares with the limit off. `false` once the lanes are set.
#[doc(hidden)]
pub fn measure_with_search_lanes(n: usize) -> bool {
    LANES.set(Arc::new(Lanes::new(n))).is_ok()
}

/// Nanoseconds every search spends on the CPU before it reads the index,
/// within its budget: 0 but in a measurement.
static SEARCH_COST: AtomicU64 = AtomicU64::new(0);

/// Makes every search of this process spend `cost` on the CPU first (at
/// most its budget), as a slow search does: for a measurement of what
/// searches near the budget do to the other requests.
#[doc(hidden)]
pub fn measure_with_search_cost(cost: Duration) {
    SEARCH_COST.store(
        u64::try_from(cost.as_nanos()).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
}

/// One listing search's reply: its status, the page view, and how long
/// to wait before trying again (a `503` or `429`).
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) view: ListingsView,
    pub(crate) retry: Option<Duration>,
}

impl Searching {
    /// `per_minute` searches per address; at most [`searchers`] of the
    /// process's `workers` connection workers search at once.
    pub(crate) fn new(per_minute: u32, workers: u16) -> Searching {
        Searching {
            limiter: crate::site_search::Limiter::default(),
            per_minute,
            lanes: process_lanes(workers),
            budget: if workers <= 1 {
                ONE_WORKER_BUDGET
            } else {
                BUDGET
            },
            base: String::new(),
        }
    }

    /// The same, its links under `base`.
    pub(crate) fn under(mut self, base: &str) -> Searching {
        self.base = base.trim_end_matches('/').to_owned();
        self
    }

    /// With `lanes` lanes and a time budget of `budget` (tests).
    #[cfg(test)]
    pub(crate) fn with(per_minute: u32, lanes: usize, budget: Duration) -> Searching {
        Searching {
            limiter: crate::site_search::Limiter::default(),
            per_minute,
            lanes: Arc::new(Lanes::new(lanes)),
            budget,
            base: String::new(),
        }
    }

    /// The search at `path` in `view` for the raw query `query`, from
    /// `client`, counted by [`address_key`](crate::site::address_key) as
    /// every other limit of the site is (an IPv6 address by its /64). A search that can't run now says so (`busy`, `503`), never
    /// with an empty page that would read as "nothing found".
    pub(crate) fn search(
        &self,
        view: &ListingView,
        path: &str,
        query: Option<&str>,
        client: Option<std::net::IpAddr>,
    ) -> Option<Reply> {
        let listing = view.listings.at(path)?;
        let schema = listing.decl.schema();
        // Served without its trailing `/`, as every route is.
        let url = format!("{}{}", self.base, path.trim_end_matches('/'));
        let mut page = ListingsView {
            path: url.clone(),
            ..ListingsView::default()
        };
        // The address's limit first: nothing is read or built for a search
        // it refuses.
        if let Some(c) = client.map(crate::site::address_key)
            && let Err(wait) = self.limiter.admit_up_to(c, Instant::now(), self.per_minute)
        {
            crate::save_stats::LISTING_LIMITED.fetch_add(1, Ordering::Relaxed);
            page.state = "limited".to_owned();
            page.limited = true;
            return Some(Reply {
                status: 429,
                view: page,
                retry: Some(wait.max(Duration::from_secs(1))),
            });
        }
        let query = query.unwrap_or("");
        if query.len() > QUERY_BYTES {
            page.state = "too_long".to_owned();
            return Some(Reply {
                status: 414,
                view: page,
                retry: None,
            });
        }
        let pairs = decode_pairs(query);
        let q = Query::parse(schema, pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        // What a link that keeps this search repeats: only what it used.
        let kept: Vec<&(String, String)> = q.used().iter().filter_map(|&i| pairs.get(i)).collect();
        describe(&mut page, listing, &q, &url, &kept);
        let busy = |mut page: ListingsView| {
            page.state = "busy".to_owned();
            page.busy = true;
            Some(Reply {
                status: 503,
                view: page,
                retry: Some(Duration::from_secs(1)),
            })
        };
        let Some(_lane) = self.lanes.enter() else {
            crate::save_stats::LISTING_LANE_FULL.fetch_add(1, Ordering::Relaxed);
            return busy(page);
        };
        let began = Instant::now();
        let until = began + self.budget;
        let cost = SEARCH_COST.load(Ordering::Relaxed);
        if cost > 0 {
            let spent = began + Duration::from_nanos(cost);
            while Instant::now() < spent.min(until) {
                std::hint::spin_loop();
            }
        }
        let answer = listing
            .index
            .search_within(&q, &mut || Instant::now() < until);
        let Ok(answer) = answer else {
            crate::save_stats::LISTING_TOO_MUCH.fetch_add(1, Ordering::Relaxed);
            return busy(page);
        };
        crate::save_stats::LISTING_SEARCH.add(began.elapsed());
        let hits: Vec<Arc<Entry>> = answer
            .hits
            .iter()
            .filter_map(|slug| {
                let e = view.manifest.find(slug);
                if e.is_none() {
                    crate::save_stats::LISTING_MISSING.fetch_add(1, Ordering::Relaxed);
                }
                e
            })
            .collect();
        page.hits = Arc::new(hits);
        page.total = i64::try_from(answer.total).unwrap_or(i64::MAX);
        page.next = answer.next.map_or_else(String::new, |cursor| {
            let mut next = format!("{url}?");
            // `after` has no other name (see `from_config`).
            for (k, v) in kept.iter().filter(|(k, _)| k != "after") {
                next.push_str(&encode(k));
                next.push('=');
                next.push_str(&encode(v));
                next.push('&');
            }
            next.push_str("after=");
            next.push_str(&encode(&cursor));
            next
        });
        page.left_out = Arc::new(
            answer
                .left_out
                .into_iter()
                .map(|(field, n)| {
                    Arc::new(LeftOut {
                        field,
                        count: i64::try_from(n).unwrap_or(i64::MAX),
                    })
                })
                .collect(),
        );
        Some(Reply {
            status: 200,
            view: page,
            retry: None,
        })
    }
}

/// What was asked, for the page to show: the sort, the filters picked and
/// the ranges read.
fn describe(
    page: &mut ListingsView,
    listing: &Listing,
    q: &Query,
    url: &str,
    pairs: &[&(String, String)],
) {
    let schema = listing.decl.schema();
    let sort = q.sort_name(schema).unwrap_or("").to_owned();
    // A sort link keeps what was asked, apart from the sort and the page.
    let mut kept = String::new();
    for (k, v) in pairs.iter().filter(|(k, _)| k != "sort" && k != "after") {
        kept.push_str(&encode(k));
        kept.push('=');
        kept.push_str(&encode(v));
        kept.push('&');
    }
    // Each sort link repeats it: past SORT_LINKS_BYTES in all, they carry
    // the sort alone, so a page never grows with the query many times over.
    if kept.len().saturating_mul(schema.sort_names().count()) > SORT_LINKS_BYTES {
        kept.clear();
    }
    page.sorts = Arc::new(
        schema
            .sort_names()
            .enumerate()
            .map(|(i, s)| {
                Arc::new(SortLink {
                    value: s.to_owned(),
                    selected: s == sort || (sort.is_empty() && i == 0),
                    url: format!("{url}?{kept}sort={}", encode(s)),
                })
            })
            .collect(),
    );
    page.no_words = !q.text().is_empty();
    page.sort = sort;
    page.picked = Arc::new(
        listing
            .decl
            .filters
            .iter()
            .filter_map(|(f, _)| {
                let values = q.picked(schema, f)?;
                Some(Arc::new(Picked {
                    field: f.clone(),
                    any: values.is_empty(),
                    values: Arc::new(
                        values
                            .iter()
                            .map(|v| {
                                Arc::new(Choice {
                                    value: v.clone(),
                                    selected: true,
                                })
                            })
                            .collect(),
                    ),
                }))
            })
            .collect(),
    );
    let shown = |n: Option<i64>| match n {
        Some(i64::MIN | i64::MAX) | None => String::new(),
        Some(n) => n.to_string(),
    };
    page.bounds = Arc::new(
        listing
            .decl
            .ranges
            .iter()
            .filter_map(|(r, _)| match q.bounds(schema, r) {
                (None, None) => None,
                (lo, hi) => Some(Arc::new(Bound {
                    field: r.clone(),
                    min: shown(lo),
                    max: shown(hi),
                })),
            })
            .collect(),
    );
}

/// The name/value pairs of a URL query (`+` for a space, `%XX` escapes);
/// a pair that isn't UTF-8 once decoded is left out.
fn decode_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .take(wasp_search::limits::QUERY_PARAMS + 1)
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((decode(k)?, decode(v)?))
        })
        .collect()
}

fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (
                    b.get(i + 1).and_then(|c| hex(*c)),
                    b.get(i + 2).and_then(|c| hex(*c)),
                ) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// `s` written for a URL query: letters, digits and `-._~` as they are,
/// the rest as `%XX`.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
    fn a_rebuild_that_fails_is_counted_and_tried_again_only_later() {
        let f = fields(CONF).expect("fields");
        let c = Content::new(many(&f));
        let before = crate::save_stats::LISTING_REBUILD_FAILED.load(Ordering::Relaxed);
        c.fail_next_rebuild();
        for i in 0..1_060 {
            c.remove(&format!("boat-{i:04}")).expect("remove");
        }
        wait_for(&c, (false, false));
        assert!(crate::save_stats::LISTING_REBUILD_FAILED.load(Ordering::Relaxed) > before);
        // Still due, but not at every publish: none starts for a while.
        for i in 1_060..1_100 {
            c.remove(&format!("boat-{i:04}")).expect("remove");
            assert_eq!(c.rebuild_state(), (false, false));
        }
        // Search goes on from the indexes as they were.
        assert_eq!(priced_at(&c, "5100"), ["boat-4100"]);
        let v = c.listing_view();
        assert!(v.listings.rebuild_due());
        // Once the wait is over, the next publish starts one.
        c.retry_rebuild_now();
        c.remove("boat-1100").expect("remove");
        wait_for(&c, (false, true));
        c.remove("boat-1101").expect("remove");
        assert_eq!(c.rebuild_state(), (false, false));
        assert!(!c.listing_view().listings.rebuild_due());
        assert_eq!(priced_at(&c, "5100"), ["boat-4100"]);
    }

    #[test]
    fn a_publish_that_fails_while_swapping_a_rebuild_in_loses_nothing() {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let trip = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fails = trip.clone();
        let c = Content::new(many(&f)).on_publish(move |_, _| {
            let now = fails.swap(false, Ordering::SeqCst);
            assert!(!now, "this publish fails part way");
        });
        start_a_held_rebuild(&c);
        c.save(
            &draft(k, "boat-4100", "review", priced(5_100), ""),
            Some("boat-4100"),
        )
        .expect("hide");
        c.hold_rebuilds(false);
        wait_for(&c, (false, true));
        // The publish that would swap the result in fails after replaying.
        trip.store(true, Ordering::SeqCst);
        let moved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.save(
                &draft(k, "boat-4101", "live", priced(9_999), ""),
                Some("boat-4101"),
            )
        }));
        assert!(moved.is_err(), "the publish panicked");
        c.remove("boat-4199").expect("remove");
        assert!(priced_at(&c, "5100").is_empty(), "the hide kept");
        assert_eq!(priced_at(&c, "9999"), ["boat-4101"], "the failed save kept");
        assert!(priced_at(&c, "5199").is_empty(), "the remove kept");
    }

    #[test]
    fn a_slug_deleted_and_made_again_or_renamed_during_a_rebuild_is_right_after() {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let c = Content::new(many(&f));
        start_a_held_rebuild(&c);
        // Deleted, then a new entry under the same slug, another price.
        c.remove("boat-4100").expect("remove");
        c.save(&draft(k, "boat-4100", "live", priced(7_777), ""), None)
            .expect("again");
        // Renamed: the old slug gone, the new one found.
        c.save(
            &draft(k, "renamed", "live", priced(8_888), ""),
            Some("boat-4101"),
        )
        .expect("rename");
        let check = |c: &Content, when: &str| {
            assert!(priced_at(c, "5100").is_empty(), "{when}");
            assert_eq!(priced_at(c, "7777"), ["boat-4100"], "{when}");
            assert!(priced_at(c, "5101").is_empty(), "{when}");
            assert_eq!(priced_at(c, "8888"), ["renamed"], "{when}");
            let v = c.listing_view();
            let l = v.listings.at("/boats/").expect("s");
            assert!(!l.index.contains("boat-4101"), "{when}");
        };
        check(&c, "while it runs");
        c.hold_rebuilds(false);
        wait_for(&c, (false, true));
        c.remove("boat-4199").expect("remove");
        assert_eq!(c.rebuild_state(), (false, false));
        check(&c, "after the swap");
    }

    #[test]
    fn an_entry_saved_before_the_rules_changed_is_left_out_and_listed() {
        // `hours` was a decimal when the entries were saved; now search
        // needs it whole.
        let text = CONF
            .replace(
                "[content.fields.listing.hours]\ntype = \"number\"\nwhole = true\n",
                "[content.fields.listing.hours]\ntype = \"number\"\n",
            )
            .split("[content.search.listing]")
            .next()
            .unwrap_or("")
            .to_owned();
        let before = fields(&text).expect("fields");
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

    /// A content of `n` live boats, `boat-0000` up, priced 1,000 up.
    fn boats(n: i64) -> (Fields, Content) {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open_with(store, "", false, f.clone()).expect("open");
        for i in 0..n {
            let slug = format!("boat-{i:04}");
            m.save(&draft(k, &slug, "live", priced(1_000 + i), ""))
                .expect("save");
        }
        (f, Content::new(m))
    }

    fn ask(s: &Searching, c: &Content, query: &str) -> Reply {
        s.search(&c.listing_view(), "/boats/", Some(query), None)
            .expect("a search")
    }

    fn slugs(r: &Reply) -> Vec<String> {
        r.view.hits.iter().map(|e| e.slug.clone()).collect()
    }

    #[test]
    fn a_search_pages_by_its_next_address_to_the_end() {
        let (_, c) = boats(30);
        let s = Searching::with(1_000, 2, Duration::from_secs(5));
        let first = ask(&s, &c, "sort=-price&n=7&make=merc&price.min=1005");
        assert_eq!(first.status, 200);
        assert_eq!(first.view.total, 25);
        assert_eq!(first.view.sort, "-price");
        assert!(
            first
                .view
                .sorts
                .iter()
                .any(|c| c.value == "-price" && c.selected)
        );
        assert_eq!(first.view.picked[0].field, "make");
        assert_eq!(first.view.picked[0].values[0].value, "mercury");
        assert_eq!(first.view.bounds[0].min, "1005");
        let mut all = slugs(&first);
        let mut next = first.view.next.clone();
        while !next.is_empty() {
            let (path, query) = next.split_once('?').expect("a query");
            assert_eq!(path, "/boats");
            let r = ask(&s, &c, query);
            assert_eq!(r.status, 200);
            all.extend(slugs(&r));
            next = r.view.next.clone();
        }
        let want: Vec<String> = (5..30).rev().map(|i| format!("boat-{i:04}")).collect();
        assert_eq!(all, want);
        // Asked for nothing: the first sort, no filter shown.
        let plain = ask(&s, &c, "");
        assert!(plain.view.sorts[0].selected && plain.view.picked.is_empty());
        assert_eq!(plain.view.total, 30);
    }

    #[test]
    fn a_cursor_carries_on_across_a_save_without_repeats() {
        let (f, c) = boats(20);
        let k = kind(&f);
        let s = Searching::with(1_000, 2, Duration::from_secs(5));
        let first = ask(&s, &c, "sort=price&n=5");
        assert_eq!(slugs(&first)[0], "boat-0000");
        // Seen ones and an unseen one move; the unseen one stays ahead.
        c.save(
            &draft(k, "boat-0001", "live", priced(50_000), ""),
            Some("boat-0001"),
        )
        .expect("save");
        c.save(
            &draft(k, "boat-0012", "live", priced(1_002), ""),
            Some("boat-0012"),
        )
        .expect("save");
        let (_, query) = first.view.next.split_once('?').expect("next");
        let second = ask(&s, &c, query);
        let got = slugs(&second);
        assert!(got.iter().all(|g| !slugs(&first).contains(g)), "{got:?}");
        assert_eq!(got[0], "boat-0005");
    }

    #[test]
    fn a_change_is_in_search_when_its_save_returns_under_load() {
        let (f, c) = boats(200);
        let k = kind(&f);
        let s = Searching::with(1_000_000, 4, Duration::from_secs(5));
        std::thread::scope(|scope| {
            for t in 0..4i64 {
                let (c, s) = (&c, &s);
                scope.spawn(move || {
                    // Each thread owns its own boats: 50 of them.
                    for round in 0..60i64 {
                        let i = t * 50 + (round * 7) % 50;
                        let slug = format!("boat-{i:04}");
                        let hide = round % 3 == 0;
                        let price = 100_000 + t * 10_000 + round;
                        let status = if hide { "review" } else { "live" };
                        c.save(&draft(k, &slug, status, priced(price), ""), Some(&slug))
                            .expect("save");
                        let r = ask(s, c, &format!("price.min={price}&price.max={price}"));
                        assert_eq!(r.status, 200);
                        let found = slugs(&r).contains(&slug);
                        assert_eq!(found, !hide, "{slug} round {round}");
                        if hide {
                            // Not held at all: every status asked.
                            let any = format!("status=*&price.min={price}&price.max={price}");
                            assert!(slugs(&ask(s, c, &any)).is_empty(), "{slug}");
                        }
                    }
                });
            }
        });
        let v = c.listing_view();
        let fresh = Listings::build(v.manifest.fields().searches(), &v.manifest);
        let q = Query::parse(fresh.at("/boats/").expect("s").decl.schema(), [("n", "48")]);
        let live = v.listings.at("/boats/").expect("s");
        assert_eq!(
            live.index.search(&q),
            fresh.at("/boats/").expect("s").index.search(&q)
        );
        assert_eq!(
            live.index.len(),
            fresh.at("/boats/").expect("s").index.len()
        );
    }

    #[test]
    fn a_search_out_of_time_or_lanes_says_busy_never_nothing_found() {
        let (_, c) = boats(10);
        let before = crate::save_stats::LISTING_TOO_MUCH.load(Ordering::Relaxed);
        let s = Searching::with(1_000, 2, Duration::ZERO);
        let r = ask(&s, &c, "make=merc");
        assert_eq!((r.status, r.retry), (503, Some(Duration::from_secs(1))));
        assert!(r.view.busy && r.view.state == "busy" && r.view.hits.is_empty());
        assert!(crate::save_stats::LISTING_TOO_MUCH.load(Ordering::Relaxed) > before);
        // Every lane taken: busy at once, counted apart.
        let s = Searching::with(1_000, 1, Duration::from_secs(5));
        let held = s.lanes.enter().expect("a lane");
        let before = crate::save_stats::LISTING_LANE_FULL.load(Ordering::Relaxed);
        let t = Instant::now();
        let r = ask(&s, &c, "");
        assert!(
            t.elapsed() < Duration::from_millis(20),
            "busy at once, no wait"
        );
        assert!(r.status == 503 && r.view.busy);
        assert!(crate::save_stats::LISTING_LANE_FULL.load(Ordering::Relaxed) > before);
        drop(held);
        assert_eq!(ask(&s, &c, "").status, 200);
    }

    /// The places are the process's: a second site, made with another
    /// worker count, shares the first one's, so two sites together never
    /// search on more workers than one may.
    #[test]
    fn every_site_of_the_process_shares_the_search_places() {
        let one = Searching::new(1_000, 8);
        let two = Searching::new(500, 64);
        assert!(
            Arc::ptr_eq(&one.lanes, &two.lanes),
            "one set for the process"
        );
        assert_eq!(one.lanes.most, two.lanes.most);
    }

    /// A query too long to read is answered `414` before anything is made
    /// from it, and a sort link repeats only what the search used.
    #[test]
    fn a_page_never_repeats_more_of_the_query_than_the_search_used() {
        let (_, c) = boats(3);
        let s = Searching::with(1_000, 2, Duration::from_secs(5));
        let long = format!("make=merc&junk={}", "%22".repeat(QUERY_BYTES / 3 + 1));
        let r = ask(&s, &c, &long);
        assert_eq!(r.status, 414);
        assert!(r.view.sorts.is_empty() && r.view.state == "too_long");
        let junk = format!("make=merc&junk={}", "%22".repeat(1_000));
        let r = ask(&s, &c, &junk);
        assert_eq!(r.status, 200);
        for link in r.view.sorts.iter() {
            assert!(!link.url.contains("junk"), "{}", link.url);
            assert!(link.url.contains("make=merc"), "{}", link.url);
            assert!(link.url.len() < 200, "{}", link.url);
        }
    }

    /// A refused search builds nothing from what was asked.
    #[test]
    fn a_limited_search_builds_no_links() {
        let (_, c) = boats(3);
        let s = Searching::with(10, 2, Duration::from_secs(5));
        let me = Some(std::net::IpAddr::from([192, 0, 2, 70]));
        let v = c.listing_view();
        for _ in 0..10 {
            let _ = s.search(&v, "/boats/", Some("make=merc"), me);
        }
        let r = s.search(&v, "/boats/", Some("make=merc"), me).expect("s");
        assert_eq!(r.status, 429);
        assert!(r.view.sorts.is_empty() && r.view.picked.is_empty());
    }

    #[test]
    fn an_address_over_its_limit_is_told_to_wait() {
        let (_, c) = boats(3);
        let s = Searching::with(10, 2, Duration::from_secs(5));
        let me = Some(std::net::IpAddr::from([192, 0, 2, 7]));
        let v = c.listing_view();
        for _ in 0..10 {
            assert_eq!(s.search(&v, "/boats/", None, me).expect("s").status, 200);
        }
        let r = s.search(&v, "/boats/", None, me).expect("s");
        assert!(r.status == 429 && r.view.limited && r.retry.is_some());
        let other = Some(std::net::IpAddr::from([192, 0, 2, 8]));
        assert_eq!(s.search(&v, "/boats/", None, other).expect("s").status, 200);
        assert!(s.search(&v, "/nowhere/", None, other).is_none());
    }

    /// The limit counts an address as every other limit of the site does:
    /// an IPv6 address by its /64, an IPv4 address mapped into IPv6 as
    /// itself.
    #[test]
    fn the_limit_counts_addresses_as_the_sites_other_limits_do() {
        let (_, c) = boats(3);
        let v = c.listing_view();
        let at = |ip: &str| Some(ip.parse::<std::net::IpAddr>().expect("ip"));
        let s = Searching::with(10, 2, Duration::from_secs(5));
        for i in 0..10 {
            let from = at(&format!("2001:db8:1:2::{i:x}"));
            assert_eq!(s.search(&v, "/boats/", None, from).expect("s").status, 200);
        }
        let r = s
            .search(&v, "/boats/", None, at("2001:db8:1:2:ffff::1"))
            .expect("s");
        assert_eq!(r.status, 429, "one /64, one limit");
        let r = s
            .search(&v, "/boats/", None, at("2001:db8:1:3::1"))
            .expect("s");
        assert_eq!(r.status, 200, "the next /64 is another");
        let s = Searching::with(10, 2, Duration::from_secs(5));
        for _ in 0..10 {
            let r = s
                .search(&v, "/boats/", None, at("::ffff:192.0.2.9"))
                .expect("s");
            assert_eq!(r.status, 200);
        }
        let r = s.search(&v, "/boats/", None, at("192.0.2.9")).expect("s");
        assert_eq!(r.status, 429, "a mapped address is the IPv4 one");
    }

    /// Half the connection workers search at once, at least one: one
    /// worker is always left for every other page, apart from a site with
    /// a single worker, whose one search at a time has a short budget.
    #[test]
    fn searches_take_at_most_half_the_workers() {
        assert_eq!(
            [1, 2, 3, 4, 5, 8, 64].map(searchers),
            [1, 1, 1, 2, 2, 4, 32]
        );
        let lanes = Lanes::new(searchers(4));
        let a = lanes.enter().expect("one");
        let b = lanes.enter().expect("two");
        assert!(lanes.enter().is_none(), "the other two workers stay free");
        drop(a);
        let c = lanes.enter().expect("given back");
        drop((b, c));
        assert_eq!(lanes.busy.load(Ordering::Relaxed), 0);
        let (_, c) = boats(3);
        let one = Searching::new(1_000, 1);
        assert_eq!(one.budget, ONE_WORKER_BUDGET);
        assert_eq!(ask(&one, &c, "").status, 200);
        assert_eq!(Searching::new(1_000, 8).budget, BUDGET);
    }

    /// A sort link keeps the filters and ranges asked, and starts again
    /// from the first page.
    #[test]
    fn a_sort_link_keeps_what_was_asked() {
        let (_, c) = boats(30);
        let s = Searching::with(1_000, 2, Duration::from_secs(5));
        let r = ask(&s, &c, "make=merc&price.min=600&n=5&sort=price&after=xyz");
        let worn = r
            .view
            .sorts
            .iter()
            .find(|l| l.value == "worn")
            .expect("worn");
        assert_eq!(worn.url, "/boats?make=merc&price.min=600&n=5&sort=worn");
        assert!(
            r.view
                .sorts
                .iter()
                .any(|l| l.value == "price" && l.selected)
        );
        let under = Searching::with(1_000, 2, Duration::from_secs(5)).under("/blog/");
        let r = ask(&under, &c, "");
        assert!(
            r.view
                .sorts
                .iter()
                .all(|l| l.url.starts_with("/blog/boats?"))
        );
        assert_eq!(r.view.path, "/blog/boats");
    }

    /// The route's busy answer, served in process: 503, kept by nothing,
    /// no tag (so never a 304), a time to wait, and "try again" on the
    /// page, never "nothing found". Then the same search with a free lane
    /// is a tagged 200.
    #[test]
    fn a_busy_search_is_a_503_kept_by_nothing() {
        let (_, c) = boats(5);
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
        let theme = crate::theme::load(&dir).expect("theme");
        let engine =
            crate::theme::Timed::untimed(crate::theme::SiteRender::builtin(theme).expect("engine"));
        let settings = crate::site::SiteSettings {
            theme: dir,
            ..crate::site::SiteSettings::default()
        };
        let s = Searching::with(1_000, 1, Duration::from_secs(5));
        let lanes = s.lanes.clone();
        let pages = crate::site::Pages::new(&settings, c).with_searching(s);
        let mut b = web_net::App::builder().render(engine);
        for r in crate::site::kind_routes::<web_net::Guest, web_net::NoRule>(&pages, None) {
            b = b.route(r);
        }
        let app = b.build().expect("app");
        let get = |etag: &str| {
            let tag = if etag.is_empty() {
                String::new()
            } else {
                format!("If-None-Match: \"{etag}\"\r\n")
            };
            serve_net::testing::respond(
                &app,
                format!("GET /boats?sort=-price HTTP/1.1\r\nHost: localhost\r\n{tag}\r\n")
                    .as_bytes(),
            )
        };
        let header = |r: &serve_net::testing::TestReply, name: &str| {
            r.header(name)
                .map(|v| String::from_utf8_lossy(v).into_owned())
        };
        let held = lanes.enter().expect("the one lane");
        let r = get("");
        assert_eq!(r.status, 503, "{}", r.text());
        assert!(header(&r, "cache-control").is_some_and(|c| c.contains("no-store")));
        assert!(header(&r, "etag").is_none());
        assert_eq!(header(&r, "retry-after").as_deref(), Some("1"));
        assert!(r.text().contains("try again"), "{}", r.text());
        assert!(!r.text().contains("Nothing matches"));
        drop(held);
        let r = get("");
        assert_eq!(r.status, 200, "{}", r.text());
        let tag = header(&r, "etag")
            .expect("a tag")
            .trim_matches('"')
            .to_owned();
        assert_eq!(get(&tag).status, 304, "the tag works");
        let held = lanes.enter().expect("the one lane");
        assert_eq!(get(&tag).status, 503, "busy is never a 304");
        drop(held);
    }

    /// `wasp status` has the counts from the start, before any save, and
    /// each site's apart; a dropped site's are forgotten.
    #[test]
    fn status_counts_are_there_from_the_start_and_per_site() {
        let (_, a) = boats(3);
        let (_, b) = boats(5);
        let counts = |c: &Content| {
            crate::save_stats::listing_site_counts(c.site).map(|n| (n.entries, n.refused))
        };
        assert_eq!(counts(&a), Some((3, 0)), "before any save");
        assert_eq!(counts(&b), Some((5, 0)), "one site never hides another");
        a.remove("boat-0000").expect("remove");
        assert_eq!(counts(&a), Some((2, 0)));
        let site = a.site;
        drop(a);
        assert!(crate::save_stats::listing_site_counts(site).is_none());
    }

    /// Words (`q`) aren't searched yet: the page says so instead of
    /// showing every match as found for them.
    #[test]
    fn words_say_they_are_not_searched_yet() {
        let (_, c) = boats(3);
        let s = Searching::with(1_000, 2, Duration::from_secs(5));
        assert!(ask(&s, &c, "q=red+boat").view.no_words);
        assert!(!ask(&s, &c, "make=merc").view.no_words);
    }

    #[test]
    fn a_hit_the_content_beside_it_lacks_is_dropped_and_counted() {
        let (f, c) = boats(3);
        let s = Searching::with(1_000, 2, Duration::from_secs(5));
        let v = c.listing_view();
        let empty = Manifest::open_with(Arc::new(MemoryStore::new()), "", false, f).expect("open");
        let odd = ListingView {
            manifest: Arc::new(empty),
            listings: v.listings.clone(),
            generation: v.generation,
        };
        let before = crate::save_stats::LISTING_MISSING.load(Ordering::Relaxed);
        let r = s.search(&odd, "/boats/", None, None).expect("s");
        assert!(r.view.hits.is_empty() && r.view.total == 3);
        assert_eq!(
            crate::save_stats::LISTING_MISSING.load(Ordering::Relaxed) - before,
            3
        );
    }

    #[test]
    fn query_text_is_read_and_written_back_alike() {
        let pairs = decode_pairs("make=merc+boats&price.min=%31%30&bad=%ff&x&&q=a%26b");
        assert_eq!(
            pairs,
            [
                ("make".to_owned(), "merc boats".to_owned()),
                ("price.min".to_owned(), "10".to_owned()),
                ("x".to_owned(), String::new()),
                ("q".to_owned(), "a&b".to_owned()),
            ]
        );
        for v in ["a b&c=d", "é/+%", "plain-1.2_~"] {
            assert_eq!(decode(&encode(v)).as_deref(), Some(v));
        }
        assert_eq!(decode("100%"), Some("100%".to_owned()));
    }

    /// The route's time at 50,000 entries with saves running: search,
    /// page and render, from two threads, while one thread saves 100 a
    /// second. Run on its own, in release:
    /// `cargo test --release -p wasp --lib -- --ignored route_time`.
    #[test]
    #[ignore = "a measurement: run alone, in release"]
    fn route_time_at_50000_with_saves_running() {
        const N: i64 = 50_000;
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open_with(store, "", false, f.clone()).expect("open");
        let makes = ["Mercury", "Yamaha", "Fountain"];
        let statuses = ["live", "live", "live", "pending", "sold"];
        let fill = |i: i64| {
            let mut v = priced(1_000 + (i * 7_919) % 900_000);
            v[0].1 = makes[(i % 3) as usize].to_owned();
            if i % 4 != 0 {
                v.push(("hours".to_owned(), ((i * 31) % 3_000).to_string()));
            }
            v
        };
        let built = Instant::now();
        for i in 0..N {
            let slug = format!("boat-{i:05}");
            m.save(&draft(k, &slug, statuses[(i % 5) as usize], fill(i), ""))
                .expect("save");
        }
        let c = Content::new(m);
        println!("content of {N} made in {:?}", built.elapsed());
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
        let theme = crate::theme::load(&dir).expect("theme");
        let settings = crate::site::SiteSettings {
            theme: dir,
            ..crate::site::SiteSettings::default()
        };
        let pages = crate::site::Pages::new(&settings, c);
        let s = Searching::with(1_000_000, searchers(4), BUDGET);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let saves = std::sync::atomic::AtomicU64::new(0);
        let queries = [
            "",
            "make=merc",
            "sort=-price&n=48",
            "make=yamaha&price.min=100000&price.max=400000&sort=price",
            "status=*&hours.max=500&sort=worn",
            "make=merc&make=fountain&price.max=50000",
            "price.min=800000&sort=-price",
            "status=pending&n=12",
        ];
        for query in queries {
            let r = s
                .search(&pages.content.listing_view(), "/boats/", Some(query), None)
                .expect("r");
            println!(
                "  {query:?}: {} found, {} on the page",
                r.view.total,
                r.view.hits.len()
            );
        }
        let run = Duration::from_secs(20);
        let mut times: Vec<Duration> = Vec::new();
        let mut busy = 0u64;
        std::thread::scope(|scope| {
            let (pages, stop, saves) = (&pages, &stop, &saves);
            scope.spawn(move || {
                let mut i = 0i64;
                let tick = Duration::from_millis(10);
                let mut at = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    let n = (i * 104_729) % N;
                    let slug = format!("boat-{n:05}");
                    let mut v = fill(n + i);
                    v[1].1 = (1_000 + (i * 13) % 900_000).to_string();
                    let status = if i % 7 == 0 { "review" } else { "live" };
                    pages
                        .content
                        .save(&draft(k, &slug, status, v, ""), Some(&slug))
                        .expect("save");
                    saves.fetch_add(1, Ordering::Relaxed);
                    i += 1;
                    at += tick;
                    if let Some(wait) = at.checked_duration_since(Instant::now()) {
                        std::thread::sleep(wait);
                    }
                }
            });
            let searchers: Vec<_> = (0..2)
                .map(|t| {
                    let (s, theme, queries) = (&s, &theme, &queries);
                    scope.spawn(move || {
                        let mut mine = Vec::new();
                        let mut busy = 0u64;
                        let mut buf = Vec::with_capacity(64 << 10);
                        let began = Instant::now();
                        let mut q = t;
                        while began.elapsed() < run {
                            let query = queries[q % queries.len()];
                            q += 1;
                            let t0 = Instant::now();
                            let view = pages.content.listing_view();
                            let r = s.search(&view, "/boats/", Some(query), None).expect("r");
                            if r.status != 200 {
                                busy += 1;
                            }
                            let page = pages.listing_page("Boats", r.view, !query.is_empty());
                            buf.clear();
                            theme
                                .pages()
                                .render_into("listings", &page, &mut buf)
                                .expect("render");
                            mine.push(t0.elapsed());
                        }
                        (mine, busy)
                    })
                })
                .collect();
            for h in searchers {
                let (mine, b) = h.join().expect("searcher");
                times.extend(mine);
                busy += b;
            }
            stop.store(true, Ordering::Relaxed);
        });
        times.sort_unstable();
        let at = |p: f64| times[((times.len() as f64 * p) as usize).min(times.len() - 1)];
        println!(
            "route at {N}: {} requests in {:?} from 2 threads, {} saves ({:.0}/s), {busy} busy",
            times.len(),
            run,
            saves.load(Ordering::Relaxed),
            saves.load(Ordering::Relaxed) as f64 / run.as_secs_f64()
        );
        println!(
            "p50 {:?}  p90 {:?}  p99 {:?}  p99.9 {:?}  max {:?}",
            at(0.50),
            at(0.90),
            at(0.99),
            at(0.999),
            times[times.len() - 1]
        );
        println!(
            "publish listings total {} us over {} publishes, max publish {} us; {} rebuilds; busy: {} out of time, {} no lane",
            crate::save_stats::PUB_LISTINGS.total_us(),
            crate::save_stats::PUBLISH.count(),
            crate::save_stats::PUBLISH.max_us(),
            crate::save_stats::LISTING_REBUILDS.load(Ordering::Relaxed),
            crate::save_stats::LISTING_TOO_MUCH.load(Ordering::Relaxed),
            crate::save_stats::LISTING_LANE_FULL.load(Ordering::Relaxed),
        );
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

    /// A rebuild thread that has handed its result over but not yet ended
    /// must not touch the next rebuild's mark or its slugs.
    #[test]
    fn a_rebuild_ending_late_leaves_the_next_one_alone() {
        let (f, c) = boats(10_000);
        let k = kind(&f);
        let gap = |open: bool| {
            *c.rebuild_gap.0.lock().expect("gap") = open;
            c.rebuild_gap.1.notify_all();
        };
        gap(false);
        c.hold_rebuilds(true);
        // The first rebuild starts at a quarter gone; more go while it runs.
        for i in 0..2_500 {
            c.remove(&format!("boat-{i:04}")).expect("remove");
        }
        assert_eq!(c.rebuild_state(), (true, false), "the first runs");
        for i in 2_500..4_600 {
            c.remove(&format!("boat-{i:04}")).expect("remove");
        }
        c.hold_rebuilds(false);
        wait_for(&c, (false, true));
        // Its thread stands between the hand-over and its end.
        c.hold_rebuilds(true);
        c.remove("boat-4600").expect("remove");
        assert_eq!(c.rebuild_state(), (false, false), "swapped in");
        c.remove("boat-4601").expect("remove");
        assert_eq!(c.rebuild_state(), (true, false), "the second runs");
        assert_eq!(priced_at(&c, "10000"), ["boat-9000"]);
        c.save(
            &draft(k, "boat-9000", "review", priced(10_000), ""),
            Some("boat-9000"),
        )
        .expect("hide");
        assert!(priced_at(&c, "10000").is_empty(), "hidden");
        gap(true);
        std::thread::sleep(std::time::Duration::from_millis(100));
        c.hold_rebuilds(false);
        wait_for(&c, (false, true));
        c.remove("boat-4602").expect("remove");
        assert!(priced_at(&c, "10000").is_empty(), "hidden, and found again");
    }

    /// A parameter of the site's own names only a filter or a range's
    /// bound: `after`, `sort`, `n` and `q` keep their names, which the
    /// page's own links write.
    #[test]
    fn a_param_names_only_a_filter_or_a_range_bound() {
        let with = |name: &str, target: &str| {
            fields(&format!(
                "{CONF}\n[content.search.listing.params]\n{name} = \"{target}\"\n"
            ))
        };
        for target in [
            "after",
            "sort",
            "n",
            "q",
            "price",
            "make.min",
            "nothing.max",
            "",
        ] {
            let got = with("x", target).expect_err(target);
            assert!(got.contains("content.search.listing.params.x"), "{got}");
        }
        with("most", "price.max").expect("a range bound");
        with("brand", "make").expect("a filter");
    }

    /// A search path the site answers itself, or one where a kind's
    /// entries are, is refused at load with its key.
    #[test]
    fn a_search_path_the_site_or_a_kind_answers_is_refused() {
        let at =
            |path: &str| fields(&CONF.replace("path = \"/boats/\"", &format!("path = \"{path}\"")));
        for path in [
            "/boat/",
            "/boat/x/",
            "/sign-in/",
            "/sign-out/",
            "/register/",
            "/about/",
            "/healthz/",
            "/static/",
            "/ws/chat/",
            "/media/",
            "/admin/x/",
            "/search/",
        ] {
            let got = at(path).expect_err(path);
            assert!(got.contains("content.search.listing.path"), "{path}: {got}");
        }
        for path in ["/boats/", "/boats-for-sale/", "/used/boats/", "/abouts/"] {
            at(path).expect(path);
        }
    }

    /// A ready result is dropped by the whole build after a failed publish:
    /// the publish after that must not take it.
    #[test]
    fn a_ready_rebuild_is_dropped_by_a_whole_build() {
        let f = fields(CONF).expect("fields");
        let k = kind(&f);
        let trip = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fails = trip.clone();
        let c = Content::new(many(&f)).on_publish(move |_, _| {
            let now = fails.swap(false, Ordering::SeqCst);
            assert!(!now, "this publish fails part way");
        });
        start_a_held_rebuild(&c);
        c.save(
            &draft(k, "boat-4100", "review", priced(5_100), ""),
            Some("boat-4100"),
        )
        .expect("hide");
        c.hold_rebuilds(false);
        wait_for(&c, (false, true));
        trip.store(true, Ordering::SeqCst);
        let failed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.remove("boat-4198")));
        assert!(failed.is_err(), "the publish panicked");
        c.remove("boat-4199").expect("the whole build");
        assert!(priced_at(&c, "5100").is_empty());
        c.remove("boat-4197").expect("one more");
        assert!(priced_at(&c, "5100").is_empty(), "the old result came back");
    }
}
