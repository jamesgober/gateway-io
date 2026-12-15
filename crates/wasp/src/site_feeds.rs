//! The site's feed, sitemap and robots file (G-150): `GET /feed.xml` (an
//! Atom feed of the newest posts), `GET /sitemap.xml` and `GET /robots.txt`.
//!
//! All three are made when the content is loaded and again after it
//! changes (a save, an edit, a delete), never per request: a request reads
//! the finished document and its tag. Each answers `304 Not Modified` to an
//! `If-None-Match` that names its current tag.
//!
//! A change is made off the publish (G-172): the publish hands the new
//! content to the feeds' own thread, which takes the changes of half a
//! second together and makes only what they changed. The sitemap keeps each
//! entry's lines and is put together again only when one of them changed
//! (a listing's text changing changes none), the feed only when its newest
//! posts did. A request reads them as last made and never makes them, so
//! a read never waits on a build; they trail a save by about half a second
//! and the time it takes to make them.
//!
//! The feed and the sitemap hold only what search holds: the home page's
//! text and anything whose `robots` says `noindex` are left out, by the same
//! rule ([`crate::site_search::left_out`]). The sitemap also leaves out an
//! entry whose canonical address is somewhere else, and lists the site's
//! root unless the home page asks not to be indexed.
//!
//! Every address in them is absolute, made from the site's configured origin
//! (`https://` and the first of `site.hosts`), never from the request's
//! `Host`. A development site has no origin, so it serves neither the feed
//! nor the sitemap, and its robots file names no sitemap.
//!
//! Every value is escaped for XML, and characters XML can't hold are left
//! out.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::content::{Change, Entry, HOME, Manifest};
use crate::site_search::left_out;

/// The most posts the feed lists, newest first.
pub(crate) const FEED_MAX: usize = 20;

/// The feed's path on the site.
pub(crate) const FEED_PATH: &str = "/feed.xml";

/// The sitemap's path on the site.
pub(crate) const SITEMAP_PATH: &str = "/sitemap.xml";

/// How long the feeds' thread waits after a change for the next ones, so a
/// burst of saves is made once.
const SETTLE: Duration = Duration::from_millis(500);

/// The longest the feeds' thread sleeps before it looks whether it is still
/// wanted.
const NAP: Duration = Duration::from_secs(60);

/// The paths a crawler is asked to leave alone: search results, the editor,
/// and everything that belongs to an account.
const PRIVATE: &[&str] = &[
    "/search",
    "/admin",
    "/account",
    "/sign-in",
    "/register",
    "/forgot",
    "/reset",
    "/chat",
    "/api",
];

/// One finished document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Doc {
    /// The document.
    pub(crate) body: String,
    /// Its entity tag (the opaque part): a hash of the body.
    pub(crate) tag: String,
}

impl Doc {
    fn new(body: String) -> Doc {
        let tag = format!("{:016x}", fnv1a(body.as_bytes()));
        Doc { body, tag }
    }
}

/// The three documents as they are now.
#[derive(Debug, Clone)]
pub(crate) struct Docs {
    /// The Atom feed (none on a development site).
    pub(crate) feed: Option<Arc<Doc>>,
    /// The sitemap (none on a development site).
    pub(crate) sitemap: Option<Arc<Doc>>,
    /// The robots file.
    pub(crate) robots: Arc<Doc>,
}

/// What the last build was made from, to make the next one from.
#[derive(Debug, Default)]
struct Memo {
    /// The posts the feed lists, newest first.
    feed: Vec<Arc<Entry>>,
    /// Each live entry's sitemap lines, by slug (empty when it isn't
    /// listed).
    lines: HashMap<String, String>,
    /// Whether the home page asks not to be indexed.
    home_hidden: bool,
}

/// A change not made yet: the newest content and everything changed since
/// the last build.
#[derive(Debug)]
struct Pending {
    next: Arc<Manifest>,
    touched: HashSet<String>,
    whole: bool,
    since: Instant,
}

/// The site's feed, sitemap and robots file, made again with each change.
#[derive(Debug)]
pub(crate) struct Feeds {
    /// The site's name: the feed's title and author.
    name: String,
    /// `https://<first host>`, or empty on a development site.
    origin: String,
    /// The folder the site is installed under (`/blog`), or empty.
    base: String,
    /// Only signed-in people see the site (`site.private`): no feed, no
    /// sitemap, and a robots file that keeps every crawler out.
    private: bool,
    docs: RwLock<Arc<Docs>>,
    /// What they were made from; held while one is made, so one is made at
    /// a time.
    memo: Mutex<Memo>,
    pending: Mutex<Option<Pending>>,
    /// Wakes the feeds' thread for a change.
    wake: Condvar,
    /// The feeds' thread, started at the first change.
    thread: OnceLock<()>,
}

impl Feeds {
    /// The documents of `manifest` for a site named `name` at `origin`
    /// under `base`, `private` when only signed-in people see it.
    pub(crate) fn new(
        name: &str,
        origin: &str,
        base: &str,
        private: bool,
        manifest: &Manifest,
    ) -> Feeds {
        let feeds = Feeds {
            name: name.to_owned(),
            origin: origin.to_owned(),
            base: base.trim_end_matches('/').to_owned(),
            private,
            docs: RwLock::new(Arc::new(Docs {
                feed: None,
                sitemap: None,
                robots: Arc::new(Doc::new(String::new())),
            })),
            memo: Mutex::new(Memo::default()),
            pending: Mutex::new(None),
            wake: Condvar::new(),
            thread: OnceLock::new(),
        };
        feeds.build(manifest);
        feeds
    }

    /// Whether there is a feed and a sitemap: a site with an origin that
    /// anyone may see.
    fn open(&self) -> bool {
        !self.origin.is_empty() && !self.private
    }

    /// Makes the documents again from `manifest`, all of them, now.
    pub(crate) fn build(&self, manifest: &Manifest) {
        let mut memo = lock(&self.memo);
        *lock(&self.pending) = None;
        let all = manifest.all();
        let open = self.open();
        memo.home_hidden = home_hidden(&all);
        memo.lines = all
            .iter()
            .map(|e| (e.slug.clone(), self.lines_of(e)))
            .collect();
        memo.feed = newest(&all);
        let docs = Docs {
            feed: open.then(|| Arc::new(Doc::new(self.feed(&memo.feed)))),
            sitemap: open.then(|| Arc::new(Doc::new(self.sitemap(&all, &memo)))),
            robots: Arc::new(Doc::new(self.robots())),
        };
        *self.docs.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(docs);
    }

    /// Takes a publish: `next` is the content about to go live and
    /// `change` what changed. Made on the feeds' thread a moment later,
    /// with any changes after it.
    pub(crate) fn changed(self: &Arc<Self>, next: &Arc<Manifest>, change: &Change<'_>) {
        if !self.open() {
            return;
        }
        {
            let mut pending = lock(&self.pending);
            match pending.as_mut() {
                Some(p) => {
                    p.next = next.clone();
                    p.touched.extend(change.touched.iter().cloned());
                    p.whole |= change.whole;
                }
                None => {
                    *pending = Some(Pending {
                        next: next.clone(),
                        touched: change.touched.iter().cloned().collect(),
                        whole: change.whole,
                        since: Instant::now(),
                    });
                }
            }
        }
        if self.thread.get().is_none() {
            let me = Arc::downgrade(self);
            let started = std::thread::Builder::new()
                .name("wasp-feeds".into())
                .spawn(move || feeds_loop(&me));
            if started.is_err() {
                // No thread: made here, as before.
                self.settle();
                return;
            }
            let _ = self.thread.set(());
        }
        self.wake.notify_one();
    }

    /// Makes the change waiting, if one is.
    fn settle(&self) {
        let mut memo = lock(&self.memo);
        let Some(p) = lock(&self.pending).take() else {
            return;
        };
        if p.whole {
            drop(memo);
            self.build(&p.next);
            return;
        }
        let old = self.docs();
        // The feed: its newest posts, made again only when one of them is
        // another entry than before (a new one, or one saved again).
        let all = p.next.all();
        let feed_posts = newest(&all);
        let feed_changed = feed_posts.len() != memo.feed.len()
            || feed_posts
                .iter()
                .zip(&memo.feed)
                .any(|(a, b)| !Arc::ptr_eq(a, b));
        // The sitemap: only the lines of what changed are made again.
        let mut sitemap_changed = false;
        for slug in &p.touched {
            let now = p
                .next
                .find(slug)
                .map(|e| self.lines_of(&e))
                .unwrap_or_default();
            let before = memo.lines.get(slug.as_str()).map_or("", String::as_str);
            if now != before {
                sitemap_changed = true;
                if now.is_empty() {
                    memo.lines.remove(slug.as_str());
                } else {
                    memo.lines.insert(slug.clone(), now);
                }
            }
            if slug == HOME {
                let hidden = home_hidden(&all);
                sitemap_changed |= hidden != memo.home_hidden;
                memo.home_hidden = hidden;
            }
        }
        let feed = if feed_changed {
            memo.feed = feed_posts;
            Some(Arc::new(Doc::new(self.feed(&memo.feed))))
        } else {
            old.feed.clone()
        };
        let sitemap = if sitemap_changed {
            Some(Arc::new(Doc::new(self.sitemap(&all, &memo))))
        } else {
            old.sitemap.clone()
        };
        let docs = Docs {
            feed,
            sitemap,
            robots: old.robots.clone(),
        };
        *self.docs.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(docs);
    }

    /// The documents as last made. A change still waiting isn't made here:
    /// a request never waits on a build.
    pub(crate) fn docs(&self) -> Arc<Docs> {
        self.docs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The documents with any change still waiting made first: what a
    /// test reads right after a change.
    #[cfg(test)]
    pub(crate) fn fresh(&self) -> Arc<Docs> {
        self.settle();
        self.docs()
    }

    /// The feed's site path (base included), or empty when there is no
    /// feed: what a page's head links to.
    pub(crate) fn feed_path(&self) -> String {
        if self.origin.is_empty() || self.private {
            String::new()
        } else {
            format!("{}{FEED_PATH}", self.base)
        }
    }

    /// `path` (a site path, base included) made absolute.
    fn absolute(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    /// The Atom feed of the newest [`FEED_MAX`] posts search would show.
    fn feed(&self, posts: &[Arc<Entry>]) -> String {
        let home = self.absolute(&format!("{}/", self.base));
        let me = self.absolute(&format!("{}{FEED_PATH}", self.base));
        // The newest post's date; with no posts, the start of the clock, so
        // the feed stays the same until a post arrives.
        let updated = posts.first().map_or_else(|| stamp(""), |e| stamp(&e.date));
        let name = if self.name.trim().is_empty() {
            "Site"
        } else {
            self.name.as_str()
        };
        let mut out = String::with_capacity(1024 + posts.len() * 1024);
        out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        out.push_str("<feed xmlns=\"http://www.w3.org/2005/Atom\">\n");
        tag(&mut out, "  ", "title", name);
        tag(&mut out, "  ", "id", &home);
        tag(&mut out, "  ", "updated", &updated);
        link(&mut out, "self", "application/atom+xml", &me);
        link(&mut out, "alternate", "text/html", &home);
        out.push_str("  <author>\n");
        tag(&mut out, "    ", "name", name);
        out.push_str("  </author>\n");
        for e in posts {
            let at = self.absolute(&e.url);
            out.push_str("  <entry>\n");
            tag(&mut out, "    ", "title", &e.title);
            tag(&mut out, "    ", "id", &at);
            tag(&mut out, "    ", "updated", &stamp(&e.date));
            tag(&mut out, "    ", "published", &stamp(&e.date));
            out.push_str("    <link rel=\"alternate\" type=\"text/html\" href=\"");
            escape_into(&mut out, &at);
            out.push_str("\"/>\n");
            if !e.summary.trim().is_empty() {
                tag(&mut out, "    ", "summary", &e.summary);
            }
            out.push_str("    <content type=\"html\">");
            // A picture's address, absolute like every other (G-155).
            let body = e
                .body
                .replace("<img src=\"/", &format!("<img src=\"{}/", self.origin));
            escape_into(&mut out, &body);
            out.push_str("</content>\n");
            out.push_str("  </entry>\n");
        }
        out.push_str("</feed>\n");
        out
    }

    /// The sitemap: the root, then every entry search would show whose
    /// canonical address is its own.
    fn sitemap(&self, all: &[Arc<Entry>], memo: &Memo) -> String {
        let mut out = String::with_capacity(256 + all.len() * 128);
        out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        out.push_str("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
        if !memo.home_hidden {
            out.push_str("  <url>\n");
            tag(
                &mut out,
                "    ",
                "loc",
                &self.absolute(&format!("{}/", self.base)),
            );
            out.push_str("  </url>\n");
        }
        for e in all {
            if let Some(lines) = memo.lines.get(e.slug.as_str()) {
                out.push_str(lines);
            }
        }
        out.push_str("</urlset>\n");
        out
    }

    /// `e`'s lines in the sitemap: empty when search leaves it out or its
    /// canonical address is somewhere else.
    fn lines_of(&self, e: &Entry) -> String {
        if left_out(e) {
            return String::new();
        }
        let at = self.absolute(&e.url);
        if self.canonical(e).is_some_and(|c| c != at) {
            return String::new();
        }
        let mut out = String::with_capacity(96);
        out.push_str("  <url>\n");
        tag(&mut out, "    ", "loc", &at);
        if e.kind == "post" && crate::content::date_ok(&e.date) {
            tag(&mut out, "    ", "lastmod", &e.date);
        }
        out.push_str("  </url>\n");
        out
    }

    /// The canonical address `e` names, made absolute as its page head
    /// makes it; `None` when it names none.
    fn canonical(&self, e: &Entry) -> Option<String> {
        let c = e.meta.canonical.trim();
        if c.is_empty() {
            None
        } else if c.starts_with('/') {
            Some(self.absolute(&format!("{}{c}", self.base)))
        } else {
            Some(c.to_owned())
        }
    }

    /// The robots file: the private paths are left alone, and the sitemap
    /// is named when there is one.
    fn robots(&self) -> String {
        if self.private {
            return String::from("User-agent: *\nDisallow: /\n");
        }
        let mut out = String::from("User-agent: *\n");
        // `/admin$`, `/admin/` and `/admin?` keep crawlers out of the
        // editor without also keeping them off a page called `admin-tips`.
        for p in PRIVATE {
            for end in ["$", "/", "?"] {
                out.push_str("Disallow: ");
                out.push_str(&self.base);
                out.push_str(p);
                out.push_str(end);
                out.push('\n');
            }
        }
        if !self.origin.is_empty() {
            out.push_str("\nSitemap: ");
            out.push_str(&self.absolute(&format!("{}{SITEMAP_PATH}", self.base)));
            out.push('\n');
        }
        out
    }
}

/// The newest posts search would show, as many as the feed lists.
fn newest(all: &[Arc<Entry>]) -> Vec<Arc<Entry>> {
    all.iter()
        .filter(|e| e.kind == "post" && !left_out(e))
        .take(FEED_MAX)
        .cloned()
        .collect()
}

/// Whether the home page asks not to be indexed.
fn home_hidden(all: &[Arc<Entry>]) -> bool {
    all.iter().any(|e| {
        e.kind == "page" && e.slug == HOME && e.meta.robots.to_lowercase().contains("noindex")
    })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The feeds' thread: makes each change once it has settled, until the
/// feeds are gone.
fn feeds_loop(me: &Weak<Feeds>) {
    loop {
        let Some(feeds) = me.upgrade() else {
            return;
        };
        let since = {
            let pending = lock(&feeds.pending);
            let (pending, _) = feeds
                .wake
                .wait_timeout_while(pending, NAP, |p| p.is_none())
                .unwrap_or_else(PoisonError::into_inner);
            pending.as_ref().map(|p| p.since)
        };
        if let Some(since) = since {
            // The changes right after this one are made with it.
            if let Some(left) = SETTLE.checked_sub(since.elapsed()) {
                std::thread::sleep(left);
            }
            feeds.settle();
        }
    }
}

/// `<name>value</name>` on its own line, escaped.
fn tag(out: &mut String, indent: &str, name: &str, value: &str) {
    out.push_str(indent);
    out.push('<');
    out.push_str(name);
    out.push('>');
    escape_into(out, value);
    out.push_str("</");
    out.push_str(name);
    out.push_str(">\n");
}

/// An Atom `<link>` at the feed's level.
fn link(out: &mut String, rel: &str, kind: &str, href: &str) {
    out.push_str("  <link rel=\"");
    out.push_str(rel);
    out.push_str("\" type=\"");
    out.push_str(kind);
    out.push_str("\" href=\"");
    escape_into(out, href);
    out.push_str("\"/>\n");
}

/// A post's date as an RFC 3339 time (midnight UTC); a date that isn't one
/// reads as the start of the clock.
fn stamp(date: &str) -> String {
    let d = if crate::content::date_ok(date) {
        date
    } else {
        "1970-01-01"
    };
    format!("{d}T00:00:00Z")
}

/// Whether XML 1.0 can hold `c` at all.
fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{D7FF}').contains(&c)
        || ('\u{E000}'..='\u{FFFD}').contains(&c)
        || c >= '\u{10000}'
}

/// `text` escaped for XML text and attribute values; characters XML can't
/// hold are left out.
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if xml_char(c) => out.push(c),
            _ => {}
        }
    }
}

/// 64-bit FNV-1a: a tag that stays the same for the same document across
/// restarts and builds.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{Draft, Kind, Meta};

    fn draft<'a>(kind: Kind, slug: &'a str, title: &'a str, date: &'a str) -> Draft<'a> {
        Draft {
            kind,
            slug,
            title,
            date,
            summary: "",
            body: "Some words.",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: crate::content::Publish::default(),
        }
    }

    fn site(manifest: &Manifest) -> Feeds {
        Feeds::new(
            "Ann's <Site>",
            "https://example.com",
            "/blog",
            false,
            manifest,
        )
    }

    /// The text of every `<name>` element directly or deeper in `xml`.
    fn all<'x>(xml: &'x str, name: &str) -> Vec<&'x str> {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        let mut out = Vec::new();
        let mut rest = xml;
        while let Some(i) = rest.find(&open) {
            let after = &rest[i + open.len()..];
            let Some(j) = after.find(&close) else { break };
            out.push(&after[..j]);
            rest = &after[j + close.len()..];
        }
        out
    }

    fn rfc3339(v: &str) -> bool {
        let b = v.as_bytes();
        v.len() == 20
            && crate::content::date_ok(&v[..10])
            && b[10] == b'T'
            && b[13] == b':'
            && b[16] == b':'
            && b[19] == b'Z'
    }

    /// RFC 4287's required elements: the feed has exactly one `id`,
    /// `title` and `updated`, an `author` (here at the feed's level, which
    /// every entry inherits), and a `self` link; each entry has exactly one
    /// `id`, `title` and `updated`, and `content` or an `alternate` link.
    /// Ids are absolute IRIs and every date is an RFC 3339 time.
    fn assert_atom(xml: &str) {
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"));
        assert!(xml.contains("<feed xmlns=\"http://www.w3.org/2005/Atom\">"));
        assert!(xml.trim_end().ends_with("</feed>"));
        let head = xml.split("<entry>").next().unwrap_or_default();
        for name in ["id", "title", "updated"] {
            assert_eq!(all(head, name).len(), 1, "feed {name}: {xml}");
        }
        assert!(all(head, "id")[0].starts_with("https://"), "{xml}");
        assert!(rfc3339(all(head, "updated")[0]), "{xml}");
        let author = all(head, "author");
        assert_eq!(author.len(), 1, "feed author");
        assert_eq!(all(author[0], "name").len(), 1, "author name");
        assert!(head.contains("<link rel=\"self\""), "{xml}");
        let mut ids = Vec::new();
        for e in all(xml, "entry") {
            for name in ["id", "title", "updated"] {
                assert_eq!(all(e, name).len(), 1, "entry {name}: {e}");
            }
            let id = all(e, "id")[0];
            assert!(id.starts_with("https://"), "{e}");
            assert!(!ids.contains(&id), "ids are unique");
            ids.push(id);
            assert!(rfc3339(all(e, "updated")[0]), "{e}");
            assert!(
                e.contains("<content type=\"html\">") || e.contains("<link rel=\"alternate\""),
                "{e}"
            );
        }
        // Balanced: every element opened is closed.
        assert_eq!(
            xml.matches("<entry>").count(),
            xml.matches("</entry>").count()
        );
    }

    #[test]
    fn the_feed_has_every_element_atom_requires() {
        let m = Manifest::sample();
        let f = site(&m);
        let docs = f.fresh();
        let feed = &docs.feed.as_ref().expect("a feed").body;
        assert_atom(feed);
        assert!(feed.contains("<entry>"), "the sample has posts: {feed}");
        // An empty site's feed is still a valid feed.
        let empty = site(&Manifest::new());
        assert_atom(&empty.fresh().feed.as_ref().expect("a feed").body);
    }

    #[test]
    fn only_what_search_shows_is_listed() {
        let mut m = Manifest::with_base("/blog");
        m.save(&draft(Kind::Post, "shown", "Shown", "2026-11-01"))
            .expect("shown");
        let mut hidden = draft(Kind::Post, "hidden", "Hidden", "2026-11-02");
        hidden.meta.robots = "noindex, follow".into();
        m.save(&hidden).expect("hidden");
        let mut page = draft(Kind::Page, "quiet", "Quiet", "");
        page.meta.robots = "noindex".into();
        m.save(&page).expect("quiet");
        m.save(&draft(Kind::Page, "open", "Open", ""))
            .expect("open");
        m.save(&draft(Kind::Page, HOME, "Home text", ""))
            .expect("home");
        let f = site(&m);
        let docs = f.fresh();
        let feed = &docs.feed.as_ref().expect("feed").body;
        let map = &docs.sitemap.as_ref().expect("sitemap").body;
        assert!(feed.contains("/blog/posts/shown"));
        assert!(
            !feed.contains("hidden") && !feed.contains("Hidden"),
            "{feed}"
        );
        assert!(!feed.contains("/blog/open"), "pages aren't in the feed");
        assert!(map.contains("<loc>https://example.com/blog/posts/shown</loc>"));
        assert!(map.contains("<loc>https://example.com/blog/open</loc>"));
        assert!(
            map.contains("<loc>https://example.com/blog/</loc>"),
            "{map}"
        );
        assert!(!map.contains("hidden") && !map.contains("quiet"), "{map}");
        assert!(
            !map.contains("/blog/home"),
            "the home page's text lives at the root"
        );
        // The same rule as search: what search leaves out, these leave out.
        for e in m.all() {
            let listed = map.contains(&format!("<loc>https://example.com{}</loc>", e.url));
            assert_eq!(listed, !left_out(&e) || e.slug == HOME, "{}", e.slug);
        }
        // A home page that asks not to be indexed takes the root out too.
        let mut quiet_home = draft(Kind::Page, HOME, "Home", "");
        quiet_home.meta.robots = "noindex".into();
        m.save(&quiet_home).expect("quiet home");
        let map = site(&m)
            .fresh()
            .sitemap
            .as_ref()
            .expect("sitemap")
            .body
            .clone();
        assert!(
            !map.contains("<loc>https://example.com/blog/</loc>"),
            "{map}"
        );
    }

    #[test]
    fn an_entry_whose_canonical_is_elsewhere_is_not_in_the_sitemap() {
        let mut m = Manifest::with_base("/blog");
        let mut copy = draft(Kind::Page, "copy", "Copy", "");
        copy.meta.canonical = "/original".into();
        m.save(&copy).expect("copy");
        let mut own = draft(Kind::Page, "own", "Own", "");
        own.meta.canonical = "/own".into();
        m.save(&own).expect("own");
        let map = site(&m)
            .fresh()
            .sitemap
            .as_ref()
            .expect("sitemap")
            .body
            .clone();
        assert!(!map.contains("/blog/copy"), "{map}");
        assert!(
            map.contains("<loc>https://example.com/blog/own</loc>"),
            "{map}"
        );
    }

    #[test]
    fn addresses_are_absolute_from_the_configured_origin() {
        let m = Manifest::sample_at("/blog");
        let f = site(&m);
        let docs = f.fresh();
        for body in [
            &docs.feed.as_ref().expect("feed").body,
            &docs.sitemap.as_ref().expect("sitemap").body,
        ] {
            for v in all(body, "id").into_iter().chain(all(body, "loc")) {
                assert!(v.starts_with("https://example.com/blog/"), "{v}");
            }
            for href in body.split("href=\"").skip(1) {
                assert!(href.starts_with("https://example.com/blog/"), "{href}");
            }
        }
        assert!(
            docs.robots
                .body
                .contains("\nSitemap: https://example.com/blog/sitemap.xml\n")
        );
        assert_eq!(f.feed_path(), "/blog/feed.xml");

        // A development site has no origin: no feed, no sitemap, and the
        // robots file names none.
        let dev = Feeds::new("Dev", "", "", false, &m);
        let docs = dev.fresh();
        assert!(docs.feed.is_none() && docs.sitemap.is_none());
        assert!(!docs.robots.body.contains("Sitemap"));
        assert_eq!(dev.feed_path(), "");
    }

    #[test]
    fn every_value_is_escaped_for_xml() {
        let mut m = Manifest::with_base("/blog");
        let mut d = draft(
            Kind::Post,
            "tricky",
            "A <b>&\"bold\"</b> 'move'\u{1}",
            "2026-11-03",
        );
        d.summary = "x < y && \"z\" \u{0}\u{fffe}";
        d.body = "<script>alert('x')</script> & ]]>";
        m.save(&d).expect("tricky");
        let f = site(&m);
        let feed = f.fresh().feed.as_ref().expect("feed").body.clone();
        assert!(feed.contains(
            "<title>A &lt;b&gt;&amp;&quot;bold&quot;&lt;/b&gt; &apos;move&apos;</title>"
        ));
        assert!(
            feed.contains("<summary>x &lt; y &amp;&amp; &quot;z&quot; </summary>"),
            "{feed}"
        );
        assert!(
            !feed.contains("<script>") && !feed.contains("]]>"),
            "{feed}"
        );
        assert!(
            feed.contains("<title>Ann&apos;s &lt;Site&gt;</title>"),
            "{feed}"
        );
        // Nothing XML can't hold.
        assert!(feed.chars().all(xml_char), "{feed:?}");
        assert_atom(&feed);
        // Every `<` in the document starts markup this module wrote.
        for piece in feed.split('<').skip(1) {
            let name = piece.trim_start_matches(['/', '?']);
            assert!(
                [
                    "xml",
                    "feed",
                    "title",
                    "id",
                    "updated",
                    "published",
                    "link",
                    "author",
                    "name",
                    "entry",
                    "summary",
                    "content"
                ]
                .iter()
                .any(|n| name.starts_with(n)),
                "unexpected markup: <{piece}"
            );
        }
    }

    #[test]
    fn the_feed_holds_the_newest_posts_only() {
        let mut m = Manifest::with_base("/blog");
        let slugs: Vec<String> = (0..FEED_MAX + 5).map(|i| format!("p{i:02}")).collect();
        let dates: Vec<String> = (0..FEED_MAX + 5)
            .map(|i| format!("2026-{:02}-{:02}", 1 + i / 28, 1 + i % 28))
            .collect();
        for (s, d) in slugs.iter().zip(&dates) {
            m.save(&draft(Kind::Post, s, s, d)).expect("post");
        }
        let feed = site(&m).fresh().feed.as_ref().expect("feed").body.clone();
        assert_eq!(feed.matches("<entry>").count(), FEED_MAX);
        // The newest first, the oldest five left out.
        let newest = format!("/posts/{}<", slugs[FEED_MAX + 4]);
        assert!(feed.contains(&newest), "{feed}");
        for old in &slugs[..5] {
            assert!(!feed.contains(&format!("/posts/{old}<")), "{old}");
        }
        assert!(feed.contains(&format!(
            "<updated>{}T00:00:00Z</updated>",
            dates[FEED_MAX + 4]
        )));
    }

    #[test]
    fn robots_keeps_crawlers_out_of_private_paths_and_names_the_sitemap() {
        let f = site(&Manifest::new());
        let r = f.fresh().robots.body.clone();
        assert!(r.starts_with("User-agent: *\n"));
        for p in ["/search", "/admin", "/account", "/sign-in", "/chat", "/api"] {
            for end in ["$", "/", "?"] {
                assert!(
                    r.contains(&format!("\nDisallow: /blog{p}{end}\n")),
                    "{p}{end}: {r}"
                );
            }
        }
        // Prefixes are bounded: a page called `admin-tips` stays crawlable.
        assert!(!r.contains("Disallow: /blog/admin\n"), "{r}");
        assert!(
            r.ends_with("Sitemap: https://example.com/blog/sitemap.xml\n"),
            "{r}"
        );
    }

    #[test]
    fn a_change_makes_only_what_it_changed_and_the_same_as_a_full_build() {
        let mut m = Manifest::sample();
        let f = Arc::new(site(&m));
        let before = f.fresh();
        let changed = |m: &Manifest, slug: &str| {
            f.changed(
                &Arc::new(m.clone()),
                &Change {
                    touched: &[slug.to_owned()],
                    whole: false,
                },
            );
        };
        // A post's words change: its sitemap lines don't, so the sitemap is
        // the very same document; the feed lists it, so it is made again.
        let first = m
            .all()
            .into_iter()
            .find(|e| e.kind == "post" && !left_out(e))
            .expect("a post");
        let mut d = draft(Kind::Post, &first.slug, &first.title, &first.date);
        d.body = "Other words entirely.";
        m.save(&d).expect("saved");
        changed(&m, &first.slug);
        let after = f.fresh();
        assert!(Arc::ptr_eq(
            before.sitemap.as_ref().expect("b"),
            after.sitemap.as_ref().expect("a")
        ));
        assert!(
            after
                .feed
                .as_ref()
                .expect("a")
                .body
                .contains("Other words entirely."),
            "the feed has the new words"
        );
        let full = site(&m).fresh();
        assert_eq!((&after.feed, &after.sitemap), (&full.feed, &full.sitemap));

        // A new post: both are made again, as a full build makes them.
        m.save(&draft(Kind::Post, "fresh", "Fresh", "2030-01-01"))
            .expect("fresh");
        changed(&m, "fresh");
        let after = f.fresh();
        let full = site(&m).fresh();
        assert_eq!((&after.feed, &after.sitemap), (&full.feed, &full.sitemap));
        assert!(
            after
                .sitemap
                .as_ref()
                .expect("a")
                .body
                .contains("/posts/fresh")
        );

        // Asked not to be indexed: out of both.
        let mut d = draft(Kind::Post, "fresh", "Fresh", "2030-01-01");
        d.meta.robots = "noindex".to_owned();
        m.save(&d).expect("hidden");
        changed(&m, "fresh");
        let after = f.fresh();
        let full = site(&m).fresh();
        assert_eq!((&after.feed, &after.sitemap), (&full.feed, &full.sitemap));
        assert!(
            !after
                .sitemap
                .as_ref()
                .expect("a")
                .body
                .contains("/posts/fresh")
        );
    }

    #[test]
    fn a_change_is_made_on_its_own_thread_and_never_by_a_read() {
        let mut m = Manifest::sample();
        let f = Arc::new(site(&m));
        m.save(&draft(Kind::Post, "later", "Later", "2030-02-02"))
            .expect("later");
        f.changed(
            &Arc::new(m.clone()),
            &Change {
                touched: &["later".to_owned()],
                whole: false,
            },
        );
        // Left alone, the thread makes it once the change has settled. The
        // thread takes the change before it writes the new feed, so wait for
        // the feed itself.
        let has_later = || {
            f.docs
                .read()
                .expect("docs")
                .feed
                .as_ref()
                .is_some_and(|d| d.body.contains("/posts/later"))
        };
        let until = Instant::now() + Duration::from_secs(10);
        while !has_later() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(has_later(), "made on the feeds' thread");
        assert!(lock(&f.pending).is_none(), "nothing left waiting");
        // A read never makes a waiting change: with the thread held off
        // (the memo taken here), it answers at once with what was last made
        // and leaves the change waiting.
        m.save(&draft(Kind::Post, "now", "Now", "2030-03-03"))
            .expect("now");
        let held = lock(&f.memo);
        f.changed(
            &Arc::new(m.clone()),
            &Change {
                touched: &["now".to_owned()],
                whole: false,
            },
        );
        let read = f.docs();
        assert!(
            !read
                .feed
                .as_ref()
                .expect("feed")
                .body
                .contains("/posts/now")
        );
        assert!(lock(&f.pending).is_some(), "still waiting");
        drop(held);
        assert!(
            f.fresh()
                .feed
                .as_ref()
                .expect("feed")
                .body
                .contains("/posts/now")
        );
    }

    #[test]
    fn a_change_makes_new_documents_with_new_tags() {
        let mut m = Manifest::sample();
        let f = site(&m);
        let before = f.fresh();
        f.build(&m);
        let same = f.fresh();
        assert_eq!(before.feed, same.feed, "the same content, the same tag");
        assert_eq!(before.sitemap, same.sitemap);
        m.save(&draft(Kind::Post, "fresh", "Fresh", "2030-01-01"))
            .expect("fresh");
        f.build(&m);
        let after = f.fresh();
        let (b, a) = (
            before.feed.clone().expect("b"),
            after.feed.clone().expect("a"),
        );
        assert_ne!(b.tag, a.tag);
        assert!(a.body.contains("/posts/fresh"));
        assert_ne!(
            before.sitemap.clone().expect("b").tag,
            after.sitemap.clone().expect("a").tag
        );
        assert_eq!(
            before.robots, after.robots,
            "robots doesn't depend on content"
        );
        assert_eq!(a.tag.len(), 16);
    }
}
