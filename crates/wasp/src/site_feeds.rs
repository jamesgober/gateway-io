//! The site's feed, sitemap and robots file (G-150): `GET /feed.xml` (an
//! Atom feed of the newest posts), `GET /sitemap.xml` and `GET /robots.txt`.
//!
//! All three are made when the content is loaded and again each time it
//! changes (a save, an edit, a delete), never per request: a request reads
//! the finished document and its tag. Each answers `304 Not Modified` to an
//! `If-None-Match` that names its current tag.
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

use std::sync::{Arc, PoisonError, RwLock};

use crate::content::{Entry, HOME, Manifest};
use crate::site_search::left_out;

/// The most posts the feed lists, newest first.
pub(crate) const FEED_MAX: usize = 20;

/// The feed's path on the site.
pub(crate) const FEED_PATH: &str = "/feed.xml";

/// The sitemap's path on the site.
pub(crate) const SITEMAP_PATH: &str = "/sitemap.xml";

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
    pub(crate) feed: Option<Doc>,
    /// The sitemap (none on a development site).
    pub(crate) sitemap: Option<Doc>,
    /// The robots file.
    pub(crate) robots: Doc,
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
                robots: Doc::new(String::new()),
            })),
        };
        feeds.build(manifest);
        feeds
    }

    /// Makes the documents again from `manifest` (on every change).
    pub(crate) fn build(&self, manifest: &Manifest) {
        let all = manifest.all();
        let open = !self.origin.is_empty() && !self.private;
        let docs = Docs {
            feed: open.then(|| Doc::new(self.feed(&all))),
            sitemap: open.then(|| Doc::new(self.sitemap(&all))),
            robots: Doc::new(self.robots()),
        };
        *self.docs.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(docs);
    }

    /// The documents as they are now.
    pub(crate) fn docs(&self) -> Arc<Docs> {
        self.docs
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
    fn feed(&self, all: &[Arc<Entry>]) -> String {
        let posts: Vec<&Arc<Entry>> = all
            .iter()
            .filter(|e| e.kind == "post" && !left_out(e))
            .take(FEED_MAX)
            .collect();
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
    fn sitemap(&self, all: &[Arc<Entry>]) -> String {
        let mut out = String::with_capacity(256 + all.len() * 128);
        out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        out.push_str("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
        let home_hidden = all.iter().any(|e| {
            e.kind == "page" && e.slug == HOME && e.meta.robots.to_lowercase().contains("noindex")
        });
        if !home_hidden {
            out.push_str("  <url>\n");
            tag(
                &mut out,
                "    ",
                "loc",
                &self.absolute(&format!("{}/", self.base)),
            );
            out.push_str("  </url>\n");
        }
        for e in all.iter().filter(|e| !left_out(e)) {
            let at = self.absolute(&e.url);
            if self.canonical(e).is_some_and(|c| c != at) {
                continue;
            }
            out.push_str("  <url>\n");
            tag(&mut out, "    ", "loc", &at);
            if e.kind == "post" && crate::content::date_ok(&e.date) {
                tag(&mut out, "    ", "lastmod", &e.date);
            }
            out.push_str("  </url>\n");
        }
        out.push_str("</urlset>\n");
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
        let docs = f.docs();
        let feed = &docs.feed.as_ref().expect("a feed").body;
        assert_atom(feed);
        assert!(feed.contains("<entry>"), "the sample has posts: {feed}");
        // An empty site's feed is still a valid feed.
        let empty = site(&Manifest::new());
        assert_atom(&empty.docs().feed.as_ref().expect("a feed").body);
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
        let docs = f.docs();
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
        let map = site(&m).docs().sitemap.clone().expect("sitemap").body;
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
        let map = site(&m).docs().sitemap.clone().expect("sitemap").body;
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
        let docs = f.docs();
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
        let docs = dev.docs();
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
        let feed = f.docs().feed.clone().expect("feed").body;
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
        let feed = site(&m).docs().feed.clone().expect("feed").body;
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
        let r = f.docs().robots.body.clone();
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
    fn a_change_makes_new_documents_with_new_tags() {
        let mut m = Manifest::sample();
        let f = site(&m);
        let before = f.docs();
        f.build(&m);
        let same = f.docs();
        assert_eq!(before.feed, same.feed, "the same content, the same tag");
        assert_eq!(before.sitemap, same.sitemap);
        m.save(&draft(Kind::Post, "fresh", "Fresh", "2030-01-01"))
            .expect("fresh");
        f.build(&m);
        let after = f.docs();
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
