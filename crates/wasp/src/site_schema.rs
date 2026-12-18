//! Structured data for search engines: one JSON-LD block, put just before
//! the `</head>` of a public site's pages (`Head::json_ld`; no theme names it).
//!
//! - The home page says who runs the site (`Organization`: its name, address,
//!   and `site.logo` and `site.same_as` when set) and what the site is
//!   (`WebSite`, with its search).
//! - A page named in `site.faq_pages` lists its questions (`FAQPage`). A
//!   question is a paragraph whose first line ends with `?`; the lines under
//!   it are the answer. The page shows them as written, so what search
//!   engines read is what visitors see.
//!
//! Nothing is added to a private site, or to a site without hosts (the
//! addresses must be absolute).

use crate::content::{Entry, HOME};

/// The most links `same_as` takes.
const MAX_SAME_AS: usize = 20;

/// The most pages `faq_pages` names.
const MAX_FAQ_PAGES: usize = 100;

/// The most questions one page lists.
const MAX_QUESTIONS: usize = 100;

/// What the structured data says beyond the site's name and address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaSettings {
    /// The organization's logo: a site path (`/static/logo.png`) or an
    /// `https://` address; empty: none (`logo`).
    pub logo: String,
    /// The organization's other profiles, `https://` addresses (`same_as`).
    pub same_as: Vec<String>,
    /// The slugs of the pages whose questions are listed (`faq_pages`).
    pub faq_pages: Vec<String>,
    /// Where the site searches, from the host's root, asked with `?q=`
    /// (`search_path`); empty: the site's own `/search`.
    pub search_path: String,
}

impl SchemaSettings {
    /// Reads `{at}.logo`, `{at}.same_as`, `{at}.faq_pages` and
    /// `{at}.search_path`, each unset one from `or`.
    ///
    /// # Errors
    ///
    /// A value that is not what the key takes.
    pub fn from_config(
        config: &wasp_core::suite::config::Config,
        at: &str,
        or: &SchemaSettings,
    ) -> Result<SchemaSettings, String> {
        let e = |e: wasp_core::suite::Error| e.to_string();
        let logo: String = config
            .get_or(&format!("{at}.logo"), or.logo.clone())
            .map_err(e)?;
        if !logo.is_empty() && !site_path_or_https(&logo) {
            return Err(format!(
                "{at}.logo is a site path such as `/static/logo.png` or an https:// address, not `{logo}`"
            ));
        }
        let same_as: Vec<String> = config
            .get_or(&format!("{at}.same_as"), or.same_as.clone())
            .map_err(e)?;
        if same_as.len() > MAX_SAME_AS {
            return Err(format!(
                "{at}.same_as takes at most {MAX_SAME_AS} addresses"
            ));
        }
        if let Some(bad) = same_as.iter().find(|u| !https(u)) {
            return Err(format!(
                "{at}.same_as takes https:// addresses, not `{bad}`"
            ));
        }
        let faq_pages: Vec<String> = config
            .get_or(&format!("{at}.faq_pages"), or.faq_pages.clone())
            .map_err(e)?;
        if faq_pages.len() > MAX_FAQ_PAGES {
            return Err(format!(
                "{at}.faq_pages names at most {MAX_FAQ_PAGES} pages"
            ));
        }
        if let Some(bad) = faq_pages.iter().find(|s| !slug_ok(s)) {
            return Err(format!(
                "{at}.faq_pages names pages by slug (lower case letters, digits and `-`), not `{bad}`"
            ));
        }
        let search_path: String = config
            .get_or(&format!("{at}.search_path"), or.search_path.clone())
            .map_err(e)?;
        if !search_path.is_empty() && !search_path_ok(&search_path) {
            return Err(format!(
                "{at}.search_path is a path from the host's root such as `/boats/`, with no `?`, `#` or spaces, not `{search_path}`"
            ));
        }
        Ok(SchemaSettings {
            logo,
            same_as,
            faq_pages,
            search_path,
        })
    }
}

/// A path from the host's root: `/`, then up to 200 printable characters
/// that end neither the address nor its query.
fn search_path_ok(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && p.len() <= 200
        && p.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'"' | b'<' | b'>' | b'\\'))
}

fn https(u: &str) -> bool {
    u.len() > "https://".len()
        && u.starts_with("https://")
        && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn site_path_or_https(u: &str) -> bool {
    https(u)
        || (u.starts_with('/')
            && !u.starts_with("//")
            && !u.chars().any(|c| c.is_whitespace() || c.is_control()))
}

fn slug_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The site a block describes.
pub(crate) struct About<'a> {
    pub name: &'a str,
    /// `https://<host>`.
    pub origin: &'a str,
    /// The site's base (`/blog`), or empty.
    pub base: &'a str,
    pub schema: &'a SchemaSettings,
}

impl About<'_> {
    fn absolute(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("{}{}{path}", self.origin, self.base)
        } else {
            path.to_owned()
        }
    }

    /// The block for the page showing `entry` (the home page when `home`),
    /// whose canonical address is `canonical`; empty when it has nothing to
    /// say.
    pub(crate) fn block(&self, entry: Option<&Entry>, home: bool, canonical: &str) -> String {
        if self.origin.is_empty() {
            return String::new();
        }
        let mut items: Vec<String> = Vec::new();
        let root = format!("{}{}/", self.origin, self.base);
        if home {
            let mut org = String::from("{\"@type\":\"Organization\",\"@id\":");
            push_str(&mut org, &format!("{root}#organization"));
            org.push_str(",\"name\":");
            push_str(&mut org, self.name);
            org.push_str(",\"url\":");
            push_str(&mut org, &root);
            if !self.schema.logo.is_empty() {
                org.push_str(",\"logo\":");
                push_str(&mut org, &self.absolute(&self.schema.logo));
            }
            if !self.schema.same_as.is_empty() {
                org.push_str(",\"sameAs\":[");
                for (i, u) in self.schema.same_as.iter().enumerate() {
                    if i > 0 {
                        org.push(',');
                    }
                    push_str(&mut org, u);
                }
                org.push(']');
            }
            org.push('}');
            items.push(org);
            let mut site = String::from("{\"@type\":\"WebSite\",\"@id\":");
            push_str(&mut site, &format!("{root}#website"));
            site.push_str(",\"name\":");
            push_str(&mut site, self.name);
            site.push_str(",\"url\":");
            push_str(&mut site, &root);
            site.push_str(",\"publisher\":{\"@id\":");
            push_str(&mut site, &format!("{root}#organization"));
            site.push_str(
                "},\"potentialAction\":{\"@type\":\"SearchAction\",\"target\":{\"@type\":\"EntryPoint\",\"urlTemplate\":",
            );
            push_str(
                &mut site,
                &if self.schema.search_path.is_empty() {
                    format!(
                        "{}{}/search?q={{search_term_string}}",
                        self.origin, self.base
                    )
                } else {
                    format!(
                        "{}{}?q={{search_term_string}}",
                        self.origin, self.schema.search_path
                    )
                },
            );
            site.push_str("},\"query-input\":\"required name=search_term_string\"}}");
            items.push(site);
        }
        if let Some(e) = entry
            && e.kind == "page"
            && self.schema.faq_pages.contains(&e.slug)
        {
            let questions = questions(&e.text);
            if !questions.is_empty() {
                let mut faq = String::from("{\"@type\":\"FAQPage\"");
                if !canonical.is_empty() {
                    faq.push_str(",\"url\":");
                    push_str(&mut faq, canonical);
                }
                faq.push_str(",\"mainEntity\":[");
                for (i, (q, a)) in questions.iter().enumerate() {
                    if i > 0 {
                        faq.push(',');
                    }
                    faq.push_str("{\"@type\":\"Question\",\"name\":");
                    push_str(&mut faq, q);
                    faq.push_str(",\"acceptedAnswer\":{\"@type\":\"Answer\",\"text\":");
                    push_str(&mut faq, a);
                    faq.push_str("}}");
                }
                faq.push_str("]}");
                items.push(faq);
            }
        }
        if items.is_empty() {
            return String::new();
        }
        format!(
            "<script type=\"application/ld+json\">{{\"@context\":\"https://schema.org\",\"@graph\":[{}]}}</script>",
            items.join(",")
        )
    }
}

/// Whether `entry` is the home page's own entry.
pub(crate) fn is_home(entry: &Entry) -> bool {
    entry.kind == "page" && entry.slug == HOME
}

/// The questions of a page's text: each paragraph whose first line ends
/// with `?` and has lines under it, as (question, answer), in order.
pub(crate) fn questions(text: &str) -> Vec<(String, String)> {
    let text = text.replace("\r\n", "\n");
    let mut out = Vec::new();
    for para in text.split("\n\n") {
        let mut lines = para.lines().map(str::trim).filter(|l| !l.is_empty());
        let Some(q) = lines.next() else {
            continue;
        };
        if !q.ends_with('?') {
            continue;
        }
        let answer = lines.collect::<Vec<_>>().join(" ");
        if answer.is_empty() {
            continue;
        }
        out.push((q.to_owned(), answer));
        if out.len() == MAX_QUESTIONS {
            break;
        }
    }
    out
}

/// `s` as a JSON string that is also safe inside a `<script>` element: `<`,
/// `>` and `&` are escaped, so the text can never close the element.
fn push_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn about<'a>(schema: &'a SchemaSettings) -> About<'a> {
        About {
            name: "Fast \"Boats\"",
            origin: "https://boats.example",
            base: "",
            schema,
        }
    }

    #[cfg(feature = "store-nex")]
    fn page(slug: &str, text: &str) -> Entry {
        Entry {
            kind: "page".into(),
            slug: slug.into(),
            text: text.into(),
            ..Entry::default()
        }
    }

    // The JSON reader comes with nex-db.
    #[cfg(feature = "store-nex")]
    fn graph(block: &str) -> crate::json::Value {
        let inner = block
            .strip_prefix("<script type=\"application/ld+json\">")
            .and_then(|b| b.strip_suffix("</script>"))
            .expect("a script element");
        let v = crate::json::parse_answer(inner).expect("JSON");
        assert_eq!(
            v.get("@context").and_then(|c| c.as_str()),
            Some("https://schema.org")
        );
        v
    }

    #[test]
    #[cfg(feature = "store-nex")]
    fn the_home_page_says_who_and_what() {
        let schema = SchemaSettings {
            logo: "/static/logo.png".into(),
            same_as: vec!["https://social.example/fastboats".into()],
            faq_pages: Vec::new(),
            search_path: String::new(),
        };
        let block = about(&schema).block(None, true, "https://boats.example/");
        let v = graph(&block);
        let items = v.get("@graph").and_then(|g| g.as_arr()).unwrap();
        assert_eq!(items.len(), 2);
        let org = &items[0];
        assert_eq!(
            org.get("@type").and_then(|t| t.as_str()),
            Some("Organization")
        );
        assert_eq!(
            org.get("name").and_then(|t| t.as_str()),
            Some("Fast \"Boats\"")
        );
        assert_eq!(
            org.get("url").and_then(|t| t.as_str()),
            Some("https://boats.example/")
        );
        assert_eq!(
            org.get("logo").and_then(|t| t.as_str()),
            Some("https://boats.example/static/logo.png")
        );
        assert_eq!(
            org.get("sameAs").and_then(|t| t.as_arr()).map(<[_]>::len),
            Some(1)
        );
        let site = &items[1];
        assert_eq!(site.get("@type").and_then(|t| t.as_str()), Some("WebSite"));
        let target = site
            .get("potentialAction")
            .and_then(|a| a.get("target"))
            .and_then(|t| t.get("urlTemplate"))
            .and_then(|t| t.as_str());
        assert_eq!(
            target,
            Some("https://boats.example/search?q={search_term_string}")
        );
        // A site that searches somewhere else says where.
        let elsewhere = SchemaSettings {
            search_path: "/boats/".into(),
            ..schema.clone()
        };
        let a = About {
            base: "/blog",
            ..about(&elsewhere)
        };
        let v = graph(&a.block(None, true, ""));
        let items = v.get("@graph").and_then(|g| g.as_arr()).unwrap();
        let target = items[1]
            .get("potentialAction")
            .and_then(|a| a.get("target"))
            .and_then(|t| t.get("urlTemplate"))
            .and_then(|t| t.as_str());
        assert_eq!(
            target,
            Some("https://boats.example/boats/?q={search_term_string}"),
            "from the host's root, not under the base"
        );
    }

    #[test]
    #[cfg(feature = "store-nex")]
    fn a_base_is_in_every_address() {
        let schema = SchemaSettings::default();
        let a = About {
            base: "/blog",
            ..about(&schema)
        };
        let v = graph(&a.block(None, true, ""));
        let items = v.get("@graph").and_then(|g| g.as_arr()).unwrap();
        assert_eq!(
            items[0].get("url").and_then(|t| t.as_str()),
            Some("https://boats.example/blog/")
        );
        assert!(!a.block(None, true, "").contains("\"logo\""));
    }

    #[test]
    #[cfg(feature = "store-nex")]
    fn a_listed_page_lists_its_questions() {
        let schema = SchemaSettings {
            faq_pages: vec!["dealers".into()],
            ..SchemaSettings::default()
        };
        let text = "Dealers list for free during early access.\n\nWhat does it cost?\nNothing while we are in early access.\nAfter that, plans start low.\n\nNot a question.\nJust text.\n\nDo I retype my inventory?\r\nNo: we read your feed.\n\nA lone line?";
        let e = page("dealers", text);
        let block = about(&schema).block(Some(&e), false, "https://boats.example/dealers");
        let v = graph(&block);
        let items = v.get("@graph").and_then(|g| g.as_arr()).unwrap();
        assert_eq!(items.len(), 1);
        let faq = &items[0];
        assert_eq!(faq.get("@type").and_then(|t| t.as_str()), Some("FAQPage"));
        let qs = faq.get("mainEntity").and_then(|m| m.as_arr()).unwrap();
        assert_eq!(qs.len(), 2);
        assert_eq!(
            qs[0].get("name").and_then(|t| t.as_str()),
            Some("What does it cost?")
        );
        assert_eq!(
            qs[0]
                .get("acceptedAnswer")
                .and_then(|a| a.get("text"))
                .and_then(|t| t.as_str()),
            Some("Nothing while we are in early access. After that, plans start low.")
        );
        assert_eq!(
            qs[1].get("name").and_then(|t| t.as_str()),
            Some("Do I retype my inventory?")
        );
        // Not listed: nothing.
        assert_eq!(
            about(&schema).block(Some(&page("about", text)), false, ""),
            ""
        );
        // Listed, but no questions: nothing.
        assert_eq!(
            about(&schema).block(Some(&page("dealers", "Plain.")), false, ""),
            ""
        );
    }

    #[test]
    fn questions_are_paragraphs_that_ask_and_answer() {
        let q = questions(
            "Intro.\n\nWhy?\nBecause.\nReally.\n\nNo answer?\n\n  How much? \r\n  Free. ",
        );
        assert_eq!(
            q,
            vec![
                ("Why?".to_owned(), "Because. Really.".to_owned()),
                ("How much?".to_owned(), "Free.".to_owned()),
            ]
        );
        let many = "Q?\nA.\n\n".repeat(MAX_QUESTIONS + 5);
        assert_eq!(questions(&many).len(), MAX_QUESTIONS);
    }

    #[test]
    fn nothing_without_an_origin() {
        let schema = SchemaSettings::default();
        let a = About {
            origin: "",
            ..about(&schema)
        };
        assert_eq!(a.block(None, true, ""), "");
    }

    #[test]
    #[cfg(feature = "store-nex")]
    fn text_can_never_close_the_script() {
        let schema = SchemaSettings {
            faq_pages: vec!["x".into()],
            ..SchemaSettings::default()
        };
        let a = About {
            name: "</script><script>alert(1)</script> & co",
            ..about(&schema)
        };
        let e = page("x", "Is <b> safe?\n</script> & \u{2028} yes");
        let block = a.block(Some(&e), true, "");
        let inner =
            &block["<script type=\"application/ld+json\">".len()..block.len() - "</script>".len()];
        assert!(!inner.contains('<') && !inner.contains('>') && !inner.contains('&'));
        assert!(!inner.contains('\u{2028}'));
        let v = graph(&block);
        let items = v.get("@graph").and_then(|g| g.as_arr()).unwrap();
        assert_eq!(
            items[0].get("name").and_then(|t| t.as_str()),
            Some("</script><script>alert(1)</script> & co")
        );
    }

    #[test]
    fn settings_are_checked() {
        let read = |text: &str| {
            let config = wasp_core::suite::config::Config::from_text(text).unwrap();
            SchemaSettings::from_config(&config, "site", &SchemaSettings::default())
        };
        let ok = read("[site]\nlogo = \"/static/logo.png\"\nsame_as = [\"https://a.example/x\"]\nfaq_pages = [\"dealers\", \"home\"]\n").unwrap();
        assert_eq!(ok.faq_pages, vec!["dealers".to_owned(), "home".to_owned()]);
        assert_eq!(ok.search_path, "");
        assert_eq!(
            read("[site]\nsearch_path = \"/boats/\"\n")
                .unwrap()
                .search_path,
            "/boats/"
        );
        for bad in [
            "boats/",
            "//evil.example/",
            "/a?b",
            "/a#b",
            "/a b",
            "/a\\\"b",
            "/<x>",
        ] {
            let text = format!("[site]\nsearch_path = {bad:?}\n");
            let Ok(config) = wasp_core::suite::config::Config::from_text(&text) else {
                continue;
            };
            assert!(
                SchemaSettings::from_config(&config, "site", &SchemaSettings::default())
                    .unwrap_err()
                    .contains("site.search_path"),
                "{bad}"
            );
        }
        assert!(
            read("[site]\nlogo = \"javascript:alert(1)\"\n")
                .unwrap_err()
                .contains("site.logo")
        );
        assert!(read("[site]\nlogo = \"//evil.example/x.png\"\n").is_err());
        assert!(
            read("[site]\nsame_as = [\"http://a.example\"]\n")
                .unwrap_err()
                .contains("site.same_as")
        );
        assert!(
            read("[site]\nfaq_pages = [\"Dealers\"]\n")
                .unwrap_err()
                .contains("site.faq_pages")
        );
        assert_eq!(read("").unwrap(), SchemaSettings::default());
    }
}
