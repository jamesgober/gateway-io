//! Site search (G-148): `GET /search?q=` finds the posts and pages whose
//! title, summary or text hold every word asked, in any case.
//!
//! The content is public, so every visitor searches the same entries: all
//! of them but the home page's text and any page its author marked
//! `noindex`. A title match ranks above a summary match, which ranks above
//! one in the text; equal ones put the newest post first. At most
//! [`RESULTS_MAX`] are shown. The question is cut at [`Q_MAX`] characters
//! and [`WORDS_MAX`] words, and the page tells search engines not to index
//! it.

use std::sync::Arc;

use crate::content::{Entry, HOME};
use crate::theme::SearchHit;

/// The most characters of a question read.
pub(crate) const Q_MAX: usize = 100;

/// The most words of a question used.
pub(crate) const WORDS_MAX: usize = 8;

/// The most results shown.
pub(crate) const RESULTS_MAX: usize = 50;

/// About how many characters a result's excerpt has.
const EXCERPT: usize = 160;

/// The question `q` cut at its longest.
pub(crate) fn asked(q: &str) -> String {
    q.chars().take(Q_MAX).collect::<String>().trim().to_owned()
}

/// The words of `q`, lowercased, each once, at most [`WORDS_MAX`].
pub(crate) fn words(q: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in asked(q).split_whitespace() {
        let w = w.to_lowercase();
        if !out.contains(&w) {
            out.push(w);
        }
        if out.len() == WORDS_MAX {
            break;
        }
    }
    out
}

/// Whether search leaves `e` out: the home page's text, and anything its
/// author asked search engines not to index.
fn left_out(e: &Entry) -> bool {
    (e.kind == "page" && e.slug == HOME) || e.meta.robots.to_lowercase().contains("noindex")
}

/// What matches `words` among `entries`, the best first, at most
/// [`RESULTS_MAX`]; and whether more matched.
pub(crate) fn search(entries: &[Arc<Entry>], words: &[String]) -> (Vec<SearchHit>, bool) {
    if words.is_empty() {
        return (Vec::new(), false);
    }
    let mut found: Vec<(u32, &Entry)> = Vec::new();
    for e in entries.iter().filter(|e| !left_out(e)) {
        let title = e.title.to_lowercase();
        let summary = e.summary.to_lowercase();
        let text = e.text.to_lowercase();
        let mut score = 0u32;
        let mut all = true;
        for w in words {
            let here = 6 * u32::from(title.contains(w.as_str()))
                + 3 * u32::from(summary.contains(w.as_str()))
                + text.matches(w.as_str()).take(3).count() as u32;
            if here == 0 {
                all = false;
                break;
            }
            score += here;
        }
        if all {
            found.push((score, e));
        }
    }
    found.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.date.cmp(&a.1.date))
            .then_with(|| a.1.title.cmp(&b.1.title))
    });
    let more = found.len() > RESULTS_MAX;
    let hits = found
        .into_iter()
        .take(RESULTS_MAX)
        .map(|(_, e)| SearchHit {
            title: e.title.clone(),
            url: e.url.clone(),
            kind: e.kind.clone(),
            date: e.date.clone(),
            summary: if e.summary.is_empty() {
                excerpt(&e.text, words)
            } else {
                e.summary.clone()
            },
        })
        .collect();
    (hits, more)
}

/// About [`EXCERPT`] characters of `text` from a little before the first
/// of `words` in it, on one line, without the marks of the text format.
fn excerpt(text: &str, words: &[String]) -> String {
    let chars: Vec<char> = text
        .chars()
        .filter(|c| !matches!(c, '*' | '#' | '`' | '>'))
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let lower: Vec<char> = chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect();
    let at = words
        .iter()
        .filter_map(|w| {
            let w: Vec<char> = w.chars().collect();
            (!w.is_empty() && w.len() <= lower.len())
                .then(|| lower.windows(w.len()).position(|x| x == w.as_slice()))
                .flatten()
        })
        .min()
        .unwrap_or(0);
    let start = at.saturating_sub(40);
    let end = (start + EXCERPT).min(chars.len());
    let mut out: String = chars[start..end].iter().collect();
    out = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if start > 0 {
        out.insert(0, '\u{2026}');
    }
    if end < chars.len() {
        out.push('\u{2026}');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        kind: &str,
        slug: &str,
        title: &str,
        summary: &str,
        text: &str,
        date: &str,
    ) -> Arc<Entry> {
        Arc::new(Entry {
            kind: kind.to_owned(),
            slug: slug.to_owned(),
            title: title.to_owned(),
            url: format!("/{slug}"),
            summary: summary.to_owned(),
            text: text.to_owned(),
            date: date.to_owned(),
            ..Entry::default()
        })
    }

    #[test]
    fn a_question_is_cut_into_words_once_each() {
        assert_eq!(words("  Rust  rust WASP "), vec!["rust", "wasp"]);
        assert!(words("   ").is_empty());
        assert_eq!(words("a b c d e f g h i j").len(), WORDS_MAX);
        assert_eq!(asked(&"x".repeat(500)).chars().count(), Q_MAX);
    }

    #[test]
    fn every_word_must_match_and_the_title_ranks_first() {
        let all = vec![
            entry(
                "post",
                "a",
                "Gateway notes",
                "",
                "the passport goes back",
                "2026-11-01",
            ),
            entry(
                "post",
                "b",
                "The passport",
                "One per request",
                "the gateway hands it out",
                "2026-11-09",
            ),
            entry(
                "page",
                "c",
                "About",
                "",
                "nothing about passports or gateways here",
                "",
            ),
        ];
        let (hits, more) = search(&all, &words("PASSPORT gateway"));
        assert!(!more);
        let titles: Vec<&str> = hits.iter().map(|h| h.title.as_str()).collect();
        assert_eq!(titles, vec!["The passport", "Gateway notes", "About"]);
        let (hits, _) = search(&all, &words("passport nowhere"));
        assert!(hits.is_empty(), "every word must match");
        assert!(search(&all, &[]).0.is_empty());
    }

    #[test]
    fn the_home_text_and_noindex_pages_are_left_out() {
        let mut hidden = Entry {
            kind: "page".to_owned(),
            slug: "private-ish".to_owned(),
            title: "Hidden words".to_owned(),
            ..Entry::default()
        };
        hidden.meta.robots = "NoIndex, follow".to_owned();
        let all = vec![
            entry("page", HOME, "Welcome words", "", "", ""),
            Arc::new(hidden),
            entry("post", "seen", "Seen words", "", "", "2026-11-02"),
        ];
        let (hits, _) = search(&all, &words("words"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Seen words");
    }

    #[test]
    fn many_matches_are_cut_and_said_so() {
        let all: Vec<Arc<Entry>> = (0..RESULTS_MAX + 5)
            .map(|i| {
                entry(
                    "post",
                    &format!("p{i}"),
                    "Same",
                    "",
                    "",
                    &format!("2026-11-{:02}", i % 28 + 1),
                )
            })
            .collect();
        let (hits, more) = search(&all, &words("same"));
        assert_eq!(hits.len(), RESULTS_MAX);
        assert!(more);
    }

    #[test]
    fn without_a_summary_a_result_shows_the_words_around_the_match() {
        let text = format!(
            "{} The **Passport** is returned. {}",
            "lead ".repeat(30),
            "tail ".repeat(60)
        );
        let all = vec![entry("post", "x", "X", "", &text, "2026-11-01")];
        let (hits, _) = search(&all, &words("passport"));
        let s = &hits[0].summary;
        assert!(s.contains("The Passport is returned."), "{s}");
        assert!(s.starts_with('\u{2026}') && s.ends_with('\u{2026}'), "{s}");
        assert!(s.chars().count() <= EXCERPT + 2, "{s}");
    }
}
