//! Site search (G-148): `GET /search?q=` finds the posts and pages that
//! hold every word asked, from a word index the content keeps.
//!
//! The index is built when the content is loaded and again each time it
//! changes (a save, an edit, a delete), never per request: a search looks
//! up its words and reads only the entries they name. It holds only what
//! every visitor may read, so what is left out can't show in results,
//! counts, excerpts or timing: the home page's text and anything whose
//! `robots` says `noindex`. (The content has no drafts or members-only
//! entries yet; when it does, they are left out here the same way.)
//!
//! Words are runs of letters and digits, lowercased, at most
//! [`TERM_MAX`] characters. A word of two or more characters asked also
//! matches the indexed words it starts (`pass` finds `passport`), at most
//! [`PREFIX_TERMS`] of them. A title match ranks above a summary match,
//! which ranks above one in the text; equal ones put the newest post
//! first. The question is cut at [`Q_MAX`] characters and [`WORDS_MAX`]
//! words, and at most [`RESULTS_MAX`] results are shown.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::content::{Entry, HOME};
use crate::shards::Shards;
use crate::theme::SearchHit;

/// The most characters of a question read.
pub(crate) const Q_MAX: usize = 100;

/// The most words of a question used.
pub(crate) const WORDS_MAX: usize = 8;

/// The most results shown.
pub(crate) const RESULTS_MAX: usize = 50;

/// The longest word indexed or asked, in characters.
pub(crate) const TERM_MAX: usize = 40;

/// The most indexed words one asked word stands for as a prefix.
pub(crate) const PREFIX_TERMS: usize = 200;

/// The most different words indexed from one entry's text (its title and
/// summary always are).
pub(crate) const TEXT_TERMS_MAX: usize = 20_000;

/// About how many characters a result's excerpt has.
const EXCERPT: usize = 160;

/// Searches one client address may make in [`LIMIT_WINDOW`].
pub(crate) const LIMIT: u32 = 60;

/// The window of [`LIMIT`].
pub(crate) const LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Client addresses tracked at once; past it the stalest go.
const TRACKED: usize = 10_000;

/// The question `q` cut at its longest.
pub(crate) fn asked(q: &str) -> String {
    q.chars().take(Q_MAX).collect::<String>().trim().to_owned()
}

/// The words of `text`: runs of letters and digits, lowercased, each at
/// most [`TERM_MAX`] characters (longer ones are not words).
fn terms(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty() && w.chars().count() <= TERM_MAX)
        .map(str::to_lowercase)
}

/// The words of the question `q`, each once, at most [`WORDS_MAX`].
pub(crate) fn words(q: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in terms(&asked(q)) {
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
pub(crate) fn left_out(e: &Entry) -> bool {
    (e.kind == "page" && e.slug == HOME) || e.meta.robots.to_lowercase().contains("noindex")
}

/// Where a word is in one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Posting {
    /// The entry's place in [`Index::entries`].
    entry: u32,
    /// What the word scores there: 6 in the title, 3 in the summary, and 1
    /// for each time in the text, up to 3.
    score: u8,
}

/// Entry places to a chunk, of a word's list and of the entry list: a
/// change copies only the chunks holding the places it changes. Measured
/// at 50,000 and 200,000 entries: 1,024 changed four entries in 2.6 and
/// 4.7 ms, 256 in 1.3 and 6.3 ms, 4,096 in about 10 ms at 50,000, with
/// less memory the larger the chunk. Tests use small chunks so changes
/// cross chunk edges often.
pub(crate) const CHUNK: usize = if cfg!(test) { 8 } else { 1024 };

/// The chunk place `at` is in.
fn chunk_of(at: u32) -> u32 {
    at / CHUNK as u32
}

/// One word's postings in chunks of [`CHUNK`] places, by chunk number;
/// each chunk's postings by place.
type Postings = Vec<(u32, Arc<[Posting]>)>;

/// The words that begin with the same three characters (or one shorter
/// word), shared until one of them changes.
type Words = BTreeMap<Box<str>, Arc<Postings>>;

/// The group `word` is in: its first three characters, 21 bits each (a
/// character is at most `0x10FFFF`), 0 past its end. Groups in key order
/// hold their words in the order one map of every word would.
fn group(word: &str) -> u64 {
    let mut c = word.chars().map(|c| u64::from(u32::from(c)));
    let a = c.next().unwrap_or(0);
    let b = c.next().unwrap_or(0);
    let d = c.next().unwrap_or(0);
    (a << 42) | (b << 21) | d
}

/// The word index of what every visitor may read.
///
/// A save changes it instead of building it again (G-166): the saved
/// entry's words are taken out and put back. Everything else is shared
/// with the index before: the entry list and each word's list are in
/// chunks of [`CHUNK`] places, the words in groups, and the slugs in
/// parts, and a change copies only the chunks, groups and parts it
/// touches, so a publish costs what changed, not what the site holds. A
/// removed entry leaves its place empty until a quarter of the places are
/// empty; then the index is built again from what it holds.
#[derive(Debug, Default, Clone)]
pub struct Index {
    /// Entries by place, [`CHUNK`] places to a shared chunk.
    entries: Vec<Arc<Vec<Option<Arc<Entry>>>>>,
    /// Places in `entries`, empty ones too.
    slots: usize,
    /// Each indexed entry's place, by slug (one slug, one entry).
    places: Shards<u32>,
    /// Word lists by group of their first three characters (see
    /// [`group`]).
    words: BTreeMap<u64, Arc<Words>>,
    /// How many words there are.
    word_total: usize,
    /// Empty places in `entries`.
    empty: usize,
}

/// What each word of `e` scores there: 6 in the title, 3 in the summary,
/// and 1 for each time in the text (up to 3), added.
fn scores(e: &Entry) -> HashMap<String, u8> {
    let mut here: HashMap<String, u8> = HashMap::new();
    for w in terms(&e.title) {
        let s = here.entry(w).or_insert(0);
        *s = (*s).max(6);
    }
    for w in terms(&e.summary) {
        let s = here.entry(w).or_insert(0);
        if *s < 6 {
            *s = (*s).max(3);
        }
    }
    let mut text: HashMap<String, u8> = HashMap::new();
    for w in terms(&e.text) {
        if text.len() >= TEXT_TERMS_MAX && !text.contains_key(&w) {
            continue;
        }
        let n = text.entry(w).or_insert(0);
        *n = (*n + 1).min(3);
    }
    for (w, n) in text {
        let s = here.entry(w).or_insert(0);
        *s = s.saturating_add(n);
    }
    here
}

impl Index {
    /// How many words the index holds.
    pub(crate) fn word_count(&self) -> usize {
        self.word_total
    }

    /// The entry at place `at`, if one is there.
    fn entry_at(&self, at: u32) -> Option<&Arc<Entry>> {
        let at = at as usize;
        self.entries
            .get(at / CHUNK)
            .and_then(|c| c.get(at % CHUNK))
            .and_then(Option::as_ref)
    }

    /// Puts `e` at place `at`, copying its chunk if it is shared; what was
    /// there.
    fn set(&mut self, at: u32, e: Option<Arc<Entry>>) -> Option<Arc<Entry>> {
        let at = at as usize;
        std::mem::replace(
            &mut Arc::make_mut(&mut self.entries[at / CHUNK])[at % CHUNK],
            e,
        )
    }

    /// A new empty place at the end; `None` past `u32::MAX` places.
    fn push_place(&mut self) -> Option<u32> {
        let at = u32::try_from(self.slots).ok()?;
        if self.slots.is_multiple_of(CHUNK) {
            self.entries.push(Arc::new(Vec::with_capacity(CHUNK)));
        }
        Arc::make_mut(self.entries.last_mut()?).push(None);
        self.slots += 1;
        Some(at)
    }

    /// The index of `entries`, leaving out what search never shows.
    #[must_use]
    pub fn build(entries: &[Arc<Entry>]) -> Index {
        let mut index = Index::default();
        let mut lists: HashMap<String, Vec<Posting>> = HashMap::new();
        for e in entries.iter().filter(|e| !left_out(e)) {
            let Some(at) = index.push_place() else {
                break;
            };
            for (w, score) in scores(e) {
                lists
                    .entry(w)
                    .or_default()
                    .push(Posting { entry: at, score });
            }
            index.places.insert(e.slug.clone(), at);
            index.set(at, Some(e.clone()));
        }
        index.word_total = lists.len();
        for (w, list) in lists {
            // Places only grow above, so each list is in place order.
            let chunks: Postings = list
                .chunk_by(|a, b| chunk_of(a.entry) == chunk_of(b.entry))
                .map(|run| (chunk_of(run[0].entry), Arc::from(run)))
                .collect();
            Arc::make_mut(index.words.entry(group(&w)).or_default())
                .insert(w.into_boxed_str(), Arc::new(chunks));
        }
        index
    }

    /// This index with the entries `touched` (by slug) as `shown` says
    /// the site now shows them: each one's words taken out, and put back
    /// when it is shown and search may show it. Only the chunks, groups and
    /// parts those entries are in are copied; the rest are shared with this
    /// index.
    #[must_use]
    pub(crate) fn change(
        &self,
        touched: &[&str],
        shown: impl Fn(&str) -> Option<Arc<Entry>>,
    ) -> Index {
        let mut next = self.clone();
        let mut slugs: Vec<&str> = touched.to_vec();
        slugs.sort_unstable();
        slugs.dedup();
        // The places emptied; and for each word, the chunks it loses
        // places in and the postings it gains.
        let mut freed: Vec<u32> = Vec::new();
        let mut lists: HashMap<String, (Vec<u32>, Vec<Posting>)> = HashMap::new();
        for slug in &slugs {
            let Some(at) = next.places.remove(slug) else {
                continue;
            };
            if let Some(old) = next.set(at, None) {
                for w in scores(&old).into_keys() {
                    lists.entry(w).or_default().0.push(chunk_of(at));
                }
                next.empty += 1;
                freed.push(at);
            }
        }
        let mut gone: Vec<u32> = freed.clone();
        gone.sort_unstable();
        for slug in &slugs {
            let Some(e) = shown(slug).filter(|e| !left_out(e)) else {
                continue;
            };
            let at = if let Some(at) = freed.pop() {
                next.empty -= 1;
                at
            } else {
                let Some(at) = next.push_place() else {
                    break;
                };
                at
            };
            for (w, score) in scores(&e) {
                lists
                    .entry(w)
                    .or_default()
                    .1
                    .push(Posting { entry: at, score });
            }
            next.places.insert(e.slug.clone(), at);
            next.set(at, Some(e));
        }
        for (w, (lost, gained)) in lists {
            next.relist(w, &lost, &gained, &gone);
        }
        // A quarter of the places empty: built again from what it holds.
        if next.empty > next.slots / 4 {
            let held: Vec<Arc<Entry>> = next
                .entries
                .iter()
                .flat_map(|c| c.iter().flatten().cloned())
                .collect();
            return Index::build(&held);
        }
        next
    }

    /// `word`'s list with the places `gone` (in order) taken out of the
    /// chunks `lost` and the postings `gained` added, copying only those
    /// chunks.
    fn relist(&mut self, word: String, lost: &[u32], gained: &[Posting], gone: &[u32]) {
        let key: Box<str> = word.into_boxed_str();
        let at = group(&key);
        let words = Arc::make_mut(self.words.entry(at).or_default());
        let had = words.contains_key(&key);
        let list = Arc::make_mut(words.entry(key.clone()).or_default());
        let mut chunks: Vec<u32> = lost.to_vec();
        chunks.extend(gained.iter().map(|p| chunk_of(p.entry)));
        chunks.sort_unstable();
        chunks.dedup();
        for c in chunks {
            let found = list.binary_search_by_key(&c, |(n, _)| *n);
            let mut kept: Vec<Posting> = Vec::new();
            if let Ok(i) = found {
                // Both in place order: step past the few places gone.
                let lo = gone.partition_point(|&g| chunk_of(g) < c);
                let hi = gone.partition_point(|&g| chunk_of(g) <= c);
                let mut out = gone[lo..hi].iter().peekable();
                kept.reserve(list[i].1.len() + gained.len());
                for p in list[i].1.iter() {
                    while out.next_if(|&&g| g < p.entry).is_some() {}
                    if out.next_if(|&&g| g == p.entry).is_none() {
                        kept.push(*p);
                    }
                }
            }
            kept.extend(gained.iter().filter(|p| chunk_of(p.entry) == c));
            kept.sort_unstable_by_key(|p| p.entry);
            match (found, kept.is_empty()) {
                (Ok(i), true) => {
                    list.remove(i);
                }
                (Ok(i), false) => list[i].1 = Arc::from(kept),
                (Err(_), true) => {}
                (Err(i), false) => list.insert(i, (c, Arc::from(kept))),
            }
        }
        let now = !list.is_empty();
        if !now {
            words.remove(&key);
        }
        let group_empty = words.is_empty();
        match (had, now) {
            (true, false) => self.word_total -= 1,
            (false, true) => self.word_total += 1,
            _ => {}
        }
        if group_empty {
            self.words.remove(&at);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots - self.empty
    }

    /// Whether `word` is indexed.
    #[cfg(test)]
    fn has_word(&self, word: &str) -> bool {
        self.words
            .get(&group(word))
            .is_some_and(|w| w.contains_key(word))
    }

    /// Each entry's best score for `word`: the word itself, and for two or
    /// more characters the words it starts.
    fn lookup(&self, word: &str) -> HashMap<u32, u32> {
        let mut out: HashMap<u32, u32> = HashMap::new();
        let mut add = |list: &Postings| {
            for (_, chunk) in list {
                for p in chunk.iter() {
                    let s = out.entry(p.entry).or_insert(0);
                    *s = (*s).max(u32::from(p.score));
                }
            }
        };
        let n = word.chars().count();
        if n < 2 {
            if let Some(list) = self.words.get(&group(word)).and_then(|w| w.get(word)) {
                add(list);
            }
        } else if n == 2 {
            // Every group of words starting with these two, in order.
            let first = group(word);
            for (_, list) in self
                .words
                .range(first..=first | 0x1F_FFFF)
                .flat_map(|(_, w)| w.iter())
                .take(PREFIX_TERMS)
            {
                add(list);
            }
        } else if let Some(words) = self.words.get(&group(word)) {
            for (_, list) in words
                .range::<str, _>((std::ops::Bound::Included(word), std::ops::Bound::Unbounded))
                .take_while(|(w, _)| w.starts_with(word))
                .take(PREFIX_TERMS)
            {
                add(list);
            }
        }
        out
    }

    /// What holds every one of `words`, the best first, at most
    /// [`RESULTS_MAX`]; and whether more matched.
    #[must_use]
    pub fn search(&self, words: &[String]) -> (Vec<SearchHit>, bool) {
        let mut found: Option<HashMap<u32, u32>> = None;
        for w in words {
            let here = self.lookup(w);
            found = Some(match found {
                None => here,
                Some(so_far) => so_far
                    .into_iter()
                    .filter_map(|(e, s)| here.get(&e).map(|t| (e, s + t)))
                    .collect(),
            });
            if found.as_ref().is_some_and(HashMap::is_empty) {
                break;
            }
        }
        let mut found: Vec<(u32, &Entry)> = found
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(e, s)| self.entry_at(e).map(|x| (s, x.as_ref())))
            .collect();
        let best = |a: &(u32, &Entry), b: &(u32, &Entry)| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.date.cmp(&a.1.date))
                .then_with(|| a.1.title.cmp(&b.1.title))
                .then_with(|| a.1.url.cmp(&b.1.url))
        };
        // Only the ones shown are put in order.
        let more = found.len() > RESULTS_MAX;
        if more {
            found.select_nth_unstable_by(RESULTS_MAX - 1, best);
            found.truncate(RESULTS_MAX);
        }
        found.sort_by(best);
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

/// Searches per client address: at most [`LIMIT`] in [`LIMIT_WINDOW`].
#[derive(Debug, Default)]
pub(crate) struct Limiter(Mutex<HashMap<IpAddr, (Instant, u32)>>);

impl Limiter {
    /// Counts one search from `client`: `Err` with how long to wait when it
    /// is over the limit.
    pub(crate) fn admit(&self, client: IpAddr, now: Instant) -> Result<(), Duration> {
        self.admit_up_to(client, now, LIMIT)
    }

    /// The same, at most `limit` in [`LIMIT_WINDOW`].
    pub(crate) fn admit_up_to(
        &self,
        client: IpAddr,
        now: Instant,
        limit: u32,
    ) -> Result<(), Duration> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= TRACKED && !map.contains_key(&client) {
            map.retain(|_, (since, _)| now.duration_since(*since) < LIMIT_WINDOW);
            if map.len() >= TRACKED
                && let Some(a) = map.iter().min_by_key(|(_, (s, _))| *s).map(|(a, _)| *a)
            {
                map.remove(&a);
            }
        }
        let entry = map.entry(client).or_insert((now, 0));
        if now.duration_since(entry.0) >= LIMIT_WINDOW {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 <= limit {
            Ok(())
        } else {
            Err(LIMIT_WINDOW.saturating_sub(now.duration_since(entry.0)))
        }
    }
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

    fn titles(hits: &[SearchHit]) -> Vec<&str> {
        hits.iter().map(|h| h.title.as_str()).collect()
    }

    #[test]
    fn a_question_is_cut_into_words_once_each() {
        assert_eq!(words("  Rust  rust, WASP! "), vec!["rust", "wasp"]);
        assert_eq!(words("rust-lang"), vec!["rust", "lang"]);
        assert!(words("   ").is_empty());
        assert!(words("<>&").is_empty());
        assert_eq!(words("a b c d e f g h i j").len(), WORDS_MAX);
        assert_eq!(asked(&"x".repeat(500)).chars().count(), Q_MAX);
        assert!(
            words(&"y".repeat(TERM_MAX + 1)).is_empty(),
            "too long to be a word"
        );
    }

    #[test]
    fn every_word_must_match_and_the_title_ranks_first() {
        let index = Index::build(&[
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
        ]);
        let (hits, more) = index.search(&words("PASSPORT gateway"));
        assert!(!more);
        assert_eq!(
            titles(&hits),
            vec!["The passport", "Gateway notes", "About"]
        );
        let (hits, _) = index.search(&words("passport nowhere"));
        assert!(hits.is_empty(), "every word must match");
        assert!(index.search(&[]).0.is_empty());
        // A short word matches only itself, never every word it starts.
        assert!(index.search(&words("p")).0.is_empty());
        assert_eq!(index.search(&words("pass")).0.len(), 3);
    }

    #[test]
    fn what_search_never_shows_is_not_in_the_index() {
        let mut hidden = Entry {
            kind: "page".to_owned(),
            slug: "out-of-the-way".to_owned(),
            title: "Hidden words".to_owned(),
            text: "secretword".to_owned(),
            ..Entry::default()
        };
        hidden.meta.robots = "NoIndex, follow".to_owned();
        let index = Index::build(&[
            entry("page", HOME, "Welcome words", "", "homeword", ""),
            Arc::new(hidden),
            entry("post", "seen", "Seen words", "", "", "2026-11-02"),
        ]);
        assert_eq!(index.len(), 1, "left out before anything is counted");
        assert_eq!(titles(&index.search(&words("words")).0), vec!["Seen words"]);
        assert!(index.search(&words("secretword")).0.is_empty());
        assert!(index.search(&words("homeword")).0.is_empty());
        assert!(!index.has_word("secretword"));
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
        let (hits, more) = Index::build(&all).search(&words("same"));
        assert_eq!(hits.len(), RESULTS_MAX);
        assert!(more);
    }

    #[test]
    fn a_word_standing_for_many_is_bounded() {
        let text: String = (0..PREFIX_TERMS + 50)
            .map(|i| format!("ab{i:05} "))
            .collect();
        let late = format!("ab{:05}", PREFIX_TERMS + 40);
        let index = Index::build(&[
            entry("post", "many", "Many", "", &text, "2026-11-01"),
            entry("post", "late", "Late", "", &late, "2026-11-02"),
        ]);
        // Every word asked is read through at most PREFIX_TERMS words.
        assert_eq!(
            index.lookup("ab").len(),
            1,
            "only the first {PREFIX_TERMS} words: {:?}",
            index.lookup("ab")
        );
        assert_eq!(
            index.search(&words(&late)).0.len(),
            2,
            "the whole word still finds both"
        );
    }

    #[test]
    fn one_entry_indexes_a_bounded_number_of_words() {
        let text: String = (0..TEXT_TERMS_MAX + 10).map(|i| format!("w{i} ")).collect();
        let index = Index::build(&[entry("post", "big", "Big", "Sum", &text, "2026-11-01")]);
        assert_eq!(
            index.word_count(),
            TEXT_TERMS_MAX + 2,
            "the cap, plus title and summary"
        );
    }

    #[test]
    fn without_a_summary_a_result_shows_the_words_around_the_match() {
        let text = format!(
            "{} The **Passport** is returned. {}",
            "lead ".repeat(30),
            "tail ".repeat(60)
        );
        let index = Index::build(&[entry("post", "x", "X", "", &text, "2026-11-01")]);
        let (hits, _) = index.search(&words("passport"));
        let s = &hits[0].summary;
        assert!(s.contains("The Passport is returned."), "{s}");
        assert!(s.starts_with('\u{2026}') && s.ends_with('\u{2026}'), "{s}");
        assert!(s.chars().count() <= EXCERPT + 2, "{s}");
    }

    #[test]
    fn a_changed_index_finds_what_a_built_one_finds() {
        use crate::content::{Content, Draft, Kind, Manifest, Meta, Publish};
        let content = Content::new(Manifest::new());
        let vocabulary = [
            "hull", "twin", "outboard", "miami", "fountain", "console", "trailer", "diesel",
            "carbon", "stepped", "cabin", "keel",
        ];
        // A small fixed generator: the same run every time.
        let mut seed = 0x2545_f491_u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % n as u64).unwrap_or(0)
        };
        let mut slugs: Vec<String> = Vec::new();
        for step in 0..600 {
            let pick = |i: usize| vocabulary[i % vocabulary.len()];
            let title = format!("{} {} {step}", pick(next(12)), pick(next(12)));
            let summary = if next(3) == 0 {
                pick(next(12)).to_owned()
            } else {
                String::new()
            };
            let body = (0..1 + next(8))
                .map(|_| pick(next(12)))
                .collect::<Vec<_>>()
                .join(" ");
            let date = format!("2026-{:02}-{:02}", 1 + next(12), 1 + next(28));
            let robots = if next(6) == 0 { "noindex" } else { "" };
            let kind = if next(5) == 0 { Kind::Page } else { Kind::Post };
            let draft = |slug: &str| -> Result<(), crate::content::SaveError> {
                let d = Draft {
                    kind,
                    slug,
                    title: &title,
                    summary: &summary,
                    body: &body,
                    date: &date,
                    meta: Meta {
                        robots: robots.to_owned(),
                        ..Meta::default()
                    },
                    fields: Vec::new(),
                    publish: Publish::default(),
                };
                content.save(&d, content.snapshot().find_any(slug).map(|_| slug))
            };
            match next(10) {
                // A new entry.
                0..=3 => {
                    let slug = format!("entry-{step}");
                    draft(&slug).expect("new");
                    slugs.push(slug);
                }
                // An edit, kind and all.
                4..=6 if !slugs.is_empty() => {
                    let slug = slugs[next(slugs.len())].clone();
                    let _ = draft(&slug);
                }
                // A rename.
                7 if !slugs.is_empty() => {
                    let at = next(slugs.len());
                    let renamed = format!("renamed-{step}");
                    let old = slugs[at].clone();
                    let d = Draft {
                        kind: content.snapshot().find_any(&old).map_or(kind, |e| {
                            if e.kind == "page" {
                                Kind::Page
                            } else {
                                Kind::Post
                            }
                        }),
                        slug: &renamed,
                        title: &title,
                        summary: &summary,
                        body: &body,
                        date: &date,
                        meta: Meta::default(),
                        fields: Vec::new(),
                        publish: Publish::default(),
                    };
                    content.save(&d, Some(&old)).expect("rename");
                    slugs[at] = renamed;
                }
                // A removal.
                8 | 9 if !slugs.is_empty() => {
                    let slug = slugs.swap_remove(next(slugs.len()));
                    assert!(content.remove(&slug).expect("remove"));
                }
                _ => {}
            }
            let built = Index::build(&content.snapshot().all());
            let changed = content.search_index();
            assert_eq!(changed.len(), built.len(), "step {step}");
            for q in vocabulary.iter().chain(["tw", "c", "stepped hull"].iter()) {
                let w = words(q);
                assert_eq!(changed.search(&w), built.search(&w), "step {step}, `{q}`");
            }
        }
    }

    #[test]
    fn the_index_follows_every_change_to_the_content() {
        use crate::content::{Content, Draft, Kind, Manifest, Meta};
        let content = Content::new(Manifest::sample());
        let find = |q: &str| -> Vec<String> {
            content
                .search_index()
                .search(&words(q))
                .0
                .into_iter()
                .map(|h| h.title)
                .collect()
        };
        assert_eq!(find("passport"), vec!["The passport"], "built at the start");
        let post = |title: &'static str, body: &'static str, robots: &str| Draft {
            kind: Kind::Post,
            slug: "zebra",
            title,
            summary: "",
            body,
            date: "2026-12-04",
            meta: Meta {
                robots: robots.to_owned(),
                ..Meta::default()
            },
            fields: Vec::new(),
            publish: crate::content::Publish::default(),
        };
        content
            .save(&post("Zebra crossings", "stripes everywhere", ""), None)
            .expect("publish");
        assert_eq!(find("stripes"), vec!["Zebra crossings"], "on publish");
        content
            .save(&post("Zebra lines", "painted again", ""), Some("zebra"))
            .expect("edit");
        assert!(find("stripes").is_empty(), "the old words are gone");
        assert_eq!(find("painted"), vec!["Zebra lines"], "on edit");
        content
            .save(
                &post("Zebra lines", "painted again", "noindex"),
                Some("zebra"),
            )
            .expect("hide");
        assert!(find("painted").is_empty(), "taken out of search");
        content
            .save(&post("Zebra lines", "painted again", ""), Some("zebra"))
            .expect("show");
        assert!(content.remove("zebra").expect("delete"));
        assert!(find("painted").is_empty(), "on delete");
        assert!(find("zebra").is_empty());
    }

    /// The time of a search at a few sizes of content, for the decision
    /// record: `cargo test --release -p wasp --lib search_timings --
    /// --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, run by hand in release"]
    fn search_timings() {
        let body = concat!(
            "The gateway hands each request a passport from the pool, the core ",
            "identifies it, the web service routes it and the theme renders the ",
            "page. Every value is read through a view, never through JSON. ",
        );
        for n in [4usize, 1_000, 10_000] {
            let all: Vec<Arc<Entry>> = (0..n)
                .map(|i| {
                    entry(
                        "post",
                        &format!("post-{i}"),
                        &format!("Post number {i} about wasp"),
                        "A summary of the post",
                        &format!("{} unique{i} {}", body.repeat(8), body),
                        &format!("2026-{:02}-{:02}", i % 12 + 1, i % 28 + 1),
                    )
                })
                .collect();
            let started = Instant::now();
            let index = Index::build(&all);
            let build = started.elapsed();
            for (label, q) in [
                ("one word, every post", "passport"),
                ("two words, every post", "gateway theme"),
                ("a prefix", "pass"),
                ("one post", "unique7"),
                ("nothing", "zzqqxx"),
            ] {
                let w = words(q);
                let mut times: Vec<Duration> = (0..2_000)
                    .map(|_| {
                        let t = Instant::now();
                        std::hint::black_box(index.search(&w));
                        t.elapsed()
                    })
                    .collect();
                times.sort();
                println!(
                    "{n:>6} entries (index built in {build:?}): {label:<22} p50 {:?} p99 {:?}",
                    times[times.len() / 2],
                    times[times.len() * 99 / 100]
                );
            }
        }
    }

    #[test]
    fn one_address_is_held_to_its_limit() {
        let l = Limiter::default();
        let a: IpAddr = "192.0.2.1".parse().expect("ip");
        let b: IpAddr = "192.0.2.2".parse().expect("ip");
        let now = Instant::now();
        for _ in 0..LIMIT {
            assert!(l.admit(a, now).is_ok());
        }
        let wait = l.admit(a, now).expect_err("over");
        assert!(wait > Duration::ZERO && wait <= LIMIT_WINDOW);
        assert!(l.admit(b, now).is_ok(), "another address has its own");
        assert!(l.admit(a, now + LIMIT_WINDOW).is_ok(), "a new window");
    }
}
