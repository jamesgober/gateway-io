//! The content manifest: entries prepared when they are saved, served from
//! memory, read by the templates through the `View` trait.
//!
//! The heavy work happens when content is saved ([`Manifest::save`]): the
//! body is turned into safe HTML once (every character escaped, paragraphs
//! split), the URL and the listing are computed. A request only borrows what
//! is already there: an entry is an `Arc<Entry>`, the post listing one shared
//! `Arc<Vec<Arc<Entry>>>`, so rendering a page copies no content.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, Weak};
use std::time::Duration;

use wasp_core::suite::config::Config;
use wasp_core::{Provider, ProviderError};

/// What kind of entry: it picks the default template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A standalone page (`/about`).
    Page,
    /// A dated post, listed on the home page (`/posts/:slug`).
    Post,
    /// A kind the site declares (`[content.kind.<name>]`), such as a
    /// listing, at its own path.
    Declared(&'static KindDecl),
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::Page => "page",
            Kind::Post => "post",
            Kind::Declared(d) => &d.name,
        }
    }

    /// What the editor calls one (`post`, `page`, or the kind's label).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Kind::Page => "page",
            Kind::Post => "post",
            Kind::Declared(d) => &d.label,
        }
    }
}

/// A kind of entry the site declares (`[content.kind.<name>]`).
#[derive(Debug, PartialEq, Eq)]
pub struct KindDecl {
    /// The name: lower case letters, digits and `_`, starting with a letter.
    pub name: String,
    /// What the editor calls one (`label`, default the name).
    pub label: String,
    /// Where its entries are on the site, starting and ending with `/`
    /// (`path`, default `/<name>/`): an entry is at `<path><slug>`.
    pub path: String,
    /// The theme template its entries use (`template`, default the name).
    pub template: String,
    /// The fields whose values make a new entry's slug when the editor
    /// leaves it empty, in order (`slug`, such as `["year", "make"]`).
    pub slug_from: Vec<String>,
    /// Entries record the account that made them and have a status
    /// ([`STATUSES`]) in place of draft or published (`owners`).
    pub owners: bool,
    /// With `owners`: the role whose accounts make and keep their own
    /// entries of this kind from their account pages (`role`, default
    /// `dealer`). Empty without `owners`.
    pub role: String,
    /// With `owners`: an owner's entry waits for an editor (`review`)
    /// before it is first on the site (`review`, default true).
    pub review: bool,
    /// With `owners`: where the terms an owner agrees to are (`terms`, a
    /// path like `/terms` or an `https://` address); empty for none. An
    /// owner sending an entry to review or the site ticks that they agree,
    /// and each time is recorded (G-181).
    pub terms: String,
}

/// The default `role` of a kind with owners.
pub const OWNER_ROLE: &str = "dealer";

/// The statuses of an entry whose kind has owners, in order: a `draft` is
/// its owner's, `review` waits for an admin, `live`, `pending` (under
/// contract) and `sold` are on the site, and `removed` answers 410.
pub const STATUSES: [&str; 6] = ["draft", "review", "live", "pending", "sold", "removed"];

/// Whether entries of `kind` have owners and statuses.
#[must_use]
pub fn owned(kind: Kind) -> bool {
    matches!(kind, Kind::Declared(d) if d.owners)
}

/// Whether an entry with `status` is on the public site.
#[must_use]
pub fn status_public(status: &str) -> bool {
    matches!(status, "live" | "pending" | "sold")
}

/// What an owner may pick on their own entry's form: `draft`, `publish`
/// (on the site, or to an editor first when the kind has `review` and it
/// hasn't been on the site), `pending`, `sold` and `removed`.
pub const OWNER_PICKS: [&str; 5] = ["draft", "publish", "pending", "sold", "removed"];

/// The status an owner's pick `asked` gives an entry of `kind` whose status
/// is `now` (`None` for a new one), or why it can't. An owner never puts an
/// entry on the site past `review`: once an editor has made it live, the
/// owner may keep it there, mark it pending or sold, or take it off.
pub fn owner_status(
    kind: &KindDecl,
    now: Option<&str>,
    asked: &str,
) -> Result<&'static str, &'static str> {
    let approved = now.is_some_and(status_public) || !kind.review;
    match asked {
        "draft" => Ok("draft"),
        "publish" if approved => Ok("live"),
        "publish" => Ok("review"),
        "pending" if approved => Ok("pending"),
        "sold" if approved => Ok("sold"),
        "pending" | "sold" => Err("It can be marked pending or sold once it is on the site."),
        "removed" if now.is_some() => Ok("removed"),
        "removed" => Err("A new one can't be removed: leave it a draft."),
        _ => Err("Pick a status from the list."),
    }
}

/// The picks an owner sees for an entry of `kind` whose status is `now`
/// (`None` for a new one): (value, words, the entry's status now).
#[must_use]
pub fn owner_picks(kind: &KindDecl, now: Option<&str>) -> Vec<(&'static str, &'static str, bool)> {
    let approved = now.is_some_and(status_public) || !kind.review;
    let at = match now.unwrap_or("draft") {
        "review" | "live" => "publish",
        "pending" => "pending",
        "sold" => "sold",
        "removed" => "removed",
        _ => "draft",
    };
    let mut out = vec![("draft", "Draft (only you see it)", at == "draft")];
    out.push((
        "publish",
        if approved {
            "On the site"
        } else if now == Some("review") {
            "Waiting for review"
        } else {
            "Send for review"
        },
        at == "publish",
    ));
    if approved {
        out.push((
            "pending",
            "Pending (under contract, still on the site)",
            at == "pending",
        ));
        out.push(("sold", "Sold (stays on the site)", at == "sold"));
    }
    if now.is_some() {
        out.push(("removed", "Removed (taken off the site)", at == "removed"));
    }
    out
}

/// Account page addresses a kind with owners can't be named after
/// (`/account/<kind>`).
const ACCOUNT_TAKEN: [&str; 8] = [
    "confirm", "email", "keys", "password", "picture", "profile", "security", "sessions",
];

/// The most kinds a site declares.
pub const MAX_KINDS: usize = 8;

/// Paths a declared kind can't take: the site's own.
const TAKEN_PATHS: [&str; 12] = [
    "/",
    "/posts/",
    "/page/",
    "/admin/",
    "/account/",
    "/search/",
    "/api/",
    "/_v/",
    "/feed/",
    "/files/",
    "/form/",
    "/chat/",
];

/// One entry as the templates see it (`page.entry`, each of `page.posts`);
/// its view schema is declared with the theme (`theme.rs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// `page` or `post`.
    pub kind: String,
    /// The slug.
    pub slug: String,
    /// The title (plain text; the template escapes it).
    pub title: String,
    /// The site-relative URL.
    pub url: String,
    /// A one-line summary (plain text).
    pub summary: String,
    /// The body as safe HTML, prepared when the entry was saved.
    pub body: String,
    /// The date (`2026-11-09`), for posts.
    pub date: String,
    /// The body as the author wrote it (plain text), for the editor.
    pub text: String,
    /// The search and sharing fields, as the author set them (empty: the
    /// page head falls back to the title and summary).
    pub meta: Meta,
    /// The declared custom fields of the entry's kind, in declaration order,
    /// each with its checked value (empty when the entry has none).
    pub fields: Arc<Vec<FieldValue>>,
    /// Every declared field, owner-only ones too, for the editor: never
    /// given to a template. The same list as `fields` when no field is
    /// owner-only.
    pub all_fields: Arc<Vec<FieldValue>>,
    /// A draft: only editors see it, never the public site (G-151).
    pub draft: bool,
    /// When it goes live (`YYYY-MM-DDTHH:MM`, UTC), or empty for at once.
    pub publish_at: String,
    /// [`publish_at`](Self::publish_at) in seconds since 1970, or 0.
    pub publish_secs: i64,
    /// The editor's label for it: empty when it is live, `draft`, or
    /// `scheduled`. Set only on the editor's own pages.
    pub state: String,
    /// The account that made it, for a kind with owners; empty otherwise.
    /// Never given to a template.
    pub owner: String,
    /// One of [`STATUSES`] for a kind with owners; empty otherwise.
    pub status: String,
    /// What the site keeps about it on its own (G-181).
    pub kept: Kept,
}

/// What the site keeps about an entry on its own, never typed (G-181):
/// when it was first saved, first on the site and marked sold, and each
/// change of its `track = true` fields. Dates are `YYYY-MM-DD`, UTC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// The day it was first saved; empty for one saved before this was kept.
    pub created: String,
    /// The day it was first on the site; empty until then.
    pub listed: String,
    /// The day it was last marked sold; empty while it isn't sold.
    pub sold: String,
    /// Each change of a tracked field, oldest first, at most
    /// [`MAX_CHANGES`].
    pub history: Vec<FieldChange>,
    /// Each time an owner agreed to the kind's terms, oldest first, at most
    /// [`MAX_CHANGES`]. Never given to a template.
    pub agreed: Vec<Agreed>,
}

/// An owner agreeing to a kind's terms (G-181).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Agreed {
    /// The account (its id).
    pub who: String,
    /// When, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
    /// The terms' address as declared then.
    pub terms: String,
}

/// One change of a tracked field: its new value from that day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldChange {
    /// The field's name.
    pub field: String,
    /// The day, `YYYY-MM-DD`.
    pub on: String,
    /// The value from then.
    pub value: String,
}

/// The most changes an entry keeps; the oldest go first.
pub const MAX_CHANGES: usize = 50;

/// How long a drop shows its old value (`field.was`), in days.
pub const WAS_DAYS: i64 = 30;

impl Kept {
    /// The history as stored: a line per change, `field<TAB>day<TAB>value`.
    #[must_use]
    pub fn history_text(&self) -> String {
        let mut out = String::new();
        for c in &self.history {
            out.push_str(&c.field);
            out.push('\t');
            out.push_str(&c.on);
            out.push('\t');
            out.push_str(&c.value);
            out.push('\n');
        }
        out
    }

    /// The agreements as stored: a line per one, `who<TAB>at<TAB>terms`.
    #[must_use]
    pub fn agreed_text(&self) -> String {
        let mut out = String::new();
        for a in &self.agreed {
            out.push_str(&a.who);
            out.push('\t');
            out.push_str(&a.at);
            out.push('\t');
            out.push_str(&a.terms);
            out.push('\n');
        }
        out
    }

    /// The agreements from their stored lines; a line that isn't one is
    /// left out.
    #[must_use]
    pub fn agreed_of(text: &str) -> Vec<Agreed> {
        text.lines()
            .filter_map(|l| {
                let mut parts = l.splitn(3, '\t');
                Some(Agreed {
                    who: parts.next()?.to_owned(),
                    at: parts.next()?.to_owned(),
                    terms: parts.next()?.to_owned(),
                })
            })
            .collect()
    }

    /// The history from its stored lines; a line that isn't one is left out.
    #[must_use]
    pub fn history_of(text: &str) -> Vec<FieldChange> {
        text.lines()
            .filter_map(|l| {
                let mut parts = l.splitn(3, '\t');
                let (field, on, value) = (parts.next()?, parts.next()?, parts.next()?);
                Some(FieldChange {
                    field: field.to_owned(),
                    on: on.to_owned(),
                    value: value.to_owned(),
                })
            })
            .collect()
    }

    /// The value `field` dropped from, when its last change was a drop no
    /// more than [`WAS_DAYS`] before `today`; empty otherwise.
    #[must_use]
    pub fn was(&self, field: &str, today: &str) -> String {
        let mut of = self.history.iter().rev().filter(|c| c.field == field);
        let (Some(last), Some(before)) = (of.next(), of.next()) else {
            return String::new();
        };
        let num = |v: &str| v.parse::<f64>().ok();
        let recent = match (day_number(&last.on), day_number(today)) {
            (Some(on), Some(now)) => now - on <= WAS_DAYS,
            _ => false,
        };
        match (num(&last.value), num(&before.value)) {
            (Some(now), Some(then)) if now < then && recent => before.value.clone(),
            _ => String::new(),
        }
    }

    /// `previous` (what was kept, and the fields as they were) after a save
    /// that leaves the entry on the site or not (`public`), sold or not,
    /// with `tracked` (each tracked field's new value), on `today`.
    /// `previous` is `None` for a new entry.
    #[must_use]
    pub fn after(
        previous: Option<(&Kept, &[FieldValue])>,
        public: bool,
        sold: bool,
        tracked: &[(&str, &str)],
        today: &str,
    ) -> Kept {
        let mut kept = match previous {
            Some((k, _)) => k.clone(),
            None => Kept {
                created: today.to_owned(),
                ..Kept::default()
            },
        };
        if public && kept.listed.is_empty() {
            kept.listed = today.to_owned();
        }
        if !sold {
            kept.sold.clear();
        } else if kept.sold.is_empty() {
            kept.sold = today.to_owned();
        }
        for (field, value) in tracked {
            let before = previous
                .and_then(|(_, fields)| fields.iter().find(|f| f.name == *field))
                .map_or("", |f| f.value.as_str());
            let last = kept
                .history
                .iter()
                .rev()
                .find(|c| c.field == *field)
                .map_or(before, |c| c.value.as_str())
                .to_owned();
            // An older entry's value before its first kept change counts
            // as its first.
            if kept.history.iter().all(|c| c.field != *field)
                && !before.is_empty()
                && *value != before
            {
                kept.history.push(FieldChange {
                    field: (*field).to_owned(),
                    on: String::new(),
                    value: before.to_owned(),
                });
            }
            if !value.is_empty() && *value != last.as_str() {
                kept.history.push(FieldChange {
                    field: (*field).to_owned(),
                    on: today.to_owned(),
                    value: (*value).to_owned(),
                });
            }
        }
        let over = kept.history.len().saturating_sub(MAX_CHANGES);
        kept.history.drain(..over);
        kept
    }
}

/// The status of a draft of a kind with owners; an older record or a form
/// without one reads it from the draft mark. Empty for any other kind.
fn status_of(draft: &Draft<'_>) -> String {
    match (owned(draft.kind), draft.publish.status.as_str()) {
        (false, _) => String::new(),
        (true, "") if draft.publish.draft => "draft".to_owned(),
        (true, "") => "live".to_owned(),
        (true, s) => s.to_owned(),
    }
}

/// Now, `YYYY-MM-DDTHH:MM:SSZ`.
fn now_stamp() -> String {
    let secs = now_secs();
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        date_of(days),
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date.
fn day_number(date: &str) -> Option<i64> {
    let mut parts = date.splitn(3, '-');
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

/// One declared field's value on an entry (`page.entry.fields`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldValue {
    /// The field's name.
    pub name: String,
    /// Its label.
    pub label: String,
    /// Its type (`text`, `textarea`, `url`, `number`, `bool`, `date`,
    /// `select`, `media`).
    pub kind: String,
    /// The value, checked against the type (`true` or `false` for a
    /// `bool`); empty when the entry has none.
    pub value: String,
    /// A `media_list`'s items in order, the first the lead (empty for any
    /// other type).
    pub items: Vec<MediaItem>,
    /// For a `track = true` field whose last change was a drop in the last
    /// [`WAS_DAYS`] days, the value before it; empty otherwise.
    pub was: String,
}

/// One item of a `media_list` field (`field.items`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaItem {
    /// What the author gave: an originals key (64 hex characters), a site
    /// path or an `http(s)://` address.
    pub src: String,
    /// The originals key when `src` is one, else empty.
    pub key: String,
    /// The item's alt text (plain text), or empty.
    pub alt: String,
}

impl MediaItem {
    /// The items of a kept `media_list` value, one per line, `src` or
    /// `src | alt`.
    #[must_use]
    pub fn list(value: &str) -> Vec<MediaItem> {
        value
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let (src, alt) = l.split_once('|').unwrap_or((l, ""));
                let src = src.trim().to_owned();
                MediaItem {
                    key: if original_key(&src) {
                        src.clone()
                    } else {
                        String::new()
                    },
                    src,
                    alt: alt.trim().to_owned(),
                }
            })
            .collect()
    }
}

/// Whether `v` is an originals key: 64 lower case hex characters.
fn original_key(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The kind of value a declared field holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// One line of text.
    Text,
    /// Several lines of text.
    Textarea,
    /// A site path or an `http(s)://` address.
    Url,
    /// A decimal number.
    Number,
    /// Yes or no.
    Bool,
    /// A `YYYY-MM-DD` date.
    Date,
    /// One of the declared options.
    Select,
    /// The address of a file (a site path or an `http(s)://` address until
    /// there is a media library).
    Media,
    /// An email address.
    Email,
    /// A telephone number, as people write one.
    Tel,
    /// Any number of the declared options (forms only: `[form.<name>]`).
    Multi,
    /// A US state or DC, by its two-letter code.
    State,
    /// An ordered list of files (originals keys or addresses), each with
    /// its alt text; the first is the lead (content entries only).
    MediaList,
}

impl FieldType {
    /// The type's name, as declared.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            FieldType::Text => "text",
            FieldType::Textarea => "textarea",
            FieldType::Url => "url",
            FieldType::Number => "number",
            FieldType::Bool => "bool",
            FieldType::Date => "date",
            FieldType::Select => "select",
            FieldType::Media => "media",
            FieldType::Email => "email",
            FieldType::Tel => "tel",
            FieldType::Multi => "multi",
            FieldType::State => "state",
            FieldType::MediaList => "media_list",
        }
    }

    fn parse(text: &str) -> Option<FieldType> {
        Some(match text {
            "text" => FieldType::Text,
            "textarea" => FieldType::Textarea,
            "url" => FieldType::Url,
            "number" => FieldType::Number,
            "bool" => FieldType::Bool,
            "date" => FieldType::Date,
            "select" => FieldType::Select,
            "media" => FieldType::Media,
            "email" => FieldType::Email,
            "tel" => FieldType::Tel,
            "multi" => FieldType::Multi,
            "state" => FieldType::State,
            "media_list" => FieldType::MediaList,
            _ => return None,
        })
    }
}

/// One declared custom field (`[content.fields.<kind>.<name>]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDecl {
    /// The name: lower case letters, digits and `_`, starting with a letter.
    pub name: String,
    /// The label the editor shows.
    pub label: String,
    /// The kind of value.
    pub kind: FieldType,
    /// A save without a value is refused (for a `bool`: it must be checked).
    pub required: bool,
    /// A line of help under the field in the editor.
    pub help: String,
    /// The choices of a `select`.
    pub options: Vec<String>,
    /// Where the editor shows it (then by name).
    pub order: i64,
    /// The least a `number` may be, or the fewest items of a non-empty
    /// `media_list`. Checked when a value is saved, never when one is read.
    pub min: Option<i64>,
    /// The most a `number` may be, or the most items of a `media_list`.
    pub max: Option<i64>,
    /// A `number` must be whole.
    pub whole: bool,
    /// The longest a `text` or `textarea` may be, in characters, under
    /// the type's own limit.
    pub max_len: Option<usize>,
    /// What the editor puts in it for a new entry (checked as a value).
    pub default: String,
    /// Shown only to the entry's editors: never on the public site, in
    /// feeds, the sitemap, structured data or search (content entries'
    /// `visible = "owner"`).
    pub owner_only: bool,
    /// Each change of its value is kept with the day (`track = true`, a
    /// `number` field only; G-181).
    pub track: bool,
}

impl FieldDecl {
    /// A declaration of `name` holding `kind`, with nothing else set.
    #[must_use]
    pub fn new(name: &str, kind: FieldType) -> FieldDecl {
        FieldDecl {
            name: name.to_owned(),
            label: name.to_owned(),
            kind,
            required: false,
            help: String::new(),
            options: Vec::new(),
            order: 0,
            min: None,
            max: None,
            whole: false,
            max_len: None,
            default: String::new(),
            owner_only: false,
            track: false,
        }
    }
}

/// The US states and DC, the choices of a `state` field.
pub const STATES: [&str; 51] = [
    "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "DC", "FL", "GA", "HI", "ID", "IL", "IN", "IA",
    "KS", "KY", "LA", "ME", "MD", "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH", "NJ", "NM",
    "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC", "SD", "TN", "TX", "UT", "VT", "VA", "WA",
    "WV", "WI", "WY",
];

/// The most items a `media_list` holds.
pub const MEDIA_LIST_MAX: usize = 100;

/// The longest alt text of a `media_list` item, in characters.
pub const MEDIA_ALT_MAX: usize = 125;

/// Where a custom field's value is kept in a store record: its name with
/// this prefix, so it never meets a built-in field.
pub const FIELD_PREFIX: &str = "f_";

/// The slug of the page that is the home page's own text: its title and
/// body are shown at the site's root, above the posts, and its address is
/// the root.
pub const HOME: &str = "home";

/// The most fields declared for one kind.
pub const MAX_FIELDS: usize = 32;

/// The longest field name.
pub const MAX_FIELD_NAME: usize = 32;

/// The longest `text` value, in characters.
pub const FIELD_TEXT_MAX: usize = 500;

/// The longest `textarea` value, in characters.
pub const FIELD_TEXTAREA_MAX: usize = 20_000;

/// The most options a `select` declares.
pub const MAX_OPTIONS: usize = 100;

/// The custom fields declared for posts and pages, and the kinds the site
/// declares with theirs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    post: Vec<FieldDecl>,
    page: Vec<FieldDecl>,
    declared: Vec<(&'static KindDecl, Vec<FieldDecl>)>,
}

impl Fields {
    /// The fields `kind` declares, in the editor's order.
    #[must_use]
    pub fn of(&self, kind: Kind) -> &[FieldDecl] {
        match kind {
            Kind::Post => &self.post,
            Kind::Page => &self.page,
            Kind::Declared(d) => self
                .declared
                .iter()
                .find(|(k, _)| k.name == d.name)
                .map_or(&[][..], |(_, f)| f),
        }
    }

    /// The kind named `name`: `post`, `page`, or a declared one.
    #[must_use]
    pub fn kind(&self, name: &str) -> Option<Kind> {
        match name {
            "post" => Some(Kind::Post),
            "page" => Some(Kind::Page),
            _ => self
                .declared
                .iter()
                .find(|(k, _)| k.name == name)
                .map(|(k, _)| Kind::Declared(k)),
        }
    }

    /// The kinds the site declares, in name order.
    pub fn declared(&self) -> impl Iterator<Item = Kind> + '_ {
        self.declared.iter().map(|(k, _)| Kind::Declared(k))
    }

    /// The roles of the kinds with owners, each once, in the kinds' order
    /// (at most [`MAX_KINDS`]).
    #[must_use]
    pub fn owner_roles(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (k, _) in &self.declared {
            if k.owners && !out.contains(&k.role) {
                out.push(k.role.clone());
            }
        }
        out
    }

    /// The fields `[content.fields.post.*]` and `[content.fields.page.*]`
    /// declare. A bad declaration is refused with its key.
    pub fn from_config(config: &Config) -> Result<Fields, String> {
        let mut out = Fields::default();
        let kinds = config.keys("content.kind");
        if kinds.len() > MAX_KINDS {
            return Err(format!("content.kind: at most {MAX_KINDS} kinds"));
        }
        for name in kinds {
            let decl = kind_decl(config, name)?;
            if let Some((other, _)) = out.declared.iter().find(|(k, _)| k.path == decl.path) {
                return Err(format!(
                    "content.kind.{name}.path: `{}` is `{}`'s path already",
                    decl.path, other.name
                ));
            }
            // Read once at start and kept for the process's life.
            out.declared.push((Box::leak(Box::new(decl)), Vec::new()));
        }
        if let Some(k) = config.keys("content.fields").into_iter().find(|k| {
            !matches!(*k, "post" | "page") && !out.declared.iter().any(|(d, _)| d.name == *k)
        }) {
            return Err(format!(
                "content.fields.{k}: fields are declared for `post`, `page`, or a kind in [content.kind]"
            ));
        }
        let mut lists: Vec<(String, Vec<FieldDecl>)> =
            vec![("post".into(), Vec::new()), ("page".into(), Vec::new())];
        lists.extend(
            out.declared
                .iter()
                .map(|(d, _)| (d.name.clone(), Vec::new())),
        );
        for (kind, list) in &mut lists {
            let kind = kind.as_str();
            let names = config.keys(&format!("content.fields.{kind}"));
            if names.len() > MAX_FIELDS {
                return Err(format!(
                    "content.fields.{kind}: at most {MAX_FIELDS} fields"
                ));
            }
            for name in names {
                let at = format!("content.fields.{kind}.{name}");
                let mut decl = field_decl(config, &at, name, &["visible", "track"])?;
                decl.track = config
                    .get_or(&format!("{at}.track"), false)
                    .map_err(|e| e.to_string())?;
                if decl.track && decl.kind != FieldType::Number {
                    return Err(format!("{at}.track is for a `number` field"));
                }
                decl.owner_only = match config
                    .get_or(&format!("{at}.visible"), "everyone".to_owned())
                    .map_err(|e| e.to_string())?
                    .as_str()
                {
                    "everyone" => false,
                    "owner" => true,
                    other => {
                        return Err(format!("{at}.visible is `{other}`: everyone, or owner"));
                    }
                };
                if decl.kind == FieldType::Multi {
                    return Err(format!("{at}.type: `multi` is for forms ([form.<name>])"));
                }
                list.push(decl);
            }
            list.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));
        }
        for (kind, list) in lists {
            match kind.as_str() {
                "post" => out.post = list,
                "page" => out.page = list,
                name => {
                    if let Some((d, l)) = out.declared.iter_mut().find(|(d, _)| d.name == name) {
                        if let Some(f) = d
                            .slug_from
                            .iter()
                            .find(|f| !list.iter().any(|x| x.name == **f))
                        {
                            return Err(format!(
                                "content.kind.{name}.slug: `{f}` is not a field of `{name}`"
                            ));
                        }
                        *l = list;
                    }
                }
            }
        }
        Ok(out)
    }
}

/// A new entry's slug made from the values of `kind`'s `slug` fields:
/// lower case letters and digits, `-` between words, at most 80
/// characters, with `-2`, `-3` and on when `taken` says it's in use.
/// `None` when the fields give nothing to make one from.
#[must_use]
pub fn slug_from(
    kind: &KindDecl,
    values: &[(String, String)],
    taken: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut words = String::new();
    for name in &kind.slug_from {
        if let Some((_, v)) = values.iter().find(|(n, _)| n == name) {
            words.push(' ');
            words.push_str(v);
        }
    }
    let mut base = String::new();
    for c in words.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            base.push(c);
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    let mut base: String = base.trim_end_matches('-').chars().take(80).collect();
    base = base.trim_end_matches('-').to_owned();
    if base.is_empty() {
        return None;
    }
    if !taken(&base) {
        return Some(base);
    }
    (2..10_000)
        .map(|n| format!("{base}-{n}"))
        .find(|s| !taken(s))
}

/// The kind `[content.kind.<name>]` declares. A bad declaration is refused
/// with its key.
fn kind_decl(config: &Config, name: &str) -> Result<KindDecl, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let at = format!("content.kind.{name}");
    let ok = name.len() <= MAX_FIELD_NAME
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !matches!(name, "post" | "page");
    if !ok {
        return Err(format!(
            "{at}: a kind's name is lower case letters, digits and `_`, starting with a letter, at most {MAX_FIELD_NAME} characters, and not `post` or `page`"
        ));
    }
    const KEYS: [&str; 8] = [
        "label", "owners", "path", "review", "role", "slug", "template", "terms",
    ];
    if let Some(k) = config.keys(&at).into_iter().find(|k| !KEYS.contains(k)) {
        return Err(format!(
            "unknown key `{at}.{k}`: the keys of a kind are {}",
            KEYS.join(", ")
        ));
    }
    let path: String = config
        .get_or(&format!("{at}.path"), format!("/{name}/"))
        .map_err(e)?;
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
    if let Some(t) = TAKEN_PATHS
        .iter()
        .find(|t| path.starts_with(**t) && **t != "/")
    {
        return Err(format!("{at}.path: `{path}` is under the site's own `{t}`"));
    }
    let template: String = config
        .get_or(&format!("{at}.template"), name.to_owned())
        .map_err(e)?;
    if template.is_empty()
        || !template
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "{at}.template is `{template}`: a template's name, like `listing`"
        ));
    }
    let owners: bool = config.get_or(&format!("{at}.owners"), false).map_err(e)?;
    let has = |k: &str| config.keys(&at).contains(&k);
    if !owners && let Some(k) = ["role", "review", "terms"].into_iter().find(|k| has(k)) {
        return Err(format!("{at}.{k} is for a kind with `owners = true`"));
    }
    let role: String = if owners {
        config
            .get_or(&format!("{at}.role"), OWNER_ROLE.to_owned())
            .map_err(e)?
    } else {
        String::new()
    };
    let role_ok = role.is_empty()
        || (role.len() <= MAX_FIELD_NAME
            && role.starts_with(|c: char| c.is_ascii_lowercase())
            && role
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && !matches!(role.as_str(), "member" | "editor" | "admin"));
    if !role_ok {
        return Err(format!(
            "{at}.role is `{role}`: a role's name, lower case letters, digits and `_`, and not `member`, `editor` or `admin`"
        ));
    }
    let review: bool = config.get_or(&format!("{at}.review"), true).map_err(e)?;
    let terms: String = config
        .get_or(&format!("{at}.terms"), String::new())
        .map_err(e)?;
    let terms_ok = terms.is_empty()
        || (terms.len() <= 300
            && !terms
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '"')
            && ((terms.starts_with('/') && !terms.starts_with("//"))
                || terms.starts_with("https://")));
    if !terms_ok {
        return Err(format!(
            "{at}.terms is `{terms}`: a path like `/terms` or an `https://` address"
        ));
    }
    if owners && ACCOUNT_TAKEN.contains(&name) {
        return Err(format!(
            "{at}: a kind with owners has its owners' pages at /account/{name}, which the account pages use"
        ));
    }
    Ok(KindDecl {
        name: name.to_owned(),
        label: config
            .get_or(&format!("{at}.label"), name.to_owned())
            .map_err(e)?,
        path,
        template,
        slug_from: config
            .get_or(&format!("{at}.slug"), Vec::new())
            .map_err(e)?,
        owners,
        role,
        review,
        terms,
    })
}

/// The field `[<at>]` declares, named `name`; `extra` are keys the caller
/// reads itself. A bad declaration is refused with its key.
pub(crate) fn field_decl(
    config: &Config,
    at: &str,
    name: &str,
    extra: &[&str],
) -> Result<FieldDecl, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let ok = name.len() <= MAX_FIELD_NAME
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        return Err(format!(
            "{at}: a field name is lower case letters, digits and `_`, starting with a letter, at most {MAX_FIELD_NAME} characters"
        ));
    }
    const KEYS: [&str; 11] = [
        "default", "help", "label", "max", "max_len", "min", "options", "order", "required",
        "type", "whole",
    ];
    if let Some(k) = config
        .keys(at)
        .into_iter()
        .find(|k| !KEYS.contains(k) && !extra.contains(k))
    {
        let mut all: Vec<&str> = KEYS.iter().chain(extra).copied().collect();
        all.sort_unstable();
        return Err(format!(
            "unknown key `{at}.{k}`: the keys of a field are {}",
            all.join(", ")
        ));
    }
    // Every declaration says what it holds (the configuration
    // reader drops an empty table, so a field always has a key).
    let Some(type_name) = config.get::<String>(&format!("{at}.type")).map_err(e)? else {
        return Err(format!("{at}.type is missing"));
    };
    let Some(field_type) = FieldType::parse(&type_name) else {
        return Err(format!(
            "{at}.type is `{type_name}`: text, textarea, url, number, bool, date, select, media, email, tel, state, media_list (content only), or multi (forms only)"
        ));
    };
    let options: Vec<String> = config
        .get_or(&format!("{at}.options"), Vec::new())
        .map_err(e)?;
    if matches!(field_type, FieldType::Select | FieldType::Multi) {
        if options.is_empty() || options.len() > MAX_OPTIONS {
            return Err(format!(
                "{at}.options: a {type_name} needs 1 to {MAX_OPTIONS} options"
            ));
        }
        if let Some((_, o)) = options
            .iter()
            .enumerate()
            .find(|(i, o)| options[..*i].contains(o))
        {
            return Err(format!("{at}.options: `{o}` is there twice"));
        }
        if let Some(o) = options.iter().find(|o| {
            o.trim().is_empty() || o.chars().count() > 100 || o.chars().any(char::is_control)
        }) {
            return Err(format!(
                "{at}.options: `{o}` must be one line of 1 to 100 characters"
            ));
        }
    } else if !options.is_empty() {
        return Err(format!(
            "{at}.options: only a select or a multi has options"
        ));
    }
    let label: String = config
        .get_or(&format!("{at}.label"), name.to_owned())
        .map_err(e)?;
    let help: String = config
        .get_or(&format!("{at}.help"), String::new())
        .map_err(e)?;
    let min: Option<i64> = config.get(&format!("{at}.min")).map_err(e)?;
    let max: Option<i64> = config.get(&format!("{at}.max")).map_err(e)?;
    let whole: bool = config.get_or(&format!("{at}.whole"), false).map_err(e)?;
    let max_len: Option<i64> = config.get(&format!("{at}.max_len")).map_err(e)?;
    let counted = matches!(field_type, FieldType::Number | FieldType::MediaList);
    if (min.is_some() || max.is_some()) && !counted {
        return Err(format!(
            "{at}: only a number or a media_list has min and max"
        ));
    }
    if let (Some(lo), Some(hi)) = (min, max)
        && lo > hi
    {
        return Err(format!("{at}: min {lo} is more than max {hi}"));
    }
    if field_type == FieldType::MediaList {
        let top = MEDIA_LIST_MAX as i64;
        if min.is_some_and(|m| !(0..=top).contains(&m))
            || max.is_some_and(|m| !(1..=top).contains(&m))
        {
            return Err(format!(
                "{at}: a media_list holds 1 to {MEDIA_LIST_MAX} items (min 0 to {MEDIA_LIST_MAX}, max 1 to {MEDIA_LIST_MAX})"
            ));
        }
    }
    if whole && field_type != FieldType::Number {
        return Err(format!("{at}.whole: only a number can be whole"));
    }
    let max_len = match (max_len, field_type) {
        (None, _) => None,
        (Some(n), FieldType::Text) if (1..=FIELD_TEXT_MAX as i64).contains(&n) => Some(n as usize),
        (Some(n), FieldType::Textarea) if (1..=FIELD_TEXTAREA_MAX as i64).contains(&n) => {
            Some(n as usize)
        }
        (Some(_), FieldType::Text) => {
            return Err(format!("{at}.max_len: 1 to {FIELD_TEXT_MAX} for a text"));
        }
        (Some(_), FieldType::Textarea) => {
            return Err(format!(
                "{at}.max_len: 1 to {FIELD_TEXTAREA_MAX} for a textarea"
            ));
        }
        (Some(_), _) => {
            return Err(format!(
                "{at}.max_len: only a text or a textarea has max_len"
            ));
        }
    };
    let mut decl = FieldDecl {
        name: name.to_owned(),
        label,
        kind: field_type,
        required: config.get_or(&format!("{at}.required"), false).map_err(e)?,
        help,
        options,
        order: config.get_or(&format!("{at}.order"), 0_i64).map_err(e)?,
        min,
        max,
        whole,
        max_len,
        default: String::new(),
        owner_only: false,
        track: false,
    };
    let default: Option<String> = config.get(&format!("{at}.default")).map_err(e)?;
    if let Some(d) = default {
        if matches!(field_type, FieldType::MediaList | FieldType::Multi) {
            return Err(format!("{at}.default: a {type_name} has no default"));
        }
        let v = field_value(&decl, &d)
            .and_then(|v| field_limits(&decl, &v).map(|()| v))
            .map_err(|why| format!("{at}.default {why}"))?;
        decl.default = v;
    }
    Ok(decl)
}

/// Checks a kept value against `decl`'s limits (`min`, `max`, `whole`,
/// `max_len`): only when a value is saved, so a limit added later never
/// stops a store from opening.
pub(crate) fn field_limits(decl: &FieldDecl, v: &str) -> Result<(), String> {
    if v.is_empty() {
        return Ok(());
    }
    match decl.kind {
        FieldType::Number => {
            if decl.whole
                && v.contains('.')
                && !v
                    .split_once('.')
                    .is_some_and(|(_, f)| f.bytes().all(|b| b == b'0'))
            {
                return Err("must be a whole number".to_owned());
            }
            // Checked as a number by `field_value`.
            let n: f64 = v.parse().unwrap_or(0.0);
            if let Some(lo) = decl.min
                && n < lo as f64
            {
                return Err(format!("must be {lo} or more"));
            }
            if let Some(hi) = decl.max
                && n > hi as f64
            {
                return Err(format!("must be {hi} or less"));
            }
        }
        FieldType::MediaList => {
            let n = v.lines().filter(|l| !l.trim().is_empty()).count() as i64;
            if let Some(lo) = decl.min
                && n < lo
            {
                return Err(format!("needs at least {lo} items"));
            }
            if let Some(hi) = decl.max
                && n > hi
            {
                return Err(format!("holds at most {hi} items"));
            }
        }
        FieldType::Text | FieldType::Textarea => {
            if let Some(most) = decl.max_len
                && v.chars().count() > most
            {
                return Err(format!("is longer than {most} characters"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// `value` for `decl`, checked and in the form it is kept: `Err` with the
/// reason in words for the author.
pub(crate) fn field_value(decl: &FieldDecl, value: &str) -> Result<String, String> {
    let one_line = || value.split_whitespace().collect::<Vec<_>>().join(" ");
    let v = match decl.kind {
        FieldType::Text => {
            let v = one_line();
            if v.chars().count() > FIELD_TEXT_MAX {
                return Err(format!("is longer than {FIELD_TEXT_MAX} characters"));
            }
            v
        }
        FieldType::Textarea => {
            let v = unix_newlines(value).trim().to_owned();
            if v.chars().count() > FIELD_TEXTAREA_MAX {
                return Err(format!("is longer than {FIELD_TEXTAREA_MAX} characters"));
            }
            if v.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err("has a control character".to_owned());
            }
            v
        }
        FieldType::Url | FieldType::Media => {
            let v = value.trim().to_owned();
            if !v.is_empty() && !address_ok(&v) {
                return Err(
                    "must be a site path starting with `/`, or an `https://` or `http://` address, with no spaces"
                        .to_owned(),
                );
            }
            v
        }
        FieldType::Number => {
            let v = value.trim().to_owned();
            let digits = v.strip_prefix('-').unwrap_or(&v);
            let (whole, fraction) = digits.split_once('.').unwrap_or((digits, "0"));
            let ok = v.is_empty()
                || (v.len() <= 32
                    && !whole.is_empty()
                    && !fraction.is_empty()
                    && whole.bytes().all(|b| b.is_ascii_digit())
                    && fraction.bytes().all(|b| b.is_ascii_digit()));
            if !ok {
                return Err("must be a number, like `12` or `-3.5`".to_owned());
            }
            v
        }
        FieldType::Bool => match value.trim() {
            "" | "false" | "off" | "0" => "false".to_owned(),
            "true" | "on" | "1" => "true".to_owned(),
            _ => return Err("must be true or false".to_owned()),
        },
        FieldType::Date => {
            let v = value.trim().to_owned();
            if !v.is_empty() && !date_ok(&v) {
                return Err("must be a date, YYYY-MM-DD".to_owned());
            }
            v
        }
        FieldType::Select | FieldType::Multi => {
            let v = value.trim().to_owned();
            if !v.is_empty() && !decl.options.contains(&v) {
                return Err(format!("must be one of: {}", decl.options.join(", ")));
            }
            v
        }
        FieldType::Email => {
            let v = value.trim().to_lowercase();
            if !v.is_empty() && !email_like(&v) {
                return Err("must be an email address, like name@example.com".to_owned());
            }
            v
        }
        FieldType::Tel => {
            let v = one_line();
            let digits = v.bytes().filter(u8::is_ascii_digit).count();
            let ok = v.is_empty()
                || (v.len() <= 32
                    && (7..=20).contains(&digits)
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || b" +-().".contains(&b)));
            if !ok {
                return Err("must be a phone number, like +1 305 555 0123".to_owned());
            }
            v
        }
        FieldType::State => {
            let v = value.trim().to_ascii_uppercase();
            if !v.is_empty() && !STATES.contains(&v.as_str()) {
                return Err("must be a US state's two-letter code, like FL".to_owned());
            }
            v
        }
        FieldType::MediaList => {
            let mut lines = Vec::new();
            for line in unix_newlines(value)
                .lines()
                .filter(|l| !l.trim().is_empty())
            {
                let (src, alt) = line.split_once('|').unwrap_or((line, ""));
                let (src, alt) = (
                    src.trim(),
                    alt.split_whitespace().collect::<Vec<_>>().join(" "),
                );
                if !original_key(src) && !address_ok(src) {
                    return Err(format!(
                        "item `{src}` must be an originals key, a site path starting with `/`, or an `https://` or `http://` address"
                    ));
                }
                if alt.chars().count() > MEDIA_ALT_MAX || alt.contains('|') {
                    return Err(format!(
                        "item `{src}`: alt text is one line of at most {MEDIA_ALT_MAX} characters, without `|`"
                    ));
                }
                lines.push(if alt.is_empty() {
                    src.to_owned()
                } else {
                    format!("{src} | {alt}")
                });
            }
            if lines.len() > MEDIA_LIST_MAX {
                return Err(format!("holds at most {MEDIA_LIST_MAX} items"));
            }
            lines.join("\n")
        }
    };
    let multi_line = matches!(decl.kind, FieldType::Textarea | FieldType::MediaList);
    if v.chars().any(|c| {
        c.is_control()
            && !(multi_line && c == '\n')
            && !(decl.kind == FieldType::Textarea && c == '\t')
    }) {
        return Err("has a control character".to_owned());
    }
    Ok(v)
}

/// Whether `v` (lower case, trimmed) reads as an email address: one `@`,
/// a part before it of 1 to 64 characters, a domain of two labels or more,
/// 254 characters at most, no spaces or control characters.
pub(crate) fn email_like(v: &str) -> bool {
    let Some((local, domain)) = v.split_once('@') else {
        return false;
    };
    v.len() <= 254
        && (1..=64).contains(&local.len())
        && !domain.contains('@')
        && domain.split('.').count() >= 2
        && domain
            .split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b >= 0x80)
        && !v.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `YYYY-MM-DD` with a month of 1 to 12 and a day that month can have.
pub(crate) fn date_ok(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| v.get(r).and_then(|t| t.parse::<u32>().ok());
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    if !v
        .bytes()
        .enumerate()
        .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

/// An entry's search and sharing fields. Each is optional; the page head
/// falls back to the title and summary (see `crate::site`).
///
/// The first four are text a reader sees and are translated with the title
/// and summary when translations arrive: each translation will carry its
/// own. The other four are the entry's, whatever the language.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Meta {
    /// The title for search results and the browser tab (default: the
    /// title).
    pub seo_title: String,
    /// The meta description (default: the summary).
    pub description: String,
    /// The title when shared (default: the search title).
    pub og_title: String,
    /// The description when shared (default: the meta description).
    pub og_description: String,
    /// The canonical address: a site path (`/about`) or an absolute
    /// `https://` URL (default: the entry's own address).
    pub canonical: String,
    /// The robots directive: `index, follow`, `noindex`, `nofollow`,
    /// `noindex, nofollow`, `noindex, follow`, or `index, nofollow`
    /// (default: none, which search engines read as `index, follow`).
    pub robots: String,
    /// The image when shared: a site path or an absolute `https://` URL.
    pub og_image: String,
    /// The card when shared on X: `summary` or `summary_large_image`
    /// (default: the large one when there is an image).
    pub twitter_card: String,
}

/// The robots directives an entry may set.
pub const ROBOTS: &[&str] = &[
    "index, follow",
    "noindex",
    "nofollow",
    "noindex, nofollow",
    "noindex, follow",
    "index, nofollow",
];

/// The card kinds an entry may set.
pub const TWITTER_CARDS: &[&str] = &["summary", "summary_large_image"];

/// The longest search or sharing title, in characters.
pub const META_TITLE_MAX: usize = 200;

/// The longest description, in characters.
pub const META_DESCRIPTION_MAX: usize = 500;

/// The longest address, in bytes.
pub const META_URL_MAX: usize = 2000;

impl Meta {
    /// The fields, by the names the stores and the editor's form use.
    pub const FIELDS: [&'static str; 8] = [
        "seo_title",
        "description",
        "og_title",
        "og_description",
        "canonical",
        "robots",
        "og_image",
        "twitter_card",
    ];

    /// The field `name`, or `None` for a name that is not one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        Some(match name {
            "seo_title" => &self.seo_title,
            "description" => &self.description,
            "og_title" => &self.og_title,
            "og_description" => &self.og_description,
            "canonical" => &self.canonical,
            "robots" => &self.robots,
            "og_image" => &self.og_image,
            "twitter_card" => &self.twitter_card,
            _ => return None,
        })
    }

    /// The field `name` to write, or `None` for a name that is not one.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut String> {
        Some(match name {
            "seo_title" => &mut self.seo_title,
            "description" => &mut self.description,
            "og_title" => &mut self.og_title,
            "og_description" => &mut self.og_description,
            "canonical" => &mut self.canonical,
            "robots" => &mut self.robots,
            "og_image" => &mut self.og_image,
            "twitter_card" => &mut self.twitter_card,
            _ => return None,
        })
    }

    /// The same fields with runs of whitespace (line breaks too) made one
    /// space and the ends trimmed; the robots directive and the card kind
    /// in lower case with one space after each comma.
    #[must_use]
    pub fn cleaned(&self) -> Meta {
        let one_line = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        let robots = self
            .robots
            .split(',')
            .map(|p| p.trim().to_lowercase())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        Meta {
            seo_title: one_line(&self.seo_title),
            description: one_line(&self.description),
            og_title: one_line(&self.og_title),
            og_description: one_line(&self.og_description),
            canonical: self.canonical.trim().to_owned(),
            robots,
            og_image: self.og_image.trim().to_owned(),
            twitter_card: self.twitter_card.trim().to_lowercase(),
        }
    }

    /// Why these fields (cleaned) are refused, in words for the author.
    pub fn check(&self) -> Result<(), Invalid> {
        let m = self.cleaned();
        for (name, value, max) in [
            ("search title", &m.seo_title, META_TITLE_MAX),
            ("meta description", &m.description, META_DESCRIPTION_MAX),
            ("sharing title", &m.og_title, META_TITLE_MAX),
            (
                "sharing description",
                &m.og_description,
                META_DESCRIPTION_MAX,
            ),
        ] {
            if value.chars().count() > max {
                return Err(Invalid(format!(
                    "the {name} is longer than {max} characters"
                )));
            }
            if value.chars().any(char::is_control) {
                return Err(Invalid(format!("the {name} has a control character")));
            }
        }
        for (name, value) in [
            ("canonical address", &m.canonical),
            ("sharing image", &m.og_image),
        ] {
            if !value.is_empty() && !address_ok(value) {
                return Err(Invalid(format!(
                    "the {name} must be a site path starting with `/`, or an `https://` or `http://` address, with no spaces"
                )));
            }
        }
        if !m.robots.is_empty() && !ROBOTS.contains(&m.robots.as_str()) {
            return Err(Invalid(format!(
                "robots must be one of: {}",
                ROBOTS.join("; ")
            )));
        }
        if !m.twitter_card.is_empty() && !TWITTER_CARDS.contains(&m.twitter_card.as_str()) {
            return Err(Invalid(
                "the card must be `summary` or `summary_large_image`".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A site path (`/about`, never `//host`) or an `http(s)://` address, with
/// nothing that could leave an attribute.
pub(crate) fn address_ok(value: &str) -> bool {
    if value.len() > META_URL_MAX
        || value.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '"' | '\'' | '<' | '>' | '`' | '\\')
        })
        // A browser reads `/\x` as `//x`, another site; `%5c` is the same
        // backslash, written for a server that decodes it.
        || value.to_ascii_lowercase().contains("%5c")
    {
        return false;
    }
    if let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    value.starts_with('/') && !value.starts_with("//")
}

/// What an editor saves.
#[derive(Clone, Debug)]
pub struct Draft<'a> {
    /// Page or post.
    pub kind: Kind,
    /// The slug: lowercase letters, digits, and `-` only.
    pub slug: &'a str,
    /// The title.
    pub title: &'a str,
    /// A one-line summary.
    pub summary: &'a str,
    /// The body, plain text; blank lines separate paragraphs.
    pub body: &'a str,
    /// The date, for posts.
    pub date: &'a str,
    /// The search and sharing fields.
    pub meta: Meta,
    /// The custom fields' values by name, as typed.
    pub fields: Vec<(String, String)>,
    /// Draft or live, and when (G-151).
    pub publish: Publish,
}

/// Whether an entry is a draft, and when a live one goes up (G-151); for a
/// kind with owners, whose it is and its status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Publish {
    /// A draft: editors see it, the public site never does. For a kind with
    /// owners it follows the status: a draft unless `live`, `pending` or
    /// `sold`.
    pub draft: bool,
    /// When it goes live, `YYYY-MM-DDTHH:MM` in UTC (seconds may follow and
    /// are dropped); empty for at once.
    pub at: String,
    /// The account that made it (its id), for a kind with owners; empty
    /// otherwise, or for the site's own.
    pub owner: String,
    /// One of [`STATUSES`], for a kind with owners; empty otherwise (and in
    /// an older record: `draft` or `live` from [`draft`](Self::draft)).
    pub status: String,
    /// What the site keeps on its own (G-181). A save works it out again
    /// from the entry it replaces; whatever a form or caller puts here is
    /// not used.
    pub kept: Kept,
    /// The account that agreed to the kind's terms with this save, or
    /// empty: the save records it with the time (G-181).
    pub agreed: String,
}

/// `at` (`YYYY-MM-DDTHH:MM`, optionally `:SS`, UTC) as seconds since 1970,
/// with the form it is kept in (`YYYY-MM-DDTHH:MM`); `None` when it isn't
/// one.
pub(crate) fn publish_time(at: &str) -> Option<(i64, String)> {
    let at = at.trim();
    let (date, time) = at.split_once(['T', ' '])?;
    if !date_ok(date) {
        return None;
    }
    let hm = time.get(..5)?;
    let rest = time.get(5..)?;
    if !(rest.is_empty()
        || (rest.len() == 3
            && rest.starts_with(':')
            && rest[1..].bytes().all(|b| b.is_ascii_digit())
            && rest[1..] < *"60"))
    {
        return None;
    }
    let b = hm.as_bytes();
    if b[2] != b':'
        || !hm
            .bytes()
            .enumerate()
            .all(|(i, c)| i == 2 || c.is_ascii_digit())
    {
        return None;
    }
    let h: i64 = hm[..2].parse().ok()?;
    let m: i64 = hm[3..].parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    let y: i64 = date[..4].parse().ok()?;
    let mo: i64 = date[5..7].parse().ok()?;
    let d: i64 = date[8..].parse().ok()?;
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3_600 + m * 60;
    Some((secs, format!("{date}T{hm}")))
}

/// Days from 1970-01-01 to the civil date `y-m-d` (the inverse of
/// `date_of`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Seconds since 1970 now.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Why a draft was refused (the editor sees it; nothing is saved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Invalid {}

/// Why a save failed: the draft was refused, or the store could not take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveError {
    /// The draft breaks a rule; the editor fixes it.
    Invalid(Invalid),
    /// The store failed; its kind says whether to retry.
    Store(StoreError),
}

impl std::fmt::Display for SaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaveError::Invalid(e) => e.fmt(f),
            SaveError::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SaveError {}

impl From<Invalid> for SaveError {
    fn from(e: Invalid) -> SaveError {
        SaveError::Invalid(e)
    }
}

/// The content, in memory until a content store exists (build-path step 8).
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    base: String,
    fields: Arc<Fields>,
    /// Every entry by slug, in shared parts so a copy for each publish
    /// copies only what changed.
    entries: crate::shards::Shards<Arc<Entry>>,
    /// The live posts, newest first.
    posts: Arc<Vec<Arc<Entry>>>,
    store: Option<Arc<dyn ContentStore>>,
    /// The time (seconds since 1970) the public view is as of: an entry
    /// scheduled after it is not live yet.
    as_of: i64,
}

impl std::fmt::Debug for dyn ContentStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ContentStore({})", self.name())
    }
}

/// An entry as stored: what was prepared when it was saved. The URL is not
/// stored; it depends on where the site is installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// `page` or `post`.
    pub kind: String,
    /// The slug (the store's key).
    pub slug: String,
    /// The title.
    pub title: String,
    /// The summary.
    pub summary: String,
    /// The body as the author wrote it (plain text); it is escaped and split
    /// into paragraphs again at every load.
    pub body: String,
    /// The date, for posts.
    pub date: String,
    /// The search and sharing fields (missing in an older record: empty).
    pub meta: Meta,
    /// The custom fields' values by name (without the store's prefix); a
    /// field missing here is empty.
    pub fields: Vec<(String, String)>,
    /// Draft or live, and when (missing in an older record: live at once).
    pub publish: Publish,
}

/// What kind of failure a store reports, whatever the backend: a file, an
/// embedded database, or one across the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StoreErrorKind {
    /// The store cannot answer now (down, unreachable, locked by another
    /// process, out of a bounded resource). Retry later.
    Unavailable,
    /// The store did not answer in time. The call may or may not have taken
    /// effect; retry later.
    Timeout,
    /// The write lost to another writer, or a unique value is taken. Read
    /// again and retry.
    Conflict,
    /// The input was refused. Retrying the same input fails the same way.
    Invalid,
    /// Anything else: damaged data, a bug. Needs a person.
    Other,
}

/// Why the store failed: its kind, and a message for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError {
    kind: StoreErrorKind,
    message: String,
}

impl StoreError {
    /// A failure of `kind`.
    pub fn new(kind: StoreErrorKind, message: impl Into<String>) -> StoreError {
        StoreError {
            kind,
            message: message.into(),
        }
    }

    /// The store cannot answer now.
    pub fn unavailable(message: impl Into<String>) -> StoreError {
        StoreError::new(StoreErrorKind::Unavailable, message)
    }

    /// The input was refused.
    pub fn invalid(message: impl Into<String>) -> StoreError {
        StoreError::new(StoreErrorKind::Invalid, message)
    }

    /// Any other failure.
    pub fn other(message: impl Into<String>) -> StoreError {
        StoreError::new(StoreErrorKind::Other, message)
    }

    /// What kind of failure.
    #[must_use]
    pub fn kind(&self) -> StoreErrorKind {
        self.kind
    }

    /// The message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Whether the same call may succeed later (unavailable, timeout,
    /// conflict).
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.kind,
            StoreErrorKind::Unavailable | StoreErrorKind::Timeout | StoreErrorKind::Conflict
        )
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreError {}

/// Where the content lives between restarts: the provider seam for content.
/// Writes happen when content is saved, never per request; the site reads
/// everything at boot.
///
/// The seam fits any backend, local or remote:
///
/// - every call can fail, with a [`StoreErrorKind`] that says whether to
///   retry;
/// - values cross by copy: nothing returned borrows from the store, and
///   nothing is held between calls;
/// - an entry is found by its slug alone, an opaque key the store never
///   interprets;
/// - no handle to a shared database appears in the signatures, so one
///   process, several, or a cluster can sit behind it;
/// - health is the store's own ([`Provider::healthy`]), reported per
///   backend.
pub trait ContentStore: Provider {
    /// Every stored entry, in no particular order.
    fn load(&self) -> Result<Vec<Stored>, StoreError>;
    /// Stores an entry, replacing the one with the same slug.
    fn put(&self, entry: &Stored) -> Result<(), StoreError>;
    /// Removes the entry with this slug; `false` when there was none.
    fn remove(&self, slug: &str) -> Result<bool, StoreError>;
}

/// Content in memory: gone at a restart. For tests and a first run.
#[derive(Debug, Default)]
pub struct MemoryStore {
    entries: Mutex<BTreeMap<String, Stored>>,
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }
}

impl Provider for MemoryStore {
    fn name(&self) -> &str {
        "content-memory"
    }
    fn flush(&self) -> Result<(), ProviderError> {
        Ok(())
    }
}

impl ContentStore for MemoryStore {
    fn load(&self) -> Result<Vec<Stored>, StoreError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| StoreError::other("store lock poisoned"))?;
        Ok(entries.values().cloned().collect())
    }
    fn put(&self, entry: &Stored) -> Result<(), StoreError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| StoreError::other("store lock poisoned"))?;
        entries.insert(entry.slug.clone(), entry.clone());
        Ok(())
    }
    fn remove(&self, slug: &str) -> Result<bool, StoreError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| StoreError::other("store lock poisoned"))?;
        Ok(entries.remove(slug).is_some())
    }
}

pub use crate::content::bison_store::{BisonStore, Recovery};

/// The bison-db store.
mod bison_store {
    use std::path::{Path, PathBuf};
    use std::sync::RwLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use bison_db::{Db, DbOptions, Document, RecoveryMode, SyncPolicy, Value};
    use wasp_core::{Provider, ProviderError};

    use super::{ContentStore, FIELD_PREFIX, Meta, Publish, StoreError, StoreErrorKind, Stored};

    /// Content in a bison-db file: one document per entry, keyed by slug. Every
    /// write is synced to disk (content is written rarely and must survive a
    /// crash); the slug index is declared at open (bison-db keeps indexes in
    /// memory).
    ///
    /// One process holds the file: a second open (another instance on the
    /// same data folder) is refused at boot. A file damaged anywhere but a
    /// torn last record is refused too, and left as it was; the operator
    /// backs it up and starts once with `content.recovery = "salvage"`,
    /// which keeps every record that still verifies (bison-db saves the
    /// damaged file beside it as `<path>.damaged` first).
    pub struct BisonStore {
        db: RwLock<Db>,
        path: PathBuf,
        discarded: u64,
        /// A write failed: bison-db refuses writes until the store is
        /// reopened, so the provider reports itself unhealthy.
        failed: AtomicBool,
    }

    /// How a damaged store file is opened.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum Recovery {
        /// Refuse a file damaged before its end (the default).
        #[default]
        Strict,
        /// Keep every record that still verifies; the damaged file is copied
        /// beside the store first.
        Salvage,
    }

    const FIELDS: [&str; 6] = ["kind", "slug", "title", "summary", "body", "date"];

    fn bison(e: bison_db::Error) -> StoreError {
        let kind = match e {
            bison_db::Error::Locked | bison_db::Error::Io(_) => StoreErrorKind::Unavailable,
            bison_db::Error::ValueTooLarge => StoreErrorKind::Invalid,
            _ => StoreErrorKind::Other,
        };
        StoreError::new(kind, format!("content store: {e}"))
    }

    impl BisonStore {
        /// Opens (or creates) the store at `path`, creating its folder.
        pub fn open(path: impl AsRef<Path>) -> Result<BisonStore, StoreError> {
            BisonStore::open_with(path, Recovery::Strict)
        }

        /// [`open`](Self::open), with the recovery mode for a damaged file.
        pub fn open_with(
            path: impl AsRef<Path>,
            recovery: Recovery,
        ) -> Result<BisonStore, StoreError> {
            let path = path.as_ref().to_path_buf();
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir).map_err(|e| {
                    StoreError::other(format!("content store {}: {e}", dir.display()))
                })?;
            }
            let shown = path.display().to_string();
            let mut db = DbOptions::new()
                .sync(SyncPolicy::Always)
                .recovery(match recovery {
                    Recovery::Strict => RecoveryMode::Strict,
                    Recovery::Salvage => RecoveryMode::Salvage,
                })
                .open(&path)
                .map_err(|e| match e {
                    bison_db::Error::Locked => StoreError::unavailable(format!(
                        "content store {shown} is open in another process: is another instance running on this data folder?"
                    )),
                    bison_db::Error::Corrupt(what) => StoreError::other(format!(
                        "content store {shown} is damaged before its end ({what}); nothing was changed. Back the file up, then start once with content.recovery = \"salvage\" to keep every record that still verifies"
                    )),
                    other => StoreError::other(format!("content store {shown}: {other}")),
                })?;
            db.create_index("slug").map_err(bison)?;
            let discarded = db.discarded_bytes();
            Ok(BisonStore {
                db: RwLock::new(db),
                path,
                discarded,
                failed: AtomicBool::new(false),
            })
        }

        /// Bytes the open removed: a torn last record after a crash, or the
        /// damaged regions a salvage skipped. Logged at boot when not zero.
        #[must_use]
        pub fn discarded(&self) -> u64 {
            self.discarded
        }

        /// Notes a failed write: the provider is unhealthy until reopened.
        fn failing<T>(&self, r: Result<T, StoreError>) -> Result<T, StoreError> {
            if r.is_err() {
                self.failed.store(true, Ordering::Release);
            }
            r
        }

        /// The store's file.
        #[must_use]
        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl std::fmt::Debug for BisonStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("BisonStore")
                .field("path", &self.path)
                .finish()
        }
    }

    impl Provider for BisonStore {
        fn name(&self) -> &str {
            "content-bison"
        }
        fn healthy(&self) -> bool {
            !self.failed.load(Ordering::Acquire)
        }
        fn flush(&self) -> Result<(), ProviderError> {
            let mut db = self
                .db
                .write()
                .map_err(|_| ProviderError("content store lock poisoned".into()))?;
            db.flush()
                .map_err(|e| ProviderError(format!("content store: {e}")))
        }
    }

    impl ContentStore for BisonStore {
        fn load(&self) -> Result<Vec<Stored>, StoreError> {
            let db = self
                .db
                .read()
                .map_err(|_| StoreError::other("store lock poisoned"))?;
            let mut out = Vec::with_capacity(db.len());
            for id in db.ids() {
                let Some(doc) = db.get(id).map_err(bison)? else {
                    continue;
                };
                let text = |name: &str| {
                    doc.get(name)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned()
                };
                let mut meta = Meta::default();
                for name in Meta::FIELDS {
                    if let Some(f) = meta.get_mut(name) {
                        *f = text(name);
                    }
                }
                let fields = doc
                    .iter()
                    .filter_map(|(k, v)| {
                        let name = k.strip_prefix(FIELD_PREFIX)?;
                        Some((name.to_owned(), v.as_str()?.to_owned()))
                    })
                    .collect();
                out.push(Stored {
                    kind: text("kind"),
                    slug: text("slug"),
                    title: text("title"),
                    summary: text("summary"),
                    body: text("body"),
                    date: text("date"),
                    meta,
                    fields,
                    publish: Publish {
                        draft: text("status") == "draft",
                        at: text("publish_at"),
                        ..Publish::default()
                    },
                });
            }
            Ok(out)
        }

        fn put(&self, entry: &Stored) -> Result<(), StoreError> {
            let mut doc = Document::new();
            let values = [
                &entry.kind,
                &entry.slug,
                &entry.title,
                &entry.summary,
                &entry.body,
                &entry.date,
            ];
            for (name, value) in FIELDS.iter().zip(values) {
                doc.set(*name, value.as_str());
            }
            for name in Meta::FIELDS {
                let value = entry.meta.get(name).unwrap_or("");
                if !value.is_empty() {
                    doc.set(name, value);
                }
            }
            for (name, value) in &entry.fields {
                doc.set(format!("{FIELD_PREFIX}{name}").as_str(), value.as_str());
            }
            // Written only when set, so a live entry's record is the same
            // as before drafts (G-151).
            if entry.publish.draft {
                doc.set("status", "draft");
            }
            if !entry.publish.at.is_empty() {
                doc.set("publish_at", entry.publish.at.as_str());
            }
            self.failing((|| {
                let mut db = self
                    .db
                    .write()
                    .map_err(|_| StoreError::other("store lock poisoned"))?;
                let existing = db
                    .find("slug", &Value::from(entry.slug.as_str()))
                    .map_err(bison)?;
                match existing.first() {
                    Some(id) => {
                        db.update(*id, doc).map_err(bison)?;
                    }
                    None => {
                        db.insert(doc).map_err(bison)?;
                    }
                }
                Ok(())
            })())
        }

        fn remove(&self, slug: &str) -> Result<bool, StoreError> {
            self.failing((|| {
                let mut db = self
                    .db
                    .write()
                    .map_err(|_| StoreError::other("store lock poisoned"))?;
                let ids = db.find("slug", &Value::from(slug)).map_err(bison)?;
                let mut any = false;
                for id in ids {
                    any |= db.delete(id).map_err(bison)?;
                }
                Ok(any)
            })())
        }
    }
}

/// The draft's value for the field `name`, or empty.
fn field_of<'d>(draft: &'d Draft<'_>, name: &str) -> &'d str {
    draft
        .fields
        .iter()
        .find(|(n, _)| n == name)
        .map_or("", |(_, v)| v.as_str())
}

/// Escapes text for HTML, once, at save time.
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

/// The post listing's order: newest first, then by slug.
fn newest_first(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    b.date.cmp(&a.date).then_with(|| a.slug.cmp(&b.slug))
}

impl Manifest {
    /// An empty manifest.
    #[must_use]
    pub fn new() -> Manifest {
        Manifest::default()
    }

    /// An empty manifest for a site installed under `base` (`/blog`): entry
    /// URLs are prepared with it.
    #[must_use]
    pub fn with_base(base: &str) -> Manifest {
        Manifest {
            base: base.trim_end_matches('/').to_owned(),
            ..Manifest::default()
        }
    }

    /// The same manifest, with these custom fields declared.
    #[must_use]
    pub fn with_fields(mut self, fields: Fields) -> Manifest {
        self.fields = Arc::new(fields);
        self
    }

    /// The custom fields declared.
    #[must_use]
    pub fn fields(&self) -> &Fields {
        &self.fields
    }

    /// Validates and prepares a draft, then stores it (replacing an entry with
    /// the same slug) and rebuilds the post listing, newest first.
    pub fn save(&mut self, draft: &Draft<'_>) -> Result<(), SaveError> {
        self.save_checked(draft, false, None)
    }

    /// [`save`](Self::save) of an entry that was `was` before (a new slug),
    /// so what the site keeps about it carries over.
    pub(crate) fn save_replacing(
        &mut self,
        draft: &Draft<'_>,
        was: Option<&str>,
    ) -> Result<(), SaveError> {
        self.save_checked(draft, false, was)
    }

    /// [`save`](Self::save), with `required` custom fields not checked when
    /// `seed` (the sample content a first run gets knows no field the site
    /// declares).
    fn save_checked(
        &mut self,
        draft: &Draft<'_>,
        seed: bool,
        was: Option<&str>,
    ) -> Result<(), SaveError> {
        self.validate(draft, seed)?;
        // What the site keeps on its own, from the entry this replaces
        // (G-181), never from the caller.
        let previous = self.entries.get(was.unwrap_or(draft.slug)).cloned();
        let values: Vec<(&str, String)> = self
            .fields
            .of(draft.kind)
            .iter()
            .filter(|d| d.track)
            .map(|d| {
                // Checked by `validate` already.
                let v = field_value(d, field_of(draft, &d.name)).unwrap_or_default();
                (d.name.as_str(), v)
            })
            .collect();
        let tracked: Vec<(&str, &str)> = values.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let status = status_of(draft);
        let public = if owned(draft.kind) {
            status_public(&status)
        } else {
            !draft.publish.draft
        };
        let kept = Kept::after(
            previous
                .as_deref()
                .map(|e| (&e.kept, e.all_fields.as_slice())),
            public,
            status == "sold",
            &tracked,
            &today(),
        );
        let mut kept = kept;
        if let Kind::Declared(d) = draft.kind
            && !d.terms.is_empty()
            && !draft.publish.agreed.is_empty()
        {
            kept.agreed.push(Agreed {
                who: draft.publish.agreed.clone(),
                at: now_stamp(),
                terms: d.terms.clone(),
            });
            let over = kept.agreed.len().saturating_sub(MAX_CHANGES);
            kept.agreed.drain(..over);
        }
        let entry = if kept == draft.publish.kept {
            Arc::new(self.prepare(draft))
        } else {
            let mut d = draft.clone();
            d.publish.kept = kept;
            Arc::new(self.prepare(&d))
        };
        if let Some(store) = &self.store {
            // The author's text is what is stored; the HTML is made again
            // from it at every load, never trusted from the store.
            store
                .put(&Stored {
                    kind: entry.kind.clone(),
                    slug: entry.slug.clone(),
                    title: entry.title.clone(),
                    summary: entry.summary.clone(),
                    body: draft.body.to_owned(),
                    date: entry.date.clone(),
                    meta: entry.meta.clone(),
                    // Every field, owner-only ones too: the public list
                    // leaves those out.
                    fields: entry
                        .all_fields
                        .iter()
                        .map(|f| (f.name.clone(), f.value.clone()))
                        .collect(),
                    publish: Publish {
                        draft: entry.draft,
                        at: entry.publish_at.clone(),
                        owner: entry.owner.clone(),
                        status: entry.status.clone(),
                        kept: entry.kept.clone(),
                        agreed: String::new(),
                    },
                })
                .map_err(SaveError::Store)?;
        }
        let slug = entry.slug.clone();
        self.entries.insert(slug.clone(), entry);
        // A manifest of its own takes the time at its first change; inside
        // `Content`, its clock keeps the time (G-151).
        if self.as_of == 0 {
            self.as_of = now_secs();
            self.rebuild_posts();
        } else {
            self.repost(&slug);
        }
        Ok(())
    }

    /// The rules a draft must meet, at save and at load (`load`: a required
    /// custom field may be empty, and a value nothing declares is passed
    /// over).
    fn validate(&self, draft: &Draft<'_>, load: bool) -> Result<(), Invalid> {
        let slug_ok = !draft.slug.is_empty()
            && draft
                .slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !slug_ok {
            return Err(Invalid(format!(
                "slug `{}`: lowercase letters, digits, and `-` only",
                draft.slug
            )));
        }
        if draft.title.trim().is_empty() {
            return Err(Invalid(format!("`{}` has no title", draft.slug)));
        }
        if draft.kind == Kind::Post && draft.date.len() != 10 {
            return Err(Invalid(format!(
                "post `{}` needs a date (YYYY-MM-DD)",
                draft.slug
            )));
        }
        draft
            .meta
            .check()
            .map_err(|e| Invalid(format!("`{}`: {}", draft.slug, e.0)))?;
        if owned(draft.kind) {
            let status = draft.publish.status.as_str();
            if !status.is_empty() && !STATUSES.contains(&status) {
                return Err(Invalid(format!(
                    "`{}`: the status is one of {}",
                    draft.slug,
                    STATUSES.join(", ")
                )));
            }
        }
        if !draft.publish.at.trim().is_empty() && publish_time(&draft.publish.at).is_none() {
            return Err(Invalid(format!(
                "`{}`: the publish time is a date and time, YYYY-MM-DDTHH:MM, in UTC",
                draft.slug
            )));
        }
        let declared = self.fields.of(draft.kind);
        if !load
            && let Some((name, _)) = draft
                .fields
                .iter()
                .find(|(n, _)| !declared.iter().any(|d| d.name == *n))
        {
            return Err(Invalid(format!(
                "`{}`: no field `{name}` is declared for a {}",
                draft.slug,
                draft.kind.as_str()
            )));
        }
        for decl in declared {
            let value = field_of(draft, &decl.name);
            let v = field_value(decl, value)
                .and_then(|v| {
                    if load {
                        Ok(v)
                    } else {
                        field_limits(decl, &v).map(|()| v)
                    }
                })
                .map_err(|why| Invalid(format!("`{}`: {} {why}", draft.slug, decl.label)))?;
            if !load && decl.required && (v.is_empty() || v == "false") {
                return Err(Invalid(format!(
                    "`{}`: {} is required",
                    draft.slug, decl.label
                )));
            }
        }
        Ok(())
    }

    /// A draft that passed validation, prepared: the body escaped and split
    /// into paragraphs, the URL made for this site's base.
    pub(crate) fn prepare(&self, draft: &Draft<'_>) -> Entry {
        let status = status_of(draft);
        // A browser sends a textarea's line breaks as CRLF.
        let text = unix_newlines(draft.body);
        let mut body = String::with_capacity(text.len() + 32);
        for para in text.split("\n\n").map(str::trim).filter(|p| !p.is_empty()) {
            // A paragraph that is only a picture the site keeps (G-155).
            if let Some((alt, file)) = picture_of(para) {
                body.push_str("<figure><img src=\"");
                body.push_str(&self.base);
                body.push_str(PICTURES);
                body.push_str(file);
                body.push_str("\" alt=\"");
                escape_into(&mut body, alt);
                body.push_str("\" loading=\"lazy\" decoding=\"async\"></figure>");
                continue;
            }
            body.push_str("<p>");
            escape_into(&mut body, para);
            body.push_str("</p>");
        }
        let url = match draft.kind {
            Kind::Page if draft.slug == HOME => format!("{}/", self.base),
            Kind::Page => format!("{}/{}", self.base, draft.slug),
            Kind::Post => format!("{}/posts/{}", self.base, draft.slug),
            Kind::Declared(d) => format!("{}{}{}", self.base, d.path, draft.slug),
        };
        // Every declared field with its value; owner-only ones never reach
        // the public `fields`.
        let today = today();
        let every: Vec<(FieldValue, bool)> = self
            .fields
            .of(draft.kind)
            .iter()
            .map(|d| {
                // Checked by `validate` already.
                let value = field_value(d, field_of(draft, &d.name)).unwrap_or_default();
                let f = FieldValue {
                    name: d.name.clone(),
                    label: d.label.clone(),
                    kind: d.kind.as_str().to_owned(),
                    items: if d.kind == FieldType::MediaList {
                        MediaItem::list(&value)
                    } else {
                        Vec::new()
                    },
                    was: if d.track {
                        draft.publish.kept.was(&d.name, &today)
                    } else {
                        String::new()
                    },
                    value,
                };
                (f, d.owner_only)
            })
            .collect();
        let all: Arc<Vec<FieldValue>> = Arc::new(every.iter().map(|(f, _)| f.clone()).collect());
        Entry {
            kind: draft.kind.as_str().to_owned(),
            slug: draft.slug.to_owned(),
            title: draft.title.to_owned(),
            url,
            summary: draft.summary.to_owned(),
            body,
            date: draft.date.to_owned(),
            text: text.into_owned(),
            meta: draft.meta.cleaned(),
            draft: if owned(draft.kind) {
                !status_public(&status)
            } else {
                draft.publish.draft
            },
            owner: if owned(draft.kind) {
                draft.publish.owner.clone()
            } else {
                String::new()
            },
            status,
            publish_at: publish_time(&draft.publish.at)
                .map(|(_, at)| at)
                .unwrap_or_default(),
            publish_secs: publish_time(&draft.publish.at).map_or(0, |(secs, _)| secs),
            state: String::new(),
            kept: draft.publish.kept.clone(),
            fields: if every.iter().any(|(_, owner_only)| *owner_only) {
                Arc::new(
                    every
                        .iter()
                        .filter(|(_, owner_only)| !owner_only)
                        .map(|(f, _)| f.clone())
                        .collect(),
                )
            } else {
                Arc::clone(&all)
            },
            all_fields: all,
        }
    }

    /// Rebuilds the listing of live posts, newest first, as of
    /// [`as_of`](Self::as_of).
    fn rebuild_posts(&mut self) {
        let mut posts: Vec<Arc<Entry>> = self
            .entries
            .values_unordered()
            .filter(|e| e.kind == "post" && self.live(e))
            .cloned()
            .collect();
        posts.sort_unstable_by(|a, b| newest_first(a, b));
        self.posts = Arc::new(posts);
    }

    /// The post listing with the entry `slug` as it is now: taken out, and
    /// put back in its place when it is a live post. A save moves one
    /// entry, so the listing is never sorted again for it (G-166).
    fn repost(&mut self, slug: &str) {
        let shown = self
            .entries
            .get(slug)
            .filter(|e| e.kind == "post" && self.live(e))
            .cloned();
        let posts = Arc::make_mut(&mut self.posts);
        posts.retain(|p| p.slug != slug);
        if let Some(e) = shown {
            let at = posts.partition_point(|p| newest_first(p, &e) == std::cmp::Ordering::Less);
            posts.insert(at, e);
        }
    }

    /// Whether the public site shows `e`: not a draft, and its publish time
    /// (if any) has come.
    #[must_use]
    pub fn live(&self, e: &Entry) -> bool {
        !e.draft && e.publish_secs <= self.as_of
    }

    /// The time the public view is as of (seconds since 1970).
    #[must_use]
    pub fn as_of(&self) -> i64 {
        self.as_of
    }

    /// The public view made again as of `now` (it never goes back).
    #[cfg(test)]
    pub(crate) fn at(&mut self, now: i64) {
        self.as_of = self.as_of.max(now);
        self.rebuild_posts();
    }

    /// The public view as of `now`, made again only when a scheduled entry
    /// has come due since; whether one has.
    fn advance(&mut self, now: i64) -> bool {
        let due = self.next_due().is_some_and(|d| d <= now);
        self.as_of = self.as_of.max(now);
        if due {
            self.rebuild_posts();
        }
        due
    }

    /// How many entries there are, live or not.
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// The earliest publish time still to come, if any entry is scheduled.
    #[must_use]
    pub fn next_due(&self) -> Option<i64> {
        self.entries
            .values_unordered()
            .filter(|e| !e.draft && e.publish_secs > self.as_of)
            .map(|e| e.publish_secs)
            .min()
    }

    /// The manifest of everything in `store`, for a site under `base`; saves
    /// go through the store. An empty store is given the sample content
    /// (`seed`), so a first run has a site.
    pub fn open(
        store: Arc<dyn ContentStore>,
        base: &str,
        seed: bool,
    ) -> Result<Manifest, StoreError> {
        Manifest::open_with(store, base, seed, Fields::default())
    }

    /// [`open`](Self::open), with these custom fields declared: every
    /// stored value is checked against its field's type.
    pub fn open_with(
        store: Arc<dyn ContentStore>,
        base: &str,
        seed: bool,
        fields: Fields,
    ) -> Result<Manifest, StoreError> {
        let mut m = Manifest::with_base(base).with_fields(fields);
        let stored = store.load()?;
        for s in &stored {
            // The same rules and preparation as a save: what any writer put
            // in the store is checked and escaped like an author's draft,
            // never trusted as HTML.
            let Some(kind) = m.fields.kind(&s.kind) else {
                return Err(StoreError::other(format!(
                    "`{}`: unknown kind `{}`: is its [content.kind.{}] gone from the configuration?",
                    s.slug, s.kind, s.kind
                )));
            };
            let draft = Draft {
                kind,
                slug: &s.slug,
                title: &s.title,
                summary: &s.summary,
                body: &s.body,
                date: &s.date,
                meta: s.meta.clone(),
                fields: s.fields.clone(),
                publish: s.publish.clone(),
            };
            m.validate(&draft, true)
                .map_err(|e| StoreError::invalid(e.0))?;
            let entry = Arc::new(m.prepare(&draft));
            m.entries.insert(entry.slug.clone(), entry);
        }
        // One listing for everything loaded, not one per entry.
        m.as_of = now_secs();
        m.rebuild_posts();
        m.store = Some(store);
        if stored.is_empty() && seed {
            for d in &sample_drafts() {
                m.save_checked(d, true, None).map_err(|e| match e {
                    SaveError::Store(e) => e,
                    SaveError::Invalid(e) => StoreError::invalid(e.0),
                })?;
            }
        }
        Ok(m)
    }

    /// Removes an entry (from the store too).
    pub fn remove(&mut self, slug: &str) -> Result<bool, StoreError> {
        if let Some(store) = &self.store {
            store.remove(slug)?;
        }
        let gone = self.entries.remove(slug).is_some();
        if gone {
            let posts: Vec<Arc<Entry>> = self
                .posts
                .iter()
                .filter(|p| p.slug != slug)
                .cloned()
                .collect();
            self.posts = Arc::new(posts);
        }
        Ok(gone)
    }

    /// The live entry with this slug and kind: what the public site shows.
    #[must_use]
    pub fn get(&self, kind: Kind, slug: &str) -> Option<Arc<Entry>> {
        self.entries
            .get(slug)
            .filter(|e| e.kind == kind.as_str() && self.live(e))
            .cloned()
    }

    /// The live entry with this slug, of either kind.
    #[must_use]
    pub fn find(&self, slug: &str) -> Option<Arc<Entry>> {
        self.entries.get(slug).filter(|e| self.live(e)).cloned()
    }

    /// The entry with this slug, live, scheduled or a draft: the editor's.
    #[must_use]
    pub fn find_any(&self, slug: &str) -> Option<Arc<Entry>> {
        self.entries.get(slug).cloned()
    }

    /// Whether an entry of either kind has this slug, live or not (one slug,
    /// one entry).
    #[must_use]
    pub fn contains(&self, slug: &str) -> bool {
        self.entries.contains_key(slug)
    }

    /// Every live entry: posts newest first, then pages by slug, then the
    /// declared kinds' entries by kind and slug.
    #[must_use]
    pub fn all(&self) -> Vec<Arc<Entry>> {
        let mut all: Vec<Arc<Entry>> = self.posts.iter().cloned().collect();
        all.extend(self.pages(|e| self.live(e)));
        all
    }

    /// The entries other than posts that `keep` says: pages by slug, then
    /// the declared kinds' by kind and slug.
    fn pages(&self, keep: impl Fn(&Entry) -> bool) -> Vec<Arc<Entry>> {
        let mut pages: Vec<Arc<Entry>> = self
            .entries
            .values_unordered()
            .filter(|e| e.kind != "post" && keep(e))
            .cloned()
            .collect();
        pages.sort_unstable_by(|a, b| {
            (a.kind != "page", &a.kind, &a.slug).cmp(&(b.kind != "page", &b.kind, &b.slug))
        });
        pages
    }

    /// Every entry, live, scheduled or a draft (the editor's list): posts
    /// newest first, then pages by slug, then the declared kinds' entries.
    #[must_use]
    pub fn all_any(&self) -> Vec<Arc<Entry>> {
        let mut posts: Vec<Arc<Entry>> = self
            .entries
            .values_unordered()
            .filter(|e| e.kind == "post")
            .cloned()
            .collect();
        posts.sort_unstable_by(|a, b| b.date.cmp(&a.date).then_with(|| a.slug.cmp(&b.slug)));
        posts.extend(self.pages(|_| true));
        posts
    }

    /// The posts, newest first (shared, not copied).
    #[must_use]
    pub fn posts(&self) -> Arc<Vec<Arc<Entry>>> {
        self.posts.clone()
    }

    /// The sample content.
    #[must_use]
    pub fn sample() -> Manifest {
        Manifest::sample_at("")
    }

    /// The sample content for a site under `base`.
    #[must_use]
    pub fn sample_at(base: &str) -> Manifest {
        let mut m = Manifest::with_base(base);
        let drafts = sample_drafts();
        for d in &drafts {
            // The sample is fixed and valid.
            let _ = m.save(d);
        }
        m
    }
}

/// The schedule thread: sleeps until the next entry is due (at most
/// [`SCHEDULE_NAP`], so a changed clock is noticed), takes it live, and ends
/// when the content is gone.
fn schedule_loop(me: &Weak<Content>) {
    loop {
        let nap = {
            let Some(content) = me.upgrade() else {
                return;
            };
            content.refresh();
            let now = (content.clock)();
            match content.snapshot().next_due() {
                Some(due) => {
                    Duration::from_secs(u64::try_from(due.saturating_sub(now)).unwrap_or(0).max(1))
                        .min(SCHEDULE_NAP)
                }
                None => SCHEDULE_NAP,
            }
        };
        std::thread::park_timeout(nap);
    }
}

/// Today's date in UTC (`YYYY-MM-DD`), the default for a new post.
#[must_use]
pub fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    date_of(i64::try_from(secs / 86_400).unwrap_or(0))
}

/// The civil date `days` after 1970-01-01.
fn date_of(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A hook given each next manifest before it goes live.
type OnPublish = Box<dyn Fn(&Arc<Manifest>, &Change<'_>) + Send + Sync>;

/// What a publish changed, for what is made from the content (the feed and
/// sitemap): the slugs saved or deleted since the last publish, or `whole`
/// when anything may have changed (the first publish, one after a failure,
/// or scheduled entries that came due).
#[derive(Debug)]
pub(crate) struct Change<'a> {
    /// The slugs changed.
    pub(crate) touched: &'a [String],
    /// Anything may have changed: make it all again.
    pub(crate) whole: bool,
}

/// The content the site serves, shared by every request and the editor.
///
/// A request takes a snapshot (one `Arc`, no lock held while it renders). A
/// save prepares the next manifest beside the live one, writes through the
/// store, and swaps it in; saves run one at a time, and readers only ever
/// wait for the swap of a pointer, never for the store.
pub struct Content {
    live: RwLock<Arc<Manifest>>,
    /// The search index of `live`, made again with every change (G-148).
    index: RwLock<Arc<crate::site_search::Index>>,
    /// The content as the store has it, changed in place by each save,
    /// with what changed since the last publish.
    writer: Mutex<Head>,
    /// How many saves are live (taken in order): one publish at a time,
    /// each taking every save made by then (G-166).
    published: Mutex<u64>,
    /// Called with each next manifest before it goes live (to make the
    /// feed and sitemap again, G-150).
    built: Vec<OnPublish>,
    changed: Vec<Box<dyn Fn() + Send + Sync>>,
    /// The clock scheduled entries are judged by (seconds since 1970).
    clock: Clock,
    /// This content, for the thread that takes scheduled entries live.
    me: OnceLock<Weak<Content>>,
    /// That thread, started at the first scheduled entry.
    timer: OnceLock<std::thread::Thread>,
}

/// A clock in seconds since 1970.
type Clock = Box<dyn Fn() -> i64 + Send + Sync>;

/// What the writer holds: the content with every save the store has taken,
/// the slugs changed since the last publish, and how many saves there have
/// been.
struct Head {
    manifest: Manifest,
    touched: Vec<String>,
    saves: u64,
}

/// The longest the schedule thread sleeps before it looks again.
const SCHEDULE_NAP: Duration = Duration::from_secs(60);

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Content")
            .field("live", &self.snapshot())
            .field("listeners", &self.changed.len())
            .finish()
    }
}

impl Content {
    /// The content of `manifest`.
    #[must_use]
    pub fn new(manifest: Manifest) -> Content {
        let index = crate::site_search::Index::build(&manifest.all());
        Content {
            index: RwLock::new(Arc::new(index)),
            writer: Mutex::new(Head {
                manifest: manifest.clone(),
                touched: Vec::new(),
                saves: 0,
            }),
            published: Mutex::new(0),
            live: RwLock::new(Arc::new(manifest)),
            built: Vec::new(),
            changed: Vec::new(),
            clock: Box::new(now_secs),
            me: OnceLock::new(),
            timer: OnceLock::new(),
        }
    }

    /// The same content, calling `f` after every change is live (to drop
    /// cached pages).
    #[must_use]
    pub fn on_change(mut self, f: impl Fn() + Send + Sync + 'static) -> Content {
        self.changed.push(Box::new(f));
        self
    }

    /// The same content, calling `f` with each next manifest just before
    /// it goes live, and what changed (one publish at a time).
    #[must_use]
    pub(crate) fn on_publish(
        mut self,
        f: impl Fn(&Arc<Manifest>, &Change<'_>) + Send + Sync + 'static,
    ) -> Content {
        self.built.push(Box::new(f));
        self
    }

    /// The same content, judging publish times by `clock` (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Content {
        self.clock = Box::new(clock);
        let mut next = (*self.snapshot()).clone();
        next.as_of = 0;
        next.at((self.clock)());
        let index = crate::site_search::Index::build(&next.all());
        self.writer
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .manifest = next.clone();
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
        *self.index.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(index);
        self
    }

    /// Takes scheduled entries live at their time: a thread, started when
    /// the first one is saved (or loaded), sleeps until the next is due and
    /// makes the public view again then, as a save does (G-151).
    pub fn schedule(self: &Arc<Content>) {
        let _ = self.me.set(Arc::downgrade(self));
        self.wake();
    }

    /// Wakes the schedule thread (or starts it) when an entry is waiting.
    pub(crate) fn wake(&self) {
        if self.snapshot().next_due().is_none() {
            return;
        }
        if let Some(t) = self.timer.get() {
            t.unpark();
            return;
        }
        let Some(me) = self.me.get().cloned() else {
            return;
        };
        let started = std::thread::Builder::new()
            .name("wasp-content-schedule".into())
            .spawn(move || schedule_loop(&me));
        if let Ok(handle) = started {
            let _ = self.timer.set(handle.thread().clone());
        }
    }

    /// Makes the public view again as of now, when an entry has come due.
    pub(crate) fn refresh(&self) {
        let now = (self.clock)();
        let due = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .manifest
            .next_due()
            .is_some_and(|due| due <= now);
        if due {
            self.publish_through(None);
        }
    }

    /// The content as it is now.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Manifest> {
        self.live
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The search index of the content as it is now.
    pub(crate) fn search_index(&self) -> Arc<crate::site_search::Index> {
        self.index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Makes every save made so far live, unless save `upto` is live
    /// already. One publish runs at a time: saves made while one runs wait
    /// and go live together in the next, as one change (group commit,
    /// G-166). What goes live is always the writer's content after a whole
    /// number of saves the store took. `None` makes it live again in full.
    fn publish_through(&self, upto: Option<u64>) {
        // A publish that panicked left the index unknown: build it whole.
        let (mut published, whole) = match self.published.lock() {
            Ok(g) => (g, upto.is_none()),
            Err(poisoned) => {
                self.published.clear_poison();
                (poisoned.into_inner(), true)
            }
        };
        if !whole && upto.is_some_and(|n| *published >= n) {
            return;
        }
        let began = std::time::Instant::now();
        let (next, touched, came_due, saves) = {
            let mut w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            let copying = std::time::Instant::now();
            crate::save_stats::PUB_WRITER.add(copying - began);
            let came_due = w.manifest.advance((self.clock)());
            let taken = (
                w.manifest.clone(),
                std::mem::take(&mut w.touched),
                came_due,
                w.saves,
            );
            crate::save_stats::PUB_COPY.add(copying.elapsed());
            taken
        };
        // The index first, made before either is swapped, so a search
        // never reads an index older than the pages it links to for long.
        let indexing = std::time::Instant::now();
        let index = Arc::new(if whole || came_due {
            crate::save_stats::PUB_INDEX_WHOLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::site_search::Index::build(&next.all())
        } else {
            let touched: Vec<&str> = touched.iter().map(String::as_str).collect();
            self.search_index().change(&touched, |slug| next.find(slug))
        });
        crate::save_stats::PUB_INDEX.add(indexing.elapsed());
        crate::save_stats::PUB_ENTRIES.store(
            u64::try_from(next.entry_count()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
        crate::save_stats::PUB_WORDS.store(
            u64::try_from(index.word_count()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
        let next = Arc::new(next);
        let building = std::time::Instant::now();
        let change = Change {
            touched: &touched,
            whole: whole || came_due,
        };
        for f in &self.built {
            f(&next, &change);
        }
        crate::save_stats::BUILT.add(building.elapsed());
        let swapping = std::time::Instant::now();
        let old_live = std::mem::replace(
            &mut *self.live.write().unwrap_or_else(PoisonError::into_inner),
            next,
        );
        let old_index = std::mem::replace(
            &mut *self.index.write().unwrap_or_else(PoisonError::into_inner),
            index,
        );
        crate::save_stats::PUB_SWAP.add(swapping.elapsed());
        // Freed off this path, outside both locks (at most one waits).
        crate::drop_later::publishes().later(Box::new((old_live, old_index)));
        crate::save_stats::PUBLISHED_SAVES.fetch_add(
            saves.saturating_sub(*published),
            std::sync::atomic::Ordering::Relaxed,
        );
        *published = saves;
        drop(published);
        crate::save_stats::PUBLISH.add(began.elapsed());
        let after = std::time::Instant::now();
        for f in &self.changed {
            f();
        }
        self.wake();
        crate::save_stats::PUB_AFTER.add(after.elapsed());
    }

    /// Saves `draft`. `replaces` is the slug the editor opened (`None` for
    /// a new entry): a slug that another entry already has is refused, and
    /// a renamed entry's old slug is removed. Returns once the save is
    /// live.
    pub fn save(&self, draft: &Draft<'_>, replaces: Option<&str>) -> Result<(), SaveError> {
        let asked = std::time::Instant::now();
        let (n, removed, stored) = {
            let mut w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            crate::save_stats::LOCK_WAIT.add(asked.elapsed());
            let storing = std::time::Instant::now();
            let head = &mut w.manifest;
            let renamed = replaces.filter(|old| *old != draft.slug && head.contains(old));
            if replaces != Some(draft.slug) && head.contains(draft.slug) {
                return Err(SaveError::Invalid(Invalid(format!(
                    "slug `{}` is taken: another page or post has it",
                    draft.slug
                ))));
            }
            // Refused by the store: nothing changes.
            head.save_replacing(draft, renamed)?;
            crate::save_stats::STORE.add(storing.elapsed());
            // What the store took is live, even when removing the old slug
            // fails (both entries are then in the store and in memory).
            let removed = match renamed {
                Some(old) => head.remove(old).map(|_| ()),
                None => Ok(()),
            };
            w.touched.push(draft.slug.to_owned());
            w.touched.extend(renamed.map(str::to_owned));
            w.saves += 1;
            (w.saves, removed, std::time::Instant::now())
        };
        self.publish_through(Some(n));
        crate::save_stats::LIVE.add(stored.elapsed());
        removed.map_err(SaveError::Store)
    }

    /// Removes the entry with this slug; `false` when there was none.
    /// Returns once the removal is live.
    pub fn remove(&self, slug: &str) -> Result<bool, StoreError> {
        let n = {
            let mut w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if !w.manifest.remove(slug)? {
                return Ok(false);
            }
            w.touched.push(slug.to_owned());
            w.saves += 1;
            w.saves
        };
        self.publish_through(Some(n));
        Ok(true)
    }
}

fn sample_drafts() -> [Draft<'static>; 4] {
    [
        Draft {
            kind: Kind::Post,
            slug: "hello-world",
            title: "Hello, world",
            summary: "The first page through the gateway, the core, and the web service.",
            body: "This page came in through the gateway, was identified by the core, routed by the web service, and rendered by the theme.\n\nEvery value on it was read through a view, never through JSON.",
            date: "2026-11-08",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        },
        Draft {
            kind: Kind::Post,
            slug: "the-passport",
            title: "The passport",
            summary: "One per request, from the pool to the reply and back.",
            body: "Every request carries one from the pool to the reply, and back, wiped.",
            date: "2026-11-09",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        },
        Draft {
            kind: Kind::Post,
            slug: "escaping",
            title: "Tom & Jerry <script>alert(1)</script>",
            summary: "A title with markup in it, written as text.",
            body: "<b>Not bold.</b> & not a tag either.",
            date: "2026-11-10",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        },
        Draft {
            kind: Kind::Page,
            slug: "about",
            title: "About",
            summary: "What this site is.",
            body: "A site in memory, themed from a folder, on the platform's walking skeleton.",
            date: "",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        },
    ]
}

/// Where the site serves the pictures it keeps (G-155), under its base.
pub(crate) const PICTURES: &str = "/media/";

/// The kinds of picture the site keeps, by file extension.
pub(crate) const PICTURE_EXTENSIONS: [&str; 4] = ["png", "jpg", "webp", "gif"];

/// Whether `file` names a kept picture: 64 lowercase hex digits (the hash
/// of its bytes), a dot, and one of [`PICTURE_EXTENSIONS`].
pub(crate) fn picture_file_ok(file: &str) -> bool {
    file.split_once('.').is_some_and(|(id, ext)| {
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && PICTURE_EXTENSIONS.contains(&ext)
    })
}

/// The alt text and the file of a paragraph that is only a kept picture:
/// `![alt text](/media/<hash>.<ext>)`. Anything else, an address elsewhere
/// included, stays text.
pub(crate) fn picture_of(para: &str) -> Option<(&str, &str)> {
    let rest = para.strip_prefix("![")?.strip_suffix(')')?;
    let (alt, file) = rest.split_once("](")?;
    let file = file.strip_prefix(PICTURES)?;
    (!alt.contains(['[', ']', '\n']) && picture_file_ok(file)).then_some((alt.trim(), file))
}

/// How a kept picture is written in a body: its own paragraph.
#[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
pub(crate) fn picture_markup(alt: &str, file: &str) -> String {
    let alt: String = alt
        .chars()
        .filter(|c| !matches!(c, '[' | ']') && !c.is_control())
        .take(200)
        .collect();
    format!("![{}]({PICTURES}{file})", alt.trim())
}

/// `body` with `markup` where the first `[picture]` is, or at the end, as
/// a paragraph of its own.
#[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
pub(crate) fn place_picture(body: &str, markup: &str) -> String {
    let (before, after) = body.split_once(PICTURE_HERE).unwrap_or((body, ""));
    [before.trim_end(), markup, after.trim_start()]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Where a writer wants the picture they are adding.
#[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
pub(crate) const PICTURE_HERE: &str = "[picture]";

/// `text` with every CRLF and lone CR as LF.
fn unix_newlines(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('\r') {
        std::borrow::Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_never_holds_a_backslash() {
        for bad in [
            r"/\evil.example",
            "/%5cevil.example",
            "/%5Cevil.example",
            r"https:\\evil.example",
            r"https://a.example/\x",
            "//evil.example",
        ] {
            assert!(!address_ok(bad), "{bad}");
        }
        for good in ["/posts/a", "https://a.example/x?y=1", "http://a.example"] {
            assert!(address_ok(good), "{good}");
        }
    }

    fn fields(text: &str) -> Result<Fields, String> {
        Fields::from_config(&Config::from_text(text).expect("toml"))
    }

    #[test]
    fn field_declarations_are_checked() {
        for (text, says) in [
            // An empty table is seen (config-lib 1.5) and names no type.
            ("[content.fields.post.author]\n", "type"),
            (
                "[content.fields.post.Author]\ntype = \"text\"\n",
                "lower case",
            ),
            (
                "[content.fields.post.author]\ntype = \"colour\"\n",
                "text, textarea",
            ),
            (
                "[content.fields.post.size]\ntype = \"select\"\n",
                "1 to 100 options",
            ),
            (
                "[content.fields.post.size]\ntype = \"text\"\noptions = [\"a\"]\n",
                "only a select",
            ),
            (
                "[content.fields.post.size]\nlable = \"Size\"\n",
                "unknown key",
            ),
            (
                "[content.fields.post.size]\nlabel = \"Size\"\n",
                "type is missing",
            ),
            (
                "[content.fields.event.size]\ntype = \"text\"\n",
                "`post`, `page`, or a kind in [content.kind]",
            ),
        ] {
            let e = fields(text).expect_err(text);
            assert!(e.contains(says), "{text}: {e}");
        }
        let f = fields(
            "[content.fields.post.zeta]\ntype = \"text\"\norder = 1\n[content.fields.post.alpha]\ntype = \"text\"\norder = 2\n[content.fields.post.beta]\ntype = \"text\"\norder = 1\n",
        )
        .expect("fields");
        let names: Vec<&str> = f.of(Kind::Post).iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["beta", "zeta", "alpha"], "by order, then name");
        assert!(f.of(Kind::Page).is_empty());
    }

    #[test]
    fn field_values_are_checked_by_type() {
        let decl = |kind| FieldDecl {
            label: "F".into(),
            options: vec!["small".into(), "large".into()],
            ..FieldDecl::new("f", kind)
        };
        let ok = |kind, v: &str| field_value(&decl(kind), v);
        assert_eq!(ok(FieldType::Text, "  a\r\n b ").as_deref(), Ok("a b"));
        assert_eq!(ok(FieldType::Textarea, "a\r\nb").as_deref(), Ok("a\nb"));
        assert!(ok(FieldType::Url, "javascript:alert(1)").is_err());
        assert_eq!(
            ok(FieldType::Media, "/static/a.png").as_deref(),
            Ok("/static/a.png")
        );
        assert_eq!(ok(FieldType::Number, "-3.5").as_deref(), Ok("-3.5"));
        for bad in ["1e5", "3.", ".5", "12a", "--1"] {
            assert!(ok(FieldType::Number, bad).is_err(), "{bad}");
        }
        assert_eq!(ok(FieldType::Bool, "on").as_deref(), Ok("true"));
        assert_eq!(ok(FieldType::Bool, "").as_deref(), Ok("false"));
        assert!(ok(FieldType::Bool, "maybe").is_err());
        assert_eq!(
            ok(FieldType::Date, "2024-02-29").as_deref(),
            Ok("2024-02-29")
        );
        for bad in ["2023-02-29", "2026-13-01", "2026-1-01", "20260101"] {
            assert!(ok(FieldType::Date, bad).is_err(), "{bad}");
        }
        assert_eq!(ok(FieldType::Select, "large").as_deref(), Ok("large"));
        assert!(ok(FieldType::Select, "huge").is_err());
        assert!(ok(FieldType::Text, &"x".repeat(FIELD_TEXT_MAX + 1)).is_err());
    }

    #[test]
    fn required_is_checked_at_save_and_types_at_load() {
        let declared = fields("[content.fields.post.price]\ntype = \"number\"\nrequired = true\n")
            .expect("fields");
        let draft = |fields: Vec<(String, String)>| Draft {
            kind: Kind::Post,
            slug: "p",
            title: "P",
            summary: "",
            body: "x",
            date: "2026-11-20",
            meta: Meta::default(),
            fields,
            publish: Publish::default(),
        };
        let mut m = Manifest::new().with_fields(declared.clone());
        let e = m.save(&draft(Vec::new())).expect_err("required");
        assert!(e.to_string().contains("price is required"), "{e}");
        let e = m
            .save(&draft(vec![("colour".into(), "red".into())]))
            .expect_err("undeclared");
        assert!(e.to_string().contains("no field `colour`"), "{e}");
        m.save(&draft(vec![("price".into(), "12.50".into())]))
            .expect("saved");
        let e = m.get(Kind::Post, "p").expect("entry");
        assert_eq!(e.fields[0].value, "12.50");
        assert_eq!(e.fields[0].kind, "number");

        // At load an empty required field passes; a value its type no
        // longer allows does not.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let stored = |value: &str| Stored {
            kind: "post".into(),
            slug: "p".into(),
            title: "P".into(),
            summary: String::new(),
            body: "x".into(),
            date: "2026-11-20".into(),
            meta: Meta::default(),
            fields: vec![("price".into(), value.into())],
            publish: Publish::default(),
        };
        store.put(&stored("")).expect("put");
        Manifest::open_with(store.clone(), "", false, declared.clone())
            .expect("an empty required field loads");
        store.put(&stored("cheap")).expect("put");
        let e = Manifest::open_with(store, "", false, declared).expect_err("not a number");
        assert!(e.message.contains("price must be a number"), "{e:?}");
    }

    #[test]
    fn field_limits_are_declared_with_their_types() {
        for (text, says) in [
            (
                "[content.fields.post.t]\ntype = \"text\"\nmin = 1\n",
                "only a number or a media_list has min and max",
            ),
            (
                "[content.fields.post.n]\ntype = \"number\"\nmin = 5\nmax = 4\n",
                "min 5 is more than max 4",
            ),
            (
                "[content.fields.post.t]\ntype = \"text\"\nwhole = true\n",
                "only a number can be whole",
            ),
            (
                "[content.fields.post.n]\ntype = \"number\"\nmax_len = 3\n",
                "only a text or a textarea has max_len",
            ),
            (
                "[content.fields.post.t]\ntype = \"text\"\nmax_len = 501\n",
                "1 to 500 for a text",
            ),
            (
                "[content.fields.post.p]\ntype = \"media_list\"\nmax = 101\n",
                "a media_list holds 1 to 100 items",
            ),
            (
                "[content.fields.post.p]\ntype = \"media_list\"\nmin = -1\n",
                "a media_list holds 1 to 100 items",
            ),
            (
                "[content.fields.post.p]\ntype = \"media_list\"\ndefault = \"/a.jpg\"\n",
                "a media_list has no default",
            ),
            (
                "[content.fields.post.n]\ntype = \"number\"\nmax = 10\ndefault = \"11\"\n",
                "default must be 10 or less",
            ),
            (
                "[content.fields.post.s]\ntype = \"state\"\ndefault = \"XX\"\n",
                "default must be a US state",
            ),
            (
                "[content.fields.post.h]\ntype = \"text\"\nvisible = \"members\"\n",
                "everyone, or owner",
            ),
        ] {
            let e = fields(text).expect_err(text);
            assert!(e.contains(says), "{text}: {e}");
        }
        let f = fields(
            "[content.fields.post.price]\ntype = \"number\"\nmin = 500\nmax = 20000000\nwhole = true\n\n\
             [content.fields.post.city_only]\ntype = \"bool\"\ndefault = \"true\"\nvisible = \"owner\"\n\n\
             [content.fields.post.state]\ntype = \"state\"\ndefault = \"fl\"\n",
        )
        .expect("fields");
        let d = f.of(Kind::Post);
        let price = d.iter().find(|d| d.name == "price").expect("price");
        assert_eq!(
            (price.min, price.max, price.whole),
            (Some(500), Some(20_000_000), true)
        );
        let city = d.iter().find(|d| d.name == "city_only").expect("city_only");
        assert!(city.owner_only);
        assert_eq!(city.default, "true");
        assert_eq!(
            d.iter().find(|d| d.name == "state").expect("state").default,
            "FL"
        );
    }

    #[test]
    fn states_and_media_lists_are_checked_and_kept_in_one_form() {
        let state = FieldDecl::new("s", FieldType::State);
        assert_eq!(field_value(&state, " ny ").as_deref(), Ok("NY"));
        assert_eq!(field_value(&state, "dc").as_deref(), Ok("DC"));
        assert!(field_value(&state, "PR").is_err());
        assert_eq!(field_value(&state, "").as_deref(), Ok(""));

        let list = FieldDecl::new("p", FieldType::MediaList);
        let key = "ab".repeat(32);
        let v = field_value(
            &list,
            &format!("\r\n  {key} |  The  lead \r\n\n/b.jpg\nhttps://e.com/c.jpg|Side\n"),
        )
        .expect("a list");
        assert_eq!(
            v,
            format!("{key} | The lead\n/b.jpg\nhttps://e.com/c.jpg | Side")
        );
        let items = MediaItem::list(&v);
        assert_eq!(items.len(), 3);
        assert_eq!(
            (items[0].key.as_str(), items[0].alt.as_str()),
            (key.as_str(), "The lead")
        );
        assert_eq!(
            (
                items[1].src.as_str(),
                items[1].key.as_str(),
                items[1].alt.as_str()
            ),
            ("/b.jpg", "", "")
        );
        assert!(field_value(&list, "b.jpg").is_err(), "not an address");
        assert!(
            field_value(&list, &"A".repeat(64)).is_err(),
            "upper case is not a key"
        );
        assert!(field_value(&list, &format!("/a.jpg | {}", "x".repeat(126))).is_err());
        assert!(field_value(&list, "/a.jpg | a | b").is_err());
        assert!(field_value(&list, &"/a.jpg\n".repeat(101)).is_err());
        assert_eq!(field_value(&list, "").as_deref(), Ok(""));
    }

    #[test]
    fn limits_are_checked_at_save_never_at_load() {
        let declared = fields(
            "[content.fields.post.price]\ntype = \"number\"\nmin = 500\nwhole = true\n\n\
             [content.fields.post.model]\ntype = \"text\"\nmax_len = 5\n\n\
             [content.fields.post.photos]\ntype = \"media_list\"\nmin = 2\nmax = 3\n",
        )
        .expect("fields");
        let draft = |fields: Vec<(&str, &str)>| Draft {
            kind: Kind::Post,
            slug: "p",
            title: "P",
            summary: "",
            body: "x",
            date: "2026-11-20",
            meta: Meta::default(),
            fields: fields
                .into_iter()
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
                .collect(),
            publish: Publish::default(),
        };
        let mut m = Manifest::new().with_fields(declared.clone());
        for (f, says) in [
            (vec![("price", "499")], "must be 500 or more"),
            (vec![("price", "600.5")], "must be a whole number"),
            (vec![("model", "abcdef")], "longer than 5 characters"),
            (vec![("photos", "/a.jpg")], "needs at least 2 items"),
            (vec![("photos", "/a\n/b\n/c\n/d")], "holds at most 3 items"),
        ] {
            let e = m.save(&draft(f.clone())).expect_err("over a limit");
            assert!(e.to_string().contains(says), "{f:?}: {e}");
        }
        m.save(&draft(vec![
            ("price", "600.0"),
            ("model", "abcde"),
            ("photos", "/a\n/b"),
        ]))
        .expect("within the limits");
        m.save(&draft(vec![]))
            .expect("an empty value has no limits");

        // A stored value under a limit declared later still loads.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        store
            .put(&Stored {
                kind: "post".into(),
                slug: "p".into(),
                title: "P".into(),
                summary: String::new(),
                body: "x".into(),
                date: "2026-11-20".into(),
                meta: Meta::default(),
                fields: vec![
                    ("price".into(), "12".into()),
                    ("photos".into(), "/a".into()),
                ],
                publish: Publish::default(),
            })
            .expect("put");
        let m = Manifest::open_with(store, "", false, declared).expect("loads under a newer limit");
        let e = m.get(Kind::Post, "p").expect("entry");
        let price = e.fields.iter().find(|f| f.name == "price").expect("price");
        assert_eq!(price.value, "12");
    }

    #[test]
    fn owner_only_fields_stay_out_of_the_public_entry() {
        let declared = fields(
            "[content.fields.post.hin]\ntype = \"text\"\nvisible = \"owner\"\n\n\
             [content.fields.post.make]\ntype = \"text\"\n",
        )
        .expect("fields");
        let mut m = Manifest::new().with_fields(declared);
        m.save(&Draft {
            kind: Kind::Post,
            slug: "p",
            title: "P",
            summary: "",
            body: "x",
            date: "2026-11-20",
            meta: Meta::default(),
            fields: vec![
                ("hin".into(), "ABC123456789".into()),
                ("make".into(), "Cigarette".into()),
            ],
            publish: Publish::default(),
        })
        .expect("saved");
        let e = m.get(Kind::Post, "p").expect("entry");
        let names: Vec<&str> = e.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["make"]);
        let all: Vec<(&str, &str)> = e
            .all_fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str()))
            .collect();
        assert!(
            all.contains(&("hin", "ABC123456789")) && all.contains(&("make", "Cigarette")),
            "{all:?}"
        );

        // Kept by a store with the rest, and read back whole.
        let declared = m.fields().clone();
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut kept =
            Manifest::open_with(store.clone(), "", false, declared.clone()).expect("open");
        kept.save(&Draft {
            kind: Kind::Post,
            slug: "p",
            title: "P",
            summary: "",
            body: "x",
            date: "2026-11-20",
            meta: Meta::default(),
            fields: vec![("hin".into(), "ABC123456789".into())],
            publish: Publish::default(),
        })
        .expect("saved");
        let again = Manifest::open_with(store, "", false, declared).expect("again");
        let e = again.get(Kind::Post, "p").expect("entry");
        assert!(
            e.all_fields
                .iter()
                .any(|f| f.name == "hin" && f.value == "ABC123456789"),
            "an owner-only value lost at reopen: {:?}",
            e.all_fields
        );

        // With no owner-only field both are one list.
        let mut m = Manifest::new()
            .with_fields(fields("[content.fields.post.make]\ntype = \"text\"\n").expect("fields"));
        m.save(&Draft {
            kind: Kind::Post,
            slug: "q",
            title: "Q",
            summary: "",
            body: "x",
            date: "2026-11-20",
            meta: Meta::default(),
            fields: vec![("make".into(), "Baja".into())],
            publish: Publish::default(),
        })
        .expect("saved");
        let e = m.get(Kind::Post, "q").expect("entry");
        assert!(Arc::ptr_eq(&e.fields, &e.all_fields));
    }

    #[test]
    fn kinds_are_declared_with_their_paths_templates_and_fields() {
        for (text, says) in [
            (
                "[content.kind.post]\nlabel = \"P\"\n",
                "not `post` or `page`",
            ),
            ("[content.kind.Boat]\nlabel = \"B\"\n", "lower case"),
            ("[content.kind.boat]\ncolour = \"red\"\n", "unknown key"),
            (
                "[content.kind.boat]\npath = \"/boat\"\n",
                "starting and ending with `/`",
            ),
            (
                "[content.kind.boat]\npath = \"/admin/boats/\"\n",
                "under the site's own `/admin/`",
            ),
            (
                "[content.kind.boat]\npath = \"/posts/\"\n",
                "under the site's own `/posts/`",
            ),
            (
                "[content.kind.boat]\ntemplate = \"../x\"\n",
                "a template's name",
            ),
            (
                "[content.kind.boat]\nlabel = \"B\"\n[content.kind.ship]\npath = \"/boat/\"\n",
                "`boat`'s path already",
            ),
            (
                "[content.kind.boat]\nslug = [\"year\"]\n",
                "`year` is not a field of `boat`",
            ),
            (
                "[content.fields.ship.year]\ntype = \"number\"\n",
                "a kind in [content.kind]",
            ),
        ] {
            let e = fields(text).expect_err(text);
            assert!(e.contains(says), "{text}: {e}");
        }
        let f = fields(
            "[content.kind.listing]\nlabel = \"Boat listing\"\npath = \"/boat/\"\nslug = [\"year\", \"make\"]\n\n\
             [content.fields.listing.year]\ntype = \"number\"\n\n\
             [content.fields.listing.make]\ntype = \"text\"\n",
        )
        .expect("fields");
        let kind = f.kind("listing").expect("declared");
        assert_eq!((kind.as_str(), kind.label()), ("listing", "Boat listing"));
        let Kind::Declared(d) = kind else {
            panic!("declared")
        };
        assert_eq!(
            (d.path.as_str(), d.template.as_str()),
            ("/boat/", "listing")
        );
        assert_eq!(f.of(kind).len(), 2);
        assert_eq!(f.kind("post"), Some(Kind::Post));
        assert!(f.kind("ship").is_none());
        assert_eq!(f.declared().count(), 1);
        assert_eq!(
            fields("[content.kind.listing]\nlabel = \"L\"\n")
                .expect("defaults")
                .kind("listing")
                .map(|k| match k {
                    Kind::Declared(d) => d.path.clone(),
                    _ => String::new(),
                }),
            Some("/listing/".to_owned())
        );
    }

    #[test]
    fn a_kind_with_owners_has_statuses_and_keeps_its_owner() {
        let declared = fields("[content.kind.listing]\nowners = true\n").expect("fields");
        let kind = declared.kind("listing").expect("kind");
        assert!(owned(kind) && !owned(Kind::Post));
        assert!(
            fields("[content.kind.listing]\nowners = \"yes\"\n").is_err(),
            "owners is true or false"
        );
        let draft = |slug, status: &str, owner: &str| Draft {
            kind,
            slug,
            title: "T",
            summary: "",
            body: "x",
            date: "",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish {
                status: status.to_owned(),
                owner: owner.to_owned(),
                ..Publish::default()
            },
        };
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open_with(store.clone(), "", false, declared.clone()).expect("open");
        for (slug, status) in STATUSES.iter().map(|s| (*s, *s)) {
            m.save(&draft(slug, status, "42")).expect(status);
        }
        let e = m
            .save(&draft("odd", "archived", "42"))
            .expect_err("not a status");
        assert!(format!("{e:?}").contains("the status is one of"), "{e:?}");
        // Only live, pending and sold are on the site; each keeps its owner.
        let public: Vec<&str> = STATUSES
            .iter()
            .copied()
            .filter(|s| m.get(kind, s).is_some())
            .collect();
        assert_eq!(public, ["live", "pending", "sold"]);
        let e = m.find_any("review").expect("review");
        assert!(e.draft && e.status == "review" && e.owner == "42", "{e:?}");
        // Kept whole by a store: the draft mark stays set for anything off
        // the site, so a build that knows no status hides it too.
        let stored = store.load().expect("load");
        for s in &stored {
            assert_eq!(s.publish.draft, !status_public(&s.slug), "{s:?}");
            assert_eq!(
                (s.publish.status.as_str(), s.publish.owner.as_str()),
                (s.slug.as_str(), "42")
            );
        }
        let again = Manifest::open_with(store, "", false, declared.clone()).expect("again");
        assert_eq!(again.find_any("sold").expect("sold").status, "sold");
        // An older record (no status) reads its status from the draft mark;
        // a kind without owners keeps neither.
        let mut m = Manifest::new().with_fields(declared);
        let mut old = draft("old", "", "");
        old.publish.draft = true;
        m.save(&old).expect("old");
        assert_eq!(m.find_any("old").expect("old").status, "draft");
        m.save(&Draft {
            kind: Kind::Post,
            date: "2026-11-20",
            ..draft("post", "sold", "42")
        })
        .expect("post");
        let e = m.find_any("post").expect("post");
        assert!(
            e.status.is_empty() && e.owner.is_empty() && !e.draft,
            "{e:?}"
        );
    }

    #[test]
    fn a_kind_with_owners_has_a_role_and_review() {
        let f = fields(
            "[content.kind.listing]\nowners = true\n[content.kind.yacht]\nowners = true\nrole = \"broker\"\nreview = false\n[content.kind.boat]\nowners = true\n[content.kind.guide]\n",
        )
        .expect("fields");
        assert_eq!(f.owner_roles(), ["dealer", "broker"]);
        let d = |n: &str| match f.kind(n) {
            Some(Kind::Declared(d)) => d,
            _ => panic!("{n}"),
        };
        assert_eq!(
            (d("listing").role.as_str(), d("listing").review),
            ("dealer", true)
        );
        assert_eq!(
            (d("yacht").role.as_str(), d("yacht").review),
            ("broker", false)
        );
        assert_eq!(d("guide").role, "");
        for (text, says) in [
            (
                "[content.kind.guide]\nrole = \"dealer\"\n",
                "content.kind.guide.role is for a kind with `owners = true`",
            ),
            (
                "[content.kind.guide]\nreview = false\n",
                "content.kind.guide.review is for a kind with `owners = true`",
            ),
            (
                "[content.kind.boat]\nowners = true\nrole = \"admin\"\n",
                "content.kind.boat.role is `admin`",
            ),
            (
                "[content.kind.boat]\nowners = true\nrole = \"Dealer\"\n",
                "content.kind.boat.role is `Dealer`",
            ),
            (
                "[content.kind.guide]\nterms = \"/terms\"\n",
                "content.kind.guide.terms is for a kind with `owners = true`",
            ),
            (
                "[content.kind.boat]\nowners = true\nterms = \"//evil.example\"\n",
                "content.kind.boat.terms is `//evil.example`",
            ),
            (
                "[content.kind.boat]\nowners = true\nterms = \"javascript:alert(1)\"\n",
                "content.kind.boat.terms is `javascript:alert(1)`",
            ),
        ] {
            let e = fields(text).map(|_| ()).expect_err(text);
            assert!(e.starts_with(says), "{text}: {e}");
        }
    }

    #[test]
    fn an_owner_never_puts_an_entry_on_the_site_past_review() {
        let f = fields(
            "[content.kind.listing]\nowners = true\n[content.kind.open]\nowners = true\nreview = false\n",
        )
        .expect("fields");
        let (Some(Kind::Declared(reviewed)), Some(Kind::Declared(open))) =
            (f.kind("listing"), f.kind("open"))
        else {
            panic!("kinds");
        };
        for (now, asked, gives) in [
            (None, "publish", Ok("review")),
            (None, "draft", Ok("draft")),
            (
                None,
                "sold",
                Err("It can be marked pending or sold once it is on the site."),
            ),
            (None, "live", Err("Pick a status from the list.")),
            (
                None,
                "removed",
                Err("A new one can't be removed: leave it a draft."),
            ),
            (Some("review"), "publish", Ok("review")),
            (
                Some("review"),
                "pending",
                Err("It can be marked pending or sold once it is on the site."),
            ),
            (Some("draft"), "publish", Ok("review")),
            (Some("removed"), "publish", Ok("review")),
            (Some("live"), "publish", Ok("live")),
            (Some("live"), "sold", Ok("sold")),
            (Some("sold"), "publish", Ok("live")),
            (Some("pending"), "removed", Ok("removed")),
            (Some("live"), "review", Err("Pick a status from the list.")),
        ] {
            assert_eq!(owner_status(reviewed, now, asked), gives, "{now:?} {asked}");
        }
        assert_eq!(owner_status(open, None, "publish"), Ok("live"));
        assert_eq!(owner_status(open, None, "sold"), Ok("sold"));
        let values = |k, now| {
            owner_picks(k, now)
                .into_iter()
                .map(|(v, _, _)| v)
                .collect::<Vec<_>>()
        };
        assert_eq!(values(reviewed, None), ["draft", "publish"]);
        assert_eq!(
            values(reviewed, Some("review")),
            ["draft", "publish", "removed"]
        );
        assert_eq!(
            values(reviewed, Some("live")),
            ["draft", "publish", "pending", "sold", "removed"]
        );
        let review = owner_picks(reviewed, Some("review"));
        assert_eq!(review[1], ("publish", "Waiting for review", true));
        assert!(
            fields("[content.kind.keys]\nowners = true\n")
                .map(|_| ())
                .expect_err("taken")
                .contains("/account/keys")
        );
    }

    #[test]
    fn the_site_keeps_dates_and_each_change_of_a_tracked_field() {
        let fv = |name: &str, value: &str| FieldValue {
            name: name.into(),
            value: value.into(),
            ..FieldValue::default()
        };
        // New, not on the site yet.
        let k = Kept::after(None, false, false, &[("price", "100000")], "2026-12-01");
        assert_eq!(
            (k.created.as_str(), k.listed.as_str(), k.sold.as_str()),
            ("2026-12-01", "", "")
        );
        assert_eq!(k.history.len(), 1);
        // On the site, the same price: listed, no change kept.
        let f = [fv("price", "100000")];
        let k = Kept::after(
            Some((&k, &f)),
            true,
            false,
            &[("price", "100000")],
            "2026-12-03",
        );
        assert_eq!(
            (k.created.as_str(), k.listed.as_str()),
            ("2026-12-01", "2026-12-03")
        );
        assert_eq!(k.history.len(), 1);
        // A drop: kept, and shown for 30 days.
        let k = Kept::after(
            Some((&k, &f)),
            true,
            false,
            &[("price", "90000")],
            "2026-12-10",
        );
        assert_eq!(
            k.history.last().map(|c| (c.on.as_str(), c.value.as_str())),
            Some(("2026-12-10", "90000"))
        );
        assert_eq!(k.was("price", "2026-12-10"), "100000");
        assert_eq!(k.was("price", "2027-01-09"), "100000", "day 30");
        assert_eq!(k.was("price", "2027-01-10"), "", "day 31");
        assert_eq!(k.was("other", "2026-12-10"), "");
        // A rise shows nothing; sold gets its day, and loses it when it isn't.
        let f = [fv("price", "90000")];
        let k = Kept::after(
            Some((&k, &f)),
            true,
            true,
            &[("price", "95000")],
            "2026-12-12",
        );
        assert_eq!(k.was("price", "2026-12-12"), "");
        assert_eq!(
            (k.listed.as_str(), k.sold.as_str()),
            ("2026-12-03", "2026-12-12")
        );
        let k2 = Kept::after(
            Some((&k, &f)),
            true,
            true,
            &[("price", "95000")],
            "2026-12-14",
        );
        assert_eq!(k2.sold, "2026-12-12", "still sold: its first day");
        let k3 = Kept::after(
            Some((&k2, &f)),
            true,
            false,
            &[("price", "95000")],
            "2026-12-15",
        );
        assert_eq!((k3.sold.as_str(), k3.listed.as_str()), ("", "2026-12-03"));
        // Stored and read back the same.
        assert_eq!(Kept::history_of(&k3.history_text()), k3.history);
        // An entry from before this: its old value counts as its first.
        let old = [fv("price", "50000")];
        let k = Kept::after(
            Some((&Kept::default(), &old)),
            true,
            false,
            &[("price", "45000")],
            "2026-12-20",
        );
        assert_eq!(k.created, "", "not known");
        assert_eq!(k.history.len(), 2);
        assert_eq!(k.was("price", "2026-12-20"), "50000");
        // At most MAX_CHANGES, the oldest dropped.
        let mut k = Kept::default();
        for n in 0..(MAX_CHANGES + 5) {
            let f = [fv("price", &n.to_string())];
            k = Kept::after(
                Some((&k, &f)),
                true,
                false,
                &[("price", &(n + 1).to_string())],
                "2026-12-20",
            );
        }
        assert_eq!(k.history.len(), MAX_CHANGES);
        assert_eq!(k.history.last().map(|c| c.value.as_str()), Some("55"));
        assert_eq!(day_number("1970-01-01"), Some(0));
        assert_eq!(
            day_number("2026-12-21")
                .zip(day_number("2026-11-21"))
                .map(|(a, b)| a - b),
            Some(30)
        );
        assert!(
            fields("[content.fields.post.title_case]\ntype = \"text\"\ntrack = true\n")
                .map(|_| ())
                .expect_err("text")
                .contains("track is for a `number` field")
        );
    }

    #[test]
    fn a_slug_is_made_from_the_kinds_fields() {
        let kind = KindDecl {
            name: "listing".into(),
            label: "Listing".into(),
            path: "/boat/".into(),
            template: "listing".into(),
            slug_from: vec!["year".into(), "make".into(), "model".into()],
            owners: false,
            role: String::new(),
            review: false,
            terms: String::new(),
        };
        let values = |y: &str, m: &str, o: &str| {
            vec![
                ("year".to_owned(), y.to_owned()),
                ("make".to_owned(), m.to_owned()),
                ("model".to_owned(), o.to_owned()),
            ]
        };
        assert_eq!(
            slug_from(
                &kind,
                &values("2021", "Cigarette Racing", "41' Nighthawk"),
                |_| false
            )
            .as_deref(),
            Some("2021-cigarette-racing-41-nighthawk")
        );
        let taken = ["2021-baja-outlaw", "2021-baja-outlaw-2"];
        assert_eq!(
            slug_from(&kind, &values("2021", "Baja", "Outlaw"), |s| taken
                .contains(&s))
            .as_deref(),
            Some("2021-baja-outlaw-3")
        );
        assert_eq!(slug_from(&kind, &values("", " ", "--"), |_| false), None);
        assert!(
            slug_from(&kind, &values(&"x".repeat(200), "", ""), |_| false)
                .expect("made")
                .len()
                <= 80
        );
    }

    #[test]
    fn a_declared_kinds_entries_are_at_its_path_and_listed_after_pages() {
        let declared = fields("[content.kind.listing]\npath = \"/boat/\"\n").expect("fields");
        let kind = declared.kind("listing").expect("kind");
        let mut m = Manifest::new().with_fields(declared.clone());
        let draft = |kind, slug| Draft {
            kind,
            slug,
            title: "T",
            summary: "",
            body: "x",
            date: "2026-11-20",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        };
        m.save(&draft(kind, "2021-baja")).expect("listing");
        m.save(&draft(Kind::Page, "about")).expect("page");
        m.save(&draft(Kind::Post, "news")).expect("post");
        let e = m.get(kind, "2021-baja").expect("entry");
        assert_eq!(
            (e.kind.as_str(), e.url.as_str()),
            ("listing", "/boat/2021-baja")
        );
        let all = m.all();
        let order: Vec<&str> = all.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(order, ["post", "page", "listing"]);

        // Kept by a store and read back with the kind declared; refused
        // with the kind's name once its declaration is gone.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open_with(store.clone(), "", false, declared.clone()).expect("open");
        m.save(&draft(kind, "2021-baja")).expect("saved");
        let again = Manifest::open_with(store.clone(), "", false, declared).expect("again");
        assert!(again.get(kind, "2021-baja").is_some());
        let e = Manifest::open_with(store, "", false, Fields::default()).expect_err("no kind");
        assert!(e.message.contains("unknown kind `listing`"), "{e:?}");
    }

    #[test]
    fn meta_fields_are_cleaned_and_checked() {
        let m = Meta {
            seo_title: "  A\r\n title  ".into(),
            robots: "NoIndex ,NOFOLLOW".into(),
            twitter_card: " Summary ".into(),
            ..Meta::default()
        };
        let c = m.cleaned();
        assert_eq!(c.seo_title, "A title");
        assert_eq!(c.robots, "noindex, nofollow");
        assert_eq!(c.twitter_card, "summary");
        assert!(m.check().is_ok());
        for bad in [
            Meta {
                canonical: "javascript:alert(1)".into(),
                ..Meta::default()
            },
            Meta {
                canonical: "//evil.example/".into(),
                ..Meta::default()
            },
            Meta {
                og_image: "https://".into(),
                ..Meta::default()
            },
            Meta {
                og_image: "/a\"b.png".into(),
                ..Meta::default()
            },
            Meta {
                robots: "noarchive".into(),
                ..Meta::default()
            },
            Meta {
                twitter_card: "player".into(),
                ..Meta::default()
            },
            Meta {
                description: "x".repeat(META_DESCRIPTION_MAX + 1),
                ..Meta::default()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        assert!(
            Meta {
                canonical: "https://example.com/about".into(),
                og_image: "/static/card.png".into(),
                ..Meta::default()
            }
            .check()
            .is_ok()
        );
    }

    #[test]
    fn line_breaks_from_a_browser_make_paragraphs() {
        let mut m = Manifest::sample();
        m.save(&Draft {
            kind: Kind::Post,
            slug: "crlf",
            title: "From a browser",
            summary: "",
            body: "First line\r\nstill first.\r\n\r\nSecond.\r\rThird, from an old Mac.",
            date: "2026-11-19",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        })
        .expect("save");
        let e = m.get(Kind::Post, "crlf").expect("entry");
        assert_eq!(
            e.body,
            "<p>First line\nstill first.</p><p>Second.</p><p>Third, from an old Mac.</p>"
        );
        assert!(
            !e.text.contains('\r'),
            "the text kept for editing has no CR"
        );
    }

    #[test]
    fn a_kept_picture_on_its_own_is_a_figure_and_anything_else_is_text() {
        let id = "ab".repeat(32);
        let mut m = Manifest::with_base("/blog/");
        let body = format!(
            "Before.\n\n![A \"red\" <square>](/media/{id}.png)\n\n![x](https://elsewhere.test/{id}.png)\n\n\
             ![x](/media/{id}.svg)\n\nText ![x](/media/{id}.png) inside.\n\n![x](/media/{id}.png) and more"
        );
        m.save(&Draft {
            kind: Kind::Post,
            slug: "pictures",
            title: "Pictures",
            summary: "",
            body: &body,
            date: "2026-12-04",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        })
        .expect("save");
        let e = m.get(Kind::Post, "pictures").expect("entry");
        let figure = format!(
            "<figure><img src=\"/blog/media/{id}.png\" alt=\"A &quot;red&quot; &lt;square&gt;\" loading=\"lazy\" decoding=\"async\"></figure>"
        );
        assert!(
            e.body.starts_with(&format!("<p>Before.</p>{figure}<p>")),
            "{}",
            e.body
        );
        assert_eq!(e.body.matches("<img").count(), 1, "{}", e.body);
        assert!(
            e.body.contains("elsewhere.test"),
            "an address elsewhere stays text"
        );
    }

    #[test]
    fn a_picture_goes_where_the_writer_asked_or_at_the_end() {
        let id = "cd".repeat(32);
        let mark = picture_markup(" A [bad]\nalt ", &format!("{id}.jpg"));
        assert_eq!(mark, format!("![A badalt](/media/{id}.jpg)"));
        assert_eq!(
            place_picture("One.\r\n[picture]\r\nTwo.", &mark),
            format!("One.\n\n{mark}\n\nTwo.")
        );
        assert_eq!(place_picture("One.\n\n", &mark), format!("One.\n\n{mark}"));
        assert_eq!(place_picture("", &mark), mark);
        assert!(picture_of(&mark).is_some());
        assert!(!picture_file_ok(&format!("{}.png", "AB".repeat(32))));
        assert!(!picture_file_ok(&format!("{id}.png.png")));
    }

    #[test]
    fn save_prepares_escaped_paragraphs_and_lists_posts_newest_first() {
        let m = Manifest::sample();
        let e = m.get(Kind::Post, "escaping").expect("entry");
        assert_eq!(
            e.body,
            "<p>&lt;b&gt;Not bold.&lt;/b&gt; &amp; not a tag either.</p>"
        );
        assert_eq!(e.url, "/posts/escaping");
        let slugs: Vec<_> = m.posts().iter().map(|p| p.slug.clone()).collect();
        assert_eq!(slugs, ["escaping", "the-passport", "hello-world"]);
        assert!(m.get(Kind::Post, "about").is_none(), "a page is not a post");
    }

    #[test]
    fn content_survives_a_restart_in_bison_db() {
        let dir = std::env::temp_dir().join(format!("wasp-content-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("content.bison");
        {
            let store: Arc<dyn ContentStore> = Arc::new(BisonStore::open(&path).expect("open"));
            let mut m = Manifest::open(store.clone(), "", true).expect("manifest");
            assert_eq!(m.posts().len(), 3, "seeded on first open");
            m.save(&Draft {
                kind: Kind::Post,
                slug: "after-restart",
                title: "Still here",
                summary: "Saved before the restart.",
                body: "A <b>body</b>.",
                date: "2026-11-11",
                meta: Meta::default(),
                fields: Vec::new(),
                publish: Publish::default(),
            })
            .expect("save");
            assert!(m.remove("hello-world").expect("remove"));
            store.flush().expect("flush");
        }
        // A new process: nothing in memory, the file is all there is.
        let store: Arc<dyn ContentStore> = Arc::new(BisonStore::open(&path).expect("reopen"));
        let m = Manifest::open(store, "/blog", true).expect("manifest");
        let e = m.get(Kind::Post, "after-restart").expect("survived");
        assert_eq!(e.title, "Still here");
        assert_eq!(
            e.body, "<p>A &lt;b&gt;body&lt;/b&gt;.</p>",
            "stored prepared, not re-parsed"
        );
        assert_eq!(
            e.url, "/blog/posts/after-restart",
            "URL from where the site is now"
        );
        assert!(
            m.get(Kind::Post, "hello-world").is_none(),
            "the removal survived too"
        );
        assert_eq!(m.posts().len(), 3, "not seeded again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dates_are_civil_dates() {
        assert_eq!(super::date_of(0), "1970-01-01");
        assert_eq!(super::date_of(11_016), "2000-02-29");
        assert_eq!(super::date_of(19_723), "2024-01-01");
        assert_eq!(super::today().len(), 10);
    }

    #[test]
    fn content_saves_renames_and_refuses_a_taken_slug() {
        let changes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = changes.clone();
        let content = Content::new(Manifest::sample()).on_change(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let before = content.snapshot();
        let draft = Draft {
            kind: Kind::Page,
            slug: "contact",
            title: "Contact",
            summary: "",
            body: "Write to us.",
            date: "",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        };
        content.save(&draft, None).expect("new");
        assert!(before.find("contact").is_none(), "a snapshot never changes");
        assert_eq!(
            content.snapshot().find("contact").map(|e| e.text.clone()),
            Some("Write to us.".to_owned())
        );
        let taken = content.save(
            &Draft {
                slug: "about",
                ..draft.clone()
            },
            None,
        );
        assert!(matches!(taken, Err(SaveError::Invalid(_))), "{taken:?}");
        let renamed = Draft {
            slug: "write-to-us",
            ..draft.clone()
        };
        content.save(&renamed, Some("contact")).expect("renamed");
        let now = content.snapshot();
        assert!(now.find("contact").is_none() && now.find("write-to-us").is_some());
        assert!(content.remove("write-to-us").expect("removed"));
        assert!(!content.remove("write-to-us").expect("gone"));
        // A save, a rename, a removal: each told the listeners (the refused
        // save and the removal of nothing did not).
        assert_eq!(changes.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn invalid_drafts_are_refused() {
        let mut m = Manifest::new();
        let bad = Draft {
            kind: Kind::Post,
            slug: "Bad Slug",
            title: "x",
            summary: "",
            body: "",
            date: "2026-11-10",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        };
        assert!(m.save(&bad).is_err());
        assert!(
            m.save(&Draft {
                slug: "ok",
                date: "",
                ..bad.clone()
            })
            .is_err(),
            "a post needs a date"
        );
        assert!(
            m.save(&Draft {
                slug: "ok",
                title: " ",
                ..bad
            })
            .is_err()
        );
    }

    #[test]
    fn what_the_store_holds_is_escaped_and_checked_at_load() {
        // Review F-7: anything that writes the store (an import, a restore,
        // another process) is treated like an author's draft.
        let store = Arc::new(MemoryStore::new());
        let put = |kind: &str, slug: &str, body: &str| {
            store
                .put(&Stored {
                    kind: kind.into(),
                    slug: slug.into(),
                    title: "Imported".into(),
                    summary: String::new(),
                    body: body.into(),
                    date: "2026-11-11".into(),
                    meta: Meta::default(),
                    fields: Vec::new(),
                    publish: Publish::default(),
                })
                .expect("put");
        };
        put(
            "post",
            "x",
            "hi<script>alert(1)</script><meta http-equiv=refresh content=\"0;url=https://evil.example/\">",
        );
        let m = Manifest::open(store.clone(), "", false).expect("open");
        let body = &m.get(Kind::Post, "x").expect("entry").body;
        assert!(!body.contains("<script"), "{body}");
        assert!(!body.contains("<meta"), "{body}");
        assert!(body.starts_with("<p>hi&lt;script&gt;"), "{body}");

        put("post", "Bad Slug", "x");
        assert!(
            Manifest::open(store.clone(), "", false).is_err(),
            "slug rule at load"
        );
        let _ = store.remove("Bad Slug");
        put("script", "y", "x");
        assert!(
            Manifest::open(store.clone(), "", false).is_err(),
            "unknown kind at load"
        );
    }

    fn entry<'a>(kind: Kind, slug: &'a str, draft: bool, at: &str) -> Draft<'a> {
        Draft {
            kind,
            slug,
            title: slug,
            summary: "",
            body: "Words about it.",
            date: "2026-12-01",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish {
                draft,
                at: at.to_owned(),
                ..Publish::default()
            },
        }
    }

    #[test]
    fn publish_times_are_utc_minutes() {
        assert_eq!(
            publish_time("2026-12-04T13:54"),
            Some((1_796_392_440, "2026-12-04T13:54".to_owned()))
        );
        assert_eq!(
            publish_time("2026-12-04 13:54:59"),
            Some((1_796_392_440, "2026-12-04T13:54".to_owned())),
            "seconds are dropped, a space is taken for the T"
        );
        assert_eq!(
            publish_time("2000-02-29T00:00").map(|t| t.0),
            Some(951_782_400)
        );
        assert_eq!(publish_time("1970-01-01T00:01").map(|t| t.0), Some(60));
        for bad in [
            "",
            "tomorrow",
            "2026-12-04",
            "2026-12-04T24:00",
            "2026-12-04T12:60",
            "2026-02-30T10:00",
            "2026-12-04T1:00",
            "2026-12-04T10:00:61",
            "2026-12-04T10:00Z",
            "2026-12-04T10:0a",
        ] {
            assert_eq!(publish_time(bad), None, "{bad}");
        }
        let mut m = Manifest::new();
        let e = m
            .save(&entry(Kind::Post, "p", false, "next tuesday"))
            .expect_err("refused");
        assert!(e.to_string().contains("YYYY-MM-DDTHH:MM"), "{e}");
    }

    #[test]
    fn drafts_and_scheduled_entries_are_not_on_the_public_view() {
        let mut m = Manifest::new();
        m.save(&entry(Kind::Post, "live", false, "")).expect("live");
        m.save(&entry(Kind::Post, "draft", true, ""))
            .expect("draft");
        m.save(&entry(Kind::Post, "later", false, "2099-01-01T09:30"))
            .expect("later");
        m.save(&entry(Kind::Post, "past", false, "2020-01-01T00:00"))
            .expect("past");
        m.save(&entry(Kind::Page, "hidden-page", true, ""))
            .expect("page");
        m.save(&entry(Kind::Page, HOME, true, "")).expect("home");

        let public: Vec<String> = m.all().iter().map(|e| e.slug.clone()).collect();
        assert_eq!(public, ["live", "past"], "only what is live");
        let posts: Vec<String> = m.posts().iter().map(|e| e.slug.clone()).collect();
        assert_eq!(posts, ["live", "past"]);
        for slug in ["draft", "later"] {
            assert!(m.get(Kind::Post, slug).is_none(), "{slug}");
            assert!(m.find(slug).is_none(), "{slug}");
            assert!(m.find_any(slug).is_some(), "the editor sees {slug}");
            assert!(m.contains(slug), "{slug} still holds its slug");
        }
        assert!(m.get(Kind::Page, "hidden-page").is_none());
        assert!(
            m.get(Kind::Page, HOME).is_none(),
            "a draft home page isn't shown"
        );
        assert_eq!(m.all_any().len(), 6);
        let later = m.find_any("later").expect("later");
        assert_eq!(later.publish_at, "2099-01-01T09:30");
        assert!(!later.draft && m.find_any("draft").is_some_and(|e| e.draft));

        // A slug a draft holds is taken for a new entry too.
        assert_eq!(
            m.next_due(),
            Some(later.publish_secs),
            "drafts are never due"
        );
        m.at(later.publish_secs - 1);
        assert!(m.find("later").is_none(), "a second early");
        m.at(later.publish_secs);
        assert!(m.find("later").is_some(), "live at its time");
        assert_eq!(m.posts().first().map(|e| e.slug.as_str()), Some("later"));
        assert_eq!(m.next_due(), None);
        m.at(0);
        assert!(m.find("later").is_some(), "the view never goes back");
    }

    #[test]
    fn a_scheduled_entry_goes_live_on_its_own() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let clock = Arc::new(AtomicI64::new(1_796_392_440));
        let c = clock.clone();
        let changes = Arc::new(AtomicI64::new(0));
        let seen = changes.clone();
        let built = Arc::new(AtomicI64::new(0));
        let b = built.clone();
        let content = Arc::new(
            Content::new(Manifest::new())
                .on_change(move || {
                    seen.fetch_add(1, Ordering::SeqCst);
                })
                .on_publish(move |_, _| {
                    b.fetch_add(1, Ordering::SeqCst);
                })
                .with_clock(move || c.load(Ordering::SeqCst)),
        );
        content.schedule();
        content
            .save(&entry(Kind::Post, "soon", false, "2026-12-04T13:56"), None)
            .expect("save");
        assert!(content.snapshot().find("soon").is_none());
        assert!(
            content
                .search_index()
                .search(&["soon".to_owned()])
                .0
                .is_empty()
        );
        let before = (changes.load(Ordering::SeqCst), built.load(Ordering::SeqCst));
        // Nothing is due yet: a wake changes nothing.
        content.wake();
        std::thread::sleep(Duration::from_millis(100));
        assert!(content.snapshot().find("soon").is_none());
        // Its time comes: the thread takes it live without a save, and the
        // index, the feeds and the cached pages follow.
        clock.store(1_796_392_440 + 120, Ordering::SeqCst);
        content.wake();
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while content.snapshot().find("soon").is_none() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            content.snapshot().find("soon").is_some(),
            "live at its time"
        );
        assert!(
            !content
                .search_index()
                .search(&["soon".to_owned()])
                .0
                .is_empty(),
            "searchable"
        );
        assert!(
            changes.load(Ordering::SeqCst) > before.0,
            "cached pages dropped"
        );
        assert!(built.load(Ordering::SeqCst) > before.1, "feeds made again");
        assert_eq!(content.snapshot().next_due(), None);
    }

    #[test]
    fn drafts_and_publish_times_survive_a_restart_in_bison_db() {
        let dir = std::env::temp_dir().join(format!("wasp-content-drafts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("content.bison");
        {
            let store: Arc<dyn ContentStore> = Arc::new(BisonStore::open(&path).expect("open"));
            let mut m = Manifest::open(store.clone(), "", false).expect("manifest");
            m.save(&entry(Kind::Post, "draft", true, ""))
                .expect("draft");
            m.save(&entry(Kind::Post, "later", false, "2099-01-01T09:30"))
                .expect("later");
            m.save(&entry(Kind::Post, "live", false, "")).expect("live");
            store.flush().expect("flush");
        }
        let store: Arc<dyn ContentStore> = Arc::new(BisonStore::open(&path).expect("reopen"));
        let stored = store.load().expect("load");
        let of = |slug: &str| {
            stored
                .iter()
                .find(|s| s.slug == slug)
                .map(|s| s.publish.clone())
                .expect("stored")
        };
        assert_eq!(
            of("draft"),
            Publish {
                draft: true,
                at: String::new(),
                ..Publish::default()
            }
        );
        assert_eq!(
            of("later"),
            Publish {
                draft: false,
                at: "2099-01-01T09:30".into(),
                ..Publish::default()
            }
        );
        assert_eq!(of("live"), Publish::default(), "a live record is as before");
        let m = Manifest::open(store, "", false).expect("manifest");
        assert!(m.find("draft").is_none() && m.find_any("draft").is_some_and(|e| e.draft));
        assert!(m.find("later").is_none());
        assert_eq!(m.next_due(), publish_time("2099-01-01T09:30").map(|t| t.0));
        assert!(m.find("live").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store that refuses to keep one slug.
    struct Refusing {
        inner: MemoryStore,
        refused: &'static str,
    }

    impl Provider for Refusing {
        fn name(&self) -> &str {
            "content-refusing"
        }
        fn flush(&self) -> Result<(), wasp_core::ProviderError> {
            Ok(())
        }
    }

    impl ContentStore for Refusing {
        fn load(&self) -> Result<Vec<Stored>, StoreError> {
            self.inner.load()
        }
        fn put(&self, entry: &Stored) -> Result<(), StoreError> {
            if entry.slug == self.refused {
                return Err(StoreError::other("refused"));
            }
            self.inner.put(entry)
        }
        fn remove(&self, slug: &str) -> Result<bool, StoreError> {
            self.inner.remove(slug)
        }
    }

    fn listing<'d>(slug: &'d str, title: &'d str, body: &'d str) -> Draft<'d> {
        Draft {
            kind: Kind::Post,
            slug,
            title,
            summary: "",
            body,
            date: "2026-12-12",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish::default(),
        }
    }

    /// The live content, the search index and the store say the same.
    fn agree(content: &Content, store: Arc<dyn ContentStore>) {
        let live = content.snapshot();
        let stored = Manifest::open(store, "", false).expect("reopen");
        let titles = |m: &Manifest| -> Vec<(String, String)> {
            m.all()
                .iter()
                .map(|e| (e.slug.clone(), e.title.clone()))
                .collect()
        };
        assert_eq!(titles(&live), titles(&stored), "live and the store");
        let built = crate::site_search::Index::build(&live.all());
        for q in ["hull", "twin", "edited", "renamed"] {
            let w = crate::site_search::words(q);
            assert_eq!(content.search_index().search(&w), built.search(&w), "`{q}`");
        }
    }

    /// The live content and its search index, against the same content
    /// built again from the store: every entry, the listings and search
    /// answers the same, byte for byte.
    fn same_as_built_again(
        content: &Content,
        store: &Arc<dyn ContentStore>,
        words: &[&str],
        step: &str,
    ) {
        let live = content.snapshot();
        let mut again = Manifest::open(store.clone(), "", false).expect("reopen");
        // The same moment for both, so the same scheduled entries are live.
        again.as_of = live.as_of;
        again.rebuild_posts();
        let dump = |v: &[Arc<Entry>]| format!("{v:?}");
        assert_eq!(
            dump(&live.all_any()),
            dump(&again.all_any()),
            "{step}: every entry"
        );
        assert_eq!(
            dump(&live.all()),
            dump(&again.all()),
            "{step}: the live entries"
        );
        assert_eq!(
            dump(&live.posts()),
            dump(&again.posts()),
            "{step}: the post listing"
        );
        assert_eq!(live.entry_count(), again.entry_count(), "{step}");
        assert_eq!(live.next_due(), again.next_due(), "{step}: next due");
        // The order on its own terms, not only the same on both sides:
        // posts newest first (then by slug), then pages by slug.
        for (list, what) in [
            (live.all_any(), "every entry"),
            (live.all(), "live entries"),
        ] {
            let posts = list.iter().take_while(|e| e.kind == "post").count();
            assert!(
                list[posts..].iter().all(|e| e.kind == "page"),
                "{step}: {what}: posts first"
            );
            assert!(
                list[..posts]
                    .windows(2)
                    .all(|w| newest_first(&w[0], &w[1]) == std::cmp::Ordering::Less),
                "{step}: {what}: posts newest first"
            );
            assert!(
                list[posts..].windows(2).all(|w| w[0].slug < w[1].slug),
                "{step}: {what}: pages by slug"
            );
        }
        assert_eq!(live.all_any().len(), live.entry_count(), "{step}");
        for e in again.all_any() {
            assert_eq!(
                live.find_any(&e.slug),
                Some(e.clone()),
                "{step}: `{}`",
                e.slug
            );
            assert_eq!(
                live.find(&e.slug),
                again.find(&e.slug),
                "{step}: `{}`",
                e.slug
            );
            assert!(live.contains(&e.slug));
        }
        let index = content.search_index();
        let built = crate::site_search::Index::build(&again.all());
        assert_eq!(index.word_count(), built.word_count(), "{step}: words");
        let mut asked: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
        asked.extend(words.iter().map(|w| w.chars().take(2).collect::<String>()));
        asked.extend(words.windows(2).map(|w| format!("{} {}", w[0], w[1])));
        asked.extend(["1", "2", "a", "zz"].map(str::to_owned));
        for q in &asked {
            let w = crate::site_search::words(q);
            assert_eq!(index.search(&w), built.search(&w), "{step}: `{q}`");
        }
    }

    #[test]
    fn any_run_of_changes_matches_the_content_built_again_from_the_store() {
        const WORDS: [&str; 16] = [
            "hull", "twin", "mercury", "racing", "cabin", "keel", "stepped", "carbon", "miami",
            "havasu", "console", "skater", "fountain", "paint", "trailer", "garmin",
        ];
        for seed in 1..=6u64 {
            let mut x = 0x9E37_79B9_7F4A_7C15_u64 ^ seed.wrapping_mul(0x1000_0000_01B3);
            let mut next = move |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                usize::try_from(x % n.max(1) as u64).unwrap_or(0)
            };
            let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
            let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
            let mut slugs: Vec<String> = Vec::new();
            for step in 0..220 {
                let pick = |i: usize| WORDS[i % WORDS.len()];
                let title = format!("{} {} {}", pick(next(64)), pick(next(64)), next(3));
                let summary = if next(3) == 0 {
                    pick(next(64)).to_owned()
                } else {
                    String::new()
                };
                let body = (0..1 + next(12))
                    .map(|_| pick(next(64)))
                    .collect::<Vec<_>>()
                    .join(" ");
                let date = format!("2026-{:02}-{:02}", 1 + next(12), 1 + next(28));
                let robots = if next(7) == 0 { "noindex" } else { "" }.to_owned();
                let kind = if next(5) == 0 { Kind::Page } else { Kind::Post };
                let publish = match next(9) {
                    0 => Publish {
                        draft: true,
                        at: String::new(),
                        ..Publish::default()
                    },
                    1 => Publish {
                        draft: false,
                        at: "2099-01-01T00:00".into(),
                        ..Publish::default()
                    },
                    _ => Publish::default(),
                };
                let draft = |slug: &str, replaces: Option<&str>| {
                    let d = Draft {
                        kind,
                        slug,
                        title: &title,
                        summary: &summary,
                        body: &body,
                        date: &date,
                        meta: Meta {
                            robots: robots.clone(),
                            ..Meta::default()
                        },
                        fields: Vec::new(),
                        publish: publish.clone(),
                    };
                    content.save(&d, replaces)
                };
                match next(10) {
                    0..=3 => {
                        let slug = format!("e{seed}-{step}");
                        draft(&slug, None).expect("new");
                        slugs.push(slug);
                    }
                    4..=6 if !slugs.is_empty() => {
                        let slug = slugs[next(slugs.len())].clone();
                        draft(&slug, Some(&slug)).expect("edit");
                    }
                    7 if !slugs.is_empty() => {
                        let at = next(slugs.len());
                        let renamed = format!("r{seed}-{step}");
                        let old = slugs[at].clone();
                        draft(&renamed, Some(&old)).expect("rename");
                        slugs[at] = renamed;
                    }
                    8 | 9 if !slugs.is_empty() => {
                        let slug = slugs.swap_remove(next(slugs.len()));
                        assert!(content.remove(&slug).expect("remove"));
                    }
                    _ => {}
                }
                same_as_built_again(
                    &content,
                    &store,
                    &WORDS,
                    &format!("seed {seed}, step {step}"),
                );
            }
        }
    }

    #[test]
    fn saves_made_together_go_live_whole_and_match_the_store() {
        let store: Arc<dyn ContentStore> = Arc::new(Refusing {
            inner: MemoryStore::new(),
            refused: "t3-7",
        });
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
        std::thread::scope(|scope| {
            for t in 0..8 {
                let content = &content;
                scope.spawn(move || {
                    for k in 0..30 {
                        let slug = format!("t{t}-{k}");
                        let title = format!("{} {t} {k}", if k % 2 == 0 { "Hull" } else { "Twin" });
                        let r = content.save(&listing(&slug, &title, "a fast boat"), None);
                        if slug == "t3-7" {
                            assert!(r.is_err(), "the store refused it");
                            assert!(content.snapshot().find_any(&slug).is_none());
                            continue;
                        }
                        r.expect("save");
                        // Each save is live when it returns.
                        assert!(content.snapshot().find_any(&slug).is_some(), "{slug}");
                        if k % 5 == 0 {
                            let edited = format!("{title} edited");
                            content
                                .save(&listing(&slug, &edited, "a faster boat"), Some(&slug))
                                .expect("edit");
                        }
                        if k % 7 == 0 {
                            let renamed = format!("{slug}-renamed");
                            content
                                .save(&listing(&renamed, &title, "renamed boat"), Some(&slug))
                                .expect("rename");
                        }
                        if k % 9 == 0 {
                            let gone = if k % 7 == 0 {
                                format!("{slug}-renamed")
                            } else {
                                slug
                            };
                            assert!(content.remove(&gone).expect("remove"));
                        }
                    }
                });
            }
        });
        agree(&content, store);
    }

    #[test]
    fn a_publish_that_panics_leaves_the_next_one_whole() {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let trip = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fails = trip.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"))
            .on_publish(move |_, _| {
                let first = fails.swap(false, std::sync::atomic::Ordering::SeqCst);
                assert!(!first, "the first publish fails part way");
            });
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            content.save(&listing("first", "Hull first", "x"), None)
        }));
        assert!(first.is_err(), "the publish panicked");
        assert!(content.snapshot().find_any("first").is_none(), "not live");
        // The store took it: the next publish is whole, and has both.
        content
            .save(&listing("second", "Hull second", "y"), None)
            .expect("second");
        let live = content.snapshot();
        assert!(live.find("first").is_some() && live.find("second").is_some());
        agree(&content, store);
    }
}
