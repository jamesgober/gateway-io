//! The content manifest: entries prepared when they are saved, served from
//! memory, read by the templates through the `View` trait.
//!
//! The heavy work happens when content is saved ([`Manifest::save`]): the
//! body is turned into safe HTML once (every character escaped, paragraphs
//! split), the URL and the listing are computed. A request only borrows what
//! is already there: an entry is an `Arc<Entry>`, the post listing one shared
//! `Arc<Vec<Arc<Entry>>>`, so rendering a page copies no content.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock, Weak};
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
}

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

/// The most kinds a site declares.
pub const MAX_KINDS: usize = 8;

/// Paths a declared kind can't take: the site's own.
pub(crate) const TAKEN_PATHS: [&str; 12] = [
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
    /// The listing searches `[content.search.<kind>]` declares.
    searches: Vec<Arc<crate::site_listings::SearchDecl>>,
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

    /// The listing searches the site declares.
    #[must_use]
    pub fn searches(&self) -> &[Arc<crate::site_listings::SearchDecl>] {
        &self.searches
    }

    /// The names of the kinds with owners (`owners = true`).
    pub fn owned_kinds(&self) -> impl Iterator<Item = &str> + '_ {
        self.declared
            .iter()
            .filter(|(k, _)| k.owners)
            .map(|(k, _)| k.name.as_str())
    }

    /// The kinds the site declares, in name order.
    pub fn declared(&self) -> impl Iterator<Item = Kind> + '_ {
        self.declared.iter().map(|(k, _)| Kind::Declared(k))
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
                let mut decl = field_decl(config, &at, name, &["visible"])?;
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
        out.searches = crate::site_listings::from_config(config, &out)?;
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
    const KEYS: [&str; 5] = ["label", "owners", "path", "slug", "template"];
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
        owners: config.get_or(&format!("{at}.owners"), false).map_err(e)?,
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

/// A draft checked and prepared, ready to store and then show.
struct Staged {
    entry: Arc<Entry>,
    stored: Stored,
    /// The status and owner the save asked for, for a kind with owners:
    /// [`Manifest::settle`] makes them final in the save's turn.
    asked: (String, String),
}

impl Staged {
    /// About how many bytes it adds to a commit.
    fn bytes(&self) -> usize {
        let s = &self.stored;
        s.kind.len()
            + s.slug.len()
            + s.title.len()
            + s.summary.len()
            + s.body.len()
            + s.date.len()
            + s.publish.at.len()
            + Meta::FIELDS
                .iter()
                .map(|n| s.meta.get(n).map_or(0, str::len))
                .sum::<usize>()
            + s.fields
                .iter()
                .map(|(n, v)| n.len() + v.len())
                .sum::<usize>()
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
    damage: bool,
}

impl StoreError {
    /// A failure of `kind`.
    pub fn new(kind: StoreErrorKind, message: impl Into<String>) -> StoreError {
        StoreError {
            kind,
            message: message.into(),
            damage: false,
        }
    }

    /// The same, saying whether the store found its data damaged
    /// ([`is_damage`](Self::is_damage)).
    #[must_use]
    pub fn with_damage(mut self, damage: bool) -> StoreError {
        self.damage = damage;
        self
    }

    /// The store found its data damaged, or in a format this build doesn't
    /// know: trying again won't help, and a backup that holds it doesn't
    /// restore.
    #[must_use]
    pub fn is_damage(&self) -> bool {
        self.damage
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
    /// Makes every change in `changes` as one, all or nothing: when this
    /// returns `Some(Ok)` every change is stored, and when it returns
    /// `Some(Err)` none is. `None` when the store can't make them as one;
    /// the caller then makes them one at a time. Saves that arrive
    /// together are stored this way, in one commit (group commit).
    fn apply_all(&self, changes: &[StoreChange<'_>]) -> Option<Result<(), StoreError>> {
        let _ = changes;
        None
    }
}

/// One change for [`ContentStore::apply_all`].
#[derive(Clone, Copy, Debug)]
pub enum StoreChange<'a> {
    /// Store this entry, replacing the one with the same slug.
    Put(&'a Stored),
    /// Remove the entry with this slug, if there is one.
    Remove(&'a str),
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
    fn apply_all(&self, changes: &[StoreChange<'_>]) -> Option<Result<(), StoreError>> {
        let Ok(mut entries) = self.entries.lock() else {
            return Some(Err(StoreError::other("store lock poisoned")));
        };
        for change in changes {
            match change {
                StoreChange::Put(entry) => {
                    entries.insert(entry.slug.clone(), (*entry).clone());
                }
                StoreChange::Remove(slug) => {
                    entries.remove(*slug);
                }
            }
        }
        Some(Ok(()))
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
        self.save_checked(draft, false)
    }

    /// [`save`](Self::save), with `required` custom fields not checked when
    /// `seed` (the sample content a first run gets knows no field the site
    /// declares).
    fn save_checked(&mut self, draft: &Draft<'_>, seed: bool) -> Result<(), SaveError> {
        let mut staged = self.stage(draft, seed)?;
        self.settle(&mut staged, None);
        if let Some(store) = &self.store {
            store.put(&staged.stored).map_err(SaveError::Store)?;
        }
        self.apply(staged.entry);
        Ok(())
    }

    /// For a kind with owners, the owner and a status left out come from
    /// the entry the save replaces (`replaces`, else its slug) as it is now,
    /// read in the save's turn, never before it (G-183). An entry keeps the
    /// owner it has, none included; a new one is the owner the save asked
    /// for. A save that names no status keeps the entry's, and a new entry
    /// is a draft. So a form without a status never publishes anything.
    fn settle(&self, staged: &mut Staged, replaces: Option<&str>) {
        if !self.fields.kind(&staged.entry.kind).is_some_and(owned) {
            return;
        }
        let (asked_status, asked_owner) = &staged.asked;
        let before = self.entries.get(replaces.unwrap_or(&staged.entry.slug));
        let owner = before.map_or_else(|| asked_owner.clone(), |b| b.owner.clone());
        let status = if asked_status.is_empty() {
            before
                .map(|b| b.status.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("draft")
                .to_owned()
        } else {
            asked_status.clone()
        };
        let draft = !status_public(&status);
        let e = &staged.entry;
        if e.owner != owner || e.status != status || e.draft != draft {
            let e = Arc::make_mut(&mut staged.entry);
            e.owner.clone_from(&owner);
            e.status.clone_from(&status);
            e.draft = draft;
        }
        let p = &mut staged.stored.publish;
        p.owner = owner;
        p.status = status;
        p.draft = draft;
    }

    /// Checks and prepares a draft: what [`save`](Self::save) stores and
    /// then shows. It reads only the site's address and declared fields,
    /// which never change, so any copy of the manifest stages alike.
    fn stage(&self, draft: &Draft<'_>, seed: bool) -> Result<Staged, SaveError> {
        self.validate(draft, seed)?;
        // A kind without owners is draft or published: a status of a kind
        // with owners (an editor's tab opened before `owners` went off) is
        // refused, never taken as published.
        if !owned(draft.kind) && !matches!(draft.publish.status.as_str(), "" | "draft" | "live") {
            return Err(SaveError::Invalid(Invalid(format!(
                "`{}`: a {} is a draft or published; `{}` is a status of a kind with owners",
                draft.slug,
                draft.kind.as_str(),
                draft.publish.status
            ))));
        }
        let entry = Arc::new(self.prepare(draft));
        // The author's text is what is stored; the HTML is made again
        // from it at every load, never trusted from the store.
        let stored = Stored {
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
            },
        };
        let asked = (draft.publish.status.clone(), draft.publish.owner.clone());
        Ok(Staged {
            entry,
            stored,
            asked,
        })
    }

    /// Shows a staged entry, once the store has it.
    fn apply(&mut self, entry: Arc<Entry>) {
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
        // A kind with owners has a status; an older record or a form without
        // one reads it from the draft mark.
        let status = match (owned(draft.kind), draft.publish.status.as_str()) {
            (false, _) => String::new(),
            (true, "") if draft.publish.draft => "draft".to_owned(),
            (true, "") => "live".to_owned(),
            (true, s) => s.to_owned(),
        };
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

    /// The entries that come due after `from` and by `to` (seconds since
    /// 1970): scheduled, not drafts.
    fn due_between(&self, from: i64, to: i64) -> Vec<String> {
        self.entries
            .values_unordered()
            .filter(|e| !e.draft && e.publish_secs > from && e.publish_secs <= to)
            .map(|e| e.slug.clone())
            .collect()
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
                m.save_checked(d, true).map_err(|e| match e {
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
        Ok(self.forget(slug))
    }

    /// Stops showing the entry with this slug, once the store has removed
    /// it; `false` when there was none.
    fn forget(&mut self, slug: &str) -> bool {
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
        gone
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

/// The public content, its site search index (G-148) and its listing
/// search indexes, from one publish.
struct View {
    manifest: Arc<Manifest>,
    index: Arc<crate::site_search::Index>,
    listings: Arc<crate::site_listings::Listings>,
    /// Raised by every publish: the listing search's `ETag`.
    generation: u64,
}

impl View {
    fn new(manifest: Manifest, index: crate::site_search::Index, generation: u64) -> Arc<View> {
        let listings =
            crate::site_listings::Listings::build(manifest.fields().searches(), &manifest);
        Arc::new(View {
            manifest: Arc::new(manifest),
            index: Arc::new(index),
            listings: Arc::new(listings),
            generation,
        })
    }
}

/// How long after a rebuild thread failed before another may start.
const REBUILD_RETRY: std::time::Duration = std::time::Duration::from_secs(60);

/// A listing search rebuild running off the publish path (`compacted`).
///
/// A rebuild is good only for the indexes it was copied from. Its copy
/// and the start of `since` are taken in one locked step inside the one
/// running publish, so no publish falls between them; every later
/// publish adds what it touched to `since`. The first publish after the
/// result is ready replays `since` onto it and swaps it in; `since` and
/// the result are let go only once that swap has happened, so a publish
/// that fails half way loses nothing. A whole build (after a panicked
/// publish) raises `epoch`, and a rebuild begun before it is dropped. The
/// search config is read only at start, so no reload can change the
/// schema under a rebuild.
#[derive(Default)]
struct Rebuild {
    /// A rebuild thread is running.
    running: bool,
    /// The number of the last rebuild started.
    number: u64,
    /// Slugs every publish touched since the running (or ready) rebuild's
    /// copy was taken: replayed onto its result when it is swapped in.
    since: std::collections::BTreeSet<String>,
    /// A finished rebuild and its number, waiting for the next publish.
    ready: Option<(u64, crate::site_listings::Listings)>,
    /// Raised by every whole build: a rebuild begun before it is dropped.
    epoch: u64,
    /// After a rebuild thread failed: none starts before this.
    retry_after: Option<std::time::Instant>,
}

/// What a publish took from the rebuild: the number of the ready result
/// it replayed and swapped in, to let go once the swap has happened.
#[derive(Clone, Copy)]
struct RebuildUsed(Option<u64>);

/// Clears a rebuild thread's running mark however the thread ends; a
/// thread that panicked is counted, said on the error output, and no
/// other starts for [`REBUILD_RETRY`].
struct RebuildEnd(Arc<Mutex<Rebuild>>, u64);

impl Drop for RebuildEnd {
    fn drop(&mut self) {
        let mut rb = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if rb.running && rb.number == self.1 {
            rb.running = false;
            rb.since.clear();
            if std::thread::panicking() {
                rb.retry_after = Some(std::time::Instant::now() + REBUILD_RETRY);
                crate::save_stats::LISTING_REBUILD_FAILED
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                crate::errln!(
                    "wasp: a listing search rebuild failed; the indexes stay as they are and another is tried in {} s",
                    REBUILD_RETRY.as_secs()
                );
            }
        }
    }
}

/// One publish's listing search content, read in one go: the manifest
/// beside the indexes, and the generation.
pub(crate) struct ListingView {
    /// The content the indexes were made from.
    pub(crate) manifest: Arc<Manifest>,
    /// The indexes.
    pub(crate) listings: Arc<crate::site_listings::Listings>,
    /// The publish's generation.
    pub(crate) generation: u64,
}

/// The content the site serves, shared by every request and the editor.
///
/// A request takes a snapshot (one `Arc`, no lock held while it renders). A
/// save prepares the next manifest beside the live one, writes through the
/// store, and swaps it in; saves run one at a time, and readers only ever
/// wait for the swap of a pointer, never for the store.
pub struct Content {
    /// This content's number in `wasp status`'s listing counts.
    pub(crate) site: u64,
    /// What the site serves: the manifest and its search index, swapped
    /// in together so a request never reads one from before a publish and
    /// the other from after it.
    live: RwLock<Arc<View>>,
    /// The content as the store has it, changed in place by each save,
    /// with what changed since the last publish.
    writer: Mutex<Head>,
    /// How many saves are live (taken in order): one publish at a time,
    /// each taking every save made by then (G-166).
    published: Mutex<u64>,
    /// Saves waiting to be stored: one stores all that are waiting in one
    /// commit, the others wait for their results (group commit).
    lane: Mutex<Lane>,
    /// Woken when a batch is stored.
    lane_turn: Condvar,
    /// Called with each next manifest before it goes live (to make the
    /// feed and sitemap again, G-150).
    built: Vec<OnPublish>,
    /// The listing search rebuild, if one runs or waits.
    rebuild: Arc<Mutex<Rebuild>>,
    /// Holds a rebuild thread before it finishes (tests).
    #[cfg(test)]
    rebuild_gate: Arc<(Mutex<bool>, Condvar)>,
    /// Holds a rebuild thread between handing its result over and dropping
    /// its guard (tests).
    #[cfg(test)]
    pub(crate) rebuild_gap: Arc<(Mutex<bool>, Condvar)>,
    /// Makes the next rebuild thread panic (tests).
    #[cfg(test)]
    rebuild_fault: Arc<std::sync::atomic::AtomicBool>,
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

/// The most saves one commit takes.
const BATCH_SAVES: usize = 64;
/// About the most bytes one commit takes (a store's own limit is higher:
/// nex-db's is 16 MiB). A save larger than this goes alone.
const BATCH_BYTES: usize = 4 << 20;
/// The most saves that wait at once. Past this, or past [`LANE_BYTES`], a
/// save is refused as busy (a 503 the editor can retry) rather than wait
/// without limit.
const LANE_SAVES: usize = 512;
/// About the most bytes of saves that wait at once.
const LANE_BYTES: usize = 32 << 20;

/// Saves waiting for the next commit, and the results of stored ones not
/// yet picked up.
#[derive(Default)]
struct Lane {
    waiting: std::collections::VecDeque<Job>,
    /// About how many bytes the waiting saves hold.
    bytes: usize,
    /// A save is storing a batch.
    leading: bool,
    next: u64,
    done: std::collections::HashMap<u64, Result<(), SaveError>>,
}

/// A save's ticket and its result.
type Answer = (u64, Result<(), SaveError>);

/// One save in the lane.
struct Job {
    ticket: u64,
    staged: Staged,
    replaces: Option<String>,
    asked: std::time::Instant,
}

impl Lane {
    /// The next batch, oldest first: up to [`BATCH_SAVES`] saves and about
    /// [`BATCH_BYTES`], and never one slug twice, so each save is checked
    /// against the content as it was before the batch.
    fn take(&mut self) -> Vec<Job> {
        let mut batch: Vec<Job> = Vec::new();
        let mut bytes = 0;
        let mut slugs: Vec<&str> = Vec::new();
        let mut n = 0;
        for job in &self.waiting {
            let size = job.staged.bytes();
            let slug = job.staged.entry.slug.as_str();
            let clash = slugs.contains(&slug)
                || job
                    .replaces
                    .as_deref()
                    .is_some_and(|old| slugs.contains(&old));
            if n > 0 && (n == BATCH_SAVES || bytes + size > BATCH_BYTES || clash) {
                break;
            }
            bytes += size;
            slugs.push(slug);
            slugs.extend(job.replaces.as_deref());
            n += 1;
        }
        batch.extend(self.waiting.drain(..n));
        self.bytes -= bytes;
        crate::save_stats::LANE_WAITING.store(
            u64::try_from(self.waiting.len()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
        batch
    }

    /// Adds a save, unless the lane is full; then the save gets a busy
    /// error. A lone save larger than the byte limit still gets in.
    fn join(&mut self, job: Job) -> Result<(), SaveError> {
        let size = job.staged.bytes();
        let full = self.waiting.len() >= LANE_SAVES
            || (!self.waiting.is_empty() && self.bytes + size > LANE_BYTES);
        if full {
            crate::save_stats::LANE_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(SaveError::Store(StoreError::unavailable(
                "too many saves are waiting; try again in a moment",
            )));
        }
        self.bytes += size;
        self.waiting.push_back(job);
        let n = u64::try_from(self.waiting.len()).unwrap_or(u64::MAX);
        crate::save_stats::LANE_WAITING.store(n, std::sync::atomic::Ordering::Relaxed);
        crate::save_stats::LANE_WAITING_MAX.fetch_max(n, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// Whether a store error is about one save's data (refused input, a value
/// taken, a lost race), so storing each save alone can find the one.
fn refused_data(e: &StoreError) -> bool {
    matches!(e.kind(), StoreErrorKind::Invalid | StoreErrorKind::Conflict)
}

/// A batch in hand: the lead while it commits, then its saves until they
/// are live. However it ends, the lead is handed on and every save in the
/// batch gets a result: a save whose batch panicked gets an error, never a
/// wait without end.
struct Leading<'a> {
    content: &'a Content,
    tickets: Vec<u64>,
    /// Still holds the lead (until its commit is done).
    holds: bool,
}

impl Leading<'_> {
    /// Hands the lead on once the batch is committed, so the next batch
    /// commits while this one is made live.
    fn hand_on(&mut self) {
        if std::mem::take(&mut self.holds) {
            let mut lane = self
                .content
                .lane
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            lane.leading = false;
            drop(lane);
            self.content.lane_turn.notify_all();
        }
    }
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        let mut lane = self
            .content
            .lane
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for t in &self.tickets {
            if !lane.done.contains_key(t) {
                lane.done.insert(
                    *t,
                    Err(SaveError::Store(StoreError::other(
                        "the save was cut short; try again",
                    ))),
                );
            }
        }
        if self.holds {
            lane.leading = false;
        }
        drop(lane);
        self.content.lane_turn.notify_all();
    }
}

/// The longest the schedule thread sleeps before it looks again.
const SCHEDULE_NAP: Duration = Duration::from_secs(60);

/// Tells `wasp status` what site `site`'s listing searches hold now.
fn report_listings(site: u64, listings: &crate::site_listings::Listings) {
    let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    let refused = listings.refused_count();
    crate::save_stats::listing_counts(
        site,
        Some(crate::save_stats::ListingCounts {
            entries: n(listings.entries()),
            refused: n(refused),
            first: if refused == 0 {
                String::new()
            } else {
                listings.refused_first(crate::save_stats::LISTING_REFUSED_NAMED)
            },
        }),
    );
}

impl Drop for Content {
    fn drop(&mut self) {
        crate::save_stats::listing_counts(self.site, None);
    }
}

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
        let live = View::new(manifest.clone(), index, 0);
        let site = crate::save_stats::listing_site();
        report_listings(site, &live.listings);
        Content {
            site,
            live: RwLock::new(live),
            writer: Mutex::new(Head {
                manifest: manifest.clone(),
                touched: Vec::new(),
                saves: 0,
            }),
            published: Mutex::new(0),
            lane: Mutex::new(Lane::default()),
            lane_turn: Condvar::new(),
            built: Vec::new(),
            rebuild: Arc::new(Mutex::new(Rebuild::default())),
            #[cfg(test)]
            rebuild_gate: Arc::new((Mutex::new(true), Condvar::new())),
            #[cfg(test)]
            rebuild_gap: Arc::new((Mutex::new(true), Condvar::new())),
            #[cfg(test)]
            rebuild_fault: Arc::default(),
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
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = View::new(next, index, 0);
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
            .manifest
            .clone()
    }

    /// The listing search content as it is now, in one read.
    pub(crate) fn listing_view(&self) -> ListingView {
        let v = self.live.read().unwrap_or_else(PoisonError::into_inner);
        ListingView {
            manifest: v.manifest.clone(),
            listings: v.listings.clone(),
            generation: v.generation,
        }
    }

    /// The search index of the content as it is now.
    pub(crate) fn search_index(&self) -> Arc<crate::site_search::Index> {
        self.live
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .index
            .clone()
    }

    /// The listing search indexes for `next`, the next generation, and
    /// what was taken from a rebuild: the live indexes with `touched`
    /// read again, or a finished rebuild's with every slug touched since
    /// it began read again, or (`whole`) built from `next`. Starts a
    /// rebuild off this path when one is due. Called by the one running
    /// publish; [`rebuild_swapped`](Self::rebuild_swapped) follows its
    /// swap.
    fn next_listings(
        &self,
        next: &Manifest,
        touched: &[String],
        whole: bool,
    ) -> (crate::site_listings::Listings, u64, RebuildUsed) {
        let (live, generation) = {
            let v = self.live.read().unwrap_or_else(PoisonError::into_inner);
            (v.listings.clone(), v.generation + 1)
        };
        let mut rb = self.rebuild.lock().unwrap_or_else(PoisonError::into_inner);
        let mut used = RebuildUsed(None);
        let listings = if whole {
            rb.epoch += 1;
            rb.ready = None;
            rb.since.clear();
            crate::site_listings::Listings::build(next.fields().searches(), next)
        } else if let Some((number, fresh)) = rb.ready.as_ref() {
            let mut slugs: Vec<&str> = rb.since.iter().map(String::as_str).collect();
            slugs.extend(touched.iter().map(String::as_str));
            used = RebuildUsed(Some(*number));
            fresh.change(&slugs, next)
        } else {
            if rb.running {
                rb.since.extend(touched.iter().cloned());
            }
            let slugs: Vec<&str> = touched.iter().map(String::as_str).collect();
            live.change(&slugs, next)
        };
        let may_start = rb
            .retry_after
            .is_none_or(|t| std::time::Instant::now() >= t);
        if !rb.running && rb.ready.is_none() && may_start && listings.rebuild_due() {
            // The copy and the start of `since` in one locked step.
            rb.running = true;
            rb.number += 1;
            rb.since.clear();
            let (epoch, number) = (rb.epoch, rb.number);
            let copy = listings.clone();
            let state = self.rebuild.clone();
            #[cfg(test)]
            let (gate, fault) = (self.rebuild_gate.clone(), self.rebuild_fault.clone());
            #[cfg(test)]
            let gap = self.rebuild_gap.clone();
            let started = std::thread::Builder::new()
                .name("wasp-search-rebuild".into())
                .spawn(move || {
                    let end = RebuildEnd(state, number);
                    #[cfg(test)]
                    if fault.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        panic!("a rebuild fails (test)");
                    }
                    let fresh = copy.compacted();
                    #[cfg(test)]
                    {
                        let (open, turn) = &*gate;
                        let mut o = open.lock().unwrap_or_else(PoisonError::into_inner);
                        while !*o {
                            o = turn.wait(o).unwrap_or_else(PoisonError::into_inner);
                        }
                    }
                    let mut rb = end.0.lock().unwrap_or_else(PoisonError::into_inner);
                    rb.running = false;
                    rb.retry_after = None;
                    if rb.epoch == epoch && rb.number == number {
                        rb.ready = Some((number, fresh));
                    } else {
                        rb.since.clear();
                    }
                    #[cfg(test)]
                    {
                        drop(rb);
                        let (open, turn) = &*gap;
                        let mut o = open.lock().unwrap_or_else(PoisonError::into_inner);
                        while !*o {
                            o = turn.wait(o).unwrap_or_else(PoisonError::into_inner);
                        }
                    }
                });
            if started.is_err() {
                rb.running = false;
                rb.retry_after = Some(std::time::Instant::now() + REBUILD_RETRY);
            }
        }
        (listings, generation, used)
    }

    /// After a publish's swap: lets go of the rebuild result it replayed
    /// and swapped in, and the slugs replayed onto it.
    fn rebuild_swapped(&self, used: RebuildUsed) {
        let Some(number) = used.0 else {
            return;
        };
        let mut rb = self.rebuild.lock().unwrap_or_else(PoisonError::into_inner);
        if rb.ready.as_ref().is_some_and(|(n, _)| *n == number) {
            rb.ready = None;
            rb.since.clear();
            crate::save_stats::LISTING_REBUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Makes every save made so far live, unless save `upto` is live
    /// already. One publish runs at a time: saves made while one runs wait
    /// and go live together in the next, as one change (group commit,
    /// G-166). What goes live is always the writer's content after a whole
    /// number of saves the store took. `None` makes it live again in full.
    fn publish_through(&self, upto: Option<u64>) {
        // A publish that panicked left the index unknown: build it whole.
        let (mut published, whole, panicked) = match self.published.lock() {
            Ok(g) => (g, upto.is_none(), false),
            Err(poisoned) => {
                self.published.clear_poison();
                (poisoned.into_inner(), true, true)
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
            let before = w.manifest.as_of;
            let came_due = w.manifest.advance((self.clock)());
            let mut touched = std::mem::take(&mut w.touched);
            if came_due {
                touched.extend(w.manifest.due_between(before, w.manifest.as_of));
            }
            let taken = (w.manifest.clone(), touched, came_due, w.saves);
            crate::save_stats::PUB_COPY.add(copying.elapsed());
            taken
        };
        // The index is made beside the manifest and both go live in one
        // swap: a search never reads an index from another publish than
        // the pages it links to.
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
        let listing = std::time::Instant::now();
        // Entries that came due are among `touched`: the listing indexes
        // are built whole only when a publish panicked.
        let (listings, generation, used) = self.next_listings(&next, &touched, panicked);
        crate::save_stats::PUB_LISTINGS.add(listing.elapsed());
        report_listings(self.site, &listings);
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
        let old = std::mem::replace(
            &mut *self.live.write().unwrap_or_else(PoisonError::into_inner),
            Arc::new(View {
                manifest: next,
                index,
                listings: Arc::new(listings),
                generation,
            }),
        );
        crate::save_stats::PUB_SWAP.add(swapping.elapsed());
        self.rebuild_swapped(used);
        // Freed off this path, outside the lock (at most one waits).
        crate::drop_later::publishes().later(Box::new(old));
        // The cached pages go before any save this publish covers is
        // answered: a save that finds itself published returns at once.
        let after = std::time::Instant::now();
        for f in &self.changed {
            f();
        }
        crate::save_stats::PUBLISHED_SAVES.fetch_add(
            saves.saturating_sub(*published),
            std::sync::atomic::Ordering::Relaxed,
        );
        *published = saves;
        drop(published);
        crate::save_stats::PUBLISH.add(began.elapsed());
        self.wake();
        crate::save_stats::PUB_AFTER.add(after.elapsed());
    }

    /// Saves `draft`. `replaces` is the slug the editor opened (`None` for
    /// a new entry): a slug that another entry already has is refused, and
    /// a renamed entry's old slug is removed. Returns once the save is
    /// live.
    pub fn save(&self, draft: &Draft<'_>, replaces: Option<&str>) -> Result<(), SaveError> {
        // Checked before it waits: the rules read nothing a save changes.
        let staged = self.snapshot().stage(draft, false)?;
        // An entry a listing search can't hold is refused here, where its
        // editor sees why, rather than stored and left out of search.
        if let Some(why) = self.listing_view().listings.refusal(&staged.entry) {
            return Err(Invalid(format!("it can't be found in search: {why}")).into());
        }
        let mut lane = self.lane.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = lane.next;
        lane.next += 1;
        lane.join(Job {
            ticket,
            staged,
            replaces: replaces.map(str::to_owned),
            asked: std::time::Instant::now(),
        })?;
        loop {
            if let Some(result) = lane.done.remove(&ticket) {
                return result;
            }
            // Someone is committing, or this save is no longer waiting (its
            // batch is committed and on its way live): wait. Only a save
            // still waiting leads, so a stored one is never held back by
            // the next batch; each waiting save has a thread of its own.
            if lane.leading || !lane.waiting.iter().any(|j| j.ticket == ticket) {
                lane = self
                    .lane_turn
                    .wait(lane)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            // No one is committing: this save commits every save waiting,
            // its own among them or ahead of it.
            lane.leading = true;
            let batch = lane.take();
            drop(lane);
            let mut lead = Leading {
                content: self,
                tickets: batch.iter().map(|j| j.ticket).collect(),
                holds: true,
            };
            let (results, n) = self.store_batch(batch);
            // Committed: the next batch may commit while this one goes
            // live. No result is given before it is live.
            lead.hand_on();
            let live = std::time::Instant::now();
            self.publish_through(Some(n));
            let took = live.elapsed();
            for _ in 0..results.len() {
                crate::save_stats::LIVE.add(took);
            }
            lane = self.lane.lock().unwrap_or_else(PoisonError::into_inner);
            lane.done.extend(results);
            // Answered under the same lock: a save may pick its answer up
            // the moment the lock goes, and the lead's drop must not then
            // answer it again with one nobody collects.
            lead.tickets.clear();
            drop(lane);
            drop(lead);
            lane = self.lane.lock().unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stores a batch of saves, in one commit when the store can, and
    /// returns each save's result with how many saves the writer then
    /// holds (to make live through). Each save gets its own result: when
    /// the commit fails, the saves are stored again one at a time, so a
    /// save the store refuses fails alone. The caller gives a result only
    /// once its save is live.
    fn store_batch(&self, batch: Vec<Job>) -> (Vec<Answer>, u64) {
        let mut out = Vec::with_capacity(batch.len());
        let n = {
            let mut w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            let storing = std::time::Instant::now();
            for job in &batch {
                crate::save_stats::LOCK_WAIT.add(storing - job.asked);
            }
            let head = &mut w.manifest;
            let store = head.store.clone();
            // A slug another entry has is refused before anything is
            // stored.
            let mut ready = Vec::with_capacity(batch.len());
            for mut job in batch {
                // The owner and a status left out, from the entry as it is
                // now that the save has its turn.
                head.settle(&mut job.staged, job.replaces.as_deref());
                let slug = job.staged.entry.slug.as_str();
                if job.replaces.as_deref() != Some(slug) && head.contains(slug) {
                    out.push((
                        job.ticket,
                        Err(SaveError::Invalid(Invalid(format!(
                            "slug `{slug}` is taken: another page or post has it"
                        )))),
                    ));
                    continue;
                }
                let renamed = job
                    .replaces
                    .clone()
                    .filter(|old| old != slug && head.contains(old));
                ready.push((job, renamed));
            }
            // Every save takes this one path, a batch of one included: a
            // rename is the new entry and the old one's removal in one
            // commit, so a stop never leaves both.
            let batched = match &store {
                Some(store) if !ready.is_empty() => {
                    let changes: Vec<StoreChange<'_>> = ready
                        .iter()
                        .flat_map(|(job, renamed)| {
                            std::iter::once(StoreChange::Put(&job.staged.stored))
                                .chain(renamed.as_deref().map(StoreChange::Remove))
                        })
                        .collect();
                    store.apply_all(&changes)
                }
                _ => None,
            };
            let together = matches!(batched, Some(Ok(())));
            // Storing each save alone helps only when one save's data was
            // refused. When the store itself failed (down, a disk error, a
            // store refusing every commit), each would fail the same way:
            // every save in the batch gets that error at once.
            let mut failed = match batched {
                Some(Err(e)) if !refused_data(&e) => Some(e),
                _ => None,
            };
            let head = &mut w.manifest;
            let mut touched = Vec::with_capacity(ready.len() * 2);
            let mut applied: u64 = 0;
            let in_batch = u64::try_from(ready.len()).unwrap_or(u64::MAX);
            for (job, renamed) in ready {
                if let Some(e) = &failed {
                    out.push((job.ticket, Err(SaveError::Store(e.clone()))));
                    continue;
                }
                // Whether the old slug's removal went in the same commit.
                let mut one_commit = together;
                if let (false, Some(store)) = (together, &store) {
                    // Stored on its own after its batch was refused: still one
                    // commit with its old slug's removal, where the store can;
                    // else the put, and the removal after.
                    let put = StoreChange::Put(&job.staged.stored);
                    let alone = match renamed.as_deref() {
                        Some(old) => store.apply_all(&[put, StoreChange::Remove(old)]),
                        None => store.apply_all(&[put]),
                    };
                    one_commit = alone.is_some();
                    // Refused by the store: nothing changes.
                    if let Err(e) = alone.unwrap_or_else(|| store.put(&job.staged.stored)) {
                        if !refused_data(&e) {
                            failed = Some(e.clone());
                        }
                        out.push((job.ticket, Err(SaveError::Store(e))));
                        continue;
                    }
                }
                applied += 1;
                let slug = job.staged.entry.slug.clone();
                head.apply(job.staged.entry);
                // What the store took is live, even when removing the old
                // slug fails (both entries are then in the store and in
                // memory).
                let removed = match &renamed {
                    Some(old) if one_commit => {
                        head.forget(old);
                        Ok(())
                    }
                    Some(old) => head.remove(old).map(|_| ()),
                    None => Ok(()),
                };
                touched.push(slug);
                touched.extend(renamed);
                out.push((job.ticket, removed.map_err(SaveError::Store)));
            }
            let took = storing.elapsed();
            for _ in 0..out.len() {
                crate::save_stats::STORE.add(took);
            }
            crate::save_stats::BATCH.add(took);
            crate::save_stats::BATCH_SAVES_TOTAL
                .fetch_add(in_batch, std::sync::atomic::Ordering::Relaxed);
            crate::save_stats::BATCH_SAVES
                .fetch_max(in_batch, std::sync::atomic::Ordering::Relaxed);
            w.touched.extend(touched);
            w.saves += applied;
            w.saves
        };
        (out, n)
    }

    /// Holds a listing search rebuild thread before it hands its result
    /// over (`true`), or lets it go.
    #[cfg(test)]
    pub(crate) fn hold_rebuilds(&self, hold: bool) {
        let (open, turn) = &*self.rebuild_gate;
        *open.lock().unwrap_or_else(PoisonError::into_inner) = !hold;
        turn.notify_all();
    }

    /// Whether a listing search rebuild runs, and whether one waits to be
    /// swapped in.
    #[cfg(test)]
    pub(crate) fn rebuild_state(&self) -> (bool, bool) {
        let rb = self.rebuild.lock().unwrap_or_else(PoisonError::into_inner);
        (rb.running, rb.ready.is_some())
    }

    /// Makes the next rebuild thread panic.
    #[cfg(test)]
    pub(crate) fn fail_next_rebuild(&self) {
        self.rebuild_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Lets a rebuild start again now, however long ago one failed.
    #[cfg(test)]
    pub(crate) fn retry_rebuild_now(&self) {
        self.rebuild
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retry_after = None;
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
        // A post with a status of a kind with owners is refused; with none,
        // the owner it names is dropped.
        let refused = m.save(&Draft {
            kind: Kind::Post,
            date: "2026-11-20",
            ..draft("post", "sold", "42")
        });
        assert!(
            format!("{refused:?}").contains("a post is a draft or published"),
            "{refused:?}"
        );
        m.save(&Draft {
            kind: Kind::Post,
            date: "2026-11-20",
            ..draft("post", "", "42")
        })
        .expect("post");
        let e = m.find_any("post").expect("post");
        assert!(
            e.status.is_empty() && e.owner.is_empty() && !e.draft,
            "{e:?}"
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
        // The index and the changed hooks follow the swap on the schedule
        // thread: wait for each, with a time limit, instead of looking once.
        let searchable = || {
            !content
                .search_index()
                .search(&["soon".to_owned()])
                .0
                .is_empty()
        };
        let dropped = || changes.load(Ordering::SeqCst) > before.0;
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while !(searchable() && dropped()) && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(searchable(), "searchable");
        assert!(dropped(), "cached pages dropped");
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
                return Err(StoreError::invalid("refused"));
            }
            self.inner.put(entry)
        }
        fn remove(&self, slug: &str) -> Result<bool, StoreError> {
            self.inner.remove(slug)
        }
        // All or nothing, as a real store's commit.
        fn apply_all(&self, changes: &[StoreChange<'_>]) -> Option<Result<(), StoreError>> {
            if changes
                .iter()
                .any(|c| matches!(c, StoreChange::Put(e) if e.slug == self.refused))
            {
                return Some(Err(StoreError::invalid("refused")));
            }
            self.inner.apply_all(changes)
        }
    }

    /// A store that holds every write until the test opens it, refuses one
    /// slug, and counts how it was asked.
    struct Gated {
        inner: MemoryStore,
        refused: &'static str,
        /// When set, every commit after the first fails this way (the
        /// store itself, not one save's data).
        fails: Option<StoreErrorKind>,
        open: Mutex<bool>,
        opened: Condvar,
        /// Each write: 1 for a single put, the batch's size for apply_all.
        writes: Mutex<Vec<usize>>,
    }

    impl Gated {
        fn new(refused: &'static str) -> Gated {
            Gated {
                inner: MemoryStore::new(),
                refused,
                fails: None,
                open: Mutex::new(false),
                opened: Condvar::new(),
                writes: Mutex::new(Vec::new()),
            }
        }
        fn wait_open(&self, size: usize) {
            let mut open = self.open.lock().expect("gate");
            while !*open {
                open = self.opened.wait(open).expect("gate");
            }
            drop(open);
            self.writes.lock().expect("writes").push(size);
        }
        fn open(&self) {
            *self.open.lock().expect("gate") = true;
            self.opened.notify_all();
        }
        fn writes(&self) -> Vec<usize> {
            self.writes.lock().expect("writes").clone()
        }
    }

    impl Provider for Gated {
        fn name(&self) -> &str {
            "content-gated"
        }
        fn flush(&self) -> Result<(), wasp_core::ProviderError> {
            Ok(())
        }
    }

    impl ContentStore for Gated {
        fn load(&self) -> Result<Vec<Stored>, StoreError> {
            self.inner.load()
        }
        fn put(&self, entry: &Stored) -> Result<(), StoreError> {
            self.wait_open(1);
            if entry.slug == self.refused {
                return Err(StoreError::invalid("refused"));
            }
            self.inner.put(entry)
        }
        fn remove(&self, slug: &str) -> Result<bool, StoreError> {
            self.wait_open(1);
            self.inner.remove(slug)
        }
        fn apply_all(&self, changes: &[StoreChange<'_>]) -> Option<Result<(), StoreError>> {
            self.wait_open(changes.len());
            if let Some(kind) = self.fails
                && self.writes().len() > 1
            {
                return Some(Err(StoreError::new(kind, "the disk failed")));
            }
            if changes
                .iter()
                .any(|c| matches!(c, StoreChange::Put(e) if e.slug == self.refused))
            {
                return Some(Err(StoreError::invalid("refused")));
            }
            self.inner.apply_all(changes)
        }
    }

    /// Waits until `n` saves are in the lane behind the one storing.
    fn queued(content: &Content, n: usize) {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while content.lane.lock().expect("lane").waiting.len() < n {
            assert!(std::time::Instant::now() < until, "saves never queued");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn saves_that_arrive_together_are_stored_in_one_commit_and_a_refused_one_fails_alone() {
        let gated = Arc::new(Gated::new("bad"));
        let store: Arc<dyn ContentStore> = gated.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
        let slugs = ["first", "a", "b", "bad", "c", "d"];
        std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || content.save(&listing("first", "Hull 1", "x"), None));
            // The first save is storing: the gate holds it.
            queued(content, 0);
            std::thread::sleep(Duration::from_millis(30));
            assert!(!first.is_finished(), "no answer before the store has it");
            let rest: Vec<_> = slugs[1..]
                .iter()
                .map(|slug| {
                    scope.spawn(move || (*slug, content.save(&listing(slug, "Hull", "x"), None)))
                })
                .collect();
            queued(content, 5);
            gated.open();
            first.join().expect("first").expect("first saved");
            for h in rest {
                let (slug, r) = h.join().expect("save");
                if slug == "bad" {
                    assert!(matches!(r, Err(SaveError::Store(_))), "refused alone");
                    assert!(content.snapshot().find_any(slug).is_none());
                } else {
                    r.expect("the others are stored");
                    assert!(content.snapshot().find_any(slug).is_some(), "{slug} live");
                }
            }
        });
        // The first alone, the five as one commit that failed, then each
        // of the five on its own.
        assert_eq!(gated.writes(), [1, 5, 1, 1, 1, 1, 1]);
        agree(&content, store);
    }

    #[test]
    fn a_rename_saved_alone_is_one_commit() {
        let gated = Arc::new(Gated::new("none"));
        gated.open();
        let store: Arc<dyn ContentStore> = gated.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
        content
            .save(&listing("old", "Hull", "x"), None)
            .expect("old");
        content
            .save(&listing("new", "Hull", "x"), Some("old"))
            .expect("renamed");
        // The new entry and the old one's removal in one commit: a stop
        // can't leave both.
        assert_eq!(gated.writes(), [1, 2]);
        assert!(content.snapshot().find_any("old").is_none());
        assert!(content.snapshot().find_any("new").is_some());
        agree(&content, store);
    }

    #[test]
    fn a_rename_stored_alone_after_a_refused_batch_is_still_one_commit() {
        let gated = Arc::new(Gated::new("bad"));
        let store: Arc<dyn ContentStore> = gated.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
        std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || content.save(&listing("old", "Hull", "x"), None));
            queued(content, 0);
            std::thread::sleep(Duration::from_millis(30));
            let bad = scope.spawn(move || content.save(&listing("bad", "Hull", "x"), None));
            queued(content, 1);
            let new = scope.spawn(move || content.save(&listing("new", "Hull", "x"), Some("old")));
            queued(content, 2);
            gated.open();
            first.join().expect("first").expect("old saved");
            assert!(bad.join().expect("bad").is_err(), "refused alone");
            new.join().expect("new").expect("renamed");
        });
        // old; the batch (bad, new, old's removal) refused; bad alone;
        // then new with old's removal, still one commit.
        assert_eq!(gated.writes(), [1, 3, 1, 2]);
        assert!(content.snapshot().find_any("old").is_none());
        agree(&content, store);
    }

    #[test]
    fn a_status_and_owner_are_stored_with_their_save_when_a_neighbour_in_its_batch_is_refused() {
        let declared = fields("[content.kind.listing]\nowners = true\n").expect("fields");
        let kind = declared.kind("listing").expect("kind");
        let draft = |slug, body, status: &str, owner: &str| Draft {
            kind,
            slug,
            title: "Boat",
            summary: "",
            body,
            date: "",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: Publish {
                status: status.to_owned(),
                owner: owner.to_owned(),
                ..Publish::default()
            },
        };
        let gated = Arc::new(Gated::new("bad"));
        let store: Arc<dyn ContentStore> = gated.clone();
        let content = Content::new(
            Manifest::open_with(store.clone(), "", false, declared.clone()).expect("open"),
        );
        std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || content.save(&draft("first", "f", "live", "1"), None));
            queued(content, 0);
            std::thread::sleep(Duration::from_millis(30));
            let a = scope.spawn(move || content.save(&draft("a", "a review", "review", "7"), None));
            queued(content, 1);
            let bad = scope.spawn(move || content.save(&draft("bad", "x", "live", "9"), None));
            queued(content, 2);
            let b = scope.spawn(move || content.save(&draft("b", "b sold", "sold", "8"), None));
            queued(content, 3);
            gated.open();
            first.join().expect("first").expect("first saved");
            assert!(bad.join().expect("bad").is_err(), "refused alone");
            a.join().expect("a").expect("a saved");
            b.join().expect("b").expect("b saved");
        });
        // The batch (a, bad, b) refused whole; then each alone.
        assert_eq!(gated.writes(), [1, 3, 1, 1, 1]);
        let mut held: Vec<(String, String, bool, String, String)> = store
            .load()
            .expect("load")
            .into_iter()
            .map(|s| {
                (
                    s.slug,
                    s.body,
                    s.publish.draft,
                    s.publish.status,
                    s.publish.owner,
                )
            })
            .collect();
        held.sort();
        // Each save's text, draft mark, status and owner are one record.
        assert_eq!(
            held,
            [
                (
                    "a".into(),
                    "a review".into(),
                    true,
                    "review".into(),
                    "7".into()
                ),
                (
                    "b".into(),
                    "b sold".into(),
                    false,
                    "sold".into(),
                    "8".into()
                ),
                ("first".into(), "f".into(), false, "live".into(), "1".into()),
            ]
        );
        let again = Manifest::open_with(store, "", false, declared).expect("again");
        let snap = content.snapshot();
        for slug in ["a", "b", "first"] {
            let (live, stored) = (
                snap.find_any(slug).expect("live"),
                again.find_any(slug).expect("stored"),
            );
            assert_eq!(
                (&live.status, &live.owner, live.draft),
                (&stored.status, &stored.owner, stored.draft),
                "`{slug}`: live and the store"
            );
        }
    }

    #[test]
    fn the_owner_is_read_in_the_saves_turn_when_its_slug_was_freed_and_used_again() {
        let declared = fields("[content.kind.listing]\nowners = true\n").expect("fields");
        let kind = declared.kind("listing").expect("kind");
        let draft = |owner: &str, status: &str| Draft {
            kind,
            slug: "boat",
            title: "Boat",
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
        let content = Content::new(
            Manifest::open_with(store.clone(), "", false, declared.clone()).expect("open"),
        );
        content.save(&draft("ann", "live"), None).expect("ann's");
        // Bob's editor opened Ann's entry: the save is checked and prepared
        // against that copy, then waits for its turn.
        let staged = content
            .snapshot()
            .stage(&draft("bob", ""), false)
            .expect("staged");
        let turn = |staged| {
            let job = Job {
                ticket: u64::MAX,
                staged,
                replaces: Some("boat".to_owned()),
                asked: std::time::Instant::now(),
            };
            let (results, n) = content.store_batch(vec![job]);
            content.publish_through(Some(n));
            results.into_iter().for_each(|(_, r)| r.expect("stored"));
        };
        // Meanwhile the entry is deleted and Cay makes one with its slug.
        content.remove("boat").expect("removed");
        content.save(&draft("cay", "sold"), None).expect("cay's");
        turn(staged);
        // Bob's save took the entry as it was at its turn: Cay's, sold.
        let e = content.snapshot().find_any("boat").expect("boat");
        assert_eq!(
            (e.owner.as_str(), e.status.as_str(), e.draft),
            ("cay", "sold", false)
        );
        // Deleted and not made again: Bob's save makes a new entry, his and
        // a draft, whatever the copy he opened said.
        let staged = content
            .snapshot()
            .stage(&draft("bob", ""), false)
            .expect("staged");
        content.remove("boat").expect("removed");
        turn(staged);
        let e = content.snapshot().find_any("boat").expect("boat");
        assert_eq!(
            (e.owner.as_str(), e.status.as_str(), e.draft),
            ("bob", "draft", true)
        );
        // What is live is what is stored.
        let again = Manifest::open_with(store, "", false, declared).expect("again");
        let s = again.find_any("boat").expect("stored");
        assert_eq!((s.owner.as_str(), s.status.as_str()), ("bob", "draft"));
    }

    #[test]
    fn saves_in_one_commit_keep_their_order_and_a_slug_twice_goes_in_two() {
        let gated = Arc::new(Gated::new("none"));
        let store: Arc<dyn ContentStore> = gated.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
        std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || content.save(&listing("first", "Hull", "x"), None));
            queued(content, 0);
            std::thread::sleep(Duration::from_millis(30));
            let mut hs = Vec::new();
            for (i, (slug, title)) in [("x", "Hull one"), ("y", "Hull y"), ("x", "Hull two")]
                .into_iter()
                .enumerate()
            {
                let replaces = if slug == "x" && i > 0 {
                    Some("x")
                } else {
                    None
                };
                hs.push(scope.spawn(move || content.save(&listing(slug, title, "x"), replaces)));
                queued(content, i + 1);
            }
            gated.open();
            first.join().expect("first").expect("first saved");
            for h in hs {
                h.join().expect("save").expect("saved");
            }
        });
        // x and y together; the second x after them.
        assert_eq!(gated.writes(), [1, 2, 1]);
        let x = content.snapshot().find_any("x").expect("x");
        assert_eq!(x.title, "Hull two", "the later save wins");
        agree(&content, store);
    }

    #[test]
    fn a_batch_stops_at_its_count_and_its_bytes() {
        let manifest = Manifest::new();
        let job = |ticket: u64, slug: &str, body: &str| Job {
            ticket,
            staged: manifest
                .stage(&listing(slug, "Hull", body), false)
                .expect("stage"),
            replaces: None,
            asked: std::time::Instant::now(),
        };
        let mut lane = Lane::default();
        for t in 0..70 {
            lane.join(job(t, &format!("s{t}"), "x")).expect("joined");
        }
        assert_eq!(lane.take().len(), BATCH_SAVES);
        assert_eq!(lane.take().len(), 70 - BATCH_SAVES);
        let big = "b".repeat(BATCH_BYTES / 2 - 1000);
        for t in 0..5 {
            lane.join(job(t, &format!("big{t}"), &big)).expect("joined");
        }
        assert_eq!(lane.take().len(), 2);
        assert_eq!(lane.take().len(), 2);
        assert_eq!(lane.take().len(), 1);
        let huge = "h".repeat(BATCH_BYTES + 1);
        lane.join(job(9, "huge", &huge)).expect("joined");
        lane.join(job(10, "small", "x")).expect("joined");
        assert_eq!(lane.take().len(), 1, "a save over the limit goes alone");
        assert_eq!(lane.take().len(), 1);
        assert_eq!(lane.bytes, 0, "every byte taken out again");
    }

    #[test]
    fn a_full_lane_turns_a_save_away_as_busy() {
        let manifest = Manifest::new();
        let job = |ticket: u64, slug: &str, body: &str| Job {
            ticket,
            staged: manifest
                .stage(&listing(slug, "Hull", body), false)
                .expect("stage"),
            replaces: None,
            asked: std::time::Instant::now(),
        };
        let busy = |r: Result<(), SaveError>| matches!(r, Err(SaveError::Store(e)) if e.kind() == StoreErrorKind::Unavailable);
        let mut lane = Lane::default();
        for t in 0..LANE_SAVES {
            lane.join(job(t as u64, &format!("s{t}"), "x"))
                .expect("room");
        }
        assert!(
            busy(lane.join(job(9999, "one-more", "x"))),
            "past the count"
        );
        lane.take();
        lane.join(job(9999, "one-more", "x")).expect("room again");
        let mut lane = Lane::default();
        let half = "b".repeat(LANE_BYTES / 2 + 1);
        lane.join(job(1, "big-1", &half)).expect("room");
        assert!(busy(lane.join(job(2, "big-2", &half))), "past the bytes");
        let mut lane = Lane::default();
        let huge = "h".repeat(LANE_BYTES + 1);
        lane.join(job(3, "huge", &huge))
            .expect("a lone save always gets in");
    }

    #[test]
    fn a_store_that_fails_a_batch_fails_every_save_in_it_at_once() {
        let mut gated = Gated::new("none");
        gated.fails = Some(StoreErrorKind::Unavailable);
        let gated = Arc::new(gated);
        let store: Arc<dyn ContentStore> = gated.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"));
        let slugs = ["a", "b", "c", "d", "e"];
        std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || content.save(&listing("first", "Hull 1", "x"), None));
            queued(content, 0);
            std::thread::sleep(Duration::from_millis(30));
            let rest: Vec<_> = slugs
                .iter()
                .map(|slug| {
                    scope.spawn(move || (*slug, content.save(&listing(slug, "Hull", "x"), None)))
                })
                .collect();
            queued(content, 5);
            gated.open();
            first
                .join()
                .expect("first")
                .expect("the first commit, before the disk failed");
            for h in rest {
                let (slug, r) = h.join().expect("save");
                assert!(
                    matches!(&r, Err(SaveError::Store(e)) if e.kind() == StoreErrorKind::Unavailable),
                    "{slug}: {r:?}"
                );
                assert!(
                    content.snapshot().find_any(slug).is_none(),
                    "{slug} not live"
                );
            }
        });
        // The batch's commit failed: no save was tried again alone.
        assert_eq!(gated.writes(), [1, 5]);
        agree(&content, store);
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

    /// A store that counts its commits, each taking `pause`.
    struct Counting {
        inner: MemoryStore,
        commits: Arc<std::sync::atomic::AtomicUsize>,
        pause: Duration,
    }

    impl Provider for Counting {
        fn name(&self) -> &str {
            "content-counting"
        }
        fn flush(&self) -> Result<(), wasp_core::ProviderError> {
            Ok(())
        }
    }

    impl ContentStore for Counting {
        fn load(&self) -> Result<Vec<Stored>, StoreError> {
            self.inner.load()
        }
        fn put(&self, entry: &Stored) -> Result<(), StoreError> {
            std::thread::sleep(self.pause);
            self.inner.put(entry)?;
            self.commits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn remove(&self, slug: &str) -> Result<bool, StoreError> {
            self.inner.remove(slug)
        }
        fn apply_all(&self, changes: &[StoreChange<'_>]) -> Option<Result<(), StoreError>> {
            std::thread::sleep(self.pause);
            let done = self.inner.apply_all(changes);
            if matches!(done, Some(Ok(()))) {
                self.commits
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            done
        }
    }

    fn counting(pause: Duration) -> (Arc<dyn ContentStore>, Arc<std::sync::atomic::AtomicUsize>) {
        let commits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = Arc::new(Counting {
            inner: MemoryStore::new(),
            commits: commits.clone(),
            pause,
        });
        (store, commits)
    }

    fn until(what: &str, done: impl Fn() -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn the_next_batch_commits_while_one_goes_live_and_none_answers_before_it_is_live() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (store, commits) = counting(Duration::ZERO);
        let first_publish = Arc::new(AtomicBool::new(true));
        let overlapped = Arc::new(AtomicBool::new(false));
        let (c, f, o) = (commits.clone(), first_publish.clone(), overlapped.clone());
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"))
            .on_publish(move |_, _| {
                // The first publish waits for a second commit: one only
                // comes while this publish runs if the lead was handed on.
                if f.swap(false, Ordering::SeqCst) {
                    let end = std::time::Instant::now() + Duration::from_secs(10);
                    while c.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    o.store(c.load(Ordering::SeqCst) >= 2, Ordering::SeqCst);
                }
            });
        std::thread::scope(|scope| {
            let content = &content;
            let first =
                scope.spawn(move || content.save(&listing("boat", "Hull first", "x"), None));
            until("the first commit", || commits.load(Ordering::SeqCst) >= 1);
            std::thread::sleep(Duration::from_millis(30));
            assert!(
                !first.is_finished(),
                "stored, but no answer before it is live"
            );
            // The same entry again: it commits while the first goes live,
            // and lands after it.
            let second = scope
                .spawn(move || content.save(&listing("boat", "Hull second", "y"), Some("boat")));
            first.join().expect("first").expect("first saved");
            second.join().expect("second").expect("second saved");
        });
        assert!(
            overlapped.load(Ordering::SeqCst),
            "the second commit waited for the first publish"
        );
        assert_eq!(
            content.snapshot().find("boat").map(|e| e.title.clone()),
            Some("Hull second".to_owned()),
            "the later save of an entry is the one live"
        );
        agree(&content, store);
    }

    #[test]
    fn a_publish_that_panics_after_the_lead_is_handed_on_leaves_no_save_waiting() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (store, commits) = counting(Duration::ZERO);
        let trip = Arc::new(AtomicBool::new(true));
        let (c, t) = (commits.clone(), trip.clone());
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"))
            .on_publish(move |_, _| {
                if t.swap(false, Ordering::SeqCst) {
                    // Let a second save commit, then fail part way.
                    let end = std::time::Instant::now() + Duration::from_secs(10);
                    while c.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    panic!("the first publish fails part way");
                }
            });
        std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    content.save(&listing("first", "Hull first", "x"), None)
                }))
            });
            until("the first commit", || commits.load(Ordering::SeqCst) >= 1);
            let second =
                scope.spawn(move || content.save(&listing("second", "Hull second", "y"), None));
            assert!(
                first.join().expect("first").is_err(),
                "its publish panicked"
            );
            second
                .join()
                .expect("second")
                .expect("second saved and live");
        });
        let live = content.snapshot();
        assert!(live.find("first").is_some() && live.find("second").is_some());
        agree(&content, store);
    }

    /// Saves per second from 1, 2, 4 and 16 threads when a commit and a
    /// publish each take 5 ms. A measurement, run by hand:
    /// `cargo test -p wasp --lib saves_from_a_few_threads -- --ignored --nocapture`.
    #[test]
    #[ignore = "a timing table, run by hand"]
    fn saves_from_a_few_threads() {
        for threads in [1usize, 2, 4, 16] {
            let (store, _) = counting(Duration::from_millis(5));
            let content = Content::new(Manifest::open(store, "", false).expect("open"))
                .on_publish(|_, _| std::thread::sleep(Duration::from_millis(5)));
            let content = &content;
            let t = std::time::Instant::now();
            std::thread::scope(|s| {
                for n in 0..threads {
                    s.spawn(move || {
                        for i in 0..60 {
                            let slug = format!("s{n}-{i}");
                            content
                                .save(&listing(&slug, "Hull", "x"), None)
                                .expect("saved");
                        }
                    });
                }
            });
            let e = t.elapsed();
            println!(
                "threads={threads} {:.1} ms a save (each thread), {:.0} saves/s",
                e.as_secs_f64() * 1000.0 / 60.0,
                (threads * 60) as f64 / e.as_secs_f64()
            );
        }
    }

    #[test]
    fn no_save_in_a_batch_answers_before_the_batch_is_live() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let gated = Arc::new(Gated::new("none"));
        let store: Arc<dyn ContentStore> = gated.clone();
        let go = Arc::new(AtomicBool::new(false));
        let g = go.clone();
        let content = Content::new(Manifest::open(store.clone(), "", false).expect("open"))
            .on_publish(move |next, _| {
                if next.find_any("a").is_some() {
                    until("the test lets it go live", || g.load(Ordering::SeqCst));
                }
            });
        let early = std::thread::scope(|scope| {
            let content = &content;
            let first = scope.spawn(move || content.save(&listing("first", "Hull", "x"), None));
            until("the first save leads", || {
                content.lane.lock().expect("lane").leading
            });
            let rest: Vec<_> = ["a", "b", "c"]
                .into_iter()
                .map(|slug| scope.spawn(move || content.save(&listing(slug, "Hull", "x"), None)))
                .collect();
            queued(content, 3);
            gated.open();
            until("the batch's commit", || gated.writes().len() >= 2);
            std::thread::sleep(Duration::from_millis(100));
            let early = rest.iter().filter(|h| h.is_finished()).count();
            // Let go before anything can fail, so no thread is left stuck.
            go.store(true, Ordering::SeqCst);
            first.join().expect("first").expect("first saved");
            for h in rest {
                h.join().expect("save").expect("saved");
            }
            early
        });
        assert_eq!(gated.writes(), [1, 3], "a, b and c in one commit");
        assert_eq!(early, 0, "answered before it was live");
        agree(&content, store);
    }

    #[test]
    fn no_answer_is_left_in_the_lane_once_every_save_returned() {
        let (store, _) = counting(Duration::ZERO);
        let content = Content::new(Manifest::open(store, "", false).expect("open"));
        std::thread::scope(|scope| {
            let content = &content;
            for n in 0..16 {
                scope.spawn(move || {
                    for i in 0..200 {
                        let slug = format!("s{n}-{i}");
                        content
                            .save(&listing(&slug, "Hull", "x"), None)
                            .expect("saved");
                    }
                });
            }
        });
        let left = content.lane.lock().expect("lane").done.len();
        assert_eq!(left, 0, "answers left behind after 3,200 saves");
    }

    /// A removal that another publish took live is answered only once the
    /// cached pages were dropped.
    #[test]
    fn a_removal_is_answered_only_after_the_cached_pages_are_dropped() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        let (hold, hold_built) = (
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        let dropped = Arc::new(AtomicUsize::new(0));
        let (h, d, hb) = (hold.clone(), dropped.clone(), hold_built.clone());
        let wait = |f: &AtomicBool| {
            let t = std::time::Instant::now();
            while f.load(SeqCst) && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let content = Arc::new(
            Content::new(Manifest::sample())
                .on_publish(move |_, _| wait(&hb))
                .on_change(move || {
                    wait(&h);
                    d.fetch_add(1, SeqCst);
                }),
        );
        let slugs: Vec<String> = content
            .snapshot()
            .all()
            .iter()
            .map(|e| e.slug.clone())
            .collect();
        let answered = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = slugs
            .into_iter()
            .take(3)
            .map(|slug| {
                let (c, a) = (content.clone(), answered.clone());
                std::thread::spawn(move || {
                    c.remove(&slug).expect("removed");
                    a.fetch_add(1, SeqCst);
                })
            })
            .collect();
        // One publishes, held; the other two are stored and wait for it.
        std::thread::sleep(Duration::from_millis(300));
        hold_built.store(false, SeqCst);
        std::thread::sleep(Duration::from_millis(500));
        let early = (answered.load(SeqCst), dropped.load(SeqCst));
        hold.store(false, SeqCst);
        threads.into_iter().for_each(|t| t.join().expect("thread"));
        assert_eq!(early, (0, 0), "(answered, times the pages were dropped)");
    }

    /// Every view a reader takes has its entries and its index from one
    /// publish.
    #[test]
    fn a_view_never_mixes_two_publishes() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let content = Content::new(Manifest::new());
        let stop = AtomicBool::new(false);
        std::thread::scope(|sc| {
            for _ in 0..3 {
                sc.spawn(|| {
                    while !stop.load(SeqCst) {
                        let view = content.live.read().expect("live").clone();
                        let found = !view.index.search(&["zebra".to_owned()]).0.is_empty();
                        assert_eq!(view.manifest.find("z").is_some(), found, "one publish");
                    }
                });
            }
            for _ in 0..400 {
                let d = Draft {
                    kind: Kind::Page,
                    slug: "z",
                    title: "Zebra",
                    summary: "",
                    body: "zebra",
                    date: "",
                    meta: Meta::default(),
                    fields: Vec::new(),
                    publish: Publish::default(),
                };
                content.save(&d, None).expect("save");
                content.remove("z").expect("remove");
            }
            stop.store(true, SeqCst);
        });
    }
}
