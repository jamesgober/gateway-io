//! The site: web-net on the gateway, content from the content store, pages
//! and error pages rendered by the theme, behind the process's gates: the
//! gatekeeper (`auth.store = "gatekeeper"`, in memory) or nex-db
//! (`auth.store = "nex"`, durable; the `site_nex` module, feature `store-nex`).
//!
//! | Path | Rule | Template | What |
//! |---|---|---|---|
//! | `/` | public | `home` | the post listing, newest first |
//! | `/posts/:slug` | public | `post` | a post; 404 (themed) when there is none |
//! | `/about` | public | `page` | the `about` page from the manifest |
//! | `/account` | `account.read` | `account` | who is signed in, and the sign-out button; guests are sent to `/sign-in` (303) |
//! | `/sign-in` | public | `sign-in` | the sign-in form (`GET`); signs in (`POST`) |
//! | `/sign-out` | signed in | none | signs out (`POST`, a session-bound token), 303 to `/` |
//! | `/health` | none | none | liveness, answered before the gate |
//! | `/ready` | none | none | 503 while a store cannot serve |
//! | `/theme/...` | none | none | the theme's static files (the stylesheet) |
//!
//! Every form carries its CSRF token in the hidden `csrf_token` field.
//!
//! Configuration (`[site]`): `name`, `base` (the folder the site lives under,
//! for example `/blog`), `hosts` (none means a development site answering
//! localhost), `assets` (a folder served under `/static`), `theme` (the theme
//! folder, default `themes/default`), `theme_poll` (how often the watcher
//! looks for changes, default `1s`; `0s` turns it off).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use wasp_core::suite::config::Config;
use web_net::{Assets, CachePolicy, Context, Hook, Route, Routes, get};

use crate::content::{Content, Entry, Kind};
use crate::theme::{
    ADMIN_CSS, AdminSource, Editor, Form, Head, Page, Paging, SearchView, Security, SiteEngine,
    SiteInfo,
};

#[cfg(feature = "gatekeeper")]
pub use gatekeeper_site::{SiteApp, SiteCx, SiteRoute, build};

/// The key a client address is counted by: an IPv4 address itself (an
/// IPv4 address mapped into IPv6 too), an IPv6 address by its /64.
pub(crate) fn address_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(_) => ip,
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                u128::from(v6) & !u128::from(u64::MAX),
            )),
        },
    }
}

/// `s` as a query value: everything but unreserved characters and `/`
/// percent-encoded.
pub(crate) fn query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Where the site lives and what it serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteSettings {
    /// The site's name.
    pub name: String,
    /// The folder the site is installed under (`/blog`), or empty.
    pub base: String,
    /// The site's hosts, canonical first; empty for a development site.
    pub hosts: Vec<String>,
    /// Answer any host (a host profile with wildcards: the host router has
    /// already picked the profile).
    pub any_host: bool,
    /// A folder served under `/static`.
    pub assets: Option<PathBuf>,
    /// The theme folder.
    pub theme: PathBuf,
    /// How often the theme watcher looks for changes; zero turns it off.
    pub theme_poll: Duration,
    /// Posts on each page of the home listing (`site.per_page`, 1 to 100,
    /// default 10).
    pub per_page: usize,
    /// Listing searches each address may make a minute
    /// (`site.listing_searches_per_minute`, 10 to 100,000, default 120).
    pub listing_per_minute: u32,
    /// The connection workers the gateway runs (`gateway.workers`), which
    /// listing searches may take at most half of.
    pub workers: u16,
    /// The largest picture an editor adds to an entry, in bytes
    /// (`site.picture_max_kb`, 0 to 16,384, default 4,096); 0 turns pictures
    /// off (G-155).
    pub picture_max_bytes: u64,
    /// All the site's pictures together, in bytes
    /// (`site.picture_quota_mb`, 1 to 1,048,576, default 1,024).
    pub picture_quota_bytes: u64,
    /// Send sign-in pages asked for over plain http to https: on behind an
    /// application server (`PORT` set), unless `site.development`.
    pub https_sign_in: bool,
    /// Where the admin pages' theme comes from (`[admin] theme`).
    pub admin_theme: AdminSource,
    /// The API (`[api]`, or a host profile's `[host.<name>.api]`).
    pub api: crate::api::ApiSettings,
    /// The echo WebSocket route's path (`site.ws_echo`, feature `ws-echo`).
    pub ws_echo: Option<String>,
    /// The messenger's socket path (`chat.path`), when the messenger is on.
    pub chat: Option<String>,
    /// Anyone may make an account at `/register` (`[host.<name>] register`).
    pub register: bool,
    /// A contact form at `/contact` (`[host.<name>] contact`).
    pub contact: bool,
    /// The forms the site declares (`[form.<name>]`, or a host profile's
    /// `[host.<name>.form.<name>]`).
    pub forms: Arc<crate::forms::Forms>,
    /// How sign-up is held back (`[host.<name>] register_*`).
    pub signup: SignupRules,
    /// The public room the site keeps (`[host.<name>.chat] lobby`).
    pub lobby: Option<String>,
    /// How the site sends mail (`[mail]`): password reset links.
    pub mail: Option<Mail>,
    /// Only signed-in people see the site (`site.private`, or a host
    /// profile's `[host.<name>] private`): every content page, search and
    /// picture asks a guest to sign in, nothing is kept in the guest cache,
    /// there is no feed or sitemap, and every page tells search engines to
    /// stay out.
    pub private: bool,
    /// What the structured data in each page's head says beyond the site's
    /// name and address (`site.logo`, `site.same_as`, `site.faq_pages`, or a
    /// host profile's own).
    pub schema: crate::site_schema::SchemaSettings,
}

/// How a new account from `/register` waits before it may post
/// (`[host.<name>] register_verify`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verify {
    /// It may post at once.
    #[default]
    None,
    /// It waits until it follows a link mailed to its address.
    Email,
    /// It waits until an administrator approves it.
    Admin,
}

impl Verify {
    /// Its name in the configuration and on the pages.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Verify::None => "none",
            Verify::Email => "email",
            Verify::Admin => "admin",
        }
    }
}

/// What holds open sign-up back (`[host.<name>] register_verify`,
/// `register_per_address`, `register_per_hour`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignupRules {
    /// How a new account waits before it may post.
    pub verify: Verify,
    /// Sign-ups from one client address an hour; an IPv6 address counts
    /// by its /64.
    pub per_address: u32,
    /// Sign-ups for the whole site an hour: past it, everyone waits.
    pub per_hour: u32,
}

impl Default for SignupRules {
    fn default() -> SignupRules {
        SignupRules {
            verify: Verify::None,
            per_address: 5,
            per_hour: 60,
        }
    }
}

/// Mail out (`[mail]`): handed to the server's own `sendmail`, which
/// delivers it. `from` is the sender people see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    /// The `sendmail` program (`mail.sendmail`, default `/usr/sbin/sendmail`).
    pub sendmail: PathBuf,
    /// The From line (`mail.from`), like `wchat <no-reply@example.com>`.
    pub from: String,
    /// The maildir bounces come back to (`mail.bounces`; by default
    /// `~/mail` when it is one, as on cPanel; empty turns it off), read for
    /// the admin status page.
    pub bounces: Option<PathBuf>,
    /// Password reset mails an hour for browsers that haven't signed in to
    /// the account before, past each email's first (`mail.reset_per_hour`).
    pub reset_per_hour: usize,
    /// Their reset mails an hour in all, each email's first included
    /// (`mail.reset_most_per_hour`).
    pub reset_most_per_hour: usize,
    /// Password reset mails an hour for browsers that have, apart from
    /// `reset_per_hour` (`mail.reset_known_per_hour`).
    pub reset_known_per_hour: usize,
}

/// Password reset mails an hour for browsers that haven't signed in to the
/// account before, unless `mail.reset_per_hour` says otherwise.
pub const RESET_PER_HOUR: u64 = 60;

/// Password reset mails an hour for browsers that have, apart from the
/// others, unless `mail.reset_known_per_hour` says otherwise.
pub const RESET_KNOWN_PER_HOUR: u64 = 20;

/// The most both reset budgets together may take of `mail.per_hour`, in
/// percent, so sign-ups and other mail have room.
const RESET_MOST: u64 = 60;

/// `mail.reset_most_per_hour` is this many times `mail.reset_per_hour`
/// unless set, and kept within [`RESET_MOST`] percent of `mail.per_hour`.
const RESET_CEILING: u64 = 4;

/// `mail.reset_per_hour`, `mail.reset_most_per_hour` and
/// `mail.reset_known_per_hour`, each 1 to 1000000. With `mail.per_hour`
/// (the host's limit) set, the first and the last together, and the second
/// and the last together, may take at most [`RESET_MOST`] percent of it.
fn reset_budget(config: &Config) -> Result<(usize, usize, usize), String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let others: u64 = config
        .get_or("mail.reset_per_hour", RESET_PER_HOUR)
        .map_err(e)?;
    let known: u64 = config
        .get_or("mail.reset_known_per_hour", RESET_KNOWN_PER_HOUR)
        .map_err(e)?;
    for (key, n) in [
        ("mail.reset_per_hour", others),
        ("mail.reset_known_per_hour", known),
    ] {
        if !(1..=1_000_000).contains(&n) {
            return Err(format!("{key} is 1 to 1000000, not {n}"));
        }
    }
    let per_hour = config.get::<u64>("mail.per_hour").map_err(e)?;
    let room = per_hour.map(|p| p.saturating_mul(RESET_MOST) / 100);
    if let (Some(per_hour), Some(room)) = (per_hour, room)
        && others.saturating_add(known) > room
    {
        return Err(format!(
            "mail.reset_per_hour ({others}) and mail.reset_known_per_hour ({known}) together are at most {room}, {RESET_MOST}% of mail.per_hour ({per_hour}), so sign-ups and other mail have room"
        ));
    }
    let ceiling = match config.get::<u64>("mail.reset_most_per_hour").map_err(e)? {
        Some(n) => {
            if !(others..=1_000_000).contains(&n) {
                return Err(format!(
                    "mail.reset_most_per_hour is mail.reset_per_hour ({others}) to 1000000, not {n}"
                ));
            }
            if let (Some(per_hour), Some(room)) = (per_hour, room)
                && n.saturating_add(known) > room
            {
                return Err(format!(
                    "mail.reset_most_per_hour ({n}) and mail.reset_known_per_hour ({known}) together are at most {room}, {RESET_MOST}% of mail.per_hour ({per_hour})"
                ));
            }
            n
        }
        None => {
            let four = others.saturating_mul(RESET_CEILING).min(1_000_000);
            room.map_or(four, |r| four.min(r.saturating_sub(known)).max(others))
        }
    };
    let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    Ok((size(others), size(ceiling), size(known)))
}

/// `[mail]`, when `mail.from` is set.
fn mail(config: &Config) -> Result<Option<Mail>, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let Some(from) = config.get::<String>("mail.from").map_err(e)? else {
        return Ok(None);
    };
    let from = from.trim().to_owned();
    if from.is_empty() || !from.contains('@') || from.chars().any(char::is_control) {
        return Err(format!(
            "mail.from must be an address like `Name <me@example.com>`, not `{from}`"
        ));
    }
    let sendmail: PathBuf = config
        .get_or("mail.sendmail", PathBuf::from("/usr/sbin/sendmail"))
        .map_err(e)?;
    let bounces = match config.get::<String>("mail.bounces").map_err(e)? {
        Some(p) if p.trim().is_empty() => None,
        Some(p) => Some(PathBuf::from(p.trim())),
        None => std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("mail"))
            .filter(|d| d.join("new").is_dir()),
    };
    let (reset_per_hour, reset_most_per_hour, reset_known_per_hour) = reset_budget(config)?;
    Ok(Some(Mail {
        sendmail,
        from,
        bounces,
        reset_per_hour,
        reset_most_per_hour,
        reset_known_per_hour,
    }))
}

/// Posts on each page of the home listing unless `site.per_page` says
/// otherwise (G-152).
pub const PER_PAGE: usize = 10;

/// The most `site.per_page` may be: a page stays small to render and send.
pub const MAX_PER_PAGE: usize = 100;

/// The largest picture an editor adds to an entry unless
/// `site.picture_max_kb` says otherwise (G-155): 4,096 KB.
pub const PICTURE_KB: u64 = 4096;

/// The most `site.picture_max_kb` may be: 16,384 KB.
pub const MAX_PICTURE_KB: u64 = 16_384;

/// All of a site's pictures together unless `site.picture_quota_mb` says
/// otherwise: 1,024 MB.
pub const PICTURE_QUOTA_MB: u64 = 1024;

/// The most `site.picture_quota_mb` may be: 1,048,576 MB (1 TB).
pub const MAX_PICTURE_QUOTA_MB: u64 = 1_048_576;

impl Default for SiteSettings {
    fn default() -> SiteSettings {
        SiteSettings {
            name: "WASP".to_owned(),
            base: String::new(),
            hosts: Vec::new(),
            any_host: false,
            assets: None,
            theme: PathBuf::from("themes/default"),
            theme_poll: Duration::from_secs(1),
            per_page: PER_PAGE,
            listing_per_minute: crate::site_listings::PER_MINUTE,
            workers: gateway_io::Settings::default().workers,
            picture_max_bytes: PICTURE_KB * 1024,
            picture_quota_bytes: PICTURE_QUOTA_MB * 1024 * 1024,
            https_sign_in: false,
            admin_theme: AdminSource::Builtin,
            api: crate::api::ApiSettings::default(),
            ws_echo: None,
            chat: None,
            register: false,
            contact: false,
            forms: Arc::default(),
            signup: SignupRules::default(),
            lobby: None,
            mail: None,
            private: false,
            schema: crate::site_schema::SchemaSettings::default(),
        }
    }
}

/// `[admin] theme`: `builtin` (the default), or a folder, which is allowed
/// only with `[admin] custom_theme = true` (an install can keep its admin
/// pages to the one built in).
fn admin_source(config: &Config) -> Result<AdminSource, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let theme: String = config
        .get_or("admin.theme", "builtin".to_owned())
        .map_err(e)?;
    let custom: bool = config.get_or("admin.custom_theme", false).map_err(e)?;
    if theme == "builtin" {
        return Ok(AdminSource::Builtin);
    }
    if !custom {
        return Err(format!(
            "admin.theme names the folder `{theme}`, but custom admin themes are off: set admin.custom_theme = true to allow one, or remove admin.theme"
        ));
    }
    Ok(AdminSource::Folder(PathBuf::from(theme)))
}

/// `site.ws_echo`: a path for the echo WebSocket route, with the `ws-echo`
/// feature and nex-db accounts only.
fn ws_echo(config: &Config) -> Result<Option<String>, String> {
    let e = |e: wasp_core::suite::Error| e.to_string();
    let Some(path) = config.get::<String>("site.ws_echo").map_err(e)? else {
        return Ok(None);
    };
    if !cfg!(feature = "ws-echo") {
        return Err(
            "site.ws_echo needs a build with the `ws-echo` feature: it is for tests and trials"
                .to_owned(),
        );
    }
    if !nex_accounts(config) {
        return Err("site.ws_echo needs nex-db accounts (auth.store = \"nex\")".to_owned());
    }
    crate::api::checked_path(&path, "site.ws_echo").map(Some)
}

/// Whether the site's accounts are nex-db's (`auth.store = "nex"`).
fn nex_accounts(config: &Config) -> bool {
    config
        .get_or("auth.store", crate::DEFAULT_AUTH_STORE.to_owned())
        .is_ok_and(|s| s == "nex")
}

impl SiteSettings {
    /// Reads `[site]`; every key is optional.
    pub fn from_config(config: &Config) -> Result<SiteSettings, String> {
        let d = SiteSettings::default();
        let e = |e: wasp_core::suite::Error| e.to_string();
        Ok(SiteSettings {
            name: config.get_or("site.name", d.name).map_err(e)?,
            base: {
                let base: String = config.get_or("site.base", d.base).map_err(e)?;
                let ok = base.is_empty()
                    || (base.starts_with('/')
                        && !base.ends_with('/')
                        && base[1..].split('/').all(|seg| {
                            !seg.is_empty()
                                && seg != "."
                                && seg != ".."
                                && seg
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                        }));
                if !ok {
                    return Err(format!(
                        "site.base must be empty or like `/blog` (a leading `/`, no trailing `/`), not `{base}`"
                    ));
                }
                base
            },
            hosts: config.get_or("site.hosts", d.hosts).map_err(e)?,
            any_host: false,
            assets: config.get("site.assets").map_err(e)?,
            theme: config.get_or("site.theme", d.theme).map_err(e)?,
            theme_poll: config.get_or("site.theme_poll", d.theme_poll).map_err(e)?,
            per_page: {
                let n: i64 = config
                    .get_or("site.per_page", d.per_page as i64)
                    .map_err(e)?;
                match usize::try_from(n) {
                    Ok(n @ 1..=MAX_PER_PAGE) => n,
                    _ => {
                        return Err(format!(
                            "site.per_page must be 1 to {MAX_PER_PAGE}, not {n}"
                        ));
                    }
                }
            },
            // The gateway reads and checks these settings itself.
            workers: gateway_io::Settings::from_config(config).map_or(d.workers, |g| g.workers),
            listing_per_minute: {
                use crate::site_listings::{PER_MINUTE_LEAST, PER_MINUTE_MOST};
                let n: i64 = config
                    .get_or(
                        "site.listing_searches_per_minute",
                        i64::from(d.listing_per_minute),
                    )
                    .map_err(e)?;
                match u32::try_from(n) {
                    Ok(n @ PER_MINUTE_LEAST..=PER_MINUTE_MOST) => n,
                    _ => {
                        return Err(format!(
                            "site.listing_searches_per_minute must be {PER_MINUTE_LEAST} to {PER_MINUTE_MOST}, not {n}"
                        ));
                    }
                }
            },
            picture_max_bytes: {
                let kb: i64 = config
                    .get_or("site.picture_max_kb", PICTURE_KB as i64)
                    .map_err(e)?;
                match u64::try_from(kb) {
                    Ok(kb @ 0..=MAX_PICTURE_KB) => kb * 1024,
                    _ => {
                        return Err(format!(
                            "site.picture_max_kb must be 0 to {MAX_PICTURE_KB}, not {kb}"
                        ));
                    }
                }
            },
            picture_quota_bytes: {
                let mb: i64 = config
                    .get_or("site.picture_quota_mb", PICTURE_QUOTA_MB as i64)
                    .map_err(e)?;
                match u64::try_from(mb) {
                    Ok(mb @ 1..=MAX_PICTURE_QUOTA_MB) => mb * 1024 * 1024,
                    _ => {
                        return Err(format!(
                            "site.picture_quota_mb must be 1 to {MAX_PICTURE_QUOTA_MB}, not {mb}"
                        ));
                    }
                }
            },
            https_sign_in: gateway_io::settings::behind_front_end()
                && !config.get_or("site.development", false).map_err(e)?,
            admin_theme: admin_source(config)?,
            api: crate::api::ApiSettings::from_config(config, !nex_accounts(config))?,
            ws_echo: ws_echo(config)?,
            chat: None,
            register: false,
            contact: false,
            forms: Arc::new(crate::forms::Forms::from_config(config, "form")?),
            signup: SignupRules::default(),
            lobby: None,
            mail: mail(config)?,
            private: config.get_or("site.private", false).map_err(e)?,
            schema: crate::site_schema::SchemaSettings::from_config(
                config,
                "site",
                &crate::site_schema::SchemaSettings::default(),
            )?,
        })
    }
}

/// What every page of the site shares: the site's values and the content.
#[derive(Clone)]
pub(crate) struct Pages {
    site: Arc<SiteInfo>,
    /// `site` as pages show it now: the stylesheet and icon at the
    /// addresses that name their current bytes (`site_assets`).
    shown: Arc<std::sync::RwLock<Arc<SiteInfo>>>,
    /// The theme's fingerprinted files.
    assets: Arc<crate::site_assets::AssetVersions>,
    /// What the structured data says (`site_schema`).
    schema: Arc<crate::site_schema::SchemaSettings>,
    /// `https://<first host>`, or empty on a development site: what makes a
    /// canonical address or a sharing image absolute.
    origin: String,
    pub(crate) content: Arc<Content>,
    /// Whether the site has a messenger, so its admin pages link to the
    /// reports.
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) chat: bool,
    /// The site has a contact form (a link to its messages).
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) contact: bool,
    /// The site declares forms (a link to their submissions).
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) forms: bool,
    /// The site mails people about chat messages they missed: the account
    /// page has the switch.
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) chat_mail: bool,
    /// Searches per client address (G-148).
    searches: Arc<crate::site_search::Limiter>,
    /// The listing searches' limits and lanes.
    listing_searches: Arc<crate::site_listings::Searching>,
    /// The feed, sitemap and robots file, made again with each change
    /// (G-150).
    feeds: Arc<crate::site_feeds::Feeds>,
    /// Posts on each page of the home listing (G-152).
    per_page: usize,
    /// The largest picture the editor takes, in bytes; 0 when the site
    /// keeps none (G-155).
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) picture_bytes: u64,
    /// Only signed-in people see the site (`site.private`).
    pub(crate) private: bool,
}

impl Pages {
    pub(crate) fn new(settings: &SiteSettings, content: Content) -> Pages {
        let base = settings.base.trim_end_matches('/');
        let origin = settings
            .hosts
            .first()
            .map(|h| format!("https://{h}"))
            .unwrap_or_default();
        let feeds = Arc::new(crate::site_feeds::Feeds::new(
            &settings.name,
            &origin,
            base,
            settings.private,
            &content.snapshot(),
        ));
        let rebuild = feeds.clone();
        // Made again off the publish, from what changed (G-172).
        let content = content.on_publish(move |next, change| rebuild.changed(next, change));
        let assets = Arc::new(crate::site_assets::AssetVersions::new(
            &settings.theme,
            settings.theme_poll,
        ));
        let site = Arc::new(SiteInfo {
            name: settings.name.clone(),
            home: format!("{base}/"),
            about: format!("{base}/about"),
            account: format!("{base}/account"),
            admin: format!("{base}/admin"),
            css: assets.url(base, "site.css"),
            icon: assets.url(base, "favicon.svg"),
            search: format!("{base}/search"),
            feed: feeds.feed_path(),
            forgot: if cfg!(feature = "store-nex") && settings.mail.is_some() {
                format!("{base}/forgot")
            } else {
                String::new()
            },
        });
        Pages {
            shown: Arc::new(std::sync::RwLock::new(site.clone())),
            site,
            assets,
            schema: Arc::new(settings.schema.clone()),
            origin,
            content: {
                let content = Arc::new(content);
                content.schedule();
                content
            },
            chat: cfg!(feature = "store-nex") && settings.chat.is_some(),
            contact: cfg!(feature = "store-nex") && settings.contact,
            forms: cfg!(feature = "store-nex") && !settings.forms.is_empty(),
            chat_mail: false,
            searches: Arc::default(),
            listing_searches: Arc::new(
                crate::site_listings::Searching::new(settings.listing_per_minute, settings.workers)
                    .under(base),
            ),
            feeds,
            per_page: settings.per_page.clamp(1, MAX_PER_PAGE),
            picture_bytes: 0,
            private: settings.private,
        }
    }

    /// Page `number` (from 1) of the post listing `all`, newest first, and
    /// how many pages there are (one at least, for an empty listing). A
    /// number past the last page gives no posts.
    fn posts_page(
        &self,
        all: Arc<Vec<Arc<Entry>>>,
        number: usize,
    ) -> (Arc<Vec<Arc<Entry>>>, usize) {
        let pages = all.len().div_ceil(self.per_page).max(1);
        if number == 1 && all.len() <= self.per_page {
            return (all, pages);
        }
        let start = number.saturating_sub(1).saturating_mul(self.per_page);
        let shown = all
            .get(start..all.len().min(start.saturating_add(self.per_page)))
            .unwrap_or_default()
            .to_vec();
        (Arc::new(shown), pages)
    }

    /// The address of page `number` of the listing: the home page for the
    /// first.
    fn listing_path(&self, number: usize) -> String {
        if number <= 1 {
            self.site.home.clone()
        } else {
            format!("{}page/{number}", self.site.home)
        }
    }

    /// `address` (a site path or an absolute URL) made absolute with the
    /// site's origin, when it has one.
    fn absolute(&self, address: &str) -> String {
        if address.starts_with('/') {
            format!("{}{address}", self.origin)
        } else {
            address.to_owned()
        }
    }

    /// The head of a page showing `entry`, or of a page titled `title`
    /// without one. On a private site every page tells search engines to
    /// stay out, whatever the entry says.
    fn head(&self, title: &str, entry: Option<&Entry>) -> Head {
        let mut head = self.entry_head(title, entry);
        if self.private {
            PRIVATE_ROBOTS.clone_into(&mut head.robots);
        } else if let Some(e) = entry {
            head.json_ld =
                self.about()
                    .block(Some(e), crate::site_schema::is_home(e), &head.canonical);
        }
        head
    }

    /// The site as its structured data describes it.
    fn about(&self) -> crate::site_schema::About<'_> {
        crate::site_schema::About {
            name: &self.site.name,
            origin: &self.origin,
            base: self.site.home.trim_end_matches('/'),
            schema: &self.schema,
        }
    }

    /// The site's values as a page shows them now: the stylesheet and icon
    /// at the addresses that name their current bytes.
    fn shown(&self) -> Arc<SiteInfo> {
        let base = self.site.home.trim_end_matches('/');
        let css = self.assets.url(base, "site.css");
        let icon = self.assets.url(base, "favicon.svg");
        if let Ok(s) = self.shown.read()
            && s.css == css
            && s.icon == icon
        {
            return s.clone();
        }
        let mut next = (*self.site).clone();
        next.css = css;
        next.icon = icon;
        let next = Arc::new(next);
        if let Ok(mut s) = self.shown.write() {
            *s = next.clone();
        }
        next
    }

    fn entry_head(&self, title: &str, entry: Option<&Entry>) -> Head {
        let Some(e) = entry else {
            return Head {
                title: title.to_owned(),
                og_type: "website".to_owned(),
                og_title: title.to_owned(),
                twitter_card: "summary".to_owned(),
                ..Head::default()
            };
        };
        let m = &e.meta;
        let or = |a: &str, b: &str| {
            if a.is_empty() {
                b.to_owned()
            } else {
                a.to_owned()
            }
        };
        let head_title = or(&m.seo_title, &e.title);
        let description = or(&m.description, &e.summary);
        // A site path is under the site's base, like the entry's own address.
        let base = self.site.home.trim_end_matches('/');
        let canonical = if m.canonical.is_empty() {
            self.absolute(&e.url)
        } else if m.canonical.starts_with('/') {
            self.absolute(&format!("{base}{}", m.canonical))
        } else {
            m.canonical.clone()
        };
        let og_image = if m.og_image.starts_with('/') {
            self.absolute(&format!("{base}{}", m.og_image))
        } else {
            m.og_image.clone()
        };
        let twitter_card = if !m.twitter_card.is_empty() {
            m.twitter_card.clone()
        } else if og_image.is_empty() {
            "summary".to_owned()
        } else {
            "summary_large_image".to_owned()
        };
        Head {
            og_title: or(&m.og_title, &head_title),
            og_description: or(&m.og_description, &description),
            title: head_title,
            description,
            canonical,
            robots: m.robots.clone(),
            og_type: if e.kind == "post" {
                "article"
            } else {
                "website"
            }
            .to_owned(),
            og_image,
            twitter_card,
            // Set by `head`, which knows whether the site is private.
            json_ld: String::new(),
        }
    }

    /// The home page's view: the page with the slug `home` when there is
    /// one (its title, and its text above the posts), else a page titled
    /// `title`. Its canonical address is the site's root either way.
    pub(crate) fn home(&self, title: &str) -> Page {
        self.listing(title, 1)
            .unwrap_or_else(|| self.page(title, None, "", None))
    }

    /// Page `number` of the post listing (G-152): the home page for the
    /// first, `/page/<n>` for the others, which carry the home page's title
    /// but not its text. `None` past the last page.
    pub(crate) fn listing(&self, title: &str, number: usize) -> Option<Page> {
        // One view of the content for the whole page.
        let snapshot = self.content.snapshot();
        let (posts, pages) = self.posts_page(snapshot.posts(), number);
        if number == 0 || number > pages {
            return None;
        }
        let home = snapshot.get(Kind::Page, crate::content::HOME);
        let title = home.as_ref().map_or(title, |e| e.title.as_str()).to_owned();
        let entry = if number == 1 { home } else { None };
        let mut page = self.page_with(&title, entry, "", None, posts);
        let mut head = (*page.head).clone();
        if number == 1 {
            if page.entry.is_none() {
                head.canonical = self.absolute(&self.site.home);
                if !self.private {
                    head.json_ld = self.about().block(None, true, &head.canonical);
                }
            }
        } else {
            let named = format!("{title}, page {number}");
            head.title.clone_from(&named);
            head.og_title = named;
            head.canonical = self.absolute(&self.listing_path(number));
        }
        page.head = Arc::new(head);
        if pages > 1 {
            page.paging = Some(Arc::new(Paging {
                number: number.to_string(),
                pages: pages.to_string(),
                newer: if number > 1 {
                    self.listing_path(number - 1)
                } else {
                    String::new()
                },
                older: if number < pages {
                    self.listing_path(number + 1)
                } else {
                    String::new()
                },
            }));
        }
        Some(page)
    }

    /// The editor's preview of `entry` (a draft or a scheduled entry
    /// included): its page as the site would show it, marked `noindex`.
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) fn preview(&self, entry: &Arc<Entry>) -> Page {
        let mut view = self.page(&entry.title, Some(entry.clone()), "", None);
        let mut head = (*view.head).clone();
        "noindex".clone_into(&mut head.robots);
        view.head = Arc::new(head);
        view
    }

    /// A page view.
    pub(crate) fn page(
        &self,
        title: &str,
        entry: Option<Arc<Entry>>,
        message: &str,
        form: Option<Form>,
    ) -> Page {
        // The first page of posts: a theme may list them anywhere.
        let posts = self.posts_page(self.content.snapshot().posts(), 1).0;
        self.page_with(title, entry, message, form, posts)
    }

    /// A page view listing `posts`.
    fn page_with(
        &self,
        title: &str,
        entry: Option<Arc<Entry>>,
        message: &str,
        form: Option<Form>,
        posts: Arc<Vec<Arc<Entry>>>,
    ) -> Page {
        Page {
            site: self.shown(),
            head: Arc::new(self.head(title, entry.as_deref())),
            title: title.to_owned(),
            entry,
            posts,
            paging: None,
            message: message.to_owned(),
            form: form.map(Arc::new),
            editor: None,
            security: None,
            profile: None,
            chat: String::new(),
            chat_files: String::new(),
            chat_csrf: String::new(),
            search: None,
            listings: None,
            declared: None,
        }
    }

    /// The same, its listing searches run by `searching` (tests).
    #[cfg(test)]
    pub(crate) fn with_searching(mut self, searching: crate::site_listings::Searching) -> Pages {
        self.listing_searches = Arc::new(searching);
        self
    }

    /// A listing search's page: never kept by a cache, and indexed only
    /// as the plain browse page (any query makes it `noindex, follow`).
    pub(crate) fn listing_page(
        &self,
        title: &str,
        listings: crate::theme::ListingsView,
        asked: bool,
    ) -> Page {
        let page = self.page(title, None, "", None);
        let robots = if self.private {
            PRIVATE_ROBOTS.to_owned()
        } else if asked {
            "noindex, follow".to_owned()
        } else {
            page.head.robots.clone()
        };
        Page {
            head: Arc::new(Head {
                robots,
                ..(*page.head).clone()
            }),
            listings: Some(Arc::new(listings)),
            ..page
        }
    }

    /// The search page for the question `q` (G-148): never indexed itself.
    /// `refused` is why the search was not made (too many from one
    /// address), shown in place of the results.
    pub(crate) fn search_page(&self, q: &str, refused: Option<&str>) -> Page {
        use crate::site_search;
        let asked = site_search::asked(q);
        let words = if refused.is_some() {
            Vec::new()
        } else {
            site_search::words(&asked)
        };
        let (hits, more) = self.content.search_index().search(&words);
        let count = match (words.is_empty(), hits.len()) {
            (true, _) if refused.is_some() => refused.unwrap_or_default().to_owned(),
            (true, _) => String::new(),
            (false, 0) => "Nothing matches.".to_owned(),
            (false, 1) => "1 result".to_owned(),
            (false, n) if more => format!("The first {n} results"),
            (false, n) => format!("{n} results"),
        };
        let title = if asked.is_empty() {
            "Search".to_owned()
        } else {
            format!("Search: {asked}")
        };
        let page = self.page(&title, None, "", None);
        Page {
            head: Arc::new(Head {
                robots: if self.private {
                    PRIVATE_ROBOTS
                } else {
                    "noindex"
                }
                .to_owned(),
                ..(*page.head).clone()
            }),
            search: Some(Arc::new(SearchView {
                asked: !words.is_empty() || refused.is_some(),
                q: asked,
                results: Arc::new(hits.into_iter().map(Arc::new).collect()),
                count,
                more,
            })),
            ..page
        }
    }

    /// A security page view (the admin theme renders it).
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) fn security_page(&self, title: &str, security: Security) -> Page {
        Page {
            security: Some(Arc::new(security)),
            ..self.page(title, None, "", None)
        }
    }

    /// The site's name.
    #[cfg_attr(not(feature = "mfa"), allow(dead_code))]
    pub(crate) fn site_name(&self) -> &str {
        &self.site.name
    }

    /// A declared form's page view: indexed like any page unless the site
    /// is private, never cached.
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) fn declared_page(&self, form: crate::theme::DeclaredForm) -> Page {
        let page = self.page(&form.title, None, "", None);
        Page {
            declared: Some(Arc::new(form)),
            ..page
        }
    }

    /// An editor's page view.
    #[cfg_attr(not(feature = "store-nex"), allow(dead_code))]
    pub(crate) fn editor_page(&self, title: &str, editor: Editor) -> Page {
        Page {
            editor: Some(Arc::new(editor)),
            ..self.page(title, None, "", None)
        }
    }
}

/// Ends a handler with `status` (400 to 599) and the application error code
/// `code`, its error page showing `message` instead of the configured or
/// generic one; the code and the message go to the log too. A status
/// outside 400 to 599 is a 500 with the code `site.bad_status`.
///
/// ```ignore
/// return Err(site::fail(cx, 410, "content.gone", "This post was taken down."));
/// ```
pub fn fail<I, E>(
    cx: &web_net::Context<'_, I, E>,
    status: u16,
    code: &'static str,
    message: &str,
) -> web_net::Error
where
    I: web_net::Identity,
    E: web_net::Render,
{
    let reference = cx.id().to_string();
    if !(400..=599).contains(&status) {
        gateway_io::note::note(
            "site.bad_status",
            &format!("site::fail was given status {status}"),
            &reference,
        );
        return web_net::Error::internal("site.bad_status");
    }
    let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
    crate::events::fail_with(&reference, &message);
    gateway_io::note::note(code, &message, &reference);
    web_net::Error::new(status, code)
}

/// The site's builder settings every gate shares: hosts, base, assets, the
/// theme's files, the sign-in page, health and readiness.
pub(crate) fn configure<G: web_net::Gate>(
    mut builder: web_net::Builder<G, SiteEngine>,
    settings: &SiteSettings,
    ready: impl Fn() -> bool + Send + Sync + 'static,
) -> web_net::Builder<G, SiteEngine> {
    let base = settings.base.trim_end_matches('/');
    if settings.any_host {
        // The host router has picked this site already; `hosts` still names
        // the canonical host (the origin, the sign-in redirect).
        builder = builder.any_host();
    } else {
        if settings.hosts.is_empty() {
            builder = builder.development();
        }
        for host in &settings.hosts {
            builder = builder.host(host);
        }
    }
    if !base.is_empty() {
        builder = builder.base(base);
    }
    if let Some(dir) = &settings.assets {
        builder = builder.assets(Assets::new("/static", dir.clone()));
    }
    builder = match &settings.admin_theme {
        AdminSource::Builtin => builder.route(
            get(
                "/admin/static/admin.css",
                |cx: &mut Context<'_, G::Identity, SiteEngine>| {
                    cx.set_header("cache-control", "public, max-age=3600");
                    cx.bytes(200, "text/css; charset=utf-8", ADMIN_CSS.as_bytes())
                },
            )
            .public()
            .name("admin-css"),
        ),
        AdminSource::Folder(dir) => {
            builder.assets(Assets::new("/admin/static", dir.join("static")))
        }
    };
    // A private site: every page's answer, the sign-in pages' too, tells
    // search engines to stay out.
    if settings.private {
        builder = builder.hook(Hook::Finish, Routes::all(), |cx| {
            cx.set_header("x-robots-tag", PRIVATE_ROBOTS);
            Ok(())
        });
    }
    // The theme's stylesheet and icon at addresses that name their bytes:
    // kept for a year. Anything else keeps `no-cache` (`site_assets`).
    let versions = Arc::new(crate::site_assets::AssetVersions::new(
        &settings.theme,
        settings.theme_poll,
    ));
    builder = builder.route(
        get(
            "/_v/:hash/:name",
            move |cx: &mut Context<'_, G::Identity, SiteEngine>| {
                let name = cx.param("name")?.into_owned();
                let Some(v) = versions.get(&name) else {
                    return Err(web_net::Error::not_found("theme.version"));
                };
                // Only the address that names these bytes is kept; an older
                // one (a page made before an edit) gets them, checked each time.
                if *cx.param("hash")? == *v.hash {
                    cx.set_header("cache-control", crate::site_assets::IMMUTABLE);
                } else {
                    cx.set_header("cache-control", "no-cache");
                }
                cx.set_header("x-content-type-options", "nosniff");
                if cx.not_modified(&v.hash) {
                    return Ok(());
                }
                cx.bytes(200, crate::site_assets::kind_of(&name), &v.bytes)
            },
        )
        .public()
        .name("theme-version"),
    );
    builder
        .assets(Assets::new("/theme", settings.theme.join("static")))
        .sign_in("/sign-in")
        .events(crate::events::SiteEvents)
        .health("/health")
        .ready("/ready", ready)
}

/// The public content routes (home, posts, about, other pages), for any
/// gate.
/// How long guests' copies of the content pages are kept, in browsers and in
/// the core's guest cache (which also drops them whenever the content
/// changes).
const GUEST_PAGES: CachePolicy = CachePolicy::Guests { max_age: 60 };

/// What a private site tells search engines, in every page's head and in
/// an `X-Robots-Tag` on every answer.
const PRIVATE_ROBOTS: &str = "noindex, nofollow";

///
/// With `members` (a private site: the gate's rule for anyone signed in),
/// every one of them but the robots file asks a guest to sign in and is
/// never stored, by the guest cache or a browser.
pub(crate) fn content_routes<I: web_net::Identity, R: Clone + Send + Sync + 'static>(
    pages: &Pages,
    members: Option<R>,
) -> [Route<I, R, SiteEngine>; 9] {
    let p = pages.clone();
    let home = get("/", move |cx: &mut Context<'_, I, SiteEngine>| {
        cx.render(&p.home("Home"))
    })
    .public()
    .cache(GUEST_PAGES)
    .template("home")
    .name("home");

    // The older pages of the listing (G-152). A path, not a query, so the
    // guest cache keeps them like the home page; the first page lives at
    // the root only.
    let p = pages.clone();
    let older = get("/page/:n", move |cx: &mut Context<'_, I, SiteEngine>| {
        let n = cx.param("n")?;
        let number = if n.is_empty() || n.len() > 9 || n.starts_with('0') {
            None
        } else {
            n.parse::<usize>().ok()
        };
        match number {
            Some(1) => cx.redirect(301, "/"),
            Some(number) => match p.listing("Home", number) {
                Some(view) => cx.render(&view),
                None => Err(web_net::Error::not_found("listing.past_end")),
            },
            None => Err(web_net::Error::not_found("listing.number")),
        }
    })
    .public()
    .cache(GUEST_PAGES)
    .template("home")
    .name("listing");

    let p = pages.clone();
    let post_page = get(
        "/posts/:slug",
        move |cx: &mut Context<'_, I, SiteEngine>| {
            let slug = cx.param("slug")?.into_owned();
            let Some(entry) = p.content.snapshot().get(Kind::Post, &slug) else {
                return Err(web_net::Error::not_found("post.unknown"));
            };
            let view = p.page(&entry.title, Some(entry.clone()), "", None);
            cx.render(&view)
        },
    )
    .public()
    .cache(GUEST_PAGES)
    .template("post")
    .name("post");

    let p = pages.clone();
    let about = get("/about", move |cx: &mut Context<'_, I, SiteEngine>| {
        let entry = p.content.snapshot().get(Kind::Page, "about");
        cx.render(&p.page("About", entry, "Nothing here yet.", None))
    })
    .public()
    .cache(GUEST_PAGES)
    .template("page")
    .name("about");

    // Every other page at its own path; the site's own paths are tried first.
    let p = pages.clone();
    let page = get("/:slug", move |cx: &mut Context<'_, I, SiteEngine>| {
        let slug = cx.param("slug")?.into_owned();
        // The home page's text lives at the root.
        if slug == crate::content::HOME {
            return cx.redirect(301, "/");
        }
        let Some(entry) = p.content.snapshot().get(Kind::Page, &slug) else {
            return Err(web_net::Error::not_found("page.unknown"));
        };
        let view = p.page(&entry.title, Some(entry.clone()), "", None);
        cx.render(&view)
    })
    .public()
    .cache(GUEST_PAGES)
    .template("page")
    .name("page");

    // Search (G-148): the same for everyone, so open to all, each client
    // address held to its own limit. No guest cache policy: the cache never
    // keeps a request with a query.
    let p = pages.clone();
    let search = get("/search", move |cx: &mut Context<'_, I, SiteEngine>| {
        let q = cx.query("q")?.unwrap_or_default().into_owned();
        let client = cx.request().client().addr();
        if let Some(c) = client.map(address_key)
            && let Err(wait) = p.searches.admit(c, std::time::Instant::now())
        {
            cx.status(429);
            cx.set_header("retry-after", wait.as_secs().max(1).to_string());
            return cx.render(&p.search_page(
                &q,
                Some("Too many searches from your address. Please wait a minute."),
            ));
        }
        cx.render(&p.search_page(&q, None))
    })
    .public()
    .template("search")
    .name("search");

    // The feed, sitemap and robots file (G-150): made with each change,
    // read here as they are, `304` to a client that has them already.
    let p = pages.clone();
    let feed = get(
        crate::site_feeds::FEED_PATH,
        move |cx: &mut Context<'_, I, SiteEngine>| {
            let docs = p.feeds.docs();
            let Some(doc) = docs.feed.as_ref() else {
                return Err(web_net::Error::not_found("feed.none"));
            };
            send_doc(cx, doc, "application/atom+xml; charset=utf-8")
        },
    )
    .public()
    .name("feed");
    let p = pages.clone();
    let sitemap = get(
        crate::site_feeds::SITEMAP_PATH,
        move |cx: &mut Context<'_, I, SiteEngine>| {
            let docs = p.feeds.docs();
            let Some(doc) = docs.sitemap.as_ref() else {
                return Err(web_net::Error::not_found("sitemap.none"));
            };
            send_doc(cx, doc, "application/xml; charset=utf-8")
        },
    )
    .public()
    .name("sitemap");
    let p = pages.clone();
    let robots = get("/robots.txt", move |cx: &mut Context<'_, I, SiteEngine>| {
        let docs = p.feeds.docs();
        send_doc(cx, &docs.robots, "text/plain; charset=utf-8")
    })
    .public()
    .name("robots");
    let mut routes = [home, older, post_page, about, page, search, feed, sitemap];
    if let Some(m) = members {
        routes = routes.map(|r| r.allow(m.clone()).cache(CachePolicy::NoStore));
    }
    let [home, older, post_page, about, page, search, feed, sitemap] = routes;
    [
        home, older, post_page, about, page, search, feed, sitemap, robots,
    ]
}

/// The kinds the site declares (`[content.kind.<name>]`): each entry at
/// `<path><slug>` in the kind's own template, public like posts or for
/// `members` only like the rest of a private site.
pub(crate) fn kind_routes<I: web_net::Identity, R: Clone + Send + Sync + 'static>(
    pages: &Pages,
    members: Option<R>,
) -> Vec<Route<I, R, SiteEngine>> {
    let snapshot = pages.content.snapshot();
    snapshot
        .fields()
        .declared()
        .filter_map(|kind| match kind {
            Kind::Declared(d) => Some((kind, d)),
            _ => None,
        })
        .map(|(kind, d)| {
            let p = pages.clone();
            let route = Route::<I, R, SiteEngine>::at(format!("{}:slug", d.path))
                .get(move |cx: &mut Context<'_, I, SiteEngine>| {
                    let slug = cx.param("slug")?.into_owned();
                    let snapshot = p.content.snapshot();
                    let Some(entry) = snapshot.get(kind, &slug) else {
                        // A removed entry is gone for good, not missing.
                        let removed = snapshot
                            .find_any(&slug)
                            .is_some_and(|e| e.kind == kind.as_str() && e.status == "removed");
                        return Err(if removed {
                            web_net::Error::new(410, "entry.removed")
                        } else {
                            web_net::Error::not_found("entry.unknown")
                        });
                    };
                    let view = p.page(&entry.title, Some(entry.clone()), "", None);
                    cx.render_named(&d.template, &view)
                })
                .public()
                .cache(GUEST_PAGES)
                // Made once at start, for at most MAX_KINDS kinds.
                .name(Box::leak(format!("kind-{}", d.name).into_boxed_str()));
            match &members {
                Some(m) => route.allow(m.clone()).cache(CachePolicy::NoStore),
                None => route,
            }
        })
        .chain(listing_routes(pages, members.clone()))
        .collect()
}

/// The listing searches the site declares (`[content.search.<kind>]`):
/// each at its own path, in its own template, the same for everyone.
fn listing_routes<I: web_net::Identity, R: Clone + Send + Sync + 'static>(
    pages: &Pages,
    members: Option<R>,
) -> Vec<Route<I, R, SiteEngine>> {
    let snapshot = pages.content.snapshot();
    snapshot
        .fields()
        .searches()
        .iter()
        .map(|decl| {
            let p = pages.clone();
            let d = decl.clone();
            let name = format!("search-{}", d.kind.name);
            // `/boats/` is served at `/boats`, as every route is.
            let route = Route::<I, R, SiteEngine>::at(d.path.trim_end_matches('/').to_owned())
                .get(move |cx: &mut Context<'_, I, SiteEngine>| {
                    let view = p.content.listing_view();
                    let query = cx.request().query().map(str::to_owned);
                    let asked = query.as_deref().is_some_and(|q| !q.is_empty());
                    let client = cx.request().client().addr();
                    let Some(reply) =
                        p.listing_searches
                            .search(&view, &d.path, query.as_deref(), client)
                    else {
                        return Err(web_net::Error::not_found("listings.unknown"));
                    };
                    // The address limit was checked inside `search`, before
                    // the search and before any 304. A busy or limited
                    // answer is never kept and has no tag; a page of a
                    // private site carries no shared tag either.
                    if reply.status == 200 && !p.private {
                        cx.set_header("cache-control", "no-cache");
                        let tag = listing_tag(view.generation, &p.shown());
                        if cx.not_modified(&tag) {
                            return Ok(());
                        }
                    } else {
                        cx.set_header("cache-control", "no-store");
                        cx.status(reply.status);
                    }
                    if let Some(wait) = reply.retry {
                        cx.set_header("retry-after", wait.as_secs().max(1).to_string());
                    }
                    let page = p.listing_page(&d.kind.label, reply.view, asked);
                    cx.render_named(&d.template, &page)
                })
                .public()
                // Made once at start, for at most MAX_KINDS searches.
                .name(Box::leak(name.into_boxed_str()));
            match &members {
                Some(m) => route.allow(m.clone()).cache(CachePolicy::NoStore),
                None => route,
            }
        })
        .collect()
}

/// A listing search page's tag: the publish it was read from, this
/// process (a restart counts publishes from 0 again), the theme's
/// reloads and asset versions. The page is the same for every visitor
/// (it shows no one's sign-in), so one tag serves all.
fn listing_tag(generation: u64, site: &SiteInfo) -> String {
    use std::hash::BuildHasher;
    static PROCESS: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    let h = PROCESS
        .get_or_init(std::collections::hash_map::RandomState::new)
        .hash_one((&site.css, &site.icon, crate::theme::theme_reloads()));
    format!("l{generation}-{h:016x}")
}

/// Refuses a declared kind whose template the theme doesn't have.
pub(crate) fn check_kind_templates(engine: &SiteEngine, pages: &Pages) -> Result<(), String> {
    let snapshot = pages.content.snapshot();
    for kind in snapshot.fields().declared() {
        if let Kind::Declared(d) = kind
            && web_net::Render::template(engine, &d.template).is_none()
        {
            return Err(format!(
                "content.kind.{}.template: the theme has no `{}` template",
                d.name, d.template
            ));
        }
    }
    for s in snapshot.fields().searches() {
        if web_net::Render::template(engine, &s.template).is_none() {
            return Err(format!(
                "content.search.{}.template: the theme has no `{}` template",
                s.kind.name, s.template
            ));
        }
    }
    Ok(())
}

/// A finished document with its tag; `304` when the client has it already.
fn send_doc<I: web_net::Identity>(
    cx: &mut Context<'_, I, SiteEngine>,
    doc: &crate::site_feeds::Doc,
    kind: &str,
) -> web_net::Result {
    cx.set_header("cache-control", "public, max-age=60");
    cx.set_header("x-content-type-options", "nosniff");
    if cx.not_modified(&doc.tag) {
        return Ok(());
    }
    cx.bytes(200, kind, doc.body.as_bytes())
}

/// The site behind the gatekeeper (accounts and sessions in memory).
#[cfg(feature = "gatekeeper")]
mod gatekeeper_site {
    use std::sync::Arc;

    use gateway_io::gatekeeper::gatekeeper_io::{Gatekeeper, Login, LoginForm, Refusal, Rule};
    use gateway_io::gatekeeper::{GatekeeperGate, Session, cookie_lines, visit};
    use web_net::form_net::{self, Secret};
    use web_net::{App, Context, Route, get, post};

    use super::{
        Pages, SiteSettings, check_kind_templates, configure, content_routes, kind_routes,
        query_value,
    };
    use crate::auth::ACCOUNT_READ;
    use crate::content::Content;
    use crate::theme::{Form, SiteEngine};

    /// A handler's context on this site.
    pub type SiteCx<'a> = Context<'a, Session, SiteEngine>;

    /// The site's app type.
    pub type SiteApp = App<GatekeeperGate, SiteEngine>;

    /// A route on this site.
    pub type SiteRoute = Route<Session, Rule, SiteEngine>;

    form_net::form! {
        /// The sign-in form.
        struct SignIn {
            email: String,
            password: Secret,
            csrf_token: String,
        }
    }

    form_net::form! {
        /// The sign-out button.
        struct SignOut {
            csrf_token: String,
        }
    }

    /// The handler error for a gate refusal: its status, a stable code.
    fn refused(r: &Refusal) -> web_net::Error {
        web_net::Error::new(r.status(), "gate.refused")
    }

    /// Builds the site behind `gatekeeper`, rendering with `engine`.
    pub fn build(
        gatekeeper: Arc<Gatekeeper>,
        content: Content,
        engine: SiteEngine,
        settings: &SiteSettings,
        ready: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<SiteApp, String> {
        let pages = Pages::new(settings, content);
        let members = Rule::signed_in()
            .needs(gatekeeper.schema(), &[ACCOUNT_READ])
            .map_err(|e| format!("site rule: {e}"))?;
        // A declared kind needs its template before anything is served.
        check_kind_templates(&engine, &pages)?;
        let builder = configure(
            // One CSRF engine for web-net and the sign-in handlers: one key,
            // one binding (the pre-session cookie, then the session).
            App::with_gate(GatekeeperGate(gatekeeper.clone()))
                .csrf_engine(gatekeeper.csrf().clone())
                .render(engine),
            settings,
            ready,
        );

        let p = pages.clone();
        let gk = gatekeeper.clone();
        let account: SiteRoute = get("/account", move |cx: &mut SiteCx<'_>| {
            let cleared = gk
                .authorize(cx.identity().identified().clone(), &Rule::signed_in())
                .map_err(|r| refused(&r))?;
            let csrf = gk.csrf_token(&cleared).map_err(|r| refused(&r))?;
            let user = cleared.user().map(|u| u.to_string()).unwrap_or_default();
            let form = Form {
                action: cx.url("/sign-out")?,
                csrf,
                user,
                ..Form::default()
            };
            cx.render(&p.page("Account", None, "", Some(form)))
        })
        .allow(members)
        .template("account")
        .name("account");

        // The sign-in form: a token bound to the visitor's pre-session cookie.
        let sign_in_form = {
            let gk = gatekeeper.clone();
            let p = pages.clone();
            move |cx: &mut SiteCx<'_>, error: &str, email: &str| -> web_net::Result {
                let lines = cookie_lines(cx.request());
                let v = visit(cx.request(), &lines);
                let cleared = gk
                    .authorize(cx.identity().identified().clone(), &Rule::guest_only())
                    .map_err(|r| refused(&r))?;
                let token = gk.login_form(&cleared, &v).map_err(|r| refused(&r))?;
                let next = cx.next_path()?;
                let mut action = cx.url("/sign-in")?;
                if let Some(next) = next {
                    action.push_str("?next=");
                    action.push_str(&query_value(&cx.url(&next)?));
                }
                if let Some(c) = token.set_cookie() {
                    cx.set_header("set-cookie", c);
                }
                let form = Form {
                    action,
                    csrf: token.token().to_owned(),
                    error: error.to_owned(),
                    email: email.to_owned(),
                    ..Form::default()
                };
                cx.render(&p.page("Sign in", None, "", Some(form)))
            }
        };

        let show = sign_in_form.clone();
        let sign_in: SiteRoute = get("/sign-in", move |cx: &mut SiteCx<'_>| {
            if !cx.identity().identified().is_guest() {
                let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
                return cx.redirect(303, &next);
            }
            show(cx, "", "")
        })
        .public()
        .template("sign-in")
        .name("sign-in");

        let show = sign_in_form;
        let gk = gatekeeper.clone();
        let sign_in_post: SiteRoute = post("/sign-in", move |cx: &mut SiteCx<'_>| {
            let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
            if !cx.identity().identified().is_guest() {
                return cx.redirect(303, &next);
            }
            let form: SignIn = cx.form()?;
            let lines = cookie_lines(cx.request());
            let v = visit(cx.request(), &lines);
            let cleared = gk
                .authorize(cx.identity().identified().clone(), &Rule::guest_only())
                .map_err(|r| refused(&r))?;
            // Argon2id runs here, on the gateway's CPU pool (the route is `Cpu`).
            let login = gk.login(
                &cleared,
                &v,
                LoginForm {
                    identifier: &form.email,
                    password: form.password.expose(),
                    csrf: form.csrf_token.as_bytes(),
                },
            );
            match login {
                Login::SignedIn(signed_in) => {
                    for c in signed_in.set_cookies() {
                        cx.set_header("set-cookie", c);
                    }
                    cx.redirect(303, &next)
                }
                Login::SecondFactor(_) => {
                    cx.status(501);
                    show(
                        cx,
                        "This account asks for a second factor, which this site does not offer yet.",
                        &form.email,
                    )
                }
                Login::Failed(failed) => {
                    cx.status(401);
                    show(cx, failed.message(), &form.email)
                }
            }
        })
        .public()
        .template("sign-in")
        .name("sign-in-post")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

        let gk = gatekeeper;
        let sign_out: SiteRoute = post("/sign-out", move |cx: &mut SiteCx<'_>| {
            let form: SignOut = cx.form()?;
            let lines = cookie_lines(cx.request());
            let v = visit(cx.request(), &lines);
            let cleared = gk
                .authorize(cx.identity().identified().clone(), &Rule::signed_in())
                .map_err(|r| refused(&r))?;
            let out = gk
                .logout(cleared, &v, form.csrf_token.as_bytes())
                .map_err(|r| refused(&r))?;
            if let Some(c) = out.set_cookie() {
                cx.set_header("set-cookie", c);
            }
            cx.redirect(303, "/")
        })
        .allow(Rule::signed_in())
        .name("sign-out");

        let [
            home,
            older,
            post_page,
            about,
            page,
            search,
            feed,
            sitemap,
            robots,
        ] = content_routes::<Session, Rule>(&pages, settings.private.then_some(members));
        let mut builder = builder;
        for route in kind_routes::<Session, Rule>(&pages, settings.private.then_some(members)) {
            builder = builder.route(route);
        }
        builder
            .route(search)
            .route(feed)
            .route(sitemap)
            .route(robots)
            .route(home)
            .route(older)
            .route(post_page)
            .route(about)
            .route(page)
            .route(account)
            .route(sign_in)
            .route(sign_in_post)
            .route(sign_out)
            .build()
            .map_err(|e| format!("site: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listing page's tag changes with the publish, the theme's assets
    /// and its reloads, and is keyed by this process: a tag from before a
    /// restart never matches one after it.
    #[test]
    fn a_listing_tag_follows_the_publish_the_theme_and_the_process() {
        use std::hash::BuildHasher;
        let pages = Pages::new(
            &SiteSettings::default(),
            Content::new(crate::content::Manifest::sample()),
        );
        let site = (*pages.shown()).clone();
        let tag = listing_tag(1, &site);
        assert_eq!(tag, listing_tag(1, &site), "the same inputs, the same tag");
        assert!(tag.starts_with("l1-"));
        assert_ne!(tag, listing_tag(2, &site), "the publish");
        let css = SiteInfo {
            css: format!("{}?v=2", site.css),
            ..site.clone()
        };
        assert_ne!(tag, listing_tag(1, &css), "the theme's assets");
        // Not what an unkeyed hash of the same inputs gives: the key is
        // this process's own.
        let unkeyed =
            std::hash::BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default()
                .hash_one((&site.css, &site.icon, crate::theme::theme_reloads()));
        assert_ne!(tag, format!("l1-{unkeyed:016x}"), "keyed by the process");
        crate::theme::count_a_reload();
        assert_ne!(tag, listing_tag(1, &site), "a theme reload");
    }

    #[test]
    fn the_reset_ceiling_is_four_budgets_within_the_hosts_room() {
        let budget = |text: &str| reset_budget(&Config::from_text(text).expect("config"));
        assert_eq!(budget(""), Ok((60, 240, 20)));
        // 60% of 200 is 120: the ceiling and the known part fit in it.
        assert_eq!(budget("[mail]\nper_hour = 200\n"), Ok((60, 100, 20)));
        assert_eq!(
            budget("[mail]\nper_hour = 1000\nreset_per_hour = 10\n"),
            Ok((10, 40, 20))
        );
        assert!(
            budget("[mail]\nper_hour = 100\n").is_err(),
            "60 and 20 past 60"
        );
        assert!(budget("[mail]\nreset_per_hour = 10\nreset_most_per_hour = 9\n").is_err());
        assert_eq!(
            budget("[mail]\nreset_per_hour = 10\nreset_most_per_hour = 10\n"),
            Ok((10, 10, 20))
        );
    }
    use crate::content::{Draft, Kind, Manifest, Meta};

    fn pages(meta: Meta) -> (Pages, Arc<Entry>) {
        let config = wasp_core::suite::config::Config::from_text(
            "[site]\nhosts = [\"example.com\"]\nbase = \"/blog\"\n",
        )
        .expect("config");
        let settings = SiteSettings::from_config(&config).expect("settings");
        let mut manifest = Manifest::with_base("/blog");
        manifest
            .save(&Draft {
                kind: Kind::Page,
                slug: "about",
                title: "About",
                summary: "Who we are.",
                body: "Text.",
                date: "",
                meta,
                fields: Vec::new(),
                publish: crate::content::Publish::default(),
            })
            .expect("save");
        let entry = manifest.get(Kind::Page, "about").expect("entry");
        (Pages::new(&settings, Content::new(manifest)), entry)
    }

    #[test]
    fn a_save_makes_the_feed_and_sitemap_again() {
        let (p, _) = pages(Meta::default());
        assert_eq!(p.site.feed, "/blog/feed.xml");
        let before = p.feeds.fresh();
        assert!(!before.feed.as_ref().expect("feed").body.contains("fresh"));
        let draft = Draft {
            kind: Kind::Post,
            slug: "fresh",
            title: "Fresh",
            summary: "",
            body: "New.",
            date: "2030-01-01",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: crate::content::Publish::default(),
        };
        p.content.save(&draft, None).expect("save");
        let after = p.feeds.fresh();
        let feed = after.feed.as_ref().expect("feed");
        assert!(feed.body.contains("https://example.com/blog/posts/fresh"));
        assert_ne!(feed.tag, before.feed.as_ref().expect("feed").tag);
        assert!(
            after
                .sitemap
                .as_ref()
                .expect("sitemap")
                .body
                .contains("<loc>https://example.com/blog/posts/fresh</loc>")
        );
        // Taking it away takes it out again.
        p.content.remove("fresh").expect("remove");
        assert_eq!(p.feeds.fresh().feed, before.feed);
        assert_eq!(p.feeds.fresh().sitemap, before.sitemap);
    }

    #[test]
    fn drafts_and_scheduled_entries_stay_out_of_search_and_feeds_until_live() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let config = wasp_core::suite::config::Config::from_text(
            "[site]\nhosts = [\"example.com\"]\nbase = \"/blog\"\n",
        )
        .expect("config");
        let settings = SiteSettings::from_config(&config).expect("settings");
        let clock = Arc::new(AtomicI64::new(1_796_392_440));
        let c = clock.clone();
        let content =
            Content::new(Manifest::with_base("/blog")).with_clock(move || c.load(Ordering::SeqCst));
        let p = Pages::new(&settings, content);
        let save = |slug: &'static str, draft: bool, at: &str| {
            p.content
                .save(
                    &Draft {
                        kind: Kind::Post,
                        slug,
                        title: slug,
                        summary: "",
                        body: "Zebra words.",
                        date: "2026-12-04",
                        meta: Meta::default(),
                        fields: Vec::new(),
                        publish: crate::content::Publish {
                            draft,
                            at: at.to_owned(),
                            ..crate::content::Publish::default()
                        },
                    },
                    None,
                )
                .expect("save");
        };
        save("unfinished", true, "");
        save("tomorrow", false, "2026-12-05T08:00");
        let feeds = p.feeds.fresh();
        let words = ["zebra".to_owned()];
        for slug in ["unfinished", "tomorrow"] {
            for doc in [&feeds.feed, &feeds.sitemap] {
                assert!(!doc.as_ref().expect("doc").body.contains(slug), "{slug}");
            }
        }
        assert!(p.content.search_index().search(&words).0.is_empty());
        assert!(
            p.content.snapshot().posts().is_empty(),
            "not on the home page"
        );

        // Its time comes: in the feed, the sitemap and search; the draft
        // still in none of them.
        clock.store(publish_time_of("2026-12-05T08:00"), Ordering::SeqCst);
        p.content.refresh();
        let feeds = p.feeds.fresh();
        for doc in [&feeds.feed, &feeds.sitemap] {
            let body = &doc.as_ref().expect("doc").body;
            assert!(
                body.contains("https://example.com/blog/posts/tomorrow"),
                "{body}"
            );
            assert!(!body.contains("unfinished"), "{body}");
        }
        let (hits, _) = p.content.search_index().search(&words);
        assert_eq!(hits.len(), 1);
        assert_eq!(p.content.snapshot().posts().len(), 1);
    }

    fn publish_time_of(at: &str) -> i64 {
        crate::content::publish_time(at).expect("time").0
    }

    #[test]
    fn addresses_in_the_head_are_absolute_under_the_base() {
        let (p, entry) = pages(Meta::default());
        let head = p.page("About", Some(entry), "", None).head;
        assert_eq!(head.canonical, "https://example.com/blog/about");
        assert_eq!(head.description, "Who we are.");
        assert_eq!(head.og_type, "website");
        assert_eq!(p.home("Home").head.canonical, "https://example.com/blog/");

        let (p, entry) = pages(Meta {
            canonical: "/team".into(),
            og_image: "https://cdn.example.net/card.png".into(),
            ..Meta::default()
        });
        let head = p.page("About", Some(entry), "", None).head;
        assert_eq!(head.canonical, "https://example.com/blog/team");
        assert_eq!(head.og_image, "https://cdn.example.net/card.png");
        assert_eq!(head.twitter_card, "summary_large_image");
    }

    /// A site of `posts` posts (dated a day apart, `post-1` the oldest),
    /// `per_page` to a page.
    fn listed(posts: usize, per_page: usize) -> Pages {
        let config = wasp_core::suite::config::Config::from_text(&format!(
            "[site]\nhosts = [\"example.com\"]\nbase = \"/blog\"\nper_page = {per_page}\n"
        ))
        .expect("config");
        let settings = SiteSettings::from_config(&config).expect("settings");
        let mut manifest = Manifest::with_base("/blog");
        for i in 1..=posts {
            let slug = format!("post-{i}");
            let date = format!("2026-01-{i:02}");
            manifest
                .save(&Draft {
                    kind: Kind::Post,
                    slug: &slug,
                    title: &slug,
                    summary: "",
                    body: "Text.",
                    date: &date,
                    meta: Meta::default(),
                    fields: Vec::new(),
                    publish: crate::content::Publish::default(),
                })
                .expect("save");
        }
        Pages::new(&settings, Content::new(manifest))
    }

    fn slugs(page: &Page) -> Vec<&str> {
        page.posts.iter().map(|e| e.slug.as_str()).collect()
    }

    #[test]
    fn the_listing_comes_in_pages() {
        let p = listed(5, 2);
        let first = p.home("Home");
        assert_eq!(slugs(&first), ["post-5", "post-4"], "newest first");
        let paging = first.paging.as_deref().expect("paging");
        assert_eq!((paging.number.as_str(), paging.pages.as_str()), ("1", "3"));
        assert_eq!(
            (paging.newer.as_str(), paging.older.as_str()),
            ("", "/blog/page/2")
        );
        assert_eq!(first.head.canonical, "https://example.com/blog/");

        let second = p.listing("Home", 2).expect("page 2");
        assert_eq!(slugs(&second), ["post-3", "post-2"]);
        let paging = second.paging.as_deref().expect("paging");
        assert_eq!(
            (paging.newer.as_str(), paging.older.as_str()),
            ("/blog/", "/blog/page/3")
        );
        assert_eq!(second.head.title, "Home, page 2");
        assert_eq!(second.head.canonical, "https://example.com/blog/page/2");

        let last = p.listing("Home", 3).expect("page 3");
        assert_eq!(slugs(&last), ["post-1"]);
        let paging = last.paging.as_deref().expect("paging");
        assert_eq!(
            (paging.newer.as_str(), paging.older.as_str()),
            ("/blog/page/2", "")
        );
        assert!(p.listing("Home", 4).is_none(), "past the last page");
        assert!(p.listing("Home", 0).is_none());
        assert!(p.listing("Home", usize::MAX).is_none());

        // Every other page carries the first page only.
        assert_eq!(
            slugs(&p.page("About", None, "", None)),
            ["post-5", "post-4"]
        );

        // One page: no paging at all, and an empty site has its one page.
        assert!(listed(2, 2).home("Home").paging.is_none());
        let empty = listed(0, 2);
        assert!(empty.home("Home").posts.is_empty());
        assert!(empty.listing("Home", 2).is_none());
    }

    #[test]
    fn the_home_page_text_is_on_the_first_page_only() {
        let p = listed(3, 2);
        p.content
            .save(
                &Draft {
                    kind: Kind::Page,
                    slug: crate::content::HOME,
                    title: "Welcome",
                    summary: "",
                    body: "Hello.",
                    date: "",
                    meta: Meta::default(),
                    fields: Vec::new(),
                    publish: crate::content::Publish::default(),
                },
                None,
            )
            .expect("save");
        let first = p.home("Home");
        assert_eq!(first.title, "Welcome");
        assert!(first.entry.is_some());
        let second = p.listing("Home", 2).expect("page 2");
        assert_eq!(second.title, "Welcome");
        assert!(second.entry.is_none(), "the text is not repeated");
        assert_eq!(second.head.title, "Welcome, page 2");
        // A post going away takes its page with it.
        p.content.remove("post-1").expect("remove");
        assert!(p.listing("Home", 2).is_none());
        assert!(p.home("Home").paging.is_none());
    }

    #[test]
    fn per_page_is_checked() {
        let read = |text: &str| {
            SiteSettings::from_config(
                &wasp_core::suite::config::Config::from_text(text).expect("config"),
            )
        };
        assert_eq!(read("[site]\n").expect("default").per_page, PER_PAGE);
        assert_eq!(
            read("[site]\nper_page = 100\n").expect("most").per_page,
            100
        );
        for bad in ["0", "-1", "101"] {
            let err = read(&format!("[site]\nper_page = {bad}\n")).expect_err(bad);
            assert!(err.contains("site.per_page"), "{err}");
        }
    }
}
