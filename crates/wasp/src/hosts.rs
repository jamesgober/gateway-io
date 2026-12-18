//! Host profiles: one process, several sites, chosen by the request's
//! `Host`.
//!
//! ```toml
//! [host]
//! default = "main"            # a host no profile names gets this one (else 421)
//!
//! [host.main]
//! hosts = ["example.com", "www.example.com"]
//!
//! [host.blog]
//! hosts = ["blog.example.com", "*.blog.example.com"]
//! name = "The Blog"           # default: site.name
//! theme = "themes/blog"       # default: site.theme
//! content = "blog"            # the content site; default: the profile's name
//! realm = "blog"              # accounts and sessions of its own ("shared": the default)
//! admin = "you@example.com"   # its realm's boot account (password: WASP_ADMIN_PASSWORD_BLOG)
//!
//! [host.blog.errors.404]      # falls back to [errors.*]
//! message = "No such post."
//!
//! [host.blog.log_rule.misses] # falls back to [log_rule.*]
//! codes = ["404"]
//!
//! [host.blog.api]             # falls back to [api] (enabled, prefix)
//! prefix = "/json"
//! ```
//!
//! An exact name wins over a wildcard; among wildcards the longest wins. A
//! wildcard `*.example.com` matches one more label (`a.example.com`), never
//! `example.com` itself or `a.b.example.com`. A host is in at most one
//! profile. Without `[host.*]` the site is one profile from `[site]`.

use std::path::PathBuf;

use gateway_io::{Answered, Caller, WebService};
use serve_net::{Envelope, Finished, HttpHead, HttpReply, HttpRequest, Outcome, WorkClass};
use wasp_core::suite::config::Config;

/// One profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProfile {
    /// Its name (`[host.<name>]`).
    pub name: String,
    /// Exact host names, lower case.
    pub exact: Vec<String>,
    /// Wildcards, as the suffix after `*` (`.example.com`).
    pub wildcards: Vec<String>,
    /// The site's name, when it differs from `site.name`.
    pub site_name: Option<String>,
    /// The theme folder, when it differs from `site.theme`.
    pub theme: Option<PathBuf>,
    /// The content site.
    pub content: String,
    /// The accounts realm: `shared` (nex-db's default, with `auth.admin`),
    /// or a realm of its own, whose accounts and sessions no other realm
    /// sees.
    pub realm: String,
    /// The boot account of a realm of its own.
    pub admin: Option<String>,
    /// Anyone may make an account at `/register` (a realm of its own
    /// only).
    pub register: bool,
    /// A contact form at `/contact`, whose messages wait at
    /// `/admin/contact`.
    pub contact: bool,
    /// The forms it declares (`[host.<name>.form.<form>]`).
    pub forms: std::sync::Arc<crate::forms::Forms>,
    /// Only signed-in people see this site (`private`); unset, the site
    /// follows `site.private`.
    pub private: Option<bool>,
    /// How sign-up is held back (`register_verify`, `register_per_address`,
    /// `register_per_hour`).
    pub signup: crate::site::SignupRules,
    /// The public room the site keeps for everyone
    /// (`[host.<name>.chat] lobby`).
    pub lobby: Option<String>,
    /// The realm's profile fields (`[host.<name>.account]`, a realm of its
    /// own only).
    pub profile: std::sync::Arc<crate::profile::ProfileFields>,
    /// Content an app bundle brings (`seeds`, a folder of `pages/` and
    /// `posts/`), put in the profile's content site once per file.
    pub seeds: Option<PathBuf>,
    /// The structured data's `logo`, `same_as` and `faq_pages`, when the
    /// profile sets any (each unset one from `[site]`).
    pub schema: Option<crate::site_schema::SchemaSettings>,
}

/// Every profile, and the default one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProfiles {
    /// The profiles, in name order.
    pub profiles: Vec<HostProfile>,
    /// The profile a host no profile names gets.
    pub default: Option<usize>,
}

const PROFILE_KEYS: &[&str] = &[
    "account",
    "admin",
    "api",
    "chat",
    "contact",
    "content",
    "errors",
    "faq_pages",
    "form",
    "hosts",
    "log_rule",
    "logo",
    "name",
    "private",
    "realm",
    "register",
    "register_per_address",
    "register_per_hour",
    "register_verify",
    "same_as",
    "search_path",
    "seeds",
    "theme",
];

/// The keys of a profile's `[host.<name>.api]` (the budget is the
/// process's, in `[api]`).
const PROFILE_API_KEYS: &[&str] = &["enabled", "prefix"];

/// The keys of a profile's `[host.<name>.chat]` (the limits are the
/// process's, in `[chat]`).
const PROFILE_CHAT_KEYS: &[&str] = &["enabled", "lobby", "path"];

/// `[host.<name>] register_verify` (`email` by default when the server has
/// mail, else `none`), `register_per_address` and `register_per_hour`, for
/// a site with sign-up on.
fn signup_rules(
    config: &Config,
    at: &str,
    register: bool,
) -> Result<crate::site::SignupRules, String> {
    use crate::site::{SignupRules, Verify};
    let e = |e: wasp_core::suite::Error| e.to_string();
    let verify: Option<String> = config.get(&format!("{at}.register_verify")).map_err(e)?;
    let per_address: Option<u64> = config
        .get(&format!("{at}.register_per_address"))
        .map_err(e)?;
    let per_hour: Option<u64> = config.get(&format!("{at}.register_per_hour")).map_err(e)?;
    if !register && (verify.is_some() || per_address.is_some() || per_hour.is_some()) {
        return Err(format!(
            "{at}.register_verify, register_per_address and register_per_hour are for a site with {at}.register = true"
        ));
    }
    let mail = config
        .get::<String>("mail.from")
        .map_err(e)?
        .is_some_and(|f| !f.trim().is_empty());
    let verify = match verify.as_deref().map(str::trim) {
        None if mail => Verify::Email,
        None | Some("none") => Verify::None,
        Some("email") if mail => Verify::Email,
        Some("email") => {
            return Err(format!(
                "{at}.register_verify = \"email\" sends a link, and this server has no mail: set [mail] from, or use \"admin\""
            ));
        }
        Some("admin") => Verify::Admin,
        Some(other) => {
            return Err(format!(
                "{at}.register_verify is `email`, `admin` or `none`, not `{other}`"
            ));
        }
    };
    let d = SignupRules::default();
    let per_address = per_address.unwrap_or(u64::from(d.per_address));
    let per_hour = per_hour.unwrap_or(u64::from(d.per_hour));
    if !(1..=1000).contains(&per_address) {
        return Err(format!("{at}.register_per_address is 1 to 1000"));
    }
    if !(1..=100_000).contains(&per_hour) {
        return Err(format!("{at}.register_per_hour is 1 to 100000"));
    }
    Ok(SignupRules {
        verify,
        per_address: u32::try_from(per_address).unwrap_or(d.per_address),
        per_hour: u32::try_from(per_hour).unwrap_or(d.per_hour),
    })
}

/// The longest lobby name: a room's name (`chat::room::NAME_MAX`).
const LOBBY_MAX: usize = 60;

/// `host` as profiles compare it: lower case, without a port or a trailing
/// dot.
#[must_use]
pub fn normalize(host: &str) -> String {
    let h = host.trim();
    let h = if let Some(rest) = h.strip_prefix('[') {
        // An IPv6 literal: `[::1]:8080`.
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').map_or(h, |(name, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                name
            } else {
                h
            }
        })
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl HostProfiles {
    /// The profiles `[host.*]` sets, or `None` when there are none.
    pub fn from_config(config: &Config) -> Result<Option<HostProfiles>, String> {
        let e = |e: wasp_core::suite::Error| e.to_string();
        let names: Vec<&str> = config
            .keys("host")
            .into_iter()
            .filter(|k| *k != "default")
            .collect();
        if names.is_empty() {
            if config.contains("host.default") {
                return Err(
                    "host.default names a profile, but there is no [host.<name>]".to_owned(),
                );
            }
            return Ok(None);
        }
        if !config.keys("form").is_empty() {
            return Err(
                "[form.<name>] is for a site without host profiles: declare each form in its profile, as [host.<name>.form.<form>]"
                    .to_owned(),
            );
        }
        let mut profiles = Vec::new();
        let mut seen: Vec<(String, String)> = Vec::new();
        for name in names {
            let at = format!("host.{name}");
            if !name_ok(name) || name.contains('.') {
                return Err(format!(
                    "[{at}]: a profile name is lower case letters, digits and `-`"
                ));
            }
            if let Some(k) = config
                .keys(&at)
                .into_iter()
                .find(|k| !PROFILE_KEYS.contains(k))
            {
                return Err(format!(
                    "unknown key `{at}.{k}`: the keys of a host profile are {}",
                    PROFILE_KEYS.join(", ")
                ));
            }
            if let Some(k) = config
                .keys(&format!("{at}.api"))
                .into_iter()
                .find(|k| !PROFILE_API_KEYS.contains(k))
            {
                return Err(format!(
                    "unknown key `{at}.api.{k}`: a host profile's API keys are {}",
                    PROFILE_API_KEYS.join(", ")
                ));
            }
            if let Some(k) = config
                .keys(&format!("{at}.chat"))
                .into_iter()
                .find(|k| !PROFILE_CHAT_KEYS.contains(k))
            {
                return Err(format!(
                    "unknown key `{at}.chat.{k}`: a host profile's chat keys are {}",
                    PROFILE_CHAT_KEYS.join(", ")
                ));
            }
            let hosts: Vec<String> = config
                .get(&format!("{at}.hosts"))
                .map_err(e)?
                .ok_or_else(|| format!("{at}.hosts is missing"))?;
            if hosts.is_empty() {
                return Err(format!("{at}.hosts is empty"));
            }
            let mut exact = Vec::new();
            let mut wildcards = Vec::new();
            for h in &hosts {
                let n = h.trim().to_ascii_lowercase();
                if let Some(rest) = n.strip_prefix("*.") {
                    if !name_ok(rest) || !rest.contains('.') {
                        return Err(format!(
                            "{at}.hosts: `{h}`: a wildcard is `*.` and a name of two labels or more (`*.example.com`)"
                        ));
                    }
                    wildcards.push(format!(".{rest}"));
                } else if name_ok(&n) {
                    exact.push(n.clone());
                } else {
                    return Err(format!("{at}.hosts: `{h}` is not a host name"));
                }
                if let Some((_, other)) = seen.iter().find(|(x, _)| *x == n) {
                    return Err(format!(
                        "{at}.hosts: `{h}` is in [host.{other}] too; a host is in one profile"
                    ));
                }
                seen.push((n, name.to_owned()));
            }
            let realm: String = config
                .get_or(&format!("{at}.realm"), "shared".to_owned())
                .map_err(e)?;
            let realm_ok = realm == "shared"
                || (realm.len() <= 32
                    && realm.starts_with(|c: char| c.is_ascii_lowercase())
                    && realm
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
            if !realm_ok || realm == "users" {
                return Err(format!(
                    "{at}.realm is `{realm}`: `shared`, or a name of lower case letters, digits and `_` (not `users`)"
                ));
            }
            let admin: Option<String> = config.get(&format!("{at}.admin")).map_err(e)?;
            if admin.is_some() && realm == "shared" {
                return Err(format!(
                    "{at}.admin is for a realm of its own; the shared realm's boot account is auth.admin"
                ));
            }
            let register: bool = config.get_or(&format!("{at}.register"), false).map_err(e)?;
            if register && realm == "shared" {
                return Err(format!(
                    "{at}.register opens sign-up to anyone: it is for a realm of its own, not the shared one"
                ));
            }
            let signup = signup_rules(config, &at, register)?;
            let contact: bool = config.get_or(&format!("{at}.contact"), false).map_err(e)?;
            let forms = std::sync::Arc::new(crate::forms::Forms::from_config(
                config,
                &format!("{at}.form"),
            )?);
            let lobby: Option<String> = config.get(&format!("{at}.chat.lobby")).map_err(e)?;
            if let Some(l) = &lobby
                && (l.trim().is_empty()
                    || l.chars().count() > LOBBY_MAX
                    || l.chars().any(char::is_control))
            {
                return Err(format!(
                    "{at}.chat.lobby is a room name of 1 to {} characters",
                    LOBBY_MAX
                ));
            }
            let profile =
                crate::profile::ProfileFields::from_config(config, &format!("{at}.account"))?;
            if realm == "shared" && !config.keys(&format!("{at}.account")).is_empty() {
                return Err(format!(
                    "[{at}.account] is for a realm of its own; the shared realm's profile fields are [account]"
                ));
            }
            let content: String = config
                .get_or(&format!("{at}.content"), name.to_owned())
                .map_err(e)?;
            if !name_ok(&content) || content.contains('.') {
                return Err(format!(
                    "{at}.content: a content site is lower case letters, digits and `-`"
                ));
            }
            profiles.push(HostProfile {
                name: name.to_owned(),
                exact,
                wildcards,
                site_name: config.get(&format!("{at}.name")).map_err(e)?,
                theme: config.get(&format!("{at}.theme")).map_err(e)?,
                content,
                realm,
                admin,
                register,
                contact,
                forms,
                private: config.get(&format!("{at}.private")).map_err(e)?,
                signup,
                lobby,
                profile,
                seeds: config.get(&format!("{at}.seeds")).map_err(e)?,
                schema: if ["logo", "same_as", "faq_pages", "search_path"]
                    .iter()
                    .any(|k| config.contains(&format!("{at}.{k}")))
                {
                    let site = crate::site_schema::SchemaSettings::from_config(
                        config,
                        "site",
                        &crate::site_schema::SchemaSettings::default(),
                    )?;
                    Some(crate::site_schema::SchemaSettings::from_config(
                        config, &at, &site,
                    )?)
                } else {
                    None
                },
            });
        }
        let default = match config.get::<String>("host.default").map_err(e)? {
            None => None,
            Some(d) => Some(
                profiles
                    .iter()
                    .position(|p| p.name == d)
                    .ok_or_else(|| format!("host.default is `{d}`: no [host.{d}]"))?,
            ),
        };
        Ok(Some(HostProfiles { profiles, default }))
    }

    /// The profile that serves `host` (as a request names it): an exact
    /// name, else the longest wildcard, else the default.
    #[must_use]
    pub fn pick(&self, host: &str) -> Option<usize> {
        let h = normalize(host);
        if let Some(i) = self.profiles.iter().position(|p| p.exact.contains(&h)) {
            return Some(i);
        }
        let mut best: Option<(usize, usize)> = None;
        for (i, p) in self.profiles.iter().enumerate() {
            for w in &p.wildcards {
                // One more label: `a.example.com` for `.example.com`.
                if let Some(label) = h.strip_suffix(w.as_str())
                    && !label.is_empty()
                    && !label.contains('.')
                    && best.is_none_or(|(_, len)| w.len() > len)
                {
                    best = Some((i, w.len()));
                }
            }
        }
        best.map(|(i, _)| i).or(self.default)
    }
}

/// The core's authenticator with host profiles that have realms of their
/// own: each request is authenticated by its profile's realm, so a session
/// of one realm is no one on another profile. A host no profile names is a
/// guest (the router answers it 421, or the default profile, whose realm
/// then decides).
pub struct HostAuth {
    profiles: HostProfiles,
    realms: Vec<std::sync::Arc<dyn wasp_core::Authenticator>>,
}

impl HostAuth {
    /// One authenticator per profile, in the profiles' order.
    #[must_use]
    pub fn new(
        profiles: HostProfiles,
        realms: Vec<std::sync::Arc<dyn wasp_core::Authenticator>>,
    ) -> HostAuth {
        HostAuth { profiles, realms }
    }
}

impl wasp_core::Authenticator for HostAuth {
    fn authenticate(
        &self,
        request: wasp_core::RequestView<'_>,
        profile: &wasp_core::Profile,
        out: &mut wasp_core::AuthOut,
    ) -> wasp_core::Authentication {
        let host = request
            .head()
            .header("host")
            .and_then(|h| std::str::from_utf8(h).ok())
            .unwrap_or("");
        match self.profiles.pick(host).and_then(|i| self.realms.get(i)) {
            Some(realm) => realm.authenticate(request, profile, out),
            None => wasp_core::Authentication::Identified(wasp_core::Identity::guest()),
        }
    }
}

/// The site's web service with host profiles: hands each request to the
/// site its `Host` names; a host no profile names gets the default
/// profile, else 421, never another profile's site.
pub struct HostRouter {
    profiles: HostProfiles,
    sites: Vec<Box<dyn WebService>>,
}

impl HostRouter {
    /// One site per profile, in the profiles' order.
    #[must_use]
    pub fn new(profiles: HostProfiles, sites: Vec<Box<dyn WebService>>) -> HostRouter {
        HostRouter { profiles, sites }
    }

    fn site_for(&self, host: Option<&str>) -> Option<&dyn WebService> {
        let i = self.profiles.pick(host.unwrap_or(""))?;
        self.sites.get(i).map(AsRef::as_ref)
    }
}

impl WebService for HostRouter {
    fn respond(
        &self,
        req: &HttpRequest<'_>,
        env: &Envelope,
        caller: &Caller<'_>,
        reply: &mut HttpReply,
    ) -> Answered {
        let host = req.head().header_str("host");
        match self.site_for(host) {
            Some(site) => site.respond(req, env, caller, reply),
            None => {
                reply.text(421, "This server does not serve that host.\n");
                Answered::from(Outcome::Done)
            }
        }
    }

    fn classify(&self, head: &HttpHead<'_>) -> WorkClass {
        self.site_for(head.header_str("host"))
            .map_or(WorkClass::Quick, |s| s.classify(head))
    }

    fn upgrade(
        &self,
        head: &HttpHead<'_>,
        env: &Envelope,
        caller: &Caller<'_>,
    ) -> gateway_io::Upgrade {
        // Only the site the host names, never another profile's routes.
        match self.site_for(head.header_str("host")) {
            Some(site) => site.upgrade(head, env, caller),
            None => gateway_io::Upgrade::Refuse(421),
        }
    }

    fn done(&self, env: &Envelope, finished: &Finished) {
        // The request's head is gone by now: every site forgets what it kept
        // for it (each keeps only its own requests).
        for site in &self.sites {
            site.done(env, finished);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profiles(text: &str) -> Result<Option<HostProfiles>, String> {
        HostProfiles::from_config(&Config::from_text(text).expect("toml"))
    }

    #[test]
    fn structured_data_settings_per_profile() {
        let p = profiles(
            "[site]\nlogo = \"/static/site-logo.png\"\nsame_as = [\"https://a.example/x\"]\n\
             [host.boats]\nhosts = [\"boats.example\"]\nfaq_pages = [\"dealers\"]\nsearch_path = \"/boats/\"\n\
             [host.plain]\nhosts = [\"plain.example\"]\n\
             [host.search]\nhosts = [\"search.example\"]\nsearch_path = \"/find\"\n",
        )
        .expect("ok")
        .expect("profiles");
        let boats = p.profiles.iter().find(|x| x.name == "boats").unwrap();
        let schema = boats.schema.as_ref().expect("its own");
        // Its own pages, and [site]'s logo and links for the keys it leaves out.
        assert_eq!(schema.faq_pages, vec!["dealers".to_owned()]);
        assert_eq!(schema.logo, "/static/site-logo.png");
        assert_eq!(schema.same_as, vec!["https://a.example/x".to_owned()]);
        assert_eq!(schema.search_path, "/boats/");
        let search = p.profiles.iter().find(|x| x.name == "search").unwrap();
        assert_eq!(
            search.schema.as_ref().expect("its own").search_path,
            "/find"
        );
        let plain = p.profiles.iter().find(|x| x.name == "plain").unwrap();
        assert!(plain.schema.is_none(), "follows [site]");
        let e = profiles("[host.boats]\nhosts = [\"boats.example\"]\nlogo = \"ftp://x\"\n")
            .expect_err("a bad logo");
        assert!(e.contains("host.boats.logo"), "{e}");
    }

    #[test]
    fn forms_are_declared_per_profile() {
        let p = profiles(
            "[auth]\nstore = \"nex\"\n[host.main]\nhosts = [\"example.com\"]\n\
             [host.main.form.waitlist.fields.email]\ntype = \"email\"\n",
        )
        .expect("ok")
        .expect("profiles");
        assert_eq!(p.profiles[0].forms.all()[0].path, "/form/waitlist");
        let e = profiles(
            "[auth]\nstore = \"nex\"\n[host.main]\nhosts = [\"example.com\"]\n\
             [form.waitlist.fields.email]\ntype = \"email\"\n",
        )
        .expect_err("a top-level form beside profiles");
        assert!(e.contains("[host.<name>.form.<form>]"), "{e}");
    }

    #[test]
    fn hosts_are_matched_exactly_then_by_the_longest_wildcard() {
        let p = profiles(
            "[host.main]\nhosts = [\"example.com\", \"www.example.com\", \"*.example.com\"]\n\
             [host.blog]\nhosts = [\"*.blog.example.com\", \"blog.example.com\"]\n",
        )
        .expect("ok")
        .expect("profiles");
        let name = |h: &str| p.pick(h).map(|i| p.profiles[i].name.as_str());
        assert_eq!(name("Example.COM:8443"), Some("main"));
        assert_eq!(name("shop.example.com"), Some("main"));
        assert_eq!(
            name("blog.example.com"),
            Some("blog"),
            "exact beats a wildcard"
        );
        assert_eq!(
            name("ann.blog.example.com"),
            Some("blog"),
            "the longest wildcard"
        );
        assert_eq!(name("a.b.c.example.com"), None, "one label only");
        assert_eq!(name("example.org"), None, "no default: 421");
        assert_eq!(name("example.com."), Some("main"));
    }

    #[test]
    fn profiles_are_checked() {
        for (text, says) in [
            (
                "[host.a]\nhosts = [\"x.com\"]\n[host.b]\nhosts = [\"X.com\"]\n",
                "in [host.a] too",
            ),
            ("[host.a]\nhosts = [\"*.com\"]\n", "two labels"),
            ("[host.a]\nhosts = [\"bad host\"]\n", "not a host name"),
            ("[host.a]\nhost = [\"x.com\"]\n", "unknown key"),
            (
                "[host.a]\nhosts = [\"x.com\"]\nrealm = \"Own\"\n",
                "lower case",
            ),
            (
                "[host.a]\nhosts = [\"x.com\"]\nrealm = \"users\"\n",
                "not `users`",
            ),
            (
                "[host.a]\nhosts = [\"x.com\"]\nadmin = \"a@x.com\"\n",
                "realm of its own",
            ),
            ("[host]\ndefault = \"a\"\n", "no [host.<name>]"),
            (
                "[host]\ndefault = \"b\"\n[host.a]\nhosts = [\"x.com\"]\n",
                "no [host.b]",
            ),
        ] {
            let e = profiles(text).expect_err(text);
            assert!(e.contains(says), "{text}: {e}");
        }
        assert!(profiles("[site]\nname = \"x\"\n").expect("ok").is_none());
        let d = profiles("[host]\ndefault = \"a\"\n[host.a]\nhosts = [\"x.com\"]\n")
            .expect("ok")
            .expect("profiles");
        assert_eq!(d.pick("anything.org"), Some(0), "the default");
    }

    #[test]
    fn sign_up_holds_by_email_with_mail_and_its_limits_are_checked() {
        use crate::site::Verify;
        let site = "[host.a]\nhosts = [\"x.com\"]\nrealm = \"own\"\nregister = true\n";
        let rules = |extra: &str| {
            profiles(&format!("{site}{extra}")).map(|p| p.expect("profiles").profiles[0].signup)
        };
        let plain = rules("").expect("ok");
        assert_eq!(
            (plain.verify, plain.per_address, plain.per_hour),
            (Verify::None, 5, 60)
        );
        let mail = "[mail]\nfrom = \"x <no-reply@x.com>\"\n";
        assert_eq!(
            profiles(&format!("{mail}{site}"))
                .expect("ok")
                .expect("p")
                .profiles[0]
                .signup
                .verify,
            Verify::Email,
            "with mail, email by default"
        );
        let r = rules(
            "register_verify = \"admin\"\nregister_per_address = 2\nregister_per_hour = 500\n",
        )
        .expect("ok");
        assert_eq!(
            (r.verify, r.per_address, r.per_hour),
            (Verify::Admin, 2, 500)
        );
        for (extra, says) in [
            ("register_verify = \"email\"\n", "no mail"),
            ("register_verify = \"maybe\"\n", "not `maybe`"),
            ("register_per_address = 0\n", "1 to 1000"),
            ("register_per_hour = 100001\n", "1 to 100000"),
        ] {
            let e = rules(extra).expect_err(extra);
            assert!(e.contains(says), "{extra}: {e}");
        }
        let e = profiles(
            "[host.a]\nhosts = [\"x.com\"]\nrealm = \"own\"\nregister_verify = \"admin\"\n",
        )
        .expect_err("no sign-up");
        assert!(e.contains("register = true"), "{e}");
    }
}
