//! Open sign-up, for a site whose accounts are a realm of its own
//! (`[host.<name>] register = true`): `GET /register` shows the form, and
//! `POST /register` makes a member account.
//!
//! What keeps it from being abused:
//!
//! - five sign-ups an hour from one client address (`register_per_address`;
//!   an IPv6 address counts by its /64, which one machine usually holds
//!   whole), three a day for one email, and 60 an hour for the whole site
//!   (`register_per_hour`), spread out once a burst of that many is spent;
//!   past any of them the answer says so in words, with `Retry-After`;
//! - a bot check that never leaves this server: a field hidden from people
//!   that a form-filling bot fills in, and a sealed ticket that says when
//!   the form was shown (sent back in under three seconds is a bot, after
//!   two hours the form has expired);
//! - the same answer whether or not the email has an account already, so
//!   the form tells nobody who is here, and the password is hashed either
//!   way, so the answer takes as long;
//! - the realm's boot account can never be signed up for;
//! - an audit line for every account made and every refusal past the
//!   typos.
//!
//! A new account then signs in like any other. With `register_verify` it is
//! held until its email is confirmed or an administrator approves it: it
//! reads, and may not post (see `site_confirm`).

use std::time::{Duration, Instant};

use web_net::form_net::{self, Secret};
use web_net::{get, post};

use crate::nex::{NAME_MAX, PRE_COOKIE, Registered};
use crate::site::{Verify, query_value};
use crate::site_account::{Accounts, now_secs, open, seal};
use crate::site_nex::{NexCx, NexRoute, hash_slot};
use crate::theme::Form;

/// The ticket's AAD: a sealed sign-in step never opens as a ticket.
const TICKET_AAD: &[u8] = b"wasp sign-up ticket v1";
/// A form sent back sooner than this after it was shown is a bot's.
const TICKET_MIN: u64 = 3;
/// A form older than this has expired.
const TICKET_MAX: u64 = 2 * 3600;
/// The window for sign-ups from one client address.
const HOUR: Duration = Duration::from_secs(3600);
/// Sign-ups for one email per day.
const PER_EMAIL: u32 = 3;
/// The longest email, in bytes.
const EMAIL_MAX: usize = 254;
/// Names nobody signs up as: they would pass for the site's own.
const RESERVED: &[&str] = &[
    "admin",
    "administrator",
    "moderator",
    "mod",
    "staff",
    "support",
    "system",
    "root",
    "wasp",
];

form_net::form! {
    /// The sign-up form. `website` is the field people never see; `ticket`
    /// says when the form was shown.
    struct RegisterForm {
        name: String,
        email: String,
        password: Secret,
        website: String,
        ticket: String,
    }
    ignore = ["csrf_token"];
}

/// The name, when it is one: 2 to [`NAME_MAX`] characters, no control
/// characters, not one of the [`RESERVED`].
pub(crate) fn name_ok(name: &str) -> bool {
    let n = name.chars().count();
    (2..=NAME_MAX).contains(&n)
        && !name.chars().any(char::is_control)
        && !RESERVED.contains(&name.to_lowercase().as_str())
}

/// Whether `email` reads as an address: one `@`, something either side, a
/// dot in the domain, no spaces.
/// Whether `email` is on a domain mail can reach: not a name kept for
/// examples and tests (`example.com`, `.example`, `.test`, `.invalid`,
/// `.localhost`, RFC 2606 and 6761), nor a private one (`.local`,
/// `.internal`, `.lan`), nor an address literal. An administrator's email
/// must be, since it is where a reset link goes, and a made-up domain may
/// one day be anyone's.
pub(crate) fn real_address(email: &str) -> bool {
    if !email_ok(email) {
        return false;
    }
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    let domain = domain.to_ascii_lowercase();
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) || domain.starts_with('[') {
        return false;
    }
    let tld = labels[labels.len() - 1];
    let second = labels[labels.len() - 2];
    let kept = matches!(
        tld,
        "example" | "test" | "invalid" | "localhost" | "local" | "internal" | "lan" | "localdomain"
    );
    let example = second == "example" && matches!(tld, "com" | "net" | "org");
    !kept && !example && !tld.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn email_ok(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    email.len() <= EMAIL_MAX
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(crate) use crate::site::address_key;

/// The per-email counter's key: the email's hash, as an address (the
/// tracker counts by address; this one is never a real client's).
pub(crate) fn email_key(email: &str) -> std::net::IpAddr {
    let digest = crypt_io::hash::blake3(format!("wasp sign-up {email}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    std::net::IpAddr::V6(std::net::Ipv6Addr::from(b))
}

/// A ticket for a form shown now.
fn ticket(acc: &Accounts) -> Option<String> {
    seal(acc.keys.ticket_key(), TICKET_AAD, &now_secs().to_be_bytes())
}

/// How old the form whose ticket this is, in seconds; `None` when it is not
/// a ticket.
fn ticket_age(acc: &Accounts, text: &str) -> Option<u64> {
    let plain = open(acc.keys.ticket_key(), TICKET_AAD, text.trim())?;
    let shown = u64::from_be_bytes(<[u8; 8]>::try_from(&plain[..]).ok()?);
    Some(now_secs().saturating_sub(shown))
}

/// The form, with a message and what was typed (never the password).
fn page(
    acc: &Accounts,
    cx: &mut NexCx<'_>,
    error: &str,
    name: &str,
    email: &str,
) -> web_net::Result {
    cx.set_header("cache-control", "no-store");
    if web_net::Identity::csrf_binding(cx.identity()).is_none() {
        if cx.query("cookies")?.is_some() {
            cx.status(400);
            let form = Form {
                error: "Making an account needs cookies. Please allow cookies for this site, then try again."
                    .to_owned(),
                ..Form::default()
            };
            return cx.render(&acc.pages.page("Create an account", None, "", Some(form)));
        }
        // The first visit: the pre-session cookie the form's token is bound
        // to, then the same page.
        let pre = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
        let pre: String = pre[..16].iter().map(|b| format!("{b:02x}")).collect();
        cx.set_header(
            "set-cookie",
            format!("{PRE_COOKIE}={pre}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        );
        return cx.redirect(303, "/register?cookies=1");
    }
    let form = Form {
        action: cx.url("/register")?,
        csrf: cx.csrf_token()?,
        error: error.to_owned(),
        name: name.to_owned(),
        email: email.to_owned(),
        ticket: ticket(acc).ok_or_else(|| web_net::Error::internal("register.seal"))?,
        ..Form::default()
    };
    cx.render(&acc.pages.page("Create an account", None, "", Some(form)))
}

/// The sign-up routes, when the site has sign-up on.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    if !acc.register {
        return Vec::new();
    }
    let s = acc.clone();
    let form_page: NexRoute = get("/register", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, &s.welcome);
        }
        page(&s, cx, "", "", "")
    })
    .public()
    .template("register")
    .name("register");

    let s = acc.clone();
    let submit: NexRoute = post("/register", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, &s.welcome);
        }
        let form: RegisterForm = cx.form()?;
        let client = cx.request().client().addr();
        let from = client.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let name = form.name.trim().to_owned();
        let email = form.email.trim().to_lowercase();
        // Every outcome that must not say whether the email is taken ends
        // here: the sign-in page, with the same notice.
        let verify = s.signup.verify;
        let done = |cx: &mut NexCx<'_>| {
            let confirm = match verify {
                Verify::None => String::new(),
                v => format!("&confirm={}", v.as_str()),
            };
            let to = format!(
                "/sign-in?registered=1{confirm}&next={}",
                query_value(&cx.url(&s.welcome)?)
            );
            cx.redirect(303, &to)
        };
        let now = Instant::now();
        if let Some(c) = client.map(address_key)
            && !s.signups.admit(c, now, s.signup.per_address, HOUR)
        {
            let wait = s.signups.wait(c, now, HOUR).as_secs().max(1);
            cx.status(429);
            cx.set_header("retry-after", wait.to_string());
            crate::events::audit(s.auth.realm(), &from, "register_refused_address", &email);
            return page(
                &s,
                cx,
                "Too many new accounts from your address. Please try again later.",
                &name,
                &email,
            );
        }
        match ticket_age(&s, &form.ticket) {
            Some(age) if form.website.is_empty() && age >= TICKET_MIN => {
                if age > TICKET_MAX {
                    cx.status(422);
                    return page(
                        &s,
                        cx,
                        "The form was open too long. Please try again.",
                        &name,
                        &email,
                    );
                }
            }
            // A bot: told what a person is told, and nothing is made.
            _ => {
                crate::events::audit(s.auth.realm(), &from, "register_refused_bot", &email);
                return done(cx);
            }
        }
        if !name_ok(&name) {
            cx.status(422);
            return page(
                &s,
                cx,
                &format!("Your name must be 2 to {NAME_MAX} characters, and not a name the site uses itself."),
                &name,
                &email,
            );
        }
        if !email_ok(&email) {
            cx.status(422);
            return page(&s, cx, "That email address does not look right.", &name, &email);
        }
        // The whole site's pace: a wave of sign-ups from many addresses
        // waits its turn.
        if let Err(wait) = s.pace.take(now, s.signup.per_hour) {
            let secs = wait.as_secs().max(1);
            cx.status(503);
            cx.set_header("retry-after", secs.to_string());
            let at = now_secs();
            let last = s.busy_logged.load(std::sync::atomic::Ordering::Relaxed);
            if at.saturating_sub(last) >= 60
                && s.busy_logged
                    .compare_exchange(
                        last,
                        at,
                        std::sync::atomic::Ordering::Relaxed,
                        std::sync::atomic::Ordering::Relaxed,
                    )
                    .is_ok()
            {
                crate::events::audit(s.auth.realm(), &from, "register_refused_busy", &email);
            }
            let minutes = secs.div_ceil(60);
            return page(
                &s,
                cx,
                &format!(
                    "Many accounts are being made right now. Please try again in {minutes} minute{}.",
                    if minutes == 1 { "" } else { "s" }
                ),
                &name,
                &email,
            );
        }
        if !s
            .signups
            .admit(email_key(&email), now, PER_EMAIL, Duration::from_secs(86_400))
        {
            crate::events::audit(s.auth.realm(), &from, "register_refused_email", &email);
            return done(cx);
        }
        if s
            .boot
            .as_deref()
            .is_some_and(|b| b.trim().eq_ignore_ascii_case(&email))
        {
            crate::events::audit(s.auth.realm(), &from, "register_refused_boot", &email);
            return done(cx);
        }
        // Argon2id runs here, on this worker, at most a few at once.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        match s
            .auth
            .register(&email, &name, form.password.expose())
            .map_err(|_| web_net::Error::unavailable("auth.unavailable"))?
        {
            Registered::Made(user) => {
                crate::events::audit(s.auth.realm(), &email, "registered", &email);
                if verify != Verify::None {
                    // Never left able to post: an account that can't be
                    // held goes again.
                    if s.auth.hold_new(user).is_err() {
                        let _ = s.auth.remove(user);
                        return Err(web_net::Error::unavailable("auth.unavailable"));
                    }
                    if verify == Verify::Email
                        && !crate::site_confirm::send_link(&s, cx, user, &email)?
                    {
                        crate::events::warn(format!(
                            "no confirm link could be made for {email}: the request's host can't go in a link"
                        ));
                    }
                }
            }
            Registered::Taken => crate::events::audit(s.auth.realm(), &from, "register_taken", &email),
            Registered::Weak(why) => {
                cx.status(422);
                return page(&s, cx, &why, &name, &email);
            }
        }
        done(cx)
    })
    .public()
    .template("register")
    .name("register-post")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    vec![form_page, submit]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_real_address_is_on_a_domain_mail_can_reach() {
        for good in [
            "admin@artexsoftware.com",
            "me@mail.co.uk",
            "a@wasp-mail.net",
            "x@examples.com",
        ] {
            assert!(real_address(good), "{good}");
        }
        for made_up in [
            "admin@example.com",
            "admin@mail.example.org",
            "a@site.example",
            "a@box.test",
            "a@x.invalid",
            "a@host.localhost",
            "a@nas.local",
            "a@svc.internal",
            "a@10.0.0.1",
            "a@localhost",
            "not an email",
        ] {
            assert!(!real_address(made_up), "{made_up}");
        }
    }

    #[test]
    fn names_and_emails_are_checked() {
        assert!(name_ok("Matt"));
        assert!(name_ok("Ann Lee"));
        assert!(!name_ok("A"));
        assert!(!name_ok("Admin"));
        assert!(!name_ok("bad\u{7}name"));
        assert!(!name_ok(&"x".repeat(NAME_MAX + 1)));
        assert!(email_ok("ann@example.com"));
        assert!(!email_ok("ann@example"));
        assert!(!email_ok("ann example@example.com"));
        assert!(!email_ok("@example.com"));
        assert!(!email_ok("ann@@example.com"));
        assert!(!email_ok("ann@.example.com"));
    }

    #[test]
    fn an_ipv6_client_counts_by_its_64_and_a_mapped_ipv4_as_itself() {
        let a: std::net::IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: std::net::IpAddr = "2001:db8:1:2:ffff:1:2:3".parse().unwrap();
        let c: std::net::IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(address_key(a), address_key(b));
        assert_ne!(address_key(a), address_key(c));
        let v4: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: std::net::IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(address_key(mapped), v4);
        assert_eq!(address_key(v4), v4);
    }

    #[test]
    fn the_sites_pace_lets_a_burst_through_then_one_at_a_time() {
        let pace = crate::site_nex::Pace::default();
        let t = Instant::now();
        for _ in 0..3 {
            assert!(pace.take(t, 3).is_ok());
        }
        let wait = pace.take(t, 3).expect_err("spent");
        assert!(
            wait <= Duration::from_secs(1200) && wait >= Duration::from_secs(1190),
            "{wait:?}"
        );
        assert!(pace.take(t + Duration::from_secs(1201), 3).is_ok());
        assert!(pace.take(t + Duration::from_secs(1202), 3).is_err());
    }

    #[test]
    fn an_email_key_is_fixed_and_its_own() {
        assert_eq!(email_key("ann@example.com"), email_key("ann@example.com"));
        assert_ne!(email_key("ann@example.com"), email_key("bob@example.com"));
    }
}
