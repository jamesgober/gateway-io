//! A contact form (`[host.<name>] contact = true`): `GET /contact` shows
//! it, `POST /contact` keeps the message for the site's admins, and
//! `/admin/contact` lists what came until an admin marks it done. No mail
//! is sent; the message waits on the site.
//!
//! | Path | What |
//! |---|---|
//! | `GET /contact` | the form, for anyone |
//! | `POST /contact` | `name`, `email` (optional), `text`: kept, then back to the form with a thank-you |
//! | `GET /admin/contact` | the messages waiting, the newest first (administrators) |
//! | `POST /admin/contact/done` | `message`: deletes it |
//!
//! What keeps it from being abused, as with sign-up:
//!
//! - five messages an hour from one client address (an IPv6 address
//!   counts by its /64), and 30 an hour for the whole site, spread out once
//!   a burst of that many is spent; past either the answer says so in
//!   words, with `Retry-After`;
//! - the same bot check as sign-up: a field people never see, and a sealed
//!   ticket that says when the form was shown (back in under three seconds
//!   is a bot, after two hours the form has expired). A bot is thanked like
//!   a person and nothing is kept;
//! - at most [`CONTACT_MAX`] messages wait at once: past it the form says
//!   the site can't take messages now;
//! - an audit line for every message kept and every refusal past the
//!   typos.

use std::time::{Duration, Instant, SystemTime};

use wasp_core::UserId;
use web_net::form_net;
use web_net::{get, post};

use crate::nex::{CONTACT_MAX, ContactMessage, PRE_COOKIE};
use crate::site_account::{ADMINING, Accounts, guard, me, now_secs, open, seal, store, when};
use crate::site_nex::{NexCx, NexRoute};
use crate::site_register::{address_key, email_ok};
use crate::theme::{ContactView, Form};

/// The ticket's AAD: a sign-up ticket never opens as a contact one.
const TICKET_AAD: &[u8] = b"wasp contact ticket v1";
/// A form sent back sooner than this after it was shown is a bot's.
const TICKET_MIN: u64 = 3;
/// A form older than this has expired.
const TICKET_MAX: u64 = 2 * 3600;
/// The window for messages from one client address.
const HOUR: Duration = Duration::from_secs(3600);
/// Messages an hour from one client address.
const PER_ADDRESS: u32 = 5;
/// Messages an hour for the whole site.
const PER_HOUR: u32 = 30;
/// The longest name, in characters.
pub const NAME_MAX: usize = 60;
/// The longest message, in characters.
pub const TEXT_MAX: usize = 5000;

form_net::form! {
    /// The contact form. `website` is the field people never see; `ticket`
    /// says when the form was shown.
    struct ContactForm {
        name: String,
        email: String,
        text: String,
        website: String,
        ticket: String,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// The done button on one message.
    struct DoneForm {
        message: String,
    }
    ignore = ["csrf_token"];
}

/// What was typed, to fill in again after a refusal.
#[derive(Default)]
struct Typed<'a> {
    name: &'a str,
    email: &'a str,
    text: &'a str,
}

/// Whether a name reads as one: 1 to [`NAME_MAX`] characters, no control
/// characters.
fn name_ok(name: &str) -> bool {
    let n = name.chars().count();
    (1..=NAME_MAX).contains(&n) && !name.chars().any(char::is_control)
}

/// Whether a message reads as one: 1 to [`TEXT_MAX`] characters, no control
/// characters but line breaks and tabs.
fn text_ok(text: &str) -> bool {
    let n = text.chars().count();
    (1..=TEXT_MAX).contains(&n)
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

fn ticket(acc: &Accounts) -> Option<String> {
    seal(acc.keys.ticket_key(), TICKET_AAD, &now_secs().to_be_bytes())
}

fn ticket_age(acc: &Accounts, text: &str) -> Option<u64> {
    let plain = open(acc.keys.ticket_key(), TICKET_AAD, text.trim())?;
    let shown = u64::from_be_bytes(<[u8; 8]>::try_from(&plain[..]).ok()?);
    Some(now_secs().saturating_sub(shown))
}

/// The form, with a message and what was typed.
fn page(
    acc: &Accounts,
    cx: &mut NexCx<'_>,
    error: &str,
    notice: &str,
    typed: &Typed<'_>,
) -> web_net::Result {
    cx.set_header("cache-control", "no-store");
    if web_net::Identity::csrf_binding(cx.identity()).is_none() {
        if cx.query("cookies")?.is_some() {
            cx.status(400);
            let form = Form {
                error: "Sending a message needs cookies. Please allow cookies for this site, then try again."
                    .to_owned(),
                ..Form::default()
            };
            return cx.render(&acc.pages.page("Contact", None, "", Some(form)));
        }
        // The first visit: the pre-session cookie the form's token is bound
        // to, then the same page.
        let pre = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
        let pre: String = pre[..16].iter().map(|b| format!("{b:02x}")).collect();
        cx.set_header(
            "set-cookie",
            format!("{PRE_COOKIE}={pre}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        );
        let back = if cx.query("sent")?.is_some() {
            "/contact?cookies=1&sent=1"
        } else {
            "/contact?cookies=1"
        };
        return cx.redirect(303, back);
    }
    let form = Form {
        action: cx.url("/contact")?,
        csrf: cx.csrf_token()?,
        error: error.to_owned(),
        notice: notice.to_owned(),
        name: typed.name.to_owned(),
        email: typed.email.to_owned(),
        text: typed.text.to_owned(),
        ticket: ticket(acc).ok_or_else(|| web_net::Error::internal("contact.seal"))?,
        ..Form::default()
    };
    cx.render(&acc.pages.page("Contact", None, "", Some(form)))
}

/// The contact form's routes, when the site has one.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    if !acc.contact {
        return Vec::new();
    }
    let s = acc.clone();
    let form_page: NexRoute = get("/contact", move |cx: &mut NexCx<'_>| {
        let notice = if cx.query("sent")?.is_some() {
            "Thank you: your message was sent."
        } else {
            ""
        };
        page(&s, cx, "", notice, &Typed::default())
    })
    .public()
    .template("contact")
    .name("contact");

    let s = acc.clone();
    let submit: NexRoute = post("/contact", move |cx: &mut NexCx<'_>| {
        let form: ContactForm = cx.form()?;
        let client = cx.request().client().addr();
        let from = client.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let name = form.name.trim().to_owned();
        let email = form.email.trim().to_lowercase();
        let text = form.text.trim().replace("\r\n", "\n");
        let typed = Typed {
            name: &name,
            email: &email,
            text: &text,
        };
        let now = Instant::now();
        if let Some(c) = client.map(address_key)
            && !s.contacts.admit(c, now, PER_ADDRESS, HOUR)
        {
            let wait = s.contacts.wait(c, now, HOUR).as_secs().max(1);
            cx.status(429);
            cx.set_header("retry-after", wait.to_string());
            crate::events::audit(s.auth.realm(), &from, "contact_refused_address", "");
            return page(
                &s,
                cx,
                "Too many messages from your address. Please try again later.",
                "",
                &typed,
            );
        }
        match ticket_age(&s, &form.ticket) {
            Some(age) if form.website.is_empty() && age >= TICKET_MIN => {
                if age > TICKET_MAX {
                    cx.status(422);
                    return page(
                        &s,
                        cx,
                        "The form was open too long. Please send it again.",
                        "",
                        &typed,
                    );
                }
            }
            // A bot: thanked like a person, and nothing is kept.
            _ => {
                crate::events::audit(s.auth.realm(), &from, "contact_refused_bot", "");
                return cx.redirect(303, "/contact?sent=1");
            }
        }
        let error = if !name_ok(&name) {
            Some(format!("Your name must be 1 to {NAME_MAX} characters."))
        } else if !email.is_empty() && !email_ok(&email) {
            Some("That email address does not look right.".to_owned())
        } else if !text_ok(&text) {
            Some(format!("The message must be 1 to {TEXT_MAX} characters."))
        } else {
            None
        };
        if let Some(error) = error {
            cx.status(422);
            return page(&s, cx, &error, "", &typed);
        }
        if let Err(wait) = s.contact_pace.take(now, PER_HOUR) {
            let secs = wait.as_secs().max(1);
            cx.status(503);
            cx.set_header("retry-after", secs.to_string());
            crate::events::audit(s.auth.realm(), &from, "contact_refused_busy", "");
            let minutes = secs.div_ceil(60);
            return page(
                &s,
                cx,
                &format!(
                    "Many messages are coming in right now. Please try again in {minutes} minute{}.",
                    if minutes == 1 { "" } else { "s" }
                ),
                "",
                &typed,
            );
        }
        let account = me(cx).ok().map(|u| u.0);
        let id = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
        let message = ContactMessage {
            id: u128::from_be_bytes(<[u8; 16]>::try_from(&id[..16]).unwrap_or_default()),
            at_ms: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            name: name.clone(),
            email: email.clone(),
            account,
            text: text.clone(),
        };
        if !s.auth.add_contact(&message).map_err(store)? {
            cx.status(503);
            crate::events::audit(s.auth.realm(), &from, "contact_refused_full", "");
            return page(
                &s,
                cx,
                "The site can't take messages right now. Please try again later.",
                "",
                &typed,
            );
        }
        crate::events::audit(
            s.auth.realm(),
            &from,
            "contact_received",
            &format!("{:032x}", message.id),
        );
        cx.redirect(303, "/contact?sent=1")
    })
    .public()
    .template("contact")
    .name("contact-post");

    vec![form_page, submit]
}

/// The admin page: the messages waiting.
fn inbox(acc: &Accounts, cx: &mut NexCx<'_>, user: UserId) -> web_net::Result {
    guard(cx);
    let mut contacts = Vec::new();
    for m in acc.auth.contacts(CONTACT_MAX).map_err(store)? {
        let account = match m.account {
            Some(a) => crate::site_admin::who(acc, a)?,
            None => String::new(),
        };
        contacts.push(std::sync::Arc::new(ContactView {
            id: format!("{:032x}", m.id),
            when: when(SystemTime::UNIX_EPOCH + Duration::from_millis(m.at_ms)),
            name: m.name,
            email: m.email,
            account,
            text: m.text,
        }));
    }
    let view = crate::theme::Security {
        contacts: std::sync::Arc::new(contacts),
        dismiss: cx.url("/admin/contact/done")?,
        ..acc.view(cx, user)?
    };
    cx.render_named("admin/inbox", &acc.pages.security_page("Contact", view))
}

/// The admin routes, when the site has a contact form.
pub(crate) fn admin_routes(acc: &Accounts) -> Vec<NexRoute> {
    if !acc.contact {
        return Vec::new();
    }
    let s = acc.clone();
    let list: NexRoute = get("/admin/contact", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        inbox(&s, cx, user)
    })
    .allow(ADMINING)
    .template("admin/inbox")
    .name("admin-contact");

    let s = acc.clone();
    let done: NexRoute = post("/admin/contact/done", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: DoneForm = cx.form()?;
        let id = form.message.trim();
        let id = u128::from_str_radix(id, 16)
            .ok()
            .filter(|_| id.len() == 32)
            .ok_or_else(|| web_net::Error::unprocessable("admin.contact"))?;
        if s.auth.remove_contact(id).map_err(store)? {
            crate::events::audit(
                s.auth.realm(),
                &format!("{:032x}", user.0),
                "contact_done",
                &format!("{id:032x}"),
            );
        }
        cx.redirect(303, "/admin/contact")
    })
    .allow(ADMINING)
    .template("admin/inbox")
    .name("admin-contact-done");

    vec![list, done]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_messages_are_checked() {
        assert!(name_ok("A"));
        assert!(!name_ok(""));
        assert!(!name_ok(&"x".repeat(NAME_MAX + 1)));
        assert!(!name_ok("a\u{7}b"));
        assert!(text_ok("Hello,\r\n\tthere"));
        assert!(!text_ok(""));
        assert!(!text_ok("bell\u{7}"));
        assert!(text_ok(&"é".repeat(TEXT_MAX)));
        assert!(!text_ok(&"é".repeat(TEXT_MAX + 1)));
    }
}
