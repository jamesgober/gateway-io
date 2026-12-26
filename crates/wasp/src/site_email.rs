//! Changing your own email on the account page, for a site with mail
//! (`[mail] from`).
//!
//! - Asking takes the account's password and sends a link to the new
//!   address. Nothing changes until that link is followed, signed in to the
//!   same account, and confirmed with a button (a mail scanner opening the
//!   link changes nothing).
//! - The answer is the same whether or not another account has the address,
//!   so this page tells nobody who is here; nex-db refuses the change itself
//!   when another account has it by then.
//! - A link works once, for an hour, and dies when the password changes.
//! - The old address is told when the change is made.
//! - Three requests an hour for one account. Every step is an audit line.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wasp_core::UserId;
use web_net::form_net::{self, Secret};
use web_net::{get, post};

use crate::nex::EmailChange;
use crate::site::{Mail, query_value};
use crate::site_account::{Accounts, SIGNED_IN, me, open, seal, store};
use crate::site_nex::{NexCx, NexRoute, hash_slot};
use crate::site_register::{email_key, email_ok};

/// The link's AAD: nothing else sealed with the same key opens as one.
const LINK_AAD: &[u8] = b"wasp email change link v1";
/// How long a link works, in milliseconds.
const LINK_MS: u64 = 3_600_000;
/// Requests for one account per hour.
const PER_ACCOUNT: u32 = 3;

form_net::form! {
    /// The new email, with the account's password.
    struct ChangeForm {
        email: String,
        password: Secret,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// The confirm button, with the link's token.
    struct ConfirmForm {
        token: String,
    }
    ignore = ["csrf_token"];
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A link's token: the account, when it was made, its email then, and the
/// new email.
fn token(acc: &Accounts, user: UserId, at: u64, old: &str, new: &str) -> Option<String> {
    let len = u16::try_from(old.len()).ok()?;
    let mut plain = Vec::with_capacity(26 + old.len() + new.len());
    plain.extend_from_slice(&user.0.to_be_bytes());
    plain.extend_from_slice(&at.to_be_bytes());
    plain.extend_from_slice(&len.to_be_bytes());
    plain.extend_from_slice(old.as_bytes());
    plain.extend_from_slice(new.as_bytes());
    seal(acc.keys.ticket_key(), LINK_AAD, &plain)
}

/// The account, the time, the email then and the new email in a token,
/// when it is one.
fn read_token(acc: &Accounts, text: &str) -> Option<(u128, u64, String, String)> {
    let plain = open(acc.keys.ticket_key(), LINK_AAD, text.trim())?;
    let user = u128::from_be_bytes(<[u8; 16]>::try_from(plain.get(..16)?).ok()?);
    let at = u64::from_be_bytes(<[u8; 8]>::try_from(plain.get(16..24)?).ok()?);
    let len = usize::from(u16::from_be_bytes(
        <[u8; 2]>::try_from(plain.get(24..26)?).ok()?,
    ));
    let old = std::str::from_utf8(plain.get(26..26 + len)?).ok()?;
    let new = std::str::from_utf8(plain.get(26 + len..)?).ok()?;
    Some((user, at, old.to_owned(), new.to_owned()))
}

/// The new email a link sets for `user`, when it is that account's link
/// and still works: within the hour, before any password change, and while
/// the account still has the email it had when the link was made (so a
/// link works once).
fn link_email(acc: &Accounts, user: UserId, text: &str) -> Result<Option<String>, web_net::Error> {
    let Some((owner, at, old, new)) = read_token(acc, text) else {
        return Ok(None);
    };
    if owner != user.0 || new.is_empty() {
        return Ok(None);
    }
    let now = now_ms();
    let changed = acc.auth.secrets_changed_ms(user).map_err(store)?;
    let current = acc.auth.identifier_of(user).map_err(store)?;
    let works = at > changed
        && at <= now.saturating_add(60_000)
        && now.saturating_sub(at) <= LINK_MS
        && current.as_deref() == Some(old.as_str());
    Ok(works.then_some(new))
}

/// This site's origin and name from the request's host, when it is one to
/// put in a link.
pub(crate) fn origin(cx: &NexCx<'_>) -> Option<(String, String)> {
    let host = String::from_utf8_lossy(cx.header("host").unwrap_or_default()).into_owned();
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
    {
        return None;
    }
    let name = crate::hosts::normalize(&host);
    let scheme = if name == "localhost" || name.ends_with(".localhost") {
        "http"
    } else {
        "https"
    };
    Some((format!("{scheme}://{host}"), name))
}

/// A plain-text mail, or `None` when an address or the site's name would
/// break a header.
pub(crate) fn mail_text(mail: &Mail, to: &str, subject: &str, body: &str) -> Option<String> {
    if to.chars().any(char::is_control) || subject.chars().any(char::is_control) {
        return None;
    }
    Some(format!(
        "From: {from}\nTo: {to}\nSubject: {subject}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\nAuto-Submitted: auto-generated\n\n{body}\n",
        from = mail.from,
    ))
}

/// Sends `text` after the answer.
pub(crate) fn send_later(mail: &Mail, text: String, to: &str) {
    let (mail, who) = (mail.clone(), to.to_owned());
    std::thread::spawn(move || {
        if let Err(why) = crate::site_forgot::send(&mail, &text) {
            crate::events::warn(format!("a mail to {who} was not sent: {why}"));
        }
    });
}

/// The email-change routes, when the site has mail.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    let Some(mail) = acc.mail.clone() else {
        return Vec::new();
    };

    let s = acc.clone();
    let m = mail.clone();
    let ask: NexRoute = post("/account/email", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: ChangeForm = cx.form()?;
        let who = s.who(user);
        let new = form.email.trim().to_lowercase();
        if !email_ok(&new) {
            cx.status(422);
            return s.security_page(cx, user, "That email address does not look right.", "");
        }
        if new == who {
            cx.status(422);
            return s.security_page(cx, user, "That is your email already.", "");
        }
        // An administrator's email is where a reset link goes.
        if cx
            .identity()
            .identity
            .perms()
            .contains(crate::site_nex::ADMIN)
            && !crate::site_register::real_address(&new)
        {
            cx.status(422);
            return s.security_page(
                cx,
                user,
                "An administrator's email has to be a real address on a real domain, so a reset link can reach it.",
                "",
            );
        }
        if !s.resets.admit(
            email_key(&format!("email change {:032x}", user.0)),
            Instant::now(),
            PER_ACCOUNT,
            Duration::from_secs(3600),
        ) {
            cx.status(429);
            cx.set_header("retry-after", "3600");
            crate::events::audit(s.auth.realm(), &who, "email_change_refused_often", &new);
            return s.security_page(
                cx,
                user,
                "Too many requests for this account. Please try again later.",
                "",
            );
        }
        // Argon2id runs here, on this worker, at most a few at once.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        if !s
            .auth
            .password_is(user, form.password.expose())
            .map_err(store)?
        {
            cx.status(422);
            return s.security_page(cx, user, &s.wrong_password(), "");
        }
        let notice = format!(
            "A link to confirm is on its way to {new}. It works for an hour, and your email stays as it is until you follow it. If nothing comes, look in its spam folder, or the address may be in use here already."
        );
        if s.auth.known(&new).map_err(store)?.is_some() {
            crate::events::audit(s.auth.realm(), &who, "email_change_refused_taken", &new);
            return s.security_page(cx, user, "", &notice);
        }
        let Some((origin, name)) = origin(cx) else {
            return Err(web_net::Error::unprocessable("account.host"));
        };
        let tok = token(&s, user, now_ms(), &who, &new)
            .ok_or_else(|| web_net::Error::internal("account.seal"))?;
        let link = format!(
            "{origin}{}?t={}",
            cx.url("/account/email/confirm")?,
            query_value(&tok)
        );
        if let Some(text) = mail_text(
            &m,
            &new,
            &format!("Confirm your new email for {name}"),
            &format!(
                "Someone signed in to an account on {name} asked to use this address for it.\n\nTo confirm, open this link while signed in, and press the button. It works for an hour:\n\n{link}\n\nIf it wasn't you, ignore this mail: nothing changes."
            ),
        ) {
            send_later(&m, text, &new);
        }
        crate::events::audit(s.auth.realm(), &who, "email_change_requested", &new);
        s.security_page(cx, user, "", &notice)
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-email")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let s = acc.clone();
    let show: NexRoute = get("/account/email/confirm", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let tok = cx.query("t")?.unwrap_or_default().into_owned();
        match link_email(&s, user, &tok)? {
            Some(new) => s.email_confirm_page(cx, user, &new, &tok),
            None => {
                cx.status(410);
                s.security_page(
                    cx,
                    user,
                    "This link has expired, was already used, or is for another account.",
                    "",
                )
            }
        }
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-email-confirm");

    let s = acc.clone();
    let confirm: NexRoute = post("/account/email/confirm", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: ConfirmForm = cx.form()?;
        let Some(new) = link_email(&s, user, &form.token)? else {
            cx.status(410);
            return s.security_page(
                cx,
                user,
                "This link has expired, was already used, or is for another account.",
                "",
            );
        };
        match s.auth.change_email(user, &new).map_err(store)? {
            EmailChange::Changed { old } => {
                crate::events::audit_with(s.auth.realm(), &new, "email_changed", &new, &old);
                if let Some((_, name)) = origin(cx)
                    && let Some(text) = mail_text(
                        &mail,
                        &old,
                        &format!("Your email on {name} was changed"),
                        &format!(
                            "The account on {name} that used this address now signs in with {new}.\n\nIf it wasn't you, sign in with the new address if you can and change your password, or tell the site's administrator."
                        ),
                    )
                {
                    send_later(&mail, text, &old);
                }
                s.security_page(cx, user, "", &format!("Your email is now {new}."))
            }
            EmailChange::Same => s.security_page(cx, user, "", &format!("Your email is {new}.")),
            EmailChange::Taken => {
                cx.status(409);
                s.security_page(cx, user, "Another account has that email now.", "")
            }
            EmailChange::Invalid => {
                cx.status(422);
                s.security_page(cx, user, "That email address does not look right.", "")
            }
        }
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-email-confirm-post");

    vec![ask, show, confirm]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mail_refuses_a_header_with_a_line_break() {
        let mail = Mail {
            sendmail: "/usr/sbin/sendmail".into(),
            bounces: None,
            reset_per_hour: 100,
            reset_most_per_hour: 240,
            reset_known_per_hour: 20,
            from: "site <no-reply@example.com>".to_owned(),
        };
        assert!(mail_text(&mail, "a@example.com\nBcc: b@example.com", "s", "b").is_none());
        assert!(mail_text(&mail, "a@example.com", "s\r\nBcc: b@example.com", "b").is_none());
        let text = mail_text(&mail, "a@example.com", "Hello", "Body").unwrap();
        assert!(
            text.starts_with(
                "From: site <no-reply@example.com>\nTo: a@example.com\nSubject: Hello\n"
            )
        );
        assert!(text.ends_with("\n\nBody\n"));
    }
}
