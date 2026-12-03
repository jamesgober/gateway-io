//! Confirming a new account, for a site whose sign-up holds new accounts
//! (`[host.<name>] register_verify`).
//!
//! - A held account signs in and reads, and may not post until it is
//!   confirmed.
//! - With `email`, sign-up mails a link. It works for two days, only signed
//!   in to the same account (so a mail scanner, or someone who signed up
//!   with another person's address, confirms nothing), and only while the
//!   account still has that email and is still held. The account page sends
//!   a new one, three an hour at most.
//! - With `admin`, an administrator approves it on the accounts page.
//! - Every step is an audit line.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wasp_core::UserId;
use web_net::{get, post};

use crate::site::{Verify, query_value};
use crate::site_account::{Accounts, SIGNED_IN, me, open, seal, store};
use crate::site_email::{mail_text, origin, send_later};
use crate::site_nex::{NexCx, NexRoute};
use crate::site_register::email_key;

/// The link's AAD: nothing else sealed with the same key opens as one.
const LINK_AAD: &[u8] = b"wasp sign-up confirm link v1";
/// How long a link works, in milliseconds.
const LINK_MS: u64 = 2 * 86_400_000;
/// New links for one account per hour.
const PER_ACCOUNT: u32 = 3;
/// What a link that no longer works says.
const DEAD_LINK: &str = "This link has expired, was already used, or is for another account. Your account page can send a new one.";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A link's token: the account, when it was made, and its email then.
fn token(acc: &Accounts, user: UserId, at: u64, email: &str) -> Option<String> {
    let mut plain = Vec::with_capacity(24 + email.len());
    plain.extend_from_slice(&user.0.to_be_bytes());
    plain.extend_from_slice(&at.to_be_bytes());
    plain.extend_from_slice(email.as_bytes());
    seal(acc.keys.ticket_key(), LINK_AAD, &plain)
}

/// The account, the time and the email in a token, when it is one.
fn read_token(acc: &Accounts, text: &str) -> Option<(u128, u64, String)> {
    let plain = open(acc.keys.ticket_key(), LINK_AAD, text.trim())?;
    let user = u128::from_be_bytes(<[u8; 16]>::try_from(plain.get(..16)?).ok()?);
    let at = u64::from_be_bytes(<[u8; 8]>::try_from(plain.get(16..24)?).ok()?);
    let email = std::str::from_utf8(plain.get(24..)?).ok()?;
    Some((user, at, email.to_owned()))
}

/// Whether `text` is `user`'s link and still works: within two days, while
/// the account has the email the link went to and is still held.
fn link_works(acc: &Accounts, user: UserId, text: &str) -> Result<bool, web_net::Error> {
    let Some((owner, at, email)) = read_token(acc, text) else {
        return Ok(false);
    };
    if owner != user.0 {
        return Ok(false);
    }
    let now = now_ms();
    if at > now.saturating_add(60_000) || now.saturating_sub(at) > LINK_MS {
        return Ok(false);
    }
    let current = acc.auth.identifier_of(user).map_err(store)?;
    Ok(current.as_deref() == Some(email.as_str()) && acc.auth.is_held(user).map_err(store)?)
}

/// Mails `user` a link to confirm `email`, after the answer: `false` when
/// the site has no mail or the request's host can't go in a link.
pub(crate) fn send_link(
    acc: &Accounts,
    cx: &NexCx<'_>,
    user: UserId,
    email: &str,
) -> Result<bool, web_net::Error> {
    let Some(mail) = acc.mail.as_ref() else {
        return Ok(false);
    };
    let Some((origin, name)) = origin(cx) else {
        return Ok(false);
    };
    let tok = token(acc, user, now_ms(), email)
        .ok_or_else(|| web_net::Error::internal("account.seal"))?;
    let link = format!(
        "{origin}{}?t={}",
        cx.url("/account/confirm")?,
        query_value(&tok)
    );
    let Some(text) = mail_text(
        mail,
        email,
        &format!("Confirm your email for {name}"),
        &format!(
            "Thanks for making an account on {name}.\n\nTo confirm this address, open this link while signed in. It works for two days:\n\n{link}\n\nUntil then you can sign in and read, but not post. If you didn't make this account, ignore this mail: nothing more happens."
        ),
    ) else {
        return Ok(false);
    };
    send_later(mail, text, email);
    Ok(true)
}

/// The confirm routes, for a site with sign-up and mail.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    if !acc.register || acc.mail.is_none() {
        return Vec::new();
    }

    let s = acc.clone();
    let follow: NexRoute = get("/account/confirm", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let tok = cx.query("t")?.unwrap_or_default().into_owned();
        cx.set_header("referrer-policy", "no-referrer");
        if !link_works(&s, user, &tok)? {
            cx.status(410);
            return crate::site_profile::account_page(
                &s.pages,
                &s.auth,
                s.signup.verify,
                cx,
                None,
                DEAD_LINK,
                "",
            );
        }
        if s.auth.confirm(user, None).map_err(store)? {
            let who = s.who(user);
            crate::events::audit(s.auth.realm(), &who, "email_confirmed", &who);
        }
        cx.redirect(303, "/account?confirmed=1")
    })
    .allow(SIGNED_IN)
    .template("account")
    .name("account-confirm");

    let s = acc.clone();
    let again: NexRoute = post("/account/confirm/send", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        if s.signup.verify != Verify::Email || !s.auth.is_held(user).map_err(store)? {
            return cx.redirect(303, "/account");
        }
        let who = s.who(user);
        if !s.resets.admit(
            email_key(&format!("confirm {:032x}", user.0)),
            Instant::now(),
            PER_ACCOUNT,
            Duration::from_secs(3600),
        ) {
            cx.status(429);
            cx.set_header("retry-after", "3600");
            return crate::site_profile::account_page(
                &s.pages,
                &s.auth,
                s.signup.verify,
                cx,
                None,
                "Three links an hour at most. Please look for the last one, or try again later.",
                "",
            );
        }
        if !send_link(&s, cx, user, &who)? {
            return Err(web_net::Error::unprocessable("account.host"));
        }
        crate::events::audit(s.auth.realm(), &who, "confirm_link_sent", &who);
        cx.redirect(303, "/account?sent=1")
    })
    .allow(SIGNED_IN)
    .template("account")
    .name("account-confirm-send");

    vec![follow, again]
}
