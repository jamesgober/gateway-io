//! A forgotten password, for a site with mail (`[mail] from`), with or
//! without open sign-up: `/forgot` asks for
//! the email and mails a link, and the link's `/reset` page sets a new
//! password.
//!
//! - The answer is the same whether or not the email has an account, and
//!   the mail goes out after the answer, so neither the words nor the time
//!   tell anyone who is here.
//! - Five requests an hour from one client address. Mail for one email,
//!   and for the whole site, is counted in `site_reset_mail`: only mail
//!   `sendmail` takes counts, and every count rolls over a link's life, so
//!   a full count always leaves a link from an earlier mail that works.
//! - A link is sealed (the account and when it was made), works for an
//!   hour, and only once: setting the password moves the account's
//!   "secrets changed" time past it, and every older link dies with it.
//! - Setting the password ends every session and open socket of the
//!   account, like `wasp password`.
//! - An administrator who makes an account without a password sends it the
//!   same kind of link, working for three days.
//! - The realm's boot account is reset from here only when its email is a
//!   real address (`site_register::real_address`): a made-up domain could
//!   one day be anyone's, so the setting's own email decides, and
//!   `wasp password` on the server always works.
//! - Every request and every reset is an audit line.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wasp_core::UserId;
use web_net::form_net::{self, Secret};
use web_net::{get, post};

use crate::nex::PRE_COOKIE;
use crate::site::{Mail, query_value};
use crate::site_account::{Accounts, open, seal};
use crate::site_nex::{NexCx, NexRoute, hash_slot};
use crate::site_register::{email_key, email_ok};
use crate::site_reset_mail::{Asker, Held, LINK_MS, Pending};
use crate::theme::Form;

/// The link's AAD: nothing else sealed with the same key opens as a link.
const LINK_AAD: &[u8] = b"wasp password reset link v1";
/// How long the link for a new account works, in milliseconds.
const INVITE_MS: u64 = 3 * 24 * 3_600_000;
/// Requests from one client address per hour.
const PER_ADDRESS: u32 = 5;

form_net::form! {
    /// The request form.
    struct ForgotForm {
        email: String,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// The new password, with the link's token.
    struct ResetForm {
        token: String,
        password: Secret,
    }
    ignore = ["csrf_token"];
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A link's token for `user`, made at `at` (Unix milliseconds), working for
/// `life` milliseconds.
fn token(acc: &Accounts, user: UserId, at: u64, life: u64) -> Option<String> {
    let mut plain = [0u8; 32];
    plain[..16].copy_from_slice(&user.0.to_be_bytes());
    plain[16..24].copy_from_slice(&at.to_be_bytes());
    plain[24..].copy_from_slice(&life.to_be_bytes());
    seal(acc.keys.ticket_key(), LINK_AAD, &plain)
}

/// The account, the time and the life in a token, when it is one. A token
/// made before links had a life of their own works for an hour.
fn read_token(acc: &Accounts, text: &str) -> Option<(UserId, u64, u64)> {
    let plain = open(acc.keys.ticket_key(), LINK_AAD, text.trim())?;
    if plain.len() != 24 && plain.len() != 32 {
        return None;
    }
    let user = u128::from_be_bytes(<[u8; 16]>::try_from(&plain[..16]).ok()?);
    let at = u64::from_be_bytes(<[u8; 8]>::try_from(&plain[16..24]).ok()?);
    let life = match plain.get(24..32) {
        Some(b) => u64::from_be_bytes(<[u8; 8]>::try_from(b).ok()?).min(INVITE_MS),
        None => LINK_MS,
    };
    Some((UserId(user), at, life))
}

/// Whether a link made at `at` for `life` still works at `now`, for an
/// account whose secrets last changed at `changed`.
fn link_works(at: u64, life: u64, now: u64, changed: u64) -> bool {
    at > changed && at <= now.saturating_add(60_000) && now.saturating_sub(at) <= life
}

/// The account a link is for, when the link still works.
fn link_user(acc: &Accounts, text: &str) -> Result<Option<UserId>, web_net::Error> {
    let Some((user, at, life)) = read_token(acc, text) else {
        return Ok(None);
    };
    let unavailable = |_| web_net::Error::unavailable("auth.unavailable");
    let changed = acc.auth.secrets_changed_ms(user).map_err(unavailable)?;
    if !link_works(at, life, now_ms(), changed)
        || !acc.auth.may_sign_in(user).map_err(unavailable)?
    {
        return Ok(None);
    }
    Ok(Some(user))
}

/// The mail with the link: plain text, handed to `sendmail -t -i`.
/// `invite`: the link is for an account an administrator made.
fn message(mail: &Mail, to: &str, site: &str, link: &str, invite: bool) -> Option<String> {
    if to.chars().any(char::is_control) || site.chars().any(char::is_control) {
        return None;
    }
    let (subject, body) = if invite {
        (
            format!("Your account on {site}"),
            format!(
                "An account was made for you on {site}, with this email.\n\nTo choose your password, open this link. It works once, for three days:\n\n{link}\n\nIf you didn't expect this, ignore this mail."
            ),
        )
    } else {
        (
            format!("Set a new password for {site}"),
            format!(
                "Someone asked to set a new password for your account on {site}.\n\nTo set one, open this link. It works once, for an hour:\n\n{link}\n\nIf it wasn't you, ignore this mail: your password stays as it is."
            ),
        )
    };
    Some(format!(
        "From: {from}\nTo: {to}\nSubject: {subject}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\nAuto-Submitted: auto-generated\n\n{body}\n",
        from = mail.from,
    ))
}

/// How long a link works, in milliseconds: three days for a new account
/// (`invite`), else an hour.
fn life(invite: bool) -> u64 {
    if invite { INVITE_MS } else { LINK_MS }
}

/// How long a forgotten password's link works, in milliseconds.
#[cfg(test)]
pub(crate) fn link_life() -> u64 {
    life(false)
}

/// Mails `email` a link that sets `user`'s password, after the answer:
/// `false` when the site has no mail or the request's host is not one to
/// put in a link. `invite`: for an account an administrator made (three
/// days, and its own words); else a forgotten password (an hour).
/// `counted`: the mail's place in the reset counts, kept once `sendmail`
/// takes the mail and given back when it doesn't.
pub(crate) fn mail_link(
    acc: &Accounts,
    cx: &mut NexCx<'_>,
    user: UserId,
    email: &str,
    invite: bool,
    counted: Option<Pending>,
) -> Result<bool, web_net::Error> {
    let Some(mail) = acc.mail.clone() else {
        return Ok(false);
    };
    // The host the router already matched to this site.
    let host = String::from_utf8_lossy(cx.header("host").unwrap_or_default()).into_owned();
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
    {
        return Ok(false);
    }
    let name = crate::hosts::normalize(&host);
    let scheme = if name == "localhost" || name.ends_with(".localhost") {
        "http"
    } else {
        "https"
    };
    // The link's hour starts here, when it is sealed, after its place was
    // counted: a full count's oldest link is never older than the count.
    let life = life(invite);
    let tok =
        token(acc, user, now_ms(), life).ok_or_else(|| web_net::Error::internal("forgot.seal"))?;
    let link = format!(
        "{scheme}://{host}{}?t={}",
        cx.url("/reset")?,
        query_value(&tok)
    );
    let Some(text) = message(&mail, email, &name, &link, invite) else {
        return Ok(false);
    };
    let who = email.to_owned();
    // After the answer: how long sendmail takes tells nobody anything.
    std::thread::spawn(move || match send(&mail, &text) {
        Ok(()) => {
            if let Some(c) = counted {
                c.sent();
            }
        }
        Err(why) => {
            crate::events::warn(format!("a set-password mail to {who} was not sent: {why}"));
        }
    });
    Ok(true)
}

/// Hands `text` to the server's `sendmail`, with a `Message-ID` of the
/// site's own so a bounce is known; the reason when it fails. Either way
/// the admin status page hears of it.
pub(crate) fn send(mail: &Mail, text: &str) -> Result<(), String> {
    let text = format!(
        "Message-ID: {}\n{text}",
        crate::mail_health::message_id(&mail.from)
    );
    let sent = hand_over(mail, &text);
    match &sent {
        Ok(()) => {
            crate::mail_health::sent();
            crate::mail_health::look_later(mail.from.clone(), mail.bounces.clone());
        }
        Err(why) => crate::mail_health::failed(why),
    }
    sent
}

fn hand_over(mail: &Mail, text: &str) -> Result<(), String> {
    hand_over_within(mail, text, SEND_LIMIT)
}

/// How long `sendmail` has to take a mail before it is stopped, and the
/// mail counted as not sent.
pub(crate) const SEND_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How much of what `sendmail` writes to stderr is kept for the log.
const STDERR_KEPT: usize = 4096;

fn hand_over_within(mail: &Mail, text: &str, limit: std::time::Duration) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex, PoisonError};
    let mut child = Command::new(&mail.sendmail)
        .args(["-t", "-i"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", mail.sendmail.display()))?;
    // Written, and its errors read, on threads of their own, so a sendmail
    // that never reads, or writes a lot, or leaves a child holding a pipe,
    // can't hold this one past the limit. Neither is waited for.
    if let Some(mut stdin) = child.stdin.take() {
        let text = text.to_owned();
        std::thread::spawn(move || stdin.write_all(text.as_bytes()));
    }
    let said = Arc::new(Mutex::new(Vec::new()));
    let reader = child.stderr.take().map(|mut err| {
        let said = Arc::clone(&said);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            while let Ok(n @ 1..) = err.read(&mut chunk) {
                let mut kept = said.lock().unwrap_or_else(PoisonError::into_inner);
                let room = STDERR_KEPT.saturating_sub(kept.len()).min(n);
                kept.extend_from_slice(&chunk[..room]);
            }
        })
    });
    let deadline = std::time::Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} did not take the mail within {} s, and was stopped",
                    mail.sendmail.display(),
                    limit.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    };
    if status.success() {
        return Ok(());
    }
    // What it said, once its stderr closes or a moment passes.
    if let Some(r) = reader {
        let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while !r.is_finished() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    let err =
        String::from_utf8_lossy(&said.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    Err(format!(
        "{} exited with {status}: {}",
        mail.sendmail.display(),
        err.trim()
    ))
}

/// A page with the form (or only a message), after the pre-session cookie
/// its token is bound to. `back` is the address to come back to for that.
#[allow(clippy::too_many_arguments)]
fn page(
    acc: &Accounts,
    cx: &mut NexCx<'_>,
    title: &str,
    back: &str,
    notice: &str,
    error: &str,
    form: Option<(&str, &str, &str)>,
) -> web_net::Result {
    cx.set_header("cache-control", "no-store");
    cx.set_header("referrer-policy", "no-referrer");
    if web_net::Identity::csrf_binding(cx.identity()).is_none() {
        if cx.query("cookies")?.is_some() {
            cx.status(400);
            let f = Form {
                error: "This needs cookies. Please allow cookies for this site, then try again."
                    .to_owned(),
                ..Form::default()
            };
            return cx.render(&acc.pages.page(title, None, "", Some(f)));
        }
        let pre = crypt_io::generate_key().map_err(|_| web_net::Error::internal("random"))?;
        let pre: String = pre[..16].iter().map(|b| format!("{b:02x}")).collect();
        cx.set_header(
            "set-cookie",
            format!("{PRE_COOKIE}={pre}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        );
        let sep = if back.contains('?') { '&' } else { '?' };
        return cx.redirect(303, &format!("{back}{sep}cookies=1"));
    }
    let f = match form {
        Some((action, email, token)) => Form {
            action: cx.url(action)?,
            csrf: cx.csrf_token()?,
            error: error.to_owned(),
            email: email.to_owned(),
            ticket: token.to_owned(),
            ..Form::default()
        },
        None => Form {
            error: error.to_owned(),
            ..Form::default()
        },
    };
    cx.render(&acc.pages.page(title, None, notice, Some(f)))
}

const FORGOT: &str = "Forgot your password?";
const RESET: &str = "Set a new password";
const SENT: &str = "If that email has an account here, a link to set a new password is on its way. It works once, for an hour. A link from an earlier mail sent in the last hour works too. If nothing comes, check your spam folder.";
const DEAD: &str = "This link has expired or was already used. Ask for a new one.";

/// The forgot-password and set-password routes, when the site has mail.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    if acc.mail.is_none() {
        return Vec::new();
    }
    let s = acc.clone();
    let ask: NexRoute = get("/forgot", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, "/account");
        }
        if cx.query("sent")?.is_some() {
            return page(&s, cx, FORGOT, "/forgot?sent=1", SENT, "", None);
        }
        page(&s, cx, FORGOT, "/forgot", "", "", Some(("/forgot", "", "")))
    })
    .public()
    .template("forgot")
    .name("forgot");

    let s = acc.clone();
    let request: NexRoute = post("/forgot", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, "/account");
        }
        let form: ForgotForm = cx.form()?;
        let client = cx.request().client().addr();
        let from = client.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let email = form.email.trim().to_lowercase();
        let now = Instant::now();
        if let Some(c) = client.map(crate::site::address_key)
            && !s
                .resets
                .admit(c, now, PER_ADDRESS, Duration::from_secs(3600))
        {
            cx.status(429);
            cx.set_header("retry-after", "3600");
            crate::events::audit(
                s.auth.realm(),
                &from,
                "password_reset_refused_address",
                &email,
            );
            return page(
                &s,
                cx,
                FORGOT,
                "/forgot",
                "",
                "Too many requests from your address. Please try again later.",
                Some(("/forgot", &email, "")),
            );
        }
        if !email_ok(&email) {
            cx.status(422);
            return page(
                &s,
                cx,
                FORGOT,
                "/forgot",
                "",
                "That email address does not look right.",
                Some(("/forgot", &email, "")),
            );
        }
        let sent = |cx: &mut NexCx<'_>| cx.redirect(303, "/forgot?sent=1");
        let boot_unreachable = !crate::site_register::real_address(&email);
        if boot_unreachable
            && s.boot
                .as_deref()
                .is_some_and(|b| b.trim().eq_ignore_ascii_case(&email))
        {
            crate::events::audit(s.auth.realm(), &from, "password_reset_refused_boot", &email);
            return sent(cx);
        }
        let unavailable = |_| web_net::Error::unavailable("auth.unavailable");
        let user = match s.auth.known(&email).map_err(unavailable)? {
            Some(u) if s.auth.may_sign_in(u).map_err(unavailable)? => u,
            _ => {
                crate::events::audit(s.auth.realm(), &from, "password_reset_unknown", &email);
                return sent(cx);
            }
        };
        if boot_unreachable && s.auth.is_boot(user).map_err(unavailable)? {
            crate::events::audit(s.auth.realm(), &from, "password_reset_refused_boot", &email);
            return sent(cx);
        }
        // Counted apart for a browser that has signed in to the account
        // before, and per realm: one process counts every host profile.
        let asker = match crate::site_seen::class_for(&s, cx, &email) {
            crate::nex::Class::Known => Asker::Known,
            crate::nex::Class::Unknown => Asker::Other,
        };
        let key = email_key(&format!("{} {email}", s.auth.realm()));
        let counted = match s.reset_mail.reserve(key, asker) {
            Ok(c) => c,
            Err(held) => {
                let action = match held {
                    Held::Email => "password_reset_refused_email",
                    Held::Site => "password_reset_refused_busy",
                };
                crate::events::audit(s.auth.realm(), &from, action, &email);
                return sent(cx);
            }
        };
        if mail_link(&s, cx, user, &email, false, Some(counted))? {
            crate::events::audit(s.auth.realm(), &from, "password_reset_sent", &email);
        }
        sent(cx)
    })
    .public()
    .template("forgot")
    .name("forgot-post");

    let s = acc.clone();
    let form_page: NexRoute = get("/reset", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, "/account");
        }
        let tok = cx.query("t")?.unwrap_or_default();
        let back = format!("/reset?t={}", query_value(&tok));
        if link_user(&s, &tok)?.is_none() {
            cx.status(410);
            return page(&s, cx, RESET, &back, "", DEAD, None);
        }
        page(&s, cx, RESET, &back, "", "", Some(("/reset", "", &tok)))
    })
    .public()
    .template("reset")
    .name("reset");

    let s = acc.clone();
    let set: NexRoute = post("/reset", move |cx: &mut NexCx<'_>| {
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, "/account");
        }
        let form: ResetForm = cx.form()?;
        let client = cx.request().client().addr();
        let from = client.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let Some(user) = link_user(&s, &form.token)? else {
            cx.status(410);
            return page(&s, cx, RESET, "/forgot", "", DEAD, None);
        };
        let unavailable = |_| web_net::Error::unavailable("auth.unavailable");
        let Some(email) = s.auth.identifier_of(user).map_err(unavailable)? else {
            cx.status(410);
            return page(&s, cx, RESET, "/forgot", "", DEAD, None);
        };
        // Argon2id runs here, on this worker, at most a few at once.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        if let Err(why) = s
            .auth
            .reset_password(&email, form.password.expose())
            .map_err(unavailable)?
        {
            cx.status(422);
            return page(
                &s,
                cx,
                RESET,
                "/forgot",
                "",
                &why,
                Some(("/reset", "", &form.token)),
            );
        }
        crate::events::audit(s.auth.realm(), &from, "password_reset", &email);
        // The browser that opened the link signs in as one that has before.
        crate::site_seen::remember(&s, cx, user);
        let to = format!(
            "/sign-in?reset=1&next={}",
            query_value(&cx.url(&s.welcome)?)
        );
        cx.redirect(303, &to)
    })
    .public()
    .template("reset")
    .name("reset-post")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    vec![ask, request, form_page, set]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_works_for_its_life_and_until_the_password_changes() {
        let at = 1_000_000;
        assert!(link_works(at, LINK_MS, at, 0));
        assert!(link_works(at, LINK_MS, at + LINK_MS, 0));
        assert!(!link_works(at, LINK_MS, at + LINK_MS + 1, 0));
        assert!(link_works(at, INVITE_MS, at + LINK_MS + 1, 0));
        assert!(!link_works(at, INVITE_MS, at + INVITE_MS + 1, 0));
        // Used: the reset moved the account's time past the link.
        assert!(!link_works(at, LINK_MS, at + 5, at + 2));
        assert!(!link_works(at, LINK_MS, at, at));
        // From the future (a clock far off): refused.
        assert!(!link_works(at + 120_000, LINK_MS, at, 0));
    }

    #[cfg(unix)]
    #[test]
    fn a_sendmail_that_hangs_is_stopped_at_the_limit() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wasp-hang-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let script = dir.join("sendmail");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let mail = Mail {
            sendmail: script,
            bounces: None,
            reset_per_hour: 100,
            reset_most_per_hour: 400,
            reset_known_per_hour: 20,
            from: "wchat <no-reply@example.com>".to_owned(),
        };
        let began = std::time::Instant::now();
        let got = hand_over_within(
            &mail,
            "To: a@example.com\n\nhi\n",
            std::time::Duration::from_secs(1),
        );
        assert!(began.elapsed() < std::time::Duration::from_secs(10));
        let why = got.expect_err("stopped");
        assert!(why.contains("did not take the mail within 1 s"), "{why}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_sendmail_that_says_a_lot_and_fails_is_answered_at_once() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wasp-loud-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let script = dir.join("sendmail");
        std::fs::write(
            &script,
            "#!/bin/sh\ncat > /dev/null\nhead -c 300000 /dev/zero | tr '\\0' x >&2\nexit 3\n",
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let mail = Mail {
            sendmail: script,
            bounces: None,
            reset_per_hour: 100,
            reset_most_per_hour: 400,
            reset_known_per_hour: 20,
            from: "wchat <no-reply@example.com>".to_owned(),
        };
        let began = std::time::Instant::now();
        let why = hand_over_within(
            &mail,
            "To: a@example.com\n\nhi\n",
            std::time::Duration::from_secs(20),
        )
        .expect_err("it failed");
        assert!(
            began.elapsed() < std::time::Duration::from_secs(10),
            "not held to the limit"
        );
        assert!(why.contains("exited with"), "{why}");
        assert!(why.len() < STDERR_KEPT + 200, "kept short");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_mail_refuses_a_header_with_a_line_break() {
        let mail = Mail {
            sendmail: "/usr/sbin/sendmail".into(),
            bounces: None,
            reset_per_hour: 100,
            reset_most_per_hour: 240,
            reset_known_per_hour: 20,
            from: "wchat <no-reply@example.com>".to_owned(),
        };
        assert!(
            message(
                &mail,
                "ann@example.com\nBcc: x@example.com",
                "example.com",
                "https://x",
                false
            )
            .is_none()
        );
        let text = message(
            &mail,
            "ann@example.com",
            "example.com",
            "https://example.com/reset?t=ab",
            false,
        )
        .unwrap();
        assert!(text.starts_with("From: wchat <no-reply@example.com>\nTo: ann@example.com\n"));
        assert!(text.contains("\n\nhttps://example.com/reset?t=ab\n\n"));
        let invite = message(&mail, "ann@example.com", "example.com", "https://x", true).unwrap();
        assert!(invite.contains("Subject: Your account on example.com\n"));
        assert!(invite.contains("three days"));
    }
}
