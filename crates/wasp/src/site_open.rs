//! Opening a site's admin from the hosting panel.
//!
//! The cPanel page asks the wasp it runs (over the admin socket) for a
//! one-time token for a realm's boot account, and hands it to the browser
//! in a form that posts to `/admin/open` on the site. The site checks the
//! token and signs the browser in as that account.
//!
//! - The token is sealed with the sign-in step key (256 bits, AEAD), under
//!   an AAD of its own that names the realm: it opens nowhere else, and
//!   it can't be made or changed without the key. It holds 256 random bits
//!   from crypt-io, the first 128 of them spent when it is used.
//! - It travels only in POST bodies: the socket's answer, the panel's form,
//!   and the form the site reads. No URL, log or audit line holds it.
//! - It works for a minute, once: its nonce is spent when it is used, and
//!   one made before this process started is refused, so a restart doesn't
//!   let a spent one work again.
//! - It only ever signs in the realm's boot account.
//! - Whoever can reach the admin socket can already set that account's
//!   password, so the token gives them nothing new. Like `wasp password`, it
//!   is an operator's step: it does not ask for the account's second step.
//! - Every use is an audit line, and so is every refused token.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use wasp_core::UserId;
use web_net::form_net;
use web_net::post;

use crate::site_account::{Accounts, CookieKeys, open, seal, store};
use crate::site_nex::{NexCx, NexRoute};
use crate::theme::Form;

/// A token's sealed bytes: account (16), time made (8), random (32).
const PLAIN: usize = 56;
/// The token's AAD, before the realm's name.
const OPEN_AAD: &[u8] = b"wasp open admin v1 ";
/// How long a token works, in milliseconds.
const OPEN_MS: u64 = 60_000;
/// How far ahead of this clock a token's time may be (a clock stepped back).
const SKEW_MS: u64 = 1_000;
/// What a browser with a dead token is told.
const DEAD: &str =
    "That link has expired or was already used. Open the admin again from your hosting panel.";

/// When this process's sites were built (Unix milliseconds): a token made
/// before it is refused.
static STARTED: OnceLock<u64> = OnceLock::new();

form_net::form! {
    /// The token the hosting panel's form posts.
    struct OpenForm {
        token: String,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn aad(realm: &str) -> Vec<u8> {
    let mut aad = OPEN_AAD.to_vec();
    aad.extend_from_slice(realm.as_bytes());
    aad
}

/// A token signing `user` in on `realm`'s sites, made at `made` (Unix
/// milliseconds).
#[cfg_attr(not(unix), allow(dead_code))]
fn token_at(keys: &CookieKeys, realm: &str, user: UserId, made: u64) -> Option<String> {
    let random = crypt_io::generate_key().ok()?;
    let mut plain = [0u8; PLAIN];
    plain[..16].copy_from_slice(&user.0.to_be_bytes());
    plain[16..24].copy_from_slice(&made.to_be_bytes());
    plain[24..].copy_from_slice(&random[..]);
    seal(keys.ticket_key(), &aad(realm), &plain)
}

/// A token signing `user` in on `realm`'s sites, working for a minute.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn token(keys: &CookieKeys, realm: &str, user: UserId) -> Option<String> {
    token_at(keys, realm, user, now_ms())
}

/// The account and the nonce in a token, when it is one for `realm`, made
/// since `since`, and still works at `now` (Unix milliseconds).
fn read(
    keys: &CookieKeys,
    realm: &str,
    text: &str,
    since: u64,
    now: u64,
) -> Option<(UserId, [u8; 16])> {
    let plain = open(keys.ticket_key(), &aad(realm), text.trim())?;
    if plain.len() != PLAIN {
        return None;
    }
    let user = UserId(u128::from_be_bytes(plain[..16].try_into().ok()?));
    let made = u64::from_be_bytes(plain[16..24].try_into().ok()?);
    let nonce: [u8; 16] = plain[24..40].try_into().ok()?;
    (made >= since && made <= now.saturating_add(SKEW_MS) && now.saturating_sub(made) < OPEN_MS)
        .then_some((user, nonce))
}

/// A token that doesn't work: a 410 with a line saying so, and an audit
/// line.
fn dead(acc: &Accounts, cx: &mut NexCx<'_>, realm: &str, from: &str) -> web_net::Result {
    crate::events::audit(realm, from, "admin_open_refused", "-");
    cx.status(410);
    let form = Form {
        error: DEAD.to_owned(),
        ..Form::default()
    };
    cx.render(&acc.pages.page("Open admin", None, "", Some(form)))
}

/// `POST /admin/open`.
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    let since = *STARTED.get_or_init(now_ms);
    let s = acc.clone();
    let open: NexRoute = post("/admin/open", move |cx: &mut NexCx<'_>| {
        cx.set_header("cache-control", "no-store");
        cx.set_header("referrer-policy", "no-referrer");
        let form: OpenForm = cx.form()?;
        let realm = s.auth.realm().to_owned();
        let client = cx.request().client().addr();
        let from = client.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let found = read(&s.keys, &realm, &form.token, since, now_ms());
        let user = match found {
            Some((user, nonce)) if s.spent.spend(nonce) => user,
            _ => {
                return dead(&s, cx, &realm, &from);
            }
        };
        if !s.auth.is_boot(user).map_err(store)? || !s.auth.may_sign_in(user).map_err(store)? {
            return dead(&s, cx, &realm, &from);
        }
        // A session this browser held already ends: the token opens a new
        // one, never adds to an old one.
        if let Some(old) = cx
            .header("cookie")
            .and_then(|h| crate::nex::cookie(h, crate::nex::SESSION_COOKIE))
            .map(str::to_owned)
        {
            let _ = s.auth.sign_out(&old);
        }
        // The token, not a password, is what was checked here.
        let Some(device) = s.finish(cx, user, false, None)? else {
            return cx.redirect(303, "/sign-in");
        };
        crate::events::audit(&realm, &from, "admin_opened", &s.who(user));
        crate::site_device::go_on(cx, &device, "/admin")
    })
    .public()
    .csrf_exempt("the one-time token from the hosting panel is the credential")
    .template("reset")
    .name("admin-open");
    vec![open]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypt_io::Zeroizing;

    fn keys() -> CookieKeys {
        CookieKeys::new(
            Zeroizing::new([7u8; 32]),
            Zeroizing::new([9u8; 32]),
            Zeroizing::new([5u8; 32]),
        )
    }

    #[test]
    fn a_token_opens_for_its_realm_only() {
        let k = keys();
        let user = UserId(42);
        let t = token_at(&k, "users", user, 5_000).expect("token");
        assert_eq!(read(&k, "users", &t, 0, 5_000).map(|(u, _)| u), Some(user));
        assert!(read(&k, "staff", &t, 0, 5_000).is_none());
        let other = CookieKeys::new(
            Zeroizing::new([8u8; 32]),
            Zeroizing::new([9u8; 32]),
            Zeroizing::new([5u8; 32]),
        );
        assert!(read(&other, "users", &t, 0, 5_000).is_none());
        let now = token(&k, "users", user).expect("token");
        assert!(read(&k, "users", &now, 0, now_ms()).is_some());
    }

    #[test]
    fn a_token_works_for_a_minute_and_only_in_the_process_that_made_it() {
        let k = keys();
        let t = token_at(&k, "users", UserId(1), 100_000).expect("token");
        assert!(read(&k, "users", &t, 0, 100_000).is_some());
        assert!(read(&k, "users", &t, 0, 100_000 + OPEN_MS - 1).is_some());
        assert!(read(&k, "users", &t, 0, 100_000 + OPEN_MS).is_none());
        // A clock a little behind still takes it; one far behind does not.
        assert!(read(&k, "users", &t, 0, 100_000 - SKEW_MS).is_some());
        assert!(read(&k, "users", &t, 0, 100_000 - SKEW_MS - 1).is_none());
        // Made before this process started.
        assert!(read(&k, "users", &t, 100_000, 100_000).is_some());
        assert!(read(&k, "users", &t, 100_001, 100_001).is_none());
    }

    #[test]
    fn each_token_has_its_own_nonce() {
        let k = keys();
        let a = token_at(&k, "users", UserId(1), 1).expect("token");
        let b = token_at(&k, "users", UserId(1), 1).expect("token");
        assert_ne!(
            read(&k, "users", &a, 0, 1).map(|(_, n)| n),
            read(&k, "users", &b, 0, 1).map(|(_, n)| n)
        );
    }

    #[test]
    fn junk_is_not_a_token() {
        let k = keys();
        assert!(read(&k, "users", "", 0, 1).is_none());
        assert!(read(&k, "users", "zz", 0, 1).is_none());
        assert!(read(&k, "users", &"ab".repeat(40), 0, 1).is_none());
        // One changed bit anywhere and it doesn't open.
        let t = token_at(&k, "users", UserId(1), 1).expect("token");
        for at in [0, t.len() / 2, t.len() - 1] {
            let mut bad = t.clone().into_bytes();
            bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
            let bad = String::from_utf8(bad).expect("hex");
            assert!(read(&k, "users", &bad, 0, 1).is_none(), "{at}");
        }
    }
}
