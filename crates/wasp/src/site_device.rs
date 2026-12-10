//! Sessions bound to the browser that signed in (feature `devices`, once the
//! database was made ready by `wasp db devices`).
//!
//! At sign-in the page's script makes a P-256 key with WebCrypto that can't
//! be read out (`extractable: false`), keeps it in IndexedDB, and sends its
//! public half in a cookie. The session is bound to that key, and holds only
//! while the browser signs a fresh challenge with it, which the script does
//! every few minutes without the person doing anything. A session cookie
//! copied to another client is refused once its proof comes due. A browser
//! without WebCrypto signs in unbound, as before, and the audit says so.
//!
//! | Path | What |
//! |---|---|
//! | `GET /_device.js` | the script, on every page of the site |
//! | `GET /_device` | after a bound sign-in: proves the device, then goes on to `next` |
//! | `GET /_device/challenge` | a challenge for this session's device, in hex (204 when it has none) |
//! | `POST /_device/prove` | `challenge` and `signature` (hex): 204 when it holds, 403 when the session ended |
//! | `GET /_device/ended` | says the session was ended, and where to sign in |
//!
//! The challenge and the proof need the `X-Wasp-Device` header, which no
//! form or link from another site can send.

#[cfg(feature = "devices")]
use web_net::{get, post};

#[cfg(feature = "devices")]
use crate::nex::SESSION_COOKIE;
#[cfg(feature = "devices")]
use crate::nex::SignInFrom;
use crate::nex::{BoundTo, NexAuth};
#[cfg(feature = "devices")]
use crate::nex::{PROVE_COOKIE, cookie};
use crate::site_nex::NexCx;
#[cfg(feature = "devices")]
use crate::site_nex::NexRoute;

/// The script.
#[cfg(feature = "devices")]
pub const SCRIPT: &str = include_str!("device.js");

/// The public half of the browser's key, set by the script on a page with a
/// password field: the key in hex, then `.` and its id when it was bound.
#[cfg(feature = "devices")]
pub const KEY_COOKIE: &str = "__Host-nexdevice";

/// The id of the device the session is bound to, for the script to keep
/// with its key and to know it should keep proving. Not a secret.
pub const BOUND_COOKIE: &str = "__Host-nexbound";

/// The policy of the two pages here.
#[cfg(feature = "devices")]
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

/// What a sign-in from this request is bound to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SignInDevice {
    /// The device, when it is bound to one.
    pub(crate) bound: BoundTo,
    /// A browser that could have been bound sent no key (it lacks
    /// WebCrypto, or its script didn't run).
    pub(crate) unbound: bool,
    /// The device was bound to the account just now.
    pub(crate) made: bool,
}

/// What a sign-in from this request is bound to: nothing, and not
/// `unbound`, when devices are off here.
pub(crate) fn sign_in_device(
    auth: &NexAuth,
    cx: &NexCx<'_>,
    user: wasp_core::UserId,
) -> SignInDevice {
    let none = |unbound| SignInDevice {
        bound: None,
        unbound,
        made: false,
    };
    #[cfg(feature = "devices")]
    {
        if !auth.devices_ready() {
            return none(false);
        }
        let sent = cx.header("cookie").and_then(|h| cookie(h, KEY_COOKIE));
        match sent {
            None => none(true),
            Some(sent) => match auth.device_for_sign_in(user, sent) {
                Ok(Some((device, made))) => SignInDevice {
                    bound: Some(device),
                    unbound: false,
                    made,
                },
                Ok(None) => none(true),
                Err(e) => {
                    crate::events::warn(format!("device: a sign-in went on unbound: {e}"));
                    none(true)
                }
            },
        }
    }
    #[cfg(not(feature = "devices"))]
    {
        let _ = (auth, cx, user);
        none(false)
    }
}

/// The cookies a response that opened a session carries besides the
/// session's own: for a bound one, its device's id and the word to prove it
/// now; for an unbound one, the end of an earlier bound session's.
pub(crate) fn cookies_for(device: &BoundTo, max_age_s: u64) -> Vec<String> {
    match device {
        #[cfg(feature = "devices")]
        Some(d) => vec![
            format!("{BOUND_COOKIE}={d}; Path=/; Secure; SameSite=Lax; Max-Age={max_age_s}"),
            format!("{PROVE_COOKIE}=0; Path=/; Secure; SameSite=Lax; Max-Age=600"),
            clear(KEY_COOKIE),
        ],
        _ => {
            let _ = max_age_s;
            vec![clear(BOUND_COOKIE)]
        }
    }
}

/// The value that clears cookie `name`.
pub(crate) fn clear(name: &str) -> String {
    format!("{name}=; Path=/; Secure; SameSite=Lax; Max-Age=0")
}

/// Where the sign-in of `cx` goes on to: through `/_device` first when its
/// session is bound, so the device proves it before the first page.
pub(crate) fn go_on(cx: &mut NexCx<'_>, device: &BoundTo, next: &str) -> web_net::Result {
    if device.is_some() {
        let to = format!("/_device?next={}", crate::site::query_value(&cx.url(next)?));
        cx.redirect(303, &to)
    } else {
        cx.redirect(303, next)
    }
}

/// Where the request of `cx` comes from, for the account page.
#[cfg(feature = "devices")]
fn from(cx: &NexCx<'_>) -> SignInFrom {
    let ua = cx
        .header("user-agent")
        .and_then(|h| std::str::from_utf8(h).ok());
    SignInFrom::new(ua, cx.request().client().addr())
}

/// The routes, when the database was made ready for devices.
#[cfg(feature = "devices")]
pub(crate) fn routes(auth: &NexAuth) -> Vec<NexRoute> {
    if !auth.devices_ready() {
        return Vec::new();
    }
    let script: NexRoute = get("/_device.js", move |cx: &mut NexCx<'_>| {
        cx.set_header("cache-control", "no-cache");
        cx.set_header("x-content-type-options", "nosniff");
        cx.bytes(200, "text/javascript; charset=utf-8", SCRIPT.as_bytes())
    })
    .public()
    .name("device-script");

    let check: NexRoute = get("/_device", move |cx: &mut NexCx<'_>| {
        let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
        let next = web_net::escape_html(&cx.url(&next)?).into_owned();
        let script = web_net::escape_html(&cx.url("/_device.js")?).into_owned();
        let body = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Signing in</title><script src=\"{script}\" defer></script></head><body style=\"font:16px/1.5 system-ui,sans-serif;margin:3em auto;max-width:32em;padding:0 1em\"><p>Signing in on this device...</p><p><a id=\"wasp-device-next\" href=\"{next}\">Go on</a></p></body></html>"
        );
        page(cx, body)
    })
    .public()
    .name("device-check");

    let ended: NexRoute = get("/_device/ended", move |cx: &mut NexCx<'_>| {
        let sign_in = web_net::escape_html(&cx.url("/sign-in")?).into_owned();
        let body = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Signed out</title></head><body style=\"font:16px/1.5 system-ui,sans-serif;margin:3em auto;max-width:32em;padding:0 1em\"><h1>Signed out</h1><p>This browser could not show it is the one that signed in, so that sign-in was ended. If it was you, sign in again.</p><p><a href=\"{sign_in}\">Sign in</a></p></body></html>"
        );
        cx.set_header("set-cookie", clear(BOUND_COOKIE));
        cx.set_header("set-cookie", clear(PROVE_COOKIE));
        page(cx, body)
    })
    .public()
    .name("device-ended");

    let a = auth.clone();
    let challenge: NexRoute = get("/_device/challenge", move |cx: &mut NexCx<'_>| {
        if !from_script(cx) {
            return cx.bytes(400, "text/plain", b"");
        }
        cx.set_header("cache-control", "no-store");
        let Some(token) = token(cx) else {
            return cx.bytes(204, "text/plain", b"");
        };
        match a.device_challenge(&token) {
            Ok(Some(hex)) => cx.bytes(200, "text/plain", hex.as_bytes()),
            Ok(None) => cx.bytes(204, "text/plain", b""),
            Err(_) => Err(web_net::Error::unavailable("auth.unavailable")),
        }
    })
    .public()
    .name("device-challenge");

    let a = auth.clone();
    let prove: NexRoute = post("/_device/prove", move |cx: &mut NexCx<'_>| {
        if !from_script(cx) {
            return cx.bytes(400, "text/plain", b"");
        }
        cx.set_header("cache-control", "no-store");
        let form: ProofForm = cx.form()?;
        let Some(token) = token(cx) else {
            return cx.bytes(403, "text/plain", b"");
        };
        let from = from(cx);
        match a.prove_device(&token, &form.challenge, &form.signature, &from) {
            Ok(crate::nex::devices::Proof::Proved { renewed, .. }) => {
                // The session's new token: the old one is refused from now.
                if let Some(cookie) = renewed {
                    cx.set_header("set-cookie", cookie);
                    cx.set_header("x-wasp-session", "renewed");
                }
                cx.set_header("set-cookie", clear(PROVE_COOKIE));
                cx.bytes(204, "text/plain", b"")
            }
            Ok(crate::nex::devices::Proof::Holds) => {
                cx.set_header("set-cookie", clear(PROVE_COOKIE));
                cx.bytes(204, "text/plain", b"")
            }
            Ok(crate::nex::devices::Proof::Ended { user }) => {
                crate::events::warn(format!(
                    "device: a session bound to a device was ended, its proof did not hold (from {})",
                    from.address.map_or_else(|| "an unknown address".to_owned(), |a| a.to_string())
                ));
                let who = user
                    .and_then(|u| a.identifier_of(u).ok().flatten())
                    .unwrap_or_else(|| "unknown".to_owned());
                crate::events::audit_from(
                    a.realm(),
                    &who,
                    "device_proof_failed",
                    &who,
                    "the session was ended: its device's key was not proved",
                    from.address,
                );
                cx.set_header("set-cookie", crate::nex::clear_session_cookie());
                cx.set_header("set-cookie", clear(BOUND_COOKIE));
                cx.bytes(403, "text/plain", b"")
            }
            // No live session: most often a token another tab's proof just
            // replaced, so nothing is ended and the script tries again later.
            Ok(crate::nex::devices::Proof::NoSession) => cx.bytes(404, "text/plain", b""),
            Err(_) => Err(web_net::Error::unavailable("auth.unavailable")),
        }
    })
    .public()
    .csrf_exempt("a device's proof is its signature of a fresh challenge, and needs a header no other site can send")
    .name("device-prove");

    vec![script, check, ended, challenge, prove]
}

#[cfg(feature = "devices")]
web_net::form_net::form! {
    struct ProofForm { challenge: String, signature: String }
}

/// Whether the request came from the script: it carries the header no form
/// or link of another site can.
#[cfg(feature = "devices")]
fn from_script(cx: &NexCx<'_>) -> bool {
    cx.header("x-wasp-device").is_some_and(|v| v == b"1")
}

/// The session token the request carries.
#[cfg(feature = "devices")]
fn token(cx: &NexCx<'_>) -> Option<String> {
    cx.header("cookie")
        .and_then(|h| cookie(h, SESSION_COOKIE))
        .map(str::to_owned)
}

/// One of the two fixed pages here.
#[cfg(feature = "devices")]
fn page(cx: &mut NexCx<'_>, body: String) -> web_net::Result {
    cx.set_header("cache-control", "no-store");
    cx.set_header("content-security-policy", PAGE_CSP);
    cx.set_header("referrer-policy", "no-referrer");
    cx.bytes(200, "text/html; charset=utf-8", body.as_bytes())
}
