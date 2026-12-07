//! Notifications in a closed tab, the site's side (G-156): the service
//! worker a push wakes, and what its notification says.
//!
//! - `GET /chat-sw.js`: the worker, at the site's root so it may serve the
//!   whole site, and never cached long, so a new one is taken at once.
//! - `GET /chat/push`: `{"title":..,"body":..,"url":..}` for the signed-in
//!   reader: who wrote and where since they were last here, never what.

use std::sync::Arc;

use wasp_core::Subject;
use web_net::get;

use crate::api::Obj;
use crate::chat::Chat;
use crate::chat::missed::push_words;
use crate::site_nex::{MEMBER_PAGE, NexCx, NexRoute};

/// The service worker.
pub const WORKER: &str = include_str!("chat/sw.js");

/// The worker's and the summary's routes.
pub(crate) fn routes(chat: &Arc<Chat>) -> Vec<NexRoute> {
    let worker: NexRoute = get("/chat-sw.js", move |cx: &mut NexCx<'_>| {
        cx.set_header("cache-control", "no-cache");
        cx.set_header("x-content-type-options", "nosniff");
        cx.bytes(200, "text/javascript; charset=utf-8", WORKER.as_bytes())
    })
    .public()
    .name("chat-worker");

    let c = Arc::clone(chat);
    let summary: NexRoute = get("/chat/push", move |cx: &mut NexCx<'_>| {
        let Subject::User(user) = cx.identity().identity.subject() else {
            return Err(web_net::Error::internal("chat push: not signed in"));
        };
        let missed = c.push_summary(user.0);
        let body = Obj::new()
            .str("title", "New messages")
            .str("body", &push_words(&missed))
            .str("url", &cx.url("/chat")?)
            .end();
        cx.set_header("cache-control", "no-store");
        cx.bytes(200, "application/json", body.as_bytes())
    })
    .allow(MEMBER_PAGE)
    .name("chat-push");
    vec![worker, summary]
}

/// The site's push identity: a P-256 key whose scalar is derived from the
/// master secret (`wasp push v1`), so it lives where the other server keys
/// do, owner-only and checked at start, and outlives a restart.
#[cfg(feature = "push")]
pub(crate) struct SiteKey {
    key: crypt_io::sign::EcdsaP256SigningKey,
    public: String,
}

#[cfg(feature = "push")]
impl SiteKey {
    /// The key for `scalar`.
    ///
    /// # Errors
    ///
    /// When `scalar` is not a P-256 private key (zero, or not below the
    /// group order: a derived one is that with a chance of 1 in 2^32).
    pub(crate) fn new(scalar: &[u8; 32]) -> Result<SiteKey, String> {
        let key = crypt_io::sign::EcdsaP256SigningKey::from_bytes(scalar)
            .map_err(|e| format!("chat push key: {e}"))?;
        let public = crate::chat::push_send::b64url(&key.public_key_sec1());
        Ok(SiteKey { key, public })
    }
}

#[cfg(feature = "push")]
impl crate::chat::push::PushKey for SiteKey {
    fn public_key(&self) -> String {
        self.public.clone()
    }

    fn sign(&self, data: &[u8]) -> Option<[u8; 64]> {
        Some(self.key.sign_sha256_fixed(data))
    }
}

/// Turns on notifications in a closed tab for `chat`, signed with
/// `scalar`'s key, when `chat.push` is on and the site has a host on
/// https. The first site of a realm that does is the one the pushes name.
#[cfg(feature = "push")]
pub(crate) fn start(
    chat: Option<&Arc<Chat>>,
    scalar: &[u8; 32],
    settings: &crate::site::SiteSettings,
) {
    let (Some(chat), Some(host)) = (chat, settings.hosts.first()) else {
        return;
    };
    let name = crate::hosts::normalize(host);
    if !chat.settings().push || name == "localhost" || name.ends_with(".localhost") {
        return;
    }
    let key = match SiteKey::new(scalar) {
        Ok(key) => key,
        Err(e) => {
            crate::events::warn(e);
            return;
        }
    };
    let sender = match crate::chat::push_send::Sender::new(&format!("https://{name}")) {
        Ok(sender) => sender,
        Err(e) => {
            crate::events::warn(format!("chat push: {e}"));
            return;
        }
    };
    chat.use_push(Arc::new(key));
    chat.push_missed(Arc::new(sender));
}

#[cfg(all(test, feature = "push"))]
mod tests {
    use super::*;
    use crate::chat::push::PushKey;

    #[test]
    fn the_site_key_signs_tokens_its_public_key_checks() {
        let key = SiteKey::new(&[7; 32]).expect("key");
        let public = key.public_key();
        assert_eq!(public.len(), 87, "65 bytes, base64url");
        assert!(public.starts_with('B'), "uncompressed point (0x04)");
        assert_eq!(SiteKey::new(&[7; 32]).expect("again").public_key(), public);

        let token = crate::chat::push_send::token(
            &key,
            "https://fcm.googleapis.com",
            "https://chat.example",
            1000,
        )
        .expect("token");
        let (signed, signature) = token.rsplit_once('.').expect("three parts");
        let point = key.key.public_key_sec1();
        let check = crypt_io::sign::EcdsaP256PublicKey::from_sec1(&point).expect("public");
        let mut raw = Vec::new();
        for c in signature.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'-' => 62,
                _ => 63,
            };
            raw.push(v);
        }
        let mut sig = Vec::new();
        for chunk in raw.chunks(4) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, v)| n | u32::from(*v) << (18 - 6 * i));
            for i in 0..chunk.len() - 1 {
                sig.push((n >> (16 - 8 * i)) as u8);
            }
        }
        assert_eq!(sig.len(), 64);
        assert!(check.check_sha256_fixed(signed.as_bytes(), &sig).is_ok());
        assert!(check.check_sha256_fixed(b"something else", &sig).is_err());
        assert!(SiteKey::new(&[0; 32]).is_err(), "zero is no key");
    }
}
