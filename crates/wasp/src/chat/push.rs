//! Notifications in a closed tab (Web Push, G-156): the browsers each
//! account asked to be told in while away.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"push_key"}` | `{"op":"push_key","key":..}`: the site's public key, for the browser's `subscribe` |
//! | `{"op":"push_on","endpoint":..}` | `{"op":"push_on","endpoint":..}` |
//! | `{"op":"push_off","endpoint":..}` | `{"op":"push_off","endpoint":..}` |
//! | `{"op":"push_list"}` | `{"op":"push_list","items":[{"endpoint":..,"at":ms}]}`, the newest first |
//!
//! A push carries nothing: no names, no text. The browser, woken by it,
//! asks the site what happened with the reader's own cookie, so the push
//! services (Google's, Mozilla's, Apple's, Microsoft's) only learn that
//! something did.
//!
//! An endpoint is a URL the browser hands over, and the site will send to
//! it, so only one on a known push service is taken: https, port 443, a
//! host in [`PUSH_HOSTS`]. An account keeps at most [`PUSH_MAX`]; a new one
//! past that replaces the oldest.

use super::{ChatConn, Obj, Value, error, list, now_ms, room, unavailable};
use std::sync::Arc;

/// The most browsers one account is notified in.
pub const PUSH_MAX: usize = 10;

/// The longest endpoint taken.
pub const ENDPOINT_MAX: usize = 1024;

/// The push services an endpoint may name: Chrome's and Edge's (Firebase),
/// Firefox's, Safari's, and Windows' own. `*.` takes any name under it.
pub const PUSH_HOSTS: &[&str] = &[
    "fcm.googleapis.com",
    "updates.push.services.mozilla.com",
    "web.push.apple.com",
    "*.notify.windows.com",
];

/// A browser an account asked to be notified in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushSub {
    /// Where the push service takes pushes for it.
    pub endpoint: String,
    /// The site's public key it was made under. A push service takes
    /// pushes only under that key, so one made under another (the master
    /// secret was replaced) is dropped, and the browser subscribes again on
    /// its next visit.
    pub key: String,
    /// When it was asked for (ms since 1970).
    pub made_ms: u64,
}

/// The site's push identity (VAPID, RFC 8292).
pub trait PushKey: Send + Sync + 'static {
    /// The public key, as `subscribe` takes it: the uncompressed P-256
    /// point, base64url without padding.
    fn public_key(&self) -> String;
    /// `data` signed with ECDSA P-256 and SHA-256, as `r || s` (ES256);
    /// `None` when it can't be signed.
    fn sign(&self, data: &[u8]) -> Option<[u8; 64]>;
}

/// Whether `endpoint` is one the site sends to: https on port 443, a host
/// in `hosts`, nothing but a host before the path, and printable ASCII.
#[must_use]
pub fn endpoint_ok(endpoint: &str, hosts: &[&str]) -> bool {
    // Printable, and nothing that could end a quoted value where it is
    // handed on (`"`, `\`), or that a URL never holds unescaped.
    if endpoint.len() > ENDPOINT_MAX
        || !endpoint
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"\\<>`{}|^".contains(&b))
    {
        return false;
    }
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if path.len() < 2 || authority.contains('@') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return false,
        None => authority,
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    hosts.iter().any(|h| match h.strip_prefix("*.") {
        Some(under) => host
            .strip_suffix(under)
            .and_then(|s| s.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty()),
        None => host == *h,
    })
}

fn bad_endpoint(op: &str) -> String {
    error(
        "chat.bad_endpoint",
        &format!("`{op}` needs the endpoint of a known push service."),
        None,
    )
}

fn no_push() -> String {
    error(
        "chat.no_push",
        "This site doesn't send notifications to closed tabs.",
        None,
    )
}

impl super::Chat {
    /// Lets the messenger take push subscriptions, under `key`.
    pub fn use_push(&self, key: Arc<dyn PushKey>) {
        let _ = self.push_key.set(key);
    }

    /// The browsers `account` is notified in.
    ///
    /// # Errors
    ///
    /// When the store can't be read.
    pub fn push_subs(&self, account: u128) -> Result<Vec<PushSub>, crate::content::StoreError> {
        self.store.push_subs(account)
    }

    /// Forgets `endpoint` for `account`: the push service said it is gone.
    ///
    /// # Errors
    ///
    /// When the store can't be read or written.
    pub fn push_gone(
        &self,
        account: u128,
        endpoint: &str,
    ) -> Result<(), crate::content::StoreError> {
        let _account = super::lock(super::stripe(&self.account_locks, account as u64));
        let mut subs = self.store.push_subs(account)?;
        let before = subs.len();
        subs.retain(|p| p.endpoint != endpoint);
        if subs.len() != before {
            self.store.set_push_subs(account, &subs)?;
        }
        Ok(())
    }
}

impl ChatConn {
    fn endpoint_of<'v>(v: &'v Value, op: &str) -> Result<&'v str, String> {
        v.get("endpoint")
            .and_then(Value::as_str)
            .filter(|e| endpoint_ok(e, PUSH_HOSTS))
            .ok_or_else(|| bad_endpoint(op))
    }

    pub(super) fn push_key(&self) -> Result<String, String> {
        let key = self.chat.push_key.get().ok_or_else(no_push)?;
        Ok(Obj::new()
            .str("op", "push_key")
            .str("key", &key.public_key())
            .end())
    }

    pub(super) fn push_on(&self, v: &Value) -> Result<String, String> {
        if self.chat.push_key.get().is_none() {
            return Err(no_push());
        }
        let endpoint = Self::endpoint_of(v, "push_on")?;
        let key = self
            .chat
            .push_key
            .get()
            .map(|k| k.public_key())
            .unwrap_or_default();
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(room::slow_down)?;
        let _account = super::lock(super::stripe(&chat.account_locks, self.account as u64));
        let mut subs = chat
            .store
            .push_subs(self.account)
            .map_err(|_| unavailable())?;
        if !subs.iter().any(|p| p.endpoint == endpoint && p.key == key) {
            // The same browser under a new key: made again.
            subs.retain(|p| p.endpoint != endpoint);
            subs.push(PushSub {
                endpoint: endpoint.to_owned(),
                key,
                made_ms: now_ms(),
            });
            if subs.len() > PUSH_MAX {
                subs.sort_by_key(|p| p.made_ms);
                subs.drain(..subs.len() - PUSH_MAX);
            }
            chat.store
                .set_push_subs(self.account, &subs)
                .map_err(|_| unavailable())?;
        }
        Ok(Obj::new()
            .str("op", "push_on")
            .str("endpoint", endpoint)
            .end())
    }

    pub(super) fn push_off(&self, v: &Value) -> Result<String, String> {
        // Taken off even when it would not be taken on now: a host dropped
        // from the list still leaves.
        let endpoint = v
            .get("endpoint")
            .and_then(Value::as_str)
            .filter(|e| e.len() <= ENDPOINT_MAX)
            .ok_or_else(|| bad_endpoint("push_off"))?;
        self.chat.charge(self.account, 0).map_err(room::slow_down)?;
        self.chat
            .push_gone(self.account, endpoint)
            .map_err(|_| unavailable())?;
        Ok(Obj::new()
            .str("op", "push_off")
            .str("endpoint", endpoint)
            .end())
    }

    pub(super) fn push_list(&self) -> Result<String, String> {
        self.chat.charge(self.account, 0).map_err(room::slow_down)?;
        let mut subs = self
            .chat
            .store
            .push_subs(self.account)
            .map_err(|_| unavailable())?;
        subs.sort_by_key(|p| std::cmp::Reverse(p.made_ms));
        let items = subs.iter().map(|p| {
            Obj::new()
                .str("endpoint", &p.endpoint)
                .num("at", p.made_ms)
                .end()
        });
        Ok(Obj::new()
            .str("op", "push_list")
            .raw("items", &list(items))
            .end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_push_services_are_taken() {
        for good in [
            "https://fcm.googleapis.com/fcm/send/abc:APA91b",
            "https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
            "https://web.push.apple.com/QGuQyavXuto",
            "https://db5p.notify.windows.com/w/?token=AwYAAAB",
            "https://fcm.googleapis.com:443/fcm/send/x",
        ] {
            assert!(endpoint_ok(good, PUSH_HOSTS), "{good}");
        }
        for bad in [
            "http://fcm.googleapis.com/fcm/send/x",
            "https://fcm.googleapis.com.evil.test/x",
            "https://evilfcm.googleapis.com/x",
            "https://notify.windows.com/x",
            "https://.notify.windows.com/x",
            "https://a..notify.windows.com/x",
            "https://fcm.googleapis.com:8443/x",
            "https://user@fcm.googleapis.com/x",
            "https://FCM.googleapis.com/x",
            "https://fcm.googleapis.com",
            "https://fcm.googleapis.com/",
            "https://127.0.0.1/x",
            "https://fcm.googleapis.com/a b",
            "https://fcm.googleapis.com/a\"b",
            "https://fcm.googleapis.com/a\\b",
            "fcm.googleapis.com/x",
        ] {
            assert!(!endpoint_ok(bad, PUSH_HOSTS), "{bad}");
        }
        let long = format!("https://fcm.googleapis.com/{}", "a".repeat(ENDPOINT_MAX));
        assert!(!endpoint_ok(&long, PUSH_HOSTS));
    }
}
