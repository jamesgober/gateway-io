//! Sending a push (G-156): an empty POST to the browser's push service,
//! signed with the site's key (VAPID, RFC 8292).
//!
//! The send itself ([`Sender`], feature `outbound`) goes over the site's
//! outbound HTTPS client ([`crate::outbound`]): the push service's name is
//! looked up at send time, only a public address is used, and the
//! connection goes to that address with the name used only for TLS, so a
//! name that answers differently between the subscribe and the send can't
//! point it somewhere else.

use super::push::PushKey;

/// How long a push service keeps a push for a browser that is offline.
pub const TTL_SECONDS: u64 = 86_400;

/// How long a signed token is good for (at most a day, RFC 8292).
const TOKEN_SECONDS: u64 = 12 * 3600;

/// How a send went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// The push service took it.
    Done,
    /// The subscription is gone (404, 410), or no longer one the site
    /// sends to: forget it.
    Gone,
    /// Not now: the service is busy or down, or the name didn't resolve.
    Later,
    /// Refused for good: a bad token, a name with no public address, or a
    /// certificate that doesn't verify.
    Refused,
}

/// How soon the push service should deliver it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Urgency {
    /// A group or a mention.
    Normal,
    /// A direct message.
    High,
}

impl Urgency {
    /// As the `Urgency` header says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Urgency::Normal => "normal",
            Urgency::High => "high",
        }
    }
}

/// Sends one push: [`Sender`] on a site, something that only keeps them in
/// tests.
pub trait Pusher: Send + Sync + 'static {
    /// Sends one push to `endpoint`, signed with `key`.
    fn push(&self, key: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent;
}

/// `bytes` in base64url without padding.
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The signed token (a JWT, ES256) for a push service at `audience`
/// (`https://<host>`), naming the site as `subject`, made at `now_s`.
#[must_use]
pub fn token(key: &dyn PushKey, audience: &str, subject: &str, now_s: u64) -> Option<String> {
    let safe = |s: &str| !s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20);
    if !safe(audience) || !safe(subject) {
        return None;
    }
    let header = b64url(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = b64url(
        format!(
            r#"{{"aud":"{audience}","exp":{},"sub":"{subject}"}}"#,
            now_s + TOKEN_SECONDS
        )
        .as_bytes(),
    );
    let signed = format!("{header}.{claims}");
    let signature = key.sign(signed.as_bytes())?;
    Some(format!("{signed}.{}", b64url(&signature)))
}

/// What a push service's status says.
#[must_use]
pub fn outcome(status: u16) -> Sent {
    match status {
        200..=299 => Sent::Done,
        404 | 410 => Sent::Gone,
        408 | 425 | 429 | 500..=599 => Sent::Later,
        _ => Sent::Refused,
    }
}

/// The host and the path (with its query) of an endpoint
/// [`endpoint_ok`](super::push::endpoint_ok) took.
#[must_use]
pub fn split_endpoint(endpoint: &str) -> (&str, &str) {
    let rest = endpoint.strip_prefix("https://").unwrap_or(endpoint);
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    (authority.split(':').next().unwrap_or(authority), path)
}

/// Sends pushes over the site's outbound HTTPS client.
#[cfg(feature = "outbound")]
#[derive(Debug)]
pub struct Sender {
    https: crate::outbound::Https,
    /// The site, as the token names it: its `https://` address.
    subject: String,
}

#[cfg(feature = "outbound")]
impl Sender {
    /// A sender naming the site `subject`.
    ///
    /// # Errors
    ///
    /// When the TLS client can't be made.
    pub fn new(subject: &str) -> Result<Sender, String> {
        Ok(Sender {
            https: crate::outbound::Https::new(crate::outbound::Limits::default())?,
            subject: subject.to_owned(),
        })
    }

    /// Sends one push to `endpoint`, signed with `key`.
    #[must_use]
    pub fn send(&self, key: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent {
        use crate::outbound::OutError;

        if !super::push::endpoint_ok(endpoint, super::push::PUSH_HOSTS) {
            return Sent::Gone;
        }
        let (host, path) = split_endpoint(endpoint);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let Some(token) = token(key, &format!("https://{host}"), &self.subject, now) else {
            return Sent::Refused;
        };
        let request = http_net::Request::post(path)
            .header("ttl", TTL_SECONDS.to_string())
            .header("urgency", urgency.word())
            .header(
                "authorization",
                format!("vapid t={token}, k={}", key.public_key()),
            )
            .body(Vec::new());
        match self.https.send(host, request) {
            Ok(answer) => outcome(answer.status),
            Err(OutError::NotPublic | OutError::Tls | OutError::TooBig) => Sent::Refused,
            Err(OutError::Name | OutError::Connect | OutError::Http | OutError::Timeout) => {
                Sent::Later
            }
        }
    }
}

#[cfg(feature = "outbound")]
impl Pusher for Sender {
    fn push(&self, key: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent {
        self.send(key, endpoint, urgency)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Key;
    impl PushKey for Key {
        fn public_key(&self) -> String {
            "BPub".to_owned()
        }
        fn sign(&self, data: &[u8]) -> Option<[u8; 64]> {
            let mut s = [0u8; 64];
            s[0] = u8::try_from(data.len() % 256).unwrap_or(0);
            Some(s)
        }
    }

    #[test]
    fn base64url_has_no_padding() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(b"foob"), "Zm9vYg");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn a_token_names_the_service_and_the_site_and_ends_in_half_a_day() {
        let t = token(
            &Key,
            "https://fcm.googleapis.com",
            "https://chat.example",
            1000,
        )
        .expect("token");
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], b64url(br#"{"typ":"JWT","alg":"ES256"}"#));
        assert_eq!(
            parts[1],
            b64url(
                br#"{"aud":"https://fcm.googleapis.com","exp":44200,"sub":"https://chat.example"}"#
            )
        );
        assert_eq!(parts[2].len(), 86, "64 bytes");
        assert!(token(&Key, "https://a\"b", "https://x", 0).is_none());
    }

    #[test]
    fn a_services_answer_says_what_to_do() {
        assert_eq!(outcome(201), Sent::Done);
        assert_eq!(outcome(410), Sent::Gone);
        assert_eq!(outcome(404), Sent::Gone);
        assert_eq!(outcome(429), Sent::Later);
        assert_eq!(outcome(503), Sent::Later);
        assert_eq!(outcome(403), Sent::Refused);
        assert_eq!(outcome(400), Sent::Refused);
        assert_eq!(
            split_endpoint("https://fcm.googleapis.com:443/fcm/send/x"),
            ("fcm.googleapis.com", "/fcm/send/x")
        );
        assert_eq!(
            split_endpoint("https://db5p.notify.windows.com/w/?token=A"),
            ("db5p.notify.windows.com", "/w/?token=A")
        );
    }

    #[cfg(feature = "outbound")]
    #[test]
    fn an_endpoint_no_longer_taken_is_forgotten_without_sending() {
        let s = Sender::new("https://chat.example").expect("sender");
        assert_eq!(
            s.send(&Key, "https://evil.test/x", Urgency::Normal),
            Sent::Gone
        );
    }

    /// Over the internet: a push service answers a made-up subscription
    /// with a test key's token. Run by hand (`--ignored`).
    #[cfg(feature = "outbound")]
    #[test]
    #[ignore = "reaches a push service over the internet"]
    fn a_push_service_answers_over_tls() {
        let https = crate::outbound::Https::new(crate::outbound::Limits::default()).expect("https");
        let answer = https
            .send(
                "updates.push.services.mozilla.com",
                http_net::Request::post("/wpush/v2/not-a-subscription")
                    .header("ttl", "60")
                    .body(Vec::new()),
            )
            .expect("an answer over TLS");
        assert!((400..500).contains(&answer.status), "{}", answer.status);
        let s = Sender::new("https://example.com").expect("sender");
        let sent = s.send(
            &Key,
            "https://updates.push.services.mozilla.com/wpush/v2/not-a-subscription",
            Urgency::Normal,
        );
        assert!(matches!(sent, Sent::Gone | Sent::Refused), "{sent:?}");
    }
}
