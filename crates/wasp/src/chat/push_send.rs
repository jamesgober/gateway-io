//! Sending a push (G-156): an empty POST to the browser's push service,
//! signed with the site's key (VAPID, RFC 8292), through `curl`.
//!
//! Why curl: the site's static build carries no TLS client (it has no C
//! code), and mail already goes out through a program of the system's
//! (`sendmail`); curl checks the push service's certificate against the
//! system's own roots.
//!
//! The site looks the push service's name up itself, takes only a public
//! address, and has curl connect to that address and no other (`resolve`),
//! so a name that answers differently between the check and the send can't
//! send it somewhere else. curl reads everything from its standard input
//! (`--config -`), so the signed token never shows in the process list, and
//! it starts with `-q` and an empty environment: no `~/.curlrc`, no proxy.

use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use super::push::{PUSH_HOSTS, PushKey, endpoint_ok};

/// How long a push service keeps a push for a browser that is offline.
pub const TTL_SECONDS: u64 = 86_400;

/// How long a signed token is good for (at most a day, RFC 8292).
const TOKEN_SECONDS: u64 = 12 * 3600;

/// The longest one send may take, connecting included.
const SEND_SECONDS: u64 = 15;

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
    /// Refused for good: a bad token, or a name with no public address.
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

/// Whether `ip` is an address on the public internet: not loopback,
/// private, link-local, shared (CGNAT), multicast, documentation, reserved,
/// or an IPv6 form that leads to one of those.
#[must_use]
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return public(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0)
                || s[0] == 0x2002
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || s[0] == 0
                || s[0] == 0x0100)
        }
    }
}

/// What curl reads: the request, the address to use, and what to print.
#[must_use]
pub fn curl_config(
    endpoint: &str,
    host: &str,
    addr: IpAddr,
    token: &str,
    key: &str,
    urgency: Urgency,
) -> String {
    let at = match addr {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    };
    let urgency = match urgency {
        Urgency::Normal => "normal",
        Urgency::High => "high",
    };
    format!(
        "url = \"{endpoint}\"\n\
         request = \"POST\"\n\
         data-binary = \"\"\n\
         header = \"Content-Type:\"\n\
         header = \"TTL: {TTL_SECONDS}\"\n\
         header = \"Urgency: {urgency}\"\n\
         header = \"Authorization: vapid t={token}, k={key}\"\n\
         resolve = \"{host}:443:{at}\"\n\
         proto = \"=https\"\n\
         max-redirs = 0\n\
         connect-timeout = 10\n\
         max-time = {SEND_SECONDS}\n\
         max-filesize = 65536\n\
         silent\n\
         show-error\n\
         write-out = \"\\n%{{http_code}}\"\n"
    )
}

/// What a push service's status says.
#[must_use]
pub fn outcome(status: u16) -> Sent {
    match status {
        200..=299 => Sent::Done,
        404 | 410 => Sent::Gone,
        0 | 408 | 425 | 429 | 500..=599 => Sent::Later,
        _ => Sent::Refused,
    }
}

/// The host of an endpoint [`endpoint_ok`] took.
fn host_of(endpoint: &str) -> &str {
    let rest = endpoint.strip_prefix("https://").unwrap_or(endpoint);
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    authority.split(':').next().unwrap_or(authority)
}

/// Sends one push: [`Sender`] on a site, something that only keeps them in
/// tests.
pub trait Pusher: Send + Sync + 'static {
    /// Sends one push to `endpoint`, signed with `key`.
    fn push(&self, key: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent;
}

impl Pusher for Sender {
    fn push(&self, key: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent {
        self.send(key, endpoint, urgency)
    }
}

/// Sends pushes through `curl`.
#[derive(Debug, Clone)]
pub struct Sender {
    curl: PathBuf,
    /// The site, as the token names it: its `https://` address.
    subject: String,
}

impl Sender {
    /// Sends through the `curl` at `curl`, naming the site `subject`.
    #[must_use]
    pub fn new(curl: impl Into<PathBuf>, subject: &str) -> Sender {
        Sender {
            curl: curl.into(),
            subject: subject.to_owned(),
        }
    }

    /// Sends one push to `endpoint`, signed with `key`.
    #[must_use]
    pub fn send(&self, key: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent {
        if !endpoint_ok(endpoint, PUSH_HOSTS) {
            return Sent::Gone;
        }
        let host = host_of(endpoint);
        let Ok(addrs) = (host, 443).to_socket_addrs() else {
            return Sent::Later;
        };
        let Some(addr) = addrs.map(|a| a.ip()).find(|ip| public(*ip)) else {
            return Sent::Refused;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let Some(token) = token(key, &format!("https://{host}"), &self.subject, now) else {
            return Sent::Refused;
        };
        let config = curl_config(endpoint, host, addr, &token, &key.public_key(), urgency);
        let Ok(mut child) = Command::new(&self.curl)
            .args(["-q", "--config", "-"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return Sent::Later;
        };
        if let Some(mut stdin) = child.stdin.take()
            && stdin.write_all(config.as_bytes()).is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Sent::Later;
        }
        let Ok(out) = child.wait_with_output() else {
            return Sent::Later;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let status = text
            .lines()
            .last()
            .and_then(|l| l.trim().parse::<u16>().ok())
            .unwrap_or(0);
        outcome(status)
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
    fn a_token_names_the_service_and_the_site_and_ends_in_a_day() {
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
    fn only_public_addresses_are_sent_to() {
        for ok in ["142.250.80.10", "2607:f8b0:4004:c1b::5f", "8.8.8.8"] {
            assert!(public(ok.parse().expect("ip")), "{ok}");
        }
        for no in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:db8::1",
            "2001:0:4136:e378::1",
        ] {
            assert!(!public(no.parse().expect("ip")), "{no}");
        }
    }

    #[test]
    fn curl_is_pinned_to_the_checked_address_and_told_everything_on_its_input() {
        let c = curl_config(
            "https://fcm.googleapis.com/fcm/send/x",
            "fcm.googleapis.com",
            "2607:f8b0::5".parse().expect("ip"),
            "a.b.c",
            "BPub",
            Urgency::High,
        );
        assert!(
            c.contains("url = \"https://fcm.googleapis.com/fcm/send/x\"\n"),
            "{c}"
        );
        assert!(
            c.contains("resolve = \"fcm.googleapis.com:443:[2607:f8b0::5]\"\n"),
            "{c}"
        );
        assert!(
            c.contains("header = \"Authorization: vapid t=a.b.c, k=BPub\"\n"),
            "{c}"
        );
        assert!(c.contains("header = \"Urgency: high\"\n"), "{c}");
        assert!(
            c.contains("proto = \"=https\"\n") && c.contains("max-redirs = 0\n"),
            "{c}"
        );
        assert!(c.ends_with("write-out = \"\\n%{http_code}\"\n"), "{c}");
    }

    #[test]
    fn a_services_answer_says_what_to_do() {
        assert_eq!(outcome(201), Sent::Done);
        assert_eq!(outcome(410), Sent::Gone);
        assert_eq!(outcome(404), Sent::Gone);
        assert_eq!(outcome(429), Sent::Later);
        assert_eq!(outcome(503), Sent::Later);
        assert_eq!(outcome(0), Sent::Later);
        assert_eq!(outcome(403), Sent::Refused);
        assert_eq!(outcome(400), Sent::Refused);
        assert_eq!(
            host_of("https://fcm.googleapis.com:443/x"),
            "fcm.googleapis.com"
        );
    }

    #[test]
    fn an_endpoint_no_longer_taken_is_forgotten_without_sending() {
        let s = Sender::new("curl-that-is-not-there", "https://chat.example");
        assert_eq!(
            s.send(&Key, "https://evil.test/x", Urgency::Normal),
            Sent::Gone
        );
    }
}
