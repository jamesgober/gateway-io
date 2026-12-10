//! A session bound to a device keeps the two tokens its proofs replaced last.
//! The one replaced last is refused for a minute without ending the session
//! (a request in flight); an older one, presented after its successor was
//! used, is a stolen copy: the session ends and the database's security
//! event reaches the log. Its own test binary: events go to one place per
//! process.

#![cfg(all(feature = "store-nex", feature = "devices"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::nex::{MEMBER_ROLE, NexAuth};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const EMAIL: &str = "ann@example.com";
const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn config(data: &Path) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

fn open(conf: &Config) -> (Door, SocketAddr) {
    let t = Instant::now();
    let wiring = loop {
        match wasp::wire(conf) {
            Ok(w) => break w,
            Err(e)
                if e.contains("in use by another process")
                    && t.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("wiring: {e}"),
        }
    };
    let auth = NexAuth::new(wiring.nex.clone().expect("nex-db"));
    auth.ensure_account(EMAIL, PASSWORD, &[MEMBER_ROLE])
        .expect("account");
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        exempt: vec![std::net::IpAddr::from([127, 0, 0, 1])],
        ..Settings::default()
    };
    let door = Door::open(wiring.core, &settings, UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr)
}

#[derive(Debug)]
struct Got {
    status: u16,
    fields: Vec<(String, String)>,
    body: String,
}

impl Got {
    fn cookie(&self, name: &str) -> Option<String> {
        self.fields
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .rev()
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(|c| c.split(';').next().unwrap_or_default().to_owned())
    }

    fn csrf(&self) -> String {
        let at = self
            .body
            .find("name=\"csrf_token\" value=\"")
            .expect("csrf field")
            + 25;
        let rest = &self.body[at..];
        rest[..rest.find('"').expect("end")].to_owned()
    }
}

fn send(addr: SocketAddr, request: &str) -> Got {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(request.as_bytes()).expect("write");
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.get(9..12))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let fields = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    Got {
        status,
        fields,
        body: body.to_owned(),
    }
}

fn get(addr: SocketAddr, target: &str, cookies: &[&str]) -> Got {
    send(
        addr,
        &format!(
            "GET {target} HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nConnection: close\r\n\r\n",
            cookies.join("; ")
        ),
    )
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Signs in sending the browser's key: the session cookie.
fn sign_in_bound(addr: SocketAddr, offer: &str) -> String {
    let first = get(addr, "/sign-in", &[]);
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, "/sign-in", &[&pre]);
    let body = format!(
        "email={}&password={}&csrf_token={}",
        encode(EMAIL),
        encode(PASSWORD),
        encode(&page.csrf())
    );
    let done = send(
        addr,
        &format!(
            "POST /sign-in HTTP/1.1\r\nHost: localhost\r\nCookie: {pre}; {offer}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(done.status, 303, "{done:?}");
    assert!(done.cookie("__Host-nexbound").is_some(), "{done:?}");
    done.cookie("__Host-nex").expect("session")
}

/// A request the device script sends.
fn from_script(addr: SocketAddr, target: &str, session: &str, body: Option<&str>) -> Got {
    let head = "Host: localhost\r\nX-Wasp-Device: 1\r\nConnection: close\r\n";
    match body {
        None => send(
            addr,
            &format!("GET {target} HTTP/1.1\r\n{head}Cookie: {session}\r\n\r\n"),
        ),
        Some(b) => send(
            addr,
            &format!(
                "POST {target} HTTP/1.1\r\n{head}Cookie: {session}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            ),
        ),
    }
}

/// A proof by the device script: the session's new cookie.
fn prove(addr: SocketAddr, session: &str, key: &crypt_io::sign::EcdsaP256SigningKey) -> String {
    let challenge = from_script(addr, "/_device/challenge", session, None);
    assert_eq!(challenge.status, 200, "{challenge:?}");
    let signature = hex(&key.sign_sha256_fixed(&unhex(challenge.body.trim())));
    let body = format!("challenge={}&signature={signature}", challenge.body.trim());
    let proof = from_script(addr, "/_device/prove", session, Some(&body));
    assert_eq!(proof.status, 204, "{proof:?}");
    let renewed = proof.cookie("__Host-nex").expect("a new token");
    assert_ne!(renewed, session);
    renewed
}

/// The security events logged since the last call (they arrive a moment
/// after the request).
fn security(rx: &Receiver<String>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(l) = rx.recv_timeout(Duration::from_millis(300)) {
        if let Some(what) = l
            .strip_prefix("{\"security\":\"")
            .and_then(|r| r.strip_suffix("\"}"))
        {
            out.push(what.to_owned());
        }
    }
    out
}

#[test]
fn a_token_two_proofs_old_ends_the_session_and_is_logged() {
    let rx = wasp::events::capture_audit().expect("the only capture in this binary");
    let dir = std::env::temp_dir().join(format!("wasp-device-reuse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let data = TempDir(dir);
    let conf = config(&data.0);
    // The database is made first, then made ready for devices.
    let (door, _) = open(&conf);
    let _ = door.close(Duration::from_secs(2));
    wasp::ready_devices(&conf, &data.0, false).expect("made ready");

    let (door, addr) = open(&conf);
    let key = crypt_io::sign::EcdsaP256SigningKey::from_bytes(&[7; 32]).expect("key");
    let offer = format!("__Host-nexdevice={}", hex(&key.public_key_sec1()));

    // Signed in and proved: the first token, then two proofs, each replacing
    // the token the browser holds.
    let first = sign_in_bound(addr, &offer);
    let second = prove(addr, &first, &key);
    assert_eq!(get(addr, "/account", &[&second]).status, 200);
    let third = prove(addr, &second, &key);
    assert_eq!(get(addr, "/account", &[&third]).status, 200);
    let _ = security(&rx);

    // The token replaced last, within its minute: refused, the session kept.
    let late = get(addr, "/account", &[&second]);
    assert_ne!(late.status, 200, "{late:?}");
    assert_eq!(get(addr, "/account", &[&third]).status, 200);
    let got = security(&rx);
    assert!(!got.iter().any(|e| e == "rotated_token_reused"), "{got:?}");

    // The one before it, whose successor proved since: a stolen copy.
    // Refused, and the session ends, so the browser's own token stops too.
    let stolen = get(addr, "/account", &[&first]);
    assert_ne!(stolen.status, 200, "{stolen:?}");
    let after = get(addr, "/account", &[&third]);
    assert_ne!(after.status, 200, "{after:?}");
    assert_eq!(
        after.cookie("__Host-nex").as_deref(),
        Some("__Host-nex="),
        "{after:?}"
    );
    let got = security(&rx);
    assert_eq!(
        got.iter().filter(|e| *e == "rotated_token_reused").count(),
        1,
        "{got:?}"
    );

    let _ = door.close(Duration::from_secs(2));
}
