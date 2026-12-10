//! Sign-ins, sign-outs and what a session does to itself reach the audit
//! file, each with the client's address, and a flood of failed sign-ins
//! can't fill it. Its own test binary: audit lines go to one place per
//! process.

#![cfg(feature = "store-nex")]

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
    // Many sign-ins from one address: the address limit is not what this
    // checks.
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[auth.lockout]\naddress_attempts = 1000\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n",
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

fn post(addr: SocketAddr, target: &str, cookies: &[&str], body: &str) -> Got {
    send(
        addr,
        &format!(
            "POST {target} HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            cookies.join("; "),
            body.len()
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

/// Signs in as `email` with `password`, the browser sending `extra`
/// cookies: the answer.
fn sign_in(addr: SocketAddr, email: &str, password: &str, extra: &[&str]) -> Got {
    let first = get(addr, "/sign-in", &[]);
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, "/sign-in", &[&pre]);
    let mut cookies = vec![pre.as_str()];
    cookies.extend_from_slice(extra);
    post(
        addr,
        "/sign-in",
        &cookies,
        &format!(
            "email={}&password={}&csrf_token={}",
            encode(email),
            encode(password),
            encode(&page.csrf())
        ),
    )
}

/// The audit lines written since the last call (they arrive a moment
/// after the request).
fn lines(rx: &Receiver<String>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(l) = rx.recv_timeout(Duration::from_millis(300)) {
        out.push(l);
    }
    out
}

fn with<'a>(lines: &'a [String], action: &str) -> Vec<&'a String> {
    let key = format!("\"action\":\"{action}\"");
    lines.iter().filter(|l| l.contains(&key)).collect()
}

#[test]
fn sign_ins_and_session_changes_are_audited_with_the_clients_address() {
    let rx = wasp::events::capture_audit().expect("the only audit in this binary");
    let dir = std::env::temp_dir().join(format!("wasp-audit-sign-ins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let data = TempDir(dir);
    let conf = config(&data.0);
    let from = "\"from\":\"127.0.0.1\"";

    let (door, addr) = open(&conf);
    let _ = lines(&rx);

    // A wrong password names the account, since it exists; an email no
    // account has is "unknown", never what was typed.
    assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
    assert_eq!(
        sign_in(addr, "nobody@example.com", "not it", &[]).status,
        401
    );
    let got = lines(&rx);
    let failed = with(&got, "sign_in_failed");
    assert_eq!(failed.len(), 2, "{got:#?}");
    assert!(
        failed[0].contains(&format!("\"by\":\"{EMAIL}\"")),
        "{failed:?}"
    );
    assert!(failed[1].contains("\"by\":\"unknown\""), "{failed:?}");
    assert!(!failed[1].contains("nobody"), "{failed:?}");
    assert!(failed.iter().all(|l| l.contains(from)), "{failed:?}");

    // A flood of them: ten lines from one address in ten minutes, no more.
    for n in 0..15 {
        let _ = sign_in(addr, &format!("flood-{n}@example.com"), "not it", &[]);
    }
    let got = lines(&rx);
    assert_eq!(with(&got, "sign_in_failed").len(), 8, "{got:#?}");

    // A sign-in, a session signing the others out, a sign-out.
    let done = sign_in(addr, EMAIL, PASSWORD, &[]);
    assert_eq!(done.status, 303, "{done:?}");
    let session = done.cookie("__Host-nex").expect("session");
    let other = sign_in(addr, EMAIL, PASSWORD, &[])
        .cookie("__Host-nex")
        .expect("session");
    let page = get(addr, "/account/security", &[&session]);
    let rest = post(
        addr,
        "/account/sessions/revoke-others",
        &[&session],
        &format!("csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(rest.status, 200, "{rest:?}");
    assert_ne!(get(addr, "/account", &[&other]).status, 200);
    let page = get(addr, "/account", &[&session]);
    let out = post(
        addr,
        "/sign-out",
        &[&session],
        &format!("csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(out.status, 303, "{out:?}");
    let got = lines(&rx);
    for action in ["signed_in", "other_sessions_revoked", "signed_out"] {
        let these = with(&got, action);
        assert!(!these.is_empty(), "{action}: {got:#?}");
        assert!(
            these
                .iter()
                .all(|l| l.contains(from) && l.contains(&format!("\"by\":\"{EMAIL}\""))),
            "{action}: {these:?}"
        );
    }
    assert_eq!(with(&got, "signed_in").len(), 2, "{got:#?}");
    let _ = door.close(Duration::from_secs(2));

    devices(&conf, &data.0, &rx, from);
}

#[cfg(feature = "devices")]
fn devices(conf: &Config, data: &Path, rx: &Receiver<String>, from: &str) {
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    wasp::ready_devices(conf, data, false).expect("made ready");
    let (door, addr) = open(conf);
    let key = crypt_io::sign::EcdsaP256SigningKey::from_bytes(&[5; 32]).expect("key");
    let offer = format!("__Host-nexdevice={}", hex(&key.public_key_sec1()));

    // The first sign-in from this browser binds a new device; the next
    // from it reuses the device. A browser with no key is unbound.
    let first = sign_in(addr, EMAIL, PASSWORD, &[&offer]);
    let id = first
        .cookie("__Host-nexbound")
        .expect("bound")
        .trim_start_matches("__Host-nexbound=")
        .to_owned();
    let again = format!("{offer}.{id}");
    let second = sign_in(addr, EMAIL, PASSWORD, &[&again]);
    let session = second.cookie("__Host-nex").expect("session");
    let _ = sign_in(addr, EMAIL, PASSWORD, &[]);
    let got = lines(rx);
    let bound = with(&got, "device_bound");
    assert_eq!(bound.len(), 1, "{got:#?}");
    assert_eq!(with(&got, "signed_in").len(), 3, "{got:#?}");
    let unbound = with(&got, "device_unbound");
    assert_eq!(unbound.len(), 1, "{got:#?}");
    assert!(
        bound.iter().chain(&unbound).all(|l| l.contains(from)),
        "{got:#?}"
    );

    // A copy of the session cookie that can't prove it: the session ends,
    // and the line names whose it was.
    let head = "Host: localhost\r\nX-Wasp-Device: 1\r\nConnection: close\r\n";
    let challenge = send(
        addr,
        &format!("GET /_device/challenge HTTP/1.1\r\n{head}Cookie: {session}\r\n\r\n"),
    );
    assert_eq!(challenge.status, 200, "{challenge:?}");
    let body = format!("challenge={}&signature=", challenge.body.trim());
    let proof = send(
        addr,
        &format!(
            "POST /_device/prove HTTP/1.1\r\n{head}Cookie: {session}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(proof.status, 403, "{proof:?}");
    let got = lines(rx);
    let failed = with(&got, "device_proof_failed");
    assert_eq!(failed.len(), 1, "{got:#?}");
    assert!(
        failed[0].contains(&format!("\"by\":\"{EMAIL}\"")) && failed[0].contains(from),
        "{failed:?}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[cfg(not(feature = "devices"))]
fn devices(_: &Config, _: &Path, _: &Receiver<String>, _: &str) {}
