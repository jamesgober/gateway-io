//! A device proof whose token nex-db won't replace now (busy: a session's
//! token is replaced at most 64 times an hour) still holds: the proof is
//! answered as proved, with no new token, and the token the browser holds
//! keeps working.

#![cfg(all(feature = "store-nex", feature = "devices"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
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
    // About 130 connections in a row: a machine short of socket buffers
    // refuses one now and then, which says nothing about the site.
    let mut tries = 0;
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(e) if tries < 20 => {
                tries += 1;
                eprintln!("connect failed ({e}), trying again");
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("connect: {e}"),
        }
    };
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

/// A proof by the device script: what it was answered.
fn prove(addr: SocketAddr, session: &str, key: &crypt_io::sign::EcdsaP256SigningKey) -> Got {
    let challenge = from_script(addr, "/_device/challenge", session, None);
    assert_eq!(challenge.status, 200, "{challenge:?}");
    let signature = hex(&key.sign_sha256_fixed(&unhex(challenge.body.trim())));
    let body = format!("challenge={}&signature={signature}", challenge.body.trim());
    from_script(addr, "/_device/prove", session, Some(&body))
}

#[test]
fn a_proof_whose_token_is_not_replaced_now_still_holds() {
    let dir = std::env::temp_dir().join(format!("wasp-device-busy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let data = TempDir(dir);
    let conf = config(&data.0);
    let (door, _) = open(&conf);
    let _ = door.close(Duration::from_secs(2));
    wasp::ready_devices(&conf, &data.0, false).expect("made ready");

    let (door, addr) = open(&conf);
    let key = crypt_io::sign::EcdsaP256SigningKey::from_bytes(&[9; 32]).expect("key");
    let offer = format!("__Host-nexdevice={}", hex(&key.public_key_sec1()));
    let mut session = sign_in_bound(addr, &offer);

    // Proofs replace the token, as many times as nex-db allows within the
    // hour (64).
    let mut renewed = 0;
    loop {
        let proof = prove(addr, &session, &key);
        assert_eq!(proof.status, 204, "proof {}: {proof:?}", renewed + 1);
        match proof.cookie("__Host-nex") {
            Some(new) => {
                assert_ne!(new, session);
                session = new;
                renewed += 1;
                assert!(renewed <= 64, "more than 64 replacements within the hour");
            }
            None => break,
        }
    }
    assert_eq!(renewed, 64);

    // The proof that found no room held: no new token, the one held still
    // works, and a later proof holds the same way.
    assert_eq!(get(addr, "/account", &[&session]).status, 200);
    let again = prove(addr, &session, &key);
    assert_eq!(again.status, 204, "{again:?}");
    assert!(again.cookie("__Host-nex").is_none(), "{again:?}");
    assert_eq!(get(addr, "/account", &[&session]).status, 200);

    let _ = door.close(Duration::from_secs(2));
}
