//! Limits on sign-ins and password changes per account: a sign-in counts
//! once it completes with the right password, a password change counts
//! each time it is tried, and past either limit the answer is 429 with an
//! audit line. Its own test binary: audit lines go to one place per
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
const OTHER: &str = "bob@example.com";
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
    config_with(data, "")
}

/// As [`config`], three wrong passwords within a minute locking an account
/// for a minute.
fn lockout_config(data: &Path) -> Config {
    config_with(data, "attempts = 3\nwindow = \"1m\"\nduration = \"1m\"\n")
}

fn config_with(data: &Path, lockout: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    // Many attempts from one address: the address limit is not what this
    // checks. Small account limits, so few sign-ins reach them.
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[auth.lockout]\naddress_attempts = 1000\naccount_sign_ins = 3\npassword_changes = 2\n{lockout}\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

/// A fresh data folder for test `name`.
fn data_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn open(conf: &Config) -> (Door, SocketAddr, NexAuth) {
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
    auth.ensure_account(OTHER, PASSWORD, &[MEMBER_ROLE])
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
    (door, addr, auth)
}

#[derive(Debug)]
struct Got {
    status: u16,
    fields: Vec<(String, String)>,
    body: String,
}

impl Got {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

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
fn sign_ins_and_password_changes_are_limited_per_account() {
    let rx = wasp::events::capture_audit().expect("the only audit in this binary");
    let dir = std::env::temp_dir().join(format!("wasp-sign-in-limits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let data = TempDir(dir);
    let conf = config(&data.0);
    let (door, addr, _) = open(&conf);
    let _ = lines(&rx);

    // Wrong passwords don't use up the account's three.
    for _ in 0..4 {
        assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
    }
    // Three sign-ins with the right password, from other browsers.
    let mut sessions = Vec::new();
    for n in 0..3 {
        let done = sign_in(addr, EMAIL, PASSWORD, &[]);
        assert_eq!(done.status, 303, "sign-in {}: {done:?}", n + 1);
        sessions.push(done.cookie("__Host-nex").expect("session"));
    }
    let _ = lines(&rx);

    // The owner signs in with the right password and is refused until the
    // window ends: that is the limit, whoever used the three.
    let refused = sign_in(addr, EMAIL, PASSWORD, &[]);
    assert_eq!(refused.status, 429, "{refused:?}");
    assert!(refused.cookie("__Host-nex").is_none(), "no session");
    let wait: u64 = refused
        .field("retry-after")
        .and_then(|w| w.parse().ok())
        .expect("retry-after");
    assert!((1..=3600).contains(&wait), "{wait}");
    assert!(
        refused
            .body
            .contains("Too many sign-ins for this account. Please wait a while, then try again."),
        "{}",
        refused.body
    );
    let got = lines(&rx);
    let line = with(&got, "sign_in_refused");
    assert_eq!(line.len(), 1, "{got:#?}");
    assert!(
        line[0].contains(&format!("\"by\":\"{EMAIL}\""))
            && line[0].contains("too many sign-ins for this account")
            && line[0].contains("\"from\":\"127.0.0.1\""),
        "{line:?}"
    );
    assert!(with(&got, "signed_in").is_empty(), "{got:#?}");

    // Another account from the same address has its own count.
    let other = sign_in(addr, OTHER, PASSWORD, &[]);
    assert_eq!(other.status, 303, "{other:?}");

    // Two password changes an hour for the account, the third refused.
    let mut session = sessions.pop().expect("a session");
    let mut current = PASSWORD.to_owned();
    for n in 0..2 {
        let new = format!("a new long password {n}");
        let changed = change(addr, &session, &current, &new);
        assert_eq!(changed.status, 200, "change {}: {changed:?}", n + 1);
        session = changed.cookie("__Host-nex").expect("a new session");
        current = new;
    }
    let _ = lines(&rx);
    let refused = change(addr, &session, &current, "a third long password");
    assert_eq!(refused.status, 429, "{refused:?}");
    assert!(refused.field("retry-after").is_some(), "{refused:?}");
    assert!(
        refused
            .body
            .contains("Too many password changes for this account."),
        "{}",
        refused.body
    );
    assert_eq!(
        get(addr, "/account", &[&session]).status,
        200,
        "still signed in"
    );
    let got = lines(&rx);
    let line = with(&got, "password_change_refused");
    assert_eq!(line.len(), 1, "{got:#?}");
    assert!(
        line[0].contains("too many password changes for this account"),
        "{line:?}"
    );
    assert!(with(&got, "password_changed").is_empty(), "{got:#?}");
    let _ = door.close(Duration::from_secs(2));
}

/// Changes the password from the security page of `session`.
fn change(addr: SocketAddr, session: &str, current: &str, new: &str) -> Got {
    let page = get(addr, "/account/security", &[session]);
    assert_eq!(page.status, 200, "{page:?}");
    post(
        addr,
        "/account/password",
        &[session],
        &format!(
            "current={}&new={}&again={}&csrf_token={}",
            encode(current),
            encode(new),
            encode(new),
            encode(&page.csrf())
        ),
    )
}

#[test]
fn a_lockout_from_wrong_passwords_ends_once_they_stop() {
    let data = data_dir("lockout-ends");
    let (door, addr, _) = open(&lockout_config(&data.0));

    // A stranger who knows the email, not the password: three wrong ones
    // lock the account.
    for _ in 0..3 {
        assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
    }
    let locked_at = Instant::now();
    // The owner's right password is refused while the lockout lasts.
    let refused = sign_in(addr, EMAIL, PASSWORD, &[]);
    assert!(refused.cookie("__Host-nex").is_none(), "{refused:?}");
    assert_ne!(refused.status, 303, "{refused:?}");

    // Once `duration` has passed with no more wrong passwords, the owner
    // signs in. One try only: each refused try counts against the email.
    std::thread::sleep(Duration::from_secs(62).saturating_sub(locked_at.elapsed()));
    let back = sign_in(addr, EMAIL, PASSWORD, &[]);
    assert_eq!(back.status, 303, "{back:?}");
    // The wrong passwords used none of the account's three sign-ins: the
    // owner has two more.
    for n in 0..2 {
        let more = sign_in(addr, EMAIL, PASSWORD, &[]);
        assert_eq!(more.status, 303, "sign-in {}: {more:?}", n + 2);
    }
    assert_eq!(sign_in(addr, EMAIL, PASSWORD, &[]).status, 429);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_password_reset_ends_a_lockout() {
    let data = data_dir("lockout-reset");
    let (door, addr, auth) = open(&lockout_config(&data.0));
    for _ in 0..3 {
        assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
    }
    assert!(
        sign_in(addr, EMAIL, PASSWORD, &[])
            .cookie("__Host-nex")
            .is_none()
    );
    let new = "a brand new long password";
    auth.reset_password(EMAIL, new)
        .expect("no error")
        .expect("reset");
    let back = sign_in(addr, EMAIL, new, &[]);
    assert_eq!(back.status, 303, "{back:?}");
    let _ = door.close(Duration::from_secs(2));
}

/// The counts behind these limits are kept in memory, so a restart starts
/// them again. A lockout in force is kept by nex-db across the restart.
#[test]
fn after_a_restart_the_counts_start_again_and_a_lockout_holds() {
    let data = data_dir("limits-restart");
    let conf = lockout_config(&data.0);
    let (door, addr, _) = open(&conf);
    for _ in 0..3 {
        assert_eq!(sign_in(addr, EMAIL, PASSWORD, &[]).status, 303);
    }
    assert_eq!(sign_in(addr, EMAIL, PASSWORD, &[]).status, 429);
    for _ in 0..3 {
        assert_eq!(sign_in(addr, OTHER, "not it", &[]).status, 401);
    }
    let locked_at = Instant::now();
    assert!(
        sign_in(addr, OTHER, PASSWORD, &[])
            .cookie("__Host-nex")
            .is_none()
    );
    let _ = door.close(Duration::from_secs(2));

    let (door, addr, auth) = open(&conf);
    let again = sign_in(addr, EMAIL, PASSWORD, &[]);
    assert_eq!(
        again.status, 303,
        "the account's count started again: {again:?}"
    );
    let other = sign_in(addr, OTHER, PASSWORD, &[]);
    assert!(
        other.cookie("__Host-nex").is_none(),
        "the lockout held across the restart: {other:?}"
    );
    assert!(
        locked_at.elapsed() < Duration::from_secs(60),
        "checked within the lockout"
    );
    // A reset still ends it.
    let new = "a brand new long password";
    auth.reset_password(OTHER, new)
        .expect("no error")
        .expect("reset");
    assert_eq!(sign_in(addr, OTHER, new, &[]).status, 303);
    let _ = door.close(Duration::from_secs(2));
}
