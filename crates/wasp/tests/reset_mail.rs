//! Password reset mail: counted per email and for the whole site, with a
//! part for browsers that have signed in to the account before, rolling
//! over a link's life, and only once `sendmail` takes the mail. Unix only: the
//! mail goes through a stand-in `sendmail` script.

#![cfg(all(feature = "store-nex", unix))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gateway_io::{Door, IngressMode, Settings, WebServices};
use wasp::nex::{MEMBER_ROLE, NexAuth};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const EMAIL: &str = "ann@example.com";
const OTHER: &str = "bob@example.com";
const PASSWORD: &str = "correct horse battery staple";
const SEEN: &str = "__Host-nexseen";
const SESSION: &str = "__Host-nex";

/// A site whose mail goes through a stand-in `sendmail` that keeps each
/// message as a file in `outbox`, and fails while `fail` exists; `mail` is
/// more of `[mail]`.
fn config(data: &Path, mail: &str) -> (Config, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let outbox = data.join("outbox");
    std::fs::create_dir_all(&outbox).expect("outbox");
    let fail = data.join("fail");
    let script = data.join("sendmail");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n[ -e \"{f}\" ] && exit 1\ncat > \"{o}/.m-$$\" && mv \"{o}/.m-$$\" \"{o}/m-$$-$(date +%s%N)\"\n",
            f = fail.display(),
            o = outbox.display(),
        ),
    )
    .expect("script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\nhosts = [\"localhost\"]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[auth.lockout]\naddress_attempts = 100000\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\n{mail}\n",
        slash(&theme),
        slash(&data.join("nex")),
        script.display()
    ))
    .expect("config");
    (conf, outbox, fail)
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-resets-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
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
    // Its own counts: what it asks reaches nex-db unless it is past them.
    let auth = NexAuth::new(wiring.nex.clone().expect("nex-db"));
    auth.ensure_account(EMAIL, PASSWORD, &[MEMBER_ROLE])
        .expect("account");
    auth.ensure_account(OTHER, PASSWORD, &[MEMBER_ROLE])
        .expect("account");
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 4,
        passports: 64,
        // The client is the address each request names: a site allows five
        // reset requests an hour from one address, and these tests ask more
        // often than that, each time from another one.
        ingress: IngressMode::Proxy {
            trusted: vec!["127.0.0.1".into()],
            forwarded_proto: false,
        },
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
    s.set_read_timeout(Some(Duration::from_secs(20)))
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

std::thread_local! {
    /// The client this test's requests come from (see [`next_client`]).
    static CLIENT: std::cell::Cell<u32> = const { std::cell::Cell::new(1) };
}

/// The address requests name as their client now.
fn client() -> String {
    let n = CLIENT.with(std::cell::Cell::get);
    format!("10.77.{}.{}", (n >> 8) & 0xff, n & 0xff)
}

/// Requests from here on come from another address.
fn next_client() {
    CLIENT.with(|c| c.set(c.get() + 1));
}

fn get(addr: SocketAddr, target: &str, cookies: &[&str]) -> Got {
    send(
        addr,
        &format!(
            "GET {target} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {}\r\nCookie: {}\r\nConnection: close\r\n\r\n",
            client(),
            cookies.join("; ")
        ),
    )
}

fn post(addr: SocketAddr, target: &str, cookies: &[&str], body: &str) -> Got {
    send(
        addr,
        &format!(
            "POST {target} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {}\r\nCookie: {}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            client(),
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

/// Signs in as `email` with `password`, the browser sending `extra`.
fn sign_in(addr: SocketAddr, email: &str, password: &str, extra: &[&str]) -> Got {
    let first = get(addr, "/sign-in", extra);
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let mut cookies = vec![pre.as_str()];
    cookies.extend_from_slice(extra);
    let page = get(addr, "/sign-in", &cookies);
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

/// The mails sent so far, waiting up to five seconds for `count`.
fn mails(outbox: &Path, count: usize) -> usize {
    let t = Instant::now();
    loop {
        let n = std::fs::read_dir(outbox)
            .expect("outbox")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("m-"))
            .count();
        if n >= count || t.elapsed() > Duration::from_secs(5) {
            return n;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Asks for a reset link for `email`, the browser sending `extra`.
fn ask(addr: SocketAddr, email: &str, extra: &[&str]) -> Got {
    next_client();
    let first = get(addr, "/sign-in", extra);
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let mut cookies = vec![pre.as_str()];
    cookies.extend_from_slice(extra);
    let page = get(addr, "/forgot", &cookies);
    let asked = post(
        addr,
        "/forgot",
        &cookies,
        &format!(
            "email={}&csrf_token={}",
            encode(email),
            encode(&page.csrf())
        ),
    );
    assert_eq!(
        asked.status, 303,
        "every request gets the same answer: {asked:?}"
    );
    asked
}

fn browser(addr: SocketAddr, email: &str) -> String {
    let got = sign_in(addr, email, PASSWORD, &[]);
    assert!(
        got.status == 303 && got.cookie(SESSION).is_some(),
        "{got:?}"
    );
    got.cookie(SEEN).expect("has signed in here")
}

#[test]
fn three_mails_an_email_and_a_known_browser_has_its_own() {
    let data = data_dir("per-email");
    let (conf, outbox, _) = config(&data.0, "");
    let (door, addr, _) = open(&conf);
    let seen = browser(addr, EMAIL);
    for n in 1..=3 {
        ask(addr, EMAIL, &[]);
        assert_eq!(mails(&outbox, n), n);
    }
    ask(addr, EMAIL, &[]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(mails(&outbox, 4), 3, "the fourth sends nothing");
    // The page a request goes to, with the browser's pre-session cookie
    // (without one, any form page first sets it and comes back).
    let pre = get(addr, "/sign-in", &[])
        .cookie("__Host-nexpre")
        .expect("pre-session cookie");
    let page = get(addr, "/forgot?sent=1", &[pre.as_str()]);
    assert!(
        page.body
            .contains("A link from an earlier mail sent in the last hour works too.")
            && page.body.contains("check your spam folder"),
        "{}",
        page.body
    );
    ask(addr, EMAIL, &[&seen]);
    assert_eq!(mails(&outbox, 4), 4, "the browser that signed in before");
    ask(addr, OTHER, &[]);
    assert_eq!(mails(&outbox, 5), 5, "another email");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_mail_sendmail_refused_gives_its_place_back() {
    let data = data_dir("refused");
    let (conf, outbox, fail) = config(&data.0, "");
    let (door, addr, _) = open(&conf);
    std::fs::write(&fail, "").expect("fail");
    for _ in 0..3 {
        ask(addr, EMAIL, &[]);
    }
    std::thread::sleep(Duration::from_millis(500));
    std::fs::remove_file(&fail).expect("unfail");
    assert_eq!(mails(&outbox, 0), 0);
    for n in 1..=3 {
        ask(addr, EMAIL, &[]);
        assert_eq!(mails(&outbox, n), n, "the refused ones counted for nothing");
    }
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn an_emails_first_mail_passes_the_budget_up_to_the_ceiling() {
    let data = data_dir("budget");
    let (conf, outbox, _) = config(
        &data.0,
        "per_hour = 10\nreset_per_hour = 2\nreset_most_per_hour = 3\nreset_known_per_hour = 1\n",
    );
    let (door, addr, auth) = open(&conf);
    for email in ["c@example.com", "d@example.com"] {
        auth.ensure_account(email, PASSWORD, &[MEMBER_ROLE])
            .expect("account");
    }
    let seen = browser(addr, OTHER);
    ask(addr, EMAIL, &[]);
    ask(addr, EMAIL, &[]);
    assert_eq!(mails(&outbox, 2), 2);
    // The budget is used: a third to the same email waits, and that
    // email has two links from this hour.
    ask(addr, EMAIL, &[]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(mails(&outbox, 3), 2);
    // Another email's first mail goes past the budget, up to the ceiling.
    ask(addr, "c@example.com", &[]);
    assert_eq!(mails(&outbox, 3), 3);
    ask(addr, "d@example.com", &[]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(mails(&outbox, 4), 3, "at the ceiling: no mail");
    ask(addr, OTHER, &[&seen]);
    assert_eq!(
        mails(&outbox, 4),
        4,
        "other browsers never use known browsers' part"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_known_browser_past_its_part_is_counted_with_the_rest() {
    let data = data_dir("known-full");
    let (conf, outbox, _) = config(
        &data.0,
        "reset_per_hour = 1\nreset_most_per_hour = 3\nreset_known_per_hour = 1\n",
    );
    let (door, addr, auth) = open(&conf);
    for email in ["c@example.com", "d@example.com"] {
        auth.ensure_account(email, PASSWORD, &[MEMBER_ROLE])
            .expect("account");
    }
    let seen_other = browser(addr, OTHER);
    let seen = browser(addr, EMAIL);
    ask(addr, OTHER, &[&seen_other]);
    assert_eq!(mails(&outbox, 1), 1, "known browsers' part, now full");
    // The owner's usual browser still gets a mail, counted with the rest
    // as the email's first.
    ask(addr, EMAIL, &[&seen]);
    assert_eq!(mails(&outbox, 2), 2, "counted with other browsers");
    ask(addr, "c@example.com", &[]);
    ask(addr, "d@example.com", &[]);
    assert_eq!(mails(&outbox, 4), 4);
    // Both parts full: held, with the same page.
    ask(addr, EMAIL, &[&seen]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(mails(&outbox, 5), 4, "no mail past both");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn reset_budgets_must_leave_room_for_other_mail() {
    let data = data_dir("shares");
    let (conf, _, _) = config(
        &data.0,
        "per_hour = 100\nreset_per_hour = 55\nreset_known_per_hour = 10\n",
    );
    let Err(err) = wasp::wire(&conf) else {
        panic!("refused");
    };
    assert!(
        err.contains("so sign-ups and other mail have room"),
        "{err}"
    );
    let (conf, _, _) = config(
        &data.0,
        "per_hour = 100\nreset_per_hour = 10\nreset_most_per_hour = 55\nreset_known_per_hour = 10\n",
    );
    let Err(err) = wasp::wire(&conf) else {
        panic!("refused");
    };
    assert!(err.contains("mail.reset_most_per_hour (55)"), "{err}");
    let (conf, _, _) = config(&data.0, "reset_per_hour = 10\nreset_most_per_hour = 5\n");
    let Err(err) = wasp::wire(&conf) else {
        panic!("refused");
    };
    assert!(
        err.contains("mail.reset_most_per_hour is mail.reset_per_hour (10)"),
        "{err}"
    );
}
