//! Wrong passwords are counted in front of nex-db's lockout: a browser that
//! has signed in to an account before keeps its own count, and the two
//! counts together stay one short of `auth.lockout.attempts`, so wrong
//! passwords from other browsers never lock the account. Its own test
//! binary.

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::nex::{MEMBER_ROLE, NexAuth, PasswordStep};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const EMAIL: &str = "ann@example.com";
const OTHER: &str = "bob@example.com";
const PASSWORD: &str = "correct horse battery staple";
const SEEN: &str = "__Host-nexseen";
const SESSION: &str = "__Host-nex";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-gate-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

/// The default lockout (10 wrong passwords in 15 minutes), and room enough
/// in every other limit that only the counts of wrong passwords matter.
fn config(data: &Path) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[auth.lockout]\naddress_attempts = 100000\naccount_sign_ins = 100000\npassword_changes = 1000\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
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
        exempt: vec![std::net::IpAddr::from([127, 0, 0, 1])],
        ..Settings::default()
    };
    let door = Door::open(wiring.core, &settings, UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr, auth)
}

/// Whether nex-db itself still lets `email` sign in with `password`: asked
/// through counts of its own, which a right password never fills.
fn nex_db_lets_in(auth: &NexAuth, email: &str, password: &str) -> bool {
    !matches!(
        auth.check_password(email, password).expect("check"),
        PasswordStep::Refused
    )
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

    fn signed_in(&self) -> bool {
        self.status == 303 && self.cookie(SESSION).is_some()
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

/// The page's own form token taken out, and the email it shows back.
fn plain(body: &str, email: &str) -> String {
    let mut out = body.replace(email, "EMAIL");
    while let Some(at) = out.find("name=\"csrf_token\" value=\"") {
        let start = at + 25;
        let end = start + out[start..].find('"').expect("end");
        out.replace_range(at..end, "TOKEN");
    }
    out
}

/// The browser that signed in: its session cookie and its "has signed in
/// here" cookie.
fn browser(addr: SocketAddr, email: &str, password: &str) -> (String, String) {
    let got = sign_in(addr, email, password, &[]);
    assert!(got.signed_in(), "{got:?}");
    (
        got.cookie(SESSION).expect("session"),
        got.cookie(SEEN).expect("has signed in here"),
    )
}

#[test]
fn a_known_browser_keeps_its_own_count() {
    let data = data_dir("strangers");
    let (door, addr, auth) = open(&config(&data.0));
    let (_, seen) = browser(addr, EMAIL, PASSWORD);

    for n in 0..50 {
        let got = sign_in(addr, EMAIL, &format!("not it {n}"), &[]);
        assert_eq!(got.status, 401, "{got:?}");
    }
    assert!(
        nex_db_lets_in(&auth, EMAIL, PASSWORD),
        "nex-db's own count was never reached"
    );
    // Past their count, the right password from another browser is
    // answered as a wrong one.
    assert_eq!(sign_in(addr, EMAIL, PASSWORD, &[]).status, 401);
    // The owner's browser has its own count.
    let back = sign_in(addr, EMAIL, PASSWORD, &[&seen]);
    assert!(back.signed_in(), "{back:?}");
    // Another account is untouched.
    assert!(sign_in(addr, OTHER, PASSWORD, &[]).signed_in());
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_session_without_an_entry_gets_one_from_its_account_page() {
    let data = data_dir("catch-up");
    let (door, addr, _auth) = open(&config(&data.0));
    // A session from before entries were written: its browser has none.
    let (session, _) = browser(addr, EMAIL, PASSWORD);
    for page in ["/account", "/account/security"] {
        let got = get(addr, page, &[&session]);
        assert_eq!(got.status, 200, "{page}: {got:?}");
        assert!(got.cookie(SEEN).is_some(), "{page}");
        assert!(
            got.fields
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("cache-control") && v == "no-store"),
            "{page}: never cached"
        );
    }
    let seen = get(addr, "/account", &[&session])
        .cookie(SEEN)
        .expect("entry");
    // With a valid entry, none is written again.
    assert!(
        get(addr, "/account", &[&session, &seen])
            .cookie(SEEN)
            .is_none()
    );
    // It counts like one from a sign-in.
    for n in 0..20 {
        assert_eq!(
            sign_in(addr, EMAIL, &format!("not it {n}"), &[]).status,
            401
        );
    }
    assert!(sign_in(addr, EMAIL, PASSWORD, &[&seen]).signed_in());
    // No session, no entry.
    assert!(get(addr, "/account", &[]).cookie(SEEN).is_none());
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn past_the_count_every_answer_is_a_wrong_passwords_answer() {
    let data = data_dir("alike");
    let (door, addr, _) = open(&config(&data.0));
    let nobody = "nobody@example.com";
    for _ in 0..5 {
        assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
        assert_eq!(sign_in(addr, nobody, "not it", &[]).status, 401);
    }
    let timed = |email: &str, password: &str| {
        let t = Instant::now();
        let got = sign_in(addr, email, password, &[]);
        (got, t.elapsed())
    };
    // Under the count: OTHER's first wrong passwords.
    let (under, _) = timed(OTHER, "not it");
    let mut under_times = Vec::new();
    for _ in 0..3 {
        under_times.push(timed(OTHER, "not it").1);
    }
    let words = plain(&under.body, OTHER);
    assert!(
        words.contains("After several wrong tries, wait 16 minutes"),
        "every refusal says it: {}",
        under.body
    );
    let mut past_times = Vec::new();
    for (email, password) in [(EMAIL, PASSWORD), (EMAIL, "not it"), (nobody, "not it")] {
        let (got, took) = timed(email, password);
        assert_eq!(got.status, under.status, "{email}: {got:?}");
        assert_eq!(plain(&got.body, email), words, "{email}: the same page");
        assert_eq!(got.cookie(SESSION), None);
        let names = |g: &Got| {
            let mut n: Vec<String> = g
                .fields
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("date"))
                .map(|(k, v)| {
                    if k.eq_ignore_ascii_case("set-cookie") {
                        v.split('=').next().unwrap_or_default().to_owned()
                    } else {
                        k.to_ascii_lowercase()
                    }
                })
                .collect();
            n.sort();
            n
        };
        assert_eq!(names(&got), names(&under), "{email}: the same fields");
        past_times.push(took);
    }
    under_times.sort();
    past_times.sort();
    // The same work: a hash either way. Loose, as timings on a busy machine
    // are.
    assert!(
        past_times[1] * 3 >= under_times[1],
        "past the count {past_times:?}, under it {under_times:?}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn spellings_of_an_email_share_one_count() {
    let data = data_dir("spellings");
    let (door, addr, auth) = open(&config(&data.0));
    for spelling in [
        " Ann@Example.com",
        "ANN@EXAMPLE.COM ",
        "ann@example.COM",
        "Ann@example.com",
        " ann@example.com ",
    ] {
        assert_eq!(sign_in(addr, spelling, "not it", &[]).status, 401);
    }
    assert_eq!(
        sign_in(addr, EMAIL, PASSWORD, &[]).status,
        401,
        "the five were one count"
    );
    assert!(nex_db_lets_in(&auth, EMAIL, PASSWORD));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_password_change_keeps_its_own_browser_and_voids_the_others() {
    let data = data_dir("change");
    let (door, addr, auth) = open(&config(&data.0));
    let (_, old_seen) = browser(addr, EMAIL, PASSWORD);
    let (session, _) = browser(addr, EMAIL, PASSWORD);
    let page = get(addr, "/account/security", &[&session]);
    let new = "a whole new long password";
    let changed = post(
        addr,
        "/account/password",
        &[&session],
        &format!(
            "current={}&new={}&again={}&csrf_token={}",
            encode(PASSWORD),
            encode(new),
            encode(new),
            encode(&page.csrf())
        ),
    );
    assert_eq!(changed.status, 200, "{changed:?}");
    let fresh = changed.cookie(SEEN).expect("a fresh entry at once");
    for _ in 0..5 {
        assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
    }
    assert_eq!(
        sign_in(addr, EMAIL, new, &[&old_seen]).status,
        401,
        "an entry from before the change counts as another browser"
    );
    assert!(sign_in(addr, EMAIL, new, &[&fresh]).signed_in());
    assert!(nex_db_lets_in(&auth, EMAIL, new));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn signing_out_everywhere_keeps_its_own_browser() {
    let data = data_dir("everywhere");
    let (door, addr, _) = open(&config(&data.0));
    let (session, before) = browser(addr, EMAIL, PASSWORD);
    for _ in 0..5 {
        assert_eq!(sign_in(addr, EMAIL, "not it", &[]).status, 401);
    }
    let page = get(addr, "/account/security", &[&session]);
    let out = post(
        addr,
        "/account/sign-out-everywhere",
        &[&session],
        &format!("csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(out.status, 303, "{out:?}");
    let fresh = out.cookie(SEEN).expect("a fresh entry");
    assert_eq!(
        sign_in(addr, EMAIL, PASSWORD, &[&before]).status,
        401,
        "the entry from before counts as another browser"
    );
    assert!(sign_in(addr, EMAIL, PASSWORD, &[&fresh]).signed_in());
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn signed_in_pages_take_the_known_count() {
    let data = data_dir("forms");
    let (door, addr, auth) = open(&config(&data.0));
    let (session, _) = browser(addr, EMAIL, PASSWORD);
    for n in 0..8 {
        let page = get(addr, "/account/security", &[&session]);
        let tried = post(
            addr,
            "/account/password",
            &[&session],
            &format!(
                "current={}&new=a+new+long+password&again=a+new+long+password&csrf_token={}",
                encode(&format!("not it {n}")),
                encode(&page.csrf())
            ),
        );
        assert_eq!(tried.status, 422, "{tried:?}");
        assert!(tried.body.contains("The current password is not right."));
        assert!(
            tried
                .body
                .contains("After several wrong tries, wait 16 minutes")
        );
    }
    // Past the count, the right password gets the same answer and words.
    let page = get(addr, "/account/security", &[&session]);
    let right = post(
        addr,
        "/account/password",
        &[&session],
        &format!(
            "current={}&new=a+new+long+password&again=a+new+long+password&csrf_token={}",
            encode(PASSWORD),
            encode(&page.csrf())
        ),
    );
    assert_eq!(right.status, 422, "{right:?}");
    assert!(
        right
            .body
            .contains("After several wrong tries, wait 16 minutes")
    );
    assert!(nex_db_lets_in(&auth, EMAIL, PASSWORD));
    // Another browser's count is apart.
    assert!(sign_in(addr, EMAIL, PASSWORD, &[]).signed_in());
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn fifty_at_once_from_both_kinds_of_browser_leave_nex_db_unlocked() {
    let data = data_dir("race");
    let (door, addr, auth) = open(&config(&data.0));
    let (_, seen) = browser(addr, EMAIL, PASSWORD);
    std::thread::scope(|s| {
        for n in 0..50 {
            let seen = seen.clone();
            s.spawn(move || {
                let extra: Vec<&str> = if n % 2 == 0 {
                    vec![seen.as_str()]
                } else {
                    vec![]
                };
                let got = sign_in(addr, EMAIL, &format!("not it {n}"), &extra);
                // 503: every hashing place was taken, and nothing checked.
                assert!(matches!(got.status, 401 | 503), "{got:?}");
            });
        }
    });
    assert!(nex_db_lets_in(&auth, EMAIL, PASSWORD));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn after_a_restart_both_counts_start_again_and_nex_db_stays_unlocked() {
    let data = data_dir("restart");
    let conf = config(&data.0);
    let (door, addr, _) = open(&conf);
    let (_, seen) = browser(addr, EMAIL, PASSWORD);
    for _ in 0..9 {
        let _ = sign_in(addr, EMAIL, "not it", &[]);
        let _ = sign_in(addr, EMAIL, "not it", &[&seen]);
    }
    let _ = door.close(Duration::from_secs(2));

    // nex-db's counts start again too: nine more within the same window
    // would lock the account if they didn't.
    let (door, addr, auth) = open(&conf);
    for _ in 0..9 {
        let _ = sign_in(addr, EMAIL, "not it", &[]);
        let _ = sign_in(addr, EMAIL, "not it", &[&seen]);
    }
    assert!(nex_db_lets_in(&auth, EMAIL, PASSWORD));
    let _ = door.close(Duration::from_secs(2));
}
