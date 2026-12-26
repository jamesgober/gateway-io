//! Accounts on the nex-db site: changing a password, signing out
//! everywhere, the session cap, the administrator's accounts page, and
//! two-step sign-in (with the `mfa` feature).

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::nex::{ADMIN_ROLE, EDITOR_ROLE, MEMBER_ROLE, NexAuth};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const MEMBER: &str = "ann@example.com";
const ADMIN: &str = "root@example.com";
const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-accounts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn config(data: &Path, extra: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n{extra}",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

/// Opens the site with a member and an administrator.
fn open(conf: &Config) -> (Door, SocketAddr) {
    let (door, addr, _) = open_with_auth(conf);
    (door, addr)
}

/// Opens the site, with a handle on its accounts.
fn open_with_auth(conf: &Config) -> (Door, SocketAddr, NexAuth) {
    let (door, addr, auth, _) = open_all(conf);
    (door, addr, auth)
}

#[cfg(unix)]
type Socket = Option<wasp::admin_socket::AdminSocket>;
#[cfg(not(unix))]
type Socket = ();

/// Opens the site, with a handle on its accounts and its admin socket (not
/// started).
fn open_all(conf: &Config) -> (Door, SocketAddr, NexAuth, Socket) {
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
    auth.ensure_account(MEMBER, PASSWORD, &[MEMBER_ROLE])
        .expect("member");
    auth.ensure_account(ADMIN, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE, ADMIN_ROLE])
        .expect("admin");
    #[cfg(unix)]
    let socket = wiring.admin_socket;
    #[cfg(not(unix))]
    let socket = ();
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        // These tests are about accounts, not the door's budgets: bursts of
        // sign-ins from one address are expected here.
        exempt: vec![std::net::IpAddr::from([127, 0, 0, 1])],
        // The upload paths, as `wasp` gives them to its gateway.
        large_bodies: wiring
            .large_bodies
            .iter()
            .map(|(path, max)| gateway_io::LargeBody {
                path: (*path).to_owned(),
                max: *max,
            })
            .collect(),
        ..Settings::default()
    };
    // `WASP_TEST_TRACE=<file>`: every finished request, as the server saw
    // it, appended to the file (for chasing a request that got no reply).
    let access = std::env::var_os("WASP_TEST_TRACE").map(|path| {
        let path = PathBuf::from(path);
        gateway_io::AccessLog::with_writer(move |e| {
            let line = format!(
                "{:?} server {} {} status={:?} end={} bytes={} server_time={:?} client={:?}\n",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default(),
                e.method,
                e.path,
                e.status,
                e.end,
                e.bytes_out,
                e.server_time,
                e.client
            );
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                let _ = f.write_all(line.as_bytes());
            }
        })
        .expect("trace log")
    });
    let door = Door::open_with(
        wiring.core,
        &settings,
        UrgentLine::detached(),
        web,
        gateway_io::Extras {
            access,
            ..gateway_io::Extras::default()
        },
    )
    .expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr, auth, socket)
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
        self.between("name=\"csrf_token\" value=\"", "\"")
            .expect("csrf field")
    }

    fn between(&self, start: &str, end: &str) -> Option<String> {
        let at = self.body.find(start)? + start.len();
        let rest = &self.body[at..];
        Some(rest[..rest.find(end)?].to_owned())
    }
}

fn send(addr: SocketAddr, request: impl AsRef<[u8]>) -> Got {
    let request = request.as_ref();
    let t = Instant::now();
    let mut s = TcpStream::connect(addr).expect("connect");
    let connected = t.elapsed();
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(request).expect("write");
    let written = t.elapsed();
    let mut buf = Vec::new();
    let read = s.read_to_end(&mut buf);
    if buf.is_empty() {
        // No reply: say what the client saw, for the server's trace.
        let text = String::from_utf8_lossy(request);
        let first = text.lines().next().unwrap_or("");
        let line = format!(
            "{:?} client NO REPLY to `{first}` from {:?}: connected after {connected:?}, written after {written:?}, read ended after {:?} with {read:?}\n",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
            s.local_addr().ok(),
            t.elapsed()
        );
        eprint!("{line}");
        if let Some(path) = std::env::var_os("WASP_TEST_TRACE")
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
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
    let c = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    send(
        addr,
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{c}Connection: close\r\n\r\n"),
    )
}

fn post(addr: SocketAddr, target: &str, cookies: &[&str], body: &str) -> Got {
    let c = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    send(
        addr,
        format!(
            "POST {target} HTTP/1.1\r\nHost: localhost\r\n{c}Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// A fresh visitor's pre-session cookie and the sign-in form's token.
fn form(addr: SocketAddr) -> (String, String) {
    let first = get(addr, "/sign-in", &[]);
    assert_eq!(first.status, 303, "{first:?}");
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, "/sign-in", &[&pre]);
    assert_eq!(page.status, 200, "{page:?}");
    (pre, page.csrf())
}

/// The first step: the answer and the visitor's pre-session cookie.
fn password_step(addr: SocketAddr, email: &str, password: &str, cookies: &[&str]) -> (Got, String) {
    let (pre, csrf) = form(addr);
    let mut all = vec![pre.as_str()];
    all.extend_from_slice(cookies);
    let got = post(
        addr,
        "/sign-in",
        &all,
        &format!(
            "email={}&password={}&csrf_token={}",
            encode(email),
            encode(password),
            encode(&csrf)
        ),
    );
    (got, pre)
}

fn sign_in(addr: SocketAddr, email: &str, password: &str) -> String {
    let (done, _) = password_step(addr, email, password, &[]);
    assert_eq!(done.status, 303, "{done:?}");
    done.cookie("__Host-nex").expect("session")
}

fn signed_in(addr: SocketAddr, session: &str) -> bool {
    get(addr, "/account", &[session]).status == 200
}

/// The security page's token for this session.
fn token(addr: SocketAddr, session: &str) -> String {
    let page = get(addr, "/account/security", &[session]);
    assert_eq!(page.status, 200, "{page:?}");
    page.csrf()
}

#[test]
fn a_password_change_checks_the_rules_and_ends_every_other_session() {
    let data = temp_dir("password");
    let conf = config(
        &data.0,
        "[auth.password]\nmin_length = 14\nrequire_digit = true\n",
    );
    let (door, addr) = open(&conf);
    let here = sign_in(addr, MEMBER, PASSWORD);
    let there = sign_in(addr, MEMBER, PASSWORD);

    let page = get(addr, "/account/security", &[&here]);
    assert_eq!(page.status, 200);
    assert_eq!(page.field("cache-control"), Some("no-store"));
    assert!(
        page.field("content-security-policy")
            .is_some_and(|c| c.contains("default-src 'none'"))
    );
    assert!(
        page.body.contains("At least 14 characters"),
        "{}",
        page.body
    );

    let change = |current: &str, new: &str, again: &str| {
        post(
            addr,
            "/account/password",
            &[&here],
            &format!(
                "current={}&new={}&again={}&csrf_token={}",
                encode(current),
                encode(new),
                encode(again),
                encode(&token(addr, &here))
            ),
        )
    };
    let wrong = change("not it", "a new password 1", "a new password 1");
    assert_eq!(wrong.status, 422);
    assert!(wrong.body.contains("current password is not right"));
    let differ = change(PASSWORD, "a new password 1", "a new password 2");
    assert_eq!(differ.status, 422);
    let short = change(PASSWORD, "short 1", "short 1");
    assert!(short.body.contains("at least 14"), "{}", short.body);
    let no_digit = change(PASSWORD, "no digits in here", "no digits in here");
    assert!(no_digit.body.contains("a digit"), "{}", no_digit.body);
    assert!(
        signed_in(addr, &here) && signed_in(addr, &there),
        "nothing changed yet"
    );

    let done = change(PASSWORD, "a new password 1", "a new password 1");
    assert_eq!(done.status, 200, "{done:?}");
    let fresh = done.cookie("__Host-nex").expect("a new session here");
    assert!(signed_in(addr, &fresh));
    assert!(!signed_in(addr, &here), "the old session here ended");
    assert!(!signed_in(addr, &there), "the session elsewhere ended");
    let (old, _) = password_step(addr, MEMBER, PASSWORD, &[]);
    assert_eq!(old.status, 401, "the old password is refused");
    sign_in(addr, MEMBER, "a new password 1");
    drop(door);
}

#[test]
fn sign_out_everywhere_and_the_session_cap() {
    let data = temp_dir("sessions");
    let conf = config(&data.0, "[auth.session]\nmax_concurrent = 2\n");
    let (door, addr) = open(&conf);
    let first = sign_in(addr, MEMBER, PASSWORD);
    let second = sign_in(addr, MEMBER, PASSWORD);
    assert!(signed_in(addr, &first));
    let third = sign_in(addr, MEMBER, PASSWORD);
    assert!(!signed_in(addr, &first), "past the cap the oldest ends");
    assert!(signed_in(addr, &second) && signed_in(addr, &third));

    let out = post(
        addr,
        "/account/sign-out-everywhere",
        &[&third],
        &format!("csrf_token={}", encode(&token(addr, &third))),
    );
    assert_eq!(out.status, 303, "{out:?}");
    assert!(!signed_in(addr, &second) && !signed_in(addr, &third));
    drop(door);
}

#[test]
fn sign_ins_of_one_account_at_once_keep_the_cap_and_never_read_as_a_wrong_password() {
    let data = temp_dir("session-cap-race");
    let conf = config(&data.0, "[auth.session]\nmax_concurrent = 2\n");
    let (door, addr, auth) = open_with_auth(&conf);
    // The site's own sign-in settings, the cap among them.
    let policy = wasp::policy::Policy::from_config(&conf, true).expect("policy");
    let auth = auth.with_policy(wasp::policy::PolicyCell::new(policy));
    let user = match auth.check_password(MEMBER, PASSWORD).expect("check") {
        wasp::nex::PasswordStep::Done(user) => user,
        other => panic!("{other:?}"),
    };
    // Eight sessions for one account at the same moment: they meet in the
    // commit, and each either gets its session or is told to try again.
    let gate = Arc::new(std::sync::Barrier::new(8));
    let all: Vec<_> = (0..8)
        .map(|_| {
            let (auth, gate) = (auth.clone(), gate.clone());
            std::thread::spawn(move || {
                gate.wait();
                auth.open_session(user, &wasp::nex::SignInFrom::default())
            })
        })
        .collect();
    let mut sessions = Vec::new();
    for t in all {
        match t.join().expect("thread") {
            Ok(set) => sessions.push(set.split(';').next().expect("cookie").to_owned()),
            Err(e) => assert_eq!(
                e.kind(),
                wasp::content::StoreErrorKind::Unavailable,
                "a meeting is never anything but try again: {e}"
            ),
        }
    }
    assert!(!sessions.is_empty(), "none got a session");
    let live = sessions.iter().filter(|s| signed_in(addr, s)).count();
    assert!(
        (1..=2).contains(&live),
        "{live} of {} sessions live, past the cap of 2",
        sessions.len()
    );
    drop(door);
}

/// A password change from `session`, with the page's token `csrf`.
fn change_password(addr: SocketAddr, session: &str, csrf: &str, current: &str, new: &str) -> Got {
    post(
        addr,
        "/account/password",
        &[session],
        &format!(
            "current={}&new={}&again={}&csrf_token={}",
            encode(current),
            encode(new),
            encode(new),
            encode(csrf)
        ),
    )
}

#[test]
fn the_security_page_loads_twenty_times_a_minute_and_changes_are_not_loads() {
    let data = temp_dir("many-loads");
    let conf = config(
        &data.0,
        "[auth.lockout]\naddress_attempts = 1000\n[auth.session]\nmax_concurrent = 0\n",
    );
    let (door, addr, auth) = open_with_auth(&conf);
    let policy = wasp::policy::Policy::from_config(&conf, true).expect("policy");
    let auth = auth.with_policy(wasp::policy::PolicyCell::new(policy));
    let user = match auth.check_password(MEMBER, PASSWORD).expect("check") {
        wasp::nex::PasswordStep::Done(user) => user,
        other => panic!("{other:?}"),
    };
    for _ in 0..100 {
        auth.open_session(user, &wasp::nex::SignInFrom::default())
            .expect("session");
    }
    let session = sign_in(addr, MEMBER, PASSWORD);

    // A load shows the newest 100 sessions, and says how many more.
    let page = get(addr, "/account/security", &[&session]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(page.body.contains("And 1 more."), "{}", page.body);
    let csrf = page.csrf();
    // Twenty loads a minute; past them, 429 and no lists.
    let mut refused = 0;
    for n in 2..=25 {
        let page = get(addr, "/account/security", &[&session]);
        if n <= 20 {
            assert_eq!(page.status, 200, "load {n}: {page:?}");
        } else {
            assert_eq!(page.status, 429, "load {n}: {page:?}");
            assert!(page.field("retry-after").is_some(), "{page:?}");
            assert!(
                page.body
                    .contains("This page was loaded many times in the last minute"),
                "{}",
                page.body
            );
            assert!(!page.body.contains("name=\"session\""), "{}", page.body);
            refused += 1;
        }
    }
    assert_eq!(refused, 5);

    // Password changes, resets and signing out everywhere are not loads,
    // here or for another account.
    let changed = change_password(addr, &session, &csrf, PASSWORD, "a new long password");
    assert_eq!(changed.status, 200, "{changed:?}");
    assert!(
        changed.body.contains("Your password is changed."),
        "{}",
        changed.body
    );
    let fresh = changed.cookie("__Host-nex").expect("a new session");
    assert!(signed_in(addr, &fresh));
    auth.reset_password(MEMBER, "a reset long password")
        .expect("store")
        .expect("reset");
    assert!(!signed_in(addr, &fresh), "the reset ends every session");
    let again = sign_in(addr, MEMBER, "a reset long password");
    let page = get(addr, "/account/security", &[&again]);
    assert_eq!(page.status, 429, "still past the loads this minute");
    let out = post(
        addr,
        "/account/sign-out-everywhere",
        &[&again],
        &format!("csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(out.status, 303, "{out:?}");
    assert!(!signed_in(addr, &again));

    let admin = sign_in(addr, ADMIN, PASSWORD);
    let csrf = token(addr, &admin);
    let changed = change_password(addr, &admin, &csrf, PASSWORD, "the admin's new password");
    assert_eq!(changed.status, 200, "{changed:?}");
    auth.reset_password(ADMIN, "the admin's reset password")
        .expect("store")
        .expect("reset");
    let admin = sign_in(addr, ADMIN, "the admin's reset password");
    let out = post(
        addr,
        "/account/sign-out-everywhere",
        &[&admin],
        &format!("csrf_token={}", encode(&token(addr, &admin))),
    );
    assert_eq!(out.status, 303, "{out:?}");
    assert!(!signed_in(addr, &admin));
    drop(door);
}

/// The session ids a session's page offers to sign out (every one but its
/// own).
fn other_ids(addr: SocketAddr, session: &str) -> Vec<String> {
    let page = get(addr, "/account/security", &[session]);
    assert_eq!(page.status, 200, "{page:?}");
    assert_eq!(page.body.matches("(this one)").count(), 1, "{}", page.body);
    page.body
        .split("name=\"session\" value=\"")
        .skip(1)
        .filter_map(|s| s.get(..32))
        .map(str::to_owned)
        .collect()
}

#[test]
fn sessions_are_listed_and_signed_out_one_by_one() {
    let data = temp_dir("session-list");
    let conf = config(&data.0, "[auth.lockout]\naddress_attempts = 100\n");
    let (door, addr) = open(&conf);
    let a = sign_in(addr, MEMBER, PASSWORD);
    let b = sign_in(addr, MEMBER, PASSWORD);
    let c = sign_in(addr, MEMBER, PASSWORD);
    let page = get(addr, "/account/security", &[&a]);
    assert!(page.body.contains("<td>127.0.0.1</td>"), "{}", page.body);
    assert!(page.body.contains(" UTC</td>"), "{}", page.body);
    let others = other_ids(addr, &a);
    assert_eq!(others.len(), 2, "{others:?}");
    // b's own id is the one of a's others that b's page does not offer.
    let b_others = other_ids(addr, &b);
    let b_id = others
        .iter()
        .find(|id| !b_others.contains(id))
        .expect("b's id")
        .clone();
    let revoke = post(
        addr,
        "/account/sessions/revoke",
        &[&a],
        &format!("session={b_id}&csrf_token={}", encode(&token(addr, &a))),
    );
    assert_eq!(revoke.status, 200, "{revoke:?}");
    assert!(!signed_in(addr, &b), "b ended");
    assert!(signed_in(addr, &a) && signed_in(addr, &c), "only b");
    let again = post(
        addr,
        "/account/sessions/revoke",
        &[&a],
        &format!("session={b_id}&csrf_token={}", encode(&token(addr, &a))),
    );
    assert_eq!(again.status, 404, "already ended");

    let rest = post(
        addr,
        "/account/sessions/revoke-others",
        &[&a],
        &format!("csrf_token={}", encode(&token(addr, &a))),
    );
    assert_eq!(rest.status, 200);
    assert!(
        rest.body.contains("One other session is signed out."),
        "{}",
        rest.body
    );
    assert!(signed_in(addr, &a) && !signed_in(addr, &c));
    drop(door);
}

#[test]
fn sign_ins_at_the_same_moment_each_get_their_own_session_record() {
    let data = temp_dir("session-race");
    let conf = config(
        &data.0,
        "[auth.lockout]\naddress_attempts = 1000\nsecurity_loads = 1000\n",
    );
    let (door, addr) = open(&conf);
    let mut sessions = Vec::new();
    // Two at a time: as many passwords as are hashed at once.
    for _ in 0..4 {
        let gate = Arc::new(std::sync::Barrier::new(2));
        let both: Vec<_> = (0..2)
            .map(|_| {
                let gate = gate.clone();
                std::thread::spawn(move || {
                    let (pre, csrf) = form(addr);
                    gate.wait();
                    let done = post(
                        addr,
                        "/sign-in",
                        &[&pre],
                        &format!(
                            "email={}&password={}&csrf_token={}",
                            encode(MEMBER),
                            encode(PASSWORD),
                            encode(&csrf)
                        ),
                    );
                    assert_eq!(done.status, 303, "{done:?}");
                    done.cookie("__Host-nex").expect("session")
                })
            })
            .collect();
        for t in both {
            sessions.push(t.join().expect("sign-in"));
        }
    }
    // Every session sees itself once and the others as others.
    let all: Vec<Vec<String>> = sessions.iter().map(|s| other_ids(addr, s)).collect();
    let mut every: Vec<String> = all.iter().flatten().cloned().collect();
    every.sort();
    every.dedup();
    assert_eq!(every.len(), sessions.len(), "one id per session: {every:?}");
    let own: Vec<String> = all
        .iter()
        .map(|others| {
            let mine: Vec<&String> = every.iter().filter(|id| !others.contains(id)).collect();
            assert_eq!(mine.len(), 1, "{others:?}");
            mine[0].clone()
        })
        .collect();
    // Signing out one session's id from another ends that one only.
    for (k, id) in own.iter().enumerate().skip(1) {
        let by = &sessions[0];
        let r = post(
            addr,
            "/account/sessions/revoke",
            &[by],
            &format!("session={id}&csrf_token={}", encode(&token(addr, by))),
        );
        assert_eq!(r.status, 200, "{r:?}");
        assert!(!signed_in(addr, &sessions[k]), "session {k} ended");
        for (j, s) in sessions.iter().enumerate().skip(k + 1) {
            assert!(signed_in(addr, s), "session {j} still in after {k}");
        }
        assert!(signed_in(addr, by));
    }
    drop(door);
}

#[test]
fn an_administrator_disables_enables_and_removes_accounts() {
    let data = temp_dir("admin");
    let conf = config(&data.0, "");
    let (door, addr) = open(&conf);
    let member = sign_in(addr, MEMBER, PASSWORD);
    assert_eq!(
        get(addr, "/admin/accounts", &[&member]).status,
        403,
        "a member is not an administrator"
    );
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let list = get(addr, "/admin/accounts", &[&admin]);
    assert_eq!(list.status, 200, "{list:?}");
    assert!(list.body.contains(MEMBER) && list.body.contains(ADMIN));
    let id_of = |page: &Got, email: &str| {
        let row = &page.body[page.body.find(&format!("<td>{email}</td>")).expect("row")..];
        let at = row.find("name=\"account\" value=\"").map(|i| i + 22);
        at.map(|i| row[i..i + 32].to_owned())
    };
    assert_eq!(
        id_of(&list, ADMIN),
        None,
        "no buttons on the viewer's own row"
    );
    let member_id = id_of(&list, MEMBER).expect("member's buttons");
    let act = |path: &str, extra: &str| {
        let csrf = get(addr, "/admin/accounts", &[&admin]).csrf();
        post(
            addr,
            path,
            &[&admin],
            &format!("account={member_id}{extra}&csrf_token={}", encode(&csrf)),
        )
    };

    let not_disabled = act("/admin/accounts/enable", "");
    assert_eq!(
        not_disabled.status, 422,
        "only a disabled or locked account"
    );
    assert!(
        not_disabled
            .body
            .contains("Only a disabled, locked or waiting account")
    );
    assert_eq!(act("/admin/accounts/disable", "").status, 303);
    assert!(!signed_in(addr, &member), "a disable ends the sessions");
    let (refused, _) = password_step(addr, MEMBER, PASSWORD, &[]);
    assert_eq!(refused.status, 401, "a disabled account cannot sign in");
    assert!(
        get(addr, "/admin/accounts", &[&admin])
            .body
            .contains("disabled")
    );

    assert_eq!(act("/admin/accounts/enable", "").status, 303);
    sign_in(addr, MEMBER, PASSWORD);

    let unconfirmed = act("/admin/accounts/remove", "");
    assert_eq!(unconfirmed.status, 422, "a removal is confirmed");
    assert_eq!(act("/admin/accounts/remove", "&confirm=on").status, 303);
    let (gone, _) = password_step(addr, MEMBER, PASSWORD, &[]);
    assert_eq!(gone.status, 401);
    assert!(
        !get(addr, "/admin/accounts", &[&admin])
            .body
            .contains(MEMBER)
    );
    drop(door);
}

#[test]
fn the_account_list_is_searched_and_shown_a_page_at_a_time() {
    let data = temp_dir("admin-pages");
    let conf = config(&data.0, "");
    let (door, addr, auth) = open_with_auth(&conf);
    for i in 0..52 {
        auth.ensure_account(
            &format!("pager{i:02}@example.com"),
            PASSWORD,
            &[MEMBER_ROLE],
        )
        .expect("account");
    }
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let rows = |page: &Got| page.body.matches("<tr><td>").count();
    let link = |page: &Got, rel: &str| {
        let at = page.body.find(&format!("\" rel=\"{rel}\""))?;
        let from = page.body[..at].rfind("href=\"")? + 6;
        Some(page.body[from..at].replace("&amp;", "&"))
    };

    // 54 in all: 50 on the first page, 4 on the second.
    let first = get(addr, "/admin/accounts", &[&admin]);
    assert_eq!(first.status, 200, "{first:?}");
    assert!(
        first.body.contains("54 accounts. Page 1 of 2."),
        "{}",
        first.body
    );
    assert_eq!(rows(&first), 50);
    assert_eq!(link(&first, "prev"), None);
    let next = link(&first, "next").expect("a next page");
    let path = &next[next.find("/admin/accounts").expect("path")..];
    let second = get(addr, path, &[&admin]);
    assert_eq!(rows(&second), 4, "{}", second.body);
    assert!(second.body.contains("Page 2 of 2."));
    assert!(link(&second, "prev").is_some() && link(&second, "next").is_none());
    // A page past the end shows the last one.
    assert_eq!(rows(&get(addr, "/admin/accounts?page=99", &[&admin])), 4);

    // The search: part of the email, any case; with the level too.
    let found = get(addr, "/admin/accounts?q=PAGER0", &[&admin]);
    assert!(found.body.contains("10 accounts match."), "{}", found.body);
    assert_eq!(rows(&found), 10);
    assert!(
        found.body.contains("value=\"PAGER0\""),
        "the words stay in the box"
    );
    let one = get(addr, "/admin/accounts?q=pager51%40", &[&admin]);
    assert!(one.body.contains("1 account matches."), "{}", one.body);
    let none = get(addr, "/admin/accounts?q=pager&level=admin", &[&admin]);
    assert!(none.body.contains("0 accounts match.") && none.body.contains("No accounts."));
    assert!(!none.body.contains("rel=\"next\""));
    drop(door);
}

#[test]
fn an_administrator_adds_accounts_and_sets_levels_names_and_emails() {
    let data = temp_dir("admin-manage");
    let conf = config(&data.0, "");
    let (door, addr) = open(&conf);
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let send_form = |path: &str, body: &str| {
        let csrf = get(addr, "/admin/accounts", &[&admin]).csrf();
        post(
            addr,
            path,
            &[&admin],
            &format!("{body}&csrf_token={}", encode(&csrf)),
        )
    };
    let id_of = |email: &str| {
        let page = get(addr, "/admin/accounts", &[&admin]);
        let row = &page.body[page.body.find(&format!("<td>{email}</td>")).expect("row")..];
        let at = row.find("name=\"account\" value=\"").map(|i| i + 22);
        at.map(|i| row[i..i + 32].to_owned())
    };

    // Added with a password and a level.
    let made = send_form(
        "/admin/accounts/add",
        &format!(
            "email=Cat%40Example.com&name=Cat&level=editor&password={}",
            encode(PASSWORD)
        ),
    );
    assert_eq!(made.status, 200, "{made:?}");
    assert!(made.body.contains("The account is made."), "{}", made.body);
    let list = get(addr, "/admin/accounts", &[&admin]);
    assert!(
        list.body
            .contains("<td>cat@example.com</td><td>Cat</td><td>editor</td>")
    );
    let cat = sign_in(addr, "cat@example.com", PASSWORD);
    assert!(signed_in(addr, &cat));

    // The list by level.
    let editors = get(addr, "/admin/accounts?level=editor", &[&admin]);
    assert!(
        editors.body.contains("cat@example.com")
            && !editors.body.contains(&format!("<td>{MEMBER}</td>"))
    );
    let members = get(addr, "/admin/accounts?level=member", &[&admin]);
    assert!(members.body.contains(MEMBER) && !members.body.contains("<td>cat@example.com</td>"));

    // Refused: a taken email, a weak password, no password without mail,
    // not a level.
    let taken = send_form(
        "/admin/accounts/add",
        &format!(
            "email={}&name=&level=member&password={}",
            encode(MEMBER),
            encode(PASSWORD)
        ),
    );
    assert_eq!(taken.status, 422);
    assert!(
        taken.body.contains("Another account has that email."),
        "{}",
        taken.body
    );
    let weak = send_form(
        "/admin/accounts/add",
        "email=dot%40example.com&name=&level=member&password=short",
    );
    assert_eq!(weak.status, 422);
    let no_mail = send_form(
        "/admin/accounts/add",
        "email=dot%40example.com&name=&level=member&password=",
    );
    assert_eq!(no_mail.status, 422);
    assert!(no_mail.body.contains("no mail"));
    let no_level = send_form(
        "/admin/accounts/add",
        &format!(
            "email=dot%40example.com&name=&level=owner&password={}",
            encode(PASSWORD)
        ),
    );
    assert_eq!(no_level.status, 422);

    // Level and name.
    let cat_id = id_of("cat@example.com").expect("cat's forms");
    let edited = send_form(
        "/admin/accounts/edit",
        &format!("account={cat_id}&name=Cathy&level=admin"),
    );
    assert_eq!(edited.status, 303, "{edited:?}");
    let list = get(addr, "/admin/accounts", &[&admin]);
    assert!(
        list.body
            .contains("<td>cat@example.com</td><td>Cathy</td><td>admin</td>"),
        "{}",
        list.body
    );
    let down = send_form(
        "/admin/accounts/edit",
        &format!("account={cat_id}&name=Cathy&level=member"),
    );
    assert_eq!(down.status, 303);
    assert!(
        get(addr, "/admin/accounts", &[&admin])
            .body
            .contains("<td>Cathy</td><td>member</td>")
    );

    // The email: another account's is refused; a free one signs in.
    let clash = send_form(
        "/admin/accounts/email",
        &format!("account={cat_id}&email={}", encode(MEMBER)),
    );
    assert_eq!(clash.status, 422);
    assert!(clash.body.contains("Another account has that email."));
    let moved = send_form(
        "/admin/accounts/email",
        &format!("account={cat_id}&email=kit%40example.com"),
    );
    assert_eq!(moved.status, 303);
    sign_in(addr, "kit@example.com", PASSWORD);
    let (old, _) = password_step(addr, "cat@example.com", PASSWORD, &[]);
    assert_eq!(old.status, 401, "the old email no longer signs in");

    // Never the viewer's own account.
    let own = get(addr, "/admin/accounts", &[&admin]);
    assert!(own.body.contains(&format!("<td>{ADMIN}</td>")));
    let admin_id = {
        let auth_page = get(addr, "/admin/accounts?level=admin", &[&admin]);
        assert_eq!(auth_page.status, 200);
        // The id is not on the page for the viewer's own row: forge one.
        format!("{:032x}", 1u128)
    };
    let forged = send_form(
        "/admin/accounts/edit",
        &format!("account={admin_id}&name=Root&level=member"),
    );
    assert!(forged.status == 404 || forged.status == 403, "{forged:?}");
    drop(door);
}

#[test]
fn floors_refuse_the_boot() {
    let data = temp_dir("floors");
    for (extra, says) in [
        (
            "[auth.lockout]\nattempts = 0\n",
            "never left without a lockout",
        ),
        ("[auth.password]\nmin_length = 6\n", "at least 8"),
        ("[auth.passwrd]\nmin_length = 16\n", "auth.passwrd"),
    ] {
        let e = wasp::wire(&config(&data.0, extra)).expect_err(extra);
        assert!(e.contains(says), "{extra}: {e}");
    }
}

#[test]
fn a_reload_swaps_the_settings_and_refuses_a_floor() {
    use gateway_io::Gateway;
    use wasp_core::CoreSubsystem;
    use wasp_core::suite::{Member, System};

    let data = temp_dir("reload");
    let file = data.0.join("wasp.conf");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let write = |extra: &str| {
        std::fs::write(
            &file,
            format!(
                "[log]
level = \"warn\"
stderr = false
file = false

[gateway]
listen = \"127.0.0.1:0\"
workers = 2
passports = 8

[site]
theme = \"{}\"
theme_poll = \"0s\"

[auth]
store = \"nex\"

[content]
store = \"nex\"

[nex]
path = \"{}\"

{extra}",
                slash(&theme),
                slash(&data.0.join("nex"))
            ),
        )
        .expect("config written");
    };
    write("");
    private(&file);
    let mut boot = System::builder("wasp-accounts-reload")
        .portable(data.0.join("root"))
        .config_file(&file)
        .process_wide(false)
        .crash_capture(false)
        .disable(Member::Signals)
        .boot()
        .expect("phase 0");
    let wiring = wasp::wire(&boot.foundation().config()).expect("wiring");
    NexAuth::new(wiring.nex.clone().expect("nex-db"))
        .ensure_account(MEMBER, PASSWORD, &[MEMBER_ROLE])
        .expect("member");
    boot.start(CoreSubsystem::new(wiring.core.clone()))
        .expect("core");
    boot.start(wiring.auth_policy.expect("auth policy"))
        .expect("auth policy");
    // Port 0: the system picks a free one, and the gateway says which.
    let gateway = Gateway::new(wiring.core).web("web", wiring.site);
    let bound = gateway.bound();
    boot.start(gateway).expect("gateway");
    let system = boot.ready().expect("ready");
    let addr: SocketAddr = bound.get().expect("the gateway says where it listens");
    let session = sign_in(addr, MEMBER, PASSWORD);
    let change = |session: &str, new: &str| {
        post(
            addr,
            "/account/password",
            &[session],
            &format!(
                "current={}&new={}&again={}&csrf_token={}",
                encode(PASSWORD),
                encode(new),
                encode(new),
                encode(&token(addr, session))
            ),
        )
    };

    write(
        "[auth.lockout]
attempts = 0
",
    );
    assert!(system.reload().is_err(), "a floor refuses the reload");
    write(
        "[auth.password]
min_length = 20
",
    );
    system.reload().expect("reload");
    let refused = change(&session, "sixteen chars ok");
    assert_eq!(refused.status, 422, "{refused:?}");
    assert!(refused.body.contains("at least 20"), "{}", refused.body);
    let _ = system.shutdown();
}

/// Makes `path` this account's own on Windows, where a configuration file
/// other accounts can change is refused and a temporary folder can let them
/// (one some machines share with another group). Unix files here are made
/// owner-writable already.
fn private(path: &Path) {
    #[cfg(windows)]
    {
        let me = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(domain), Ok(user)) => format!("{domain}\\{user}"),
            (_, Ok(user)) => user,
            _ => return,
        };
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{me}:F"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    let _ = path;
}

/// RFC 4648 base32 (no padding), as an authenticator app reads the key.
#[cfg(feature = "mfa")]
fn base32(text: &str) -> Vec<u8> {
    let mut bits = 0u64;
    let mut n = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => continue,
        };
        bits = (bits << 5) | u64::from(v);
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

#[cfg(feature = "mfa")]
fn code_for(secret: &[u8], skew: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let at = now.saturating_add_signed(skew * 30);
    format!("{:06}", crypt_io::otp::totp(secret, at, 6).expect("totp"))
}

/// Turns two-step sign-in on for the session's account: its key and its
/// recovery codes.
#[cfg(feature = "mfa")]
fn turn_on(addr: SocketAddr, session: &str) -> (Vec<u8>, Vec<String>) {
    let start = get(addr, "/account/two-factor", &[session]);
    assert_eq!(start.status, 200, "{start:?}");
    let key = base32(
        &start
            .between("<code class=\"secret\">", "</code>")
            .expect("the key"),
    );
    assert!(start.body.contains("otpauth://totp/"), "{}", start.body);
    assert!(
        start.body.contains("name=\"password\""),
        "the password is asked"
    );
    let enroll = |code: &str, password: &str, csrf: &str| {
        post(
            addr,
            "/account/two-factor",
            &[session],
            &format!(
                "code={code}&password={}&csrf_token={}",
                encode(password),
                encode(csrf)
            ),
        )
    };
    // A borrowed session cannot turn it on: the password is needed.
    let no_password = enroll(&code_for(&key, 0), "not it", &start.csrf());
    assert_eq!(no_password.status, 422);
    assert!(no_password.body.contains("password is not right"));
    let wrong = enroll("000000", PASSWORD, &no_password.csrf());
    assert_eq!(wrong.status, 422);
    let done = enroll(&code_for(&key, 0), PASSWORD, &wrong.csrf());
    assert_eq!(done.status, 200, "{done:?}");
    let codes: Vec<String> = done
        .body
        .split("<li><code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next())
        .map(str::to_owned)
        .collect();
    (key, codes)
}

#[cfg(feature = "mfa")]
#[test]
fn two_step_sign_in_with_a_code_a_recovery_code_and_a_remembered_device() {
    let data = temp_dir("mfa");
    let conf = config(
        &data.0,
        "[auth.mfa]\nenabled = true\nrecovery_codes = 4\nremember_device = \"30d\"\n[auth.lockout]\naddress_attempts = 100\n",
    );
    let (door, addr) = open(&conf);
    let session = sign_in(addr, MEMBER, PASSWORD);
    let (key, codes) = turn_on(addr, &session);
    assert_eq!(codes.len(), 4, "recovery_codes of them: {codes:?}");
    assert!(
        get(addr, "/account/security", &[&session])
            .body
            .contains("On: signing in asks for a code")
    );

    // The password alone now leads to the second step.
    let (first, pre) = password_step(addr, MEMBER, PASSWORD, &[]);
    assert_eq!(first.status, 303, "{first:?}");
    assert!(first.cookie("__Host-nex").is_none(), "no session yet");
    assert!(
        first
            .field("location")
            .is_some_and(|l| l.starts_with("/sign-in/code"))
    );
    let step = first
        .cookie("__Host-nexstep")
        .expect("the half-done sign-in");
    let page = get(addr, "/sign-in/code", &[&pre, &step]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(page.body.contains("30 days"), "remembering is offered");
    // Bound to this visitor: another pre-session cookie does not carry it.
    let (other_pre, _) = form(addr);
    assert_eq!(get(addr, "/sign-in/code", &[&other_pre, &step]).status, 303);

    let wrong = post(
        addr,
        "/sign-in/code",
        &[&pre, &step],
        &format!("code=000000&csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(wrong.status, 401);
    let done = post(
        addr,
        "/sign-in/code",
        &[&pre, &step],
        &format!(
            "code={}&remember=on&csrf_token={}",
            code_for(&key, 1),
            encode(&wrong.csrf())
        ),
    );
    assert_eq!(done.status, 303, "{done:?}");
    let signed = done.cookie("__Host-nex").expect("session");
    assert!(signed_in(addr, &signed));
    let device = done.cookie("__Host-nexdev").expect("remembered");
    // The same half-done sign-in cannot be finished a second time.
    let again = post(
        addr,
        "/sign-in/code",
        &[&pre, &step],
        &format!(
            "code={}&csrf_token={}",
            code_for(&key, 0),
            encode(&page.csrf())
        ),
    );
    assert_eq!(again.status, 303, "{again:?}");
    assert_eq!(again.field("location"), Some("/sign-in"));
    assert!(again.cookie("__Host-nex").is_none(), "no second session");

    // The remembered device skips the code.
    let (skip, _) = password_step(addr, MEMBER, PASSWORD, &[&device]);
    assert_eq!(skip.status, 303);
    assert!(skip.cookie("__Host-nex").is_some(), "{skip:?}");

    // A recovery code signs in once.
    let recover = |code: &str| {
        let (first, pre) = password_step(addr, MEMBER, PASSWORD, &[]);
        let step = first.cookie("__Host-nexstep").expect("step");
        let page = get(addr, "/sign-in/code", &[&pre, &step]);
        post(
            addr,
            "/sign-in/code",
            &[&pre, &step],
            &format!("code={}&csrf_token={}", encode(code), encode(&page.csrf())),
        )
    };
    let used = recover(&codes[0]);
    assert_eq!(used.status, 303, "{used:?}");
    assert_eq!(
        used.field("location"),
        Some("/account/security?used=recovery")
    );
    assert_eq!(recover(&codes[0]).status, 401, "used up");

    // Forgetting the devices brings the code back.
    let forget = post(
        addr,
        "/account/forget-devices",
        &[&signed],
        &format!("csrf_token={}", encode(&token(addr, &signed))),
    );
    assert_eq!(forget.status, 200);
    let (asked, _) = password_step(addr, MEMBER, PASSWORD, &[&device]);
    assert!(asked.cookie("__Host-nex").is_none(), "{asked:?}");

    // Off, with the password.
    let off = post(
        addr,
        "/account/two-factor/off",
        &[&signed],
        &format!(
            "password={}&csrf_token={}",
            encode(PASSWORD),
            encode(&token(addr, &signed))
        ),
    );
    assert_eq!(off.status, 200, "{off:?}");
    sign_in(addr, MEMBER, PASSWORD);
    drop(door);
}

#[cfg(feature = "mfa")]
#[test]
fn a_role_that_requires_two_step_sets_it_up_at_sign_in() {
    let data = temp_dir("required");
    let conf = config(
        &data.0,
        "[auth.mfa]\nenabled = true\n[auth.role.admin.mfa]\nmode = \"required\"\n",
    );
    let (door, addr) = open(&conf);
    // A member is not asked.
    sign_in(addr, MEMBER, PASSWORD);
    let (first, pre) = password_step(addr, ADMIN, PASSWORD, &[]);
    assert_eq!(first.status, 303);
    assert!(first.cookie("__Host-nex").is_none());
    assert!(
        first
            .field("location")
            .is_some_and(|l| l.starts_with("/sign-in/setup"))
    );
    let step = first.cookie("__Host-nexstep").expect("step");
    let page = get(addr, "/sign-in/setup", &[&pre, &step]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(page.body.contains("needs two-step sign-in"));
    let key = base32(
        &page
            .between("<code class=\"secret\">", "</code>")
            .expect("key"),
    );
    let done = post(
        addr,
        "/sign-in/setup",
        &[&pre, &step],
        &format!(
            "code={}&csrf_token={}",
            code_for(&key, 0),
            encode(&page.csrf())
        ),
    );
    assert_eq!(done.status, 200, "{done:?}");
    assert!(done.body.contains("<li><code>"), "the recovery codes");
    let session = done.cookie("__Host-nex").expect("signed in");
    assert!(signed_in(addr, &session));
    // Required: it cannot be turned off.
    let off = post(
        addr,
        "/account/two-factor/off",
        &[&session],
        &format!(
            "password={}&csrf_token={}",
            encode(PASSWORD),
            encode(&token(addr, &session))
        ),
    );
    assert_eq!(off.status, 403);
    drop(door);
}

#[cfg(feature = "mfa")]
#[test]
fn sign_out_everywhere_forgets_remembered_devices() {
    let data = temp_dir("everywhere-devices");
    let conf = config(
        &data.0,
        "[auth.mfa]\nenabled = true\n[auth.lockout]\naddress_attempts = 100\n",
    );
    let (door, addr) = open(&conf);
    let session = sign_in(addr, MEMBER, PASSWORD);
    let (key, _) = turn_on(addr, &session);
    let (first, pre) = password_step(addr, MEMBER, PASSWORD, &[]);
    let step = first.cookie("__Host-nexstep").expect("step");
    let page = get(addr, "/sign-in/code", &[&pre, &step]);
    let done = post(
        addr,
        "/sign-in/code",
        &[&pre, &step],
        &format!(
            "code={}&remember=on&csrf_token={}",
            code_for(&key, 1),
            encode(&page.csrf())
        ),
    );
    let signed = done.cookie("__Host-nex").expect("session");
    let device = done.cookie("__Host-nexdev").expect("remembered");
    let (skip, _) = password_step(addr, MEMBER, PASSWORD, &[&device]);
    assert!(skip.cookie("__Host-nex").is_some(), "remembered");

    let out = post(
        addr,
        "/account/sign-out-everywhere",
        &[&signed],
        &format!("csrf_token={}", encode(&token(addr, &signed))),
    );
    assert_eq!(out.status, 303);
    let (asked, _) = password_step(addr, MEMBER, PASSWORD, &[&device]);
    assert!(
        asked.cookie("__Host-nex").is_none(),
        "the code again: {asked:?}"
    );
    drop(door);
}

#[cfg(feature = "mfa")]
#[test]
fn the_setup_step_refuses_a_disabled_account_and_is_good_once() {
    let data = temp_dir("setup-once");
    let conf = config(
        &data.0,
        "[auth.mfa]\nenabled = true\n[auth.role.admin.mfa]\nmode = \"required\"\n[auth.lockout]\naddress_attempts = 100\n",
    );
    let (door, addr, auth) = open_with_auth(&conf);
    let admin = auth.known(ADMIN).expect("directory").expect("admin");
    let member = auth.known(MEMBER).expect("directory").expect("member");

    // Disabled between the two steps: the set-up is refused.
    let (first, pre) = password_step(addr, ADMIN, PASSWORD, &[]);
    let step = first.cookie("__Host-nexstep").expect("step");
    auth.disable(admin, member).expect("disable");
    let refused = get(addr, "/sign-in/setup", &[&pre, &step]);
    assert_eq!(refused.status, 303, "{refused:?}");
    assert_eq!(refused.field("location"), Some("/sign-in"));
    assert!(auth.enable(admin, member).expect("enable"));

    // Set up once; the same cookies cannot enroll another key afterwards.
    let (first, pre) = password_step(addr, ADMIN, PASSWORD, &[]);
    let step = first.cookie("__Host-nexstep").expect("step");
    let page = get(addr, "/sign-in/setup", &[&pre, &step]);
    assert_eq!(page.status, 200, "{page:?}");
    let key = base32(
        &page
            .between("<code class=\"secret\">", "</code>")
            .expect("key"),
    );
    let done = post(
        addr,
        "/sign-in/setup",
        &[&pre, &step],
        &format!(
            "code={}&csrf_token={}",
            code_for(&key, 0),
            encode(&page.csrf())
        ),
    );
    assert_eq!(done.status, 200, "{done:?}");
    assert!(done.cookie("__Host-nex").is_some());
    let replay = get(addr, "/sign-in/setup", &[&pre, &step]);
    assert_eq!(replay.status, 303, "two-step is on now: {replay:?}");
    let replay = post(
        addr,
        "/sign-in/setup",
        &[&pre, &step],
        &format!(
            "code={}&csrf_token={}",
            code_for(&key, 1),
            encode(&page.csrf())
        ),
    );
    assert_eq!(replay.status, 303, "{replay:?}");
    assert!(replay.cookie("__Host-nex").is_none(), "no second session");
    drop(door);
}

#[cfg(feature = "mfa")]
#[test]
fn a_reset_between_the_setup_page_and_its_code_keeps_two_step_off() {
    let data = temp_dir("setup-reset");
    let conf = config(
        &data.0,
        "[auth.mfa]\nenabled = true\n[auth.role.admin.mfa]\nmode = \"required\"\n[auth.lockout]\naddress_attempts = 100\n",
    );
    let (door, addr, auth) = open_with_auth(&conf);
    let admin = auth.known(ADMIN).expect("directory").expect("admin");
    let new = "a new password after the reset";

    // The old password, then the set-up page with its key.
    let (first, pre) = password_step(addr, ADMIN, PASSWORD, &[]);
    let step = first.cookie("__Host-nexstep").expect("step");
    let page = get(addr, "/sign-in/setup", &[&pre, &step]);
    assert_eq!(page.status, 200, "{page:?}");
    let key = base32(
        &page
            .between("<code class=\"secret\">", "</code>")
            .expect("key"),
    );

    // The owner resets the password, as the reset page does.
    auth.reset_password(ADMIN, new)
        .expect("reset")
        .expect("done");

    // The set-up finished with the old step: refused.
    let done = post(
        addr,
        "/sign-in/setup",
        &[&pre, &step],
        &format!(
            "code={}&csrf_token={}",
            code_for(&key, 0),
            encode(&page.csrf())
        ),
    );
    assert_eq!(done.status, 303, "{done:?}");
    assert_eq!(done.field("location"), Some("/sign-in"));
    assert!(done.cookie("__Host-nex").is_none(), "no session");
    assert!(!auth.totp_on(admin).expect("on"), "two-step still off");
    assert!(
        auth.sessions_of(admin, None).expect("sessions").is_empty(),
        "no session for the account"
    );

    // The old password no longer gets that far; the new one asks for the
    // set-up again.
    let (old, _) = password_step(addr, ADMIN, PASSWORD, &[]);
    assert!(old.cookie("__Host-nexstep").is_none(), "{old:?}");
    let (again, _) = password_step(addr, ADMIN, new, &[]);
    assert!(
        again
            .field("location")
            .is_some_and(|l| l.starts_with("/sign-in/setup")),
        "{again:?}"
    );
    drop(door);
}

/// Mail through a stand-in `sendmail` that keeps each message as a file.
#[cfg(unix)]
fn mail_config(data: &Path) -> (Config, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let outbox = data.join("outbox");
    std::fs::create_dir_all(&outbox).expect("outbox");
    let script = data.join("sendmail");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > \"{}/.m-$$\" && mv \"{}/.m-$$\" \"{}/m-$$-$(date +%s%N)\"\n",
            outbox.display(),
            outbox.display(),
            outbox.display()
        ),
    )
    .expect("script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let conf = config(
        data,
        &format!(
            "[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\n",
            script.display()
        ),
    );
    (conf, outbox)
}

/// The mails sent so far, waiting up to five seconds for `count`.
#[cfg(unix)]
fn mails(outbox: &Path, count: usize) -> Vec<String> {
    let t = Instant::now();
    loop {
        let mut names: Vec<PathBuf> = std::fs::read_dir(outbox)
            .expect("outbox")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("m-"))
            })
            .collect();
        if names.len() >= count || t.elapsed() > Duration::from_secs(5) {
            names.sort();
            return names
                .iter()
                .map(|p| std::fs::read_to_string(p).expect("mail"))
                .collect();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn link_in(mail: &str, path: &str) -> String {
    let start = format!("http://localhost{path}?t=");
    let at = mail.find(&start).expect("link") + start.len();
    mail[at..]
        .split_whitespace()
        .next()
        .expect("token")
        .to_owned()
}

#[cfg(unix)]
#[test]
fn an_account_changes_its_own_email_through_a_link_to_the_new_address() {
    let data = temp_dir("self-email");
    let (conf, outbox) = mail_config(&data.0);
    let (door, addr) = open(&conf);
    let ann = sign_in(addr, MEMBER, PASSWORD);
    let ask = |email: &str, password: &str| {
        let csrf = token(addr, &ann);
        post(
            addr,
            "/account/email",
            &[&ann],
            &format!(
                "email={}&password={}&csrf_token={}",
                encode(email),
                encode(password),
                encode(&csrf)
            ),
        )
    };
    let page = get(addr, "/account/security", &[&ann]);
    assert!(page.body.contains("Send the link"), "{}", page.body);

    // The password is needed.
    let wrong = ask("new@example.com", "not the password");
    assert_eq!(wrong.status, 422);
    assert!(wrong.body.contains("The password is not right."));

    // An email another account has: the same answer, and no mail.
    let taken = ask(ADMIN, PASSWORD);
    assert_eq!(taken.status, 200, "{taken:?}");
    assert!(taken.body.contains("A link to confirm is on its way"));

    // The link goes to the new address; nothing changes yet.
    let asked = ask("New@Example.com", PASSWORD);
    assert_eq!(asked.status, 200, "{asked:?}");
    assert!(asked.body.contains("on its way to new@example.com"));
    let sent = mails(&outbox, 1);
    assert_eq!(sent.len(), 1, "one mail, not one for the taken email");
    assert!(sent[0].contains("To: new@example.com\n"), "{}", sent[0]);
    let t = link_in(&sent[0], "/account/email/confirm");
    assert!(signed_in(addr, &sign_in(addr, MEMBER, PASSWORD)));

    // Another account's session can't use it.
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let other = get(addr, &format!("/account/email/confirm?t={t}"), &[&admin]);
    assert_eq!(other.status, 410, "{other:?}");

    // Opening it only asks; the button changes it.
    let shown = get(addr, &format!("/account/email/confirm?t={t}"), &[&ann]);
    assert_eq!(shown.status, 200, "{shown:?}");
    assert!(shown.body.contains("Use <strong>new@example.com</strong>"));
    let confirm = |session: &str| {
        let csrf = token(addr, session);
        post(
            addr,
            "/account/email/confirm",
            &[session],
            &format!("token={}&csrf_token={}", encode(&t), encode(&csrf)),
        )
    };
    let done = confirm(&ann);
    assert_eq!(done.status, 200, "{done:?}");
    assert!(done.body.contains("Your email is now new@example.com."));
    let sent = mails(&outbox, 2);
    assert_eq!(sent.len(), 2);
    assert!(
        sent.iter()
            .any(|m| m.contains(&format!("To: {MEMBER}\n")) && m.contains("new@example.com")),
        "the old address is told"
    );
    assert!(signed_in(addr, &sign_in(addr, "new@example.com", PASSWORD)));
    let (old, _) = password_step(addr, MEMBER, PASSWORD, &[]);
    assert!(
        old.cookie("__Host-nex").is_none(),
        "the old email no longer signs in"
    );

    // Used once: the same link is dead now.
    let again = confirm(&ann);
    assert_eq!(again.status, 410, "{again:?}");
    drop(door);
}

#[cfg(unix)]
#[test]
fn an_account_made_without_a_password_gets_a_set_password_link() {
    let data = temp_dir("invite");
    let (conf, outbox) = mail_config(&data.0);
    let (door, addr) = open(&conf);
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let csrf = get(addr, "/admin/accounts", &[&admin]).csrf();
    let made = post(
        addr,
        "/admin/accounts/add",
        &[&admin],
        &format!(
            "email=dot%40example.com&name=Dot&level=member&password=&csrf_token={}",
            encode(&csrf)
        ),
    );
    assert_eq!(made.status, 200, "{made:?}");
    let sent = mails(&outbox, 1);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("To: dot@example.com\n") && sent[0].contains("three days"));
    let t = link_in(&sent[0], "/reset");
    let first = get(addr, &format!("/reset?t={t}"), &[]);
    assert_eq!(first.status, 303, "{first:?}");
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, &format!("/reset?t={t}"), &[&pre]);
    assert_eq!(page.status, 200, "{page:?}");
    let set = post(
        addr,
        "/reset",
        &[&pre],
        &format!(
            "token={}&password={}&csrf_token={}",
            encode(&t),
            encode(PASSWORD),
            encode(&page.csrf())
        ),
    );
    assert_eq!(set.status, 303, "{set:?}");
    assert!(signed_in(addr, &sign_in(addr, "dot@example.com", PASSWORD)));
    drop(door);
}

const PROFILE: &str = "[account]\navatar = true\n\n\
    [account.fields.city]\ntype = \"text\"\nlabel = \"City\"\norder = 1\n\n\
    [account.fields.age]\ntype = \"number\"\nlabel = \"Age\"\norder = 2\n\n\
    [account.fields.phone]\ntype = \"text\"\nlabel = \"Phone\"\nvisible = \"me\"\nshow = []\norder = 3\n";

#[test]
fn an_account_edits_its_profile_and_others_see_only_what_is_shared() {
    let data = temp_dir("profile");
    let conf = config(&data.0, PROFILE);
    let (door, addr, auth) = open_with_auth(&conf);
    let ann = sign_in(addr, MEMBER, PASSWORD);
    let page = get(addr, "/account", &[&ann]);
    assert_eq!(page.status, 200, "{page:?}");
    for want in [
        "name=\"image\"",
        "name=\"f_city\"",
        "name=\"f_phone\"",
        "Members see this on your profile.",
        "Only you see this.",
    ] {
        assert!(page.body.contains(want), "{want}: {}", page.body);
    }
    let save = |body: &str| {
        let csrf = get(addr, "/account", &[&ann]).csrf();
        post(
            addr,
            "/account/profile",
            &[&ann],
            &format!("{body}&csrf_token={}", encode(&csrf)),
        )
    };

    // A refused value changes nothing and keeps what was typed.
    let bad = save("name=Ann&f_city=Paris&f_age=ten");
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(bad.body.contains("value=\"Paris\""), "{}", bad.body);
    let bad = save("name=Ann&f_age=ten");
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(bad.body.contains("Age must be a number"), "{}", bad.body);
    let bad = save("name=Ann&f_nope=1");
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(bad.body.contains("There is no field"), "{}", bad.body);
    let bad = save("name=x");
    assert_eq!(bad.status, 422, "{bad:?}");

    let good = save(
        "name=Ann+Lee&f_city=Paris&f_age=30&f_phone=555&f_avatar=https%3A%2F%2Fx.test%2Fa.png",
    );
    assert_eq!(good.status, 303, "{good:?}");
    assert_eq!(good.field("location"), Some("/account?saved=1"));
    let page = get(addr, "/account?saved=1", &[&ann]);
    assert!(
        page.body.contains("Your profile is saved."),
        "{}",
        page.body
    );
    assert!(page.body.contains("value=\"Ann Lee\""), "{}", page.body);
    assert!(page.body.contains("value=\"555\""), "{}", page.body);

    // The messenger's card: the phone only on Ann's own.
    let fields = wasp::profile::ProfileFields::from_config(&conf, "account").expect("fields");
    let auth = auth.with_profile(fields);
    let ann_id = auth.known(MEMBER).expect("store").expect("ann").0;
    let root_id = auth.known(ADMIN).expect("store").expect("root").0;
    let card = |viewer| {
        let (name, fields) =
            wasp::chat::Directory::profile_of(&auth, ann_id, viewer).expect("card");
        (
            name,
            fields
                .into_iter()
                .map(|[n, _, _, v]| format!("{n}={v}"))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        card(root_id),
        (
            "Ann Lee".to_owned(),
            vec!["city=Paris".to_owned(), "age=30".to_owned()]
        )
    );
    assert!(card(ann_id).1.contains(&"phone=555".to_owned()));

    // Clearing a field empties it; the card leaves it out.
    let cleared = save("name=Ann+Lee&f_city=");
    assert_eq!(cleared.status, 303, "{cleared:?}");
    assert_eq!(card(root_id).1, Vec::<String>::new());
    drop(door);
}

/// A `multipart/form-data` POST of one file, `image`, with the CSRF token.
fn upload(addr: SocketAddr, cookie: &str, csrf: &str, file: &[u8]) -> Got {
    let b = "wasptestboundary";
    let mut body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n{csrf}\r\n--{b}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"me.svg\"\r\nContent-Type: image/png\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    let mut req = format!(
        "POST /account/picture HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: multipart/form-data; boundary={b}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    send(addr, req)
}

#[test]
fn a_picture_is_uploaded_checked_by_its_bytes_and_served_to_members_only() {
    let data = temp_dir("picture");
    // A folder for files, so this test's own handle can share the realm's
    // picture store with the site.
    let blobs = data.0.join("blobs");
    let conf = config(
        &data.0,
        &format!("{PROFILE}\n[blobs]\npath = \"{}\"\n", slash(&blobs)),
    );
    let (door, addr, auth) = open_with_auth(&conf);
    let ann = sign_in(addr, MEMBER, PASSWORD);
    let csrf = || get(addr, "/account", &[&ann]).csrf();

    // Refused by what the bytes are, whatever the browser said.
    for (file, says) in [
        (
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"[..],
            "not a PNG, JPEG or WebP",
        ),
        (&b"GIF89a......"[..], "not a PNG, JPEG or WebP"),
    ] {
        let r = upload(addr, &ann, &csrf(), file);
        assert_eq!(r.status, 422, "{r:?}");
        assert!(r.body.contains(says), "{}", r.body);
    }
    let mut big = b"\x89PNG\r\n\x1a\n".to_vec();
    big.resize(wasp::nex::PICTURE_MAX + 1, b'x');
    let r = upload(addr, &ann, &csrf(), &big);
    assert_eq!(r.status, 422, "{r:?}");
    assert!(r.body.contains("too big"), "{}", r.body);
    // One well over the gateway's usual body limit is told so too, not
    // cut off with a bare 413.
    big.resize(2 * wasp::nex::PICTURE_MAX, b'x');
    let r = upload(addr, &ann, &csrf(), &big);
    assert_eq!(r.status, 422, "{r:?}");
    assert!(r.body.contains("too big"), "{}", r.body);
    // Without the token, nothing is kept.
    let r = upload(addr, &ann, "nope", b"\x89PNG\r\n\x1a\nabc");
    assert_eq!(r.status, 403, "{r:?}");

    // A PNG with a text chunk saying where it was taken: kept without it.
    let chunk = |kind: &[u8], data: &[u8]| {
        let mut c = u32::try_from(data.len())
            .expect("len")
            .to_be_bytes()
            .to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&[0; 4]);
        c
    };
    let pixels: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
    let mut clean = b"\x89PNG\r\n\x1a\n".to_vec();
    clean.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    clean.extend(chunk(b"IDAT", &pixels));
    clean.extend(chunk(b"IEND", b""));
    let mut png = clean[..33].to_vec();
    png.extend(chunk(b"tEXt", b"GPS\0 51.5N 0.1W"));
    png.extend_from_slice(&clean[33..]);
    let r = upload(addr, &ann, &csrf(), &png);
    assert_eq!(r.status, 303, "{r:?}");
    assert_eq!(r.field("location"), Some("/account?picture=1"));
    let page = get(addr, "/account?picture=1", &[&ann]);
    assert!(
        page.body.contains("Your picture is saved."),
        "{}",
        page.body
    );
    let src = page
        .between("<img class=\"picture\" src=\"", "\"")
        .expect("the picture on the page");
    assert!(src.starts_with("/account/picture/"), "{src}");
    let src = src.replace("&amp;", "&");

    // Served as what it is, never sniffed, to members only.
    let got = get(addr, &src, &[&ann]);
    assert_eq!(got.status, 200, "{got:?}");
    assert_eq!(got.field("content-type"), Some("image/png"));
    assert_eq!(got.field("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        got.field("content-security-policy"),
        Some("default-src 'none'; sandbox")
    );
    assert_eq!(got.body, String::from_utf8_lossy(&clean));
    let root = sign_in(addr, ADMIN, PASSWORD);
    assert_eq!(get(addr, &src, &[&root]).status, 200);
    assert_ne!(get(addr, &src, &[]).status, 200);
    assert_eq!(get(addr, "/account/picture/nothex", &[&ann]).status, 404);

    // The profile form never sets the picture.
    let save = post(
        addr,
        "/account/profile",
        &[&ann],
        &format!("name=Ann&f_avatar=%2Fx.png&csrf_token={}", encode(&csrf())),
    );
    assert_eq!(save.status, 303, "{save:?}");
    assert_eq!(get(addr, &src, &[&ann]).status, 200);
    let page = get(addr, "/account", &[&ann]);
    assert!(
        page.body.contains(&src.replace('&', "&amp;")) || page.body.contains(&src),
        "{}",
        page.body
    );

    // Taken away.
    let r = post(
        addr,
        "/account/picture/remove",
        &[&ann],
        &format!("csrf_token={}", encode(&csrf())),
    );
    assert_eq!(r.status, 303, "{r:?}");
    assert_eq!(get(addr, &src, &[&ann]).status, 404);
    let page = get(addr, "/account", &[&ann]);
    assert!(
        !page.body.contains("<img class=\"picture\""),
        "{}",
        page.body
    );

    // A picture kept as it was sent, as before uploads were cleaned, is
    // served without where it was taken; what is stored stays as it is.
    let user = auth.known(MEMBER).expect("store").expect("Ann");
    let pictures = std::fs::read_dir(&blobs)
        .expect("the files folder")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "pictures"))
        .expect("the realm's pictures");
    auth.use_picture_files(Arc::new(
        wasp::blob::PlainBlobs::open(&pictures).expect("the picture store"),
    ));
    auth.set_picture(user, &png).expect("store").expect("kept");
    let src = get(addr, "/account", &[&ann])
        .between("<img class=\"picture\" src=\"", "\"")
        .expect("the picture on the page")
        .replace("&amp;", "&");
    let got = get(addr, &src, &[&ann]);
    assert_eq!(got.status, 200, "{got:?}");
    assert_eq!(got.body, String::from_utf8_lossy(&clean));
    assert_eq!(auth.picture(user.0).expect("store").expect("kept").1, png);
    drop(door);
}

#[test]
fn a_removed_accounts_picture_is_no_longer_served() {
    let data = temp_dir("picture-removed");
    let blobs = data.0.join("blobs");
    let conf = config(
        &data.0,
        &format!("{PROFILE}\n[blobs]\npath = \"{}\"\n", slash(&blobs)),
    );
    let (door, addr) = open(&conf);
    let ann = sign_in(addr, MEMBER, PASSWORD);
    // A PNG of one pixel.
    let chunk = |kind: &[u8], data: &[u8]| {
        let mut c = u32::try_from(data.len())
            .expect("len")
            .to_be_bytes()
            .to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&[0; 4]);
        c
    };
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    png.extend(chunk(b"IDAT", &[7; 40]));
    png.extend(chunk(b"IEND", b""));
    let csrf = get(addr, "/account", &[&ann]).csrf();
    assert_eq!(upload(addr, &ann, &csrf, &png).status, 303);
    let src = get(addr, "/account", &[&ann])
        .between("<img class=\"picture\" src=\"", "\"")
        .expect("the picture on the page")
        .replace("&amp;", "&");
    let root = sign_in(addr, ADMIN, PASSWORD);
    assert_eq!(get(addr, &src, &[&root]).status, 200);

    // Removed on the admin page: the picture is gone with the account.
    let list = get(addr, "/admin/accounts", &[&root]);
    let row = &list.body[list.body.find(&format!("<td>{MEMBER}</td>")).expect("row")..];
    let at = row.find("name=\"account\" value=\"").expect("buttons") + 22;
    let ann_id = row[at..at + 32].to_owned();
    let removed = post(
        addr,
        "/admin/accounts/remove",
        &[&root],
        &format!(
            "account={ann_id}&confirm=on&csrf_token={}",
            encode(&list.csrf())
        ),
    );
    assert_eq!(removed.status, 303, "{removed:?}");
    assert_eq!(get(addr, &src, &[&root]).status, 404);
    drop(door);
}

#[cfg(unix)]
#[test]
fn the_hosting_panel_opens_the_admin_with_a_one_time_token() {
    use wasp::admin_socket::open_admin_request;

    let data = temp_dir("open-admin");
    let (_door, addr, auth, socket) = open_all(&config(&data.0, ""));
    let socket = socket.expect("admin socket");

    // No boot account yet: nothing to open.
    let (ok, why) = socket.answer_here(&open_admin_request(None));
    assert!(!ok && why.contains("no boot account"), "{why}");
    let root = auth.known(ADMIN).expect("known").expect("root");
    auth.mark_boot(root, ADMIN).expect("boot");
    let (ok, said) = socket.answer_here(&open_admin_request(Some("elsewhere")));
    assert!(!ok && said.contains("no realm"), "{said}");
    let (ok, token) = socket.answer_here(&open_admin_request(None));
    assert!(ok, "{token}");

    // 256 random bits and more, sealed: two tokens never match.
    let (_, other) = socket.answer_here(&open_admin_request(None));
    assert_ne!(token, other);
    assert!(token.len() >= 2 * 56, "{token}");

    // The panel's form, posted from the panel's own address.
    let post_from_panel = |target: &str, body: &str, cookie: Option<&str>| {
        let c = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        send(
            addr,
            format!(
                "POST {target} HTTP/1.1\r\nHost: localhost\r\n{c}Origin: https://panel.example:2083\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    let from_panel =
        |token: &str| post_from_panel("/admin/open", &format!("token={}", encode(token)), None);

    // In the address it is not read.
    let in_url = post_from_panel(&format!("/admin/open?token={}", encode(&token)), "", None);
    assert!(matches!(in_url.status, 400 | 410 | 422), "{in_url:?}");
    assert!(in_url.cookie("__Host-nex").is_none(), "{in_url:?}");

    // A browser signed in already: that session ends, a new one starts.
    let before = sign_in(addr, MEMBER, PASSWORD);
    let opened = post_from_panel(
        "/admin/open",
        &format!("token={}", encode(&token)),
        Some(&before),
    );
    assert_eq!(opened.status, 303, "{opened:?}");
    assert_eq!(opened.field("location"), Some("/admin"), "{opened:?}");
    for (_, v) in &opened.fields {
        assert!(!v.contains(&token), "the token in a header: {v}");
    }
    assert!(!opened.body.contains(&token));
    let session = opened.cookie("__Host-nex").expect("session");
    assert_ne!(session, before);
    assert!(signed_in(addr, &session));
    assert!(!signed_in(addr, &before), "the old session ended");
    let admin = get(addr, "/admin", &[&session]);
    assert_eq!(admin.status, 200, "{admin:?}");
    // The session cookie a password sign-in gets, with no remembered device.
    let flags = |g: &Got| -> Vec<String> {
        g.fields
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .filter(|v| v.starts_with("__Host-nex=") && !v.starts_with("__Host-nex=;"))
            .map(|v| {
                v.split_once(';')
                    .map(|(_, f)| f.to_owned())
                    .unwrap_or_default()
            })
            .collect()
    };
    let (by_password, _) = password_step(addr, ADMIN, PASSWORD, &[]);
    assert_eq!(flags(&opened), flags(&by_password));
    assert!(flags(&opened)[0].contains("Secure; HttpOnly; SameSite=Lax"));
    assert!(opened.cookie("__Host-nexdev").is_none(), "{opened:?}");
    // The same rights as the account signed in with its password.
    let pw = by_password.cookie("__Host-nex").expect("session");
    for page in ["/admin", "/admin/accounts", "/account"] {
        assert_eq!(
            get(addr, page, &[&session]).status,
            get(addr, page, &[&pw]).status,
            "{page}"
        );
    }

    // Two at once with one token: exactly one gets in.
    let (_, twice) = socket.answer_here(&open_admin_request(None));
    let gate = Arc::new(std::sync::Barrier::new(2));
    let racers: Vec<_> = (0..2)
        .map(|_| {
            let (gate, twice) = (gate.clone(), twice.clone());
            std::thread::spawn(move || {
                let body = format!("token={}", encode(&twice));
                let request = format!(
                    "POST /admin/open HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                gate.wait();
                send(addr, request).status
            })
        })
        .collect();
    let mut codes: Vec<u16> = racers
        .into_iter()
        .map(|r| r.join().expect("racer"))
        .collect();
    codes.sort_unstable();
    assert_eq!(codes, vec![303, 410]);

    // Once only, and nothing else opens.
    for dead in [token.as_str(), "", "00ff"] {
        let again = from_panel(dead);
        assert_eq!(again.status, 410, "{again:?}");
        assert!(again.cookie("__Host-nex").is_none(), "{again:?}");
        assert!(
            again.body.contains("expired or was already used"),
            "{}",
            again.body
        );
        assert!(!again.body.contains("<form"), "{}", again.body);
    }
}

/// A site with hosts, the messenger and mail (never sent here).
fn chat_mail_config(data: &Path, more: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\nhosts = [\"localhost\"]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n[chat]\nenabled = true\n{more}\n[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\n",
        slash(&theme),
        slash(&data.join("nex")),
        slash(&data.join("no-sendmail"))
    ))
    .expect("config")
}

#[test]
fn an_account_turns_mail_about_missed_messages_off_and_on() {
    let data = temp_dir("chat-mail");
    let (door, addr, auth) = open_with_auth(&chat_mail_config(&data.0, ""));
    let ann = sign_in(addr, MEMBER, PASSWORD);
    let ann_id = auth.known(MEMBER).expect("store").expect("ann");
    let page = get(addr, "/account", &[&ann]);
    assert_eq!(page.status, 200, "{page:?}");
    for want in [
        "Email alerts",
        "action=\"/account/chat-mail\"",
        "Turn email alerts off",
    ] {
        assert!(page.body.contains(want), "{want}: {}", page.body);
    }
    assert!(
        auth.chat_mail_on(ann_id).expect("store"),
        "on unless turned off"
    );
    let switch = |on: &str, with_csrf: bool| {
        let csrf = get(addr, "/account", &[&ann]).csrf();
        let body = if with_csrf {
            format!("on={on}&csrf_token={}", encode(&csrf))
        } else {
            format!("on={on}")
        };
        post(addr, "/account/chat-mail", &[&ann], &body)
    };
    let refused = switch("0", false);
    assert_ne!(refused.status, 303, "no token, no change: {refused:?}");
    assert!(auth.chat_mail_on(ann_id).expect("store"));

    let off = switch("0", true);
    assert_eq!(off.status, 303, "{off:?}");
    assert_eq!(off.field("location"), Some("/account?mail=0"));
    assert!(!auth.chat_mail_on(ann_id).expect("store"));
    let page = get(addr, "/account?mail=0", &[&ann]);
    assert!(page.body.contains("Turn email alerts on"), "{}", page.body);
    assert!(
        page.body.contains("You won&#39;t get mail") || page.body.contains("You won't get mail"),
        "{}",
        page.body
    );

    let on = switch("1", true);
    assert_eq!(on.status, 303, "{on:?}");
    assert!(auth.chat_mail_on(ann_id).expect("store"));
    // Signed out: no switch.
    let anon = post(addr, "/account/chat-mail", &[], "on=0");
    assert_ne!(anon.status, 303, "{anon:?}");
    drop(door);

    // A site with no mail has no switch.
    let data = temp_dir("chat-no-mail");
    let (door, addr) = open(&config(&data.0, "[chat]\nenabled = true\n"));
    let ann = sign_in(addr, MEMBER, PASSWORD);
    let page = get(addr, "/account", &[&ann]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(!page.body.contains("Email alerts"), "{}", page.body);
    drop(door);
}

#[cfg(unix)]
#[test]
fn a_boot_account_resets_through_the_forgot_page_only_at_a_real_address() {
    const BOSS: &str = "boss@wasp-mail.net";
    let data = temp_dir("forgot-boot");
    let (conf, outbox) = mail_config(&data.0);
    let (_door, addr, auth) = open_with_auth(&conf);
    let (pre, csrf) = form(addr);

    // The sign-in page links to the forgot page when the site has mail.
    let page = get(addr, "/sign-in", &[&pre]);
    assert!(page.body.contains("Forgot your password?"), "{}", page.body);
    let forgot = get(addr, "/forgot", &[&pre]);
    assert_eq!(forgot.status, 200, "{forgot:?}");
    assert!(forgot.body.contains("Send the link"), "{}", forgot.body);
    let ask = |email: &str| {
        post(
            addr,
            "/forgot",
            &[&pre],
            &format!("email={}&csrf_token={}", encode(email), encode(&csrf)),
        )
    };

    // A boot account on a domain kept for examples: no mail.
    let root = auth.known(ADMIN).expect("known").expect("root");
    auth.mark_boot(root, ADMIN).expect("boot");
    let refused = ask(ADMIN);
    assert!(refused.status < 400, "{refused:?}");
    assert!(mails(&outbox, 1).is_empty(), "no link for a made-up domain");

    // One at a real address gets the link, and the link sets the password.
    auth.ensure_account(BOSS, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE, ADMIN_ROLE])
        .expect("boss");
    let boss = auth.known(BOSS).expect("known").expect("boss");
    auth.mark_boot(boss, BOSS).expect("boot");
    let sent = ask(BOSS);
    assert!(sent.status < 400, "{sent:?}");
    let mail = mails(&outbox, 1);
    assert_eq!(mail.len(), 1, "one link");
    let t = link_in(&mail[0], "/reset");
    let reset = get(addr, &format!("/reset?t={t}"), &[&pre]);
    assert_eq!(reset.status, 200, "{reset:?}");
    let fresh = "a new long password for the boss";
    let set = post(
        addr,
        "/reset",
        &[&pre],
        &format!(
            "token={}&password={}&csrf_token={}",
            encode(&t),
            encode(fresh),
            encode(&reset.csrf())
        ),
    );
    assert!(set.status < 400, "{set:?}");
    let (old, _) = password_step(addr, BOSS, PASSWORD, &[]);
    assert_ne!(old.status, 303, "the old password is gone");
    sign_in(addr, BOSS, fresh);
}

#[cfg(unix)]
#[test]
fn an_administrator_moves_only_to_a_real_address() {
    let data = temp_dir("admin-email");
    let (conf, outbox) = mail_config(&data.0);
    let (_door, addr) = open(&conf);
    let root = sign_in(addr, ADMIN, PASSWORD);
    let page = get(addr, "/account", &[&root]);
    assert!(
        page.body.contains(ADMIN),
        "the account page names the email: {}",
        page.body
    );
    let ask = |email: &str| {
        let csrf = token(addr, &root);
        post(
            addr,
            "/account/email",
            &[&root],
            &format!(
                "email={}&password={}&csrf_token={}",
                encode(email),
                encode(PASSWORD),
                encode(&csrf)
            ),
        )
    };
    for made_up in [
        "root@example.org",
        "root@site.test",
        "root@box.local",
        "root@mail.example",
    ] {
        let refused = ask(made_up);
        assert_eq!(refused.status, 422, "{made_up}: {refused:?}");
        assert!(refused.body.contains("a real address"), "{}", refused.body);
    }
    assert!(mails(&outbox, 1).is_empty());
    let real = ask("root@wasp-mail.net");
    assert_eq!(real.status, 200, "{real:?}");
    assert!(
        real.body.contains("A link to confirm is on its way"),
        "{}",
        real.body
    );
    assert_eq!(mails(&outbox, 1).len(), 1);
}

// Each realm gets an originals store beside its other files, and the
// running site keeps, lists, checks and deletes originals through its
// admin socket.
#[test]
fn originals_are_kept_through_the_admin_socket() {
    let data = temp_dir("originals");
    let blobs = data.0.join("blobs");
    let (_door, _addr, _auth, socket) = open_all(&config(
        &data.0,
        &format!("[blobs]\npath = \"{}\"\n", slash(&blobs)),
    ));
    assert!(blobs.join("users.originals").is_dir(), "the realm's store");
    #[cfg(unix)]
    {
        use wasp::admin_socket::{originals_request, status_request};
        let socket = socket.expect("admin socket");
        let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE0];
        bytes.extend((0..30_000u32).map(|i| (i % 253) as u8));
        let file = data.0.join("photo.jpg");
        std::fs::write(&file, &bytes).expect("write");
        let path = file.display().to_string();
        let (ok, said) = socket.answer_here(&originals_request("add", &[("path", &path)], None));
        assert!(
            ok && said.starts_with("kept ") && said.ends_with("(jpeg, 30004 bytes)"),
            "{said}"
        );
        let key = said.split(' ').nth(1).expect("key").to_owned();
        assert_eq!(key.len(), 64);
        let (ok, said) = socket.answer_here(&originals_request("list", &[], None));
        assert!(
            ok && said.starts_with(&format!("{key} jpeg 30004 ")),
            "{said}"
        );
        let (ok, said) = socket.answer_here(&originals_request("check", &[("sample", "10")], None));
        assert!(
            ok && said.contains("records 1 (deleted 0), files 1"),
            "{said}"
        );
        assert!(said.contains("checked 1, missing 0, damaged 0"), "{said}");
        let (ok, said) = socket.answer_here(&originals_request("delete", &[("key", &key)], None));
        assert!(ok, "{said}");
        let (ok, said) = socket.answer_here(&originals_request("list", &[], Some("elsewhere")));
        assert!(!ok && said.contains("keeps no originals"), "{said}");
        let (ok, status) = socket.answer_here(&status_request());
        assert!(ok && status.contains("\"disk_files_pct\":"), "{status}");
    }
    #[cfg(not(unix))]
    let () = socket;
}

/// A lower level signs the account out at once: its open session reaches no
/// admin page and makes no account.
#[test]
fn a_lower_level_takes_effect_at_once() {
    let data = temp_dir("lower-level");
    let conf = config(&data.0, "");
    let (door, addr, auth) = open_with_auth(&conf);
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let add = |by: &str, email: &str, level: &str| {
        let csrf = get(addr, "/admin/accounts", &[by]).csrf();
        post(
            addr,
            "/admin/accounts/add",
            &[by],
            &format!(
                "email={}&name=Xena&level={level}&password={}&csrf_token={}",
                encode(email),
                encode(PASSWORD),
                encode(&csrf)
            ),
        )
    };
    assert_eq!(add(&admin, "mallory@example.com", "admin").status, 200);
    let mallory = sign_in(addr, "mallory@example.com", PASSWORD);
    let csrf = get(addr, "/admin/accounts", &[&mallory]).csrf();
    let who = auth
        .known("mallory@example.com")
        .expect("read")
        .expect("there");
    assert!(auth.set_level(who, "member").expect("level"));
    assert_ne!(get(addr, "/admin/accounts", &[&mallory]).status, 200);
    let made = post(
        addr,
        "/admin/accounts/add",
        &[&mallory],
        &format!(
            "email={}&name=Xena&level=admin&password={}&csrf_token={}",
            encode("accomplice@example.com"),
            encode(PASSWORD),
            encode(&csrf)
        ),
    );
    assert_ne!(made.status, 200);
    assert!(
        auth.known("accomplice@example.com")
            .expect("read")
            .is_none()
    );
    // Signed in again, it is a member.
    let again = sign_in(addr, "mallory@example.com", PASSWORD);
    assert_ne!(get(addr, "/admin/accounts", &[&again]).status, 200);
    drop(door);
}

/// An administrator made a member can't use its open session to make another
/// administrator.
#[test]
fn an_administrator_made_a_member_makes_no_more_administrators() {
    let data = temp_dir("admin-demoted");
    let conf = config(&data.0, "");
    let (door, addr, auth) = open_with_auth(&conf);
    let admin = sign_in(addr, ADMIN, PASSWORD);
    let add = |by: &str, email: &str, level: &str| {
        let csrf = get(addr, "/admin/accounts", &[by]).csrf();
        post(
            addr,
            "/admin/accounts/add",
            &[by],
            &format!(
                "email={}&name=Xena&level={level}&password={}&csrf_token={}",
                encode(email),
                encode(PASSWORD),
                encode(&csrf)
            ),
        )
    };
    assert_eq!(add(&admin, "mallory@example.com", "admin").status, 200);
    let mallory = sign_in(addr, "mallory@example.com", PASSWORD);
    let who = auth
        .known("mallory@example.com")
        .expect("read")
        .expect("there");
    assert!(auth.set_level(who, "member").expect("level"));
    let page = get(addr, "/admin/accounts", &[&mallory]).status;
    let made = if page == 200 {
        add(&mallory, "accomplice@example.com", "admin").status
    } else {
        page
    };
    let there = auth
        .known("accomplice@example.com")
        .expect("read")
        .is_some();
    // For comparison: a disabled account's session ends at once.
    let root = auth.known(ADMIN).expect("read").expect("root");
    auth.disable(who, root).expect("disabled");
    let after = get(addr, "/admin/accounts", &[&mallory]).status;
    assert_ne!(after, 200, "a disable is at once");
    assert!(
        !there,
        "a lowered administrator made an administrator ({made})"
    );
    drop(door);
}

/// An editor made an administrator has no administrator's page before it has
/// set up the two-step sign-in that administrators must have.
#[test]
#[cfg(feature = "mfa")]
fn an_editor_made_an_administrator_still_needs_the_two_step_sign_in() {
    let data = temp_dir("promoted-mfa");
    let conf = config(
        &data.0,
        "[auth.mfa]\nenabled = true\n[auth.role.admin.mfa]\nmode = \"required\"\n",
    );
    let (door, addr, auth) = open_with_auth(&conf);
    for (email, level) in [
        ("edie@example.com", "editor"),
        ("mel@example.com", "member"),
    ] {
        auth.add_account(email, "Xena", level, Some(PASSWORD))
            .expect("add");
        let session = sign_in(addr, email, PASSWORD);
        assert_ne!(get(addr, "/admin/accounts", &[&session]).status, 200);
        let who = auth.known(email).expect("read").expect("there");
        assert!(auth.set_level(who, "admin").expect("level"));
        let page = get(addr, "/admin/accounts", &[&session]).status;
        assert_ne!(page, 200, "{level}");
    }
    drop(door);
}

/// A higher level holds at the next request, as the README says.
#[test]
fn a_higher_level_holds_at_the_next_request() {
    let data = temp_dir("promoted");
    let conf = config(&data.0, "");
    let (door, addr, auth) = open_with_auth(&conf);
    auth.add_account("mel@example.com", "Xena", "member", Some(PASSWORD))
        .expect("add");
    let session = sign_in(addr, "mel@example.com", PASSWORD);
    let who = auth.known("mel@example.com").expect("read").expect("there");
    assert!(auth.set_level(who, "admin").expect("level"));
    let page = get(addr, "/admin/accounts", &[&session]).status;
    assert_eq!(page, 200);
    drop(door);
}
