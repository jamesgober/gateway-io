//! One account whose slot in the data key file is damaged, so nex-db can't
//! read it: every other account is listed and signs in, its email stays
//! taken, a reset for it answers as for an unknown address, the admin page
//! and `wasp backup verify` name it, and the site still starts when it is
//! the boot account, without making another one in its place.

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::nex::{ADMIN_ROLE, MEMBER_ROLE, NexAuth, PasswordStep, Registered};
use wasp_core::UserId;
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const PASSWORD: &str = "correct horse battery staple";
const BOSS: &str = "boss@example.com";
const ANN: &str = "ann@example.com";
const BOB: &str = "bob@example.com";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-damaged-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn config(data: &Path, admin: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\nadmin = \"{admin}\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n{}",
        slash(&theme),
        slash(&data.join("nex")),
        mail(data)
    ))
    .expect("config")
}

/// Mail through a stand-in `sendmail` that keeps each message as a file.
#[cfg(unix)]
fn mail(data: &Path) -> String {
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
    format!(
        "[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\n",
        script.display()
    )
}

#[cfg(not(unix))]
fn mail(_data: &Path) -> String {
    String::new()
}

/// Wires the site (the boot runs), waiting out the last one's close.
fn boot(conf: &Config, password: Option<&str>) -> wasp::Wiring {
    let t = Instant::now();
    loop {
        match wasp::wire_with_passwords(conf, password, &|_| None) {
            Ok(w) => return w,
            Err(e)
                if e.contains("in use by another process")
                    && t.elapsed() < Duration::from_secs(10) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("wiring: {e}"),
        }
    }
}

fn signs_in(auth: &NexAuth, email: &str) -> bool {
    matches!(
        auth.check_password(email, PASSWORD).expect("check"),
        PasswordStep::Done(_)
    )
}

fn listed(auth: &NexAuth) -> Vec<String> {
    let mut emails: Vec<String> = auth
        .accounts()
        .expect("accounts")
        .into_iter()
        .map(|(e, _)| e)
        .collect();
    emails.sort();
    emails
}

/// Damages `user`'s slot in the realm's data key file (its account id), as
/// a bad disk might: nex-db then answers `Corrupt` for that account.
fn damage(data: &Path, user: UserId) {
    let path = data.join("nex").join("auth").join("account-keys");
    let mut bytes = std::fs::read(&path).expect("key file");
    let id = user.0.to_be_bytes();
    let at = (16..bytes.len())
        .step_by(96)
        .find(|&at| bytes.get(at..at + 16) == Some(&id[..]))
        .expect("its slot");
    bytes[at] ^= 1;
    std::fs::write(&path, bytes).expect("write");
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
        let start = "name=\"csrf_token\" value=\"";
        let at = self.body.find(start).expect("csrf field") + start.len();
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

/// A fresh visitor's pre-session cookie and the sign-in form's token.
fn form(addr: SocketAddr) -> (String, String) {
    let first = get(addr, "/sign-in", &[]);
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, "/sign-in", &[&pre]);
    assert_eq!(page.status, 200, "{page:?}");
    (pre, page.csrf())
}

fn sign_in(addr: SocketAddr, email: &str) -> String {
    let (pre, csrf) = form(addr);
    let done = post(
        addr,
        "/sign-in",
        &[&pre],
        &format!(
            "email={}&password={}&csrf_token={}",
            encode(email),
            encode(PASSWORD),
            encode(&csrf)
        ),
    );
    assert_eq!(done.status, 303, "{done:?}");
    done.cookie("__Host-nex").expect("session")
}

/// Serves `w`'s site on a port of its own.
fn serve(w: wasp::Wiring) -> (Door, SocketAddr) {
    let mut web = WebServices::new();
    web.attach(w.core.service_tag("web").expect("web"), w.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        exempt: vec![std::net::IpAddr::from([127, 0, 0, 1])],
        ..Settings::default()
    };
    let door = Door::open(w.core, &settings, UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr)
}

#[cfg(unix)]
fn mails(data: &Path) -> usize {
    std::thread::sleep(Duration::from_millis(500));
    std::fs::read_dir(data.join("outbox"))
        .expect("outbox")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("m-"))
        .count()
}

#[test]
fn a_damaged_account_is_left_out_and_the_site_still_starts() {
    let dir = temp_dir("slot");
    let data = dir.0.clone();
    let conf = config(&data, BOSS);

    // The boot account and two members.
    let w = boot(&conf, Some(PASSWORD));
    let auth = NexAuth::new(w.nex.clone().expect("nex"));
    let boss = auth.known(BOSS).expect("known").expect("boss");
    for email in [ANN, BOB] {
        auth.ensure_account(email, PASSWORD, &[MEMBER_ROLE])
            .expect("member");
    }
    let bob = auth.known(BOB).expect("known").expect("bob");
    drop(auth);
    drop(w);

    // Bob's slot is damaged.
    damage(&data, bob);
    let w = boot(&conf, None);
    let db = w.nex.clone().expect("nex");
    let auth = NexAuth::new(db.clone());
    assert_eq!(listed(&auth), [ANN, BOSS], "the others are listed");
    assert_eq!(auth.damaged_accounts(), [BOB]);
    assert!(signs_in(&auth, ANN) && signs_in(&auth, BOSS), "and sign in");
    assert!(!signs_in(&auth, BOB));
    assert_eq!(auth.known(BOB).expect("known"), None);

    // Its email stays taken, and nothing is made.
    assert!(matches!(
        auth.register(BOB, "Bob again", "another long password here")
            .expect("register"),
        Registered::Taken
    ));
    assert_eq!(listed(&auth), [ANN, BOSS]);
    assert_eq!(auth.damaged_accounts(), [BOB]);

    // A backup check counts it.
    let backups = data.join("backups");
    wasp::backup::make(&db, &backups).expect("backup");
    let verified = wasp::backup::verify(&backups, Some(&data.join("gate.key"))).expect("verify");
    assert!(
        verified.contains("2 account(s), and 1 that can't be read"),
        "{verified}"
    );

    // The admin page names it, and a reset for it answers as one for an
    // address nobody has.
    let (door, addr) = serve(w);
    let session = sign_in(addr, BOSS);
    let page = get(addr, "/admin/accounts", &[&session]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(page.body.contains("can't be read"), "{}", page.body);
    assert!(page.body.contains(BOB), "{}", page.body);
    #[cfg(unix)]
    {
        let (pre, csrf) = form(addr);
        let ask = |email: &str| {
            post(
                addr,
                "/forgot",
                &[&pre],
                &format!("email={}&csrf_token={}", encode(email), encode(&csrf)),
            )
        };
        let theirs = ask(BOB);
        let nobodys = ask("nobody@example.com");
        assert_eq!(theirs.status, nobodys.status, "{theirs:?}");
        assert_eq!(theirs.body, nobodys.body);
        assert_eq!(mails(&data), 0, "no link sent");
    }
    drop(auth);
    drop(db);
    let _ = door.close(Duration::from_secs(2));

    // Now the boot account's slot is damaged too. The site starts, says so,
    // and makes no other boot account, with or without the password.
    damage(&data, boss);
    for password in [None, Some(PASSWORD)] {
        let w = boot(&conf, password);
        assert!(
            w.notices
                .iter()
                .any(|n| n.contains("the boot account boss@example.com can't be read")),
            "{:?}",
            w.notices
        );
        let auth = NexAuth::new(w.nex.clone().expect("nex"));
        assert_eq!(listed(&auth), [ANN], "no account made in its place");
        drop(auth);
        drop(w);
    }

    // The way back in the notice gives: another email for the setting, with
    // a password, makes a new boot account.
    let w = boot(&config(&data, "chief@example.com"), Some(PASSWORD));
    let auth = NexAuth::new(w.nex.clone().expect("nex"));
    let chief = auth
        .known("chief@example.com")
        .expect("known")
        .expect("made");
    assert!(auth.is_boot(chief).expect("boot"));
    assert!(signs_in(&auth, "chief@example.com"));
    assert!(
        auth.role_names(chief)
            .expect("roles")
            .iter()
            .any(|r| r == ADMIN_ROLE)
    );
}
