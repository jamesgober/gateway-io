//! The site signing in and out through nex-db (`auth.store = "nex"`):
//! web-net's CSRF engine on every form, sessions that survive a restart, and
//! the content editor.

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::nex::{EDITOR_ROLE, MEMBER_ROLE, NexAuth};
use wasp_core::GuestPages;
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const EMAIL: &str = "ann@example.com";
const PASSWORD: &str = "correct horse battery staple";
const EDITOR: &str = "ed@example.com";
/// A second editor, for which account a save records as an entry's owner.
const EDITOR_TWO: &str = "edna@example.com";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-nexsite-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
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

/// Opens the site; the account exists once.
fn open(conf: &Config) -> (Door, SocketAddr) {
    let (door, addr, _) = open_cached(conf);
    (door, addr)
}

/// Opens the site, with its guest cache.
fn open_cached(conf: &Config) -> (Door, SocketAddr, Arc<GuestPages>) {
    let t = Instant::now();
    let wiring = loop {
        match wasp::wire(conf) {
            Ok(w) => break w,
            // A closed door's threads let go of the database a moment later.
            Err(e)
                if e.contains("in use by another process")
                    && t.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("wiring: {e}"),
        }
    };
    let pages = wiring.guest_pages.clone();
    let auth = NexAuth::new(wiring.nex.clone().expect("nex-db"));
    auth.ensure_account(EMAIL, PASSWORD, &[MEMBER_ROLE])
        .expect("account");
    auth.ensure_account(EDITOR, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("editor");
    auth.ensure_account(EDITOR_TWO, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("second editor");
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        // The site's own budgets are what these tests check, not the door's.
        exempt: vec![std::net::IpAddr::from([127, 0, 0, 1])],
        ..Settings::default()
    };
    let door = Door::open(wiring.core, &settings, UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr, pages)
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

    /// The `name=value` pair of the last cookie set under `name`.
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
    let c = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    send(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{c}Connection: close\r\n\r\n"),
    )
}

fn post(addr: SocketAddr, target: &str, cookies: &[&str], site: &str, body: &str) -> Got {
    let c = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    send(
        addr,
        &format!(
            "POST {target} HTTP/1.1\r\nHost: localhost\r\n{c}Sec-Fetch-Site: {site}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn sign_in_body(email: &str, password: &str, csrf: &str) -> String {
    format!(
        "email={}&password={}&csrf_token={}",
        encode(email),
        encode(password),
        encode(csrf)
    )
}

/// The sign-in form for a fresh visitor: its pre-session cookie and token.
fn form(addr: SocketAddr) -> (String, String) {
    let first = get(addr, "/sign-in", &[]);
    assert_eq!(first.status, 303, "{first:?}");
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, "/sign-in", &[&pre]);
    assert_eq!(page.status, 200, "{page:?}");
    (pre, page.csrf())
}

fn sign_in(addr: SocketAddr) -> String {
    sign_in_as(addr, EMAIL)
}

fn sign_in_as(addr: SocketAddr, email: &str) -> String {
    let (pre, csrf) = form(addr);
    let done = post(
        addr,
        "/sign-in",
        &[&pre],
        "same-origin",
        &sign_in_body(email, PASSWORD, &csrf),
    );
    assert_eq!(done.status, 303, "{done:?}");
    done.cookie("__Host-nex").expect("session")
}

/// A request the device script sends: its header, and a form body when it
/// posts.
#[cfg(feature = "devices")]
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

#[cfg(feature = "devices")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "devices")]
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// What the device script does for a bound session: fetch a challenge, sign
/// it with `key`, send the proof. The proof's status, and the session's new
/// cookie when the proof replaced its token.
#[cfg(feature = "devices")]
fn prove(
    addr: SocketAddr,
    session: &str,
    key: Option<&crypt_io::sign::EcdsaP256SigningKey>,
) -> (u16, Option<String>) {
    let challenge = from_script(addr, "/_device/challenge", session, None);
    assert_eq!(challenge.status, 200, "{challenge:?}");
    let signature = key.map_or_else(String::new, |k| {
        hex(&k.sign_sha256_fixed(&unhex(challenge.body.trim())))
    });
    let body = format!("challenge={}&signature={signature}", challenge.body.trim());
    let proof = from_script(addr, "/_device/prove", session, Some(&body));
    (proof.status, proof.cookie("__Host-nex"))
}

#[cfg(feature = "devices")]
#[test]
fn a_session_bound_to_the_browser_holds_only_while_the_browser_proves_its_key() {
    let data = temp_dir("devices");
    let conf = config(&data.0);
    let key = crypt_io::sign::EcdsaP256SigningKey::from_bytes(&[5; 32]).expect("key");
    let offer = format!("__Host-nexdevice={}", hex(&key.public_key_sec1()));

    // Before the database is ready for devices, pages load no script and a
    // key sent with a sign-in binds nothing.
    {
        let (door, addr) = open(&conf);
        let (pre, csrf) = form(addr);
        let page = get(addr, "/sign-in", &[&pre]);
        assert!(!page.body.contains("_device.js"), "{}", page.body);
        let done = post(
            addr,
            "/sign-in",
            &[&pre, &offer],
            "same-origin",
            &sign_in_body(EMAIL, PASSWORD, &csrf),
        );
        assert_eq!(done.status, 303, "{done:?}");
        assert!(
            done.cookie("__Host-nexbound")
                .is_none_or(|c| c == "__Host-nexbound="),
            "{done:?}"
        );
        let session = done.cookie("__Host-nex").expect("session");
        assert_eq!(get(addr, "/account", &[&session]).status, 200);
        assert_eq!(get(addr, "/_device.js", &[]).status, 404);
        let _ = door.close(Duration::from_secs(2));
    }
    wasp::ready_devices(&conf, &data.0, false).expect("made ready");

    let (door, addr) = open(&conf);
    let (pre, csrf) = form(addr);
    let page = get(addr, "/sign-in", &[&pre]);
    assert!(
        page.body
            .contains("<script src=\"/_device.js\" defer></script></head>"),
        "{}",
        page.body
    );
    let script = get(addr, "/_device.js", &[]);
    assert_eq!(script.status, 200);
    assert!(script.body.contains("extractable") || script.body.contains("generateKey"));

    // A sign-in that sends the browser's key is bound to it, and goes
    // through /_device so the browser proves it before the first page.
    let done = post(
        addr,
        "/sign-in",
        &[&pre, &offer],
        "same-origin",
        &sign_in_body(EMAIL, PASSWORD, &csrf),
    );
    assert_eq!(done.status, 303, "{done:?}");
    assert!(
        done.field("location")
            .is_some_and(|l| l.contains("/_device?next=")),
        "{done:?}"
    );
    let session = done.cookie("__Host-nex").expect("session");
    let bound = done.cookie("__Host-nexbound").expect("bound");
    let id = bound.trim_start_matches("__Host-nexbound=").to_owned();
    assert_eq!(id.len(), 32, "{bound}");
    assert_eq!(
        done.cookie("__Host-nexprove").as_deref(),
        Some("__Host-nexprove=0")
    );
    let check = get(addr, done.field("location").expect("location"), &[&session]);
    assert_eq!(check.status, 200, "{check:?}");
    assert!(check.body.contains("wasp-device-next"), "{}", check.body);

    // Not proved yet: a guest for now, told to prove, the cookie kept.
    let before = get(addr, "/account", &[&session]);
    assert_eq!(before.status, 303, "{before:?}");
    assert_eq!(
        before.cookie("__Host-nexprove").as_deref(),
        Some("__Host-nexprove=1")
    );
    assert!(before.cookie("__Host-nex").is_none(), "{before:?}");

    // Only the script asks for a challenge.
    assert_eq!(get(addr, "/_device/challenge", &[&session]).status, 400);
    let (status, renewed) = prove(addr, &session, Some(&key));
    assert_eq!(status, 204);

    // The proof replaced the token. The old one is refused at once: a
    // guest told to prove, its cookie left alone (it may be the browser's
    // own request, sent just before the new token came). A copy of it
    // can't get a challenge to prove with.
    let old = session;
    let session = renewed.expect("a new token");
    assert_ne!(old, session);
    let replay = get(addr, "/account", &[&old]);
    assert_eq!(replay.status, 303, "{replay:?}");
    assert_eq!(
        replay.cookie("__Host-nexprove").as_deref(),
        Some("__Host-nexprove=1")
    );
    assert!(replay.cookie("__Host-nex").is_none(), "{replay:?}");
    assert_eq!(
        from_script(addr, "/_device/challenge", &old, None).status,
        204
    );
    assert_eq!(get(addr, "/account", &[&session]).status, 200);

    // A form open across the next proof still goes through: it is bound to
    // the session, not to its token. The session is still "this one".
    let page = get(addr, "/account/security", &[&session]);
    assert_eq!(page.status, 200, "{page:?}");
    let open_form = page.csrf();
    assert!(page.body.contains("(this one)"), "{}", page.body);
    let (status, renewed) = prove(addr, &session, Some(&key));
    assert_eq!(status, 204);
    let session = renewed.expect("a new token");
    let page = get(addr, "/account/security", &[&session]);
    assert_eq!(page.body.matches("(this one)").count(), 1, "{}", page.body);

    // A proof that fails while another holds (a second tab's old
    // challenge) changes nothing.
    let wrong = crypt_io::sign::EcdsaP256SigningKey::from_bytes(&[6; 32]).expect("key");
    assert_eq!(prove(addr, &session, Some(&wrong)), (204, None));
    assert_eq!(get(addr, "/account", &[&session]).status, 200);

    // Signing in again from this browser keeps its device.
    let (pre, csrf) = form(addr);
    let again = format!("{offer}.{id}");
    let done = post(
        addr,
        "/sign-in",
        &[&pre, &again],
        "same-origin",
        &sign_in_body(EMAIL, PASSWORD, &csrf),
    );
    assert_eq!(
        done.cookie("__Host-nexbound"),
        Some(bound.clone()),
        "{done:?}"
    );
    let second = done.cookie("__Host-nex").expect("session");

    // A copy of that session cookie on a client without the key can't
    // prove it: the session ends, and the cookie is refused after.
    let stolen = prove(addr, &second, None);
    assert_eq!(stolen, (403, Some("__Host-nex=".to_owned())));
    let after = get(addr, "/account", &[&second]);
    assert_eq!(after.status, 303, "{after:?}");
    assert_eq!(
        after.cookie("__Host-nex").as_deref(),
        Some("__Host-nex="),
        "{after:?}"
    );
    // The first session, proved, is untouched.
    assert_eq!(get(addr, "/account", &[&session]).status, 200);

    // A browser that sends no key (no WebCrypto) signs in unbound, as
    // before: straight on, its own session good at once.
    let (pre, csrf) = form(addr);
    let done = post(
        addr,
        "/sign-in",
        &[&pre],
        "same-origin",
        &sign_in_body(EMAIL, PASSWORD, &csrf),
    );
    assert_eq!(done.status, 303, "{done:?}");
    assert!(
        !done
            .field("location")
            .unwrap_or_default()
            .contains("/_device"),
        "{done:?}"
    );
    assert_eq!(
        done.cookie("__Host-nexbound").as_deref(),
        Some("__Host-nexbound=")
    );
    let plain = done.cookie("__Host-nex").expect("session");
    assert_eq!(get(addr, "/account", &[&plain]).status, 200);

    // The form opened two proofs ago: signing the others out keeps this
    // one, the session it was opened in.
    let rest = post(
        addr,
        "/account/sessions/revoke-others",
        &[&session],
        "same-origin",
        &format!("csrf_token={}", encode(&open_form)),
    );
    assert_eq!(rest.status, 200, "{rest:?}");
    assert!(rest.body.contains("signed out"), "{}", rest.body);
    assert_eq!(get(addr, "/account", &[&session]).status, 200);
    assert_ne!(get(addr, "/account", &[&plain]).status, 200);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn sign_in_account_and_sign_out_through_nex_db() {
    let data = temp_dir("flow");
    let conf = config(&data.0);
    let (door, addr) = open(&conf);

    let account = get(addr, "/account", &[]);
    assert_eq!(account.status, 303);
    assert_eq!(account.field("location"), Some("/sign-in?next=/account"));

    // Refused: a wrong password (401, the form again), no token (403).
    let (pre, csrf) = form(addr);
    let wrong = post(
        addr,
        "/sign-in",
        &[&pre],
        "same-origin",
        &sign_in_body(EMAIL, "not it", &csrf),
    );
    assert_eq!(wrong.status, 401, "{wrong:?}");
    assert!(wrong.cookie("__Host-nex").is_none());
    let bare = post(
        addr,
        "/sign-in",
        &[&pre],
        "same-origin",
        &format!("email={}&password={}", encode(EMAIL), encode(PASSWORD)),
    );
    assert_eq!(bare.status, 403, "no CSRF token: {bare:?}");

    // Signing in: 303 back, the session cookie set, the pre-session cleared.
    let done = post(
        addr,
        "/sign-in?next=/account",
        &[&pre],
        "same-origin",
        &sign_in_body(EMAIL, PASSWORD, &csrf),
    );
    assert_eq!(done.status, 303, "{done:?}");
    assert_eq!(done.field("location"), Some("/account"));
    let sid = done.cookie("__Host-nex").expect("session");
    assert_eq!(
        done.cookie("__Host-nexpre").as_deref(),
        Some("__Host-nexpre=")
    );

    let page = get(addr, "/account", &[&sid]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(page.body.contains("Signed in as"), "{}", page.body);
    let csrf = page.csrf();

    // Sign-out from another site is refused; the session stays.
    let forged = post(
        addr,
        "/sign-out",
        &[&sid],
        "cross-site",
        &format!("csrf_token={}", encode(&csrf)),
    );
    assert_eq!(forged.status, 403, "{forged:?}");
    assert_eq!(get(addr, "/account", &[&sid]).status, 200);

    let out = post(
        addr,
        "/sign-out",
        &[&sid],
        "same-origin",
        &format!("csrf_token={}", encode(&csrf)),
    );
    assert_eq!(out.status, 303, "{out:?}");
    assert_eq!(out.cookie("__Host-nex").as_deref(), Some("__Host-nex="));
    let after = get(addr, "/account", &[&sid]);
    assert_eq!(after.status, 303, "the old cookie no longer signs in");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_nex_db_session_survives_a_restart() {
    let data = temp_dir("restart");
    let conf = config(&data.0);
    let (door, addr) = open(&conf);
    let sid = sign_in(addr);
    assert_eq!(get(addr, "/account", &[&sid]).status, 200);
    let _ = door.close(Duration::from_secs(2));

    let (door, addr) = open(&conf);
    let page = get(addr, "/account", &[&sid]);
    assert_eq!(
        page.status, 200,
        "still signed in after a restart: {page:?}"
    );
    let _ = door.close(Duration::from_secs(2));
}

/// The site's configuration with its master secret in `data`, as the
/// process keeps it in its data folder.
fn config_with_secret(data: &Path) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\nsecret = \"{}\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.join("gate.key")),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

#[test]
fn a_form_opened_before_a_restart_posts_after_it() {
    let data = temp_dir("form-restart");
    let conf = config_with_secret(&data.0);
    let (door, addr) = open(&conf);
    let (pre, csrf) = form(addr);
    let _ = door.close(Duration::from_secs(2));

    let (door, addr) = open(&conf);
    let done = post(
        addr,
        "/sign-in",
        &[&pre],
        "same-origin",
        &sign_in_body(EMAIL, PASSWORD, &csrf),
    );
    assert_eq!(done.status, 303, "the old form still signs in: {done:?}");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_refused_form_says_it_expired() {
    let data = temp_dir("form-expired");
    let conf = config(&data.0);
    let (door, addr) = open(&conf);
    // The master secret is kept beside the database, with the site.
    let key = data.0.join("gate.key");
    assert!(key.is_file(), "{}", key.display());
    let (pre, _) = form(addr);
    let refused = post(
        addr,
        "/sign-in",
        &[&pre],
        "same-origin",
        &sign_in_body(EMAIL, PASSWORD, "not-a-token"),
    );
    assert_eq!(refused.status, 403, "{refused:?}");
    assert!(
        refused.body.contains("This form expired. Reload the page"),
        "{}",
        refused.body
    );
    assert!(
        !refused.body.contains("do not have access"),
        "{}",
        refused.body
    );

    // A post from another site is still refused as one.
    let forged = post(
        addr,
        "/sign-in",
        &[&pre],
        "cross-site",
        &sign_in_body(EMAIL, PASSWORD, "not-a-token"),
    );
    assert_eq!(forged.status, 403, "{forged:?}");
    assert!(!forged.body.contains("form expired"), "{}", forged.body);
    let _ = door.close(Duration::from_secs(2));
}

fn entry_body(kind: &str, slug: &str, was: &str, title: &str, body: &str, csrf: &str) -> String {
    format!(
        "kind={kind}&slug={}&was={}&title={}&summary=&date=2026-11-18&body={}&csrf_token={}",
        encode(slug),
        encode(was),
        encode(title),
        encode(body),
        encode(csrf)
    )
}

/// The `content` of the `<meta>` tag `attr`, or the `href` of the
/// canonical link, in a page.
fn meta_of(body: &str, attr: &str) -> Option<String> {
    let start = format!("{attr} content=\"");
    let at = body.find(&start)? + start.len();
    Some(body[at..at + body[at..].find('"')?].to_owned())
}

/// An entry's form with its status and publish time.
fn publish_body(kind: &str, slug: &str, title: &str, status: &str, at: &str, csrf: &str) -> String {
    format!(
        "{}&status={status}&publish_at={}",
        entry_body(kind, slug, slug, title, "Plans about zeppelins.", csrf),
        encode(at)
    )
}

#[test]
fn drafts_and_scheduled_entries_stay_off_the_site() {
    let data = temp_dir("drafts");
    let conf = config(&data.0);
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let csrf = get(addr, "/admin/new/post", &[&ed]).csrf();
    let edit = get(addr, "/admin/new/post", &[&ed]);
    assert!(
        edit.body.contains("name=\"status\"") && edit.body.contains("name=\"publish_at\""),
        "{}",
        edit.body
    );

    // A draft: saved, then its preview, never the public page.
    let saved = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &publish_body("post", "secret-plan", "Secret plan", "draft", "", &csrf),
    );
    assert_eq!(saved.status, 303, "{saved:?}");
    assert_eq!(
        saved.field("location"),
        Some("/admin/preview/posts/secret-plan")
    );
    let guest_view = |path: &str| get(addr, path, &[]);
    assert_eq!(guest_view("/posts/secret-plan").status, 404);
    assert!(!guest_view("/").body.contains("Secret plan"));
    let search = guest_view("/search?q=zeppelins");
    assert!(!search.body.contains("secret-plan"), "{}", search.body);

    // The editor sees it, marked, with a preview only editors open.
    let list = get(addr, "/admin", &[&ed]);
    assert!(
        list.body.contains("Secret plan") && list.body.contains("Draft"),
        "{}",
        list.body
    );
    assert!(
        list.body.contains("/admin/preview/posts/secret-plan"),
        "{}",
        list.body
    );
    let preview = get(addr, "/admin/preview/posts/secret-plan", &[&ed]);
    assert_eq!(preview.status, 200, "{preview:?}");
    assert!(preview.body.contains("Plans about zeppelins."));
    assert_eq!(preview.field("cache-control"), Some("no-store"));
    assert_eq!(preview.field("x-robots-tag"), Some("noindex"));
    assert!(
        preview.body.contains("content=\"noindex\""),
        "{}",
        preview.body
    );
    assert_eq!(
        guest_view("/admin/preview/posts/secret-plan").status,
        303,
        "sign in"
    );
    let member = sign_in(addr);
    assert_eq!(
        get(addr, "/admin/preview/posts/secret-plan", &[&member]).status,
        403
    );
    assert_eq!(
        get(addr, "/admin/preview/secret-plan", &[&ed]).status,
        404,
        "a post isn't previewed as a page"
    );
    let form = get(addr, "/admin/edit/secret-plan", &[&ed]);
    assert!(
        form.body.contains("<option value=\"draft\" selected>"),
        "{}",
        form.body
    );

    // Scheduled for later: off the site until then, listed with its time.
    let later = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &publish_body(
            "page",
            "launch",
            "Launch",
            "live",
            "2099-01-01T09:30",
            &csrf,
        ),
    );
    assert_eq!(later.status, 303, "{later:?}");
    assert_eq!(later.field("location"), Some("/admin/preview/launch"));
    assert_eq!(guest_view("/launch").status, 404);
    let list = get(addr, "/admin", &[&ed]);
    assert!(
        list.body.contains("Scheduled for 2099-01-01T09:30 UTC"),
        "{}",
        list.body
    );
    let bad = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &publish_body("page", "launch", "Launch", "live", "next week", &csrf),
    );
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(bad.body.contains("YYYY-MM-DDTHH:MM"), "{}", bad.body);

    // Both survive a restart as they were.
    let _ = door.close(Duration::from_secs(2));
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(get(addr, "/posts/secret-plan", &[]).status, 404);
    assert_eq!(get(addr, "/launch", &[]).status, 404);
    let list = get(addr, "/admin", &[&ed]);
    assert!(
        list.body.contains("Draft") && list.body.contains("Scheduled for 2099-01-01T09:30 UTC"),
        "{}",
        list.body
    );

    // Published: on the site, in search, and its preview link is a view.
    let csrf = get(addr, "/admin/new/post", &[&ed]).csrf();
    let live = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &publish_body("post", "secret-plan", "Secret plan", "live", "", &csrf),
    );
    assert_eq!(live.status, 303, "{live:?}");
    assert_eq!(live.field("location"), Some("/posts/secret-plan"));
    assert_eq!(get(addr, "/posts/secret-plan", &[]).status, 200);
    assert!(get(addr, "/", &[]).body.contains("Secret plan"));
    let search = get(addr, "/search?q=zeppelins", &[]);
    assert!(
        search.body.contains("/posts/secret-plan"),
        "{}",
        search.body
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn owner_only_fields_and_defaults_reach_only_the_editor() {
    let data = temp_dir("owner-fields");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
         [content.fields.post.hin]\ntype = \"text\"\nlabel = \"Hull number\"\nvisible = \"owner\"\norder = 1\n\n\
         [content.fields.post.city_only]\ntype = \"bool\"\nlabel = \"City only\"\ndefault = \"true\"\nvisible = \"owner\"\norder = 2\n\n\
         [content.fields.post.state]\ntype = \"state\"\nlabel = \"State\"\ndefault = \"FL\"\norder = 3\n\n\
         [content.fields.post.photos]\ntype = \"media_list\"\nlabel = \"Photos\"\nmax = 3\norder = 4\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let blank = get(addr, "/admin/new/post", &[&ed]);
    assert!(
        blank.body.contains("value=\"true\" checked"),
        "default on a new entry: {}",
        blank.body
    );
    assert!(
        blank.body.contains("<option value=\"FL\" selected>"),
        "{}",
        blank.body
    );
    assert!(
        blank.body.contains("Only editors see this."),
        "{}",
        blank.body
    );
    let csrf = blank.csrf();
    let save = |extra: &str| {
        post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}{extra}",
                entry_body("post", "boat", "", "A boat", "Body.", &csrf)
            ),
        )
    };
    let many = save("&f_photos=%2Fa.jpg%0A%2Fb.jpg%0A%2Fc.jpg%0A%2Fd.jpg");
    assert_eq!(many.status, 422, "{many:?}");
    assert!(
        many.body.contains("Photos holds at most 3 items"),
        "{}",
        many.body
    );
    // City only left unchecked: the form sends nothing for it.
    let saved = save("&f_hin=ABC123456789&f_state=tx&f_photos=%2Fa.jpg+%7C+The+lead%0A%2Fb.jpg");
    assert_eq!(saved.status, 303, "{saved:?}");

    let page = get(addr, "/posts/boat", &[]).body;
    assert!(
        !page.contains("ABC123456789"),
        "an owner-only value on the public page: {page}"
    );
    assert!(
        !page.contains("Hull number") && !page.contains("City only"),
        "{page}"
    );
    assert!(page.contains("<dt>State</dt><dd>TX</dd>"), "{page}");
    assert!(
        page.contains("<a href=\"/a.jpg\">The lead</a> <a href=\"/b.jpg\">/b.jpg</a>"),
        "{page}"
    );
    let form = get(addr, "/admin/edit/boat", &[&ed]).body;
    assert!(
        form.contains("value=\"ABC123456789\""),
        "the editor keeps it: {form}"
    );
    assert!(
        !form.contains("value=\"true\" checked"),
        "unchecked stays unchecked: {form}"
    );
    assert!(form.contains("/a.jpg | The lead\n/b.jpg"), "{form}");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_declared_kind_is_edited_served_at_its_path_and_kept() {
    let data = temp_dir("kinds");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let text = |template: &str| {
        format!(
            "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
             [content.kind.listing]\nlabel = \"Boat listing\"\npath = \"/boat/\"\ntemplate = \"{template}\"\nslug = [\"year\", \"make\"]\n\n\
             [content.fields.listing.year]\ntype = \"number\"\nlabel = \"Year\"\norder = 1\n\n\
             [content.fields.listing.make]\ntype = \"text\"\nlabel = \"Make\"\norder = 2\n",
            slash(&theme),
            slash(&data.0.join("nex"))
        )
    };
    // The theme must have the kind's template.
    let missing = Config::from_text(&text("listing")).expect("config");
    let Err(e) = wasp::wire(&missing) else {
        panic!("a kind without its template is refused");
    };
    assert!(e.contains("the theme has no `listing` template"), "{e}");

    let conf = Config::from_text(&text("post")).expect("config");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(
        list.contains("<a href=\"/admin/new/listing\">New Boat listing</a>"),
        "{list}"
    );
    let blank = get(addr, "/admin/new/listing", &[&ed]);
    assert_eq!(blank.status, 200, "{blank:?}");
    assert!(blank.body.contains("name=\"f_make\""), "{}", blank.body);
    // The form a browser sends: the kind fixed, the slug left to the fields.
    assert!(
        blank
            .body
            .contains("<input type=\"hidden\" name=\"kind\" value=\"listing\">")
            && !blank.body.contains("<option value=\"post\""),
        "{}",
        blank.body
    );
    assert!(
        blank.body.contains(
            "<label>Slug <input name=\"slug\" value=\"\" pattern=\"[a-z0-9-]+\"></label>"
        ) && blank
            .body
            .contains("Left empty, it's made from Year, Make."),
        "{}",
        blank.body
    );
    assert_eq!(get(addr, "/admin/new/ship", &[&ed]).status, 404);
    let csrf = blank.csrf();
    // No slug typed: it is made from the year and the make.
    let saved = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &format!(
            "{}&f_year=2021&f_make=Cigarette+Racing",
            entry_body("listing", "", "", "A fast boat", "Twin engines.", &csrf)
        ),
    );
    assert_eq!(saved.status, 303, "{saved:?}");
    assert_eq!(saved.field("location"), Some("/boat/2021-cigarette-racing"));
    let page = get(addr, "/boat/2021-cigarette-racing", &[]);
    assert_eq!(page.status, 200, "{page:?}");
    assert!(
        page.body.contains("A fast boat")
            && page.body.contains("<dt>Make</dt><dd>Cigarette Racing</dd>"),
        "{}",
        page.body
    );
    assert_eq!(
        get(addr, "/2021-cigarette-racing", &[]).status,
        404,
        "not among the pages"
    );
    assert_eq!(get(addr, "/boat/nothing", &[]).status, 404);
    // A second one with the same fields gets its own slug.
    let again = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &format!(
            "{}&f_year=2021&f_make=Cigarette+Racing",
            entry_body("listing", "", "", "Another", "Body.", &csrf)
        ),
    );
    assert_eq!(
        again.field("location"),
        Some("/boat/2021-cigarette-racing-2"),
        "{again:?}"
    );
    // A draft opens its preview, for editors only.
    let draft = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &publish_body("listing", "quiet-boat", "Quiet", "draft", "", &csrf),
    );
    assert_eq!(
        draft.field("location"),
        Some("/admin/preview/listing/quiet-boat"),
        "{draft:?}"
    );
    assert_eq!(get(addr, "/boat/quiet-boat", &[]).status, 404);
    assert_eq!(
        get(addr, "/admin/preview/listing/quiet-boat", &[&ed]).status,
        200
    );
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(
        list.contains("/admin/preview/listing/quiet-boat\">Preview</a>"),
        "{list}"
    );
    let _ = door.close(Duration::from_secs(2));

    // Kept by the store across a restart, edited and removed.
    let (door, addr) = open(&conf);
    assert_eq!(get(addr, "/boat/2021-cigarette-racing", &[]).status, 200);
    let form = get(addr, "/admin/edit/2021-cigarette-racing", &[&ed]);
    assert_eq!(form.status, 200, "{form:?}");
    assert!(
        form.body.contains("value=\"Cigarette Racing\""),
        "{}",
        form.body
    );
    // Saved from its edit form, it stays a listing; the slug is typed now.
    assert!(
        form.body
            .contains("<input type=\"hidden\" name=\"kind\" value=\"listing\">")
            && form.body.contains("pattern=\"[a-z0-9-]+\" required>"),
        "{}",
        form.body
    );
    let kept = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &format!(
            "{}&f_year=2021&f_make=Cigarette+Racing",
            entry_body(
                "listing",
                "2021-cigarette-racing",
                "2021-cigarette-racing",
                "A fast boat, again",
                "Twin engines.",
                &form.csrf()
            )
        ),
    );
    assert_eq!(
        kept.field("location"),
        Some("/boat/2021-cigarette-racing"),
        "{kept:?}"
    );
    let form = get(addr, "/admin/edit/2021-cigarette-racing", &[&ed]);
    let gone = post(
        addr,
        "/admin/delete",
        &[&ed],
        "same-origin",
        &format!(
            "slug=2021-cigarette-racing&csrf_token={}",
            encode(&form.csrf())
        ),
    );
    assert_eq!(gone.status, 303, "{gone:?}");
    assert_eq!(get(addr, "/boat/2021-cigarette-racing", &[]).status, 404);
    let _ = door.close(Duration::from_secs(2));
    let (door, addr) = open(&conf);
    assert_eq!(
        get(addr, "/boat/2021-cigarette-racing", &[]).status,
        404,
        "removed from the store"
    );
    assert_eq!(get(addr, "/boat/2021-cigarette-racing-2", &[]).status, 200);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_kind_with_owners_moves_through_its_statuses() {
    let data = temp_dir("statuses");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
         [content.kind.listing]\nlabel = \"Boat listing\"\npath = \"/boat/\"\ntemplate = \"post\"\nowners = true\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let blank = get(addr, "/admin/new/listing", &[&ed]);
    assert!(
        blank
            .body
            .contains("<option value=\"draft\" selected>Draft")
            && blank.body.contains("<option value=\"removed\">Removed")
            && !blank.body.contains(">Published</option>"),
        "{}",
        blank.body
    );
    let csrf = blank.csrf();
    let save = |status: &str, was: &str| {
        post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}&status={status}&publish_at=",
                entry_body(
                    "listing",
                    "fast-boat",
                    was,
                    "A fast boat",
                    "Twin engines.",
                    &csrf
                )
            ),
        )
    };
    let r = save("review", "");
    assert_eq!(r.status, 303, "{r:?}");
    assert_eq!(
        r.field("location"),
        Some("/admin/preview/listing/fast-boat")
    );
    assert_eq!(
        get(addr, "/boat/fast-boat", &[]).status,
        404,
        "in review: off the site"
    );
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(list.contains("<td>In review</td>"), "{list}");
    for status in ["live", "pending", "sold"] {
        let r = save(status, "fast-boat");
        assert_eq!(
            r.field("location"),
            Some("/boat/fast-boat"),
            "{status}: {r:?}"
        );
        let page = get(addr, "/boat/fast-boat", &[]);
        assert_eq!(page.status, 200, "{status}: on the site");
    }
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(list.contains("<td>Sold</td>"), "{list}");
    let form = get(addr, "/admin/edit/fast-boat", &[&ed]).body;
    assert!(
        form.contains("<option value=\"sold\" selected>Sold"),
        "{form}"
    );
    assert_eq!(save("archived", "fast-boat").status, 422, "not a status");
    let r = save("removed", "fast-boat");
    assert_eq!(r.status, 303, "{r:?}");
    assert_eq!(
        get(addr, "/boat/fast-boat", &[]).status,
        410,
        "removed: gone"
    );
    assert_eq!(get(addr, "/boat/never-was", &[]).status, 404);
    let _ = door.close(Duration::from_secs(2));

    // Kept across a restart.
    let (door, addr) = open(&conf);
    assert_eq!(get(addr, "/boat/fast-boat", &[]).status, 410);
    let form = get(addr, "/admin/edit/fast-boat", &[&ed]).body;
    assert!(
        form.contains("<option value=\"removed\" selected>Removed"),
        "{form}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_listing_search_shows_what_is_live_and_says_so_when_it_cant() {
    let data = temp_dir("listing-search");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let text = |search: &str| {
        format!(
            "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\nlisting_searches_per_minute = 14\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
             [content.kind.listing]\nlabel = \"Boats\"\npath = \"/boat/\"\ntemplate = \"post\"\nowners = true\n\n\
             [content.fields.listing.make]\ntype = \"select\"\nlabel = \"Make\"\noptions = [\"Mercury\", \"Yamaha\"]\n\n\
             [content.fields.listing.price]\ntype = \"number\"\nlabel = \"Price\"\nwhole = true\nmin = 500\n\n\
             [content.search.listing]\npath = \"/boats/\"\nfilters = [\"make\"]\nranges = [\"price\"]\nsorts = [\"price\", \"-price\"]\n{search}",
            slash(&theme),
            slash(&data.0.join("nex"))
        )
    };
    // The theme must have the search's template.
    let missing = Config::from_text(&text("template = \"boats\"\n")).expect("config");
    let Err(e) = wasp::wire(&missing) else {
        panic!("a search without its template is refused");
    };
    assert!(e.contains("the theme has no `boats` template"), "{e}");

    let conf = Config::from_text(&text("")).expect("config");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let csrf = get(addr, "/admin/new/listing", &[&ed]).csrf();
    let save = |slug: &str, was: &str, status: &str, make: &str, price: &str| {
        let r = post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}&status={status}&publish_at=&f_make={make}&f_price={price}",
                entry_body("listing", slug, was, slug, "A boat.", &csrf)
            ),
        );
        assert_eq!(r.status, 303, "{slug}: {r:?}");
    };
    save("blue", "", "live", "Mercury", "30000");
    save("red", "", "live", "Yamaha", "20000");
    save("grey", "", "review", "Mercury", "10000");
    save("gold", "", "sold", "Mercury", "90000");
    let searches = std::cell::Cell::new(0);
    let search = |target: &str, tag: &str| {
        searches.set(searches.get() + 1);
        let t = if tag.is_empty() {
            String::new()
        } else {
            format!("If-None-Match: {tag}\r\n")
        };
        send(
            addr,
            &format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{t}Connection: close\r\n\r\n"),
        )
    };
    // Live only: review and sold stay out, cheapest first.
    let all = search("/boats", "");
    assert_eq!(all.status, 200, "{all:?}");
    assert!(all.body.contains("2 found"), "{}", all.body);
    let (b, r) = (all.body.find("/boat/blue"), all.body.find("/boat/red"));
    assert!(r.is_some() && b.is_some() && r < b, "{}", all.body);
    assert!(!all.body.contains("/boat/grey") && !all.body.contains("/boat/gold"));
    assert_eq!(all.field("cache-control"), Some("no-cache"));
    assert!(!all.body.contains("noindex"), "the plain page is indexed");
    // Unchanged since: 304 on its tag.
    let tag = all.field("etag").expect("a tag").to_owned();
    assert_eq!(search("/boats", &tag).status, 304);
    // A query: filtered, and kept out of search engines.
    let merc = search("/boats?make=Mercury&sort=-price", "");
    assert!(merc.body.contains("1 found") && merc.body.contains("/boat/blue"));
    assert!(merc.body.contains("noindex, follow"), "{}", merc.body);
    // Hidden: gone at once, and the old tag no longer holds.
    save("blue", "blue", "review", "Mercury", "30000");
    let after = search("/boats", &tag);
    assert_eq!(after.status, 200);
    assert!(after.body.contains("1 found") && !after.body.contains("/boat/blue"));
    // Too many from one address: told to wait, never "nothing found".
    let mut limited = None;
    for _ in 0..20 {
        let r = search("/boats?make=Yamaha", "");
        if r.status == 429 {
            limited = Some(r);
            break;
        }
    }
    let limited = limited.expect("limited");
    assert_eq!(searches.get(), 15, "the 15th of 14 a minute");
    assert!(limited.field("retry-after").is_some());
    // Never kept, never tagged, and the limit comes before any 304.
    assert_eq!(limited.field("cache-control"), Some("no-store"));
    assert!(limited.field("etag").is_none());
    let tag = after.field("etag").expect("a tag").to_owned();
    assert_eq!(search("/boats", &tag).status, 429);
    assert!(
        limited.body.contains("Too many searches") && !limited.body.contains("Nothing matches"),
        "{}",
        limited.body
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn an_entry_search_leaves_out_is_shown_to_its_editors() {
    let data = temp_dir("listing-left-out");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let text = |whole: bool| {
        let search = if whole {
            "[content.search.listing]\npath = \"/boats/\"\nranges = [\"hours\"]\n"
        } else {
            ""
        };
        Config::from_text(&format!(
            "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
             [content.kind.listing]\nlabel = \"Boats\"\npath = \"/boat/\"\ntemplate = \"post\"\nowners = true\n\n\
             [content.fields.listing.hours]\ntype = \"number\"\nlabel = \"Hours\"\n{}\n{search}",
            slash(&theme),
            slash(&data.0.join("nex")),
            if whole { "whole = true\n" } else { "" }
        ))
        .expect("config")
    };
    // Saved while hours could be a decimal.
    let (door, addr) = open(&text(false));
    let ed = sign_in_as(addr, EDITOR);
    let csrf = get(addr, "/admin/new/listing", &[&ed]).csrf();
    let r = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &format!(
            "{}&status=live&publish_at=&f_hours=120.5",
            entry_body("listing", "worn", "", "Worn", "A boat.", &csrf)
        ),
    );
    assert_eq!(r.status, 303, "{r:?}");
    let _ = door.close(Duration::from_secs(2));
    // Now search needs it whole: on the site, out of search, and said so.
    let (door, addr) = open(&text(true));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(get(addr, "/boat/worn", &[]).status, 200);
    assert!(get(addr, "/boats", &[]).body.contains("0 found"));
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(
        list.contains("Not in search")
            && list.contains(
                "<a href=\"/admin/edit/worn\">worn</a>: `hours` is `120.5`, not a whole number"
            ),
        "{list}"
    );
    let form = get(addr, "/admin/edit/worn", &[&ed]).body;
    assert!(
        form.contains("This entry can&#39;t be found in search: `hours` is `120.5`")
            || form.contains("This entry can't be found in search: `hours` is `120.5`"),
        "{form}"
    );
    // Fixed: in search, off the list.
    let csrf = get(addr, "/admin/edit/worn", &[&ed]).csrf();
    let r = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &format!(
            "{}&status=live&publish_at=&f_hours=120",
            entry_body("listing", "worn", "worn", "Worn", "A boat.", &csrf)
        ),
    );
    assert_eq!(r.status, 303, "{r:?}");
    assert!(get(addr, "/boats", &[]).body.contains("1 found"));
    assert!(!get(addr, "/admin", &[&ed]).body.contains("Not in search"));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn declared_fields_are_edited_kept_and_shown() {
    let data = temp_dir("fields");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
         [content.fields.post.author]\ntype = \"text\"\nlabel = \"Author\"\nrequired = true\nhelp = \"Who wrote it\"\norder = 1\n\n\
         [content.fields.post.size]\ntype = \"select\"\nlabel = \"Size\"\noptions = [\"small\", \"large\"]\norder = 2\n\n\
         [content.fields.post.featured]\ntype = \"bool\"\nlabel = \"Featured\"\norder = 3\n\n\
         [content.fields.post.source]\ntype = \"url\"\nlabel = \"Source\"\norder = 4\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let blank = get(addr, "/admin/new/post", &[&ed]);
    assert!(blank.body.contains("name=\"f_author\""), "{}", blank.body);
    assert!(blank.body.contains("Who wrote it"), "{}", blank.body);
    assert!(
        blank
            .body
            .contains("<option value=\"large\">large</option>"),
        "{}",
        blank.body
    );
    let csrf = blank.csrf();
    let save = |extra: &str| {
        post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}{extra}",
                entry_body("post", "fielded", "", "With fields", "Body.", &csrf)
            ),
        )
    };
    let missing = save("&f_size=small");
    assert_eq!(missing.status, 422, "author is required: {missing:?}");
    assert!(
        missing.body.contains("Author is required"),
        "{}",
        missing.body
    );
    assert!(
        missing.body.contains("<option value=\"small\" selected>"),
        "kept: {}",
        missing.body
    );
    let bad = save("&f_author=Ann&f_size=huge");
    assert_eq!(bad.status, 422);
    assert!(bad.body.contains("Size must be one of"), "{}", bad.body);
    let unknown = save("&f_author=Ann&f_colour=red");
    assert_eq!(unknown.status, 422, "{unknown:?}");
    let saved = save("&f_author=Ann+Smith&f_size=large&f_featured=true&f_source=%2Fabout");
    assert_eq!(saved.status, 303, "{saved:?}");

    let page = get(addr, "/posts/fielded", &[]).body;
    assert!(page.contains("<dt>Author</dt><dd>Ann Smith</dd>"), "{page}");
    assert!(page.contains("<dt>Size</dt><dd>large</dd>"), "{page}");
    assert!(page.contains("<dt>Featured</dt><dd>yes</dd>"), "{page}");
    assert!(
        page.contains("<dt>Source</dt><dd><a href=\"/about\">/about</a></dd>"),
        "{page}"
    );
    let form = get(addr, "/admin/edit/fielded", &[&ed]).body;
    assert!(form.contains("value=\"Ann Smith\""), "{form}");
    assert!(form.contains("value=\"true\" checked"), "{form}");
    let _ = door.close(Duration::from_secs(2));

    // Kept by the store across a restart.
    let (door, addr) = open(&conf);
    let page = get(addr, "/posts/fielded", &[]).body;
    assert!(page.contains("<dt>Author</dt><dd>Ann Smith</dd>"), "{page}");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn the_page_with_the_slug_home_is_the_home_page() {
    let data = temp_dir("home");
    let conf = config(&data.0);
    let (door, addr) = open(&conf);
    let before = get(addr, "/", &[]);
    assert_eq!(before.status, 200, "{before:?}");
    assert!(before.body.contains("<h1>Home</h1>"), "{}", before.body);
    let ed = sign_in_as(addr, EDITOR);
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(list.contains("/admin/new/page?slug=home"), "{list}");
    let blank = get(addr, "/admin/new/page?slug=home", &[&ed]);
    assert!(blank.body.contains("value=\"home\""), "{}", blank.body);
    let csrf = blank.csrf();
    let saved = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &entry_body("page", "home", "", "Welcome", "Hello <there>.", &csrf),
    );
    assert_eq!(saved.status, 303, "{saved:?}");
    assert_eq!(saved.field("location"), Some("/"));
    // Shown at the root at once (the guests' copy is dropped on a save).
    let home = get(addr, "/", &[]);
    assert!(home.body.contains("<h1>Welcome</h1>"), "{}", home.body);
    assert!(
        home.body.contains("<p>Hello &lt;there&gt;.</p>"),
        "{}",
        home.body
    );
    let moved = get(addr, "/home", &[]);
    assert_eq!(moved.status, 301, "{moved:?}");
    assert_eq!(moved.field("location"), Some("/"));
    let list = get(addr, "/admin", &[&ed]).body;
    assert!(list.contains("/admin/edit/home"), "{list}");
    let form = get(addr, "/admin/edit/home", &[&ed]).body;
    assert!(form.contains("Hello &lt;there&gt;."), "{form}");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn the_editor_sets_the_search_and_sharing_fields() {
    let data = temp_dir("meta");
    let conf = config(&data.0);
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let csrf = get(addr, "/admin/new/post", &[&ed]).csrf();
    let save = |slug: &str, meta: &str| {
        post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}{meta}",
                entry_body("post", slug, "", "Plain title", "Body.", &csrf)
                    .replace("summary=&", "summary=The+summary&")
            ),
        )
    };
    let saved = save(
        "with-meta",
        "&seo_title=Search+title&description=A%0D%0Asearch+line&canonical=%2Felsewhere&robots=NoIndex+%2CNOFOLLOW&og_title=&og_description=&og_image=%2Fstatic%2Fcard.png&twitter_card=",
    );
    assert_eq!(saved.status, 303, "{saved:?}");
    let page = get(addr, "/posts/with-meta", &[]).body;
    assert!(page.contains("<title>Search title | "), "{page}");
    assert_eq!(
        meta_of(&page, "name=\"description\"").as_deref(),
        Some("A search line")
    );
    assert!(
        page.contains("<link rel=\"canonical\" href=\"/elsewhere\">"),
        "{page}"
    );
    assert_eq!(
        meta_of(&page, "name=\"robots\"").as_deref(),
        Some("noindex, nofollow")
    );
    assert_eq!(
        meta_of(&page, "property=\"og:type\"").as_deref(),
        Some("article")
    );
    assert_eq!(
        meta_of(&page, "property=\"og:title\"").as_deref(),
        Some("Search title")
    );
    assert_eq!(
        meta_of(&page, "property=\"og:description\"").as_deref(),
        Some("A search line")
    );
    assert_eq!(
        meta_of(&page, "property=\"og:image\"").as_deref(),
        Some("/static/card.png")
    );
    assert_eq!(
        meta_of(&page, "name=\"twitter:card\"").as_deref(),
        Some("summary_large_image")
    );
    // The editor shows them again.
    let form = get(addr, "/admin/edit/with-meta", &[&ed]).body;
    assert!(form.contains("value=\"Search title\""), "{form}");
    assert!(
        form.contains("<option value=\"noindex, nofollow\" selected>"),
        "{form}"
    );

    // Nothing set: the title and summary stand in, and the entry's own
    // address is canonical.
    assert_eq!(save("plain", "").status, 303);
    let page = get(addr, "/posts/plain", &[]).body;
    assert!(page.contains("<title>Plain title | "), "{page}");
    assert_eq!(
        meta_of(&page, "name=\"description\"").as_deref(),
        Some("The summary")
    );
    assert!(
        page.contains("<link rel=\"canonical\" href=\"/posts/plain\">"),
        "{page}"
    );
    assert!(meta_of(&page, "name=\"robots\"").is_none(), "{page}");
    assert_eq!(
        meta_of(&page, "property=\"og:title\"").as_deref(),
        Some("Plain title")
    );
    assert_eq!(
        meta_of(&page, "name=\"twitter:card\"").as_deref(),
        Some("summary")
    );
    // The home page names itself canonical.
    assert!(
        get(addr, "/", &[])
            .body
            .contains("<link rel=\"canonical\" href=\"/\">")
    );

    // A canonical address that is not one, or an unknown directive, is
    // refused with the form kept.
    for (bad, says) in [
        ("&canonical=javascript%3Aalert(1)", "canonical address"),
        ("&canonical=%2F%2Fevil.example", "canonical address"),
        ("&og_image=%2Fa+b.png", "sharing image"),
        ("&robots=noarchive", "robots must be"),
        ("&twitter_card=player", "card must be"),
    ] {
        let refused = save("refused", bad);
        assert_eq!(refused.status, 422, "{bad}: {refused:?}");
        assert!(refused.body.contains(says), "{bad}: {}", refused.body);
    }
    drop(door);
}

#[test]
fn the_editor_writes_renames_and_removes_content() {
    let data = temp_dir("editor");
    let conf = config(&data.0);
    let (door, addr, pages) = open_cached(&conf);

    // Guests are sent to sign in; a member without the editor role is refused.
    assert_eq!(get(addr, "/admin", &[]).status, 303);
    let member = sign_in(addr);
    assert_eq!(get(addr, "/admin", &[&member]).status, 403);
    let account = get(addr, "/account", &[&member]);
    assert!(
        !account.body.contains("Edit the content"),
        "{}",
        account.body
    );

    let ed = sign_in_as(addr, EDITOR);
    let account = get(addr, "/account", &[&ed]);
    assert!(
        account.body.contains("Edit the content"),
        "{}",
        account.body
    );
    let list = get(addr, "/admin", &[&ed]);
    assert_eq!(list.status, 200, "{list:?}");
    assert_eq!(list.field("cache-control"), Some("no-store"));
    assert!(list.body.contains("The passport"), "{}", list.body);
    // The admin pages come from the built-in admin theme, under their own
    // content security policy.
    assert!(
        list.body.contains("/admin/static/admin.css"),
        "{}",
        list.body
    );
    assert_eq!(
        list.field("content-security-policy"),
        Some(wasp::theme::ADMIN_CSP)
    );
    let css = get(addr, "/admin/static/admin.css", &[]);
    assert_eq!(css.status, 200, "{css:?}");
    assert_eq!(css.field("content-type"), Some("text/css; charset=utf-8"));

    // A new page: saved, then served at its own path, escaped. The body's
    // line breaks are CRLF, as a browser sends a textarea's.
    let blank = get(addr, "/admin/new/page", &[&ed]);
    assert_eq!(blank.status, 200, "{blank:?}");
    let csrf = blank.csrf();
    let saved = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &entry_body(
            "page",
            "contact",
            "",
            "Contact",
            "Write <b>to</b> us.\r\n\r\nSecond.",
            &csrf,
        ),
    );
    assert_eq!(saved.status, 303, "{saved:?}");
    assert_eq!(saved.field("location"), Some("/contact"));
    let page = get(addr, "/contact", &[]);
    assert_eq!(page.status, 200, "{page:?}");
    let hits = pages.stats().hits;
    assert_eq!(get(addr, "/contact", &[]).body, page.body);
    assert_eq!(pages.stats().hits, hits + 1, "the guest copy");
    assert!(
        page.body
            .contains("<p>Write &lt;b&gt;to&lt;/b&gt; us.</p><p>Second.</p>"),
        "{}",
        page.body
    );

    // Refused with the form again: a bad slug, a slug another entry has, a
    // post from another site.
    let bad = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &entry_body("page", "Not A Slug", "", "Bad", "x", &csrf),
    );
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(bad.body.contains("lowercase letters"), "{}", bad.body);
    assert!(
        bad.body.contains("value=\"Not A Slug\""),
        "kept: {}",
        bad.body
    );
    let taken = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &entry_body("page", "about", "", "About again", "x", &csrf),
    );
    assert_eq!(taken.status, 422, "{taken:?}");
    let forged = post(
        addr,
        "/admin/save",
        &[&ed],
        "cross-site",
        &entry_body("page", "evil", "", "Evil", "x", &csrf),
    );
    assert_eq!(forged.status, 403, "{forged:?}");
    let by_member = post(
        addr,
        "/admin/save",
        &[&member],
        "same-origin",
        &entry_body("page", "evil", "", "Evil", "x", &csrf),
    );
    assert_ne!(by_member.status, 303, "{by_member:?}");
    assert_eq!(get(addr, "/evil", &[]).status, 404);

    // Edited and renamed: the old path is gone.
    let form = get(addr, "/admin/edit/contact", &[&ed]);
    assert_eq!(form.status, 200, "{form:?}");
    assert!(
        form.body.contains("Write &lt;b&gt;to&lt;/b&gt; us."),
        "{}",
        form.body
    );
    let csrf = form.csrf();
    let renamed = post(
        addr,
        "/admin/save",
        &[&ed],
        "same-origin",
        &entry_body("page", "write-to-us", "contact", "Contact", "Here.", &csrf),
    );
    assert_eq!(renamed.status, 303, "{renamed:?}");
    // The save dropped every guest copy: the old path is gone at once.
    assert_eq!(get(addr, "/contact", &[]).status, 404);
    assert_eq!(get(addr, "/write-to-us", &[]).status, 200);
    let _ = door.close(Duration::from_secs(2));

    // Kept across a restart, then removed.
    let (door, addr) = open(&conf);
    assert_eq!(get(addr, "/write-to-us", &[]).status, 200);
    let form = get(addr, "/admin/edit/write-to-us", &[&ed]);
    assert_eq!(form.status, 200, "{form:?}");
    let gone = post(
        addr,
        "/admin/delete",
        &[&ed],
        "same-origin",
        &format!("slug=write-to-us&csrf_token={}", encode(&form.csrf())),
    );
    assert_eq!(gone.status, 303, "{gone:?}");
    assert_eq!(gone.field("location"), Some("/admin"));
    assert_eq!(get(addr, "/write-to-us", &[]).status, 404);
    let _ = door.close(Duration::from_secs(2));
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("dir");
    for e in std::fs::read_dir(src).expect("read") {
        let e = e.expect("entry");
        let to = dst.join(e.file_name());
        if e.file_type().expect("type").is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), &to).expect("copy");
        }
    }
}

/// The site with its theme in `theme` and `admin` added to the config.
fn config_with_themes(data: &Path, theme: &Path, admin: &str) -> Config {
    Config::from_text(&format!(
        "[site]
theme = \"{}\"
theme_poll = \"0s\"

[auth]
store = \"nex\"

[content]
store = \"nex\"

[nex]
path = \"{}\"
lock_wait = \"0s\"

[admin]
{admin}
",
        slash(theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

#[test]
fn error_pages_follow_the_errors_table_and_admin_errors_use_the_admin_theme() {
    let data = temp_dir("errors");
    let theme = data.0.join("theme");
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default"),
        &theme,
    );
    std::fs::write(
        theme.join("errors/error/gone.html"),
        "<p>gone: {{ error.status }} {{ error.message }} [{{ error.code }}]</p>",
    )
    .expect("template");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n[auth]\nstore = \"nex\"\n[content]\nstore = \"nex\"\n[nex]\npath = \"{}\"\n\
         [errors.404]\nmessage = \"Nothing lives at this address.\"\ntemplate = \"error/gone\"\n\
         [errors.4xx]\nmessage = \"That request was not right.\"\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    let (door, addr) = open(&conf);

    // The site: the configured template and message.
    let missing = get(addr, "/no/such/page", &[]);
    assert_eq!(missing.status, 404);
    assert!(
        missing
            .body
            .contains("gone: 404 Nothing lives at this address."),
        "{}",
        missing.body
    );

    // Under /admin: the admin theme's error page, with the handler's own
    // message and its code.
    let ed = sign_in_as(addr, EDITOR);
    let unknown = get(addr, "/admin/edit/no-such-entry", &[&ed]);
    assert_eq!(unknown.status, 404, "{unknown:?}");
    assert!(
        unknown.body.contains("/admin/static/admin.css"),
        "{}",
        unknown.body
    );
    assert!(
        !unknown.body.contains("gone:"),
        "never the site theme's page"
    );
    assert!(
        unknown.body.contains("No post or page has that slug."),
        "{}",
        unknown.body
    );
    assert!(unknown.body.contains("(admin.unknown)"), "{}", unknown.body);
    let _ = door.close(Duration::from_secs(2));

    // A rule naming a page the theme lacks stops the boot.
    let bad = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n[auth]\nstore = \"nex\"\n[nex]\npath = \"{}\"\n[errors.5xx]\ntemplate = \"error/oops\"\n",
        slash(&theme),
        slash(&data.0.join("nex2"))
    ))
    .expect("config");
    let e = wasp::wire(&bad).expect_err("missing template");
    assert!(e.contains("errors/error/oops.html"), "{e}");
}

#[test]
fn a_log_rule_gets_what_the_site_noted() {
    let data = temp_dir("log-rule");
    let file = data.0.join("errors.log");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n[auth]\nstore = \"nex\"\n[content]\nstore = \"nex\"\n[nex]\npath = \"{}\"\n\
         [log_rule.client_errors]\ncodes = [\"404\"]\nfields = [\"path\", \"status\", \"code\", \"message\", \"request\", \"user\"]\ndestination = \"file:{}\"\n",
        slash(&theme),
        slash(&data.0.join("nex")),
        slash(&file)
    ))
    .expect("config");
    let wiring = wasp::wire(&conf).expect("wiring");
    let auth = NexAuth::new(wiring.nex.clone().expect("nex-db"));
    auth.ensure_account(EDITOR, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("editor");
    let rules = gateway_io::LogRules::from_config(&conf).expect("rules");
    let access = gateway_io::AccessLog::with_writer_and_rules(|_| {}, rules).expect("log");
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        ..Settings::default()
    };
    let door = Door::open_with(
        wiring.core,
        &settings,
        UrgentLine::detached(),
        web,
        gateway_io::Extras {
            access: Some(access),
            ..gateway_io::Extras::default()
        },
    )
    .expect("opens");
    let addr = door.local_addr().expect("addr");
    let ed = sign_in_as(addr, EDITOR);
    let page = get(addr, "/admin/edit/nothing-here", &[&ed]);
    assert_eq!(page.status, 404);
    let reference = {
        let at = page.body.find("Reference: ").expect("reference") + 11;
        page.body[at..at + 16].to_owned()
    };
    let until = Instant::now() + Duration::from_secs(5);
    let line = loop {
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        if let Some(l) = text
            .lines()
            .find(|l| l.contains("/admin/edit/nothing-here"))
        {
            break l.to_owned();
        }
        assert!(Instant::now() < until, "no line: {text}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(line.contains("\"code\":\"admin.unknown\""), "{line}");
    assert!(line.contains("No post or page has that slug."), "{line}");
    assert!(
        line.contains(&format!("\"request\":\"{reference}\"")),
        "{line}"
    );
    assert!(
        !line.contains("\"user\":\"\""),
        "the editor's account: {line}"
    );
    assert!(
        !line.contains(EDITOR),
        "an account id, never an email: {line}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_site_theme_cannot_replace_the_admin_pages() {
    let data = temp_dir("admin-split");
    let site = data.0.join("site-theme");
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default"),
        &site,
    );
    // A site theme that tries: its own admin templates, by both names.
    for name in ["admin.html", "admin/list.html"] {
        let path = site.join("pages").join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, "SITE THEME ADMIN <script>alert(1)</script>").expect("write");
    }
    let conf = config_with_themes(&data.0, &site, "");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);
    let list = get(addr, "/admin", &[&ed]);
    assert_eq!(list.status, 200, "{list:?}");
    assert!(!list.body.contains("SITE THEME ADMIN"), "{}", list.body);
    assert!(
        list.body.contains("/admin/static/admin.css"),
        "{}",
        list.body
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_custom_admin_theme_needs_the_operator_to_allow_it() {
    let data = temp_dir("admin-custom");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let admin = data.0.join("admin-theme");
    copy_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("admin"), &admin);
    std::fs::write(
        admin.join("pages/list.html"),
        "{% extends \"base\" %}{% block content %}CUSTOM ADMIN{% endblock %}",
    )
    .expect("write");
    let refused = config_with_themes(&data.0, &theme, &format!("theme = \"{}\"", slash(&admin)));
    let err = wasp::wire(&refused).expect_err("refused without custom_theme");
    assert!(err.contains("admin.custom_theme"), "{err}");

    let allowed = config_with_themes(
        &data.0,
        &theme,
        &format!(
            "theme = \"{}\"
custom_theme = true",
            slash(&admin)
        ),
    );
    let (door, addr) = open(&allowed);
    let ed = sign_in_as(addr, EDITOR);
    let list = get(addr, "/admin", &[&ed]);
    assert_eq!(list.status, 200, "{list:?}");
    assert!(list.body.contains("CUSTOM ADMIN"), "{}", list.body);
    let css = get(addr, "/admin/static/admin.css", &[]);
    assert_eq!(css.status, 200, "the custom theme's static folder: {css:?}");
    let _ = door.close(Duration::from_secs(2));
}

/// A small PNG that holds `note` in a text chunk (the checksums are not
/// checked on upload).
fn tiny_png(note: &[u8]) -> Vec<u8> {
    let chunk = |kind: &[u8; 4], data: &[u8]| {
        let mut c = u32::try_from(data.len())
            .expect("len")
            .to_be_bytes()
            .to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&[0, 0, 0, 0]);
        c
    };
    let mut b = vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10];
    b.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    // Told apart by its data: text chunks are taken out when it is kept.
    b.extend(chunk(b"IDAT", note));
    b.extend(chunk(b"IEND", b""));
    b
}

/// The entry form as the editor sends it with a picture:
/// `multipart/form-data`, the text fields, then `picture` (when given).
fn save_with_picture(
    addr: SocketAddr,
    cookie: &str,
    fields: &[(&str, &str)],
    picture: Option<(&str, &[u8])>,
) -> Got {
    let b = "wasptestboundary";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
                .as_bytes(),
        );
    }
    if let Some((filename, bytes)) = picture {
        body.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"picture\"; filename=\"{filename}\"\r\nContent-Type: image/png\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{b}--\r\n").as_bytes());
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut req = format!(
        "POST /admin/save HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: multipart/form-data; boundary={b}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    s.write_all(&req).expect("write");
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

#[test]
fn a_picture_added_in_the_editor_shows_in_the_post_and_is_served_by_its_hash() {
    let data = temp_dir("pictures");
    let mut text = String::new();
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    text.push_str(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\npicture_max_kb = 1\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n[blobs]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.0.join("nex")),
        slash(&data.0.join("blobs")),
    ));
    let conf = Config::from_text(&text).expect("config");
    let (door, addr) = open(&conf);
    let ed = sign_in_as(addr, EDITOR);

    // The form asks for a picture and says how big it may be.
    let page = get(addr, "/admin/new/post", &[&ed]);
    assert!(
        page.body.contains("enctype=\"multipart/form-data\""),
        "{}",
        page.body
    );
    assert!(page.body.contains("name=\"picture\""), "{}", page.body);
    assert!(page.body.contains("up to 1 KB"), "{}", page.body);
    let csrf = page.csrf();
    let form = |body: &'static str, alt: &'static str| -> Vec<(&'static str, String)> {
        vec![
            ("csrf_token", csrf.clone()),
            ("kind", "post".into()),
            ("slug", "bikes".into()),
            ("was", String::new()),
            ("title", "Bikes".into()),
            ("summary", String::new()),
            ("date", "2026-12-04".into()),
            ("body", body.into()),
            ("picture_alt", alt.into()),
        ]
    };
    let as_ref = |f: &[(&'static str, String)]| -> Vec<(&'static str, String)> { f.to_vec() };
    let send_form = |f: Vec<(&'static str, String)>, pic: Option<(&str, &[u8])>| {
        let pairs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
        save_with_picture(addr, &ed, &pairs, pic)
    };

    // Refused by its bytes, or its size, in words, with the form as typed.
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script/></svg>";
    let r = send_form(
        as_ref(&form("Before.\n\n[picture]\n\nAfter.", "A picture")),
        Some(("a.png", svg)),
    );
    assert_eq!(r.status, 422, "{r:?}");
    assert!(
        r.body.contains("isn&#39;t a picture the site takes"),
        "{}",
        r.body
    );
    assert!(
        r.body.contains("[picture]"),
        "the body as typed: {}",
        r.body
    );
    let big = tiny_png(&[b'x'; 1500]);
    let r = send_form(
        as_ref(&form("Before.", "A big one")),
        Some(("big.png", &big)),
    );
    assert_eq!(r.status, 422, "{r:?}");
    assert!(r.body.contains("the largest is 1 KB"), "{}", r.body);
    assert!(
        get(addr, "/posts/bikes", &[]).status == 404,
        "nothing was saved"
    );

    // A description is needed.
    let png = tiny_png(b"a small picture");
    let r = send_form(
        as_ref(&form("Before.\n\n[picture]\n\nAfter.", "")),
        Some(("bike.png", &png)),
    );
    assert_eq!(r.status, 422, "{r:?}");
    assert!(r.body.contains("Describe the picture"), "{}", r.body);
    // Only an editor, with the form's token.
    let member = sign_in(addr);
    let owned = form("x", "A red bike");
    let pairs: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = save_with_picture(addr, &member, &pairs, Some(("bike.png", &png)));
    assert_eq!(r.status, 403, "a member: {r:?}");
    let mut forged = pairs.clone();
    forged[0].1 = "not-the-token";
    let r = save_with_picture(addr, &ed, &forged, Some(("bike.png", &png)));
    assert_eq!(r.status, 403, "no token: {r:?}");
    // No listing: the folder sends you to /media, which is nothing.
    let folder = get(addr, "/media/", &[]);
    assert!(
        folder.status == 404 || folder.field("location") == Some("/media"),
        "{folder:?}"
    );
    assert_eq!(get(addr, "/media", &[]).status, 404, "no listing");

    // Kept, and put where the writer asked.
    let r = send_form(
        as_ref(&form("Before.\n\n[picture]\n\nAfter.", "A red bike")),
        Some(("bike.png", &png)),
    );
    assert_eq!(r.status, 303, "{r:?}");
    let post = get(addr, "/posts/bikes", &[]);
    assert_eq!(post.status, 200, "{post:?}");
    let at = post
        .body
        .find("<figure><img src=\"/media/")
        .expect("a figure")
        + 18;
    let src = &post.body[at..at + post.body[at..].find('"').expect("end")];
    assert!(src.len() == 7 + 64 + 4 && src.ends_with(".png"), "{src}");
    assert!(post.body.contains("alt=\"A red bike\""), "{}", post.body);
    let before = post.body.find("<p>Before.</p>").expect("before");
    let after = post.body.find("<p>After.</p>").expect("after");
    assert!(before < at && at < after, "{}", post.body);
    // The editor shows the line the picture made.
    let edit = get(addr, "/admin/edit/bikes", &[&ed]);
    assert!(
        edit.body.contains(&format!("![A red bike]({src})")),
        "{}",
        edit.body
    );

    // Served to anyone, typed from its bytes, kept for a year.
    let pic = get(addr, src, &[]);
    assert_eq!(pic.status, 200, "{pic:?}");
    assert_eq!(pic.field("content-type"), Some("image/png"));
    assert_eq!(pic.field("x-content-type-options"), Some("nosniff"));
    assert!(
        pic.field("cache-control")
            .is_some_and(|c| c.contains("immutable")),
        "{pic:?}"
    );
    assert!(pic.body.contains("a small picture"), "{pic:?}");
    let tag = pic.field("etag").expect("etag").to_owned();
    let again = send(
        addr,
        &format!(
            "GET {src} HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {tag}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(again.status, 304, "{again:?}");
    // Only what it keeps, under the name its bytes give.
    let other = src.replace(".png", ".gif");
    assert_eq!(get(addr, &other, &[]).status, 404);
    assert_eq!(
        get(addr, &format!("/media/{}.png", "0".repeat(64)), &[]).status,
        404
    );
    assert_eq!(get(addr, "/media/bike.png", &[]).status, 404);

    // Only decoration: no description, said so.
    let r = send_form(
        vec![
            ("csrf_token", csrf.clone()),
            ("kind", "post".into()),
            ("slug", "wheels".into()),
            ("was", String::new()),
            ("title", "Wheels".into()),
            ("summary", String::new()),
            ("date", "2026-12-04".into()),
            ("body", "Round.".into()),
            ("picture_alt", String::new()),
            ("picture_decorative", "true".into()),
        ],
        Some(("bike.png", &png)),
    );
    assert_eq!(r.status, 303, "{r:?}");
    let post = get(addr, "/posts/wheels", &[]);
    assert!(
        post.body.contains(&format!("<img src=\"{src}\" alt=\"\"")),
        "{}",
        post.body
    );

    // A draft's picture: the preview stays out of search, the post stays
    // off the site, and the picture's name is its hash.
    let secret = tiny_png(b"a draft picture");
    let r = send_form(
        vec![
            ("csrf_token", csrf.clone()),
            ("kind", "post".into()),
            ("slug", "plan".into()),
            ("was", String::new()),
            ("title", "Plan".into()),
            ("summary", String::new()),
            ("date", "2026-12-04".into()),
            ("status", "draft".into()),
            ("body", "Soon.".into()),
            ("picture_alt", "A sketch".into()),
        ],
        Some(("sketch.png", &secret)),
    );
    assert_eq!(r.status, 303, "{r:?}");
    assert_eq!(r.field("location"), Some("/admin/preview/posts/plan"));
    assert_eq!(get(addr, "/posts/plan", &[]).status, 404);
    let preview = get(addr, "/admin/preview/posts/plan", &[&ed]);
    assert_eq!(preview.field("x-robots-tag"), Some("noindex"));
    let at = preview.body.find("<img src=\"/media/").expect("a picture") + 10;
    let draft_src = &preview.body[at..at + 7 + 64 + 4];
    assert_ne!(draft_src, src);
    assert_eq!(get(addr, draft_src, &[]).status, 200, "{draft_src}");

    // Without a picture the form saves as before, and with `[picture]`
    // left in the body it stays text.
    let r = send_form(
        vec![
            ("csrf_token", csrf.clone()),
            ("kind", "post".into()),
            ("slug", "bikes".into()),
            ("was", "bikes".into()),
            ("title", "Bikes".into()),
            ("summary", String::new()),
            ("date", "2026-12-04".into()),
            (
                "body",
                format!("Only text now.\n\n![x](https://elsewhere.test{src})"),
            ),
        ],
        None,
    );
    assert_eq!(r.status, 303, "{r:?}");
    let post = get(addr, "/posts/bikes", &[]);
    assert!(!post.body.contains("<img"), "{}", post.body);
    assert_eq!(get(addr, src, &[]).status, 200, "the picture stays");

    // Each editor has a budget: past it, a 429 that says when to come back.
    let mut slowed = None;
    for n in 0..25 {
        let r = send_form(
            vec![
                ("csrf_token", csrf.clone()),
                ("kind", "post".into()),
                ("slug", format!("burst-{n}")),
                ("was", String::new()),
                ("title", "Burst".into()),
                ("summary", String::new()),
                ("date", "2026-12-04".into()),
                ("status", "draft".into()),
                ("body", "Many.".into()),
                ("picture_alt", "Again".into()),
            ],
            Some(("bike.png", &png)),
        );
        if r.status == 429 {
            slowed = Some(r);
            break;
        }
        assert_eq!(r.status, 303, "{r:?}");
    }
    let r = slowed.expect("the budget runs out");
    assert!(r.field("retry-after").is_some(), "{r:?}");
    assert!(r.body.contains("Too many pictures at once"), "{}", r.body);
    let _ = door.close(Duration::from_secs(2));
}

/// A site with devices on, left running for a browser to try by hand:
/// `WASP_TRY_SECS=900 cargo test --features devices --test nex_site
/// a_site_to_try_devices_in_a_browser -- --ignored --nocapture`.
#[cfg(feature = "devices")]
#[test]
#[ignore = "by hand, in a browser"]
fn a_site_to_try_devices_in_a_browser() {
    let data = temp_dir("try-devices");
    let conf = config(&data.0);
    let (door, _) = open(&conf);
    let _ = door.close(Duration::from_secs(2));
    wasp::ready_devices(&conf, &data.0, false).expect("made ready");
    let (door, addr) = open(&conf);
    println!("TRY http://localhost:{}/sign-in", addr.port());
    let secs = std::env::var("WASP_TRY_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(600);
    std::thread::sleep(Duration::from_secs(secs));
    let _ = door.close(Duration::from_secs(2));
}

/// The site's config with `[site] private = true`, and `more` after it.
fn private_config(data: &Path, more: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\nprivate = true\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n{more}",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

#[test]
fn a_private_site_shows_its_pages_only_to_people_signed_in() {
    let data = temp_dir("private");
    let (door, addr) = open(&private_config(&data.0, ""));

    // A guest is sent to sign in from every content page, search included.
    for target in [
        "/",
        "/page/2",
        "/about",
        "/posts/any",
        "/any-page",
        "/search?q=boat",
    ] {
        let got = get(addr, target, &[]);
        assert_eq!(got.status, 303, "{target}: {got:?}");
        let to = got.field("location").unwrap_or_default();
        assert!(to.starts_with("/sign-in?next=/"), "{target}: {to}");
    }
    // No crawler is let in, and there is no feed or sitemap to find.
    let robots = get(addr, "/robots.txt", &[]);
    assert_eq!(robots.status, 200);
    assert_eq!(robots.body, "User-agent: *\nDisallow: /\n");

    // The sign-in page itself is open, and says to stay out of the index.
    let (pre, _) = form(addr);
    let page = get(addr, "/sign-in", &[&pre]);
    assert_eq!(page.field("x-robots-tag"), Some("noindex, nofollow"));

    // Signed in, the pages are there, never stored, and out of the index.
    let sid = sign_in(addr);
    let home = get(addr, "/", &[&sid]);
    assert_eq!(home.status, 200, "{home:?}");
    assert_eq!(home.field("cache-control"), Some("no-store"));
    assert_eq!(home.field("x-robots-tag"), Some("noindex, nofollow"));
    assert!(
        home.body
            .contains("<meta name=\"robots\" content=\"noindex, nofollow\">"),
        "{}",
        home.body
    );
    assert_eq!(get(addr, "/search?q=boat", &[&sid]).status, 200);

    // A member's visit leaves nothing a guest could be given.
    assert_eq!(get(addr, "/", &[]).status, 303);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_private_site_refuses_the_api() {
    let data = temp_dir("private-api");
    let Err(refused) = wasp::wire(&private_config(&data.0, "\n[api]\nenabled = true\n")) else {
        panic!("a private site with the API on started");
    };
    assert!(refused.contains("private"), "{refused}");
}

fn listing_conf(data: &Path, owners: bool) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\nhosts = [\"localhost\"]\n\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
         [content.kind.listing]\nlabel = \"Boat listing\"\npath = \"/boat/\"\ntemplate = \"post\"\n{}",
        slash(&theme),
        slash(&data.join("nex")),
        if owners { "owners = true\n" } else { "" }
    ))
    .expect("config")
}

fn save_listing(addr: SocketAddr, ed: &str, was: &str, rest: &str) -> Got {
    let csrf = get(addr, "/admin/new/listing", &[ed]).csrf();
    post(
        addr,
        "/admin/save",
        &[ed],
        "same-origin",
        &format!(
            "{}{rest}&publish_at=",
            entry_body(
                "listing",
                "fast-boat",
                was,
                "Zeppelin boat",
                "Twin zeppelins.",
                &csrf
            )
        ),
    )
}

/// (slug, draft, status, owner) of each listing in a closed site's store.
fn kept(data: &Path) -> Vec<(String, bool, String, String)> {
    use wasp::content::ContentStore as _;
    let dir = data.join("nex");
    let key = std::fs::metadata(data.join("gate.key")).is_ok().then(|| {
        let m = wasp::secret::read_or_create(&data.join("gate.key")).expect("secret");
        wasp::secret::derive(&m, wasp::secret::DATABASE_KEY).expect("key")
    });
    let t = Instant::now();
    let db = loop {
        match wasp::nex::NexDb::open_keyed(
            &dir,
            Duration::from_secs(30),
            key.as_deref().map(|k| k as _),
        ) {
            Ok(d) => break d,
            Err(_) if t.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => panic!("{e:?}"),
        }
    };
    wasp::nex::NexStore::new(db)
        .with_kinds(vec!["listing".into()])
        .load()
        .expect("load")
        .into_iter()
        .filter(|s| s.kind == "listing")
        .map(|s| (s.slug, s.publish.draft, s.publish.status, s.publish.owner))
        .collect()
}

#[test]
fn a195_every_road_agrees_on_every_status() {
    let data = temp_dir("a195-roads");
    let (door, addr, pages) = open_cached(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    let mut was = "";
    for (status, code) in [
        ("live", 200),
        ("draft", 404),
        ("pending", 200),
        ("review", 404),
        ("sold", 200),
        ("removed", 410),
        ("live", 200),
        ("removed", 410),
    ] {
        let r = save_listing(addr, &ed, was, &format!("&status={status}"));
        assert_eq!(r.status, 303, "{r:?}");
        was = "fast-boat";
        let on = code == 200;
        for _ in 0..3 {
            let g = get(addr, "/boat/fast-boat", &[]);
            assert_eq!(g.status, code, "{status}");
            assert_eq!(g.body.contains("Twin zeppelins"), on, "{status}");
            if !on {
                println!(
                    "A195 {status}: {:?} {}",
                    g.fields,
                    g.body.contains("Zeppelin")
                );
                assert!(!g.body.contains("Zeppelin boat"));
            }
        }
        let tag = get(addr, "/boat/fast-boat", &[])
            .field("etag")
            .map(str::to_owned);
        println!("A195 {status}: etag {tag:?}, {pages:?}");
        for road in ["/search?q=zeppelin", "/sitemap.xml"] {
            // The sitemap is made a moment after a save.
            let t = Instant::now();
            let mut g = get(addr, road, &[]);
            while g.body.contains("fast-boat") != on && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(20));
                g = get(addr, road, &[]);
            }
            println!("A195 {status} {road}: right after {:?}", t.elapsed());
            assert_eq!(g.status, 200, "{road}");
            assert_eq!(g.body.contains("fast-boat"), on, "{status} {road}");
        }
        for road in [
            "/",
            "/feed.xml",
            "/api/posts",
            "/api/posts/fast-boat",
            "/api/pages/fast-boat",
            "/fast-boat",
            "/posts/fast-boat",
            "/api/listing/fast-boat",
        ] {
            let g = get(addr, road, &[]);
            assert!(!g.body.contains("Twin zeppelins"), "{status} {road}");
        }
        for (cookies, want) in [(vec![], 303), (vec![sign_in(addr)], 403)] {
            let c: Vec<&str> = cookies.iter().map(String::as_str).collect();
            assert_eq!(
                get(addr, "/admin/preview/listing/fast-boat", &c).status,
                want
            );
            assert_eq!(get(addr, "/admin/edit/fast-boat", &c).status, want);
        }
    }
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a195_an_older_record_stays_without_an_owner_when_an_editor_fixes_it() {
    let data = temp_dir("a195-adopt");
    let (door, addr) = open(&listing_conf(&data.0, false));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(save_listing(addr, &ed, "", "&status=live").status, 303);
    let _ = door.close(Duration::from_secs(2));
    let (door, addr) = open(&listing_conf(&data.0, true));
    assert_eq!(
        save_listing(addr, &ed, "fast-boat", "&status=live").status,
        303
    );
    let _ = door.close(Duration::from_secs(2));
    let k = kept(&data.0);
    println!("A195 adopted: {k:?}");
    assert_eq!(k[0].3, "", "the editor didn't make it");
}

#[test]
fn a195_a_save_while_owners_is_off_keeps_status_and_owner() {
    let data = temp_dir("a195-off");
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(save_listing(addr, &ed, "", "&status=sold").status, 303);
    let _ = door.close(Duration::from_secs(2));
    let before = kept(&data.0);
    let (door, addr) = open(&listing_conf(&data.0, false));
    assert_eq!(
        save_listing(addr, &ed, "fast-boat", "&status=live").status,
        303
    );
    let _ = door.close(Duration::from_secs(2));
    println!("A195 off: {before:?} then {:?}", kept(&data.0));
    assert_eq!(kept(&data.0), before);
}

#[test]
fn a195_a_save_without_a_status_keeps_the_one_it_has() {
    let data = temp_dir("a195-nostatus");
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(save_listing(addr, &ed, "", "&status=removed").status, 303);
    let r = save_listing(addr, &ed, "fast-boat", "");
    println!(
        "A195 no status: {} then page {}",
        r.status,
        get(addr, "/boat/fast-boat", &[]).status
    );
    assert_ne!(get(addr, "/boat/fast-boat", &[]).status, 200);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a195_a_listing_form_saved_after_owners_goes_off_is_not_published() {
    let data = temp_dir("a195-stale");
    let (door, addr) = open(&listing_conf(&data.0, false));
    let ed = sign_in_as(addr, EDITOR);
    let r = save_listing(addr, &ed, "", "&status=review");
    println!(
        "A195 review on a kind without owners: {} then page {}",
        r.status,
        get(addr, "/boat/fast-boat", &[]).status
    );
    assert_ne!(get(addr, "/boat/fast-boat", &[]).status, 200);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a195_bison_with_owners_is_refused_at_start() {
    let data = temp_dir("a195-bison");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = |owners: &str| {
        Config::from_text(&format!(
            "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"bison\"\npath = \"{}\"\n\n\
             [content.kind.listing]\npath = \"/boat/\"\ntemplate = \"post\"\n{owners}",
            slash(&theme),
            slash(&data.0.join("content.bison"))
        ))
        .expect("config")
    };
    let Err(refused) = wasp::wire(&conf("owners = true\n")) else {
        panic!("bison with owners started");
    };
    assert!(
        refused.contains(
            "[content.kind.listing] has owners = true, which needs content.store = \"nex\""
        ),
        "{refused}"
    );
    // The same kind without owners starts.
    assert!(wasp::wire(&conf("")).is_ok());
}

fn save_named(addr: SocketAddr, ed: &str, slug: &str, was: &str, rest: &str) -> Got {
    let csrf = get(addr, "/admin/new/listing", &[ed]).csrf();
    post(
        addr,
        "/admin/save",
        &[ed],
        "same-origin",
        &format!(
            "{}{rest}&publish_at=",
            entry_body(
                "listing",
                slug,
                was,
                "Zeppelin boat",
                "Twin zeppelins.",
                &csrf
            )
        ),
    )
}

#[test]
fn a195_owners_off_then_on_again_keeps_status_and_owner_by_the_draft_mark() {
    let data = temp_dir("a195-off-on");
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(
        save_named(addr, &ed, "kept", "", "&status=sold").status,
        303
    );
    assert_eq!(
        save_named(addr, &ed, "hidden", "", "&status=sold").status,
        303
    );
    let _ = door.close(Duration::from_secs(2));
    let owner = kept(&data.0)[0].3.clone();
    assert!(!owner.is_empty());
    // Off: an edit that keeps it published, and one that makes it a draft.
    let (door, addr) = open(&listing_conf(&data.0, false));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(
        save_named(addr, &ed, "kept", "kept", "&status=live").status,
        303
    );
    assert_eq!(
        save_named(addr, &ed, "hidden", "hidden", "&status=draft").status,
        303
    );
    let _ = door.close(Duration::from_secs(2));
    // On again: the published one is still sold; the draft reads by its
    // draft mark. Both keep their owner.
    let mut k = kept(&data.0);
    k.sort();
    assert_eq!(
        k,
        [
            ("hidden".to_owned(), true, String::new(), owner.clone()),
            ("kept".to_owned(), false, "sold".to_owned(), owner.clone()),
        ]
    );
    let (door, addr) = open(&listing_conf(&data.0, true));
    assert_eq!(get(addr, "/boat/kept", &[]).status, 200);
    assert_eq!(get(addr, "/boat/hidden", &[]).status, 404);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a195_a_save_publishes_only_what_it_asks_for() {
    let data = temp_dir("a195-asks");
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    // A new entry without a status is a draft.
    assert_eq!(save_named(addr, &ed, "new-one", "", "").status, 303);
    assert_eq!(get(addr, "/boat/new-one", &[]).status, 404);
    // An existing one without a status keeps its own: sold stays sold.
    assert_eq!(
        save_named(addr, &ed, "sold-one", "", "&status=sold").status,
        303
    );
    assert_eq!(
        save_named(addr, &ed, "sold-one", "sold-one", "").status,
        303
    );
    // A status this build doesn't know is refused, and nothing is saved.
    let r = save_named(addr, &ed, "odd-one", "", "&status=expired");
    assert_eq!(r.status, 422, "{r:?}");
    let r = save_named(addr, &ed, "sold-one", "sold-one", "&status=expired");
    assert_eq!(r.status, 422, "{r:?}");
    let _ = door.close(Duration::from_secs(2));
    let mut k: Vec<(String, bool, String)> = kept(&data.0)
        .into_iter()
        .map(|(s, d, st, _)| (s, d, st))
        .collect();
    k.sort();
    assert_eq!(
        k,
        [
            ("new-one".to_owned(), true, "draft".to_owned()),
            ("sold-one".to_owned(), false, "sold".to_owned()),
        ]
    );
    // A kind without owners: draft and published as ever, any other
    // status refused.
    let (door, addr) = open(&listing_conf(&data.0, false));
    let ed = sign_in_as(addr, EDITOR);
    for status in ["review", "removed", "sold"] {
        let r = save_named(addr, &ed, "plain", "", &format!("&status={status}"));
        assert_eq!(r.status, 422, "{status}: {r:?}");
    }
    assert_eq!(get(addr, "/boat/plain", &[]).status, 404, "not saved");
    assert_eq!(
        save_named(addr, &ed, "plain", "", "&status=draft").status,
        303
    );
    assert_eq!(get(addr, "/boat/plain", &[]).status, 404, "a draft");
    assert_eq!(
        save_named(addr, &ed, "plain", "plain", "&status=live").status,
        303
    );
    assert_eq!(get(addr, "/boat/plain", &[]).status, 200, "published");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a195_a_new_entry_is_its_savers_and_an_edit_never_changes_the_owner() {
    let data = temp_dir("a195-owner");
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    let edna = sign_in_as(addr, EDITOR_TWO);
    assert_eq!(save_named(addr, &ed, "eds", "", "&status=live").status, 303);
    assert_eq!(
        save_named(addr, &edna, "ednas", "", "&status=live").status,
        303
    );
    // Each edits the other's, a rename included: no owner changes.
    assert_eq!(
        save_named(addr, &edna, "eds", "eds", "&status=sold").status,
        303
    );
    assert_eq!(
        save_named(addr, &ed, "ednas-boat", "ednas", "&status=live").status,
        303
    );
    let _ = door.close(Duration::from_secs(2));
    let k = kept(&data.0);
    let owner = |slug: &str| {
        k.iter()
            .find(|e| e.0 == slug)
            .unwrap_or_else(|| panic!("{slug}: {k:?}"))
            .3
            .clone()
    };
    let (eds, ednas) = (owner("eds"), owner("ednas-boat"));
    assert!(
        !eds.is_empty() && !ednas.is_empty() && eds != ednas,
        "{k:?}"
    );
    // Edna's first save of a new slug made it hers; Ed's was his.
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(
        save_named(addr, &ed, "eds-two", "", "&status=live").status,
        303
    );
    let _ = door.close(Duration::from_secs(2));
    assert_eq!(
        kept(&data.0)
            .iter()
            .find(|e| e.0 == "eds-two")
            .expect("eds-two")
            .3,
        eds,
        "the same editor, the same owner"
    );
}

#[test]
fn a195_gone_is_only_for_the_removed_entrys_own_kind() {
    let data = temp_dir("a195-gone");
    let (door, addr) = open(&listing_conf(&data.0, true));
    let ed = sign_in_as(addr, EDITOR);
    assert_eq!(
        save_named(addr, &ed, "fast-boat", "", "&status=removed").status,
        303
    );
    assert_eq!(get(addr, "/boat/fast-boat", &[]).status, 410);
    for other in ["/fast-boat", "/posts/fast-boat"] {
        assert_eq!(get(addr, other, &[]).status, 404, "{other}");
    }
    let _ = door.close(Duration::from_secs(2));
}

/// A site with a listing search at `path`, `site` added to `[site]`.
fn search_conf(data: &Path, site: &str, path: &str, more: &str) -> Config {
    Config::from_text(&search_text(data, site, path, more)).expect("config")
}

/// The text of [`search_conf`].
fn search_text(data: &Path, site: &str, path: &str, more: &str) -> String {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n{site}\n[auth]\nstore = \"nex\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n\
         [content.kind.listing]\nlabel = \"Boats\"\npath = \"/boat/\"\ntemplate = \"post\"\nowners = true\n\n\
         [content.fields.listing.price]\ntype = \"number\"\nlabel = \"Price\"\nwhole = true\n\n\
         [content.search.listing]\npath = \"{path}\"\nranges = [\"price\"]\nsorts = [\"price\", \"-price\"]\n{more}",
        slash(&theme),
        slash(&data.join("nex"))
    )
}

/// Every address the search page links to works on a site under a folder.
#[test]
fn a_search_links_to_itself_under_the_sites_base() {
    let data = temp_dir("listing-base");
    let (door, addr) = open(&search_conf(&data.0, "base = \"/blog\"\n", "/boats/", ""));
    let page = get(addr, "/blog/boats", &[]);
    assert_eq!(page.status, 200, "{page:?}");
    let at = page.body.find("sort=-price").expect("a sort link");
    let from = page.body[..at].rfind("href=\"").expect("href") + 6;
    let link = &page.body[from..at + "sort=-price".len()];
    let status = get(addr, link, &[]).status;
    let _ = door.close(Duration::from_secs(2));
    assert_eq!(status, 200, "the page links to {link}");
}

/// The content page lists the first 50 entries search left out and says
/// how many there are; an entry past those still has its note.
#[test]
fn the_not_in_search_list_stops_at_fifty_and_says_how_many() {
    let data = temp_dir("listing-left-out-many");
    // Saved while prices could be decimals and nothing searched them.
    let text = search_text(&data.0, "", "/boats/", "");
    let before = text
        .split("[content.search.listing]")
        .next()
        .expect("text")
        .replace("whole = true\n", "");
    let decimal = Config::from_text(&before).expect("config");
    let (door, addr) = open(&decimal);
    let ed = sign_in_as(addr, EDITOR);
    let csrf = get(addr, "/admin/new/listing", &[&ed]).csrf();
    for i in 0..52 {
        let r = post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}&status=live&publish_at=&f_price={i}.5",
                entry_body("listing", &format!("w{i:02}"), "", "W", "A boat.", &csrf)
            ),
        );
        assert_eq!(r.status, 303, "{r:?}");
    }
    let _ = door.close(Duration::from_secs(2));
    let (door, addr) = open(&search_conf(&data.0, "", "/boats/", ""));
    let ed = sign_in_as(addr, EDITOR);
    let list = get(addr, "/admin", &[&ed]).body;
    let form = get(addr, "/admin/edit/w51", &[&ed]).body;
    let _ = door.close(Duration::from_secs(2));
    assert!(list.contains("The first 50 of 52 are listed."), "{list}");
    assert_eq!(list.matches("not a whole number").count(), 50, "{list}");
    assert!(
        form.contains("found in search: `price` is `51.5`"),
        "{form}"
    );
}

/// Hostile query text never reaches the page as markup.
#[test]
fn hostile_query_text_never_becomes_markup() {
    let data = temp_dir("listing-escape");
    let (door, addr) = open(&search_conf(&data.0, "", "/boats/", ""));
    let ed = sign_in_as(addr, EDITOR);
    let csrf = get(addr, "/admin/new/listing", &[&ed]).csrf();
    for i in 0..3 {
        let r = post(
            addr,
            "/admin/save",
            &[&ed],
            "same-origin",
            &format!(
                "{}&status=live&publish_at=&f_price={i}",
                entry_body("listing", &format!("b{i}"), "", "B", "A boat.", &csrf)
            ),
        );
        assert_eq!(r.status, 303);
    }
    let r = get(
        addr,
        "/boats?n=1&sort=-price&q=%22%3E%3Cscript%3Ex%3C/script%3E&%22onx%3D=%27%22&a%0d%0ab=1",
        &[],
    );
    let _ = door.close(Duration::from_secs(2));
    assert!(r.body.contains("rel=\"next\""), "a next link");
    assert!(!r.body.contains("<script>x") && !r.body.contains("\"onx"));
}

/// A private site's search page is for signed-in readers and has no tag.
#[test]
fn a_private_sites_search_is_never_tagged() {
    let data = temp_dir("listing-private");
    let (door, addr) = open(&search_conf(&data.0, "private = true\n", "/boats/", ""));
    assert_ne!(
        get(addr, "/boats", &[]).status,
        200,
        "a guest is not let in"
    );
    let ed = sign_in_as(addr, EDITOR);
    let r = get(addr, "/boats", &[&ed]);
    let _ = door.close(Duration::from_secs(2));
    assert_eq!(r.status, 200, "{r:?}");
    assert!(r.field("etag").is_none(), "{r:?}");
    assert!(
        r.field("cache-control")
            .is_some_and(|c| c.contains("no-store")),
        "{r:?}"
    );
}
