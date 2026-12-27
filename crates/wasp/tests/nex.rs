//! nex-db as the durable store: content through the wiring, the core's
//! authenticator over nex-db sessions, one database per data folder.

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::content::{ContentStore, Stored};
use wasp::nex::{NexAuth, NexDb, NexStore, SESSION, SESSION_COOKIE};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;
use wasp_core::{Core, Exit, Identified, Passport, Rule, Service, ServiceCtx, Subject};

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-nex-{name}-{}", std::process::id()));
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
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"0s\"\n",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

fn settings() -> Settings {
    Settings {
        listen: "127.0.0.1:0".into(),
        workers: 1,
        passports: 4,
        ..Settings::default()
    }
}

fn open_site(conf: &Config) -> (Door, SocketAddr) {
    let wiring = wasp::wire(conf).expect("wiring");
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let door = Door::open(wiring.core, &settings(), UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr)
}

/// Status, the whole response.
fn send(addr: SocketAddr, target: &str, cookie: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let c = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    s.write_all(
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{c}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .expect("request");
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    (
        text.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0),
        text,
    )
}

/// Opens a site's database the way the site does: with the root key
/// derived from the master secret beside it, when there is one.
fn open_db(dir: &Path) -> Result<NexDb, wasp::content::StoreError> {
    let secret = dir.parent().expect("parent").join("gate.key");
    if !secret.exists() {
        return NexDb::open_keyed(dir, Duration::from_secs(30), None);
    }
    let master = wasp::secret::read_or_create(&secret).expect("secret");
    let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key");
    NexDb::open_keyed(dir, Duration::from_secs(30), Some(&key))
}

/// Opens the database a closed door held (its threads let go a moment later).
fn reopen(dir: &Path) -> NexDb {
    let t = Instant::now();
    loop {
        match open_db(dir) {
            Ok(db) => return db,
            Err(_) if t.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("reopen: {e:?}"),
        }
    }
}

#[test]
fn content_in_nex_db_is_served_and_kept() {
    let data = temp_dir("content");
    let conf = config(&data.0);
    let (door, addr) = open_site(&conf);
    assert_eq!(send(addr, "/posts/hello-world", None).0, 200, "seeded");
    assert_eq!(send(addr, "/ready", None).0, 200, "the database is ready");
    // One database per folder: a second instance is refused (at once with
    // `lock_wait = "0s"`), naming the lock it found.
    let t = Instant::now();
    let err = wasp::wire(&conf).expect_err("second instance");
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "refused without waiting"
    );
    assert!(err.contains("in use by another process"), "{err}");
    assert!(err.contains("probably still running"), "{err}");
    assert!(err.contains("LOCK"), "names the lock file: {err}");
    door.close(Duration::from_secs(2));

    {
        let store = NexStore::new(reopen(&data.0.join("nex")));
        assert_eq!(store.load().expect("load").len(), 4, "seeded once");
        store
            .put(&Stored {
                kind: "post".into(),
                slug: "kept".into(),
                title: "Kept in nex-db".into(),
                summary: String::new(),
                body: "Through a restart.".into(),
                date: "2026-11-18".into(),
                meta: wasp::content::Meta::default(),
                fields: Vec::new(),
                publish: wasp::content::Publish::default(),
            })
            .expect("put");
        // A put on a known slug updates the entity at that route.
        store
            .put(&Stored {
                kind: "post".into(),
                slug: "kept".into(),
                title: "Kept in nex-db, edited".into(),
                summary: String::new(),
                body: "Through a restart.".into(),
                date: "2026-11-18".into(),
                meta: wasp::content::Meta::default(),
                fields: Vec::new(),
                publish: wasp::content::Publish::default(),
            })
            .expect("update");
        assert_eq!(store.load().expect("load").len(), 5, "updated, not added");
        assert!(store.remove("about").expect("remove"), "a page removed");
    }

    let (door, addr) = open_site(&conf);
    let (status, body) = send(addr, "/posts/kept", None);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Kept in nex-db, edited"), "{body}");
    assert!(body.contains("<p>Through a restart.</p>"), "{body}");
    assert_eq!(
        send(addr, "/about", None).0,
        200,
        "about falls back to its message"
    );
    door.close(Duration::from_secs(2));
}

/// Answers with who the core says the request is from.
struct WhoAmI(ServiceCtx);

impl Service for WhoAmI {
    fn name(&self) -> &str {
        "whoami"
    }

    fn handle(&self, p: Passport<Identified>) -> Exit {
        let who = match p.identity().subject() {
            Subject::Guest => "guest".to_owned(),
            Subject::User(u) => format!("user {:032x} perms {}", u.0, p.identity().perms().0),
        };
        let mut p = match self.0.access().authorize(p, &Rule::public(1)) {
            Ok(p) => p,
            Err(e) => return e,
        };
        p.reply().text(200, &who);
        p.answer()
    }
}

#[test]
fn the_core_authenticates_nex_db_sessions() {
    let data = temp_dir("auth");
    let db = open_db(&data.0.join("nex")).expect("open");
    let auth = NexAuth::with_roles(db.clone(), &[("member", 1), ("editor", 4)]);
    let user = auth
        .ensure_account(
            "ann@example.com",
            "correct horse battery staple",
            &["member", "editor"],
        )
        .expect("account")
        .expect("new");
    assert_eq!(
        auth.ensure_account("ann@example.com", "another password", &["member"])
            .expect("again"),
        None,
        "an existing account is left as it is"
    );
    let core = Arc::new(
        Core::builder()
            .authenticator(auth.clone())
            .provider(Arc::new(db.clone()))
            .service("whoami", WhoAmI)
            .profile("site", "whoami", |_| {})
            .load()
            .expect("core"),
    );
    let door = Door::open(
        core,
        &settings(),
        UrgentLine::detached(),
        WebServices::new(),
    )
    .expect("opens");
    let addr = door.local_addr().expect("addr");

    let (_, body) = send(addr, "/", None);
    assert!(body.ends_with("guest"), "{body}");

    assert!(
        auth.sign_in("ann@example.com", "wrong")
            .expect("sign in")
            .is_none(),
        "a wrong password"
    );
    let set = auth
        .sign_in("ann@example.com", "correct horse battery staple")
        .expect("sign in")
        .expect("signed in");
    assert!(set.contains("Secure") && set.contains("HttpOnly"), "{set}");
    let cookie = set.split(';').next().expect("pair").to_owned();
    let token = cookie
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .expect("token")
        .to_owned();

    let (status, body) = send(addr, "/", Some(&cookie));
    assert_eq!(status, 200);
    // The roles' bits, and the one only a session cookie carries.
    let want = format!("user {:032x} perms {}", user.0, 5 | SESSION.0);
    assert!(body.ends_with(&want), "{body}");

    // Signed out: the session is gone, and its cookie is cleared.
    let clear = auth.sign_out(&token).expect("sign out");
    assert!(clear.contains("Max-Age=0"));
    let (_, body) = send(addr, "/", Some(&cookie));
    assert!(body.ends_with("guest"), "{body}");
    assert!(
        body.contains(&format!("{SESSION_COOKIE}=;")),
        "cleared: {body}"
    );

    // A ban ends every session at once.
    let again = auth
        .sign_in("ann@example.com", "correct horse battery staple")
        .expect("sign in")
        .expect("signed in");
    let again = again.split(';').next().expect("pair").to_owned();
    assert!(
        send(addr, "/", Some(&again))
            .1
            .contains(&format!("perms {}", 5 | SESSION.0))
    );
    auth.ban(user).expect("ban");
    let (_, body) = send(addr, "/", Some(&again));
    assert!(body.ends_with("guest"), "{body}");

    // A token planted twice, or one that is not a token: a guest.
    let twice = format!("{again}; {again}");
    assert!(send(addr, "/", Some(&twice)).1.ends_with("guest"));
    assert!(
        send(addr, "/", Some(&format!("{SESSION_COOKIE}=forged")))
            .1
            .ends_with("guest")
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_cookie_without_a_value_does_not_hide_the_session() {
    use wasp::nex::cookie;
    assert_eq!(
        cookie(b"flag; __Host-nex=abc; theme=dark", SESSION_COOKIE),
        Some("abc")
    );
    assert_eq!(cookie(b"__Host-nex=a; __Host-nex=b", SESSION_COOKIE), None);
}

#[test]
fn a_new_boot_account_needs_a_long_password() {
    let data = temp_dir("boot");
    let auth = NexAuth::new(open_db(&data.0.join("nex")).expect("open"));
    let err = auth
        .ensure_account("boot@example.com", "short", &["member"])
        .expect_err("too short");
    assert!(err.to_string().contains("12"), "{err}");
    assert!(
        auth.ensure_account("boot@example.com", "a long enough password", &[])
            .expect("made")
            .is_some()
    );
    // Again with its password: kept, and the roles it lacks are given back.
    assert_eq!(
        auth.ensure_account(
            "boot@example.com",
            "a long enough password",
            &["member", "editor"]
        )
        .expect("again"),
        None
    );
}

#[test]
fn the_boot_account_needs_its_password_only_to_be_made() {
    let data = temp_dir("boot-once");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\nadmin = \"Boot@Example.com\"\n\n[nex]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    // No account yet and no password: refused, saying what to do.
    let err = wasp::wire(&conf).expect_err("no account, no password");
    assert!(err.contains("has no account yet"), "{err}");
    {
        let auth = NexAuth::new(reopen(&data.0.join("nex")));
        assert!(auth.known("boot@example.com").expect("known").is_none());
        auth.ensure_account(
            "Boot@Example.com",
            "a long enough password",
            &["member", "editor"],
        )
        .expect("made");
        assert!(auth.known(" boot@example.COM ").expect("known").is_some());
        assert_eq!(auth.accounts().expect("accounts").len(), 1);
    }
    // Made: every later boot starts without the password.
    let t = Instant::now();
    loop {
        match wasp::wire(&conf) {
            Ok(_) => break,
            Err(e)
                if e.contains("in use by another process")
                    && t.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("boot without the password: {e}"),
        }
    }
}

#[test]
fn a_kind_change_survives_a_restart() {
    let data = temp_dir("kind");
    let dir = data.0.join("nex");
    let entry = |kind: &str| Stored {
        kind: kind.into(),
        slug: "flip".into(),
        title: "Flip".into(),
        summary: String::new(),
        body: "Body.".into(),
        date: if kind == "post" {
            "2026-11-19".into()
        } else {
            String::new()
        },
        meta: wasp::content::Meta::default(),
        fields: Vec::new(),
        publish: wasp::content::Publish::default(),
    };
    {
        let store = NexStore::new(open_db(&dir).expect("open"));
        store.put(&entry("page")).expect("page");
        store.put(&entry("post")).expect("now a post");
    }
    let store = NexStore::new(reopen(&dir));
    let flips: Vec<_> = store
        .load()
        .expect("load")
        .into_iter()
        .filter(|s| s.slug == "flip")
        .map(|s| s.kind)
        .collect();
    assert_eq!(flips, ["post"], "one entry, the post");
}

#[test]
fn every_field_type_owner_only_or_not_survives_a_restart() {
    use wasp::content::{Draft, Fields, Kind, Manifest, Meta, Publish};
    let data = temp_dir("every-field");
    let dir = data.0.join("nex");
    let picture = format!("/media/{}.png", "ab".repeat(32));
    // (type, extra keys, value as typed): every type content takes
    // (`multi` is for forms only)
    let types: [(&str, &str, String); 12] = [
        ("text", "", "Cigarette".into()),
        ("textarea", "", "Line one\nLine two".into()),
        ("url", "", "https://example.com/boat".into()),
        ("number", "", "41".into()),
        ("bool", "", "true".into()),
        ("date", "", "2026-12-20".into()),
        (
            "select",
            "options = [\"gas\", \"diesel\"]\n",
            "diesel".into(),
        ),
        ("media", "", picture.clone()),
        ("email", "", "seller@example.com".into()),
        ("tel", "", "+1 555 0100".into()),
        ("state", "", "tx".into()),
        ("media_list", "", format!("{picture} | The lead\n/b.jpg")),
    ];
    let mut text = String::new();
    let mut values = Vec::new();
    for (kind, extra, value) in &types {
        for (suffix, visible) in [("", ""), ("_owner", "visible = \"owner\"\n")] {
            let name = format!("{kind}{suffix}");
            text.push_str(&format!(
                "[content.fields.post.{name}]\ntype = \"{kind}\"\n{extra}{visible}\n"
            ));
            values.push((name, value.clone()));
        }
    }
    let fields = Fields::from_config(&Config::from_text(&text).expect("toml")).expect("fields");
    let saved: Vec<(String, String)> = {
        let db = open_db(&dir).expect("open");
        let store: Arc<dyn ContentStore> = Arc::new(NexStore::new(db.clone()));
        let mut m = Manifest::open_with(store, "", false, fields.clone()).expect("manifest");
        m.save(&Draft {
            kind: Kind::Post,
            slug: "boat",
            title: "Boat",
            summary: "",
            body: "Body.",
            date: "2026-12-20",
            meta: Meta::default(),
            fields: values.clone(),
            publish: Publish::default(),
        })
        .expect("saved");
        let e = m.find("boat").expect("entry");
        let all: Vec<(String, String)> = e
            .all_fields
            .iter()
            .map(|f| (f.name.clone(), f.value.clone()))
            .collect();
        drop(m);
        db.close(Duration::from_secs(5)).expect("closed");
        all
    };
    assert_eq!(saved.len(), 24, "{saved:?}");
    for (name, value) in &saved {
        assert!(
            !value.is_empty(),
            "`{name}` was not kept at save: {saved:?}"
        );
    }
    let store: Arc<dyn ContentStore> = Arc::new(NexStore::new(reopen(&dir)));
    let m = Manifest::open_with(store, "", false, fields).expect("reopened");
    let e = m.find("boat").expect("entry after the restart");
    let again: Vec<(String, String)> = e
        .all_fields
        .iter()
        .map(|f| (f.name.clone(), f.value.clone()))
        .collect();
    assert_eq!(
        again, saved,
        "every field, owner-only ones too, read back as saved"
    );
    assert_eq!(
        e.fields.len(),
        12,
        "the public list leaves the owner-only ones out"
    );
}

#[test]
fn a_status_and_owner_survive_a_restart_with_the_draft_mark_kept() {
    let data = temp_dir("status");
    let dir = data.0.join("nex");
    let entry = |slug: &str, status: &str, draft: bool| Stored {
        kind: "listing".into(),
        slug: slug.into(),
        title: "Boat".into(),
        summary: String::new(),
        body: "Body.".into(),
        date: String::new(),
        meta: wasp::content::Meta::default(),
        fields: Vec::new(),
        publish: wasp::content::Publish {
            draft,
            owner: "42".into(),
            status: status.into(),
            ..wasp::content::Publish::default()
        },
    };
    {
        let store = NexStore::new(open_db(&dir).expect("open")).with_kinds(vec!["listing".into()]);
        store
            .put(&entry("waiting", "review", true))
            .expect("review");
        store.put(&entry("gone", "sold", false)).expect("sold");
    }
    let store = NexStore::new(reopen(&dir)).with_kinds(vec!["listing".into()]);
    let mut got: Vec<(String, bool, String, String)> = store
        .load()
        .expect("load")
        .into_iter()
        .map(|s| (s.slug, s.publish.draft, s.publish.status, s.publish.owner))
        .collect();
    got.sort();
    // The draft mark is what a build without statuses reads: an entry in
    // review stays off its site.
    assert_eq!(
        got,
        [
            ("gone".into(), false, "sold".into(), "42".into()),
            ("waiting".into(), true, "review".into(), "42".into()),
        ]
    );
}

#[test]
fn a_new_install_makes_its_boot_account_with_the_first_password() {
    let dir = temp_dir("first-password");
    let path = dir.0.join("nex");
    let conf = Config::from_text(&format!(
        r#"
[auth]
store = "nex"
admin = "Boss@Example.test"

[nex]
path = "{}"
lock_wait = "2s"

[host.chat]
hosts = ["chat.localhost"]
realm = "chat"
admin = "mod@example.test"
"#,
        slash(&path)
    ))
    .expect("config");
    let set = |who: &str, realm, password: &str| {
        wasp::reset_password(&conf, &dir.0, who, realm, password)
    };
    // Only the accounts the configuration names are made this way.
    let e = set("someone@example.test", None, "a long password 1").expect_err("no account");
    assert!(e.contains("no account"), "{e}");
    assert!(
        set("boss@example.test", None, "short").is_err(),
        "the rules apply"
    );
    set("boss@example.test", None, "a long password 1").expect("made");
    assert!(
        set("mod@example.test", None, "a long password 2").is_err(),
        "not this realm's"
    );
    set("mod@example.test", Some("chat"), "a long password 2").expect("made");
    // Made once: the next time it is a reset like any other.
    set("boss@example.test", None, "a long password 3").expect("reset");

    let auth = NexAuth::new(open_db(&path).expect("db"));
    assert!(
        auth.sign_in("boss@example.test", "a long password 3")
            .expect("sign in")
            .is_some()
    );
    let boss = auth
        .known("boss@example.test")
        .expect("store")
        .expect("boss");
    assert!(
        auth.boot_user()
            .expect("store")
            .is_some_and(|(u, _)| u == boss)
    );
    let chat = auth.in_realm("chat").expect("realm");
    assert!(
        chat.sign_in("mod@example.test", "a long password 2")
            .expect("sign in")
            .is_some()
    );
}

#[test]
fn a_lost_password_is_set_from_the_command_line() {
    const WHO: &str = "lost@example.test";
    let dir = temp_dir("password");
    let path = dir.0.join("nex");
    let conf = Config::from_text(&format!(
        "[auth]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"2s\"\n",
        slash(&path)
    ))
    .expect("config");
    let old_session = {
        let auth = NexAuth::new(open_db(&path).expect("db"));
        auth.ensure_account(WHO, "the old password 1", &[wasp::nex::MEMBER_ROLE])
            .expect("account");
        auth.sign_in(WHO, "the old password 1")
            .expect("sign in")
            .expect("a session")
    };
    let reset =
        |who: &str, password: &str| wasp::reset_password(&conf, &dir.0, who, None, password);

    // The site still running holds the database: refused, nothing changed.
    let held = open_db(&path).expect("db");
    assert!(reset(WHO, "a new password 22").is_err());
    drop(held);

    let e = reset("nobody@example.test", "a new password 22").expect_err("no account");
    assert!(e.contains("no account"), "{e}");
    assert!(reset(WHO, "short").is_err(), "the password rules apply");
    reset(WHO, "a new password 22").expect("set");

    let auth = NexAuth::new(open_db(&path).expect("db"));
    assert_eq!(
        auth.sign_in(WHO, "the old password 1").expect("sign in"),
        None
    );
    assert!(
        auth.sign_in(WHO, "a new password 22")
            .expect("sign in")
            .is_some()
    );
    // The session from before is signed out.
    let user = auth.known(WHO).expect("known").expect("the account");
    let left = auth.sessions_of(user, None).expect("sessions");
    assert_eq!(left.len(), 1, "only the session made after the reset");
    assert!(!old_session.is_empty());
}

/// `wasp::wire`, again while the last one's threads let go of the database.
fn wire_again(conf: &Config) -> Result<wasp::Wiring, String> {
    let t = Instant::now();
    loop {
        match wasp::wire(conf) {
            Err(e)
                if e.contains("in use by another process")
                    && t.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

#[test]
fn a_database_not_closed_cleanly_is_copied_once_as_it_moves_to_the_master_secret() {
    let data = temp_dir("rekey-unclean");
    let dir = data.0.join("nex");
    {
        let db = NexDb::open(&dir).expect("a database as before");
        NexAuth::new(db.clone())
            .ensure_account("old@example.com", "a password from before", &["member"])
            .expect("account");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    // No record of a clean close: as after a kill.
    std::fs::remove_file(dir.join("CLOSED")).expect("a record to remove");
    let conf = config(&data.0);
    drop(wire_again(&conf).expect("the first start"));
    assert!(!dir.join("auth").join("keys").exists(), "moved");
    let copies: Vec<_> = std::fs::read_dir(data.0.join("nex.crash-copies"))
        .expect("a copy")
        .flatten()
        .collect();
    assert_eq!(copies.len(), 1, "exactly one copy, made before the move");
}

#[test]
fn a_database_on_its_own_key_file_moves_to_the_master_secret_once() {
    let data = temp_dir("rekey");
    let dir = data.0.join("nex");
    let keys = dir.join("auth").join("keys");
    // A database from before: its root key in a file in its own folder.
    {
        let db = NexDb::open(&dir).expect("a database as before");
        NexAuth::new(db.clone())
            .ensure_account("old@example.com", "a password from before", &["member"])
            .expect("account");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    assert!(keys.is_file(), "the key file is there before");
    let conf = config(&data.0);

    // The first start moves it to the key derived from the master secret.
    drop(wire_again(&conf).expect("the first start"));
    assert!(!keys.exists(), "the key file is gone");
    // It was closed cleanly: the move copies nothing aside.
    assert!(
        !data.0.join("nex.crash-copies").exists(),
        "no copy of a database that was closed cleanly"
    );
    let secret = data.0.join("gate.key");
    assert!(secret.is_file(), "the master secret beside the database");
    {
        let auth = NexAuth::new(reopen(&dir));
        assert!(
            auth.sign_in("old@example.com", "a password from before")
                .expect("sign in")
                .is_some(),
            "the account from before signs in"
        );
    }
    // Without the secret the database does not open: its key is nowhere in
    // its folder.
    std::thread::sleep(Duration::from_millis(100));
    let err = NexDb::open_keyed(&dir, Duration::from_secs(5), None).expect_err("no key");
    assert!(err.message().contains("root key"), "{err}");

    // A missing secret is refused, and never made again in its place.
    let kept = data.0.join("gate.key.kept");
    std::fs::rename(&secret, &kept).expect("away");
    let missing = wire_again(&conf).map(drop).expect_err("missing secret");
    assert!(missing.contains("is missing"), "{missing}");
    assert!(!secret.exists(), "no new secret made");

    // Another secret is refused, naming what to do.
    std::fs::write(&secret, [9u8; 32]).expect("another");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).expect("600");
    }
    let wrong = wire_again(&conf).map(drop).expect_err("another secret");
    assert!(wrong.contains("does not open the database"), "{wrong}");

    // Put back, it opens again.
    std::fs::remove_file(&secret).expect("remove");
    std::fs::rename(&kept, &secret).expect("back");
    drop(wire_again(&conf).expect("opens with its secret"));
}

#[test]
fn a_rotated_master_secret_keeps_the_data_and_retires_the_old_export() {
    let data = temp_dir("rotate");
    let away = temp_dir("rotate-away");
    let dir = data.0.join("nex");
    let conf = config(&data.0);
    let secret = data.0.join("gate.key");
    drop(wire_again(&conf).expect("the first start"));
    {
        let db = reopen(&dir);
        NexAuth::new(db.clone())
            .ensure_account("kept@example.com", "a password to keep", &["member"])
            .expect("account");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    // An export goes only to a folder others can't open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&away.0, std::fs::Permissions::from_mode(0o700)).expect("700");
    }
    let old = away.0.join("old.key");
    wasp::export_secret(&conf, &data.0, &old).expect("exported");
    assert!(wasp::secret_export_warning(&conf).is_none(), "exported");
    let before = std::fs::read(&secret).expect("secret");

    let said = wasp::rotate_secret(&conf, &data.0, false).expect("rotated");
    assert!(said.contains("Export it now"), "{said}");
    let after = std::fs::read(&secret).expect("secret");
    assert_ne!(before, after, "a new secret");
    assert!(
        !data.0.join("gate.key.next").exists(),
        "nothing left halfway"
    );
    assert!(
        wasp::secret_export_warning(&conf).is_some(),
        "the old export no longer counts"
    );
    let signs_in = |dir: &Path| {
        NexAuth::new(reopen(dir))
            .sign_in("kept@example.com", "a password to keep")
            .expect("sign in")
            .is_some()
    };
    assert!(signs_in(&dir), "the account signs in after the rotation");

    // The old export no longer opens the database.
    std::thread::sleep(Duration::from_millis(100));
    let master = wasp::secret::read_or_create(&old).expect("old");
    let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key");
    let err = NexDb::open_keyed(&dir, Duration::from_secs(5), Some(&key)).expect_err("old key");
    assert!(err.message().contains("does not open"), "{err}");

    // A rotation cut short after the re-key, before the new secret took
    // the old one's place, is finished at the next start.
    let next = data.0.join("gate.key.next");
    wasp::secret::create(&next).expect("next");
    {
        let db = reopen(&dir);
        let master = wasp::secret::read_or_create(&next).expect("next");
        let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key");
        db.rekey(&key).expect("re-keyed");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let new = std::fs::read(&next).expect("next");
    drop(wire_again(&conf).expect("starts, finishing the rotation"));
    assert!(!next.exists(), "finished");
    assert_eq!(
        std::fs::read(&secret).expect("secret"),
        new,
        "the new secret in place"
    );
    assert!(
        signs_in(&dir),
        "the account signs in after the finished rotation"
    );
}

// The data folder stays owner-only, whether the first start makes it (the
// master secret is written before the database) or a database from before
// moves to the master secret.
#[cfg(unix)]
#[test]
fn the_data_folder_stays_owner_only_on_a_fresh_start_and_after_the_move() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    let root = temp_dir("modes");

    // A fresh start: nothing there yet.
    let fresh = root.0.join("fresh");
    drop(wire_again(&config(&fresh)).expect("the first start"));
    assert!(fresh.join("gate.key").is_file());
    assert_eq!(mode(&fresh), 0o700, "data folder after a fresh start");
    assert_eq!(
        mode(&fresh.join("nex")),
        0o700,
        "database folder after a fresh start"
    );

    // A database from before, on its own key file, moved at the first start.
    let before = root.0.join("before");
    {
        let db = NexDb::open(&before.join("nex")).expect("a database as before");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    assert!(before.join("nex").join("auth").join("keys").is_file());
    drop(wire_again(&config(&before)).expect("the start that moves it"));
    assert!(
        !before.join("nex").join("auth").join("keys").exists(),
        "moved"
    );
    assert_eq!(mode(&before), 0o700, "data folder after the move");
    assert_eq!(
        mode(&before.join("nex")),
        0o700,
        "database folder after the move"
    );
}

// Tools open a site's database with the master secret beside it; nex-db's
// own key file alone no longer opens it.
#[test]
fn a_tool_opens_the_site_database_with_the_secret_beside_it() {
    let data = temp_dir("beside");
    let dir = data.0.join("nex");
    drop(wire_again(&config(&data.0)).expect("the first start"));
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    let db = loop {
        match NexDb::open_beside_secret(&dir) {
            Ok(db) => break db,
            Err(e) if t.elapsed() < Duration::from_secs(5) && e.message().contains("in use") => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    db.close(Duration::from_secs(5)).expect("closed");
    let err = NexDb::open_keyed(&dir, Duration::from_secs(5), None).expect_err("own key file");
    assert!(err.message().contains("root key"), "{err}");
}

/// Every file under `dir` that holds `needle`.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).expect("read dir").flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else if std::fs::read(&p)
                .map(|b| b.windows(needle.len()).any(|w| w == needle))
                .unwrap_or(false)
            {
                found.push(p);
            }
        }
    }
    found
}

#[test]
fn content_reaches_the_disk_sealed() {
    let data = temp_dir("sealed");
    let dir = data.0.join("nex");
    // Under the master secret, as a site keeps it.
    let secret = data.0.join("gate.key");
    let _ = wasp::secret::read_or_create(&secret).expect("secret");
    let marker = "a sentence only this test writes, 7f3a91c2";
    {
        let db = open_db(&dir).expect("open");
        // A new database has nothing stored in plaintext; the pass records
        // that, and has nothing left to do after.
        assert_eq!(db.seal_content().expect("seal"), 0);
        assert!(!db.content_sealing());
        assert_eq!(db.seal_content().expect("seal again"), 0);
        let store = NexStore::new(db.clone());
        store
            .put(&Stored {
                kind: "post".into(),
                slug: "sealed".into(),
                title: format!("Title {marker}"),
                summary: String::new(),
                body: format!("Body {marker}."),
                date: "2026-12-07".into(),
                meta: wasp::content::Meta::default(),
                fields: Vec::new(),
                publish: wasp::content::Publish::default(),
            })
            .expect("put");
        drop(store);
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let found = files_holding(&dir, marker.as_bytes());
    assert!(found.is_empty(), "plaintext on disk in {found:?}");
    // And it reads back.
    let store = NexStore::new(reopen(&dir));
    let post = store
        .load()
        .expect("load")
        .into_iter()
        .find(|s| s.slug == "sealed")
        .expect("the post");
    assert_eq!(post.body, format!("Body {marker}."));
}

fn config_with_backups(data: &Path, backups: &Path) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"0s\"\n\n[backup]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.join("nex")),
        slash(backups)
    ))
    .expect("config")
}

#[test]
fn a_new_database_owes_nothing_and_keeps_the_record_older_builds_go_by() {
    use wasp::format::{KEYING, SEALING, marker, record};
    let data = temp_dir("keying");
    let backups = data.0.join("backups");
    let dir = data.0.join("nex");
    let conf = config_with_backups(&data.0, &backups);
    // A new database has nothing to rewrite and nothing put aside. The
    // record is written for a build on nex-db 0.9.22 put back by rollback.
    drop(wire_again(&conf).expect("the first start"));
    {
        let db = reopen(&dir);
        assert!(!db.compact_due().any());
        wasp::backup::make(&db, &backups).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    assert!(record(&dir, &KEYING).exists());
    assert!(!backups.join(KEYING.aside).exists());
    assert!(!backups.join(SEALING.aside).exists());
    // Gone, it comes back at the next start, and nothing is put aside.
    std::fs::remove_file(record(&dir, &KEYING)).expect("record");
    drop(wire_again(&conf).expect("the start after"));
    assert!(record(&dir, &KEYING).exists());
    assert!(!marker(&dir, &KEYING).exists());
    assert!(backups.join("nex/BACKUP").exists());
    assert!(!backups.join(KEYING.aside).exists());
    assert!(wasp::backup::before_change_warning(&backups).is_none());
    // A restore writes no record: the backup says what is due.
    let since = data.0.join("since");
    wasp::backup::restore(&backups, &since, Some(&data.0.join("gate.key"))).expect("restore");
    assert!(!record(&since.join("nex"), &KEYING).exists());
}

fn post(slug: &str) -> Stored {
    Stored {
        kind: "post".into(),
        slug: slug.into(),
        title: format!("Title {slug}"),
        summary: String::new(),
        body: format!("Body of {slug}, long enough to make a record of some size."),
        date: "2026-12-17".into(),
        meta: wasp::content::Meta::default(),
        fields: Vec::new(),
        publish: wasp::content::Publish::default(),
    }
}

#[test]
fn a_damaged_log_is_refused_by_kind_and_its_cut_checked_against_the_backup() {
    let data = temp_dir("log-cut");
    let backups = data.0.join("backups");
    let dir = data.0.join("nex");
    let secret = data.0.join("gate.key");
    let _ = wasp::secret::read_or_create(&secret).expect("secret");
    let conf = config_with_backups(&data.0, &backups);
    {
        let db = open_db(&dir).expect("open");
        let store = NexStore::new(db.clone());
        for i in 0..20 {
            store.put(&post(&format!("before-{i}"))).expect("put");
        }
        wasp::backup::make(&db, &backups).expect("backup");
        for i in 0..20 {
            store.put(&post(&format!("after-{i}"))).expect("put");
        }
        drop(store);
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let said = wasp::backup::verify(&backups, Some(&secret)).expect("verify");
    assert!(said.contains("restores and opens"), "{said}");
    let held = wasp::backup::newest_position(&backups, Some(&secret)).expect("position");
    assert!(held > 0);

    // A record three quarters into the log damaged, whole records after it.
    let log = dir.join("core").join("log");
    let mut segments: Vec<_> = std::fs::read_dir(&log)
        .expect("log")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && std::fs::metadata(p).map_or(0, |m| m.len()) > 4096)
        .collect();
    segments.sort();
    let segment = segments.last().expect("a log segment").clone();
    let mut bytes = std::fs::read(&segment).expect("segment");
    let at = bytes.len() * 3 / 4;
    bytes[at] ^= 0xff;
    std::fs::write(&segment, &bytes).expect("damage");

    let refused = open_db(&dir).expect_err("a damaged log");
    assert!(refused.message().contains("damaged record"), "{refused}");
    assert_eq!(wasp::nex::refusal(), Some("database-log-damaged"));

    // The preview: the cut keeps everything the backup holds, and nothing is
    // cut without the flag.
    let scratch = data.0.join("log-cut");
    let said = wasp::preview_log_cut(&conf, &data.0, &scratch).expect("preview");
    assert!(said.contains("damaged record at byte"), "{said}");
    assert!(said.contains("keeps all of them"), "{said}");
    assert!(said.contains("nothing is cut yet"), "{said}");
    assert!(scratch.is_dir());
    assert_eq!(
        std::fs::read(&segment).expect("segment"),
        bytes,
        "the preview changed the log"
    );
    // A second preview into the same folder is refused.
    assert!(wasp::preview_log_cut(&conf, &data.0, &scratch).is_err());
    let point: u64 = said
        .split("--cut-at ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .expect("the preview names the cut point");

    // A cut point other than the preview's cuts nothing.
    let wrong = data.0.join("log-cut-wrong");
    let refused = wasp::cut_log(&conf, &data.0, &wrong, point + 1).expect_err("a wrong cut point");
    assert!(refused.contains("nothing was cut"), "{refused}");
    assert!(!wrong.exists(), "the refused cut left its copy");
    assert_eq!(
        std::fs::read(&segment).expect("segment"),
        bytes,
        "a refused cut changed the log"
    );
    let parent = dir.parent().expect("parent");
    let asides = |p: &std::path::Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(p)
            .expect("parent")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.to_string_lossy().contains(".log-before-cut-"))
            .collect()
    };
    assert!(asides(parent).is_empty());

    // The cut at the preview's point: the log from before it kept whole,
    // the removed tail with it. Here the damage is in commits the stores
    // already hold (a clean close wrote them), so the start after the cut
    // refuses: that log goes back, and the newest backup is restored
    // instead, with everything it held.
    let cut_scratch = data.0.join("log-cut-2");
    let said = wasp::cut_log(&conf, &data.0, &cut_scratch, point).expect("the cut");
    assert!(
        said.contains(&format!("keeps commits up to {point}")),
        "{said}"
    );
    let kept = asides(parent);
    assert_eq!(kept.len(), 1, "{kept:?}");
    let aside = kept[0].clone();
    let name = segment.file_name().expect("name");
    assert_eq!(
        std::fs::read(aside.join(name)).expect("kept segment"),
        bytes,
        "the tail was not kept"
    );
    assert!(!cut_scratch.exists());
    let after = open_db(&dir).expect_err("the stores hold more than the cut log");
    assert!(after.message().contains("NEX-1007"), "{after}");
    std::fs::remove_dir_all(&log).expect("the cut copy");
    std::fs::rename(&aside, &log).expect("put back");
    let restored = data.0.join("restored");
    wasp::backup::restore_secret_in_place(&backups, &restored, &secret).expect("restore");
    let master = wasp::secret::read(&secret).expect("secret");
    let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key");
    let db = NexDb::open_keyed(&restored.join("nex"), Duration::ZERO, Some(&*key)).expect("opens");
    assert_eq!(db.position(), held);
    let store = NexStore::new(db.clone());
    let slugs: Vec<String> = store
        .load()
        .expect("load")
        .into_iter()
        .map(|s| s.slug)
        .collect();
    for i in 0..20 {
        assert!(slugs.contains(&format!("before-{i}")), "{slugs:?}");
    }
    drop(store);
    db.close(Duration::from_secs(5)).expect("closed");
}

#[test]
fn a_restore_can_leave_the_secret_where_it_is() {
    let data = temp_dir("in-place");
    let backups = data.0.join("backups");
    let conf = config_with_backups(&data.0, &backups);
    drop(wire_again(&conf).expect("the first start"));
    {
        let db = reopen(&data.0.join("nex"));
        wasp::backup::make(&db, &backups).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let secret = data.0.join("gate.key");

    // A secret that isn't this database's is refused, and nothing is left.
    let other = data.0.join("other.key");
    drop(wasp::secret::read_or_create(&other).expect("another secret"));
    let wrong = data.0.join("wrong");
    let said = wasp::backup::restore_secret_in_place(&backups, &wrong, &other)
        .expect_err("another secret");
    assert!(said.contains("did not open"), "{said}");
    assert!(!wrong.join("nex").exists());
    assert!(!wrong.join("gate.key").exists());

    // The right one: the database is there, no copy of the secret is, and
    // it opens with the key from the secret where it is.
    let into = data.0.join("restored");
    let done = wasp::backup::restore_secret_in_place(&backups, &into, &secret)
        .expect("restore")
        .said;
    assert!(done.contains("no copy written"), "{done}");
    assert!(!into.join("gate.key").exists(), "a copy of the secret");
    let master = wasp::secret::read(&secret).expect("secret");
    let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key");
    NexDb::open_keyed(&into.join("nex"), Duration::ZERO, Some(&*key))
        .expect("opens")
        .close(Duration::from_secs(5))
        .expect("closed");

    // Never over a database, and never beside a secret already there.
    let again = wasp::backup::restore_secret_in_place(&backups, &into, &secret)
        .expect_err("over the restored one");
    assert!(again.contains("not empty"), "{again}");
    let beside = data.0.join("beside");
    std::fs::create_dir_all(&beside).expect("folder");
    std::fs::copy(&secret, beside.join("gate.key")).expect("key");
    let refused = wasp::backup::restore_secret_in_place(&backups, &beside, &secret)
        .expect_err("a secret already there");
    assert!(refused.contains("is there already"), "{refused}");
    assert!(!beside.join("nex").exists());
}

#[test]
fn files_kept_in_the_clear_are_sealed_once_and_their_backup_copies_put_aside() {
    use wasp::blob::{
        BlobKeys, BlobStore, LocalFiles, Objects, PlainBlobs, ReadObjects as _, SealedBlobs,
    };
    use wasp::format::FILE_SEALING;
    let data = temp_dir("file-sealing");
    let backups = data.0.join("backups");
    let blobs = data.0.join("blobs");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"0s\"\n\n[backup]\npath = \"{}\"\n\n[blobs]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.0.join("nex")),
        slash(&backups),
        slash(&blobs)
    ))
    .expect("config");
    drop(wire_again(&conf).expect("the first start"));
    let secret = data.0.join("gate.key");
    let keys = |path: &Path| {
        Arc::new(
            BlobKeys::from_master(&wasp::secret::read_or_create(path).expect("secret"))
                .expect("keys"),
        )
    };

    // A file sent before files were sealed, kept as it is, and its backup.
    let marker = b"a file only this test sends, 5c1e0b77";
    let chat = blobs.join("wchat");
    let id = PlainBlobs::open(&chat)
        .expect("store")
        .put(&mut &marker[..], 1 << 20)
        .expect("put")
        .id;
    {
        let db = reopen(&data.0.join("nex"));
        wasp::backup::make(&db, &backups).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let copy = LocalFiles::open(&backups.join("blobs/wchat")).expect("copy");
    wasp::blob::mirror_files(&LocalFiles::open(&chat).expect("files"), &copy).expect("mirror");
    assert!(!files_holding(&backups.join("blobs"), marker).is_empty());

    let said = wasp::upgrade_database(&conf, &data.0, false, false).expect("upgraded");
    assert!(said.contains(FILE_SEALING.says), "{said}");
    assert!(files_holding(&blobs, marker).is_empty(), "sealed");
    assert!(
        LocalFiles::open(&chat)
            .expect("files")
            .sealed()
            .expect("mark")
    );
    // The backup's copies go aside whole; the database's backup stays.
    assert!(!backups.join("blobs").exists());
    assert!(!files_holding(&backups.join(FILE_SEALING.aside), marker).is_empty());
    assert!(backups.join("nex/BACKUP").exists());
    assert!(backups.join(FILE_SEALING.at_file).exists());
    let warned = wasp::backup::before_change_warning(&backups).expect("warned");
    assert!(warned.contains(FILE_SEALING.holds), "{warned}");
    assert!(!warned.contains("was put aside before"), "{warned}");
    let read = |keys: Arc<BlobKeys>| {
        let files: Arc<dyn Objects> = Arc::new(LocalFiles::open(&chat).expect("files"));
        wasp::blob::read_all(&SealedBlobs::new(files, keys).expect("store"), &id).expect("read")
    };
    assert_eq!(read(keys(&secret)).as_deref(), Some(&marker[..]));

    // Once only.
    let said = wasp::upgrade_database(&conf, &data.0, false, false).expect("again");
    assert!(!said.contains(FILE_SEALING.says), "{said}");

    // A new master secret seals them again under it.
    let before = keys(&secret);
    let said = wasp::rotate_secret(&conf, &data.0, false).expect("rotated");
    assert!(said.contains("sealed again"), "{said}");
    assert_eq!(read(keys(&secret)).as_deref(), Some(&marker[..]));
    assert_eq!(read(before), None, "the old secret opens nothing");

    // Going back unseals them in place.
    assert_eq!(wasp::unseal_files(&conf, &data.0), Ok(1));
    let plain = PlainBlobs::open(&chat).expect("store");
    assert_eq!(
        wasp::blob::read_all(&plain, &id).expect("read").as_deref(),
        Some(&marker[..])
    );
    assert!(
        !LocalFiles::open(&chat)
            .expect("files")
            .sealed()
            .expect("mark")
    );
}

/// An Ed25519 public key (RFC 8032, test 1).
#[cfg(feature = "devices")]
const DEVICE_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

#[cfg(feature = "devices")]
#[test]
fn a_device_is_bound_only_once_the_database_was_made_ready_for_it() {
    use wasp::format::{DEVICE_BINDING, devices_ready, marker, record};
    let data = temp_dir("devices");
    let backups = data.0.join("backups");
    let dir = data.0.join("nex");
    let off = config_with_backups(&data.0, &backups);
    drop(wire_again(&off).expect("the first start"));
    let mail = "device@example.com";
    {
        let db = reopen(&dir);
        let auth = NexAuth::new(db.clone());
        let user = auth
            .ensure_account(mail, "a long enough password", &[])
            .expect("made")
            .expect("new");
        // Not ready: refused, and nothing written.
        let err = auth.bind_device(user, &DEVICE_KEY).expect_err("not ready");
        assert!(err.to_string().contains("wasp db devices"), "{err}");
        assert!(auth.devices(user).expect("devices").is_empty());
        wasp::backup::make(&db, &backups).expect("backup");
        drop(auth);
        db.close(Duration::from_secs(5)).expect("closed");
    }
    // An upgrade and a start never make it.
    let said = wasp::upgrade_database(&off, &data.0, false, false).expect("upgraded");
    assert!(!said.contains(DEVICE_BINDING.says), "{said}");
    drop(wire_again(&off).expect("a start"));
    assert!(!devices_ready(&dir));

    // `wasp db devices` makes it: the backups from before go aside first.
    let said = wasp::ready_devices(&off, &data.0, false).expect("made ready");
    assert!(said.contains(DEVICE_BINDING.says), "{said}");
    assert!(said.contains(DEVICE_BINDING.aside), "{said}");
    assert!(devices_ready(&dir));
    assert!(record(&dir, &DEVICE_BINDING).exists());
    assert!(!marker(&dir, &DEVICE_BINDING).exists());
    let aside = backups.join(DEVICE_BINDING.aside);
    assert!(aside.join("nex/BACKUP").exists());
    assert_eq!(
        std::fs::read_to_string(aside.join(wasp::backup::RESTORE))
            .expect("restore note")
            .trim(),
        "nex"
    );
    assert!(!backups.join("nex").exists());
    assert!(backups.join(DEVICE_BINDING.at_file).exists());
    let warned = wasp::backup::before_change_warning(&backups).expect("warned");
    assert!(warned.contains(DEVICE_BINDING.holds), "{warned}");

    // Once only; an upgrade after it finds nothing to do and keeps it.
    let said = wasp::ready_devices(&off, &data.0, false).expect("again");
    assert!(said.contains("already"), "{said}");
    let said = wasp::upgrade_database(&off, &data.0, false, false).expect("upgraded");
    assert!(!said.contains(DEVICE_BINDING.says), "{said}");
    assert!(devices_ready(&dir));

    // A pass stopped halfway (its marker left) is finished by the next
    // start, and binding waits until it is.
    std::fs::write(marker(&dir, &DEVICE_BINDING), "").expect("marker");
    assert!(!devices_ready(&dir));
    drop(wire_again(&off).expect("a start"));
    assert!(devices_ready(&dir));

    // Ready: bound, listed, removed.
    {
        let db = reopen(&dir);
        let auth = NexAuth::new(db.clone());
        let user = auth.known(mail).expect("known").expect("there");
        let id = auth.bind_device(user, &DEVICE_KEY).expect("bound");
        assert_eq!(id.len(), 32);
        assert_eq!(auth.devices(user).expect("devices"), vec![id.clone()]);
        assert!(auth.bind_device(user, &[1; 7]).is_err(), "not a key");
        assert!(auth.remove_device(user, &id).expect("removed"));
        assert!(!auth.remove_device(user, &id).expect("gone"));
        drop(auth);
        db.close(Duration::from_secs(5)).expect("closed");
    }

    // The backup put aside is the database from before: restored, it is
    // not ready, so nothing binds a device on it until it is made ready.
    let since = data.0.join("since");
    wasp::backup::restore(&aside, &since, Some(&data.0.join("gate.key"))).expect("restore");
    assert!(!devices_ready(&since.join("nex")));
}

#[test]
fn several_saves_are_stored_in_one_commit_or_none_is() {
    use wasp::content::{Meta, Publish, StoreChange};
    let tmp = temp_dir("batch");
    let dir = tmp.0.join("nex");
    let entry = |slug: &str, title: &str| Stored {
        kind: "post".to_owned(),
        slug: slug.to_owned(),
        title: title.to_owned(),
        summary: String::new(),
        body: "Body.".to_owned(),
        date: "2026-12-22".to_owned(),
        meta: Meta::default(),
        fields: Vec::new(),
        publish: Publish::default(),
    };
    {
        let db = open_db(&dir).expect("open");
        let store = NexStore::new(db.clone());
        store.put(&entry("old", "Old")).expect("old");
        store.put(&entry("gone", "Gone")).expect("gone");
        let (a, b, edited) = (entry("a", "A"), entry("b", "B"), entry("old", "Old edited"));
        store
            .apply_all(&[
                StoreChange::Put(&a),
                StoreChange::Put(&b),
                StoreChange::Put(&edited),
                StoreChange::Remove("gone"),
            ])
            .expect("nex-db stores a batch")
            .expect("stored");
        // One change nex-db refuses: none of the batch is stored.
        let d = entry("d", "D");
        let mut bad = entry("c", "C");
        bad.fields.push(("bad name!".to_owned(), "x".to_owned()));
        let refused = store
            .apply_all(&[
                StoreChange::Put(&d),
                StoreChange::Remove("a"),
                StoreChange::Put(&bad),
            ])
            .expect("nex-db stores a batch");
        assert!(refused.is_err(), "the bad field name is refused");
        drop(store);
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let store = NexStore::new(reopen(&dir));
    let mut held: Vec<(String, String)> = store
        .load()
        .expect("load")
        .into_iter()
        .map(|s| (s.slug, s.title))
        .collect();
    held.sort();
    assert_eq!(
        held,
        [
            ("a".to_owned(), "A".to_owned()),
            ("b".to_owned(), "B".to_owned()),
            ("old".to_owned(), "Old edited".to_owned()),
        ],
        "the first batch whole, nothing of the refused one"
    );
}

/// The child of [`a_kill_mid_batch_leaves_each_save_whole_or_absent`]:
/// saves from eight threads until it is killed, printing each save once
/// it is acked. Does nothing unless the parent started it.
#[test]
fn kill_mid_batch_child() {
    use std::io::Write as _;
    use wasp::content::{Content, Draft, Fields, Kind, Manifest, Meta, Publish};
    let Some(dir) = std::env::var_os("WASP_KILL_CHILD_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    // Listings with owners: each save also sets a status and an owner.
    let owned = std::env::var_os("WASP_KILL_CHILD_OWNED").is_some();
    let declared = if owned {
        Fields::from_config(
            &Config::from_text("[content.kind.listing]\nowners = true\n").expect("toml"),
        )
        .expect("fields")
    } else {
        Fields::default()
    };
    let kind = declared.kind("listing").unwrap_or(Kind::Post);
    let db = open_db(&dir).expect("open");
    let store: Arc<dyn ContentStore> = if owned {
        Arc::new(NexStore::new(db.clone()).with_kinds(vec!["listing".into()]))
    } else {
        Arc::new(NexStore::new(db.clone()))
    };
    let content = Content::new(Manifest::open_with(store, "", false, declared).expect("manifest"));
    let out = std::sync::Mutex::new(std::io::stdout());
    let acked = |line: String| {
        let mut out = out.lock().expect("stdout");
        writeln!(out, "{line}").expect("write");
        out.flush().expect("flush");
    };
    // The status and owner go with the save's title: one, two, moved.
    let publish = |title: &str| {
        if !owned {
            return Publish::default();
        }
        let (status, owner) = owned_save(title.split(' ').next().unwrap_or(""));
        Publish {
            status: status.to_owned(),
            owner: owner.to_owned(),
            ..Publish::default()
        }
    };
    let draft = |slug: &str, title: &str, body: &str| -> Draft<'static> {
        Draft {
            kind,
            slug: Box::leak(slug.to_owned().into_boxed_str()),
            title: Box::leak(title.to_owned().into_boxed_str()),
            summary: "",
            body: Box::leak(body.to_owned().into_boxed_str()),
            date: "2026-12-22",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: publish(title),
        }
    };
    std::thread::scope(|scope| {
        for t in 0..8 {
            let (content, acked, draft) = (&content, &acked, &draft);
            scope.spawn(move || {
                for k in 0..100_000 {
                    let slug = format!("c{t}-{k}");
                    let one = draft(&slug, &format!("One {slug}"), &format!("Body one {slug}"));
                    content.save(&one, None).expect("save one");
                    acked(format!("acked 1 {slug}"));
                    if k % 2 == 0 {
                        let two = draft(&slug, &format!("Two {slug}"), &format!("Body two {slug}"));
                        content.save(&two, Some(&slug)).expect("save two");
                        acked(format!("acked 2 {slug}"));
                    }
                    // A rename: the new slug and the old one's removal.
                    if k % 3 == 1 {
                        let new = format!("r{t}-{k}");
                        let moved =
                            draft(&new, &format!("Moved {new}"), &format!("Body moved {new}"));
                        content.save(&moved, Some(&slug)).expect("rename");
                        acked(format!("acked 3 {slug} {new}"));
                    }
                }
            });
        }
    });
}

/// The status and owner each save of a listing sets, by its title's first
/// word.
fn owned_save(first: &str) -> (&'static str, &'static str) {
    match first {
        "One" => ("review", "o1"),
        "Two" => ("sold", "o2"),
        _ => ("pending", "o3"),
    }
}

#[test]
fn a_kill_mid_batch_leaves_each_save_whole_or_absent() {
    use std::collections::HashMap;
    use std::io::BufRead as _;
    for (round, kill_after, owned) in [
        (0, 150, false),
        (1, 600, false),
        (2, 1500, false),
        (3, 600, true),
        (4, 1500, true),
    ] {
        let tmp = temp_dir(&format!("kill-{round}"));
        let dir = tmp.0.join("nex");
        let mut child = std::process::Command::new(std::env::current_exe().expect("exe"));
        if owned {
            child.env("WASP_KILL_CHILD_OWNED", "1");
        }
        let mut child = child
            .args([
                "kill_mid_batch_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("WASP_KILL_CHILD_DIR", &dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("child");
        let stdout = child.stdout.take().expect("stdout");
        let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reader = {
            let lines = lines.clone();
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if line.starts_with("acked ") {
                        lines.lock().expect("lines").push(line);
                    }
                }
            })
        };
        let until = Instant::now() + Duration::from_secs(120);
        while lines.lock().expect("lines").len() < kill_after {
            assert!(
                Instant::now() < until,
                "round {round}: the child never got going"
            );
            assert!(
                child.try_wait().expect("child").is_none(),
                "round {round}: the child ended"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // Killed outright, saves in flight: no close, no flush.
        child.kill().expect("kill");
        child.wait().expect("wait");
        reader.join().expect("reader");
        let acked = lines.lock().expect("lines").clone();

        let store = if owned {
            NexStore::new(reopen(&dir)).with_kinds(vec!["listing".into()])
        } else {
            NexStore::new(reopen(&dir))
        };
        let stored = store.load().expect("load");
        // A listing's status and draft mark are from the same save as its
        // title and text. Its owner is its first save's: each save asks for
        // its own, and edits and renames keep the one the entry has.
        for s in stored.iter().filter(|_| owned) {
            let (status, _) = owned_save(s.title.split(' ').next().unwrap_or(""));
            assert_eq!(
                (
                    s.publish.status.as_str(),
                    s.publish.owner.as_str(),
                    s.publish.draft
                ),
                (status, "o1", status == "review"),
                "round {round}: `{}` is part of a save: {:?}",
                s.slug,
                s.title
            );
        }
        let held: HashMap<String, (String, String)> = stored
            .into_iter()
            .map(|s| (s.slug, (s.title, s.body)))
            .collect();
        // Everything stored is one save whole, never a mix.
        for (slug, (title, body)) in &held {
            let whole = (title == &format!("One {slug}") && body == &format!("Body one {slug}"))
                || (title == &format!("Two {slug}") && body == &format!("Body two {slug}"))
                || (title == &format!("Moved {slug}") && body == &format!("Body moved {slug}"));
            assert!(
                whole,
                "round {round}: `{slug}` is part of a save: {title:?} {body:?}"
            );
        }
        // A rename is whole too: never the new slug and the old one both.
        for slug in held.keys().filter(|s| s.starts_with('r')) {
            let old = format!("c{}", &slug[1..]);
            assert!(
                !held.contains_key(&old),
                "round {round}: `{slug}` and its old slug `{old}` are both stored"
            );
        }
        // Every acked save is stored, under its new slug once renamed (the
        // rename may be stored and not yet acked).
        for line in &acked {
            let mut parts = line.split(' ').skip(1);
            let (which, slug) = (parts.next().expect("which"), parts.next().expect("slug"));
            if which == "3" {
                let new = parts.next().expect("new slug");
                assert!(
                    held.contains_key(new),
                    "round {round}: acked rename `{new}` lost"
                );
                assert!(
                    !held.contains_key(slug),
                    "round {round}: `{slug}` kept after its rename"
                );
                continue;
            }
            if held.contains_key(&format!("r{}", &slug[1..])) {
                continue;
            }
            let (title, _) = held
                .get(slug)
                .unwrap_or_else(|| panic!("round {round}: acked `{slug}` is not stored"));
            if which == "2" {
                assert_eq!(
                    title,
                    &format!("Two {slug}"),
                    "round {round}: acked edit lost"
                );
            }
        }
        assert!(held.len() >= acked.iter().filter(|l| l.starts_with("acked 1")).count());
    }
}

#[test]
fn a_database_nex_db_cant_vouch_for_is_refused_and_reauthenticated_only_when_asked() {
    let data = temp_dir("reauthenticate");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"0s\"\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    drop(wire_again(&conf).expect("the first start"));
    let dir = data.0.join("nex");
    let copies = data.0.join("nex.crash-copies");

    // Without its state record nex-db answers as it does for a database an
    // earlier build wrote last: refused, and the way out named.
    std::fs::remove_file(dir.join("auth").join("state")).expect("the state record");
    for _ in 0..2 {
        let refused = wasp::upgrade_database(&conf, &data.0, false, false).expect_err("refused");
        assert!(
            refused.contains("NEX-1021") || refused.contains("NEX-1022"),
            "{refused}"
        );
        assert!(refused.contains("--reauthenticate"), "{refused}");
        assert!(
            refused.contains("start the earlier build once and stop it cleanly"),
            "{refused}"
        );
        assert!(refused.contains("loses nothing"), "{refused}");
        // The refusal changed nothing: the folder still counts as closed
        // cleanly, so no copy is made, the second time either.
        assert!(dir.join("CLOSED").exists(), "the clean close is kept");
        assert!(
            !copies.exists(),
            "no copy for a refusal that changed nothing"
        );
    }

    // After a crash it is never done: a database opens then without it.
    std::fs::rename(dir.join("CLOSED"), data.0.join("CLOSED.kept")).expect("aside");
    let crashed =
        wasp::upgrade_database(&conf, &data.0, false, true).expect_err("not after a crash");
    assert!(crashed.contains("not closed cleanly"), "{crashed}");
    assert!(crashed.contains("restore a backup only if"), "{crashed}");
    assert!(!copies.exists(), "nothing was opened");
    assert!(!dir.join("REAUTHENTICATED").exists());
    std::fs::rename(data.0.join("CLOSED.kept"), dir.join("CLOSED")).expect("back");

    // A write that failed on the disk: no build opens it until a person
    // removes the marker, and the refusal says how. Nothing else changes.
    std::fs::write(dir.join("core").join("SYNC_FAILED"), b"").expect("planted");
    let failed = wasp::upgrade_database(&conf, &data.0, false, true).expect_err("refused");
    assert!(failed.contains("SYNC_FAILED"), "{failed}");
    assert!(failed.contains("copy the whole folder"), "{failed}");
    assert!(
        failed.contains("upgrade again with --reauthenticate"),
        "{failed}"
    );
    assert!(dir.join("CLOSED").exists(), "the clean close is kept");
    assert!(!dir.join("REAUTHENTICATED").exists());
    std::fs::remove_file(dir.join("core").join("SYNC_FAILED")).expect("removed");

    // The master secret missing, then another one: nothing runs on the
    // folder, so never the running site's words; nothing changes.
    let secret = data.0.join("gate.key");
    let kept = std::fs::read(&secret).expect("the secret");
    std::fs::remove_file(&secret).expect("aside");
    let missing = wasp::upgrade_database(&conf, &data.0, false, true).expect_err("no secret");
    assert!(missing.contains("no master secret was found"), "{missing}");
    assert!(missing.contains("Don't restore a backup"), "{missing}");
    assert!(!missing.contains("keeps running"), "{missing}");
    std::fs::write(&secret, [7u8; 32]).expect("another secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let wrong = wasp::upgrade_database(&conf, &data.0, false, true).expect_err("wrong secret");
    assert!(
        wrong.contains("not the one the database was keyed with"),
        "{wrong}"
    );
    assert!(!wrong.contains("keeps running"), "{wrong}");
    std::fs::write(&secret, &kept).expect("the secret back");
    assert!(dir.join("CLOSED").exists(), "the clean close is kept");
    assert!(!dir.join("REAUTHENTICATED").exists());
    assert!(!copies.exists());

    // The record the first backup pass after it needs, as that pass reads
    // it: when it holds, and from when.
    let master = wasp::secret::read_or_create(&secret).expect("the secret");
    let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("the key");
    let key: &[u8; 32] = &key;
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs()
    };
    let record = || wasp::upgrade_mark::accepted(&dir, Some(key), now());

    // Stopped after the record and before nex-db accepted anything: the
    // record is there, the database not accepted. Run again, it accepts,
    // and keeps the record as it was: one, from the first run.
    let before = now() - 100;
    wasp::upgrade_mark::write_accepted(&dir, Some(key), before).expect("the record");

    // Asked for, on a folder closed cleanly: accepted, then it opens.
    let said = wasp::upgrade_database(&conf, &data.0, false, true).expect("reauthenticated");
    assert!(said.contains("reauthenticated the database"), "{said}");
    assert!(said.contains("stores accepted"), "{said}");
    assert!(said.contains("opened the database"), "{said}");
    assert_eq!(record(), Some(before), "the record kept as it was");

    // Once only: the next time there is nothing to do, and the record holds.
    let said = wasp::upgrade_database(&conf, &data.0, false, true).expect("again");
    assert!(said.contains("nothing to reauthenticate"), "{said}");
    assert_eq!(record(), Some(before));

    // Stopped right after nex-db accepted it, in the open after: accepted,
    // not closed cleanly, the record there. It opens as it is (a copy
    // first, as after any crash), and the record stays for the first pass.
    std::fs::remove_file(dir.join("CLOSED")).expect("as a kill leaves it");
    let said = wasp::upgrade_database(&conf, &data.0, false, true).expect("opens as it is");
    assert!(said.contains("opens as it is: accepted before"), "{said}");
    assert_eq!(record(), Some(before));
    assert!(dir.join("CLOSED").exists(), "closed cleanly again");

    // Accepted and no record (used up by a backup pass): nothing to do, and
    // no new record, so no second one arises.
    wasp::upgrade_mark::use_up(&dir);
    let said = wasp::upgrade_database(&conf, &data.0, false, true).expect("nothing to do");
    assert!(said.contains("nothing to reauthenticate"), "{said}");
    assert!(!dir.join("REAUTHENTICATED").exists(), "no second record");
    drop(wire_again(&conf).expect("starts"));

    // The record there, the database not accepted and not closed cleanly:
    // opened as it is, nex-db refuses it, and the refusal's way out (the
    // earlier build's clean start and stop) is what holds.
    std::fs::remove_file(dir.join("auth").join("state")).expect("not accepted");
    wasp::upgrade_mark::write_accepted(&dir, Some(key), now()).expect("the record");
    std::fs::remove_file(dir.join("CLOSED")).expect("not closed cleanly");
    let refused = wasp::upgrade_database(&conf, &data.0, false, true).expect_err("refused");
    assert!(refused.contains("not closed cleanly"), "{refused}");
    assert!(
        refused.contains("start the earlier build once"),
        "{refused}"
    );
    assert!(refused.contains("loses nothing"), "{refused}");
}

/// `wasp db upgrade --reauthenticate` killed at many points: run again,
/// it always ends with a database that opens, its accounts there; a kill
/// before it accepted anything leaves it refused as before, nothing lost.
#[test]
fn a_reauthenticate_killed_at_any_point_can_be_run_again() {
    let data = temp_dir("reauthenticate-kill");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let text = format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"nex\"\n\n[auth]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"0s\"\n",
        slash(&theme),
        slash(&data.0.join("nex"))
    );
    let conf_file = data.0.join("wasp.conf");
    std::fs::write(&conf_file, &text).expect("config");
    // Only this account may change it, or wasp refuses it.
    #[cfg(windows)]
    if let Ok(user) = std::env::var("USERNAME") {
        let me = std::env::var("USERDOMAIN").map_or(user.clone(), |d| format!("{d}\\{user}"));
        let _ = std::process::Command::new("icacls")
            .arg(&conf_file)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{me}:F"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let conf = Config::from_text(&text).expect("config");
    let dir = data.0.join("nex");
    let run = || {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_wasp"));
        c.args(["db", "upgrade", "--reauthenticate"])
            .env("WASP_CONFIG", &conf_file)
            .env("WASP_DATA_DIR", &data.0)
            .current_dir(&data.0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        c
    };
    for after_ms in [0u64, 3, 10, 25, 50, 100, 200, 400, 600, 900, 1300, 2000] {
        {
            let db = open_db(&dir).expect("open");
            NexAuth::new(db.clone())
                .add_account(
                    &format!("k{after_ms}@example.com"),
                    "K",
                    "member",
                    Some("a long password here"),
                )
                .expect("account");
            db.close(Duration::from_secs(5)).expect("closed");
        }
        std::fs::remove_file(dir.join("auth").join("state")).expect("as an earlier build left it");
        let mut child = run().spawn().expect("spawn");
        std::thread::sleep(Duration::from_millis(after_ms));
        let _ = child.kill();
        let _ = child.wait();
        // Run again to its end; an earlier build's clean start and stop
        // stands in for the step the refusal asks for, when it asks.
        let mut out = run().output().expect("again");
        let mut said = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() && said.contains("so it is not reauthenticated") {
            panic!("{after_ms} ms: refused where it should open as it is: {said}");
        }
        if !out.status.success() {
            out = run().output().expect("once more");
            said = String::from_utf8_lossy(&out.stderr).into_owned();
        }
        assert!(out.status.success(), "{after_ms} ms: {said}");
        // Accepted, so never without the record the first pass needs.
        assert!(
            dir.join("REAUTHENTICATED").exists(),
            "{after_ms} ms: accepted without its record"
        );
        let db = open_db(&dir).expect("opens");
        db.close(Duration::from_secs(5)).expect("closed");
        drop(wire_again(&conf).expect("starts"));
    }
    let db = open_db(&dir).expect("opens");
    let all = NexAuth::new(db.clone()).accounts().expect("read");
    for after_ms in [0u64, 3, 10, 25, 50, 100, 200, 400, 600, 900, 1300, 2000] {
        let who = format!("k{after_ms}@example.com");
        assert!(all.iter().any(|(e, _)| *e == who), "{who}");
    }
    db.close(Duration::from_secs(5)).expect("closed");
}
