//! Host profiles: each `[host.<name>]` is its own site, chosen by `Host`,
//! with its own name, theme, content and error pages; a host no profile
//! names gets 421 (or the default profile), never another site's content.

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::nex::{EDITOR_ROLE, MEMBER_ROLE, NexAuth};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const EDITOR: &str = "ed@example.com";
const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-hosts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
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

fn open(conf: &Config) -> (Door, SocketAddr) {
    let (door, addr, _) = open_db(conf);
    (door, addr)
}

/// [`open`], with the database (for accounts in another realm).
fn open_db(conf: &Config) -> (Door, SocketAddr, wasp::nex::NexDb) {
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
    serve(wiring)
}

/// The site `wiring` built, open on a loopback port, with the editor in the
/// shared realm.
fn serve(wiring: wasp::Wiring) -> (Door, SocketAddr, wasp::nex::NexDb) {
    let db = wiring.nex.clone().expect("nex-db");
    let auth = NexAuth::new(db.clone());
    auth.ensure_account(EDITOR, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("editor");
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
    (door, addr, db)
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
            .expect("csrf")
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

fn get(addr: SocketAddr, host: &str, target: &str, cookies: &[&str]) -> Got {
    let c = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    send(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{c}Connection: close\r\n\r\n"),
    )
}

fn post(addr: SocketAddr, host: &str, target: &str, cookies: &[&str], body: &str) -> Got {
    let c = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    send(
        addr,
        &format!(
            "POST {target} HTTP/1.1\r\nHost: {host}\r\n{c}Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn sign_in(addr: SocketAddr, host: &str) -> String {
    sign_in_as(addr, host, EDITOR, PASSWORD).expect("signed in")
}

/// A sign-in on `host`: the session cookie, or the status it was refused
/// with.
fn sign_in_as(addr: SocketAddr, host: &str, email: &str, password: &str) -> Result<String, u16> {
    let first = get(addr, host, "/sign-in", &[]);
    assert_eq!(first.status, 303, "{first:?}");
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let page = get(addr, host, "/sign-in", &[&pre]);
    let done = post(
        addr,
        host,
        "/sign-in",
        &[&pre],
        &format!(
            "email={}&password={}&csrf_token={}",
            encode(email),
            encode(password),
            encode(&page.csrf())
        ),
    );
    match done.cookie("__Host-nex") {
        Some(c) if done.status == 303 => Ok(c),
        _ => Err(done.status),
    }
}

fn config(data: &Path, extra: &str) -> Config {
    config_with(data, "", extra)
}

/// [`config`], with `blog_extra` added to the blog profile's table.
fn config_with(data: &Path, blog_extra: &str, extra: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let blog = data.join("blog-theme");
    copy_dir(&theme, &blog);
    // The blog's theme says whose page it is.
    let base = blog.join("pages/base.html");
    let text = std::fs::read_to_string(&base).expect("base");
    std::fs::write(&base, text.replace("<main>", "<main><p>blog theme</p>")).expect("write");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n[auth]\nstore = \"nex\"\n[content]\nstore = \"nex\"\n[nex]\npath = \"{}\"\n\
         [errors.404]\nmessage = \"Nothing at this address.\"\n\
         [host.main]\nhosts = [\"main.test\"]\ncontent = \"default\"\n\
         [host.blog]\nhosts = [\"blog.test\", \"*.blog.test\"]\nname = \"The Blog\"\ntheme = \"{}\"\ncontent = \"blog\"\n{blog_extra}\
         [host.blog.errors.404]\nmessage = \"No such post.\"\n{extra}",
        slash(&theme),
        slash(&data.join("nex")),
        slash(&blog)
    ))
    .expect("config")
}

#[test]
fn each_host_gets_its_own_site_and_an_unknown_host_none() {
    let data = temp_dir("profiles");
    let conf = config(&data.0, "");
    let (door, addr) = open(&conf);

    let main = get(addr, "main.test", "/", &[]);
    assert_eq!(main.status, 200, "{main:?}");
    assert!(!main.body.contains("blog theme"), "{}", main.body);
    let blog = get(addr, "blog.test", "/", &[]);
    assert_eq!(blog.status, 200, "{blog:?}");
    assert!(blog.body.contains("blog theme"), "{}", blog.body);
    assert!(blog.body.contains("The Blog"), "{}", blog.body);
    // A wildcard: one more label.
    let ann = get(addr, "ann.blog.test:8080", "/", &[]);
    assert!(ann.body.contains("blog theme"), "{}", ann.body);
    // The guest cache never hands one host's page to another.
    let again = get(addr, "main.test", "/", &[]);
    assert!(!again.body.contains("blog theme"));

    for host in ["other.test", "a.b.blog.test", "blog.test.evil.test"] {
        let none = get(addr, host, "/", &[]);
        assert_eq!(none.status, 421, "{host}: {none:?}");
        assert!(!none.body.contains("blog") && !none.body.contains("WASP"));
    }

    // Content is the profile's own: a post on main is not on the blog.
    let ed = sign_in(addr, "main.test");
    let form = get(addr, "main.test", "/admin/new/post", &[&ed]);
    let saved = post(
        addr,
        "main.test",
        "/admin/save",
        &[&ed],
        &format!(
            "kind=post&slug=only-on-main&was=&title=Main+only&summary=&date=2026-11-20&body=Hi.&csrf_token={}",
            encode(&form.csrf())
        ),
    );
    assert_eq!(saved.status, 303, "{saved:?}");
    assert_eq!(
        get(addr, "main.test", "/posts/only-on-main", &[]).status,
        200
    );
    let missing = get(addr, "blog.test", "/posts/only-on-main", &[]);
    assert_eq!(missing.status, 404);
    // The blog's own error message; main falls back to [errors].
    assert!(missing.body.contains("No such post."), "{}", missing.body);
    let main_missing = get(addr, "main.test", "/posts/nothing", &[]);
    assert!(
        main_missing.body.contains("Nothing at this address."),
        "{}",
        main_missing.body
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_default_profile_takes_the_hosts_no_profile_names() {
    let data = temp_dir("default");
    let conf = config(&data.0, "[host]\ndefault = \"main\"\n");
    let (door, addr) = open(&conf);
    let other = get(addr, "other.test", "/", &[]);
    assert_eq!(other.status, 200, "{other:?}");
    assert!(!other.body.contains("blog theme"));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_realm_of_its_own_keeps_its_accounts_and_sessions_apart() {
    const BLOGGER: &str = "blogger@example.com";
    let data = temp_dir("realms");
    let conf = config_with(&data.0, "realm = \"blog\"\n", "");
    let (door, addr, db) = open_db(&conf);
    NexAuth::new(db)
        .in_realm("blog")
        .expect("realm")
        .ensure_account(BLOGGER, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("blogger");

    // The main realm's account signs in on main, not on the blog.
    let ed = sign_in(addr, "main.test");
    assert_eq!(get(addr, "main.test", "/account", &[&ed]).status, 200);
    assert_eq!(
        get(addr, "blog.test", "/account", &[&ed]).status,
        303,
        "a main session is no one on the blog"
    );
    assert_eq!(sign_in_as(addr, "blog.test", EDITOR, PASSWORD), Err(401));

    // And the other way round.
    let blogger = sign_in_as(addr, "blog.test", BLOGGER, PASSWORD).expect("blog sign-in");
    assert_eq!(get(addr, "blog.test", "/account", &[&blogger]).status, 200);
    assert_eq!(
        get(addr, "ann.blog.test", "/account", &[&blogger]).status,
        200
    );
    assert_eq!(get(addr, "main.test", "/account", &[&blogger]).status, 303);
    assert_eq!(sign_in_as(addr, "main.test", BLOGGER, PASSWORD), Err(401));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_realm_s_boot_account_takes_its_own_password_only() {
    const BOSS: &str = "boss@example.com";
    const MAIN_PASSWORD: &str = "the main site password";
    const BLOG_PASSWORD: &str = "the blog realm password";
    let data = temp_dir("realm-admin");
    let conf = config_with(
        &data.0,
        &format!("realm = \"blog\"\nadmin = \"{BOSS}\"\n"),
        "",
    );
    // The main password is never used for a realm of its own.
    let refused = wasp::wire_with_passwords(&conf, Some(MAIN_PASSWORD), &|_| None)
        .expect_err("no realm password");
    assert!(refused.contains("WASP_ADMIN_PASSWORD_BLOG"), "{refused}");
    assert_eq!(wasp::admin_password_env("blog"), "WASP_ADMIN_PASSWORD_BLOG");

    let wiring = wasp::wire_with_passwords(&conf, Some(MAIN_PASSWORD), &|realm| {
        (realm == "blog").then(|| BLOG_PASSWORD.to_owned())
    })
    .expect("wiring");
    let (door, addr, _) = serve(wiring);
    assert!(sign_in_as(addr, "blog.test", BOSS, BLOG_PASSWORD).is_ok());
    assert_eq!(sign_in_as(addr, "blog.test", BOSS, MAIN_PASSWORD), Err(401));
    assert_eq!(sign_in_as(addr, "main.test", BOSS, BLOG_PASSWORD), Err(401));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn every_cookie_is_host_only() {
    let data = temp_dir("cookies");
    let conf = config(&data.0, "");
    let (door, addr) = open(&conf);
    let mut set: Vec<String> = Vec::new();
    let mut keep = |g: &Got| {
        set.extend(
            g.fields
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.clone()),
        );
    };
    let first = get(addr, "blog.test", "/sign-in", &[]);
    keep(&first);
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let page = get(addr, "blog.test", "/sign-in", &[&pre]);
    let done = post(
        addr,
        "blog.test",
        "/sign-in",
        &[&pre],
        &format!(
            "email={}&password={}&csrf_token={}",
            encode(EDITOR),
            encode(PASSWORD),
            encode(&page.csrf())
        ),
    );
    keep(&done);
    let session = done.cookie("__Host-nex").expect("session");
    let out = get(addr, "blog.test", "/account/security", &[&session]);
    keep(&out);
    assert!(set.len() >= 3, "{set:?}");
    for c in &set {
        assert!(c.starts_with("__Host-"), "{c}");
        assert!(
            !c.to_ascii_lowercase().contains("domain="),
            "no Domain: {c}"
        );
        assert!(c.contains("Path=/") && c.contains("Secure"), "{c}");
    }
    let _ = door.close(Duration::from_secs(2));
}

/// A GET on `host` with whole field lines (`Authorization: Bearer x`).
fn get_with(addr: SocketAddr, host: &str, target: &str, fields: &[String]) -> Got {
    let mut head = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n");
    for f in fields {
        head.push_str(f);
        head.push_str("\r\n");
    }
    send(addr, &format!("{head}Connection: close\r\n\r\n"))
}

#[test]
fn a_realm_keeps_its_sessions_and_keys_in_it() {
    const BLOGGER: &str = "blogger@example.com";
    let data = temp_dir("realm-keys");
    let conf = config_with(
        &data.0,
        "realm = \"blog\"\n",
        "[api]\nenabled = true\n[host.blog.api]\nprefix = \"/json\"\n",
    );
    let (door, addr, db) = open_db(&conf);
    NexAuth::new(db)
        .in_realm("blog")
        .expect("realm")
        .ensure_account(BLOGGER, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("blogger");
    let one = sign_in_as(addr, "blog.test", BLOGGER, PASSWORD).expect("first");
    let two = sign_in_as(addr, "blog.test", BLOGGER, PASSWORD).expect("second");

    // Ending the other session ends it in the blog's realm.
    let page = get(addr, "blog.test", "/account/security", &[&one]);
    assert_eq!(page.status, 200, "{page:?}");
    let other = {
        let at = page
            .body
            .find("name=\"session\" value=\"")
            .expect("the other")
            + 22;
        page.body[at..at + 32].to_owned()
    };
    let ended = post(
        addr,
        "blog.test",
        "/account/sessions/revoke",
        &[&one],
        &format!("session={other}&csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(ended.status, 200, "{ended:?}");
    assert!(
        ended.body.contains("That session is signed out."),
        "{}",
        ended.body
    );
    assert_eq!(get(addr, "blog.test", "/account", &[&two]).status, 303);

    // A key made on the blog works on the blog's own prefix, and nowhere
    // else: the main site's realm does not know it.
    let page = get(addr, "blog.test", "/account/security", &[&one]);
    let made = post(
        addr,
        "blog.test",
        "/account/keys",
        &[&one],
        &format!(
            "label=blog&days=30&scope=account%3Aread&password={}&csrf_token={}",
            encode(PASSWORD),
            encode(&page.csrf())
        ),
    );
    assert_eq!(made.status, 200, "{made:?}");
    let key = {
        let at = made.body.find("class=\"key\">").expect("the key") + 12;
        let rest = &made.body[at..];
        rest[..rest.find('<').expect("end")].to_owned()
    };
    let bearer = vec![format!("Authorization: Bearer {key}")];
    let me = get_with(addr, "blog.test", "/json/me", &bearer);
    assert_eq!(me.status, 200, "{me:?}");
    assert!(me.body.contains(BLOGGER), "{}", me.body);
    let elsewhere = get_with(addr, "main.test", "/api/v1/me", &bearer);
    assert_eq!(elsewhere.status, 401, "{elsewhere:?}");
    assert!(
        elsewhere.body.contains("\"code\":\"api.bad_key\""),
        "{}",
        elsewhere.body
    );
    let moved = get_with(addr, "blog.test", "/api/v1/me", &bearer);
    assert_eq!(moved.status, 404, "{moved:?}");
    assert!(!moved.body.contains("\"code\""), "{}", moved.body);

    // Signing out everywhere ends the realm's sessions and its keys.
    let page = get(addr, "blog.test", "/account/security", &[&one]);
    let out = post(
        addr,
        "blog.test",
        "/account/sign-out-everywhere",
        &[&one],
        &format!("csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(out.status, 303, "{out:?}");
    assert_eq!(get(addr, "blog.test", "/account", &[&one]).status, 303);
    assert_eq!(get_with(addr, "blog.test", "/json/me", &bearer).status, 401);
    let _ = door.close(Duration::from_secs(2));
}

/// The value of the hidden field `name` on a page.
fn hidden(page: &Got, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = page.body.find(&key).expect("field") + key.len();
    let rest = &page.body[at..];
    rest[..rest.find('"').expect("end")].to_owned()
}

#[test]
fn a_declared_form_checks_and_keeps_submissions() {
    let data = temp_dir("forms");
    let conf = config_with(
        &data.0,
        "[host.blog.form.dealer]\npath = \"/dealers/apply\"\ntitle = \"Dealer early access\"\nthanks = \"Thanks, we will call you.\"\n\
         [host.blog.form.dealer.fields.business]\ntype = \"text\"\nlabel = \"Business name\"\nrequired = true\norder = 1\n\
         [host.blog.form.dealer.fields.email]\ntype = \"email\"\nrequired = true\norder = 2\n\
         [host.blog.form.dealer.fields.brands]\ntype = \"multi\"\noptions = [\"MTI\", \"Cigarette\", \"Other\"]\nrequired = true\norder = 3\n\
         [host.blog.form.dealer.fields.consent]\ntype = \"bool\"\nlabel = \"You may contact me\"\nrequired = true\norder = 4\n",
        "",
    );
    let (door, addr, db) = open_db(&conf);
    let auth = NexAuth::new(db);
    auth.ensure_account(
        "boss@example.com",
        PASSWORD,
        &[MEMBER_ROLE, EDITOR_ROLE, wasp::nex::ADMIN_ROLE],
    )
    .expect("admin");
    // Only on its own site.
    assert_eq!(get(addr, "main.test", "/dealers/apply", &[]).status, 404);
    let first = get(addr, "blog.test", "/dealers/apply", &[]);
    assert_eq!(first.status, 303, "{first:?}");
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let form = get(addr, "blog.test", "/dealers/apply", &[&pre]);
    assert_eq!(form.status, 200, "{form:?}");
    assert!(
        form.body.contains("Dealer early access")
            && form.body.contains("name=\"f_brands\" value=\"Cigarette\"")
            && form.body.contains("type=\"email\""),
        "{}",
        form.body
    );
    let body = |fields: &str, website: &str| {
        format!(
            "{fields}&website={website}&ticket={}&csrf_token={}",
            encode(&hidden(&form, "ticket")),
            encode(&form.csrf())
        )
    };
    let good = "f_business=Fast+Boats&f_email=Sales%40Example.com&f_brands=Other&f_brands=MTI&f_consent=true";
    // Sent back at once: a bot, thanked and not kept.
    let bot = post(
        addr,
        "blog.test",
        "/dealers/apply",
        &[&pre],
        &body(good, ""),
    );
    assert_eq!(bot.status, 303, "{bot:?}");
    std::thread::sleep(Duration::from_millis(3100));
    let filled = post(
        addr,
        "blog.test",
        "/dealers/apply",
        &[&pre],
        &body(good, "x"),
    );
    assert_eq!(filled.status, 303, "{filled:?}");
    // Each field says what is wrong with it, and what was typed stays.
    let bad = post(
        addr,
        "blog.test",
        "/dealers/apply",
        &[&pre],
        &body(
            "f_business=Wet+%3Cb%3EOnes%3C%2Fb%3E&f_email=nope&f_brands=Yamaha",
            "",
        ),
    );
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(
        bad.body.contains("3 fields need a look")
            && bad.body.contains("Wet &lt;b&gt;Ones&lt;/b&gt;")
            && bad.body.contains("must be an email address")
            && bad.body.contains("must be checked")
            && bad.body.contains("aria-invalid=\"true\""),
        "{}",
        bad.body
    );
    let sent = post(
        addr,
        "blog.test",
        "/dealers/apply",
        &[&pre],
        &body(good, ""),
    );
    assert_eq!(sent.status, 303, "{sent:?}");
    let thanked = get(addr, "blog.test", "/dealers/apply?sent=1", &[&pre]);
    assert!(
        thanked.body.contains("Thanks, we will call you.") && !thanked.body.contains("f_business"),
        "{}",
        thanked.body
    );
    let kept = auth.submissions("dealer", 10).expect("kept");
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0].status, "new");
    assert_eq!(
        kept[0].values,
        [
            ("brands".to_owned(), "MTI\nOther".to_owned()),
            ("business".to_owned(), "Fast Boats".to_owned()),
            ("consent".to_owned(), "true".to_owned()),
            ("email".to_owned(), "sales@example.com".to_owned()),
        ]
    );

    // The admins read them; an editor doesn't.
    let ed = sign_in(addr, "blog.test");
    assert_ne!(get(addr, "blog.test", "/admin/forms", &[&ed]).status, 200);
    assert_ne!(
        get(addr, "blog.test", "/admin/forms/dealer/export.csv", &[&ed]).status,
        200
    );
    let boss = sign_in_as(addr, "blog.test", "boss@example.com", PASSWORD).expect("boss");
    let forms = get(addr, "blog.test", "/admin/forms", &[&boss]);
    assert_eq!(forms.status, 200, "{forms:?}");
    assert!(
        forms.body.contains("Dealer early access") && forms.body.contains("/admin/forms/dealer"),
        "{}",
        forms.body
    );
    let list = get(addr, "blog.test", "/admin/forms/dealer", &[&boss]);
    assert_eq!(list.status, 200, "{list:?}");
    assert!(
        list.body.contains("Fast Boats")
            && list.body.contains("Business name")
            && list.body.contains("new (1)"),
        "{}",
        list.body
    );
    let id = hidden(&list, "submission");
    let moved = post(
        addr,
        "blog.test",
        "/admin/forms/dealer/status",
        &[&boss],
        &format!(
            "submission={id}&status=contacted&csrf_token={}",
            encode(&list.csrf())
        ),
    );
    assert_eq!(moved.status, 303, "{moved:?}");
    let refused = post(
        addr,
        "blog.test",
        "/admin/forms/dealer/status",
        &[&boss],
        &format!(
            "submission={id}&status=paid&csrf_token={}",
            encode(&list.csrf())
        ),
    );
    assert_ne!(refused.status, 303, "{refused:?}");
    let news = get(
        addr,
        "blog.test",
        "/admin/forms/dealer?status=new",
        &[&boss],
    );
    assert!(news.body.contains("No submissions."), "{}", news.body);
    let csv = get(
        addr,
        "blog.test",
        "/admin/forms/dealer/export.csv",
        &[&boss],
    );
    assert_eq!(csv.status, 200, "{csv:?}");
    assert!(
        csv.fields
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("content-disposition") && v.contains("dealer.csv")),
        "{csv:?}"
    );
    let lines: Vec<&str> = csv.body.split("\r\n").collect();
    assert_eq!(
        lines[0],
        "when,status,account,Business name,email,brands,You may contact me"
    );
    assert!(
        lines[1].ends_with(",contacted,,Fast Boats,sales@example.com,MTI; Other,true"),
        "{}",
        csv.body
    );
    let gone = post(
        addr,
        "blog.test",
        "/admin/forms/dealer/delete",
        &[&boss],
        &format!(
            "submission={id}&status=&csrf_token={}",
            encode(&list.csrf())
        ),
    );
    assert_eq!(gone.status, 303, "{gone:?}");
    assert!(auth.submissions("dealer", 10).expect("list").is_empty());
    let _ = door.close(Duration::from_secs(2));
}

/// The mails in `outbox`, waiting up to five seconds for `count`, then
/// emptied.
#[cfg(unix)]
fn take_mails(outbox: &Path, count: usize) -> Vec<String> {
    let t = Instant::now();
    loop {
        let got: Vec<PathBuf> = std::fs::read_dir(outbox)
            .expect("outbox")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("m-"))
            })
            .collect();
        if got.len() >= count || t.elapsed() > Duration::from_secs(5) {
            let text = got
                .iter()
                .map(|p| std::fs::read_to_string(p).expect("mail"))
                .collect();
            for p in got {
                let _ = std::fs::remove_file(p);
            }
            return text;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// (Unix: the stand-in `sendmail` is a shell script.)
#[cfg(unix)]
#[test]
fn a_declared_form_mails_the_team_and_a_receipt() {
    use std::os::unix::fs::PermissionsExt as _;
    let data = temp_dir("form-mail");
    let outbox = data.0.join("outbox");
    std::fs::create_dir_all(&outbox).expect("outbox");
    let script = data.0.join("sendmail");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > \"{0}/.m-$$\" && mv \"{0}/.m-$$\" \"{0}/m-$$\"\n",
            outbox.display()
        ),
    )
    .expect("script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let conf = config_with(
        &data.0,
        "[host.blog.form.waitlist]\nthanks = \"You are on the list.\"\nnotify = [\"sales@example.com\"]\nconfirm = \"email\"\n\
         [host.blog.form.waitlist.fields.email]\ntype = \"email\"\nrequired = true\n\
         [host.blog.form.early]\nthanks = \"Check your mail.\"\nnotify = [\"sales@example.com\"]\nconfirm = \"email\"\nopt_in = true\n\
         [host.blog.form.early.fields.email]\ntype = \"email\"\nrequired = true\n",
        &format!(
            "[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\nbounces = \"\"\n",
            script.display()
        ),
    );
    let (door, addr, db) = open_db(&conf);
    let auth = NexAuth::new(db);
    let first = get(addr, "blog.test", "/form/waitlist", &[]);
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let send = |path: &str, email: &str| {
        let form = get(addr, "blog.test", path, &[&pre]);
        assert_eq!(form.status, 200, "{form:?}");
        std::thread::sleep(Duration::from_millis(3100));
        post(
            addr,
            "blog.test",
            path,
            &[&pre],
            &format!(
                "f_email={}&website=&ticket={}&csrf_token={}",
                encode(email),
                encode(&hidden(&form, "ticket")),
                encode(&form.csrf())
            ),
        )
    };
    let sent = send("/form/waitlist", "ann@example.com");
    assert_eq!(sent.status, 303, "{sent:?}");
    let mails = take_mails(&outbox, 2);
    assert_eq!(mails.len(), 2, "{mails:?}");
    let notice = mails
        .iter()
        .find(|m| m.contains("To: sales@example.com"))
        .expect("notice");
    assert!(
        notice.contains("Subject: New submission: waitlist")
            && notice.contains("email: ann@example.com"),
        "{notice}"
    );
    let receipt = mails
        .iter()
        .find(|m| m.contains("To: ann@example.com"))
        .expect("receipt");
    assert!(receipt.contains("You are on the list."), "{receipt}");

    // With opt_in, only the sender hears of it until they confirm.
    let sent = send("/form/early", "bo@example.com");
    assert_eq!(sent.status, 303, "{sent:?}");
    assert_eq!(
        auth.submissions("early", 10).expect("kept")[0].status,
        "unconfirmed"
    );
    std::thread::sleep(Duration::from_millis(500));
    let mails = take_mails(&outbox, 1);
    assert_eq!(mails.len(), 1, "the receipt alone: {mails:?}");
    let link_mail = &mails[0];
    assert!(
        link_mail.contains("To: bo@example.com") && link_mail.contains("Check your mail."),
        "{link_mail}"
    );
    let link = link_mail
        .lines()
        .find(|l| l.contains("/form/early/confirm?t="))
        .expect("link")
        .trim();
    let target = &link[link.find("/form/early").expect("path")..];
    // Opening the link changes nothing: a mail scanner may open it.
    let opened = get(addr, "blog.test", target, &[&pre]);
    assert_eq!(opened.status, 200, "{opened:?}");
    assert!(
        opened.body.contains("Confirm my address"),
        "{}",
        opened.body
    );
    assert_eq!(
        auth.submissions("early", 10).expect("kept")[0].status,
        "unconfirmed"
    );
    let t = hidden(&opened, "t");
    let confirm = || {
        post(
            addr,
            "blog.test",
            "/form/early/confirm",
            &[&pre],
            &format!("t={t}&csrf_token={}", encode(&opened.csrf())),
        )
    };
    let done = confirm();
    assert_eq!(done.status, 303, "{done:?}");
    assert_eq!(
        auth.submissions("early", 10).expect("kept")[0].status,
        "new"
    );
    let notice = take_mails(&outbox, 1);
    assert_eq!(notice.len(), 1, "{notice:?}");
    assert!(
        notice[0].contains("To: sales@example.com") && notice[0].contains("email: bo@example.com"),
        "{}",
        notice[0]
    );
    let confirmed = get(addr, "blog.test", "/form/early?confirmed=1", &[&pre]);
    assert!(
        confirmed.body.contains("your address is confirmed"),
        "{}",
        confirmed.body
    );
    // A second click confirms nothing more and mails nobody.
    let again = confirm();
    assert_eq!(again.status, 303, "{again:?}");
    std::thread::sleep(Duration::from_millis(500));
    assert!(take_mails(&outbox, 0).is_empty());
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn an_opt_in_form_holds_submissions_until_confirmed() {
    let data = temp_dir("form-opt-in");
    let conf = config_with(
        &data.0,
        "[host.blog.form.early]\nconfirm = \"email\"\nopt_in = true\n\
         [host.blog.form.early.fields.email]\ntype = \"email\"\nrequired = true\n",
        &format!(
            "[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\nbounces = \"\"\n",
            slash(&data.0.join("no-sendmail"))
        ),
    );
    let (door, addr, db) = open_db(&conf);
    let first = get(addr, "blog.test", "/form/early", &[]);
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let form = get(addr, "blog.test", "/form/early", &[&pre]);
    std::thread::sleep(Duration::from_millis(3100));
    let sent = post(
        addr,
        "blog.test",
        "/form/early",
        &[&pre],
        &format!(
            "f_email=bo%40example.com&website=&ticket={}&csrf_token={}",
            encode(&hidden(&form, "ticket")),
            encode(&form.csrf())
        ),
    );
    assert_eq!(sent.status, 303, "{sent:?}");
    let auth = NexAuth::new(db);
    assert_eq!(
        auth.submissions("early", 10).expect("kept")[0].status,
        "unconfirmed"
    );
    // A made-up or altered link is refused, and confirms nothing.
    let bad = get(addr, "blog.test", "/form/early/confirm?t=00ff", &[&pre]);
    assert_eq!(bad.status, 422, "{bad:?}");
    assert!(bad.body.contains("This link doesn"), "{}", bad.body);
    let forged = post(
        addr,
        "blog.test",
        "/form/early/confirm",
        &[&pre],
        &format!("t={}&csrf_token={}", "ab".repeat(40), encode(&form.csrf())),
    );
    assert_eq!(forged.status, 422, "{forged:?}");
    assert_eq!(
        auth.submissions("early", 10).expect("kept")[0].status,
        "unconfirmed"
    );
    // A form without opt_in has no confirm page.
    assert_eq!(
        get(addr, "blog.test", "/form/waitlist/confirm", &[&pre]).status,
        404
    );
    let _ = door.close(Duration::from_secs(2));
}

/// Where a database's commit log starts: 0 until a checkpoint drops its
/// first records (wal-db's `head` marker, an 8-byte offset).
fn log_start(nex: &Path) -> u64 {
    std::fs::read(nex.join("core").join("log").join("head"))
        .ok()
        .and_then(|b| b.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()))
        .map_or(0, u64::from_le_bytes)
}

/// Stops a site the way `wasp` stops on SIGTERM: the door closes, then the
/// database, which checkpoints.
fn stop(door: Door, db: wasp::nex::NexDb) {
    let _ = door.close(Duration::from_secs(2));
    if let Err(held) = db.close(Duration::from_secs(10)) {
        panic!("the database did not close: {held} handle(s) held");
    }
}

#[test]
fn a_form_declared_on_a_database_whose_log_was_trimmed_survives_restarts() {
    let data = temp_dir("form-trimmed");
    let nex = data.0.join("nex");
    // A database that has run a while: its log no longer starts at 1.
    let plain = config_with(&data.0, "", "");
    let (door, _, db) = open_db(&plain);
    let auth = NexAuth::new(db.clone());
    for i in 0..20 {
        auth.ensure_account(&format!("user{i}@example.com"), PASSWORD, &[MEMBER_ROLE])
            .expect("account");
    }
    drop(auth);
    stop(door, db);
    let trimmed = log_start(&nex);
    assert!(trimmed > 0, "the clean close dropped the log's start");

    // The form added: open, one submission, stop.
    let with_form = config_with(
        &data.0,
        "[host.blog.form.waitlist.fields.email]\ntype = \"email\"\nrequired = true\n",
        "",
    );
    let submit = |addr: SocketAddr, email: &str| {
        let first = get(addr, "blog.test", "/form/waitlist", &[]);
        let pre = first.cookie("__Host-nexpre").expect("pre");
        let form = get(addr, "blog.test", "/form/waitlist", &[&pre]);
        assert_eq!(form.status, 200, "{form:?}");
        std::thread::sleep(Duration::from_millis(3100));
        let sent = post(
            addr,
            "blog.test",
            "/form/waitlist",
            &[&pre],
            &format!(
                "f_email={}&website=&ticket={}&csrf_token={}",
                encode(email),
                encode(&hidden(&form, "ticket")),
                encode(&form.csrf())
            ),
        );
        assert_eq!(sent.status, 303, "{sent:?}");
    };
    let (door, addr, db) = open_db(&with_form);
    submit(addr, "ann@example.com");
    stop(door, db);

    // It opens again with the submission, takes another, and opens again.
    let (door, addr, db) = open_db(&with_form);
    let kept = NexAuth::new(db.clone())
        .submissions("waitlist", 10)
        .expect("kept");
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(
        kept[0].values,
        [("email".to_owned(), "ann@example.com".to_owned())]
    );
    submit(addr, "bo@example.com");
    stop(door, db);
    assert!(log_start(&nex) >= trimmed, "the log only moves forward");
    let (door, _, db) = open_db(&with_form);
    let auth = NexAuth::new(db.clone());
    assert_eq!(auth.submissions("waitlist", 10).expect("kept").len(), 2);
    assert!(
        auth.known("user19@example.com").expect("find").is_some(),
        "the accounts from before the form are all there"
    );
    drop(auth);
    stop(door, db);

    // And the form taken out again: the site still opens, the submissions
    // kept where they were.
    let (door, _, db) = open_db(&plain);
    assert_eq!(
        NexAuth::new(db.clone())
            .submissions("waitlist", 10)
            .expect("kept")
            .len(),
        2
    );
    stop(door, db);
}

#[test]
fn a_contact_form_keeps_messages_for_the_admins_until_done() {
    let data = temp_dir("contact");
    let conf = config_with(&data.0, "contact = true\n", "");
    let (door, addr, db) = open_db(&conf);
    NexAuth::new(db)
        .ensure_account(
            "boss@example.com",
            PASSWORD,
            &[MEMBER_ROLE, EDITOR_ROLE, wasp::nex::ADMIN_ROLE],
        )
        .expect("admin");
    // Only where it is on.
    assert_eq!(get(addr, "main.test", "/contact", &[]).status, 404);
    let first = get(addr, "blog.test", "/contact", &[]);
    assert_eq!(first.status, 303, "{first:?}");
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let form = get(addr, "blog.test", "/contact", &[&pre]);
    assert_eq!(form.status, 200, "{form:?}");
    let body = |name: &str, text: &str, website: &str, page: &Got| {
        format!(
            "name={}&email=ann%40example.com&text={}&website={website}&ticket={}&csrf_token={}",
            encode(name),
            encode(text),
            encode(&hidden(page, "ticket")),
            encode(&page.csrf())
        )
    };
    // Sent back at once, or with the hidden field filled in: a bot, thanked
    // and not kept.
    let bot = post(
        addr,
        "blog.test",
        "/contact",
        &[&pre],
        &body("Bot", "buy now", "", &form),
    );
    assert_eq!(bot.status, 303, "{bot:?}");
    std::thread::sleep(Duration::from_millis(3100));
    let filled = post(
        addr,
        "blog.test",
        "/contact",
        &[&pre],
        &body("Bot", "buy later", "x", &form),
    );
    assert_eq!(filled.status, 303, "{filled:?}");
    // A message with no name is refused, with what was typed kept.
    let no_name = post(
        addr,
        "blog.test",
        "/contact",
        &[&pre],
        &body("", "Hello there", "", &form),
    );
    assert_eq!(no_name.status, 422, "{no_name:?}");
    assert!(no_name.body.contains("Hello there"), "{}", no_name.body);
    let sent = post(
        addr,
        "blog.test",
        "/contact",
        &[&pre],
        &body("Ann", "Is the <b>shop</b> open?\nThanks", "", &form),
    );
    assert_eq!(sent.status, 303, "{sent:?}");
    let thanked = get(addr, "blog.test", "/contact?sent=1", &[&pre]);
    assert!(
        thanked.body.contains("your message was sent"),
        "{}",
        thanked.body
    );

    // The admins see it; an editor doesn't.
    let ed = sign_in(addr, "blog.test");
    assert_ne!(get(addr, "blog.test", "/admin/contact", &[&ed]).status, 200);
    let boss = sign_in_as(addr, "blog.test", "boss@example.com", PASSWORD).expect("boss");
    let inbox = get(addr, "blog.test", "/admin/contact", &[&boss]);
    assert_eq!(inbox.status, 200, "{inbox:?}");
    assert!(
        inbox.body.contains("Is the &lt;b&gt;shop&lt;/b&gt; open?")
            && inbox.body.contains("ann@example.com"),
        "{}",
        inbox.body
    );
    assert!(!inbox.body.contains("buy now") && !inbox.body.contains("buy later"));
    let id = hidden(&inbox, "message");
    let done = post(
        addr,
        "blog.test",
        "/admin/contact/done",
        &[&boss],
        &format!("message={id}&csrf_token={}", encode(&inbox.csrf())),
    );
    assert_eq!(done.status, 303, "{done:?}");
    let after = get(addr, "blog.test", "/admin/contact", &[&boss]);
    assert!(after.body.contains("No messages."), "{}", after.body);
    let _ = door.close(Duration::from_secs(2));
}
