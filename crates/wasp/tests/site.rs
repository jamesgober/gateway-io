//! The web site through the whole path over loopback: gateway, core, web-net.

// A site needs a sign-in store: the gatekeeper or nex-db.
#![cfg(any(feature = "gatekeeper", feature = "store-nex"))]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WaspGate, WebServices, Who};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;
use wasp_core::{Core, Rule};
use web_net::{App, Context, Route, get};

fn settings() -> Settings {
    Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        drain: Duration::from_secs(5),
        ..Settings::default()
    }
}

/// The repository's default theme.
fn theme_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default")
}

/// `conf` with the default theme (and no watcher) in its `[site]` section.
fn with_theme(conf: &str) -> String {
    let theme = format!(
        "theme = \"{}\"
theme_poll = \"0s\"
",
        theme_dir()
            .display()
            .to_string()
            .replace(std::path::MAIN_SEPARATOR, "/")
    );
    if conf.contains(
        "[site]
",
    ) {
        conf.replacen(
            "[site]
",
            &format!(
                "[site]
{theme}"
            ),
            1,
        )
    } else {
        format!(
            "{conf}
[site]
{theme}"
        )
    }
}

/// Opens the process's own wiring from configuration text.
fn open_site(conf: &str) -> (Door, SocketAddr) {
    let config = Config::from_text(&with_theme(conf)).expect("config");
    let wiring = wasp::wire(&config).expect("wiring");
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let door = Door::open(wiring.core, &settings(), UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    (door, addr)
}

#[derive(Debug)]
struct Got {
    status: u16,
    head: String,
    body: String,
}

impl Got {
    fn field(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
    fn count(&self, name: &str) -> usize {
        self.head
            .lines()
            .filter(|l| {
                l.split_once(':')
                    .is_some_and(|(n, _)| n.eq_ignore_ascii_case(name))
            })
            .count()
    }
}

fn read_response(s: &mut TcpStream) -> Option<Got> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let status = head.get(9..12)?.parse().ok()?;
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    while buf.len() < end + len {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Some(Got {
        status,
        head,
        body: String::from_utf8_lossy(&buf[end..]).into_owned(),
    })
}

fn send(addr: SocketAddr, request: &str) -> Option<Got> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    s.write_all(request.as_bytes()).ok()?;
    read_response(&mut s)
}

fn get_on(addr: SocketAddr, host: &str, target: &str) -> Option<Got> {
    send(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    )
}

fn get_path(addr: SocketAddr, target: &str) -> Option<Got> {
    get_on(addr, "localhost", target)
}

fn settle(door: &Door) {
    let until = Instant::now() + Duration::from_secs(2);
    while (door.pool().stats().in_use != 0 || door.tickets_held() != 0) && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(door.tickets_held(), 0, "every request ticket released");
}

#[test]
fn pages_routes_methods_and_canonical_urls() {
    let (door, addr) = open_site("");
    let home = get_path(addr, "/").expect("home");
    assert_eq!(home.status, 200);
    assert!(home.body.contains("/posts/hello-world"), "{}", home.body);
    assert_eq!(home.field("x-content-type-options"), Some("nosniff"));

    let post = get_path(addr, "/posts/the-passport").expect("post");
    assert_eq!(post.status, 200);
    assert!(post.body.contains("<h1>The passport</h1>"));

    assert_eq!(get_path(addr, "/posts/nope").map(|g| g.status), Some(404));
    assert_eq!(get_path(addr, "/nowhere").map(|g| g.status), Some(404));

    let moved = get_path(addr, "/posts/hello-world/").expect("slash");
    assert_eq!(moved.status, 301);
    assert!(
        moved
            .field("location")
            .is_some_and(|l| l.ends_with("/posts/hello-world"))
    );
    let dots = get_path(addr, "/posts/../about").expect("dots");
    assert_eq!(dots.status, 301);
    assert_eq!(get_path(addr, "/a%2Fb").map(|g| g.status), Some(400));

    let wrong = send(
        addr,
        "DELETE / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .expect("delete");
    assert_eq!(wrong.status, 405);
    assert!(
        wrong.field("allow").is_some_and(|a| a.contains("GET")),
        "{}",
        wrong.head
    );

    assert_eq!(get_path(addr, "/health").map(|g| g.status), Some(200));
    settle(&door);
    assert_eq!(door.pool().stats().in_use, 0, "every passport returned");
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn search_finds_posts_and_pages_and_is_never_indexed() {
    let (door, addr) = open_site("");
    let home = get_path(addr, "/").expect("home");
    assert!(
        home.body.contains(r#"action="/search" role="search""#),
        "a search box on every page: {}",
        home.body
    );
    let found = get_path(addr, "/search?q=PASSPORT").expect("search");
    assert_eq!(found.status, 200);
    assert!(
        found.body.contains(r#"href="/posts/the-passport""#),
        "{}",
        found.body
    );
    assert!(found.body.contains("1 result"), "{}", found.body);
    assert!(
        found
            .body
            .contains(r#"<meta name="robots" content="noindex">"#)
    );
    assert!(!found.body.contains("/posts/hello-world"), "{}", found.body);
    assert!(
        found
            .field("cache-control")
            .is_none_or(|c| !c.contains("public")),
        "every question is its own page: {}",
        found.head
    );
    let none = get_path(addr, "/search?q=nothing+like+this").expect("none");
    assert!(none.body.contains("Nothing matches."), "{}", none.body);
    // What was asked is shown as text, never as markup.
    let script = get_path(addr, "/search?q=%3Cscript%3Ex").expect("script");
    assert_eq!(script.status, 200);
    assert!(!script.body.contains("<script>x"), "{}", script.body);
    assert!(script.body.contains("&lt;script&gt;x"), "{}", script.body);
    let empty = get_path(addr, "/search").expect("empty");
    assert_eq!(empty.status, 200);
    assert!(!empty.body.contains("Nothing matches."), "{}", empty.body);
    // A title with markup in it is found and shown as text.
    let tom = get_path(addr, "/search?q=jerry").expect("tom");
    assert!(
        tom.body.contains("Tom &amp; Jerry &lt;script&gt;"),
        "{}",
        tom.body
    );
    assert!(!tom.body.contains("<script>alert"), "{}", tom.body);
    // One address is held to its limit, then told when to come back. Paced
    // under the door's own budget per address, so the search limit is what
    // answers.
    let mut refused = None;
    for i in 0..70 {
        thread::sleep(Duration::from_millis(80));
        let Some(g) = get_path(addr, "/search?q=passport") else {
            panic!("no answer at {i}");
        };
        if g.status == 429 {
            refused = Some(g);
            break;
        }
    }
    let refused = refused.expect("a limit per address");
    assert!(refused.field("retry-after").is_some(), "{}", refused.head);
    assert!(
        refused.body.contains("Too many searches"),
        "{}",
        refused.body
    );
    assert!(
        !refused.body.contains("/posts/the-passport"),
        "no results when refused"
    );
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn authorization_is_the_cores_access_gate() {
    let (door, addr) = open_site("");
    // A guest: the account page's rule needs a signed-in account, so web-net
    // sends a GET to sign-in (303) and refuses anything else (401).
    let got = get_path(addr, "/account").expect("account");
    assert_eq!(got.status, 303);
    assert!(
        got.field("location")
            .is_some_and(|l| l.contains("/sign-in")),
        "{}",
        got.head
    );
    assert!(!got.body.contains("Signed in."));
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn a_site_in_a_folder() {
    let (door, addr) = open_site("[site]\nbase = \"/blog\"\n");
    let home = get_path(addr, "/blog/").expect("home");
    assert_eq!(home.status, 200);
    assert!(
        home.body.contains("href=\"/blog/posts/hello-world\""),
        "{}",
        home.body
    );
    assert_eq!(get_path(addr, "/blog/about").map(|g| g.status), Some(200));
    assert_ne!(
        get_path(addr, "/about").map(|g| g.status),
        Some(200),
        "outside the folder"
    );
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn feed_sitemap_and_robots_over_the_wire() {
    let (door, addr) = open_site("[site]\nhosts = [\"example.com\", \"www.example.com\"]\n");
    // Asked on the second host, with a forwarded host besides: every
    // address still comes from the configured origin.
    let feed = send(
        addr,
        "GET /feed.xml HTTP/1.1\r\nHost: www.example.com\r\nX-Forwarded-Host: attacker.example\r\nConnection: close\r\n\r\n",
    )
    .expect("feed");
    assert_eq!(feed.status, 200, "{}", feed.head);
    assert_eq!(
        feed.field("content-type"),
        Some("application/atom+xml; charset=utf-8")
    );
    assert!(
        feed.body
            .contains("<feed xmlns=\"http://www.w3.org/2005/Atom\">")
    );
    assert!(
        feed.body
            .contains("<id>https://example.com/posts/the-passport</id>"),
        "{}",
        feed.body
    );
    assert!(!feed.body.contains("www.example.com") && !feed.body.contains("attacker"));
    let tag = feed.field("etag").expect("an etag").to_owned();
    assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");

    // The same tag back: 304 and no body.
    let again = send(
        addr,
        &format!(
            "GET /feed.xml HTTP/1.1\r\nHost: example.com\r\nIf-None-Match: {tag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .expect("again");
    assert_eq!(again.status, 304, "{}", again.head);
    assert!(again.body.is_empty());
    assert_eq!(again.field("etag"), Some(tag.as_str()));
    // A different tag: the whole feed.
    let stale = send(
        addr,
        "GET /feed.xml HTTP/1.1\r\nHost: example.com\r\nIf-None-Match: \"0\"\r\nConnection: close\r\n\r\n",
    )
    .expect("stale");
    assert_eq!((stale.status, &stale.body), (200, &feed.body));

    let map = get_on(addr, "www.example.com", "/sitemap.xml").expect("sitemap");
    assert_eq!(map.status, 200);
    assert_eq!(
        map.field("content-type"),
        Some("application/xml; charset=utf-8")
    );
    assert!(
        map.body.contains("<loc>https://example.com/</loc>"),
        "{}",
        map.body
    );
    assert!(map.field("etag").is_some());

    let robots = get_on(addr, "example.com", "/robots.txt").expect("robots");
    assert_eq!(robots.status, 200);
    assert_eq!(
        robots.field("content-type"),
        Some("text/plain; charset=utf-8")
    );
    for p in ["/search", "/admin", "/account"] {
        assert!(
            robots.body.contains(&format!("Disallow: {p}/\n")),
            "{}",
            robots.body
        );
    }
    assert!(
        robots
            .body
            .ends_with("Sitemap: https://example.com/sitemap.xml\n")
    );

    // Every page's head names the feed.
    let home = get_on(addr, "example.com", "/").expect("home");
    assert!(
        home.body.contains(
            r#"<link rel="alternate" type="application/atom+xml" title="WASP" href="/feed.xml">"#
        ),
        "{}",
        home.body
    );

    // A development site has no origin to make addresses from: no feed, no
    // sitemap, no link to them, and a robots file that names none.
    let (dev, dev_addr) = open_site("");
    assert_eq!(get_path(dev_addr, "/feed.xml").map(|g| g.status), Some(404));
    assert_eq!(
        get_path(dev_addr, "/sitemap.xml").map(|g| g.status),
        Some(404)
    );
    let dev_robots = get_path(dev_addr, "/robots.txt").expect("robots");
    assert_eq!(dev_robots.status, 200);
    assert!(!dev_robots.body.contains("Sitemap"));
    let dev_home = get_path(dev_addr, "/").expect("home");
    assert!(!dev_home.body.contains("application/atom+xml"));
    settle(&door);
    let _ = door.close(Duration::from_secs(1));
    let _ = dev.close(Duration::from_secs(1));
}

#[test]
fn the_post_listing_in_pages_over_the_wire() {
    // The sample's three posts, two to a page.
    let (door, addr) =
        open_site("[site]\nhosts = [\"example.com\"]\nbase = \"/blog\"\nper_page = 2\n");
    let get = |path: &str| get_on(addr, "example.com", path).expect(path);
    let home = get("/blog/");
    assert_eq!(home.status, 200, "{}", home.head);
    assert_eq!(home.body.matches("<time>").count(), 2, "{}", home.body);
    assert!(
        home.body
            .contains("<a href=\"/blog/page/2\" rel=\"next\">Older posts</a>"),
        "{}",
        home.body
    );
    assert!(home.body.contains("Page 1 of 2") && !home.body.contains("Newer posts"));

    let older = get("/blog/page/2");
    assert_eq!(older.status, 200, "{}", older.head);
    assert_eq!(older.body.matches("<time>").count(), 1, "{}", older.body);
    assert!(
        older
            .body
            .contains("<a href=\"/blog/\" rel=\"prev\">Newer posts</a>")
            && older.body.contains("Page 2 of 2")
            && !older.body.contains("Older posts"),
        "{}",
        older.body
    );
    assert!(
        older
            .body
            .contains("<link rel=\"canonical\" href=\"https://example.com/blog/page/2\">"),
        "{}",
        older.body
    );
    // No post is on both pages.
    let linked = |body: &str| {
        body.match_indices("href=\"/blog/posts/")
            .map(|(at, _)| body[at..].split('"').nth(1).unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    let (first, second) = (linked(&home.body), linked(&older.body));
    assert_eq!(first.len() + second.len(), 3);
    assert!(
        first.iter().all(|p| !second.contains(p)),
        "{first:?} {second:?}"
    );

    // The first page lives at the root only; anything else is not a page.
    let one = get("/blog/page/1");
    assert_eq!(one.status, 301, "{}", one.head);
    assert_eq!(one.field("location"), Some("/blog/"));
    for path in [
        "/blog/page/3",
        "/blog/page/0",
        "/blog/page/02",
        "/blog/page/x",
        "/blog/page/99999999999",
    ] {
        assert_eq!(get(path).status, 404, "{path}");
    }
    settle(&door);
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn a_domain_site_and_localhost() {
    let (door, addr) = open_site("[site]\nhosts = [\"example.com\"]\n");
    assert_eq!(
        get_on(addr, "example.com", "/").map(|g| g.status),
        Some(200)
    );
    let other = get_on(addr, "localhost", "/").expect("a response");
    assert_ne!(
        other.status, 200,
        "a host the site does not answer: {}",
        other.head
    );
    // The development site (no hosts) answers localhost.
    let (dev, dev_addr) = open_site("");
    assert_eq!(
        get_on(dev_addr, "localhost", "/").map(|g| g.status),
        Some(200)
    );
    assert_eq!(
        get_on(dev_addr, "127.0.0.1", "/").map(|g| g.status),
        Some(200)
    );
    // Review F-8: and only the development hosts (no DNS rebinding).
    let foreign = get_on(dev_addr, "attacker.example", "/").expect("a response");
    assert_ne!(foreign.status, 200, "{}", foreign.head);
    let _ = door.close(Duration::from_secs(1));
    let _ = dev.close(Duration::from_secs(1));
}

#[test]
fn the_hello_passport_service_still_serves_when_chosen() {
    let (door, addr) = open_site("[site]\nservice = \"hello\"\n");
    let got = get_path(addr, "/anything").expect("hello");
    assert_eq!(got.status, 200);
    assert!(got.body.contains("Hello from WASP"));
    let _ = door.close(Duration::from_secs(1));
}

/// A web app with a slow page that also sets a cookie, to prove a revocation
/// replaces the whole reply (no field of it leaves).
fn slow_app(core: &Core) -> App<WaspGate> {
    let slow: Route<Who, Rule> = get("/slow", |cx: &mut Context<'_, Who>| {
        thread::sleep(Duration::from_millis(600));
        cx.set_header("x-secret", "leaked");
        cx.html(200, "<p>content</p>")
    })
    .public();
    App::with_gate(WaspGate::new(core.access().clone()))
        .development()
        .route(slow)
        .build()
        .expect("app")
}

fn web_core(authenticator: impl wasp_core::Authenticator) -> Arc<Core> {
    Arc::new(
        Core::builder()
            .authenticator(authenticator)
            .external("web")
            .profile("site", "web", |_| {})
            .load()
            .expect("core"),
    )
}

#[test]
fn a_revocation_during_a_web_request_replaces_the_whole_reply() {
    let core = web_core(wasp_core::EveryoneGuest);
    let mut web = WebServices::new();
    web.attach(core.service_tag("web").expect("tag"), slow_app(&core));
    let door = Door::open(core, &settings(), UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    let slow = thread::spawn(move || get_path(addr, "/slow"));
    let until = Instant::now() + Duration::from_secs(5);
    while door.pool().stats().in_use == 0 && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(door.pool().stats().in_use, 1, "in flight");
    door.bouncer()
        .revoke(
            "127.0.0.1".parse::<IpAddr>().expect("ip"),
            bouncer_io::Reason::ADMIN,
        )
        .expect("revoke");
    let got = slow.join().expect("thread");
    // serve-net's last checkpoint replaced the reply whole: the denial's
    // status and nothing of what the handler wrote.
    let got = got.expect("a denial, not a closed connection");
    assert_eq!(got.status, 403, "{got:?}");
    assert!(
        !got.head.contains("leaked") && !got.body.contains("content"),
        "{got:?}"
    );
    assert!(got.field("content-security-policy").is_none(), "{got:?}");
    settle(&door);
    assert_eq!(door.pool().stats().in_use, 0);
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn the_authentication_cookie_goes_out_once_on_web_replies() {
    // A session cookie the gates can never accept: they clear it, once.
    let (door, addr) = open_site("");
    let (dead, cleared) = if cfg!(feature = "gatekeeper") {
        (
            "__Host-sid=v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "__Host-sid=;",
        )
    } else {
        ("__Host-nex=not-a-token", "__Host-nex=;")
    };
    for (target, status) in [("/", 200), ("/nope", 404), ("/account", 303)] {
        let got = send(
            addr,
            &format!(
                "GET {target} HTTP/1.1\r\nHost: localhost\r\nCookie: {dead}\r\nConnection: close\r\n\r\n"
            ),
        )
        .expect("reply");
        assert_eq!(got.status, status, "{target}: {}", got.head);
        assert_eq!(got.count("set-cookie"), 1, "{target}: {}", got.head);
        assert!(
            got.field("set-cookie")
                .is_some_and(|c| c.starts_with(cleared)),
            "{target}: {}",
            got.head
        );
    }
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn a_missing_web_service_refuses_to_open() {
    let core = web_core(wasp_core::EveryoneGuest);
    let err = Door::open(
        core,
        &settings(),
        UrgentLine::detached(),
        WebServices::new(),
    )
    .err()
    .expect("refused");
    assert!(err.0.contains("web"), "{err}");
}

#[test]
fn static_files_from_a_folder() {
    let dir = std::env::temp_dir().join(format!("wasp-site-assets-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("hello.txt"), b"static hello").expect("file");
    std::fs::write(dir.join(".env"), b"SECRET=1").expect("hidden");
    let conf = format!(
        "[site]\nassets = \"{}\"\n",
        dir.display()
            .to_string()
            .replace(std::path::MAIN_SEPARATOR, "/")
    );
    let (door, addr) = open_site(&conf);
    let got = get_path(addr, "/static/hello.txt").expect("file");
    assert_eq!(got.status, 200, "{}", got.head);
    assert_eq!(got.body, "static hello");
    assert!(
        got.field("content-type")
            .is_some_and(|t| t.starts_with("text/plain")),
        "{}",
        got.head
    );
    assert_eq!(
        get_path(addr, "/static/.env").map(|g| g.status),
        Some(404),
        "hidden files"
    );
    let up = get_path(addr, "/static/%2e%2e/Cargo.toml").expect("traversal");
    assert_ne!(up.status, 200, "{}", up.head);
    assert_eq!(
        get_path(addr, "/static/missing.txt").map(|g| g.status),
        Some(404)
    );
    settle(&door);
    let _ = door.close(Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wrong_configuration_refuses_to_boot() {
    // Review F-16 and N-3: values that would boot into a dead or exposed site.
    let refused = |conf: &str| {
        let config = Config::from_text(&with_theme(conf)).expect("config");
        wasp::wire(&config).expect_err(conf)
    };
    assert!(refused("[site]\nbase = \"blog\"\n").contains("site.base"));
    assert!(refused("[site]\nbase = \"/blog/\"\n").contains("site.base"));
    assert!(refused("[site]\nbase = \"/a/../b\"\n").contains("site.base"));
    assert!(
        refused("[hello]\nslow_route = true\n[gateway]\nlisten = \"0.0.0.0:8080\"\n")
            .contains("slow_route")
    );
    let config = Config::from_text("[gateway]\nmax_body = 10737418240\n").expect("config");
    assert!(
        Settings::from_config(&config).is_err(),
        "no ceiling on the body"
    );
    let config = Config::from_text(&with_theme("[site]\nbase = \"/blog\"\n")).expect("config");
    assert!(wasp::wire(&config).is_ok());
}

#[test]
fn the_site_puts_health_admin_and_sign_in_in_their_lanes() {
    use wasp_core::Lane;
    let config = Config::from_text(&with_theme("[site]\nbase = \"/blog\"\n")).expect("config");
    let wiring = wasp::wire(&config).expect("wiring");
    let site = &wiring.core.profiles()[0];
    for (method, path, lane) in [
        ("GET", "/blog/health", Lane::CRITICAL),
        ("GET", "/blog/ready", Lane::CRITICAL),
        ("GET", "/blog/admin", Lane::ADMIN),
        ("POST", "/blog/admin/save", Lane::ADMIN),
        ("GET", "/blog/sign-in", Lane::AUTH),
        ("POST", "/blog/sign-in", Lane::AUTH),
        ("POST", "/blog/sign-out", Lane::AUTH),
        ("GET", "/blog/", Lane::NORMAL),
        ("GET", "/blog/posts/hello", Lane::NORMAL),
        ("GET", "/health", Lane::NORMAL),
    ] {
        assert_eq!(site.lane_for(method, path), lane, "{method} {path}");
    }
}

#[test]
fn guests_get_whole_site_pages_from_the_cache() {
    let config = Config::from_text(&with_theme("")).expect("config");
    let wiring = wasp::wire(&config).expect("wiring");
    let pages = wiring.guest_pages.clone();
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let door = Door::open(wiring.core, &settings(), UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");

    let first = get_path(addr, "/posts/the-passport").expect("post");
    assert_eq!(first.status, 200);
    assert_eq!(first.field("cache-control"), Some("public, max-age=60"));
    assert_eq!(pages.stats().stored, 1, "kept for guests");
    let again = get_path(addr, "/posts/the-passport").expect("again");
    assert_eq!((again.status, &again.body), (200, &first.body));
    assert_eq!(again.field("content-type"), first.field("content-type"));
    assert_eq!(pages.stats().hits, 1, "answered from the cache");

    // Not kept: a page not found, the sign-in form, a query.
    assert_eq!(get_path(addr, "/posts/nope").map(|g| g.status), Some(404));
    assert!(get_path(addr, "/sign-in").is_some());
    assert_eq!(get_path(addr, "/?x=1").map(|g| g.status), Some(200));
    assert_eq!(pages.stats().stored, 1, "{:?}", pages.stats());

    pages.purge();
    assert_eq!(
        get_path(addr, "/posts/the-passport").map(|g| g.body),
        Some(first.body)
    );
    assert_eq!(pages.stats().stored, 2, "kept again after the purge");
    settle(&door);
    assert_eq!(door.pool().stats().in_use, 0, "every passport returned");
    let _ = door.close(Duration::from_secs(1));
}

#[test]
fn structured_data_and_fingerprinted_theme_files_over_the_wire() {
    let (door, addr) = open_site(
        "[site]\nhosts = [\"example.com\"]\nname = \"Fast Boats\"\nlogo = \"/static/logo.png\"\nsame_as = [\"https://social.example/fastboats\"]\n",
    );
    let home = get_on(addr, "example.com", "/").expect("home");
    assert_eq!(home.status, 200);
    // One JSON-LD block in the head: who runs the site, and what it is.
    let start = home
        .body
        .find("<script type=\"application/ld+json\">")
        .expect("a JSON-LD block");
    assert!(start < home.body.find("</head>").expect("a head"));
    assert_eq!(home.body.matches("application/ld+json").count(), 1);
    for want in [
        "\"@type\":\"Organization\"",
        "\"@type\":\"WebSite\"",
        "\"name\":\"Fast Boats\"",
        "\"url\":\"https://example.com/\"",
        "\"logo\":\"https://example.com/static/logo.png\"",
        "\"sameAs\":[\"https://social.example/fastboats\"]",
        "\"urlTemplate\":\"https://example.com/search?q={search_term_string}\"",
    ] {
        assert!(home.body.contains(want), "{want}: {}", home.body);
    }
    // A post says nothing more.
    let post = get_on(addr, "example.com", "/posts/the-passport").expect("post");
    assert!(!post.body.contains("application/ld+json"), "{}", post.body);

    // The stylesheet is linked at the address that names its bytes.
    let css_at = home
        .body
        .split("<link rel=\"stylesheet\" href=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("a stylesheet link")
        .to_owned();
    assert!(
        css_at.starts_with("/_v/") && css_at.ends_with("/site.css"),
        "{css_at}"
    );
    let hash = css_at
        .trim_start_matches("/_v/")
        .trim_end_matches("/site.css");
    assert_eq!(hash.len(), 16, "{hash}");
    let icon_at = home
        .body
        .split("<link rel=\"icon\" type=\"image/svg+xml\" href=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("an icon link")
        .to_owned();
    assert!(
        icon_at.starts_with("/_v/") && icon_at.ends_with("/favicon.svg"),
        "{icon_at}"
    );

    let css = get_on(addr, "example.com", &css_at).expect("css");
    assert_eq!(css.status, 200);
    assert_eq!(
        css.field("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(css.field("content-type"), Some("text/css; charset=utf-8"));
    let on_disk = std::fs::read_to_string(theme_dir().join("static/site.css")).expect("site.css");
    assert_eq!(css.body, on_disk);
    let icon = get_on(addr, "example.com", &icon_at).expect("icon");
    assert_eq!(icon.status, 200);
    assert_eq!(icon.field("content-type"), Some("image/svg+xml"));
    assert_eq!(
        icon.field("cache-control"),
        Some("public, max-age=31536000, immutable")
    );

    // Never immutable at an address that does not name the bytes.
    let plain = get_on(addr, "example.com", "/theme/site.css").expect("plain");
    assert_eq!(plain.status, 200);
    assert_eq!(plain.field("cache-control"), Some("no-cache"));
    let old = get_on(addr, "example.com", "/_v/0000000000000000/site.css").expect("old");
    assert_eq!(old.status, 200);
    assert_eq!(old.field("cache-control"), Some("no-cache"));
    assert_eq!(old.body, on_disk);
    // Only the two names.
    assert_eq!(
        get_on(addr, "example.com", &format!("/_v/{hash}/chat.js")).map(|g| g.status),
        Some(404)
    );
    // The pages themselves are never kept for long.
    assert!(
        !home
            .field("cache-control")
            .unwrap_or("")
            .contains("immutable"),
        "{}",
        home.head
    );
    let _ = door.close(Duration::from_secs(1));

    // A private site says nothing to search engines.
    let (private, private_addr) = open_site("[site]\nhosts = [\"example.com\"]\nprivate = true\n");
    for path in ["/", "/sign-in"] {
        let got = get_on(private_addr, "example.com", path).expect("a page");
        assert!(
            !got.body.contains("application/ld+json"),
            "{path}: {}",
            got.body
        );
    }
    let _ = private.close(Duration::from_secs(1));
    // Nor a development site, whose addresses can't be absolute.
    let (dev, dev_addr) = open_site("");
    let got = get_path(dev_addr, "/").expect("home");
    assert!(!got.body.contains("application/ld+json"), "{}", got.body);
    let _ = dev.close(Duration::from_secs(1));
}
