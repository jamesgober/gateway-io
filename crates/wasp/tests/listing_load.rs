//! Saves and sign-ins while listing searches run flat out, on four
//! connection workers: the measurement behind the limit on searches at
//! once (half the workers). Ignored: it runs for a minute and loads the
//! machine. Run it alone, on a quiet machine:
//!
//! ```text
//! cargo test --release -p wasp --features store-nex --test listing_load -- --ignored --nocapture
//! ```
//!
//! `LISTING_LOAD_DIR` keeps the seeded content between runs (50,000
//! entries take a few minutes to write); without it the content is made
//! in the temp folder and removed at the end. `LISTING_LOAD_LANES=<n>`
//! lets n searches run at once in place of half the workers, to compare
//! with the limit off (`LISTING_LOAD_LANES=4` with 4 workers).
//! `LISTING_LOAD_SEARCH_MS=<ms>` makes each search spend that long on the
//! CPU first, as a search near the 50 ms budget does.
//! `LISTING_LOAD_SIGNERS=<n>` runs n sign-in loops (2 by default): many
//! loops keep the CPU busy with passwords and hide what searching adds.

#![cfg(feature = "store-nex")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gateway_io::{Door, IngressMode, Settings, WebServices};
use wasp::content::{BisonStore, ContentStore, Draft, Fields, Kind, Manifest, Publish};
use wasp::nex::{EDITOR_ROLE, MEMBER_ROLE, NexAuth};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::UrgentLine;

const PASSWORD: &str = "correct horse battery staple";
const EDITOR: &str = "ed@example.com";
const ENTRIES: usize = 50_000;
const WORKERS: u16 = 4;
const SIGNERS: usize = 2;
const PHASE: Duration = Duration::from_secs(20);
const SEARCHERS: usize = 16;
/// The site sits behind a proxy, as it does live: the test is the proxy
/// (127.0.0.1) and names each client in `X-Forwarded-For`. Saves,
/// sign-ins and pages come from `PEOPLE`; searcher `n` from
/// `10.8.n.1`, so each has its own limit of searches a minute.
const PEOPLE: [u8; 4] = [10, 9, 0, 1];

fn searcher_ip(n: usize) -> std::net::IpAddr {
    std::net::IpAddr::from([10, 8, u8::try_from(n).unwrap_or(u8::MAX), 1])
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn text(data: &Path) -> String {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\nlisting_searches_per_minute = 100000\n\n[gateway]\nworkers = {WORKERS}\n\n\
         [auth]\nstore = \"nex\"\n\n[auth.lockout]\naddress_attempts = 100000\naccount_sign_ins = 100000\n\n[content]\nstore = \"bison\"\npath = \"{}\"\n\n[nex]\npath = \"{}\"\n\n\
         [content.kind.listing]\nlabel = \"Boats\"\npath = \"/boat/\"\ntemplate = \"post\"\n\n\
         [content.fields.listing.make]\ntype = \"select\"\nlabel = \"Make\"\noptions = [\"Mercury\", \"Yamaha\", \"Fountain\", \"Sea Ray\"]\n\n\
         [content.fields.listing.price]\ntype = \"number\"\nlabel = \"Price\"\nwhole = true\n\n\
         [content.search.listing]\npath = \"/boats/\"\nfilters = [\"make\"]\nranges = [\"price\"]\nsorts = [\"price\", \"-price\"]\n",
        slash(&theme),
        slash(&data.join("content.bison")),
        slash(&data.join("nex"))
    )
}

/// Writes the entries once; a folder that has them is used as it is.
fn seed(data: &Path, config: &Config) {
    let marker = data.join("seeded");
    if marker.exists() {
        return;
    }
    let t = Instant::now();
    let fields = Fields::from_config(config).expect("fields");
    let kind: Kind = fields.kind("listing").expect("kind");
    let store: Arc<dyn ContentStore> =
        Arc::new(BisonStore::open(data.join("content.bison")).expect("store"));
    let mut m = Manifest::open_with(store, "", false, fields).expect("open");
    let makes = ["Mercury", "Yamaha", "Fountain", "Sea Ray"];
    for i in 0..ENTRIES {
        let slug = format!("boat-{i:05}");
        let price = (1_000 + (i * 7_919) % 400_000).to_string();
        m.save(&Draft {
            kind,
            slug: &slug,
            title: &slug,
            summary: "A boat.",
            body: "A boat for sale.",
            date: "2026-12-01",
            meta: wasp::content::Meta::default(),
            fields: vec![
                ("make".into(), makes[i % 4].into()),
                ("price".into(), price),
            ],
            publish: Publish::default(),
        })
        .expect("save");
    }
    drop(m);
    std::fs::write(&marker, b"").expect("marker");
    println!("seeded {ENTRIES} entries in {:?}", t.elapsed());
}

struct Got {
    status: u16,
    head: String,
    body: String,
}

impl Got {
    fn cookie(&self, name: &str) -> Option<String> {
        self.head
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .map(|l| l[11..].trim())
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

/// One request on a new connection.
fn send(addr: SocketAddr, request: &str) -> Got {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    s.write_all(request.as_bytes()).expect("write");
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Got {
        status: head.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn get(addr: SocketAddr, target: &str, cookie: &str) -> Got {
    let c = if cookie.is_empty() {
        String::new()
    } else {
        format!("Cookie: {cookie}\r\n")
    };
    send(
        addr,
        &format!(
            "GET {target} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {}\r\n{c}Connection: close\r\n\r\n",
            std::net::IpAddr::from(PEOPLE)
        ),
    )
}

fn post(addr: SocketAddr, target: &str, cookie: &str, body: &str) -> Got {
    send(
        addr,
        &format!(
            "POST {target} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {}\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            std::net::IpAddr::from(PEOPLE),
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

/// A whole sign-in: the form, then the password (on the CPU pool).
fn sign_in(addr: SocketAddr, email: &str) -> String {
    let first = get(addr, "/sign-in", "");
    let pre = first.cookie("__Host-nexpre").expect("pre-session cookie");
    let page = get(addr, "/sign-in", &pre);
    let body = format!(
        "email={}&password={}&csrf_token={}",
        encode(email),
        encode(PASSWORD),
        encode(&page.csrf())
    );
    let done = post(addr, "/sign-in", &pre, &body);
    assert_eq!(done.status, 303, "sign-in: {}", done.head);
    done.cookie("__Host-nex").expect("session")
}

/// Searches on one kept-alive connection until `stop`, counting answers.
/// `got` counts 200, 503 and any other answer; `first_other` is the
/// first other answer's time in ms after `from` (the address's limit,
/// 100,000 a minute at most, ran out), `u64::MAX` while there is none.
fn searcher(
    addr: SocketAddr,
    stop: &AtomicBool,
    got: &[AtomicU64; 3],
    first_other: &AtomicU64,
    from: Instant,
    n: usize,
) {
    // Every query differs (a price floor from the count), so the searches
    // cover the whole price range, not a few answers asked again.
    let queries = [
        "/boats?sort=-price&n=48&price.min=",
        "/boats?make=yamaha&price.max=300000&n=48&price.min=",
        "/boats?price.min=",
        "/boats?make=mercury&make=fountain&sort=price&n=48&price.min=",
    ];
    let me = searcher_ip(n);
    let mut s = TcpStream::connect(addr).expect("connect");
    let mut r = BufReader::new(s.try_clone().expect("clone"));
    let mut i = n;
    while !stop.load(Ordering::Relaxed) {
        let q = queries[i % queries.len()];
        let floor = i / queries.len();
        i += 16;
        if s.write_all(
            format!("GET {q}{floor} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {me}\r\n\r\n")
                .as_bytes(),
        )
        .is_err()
        {
            s = TcpStream::connect(addr).expect("connect");
            r = BufReader::new(s.try_clone().expect("clone"));
            continue;
        }
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            s = TcpStream::connect(addr).expect("connect");
            r = BufReader::new(s.try_clone().expect("clone"));
            continue;
        }
        let status: u16 = line.get(9..12).and_then(|v| v.parse().ok()).unwrap_or(0);
        let mut len = 0usize;
        let mut close = false;
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                break;
            }
            let lower = h.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
            if lower.starts_with("connection:") && lower.contains("close") {
                close = true;
            }
        }
        let mut body = vec![0; len];
        if r.read_exact(&mut body).is_err() {
            close = true;
        }
        match status {
            200 => got[0].fetch_add(1, Ordering::Relaxed),
            503 => got[1].fetch_add(1, Ordering::Relaxed),
            _ => {
                let ms = u64::try_from(from.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
                first_other.fetch_min(ms, Ordering::Relaxed);
                got[2].fetch_add(1, Ordering::Relaxed)
            }
        };
        if close {
            s = TcpStream::connect(addr).expect("connect");
            r = BufReader::new(s.try_clone().expect("clone"));
        }
    }
}

fn pct(v: &mut [Duration], p: f64) -> Duration {
    if v.is_empty() {
        return Duration::ZERO;
    }
    v.sort_unstable();
    let at = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[at]
}

fn line(name: &str, v: &mut [Duration]) -> String {
    let n = v.len();
    let (p50, p99) = (pct(v, 0.50), pct(v, 0.99));
    let max = v.last().copied().unwrap_or_default();
    format!("{name:9} n={n:5} p50={p50:>10.2?} p99={p99:>10.2?} max={max:>10.2?}")
}

/// One phase: saves, sign-ins and page views measured, with `searchers`
/// searching flat out beside them.
fn phase(addr: SocketAddr, editor: &str, label: &str, searchers: usize, signers: usize) {
    let stop = Arc::new(AtomicBool::new(false));
    let got = Arc::new([AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]);
    let first_other = Arc::new(AtomicU64::new(u64::MAX));
    let from = Instant::now();
    let mut threads = Vec::new();
    for n in 0..searchers {
        let (stop, got, first_other) = (stop.clone(), got.clone(), first_other.clone());
        threads.push(std::thread::spawn(move || {
            searcher(addr, &stop, &got, &first_other, from, n)
        }));
    }
    let saves = Arc::new(Mutex::new(Vec::new()));
    let signs = Arc::new(Mutex::new(Vec::new()));
    let views = Arc::new(Mutex::new(Vec::new()));
    let until = Instant::now() + PHASE;
    let mut work = Vec::new();
    {
        let (saves, editor, label) = (saves.clone(), editor.to_owned(), label.to_owned());
        work.push(std::thread::spawn(move || {
            // The store is kept between runs: each run's slugs are its own.
            let run = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let mut i = 0u64;
            while Instant::now() < until {
                let csrf = get(addr, "/admin/new/listing", &editor).csrf();
                let slug = format!("load-{run}-{label}-{i}");
                i += 1;
                let body = format!(
                    "kind=listing&slug={slug}&was=&title=Load&summary=&date=2026-12-01&body=A+boat.&status=live&publish_at=&f_make=Yamaha&f_price=12345&csrf_token={}",
                    encode(&csrf)
                );
                let t = Instant::now();
                let r = post(addr, "/admin/save", &editor, &body);
                let took = t.elapsed();
                assert_eq!(r.status, 303, "save: {}\n{}", r.head, r.body);
                saves.lock().expect("saves").push(took);
            }
        }));
    }
    for k in 0..signers {
        let signs = signs.clone();
        work.push(std::thread::spawn(move || {
            while Instant::now() < until {
                let t = Instant::now();
                sign_in(addr, &format!("load{k}@example.com"));
                signs.lock().expect("signs").push(t.elapsed());
            }
        }));
    }
    {
        let views = views.clone();
        work.push(std::thread::spawn(move || {
            while Instant::now() < until {
                let t = Instant::now();
                let r = get(addr, "/about", "");
                assert!(r.status == 200 || r.status == 404, "{}", r.head);
                views.lock().expect("views").push(t.elapsed());
                std::thread::sleep(Duration::from_millis(20));
            }
        }));
    }
    for w in work {
        w.join().expect("worker");
    }
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    println!("--- {label}: {searchers} searchers flat out");
    println!("{}", line("saves", &mut saves.lock().expect("saves")));
    println!("{}", line("sign-ins", &mut signs.lock().expect("signs")));
    println!("{}", line("pages", &mut views.lock().expect("views")));
    if searchers > 0 {
        let [o, b, x] = [0, 1, 2].map(|i| got[i].load(Ordering::Relaxed));
        let f = first_other.load(Ordering::Relaxed);
        let secs = if f == u64::MAX {
            PHASE.as_secs_f64()
        } else {
            f as f64 / 1000.0
        };
        println!(
            "searches  over the first {secs:.1}s: 200={o} ({:.0}/s)  503={b} ({:.0}/s); then other={x} (the address's limit)",
            o as f64 / secs,
            b as f64 / secs
        );
    }
}

#[test]
#[ignore = "a load measurement: run alone with --ignored"]
fn saves_and_sign_ins_while_searches_run_flat_out() {
    if let Some(n) = std::env::var("LISTING_LOAD_LANES")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
    {
        assert!(wasp::site_listings::measure_with_search_lanes(n));
        println!("{n} searches at once (the limit off)");
    }
    let signers = std::env::var("LISTING_LOAD_SIGNERS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(SIGNERS);
    if let Some(ms) = std::env::var("LISTING_LOAD_SEARCH_MS")
        .ok()
        .and_then(|n| n.parse::<u64>().ok())
    {
        wasp::site_listings::measure_with_search_cost(Duration::from_millis(ms));
        println!("each search spends {ms} ms first");
    }
    let kept = std::env::var_os("LISTING_LOAD_DIR");
    let data: PathBuf = kept.clone().map_or_else(
        || std::env::temp_dir().join(format!("wasp-listing-load-{}", std::process::id())),
        PathBuf::from,
    );
    std::fs::create_dir_all(&data).expect("dir");
    let config = Config::from_text(&text(&data)).expect("config");
    seed(&data, &config);
    let t = Instant::now();
    let wiring = wasp::wire(&config).expect("wiring");
    println!("opened {ENTRIES} entries in {:?}", t.elapsed());
    let auth = NexAuth::new(wiring.nex.clone().expect("nex-db"));
    auth.ensure_account(EDITOR, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("editor");
    for k in 0..signers {
        auth.ensure_account(&format!("load{k}@example.com"), PASSWORD, &[MEMBER_ROLE])
            .expect("account");
    }
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: WORKERS,
        passports: 256,
        ingress: IngressMode::Proxy {
            trusted: vec!["127.0.0.1".into()],
            forwarded_proto: false,
        },
        exempt: std::iter::once(std::net::IpAddr::from(PEOPLE))
            .chain((0..SEARCHERS).map(searcher_ip))
            .collect(),
        ..Settings::default()
    };
    let door = Door::open(wiring.core, &settings, UrgentLine::detached(), web).expect("opens");
    let addr = door.local_addr().expect("addr");
    let editor = sign_in(addr, EDITOR);
    assert_eq!(
        get(addr, "/boats?n=1", "").status,
        200,
        "the search answers"
    );
    println!(
        "{WORKERS} workers, {ENTRIES} entries, {signers} sign-in loops, 1 save loop, phases of {PHASE:?}"
    );
    phase(addr, &editor, "before", 0, signers);
    phase(addr, &editor, "searching", SEARCHERS, signers);
    phase(addr, &editor, "after", 0, signers);
    let _ = door.close(Duration::from_secs(5));
    if kept.is_none() {
        // The database lets go a moment after the door closes.
        std::thread::sleep(Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(&data);
    }
}
