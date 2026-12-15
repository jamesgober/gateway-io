//! How many visitors a running `wasp` answers before it slows down or
//! fails: a capacity run, not a soak. Visitors are added in steps, and each
//! step reports what was answered, how fast, and what went wrong.
//!
//! ```text
//! capacity seed-accounts data/nex accounts.txt 8
//! capacity seed-listings data/nex 50000 8
//! capacity save-cost data/nex 500 50000
//! capacity 127.0.0.1:3000 250,500,1000,2000,4000,8000 300 accounts.txt
//! ```
//!
//! The seeds run with the site stopped. `seed-accounts` makes an account
//! (member and editor, like a dealer who lists boats) for each `email
//! password` line of the file, on that many threads. `seed-listings` stores
//! that many posts, `listing-0` up, each a boat for sale with a title,
//! summary and a body of about a kilobyte, so the site has enough pages
//! that most guest views miss any cache.
//!
//! The run: each visitor is a thread with a keep-alive connection of its
//! own, its own address (`X-Forwarded-For`, each in its own /24, as a front
//! end sends it) and the account on its line of the file. It sends one
//! request, waits a random time (exponential, `CAP_THINK_MS`, 1000 ms on
//! average), and sends the next, so each visitor asks about once a second.
//! What it asks, per hundred requests:
//!
//! - 90 guest reads: a listing (half of them), the home page, a page of the
//!   listing index, a search, the feed, and a listing with a query (never
//!   cached);
//! - 5 sign-ins and account pages: signed out, a visitor signs in; signed
//!   in, it opens its account page, or one time in five signs out;
//! - 3 writes: an editor saving one of its own listings, or one time in
//!   five a new one (`POST /admin/save`);
//! - 1 upload: a 200 KB picture on the account page (`POST
//!   /account/picture`; an account may change it 20 times a day, then 422);
//! - 1 download: the big file (`CAP_BIG_PATH`) or the large one
//!   (`CAP_LARGE_PATH`), read to the end.
//!
//! The target is `host:port`, or `unix:<path>` for wasp's own socket.
//! `CAP_HOST` is the Host every request names, `CAP_LISTINGS` how many
//! listings were seeded (50000), and `CAP_WARM_S` how long each step runs
//! before it is measured (30). Each step prints a `step` line and a `class`
//! line per kind of request, as `key=value` pairs (`sign_in` is every
//! request of a sign-in, also shown apart as `sign_in_page`, the page
//! loads, and `password`, the form post that hashes). `CAP_PROBE_PER_S`
//! adds a password probe beside the visitors: that many sign-ins a second
//! at a fixed rate, whatever the answers take, from 16 threads and 2048
//! addresses of its own on the last 256 accounts of the file (which no
//! visitor may use), counted as `probe_page` and `probe`, so each build's
//! password-check tail is read over the same, large number of checks.
//! `CAP_SAVE_PROBE_PER_S` adds a save probe the same way: that many saves a
//! second at a fixed rate from 10 threads, each signed in with an account
//! of its own (the 10 before the password probe's) and saving its own 16
//! listings at the top of the seeded range in turn, counted as
//! `save_probe_page` (sign-ins and edit pages) and `save_probe` (the save
//! itself), so each build's save tail is read over the same number of
//! saves. Each probe save carries a mark (`Probe mark m<thread>x<n>`, `n`
//! rising), and with `CAP_SAVE_LOG` set every save answered 303 is
//! appended there as `<slug> <mark>`, so a crash test can check that each
//! acknowledged save is still there after a restart. A
//! request that gets no answer within 30 s counts as `no_answer`. The run itself never fails on
//! what it measures.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The kinds of request, as the report names them. The last two split
/// `sign_in` (every request of a sign-in) into its page loads and the
/// password check (the form post, which hashes); each sign-in request is
/// counted in `sign_in` and in one of them, and only the first six count
/// toward what was answered. `probe_page` and `probe` are the password
/// probe's own sign-ins (`CAP_PROBE_PER_S`), apart from every visitor's;
/// `save_probe_page` and `save_probe` the save probe's requests
/// (`CAP_SAVE_PROBE_PER_S`).
const CLASSES: [&str; 12] = [
    "read",
    "sign_in",
    "account",
    "write",
    "upload",
    "download",
    "sign_in_page",
    "password",
    "probe_page",
    "probe",
    "save_probe_page",
    "save_probe",
];
const READ: usize = 0;
const SIGN_IN: usize = 1;
const ACCOUNT: usize = 2;
const WRITE: usize = 3;
const UPLOAD: usize = 4;
const DOWNLOAD: usize = 5;
const SIGN_IN_PAGE: usize = 6;
const PASSWORD: usize = 7;
const PROBE_PAGE: usize = 8;
const PROBE: usize = 9;
const SAVE_PROBE_PAGE: usize = 10;
const SAVE_PROBE: usize = 11;
/// How many threads the password probe sends from, and how many accounts
/// each signs in with in turn.
const PROBE_THREADS: usize = 16;
const PROBE_ACCOUNTS: usize = 16;
/// The addresses the probe's sign-ins come from, in turn (10.250.0.0 up):
/// at 20 a second each is used about every 100 s, six times in wasp's
/// default window of ten attempts per address in ten minutes, and well
/// under the 10,000 addresses it tracks.
const PROBE_ADDRESSES: usize = 2048;
/// How many threads the save probe sends from (an account each, just
/// before the password probe's), and how many listings each saves in turn.
const SAVE_PROBE_THREADS: usize = 10;
const SAVE_PROBE_LISTINGS: usize = 16;

/// How long a request may take before it counts as unanswered.
const TIMEOUT: Duration = Duration::from_secs(30);

/// What one kind of request did in a step.
#[derive(Default)]
struct Kind {
    /// Microseconds, one per answer.
    took: Vec<u32>,
    /// By class: 1xx to 5xx.
    statuses: [u64; 6],
    s429: u64,
    s503: u64,
    no_answer: u64,
}

#[derive(Default)]
struct Step {
    kinds: [Kind; 12],
    bytes: u64,
    last_error: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone)]
enum Target {
    Tcp(String),
    #[cfg(unix)]
    Unix(String),
}

impl Target {
    fn parse(s: &str) -> Target {
        #[cfg(unix)]
        if let Some(path) = s.strip_prefix("unix:") {
            return Target::Unix(path.to_owned());
        }
        Target::Tcp(s.to_owned())
    }

    fn open(&self) -> Option<Conn> {
        match self {
            Target::Tcp(addr) => {
                let s = TcpStream::connect(addr).ok()?;
                s.set_nodelay(true).ok()?;
                s.set_read_timeout(Some(TIMEOUT)).ok()?;
                s.set_write_timeout(Some(TIMEOUT)).ok()?;
                Some(Conn::Tcp(s))
            }
            #[cfg(unix)]
            Target::Unix(path) => {
                let s = std::os::unix::net::UnixStream::connect(path).ok()?;
                s.set_read_timeout(Some(TIMEOUT)).ok()?;
                s.set_write_timeout(Some(TIMEOUT)).ok()?;
                Some(Conn::Unix(s))
            }
        }
    }
}

enum Conn {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Read for Conn {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.read(b),
            #[cfg(unix)]
            Conn::Unix(s) => s.read(b),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.write(b),
            #[cfg(unix)]
            Conn::Unix(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Conn::Unix(s) => s.flush(),
        }
    }
}

/// A connection and what has been read from it but not used yet.
struct Wire {
    conn: Conn,
    buf: Vec<u8>,
    at: usize,
    chunk: Vec<u8>,
}

/// An answer: its status, whether the server closes, its cookies, and its
/// body when it was wanted.
struct Reply {
    status: u16,
    close: bool,
    cookies: Vec<(String, String)>,
    body: Vec<u8>,
    len: u64,
}

impl Reply {
    fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

impl Wire {
    fn new(conn: Conn) -> Wire {
        Wire {
            conn,
            buf: Vec::with_capacity(16 * 1024),
            at: 0,
            chunk: vec![0; 16 * 1024],
        }
    }

    fn fill(&mut self) -> Option<()> {
        if self.at == self.buf.len() {
            self.buf.clear();
            self.at = 0;
        }
        let n = self.conn.read(&mut self.chunk).ok()?;
        if n == 0 {
            return None;
        }
        self.buf.extend_from_slice(&self.chunk[..n]);
        Some(())
    }

    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = self.buf[self.at..].windows(2).position(|w| w == b"\r\n") {
                let l = String::from_utf8_lossy(&self.buf[self.at..self.at + i]).into_owned();
                self.at += i + 2;
                return Some(l);
            }
            if self.buf.len() - self.at > 64 * 1024 {
                return None;
            }
            self.fill()?;
        }
    }

    /// `n` bytes of body, kept in `out` when `keep`.
    fn take(&mut self, mut n: u64, keep: bool, out: &mut Vec<u8>) -> Option<()> {
        while n > 0 {
            if self.at == self.buf.len() {
                self.fill()?;
            }
            let have = (self.buf.len() - self.at).min(usize::try_from(n).unwrap_or(usize::MAX));
            if keep {
                out.extend_from_slice(&self.buf[self.at..self.at + have]);
            }
            self.at += have;
            n -= have as u64;
        }
        Some(())
    }

    fn reply(&mut self, keep: bool) -> Option<Reply> {
        let first = self.line()?;
        let status: u16 = first.get(9..12)?.parse().ok()?;
        let (mut len, mut chunked, mut close) = (0u64, false, false);
        let mut cookies = Vec::new();
        loop {
            let l = self.line()?;
            if l.is_empty() {
                break;
            }
            let Some((n, v)) = l.split_once(':') else {
                continue;
            };
            let v = v.trim();
            if n.eq_ignore_ascii_case("content-length") {
                len = v.parse().ok()?;
            } else if n.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.eq_ignore_ascii_case("chunked");
            } else if n.eq_ignore_ascii_case("connection") {
                close = v.eq_ignore_ascii_case("close");
            } else if n.eq_ignore_ascii_case("set-cookie")
                && let Some((name, value)) = v.split(';').next().and_then(|c| c.split_once('='))
            {
                cookies.push((name.to_owned(), value.to_owned()));
            }
        }
        let mut body = Vec::new();
        let mut total = 0u64;
        if chunked {
            loop {
                let size = u64::from_str_radix(self.line()?.split(';').next()?.trim(), 16).ok()?;
                if size == 0 {
                    while !self.line()?.is_empty() {}
                    break;
                }
                self.take(size, keep, &mut body)?;
                self.line()?;
                total += size;
            }
        } else {
            self.take(len, keep, &mut body)?;
            total = len;
        }
        Some(Reply {
            status,
            close,
            cookies,
            body,
            len: total,
        })
    }
}

/// What every visitor shares.
struct Shared {
    target: Target,
    host: String,
    listings: usize,
    think_ms: f64,
    big_path: String,
    large_path: String,
    png: Vec<u8>,
    /// Only guest reads (`CAP_MIX=reads`): visitors browsing, apart from
    /// the save path.
    reads_only: bool,
    /// Kinds of request sent as guest reads instead (`CAP_SKIP`, comma
    /// separated: `account`, `write`, `upload`, `download`), to see what
    /// one kind costs by its absence.
    skip: Vec<String>,
    step: Mutex<Step>,
    stop: AtomicBool,
    /// Where the save probe appends each save answered 303 (`CAP_SAVE_LOG`).
    save_log: Option<Mutex<std::fs::File>>,
}

/// A small, fast generator (xorshift64*), one per visitor.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
    }

    /// Exponential, with this mean.
    fn exp(&mut self, mean: f64) -> f64 {
        let u = ((self.next() >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0);
        -mean * u.ln()
    }
}

const MAKES: [&str; 15] = [
    "Cigarette",
    "Fountain",
    "Outerlimits",
    "Mystic",
    "Nor-Tech",
    "Statement",
    "Sunsation",
    "MTI",
    "Skater",
    "Donzi",
    "Baja",
    "Formula",
    "Hustler",
    "Midnight Express",
    "Concept",
];
const ENGINES: [&str; 6] = [
    "twin Mercury Racing 450R",
    "triple Mercury 400R",
    "twin Mercury Racing 1350",
    "twin Mercury Racing 1100",
    "quad Mercury 600 V12",
    "twin MerCruiser 8.2",
];
const PLACES: [&str; 10] = [
    "Miami, Florida",
    "Fort Lauderdale, Florida",
    "Lake of the Ozarks, Missouri",
    "Lake Havasu, Arizona",
    "Sarasota, Florida",
    "Clearwater, Florida",
    "Detroit, Michigan",
    "Long Island, New York",
    "Newport Beach, California",
    "Key West, Florida",
];
const HULLS: [&str; 3] = ["catamaran", "V-bottom", "center console"];
const SEARCHES: [&str; 12] = [
    "cigarette",
    "mercury",
    "catamaran",
    "fountain",
    "outerlimits",
    "miami",
    "havasu",
    "ozarks",
    "skater",
    "twin",
    "racing",
    "console",
];

/// Listing number `i`: its title, summary, body and date.
fn listing(i: usize) -> (String, String, String, String) {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15 ^ (i as u64).wrapping_mul(0x1000_0000_01B3));
    let make = MAKES[r.below(MAKES.len())];
    let feet = 28 + r.below(25);
    let year = 2005 + r.below(21);
    let engine = ENGINES[r.below(ENGINES.len())];
    let place = PLACES[r.below(PLACES.len())];
    let hull = HULLS[r.below(HULLS.len())];
    let hours = 20 + r.below(600);
    let price = 89 + r.below(1400);
    let title = format!("{year} {make} {feet}' {hull} #{i}");
    let summary = format!("{feet} ft {make} {hull} with {engine}, {hours} hours, in {place}.");
    let mut body = format!(
        "This {year} {make} {feet} is a {hull} with {engine} and {hours} hours on the engines. Asking ${price},000. Located in {place}, ready to run.\n\n"
    );
    while body.len() < 1000 {
        let line = match r.below(5) {
            0 => format!(
                "Serviced every season at a {} dealer, records on board.\n\n",
                MAKES[r.below(MAKES.len())]
            ),
            1 => format!(
                "Top speed about {} mph on a calm day, cruises at {}.\n\n",
                80 + r.below(80),
                50 + r.below(30)
            ),
            2 => "Custom paint, new upholstery, Garmin electronics, and a trailer included.\n\n"
                .to_owned(),
            3 => format!(
                "Stored indoors at {}, freshwater only, never raced.\n\n",
                PLACES[r.below(PLACES.len())]
            ),
            _ => "Serious buyers only. Sea trial and survey welcome by appointment.\n\n".to_owned(),
        };
        body.push_str(&line);
    }
    let date = format!(
        "{}-{:02}-{:02}",
        2023 + r.below(4),
        1 + r.below(12),
        1 + r.below(28)
    );
    (title, summary, body.trim_end().to_owned(), date)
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

/// The value of `name="csrf_token" value="..."` in a page.
fn csrf(body: &[u8]) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    let at = body.find("name=\"csrf_token\" value=\"")? + 25;
    let rest = &body[at..];
    Some(rest[..rest.find('"')?].to_owned())
}

/// A PNG of `size` bytes in all, nearly all of it image data, so the
/// picture kept after metadata is stripped is as big as the upload.
fn png(size: usize) -> Vec<u8> {
    let chunk = |kind: &[u8; 4], data: &[u8]| {
        let mut c = u32::try_from(data.len())
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&[0, 0, 0, 0]);
        c
    };
    let mut b = vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10];
    b.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    let pad = size.saturating_sub(b.len() + 12 * 2);
    let mut fill = Rng(7);
    let data: Vec<u8> = (0..pad).map(|_| (fill.next() >> 56) as u8).collect();
    b.extend(chunk(b"IDAT", &data));
    b.extend(chunk(b"IEND", b""));
    b
}

struct Visitor {
    n: usize,
    email: String,
    password: String,
    shared: Arc<Shared>,
    rng: Rng,
    wire: Option<Wire>,
    fields: String,
    session: Option<String>,
    made: usize,
    /// One of the password probe's threads: its sign-ins count as
    /// `probe_page` and `probe`.
    probe: bool,
    /// One of the save probe's threads: its saves count as `save_probe`,
    /// every other request of its as `save_probe_page`.
    save_probe: bool,
}

impl Visitor {
    fn error(&self, what: String) {
        lock(&self.shared.step).last_error = Some(format!("visitor {}: {what}", self.n));
    }

    /// One request on the visitor's connection (a new one if it has none,
    /// or once more on a new one if a kept one had been closed), counted
    /// under `kind`.
    fn send(
        &mut self,
        kind: usize,
        method: &str,
        path: &str,
        extra: &str,
        body: &[u8],
        keep: bool,
    ) -> Option<Reply> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n{}User-Agent: capacity\r\nAccept: text/html\r\n{extra}",
            self.fields
        );
        if let Some(s) = &self.session {
            head.push_str(&format!("Cookie: {s}\r\n"));
        }
        if method == "POST" {
            head.push_str(&format!(
                "Origin: https://{}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\n",
                self.shared.host,
                body.len()
            ));
        }
        head.push_str("\r\n");
        let t = Instant::now();
        let mut got = None;
        for _ in 0..2 {
            let fresh = self.wire.is_none();
            if fresh {
                self.wire = self.shared.target.open().map(Wire::new);
            }
            let Some(w) = self.wire.as_mut() else { break };
            let sent = w.conn.write_all(head.as_bytes()).is_ok()
                && (body.is_empty() || w.conn.write_all(body).is_ok());
            if sent && let Some(r) = w.reply(keep) {
                got = Some(r);
                break;
            }
            self.wire = None;
            if fresh {
                break;
            }
        }
        let took = u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX);
        let mut step = lock(&self.shared.step);
        let (kind, also) = match kind {
            WRITE if self.save_probe => (SAVE_PROBE, None),
            _ if self.save_probe => (SAVE_PROBE_PAGE, None),
            SIGN_IN if self.probe && method == "POST" => (PROBE, None),
            SIGN_IN if self.probe => (PROBE_PAGE, None),
            SIGN_IN if method == "POST" => (SIGN_IN, Some(PASSWORD)),
            SIGN_IN => (SIGN_IN, Some(SIGN_IN_PAGE)),
            k => (k, None),
        };
        for kind in std::iter::once(kind).chain(also) {
            let k = &mut step.kinds[kind];
            match &got {
                Some(r) => {
                    k.took.push(took);
                    k.statuses[usize::from(r.status / 100).min(5)] += 1;
                    match r.status {
                        429 => k.s429 += 1,
                        503 => k.s503 += 1,
                        _ => {}
                    }
                }
                None => k.no_answer += 1,
            }
        }
        if let Some(r) = &got {
            step.bytes += r.len;
            if r.close {
                self.wire = None;
            }
        }
        got
    }

    fn get(&mut self, kind: usize, path: &str, keep: bool) -> Option<Reply> {
        self.send(kind, "GET", path, "", b"", keep)
    }

    fn form(&mut self, kind: usize, path: &str, body: &str) -> Option<Reply> {
        self.send(
            kind,
            "POST",
            path,
            "Content-Type: application/x-www-form-urlencoded\r\n",
            body.as_bytes(),
            false,
        )
    }

    fn guest(&mut self) {
        let listings = self.shared.listings;
        let path = match self.rng.below(100) {
            0..50 => format!("/posts/listing-{}", self.rng.below(listings)),
            50..60 => "/".to_owned(),
            60..70 => format!(
                "/page/{}",
                2 + self.rng.below((listings / 10).saturating_sub(1))
            ),
            70..85 => format!("/search?q={}", SEARCHES[self.rng.below(SEARCHES.len())]),
            85..90 => "/feed.xml".to_owned(),
            _ => format!(
                "/posts/listing-{}?ref={}",
                self.rng.below(listings),
                self.rng.below(1000)
            ),
        };
        if let Some(r) = self.get(READ, &path, false)
            && r.status >= 500
        {
            self.error(format!("{path} answered {}", r.status));
        }
    }

    /// Signs in; false when it didn't.
    fn sign_in(&mut self) -> bool {
        self.session = None;
        let Some(first) = self.get(SIGN_IN, "/sign-in", false) else {
            return false;
        };
        let Some(pre) = first.cookie("__Host-nexpre") else {
            self.error(format!("no pre-session cookie ({})", first.status));
            return false;
        };
        self.session = Some(format!("__Host-nexpre={pre}"));
        let Some(page) = self.get(SIGN_IN, "/sign-in", true) else {
            return false;
        };
        let Some(token) = csrf(&page.body) else {
            self.error(format!("no sign-in form ({})", page.status));
            return false;
        };
        let body = format!(
            "email={}&password={}&csrf_token={}",
            encode(&self.email),
            encode(&self.password),
            encode(&token)
        );
        let Some(done) = self.form(SIGN_IN, "/sign-in", &body) else {
            return false;
        };
        match done.cookie("__Host-nex") {
            Some(s) if done.status == 303 => {
                self.session = Some(format!("__Host-nex={s}"));
                true
            }
            _ => {
                if done.status != 503 && done.status != 429 {
                    self.error(format!("sign-in answered {}", done.status));
                }
                self.session = None;
                false
            }
        }
    }

    /// A page of the signed-in visitor's with a form: its token.
    fn token(&mut self, path: &str) -> Option<String> {
        let page = self.get(ACCOUNT, path, true)?;
        if page.status == 303 || page.status == 401 || page.status == 403 {
            // The session ended: sign in again next time.
            self.session = None;
            return None;
        }
        csrf(&page.body)
    }

    fn account(&mut self) {
        if self.session.is_none() {
            self.sign_in();
        } else if self.rng.below(5) == 0 {
            if let Some(token) = self.token("/account") {
                self.form(
                    ACCOUNT,
                    "/sign-out",
                    &format!("csrf_token={}", encode(&token)),
                );
            }
            self.session = None;
        } else if let Some(r) = self.get(ACCOUNT, "/account", false)
            && r.status != 200
        {
            self.session = None;
        }
    }

    fn write(&mut self) {
        if self.session.is_none() && !self.sign_in() {
            return;
        }
        let listings = self.shared.listings;
        let (slug, was, form) = if self.rng.below(5) == 0 {
            self.made += 1;
            let slug = format!("new-{}-{}", self.n, self.made);
            (slug, String::new(), "/admin/new/post".to_owned())
        } else {
            let k = (self.n * 5 + self.rng.below(5)) % listings;
            let slug = format!("listing-{k}");
            let form = format!("/admin/edit/{slug}");
            (slug.clone(), slug, form)
        };
        self.save(&slug, &was, &form);
    }

    /// Saves `slug` (a new entry when `was` is empty) through its editor
    /// page `form`.
    fn save(&mut self, slug: &str, was: &str, form: &str) {
        let Some(token) = self.token(form) else {
            return;
        };
        let (title, summary, body, date) =
            listing(self.n.wrapping_mul(7919).wrapping_add(self.made));
        let price = 90 + self.rng.below(1400);
        let mut body = format!("{body}\n\nPrice now ${price},000.");
        let mark = if self.save_probe {
            self.made += 1;
            let mark = format!("m{}x{}", self.n, self.made);
            body.push_str(&format!("\n\nProbe mark {mark}."));
            Some(mark)
        } else {
            None
        };
        let fields = format!(
            "kind=post&slug={}&was={}&title={}&summary={}&date={}&body={}&status=live&publish_at=&csrf_token={}",
            encode(slug),
            encode(was),
            encode(&title),
            encode(&summary),
            encode(&date),
            encode(&body),
            encode(&token)
        );
        let Some(r) = self.form(WRITE, "/admin/save", &fields) else {
            return;
        };
        if r.status == 303 {
            if let (Some(mark), Some(log)) = (mark, &self.shared.save_log) {
                let _ = writeln!(lock(log), "{slug} {mark}");
            }
        } else if r.status != 503 && r.status != 429 {
            self.error(format!("save of {slug} answered {}", r.status));
        }
    }

    fn upload(&mut self) {
        if self.session.is_none() && !self.sign_in() {
            return;
        }
        let Some(token) = self.token("/account") else {
            return;
        };
        let boundary = format!("capacity{}x{}", self.n, self.rng.next());
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n{token}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"boat.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(&self.shared.png);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let extra = format!("Content-Type: multipart/form-data; boundary={boundary}\r\n");
        if let Some(r) = self.send(UPLOAD, "POST", "/account/picture", &extra, &body, false)
            && !matches!(r.status, 303 | 422 | 429 | 503)
        {
            self.error(format!("picture answered {}", r.status));
        }
    }

    fn download(&mut self) {
        let path = if self.rng.below(2) == 0 {
            self.shared.big_path.clone()
        } else {
            self.shared.large_path.clone()
        };
        if path.is_empty() {
            return self.guest();
        }
        if let Some(r) = self.get(DOWNLOAD, &path, false)
            && r.status != 200
        {
            self.error(format!("{path} answered {}", r.status));
        }
    }

    fn run(mut self) {
        // The first request lands somewhere in the first think time.
        let wait = self.rng.exp(self.shared.think_ms);
        std::thread::sleep(Duration::from_secs_f64(wait / 1000.0));
        while !self.shared.stop.load(Ordering::Relaxed) {
            let n = if self.shared.reads_only {
                0
            } else {
                self.rng.below(100)
            };
            let kind = match n {
                0..90 => "read",
                90..95 => "account",
                95..98 => "write",
                98 => "upload",
                _ => "download",
            };
            match kind {
                _ if self.shared.skip.iter().any(|s| s == kind) => self.guest(),
                "account" => self.account(),
                "write" => self.write(),
                "upload" => self.upload(),
                "download" => self.download(),
                _ => self.guest(),
            }
            let wait = self
                .rng
                .exp(self.shared.think_ms)
                .min(self.shared.think_ms * 10.0);
            std::thread::sleep(Duration::from_secs_f64(wait / 1000.0));
        }
    }
}

/// The password probe: one thread of `PROBE_THREADS`, signing in with its
/// accounts in turn at a fixed rate whatever the answers take, so every
/// build is measured over the same number of password checks.
fn probe(
    mut v: Visitor,
    k: usize,
    accounts: Vec<(String, String)>,
    every: Duration,
    offset: Duration,
) {
    let mut next = Instant::now() + offset;
    let mut i = 0;
    let host = v.shared.host.clone();
    while !v.shared.stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if next > now {
            std::thread::sleep(next - now);
        }
        next += every;
        let (email, password) = &accounts[i % accounts.len()];
        let a = (k + PROBE_THREADS * i) % PROBE_ADDRESSES;
        v.fields = format!(
            "Host: {host}\r\nX-Forwarded-For: 10.250.{}.{}\r\nX-Forwarded-Proto: https\r\n",
            a >> 8,
            a & 0xff
        );
        i += 1;
        v.email.clone_from(email);
        v.password.clone_from(password);
        v.sign_in();
        v.session = None;
    }
}

/// The save probe: one thread of `SAVE_PROBE_THREADS`, saving its own
/// listings in turn at a fixed rate whatever the answers take, signed in
/// again whenever its session has ended, so every build is measured over
/// the same number of saves.
fn save_probe(mut v: Visitor, k: usize, every: Duration, offset: Duration) {
    let mut next = Instant::now() + offset;
    let top = v.shared.listings - 1;
    let mut i = 0;
    while !v.shared.stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if next > now {
            std::thread::sleep(next - now);
        }
        next += every;
        if v.session.is_none() && !v.sign_in() {
            continue;
        }
        let slug = format!(
            "listing-{}",
            top - (k + SAVE_PROBE_THREADS * (i % SAVE_PROBE_LISTINGS))
        );
        i += 1;
        let form = format!("/admin/edit/{slug}");
        v.save(&slug, &slug, &form);
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn quantile(v: &[u32], q: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let i = ((v.len() as f64 * q) as usize).min(v.len() - 1);
    f64::from(v[i]) / 1000.0
}

fn report(users: usize, from: f64, to: f64, step: &mut Step) {
    let secs = (to - from).max(1.0);
    let mut answered = 0usize;
    let (mut s5xx, mut s503, mut s429, mut no_answer) = (0u64, 0u64, 0u64, 0u64);
    for (i, k) in step.kinds.iter_mut().enumerate() {
        k.took.sort_unstable();
        if !matches!(i, SIGN_IN_PAGE | PASSWORD) {
            answered += k.took.len();
            s5xx += k.statuses[5];
            s503 += k.s503;
            s429 += k.s429;
            no_answer += k.no_answer;
        }
        println!(
            "class users={users} class={} n={} per_s={:.1} p50_ms={:.1} p99_ms={:.1} p999_ms={:.1} max_ms={:.1} s2xx={} s3xx={} s4xx={} s429={} s5xx={} s503={} no_answer={}",
            CLASSES[i],
            k.took.len(),
            k.took.len() as f64 / secs,
            quantile(&k.took, 0.50),
            quantile(&k.took, 0.99),
            quantile(&k.took, 0.999),
            quantile(&k.took, 1.0),
            k.statuses[2],
            k.statuses[3],
            k.statuses[4],
            k.s429,
            k.statuses[5],
            k.s503,
            k.no_answer
        );
    }
    println!(
        "step users={users} from={from:.0} to={to:.0} answered={answered} per_s={:.1} mib_per_s={:.1} s5xx={s5xx} s503={s503} s429={s429} no_answer={no_answer} last_error={}",
        answered as f64 / secs,
        step.bytes as f64 / secs / 1_048_576.0,
        step.last_error
            .as_deref()
            .unwrap_or("none")
            .replace(char::is_whitespace, "_")
    );
}

fn read_accounts(file: &str) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    std::fs::read_to_string(file)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            l.trim()
                .split_once(' ')
                .map(|(e, p)| (e.to_owned(), p.to_owned()))
                .ok_or_else(|| format!("{file}: a line is `email password`").into())
        })
        .collect()
}

#[cfg(feature = "store-nex")]
fn seed_accounts(dir: &str, file: &str, threads: usize) -> Result<(), Box<dyn std::error::Error>> {
    use wasp::nex::{EDITOR_ROLE, MEMBER_ROLE, NexAuth, NexDb};
    let auth = NexAuth::new(NexDb::open_beside_secret(std::path::Path::new(dir))?);
    let accounts = Arc::new(read_accounts(file)?);
    let t = Instant::now();
    let handles: Vec<_> = (0..threads.max(1))
        .map(|w| {
            let (auth, accounts) = (auth.clone(), accounts.clone());
            std::thread::spawn(move || -> Result<(), String> {
                for (email, password) in accounts.iter().skip(w).step_by(threads.max(1)) {
                    auth.ensure_account(email, password, &[MEMBER_ROLE, EDITOR_ROLE])
                        .map_err(|e| format!("{email}: {e}"))?;
                }
                Ok(())
            })
        })
        .collect();
    for h in handles {
        h.join().map_err(|_| "a seeding thread panicked")??;
    }
    println!(
        "{} accounts in {:.1} s",
        accounts.len(),
        t.elapsed().as_secs_f64()
    );
    Ok(())
}

#[cfg(feature = "store-nex")]
fn seed_listings(
    dir: &str,
    count: usize,
    threads: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    use wasp::content::{ContentStore, Stored};
    use wasp::nex::{NexDb, NexStore};
    use wasp_core::Provider;
    let store = NexStore::new(NexDb::open_beside_secret(std::path::Path::new(dir))?);
    let t = Instant::now();
    let handles: Vec<_> = (0..threads.max(1))
        .map(|w| {
            let store = store.clone();
            std::thread::spawn(move || -> Result<(), String> {
                for i in (w..count).step_by(threads.max(1)) {
                    let (title, summary, body, date) = listing(i);
                    store
                        .put(&Stored {
                            kind: "post".to_owned(),
                            slug: format!("listing-{i}"),
                            title,
                            summary,
                            body,
                            date,
                            meta: wasp::content::Meta::default(),
                            fields: Vec::new(),
                            publish: wasp::content::Publish::default(),
                        })
                        .map_err(|e| format!("listing-{i}: {e:?}"))?;
                }
                Ok(())
            })
        })
        .collect();
    for h in handles {
        h.join().map_err(|_| "a seeding thread panicked")??;
    }
    store.flush().map_err(|e| format!("{e:?}"))?;
    println!("{count} listings in {:.1} s", t.elapsed().as_secs_f64());
    Ok(())
}

/// `/proc/self/io`'s `write_bytes` and `wchar`, or zeros off Linux.
fn self_io() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    (get("write_bytes:"), get("wchar:"))
}

/// Updates `count` of the seeded listings one after another through the
/// site's own store, as saves from the editor do, and prints what was
/// written per save. Run it under `strace -f -y` to see which files take it.
#[cfg(feature = "store-nex")]
fn save_cost(dir: &str, count: usize, listings: usize) -> Result<(), Box<dyn std::error::Error>> {
    use wasp::content::{ContentStore, Stored};
    use wasp::nex::{NexDb, NexStore};
    let store = NexStore::new(NexDb::open_beside_secret(std::path::Path::new(dir))?);
    let (bytes0, chars0) = self_io();
    let t = Instant::now();
    let mut stored = 0usize;
    for n in 0..count {
        let i = (n * 7919) % listings.max(1);
        let (title, summary, body, date) = listing(i);
        let body = format!("{body}\n\nEdited {n}.");
        stored += title.len() + summary.len() + body.len() + date.len();
        store
            .put(&Stored {
                kind: "post".to_owned(),
                slug: format!("listing-{i}"),
                title,
                summary,
                body,
                date,
                meta: wasp::content::Meta::default(),
                fields: Vec::new(),
                publish: wasp::content::Publish::default(),
            })
            .map_err(|e| format!("listing-{i}: {e:?}"))?;
    }
    let took = t.elapsed();
    let (bytes1, chars1) = self_io();
    let n = count.max(1) as f64;
    println!(
        "{count} saves in {:.1} s ({:.1} ms each); text per save {:.0} B; written per save: {:.0} KB to disk, {:.0} KB by calls",
        took.as_secs_f64(),
        took.as_secs_f64() * 1000.0 / n,
        stored as f64 / n,
        (bytes1 - bytes0) as f64 / n / 1024.0,
        (chars1 - chars0) as f64 / n / 1024.0,
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
    match arg(0).as_str() {
        #[cfg(feature = "store-nex")]
        "seed-accounts" => return seed_accounts(&arg(1), &arg(2), arg(3).parse().unwrap_or(4)),
        #[cfg(feature = "store-nex")]
        "seed-listings" => {
            return seed_listings(&arg(1), arg(2).parse()?, arg(3).parse().unwrap_or(4));
        }
        #[cfg(feature = "store-nex")]
        "save-cost" => {
            return save_cost(&arg(1), arg(2).parse()?, arg(3).parse().unwrap_or(50_000));
        }
        "" => {
            return Err(
                "usage: capacity <target> <users,users,..> <step seconds> <accounts file>".into(),
            );
        }
        _ => {}
    }
    let env = |k: &str| std::env::var(k).ok();
    let steps: Vec<usize> = arg(1)
        .split(',')
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    let step_secs: u64 = arg(2).parse()?;
    let accounts = read_accounts(&arg(3))?;
    let probe_per_s: f64 = env("CAP_PROBE_PER_S")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let save_probe_per_s: f64 = env("CAP_SAVE_PROBE_PER_S")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    // The save probe's accounts sit just before the password probe's, so
    // they are kept apart from the visitors whether or not that one runs.
    let probe_accounts = if save_probe_per_s > 0.0 {
        PROBE_THREADS * PROBE_ACCOUNTS + SAVE_PROBE_THREADS
    } else if probe_per_s > 0.0 {
        PROBE_THREADS * PROBE_ACCOUNTS
    } else {
        0
    };
    if accounts.len() < steps.iter().copied().max().unwrap_or(0) + probe_accounts {
        return Err("fewer accounts than visitors (and the probes')".into());
    }
    let warm: u64 = env("CAP_WARM_S").and_then(|s| s.parse().ok()).unwrap_or(30);
    let shared = Arc::new(Shared {
        target: Target::parse(&arg(0)),
        host: env("CAP_HOST").unwrap_or_else(|| "localhost".into()),
        listings: env("CAP_LISTINGS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(50_000),
        think_ms: env("CAP_THINK_MS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1000.0),
        big_path: env("CAP_BIG_PATH").unwrap_or_default(),
        large_path: env("CAP_LARGE_PATH").unwrap_or_default(),
        png: png(200_000),
        reads_only: env("CAP_MIX").is_some_and(|m| m == "reads"),
        skip: env("CAP_SKIP")
            .map(|s| s.split(',').map(|k| k.trim().to_owned()).collect())
            .unwrap_or_default(),
        step: Mutex::new(Step::default()),
        stop: AtomicBool::new(false),
        save_log: match env("CAP_SAVE_LOG").filter(|p| !p.is_empty()) {
            Some(p) => Some(Mutex::new(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)?,
            )),
            None => None,
        },
    });
    if probe_per_s > 0.0 {
        // The probe signs in with the last accounts of the file, which no
        // visitor uses, each thread from an address of its own.
        let every = Duration::from_secs_f64(PROBE_THREADS as f64 / probe_per_s);
        for k in 0..PROBE_THREADS {
            let mine: Vec<(String, String)> = (0..PROBE_ACCOUNTS)
                .map(|m| accounts[accounts.len() - 1 - (k + PROBE_THREADS * m)].clone())
                .collect();
            let v = Visitor {
                n: usize::MAX - k,
                email: String::new(),
                password: String::new(),
                shared: shared.clone(),
                rng: Rng(0x5DEE_CE66_D1CE_4E5B ^ ((k as u64 + 1) * 0xC2B2_AE35)),
                wire: None,
                fields: String::new(),
                session: None,
                made: 0,
                probe: true,
                save_probe: false,
            };
            let offset = every * u32::try_from(k)? / u32::try_from(PROBE_THREADS)?;
            std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || probe(v, k, mine, every, offset))?;
        }
    }
    if save_probe_per_s > 0.0 {
        if shared.listings < SAVE_PROBE_THREADS * SAVE_PROBE_LISTINGS {
            return Err("too few listings for the save probe".into());
        }
        let every = Duration::from_secs_f64(SAVE_PROBE_THREADS as f64 / save_probe_per_s);
        for k in 0..SAVE_PROBE_THREADS {
            let (email, password) =
                accounts[accounts.len() - 1 - PROBE_THREADS * PROBE_ACCOUNTS - k].clone();
            let host = shared.host.clone();
            let v = Visitor {
                n: 1_000_000 + k,
                email,
                password,
                shared: shared.clone(),
                rng: Rng(0x5DEE_CE66_D1CE_4E5B ^ ((k as u64 + 1) * 0x27D4_EB2F)),
                wire: None,
                fields: format!(
                    "Host: {host}\r\nX-Forwarded-For: 10.251.0.{k}\r\nX-Forwarded-Proto: https\r\n"
                ),
                session: None,
                made: 0,
                probe: false,
                save_probe: true,
            };
            let offset = every * u32::try_from(k)? / u32::try_from(SAVE_PROBE_THREADS)?;
            std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || save_probe(v, k, every, offset))?;
        }
    }
    let mut threads = Vec::new();
    for &users in &steps {
        // The new visitors start over the first ten seconds.
        let start = threads.len();
        let spread = Duration::from_secs(10) / u32::try_from((users - start).max(1))?;
        for (n, (email, password)) in accounts.iter().cloned().enumerate().take(users).skip(start) {
            let host = shared.host.clone();
            let v = Visitor {
                n,
                email,
                password,
                shared: shared.clone(),
                rng: Rng(0x5DEE_CE66_D1CE_4E5B ^ ((n as u64 + 1) * 0x9E37_79B9)),
                wire: None,
                fields: format!(
                    "Host: {host}\r\nX-Forwarded-For: 10.{}.{}.1\r\nX-Forwarded-Proto: https\r\n",
                    (n >> 8) & 0xff,
                    n & 0xff
                ),
                session: None,
                made: 0,
                probe: false,
                save_probe: false,
            };
            threads.push(
                std::thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || v.run())?,
            );
            std::thread::sleep(spread);
        }
        std::thread::sleep(Duration::from_secs(warm.saturating_sub(10)));
        *lock(&shared.step) = Step::default();
        let from = now();
        std::thread::sleep(Duration::from_secs(step_secs.saturating_sub(warm)));
        let mut step = std::mem::take(&mut *lock(&shared.step));
        report(users, from, now(), &mut step);
    }
    shared.stop.store(true, Ordering::Relaxed);
    // Visitors waiting on a slow answer are left to the process's end.
    println!("done");
    std::process::exit(0);
}
