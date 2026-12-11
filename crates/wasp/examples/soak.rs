//! Sustained mixed traffic against a running `wasp`, for a soak run.
//!
//! ```text
//! cargo run --release -p wasp --example soak -- 127.0.0.1:8080 8 250 600
//! ```
//!
//! `connections` keep-alive connections, each sending `rate` requests a
//! second, for `seconds`. The traffic is what a small site sees: the home
//! page, posts and pages (cached for guests), pages with a query (never
//! cached), missing pages, the sign-in form, the health check. Every 30
//! seconds it prints the requests, the statuses, and the latency; at the end
//! the totals. It exits with an error if any request got no answer or a
//! status other than the expected ones. One guest request in 50 is a GET
//! that carries a body, which must be answered like any other.
//!
//! Members too, for a site with nex-db accounts and chat on: with
//! `SOAK_MEMBERS` naming a file of `email password` lines, each account signs
//! in, opens the chat socket, and writes to its partner (the next line) once
//! a second, then signs out and in again every `SOAK_RENEW` seconds (600).
//! Their accounts are made beforehand, with the site stopped:
//!
//! ```text
//! cargo run --release -p wasp --features store-nex --example soak -- seed data/nex members.txt
//! ```
//!
//! Sessions bound to a device, for a site made ready with `wasp db devices`
//! and a driver built with `--features devices`: with `SOAK_BOUND` naming
//! another file of accounts, made the same way, each signs in offering a
//! P-256 key of its own, as the device script does, and proves it at once.
//! From then on it opens the account page every 30 seconds and proves again
//! every four minutes. Each proof replaces the session's token, and the old
//! one is tried right after and must be refused. Every `SOAK_BOUND_RENEW`
//! seconds (1800) it signs out and in again, keeping its device. The first
//! sign-ins spread over five minutes.
//!
//! Behind a front end: `SOAK_HOST` is the Host every request names
//! (`localhost`), and `SOAK_FORWARDED=1` adds `X-Forwarded-For` (64 visitors
//! a connection, each with its own address) and `X-Forwarded-Proto: https`,
//! as a proxy would.
//!
//! Slow readers: with `SOAK_SLOW_PATH` naming a large file (more than the
//! socket buffers hold, but sent in one piece: web-net sends a file up to
//! 1 MiB whole), `SOAK_SLOW_CLIENTS` connections (2) each
//! ask for it, wait two seconds before reading, read it to the end, and ask
//! again on the same connection. A reply cut short or a connection reset
//! counts as a failure: a server must wait for a slow reader, within its
//! limits, not give up while the reply is still queued. `SOAK_SLOW_SOCKET`
//! sends them straight to wasp's Unix socket: a front end on loopback would
//! take the whole reply into its own buffers, and wasp would never wait.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The paths and the statuses each may answer. A visitor without a cookie
/// is sent from the nex-db site's sign-in form back to it with a pre-session
/// cookie (303), and this client keeps no cookies.
const PATHS: &[(&str, &[u16])] = &[
    ("/", &[200]),
    ("/posts/the-passport", &[200]),
    ("/posts/hello-world", &[200]),
    ("/about", &[200]),
    ("/?page=2", &[200]),
    ("/posts/the-passport?ref=feed", &[200]),
    ("/posts/nope", &[404]),
    ("/no/such/page", &[404]),
    ("/sign-in", &[200, 303]),
    ("/health", &[200]),
];

#[derive(Default)]
struct Window {
    latencies: Vec<Duration>,
    /// By class: 1xx to 5xx.
    statuses: [u64; 6],
    unexpected: u64,
    failed: u64,
    members: Members,
    bound: BoundStats,
    /// Large replies read slowly to the end, and those cut short.
    slow_read: u64,
    slow_failed: u64,
    /// The big file read whole, ranges read from its back half, and either
    /// one answered with another status or other bytes.
    big_whole: u64,
    big_ranges: u64,
    big_wrong: u64,
}

/// What the members did in a window.
#[derive(Default)]
struct Members {
    sign_ins: u64,
    sign_outs: u64,
    sockets: u64,
    sent: u64,
    /// `sent` answers to this window's messages, and how long each took.
    acked: u64,
    ack_latencies: Vec<Duration>,
    /// Messages pushed from the partner.
    pushed: u64,
    /// Anything that went wrong: a refused sign-in, a socket that would not
    /// open or closed early, an error frame, a message never answered.
    errors: u64,
    last_error: Option<String>,
}

/// What the sessions bound to a device did in a window.
#[derive(Default)]
struct BoundStats {
    sign_ins: u64,
    sign_outs: u64,
    /// Proofs that held, and of those the ones that replaced the token.
    proofs: u64,
    renewed: u64,
    /// Account pages opened with the current token.
    pages: u64,
    /// Old tokens tried right after a proof replaced them, and refused.
    copies_refused: u64,
    /// A challenge and its proof, end to end.
    proof_latencies: Vec<Duration>,
    errors: u64,
    last_error: Option<String>,
}

/// What every request sends besides its line: the host, and a proxy's
/// fields when `SOAK_FORWARDED` is set.
#[derive(Clone)]
struct Front {
    host: String,
    forwarded: bool,
}

impl Front {
    fn from_env() -> Front {
        Front {
            host: std::env::var("SOAK_HOST").unwrap_or_else(|_| "localhost".into()),
            forwarded: std::env::var("SOAK_FORWARDED").is_ok_and(|v| v == "1"),
        }
    }

    /// The fields, for the visitor numbered `n`. Each visitor has its own
    /// address in its own /24 (`10.x.y.1`): the door budgets each address
    /// and each prefix, and a proxy carries many visitors over one
    /// connection.
    fn fields(&self, n: usize) -> String {
        let mut f = format!("Host: {}\r\n", self.host);
        if self.forwarded {
            f.push_str(&format!(
                "X-Forwarded-For: 10.{}.{}.1\r\nX-Forwarded-Proto: https\r\n",
                (n >> 8) & 0xff,
                n & 0xff
            ));
        }
        f
    }
}

/// The visitors one guest connection carries in turn, so that no address
/// goes past the door's budget of 20 requests a second.
const VISITORS: usize = 64;

/// One guest request in this many carries a body, by turns with
/// Content-Length and chunked: a GET may, and every hop must pass it on or
/// read it away. The body is itself a request (for a missing page), so a hop
/// that took it for one would answer it too, and that stray 404 would be read
/// as the next request's answer: an unexpected status.
const BODY_EVERY: usize = 50;

fn with_body(path: &str, fields: &str, chunked: bool) -> String {
    let inner = format!("GET /soak-smuggled HTTP/1.1\r\n{fields}\r\n");
    let head = format!(
        "GET {path} HTTP/1.1\r\n{fields}User-Agent: soak\r\nAccept: text/html\r\nContent-Type: text/plain\r\n"
    );
    if chunked {
        format!(
            "{head}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{inner}\r\n0\r\n\r\n",
            inner.len()
        )
    } else {
        format!("{head}Content-Length: {}\r\n\r\n{inner}", inner.len())
    }
}

fn read_reply(s: &mut impl Read, buf: &mut Vec<u8>) -> Option<(u16, bool)> {
    buf.clear();
    let mut chunk = [0u8; 16 * 1024];
    // Once the head is in: the status, whether the server closes, and the
    // length of head and body together.
    let mut known: Option<(u16, bool, usize)> = None;
    loop {
        if known.is_none()
            && let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = std::str::from_utf8(&buf[..end]).ok()?;
            let status: u16 = head.get(9..12)?.parse().ok()?;
            let mut len = 0usize;
            let mut close = false;
            for l in head.lines().skip(1) {
                let Some((n, v)) = l.split_once(':') else {
                    continue;
                };
                if n.eq_ignore_ascii_case("content-length") {
                    len = v.trim().parse().ok()?;
                } else if n.eq_ignore_ascii_case("connection") {
                    close = v.trim().eq_ignore_ascii_case("close");
                }
            }
            known = Some((status, close, end + 4 + len));
        }
        if let Some((status, close, total)) = known
            && buf.len() >= total
        {
            return Some((status, close));
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn connect(addr: &str) -> Option<TcpStream> {
    let s = TcpStream::connect(addr).ok()?;
    s.set_nodelay(true).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    Some(s)
}

fn lock(window: &Mutex<Window>) -> std::sync::MutexGuard<'_, Window> {
    window
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn client(
    addr: String,
    rate: u32,
    seed: usize,
    front: Front,
    stop: Arc<AtomicBool>,
    window: Arc<Mutex<Window>>,
) {
    let gap = Duration::from_secs(1) / rate.max(1);
    let visitors: Vec<String> = (0..VISITORS)
        .map(|v| front.fields(seed * VISITORS + v))
        .collect();
    let mut turn = 0usize;
    let mut s = connect(&addr);
    let mut buf = Vec::with_capacity(16 * 1024);
    let mut i = seed;
    let mut next = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let (path, expected) = PATHS[i % PATHS.len()];
        i += 7;
        let fields = &visitors[turn % VISITORS];
        turn += 1;
        let request = match turn % BODY_EVERY {
            0 => with_body(path, fields, false),
            n if n == BODY_EVERY / 2 => with_body(path, fields, true),
            _ => format!(
                "GET {path} HTTP/1.1\r\n{fields}User-Agent: soak\r\nAccept: text/html\r\n\r\n"
            ),
        };
        let t = Instant::now();
        let mut got = None;
        for _ in 0..2 {
            if s.is_none() {
                s = connect(&addr);
            }
            let Some(conn) = s.as_mut() else { break };
            if conn.write_all(request.as_bytes()).is_ok()
                && let Some(r) = read_reply(conn, &mut buf)
            {
                got = Some(r);
                break;
            }
            s = None;
        }
        let took = t.elapsed();
        {
            let mut w = lock(&window);
            match got {
                Some((status, close)) => {
                    w.latencies.push(took);
                    w.statuses[usize::from(status / 100).min(5)] += 1;
                    if !expected.contains(&status) && status != 503 {
                        w.unexpected += 1;
                    }
                    if close {
                        s = None;
                    }
                }
                None => w.failed += 1,
            }
        }
        next += gap;
        let now = Instant::now();
        if next > now {
            std::thread::sleep(next - now);
        } else {
            next = now;
        }
    }
}

/// A connection a slow reader reads from.
trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// A slow reader's connection: straight to wasp's own socket when
/// `SOAK_SLOW_SOCKET` names it (so no front end's buffers soak up the
/// reply while the reader waits), else to `addr`.
fn open_slow(addr: &str) -> Option<Box<dyn Stream>> {
    #[cfg(unix)]
    if let Ok(path) = std::env::var("SOAK_SLOW_SOCKET") {
        let s = std::os::unix::net::UnixStream::connect(path).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
        return Some(Box::new(s));
    }
    connect(addr).map(|s| Box::new(s) as Box<dyn Stream>)
}

/// How long a slow reader waits before it reads a reply.
const SLOW_PAUSE: Duration = Duration::from_secs(2);

/// A slow reader: asks for `path` (a large file), waits [`SLOW_PAUSE`]
/// before reading, reads it to the end, and asks again on the same
/// connection. A reply cut short, a reset, or a status other than 200
/// counts as a failure, and the next request opens a new connection.
fn slow_client(
    addr: String,
    path: String,
    seed: usize,
    front: Front,
    stop: Arc<AtomicBool>,
    window: Arc<Mutex<Window>>,
) {
    // A visitor of its own, after the guests' addresses.
    let fields = front.fields(60_000 + seed);
    let request =
        format!("GET {path} HTTP/1.1\r\n{fields}User-Agent: soak-slow\r\nAccept: */*\r\n\r\n");
    let mut s: Option<Box<dyn Stream>> = None;
    let mut buf = Vec::with_capacity(4 << 20);
    while !stop.load(Ordering::Relaxed) {
        if s.is_none() {
            s = open_slow(&addr);
        }
        let got = s.as_mut().and_then(|conn| {
            conn.write_all(request.as_bytes()).ok()?;
            std::thread::sleep(SLOW_PAUSE);
            read_reply(conn, &mut buf)
        });
        let mut w = lock(&window);
        match got {
            Some((200, close)) if buf.len() > 128 << 10 => {
                w.slow_read += 1;
                if close {
                    s = None;
                }
            }
            _ => {
                w.slow_failed += 1;
                s = None;
            }
        }
    }
}

/// The bytes of a reply in `buf` (head and body, as [`read_reply`] leaves
/// it): the body.
fn reply_body(buf: &[u8]) -> &[u8] {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(&[][..], |end| &buf[end + 4..])
}

/// A big file reader: asks for `path` (a file of several MiB, sent in
/// parts, whose later parts web-net may read on its reader threads), checks
/// every byte against `file` (the same file, read from disk), then asks for
/// two ranges in its back half and checks those, and pauses a second. A
/// status other than 200 (206 for a range), a reply cut short, or any byte
/// out of place counts as wrong and fails the run.
fn big_client(
    addr: String,
    path: String,
    file: Arc<Vec<u8>>,
    seed: usize,
    front: Front,
    stop: Arc<AtomicBool>,
    window: Arc<Mutex<Window>>,
) {
    let fields = front.fields(61_000 + seed);
    let mut s: Option<TcpStream> = None;
    let mut buf = Vec::with_capacity(file.len() + 4096);
    // A small generator of its own for the ranges' places (xorshift).
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15 ^ (seed as u64 + 1);
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let half = file.len() / 2;
    while !stop.load(Ordering::Relaxed) {
        if s.is_none() {
            s = connect(&addr);
        }
        let mut asks: Vec<(String, u16, std::ops::Range<usize>)> =
            vec![(String::new(), 200, 0..file.len())];
        for _ in 0..2 {
            let len = (half / 2).max(1);
            let start = half + (next() as usize) % (file.len() - half - len + 1);
            let end = start + len;
            asks.push((
                format!("Range: bytes={start}-{}\r\n", end - 1),
                206,
                start..end,
            ));
        }
        for (range, want, bytes) in asks {
            let request = format!(
                "GET {path} HTTP/1.1\r\n{fields}User-Agent: soak-big\r\nAccept: */*\r\n{range}\r\n"
            );
            let got = s.as_mut().and_then(|conn| {
                conn.write_all(request.as_bytes()).ok()?;
                read_reply(conn, &mut buf)
            });
            let right = matches!(got, Some((status, _)) if status == want)
                && reply_body(&buf) == &file[bytes];
            let mut w = lock(&window);
            if !right {
                w.big_wrong += 1;
                s = None;
                break;
            }
            if want == 200 {
                w.big_whole += 1;
            } else {
                w.big_ranges += 1;
            }
            if matches!(got, Some((_, true))) {
                s = None;
                break;
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The members: sign-in, the chat socket, sign-out.
mod members {
    use super::{Front, Window, lock};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use ws_net::{CloseCode, Connection, Event};

    /// One answer to a request on its own connection.
    pub(super) struct Answer {
        pub(super) status: u16,
        pub(super) cookies: HashMap<String, String>,
        /// Every header field, the name in lower case (read by the bound
        /// sessions).
        #[cfg_attr(not(feature = "devices"), allow(dead_code))]
        pub(super) headers: Vec<(String, String)>,
        pub(super) body: String,
    }

    impl Answer {
        /// The first header field `name` (lower case).
        #[cfg_attr(not(feature = "devices"), allow(dead_code))]
        pub(super) fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }
    }

    /// `method path` on a connection of its own, with the fields `fields`
    /// (the host's and a proxy's), the cookies, any `extra` fields (each
    /// ending in CRLF), and a form body for a POST.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send(
        addr: &str,
        fields: &str,
        host: &str,
        method: &str,
        path: &str,
        cookies: &str,
        extra: &str,
        body: &str,
    ) -> Option<Answer> {
        let mut s = TcpStream::connect(addr).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(15))).ok()?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\n{fields}User-Agent: soak-member\r\nAccept: text/html\r\nConnection: close\r\n{extra}"
        );
        if !cookies.is_empty() {
            req.push_str(&format!("Cookie: {cookies}\r\n"));
        }
        if method == "POST" {
            req.push_str(&format!(
                "Origin: https://{host}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).ok()?;
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text.split_once("\r\n\r\n")?;
        let status = head.get(9..12)?.parse().ok()?;
        let mut cookies = HashMap::new();
        let mut headers = Vec::new();
        for l in head.lines().skip(1) {
            let Some((n, v)) = l.split_once(':') else {
                continue;
            };
            let (n, v) = (n.trim().to_ascii_lowercase(), v.trim());
            if n == "set-cookie"
                && let Some((name, value)) = v.split(';').next().and_then(|c| c.split_once('='))
            {
                cookies.insert(name.to_owned(), value.to_owned());
            }
            headers.push((n, v.to_owned()));
        }
        Some(Answer {
            status,
            cookies,
            headers,
            body: body.to_owned(),
        })
    }

    pub(super) fn encode(s: &str) -> String {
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
    pub(super) fn csrf(body: &str) -> Option<String> {
        let at = body.find("name=\"csrf_token\" value=\"")? + 25;
        let rest = &body[at..];
        Some(rest[..rest.find('"')?].to_owned())
    }

    /// The string value of `"name":"..."` in a JSON frame.
    pub(super) fn field<'a>(frame: &'a str, name: &str) -> Option<&'a str> {
        let key = format!("\"{name}\":\"");
        let at = frame.find(&key)? + key.len();
        let rest = &frame[at..];
        Some(&rest[..rest.find('"')?])
    }

    fn op(frame: &str) -> &str {
        field(frame, "op").unwrap_or("")
    }

    pub(super) struct Member {
        pub(super) addr: String,
        pub(super) front: Front,
        pub(super) number: usize,
        pub(super) email: String,
        pub(super) password: String,
        pub(super) chat_path: String,
        pub(super) renew: Duration,
        /// Every member's account id once its socket said it.
        pub(super) ids: Arc<Mutex<Vec<Option<String>>>>,
        pub(super) partner: usize,
        pub(super) stop: Arc<AtomicBool>,
        pub(super) window: Arc<Mutex<Window>>,
    }

    impl Member {
        fn request(&self, method: &str, path: &str, cookies: &str, body: &str) -> Option<Answer> {
            send(
                &self.addr,
                &self.front.fields(0xf000 + self.number),
                &self.front.host,
                method,
                path,
                cookies,
                "",
                body,
            )
        }

        fn error(&self, what: String) {
            let mut w = lock(&self.window);
            w.members.errors += 1;
            w.members.last_error = Some(format!("{}: {what}", self.email));
        }

        /// Signs in: the session cookie, as a `Cookie` field value.
        fn sign_in(&self) -> Result<String, String> {
            let first = self
                .request("GET", "/sign-in", "", "")
                .ok_or("no answer to GET /sign-in")?;
            let pre = first
                .cookies
                .get("__Host-nexpre")
                .ok_or(format!("no pre-session cookie ({})", first.status))?;
            let pre = format!("__Host-nexpre={pre}");
            let page = self
                .request("GET", "/sign-in", &pre, "")
                .ok_or("no answer to the sign-in form")?;
            let token = csrf(&page.body).ok_or(format!("no form token ({})", page.status))?;
            let done = self
                .request(
                    "POST",
                    "/sign-in",
                    &pre,
                    &format!(
                        "email={}&password={}&csrf_token={}",
                        encode(&self.email),
                        encode(&self.password),
                        encode(&token)
                    ),
                )
                .ok_or("no answer to the sign-in")?;
            match done.cookies.get("__Host-nex") {
                Some(session) if done.status == 303 => Ok(format!("__Host-nex={session}")),
                _ => Err(format!("sign-in answered {}", done.status)),
            }
        }

        fn sign_out(&self, session: &str) -> Result<(), String> {
            let page = self
                .request("GET", "/account", session, "")
                .ok_or("no answer to GET /account")?;
            let token = csrf(&page.body).ok_or(format!("no account form ({})", page.status))?;
            let done = self
                .request(
                    "POST",
                    "/sign-out",
                    session,
                    &format!("csrf_token={}", encode(&token)),
                )
                .ok_or("no answer to the sign-out")?;
            if done.status == 303 {
                Ok(())
            } else {
                Err(format!("sign-out answered {}", done.status))
            }
        }

        /// One session: sign in, chat until it is time to renew, sign out.
        fn session(&self) -> Result<(), String> {
            let session = self.sign_in()?;
            lock(&self.window).members.sign_ins += 1;
            let mut ws = Socket::open(self, &session)?;
            lock(&self.window).members.sockets += 1;
            let hello = ws.next_op("conversations", Duration::from_secs(10))?;
            let me = field(&hello, "me").ok_or("no `me` on connect")?.to_owned();
            self.ids.lock().map_err(|_| "ids")?[self.number] = Some(me);
            // The partner's id, once its socket has said it.
            let until = Instant::now() + Duration::from_secs(60);
            let partner = loop {
                if let Some(id) = self.ids.lock().map_err(|_| "ids")?[self.partner].clone() {
                    break id;
                }
                if Instant::now() > until || self.stop.load(Ordering::Relaxed) {
                    return Err("the partner never connected".into());
                }
                ws.idle(Duration::from_millis(200))?;
            };
            ws.send(&format!(r#"{{"op":"open","with":"{partner}"}}"#))?;
            let opened = ws.next_op("conversation", Duration::from_secs(10))?;
            let conversation = field(&opened, "id").ok_or("no conversation id")?.to_owned();
            let started = Instant::now();
            let mut n = 0u64;
            while started.elapsed() < self.renew && !self.stop.load(Ordering::Relaxed) {
                n += 1;
                let nonce = format!("s{}-{n}", self.number);
                let t = Instant::now();
                ws.send(&format!(
                    r#"{{"op":"send","conversation":"{conversation}","nonce":"{nonce}","body":[{{"text":"soak message {n}"}}]}}"#
                ))?;
                lock(&self.window).members.sent += 1;
                // Its answer, and the partner's messages meanwhile.
                let until = t + Duration::from_secs(10);
                let mut acked = false;
                while !acked {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(format!("no answer to message {n}"));
                    }
                    let frame = ws.next(left)?;
                    match op(&frame) {
                        "sent" if field(&frame, "nonce") == Some(nonce.as_str()) => {
                            let mut w = lock(&self.window);
                            w.members.acked += 1;
                            w.members.ack_latencies.push(t.elapsed());
                            acked = true;
                        }
                        "message" => lock(&self.window).members.pushed += 1,
                        "error" => return Err(format!("error frame: {frame}")),
                        _ => {}
                    }
                }
                // Once a second, reading what comes meanwhile.
                let rest = Duration::from_secs(1).saturating_sub(t.elapsed());
                let until = Instant::now() + rest;
                while Instant::now() < until {
                    match ws.next(until.saturating_duration_since(Instant::now())) {
                        Ok(frame) if op(&frame) == "message" => {
                            lock(&self.window).members.pushed += 1;
                        }
                        Ok(frame) if op(&frame) == "error" => {
                            return Err(format!("error frame: {frame}"));
                        }
                        Ok(_) => {}
                        Err(e) if e == TIMEOUT => break,
                        Err(e) => return Err(e),
                    }
                }
            }
            ws.close();
            self.sign_out(&session)?;
            lock(&self.window).members.sign_outs += 1;
            Ok(())
        }

        pub(super) fn run(self) {
            while !self.stop.load(Ordering::Relaxed) {
                if let Err(e) = self.session() {
                    self.error(e);
                    // A refusal is not retried at once.
                    std::thread::sleep(Duration::from_secs(5));
                }
                if let Ok(mut ids) = self.ids.lock() {
                    ids[self.number] = None;
                }
            }
        }
    }

    const TIMEOUT: &str = "timed out";

    /// The chat socket.
    struct Socket {
        s: TcpStream,
        c: Connection,
    }

    impl Socket {
        fn open(m: &Member, session: &str) -> Result<Socket, String> {
            let mut s = TcpStream::connect(&m.addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_millis(100)))
                .map_err(|e| e.to_string())?;
            s.write_all(
                format!(
                    "GET {} HTTP/1.1\r\n{}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: https://{}\r\nCookie: {session}\r\n\r\n",
                    m.chat_path,
                    m.front.fields(0xf000 + m.number),
                    m.front.host
                )
                .as_bytes(),
            )
            .map_err(|e| e.to_string())?;
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            let until = Instant::now() + Duration::from_secs(10);
            while !head.ends_with(b"\r\n\r\n") && Instant::now() < until {
                match s.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    Ok(_) => break,
                    Err(_) => {}
                }
            }
            let status = String::from_utf8_lossy(&head)
                .get(9..12)
                .and_then(|t| t.parse::<u16>().ok())
                .unwrap_or(0);
            if status == 101 {
                Ok(Socket {
                    s,
                    c: Connection::client(),
                })
            } else {
                Err(format!("the chat socket answered {status}"))
            }
        }

        fn flush(&mut self) -> Result<(), String> {
            loop {
                let out = self.c.output();
                if out.is_empty() {
                    return Ok(());
                }
                let n = self.s.write(out).map_err(|e| e.to_string())?;
                self.c.advance_output(n);
            }
        }

        fn send(&mut self, frame: &str) -> Result<(), String> {
            self.c.send_text(frame).map_err(|e| e.to_string())?;
            self.flush()
        }

        /// The next text frame within `wait`; `TIMEOUT` when none came.
        fn next(&mut self, wait: Duration) -> Result<String, String> {
            let until = Instant::now() + wait;
            loop {
                let text = match self.c.poll().map_err(|e| e.to_string())? {
                    Event::Text(t) => Some(t.to_owned()),
                    Event::Close(c) => return Err(format!("the server closed the socket: {c:?}")),
                    Event::Closed => return Err("the socket is closed".into()),
                    _ => None,
                };
                self.flush()?;
                if let Some(t) = text {
                    return Ok(t);
                }
                if Instant::now() >= until {
                    return Err(TIMEOUT.into());
                }
                match self.s.read(self.c.read_buf()) {
                    Ok(0) => return Err("the server closed the connection".into()),
                    Ok(n) => self.c.commit(n),
                    Err(_) => {}
                }
            }
        }

        /// The next frame with this `op`, skipping others.
        fn next_op(&mut self, want: &str, wait: Duration) -> Result<String, String> {
            let until = Instant::now() + wait;
            loop {
                let f = self.next(until.saturating_duration_since(Instant::now()))?;
                match op(&f) {
                    o if o == want => return Ok(f),
                    "error" => return Err(format!("error frame waiting for {want}: {f}")),
                    _ => {}
                }
            }
        }

        /// Reads and drops what comes for `wait`.
        fn idle(&mut self, wait: Duration) -> Result<(), String> {
            match self.next(wait) {
                Ok(_) => Ok(()),
                Err(e) if e == TIMEOUT => Ok(()),
                Err(e) => Err(e),
            }
        }

        fn close(mut self) {
            let _ = self.c.close(CloseCode::NORMAL, "renew");
            let _ = self.flush();
        }
    }
}

/// Sessions bound to a device: what the device script does in a browser.
#[cfg(feature = "devices")]
mod bound {
    use super::members::{Answer, csrf, encode, send};
    use super::{Front, Window, lock};
    use crypt_io::sign::EcdsaP256SigningKey;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const SESSION: &str = "__Host-nex";
    const BOUND: &str = "__Host-nexbound";
    const PROVE: &str = "__Host-nexprove";
    /// The script's own header: the device routes refuse a request without it.
    const FROM_SCRIPT: &str = "X-Wasp-Device: 1\r\n";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(t: &str) -> Option<Vec<u8>> {
        if !t.len().is_multiple_of(2) {
            return None;
        }
        (0..t.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok())
            .collect()
    }

    pub(super) struct Bound {
        pub(super) addr: String,
        pub(super) front: Front,
        pub(super) number: usize,
        pub(super) email: String,
        pub(super) password: String,
        /// How long after the start this one signs in first, so the sign-ins
        /// spread out.
        pub(super) first_after: Duration,
        /// How long a session lasts before it signs out and in again.
        pub(super) renew: Duration,
        /// How often it proves (the script's four minutes).
        pub(super) prove_every: Duration,
        /// How often it opens the account page.
        pub(super) page_every: Duration,
        pub(super) stop: Arc<AtomicBool>,
        pub(super) window: Arc<Mutex<Window>>,
    }

    /// The browser: its key, and the device id the server gave it.
    struct Device {
        key: EcdsaP256SigningKey,
        id: Option<String>,
    }

    impl Bound {
        fn request(
            &self,
            method: &str,
            path: &str,
            cookies: &str,
            extra: &str,
            body: &str,
        ) -> Option<Answer> {
            send(
                &self.addr,
                &self.front.fields(0xc000 + self.number),
                &self.front.host,
                method,
                path,
                cookies,
                extra,
                body,
            )
        }

        fn error(&self, what: String) {
            let mut w = lock(&self.window);
            w.bound.errors += 1;
            w.bound.last_error = Some(format!("{}: {what}", self.email));
        }

        /// Sleeps `d`, a second at a time; false once the run is stopping.
        fn wait(&self, d: Duration) -> bool {
            let until = Instant::now() + d;
            while Instant::now() < until {
                if self.stop.load(Ordering::Relaxed) {
                    return false;
                }
                std::thread::sleep(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(1)),
                );
            }
            !self.stop.load(Ordering::Relaxed)
        }

        /// Signs in offering the device's key: the session cookie, bound.
        fn sign_in(&self, device: &mut Device) -> Result<String, String> {
            let first = self
                .request("GET", "/sign-in", "", "", "")
                .ok_or("no answer to GET /sign-in")?;
            let pre = first
                .cookies
                .get("__Host-nexpre")
                .ok_or(format!("no pre-session cookie ({})", first.status))?;
            let pre = format!("__Host-nexpre={pre}");
            let page = self
                .request("GET", "/sign-in", &pre, "", "")
                .ok_or("no answer to the sign-in form")?;
            if !page.body.contains("_device.js") {
                return Err("the sign-in page loads no device script".into());
            }
            let token = csrf(&page.body).ok_or(format!("no form token ({})", page.status))?;
            let offer = format!(
                "__Host-nexdevice={}{}",
                hex(&device.key.public_key_sec1()),
                device
                    .id
                    .as_deref()
                    .map(|i| format!(".{i}"))
                    .unwrap_or_default()
            );
            let done = self
                .request(
                    "POST",
                    "/sign-in",
                    &format!("{pre}; {offer}"),
                    "",
                    &format!(
                        "email={}&password={}&csrf_token={}",
                        encode(&self.email),
                        encode(&self.password),
                        encode(&token)
                    ),
                )
                .ok_or("no answer to the sign-in")?;
            let session = match done.cookies.get(SESSION) {
                Some(s) if done.status == 303 => format!("{SESSION}={s}"),
                _ => return Err(format!("sign-in answered {}", done.status)),
            };
            if !done
                .header("location")
                .is_some_and(|l| l.contains("/_device"))
            {
                return Err(format!(
                    "a bound sign-in went to {:?}",
                    done.header("location")
                ));
            }
            let id = done
                .cookies
                .get(BOUND)
                .filter(|v| !v.is_empty())
                .ok_or("the sign-in bound nothing")?;
            if device.id.as_deref().is_some_and(|known| known != id) {
                return Err("signing in again from the same browser made a new device".into());
            }
            device.id = Some(id.clone());
            Ok(session)
        }

        /// The script's proof: a challenge, signed. The session's cookie
        /// after it, a new one when the proof replaced the token.
        fn prove(&self, device: &Device, session: &str) -> Result<String, String> {
            let t = Instant::now();
            let challenge = self
                .request("GET", "/_device/challenge", session, FROM_SCRIPT, "")
                .ok_or("no answer to the challenge")?;
            if challenge.status != 200 {
                return Err(format!("the challenge answered {}", challenge.status));
            }
            let text = challenge.body.trim();
            let bytes = unhex(text).ok_or("the challenge is not hex")?;
            let signature = hex(&device.key.sign_sha256_fixed(&bytes));
            let proof = self
                .request(
                    "POST",
                    "/_device/prove",
                    session,
                    FROM_SCRIPT,
                    &format!("challenge={text}&signature={signature}"),
                )
                .ok_or("no answer to the proof")?;
            if proof.status != 204 {
                return Err(format!("the proof answered {}", proof.status));
            }
            let took = t.elapsed();
            let renewed = proof.header("x-wasp-session") == Some("renewed");
            let next = match proof.cookies.get(SESSION) {
                Some(new) if renewed => format!("{SESSION}={new}"),
                None if !renewed => session.to_owned(),
                _ => {
                    return Err(
                        "a renewed proof without a new session cookie, or the other way round"
                            .into(),
                    );
                }
            };
            let mut w = lock(&self.window);
            w.bound.proofs += 1;
            w.bound.proof_latencies.push(took);
            if renewed {
                w.bound.renewed += 1;
            }
            Ok(next)
        }

        /// The account page with `session`: its status, and whether it
        /// asked for a proof.
        fn account(&self, session: &str) -> Result<(u16, bool), String> {
            let a = self
                .request("GET", "/account", session, "", "")
                .ok_or("no answer to GET /account")?;
            Ok((a.status, a.cookies.get(PROVE).is_some_and(|v| v == "1")))
        }

        fn sign_out(&self, session: &str) -> Result<(), String> {
            let page = self
                .request("GET", "/account", session, "", "")
                .ok_or("no answer to GET /account")?;
            let token = csrf(&page.body).ok_or(format!("no account form ({})", page.status))?;
            let done = self
                .request(
                    "POST",
                    "/sign-out",
                    session,
                    "",
                    &format!("csrf_token={}", encode(&token)),
                )
                .ok_or("no answer to the sign-out")?;
            if done.status == 303 {
                Ok(())
            } else {
                Err(format!("sign-out answered {}", done.status))
            }
        }

        /// One session: a bound sign-in and its first proof, the account
        /// page now and then, a proof every few minutes (each one replacing
        /// the token, the old one refused at once), then a sign-out.
        fn session(&self, device: &mut Device) -> Result<(), String> {
            let mut session = self.sign_in(device)?;
            lock(&self.window).bound.sign_ins += 1;
            // Before the proof the session is a guest's, told to prove.
            let (status, asked) = self.account(&session)?;
            if status == 200 || !asked {
                return Err(format!(
                    "before its first proof a bound session got {status}, asked to prove: {asked}"
                ));
            }
            session = self.prove(device, &session)?;
            let started = Instant::now();
            let mut proved = Instant::now();
            while started.elapsed() < self.renew {
                if !self.wait(self.page_every) {
                    break;
                }
                if proved.elapsed() >= self.prove_every {
                    let old = session.clone();
                    session = self.prove(device, &session)?;
                    proved = Instant::now();
                    if session != old {
                        // A copy of the old cookie is refused from now on.
                        let (status, asked) = self.account(&old)?;
                        if status == 200 || !asked {
                            return Err(format!(
                                "the replaced token still got {status}, asked to prove: {asked}"
                            ));
                        }
                        lock(&self.window).bound.copies_refused += 1;
                    }
                }
                match self.account(&session)? {
                    (200, _) => lock(&self.window).bound.pages += 1,
                    // After a restart a proof is due again: as the script does.
                    (_, true) => {
                        session = self.prove(device, &session)?;
                        proved = Instant::now();
                    }
                    (status, false) => return Err(format!("the account page answered {status}")),
                }
            }
            self.sign_out(&session)?;
            lock(&self.window).bound.sign_outs += 1;
            Ok(())
        }

        pub(super) fn run(self) {
            if !self.wait(self.first_after) {
                return;
            }
            let mut device = match EcdsaP256SigningKey::generate() {
                Ok(key) => Device { key, id: None },
                Err(e) => return self.error(format!("no key: {e}")),
            };
            while !self.stop.load(Ordering::Relaxed) {
                if let Err(e) = self.session(&mut device) {
                    self.error(e);
                    // A refusal is not retried at once.
                    let _ = self.wait(Duration::from_secs(5));
                }
            }
        }
    }
}

/// `seed <nex folder> <members file>`: the members' accounts, made in the
/// database while the site is stopped.
#[cfg(feature = "store-nex")]
fn seed(dir: &str, file: &str) -> Result<(), Box<dyn std::error::Error>> {
    let auth = wasp::nex::NexAuth::new(wasp::nex::NexDb::open_beside_secret(
        std::path::Path::new(dir),
    )?);
    for (email, password) in read_members(file)? {
        auth.ensure_account(&email, &password, &[wasp::nex::MEMBER_ROLE])?;
        println!("member {email}");
    }
    Ok(())
}

/// `email password` per line.
fn read_members(file: &str) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(file)?;
    let members: Vec<(String, String)> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            l.trim()
                .split_once(' ')
                .map(|(e, p)| (e.to_owned(), p.to_owned()))
                .ok_or_else(|| format!("{file}: a line is `email password`"))
        })
        .collect::<Result<_, _>>()?;
    if !members.len().is_multiple_of(2) {
        return Err(format!("{file}: members come in pairs").into());
    }
    Ok(members)
}

fn report(label: &str, w: &mut Window) {
    w.latencies.sort();
    let q = |v: &[Duration], f: f64| {
        v.get(((v.len() as f64 * f) as usize).min(v.len().saturating_sub(1)))
            .map_or(0.0, |d| d.as_nanos() as f64 / 1000.0)
    };
    println!(
        "{label}: {} answered, 2xx {} 3xx {} 4xx {} 5xx {}, unexpected {}, no answer {}, p50 {:.0} us p99 {:.0} us max {:.0} us",
        w.latencies.len(),
        w.statuses[2],
        w.statuses[3],
        w.statuses[4],
        w.statuses[5],
        w.unexpected,
        w.failed,
        q(&w.latencies, 0.50),
        q(&w.latencies, 0.99),
        q(&w.latencies, 1.0)
    );
    if w.slow_read > 0 || w.slow_failed > 0 {
        println!(
            "{label}: slow readers: {} large replies read, {} cut short",
            w.slow_read, w.slow_failed
        );
    }
    if w.big_whole > 0 || w.big_ranges > 0 || w.big_wrong > 0 {
        println!(
            "{label}: big file: {} read whole, {} ranges, {} wrong",
            w.big_whole, w.big_ranges, w.big_wrong
        );
    }
    let m = &mut w.members;
    if m.sent > 0 || m.errors > 0 || m.sign_ins > 0 {
        m.ack_latencies.sort();
        println!(
            "{label}: members: sign-ins {} sign-outs {} sockets {}, messages sent {} answered {} pushed {}, answer p50 {:.0} us p99 {:.0} us, errors {}{}",
            m.sign_ins,
            m.sign_outs,
            m.sockets,
            m.sent,
            m.acked,
            m.pushed,
            q(&m.ack_latencies, 0.50),
            q(&m.ack_latencies, 0.99),
            m.errors,
            m.last_error
                .as_deref()
                .map(|e| format!(" (last: {e})"))
                .unwrap_or_default()
        );
    }
    let b = &mut w.bound;
    if b.sign_ins > 0 || b.proofs > 0 || b.errors > 0 {
        b.proof_latencies.sort();
        println!(
            "{label}: bound: sign-ins {} sign-outs {}, proofs {} renewed {}, old tokens refused {}, pages {}, proof p50 {:.0} us p99 {:.0} us, errors {}{}",
            b.sign_ins,
            b.sign_outs,
            b.proofs,
            b.renewed,
            b.copies_refused,
            b.pages,
            q(&b.proof_latencies, 0.50),
            q(&b.proof_latencies, 0.99),
            b.errors,
            b.last_error
                .as_deref()
                .map(|e| format!(" (last: {e})"))
                .unwrap_or_default()
        );
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:8080".into());
    if addr == "seed" {
        let (Some(dir), Some(file)) = (args.next(), args.next()) else {
            return Err("usage: soak seed <nex folder> <members file>".into());
        };
        #[cfg(feature = "store-nex")]
        return seed(&dir, &file);
        #[cfg(not(feature = "store-nex"))]
        return Err(format!("seeding {dir} from {file} needs --features store-nex").into());
    }
    let connections: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(8);
    let rate: u32 = args.next().and_then(|a| a.parse().ok()).unwrap_or(250);
    let seconds: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(600);
    let front = Front::from_env();
    let stop = Arc::new(AtomicBool::new(false));
    let window = Arc::new(Mutex::new(Window::default()));
    let mut threads: Vec<_> = (0..connections)
        .map(|c| {
            let (addr, front, stop, window) =
                (addr.clone(), front.clone(), stop.clone(), window.clone());
            std::thread::spawn(move || client(addr, rate, c, front, stop, window))
        })
        .collect();
    if let Ok(path) = std::env::var("SOAK_SLOW_PATH") {
        let n: usize = std::env::var("SOAK_SLOW_CLIENTS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2);
        for c in 0..n {
            let (addr, path, front, stop, window) = (
                addr.clone(),
                path.clone(),
                front.clone(),
                stop.clone(),
                window.clone(),
            );
            threads.push(std::thread::spawn(move || {
                slow_client(addr, path, c, front, stop, window);
            }));
        }
    }
    if let (Ok(path), Ok(on_disk)) = (
        std::env::var("SOAK_BIG_PATH"),
        std::env::var("SOAK_BIG_FILE"),
    ) {
        let file = Arc::new(std::fs::read(&on_disk).map_err(|e| format!("{on_disk}: {e}"))?);
        if file.len() < 4 << 20 {
            return Err(format!("{on_disk} is under 4 MiB").into());
        }
        let n: usize = std::env::var("SOAK_BIG_CLIENTS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2);
        for c in 0..n {
            let (addr, path, file, front, stop, window) = (
                addr.clone(),
                path.clone(),
                file.clone(),
                front.clone(),
                stop.clone(),
                window.clone(),
            );
            threads.push(std::thread::spawn(move || {
                big_client(addr, path, file, c, front, stop, window);
            }));
        }
    }
    if let Ok(file) = std::env::var("SOAK_MEMBERS") {
        let list = read_members(&file)?;
        let renew = Duration::from_secs(
            std::env::var("SOAK_RENEW")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(600),
        );
        let chat_path = std::env::var("SOAK_CHAT_PATH").unwrap_or_else(|_| "/ws/chat".into());
        let ids = Arc::new(Mutex::new(vec![None; list.len()]));
        for (number, (email, password)) in list.into_iter().enumerate() {
            let m = members::Member {
                addr: addr.clone(),
                front: front.clone(),
                number,
                email,
                password,
                chat_path: chat_path.clone(),
                renew,
                ids: ids.clone(),
                partner: number ^ 1,
                stop: stop.clone(),
                window: window.clone(),
            };
            threads.push(std::thread::spawn(move || m.run()));
        }
    }
    if let Ok(file) = std::env::var("SOAK_BOUND") {
        #[cfg(not(feature = "devices"))]
        return Err(format!("sessions bound to devices ({file}) need --features devices").into());
        #[cfg(feature = "devices")]
        {
            let list = read_members(&file)?;
            let renew = Duration::from_secs(
                std::env::var("SOAK_BOUND_RENEW")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1800),
            );
            // The first sign-ins spread over five minutes.
            let spread = Duration::from_secs(300) / u32::try_from(list.len().max(1))?;
            for (number, (email, password)) in list.into_iter().enumerate() {
                let b = bound::Bound {
                    addr: addr.clone(),
                    front: front.clone(),
                    number,
                    email,
                    password,
                    first_after: spread * u32::try_from(number)?,
                    renew,
                    prove_every: Duration::from_secs(240),
                    page_every: Duration::from_secs(30),
                    stop: stop.clone(),
                    window: window.clone(),
                };
                threads.push(std::thread::spawn(move || b.run()));
            }
        }
    }
    let started = Instant::now();
    let (mut answered, mut fivexx, mut unexpected, mut failed) = (0u64, 0u64, 0u64, 0u64);
    let (mut sent, mut acked, mut member_errors) = (0u64, 0u64, 0u64);
    let (mut bound_proofs, mut bound_renewed, mut bound_refused, mut bound_errors) =
        (0u64, 0u64, 0u64, 0u64);
    let (mut slow_read, mut slow_failed) = (0u64, 0u64);
    let (mut big_whole, mut big_ranges, mut big_wrong) = (0u64, 0u64, 0u64);
    let total_p99 = AtomicU64::new(0);
    while started.elapsed() < Duration::from_secs(seconds) {
        std::thread::sleep(
            Duration::from_secs(30)
                .min(Duration::from_secs(seconds).saturating_sub(started.elapsed())),
        );
        let mut w = std::mem::take(&mut *lock(&window));
        report(&format!("{:>4} s", started.elapsed().as_secs()), &mut w);
        answered += w.latencies.len() as u64;
        fivexx += w.statuses[5];
        unexpected += w.unexpected;
        failed += w.failed;
        sent += w.members.sent;
        acked += w.members.acked;
        member_errors += w.members.errors;
        bound_proofs += w.bound.proofs;
        bound_renewed += w.bound.renewed;
        bound_refused += w.bound.copies_refused;
        bound_errors += w.bound.errors;
        slow_read += w.slow_read;
        slow_failed += w.slow_failed;
        big_whole += w.big_whole;
        big_ranges += w.big_ranges;
        big_wrong += w.big_wrong;
        let p99 = w
            .latencies
            .get((w.latencies.len() * 99 / 100).min(w.latencies.len().saturating_sub(1)))
            .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
        total_p99.fetch_max(p99, Ordering::Relaxed);
    }
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    println!(
        "total: {answered} answered in {} s, 5xx {fivexx}, unexpected {unexpected}, no answer {failed}, worst window p99 {} us, member messages {sent} sent {acked} answered, member errors {member_errors}, slow replies {slow_read} read {slow_failed} cut short, bound proofs {bound_proofs} renewed {bound_renewed} old tokens refused {bound_refused} errors {bound_errors}",
        started.elapsed().as_secs(),
        total_p99.load(Ordering::Relaxed)
    );
    if big_whole > 0 || big_ranges > 0 || big_wrong > 0 {
        println!("big file: {big_whole} read whole, {big_ranges} ranges, {big_wrong} wrong");
    }
    if big_wrong > 0 {
        return Err(
            "a big file or a range of it came back with another status or other bytes".into(),
        );
    }
    if unexpected > 0 || failed > 0 || member_errors > 0 || slow_failed > 0 || bound_errors > 0 {
        return Err(
            "unexpected statuses, unanswered requests, member or bound-session errors, or slow replies cut short"
                .into(),
        );
    }
    Ok(())
}
