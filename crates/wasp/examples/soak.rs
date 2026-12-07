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
    /// Large replies read slowly to the end, and those cut short.
    slow_read: u64,
    slow_failed: u64,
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
    struct Answer {
        status: u16,
        cookies: HashMap<String, String>,
        body: String,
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
    fn csrf(body: &str) -> Option<String> {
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
            let mut s = TcpStream::connect(&self.addr).ok()?;
            s.set_read_timeout(Some(Duration::from_secs(15))).ok()?;
            let mut req = format!(
                "{method} {path} HTTP/1.1\r\n{}User-Agent: soak-member\r\nAccept: text/html\r\nConnection: close\r\n",
                self.front.fields(0xf000 + self.number)
            );
            if !cookies.is_empty() {
                req.push_str(&format!("Cookie: {cookies}\r\n"));
            }
            if method == "POST" {
                req.push_str(&format!(
                    "Origin: https://{}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                    self.front.host,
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
            for l in head.lines().skip(1) {
                if let Some((n, v)) = l.split_once(':')
                    && n.eq_ignore_ascii_case("set-cookie")
                    && let Some((name, value)) = v.trim().split(';').next()?.split_once('=')
                {
                    cookies.insert(name.to_owned(), value.to_owned());
                }
            }
            Some(Answer {
                status,
                cookies,
                body: body.to_owned(),
            })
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
    let started = Instant::now();
    let (mut answered, mut fivexx, mut unexpected, mut failed) = (0u64, 0u64, 0u64, 0u64);
    let (mut sent, mut acked, mut member_errors) = (0u64, 0u64, 0u64);
    let (mut slow_read, mut slow_failed) = (0u64, 0u64);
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
        slow_read += w.slow_read;
        slow_failed += w.slow_failed;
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
        "total: {answered} answered in {} s, 5xx {fivexx}, unexpected {unexpected}, no answer {failed}, worst window p99 {} us, member messages {sent} sent {acked} answered, member errors {member_errors}, slow replies {slow_read} read {slow_failed} cut short",
        started.elapsed().as_secs(),
        total_p99.load(Ordering::Relaxed)
    );
    if unexpected > 0 || failed > 0 || member_errors > 0 || slow_failed > 0 {
        return Err(
            "unexpected statuses, unanswered requests, member errors or slow replies cut short"
                .into(),
        );
    }
    Ok(())
}
