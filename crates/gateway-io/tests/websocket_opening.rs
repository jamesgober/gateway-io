//! What a WebSocket meets as it opens (G-190): its caller is checked once
//! more, its account's place is given back whenever it ends, and an open
//! costs two checks while a message costs none. Helpers as in
//! `websocket.rs`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gateway_io::ws::{WebSocketConn, WebSocketService, WsMessage};
use gateway_io::{
    Answered, Caller, Door, Revoker, Settings, Upgrade, WebService, WebServices, WsAccept,
    WsSettings,
};
use serve_net::{Envelope, HttpHead, HttpReply, HttpRequest, Outcome};
use wasp_core::suite::kernel::UrgentLine;
use wasp_core::{
    Access, AuthOut, Authentication, Authenticator, Core, Decision, Identity, PermSet, Profile,
    RequestView, Rule, SessionId, UserId,
};
use ws_net::blocking::WebSocket;
use ws_net::{CloseCode, Connection, Message};

/// What one check of ann's head finds.
#[derive(Clone, Copy, PartialEq)]
enum Find {
    Ann(u64),
    /// Ann with permission 1, in another session.
    Renewed,
    Guest,
    /// The store can't answer.
    Down,
    Panic,
    /// Ann, once the test says go on.
    Wait,
}

#[derive(Clone, Default)]
struct Tokens(Arc<Script>);

struct Script {
    /// The finds of the coming checks; the last one stays.
    next: Mutex<Vec<Find>>,
    checks: std::sync::atomic::AtomicUsize,
    go: (Mutex<bool>, std::sync::Condvar),
}

impl Default for Script {
    fn default() -> Script {
        Script {
            next: Mutex::new(vec![Find::Ann(1)]),
            checks: std::sync::atomic::AtomicUsize::new(0),
            go: (Mutex::new(false), std::sync::Condvar::new()),
        }
    }
}

impl Tokens {
    fn script(&self, finds: &[Find]) {
        *self.0.next.lock().expect("script") = finds.iter().rev().copied().collect();
    }
    fn checks(&self) -> usize {
        self.0.checks.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Authenticator for Tokens {
    fn authenticate(
        &self,
        _request: RequestView<'_>,
        _profile: &Profile,
        _out: &mut AuthOut,
    ) -> Authentication {
        let find = {
            let mut next = self.0.next.lock().expect("script");
            if next.len() > 1 {
                next.pop().expect("one")
            } else {
                next[0]
            }
        };
        self.0
            .checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ann =
            |s, p| Authentication::Identified(Identity::user(UserId(7), SessionId(s), PermSet(p)));
        match find {
            Find::Ann(p) => ann(1007, p),
            Find::Renewed => ann(1008, 1),
            Find::Guest => Authentication::Identified(Identity::guest()),
            Find::Down => Authentication::Unavailable,
            Find::Panic => panic!("a check that panics"),
            Find::Wait => {
                let (go, bell) = &self.0.go;
                let mut on = go.lock().expect("go");
                while !*on {
                    on = bell.wait(on).expect("wait");
                }
                ann(1007, 1)
            }
        }
    }
}

/// Echoes every message.
struct Echo;

impl WebSocketService for Echo {
    fn message(&self, _env: &Envelope, message: WsMessage<'_>, conn: &mut WebSocketConn<'_>) {
        let _ = match message {
            WsMessage::Text(t) => conn.send_text(t),
            WsMessage::Binary(b) => conn.send_binary(b),
            _ => Ok(()),
        };
    }
}

/// A site with one WebSocket route, `/ws`, for members (permission 1).
struct Site {
    access: Access,
}

const MEMBERS: Rule = Rule::needs(1, PermSet(1));

impl WebService for Site {
    fn respond(
        &self,
        _req: &HttpRequest<'_>,
        _env: &Envelope,
        _caller: &Caller<'_>,
        reply: &mut HttpReply,
    ) -> Answered {
        reply.text(404, "not here");
        Outcome::Done.into()
    }

    fn upgrade(&self, head: &HttpHead<'_>, _env: &Envelope, caller: &Caller<'_>) -> Upgrade {
        if head.path() != "/ws" {
            return Upgrade::NotHere;
        }
        match self.access.check(caller.identity(), &MEMBERS) {
            Decision::Allow => Upgrade::Accept(WsAccept {
                service: Arc::new(Echo),
                origins: ws_net::OriginPolicy::allow(&["https://example.com"]).expect("origins"),
                rule: MEMBERS,
            }),
            Decision::Deny(r) => Upgrade::Refuse(r.status),
        }
    }
}

fn open_with(ws: WsSettings, listen: &str) -> (Door, Tokens) {
    open_ingress(ws, listen, gateway_io::IngressMode::Direct)
}

fn open_ingress(ws: WsSettings, listen: &str, ingress: gateway_io::IngressMode) -> (Door, Tokens) {
    let tokens = Tokens::default();
    let core = Arc::new(
        Core::builder()
            .authenticator(tokens.clone())
            .external("web")
            .profile("site", "web", |_| {})
            .load()
            .expect("core"),
    );
    let mut web = WebServices::new();
    web.attach(
        core.service_tag("web").expect("tag"),
        Site {
            access: core.access().clone(),
        },
    );
    let settings = Settings {
        listen: listen.into(),
        workers: 1,
        passports: 8,
        ws,
        ingress,
        ..Settings::default()
    };
    let door = Door::open(core, &settings, UrgentLine::detached(), web).expect("opens");
    (door, tokens)
}

fn open(ws: WsSettings) -> (Door, SocketAddr, Tokens) {
    let (door, tokens) = open_with(ws, "127.0.0.1:0");
    let addr = door.local_addr().expect("addr");
    (door, addr, tokens)
}

/// The upgrade request with these extra fields.
fn upgrade_request(path: &str, fields: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{fields}\r\n"
    )
}

/// Sends the upgrade on `stream`: a WebSocket on 101, else the status.
fn handshake<S: Read + Write>(
    mut stream: S,
    path: &str,
    fields: &str,
) -> Result<WebSocket<S>, u16> {
    stream
        .write_all(upgrade_request(path, fields).as_bytes())
        .expect("write");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status: u16 = text.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
    if status == 101 {
        Ok(WebSocket::from_upgraded(stream, &[], Connection::client()))
    } else {
        Err(status)
    }
}

fn connect(addr: SocketAddr, path: &str, fields: &str) -> Result<WebSocket<TcpStream>, u16> {
    let stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    handshake(stream, path, fields)
}

const MEMBER: &str = "Authorization: Bearer ann\r\nOrigin: https://example.com\r\n";

/// Waits for `door` to count `n` open WebSockets.
fn wait_open(door: &Door, n: usize) {
    let t = Instant::now();
    while door.websockets() != n && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(door.websockets(), n);
}

/// How long a test waits for the server before it counts as no answer.
const LIMIT: Duration = Duration::from_secs(20);

/// What comes next on `ws`: a message, `Some(None)` when the connection
/// ended without one, or `None` when nothing came within [`LIMIT`]. A read
/// only waits (it keeps the connection alive), so past the limit the
/// connection is cut here and the test fails instead of hanging.
fn next(ws: &mut WebSocket<TcpStream>) -> Option<Option<Message>> {
    let stream = ws.get_ref().try_clone().expect("clone");
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let watch = std::thread::spawn(move || {
        let late = wait.recv_timeout(LIMIT).is_err();
        if late {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        late
    });
    let read = ws.read().ok();
    let _ = done.send(());
    if watch.join().expect("watch") {
        None
    } else {
        Some(read)
    }
}

/// Whether the server ended `ws` (a close, or the connection cut) within
/// [`LIMIT`].
fn ended(ws: &mut WebSocket<TcpStream>) -> bool {
    loop {
        match next(ws) {
            Some(Some(Message::Close(_)) | None) => return true,
            Some(Some(_)) => {}
            None => return false,
        }
    }
}

/// The close code of the very next message on `ws`, if it is a close.
fn close_code(ws: &mut WebSocket<TcpStream>) -> Option<CloseCode> {
    match next(ws) {
        Some(Some(Message::Close(Some((code, _))))) => Some(code),
        _ => None,
    }
}

/// Settings with the recheck out of the way.
fn quiet() -> WsSettings {
    WsSettings {
        recheck: Duration::from_secs(3600),
        per_account: 2,
        ..WsSettings::default()
    }
}

#[test]
fn an_open_costs_two_checks_and_a_message_none() {
    let (door, addr, tokens) = open(quiet());
    let mut ws = connect(addr, "/ws", MEMBER).expect("101");
    for _ in 0..5 {
        ws.send_text("hi").expect("send");
        assert_eq!(ws.read().expect("echo"), Message::Text("hi".into()));
    }
    assert_eq!(tokens.checks(), 2);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_refused_open_gives_its_place_back() {
    let (door, addr, tokens) = open(quiet());
    for gone in [Find::Guest, Find::Ann(0)] {
        for _ in 0..4 {
            tokens.script(&[Find::Ann(1), gone]);
            let mut ws = connect(addr, "/ws", MEMBER).expect("101");
            // A message sent at once is not answered either.
            let _ = ws.send_text("quick");
            assert_eq!(close_code(&mut ws), Some(CloseCode::POLICY_VIOLATION));
            wait_open(&door, 0);
        }
    }
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_caller_let_in_with_other_rights_connects_again() {
    let (door, addr, tokens) = open(quiet());
    for _ in 0..3 {
        tokens.script(&[Find::Ann(1), Find::Ann(3)]);
        let mut ws = connect(addr, "/ws", MEMBER).expect("101");
        let _ = ws.send_text("quick");
        // Not a sign-out: the page connects again.
        assert_eq!(close_code(&mut ws), Some(CloseCode::SERVICE_RESTART));
        wait_open(&door, 0);
    }
    // The same account and rights in another session stay open.
    tokens.script(&[Find::Ann(1), Find::Renewed]);
    let mut kept = connect(addr, "/ws", MEMBER).expect("101");
    kept.send_text("kept").expect("send");
    assert_eq!(kept.read().expect("echo"), Message::Text("kept".into()));
    drop(kept);
    wait_open(&door, 0);
    // The next connection opens with what holds now.
    tokens.script(&[Find::Ann(3)]);
    let mut ws = connect(addr, "/ws", MEMBER).expect("101");
    ws.send_text("hi").expect("send");
    assert_eq!(ws.read().expect("echo"), Message::Text("hi".into()));
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_store_that_is_down_as_it_opens_is_asked_again_at_the_recheck() {
    let (door, addr, tokens) = open(WsSettings {
        recheck: Duration::from_millis(300),
        ..quiet()
    });
    tokens.script(&[Find::Ann(1), Find::Down, Find::Down, Find::Guest]);
    let mut ws = connect(addr, "/ws", MEMBER).expect("101");
    ws.send_text("hi").expect("send");
    assert_eq!(ws.read().expect("echo"), Message::Text("hi".into()));
    assert!(ended(&mut ws));
    wait_open(&door, 0);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_sign_out_while_the_opening_check_runs_ends_it() {
    let (door, addr, tokens) = open(quiet());
    let revoker = Revoker::new();
    revoker.attach_to(&door);
    tokens.script(&[Find::Ann(1), Find::Wait]);
    let mut ws = connect(addr, "/ws", MEMBER).expect("101");
    let at = Instant::now();
    while tokens.checks() < 2 && at.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tokens.checks(), 2, "the opening check is running");
    revoker.account_sockets(7);
    let (go, bell) = &tokens.0.go;
    *go.lock().expect("go") = true;
    bell.notify_all();
    assert!(ended(&mut ws));
    wait_open(&door, 0);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_check_that_panics_as_it_opens_gives_its_place_back() {
    let (door, addr, tokens) = open(quiet());
    for _ in 0..2 {
        tokens.script(&[Find::Ann(1), Find::Panic]);
        let mut ws = connect(addr, "/ws", MEMBER).expect("101");
        assert!(ended(&mut ws));
    }
    tokens.script(&[Find::Ann(1)]);
    wait_open(&door, 0);
    assert!(
        connect(addr, "/ws", MEMBER).is_ok(),
        "ann has no connection open"
    );
    let _ = door.close(Duration::from_secs(2));
}
