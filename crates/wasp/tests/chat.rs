//! The messenger (G-83) on the nex-db site: two members talk live, a member
//! who was away catches up, the rules hold for every frame, and the
//! conversations are kept across a restart.

#![cfg(feature = "store-nex")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gateway_io::{Door, Settings, WebServices};
use wasp::json::{self, Value};
use wasp::nex::{ADMIN_ROLE, EDITOR_ROLE, MEMBER_ROLE, NexAuth};
use wasp_core::suite::config::Config;
use wasp_core::suite::kernel::{Level, UrgentLine};
use ws_net::{Connection, Event};

const PASSWORD: &str = "correct horse battery staple";
const ANN: &str = "ann@example.com";
const BOB: &str = "bob@example.com";
const EVE: &str = "eve@example.com";
const ED: &str = "ed@example.com";
const NOBODY: &str = "nobody@example.com";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-chat-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

/// The messenger on, with a member's page of history at two.
const CHAT_ON: &str =
    "[api]\nenabled = true\n[chat]\nenabled = true\n[chat.role.member]\npage = 2\n";

fn open(data: &Path) -> (Door, SocketAddr) {
    open_with(data, CHAT_ON)
}

fn open_with(data: &Path, more: &str) -> (Door, SocketAddr) {
    let (door, addr, _) = open_auth(data, more);
    (door, addr)
}

/// The site, and its accounts (with `NOBODY`, an account with no roles).
fn open_auth(data: &Path, more: &str) -> (Door, SocketAddr, NexAuth) {
    let (door, addr, auth, _) = open_nex(data, more);
    (door, addr, auth)
}

/// The site, its accounts, and its database.
fn open_nex(data: &Path, more: &str) -> (Door, SocketAddr, NexAuth, wasp::nex::NexDb) {
    open_nex_on(data, more, UrgentLine::detached())
}

/// The same, with the urgent line given (a test sheds through it).
fn open_nex_on(
    data: &Path,
    more: &str,
    line: UrgentLine,
) -> (Door, SocketAddr, NexAuth, wasp::nex::NexDb) {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n[auth]\nstore = \"nex\"\n[content]\nstore = \"nex\"\n[nex]\npath = \"{}\"\n{more}",
        slash(&theme),
        slash(&data.join("nex")),
    ))
    .expect("config");
    let t = Instant::now();
    let wiring = loop {
        match wasp::wire(&conf) {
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
    let db = wiring.nex.clone().expect("nex-db");
    let auth = NexAuth::new(db.clone());
    for who in [ANN, BOB, EVE] {
        auth.ensure_account(who, PASSWORD, &[MEMBER_ROLE])
            .expect("member");
    }
    auth.ensure_account(ED, PASSWORD, &[MEMBER_ROLE, EDITOR_ROLE])
        .expect("editor");
    auth.ensure_account(NOBODY, PASSWORD, &[])
        .expect("no roles");
    let revoker = wiring.revoker.clone();
    let mut web = WebServices::new();
    web.attach(wiring.core.service_tag("web").expect("web"), wiring.site);
    // The gateway's own settings from the same text (`[ws]`), on a free
    // port.
    let settings = Settings {
        listen: "127.0.0.1:0".into(),
        workers: 2,
        passports: 8,
        exempt: vec![std::net::IpAddr::from([127, 0, 0, 1])],
        ..Settings::from_config(&conf).expect("gateway settings")
    };
    let door = Door::open(wiring.core, &settings, line, web).expect("opens");
    revoker.attach_to(&door);
    let addr = door.local_addr().expect("addr");
    (door, addr, auth, db)
}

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

fn call(addr: SocketAddr, method: &str, target: &str, cookie: &str, body: &str) -> Got {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let c = if cookie.is_empty() {
        String::new()
    } else {
        format!("Cookie: {cookie}\r\n")
    };
    let form = if method == "POST" {
        format!(
            "Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        )
    } else {
        String::new()
    };
    s.write_all(
        format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\n{c}{form}Connection: close\r\n\r\n{body}")
            .as_bytes(),
    )
    .expect("write");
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

fn sign_in(addr: SocketAddr, who: &str) -> String {
    let first = call(addr, "GET", "/sign-in", "", "");
    let pre = first.cookie("__Host-nexpre").expect("pre");
    let page = call(addr, "GET", "/sign-in", &pre, "");
    let done = call(
        addr,
        "POST",
        "/sign-in",
        &pre,
        &format!(
            "email={}&password={}&csrf_token={}",
            encode(who),
            encode(PASSWORD),
            encode(&page.csrf())
        ),
    );
    assert_eq!(done.status, 303, "{}", done.body);
    done.cookie("__Host-nex").expect("session")
}

fn make_key(addr: SocketAddr, session: &str, scopes: &str) -> String {
    let page = call(addr, "GET", "/account/security", session, "");
    let made = call(
        addr,
        "POST",
        "/account/keys",
        session,
        &format!(
            "label=chat&days=30&password={}{scopes}&csrf_token={}",
            encode(PASSWORD),
            encode(&page.csrf())
        ),
    );
    assert_eq!(made.status, 200, "{}", made.body);
    let at = made.body.find("class=\"key\">").expect("the key") + 12;
    let rest = &made.body[at..];
    rest[..rest.find('<').expect("end")].to_owned()
}

/// A WebSocket client that waits for a frame with a deadline.
struct Client {
    s: TcpStream,
    c: Connection,
}

impl Client {
    fn connect(addr: SocketAddr, fields: &str) -> Result<Client, u16> {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        s.write_all(
            format!(
                "GET /ws/chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{fields}\r\n"
            )
            .as_bytes(),
        )
        .expect("write");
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
        let status: u16 = String::from_utf8_lossy(&head)
            .get(9..12)
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        if status == 101 {
            Ok(Client {
                s,
                c: Connection::client(),
            })
        } else {
            Err(status)
        }
    }

    fn send(&mut self, frame: &str) {
        self.c.send_text(frame).expect("frame");
        self.flush();
    }

    fn flush(&mut self) {
        loop {
            let out = self.c.output();
            if out.is_empty() {
                return;
            }
            let n = self.s.write(out).expect("write");
            self.c.advance_output(n);
        }
    }

    /// The next text frame, within ten seconds.
    fn next(&mut self) -> Value {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let text = match self.c.poll().expect("protocol") {
                Event::Text(t) => Some(t.to_owned()),
                Event::NeedInput => None,
                Event::Close(_) => panic!("the server closed the socket"),
                _ => None,
            };
            self.flush();
            if let Some(t) = text {
                return json::parse(&t).expect("json");
            }
            assert!(Instant::now() < until, "no frame within ten seconds");
            match self.s.read(self.c.read_buf()) {
                Ok(0) => panic!("the server closed the connection"),
                Ok(n) => self.c.commit(n),
                Err(_) => {}
            }
        }
    }

    /// The next frame with this `op`, skipping others.
    fn next_op(&mut self, op: &str) -> Value {
        loop {
            let f = self.next();
            if f.get("op").and_then(Value::as_str) == Some(op) {
                return f;
            }
            assert_ne!(
                f.get("op").and_then(Value::as_str),
                Some("error"),
                "an error while waiting for {op}: {f:?}"
            );
        }
    }

    /// Sends `frame` and returns the answer (the next frame that is not a
    /// push).
    fn ask(&mut self, frame: &str) -> Value {
        self.send(frame);
        loop {
            let f = self.next();
            match f.get("op").and_then(Value::as_str) {
                Some(
                    "message" | "read" | "member" | "invited" | "removed" | "entered" | "exited"
                    | "room_invited" | "typing" | "away",
                ) if !frame.contains("\"op\":\"read\"") => {}
                _ => return f,
            }
        }
    }
}

fn s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn n(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_int).unwrap_or(-1)
}

/// A member's socket, and its account id from the catch-up frame.
fn member(addr: SocketAddr, session: &str) -> (Client, String) {
    let mut c = Client::connect(addr, &format!("Cookie: {session}\r\n")).expect("101");
    let hello = c.next_op("conversations");
    let me = s(&hello, "me");
    (c, me)
}

fn texts(history: &Value) -> Vec<String> {
    history
        .get("messages")
        .and_then(Value::as_arr)
        .unwrap_or_default()
        .iter()
        .map(|m| {
            m.get("body").and_then(Value::as_arr).unwrap_or_default()[0]
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[test]
fn two_members_talk_live_and_one_catches_up() {
    let data = temp_dir("talk");
    let (door, addr) = open(&data.0);
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);

    let opened = ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#));
    let id = s(&opened, "id");
    assert_eq!(id.len(), 32, "{opened:?}");
    let sent = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","nonce":"a1","body":[{{"text":"hello bob"}}]}}"#
    ));
    assert_eq!(
        (s(&sent, "op"), s(&sent, "nonce"), n(&sent, "number")),
        ("sent".into(), "a1".into(), 1)
    );
    // Live: Bob's socket gets it at once.
    let pushed = bob.next_op("message");
    let m = pushed.get("message").expect("message");
    assert_eq!(s(m, "conversation"), id);
    assert_eq!(
        texts(&Value::Obj(vec![(
            "messages".into(),
            Value::Arr(vec![m.clone()])
        )])),
        ["hello bob"]
    );

    // Bob goes away; Ann writes twice more.
    drop(bob);
    for t in ["are you there", "call me"] {
        ann.ask(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
        ));
    }
    // Back: the catch-up frame says what is unread, and history pages back.
    let mut bob = Client::connect(addr, &format!("Cookie: {bob_s}\r\n")).expect("101");
    let hello = bob.next_op("conversations");
    let item = &hello.get("items").and_then(Value::as_arr).expect("items")[0];
    assert_eq!(
        (s(item, "id"), n(item, "last"), n(item, "unread")),
        (id.clone(), 3, 3)
    );
    let page = bob.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(
        texts(&page),
        ["are you there", "call me"],
        "a page of two, newest last"
    );
    let older = bob.ask(&format!(
        r#"{{"op":"history","conversation":"{id}","before":{}}}"#,
        n(&page, "more")
    ));
    assert_eq!(texts(&older), ["hello bob"]);
    assert_eq!(older.get("more"), Some(&Value::Null));
    // Read: Ann's socket hears it.
    bob.ask(&format!(
        r#"{{"op":"read","conversation":"{id}","number":3}}"#
    ));
    let read = ann.next_op("read");
    assert_eq!(n(&read, "number"), 3);
    let _ = door.close(Duration::from_secs(2));
    drop((ann, bob));

    // Kept across a restart, in nex-db.
    let (door, addr) = open(&data.0);
    let (mut bob, _) = member(addr, &sign_in(addr, BOB));
    let page = bob.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(texts(&page), ["are you there", "call me"]);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn the_rules_hold_for_every_frame() {
    let data = temp_dir("rules");
    let (door, addr) = open(&data.0);
    let (ann_s, bob_s, eve_s, ed_s) = (
        sign_in(addr, ANN),
        sign_in(addr, BOB),
        sign_in(addr, EVE),
        sign_in(addr, ED),
    );
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let (mut eve, _) = member(addr, &eve_s);
    let (mut ed, _) = member(addr, &ed_s);
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );

    // Someone else's conversation.
    let e = eve.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(s(&e, "code"), "chat.not_a_member");
    let e = eve.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
    ));
    assert_eq!(s(&e, "code"), "chat.not_a_member");
    // A member's marks, and an editor's.
    let e = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","nonce":"x","body":[{{"text":"x","marks":["code"]}}]}}"#
    ));
    assert_eq!(
        (s(&e, "code"), s(&e, "nonce")),
        ("chat.bad_body".into(), "x".into())
    );
    let ed_bob = s(
        &ed.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    let ok = ed.ask(&format!(
        r#"{{"op":"send","conversation":"{ed_bob}","body":[{{"text":"x","marks":["code"]}}]}}"#
    ));
    assert_eq!(s(&ok, "op"), "sent", "{ok:?}");
    // Too long.
    let e = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{}"}}]}}"#,
        "x".repeat(4001)
    ));
    assert_eq!(s(&e, "code"), "chat.bad_body");

    // Muted: Bob's socket gets no push. The answer to Bob's own next
    // request comes first, so a push would have been read before it.
    bob.ask(&format!(
        r#"{{"op":"mute","conversation":"{id}","on":true}}"#
    ));
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"quiet"}}]}}"#
    ));
    bob.send(r#"{"op":"conversations"}"#);
    let first = bob.next();
    assert_eq!(
        s(&first, "op"),
        "conversations",
        "no push while muted: {first:?}"
    );

    // A block stops both ways, and opening again.
    bob.ask(&format!(
        r#"{{"op":"block","account":"{ann_id}","on":true}}"#
    ));
    let e = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
    ));
    assert_eq!(s(&e, "code"), "chat.cannot_write");
    let e = ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#));
    assert_eq!(s(&e, "code"), "chat.cannot_write");
    // Not a frame, not an op, no such account.
    assert_eq!(s(&ann.ask("hello"), "code"), "chat.bad_frame");
    assert_eq!(s(&ann.ask(r#"{"op":"dance"}"#), "code"), "chat.bad_op");
    let e = ann.ask(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 7));
    assert_eq!(s(&e, "code"), "chat.cannot_write", "the same answer");

    // Who may open the socket: no one, a key without `chat`, with it.
    assert_eq!(Client::connect(addr, "").err(), Some(401));
    let reader = make_key(addr, &ann_s, "&scope=account%3Aread");
    assert_eq!(
        Client::connect(addr, &format!("Authorization: Bearer {reader}\r\n")).err(),
        Some(403)
    );
    let chatter = make_key(addr, &ann_s, "&scope=chat");
    let mut by_key = Client::connect(addr, &format!("Authorization: Bearer {chatter}\r\n"))
        .expect("a key with the chat scope");
    assert_eq!(s(&by_key.next_op("conversations"), "me"), ann_id);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn the_wchat_script_names_each_function_once() {
    // Two functions of one name in one scope: the later one is the only one,
    // and calls meant for the first go to it.
    for file in ["chat.js", "password.js", "emoji.js", "theme.js"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../themes/wchat/static")
            .join(file);
        let text = std::fs::read_to_string(&path).expect("script");
        let mut seen = std::collections::HashMap::new();
        for line in text.lines() {
            let indent = line.len() - line.trim_start().len();
            let Some(rest) = line.trim_start().strip_prefix("function ") else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if let Some(first) = seen.insert((indent, name.clone()), line.to_owned()) {
                panic!("{file}: `{name}` twice at one depth:\n{first}\n{line}");
            }
        }
    }
}

/// When the site sheds browsing under load, chat goes on: an open socket
/// keeps sending and getting messages, and a member can still connect,
/// while a guest's page is refused.
#[test]
fn a_shed_of_browsing_leaves_the_chat_running() {
    let data = temp_dir("shed");
    let line = UrgentLine::detached();
    let (door, addr, _, _) = open_nex_on(&data.0, CHAT_ON, line.clone());
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );

    line.set(Level::Shed, "a test").expect("shed");
    assert_eq!(
        call(addr, "GET", "/", "", "").status,
        503,
        "browsing is shed"
    );
    let sent = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","nonce":"s1","body":[{{"text":"still here"}}]}}"#
    ));
    assert_eq!(s(&sent, "op"), "sent", "{sent:?}");
    let pushed = bob.next_op("message");
    assert_eq!(
        s(pushed.get("message").expect("message"), "conversation"),
        id
    );
    let (mut again, _) = member(addr, &bob_s);
    let page = again.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(texts(&page), ["still here"]);
    drop(door);
}

#[test]
fn the_chat_page_is_for_members() {
    let data = temp_dir("page");
    let (door, addr) = open(&data.0);
    let page = call(addr, "GET", "/chat", &sign_in(addr, ANN), "");
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("data-socket=\"/ws/chat\""),
        "{}",
        page.body
    );
    assert!(page.body.contains("/theme/chat.js"), "{}", page.body);
    let script = call(addr, "GET", "/theme/chat.js", "", "");
    assert_eq!(script.status, 200);
    assert!(
        !script.body.contains("innerHTML"),
        "text only, never markup"
    );
    let guest = call(addr, "GET", "/chat", "", "");
    assert_eq!(guest.status, 303, "a guest is sent to sign in");
    let _ = door.close(Duration::from_secs(2));
}

/// The status a guest's upgrade to `path` on `host` gets: 401 where the
/// route is, 404 where it is not.
fn upgrade_status(addr: SocketAddr, host: &str, path: &str) -> u16 {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("write");
    let mut head = [0u8; 12];
    s.read_exact(&mut head).expect("status line");
    String::from_utf8_lossy(&head[9..12]).parse().unwrap_or(0)
}

#[test]
fn the_messenger_is_off_until_a_site_turns_it_on() {
    let data = temp_dir("off");
    let (door, addr) = open_with(&data.0, "");
    assert_eq!(upgrade_status(addr, "localhost", "/ws/chat"), 404);
    assert_eq!(call(addr, "GET", "/chat", "", "").status, 404);
    let _ = door.close(Duration::from_secs(2));

    // With host profiles each profile says, and `[chat]` is what they
    // inherit.
    let profiles = "[host.a]\nhosts = [\"localhost\"]\n[host.b]\nhosts = [\"b.test\"]\n";
    let (door, addr) = open_with(
        &data.0,
        &format!("{profiles}[host.a.chat]\nenabled = true\npath = \"/ws/talk\"\n"),
    );
    assert_eq!(upgrade_status(addr, "localhost", "/ws/talk"), 401);
    assert_eq!(upgrade_status(addr, "localhost", "/ws/chat"), 404);
    assert_eq!(upgrade_status(addr, "b.test", "/ws/talk"), 404);
    assert_eq!(upgrade_status(addr, "b.test", "/ws/chat"), 404);
    let _ = door.close(Duration::from_secs(2));
    let (door, addr) = open_with(
        &data.0,
        &format!("[chat]\nenabled = true\n{profiles}[host.b.chat]\nenabled = false\n"),
    );
    assert_eq!(upgrade_status(addr, "localhost", "/ws/chat"), 401);
    assert_eq!(upgrade_status(addr, "b.test", "/ws/chat"), 404);
    let _ = door.close(Duration::from_secs(2));

    // A key a profile's chat table does not know refuses the boot.
    let conf = Config::from_text(&format!(
        "[auth]\nstore = \"nex\"\n[nex]\npath = \"{}\"\n{profiles}[host.a.chat]\nmax_length = 10\n",
        slash(&data.0.join("nex"))
    ))
    .expect("config");
    let Err(err) = wasp::wire(&conf) else {
        panic!("a profile chat key wasp does not know is refused");
    };
    assert!(err.contains("host.a.chat.max_length"), "{err}");
}

impl Client {
    /// Sends `frame` and returns every push that came before its answer,
    /// with the answer last.
    fn frames_until_answer(&mut self, frame: &str, answer_op: &str) -> Vec<Value> {
        self.send(frame);
        let mut out = Vec::new();
        loop {
            let f = self.next();
            let done = s(&f, "op") == answer_op;
            out.push(f);
            if done {
                return out;
            }
        }
    }

    /// Whether the server ends the connection within `secs` seconds.
    fn ends_within(&mut self, secs: u64) -> bool {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            match self.c.poll() {
                Ok(Event::Close(_)) | Err(_) => return true,
                Ok(Event::NeedInput) => match self.s.read(self.c.read_buf()) {
                    Ok(0) => return true,
                    Ok(n) => self.c.commit(n),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => return true,
                },
                Ok(_) => {}
            }
            self.flush();
        }
        false
    }
}

fn reads(frames: &[Value]) -> usize {
    frames.iter().filter(|f| s(f, "op") == "read").count()
}

#[test]
fn a_read_reaches_the_other_member_once_and_never_across_a_block() {
    let data = temp_dir("reads");
    let (door, addr) = open(&data.0);
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut ann2, _) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let (mut bob2, _) = member(addr, &bob_s);
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    for t in ["one", "two"] {
        ann.ask(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
        ));
    }
    // Every connection takes in the message pushes before what follows.
    let drain = |c: &mut Client| {
        c.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
    };
    drain(&mut ann2);
    drain(&mut bob);
    drain(&mut bob2);

    let read = format!(r#"{{"op":"read","conversation":"{id}","number":1}}"#);
    bob.ask(&read);
    // Each of Ann's connections hears it once; Bob's other one does not.
    for c in [&mut ann, &mut ann2] {
        let frames = c.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
        assert_eq!(reads(&frames), 1, "{frames:?}");
        let pushed = frames.iter().find(|f| s(f, "op") == "read").expect("read");
        assert_eq!(
            (s(pushed, "member"), n(pushed, "number")),
            (bob_id.clone(), 1)
        );
    }
    let frames = bob2.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
    assert_eq!(reads(&frames), 0, "not to the reader's own: {frames:?}");

    // The same read again moves nothing, so no one hears of it.
    for _ in 0..5 {
        assert_eq!(n(&bob.ask(&read), "number"), 1);
    }
    let frames = ann.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
    assert_eq!(reads(&frames), 0, "{frames:?}");

    // Ann blocks Bob: his reads no longer reach her.
    ann.ask(&format!(
        r#"{{"op":"block","account":"{bob_id}","on":true}}"#
    ));
    bob.ask(&format!(
        r#"{{"op":"read","conversation":"{id}","number":2}}"#
    ));
    let frames = ann.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
    assert_eq!(reads(&frames), 0, "never across a block: {frames:?}");
    let _ = ann_id;
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_reaction_is_answered_once_and_its_counts_come_in_a_batch() {
    let data = temp_dir("reactions");
    let (door, addr) = open(&data.0);
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (mut ann2, _) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
    ));
    let drain = |c: &mut Client| {
        c.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
    };
    drain(&mut ann2);
    drain(&mut bob);

    let react =
        format!(r#"{{"op":"react","conversation":"{id}","number":1,"emoji":"🔥","on":true}}"#);
    let answer = ann.frames_until_answer(&react, "reacted");
    assert_eq!(n(answer.last().expect("answer"), "count"), 1);
    // The connection that asked has its answer once.
    let frames = ann.frames_until_answer(r#"{"op":"conversations"}"#, "conversations");
    assert!(
        !frames.iter().any(|f| s(f, "op") == "reacted"),
        "answered once: {frames:?}"
    );
    // Ann's other connection learns the reaction is hers.
    let mine = ann2.next_op("reacted");
    assert_eq!((s(&mine, "emoji"), n(&mine, "count")), ("🔥".to_owned(), 1));
    // Bob gets the counts with the next batch.
    let counts = bob.next_op("reactions");
    let list = counts
        .get("reactions")
        .and_then(Value::as_arr)
        .expect("reactions");
    assert_eq!(list.len(), 1, "{counts:?}");
    assert_eq!(
        (s(&list[0], "emoji"), n(&list[0], "count")),
        ("🔥".to_owned(), 1)
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn only_members_can_be_written_to_and_changed_permissions_end_a_connection() {
    let data = temp_dir("perms");
    // Both rechecks every second: the session's (its roles read again) and
    // the connection's.
    let (door, addr, auth) = open_auth(
        &data.0,
        &format!("{CHAT_ON}[ws]\nrecheck = \"1s\"\n[auth.session]\nrecheck = \"1s\"\n"),
    );
    let (mut ann, _) = member(addr, &sign_in(addr, ANN));
    // An account without the member role is not one to write to: the same
    // answer as for none.
    let nobody = auth.known(NOBODY).expect("lookup").expect("there");
    let e = ann.ask(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, nobody.0));
    assert_eq!(s(&e, "code"), "chat.cannot_write");
    // Ann becomes an editor: the connection that read her member limits
    // ends, and a new one has the editor's.
    auth.ensure_roles(ANN, &[EDITOR_ROLE]).expect("grant");
    assert!(ann.ends_within(10), "a change of roles ends the connection");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_taken_number_is_never_written_over() {
    use wasp::chat::{ChatStore, ConvId, Message, Span};
    let data = temp_dir("numbers");
    let (door, addr, auth) = open_auth(&data.0, CHAT_ON);
    let (mut ann, ann_id) = member(addr, &sign_in(addr, ANN));
    let (mut bob, bob_id) = member(addr, &sign_in(addr, BOB));
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    // Message 1 is kept, but whoever wrote it stopped before it moved the
    // conversation's last number (a crash, or another node).
    let store = auth.chat_store();
    let planted = Message {
        conversation: id.parse::<ConvId>().expect("id"),
        number: 1,
        author: u128::from_str_radix(&ann_id, 16).expect("hex"),
        at_ms: 1,
        body: vec![Span {
            text: "first".to_owned(),
            marks: 0,
            href: None,
            mention: None,
            file: None,
            from: None,
        }],
        edited_ms: 0,
        deleted_by: None,
        reactions: Vec::new(),
        thread: None,
        replies: 0,
        reply_ms: 0,
        poll: None,
    };
    assert!(store.append(&planted).expect("append"));
    assert!(!store.append(&planted).expect("append"), "create only");
    let sent = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"second"}}]}}"#
    ));
    assert_eq!(n(&sent, "number"), 2, "{sent:?}");
    let page = bob.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(texts(&page), ["first", "second"]);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_group_reaches_its_members_live_and_outlives_a_restart() {
    let data = temp_dir("group");
    let (door, addr) = open(&data.0);
    let (ann_s, bob_s, eve_s, ed_s) = (
        sign_in(addr, ANN),
        sign_in(addr, BOB),
        sign_in(addr, EVE),
        sign_in(addr, ED),
    );
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let (mut eve, eve_id) = member(addr, &eve_s);
    let (mut ed, ed_id) = member(addr, &ed_s);
    let made = ann.ask(r#"{"op":"create","name":"Crew"}"#);
    assert_eq!(s(&made, "op"), "group", "{made:?}");
    let id = s(&made, "id");
    for (who, c) in [(&bob_id, &mut bob), (&eve_id, &mut eve), (&ed_id, &mut ed)] {
        let inv = ann.ask(&format!(
            r#"{{"op":"invite","conversation":"{id}","account":"{who}"}}"#
        ));
        assert_eq!(s(&inv, "op"), "invite", "{inv:?}");
        // The invitee hears of it at once.
        let heard = c.next_op("invited");
        assert_eq!(
            (s(&heard, "conversation"), s(&heard, "name")),
            (id.clone(), "Crew".into())
        );
        let joined = c.ask(&format!(r#"{{"op":"join","conversation":"{id}"}}"#));
        assert_eq!(s(&joined, "op"), "group", "{joined:?}");
    }
    // Eve mutes the group; Ed blocks Ann.
    eve.ask(&format!(
        r#"{{"op":"mute","conversation":"{id}","on":true}}"#
    ));
    ed.ask(&format!(
        r#"{{"op":"block","account":"{ann_id}","on":true}}"#
    ));
    let sent = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hello crew"}}]}}"#
    ));
    assert_eq!(n(&sent, "number"), 1, "{sent:?}");
    let pushed = bob.next_op("message");
    assert_eq!(
        s(pushed.get("message").expect("message"), "conversation"),
        id
    );
    for (c, why) in [(&mut eve, "muted"), (&mut ed, "blocked the author")] {
        let frames = c.frames_until_answer(r#"{"op":"invites"}"#, "invites");
        assert!(
            !frames.iter().any(|f| s(f, "op") == "message"),
            "no push to one who {why}: {frames:?}"
        );
    }
    // Kicked: Ed's socket hears it, and the group is shut to him.
    let kicked = ann.ask(&format!(
        r#"{{"op":"kick","conversation":"{id}","account":"{ed_id}"}}"#
    ));
    assert_eq!(s(&kicked, "op"), "kicked", "{kicked:?}");
    assert_eq!(s(&ed.next_op("removed"), "conversation"), id);
    let e = ed.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(s(&e, "code"), "chat.not_a_member");
    let _ = door.close(Duration::from_secs(2));
    drop((ann, bob, eve, ed));

    // The record and the messages are kept in nex-db.
    let (door, addr) = open(&data.0);
    let (mut bob, _) = member(addr, &sign_in(addr, BOB));
    let g = bob.ask(&format!(r#"{{"op":"group","conversation":"{id}"}}"#));
    assert_eq!(
        (s(&g, "name"), n(&g, "count"), s(&g, "owner")),
        ("Crew".into(), 3, ann_id.clone())
    );
    let page = bob.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(texts(&page), ["hello crew"]);
    // Everyone leaves: the group is gone.
    bob.ask(&format!(r#"{{"op":"leave","conversation":"{id}"}}"#));
    let (mut ann, _) = member(addr, &sign_in(addr, ANN));
    let (mut eve, _) = member(addr, &sign_in(addr, EVE));
    eve.ask(&format!(r#"{{"op":"leave","conversation":"{id}"}}"#));
    ann.ask(&format!(r#"{{"op":"leave","conversation":"{id}"}}"#));
    let e = ann.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(s(&e, "code"), "chat.not_a_member");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_room_is_about_who_is_in_it_now() {
    let data = temp_dir("rooms");
    let more = format!("{CHAT_ON}[chat.rooms]\ncategories = [\"general\", \"help\"]\n");
    let (door, addr) = open_with(&data.0, &more);
    let (ed_s, ann_s, bob_s) = (sign_in(addr, ED), sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ed, _) = member(addr, &ed_s);
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    // A second connection of Bob's, not in the room.
    let (mut bob_away, _) = member(addr, &bob_s);
    let made = ed.ask(r#"{"op":"create_room","name":"Lobby","topic":"Say hi"}"#);
    assert_eq!(s(&made, "op"), "room", "{made:?}");
    let id = s(&made, "id");
    let quiet = s(
        &ed.ask(r#"{"op":"create_room","name":"Quiet","persistent":false}"#),
        "id",
    );
    // In the directory, for anyone signed in.
    let found = ann.ask(r#"{"op":"rooms","q":"lobby"}"#);
    assert!(format!("{found:?}").contains(&id), "{found:?}");

    ann.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    let entered = bob.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    assert_eq!(n(&entered, "people"), 2, "{entered:?}");
    // Ann hears Bob come in.
    let heard = ann.next_op("entered");
    assert_eq!(s(&heard, "account"), bob_id);
    let who = ann.ask(&format!(r#"{{"op":"who","room":"{id}"}}"#));
    assert!(format!("{who:?}").contains(&bob_id), "{who:?}");

    let sent = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hello room"}}]}}"#
    ));
    assert_eq!(s(&sent, "op"), "sent", "{sent:?}");
    let pushed = bob.next_op("message");
    assert_eq!(
        s(pushed.get("message").expect("message"), "conversation"),
        id
    );
    // Bob's other connection is not in the room: nothing reaches it.
    let frames = bob_away.frames_until_answer(r#"{"op":"invites"}"#, "invites");
    assert!(
        !frames.iter().any(|f| s(f, "op") == "message"),
        "only the room's connections: {frames:?}"
    );

    // Kicked: Bob hears it and is out; Ann hears him go.
    let kicked = ed.ask(&format!(
        r#"{{"op":"room_kick","room":"{id}","account":"{bob_id}"}}"#
    ));
    assert_eq!(s(&kicked, "op"), "kicked", "{kicked:?}");
    assert_eq!(s(&bob.next_op("kicked"), "room"), id);
    assert_eq!(s(&ann.next_op("exited"), "account"), bob_id);

    // An ephemeral room keeps nothing.
    ann.ask(&format!(r#"{{"op":"enter","room":"{quiet}"}}"#));
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{quiet}","body":[{{"text":"not kept"}}]}}"#
    ));
    let page = ann.ask(&format!(r#"{{"op":"history","conversation":"{quiet}"}}"#));
    assert!(texts(&page).is_empty(), "{page:?}");

    // Closing the socket is leaving every room.
    let (mut ed2, _) = member(addr, &ed_s);
    ed2.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    assert_eq!(s(&ann.next_op("entered"), "account"), s(&made, "owner"));
    drop(ed2);
    let _ = ed;
    // Ed has another connection open but not in the room: he left it.
    assert_eq!(s(&ann.next_op("exited"), "account"), s(&made, "owner"));
    let _ = ann_id;
    let _ = door.close(Duration::from_secs(2));
    drop((ann, bob, bob_away));

    // The room and its messages are kept; nobody is in it after a restart.
    let (door, addr) = open_with(&data.0, &more);
    let (mut ann, _) = member(addr, &sign_in(addr, ANN));
    let entered = ann.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    assert_eq!(
        (s(&entered, "name"), n(&entered, "people")),
        ("Lobby".into(), 1)
    );
    let page = ann.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(texts(&page), ["hello room"]);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn in_a_room_a_block_keeps_the_blocked_out_of_sight() {
    let data = temp_dir("roomblock");
    let (door, addr) = open(&data.0);
    let (ed_s, ann_s, bob_s, eve_s) = (
        sign_in(addr, ED),
        sign_in(addr, ANN),
        sign_in(addr, BOB),
        sign_in(addr, EVE),
    );
    let (mut ed, _) = member(addr, &ed_s);
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut bob, _) = member(addr, &bob_s);
    let (mut eve, _) = member(addr, &eve_s);
    let id = s(&ed.ask(r#"{"op":"create_room","name":"Lobby"}"#), "id");
    bob.ask(&format!(
        r#"{{"op":"block","account":"{ann_id}","on":true}}"#
    ));
    for c in [&mut bob, &mut eve] {
        c.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    }
    ann.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hello"}}]}}"#
    ));
    // Eve hears Ann come in and speak; Bob, who blocked her, hears neither.
    assert_eq!(s(&eve.next_op("entered"), "account"), ann_id);
    assert_eq!(
        texts(&Value::Obj(vec![(
            "messages".into(),
            Value::Arr(vec![
                eve.next_op("message").get("message").expect("m").clone()
            ]),
        )])),
        ["hello"]
    );
    let frames = bob.frames_until_answer(r#"{"op":"invites"}"#, "invites");
    assert!(
        !frames
            .iter()
            .any(|f| s(f, "op") == "message"
                || (s(f, "op") == "entered" && s(f, "account") == ann_id)),
        "{frames:?}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn typing_and_away_reach_the_others_and_never_across_a_block() {
    let data = temp_dir("typing");
    let (door, addr) = open(&data.0);
    let (ed_s, ann_s, bob_s, eve_s) = (
        sign_in(addr, ED),
        sign_in(addr, ANN),
        sign_in(addr, BOB),
        sign_in(addr, EVE),
    );
    let (mut ed, _) = member(addr, &ed_s);
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let (mut eve, _) = member(addr, &eve_s);
    // A private conversation: Bob hears Ann typing, once in three seconds.
    let dm = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    let typing = |id: &str| format!(r#"{{"op":"typing","conversation":"{id}"}}"#);
    ann.send(&typing(&dm));
    let heard = bob.next_op("typing");
    assert_eq!(
        (s(&heard, "conversation"), s(&heard, "account")),
        (dm.clone(), ann_id.clone())
    );
    ann.send(&typing(&dm));
    let frames = bob.frames_until_answer(r#"{"op":"invites"}"#, "invites");
    assert!(!frames.iter().any(|f| s(f, "op") == "typing"), "{frames:?}");
    // A room: Eve hears it, Bob, who blocked Ann, never does.
    let id = s(&ed.ask(r#"{"op":"create_room","name":"Lobby"}"#), "id");
    bob.ask(&format!(
        r#"{{"op":"block","account":"{ann_id}","on":true}}"#
    ));
    for c in [&mut ann, &mut bob, &mut eve] {
        c.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
    }
    ann.send(&typing(&id));
    ann.send(r#"{"op":"away","on":true}"#);
    let heard = eve.next_op("typing");
    assert_eq!(
        (s(&heard, "conversation"), s(&heard, "account")),
        (id.clone(), ann_id.clone())
    );
    let away = eve.next_op("away");
    assert_eq!(s(&away, "account"), ann_id);
    let who = eve.ask(&format!(r#"{{"op":"who","room":"{id}"}}"#));
    assert!(format!("{who:?}").contains(&ann_id), "{who:?}");
    let frames = bob.frames_until_answer(r#"{"op":"invites"}"#, "invites");
    assert!(
        !frames
            .iter()
            .any(|f| s(f, "op") == "typing" || s(f, "op") == "away"),
        "{frames:?}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn pins_and_calls_to_everyone_reach_the_room() {
    let data = temp_dir("pins");
    let (door, addr) = open(&data.0);
    let (ed_s, ann_s, bob_s) = (sign_in(addr, ED), sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ed, _) = member(addr, &ed_s);
    let (mut ann, _) = member(addr, &ann_s);
    let (mut bob, _) = member(addr, &bob_s);
    let id = s(
        &ed.ask(r#"{"op":"create_room","name":"Lobby","about":"House rules"}"#),
        "id",
    );
    for c in [&mut ed, &mut ann, &mut bob] {
        let room = c.ask(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        assert_eq!(s(&room, "about"), "House rules", "{room:?}");
    }
    let say =
        |t: &str| format!(r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#);
    // Whoever keeps the room calls everyone in it, never themselves.
    let number = n(&ed.ask(&say("@here read the rules")), "number");
    for c in [&mut ann, &mut bob] {
        let called = c.next_op("mentioned");
        assert_eq!(
            (s(&called, "conversation"), s(&called, "everyone")),
            (id.clone(), "here".to_owned())
        );
    }
    let pin = format!(r#"{{"op":"pin","room":"{id}","number":{number}}}"#);
    ed.send(&pin);
    assert_eq!(n(&ed.next_op("pinned"), "number"), number);
    for c in [&mut ann, &mut bob] {
        assert_eq!(n(&c.next_op("pinned"), "number"), number);
    }
    let pins = bob.ask(&format!(r#"{{"op":"pins","room":"{id}"}}"#));
    assert!(format!("{pins:?}").contains("read the rules"), "{pins:?}");
    // From a member, `@room` is only words, and a member can't pin.
    assert_eq!(s(&ann.ask(&say("@room hello")), "op"), "sent");
    assert_eq!(s(&ann.ask(&pin), "code"), "chat.not_allowed");
    let frames = bob.frames_until_answer(r#"{"op":"invites"}"#, "invites");
    assert!(
        !frames.iter().any(|f| s(f, "op") == "mentioned"),
        "{frames:?}"
    );
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_report_reaches_the_admin_page_and_a_ban_there_ends_it() {
    let data = temp_dir("reports");
    let (door, addr, auth) = open_auth(&data.0, CHAT_ON);
    auth.ensure_account(
        "boss@example.com",
        PASSWORD,
        &[MEMBER_ROLE, EDITOR_ROLE, ADMIN_ROLE],
    )
    .expect("admin");
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    bob.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"a rude thing"}}]}}"#
    ));
    let done = ann.ask(&format!(
        r#"{{"op":"report","conversation":"{id}","number":1,"reason":"rude"}}"#
    ));
    assert_eq!(
        (s(&done, "op"), s(&done, "account")),
        ("reported".into(), bob_id.clone())
    );
    // Only an admin sees the page.
    assert_ne!(call(addr, "GET", "/admin/reports", &ann_s, "").status, 200);
    let boss = sign_in(addr, "boss@example.com");
    let page = call(addr, "GET", "/admin/reports", &boss, "");
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("a rude thing"), "{}", page.body);
    assert!(page.body.contains("a private message"), "{}", page.body);
    assert!(page.body.contains(BOB) && page.body.contains(ANN));
    let at = page
        .body
        .find("name=\"report\" value=\"")
        .expect("a report")
        + 21;
    let report = &page.body[at..at + 32];
    // A ban needs the box ticked.
    let unticked = call(
        addr,
        "POST",
        "/admin/reports/ban",
        &boss,
        &format!("report={report}&csrf_token={}", encode(&page.csrf())),
    );
    assert_eq!(unticked.status, 422);
    let banned = call(
        addr,
        "POST",
        "/admin/reports/ban",
        &boss,
        &format!(
            "report={report}&confirm=on&csrf_token={}",
            encode(&page.csrf())
        ),
    );
    assert_eq!(banned.status, 303, "{}", banned.body);
    let after = call(addr, "GET", "/admin/reports", &boss, "");
    assert!(after.body.contains("Nothing reported."), "{}", after.body);
    // Bob is out: his session ends and he cannot sign in.
    assert_ne!(call(addr, "GET", "/chat", &bob_s, "").status, 200);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn an_admin_sees_an_accounts_room_messages_but_never_its_private_ones() {
    let data = temp_dir("recentby");
    let (door, addr, auth) = open_auth(&data.0, CHAT_ON);
    auth.ensure_account(
        "boss@example.com",
        PASSWORD,
        &[MEMBER_ROLE, EDITOR_ROLE, ADMIN_ROLE],
    )
    .expect("admin");
    let boss = sign_in(addr, "boss@example.com");
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ed, _) = member(addr, &boss);
    let (mut ann, ann_id) = member(addr, &ann_s);
    let (mut bob, bob_id) = member(addr, &bob_s);
    let room = s(
        &ed.ask(r#"{"op":"create_room","name":"Lobby","topic":"Say hi"}"#),
        "id",
    );
    ann.ask(&format!(r#"{{"op":"enter","room":"{room}"}}"#));
    bob.ask(&format!(r#"{{"op":"enter","room":"{room}"}}"#));
    let mut numbers = Vec::new();
    for text in ["bob says one", "bob says two"] {
        numbers.push(n(
            &bob.ask(&format!(
                r#"{{"op":"send","conversation":"{room}","body":[{{"text":"{text}"}}]}}"#
            )),
            "number",
        ));
        std::thread::sleep(Duration::from_millis(5));
    }
    // An edit in the room keeps what it replaced for the admins.
    let edit = |number: i64, text: &str| {
        format!(
            r#"{{"op":"edit","conversation":"{room}","number":{number},"body":[{{"text":"{text}"}}]}}"#
        )
    };
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{room}","body":[{{"text":"ann says hi"}}]}}"#
    ));
    let dm = s(
        &bob.ask(&format!(r#"{{"op":"open","with":"{ann_id}"}}"#)),
        "id",
    );
    let private = n(
        &bob.ask(&format!(
            r#"{{"op":"send","conversation":"{dm}","body":[{{"text":"a private word"}}]}}"#
        )),
        "number",
    );
    bob.send(&format!(
        r#"{{"op":"edit","conversation":"{dm}","number":{private},"body":[{{"text":"a private change"}}]}}"#
    ));
    bob.next_op("saved");
    for text in ["bob was rude", "bob was polite"] {
        bob.send(&edit(numbers[0], text));
        bob.next_op("saved");
    }

    let path = format!("/admin/messages?account={bob_id}");
    assert_ne!(call(addr, "GET", &path, &ann_s, "").status, 200);
    let page = call(addr, "GET", &path, &boss, "");
    assert_eq!(page.status, 200, "{}", page.body);
    let (one, two) = (
        page.body.find("bob was polite").expect("one"),
        page.body.find("bob says two").expect("two"),
    );
    assert!(two < one, "the newest first: {}", page.body);
    let (said, rude) = (
        page.body.find("bob says one").expect("the first version"),
        page.body.find("bob was rude").expect("the second version"),
    );
    assert!(
        one < said && said < rude && page.body.contains("Before the edits"),
        "the earlier versions, the oldest first: {}",
        page.body
    );
    assert!(
        page.body.contains("#Lobby") && page.body.contains(BOB),
        "{}",
        page.body
    );
    assert!(!page.body.contains("ann says hi"), "{}", page.body);
    assert!(!page.body.contains("a private word"), "{}", page.body);
    assert!(!page.body.contains("a private change"), "{}", page.body);
    // A delete takes the old text with it.
    bob.send(&format!(
        r#"{{"op":"delete","conversation":"{room}","number":{}}}"#,
        numbers[0]
    ));
    bob.next_op("removed");
    let page = call(addr, "GET", &path, &boss, "");
    assert!(
        !page.body.contains("bob says one") && !page.body.contains("bob was rude"),
        "{}",
        page.body
    );
    // Ann has written in the room too; a bad id is no page.
    let anns = call(
        addr,
        "GET",
        &format!("/admin/messages?account={ann_id}"),
        &boss,
        "",
    );
    assert!(anns.body.contains("ann says hi") && !anns.body.contains("bob says"));
    assert_eq!(
        call(addr, "GET", "/admin/messages?account=zz", &boss, "").status,
        404
    );
    // The accounts page links to it.
    let list = call(addr, "GET", "/admin/accounts", &boss, "");
    assert!(list.body.contains(&path), "{}", list.body);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn seen_says_who_is_online_and_when_the_others_were_last_here() {
    let data = temp_dir("seen");
    let (door, addr, _auth) = open_auth(&data.0, CHAT_ON);
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (bob, bob_id) = member(addr, &bob_s);
    let ask =
        format!(r#"{{"op":"seen","accounts":["{bob_id}","00000000000000000000000000000abc"]}}"#);
    let now = ann.ask(&ask);
    assert_eq!(s(&now, "op"), "seen", "{now:?}");
    let text = format!("{now:?}");
    assert!(text.contains(&bob_id) && text.contains("online"), "{text}");
    assert!(
        !text.contains("abc\""),
        "an unknown account is left out: {text}"
    );
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis();
    drop(bob);
    // The close reaches the server shortly after.
    let mut seen = String::new();
    for _ in 0..50 {
        seen = format!("{:?}", ann.ask(&ask));
        if seen.contains("\"at\"") || seen.contains("at:") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!seen.contains("online"), "{seen}");
    let at = seen
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|d| d.parse::<u128>().ok())
        .find(|n| *n >= before)
        .unwrap_or_else(|| panic!("a time at or after the close: {seen}"));
    assert!(at >= before, "{seen}");
    let bad = ann.ask(r#"{"op":"seen","accounts":"no"}"#);
    assert!(format!("{bad:?}").contains("chat.bad_seen"), "{bad:?}");
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn the_audit_page_shows_this_sites_lines_only_and_filters_them() {
    let data = temp_dir("auditpage");
    let (door, addr, auth) = open_auth(&data.0, CHAT_ON);
    auth.ensure_account(
        "boss@example.com",
        PASSWORD,
        &[MEMBER_ROLE, EDITOR_ROLE, ADMIN_ROLE],
    )
    .expect("admin");
    let id = |who: &str| format!("{:032x}", auth.known(who).expect("read").expect("there").0);
    let (ann, bob) = (id(ANN), id(BOB));
    // This site's realm is nex-db's default; another site's lines and the
    // lines that name no site never show.
    let folder = data.0.join("audit");
    std::fs::create_dir_all(&folder).expect("folder");
    std::fs::write(
        folder.join("audit.log"),
        format!(
            "{{\"at\":1,\"by\":\"installer\",\"action\":\"installed\",\"account\":\"\"}}\n\
             {{\"at\":2,\"realm\":\"users\",\"by\":\"{ANN}\",\"action\":\"registered\",\"account\":\"{ANN}\"}}\n\
             {{\"at\":3,\"realm\":\"elsewhere\",\"by\":\"x@example.com\",\"action\":\"secret_other\",\"account\":\"\"}}\n\
             {{\"at\":4,\"realm\":\"users\",\"by\":\"{ann}\",\"action\":\"chat.report\",\"account\":\"{bob}\",\"detail\":\"report=1\"}}\n"
        ),
    )
    .expect("lines");
    wasp::events::read_audit_from(folder);
    let boss = sign_in(addr, "boss@example.com");
    let page = |q: &str| call(addr, "GET", &format!("/admin/audit{q}"), &boss, "");
    let all = page("");
    assert_eq!(all.status, 200, "{}", all.body);
    assert!(
        all.body.contains("<td>registered</td>") && all.body.contains("<td>chat.report</td>"),
        "{}",
        all.body
    );
    // An id is shown as the account it is.
    assert!(all.body.contains(BOB), "{}", all.body);
    assert!(!all.body.contains("secret_other") && !all.body.contains("installed"));
    // Newest first.
    assert!(all.body.find("<td>chat.report</td>") < all.body.find("<td>registered</td>"));
    let reports = page("?action=chat.report");
    assert!(
        reports.body.contains("<td>chat.report</td>")
            && !reports.body.contains("<td>registered</td>"),
        "{}",
        reports.body
    );
    // A user by email finds the lines that name its id too.
    let of_ann = page(&format!("?user={}", encode(ANN)));
    assert!(
        of_ann.body.contains("<td>registered</td>") && of_ann.body.contains("<td>chat.report</td>"),
        "{}",
        of_ann.body
    );
    let of_bob = page(&format!("?user={}", encode(BOB)));
    assert!(
        !of_bob.body.contains("<td>registered</td>")
            && of_bob.body.contains("<td>chat.report</td>"),
        "{}",
        of_bob.body
    );
    // A cursor that names anything but an audit file reads nothing.
    let away = page("?from=..%2Fnex%3A10");
    assert_eq!(away.status, 200);
    assert!(!away.body.contains("<td>registered</td>"), "{}", away.body);
    // Administrators only, and the files page beside it.
    let member = sign_in(addr, ANN);
    assert_ne!(call(addr, "GET", "/admin/audit", &member, "").status, 200);
    assert_ne!(call(addr, "GET", "/admin/files", &member, "").status, 200);
    let files = call(addr, "GET", "/admin/files", &boss, "");
    assert_eq!(files.status, 200, "{}", files.body);
    assert!(files.body.contains("<h1>Files</h1>"), "{}", files.body);
    let _ = door.close(Duration::from_secs(2));
}

#[test]
fn a_backup_made_while_the_site_runs_restores_the_whole_site() {
    let data = temp_dir("backup");
    let (door, addr, _, db) = open_nex(&data.0, CHAT_ON);
    let session = sign_in(addr, ANN);
    let (mut ann, _) = member(addr, &session);
    let (bob, bob_id) = member(addr, &sign_in(addr, BOB));
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"before the backup"}}]}}"#
    ));
    let key = make_key(addr, &session, "&scope=account%3Aread");
    // While it runs: a base, then what came since.
    let backups = data.0.join("backups");
    let secret = data.0.join("gate.key");
    let first = wasp::backup::make(&db, &backups).expect("backup");
    assert!(!first.incremental, "{first:?}");
    // No key in a backup: the database opens only with the master secret.
    assert!(
        !backups.join("gate.key").exists(),
        "no master secret in the backup"
    );
    ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"after it"}}]}}"#
    ));
    let second = wasp::backup::make(&db, &backups).expect("backup");
    assert!(second.incremental, "{second:?}");
    let _ = door.close(Duration::from_secs(2));
    drop((ann, bob, db));

    // A new folder from the backup. Never over a database.
    let restored = temp_dir("restored");
    assert!(
        wasp::backup::restore(&backups, &data.0, Some(&secret)).is_err(),
        "not over the old one"
    );
    let without = wasp::backup::restore(&backups, &restored.0, None).expect_err("no secret");
    assert!(without.contains("--secret"), "{without}");
    let done = wasp::backup::restore(&backups, &restored.0, Some(&secret))
        .expect("restore")
        .said;
    assert!(done.contains("master secret"), "{done}");
    assert_eq!(
        std::fs::read(restored.0.join("gate.key")).expect("key"),
        std::fs::read(&secret).expect("key")
    );
    let (door, addr, _, _) = open_nex(&restored.0, CHAT_ON);
    // The session signed in before the backup is still good, and so is the
    // key; a password signs in; the content and the messages are there.
    assert_eq!(
        call(addr, "GET", "/account/security", &session, "").status,
        200
    );
    let me = call(addr, "GET", "/api/v1/me", "", "");
    assert_eq!(me.status, 401, "no key, no answer");
    let mut s2 = TcpStream::connect(addr).expect("connect");
    s2.write_all(
        format!(
            "GET /api/v1/me HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {key}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("write");
    let mut answer = String::new();
    let _ = s2.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "the key: {answer}");
    assert_eq!(call(addr, "GET", "/", "", "").status, 200);
    let (mut bob, _) = member(addr, &sign_in(addr, BOB));
    let page = bob.ask(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
    assert_eq!(texts(&page), ["before the backup", "after it"]);
    let _ = door.close(Duration::from_secs(2));
}

/// A mail program's one click: a plain POST, no cookie, no page.
#[cfg(unix)]
fn one_click(addr: SocketAddr, target: &str) -> Got {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let body = "List-Unsubscribe=One-Click";
    s.write_all(
        format!(
            "POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .expect("write");
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_owned();
    Got {
        status,
        fields: Vec::new(),
        body,
    }
}

/// Someone away gets one mail about a private message, with a one-click
/// way to stop them that needs no sign-in and changes nothing on a look.
/// (Unix: the stand-in `sendmail` is a shell script. It waits the
/// shortest setting, a minute.)
#[cfg(unix)]
#[test]
fn someone_away_is_mailed_once_and_one_click_stops_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let data = temp_dir("missed-mail");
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
    let more = format!(
        "[chat]\nenabled = true\nmail_after_minutes = 1\n[mail]\nfrom = \"Test <no-reply@example.com>\"\nsendmail = \"{}\"\n[host.a]\nhosts = [\"localhost\"]\n",
        script.display()
    );
    let (door, addr, auth) = open_auth(&data.0, &more);
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (bob, bob_id) = member(addr, &bob_s);
    drop(bob);
    let bob_user = auth.known(BOB).expect("store").expect("bob");
    let page = call(addr, "GET", "/account", &bob_s, "");
    assert!(page.body.contains("Turn email alerts off"), "{}", page.body);
    let opened = ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#));
    let id = s(&opened, "id");
    let sent = ann.ask(&format!(
        r#"{{"op":"send","conversation":"{id}","body":[{{"text":"the secret plan"}}]}}"#
    ));
    assert_eq!(s(&sent, "op"), "sent");

    let t = Instant::now();
    let mail = loop {
        let mut found: Vec<PathBuf> = std::fs::read_dir(&outbox)
            .expect("outbox")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("m-"))
            })
            .collect();
        if let Some(f) = found.pop() {
            break std::fs::read_to_string(f).expect("mail");
        }
        assert!(t.elapsed() < Duration::from_secs(150), "no mail");
        std::thread::sleep(Duration::from_millis(250));
    };
    let (head, body) = mail.split_once("\n\n").expect("head and body");
    assert!(head.contains("To: bob@example.com"), "{mail}");
    assert!(
        head.contains("\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\n"),
        "{mail}"
    );
    let start = "List-Unsubscribe: <http://localhost/chat-mail/off?t=";
    let at = head.find(start).expect("List-Unsubscribe") + start.len();
    let token = &head[at..at + head[at..].find('>').expect("end")];
    assert!(
        body.contains(&format!("/chat-mail/off?t={token}\n")),
        "the same link in the body: {mail}"
    );
    assert!(body.contains("ann sent you a message"), "{mail}");
    assert!(!mail.contains("secret plan"), "never the text: {mail}");
    let target = format!("/chat-mail/off?t={token}");

    // Opening the link only asks.
    let look = call(addr, "GET", &target, "", "");
    assert_eq!(look.status, 200, "{}", look.body);
    assert!(look.body.contains("Turn off email alerts"), "{}", look.body);
    assert!(auth.chat_mail_on(bob_user).expect("store"));
    // A changed link does nothing.
    let mut bad = token.to_owned().into_bytes();
    bad[10] = if bad[10] == b'0' { b'1' } else { b'0' };
    let bad = format!("/chat-mail/off?t={}", String::from_utf8(bad).expect("hex"));
    assert_eq!(call(addr, "GET", &bad, "", "").status, 410);
    assert_eq!(one_click(addr, &bad).status, 410);
    assert!(auth.chat_mail_on(bob_user).expect("store"));
    // The mail program's one click: no cookie, no form token.
    let done = one_click(addr, &target);
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(done.body.contains("Email alerts are off"), "{}", done.body);
    assert!(!auth.chat_mail_on(bob_user).expect("store"));
    let page = call(addr, "GET", "/account", &bob_s, "");
    assert!(page.body.contains("Turn email alerts on"), "{}", page.body);
    // Once, even after the wait again.
    std::thread::sleep(Duration::from_secs(35));
    assert_eq!(
        std::fs::read_dir(&outbox).expect("outbox").count(),
        1,
        "one mail"
    );
    drop(door);
}

/// A file sent the way the chat page sends one: `multipart/form-data` with
/// the conversation and the file, and the page's token in `X-CSRF-Token`.
fn send_file(addr: SocketAddr, cookie: &str, csrf: &str, conversation: &str, file: &[u8]) -> Got {
    let b = "wasptestboundary";
    let mut body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"conversation\"\r\n\r\n{conversation}\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut req = format!(
        "POST /chat/files HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nX-CSRF-Token: {csrf}\r\nContent-Type: multipart/form-data; boundary={b}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
fn a_batch_of_files_past_the_send_budget_is_refused_by_the_server() {
    // The page sends a dropped batch one file at a time and waits when
    // told to, but nothing it does is trusted: the server holds every file
    // to the same budget as messages, one by one.
    let data = temp_dir("file-batch");
    let (door, addr) = open_with(
        &data.0,
        "[api]\nenabled = true\n[chat]\nenabled = true\nrate = 1\nburst = 3\nedit_minutes = 7\n",
    );
    let (ann_s, bob_s) = (sign_in(addr, ANN), sign_in(addr, BOB));
    let (mut ann, _) = member(addr, &ann_s);
    let (_bob, bob_id) = member(addr, &bob_s);
    let hello = Client::connect(addr, &format!("Cookie: {ann_s}\r\n"))
        .expect("101")
        .next_op("conversations");
    // The page learns the edit window from the first frame.
    assert_eq!(n(&hello, "edit_minutes"), 7, "{hello:?}");
    let id = s(
        &ann.ask(&format!(r#"{{"op":"open","with":"{bob_id}"}}"#)),
        "id",
    );
    let csrf = call(addr, "GET", "/account/security", &ann_s, "").csrf();

    // A refused file says why and spends nothing; the next one still goes.
    let bad = send_file(addr, &ann_s, &csrf, &id, &[0, 1, 2, 3]);
    assert_eq!(bad.status, 415, "{}", bad.body);
    assert!(bad.body.contains("\"chat.file_type\""), "{}", bad.body);

    // The batch: in until the budget runs out, then a 429 that says how
    // long to wait, in the body and in `Retry-After`.
    let mut sent = 0;
    let started = Instant::now();
    let refused = loop {
        let r = send_file(addr, &ann_s, &csrf, &id, b"one of many\n");
        if r.status != 201 {
            break r;
        }
        sent += 1;
        // Three in the budget, plus one a second refilled meanwhile (a slow
        // runner can take over a second per upload).
        let refilled = started.elapsed().as_secs() + 1;
        assert!(
            sent <= 3 + refilled,
            "more files than the budget allows: {sent} in {:?}",
            started.elapsed()
        );
        assert!(sent < 30, "the budget never ran out");
    };
    assert!(sent >= 1, "none went before the budget ran out");
    assert_eq!(refused.status, 429, "{}", refused.body);
    let v = json::parse(&refused.body).expect("json");
    let e = v.get("error").expect("error");
    assert_eq!(s(e, "code"), "chat.slow_down");
    let wait = n(e, "retry_ms");
    assert!(wait > 0 && wait <= 1000, "{}", refused.body);
    let after = refused
        .fields
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .map(|(_, v)| v.clone())
        .expect("Retry-After");
    assert_eq!(after, "1", "{}", refused.body);

    // After the wait it goes again.
    std::thread::sleep(Duration::from_millis(wait as u64 + 50));
    let again = send_file(addr, &ann_s, &csrf, &id, b"after the wait\n");
    assert_eq!(again.status, 201, "{}", again.body);
    drop(door);
}
