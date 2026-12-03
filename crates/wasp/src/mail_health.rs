//! Whether the site's mail gets out. Two things say it doesn't: `sendmail`
//! refusing a mail, and a bounce: the report the mail server sends back to
//! the account the site runs as when another server turns a mail away (on
//! cPanel it lands in `~/mail`). The admin status page shows the latest of
//! either, so a confirmation mail that never arrives is seen.
//!
//! Every mail the site sends has a `Message-ID` of its own (`<wasp.…@…>`),
//! and a bounce quotes the mail it returns; a bounce of an older mail is
//! known by its `From` line.
//!
//! [`reverse_dns`] says whether this server's address has a reverse name
//! that points back to it, which large mail services require.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How far back bounces count.
const BOUNCE_WINDOW_MS: u64 = 7 * 24 * 3_600_000;
/// The most report files read in one look, the newest first.
const MAX_FILES: usize = 500;
/// The most of one file read: a report quotes only the start of the mail.
const MAX_READ: u64 = 256 * 1024;
/// How often the mailbox is looked at, at most.
const LOOK_EVERY_MS: u64 = 60_000;
/// How long a mail goes without coming back before it counts as sent.
const QUIET_MS: u64 = 10 * 60_000;

/// A mail that came back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bounce {
    /// When the report came, in ms since the epoch.
    pub at_ms: u64,
    /// Who it was for.
    pub to: String,
    /// What the other server said, on one line.
    pub why: String,
}

#[derive(Default)]
struct State {
    /// The last time `sendmail` took a mail, and the last time it refused
    /// one, with why.
    sent_ms: u64,
    failed: Option<(u64, String)>,
    /// The last look at the mailbox, what it found, and the reports already
    /// told in the log.
    looked_ms: u64,
    bounces: Vec<Bounce>,
    told: Vec<String>,
}

static STATE: Mutex<State> = Mutex::new(State {
    sent_ms: 0,
    failed: None,
    looked_ms: 0,
    bounces: Vec::new(),
    told: Vec::new(),
});
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A `Message-ID` for a mail from `from` (`Name <me@example.com>`).
#[must_use]
pub fn message_id(from: &str) -> String {
    let domain = from
        .rsplit_once('@')
        .map(|(_, d)| d.trim_end_matches('>').trim())
        .filter(|d| {
            !d.is_empty()
                && d.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        })
        .unwrap_or("localhost");
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "<wasp.{:x}.{:x}.{n:x}@{domain}>",
        now_ms(),
        std::process::id()
    )
}

/// `sendmail` took a mail.
pub fn sent() {
    state().sent_ms = now_ms();
}

/// `sendmail` refused a mail, for `why`.
pub fn failed(why: &str) {
    state().failed = Some((now_ms(), one_line(why, 300)));
}

/// What the status page says about mail: whether it is failing, and in
/// words. `bounces` is the mailbox reports land in, when there is one; it
/// is looked at once a minute at most.
#[must_use]
pub fn report(from: &str, bounces: Option<&Path>) -> (bool, String) {
    let now = now_ms();
    if let Some(dir) = bounces {
        let due = {
            let s = state();
            now.saturating_sub(s.looked_ms) >= LOOK_EVERY_MS
        };
        if due {
            look(dir, from, now);
        }
    }
    describe(&state(), now)
}

/// The words of [`report`] for `s` at `now`. A bounce stops counting once a
/// later mail has gone out and [`QUIET_MS`] passed with nothing back, so the
/// page says the mail works again soon after the cause is fixed.
fn describe(s: &State, now: u64) -> (bool, String) {
    let failed = s.failed.as_ref().filter(|(at, _)| *at > s.sent_ms);
    if let Some((at, why)) = failed {
        return (
            true,
            format!(
                "Mail is failing: the last mail was not sent ({}): {why}",
                stamp(*at)
            ),
        );
    }
    if let Some(b) = s.bounces.first() {
        if s.sent_ms > b.at_ms && now.saturating_sub(s.sent_ms) >= QUIET_MS {
            return (
                false,
                format!(
                    "The last mail went out {}; none came back since. Before it, a mail to {} came back ({}): {}",
                    stamp(s.sent_ms),
                    b.to,
                    stamp(b.at_ms),
                    b.why
                ),
            );
        }
        let more = s.bounces.len() - 1;
        return (
            true,
            format!(
                "Mail is failing: a mail to {} came back ({}): {}{}",
                b.to,
                stamp(b.at_ms),
                b.why,
                if more == 0 {
                    String::new()
                } else {
                    format!(" ({more} more in the last 7 days)")
                }
            ),
        );
    }
    if s.sent_ms > 0 {
        return (
            false,
            format!(
                "The last mail went out {}; none came back.",
                stamp(s.sent_ms)
            ),
        );
    }
    (
        false,
        "No mail sent since the site started; none came back.".to_owned(),
    )
}

/// Looks at the mailbox a few minutes after a mail went out, and says a
/// bounce in the log.
pub fn look_later(from: String, bounces: Option<PathBuf>) {
    let Some(dir) = bounces else { return };
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(180));
        look(&dir, &from, now_ms());
    });
}

fn look(dir: &Path, from: &str, now: u64) {
    let found = scan(dir, from, now);
    let mut s = state();
    s.looked_ms = now;
    for b in &found {
        let key = format!("{}|{}", b.at_ms, b.to);
        if !s.told.contains(&key) {
            crate::events::warn(format!("a mail to {} came back: {}", b.to, b.why));
            s.told.push(key);
        }
    }
    if s.told.len() > 1000 {
        let cut = s.told.len() - 1000;
        s.told.drain(..cut);
    }
    s.bounces = found;
}

/// The bounces of this site's mail in the maildir `dir` (its `new` and
/// `cur`), the newest first.
#[must_use]
pub fn scan(dir: &Path, from: &str, now: u64) -> Vec<Bounce> {
    let mut files: Vec<(u64, PathBuf)> = Vec::new();
    for sub in ["new", "cur"] {
        let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            if !meta.is_file() || meta.len() > 4 * MAX_READ {
                continue;
            }
            let at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            if now.saturating_sub(at) <= BOUNCE_WINDOW_MS {
                files.push((at, e.path()));
            }
        }
    }
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    files.truncate(MAX_FILES);
    let mut out = Vec::new();
    for (at, path) in files {
        use std::io::Read as _;
        let Ok(f) = std::fs::File::open(&path) else {
            continue;
        };
        let mut bytes = Vec::new();
        if f.take(MAX_READ).read_to_end(&mut bytes).is_err() {
            continue;
        }
        if let Some((to, why)) = parse(&String::from_utf8_lossy(&bytes), from) {
            out.push(Bounce { at_ms: at, to, why });
        }
    }
    out
}

/// Who a delivery report is about and what the other server said, when it
/// is a failure report of a mail from `from` (or with one of this site's
/// `Message-ID`s).
#[must_use]
pub fn parse(text: &str, from: &str) -> Option<(String, String)> {
    let head_end = text.find("\n\n").or_else(|| text.find("\r\n\r\n"))?;
    let head = &text[..head_end];
    let is_report = header(head, "content-type").is_some_and(|v| {
        let v = v.to_ascii_lowercase();
        v.contains("multipart/report") && v.contains("delivery-status")
    }) || header(head, "x-failed-recipients").is_some();
    if !is_report {
        return None;
    }
    let body = &text[head_end..];
    let ours = body.contains("<wasp.")
        || body.lines().any(|l| {
            l.get(..5).is_some_and(|k| k.eq_ignore_ascii_case("from:"))
                && l.get(5..).is_some_and(|v| v.trim() == from.trim())
        });
    if !ours {
        return None;
    }
    // A delay warning is not a failure.
    let failed = !body
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("action: delayed"));
    if !failed {
        return None;
    }
    let to = header(head, "x-failed-recipients")
        .map(|v| v.split(',').next().unwrap_or_default().trim().to_owned())
        .or_else(|| {
            field(body, "final-recipient")
                .map(|v| v.rsplit(';').next().unwrap_or_default().trim().to_owned())
        })
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "someone".to_owned());
    let why = field(body, "diagnostic-code")
        .map(|v| {
            v.split_once(';')
                .map_or(v.clone(), |(_, r)| r.trim().to_owned())
        })
        .or_else(|| field(body, "status").map(|s| format!("status {s}")))
        .unwrap_or_else(|| "the other server gave no reason".to_owned());
    Some((one_line(&to, 200), one_line(&why, 300)))
}

/// A header's value in `head`, its folded lines joined.
fn header(head: &str, name: &str) -> Option<String> {
    field(head, name)
}

/// The first `name: value` line in `text`, with the lines that continue it
/// (they start with a space or a tab).
fn field(text: &str, name: &str) -> Option<String> {
    let mut lines = text.lines();
    while let Some(l) = lines.next() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case(name) || k.starts_with([' ', '\t']) {
            continue;
        }
        let mut value = v.trim().to_owned();
        for more in lines.by_ref() {
            if more.starts_with([' ', '\t']) {
                value.push(' ');
                value.push_str(more.trim());
            } else {
                break;
            }
        }
        return Some(value);
    }
    None
}

/// `text` on one line, its runs of space made one, at most `max`
/// characters, controls dropped.
fn one_line(text: &str, max: usize) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let joined = words.join(" ");
    let mut out: String = joined
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect();
    if joined.chars().count() > max {
        out.push('…');
    }
    out
}

fn stamp(ms: u64) -> String {
    crate::site_account::when(UNIX_EPOCH + Duration::from_millis(ms))
}

/// Where bounces land: `mail.bounces` when set (empty turns it off), else
/// `~/mail` when it is a maildir (cPanel's), else none.
#[must_use]
pub fn bounces_dir(configured: Option<&str>) -> Option<PathBuf> {
    match configured.map(str::trim) {
        Some("") => None,
        Some(p) => Some(PathBuf::from(p)),
        None => {
            let home = std::env::var_os("HOME")?;
            let dir = Path::new(&home).join("mail");
            dir.join("new").is_dir().then_some(dir)
        }
    }
}

/// Whether this server's address, the one it reaches the internet from,
/// has a reverse name that points back to it: `None` when it does, else
/// what is wrong, in words. Looked up through the first name server in
/// `/etc/resolv.conf`; `None` too when there is none to ask (no network,
/// not Unix-like).
#[must_use]
pub fn reverse_dns() -> Option<String> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
    // Connecting a UDP socket sends nothing; it only picks the address.
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:25").ok()?;
    let IpAddr::V4(ip) = probe.local_addr().ok()?.ip() else {
        return None;
    };
    if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
        return None;
    }
    let resolv = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let server: IpAddr = resolv
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .find_map(|a| a.trim().parse().ok())?;
    let o = ip.octets();
    let name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    socket.connect(SocketAddr::new(server, 53)).ok()?;
    let id = u16::try_from(std::process::id() & 0xffff).unwrap_or(0x5a5a);
    socket.send(&ptr_query(id, &name)).ok()?;
    let mut buf = [0u8; 1500];
    let n = socket.recv(&mut buf).ok()?;
    let answer = match ptr_answer(&buf[..n], id) {
        Some(PtrAnswer::Name(n)) => n,
        Some(PtrAnswer::None) => {
            return Some(format!(
                "{ip} has no reverse DNS name (PTR record); Gmail and other large mail services turn its mail away. Ask whoever runs the server's address (the host or data centre) to set one that names this server."
            ));
        }
        None => return None,
    };
    let back = (answer.as_str(), 0)
        .to_socket_addrs()
        .map(|a| a.map(|s| s.ip()).collect::<Vec<_>>())
        .unwrap_or_default();
    if back.contains(&IpAddr::V4(ip)) {
        None
    } else {
        Some(format!(
            "{ip}'s reverse DNS name is {answer}, but {answer} does not point back to {ip}; large mail services turn its mail away. Set an A record for {answer} to {ip}, or change the reverse name."
        ))
    }
}

/// A DNS query for the PTR record of `name`.
fn ptr_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(u8::try_from(label.len()).unwrap_or(0));
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 12, 0, 1]);
    q
}

#[derive(Debug, PartialEq, Eq)]
enum PtrAnswer {
    Name(String),
    /// The server answered: there is none.
    None,
}

/// The name in a DNS answer to [`ptr_query`]; `None` for an answer that
/// isn't one.
fn ptr_answer(msg: &[u8], id: u16) -> Option<PtrAnswer> {
    if msg.len() < 12 || msg[..2] != id.to_be_bytes() || msg[2] & 0x80 == 0 {
        return None;
    }
    let rcode = msg[3] & 0x0f;
    let questions = u16::from_be_bytes([msg[4], msg[5]]);
    let answers = u16::from_be_bytes([msg[6], msg[7]]);
    if rcode == 3 {
        return Some(PtrAnswer::None);
    }
    if rcode != 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(msg, at)? + 4;
    }
    for _ in 0..answers {
        at = skip_name(msg, at)?;
        let kind = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
        let len = usize::from(u16::from_be_bytes([*msg.get(at + 8)?, *msg.get(at + 9)?]));
        let data = at + 10;
        if kind == 12 {
            let name = read_name(msg, data)?;
            return Some(PtrAnswer::Name(name));
        }
        at = data + len;
    }
    Some(PtrAnswer::None)
}

fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)?;
        if len == 0 {
            return Some(at + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        at += 1 + usize::from(len);
    }
}

fn read_name(msg: &[u8], mut at: usize) -> Option<String> {
    let mut labels: Vec<String> = Vec::new();
    for _ in 0..64 {
        let len = *msg.get(at)?;
        if len == 0 {
            return Some(labels.join("."));
        }
        if len & 0xc0 == 0xc0 {
            at = usize::from(u16::from_be_bytes([len & 0x3f, *msg.get(at + 1)?]));
            continue;
        }
        let label = msg.get(at + 1..at + 1 + usize::from(len))?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        at += 1 + usize::from(len);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: &str = "wchat <no-reply@chat.example.com>";

    fn bounce(original_from: &str, action: &str) -> String {
        format!(
            "Return-path: <>\nX-Failed-Recipients: ann@gmail.example\nAuto-Submitted: auto-replied\nFrom: Mail Delivery System <Mailer-Daemon@mx.example.com>\nContent-Type: multipart/report; report-type=delivery-status; boundary=b1\nSubject: Mail delivery failed: returning message to sender\n\n--b1\nContent-type: text/plain\n\n  ann@gmail.example\n    host gmail-smtp-in.l.google.com said:\n    550-5.7.25 no PTR\n\n--b1\nContent-type: message/delivery-status\n\nReporting-MTA: dns; mx.example.com\n\nAction: {action}\nFinal-Recipient: rfc822;ann@gmail.example\nStatus: 5.0.0\nDiagnostic-Code: smtp; 550-5.7.25 [192.0.2.7] The IP address sending this message does not have a\n 550-5.7.25 PTR record setup.\n\n--b1\nContent-type: message/rfc822\n\nFrom: {original_from}\nTo: ann@gmail.example\nSubject: Confirm your email\n\n--b1--\n"
        )
    }

    #[test]
    fn a_bounce_of_our_mail_is_read() {
        let got = parse(&bounce(FROM, "failed"), FROM).expect("ours");
        assert_eq!(got.0, "ann@gmail.example");
        assert_eq!(
            got.1,
            "550-5.7.25 [192.0.2.7] The IP address sending this message does not have a 550-5.7.25 PTR record setup."
        );
        // Someone else's mail, a delay, and a plain mail are not ours to tell.
        assert_eq!(parse(&bounce("Other <x@y.example>", "failed"), FROM), None);
        assert_eq!(parse(&bounce(FROM, "delayed"), FROM), None);
        assert_eq!(
            parse(&format!("From: {FROM}\nSubject: hi\n\nhello\n"), FROM),
            None
        );
        // Known by our Message-ID too.
        let by_id = bounce("Other <x@y.example>", "failed").replace(
            "Subject: Confirm",
            "Message-ID: <wasp.1.2.3@chat.example.com>\nSubject: Confirm",
        );
        assert!(parse(&by_id, FROM).is_some());
    }

    #[test]
    fn bounces_are_found_in_a_maildir_newest_first() {
        let dir = std::env::temp_dir().join(format!("wasp-bounces-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("new")).expect("new");
        std::fs::create_dir_all(dir.join("cur")).expect("cur");
        std::fs::write(dir.join("new").join("1"), bounce(FROM, "failed")).expect("write");
        std::fs::write(dir.join("cur").join("2"), "From: a@b\n\nnot a report\n").expect("write");
        let found = scan(&dir, FROM, now_ms());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].to, "ann@gmail.example");
        // Older than a week: not counted.
        assert!(scan(&dir, FROM, now_ms() + 8 * 24 * 3_600_000).is_empty());
        assert!(scan(&dir.join("none"), FROM, now_ms()).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn message_ids_are_ours_and_differ() {
        let a = message_id(FROM);
        let b = message_id(FROM);
        assert!(
            a.starts_with("<wasp.") && a.ends_with("@chat.example.com>"),
            "{a}"
        );
        assert_ne!(a, b);
        assert!(message_id("broken").ends_with("@localhost>"));
    }

    #[test]
    fn a_bounce_stops_counting_once_later_mail_gets_through() {
        let bounce = Bounce {
            at_ms: 1_000_000,
            to: "a@example.com".into(),
            why: "550 no PTR".into(),
        };
        let mut s = State {
            bounces: vec![bounce],
            ..State::default()
        };
        assert!(describe(&s, 2_000_000).0, "a bounce and nothing since");
        s.sent_ms = 1_500_000;
        assert!(
            describe(&s, 1_600_000).0,
            "sent since, but too soon to tell"
        );
        let (bad, words) = describe(&s, 1_500_000 + QUIET_MS);
        assert!(!bad, "{words}");
        assert!(words.contains("none came back since") && words.contains("550 no PTR"));
        s.failed = Some((1_700_000, "sendmail: 75".into()));
        assert!(describe(&s, 9_000_000).0, "a refusal after the last send");
    }

    #[test]
    fn a_ptr_answer_is_read() {
        let q = ptr_query(0x1234, "7.2.0.192.in-addr.arpa");
        // The answer: the question again, then a PTR record pointing at
        // the question's name (compressed) and a name of its own.
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60]);
        let target: &[u8] = b"\x04mail\x07example\x03com\x00";
        a.extend_from_slice(&u16::try_from(target.len()).expect("len").to_be_bytes());
        a.extend_from_slice(target);
        assert_eq!(
            ptr_answer(&a, 0x1234),
            Some(PtrAnswer::Name("mail.example.com".to_owned()))
        );
        assert_eq!(ptr_answer(&a, 0x9999), None, "another query's answer");
        let mut none = q.clone();
        none[2] = 0x81;
        none[3] = 0x83;
        assert_eq!(ptr_answer(&none, 0x1234), Some(PtrAnswer::None));
        let mut empty = q;
        empty[2] = 0x81;
        empty[3] = 0x80;
        assert_eq!(ptr_answer(&empty, 0x1234), Some(PtrAnswer::None));
        assert_eq!(ptr_answer(&[1, 2, 3], 0x1234), None);
    }

    #[test]
    fn the_bounces_folder_follows_the_setting() {
        assert_eq!(bounces_dir(Some("")), None);
        assert_eq!(
            bounces_dir(Some("/srv/mail")),
            Some(PathBuf::from("/srv/mail"))
        );
    }
}
