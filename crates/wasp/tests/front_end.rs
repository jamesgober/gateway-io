//! Behind a front end (the start shim's `WASP_SOCKET`, or an application
//! server's `PORT`), the process stops when its front end lets go: standard
//! input closing, or the parent process dying. A new start on the same data
//! folder comes up even while the old process is still draining.
//!
//! Each process listens on its own Unix socket in the test's folder, so no
//! two tests (or runs) can ever want the same address.

#![cfg(all(unix, feature = "store-nex"))]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Every process this file starts is started under this lock. The tests
/// run at once, and on macOS a pipe is made first and only then marked
/// close-on-exec: a process another test starts in between keeps the
/// pipe's write end, so the wasp reading the other end never sees its
/// standard input close, and never stops.
static STARTING: Mutex<()> = Mutex::new(());

fn start<T>(go: impl FnOnce() -> T) -> T {
    let _one = STARTING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    go()
}

fn spawn(c: &mut Command) -> Child {
    start(|| c.spawn()).expect("spawn")
}

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn folder(tag: &str) -> Folder {
    let dir = std::env::temp_dir().join(format!("wasp-front-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let theme = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    std::fs::write(
        dir.join("wasp.conf"),
        format!(
            "[log]\nlevel = \"info\"\nfile = false\n\n[site]\nhosts = [\"localhost\"]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[content]\nstore = \"nex\"\n\n[auth]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n\n[gateway]\nworkers = 1\ndrain = \"3s\"\n",
            theme.display(),
            dir.join("data/nex").display()
        ),
    )
    .expect("config");
    Folder(dir)
}

/// Process `n`'s socket.
fn socket(dir: &Folder, n: u8) -> PathBuf {
    dir.0.join(format!("w{n}.sock"))
}

/// Keeps every folder the process makes (data, logs, ...) inside `dir`, so
/// tests running at once never share one, and nothing lands in the home
/// folder.
fn own_folders(c: &mut Command, dir: &Folder) {
    for kind in ["DATA", "CONFIG", "CACHE", "LOGS", "STATE", "RUNTIME"] {
        c.env(format!("WASP_{kind}_DIR"), dir.0.join("dirs").join(kind));
    }
}

/// Where process `n`'s standard error goes.
fn log_of(dir: &Folder, n: u8) -> PathBuf {
    dir.0.join(format!("wasp-{n}.log"))
}

fn wasp(dir: &Folder, n: u8) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_wasp"));
    c.current_dir(&dir.0)
        .env("WASP_SOCKET", socket(dir, n))
        .env_remove("PORT")
        .env("WASP_CONFIG", dir.0.join("wasp.conf"))
        .env_remove("WASP_ADMIN_PASSWORD")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(log_of(dir, n)).expect("log file"));
    own_folders(&mut c, dir);
    c
}

/// The end of a process's standard error, for a failure message.
fn tail(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// The end of a process's standard error without the lines that only say
/// a stop signal was ignored, for a failure message.
fn quiet_tail(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.contains("stop signal ignored"))
        .collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// `/ready`'s status, through a front end that names the client.
fn ready(socket: &Path) -> Option<u16> {
    let mut s = start(|| UnixStream::connect(socket)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    s.write_all(
        b"GET /ready HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.10\r\nConnection: close\r\n\r\n",
    )
    .ok()?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    std::str::from_utf8(buf.get(9..12)?).ok()?.parse().ok()
}

/// Whether the log holds a line with every one of `parts`, waiting up to
/// 5 s for it to be written.
fn logged(log: &Path, parts: &[&str]) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        if text.lines().any(|l| parts.iter().all(|p| l.contains(p))) {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_ready(socket: &Path, child: &mut Child, log: &Path) {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("wasp exited before it was ready: {status}\n{}", tail(log));
        }
        if ready(socket) == Some(200) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("wasp was not ready within 30s\n{}", tail(log));
}

fn wait_exit(child: &mut Child, within: Duration) -> Option<std::process::ExitStatus> {
    let until = Instant::now() + within;
    while Instant::now() < until {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// What a process that should have stopped is still doing: the end of its
/// log, its open files and where each of its threads waits (`sample` on
/// macOS, `/proc` elsewhere), so a failure says more than "it stops".
fn stuck(pid: u32, log: &Path) -> String {
    let run = |cmd: &str, args: &[&str]| {
        start(|| Command::new(cmd).args(args).stderr(Stdio::null()).output())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_else(|e| format!("({cmd}: {e})"))
    };
    let first = |text: String, n: usize| text.lines().take(n).collect::<Vec<_>>().join("\n");
    let pid_s = pid.to_string();
    let files = first(run("lsof", &["-n", "-P", "-p", &pid_s]), 80);
    // Who else is running: a process that kept the pipe would show here.
    let processes = run("ps", &["-A", "-o", "pid,ppid,etime,command"])
        .lines()
        .filter(|l| l.contains("wasp") || l.contains(" sh "))
        .take(40)
        .collect::<Vec<_>>()
        .join("\n");
    let threads = if cfg!(target_os = "macos") {
        per_thread(&run("sample", &[&pid_s, "1"]), 30)
    } else {
        let mut out = String::new();
        if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for t in tasks.flatten() {
                let read = |f: &str| {
                    std::fs::read_to_string(t.path().join(f))
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                };
                let stat = read("stat");
                let state = stat
                    .rsplit(") ")
                    .next()
                    .unwrap_or("")
                    .chars()
                    .next()
                    .unwrap_or('?');
                out.push_str(&format!(
                    "{} {} {state} wchan={}\n",
                    t.file_name().to_string_lossy(),
                    read("comm"),
                    read("wchan"),
                ));
            }
        }
        out
    };
    format!(
        "log:\n{}\nopen files:\n{files}\nprocesses:\n{processes}\nthreads:\n{threads}",
        tail(log)
    )
}

/// Every thread of a macOS `sample` report, each cut to its first `n`
/// lines: the whole report cut at a fixed length showed the first threads
/// only, and the one that kept the process up (the standard-input watcher,
/// the parent watcher) was past the cut. Thread names are listed first.
fn per_thread(sample: &str, n: usize) -> String {
    let is_head = |l: &str| {
        let t = l.trim_start();
        t.split_once(' ').is_some_and(|(count, rest)| {
            count.parse::<u32>().is_ok() && rest.starts_with("Thread_")
        })
    };
    let names: Vec<&str> = sample
        .lines()
        .filter(|l| is_head(l))
        .map(str::trim)
        .collect();
    let mut out = format!("{} threads:\n{}\n", names.len(), names.join("\n"));
    let mut kept = 0;
    let mut inside = false;
    for line in sample.lines() {
        if is_head(line) {
            inside = true;
            kept = 0;
        } else if line.trim().is_empty() {
            inside = false;
        }
        if inside && kept < n {
            out.push_str(line);
            out.push('\n');
            kept += 1;
        }
    }
    out
}

#[test]
fn a_stuck_report_names_every_thread_however_deep_the_first_ones_go() {
    let mut sample = String::from("Call graph:\n    1 Thread_1   DispatchQueue_1: main\n");
    for i in 0..500 {
        sample.push_str(&format!("    + 1 frame_{i}\n"));
    }
    sample.push_str("    1 Thread_2: wasp-stdin\n    + 1 read\n\nTotal number in stack:\n");
    let report = per_thread(&sample, 30);
    assert!(report.starts_with("2 threads:\n"), "{report}");
    assert!(
        report.contains("Thread_2: wasp-stdin\n    + 1 read\n"),
        "{report}"
    );
    assert!(
        report.contains("frame_28\n") && !report.contains("frame_29\n"),
        "{report}"
    );
    assert!(!report.contains("Total number"), "{report}");
}

/// Waits up to 20 s for the process to stop. One that doesn't is described
/// (see [`stuck`]) and killed, and the test fails with `what`.
fn stops(child: &mut Child, log: &Path, what: &str) -> std::process::ExitStatus {
    if let Some(status) = wait_exit(child, Duration::from_secs(20)) {
        return status;
    }
    let report = stuck(child.id(), log);
    let _ = child.kill();
    let _ = child.wait();
    panic!("{what} within 20s\n{report}");
}

fn alive(pid: u32) -> bool {
    start(|| {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
    })
    .is_ok_and(|s| s.success())
}

/// The statuses, in order, of the answers on one connection.
fn statuses(reply: &[u8]) -> Vec<u16> {
    reply
        .windows(9)
        .enumerate()
        .filter(|(_, w)| *w == b"HTTP/1.1 ")
        .filter_map(|(i, _)| {
            std::str::from_utf8(reply.get(i + 9..i + 12)?)
                .ok()?
                .parse()
                .ok()
        })
        .collect()
}

#[test]
fn a_get_with_a_body_is_answered_and_its_body_never_read_as_a_request() {
    let dir = folder("get-body");
    let mut child = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    let sock = socket(&dir, 1);
    wait_ready(&sock, &mut child, &log_of(&dir, 1));

    let fields = "Host: localhost\r\nX-Forwarded-For: 192.0.2.10\r\n";
    // The body is a request of its own: taken for one, it would be answered
    // with a 404.
    let inner = format!("GET /get-body-smuggled HTTP/1.1\r\n{fields}\r\n");
    let second = format!("GET /ready HTTP/1.1\r\n{fields}Connection: close\r\n\r\n");
    let head = format!("GET /ready HTTP/1.1\r\n{fields}Content-Type: text/plain\r\n");
    let cases = [
        (
            "Content-Length",
            format!("{head}Content-Length: {}\r\n\r\n{inner}", inner.len()),
        ),
        (
            "chunked",
            format!(
                "{head}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{inner}\r\n0\r\n\r\n",
                inner.len()
            ),
        ),
    ];
    for (kind, first) in cases {
        let mut s = start(|| UnixStream::connect(&sock)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let t = Instant::now();
        s.write_all(format!("{first}{second}").as_bytes())
            .expect("send");
        let mut reply = Vec::new();
        let _ = s.read_to_end(&mut reply);
        assert_eq!(
            statuses(&reply),
            [200, 200],
            "a GET with a {kind} body, then a GET: {}",
            String::from_utf8_lossy(&reply[..reply.len().min(600)])
        );
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "{kind}: took {:?}",
            t.elapsed()
        );
    }

    drop(child.stdin.take());
    let status = stops(&mut child, &log_of(&dir, 1), "it did not stop");
    assert!(status.success(), "{status}");
}

#[test]
fn closing_standard_input_stops_it_cleanly_and_a_restart_overlapping_the_drain_comes_up() {
    let dir = folder("stdin");
    let mut old = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 1), &mut old, &log_of(&dir, 1));
    assert!(
        logged(
            &log_of(&dir, 1),
            &[
                r#""front end""#,
                r#""stdin":"a pipe""#,
                r#""stdin_watched":true"#
            ]
        ),
        "the boot says standard input is watched\n{}",
        tail(&log_of(&dir, 1))
    );

    // The front end lets go; a new process starts at once on the same data
    // folder (and a socket of its own), while the old one is still stopping.
    drop(old.stdin.take());
    let mut new = spawn(wasp(&dir, 2).stdin(Stdio::piped()));

    let status = stops(&mut old, &log_of(&dir, 1), "the old process did not stop");
    assert!(
        status.success(),
        "a clean stop: {status}\n{}",
        tail(&log_of(&dir, 1))
    );
    wait_ready(&socket(&dir, 2), &mut new, &log_of(&dir, 2));

    drop(new.stdin.take());
    let status = stops(&mut new, &log_of(&dir, 2), "the new process did not stop");
    assert!(status.success(), "{status}");
    assert!(
        !dir.0.join("data/nex.crash-copies").exists(),
        "a restart overlapping a clean stop copies nothing\n{}",
        tail(&log_of(&dir, 2))
    );
}

/// Whether the database's folder holds the record of a clean close.
fn closed_cleanly(dir: &Folder) -> bool {
    dir.0.join("data/nex/CLOSED").exists()
}

fn crash_copies(dir: &Folder) -> usize {
    std::fs::read_dir(dir.0.join("data/nex.crash-copies")).map_or(0, |e| e.count())
}

#[test]
fn a_process_killed_with_the_database_open_has_it_copied_before_the_next_start() {
    let dir = folder("killed");
    let mut first = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 1), &mut first, &log_of(&dir, 1));
    assert!(!closed_cleanly(&dir), "no record while it runs");
    // Killed with the database open: the record is written only after the
    // close, so this is what a kill at any point before the close finished
    // leaves.
    first.kill().expect("kill");
    let _ = first.wait();
    assert!(!closed_cleanly(&dir), "a kill records no clean close");

    let mut second = spawn(wasp(&dir, 2).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 2), &mut second, &log_of(&dir, 2));
    assert!(
        logged(&log_of(&dir, 2), &["not closed cleanly", "copied to"]),
        "the start says it copied the folder\n{}",
        tail(&log_of(&dir, 2))
    );
    assert_eq!(crash_copies(&dir), 1, "one copy before the open");

    // A clean stop records it, and the next start copies nothing.
    drop(second.stdin.take());
    let status = stops(
        &mut second,
        &log_of(&dir, 2),
        "the second process did not stop",
    );
    assert!(status.success(), "{status}");
    assert!(closed_cleanly(&dir), "a clean stop records it");
    let mut third = spawn(wasp(&dir, 3).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 3), &mut third, &log_of(&dir, 3));
    drop(third.stdin.take());
    let status = stops(
        &mut third,
        &log_of(&dir, 3),
        "the third process did not stop",
    );
    assert!(status.success(), "{status}");
    assert_eq!(crash_copies(&dir), 1, "no copy after a clean stop");
    assert!(
        !std::fs::read_to_string(log_of(&dir, 3))
            .unwrap_or_default()
            .contains("copied to"),
        "{}",
        tail(&log_of(&dir, 3))
    );
}

/// Asks wasp to stop as a front end does (its standard input closes, then
/// SIGTERM), and then sends SIGTERM again every 2 ms until it ends, as a
/// host's service manager stopping the web server does to every process
/// left in its group a moment later.
fn stop_under_signals(child: &mut Child, dir: &Folder) -> (std::process::ExitStatus, Duration) {
    let pid = child.id().to_string();
    let term = || {
        let _ = Command::new("kill")
            .args(["-TERM", &pid])
            .stderr(Stdio::null())
            .status();
    };
    drop(child.stdin.take());
    term();
    let began = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return (status, began.elapsed());
        }
        // The Passenger shim's SIGKILL, `WASP_STOP_TIMEOUT` (20 s) after
        // its SIGTERM: whatever the stop has not closed by then stays open.
        if began.elapsed() >= Duration::from_secs(20) {
            let _ = child.kill();
            let status = child.wait().expect("wait");
            eprintln!(
                "killed at 20 s, as the shim would\n{}",
                quiet_tail(&log_of(dir, 1))
            );
            return (status, began.elapsed());
        }
        term();
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The database closed before the process ended, and the stop was noted as
/// clean: a signal after that may still end the process, which then loses
/// nothing.
fn closed_before_it_ended(dir: &Folder, status: std::process::ExitStatus, took: Duration) {
    assert!(
        closed_cleanly(dir) && logged(&log_of(dir, 1), &["the database closed cleanly"]),
        "the database closed before it ended ({status}, after {took:?})\n{}",
        quiet_tail(&log_of(dir, 1))
    );
    let record = std::fs::read_to_string(dir.0.join("data/last-run")).unwrap_or_default();
    assert!(record.contains("stopped "), "{record}\n{status}");
    assert!(
        status.success() || status.signal() == Some(15),
        "{status}\n{}",
        quiet_tail(&log_of(dir, 1))
    );
}

#[test]
fn a_second_stop_signal_while_it_stops_still_closes_the_database() {
    let dir = folder("sigterm-again");
    let mut child = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 1), &mut child, &log_of(&dir, 1));
    let (status, took) = stop_under_signals(&mut child, &dir);
    closed_before_it_ended(&dir, status, took);
}

/// A member's session cookie, signed in through `socket`.
fn sign_in(socket: &Path, email: &str, password: &str) -> String {
    let get = |cookie: &str| {
        ask(
            socket,
            &format!(
                "GET /sign-in HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.11\r\nX-Forwarded-Proto: https\r\n{cookie}Connection: close\r\n\r\n"
            ),
        )
    };
    let cookie_named = |fields: &[(String, String)], name: &str| {
        fields
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
            .find_map(|(_, v)| v.strip_prefix(&format!("{name}=")))
            .map(|v| format!("{name}={}", v.split(';').next().unwrap_or_default()))
    };
    let (status, fields, body) = get("");
    let pre = cookie_named(&fields, "__Host-nexpre")
        .unwrap_or_else(|| panic!("no pre cookie: {status} {fields:?}\n{body}"));
    let cookie = format!("Cookie: {pre}\r\n");
    let (status, _, page) = get(&cookie);
    assert_eq!(status, 200, "{page}");
    let encode = |v: &str| -> String {
        v.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let body = format!(
        "email={}&password={}&csrf_token={}",
        encode(email),
        encode(password),
        encode(&field(&page, "csrf_token"))
    );
    let (status, fields, said) = ask(
        socket,
        &format!(
            "POST /sign-in HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.11\r\nX-Forwarded-Proto: https\r\n{cookie}Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(status, 303, "{said}");
    cookie_named(&fields, "__Host-nex").expect("session")
}

/// An open chat connection through `socket`, for a member's `session`.
fn chat_socket(socket: &Path, session: &str) -> UnixStream {
    let mut s = start(|| UnixStream::connect(socket)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(
        format!(
            "GET /ws/chat HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.11\r\nX-Forwarded-Proto: https\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {session}\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("write");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    let head = String::from_utf8_lossy(&head);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    s
}

#[test]
fn a_stop_with_a_backup_running_and_chats_open_still_closes_the_database() {
    const PASSWORD: &str = "a long password for the chat";
    let dir = folder("sigterm-busy");
    let backup = dir.0.join("backup");
    let mut conf = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.0.join("wasp.conf"))
        .expect("config");
    write!(
        conf,
        "\n[chat]\nenabled = true\n\n[backup]\npath = \"{}\"\n",
        backup.display()
    )
    .expect("config");
    drop(conf);
    // A first run makes the master secret and a backup.
    let mut first = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 1), &mut first, &log_of(&dir, 1));
    drop(first.stdin.take());
    assert!(wait_exit(&mut first, Duration::from_secs(30)).is_some_and(|s| s.success()));
    // A member, and enough posts that the next backup takes a while.
    {
        use wasp::content::ContentStore as _;
        let db = wasp::nex::NexDb::open_beside_secret(&dir.0.join("data/nex")).expect("open");
        wasp::nex::NexAuth::new(db.clone())
            .add_account("member@example.com", "Member", "member", Some(PASSWORD))
            .expect("account");
        let store = wasp::nex::NexStore::new(db.clone());
        let body = "a few words of a post ".repeat(12000);
        for n in 0..BUSY_POSTS {
            store
                .put(&wasp::content::Stored {
                    kind: "post".into(),
                    slug: format!("post-{n}"),
                    title: format!("Post {n}"),
                    summary: String::new(),
                    body: format!("{n} {body}"),
                    date: "2026-12-26".into(),
                    meta: wasp::content::Meta::default(),
                    fields: Vec::new(),
                    publish: wasp::content::Publish::default(),
                })
                .expect("post");
        }
        drop(store);
        db.close(Duration::from_secs(5)).expect("closed");
    }
    // A backup a stop cut short leaves its scratch folder: the next start
    // backs up beside the start instead of before it.
    std::fs::create_dir_all(backup.join("nex.reading/core")).expect("scratch");
    std::fs::write(log_of(&dir, 1), b"").expect("log");
    let mut child = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 1), &mut child, &log_of(&dir, 1));
    let session =
        std::panic::catch_unwind(|| sign_in(&socket(&dir, 1), "member@example.com", PASSWORD))
            .unwrap_or_else(|_| panic!("sign-in\n{}", quiet_tail(&log_of(&dir, 1))));
    let chats: Vec<UnixStream> = (0..3)
        .map(|_| chat_socket(&socket(&dir, 1), &session))
        .collect();
    // Usually the backup beside the start is still running here, but a fast
    // machine may have finished it: the close must hold either way, so this
    // is said, not asserted. A pass that outlasts the stop's time for sure
    // is tested in `close`, with a store read slowly.
    if !backup.join("BACKUP-RUNNING").exists() {
        eprintln!("the backup beside the start ended before the stop");
    }
    let (status, took) = stop_under_signals(&mut child, &dir);
    drop(chats);
    closed_before_it_ended(&dir, status, took);
}

/// Posts written before [`a_stop_with_a_backup_running_and_chats_open_still_closes_the_database`]
/// starts the site, so its first backup is still running at the stop.
const BUSY_POSTS: usize = 30;

#[test]
fn a_parent_that_dies_takes_it_down() {
    let dir = folder("parent");
    // A stand-in front end: a shell that starts wasp (standard input from
    // /dev/null, so only the parent watch can stop it), prints its pid, and
    // waits. Killing the shell hands wasp to another parent.
    let log = log_of(&dir, 1);
    let first = socket(&dir, 1);
    let mut sh = Command::new("sh");
    sh.arg("-c")
        .arg("\"$0\" < /dev/null 2> \"$1\" & echo $!; wait")
        .arg(env!("CARGO_BIN_EXE_wasp"))
        .arg(&log)
        .current_dir(&dir.0)
        .env("WASP_SOCKET", &first)
        .env_remove("PORT")
        .env("WASP_CONFIG", dir.0.join("wasp.conf"))
        .env_remove("WASP_ADMIN_PASSWORD")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    own_folders(&mut sh, &dir);
    let mut shell = spawn(&mut sh);
    let mut line = String::new();
    let mut out = shell.stdout.take().expect("stdout");
    let mut byte = [0u8; 1];
    while out.read(&mut byte).is_ok_and(|n| n == 1) && byte[0] != b'\n' {
        line.push(char::from(byte[0]));
    }
    let pid: u32 = line.trim().parse().expect("pid");
    let until = Instant::now() + Duration::from_secs(30);
    while ready(&first) != Some(200) {
        assert!(Instant::now() < until, "wasp was not ready within 30s");
        assert!(
            alive(pid),
            "wasp exited before it was ready\n{}",
            tail(&log)
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(
        logged(
            &log,
            &[
                r#""front end""#,
                r#""stdin_watched":false"#,
                r#""parent_watched":true"#
            ]
        ),
        "the boot says only the parent is watched\n{}",
        tail(&log)
    );

    shell.kill().expect("kill the parent");
    let _ = shell.wait();
    let until = Instant::now() + Duration::from_secs(20);
    while alive(pid) {
        assert!(
            Instant::now() < until,
            "wasp {pid} still runs 20s after its parent died\n{}",
            stuck(pid, &log)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // The lock went with it: a new start on the same data folder comes up.
    let mut next = spawn(wasp(&dir, 2).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 2), &mut next, &log_of(&dir, 2));
    drop(next.stdin.take());
    stops(&mut next, &log_of(&dir, 2), "the next process did not stop");
}

/// One request through process `n`'s socket: the status, the head's
/// fields and the body.
fn ask(socket: &Path, request: &str) -> (u16, Vec<(String, String)>, String) {
    let mut s = start(|| UnixStream::connect(socket)).expect("connect");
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
    (status, fields, body.to_owned())
}

/// The value of hidden field `name` on a page.
fn field(body: &str, name: &str) -> String {
    let key = format!("name=\"{name}\" value=\"");
    let at = body.find(&key).expect("field") + key.len();
    body[at..at + body[at..].find('"').expect("end")].to_owned()
}

/// One submission of the `waitlist` form through `socket`.
fn submit_waitlist(socket: &Path, email: &str) {
    let get = |cookie: &str| {
        ask(
            socket,
            &format!(
                "GET /form/waitlist HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.10\r\n{cookie}Connection: close\r\n\r\n"
            ),
        )
    };
    let (status, fields, _) = get("");
    assert_eq!(status, 303, "the pre-session cookie first");
    let pre = fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
        .find_map(|(_, v)| v.strip_prefix("__Host-nexpre="))
        .map(|v| format!("__Host-nexpre={}", v.split(';').next().unwrap_or_default()))
        .expect("pre cookie");
    let cookie = format!("Cookie: {pre}\r\n");
    let (status, _, page) = get(&cookie);
    assert_eq!(status, 200, "{page}");
    std::thread::sleep(Duration::from_millis(3100));
    let encode = |v: &str| -> String {
        v.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let body = format!(
        "f_email={}&website=&ticket={}&csrf_token={}",
        encode(email),
        encode(&field(&page, "ticket")),
        encode(&field(&page, "csrf_token"))
    );
    let (status, _, said) = ask(
        socket,
        &format!(
            "POST /form/waitlist HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.10\r\n{cookie}Sec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(status, 303, "{said}");
}

/// Where the database's commit log starts: 0 until a checkpoint drops its
/// first records (wal-db's `head` marker, an 8-byte offset).
fn log_start(dir: &Folder) -> u64 {
    std::fs::read(dir.0.join("data/nex/core/log/head"))
        .ok()
        .and_then(|b| b.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()))
        .map_or(0, u64::from_le_bytes)
}

#[test]
fn a_form_added_to_a_trimmed_database_survives_a_kill_after_its_first_submission() {
    let dir = folder("form-killed");
    // A database that has run and stopped cleanly: its log starts past 1.
    let mut first = spawn(wasp(&dir, 1).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 1), &mut first, &log_of(&dir, 1));
    drop(first.stdin.take());
    let status = stops(
        &mut first,
        &log_of(&dir, 1),
        "the first process did not stop",
    );
    assert!(status.success(), "{status}");
    assert!(closed_cleanly(&dir));
    assert!(
        log_start(&dir) > 0,
        "the clean close dropped the log's start"
    );

    // The form declared; one submission, then a kill before any close.
    let conf = dir.0.join("wasp.conf");
    let mut text = std::fs::read_to_string(&conf).expect("config");
    text.push_str("\n[form.waitlist.fields.email]\ntype = \"email\"\nrequired = true\n");
    std::fs::write(&conf, text).expect("config");
    let mut second = spawn(wasp(&dir, 2).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 2), &mut second, &log_of(&dir, 2));
    submit_waitlist(&socket(&dir, 2), "ann@example.com");
    second.kill().expect("kill");
    let _ = second.wait();
    assert!(!closed_cleanly(&dir), "a kill records no clean close");

    // It starts again, takes a second submission, and stops cleanly.
    let mut third = spawn(wasp(&dir, 3).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 3), &mut third, &log_of(&dir, 3));
    submit_waitlist(&socket(&dir, 3), "bo@example.com");
    drop(third.stdin.take());
    let status = stops(
        &mut third,
        &log_of(&dir, 3),
        "the third process did not stop",
    );
    assert!(status.success(), "{status}\n{}", tail(&log_of(&dir, 3)));

    // And once more, with both submissions there.
    let mut fourth = spawn(wasp(&dir, 4).stdin(Stdio::piped()));
    wait_ready(&socket(&dir, 4), &mut fourth, &log_of(&dir, 4));
    drop(fourth.stdin.take());
    let status = stops(
        &mut fourth,
        &log_of(&dir, 4),
        "the fourth process did not stop",
    );
    assert!(status.success(), "{status}");
    let secret = dir.0.join("data/gate.key");
    let key = secret.exists().then(|| {
        let master = wasp::secret::read_or_create(&secret).expect("secret");
        wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key")
    });
    let db = wasp::nex::NexDb::open_keyed(
        &dir.0.join("data/nex"),
        Duration::from_secs(5),
        key.as_deref(),
    )
    .expect("opens");
    let kept = wasp::nex::NexAuth::new(db.clone())
        .submissions("waitlist", 10)
        .expect("kept");
    let emails: Vec<&str> = kept.iter().map(|s| s.values[0].1.as_str()).collect();
    assert_eq!(emails, ["bo@example.com", "ann@example.com"], "{kept:?}");
    let _ = db.close(Duration::from_secs(5));
}
