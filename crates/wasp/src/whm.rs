//! The WHM page: every WASP install on the server, for root, read-only.
//!
//! `wasp whm list` runs as root (from the page's CGI). It reads cPanel's own
//! files for the accounts (`/etc/trueuserowners`, `/etc/trueuserdomains`,
//! `/var/cpanel/users/<user>`), never an account's files: an account
//! controls everything in its home, and root reading there would follow
//! its links. For each account it runs `wasp whm probe <home>` as that
//! account (`runuser`), eight at a time, each with [`PROBE_WAIT`] and
//! [`PROBE_MAX`] bytes of output at most, and puts what comes back in one
//! table. What a probe says is untrusted text: parsed as JSON, and escaped
//! in the page.
//!
//! `wasp whm probe <home>` runs as the account and prints one line of JSON:
//! its uid and, for each install in the home (a folder there with a `wasp`
//! and a `wasp.conf`, as on the cPanel page), its sites and whether each
//! answers `/ready`, the running process's numbers from the admin socket,
//! and its app bundles as `wasp.conf` names them. It runs nothing of the
//! account's.
//!
//! The page changes nothing: it has no buttons and no forms.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::api::Obj;
use crate::cpanel::{Install, esc, installs, utc};
use crate::install::unix::{passwd, sys};
use crate::json::{self, Value};

/// How long one account's probe may take before it is killed.
pub const PROBE_WAIT: Duration = Duration::from_secs(5);
/// The most a probe may print, in bytes.
pub const PROBE_MAX: usize = 64 * 1024;
/// Probes run at once.
const AT_ONCE: usize = 8;
/// How long a probe waits for an admin socket, and for a site's `/ready`.
const ASK_WAIT: Duration = Duration::from_secs(2);

/// `wasp whm <list | probe <home>>`.
#[must_use]
pub fn command(args: &[String]) -> ExitCode {
    let root = wasp_core::suite::sys::process::is_elevated().unwrap_or(false);
    match args.first().map(String::as_str) {
        Some("list") if root => {
            let page = list();
            print!("{page}");
            ExitCode::SUCCESS
        }
        Some("list") => {
            crate::errln!("wasp whm list reads every account: run it as root.");
            ExitCode::from(77)
        }
        // Never as root: it reads an account's files.
        Some("probe") if root => {
            crate::errln!("wasp whm probe reads an account's files: run it as that account.");
            ExitCode::from(77)
        }
        Some("probe") => match args.get(1) {
            Some(home) => {
                println!("{}", probe(Path::new(home)));
                ExitCode::SUCCESS
            }
            None => {
                crate::errln!("usage: wasp whm probe <home>");
                ExitCode::from(64)
            }
        },
        _ => {
            crate::errln!("usage: wasp whm list | wasp whm probe <home>");
            ExitCode::from(64)
        }
    }
}

// ---- The probe, as the account -------------------------------------------

/// What the account's installs say, as one line of JSON.
#[must_use]
pub fn probe(home: &Path) -> String {
    let uid = fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid());
    let found: Vec<String> = installs(home)
        .iter()
        .map(|d| install_json(&Install::read(d)))
        .collect();
    Obj::new()
        .num("uid", u64::from(uid))
        .raw("installs", &crate::api::list(found))
        .end()
}

fn install_json(i: &Install) -> String {
    let o = Obj::new()
        .str("folder", &i.dir.to_string_lossy())
        .str("name", &i.name);
    if let Some(why) = &i.problem {
        return o.str("problem", why).end();
    }
    let sites: Vec<String> = i
        .sites
        .iter()
        .map(|name| {
            let code = crate::install::unix::status(name, "/ready", &["--max-time", "2"]);
            Obj::new()
                .str("name", name)
                .num("ready", u64::from(code))
                .end()
        })
        .collect();
    let mut o = o.raw("sites", &crate::api::list(sites));
    let status = i
        .socket
        .as_ref()
        .and_then(|s| {
            crate::admin_socket::ask_within(s, &crate::admin_socket::status_request(), ASK_WAIT)
        })
        .and_then(|(ok, said)| ok.then(|| json::parse(&said).ok()).flatten());
    match status {
        Some(s) => {
            let num = |k: &str| {
                s.get(k)
                    .and_then(Value::as_int)
                    .and_then(|n| u64::try_from(n).ok())
            };
            let text = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or_default();
            o = o.raw("running", "true").str("version", text("version"));
            for k in ["uptime_s", "memory", "per_minute"] {
                if let Some(n) = num(k) {
                    o = o.num(k, n);
                }
            }
            o = o.str("last_start", text("last_start"));
        }
        None => o = o.raw("running", "false"),
    }
    o.raw("apps", &crate::api::list(apps_of(&i.dir))).end()
}

/// The app bundles `wasp.conf` names: each one's profile, app and version.
fn apps_of(dir: &Path) -> Vec<String> {
    #[cfg(feature = "apps")]
    {
        let Ok(text) = fs::read_to_string(dir.join("wasp.conf")) else {
            return Vec::new();
        };
        let Ok(config) = crate::install::unix::read_config(&dir.join("wasp.conf")) else {
            return Vec::new();
        };
        config
            .keys("host")
            .into_iter()
            .filter_map(|profile| {
                let (_, _, app, version) = crate::app::find_block(&text, profile).ok()??;
                Some(
                    Obj::new()
                        .str("profile", profile)
                        .str("app", &app)
                        .str("version", &version.to_string())
                        .end(),
                )
            })
            .collect()
    }
    #[cfg(not(feature = "apps"))]
    {
        let _ = dir;
        Vec::new()
    }
}

// ---- The list, as root ---------------------------------------------------

/// One cPanel account, as cPanel's own files say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Its user name.
    pub user: String,
    /// Who owns it: a reseller, or `root`.
    pub owner: String,
    /// Its main domain, when cPanel names one.
    pub domain: String,
    /// Whether it is suspended.
    pub suspended: bool,
}

/// The accounts in `owners` (`/etc/trueuserowners`: `user: owner`), with
/// their main domain from `domains` (`/etc/trueuserdomains`: `domain:
/// user`), sorted by name.
#[must_use]
pub fn accounts(owners: &str, domains: &str) -> Vec<Account> {
    let mut domain_of: HashMap<&str, &str> = HashMap::new();
    for line in domains.lines() {
        if let Some((d, u)) = line.split_once(':') {
            domain_of.entry(u.trim()).or_insert(d.trim());
        }
    }
    let mut out: Vec<Account> = owners
        .lines()
        .filter_map(|line| {
            let (u, o) = line.split_once(':')?;
            let user = u.trim();
            let ok = !user.is_empty()
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
                && !user.starts_with('-');
            ok.then(|| Account {
                user: user.to_owned(),
                owner: o.trim().to_owned(),
                domain: domain_of.get(user).copied().unwrap_or_default().to_owned(),
                suspended: false,
            })
        })
        .collect();
    out.sort_by(|a, b| a.user.cmp(&b.user));
    out.dedup_by(|a, b| a.user == b.user);
    out
}

/// Whether cPanel's file for an account says it is suspended.
#[must_use]
pub fn suspended(user_file: &str) -> bool {
    user_file.lines().any(|l| l.trim() == "SUSPENDED=1")
}

/// What one account's probe came back with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probed {
    /// Its installs (maybe none), and the uid it ran as.
    Installs(u64, Vec<Value>),
    /// Why there is nothing to show: it timed out, failed, or said
    /// something that isn't a probe's answer.
    Failed(String),
}

/// A probe's output read: one JSON object with `uid` and `installs`.
#[must_use]
pub fn read_probe(out: &[u8]) -> Probed {
    if out.len() > PROBE_MAX {
        return Probed::Failed(format!("said more than {} KB", PROBE_MAX / 1024));
    }
    let Ok(text) = std::str::from_utf8(out) else {
        return Probed::Failed("said something that isn't text".to_owned());
    };
    let Ok(v) = json::parse(text.trim()) else {
        return Probed::Failed("said something that isn't a probe's answer".to_owned());
    };
    match (
        v.get("uid").and_then(Value::as_int),
        v.get("installs").and_then(Value::as_arr),
    ) {
        (Some(uid), Some(list)) => Probed::Installs(
            u64::try_from(uid).unwrap_or(u64::MAX),
            list.iter()
                .filter(|i| matches!(i, Value::Obj(_)))
                .cloned()
                .collect(),
        ),
        _ => Probed::Failed("said something that isn't a probe's answer".to_owned()),
    }
}

/// Runs the probe for `user`'s `home` as `user`, within [`PROBE_WAIT`].
fn run_probe(user: &str, home: &Path) -> Probed {
    let Ok(me) = std::env::current_exe() else {
        return Probed::Failed("this wasp can't find itself".to_owned());
    };
    let mut cmd = Command::new("runuser");
    cmd.args(["-u", user, "--"])
        .arg(&me)
        .args(["whm", "probe"])
        .arg(home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Its own process group, so a kill takes everything it started.
        .process_group(0);
    let Ok(mut child) = cmd.spawn() else {
        return Probed::Failed("could not be started".to_owned());
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Probed::Failed("could not be started".to_owned());
    };
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut stdout)
            .take(PROBE_MAX as u64 + 1)
            .read_to_end(&mut out);
        out
    });
    let started = Instant::now();
    let finished = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < PROBE_WAIT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => break None,
        }
    };
    let Some(status) = finished else {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        return Probed::Failed(format!("gave no answer within {} s", PROBE_WAIT.as_secs()));
    };
    let out = reader.join().unwrap_or_default();
    if !status.success() {
        return Probed::Failed(format!(
            "failed ({})",
            status
                .code()
                .map_or_else(|| "killed".to_owned(), |c| format!("exit {c}"))
        ));
    }
    read_probe(&out)
}

/// Every account's probe, [`AT_ONCE`] at a time, in the accounts' order.
fn probe_all(accounts: &[Account]) -> Vec<Probed> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Probed>>> = Mutex::new(vec![None; accounts.len()]);
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE.min(accounts.len()) {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(a) = accounts.get(n) else { break };
                    let got = match passwd(&a.user) {
                        Some((uid, _, home)) if uid != 0 => match run_probe(&a.user, &home) {
                            // It must have read as the account, never as
                            // anyone with more rights.
                            Probed::Installs(ran, _) if ran != u64::from(uid) => {
                                Probed::Failed(format!("ran as uid {ran}, not the account's"))
                            }
                            got => got,
                        },
                        Some(_) => Probed::Failed("is root's own: not probed".to_owned()),
                        None => Probed::Failed("has no user on this server".to_owned()),
                    };
                    if let Ok(mut r) = results.lock() {
                        r[n] = Some(got);
                    }
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Probed::Failed("was not probed".to_owned())))
        .collect()
}

/// The page's own part (WHM's frame goes round it), for every account.
#[must_use]
pub fn list() -> String {
    let started = Instant::now();
    let read = |p: &str| fs::read_to_string(sys(p)).unwrap_or_default();
    let mut found = accounts(&read("/etc/trueuserowners"), &read("/etc/trueuserdomains"));
    for a in &mut found {
        a.suspended = suspended(&read(&format!("/var/cpanel/users/{}", a.user)));
    }
    let probed = probe_all(&found);
    let at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    render(&found, &probed, at, started.elapsed())
}

/// One install's row, and how bad it is (0 stopped, 1 a site not
/// answering, 2 fine).
fn install_row(a: &Account, i: &Value) -> (u8, String) {
    let text = |k: &str| esc(i.get(k).and_then(Value::as_str).unwrap_or_default());
    let num = |k: &str| {
        i.get(k)
            .and_then(Value::as_int)
            .and_then(|n| u64::try_from(n).ok())
    };
    let mut row = String::new();
    let _ = write!(
        row,
        "<tr data-find=\"{}\"><td>{}</td><td><code>{}</code></td>",
        esc(&format!("{} {}", a.user, a.domain).to_lowercase()),
        account_cell(a),
        text("folder")
    );
    if i.get("problem").is_some() {
        let _ = write!(
            row,
            "<td colspan=\"4\"><strong>wasp.conf can't be read:</strong> {}</td><td></td></tr>",
            text("problem")
        );
        return (0, row);
    }
    let mut bad = 2u8;
    let mut sites = String::new();
    for s in i.get("sites").and_then(Value::as_arr).unwrap_or_default() {
        let name = esc(s.get("name").and_then(Value::as_str).unwrap_or_default());
        let code = s.get("ready").and_then(Value::as_int).unwrap_or(0);
        if code != 200 {
            bad = bad.min(1);
        }
        let _ = write!(
            sites,
            "<a href=\"https://{name}/\" target=\"_blank\" rel=\"noopener\">{name}</a> {} &middot; <a href=\"https://{name}/admin\" target=\"_blank\" rel=\"noopener\">admin</a><br>",
            if code == 200 {
                "answers".to_owned()
            } else if code == 0 {
                "<strong>does not answer</strong>".to_owned()
            } else {
                format!("<strong>does not answer ({code})</strong>")
            }
        );
    }
    let running = i.get("running").and_then(Value::as_bool) == Some(true);
    let state = if running {
        let mut s = format!("runs, wasp {}", text("version"));
        if let Some(up) = num("uptime_s") {
            let _ = write!(
                s,
                "<br>up {}",
                esc(&crate::status::words(Duration::from_secs(up)))
            );
        }
        if let Some(m) = num("memory") {
            let _ = write!(s, "<br>{} MB", m / 1_048_576);
        }
        if let Some(n) = num("per_minute") {
            let _ = write!(s, "<br>{n} requests a minute");
        }
        let last = text("last_start");
        if !last.is_empty() {
            let _ = write!(s, "<br>last start: {last}");
        }
        s
    } else {
        bad = 0;
        "<strong>stopped</strong> (no answer on its admin socket)".to_owned()
    };
    let apps: Vec<String> = i
        .get("apps")
        .and_then(Value::as_arr)
        .unwrap_or_default()
        .iter()
        .map(|p| {
            let t = |k: &str| esc(p.get(k).and_then(Value::as_str).unwrap_or_default());
            format!("{} {} ({})", t("app"), t("version"), t("profile"))
        })
        .collect();
    let _ = write!(
        row,
        "<td>{sites}</td><td>{state}</td><td>{}</td><td></td><td>{}</td></tr>",
        apps.join("<br>"),
        cpanel_link(a)
    );
    (bad, row)
}

fn account_cell(a: &Account) -> String {
    let mut s = format!("<strong>{}</strong>", esc(&a.user));
    if !a.domain.is_empty() {
        let _ = write!(s, "<br>{}", esc(&a.domain));
    }
    let _ = write!(s, "<br><small>owner {}</small>", esc(&a.owner));
    if a.suspended {
        s.push_str("<br><strong>suspended</strong>");
    }
    s
}

/// WHM's own way into an account's cPanel: a link it already has.
fn cpanel_link(a: &Account) -> String {
    format!(
        "<a href=\"../../xfercpanel/{}\" target=\"_blank\" rel=\"noopener\">Log in to cPanel</a>",
        esc(&a.user)
    )
}

/// The page's own part, from what was found.
#[must_use]
pub fn render(accounts: &[Account], probed: &[Probed], at: i64, took: Duration) -> String {
    let mut rows: Vec<(u8, &str, String)> = Vec::new();
    let mut failed = Vec::new();
    let (mut total, mut running, mut failing) = (0usize, 0usize, 0usize);
    let mut with = std::collections::BTreeSet::new();
    for (a, p) in accounts.iter().zip(probed) {
        match p {
            Probed::Installs(_, list) => {
                for i in list {
                    let (bad, row) = install_row(a, i);
                    total += 1;
                    with.insert(a.user.as_str());
                    if i.get("running").and_then(Value::as_bool) == Some(true) {
                        running += 1;
                    }
                    if bad == 1 {
                        failing += 1;
                    }
                    rows.push((bad, a.user.as_str(), row));
                }
            }
            Probed::Failed(why) => failed.push(format!(
                "<tr data-find=\"{}\"><td>{}</td><td colspan=\"6\"><strong>The check {}.</strong> Its installs, if it has any, aren't shown.</td></tr>",
                esc(&format!("{} {}", a.user, a.domain).to_lowercase()),
                account_cell(a),
                esc(why)
            )),
        }
    }
    rows.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.cmp(y.1)));
    let mut h = String::from("<div class=\"wasp-whm\">\n");
    let _ = writeln!(
        h,
        "<p><strong>{total} install{} on {} account{}</strong>: {running} running, {failing} with a site not answering <code>/ready</code>.{}</p>",
        if total == 1 { "" } else { "s" },
        with.len(),
        if with.len() == 1 { "" } else { "s" },
        if failed.is_empty() {
            String::new()
        } else {
            format!(
                " The check failed on {} account{}.",
                failed.len(),
                if failed.len() == 1 { "" } else { "s" }
            )
        }
    );
    h.push_str("<p><label>Find <input type=\"search\" id=\"wasp-find\" placeholder=\"account or domain\" autocomplete=\"off\"></label></p>\n");
    h.push_str("<table class=\"table table-sm\" id=\"wasp-installs\"><thead><tr><th>Account</th><th>Folder</th><th>Sites</th><th>State</th><th>Apps</th><th>License</th><th></th></tr></thead><tbody>\n");
    if rows.is_empty() && failed.is_empty() {
        h.push_str("<tr><td colspan=\"7\">No WASP install on this server.</td></tr>\n");
    }
    for (_, _, row) in &rows {
        h.push_str(row);
        h.push('\n');
    }
    for row in &failed {
        h.push_str(row);
        h.push('\n');
    }
    h.push_str("</tbody></table>\n");
    let _ = writeln!(
        h,
        "<p><small>Checked {}, in {} ms. This page changes nothing.</small></p>",
        esc(&utc(at)),
        took.as_millis()
    );
    h.push_str(
        "<script>(function(){var f=document.getElementById('wasp-find');if(!f)return;f.addEventListener('input',function(){var q=f.value.trim().toLowerCase();document.querySelectorAll('#wasp-installs tbody tr[data-find]').forEach(function(r){r.hidden=q!==''&&r.getAttribute('data-find').indexOf(q)<0;});});})();</script>\n",
    );
    h.push_str("</div>\n");
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install(folder: &str, running: bool, ready: u16) -> Value {
        let mut o = Obj::new()
            .str("folder", folder)
            .str("name", "wasp")
            .raw(
                "sites",
                &crate::api::list(vec![
                    Obj::new()
                        .str("name", "a.test")
                        .num("ready", u64::from(ready))
                        .end(),
                ]),
            )
            .raw("running", if running { "true" } else { "false" });
        if running {
            o = o
                .str("version", "0.1.0")
                .num("uptime_s", 90)
                .num("memory", 64 << 20);
        }
        let text = o
            .raw(
                "apps",
                &crate::api::list(vec![
                    Obj::new()
                        .str("profile", "chat")
                        .str("app", "wchat")
                        .str("version", "1.3.0")
                        .end(),
                ]),
            )
            .end();
        json::parse(&text).expect("json")
    }

    fn acct(user: &str) -> Account {
        Account {
            user: user.to_owned(),
            owner: "root".to_owned(),
            domain: format!("{user}.test"),
            suspended: false,
        }
    }

    #[test]
    fn accounts_come_from_cpanels_files_only_names_that_are_names() {
        let owners = "bob: root\nann: res1\n-rf: root\nbad name: root\n\nann: root\n";
        let domains = "ann.test: ann\nshop.test: ann\nbob.test: bob\n";
        let got = accounts(owners, domains);
        assert_eq!(
            got.iter()
                .map(|a| (a.user.as_str(), a.owner.as_str(), a.domain.as_str()))
                .collect::<Vec<_>>(),
            [("ann", "res1", "ann.test"), ("bob", "root", "bob.test")]
        );
        assert!(suspended("SUSPENDED=1\nPLAN=x\n"));
        assert!(!suspended("SUSPENDED=0\n"));
    }

    #[test]
    fn a_probes_answer_is_read_and_anything_else_refused() {
        let good = Obj::new()
            .num("uid", 1001)
            .raw(
                "installs",
                &crate::api::list(vec![
                    Obj::new()
                        .str("folder", "/home/a/wasp")
                        .str("problem", "bad")
                        .end(),
                ]),
            )
            .end()
            + "\n";
        match read_probe(good.as_bytes()) {
            Probed::Installs(uid, list) => {
                assert_eq!(uid, 1001);
                assert_eq!(list.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            read_probe(b"{\"uid\":5,\"installs\":[]}"),
            Probed::Installs(5, Vec::new())
        );
        for bad in [&b"garbage"[..], b"{\"installs\":[]}", b"[1,2]", b"\xff\xfe"] {
            assert!(matches!(read_probe(bad), Probed::Failed(_)), "{bad:?}");
        }
        let big = vec![b' '; PROBE_MAX + 1];
        assert!(matches!(read_probe(&big), Probed::Failed(w) if w.contains("more than")));
    }

    #[test]
    fn the_table_puts_the_worst_first_and_escapes_what_probes_say() {
        let accounts = vec![acct("ann"), acct("bob"), acct("cat"), acct("dan")];
        let mut evil = install("/home/cat/<script>x</script>", true, 200);
        if let Value::Obj(m) = &mut evil {
            m.push((
                "last_start".to_owned(),
                Value::Str("\"><img src=x>".to_owned()),
            ));
        }
        let probed = vec![
            Probed::Installs(1, vec![install("/home/ann/wasp", true, 200)]),
            Probed::Installs(2, vec![install("/home/bob/wasp", false, 0)]),
            Probed::Installs(3, vec![evil, install("/home/cat/two", true, 503)]),
            Probed::Failed("gave no answer within 5 s".to_owned()),
        ];
        let page = render(&accounts, &probed, 0, Duration::from_millis(12));
        assert!(
            page.contains(
                "4 installs on 3 accounts</strong>: 3 running, 1 with a site not answering"
            ),
            "{page}"
        );
        let at = |s: &str| page.find(s).unwrap_or_else(|| panic!("{s} in {page}"));
        assert!(at("/home/bob/wasp") < at("/home/cat/two"), "stopped first");
        assert!(
            at("/home/cat/two") < at("/home/ann/wasp"),
            "then a site failing"
        );
        assert!(
            at("/home/ann/wasp") < at("gave no answer"),
            "failed checks last"
        );
        assert!(!page.contains("<script>x"), "{page}");
        assert!(!page.contains("<img src=x>"), "{page}");
        assert!(page.contains("&lt;script&gt;x"));
        assert!(page.contains("wchat 1.3.0 (chat)"));
        assert!(page.contains("1970-01-01 00:00 UTC, in 12 ms"));
        assert!(!page.contains("<form"), "it changes nothing");
        let none = render(&[], &[], 0, Duration::ZERO);
        assert!(none.contains("No WASP install on this server."));
    }

    #[test]
    fn a_probe_of_a_home_with_nothing_says_so() {
        let dir = std::env::temp_dir().join(format!("wasp-whm-{}", std::process::id()));
        let _ = fs::create_dir_all(dir.join("not-wasp"));
        let said = probe(&dir);
        let _ = fs::remove_dir_all(&dir);
        match read_probe(said.as_bytes()) {
            Probed::Installs(_, list) => assert!(list.is_empty(), "{said}"),
            other => panic!("{other:?}"),
        }
    }
}
