//! The cPanel page: the `wasp` binary itself, put in cPanel's Jupiter
//! theme as `wasp/index.live.cgi` by the plugin (`deploy/cpanel/`), and run
//! by cPanel as the account for each visit. It talks to cPanel through
//! LiveAPI (the socket in `CPANEL_CONNECT_SOCKET`) for the page's own
//! header and footer, and to the account's wasp installs through their
//! files, their admin socket and their own `wasp`.
//!
//! An install is a folder in the account's home with a `wasp` and a
//! `wasp.conf`, as `wasp install` makes on cPanel. For each one the page
//! shows whether it runs and its numbers (the admin socket's `status`),
//! whether each site answers `/ready`, its app bundles, and the last lines
//! of its audit log, with links to each site and its admin. **Restart**
//! touches Passenger's `tmp/restart.txt`, asks each site so Passenger sees
//! it, and waits for a new process. **Open admin** asks the running site
//! for a one-time token for its realm's boot account and hands it to the
//! browser in a form that posts it to the site's `/admin/open`, which signs
//! the browser in: the account holder gets into the admin without its
//! password, as `wasp password` would let them. cPanel's security token in
//! every address guards the page, and a change is a POST.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant, SystemTime};

use crate::json::{self, Value};

/// The page's CGI header: never cached (an **Open admin** answer holds a
/// token), and no address sent on to the site.
const HEADERS: &str = "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\r\n";
/// The most a form may send.
const MAX_FORM: usize = 4096;
/// How long a restart may take to show a new process.
const RESTART_WAIT: Duration = Duration::from_secs(40);
/// Audit lines shown per install.
const AUDIT_LINES: usize = 15;

/// Whether this process is the cPanel page: run by cPanel (LiveAPI's
/// socket is set) under a `.live.cgi` name.
#[must_use]
pub fn is_page() -> bool {
    std::env::var_os("CPANEL_CONNECT_SOCKET").is_some()
        && std::env::args_os()
            .next()
            .is_some_and(|a| a.to_string_lossy().ends_with(".live.cgi"))
}

/// Serves one visit: the request from the environment and stdin, the page
/// on stdout.
pub fn page() -> ExitCode {
    let mut live = Live::open();
    let user = std::env::var("REMOTE_USER").unwrap_or_default();
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/home/{user}")));
    let (notice, open) = if std::env::var("REQUEST_METHOD").as_deref() == Ok("POST") {
        let form = read_form();
        if field(&form, "action").as_deref() == Some("open_admin") {
            match open_admin(&home, &form) {
                Ok(o) => (None, Some(o)),
                Err(why) => (Some((false, why)), None),
            }
        } else {
            (Some(act(&home, &form)), None)
        }
    } else {
        (None, None)
    };
    let body = render(&home, notice.as_ref(), open.as_ref());
    // cPanel's own header and footer. Read as two strings from the answer,
    // which is larger than wasp's JSON reader takes (its objects are capped).
    let dom = live
        .as_mut()
        .and_then(|l| l.uapi("Chrome", "get_dom", r#"{"page_title":"WASP"}"#))
        .unwrap_or_default();
    let (header, footer) = match (json_string(&dom, "header"), json_string(&dom, "footer")) {
        (Some(h), Some(f)) => (h, f),
        _ => (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>WASP</title></head><body>".to_owned(),
            "</body></html>".to_owned(),
        ),
    };
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "{HEADERS}{header}{body}{footer}");
    let _ = out.flush();
    if let Some(l) = live {
        l.end();
    }
    ExitCode::SUCCESS
}

/// cPanel's LiveAPI: one connection back to cPanel for this visit.
struct Live(UnixStream);

impl Live {
    fn open() -> Option<Live> {
        let s = UnixStream::connect(std::env::var_os("CPANEL_CONNECT_SOCKET")?).ok()?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        let mut live = Live(s);
        live.ask("<cpaneljson enable=\"1\">")?;
        Some(live)
    }

    /// One request (its length, a line break, the request) and the answer,
    /// read to its `</cpanelresult>`.
    fn ask(&mut self, code: &str) -> Option<String> {
        write!(self.0, "{}\n{code}", code.len()).ok()?;
        let mut out = Vec::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = self.0.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if out.windows(15).any(|w| w == b"</cpanelresult>") {
                break;
            }
        }
        String::from_utf8(out).ok()
    }

    /// A UAPI call's answer: the JSON between the result tags.
    fn uapi(&mut self, module: &str, func: &str, args: &str) -> Option<String> {
        let said = self.ask(&format!(
            "<cpanelaction>\n{{\"module\":\"{module}\",\"reqtype\":\"exec\",\"func\":\"{func}\",\"apiversion\":\"uapi\",\"args\":{args}}}\n</cpanelaction>"
        ))?;
        let from = said.find("<cpanelresult>")? + "<cpanelresult>".len();
        let to = said.rfind("</cpanelresult>")?;
        said.get(from..to).map(str::to_owned)
    }

    fn end(mut self) {
        let _ = self.ask("<cpanelxml shutdown=\"1\" />");
    }
}

/// The first string value of `"key"` in a JSON text, its escapes undone.
fn json_string(text: &str, key: &str) -> Option<String> {
    let at = text.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut out = String::new();
    let mut it = text[at..].chars();
    while let Some(c) = it.next() {
        match c {
            '"' => return Some(out),
            '\\' => match it.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'u' => {
                    let hex4 = |it: &mut std::str::Chars<'_>| {
                        let h: String = it.by_ref().take(4).collect();
                        u32::from_str_radix(&h, 16).ok()
                    };
                    let mut v = hex4(&mut it)?;
                    if (0xd800..0xdc00).contains(&v) {
                        if it.next()? != '\\' || it.next()? != 'u' {
                            return None;
                        }
                        let low = hex4(&mut it)?;
                        if !(0xdc00..0xe000).contains(&low) {
                            return None;
                        }
                        v = 0x10000 + ((v - 0xd800) << 10) + (low - 0xdc00);
                    }
                    out.push(char::from_u32(v)?);
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// The posted form, `application/x-www-form-urlencoded`, at most
/// [`MAX_FORM`] bytes.
fn read_form() -> String {
    let len = std::env::var("CONTENT_LENGTH")
        .ok()
        .and_then(|l| l.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_FORM);
    let mut body = vec![0u8; len];
    let _ = std::io::stdin().read_exact(&mut body);
    String::from_utf8_lossy(&body).into_owned()
}

/// A form field's value.
fn field(form: &str, key: &str) -> Option<String> {
    form.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| decode(v))
    })
}

/// `+` and `%XX` decoded.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(high), Some(low)) => {
                    out.push(high * 16 + low);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    char::from(c)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// The folders in `home` with a `wasp` and a `wasp.conf`.
pub(crate) fn installs(home: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(home)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.join("wasp").is_file() && p.join("wasp.conf").is_file())
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// One install, as its files say.
pub(crate) struct Install {
    pub(crate) dir: PathBuf,
    pub(crate) name: String,
    pub(crate) sites: Vec<String>,
    /// Each site's realm, in the order of `sites`.
    realms: Vec<String>,
    pub(crate) socket: Option<PathBuf>,
    audit: Option<PathBuf>,
    pub(crate) problem: Option<String>,
}

impl Install {
    pub(crate) fn read(dir: &Path) -> Install {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut i = Install {
            dir: dir.to_path_buf(),
            name,
            sites: Vec::new(),
            realms: Vec::new(),
            socket: None,
            audit: None,
            problem: None,
        };
        match crate::install::unix::read_config(&dir.join("wasp.conf")) {
            Ok(config) => {
                i.sites = crate::install::unix::site_names(&config);
                i.realms = realms_of(&config, &i.sites);
                i.socket = crate::admin_socket::path(&config)
                    .ok()
                    .flatten()
                    .map(|p| dir.join(p));
                let data = dir.join("data");
                i.audit = Some(
                    dir.join(crate::audit::folder(&config, &data))
                        .join(crate::events::AUDIT_FILE),
                );
            }
            Err(why) => i.problem = Some(why),
        }
        i
    }

    /// The running process's numbers, or `None` when nothing answers on
    /// the admin socket.
    fn status(&self) -> Option<Value> {
        let (ok, said) = crate::admin_socket::ask(
            self.socket.as_ref()?,
            &crate::admin_socket::status_request(),
        )?;
        ok.then(|| json::parse_answer(&said).ok()).flatten()
    }

    fn uptime(&self) -> Option<u64> {
        self.status()?
            .get("uptime_s")?
            .as_int()
            .and_then(|n| u64::try_from(n).ok())
    }
}

/// The realm each of `sites` signs in to: its host profile's, the default
/// realm for a profile that shares it or a host no profile names.
fn realms_of(config: &wasp_core::suite::config::Config, sites: &[String]) -> Vec<String> {
    let profiles = crate::hosts::HostProfiles::from_config(config)
        .ok()
        .flatten();
    sites
        .iter()
        .map(|site| {
            profiles
                .as_ref()
                .and_then(|p| p.profiles.get(p.pick(site)?))
                .map(|p| p.realm.as_str())
                .filter(|r| *r != "shared")
                .unwrap_or(crate::nex::DEFAULT_REALM)
                .to_owned()
        })
        .collect()
}

/// The install the form names.
fn named(home: &Path, form: &str) -> Result<Install, String> {
    let wanted = field(form, "install").unwrap_or_default();
    installs(home)
        .into_iter()
        .find(|d| d.file_name().is_some_and(|n| n.to_string_lossy() == wanted))
        .map(|d| Install::read(&d))
        .ok_or_else(|| format!("No install named “{wanted}” here."))
}

/// A site to open and the one-time token that opens its admin.
struct Open {
    site: String,
    token: String,
}

/// **Open admin**: a one-time token from the running site, for the boot
/// account of the realm the form's site signs in to.
fn open_admin(home: &Path, form: &str) -> Result<Open, String> {
    let install = named(home, form)?;
    let site = field(form, "site").unwrap_or_default();
    let Some(at) = install.sites.iter().position(|s| *s == site) else {
        return Err(format!("{} has no site “{site}”.", install.name));
    };
    let Some(socket) = &install.socket else {
        return Err(format!("{} has no admin socket.", install.name));
    };
    let request = crate::admin_socket::open_admin_request(Some(&install.realms[at]));
    match crate::admin_socket::ask(socket, &request) {
        Some((true, token)) => Ok(Open { site, token }),
        Some((false, why)) => Err(format!("{site} would not open its admin: {why}.")),
        None => Err(format!(
            "{} does not answer on its admin socket. Is it running?",
            install.name
        )),
    }
}

/// What a POST asked for, done: whether it worked, and what to say.
fn act(home: &Path, form: &str) -> (bool, String) {
    let action = field(form, "action").unwrap_or_default();
    let install = match named(home, form) {
        Ok(i) => i,
        Err(why) => return (false, why),
    };
    match action.as_str() {
        "restart" => restart(&install),
        _ => (false, "That is not something this page does.".to_owned()),
    }
}

/// Passenger restarts an app when its `tmp/restart.txt` changes and a
/// request comes; a new process shows a short uptime.
fn restart(i: &Install) -> (bool, String) {
    let tmp = i.dir.join("tmp");
    let touched = fs::create_dir_all(&tmp).and_then(|()| {
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(tmp.join("restart.txt"))?
            .set_modified(SystemTime::now())
    });
    if let Err(e) = touched {
        return (false, format!("{}: {e}", tmp.display()));
    }
    let began = Instant::now();
    loop {
        for site in &i.sites {
            let _ = crate::install::unix::status(site, "/ready", &[]);
        }
        if let Some(up) = i.uptime()
            && up <= began.elapsed().as_secs() + 1
        {
            return (
                true,
                format!("{} restarted: a new process, up {up} s.", i.name),
            );
        }
        if began.elapsed() > RESTART_WAIT {
            return (
                false,
                format!(
                    "{} asked to restart, but no new process answered within {} s. Look at the audit log below, or at the error log in cPanel.",
                    i.name,
                    RESTART_WAIT.as_secs()
                ),
            );
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub(crate) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Unix seconds as `2026-12-03 16:30 UTC`.
pub(crate) fn utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60
    )
}

/// The last `n` lines of a file, read from its end.
fn tail(path: &Path, n: usize) -> Vec<String> {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(64 * 1024)));
    let mut text = String::new();
    let _ = f.take(64 * 1024).read_to_string(&mut text);
    let lines: Vec<String> = text
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(str::to_owned)
        .collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

/// The page's own part, between cPanel's header and footer.
fn render(home: &Path, notice: Option<&(bool, String)>, open: Option<&Open>) -> String {
    let mut h = String::from("<div class=\"wasp-page\">\n");
    if let Some(o) = open {
        let _ = writeln!(
            h,
            "<div class=\"alert alert-info\" role=\"alert\"><form method=\"post\" action=\"https://{site}/admin/open\" target=\"_blank\" rel=\"noopener noreferrer\" autocomplete=\"off\" class=\"mb-0\"><input type=\"hidden\" name=\"token\" value=\"{token}\">Your way into {site}'s admin is ready. It works once, within a minute. <button class=\"btn btn-primary btn-sm\">Continue to {site}</button></form></div>",
            site = esc(&o.site),
            token = esc(&o.token)
        );
    }
    if let Some((ok, said)) = notice {
        let _ = writeln!(
            h,
            "<div class=\"alert {}\" role=\"alert\">{}</div>",
            if *ok { "alert-success" } else { "alert-danger" },
            esc(said)
        );
    }
    let found = installs(home);
    if found.is_empty() {
        let _ = writeln!(
            h,
            "<p>No WASP install in {}: none of its folders has a <code>wasp</code> and a <code>wasp.conf</code>.</p>",
            esc(&home.to_string_lossy())
        );
    }
    for dir in found {
        install_part(&mut h, &Install::read(&dir));
    }
    h.push_str("</div>\n");
    h
}

#[allow(clippy::cast_precision_loss)]
fn install_part(h: &mut String, i: &Install) {
    let _ = writeln!(
        h,
        "<section class=\"wasp-install\">\n<h2>{} <small class=\"text-muted\">{}</small></h2>",
        esc(&i.name),
        esc(&i.dir.to_string_lossy())
    );
    if let Some(why) = &i.problem {
        let _ = writeln!(
            h,
            "<div class=\"alert alert-danger\">wasp.conf can't be read: {}</div>\n</section>",
            esc(why)
        );
        return;
    }
    h.push_str("<table class=\"table table-sm\"><tbody>\n");
    let row = |h: &mut String, k: &str, v: &str| {
        let _ = writeln!(h, "<tr><th scope=\"row\">{k}</th><td>{v}</td></tr>");
    };
    match i.status() {
        Some(s) => {
            let num = |k: &str| s.get(k).and_then(Value::as_int);
            let text = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or_default();
            row(h, "Running", &format!("yes, wasp {}", esc(text("version"))));
            if let Some(up) = num("uptime_s").and_then(|n| u64::try_from(n).ok()) {
                row(
                    h,
                    "Up",
                    &esc(&crate::status::words(Duration::from_secs(up))),
                );
            }
            if let Some(m) = num("memory") {
                let peak = num("peak")
                    .map(|p| format!(", at most {:.1} MB", p as f64 / 1_048_576.0))
                    .unwrap_or_default();
                row(
                    h,
                    "Memory",
                    &format!("{:.1} MB{peak}", m as f64 / 1_048_576.0),
                );
            }
            if let Some(n) = num("per_minute") {
                row(h, "Requests in the last minute", &n.to_string());
            }
            if !text("last_start").is_empty() {
                row(h, "Last start", &esc(text("last_start")));
            }
        }
        None => row(
            h,
            "Running",
            "no answer on its admin socket (stopped, starting, or a wasp without one)",
        ),
    }
    let mut sites = String::new();
    for name in &i.sites {
        let code = crate::install::unix::status(name, "/ready", &[]);
        let _ = write!(
            sites,
            "<form method=\"post\" class=\"mb-1\"><a href=\"https://{n}/\" target=\"_blank\" rel=\"noopener\">{n}</a> {state} &middot; <a href=\"https://{n}/admin\" target=\"_blank\" rel=\"noopener\">admin</a> <input type=\"hidden\" name=\"install\" value=\"{i}\"><input type=\"hidden\" name=\"site\" value=\"{n}\"><button class=\"btn btn-outline-secondary btn-sm\" name=\"action\" value=\"open_admin\">Open admin</button></form>",
            n = esc(name),
            i = esc(&i.name),
            state = if code == 200 {
                "answers".to_owned()
            } else {
                format!("<strong>does not answer ({code})</strong>")
            }
        );
    }
    row(h, "Sites", &sites);
    if let Ok(out) = Command::new(i.dir.join("wasp"))
        .args(["app", "list", "--dir"])
        .arg(&i.dir)
        .current_dir(&i.dir)
        .output()
        && out.status.success()
    {
        let said = String::from_utf8_lossy(&out.stdout);
        row(
            h,
            "Apps",
            &format!("<pre class=\"mb-0\">{}</pre>", esc(said.trim())),
        );
    }
    h.push_str("</tbody></table>\n");
    let _ = writeln!(
        h,
        "<form method=\"post\"><input type=\"hidden\" name=\"install\" value=\"{}\"><button class=\"btn btn-primary\" name=\"action\" value=\"restart\">Restart</button></form>",
        esc(&i.name)
    );
    if let Some(audit) = &i.audit {
        let lines = tail(audit, AUDIT_LINES);
        if !lines.is_empty() {
            h.push_str("<h3>Audit log</h3>\n<table class=\"table table-sm\"><thead><tr><th>When</th><th>By</th><th>What</th><th>Account</th><th>Detail</th><th>From</th></tr></thead><tbody>\n");
            for line in lines.iter().rev() {
                let Ok(v) = json::parse(line) else { continue };
                let t = |k: &str| esc(v.get(k).and_then(Value::as_str).unwrap_or_default());
                let at = v
                    .get("at")
                    .and_then(Value::as_int)
                    .map(utc)
                    .unwrap_or_default();
                let _ = writeln!(
                    h,
                    "<tr><td>{at}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    t("by"),
                    t("action"),
                    t("account"),
                    t("detail"),
                    t("from")
                );
            }
            h.push_str("</tbody></table>\n");
        }
    }
    h.push_str("</section>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_is_decoded() {
        let form = "install=my+wasp&action=re%73tart&bad=%zz&end=%4";
        assert_eq!(field(form, "install").as_deref(), Some("my wasp"));
        assert_eq!(field(form, "action").as_deref(), Some("restart"));
        assert_eq!(field(form, "bad").as_deref(), Some("%zz"));
        assert_eq!(field(form, "end").as_deref(), Some("%4"));
        assert_eq!(field(form, "none"), None);
    }

    #[test]
    fn a_json_string_is_read_with_its_escapes() {
        let text = r#"{"cpanelresult":{"result":{"data":{"header":"<a href=\"/x\">é😀<\/a>\n","footer":"</div>"}}}}"#;
        assert_eq!(
            json_string(text, "header").as_deref(),
            Some("<a href=\"/x\">\u{e9}\u{1f600}</a>\n")
        );
        assert_eq!(json_string(text, "footer").as_deref(), Some("</div>"));
        assert_eq!(json_string(text, "none"), None);
        assert_eq!(json_string(r#"{"header":"cut"#, "header"), None);
        assert_eq!(json_string(r#"{"header":"\ud83d"}"#, "header"), None);
    }

    #[test]
    fn times_are_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_796_315_298), "2026-12-03 16:28 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
    }

    #[test]
    fn installs_are_found_and_shown() {
        let home = std::env::temp_dir().join(format!("wasp-cpanel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let site = home.join("wasp");
        fs::create_dir_all(site.join("data")).expect("dir");
        fs::create_dir_all(home.join("public_html")).expect("dir");
        fs::write(site.join("wasp"), "").expect("bin");
        fs::write(
            site.join("wasp.conf"),
            "[site]\nhosts = [\"a.test\"]\n\n[nex]\npath = \"data/nex\"\n\n[admin]\nsocket = \"run/none.sock\"\n",
        )
        .expect("conf");
        fs::write(
            site.join("data").join(crate::events::AUDIT_FILE),
            "{\"at\":1796315298,\"by\":\"installer\",\"action\":\"app_adopted\",\"account\":\"\",\"detail\":\"wchat <1.0.0>\"}\n",
        )
        .expect("audit");
        assert_eq!(installs(&home), vec![site.clone()]);
        let page = render(&home, Some(&(true, "done <ok>".to_owned())), None);
        assert!(
            page.contains("alert-success\" role=\"alert\">done &lt;ok&gt;"),
            "{page}"
        );
        assert!(page.contains("no answer on its admin socket"), "{page}");
        assert!(page.contains("2026-12-03 16:28 UTC</td><td>installer</td><td>app_adopted</td><td></td><td>wchat &lt;1.0.0&gt;"), "{page}");
        assert!(page.contains("name=\"install\" value=\"wasp\""), "{page}");
        let (ok, why) = act(&home, "install=other&action=restart");
        assert!(!ok && why.contains("No install"), "{why}");
        let (ok, why) = act(&home, "install=wasp&action=drop");
        assert!(!ok, "{why}");
        assert!(page.contains("name=\"site\" value=\"a.test\"><button class=\"btn btn-outline-secondary btn-sm\" name=\"action\" value=\"open_admin\""), "{page}");
        let why = open_admin(&home, "install=wasp&site=b.test&action=open_admin").err();
        assert!(
            why.as_deref().is_some_and(|w| w.contains("no site")),
            "{why:?}"
        );
        let why = open_admin(&home, "install=wasp&site=a.test&action=open_admin").err();
        assert!(
            why.as_deref()
                .is_some_and(|w| w.contains("does not answer")),
            "{why:?}"
        );
        let open = Open {
            site: "a.test".to_owned(),
            token: "ab\"cd".to_owned(),
        };
        let page = render(&home, None, Some(&open));
        assert!(
            page.contains("action=\"https://a.test/admin/open\""),
            "{page}"
        );
        assert!(
            page.contains("name=\"token\" value=\"ab&quot;cd\""),
            "{page}"
        );
        assert!(page.contains("rel=\"noopener noreferrer\""), "{page}");
        assert!(
            !page.contains("?token") && !page.contains("&token"),
            "{page}"
        );
        assert!(HEADERS.contains("Cache-Control: no-store\r\n"));
        assert!(HEADERS.contains("Referrer-Policy: no-referrer\r\n"));
        let _ = fs::remove_dir_all(&home);
    }
}
