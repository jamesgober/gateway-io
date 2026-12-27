//! Putting wasp on a host and keeping it current, so none of it is typed by
//! hand: `wasp install`, `wasp upgrade`, `wasp rollback`.
//!
//! - `wasp install` runs as root from the unpacked bundle on a cPanel
//!   server. It says what it found and what it will do, asks, then lays out
//!   the application folder, writes `wasp.conf`, makes the admin account
//!   (the password typed twice, hidden), registers the Passenger
//!   application with the newest Node it finds, keeps one instance running,
//!   wires nginx's `/ws/` to the start shim, turns on Force HTTPS, checks
//!   that AutoSSL's challenge path still works, sets the folders private,
//!   starts the site and checks it. Every file it changes is copied to
//!   `/root/wasp-install-backups/<time>/` first, every step is a line in
//!   `install.log`, and it can be run again: a step already done says so.
//! - On a Linux server without cPanel (or with `--systemd`), `wasp install`
//!   makes the `wasp` system user, puts the files in `/opt/wasp`, the
//!   configuration in `/etc/wasp/wasp.conf`, the data in `/var/lib/wasp`,
//!   writes the systemd unit, starts it and checks it.
//! - `wasp upgrade <bundle.tar.gz>` checks the bundle's checksum, checks
//!   the configuration with the new binary, keeps the running files in
//!   `previous/`, puts the new ones in, restarts and checks every site. A
//!   site that does not answer puts the previous files back by itself.
//! - `wasp rollback` swaps `previous/` back in by hand (twice goes forward
//!   again), restarts and checks.
//! - `wasp uninstall` undoes what the installs wrote down in their
//!   backups folders, newest first: the system's files put back as they
//!   were, the includes and the unit it added taken away, the Passenger
//!   applications unregistered, Force HTTPS back off where it turned it on.
//!   It never deletes the application folder, the data or a user.
//!
//! The steps call the host's own tools (`uapi`, cPanel's scripts, `nginx`,
//! `setfacl`, `passenger-config`, `systemctl`, `useradd`, `curl`, `tar`,
//! `sha256sum`); nothing here edits WASP's data.
//!
//! `WASP_INSTALL_ROOT`, for trying it out: every system path (cPanel's
//! files, `/etc`, `/opt`, `/var`, the backups) is read and written under
//! that folder instead of `/`. The commands are still the ones on `PATH`.

use std::io::{BufRead, Write};

/// Reads a line from the terminal without showing it (`stty -echo`), after
/// `prompt` on standard error. Where the terminal can't hide it, it says so
/// and reads it shown.
///
/// # Errors
///
/// When standard input can't be read.
pub fn read_hidden(prompt: &str) -> Result<String, String> {
    crate::err!("{prompt}");
    let _ = std::io::stderr().flush();
    let hidden = stty("-echo");
    if !hidden {
        crate::err!("(this terminal shows it) ");
        let _ = std::io::stderr().flush();
    }
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if hidden {
        stty("echo");
        crate::errln!();
    }
    read.map_err(|e| format!("reading it: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

#[cfg(unix)]
fn stty(mode: &str) -> bool {
    std::process::Command::new("stty")
        .arg(mode)
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(unix))]
fn stty(_mode: &str) -> bool {
    false
}

#[cfg(unix)]
pub use unix::{install, rollback, uninstall, upgrade};

#[cfg(unix)]
pub(crate) mod unix {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime};

    use wasp_core::suite::config::Config;

    use crate::format::Change;

    /// Where cPanel keeps the per-domain Apache includes.
    const USERDATA: &str = "/etc/apache2/conf.d/userdata";
    /// Where cPanel keeps the per-domain nginx includes.
    const NGINX_USERS: &str = "/etc/nginx/conf.d/users";
    /// cPanel's nginx script.
    const EA_NGINX: &str = "/usr/local/cpanel/scripts/ea-nginx";
    /// Passenger's instance registry on cPanel.
    const PASSENGER_REGISTRY: &str = "/opt/cpanel/ea-passenger/run/passenger-instreg";
    /// Where every install keeps its backups and its list of changes.
    const BACKUPS: &str = "/root/wasp-install-backups";
    /// The list of changes in a backups folder, read by `wasp uninstall`.
    const MANIFEST: &str = "manifest.txt";
    /// The systemd unit a systemd install writes.
    const UNIT: &str = "/etc/systemd/system/wasp.service";

    /// A system path, under `WASP_INSTALL_ROOT` when that is set (trying
    /// the installer out on a made-up server).
    pub(crate) fn sys(path: &str) -> PathBuf {
        match std::env::var_os("WASP_INSTALL_ROOT").filter(|r| !r.is_empty()) {
            Some(root) => Path::new(&root).join(path.trim_start_matches('/')),
            None => PathBuf::from(path),
        }
    }

    /// `sys(path)` as text, for a command line.
    fn sys_str(path: &str) -> String {
        sys(path).to_string_lossy().into_owned()
    }
    /// The oldest Node the start shim runs on.
    const NODE_MIN: u32 = 18;

    /// The start shim's Node options. Node sizes its heap for the whole
    /// machine and keeps what it grew to after a burst; the shim only passes
    /// bytes along and holds about 20 MiB at most, so its old space is kept
    /// to 64 MiB and its young generation to two 8 MiB halves (88 MiB in
    /// all, against about 4 GiB by default).
    const NODE_OPTIONS: &str = "--max-old-space-size=64 --max-semi-space-size=8";
    /// The shortest admin password the installer takes: the `admin` role's
    /// rule under the default settings, checked again when it is set.
    const PASSWORD_MIN: usize = 12;

    // ---------------------------------------------------------------
    // Small tools.

    /// A command's standard output, or why it failed.
    fn run(program: &str, args: &[&str]) -> Result<String, String> {
        let out = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            let text = if err.trim().is_empty() {
                String::from_utf8_lossy(&out.stdout).into_owned()
            } else {
                err.into_owned()
            };
            Err(format!(
                "{program} {}: {}",
                args.first().copied().unwrap_or(""),
                last_lines(&text, 3)
            ))
        }
    }

    /// The commit a bundle's folder is named for: `<name>` in
    /// `wasp-<name>-x86_64-linux-musl` when it is 7 to 40 hex digits.
    pub(crate) fn commit_of_label(label: &str) -> Option<String> {
        let name = label.strip_prefix("wasp-")?;
        let name = name.split('-').next()?;
        ((7..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| name.to_ascii_lowercase())
    }

    /// The commit in `wasp --version`'s line (`wasp 0.1.0 (abc1234)`), or
    /// empty.
    pub(crate) fn commit_of_version(line: &str) -> String {
        line.trim()
            .strip_suffix(')')
            .and_then(|l| l.rsplit_once('('))
            .map(|(_, c)| c)
            .filter(|c| c.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or("")
            .to_ascii_lowercase()
    }

    fn last_lines(text: &str, n: usize) -> String {
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        lines[lines.len().saturating_sub(n)..].join(" / ")
    }

    /// Now, as `2026-12-03T09:40:08Z`.
    fn now_utc() -> String {
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (days, rest) = (secs / 86_400, secs % 86_400);
        // Days to a civil date (proleptic Gregorian).
        let z = i64::try_from(days).unwrap_or(0) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            rest / 3_600,
            rest % 3_600 / 60,
            rest % 60
        )
    }

    /// A stamp for file names: `20261203-094008`.
    fn stamp() -> String {
        now_utc()
            .chars()
            .filter(char::is_ascii_digit)
            .enumerate()
            .flat_map(|(i, c)| (i == 8).then_some('-').into_iter().chain([c]))
            .collect()
    }

    /// The account names, domain names and folder names the installer
    /// puts in commands and paths: nothing a shell or a path reads twice.
    fn plain(text: &str, dots: bool) -> bool {
        !text.is_empty()
            && text.len() <= 253
            && !text.starts_with(['-', '.'])
            && !text.contains("..")
            && text.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'_'
                    || (dots && b == b'.')
            })
    }

    fn effective_uid() -> u32 {
        // /proc/self belongs to the effective user.
        fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
    }

    /// Owns `path` as `uid:gid` (only root can; otherwise the files are
    /// the caller's already).
    pub(crate) fn own(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
        if effective_uid() != 0 {
            return Ok(());
        }
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub(crate) fn own_tree(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
        own(path, uid, gid)?;
        if path.is_dir() && !path.is_symlink() {
            for entry in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
                let entry = entry.map_err(|e| e.to_string())?;
                own_tree(&entry.path(), uid, gid)?;
            }
        }
        Ok(())
    }

    pub(crate) fn chmod(path: &Path, mode: u32) -> Result<(), String> {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
        let meta = fs::symlink_metadata(from).map_err(|e| format!("{}: {e}", from.display()))?;
        if meta.is_dir() {
            fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
            for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
                let entry = entry.map_err(|e| e.to_string())?;
                copy_tree(&entry.path(), &to.join(entry.file_name()))?;
            }
            chmod(to, meta.mode() & 0o777)
        } else if meta.is_file() {
            fs::copy(from, to)
                .map_err(|e| format!("{} to {}: {e}", from.display(), to.display()))?;
            Ok(())
        } else {
            // A bundle holds files and folders only.
            Err(format!("{}: not a file or a folder", from.display()))
        }
    }

    pub(crate) fn remove(path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Err(_) => Ok(()),
            Ok(m) if m.is_dir() => fs::remove_dir_all(path),
            Ok(_) => fs::remove_file(path),
        }
        .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Writes `text` to `path` through a file beside it, so a reader never
    /// sees half of it.
    fn write_file(path: &Path, text: &str, mode: u32) -> Result<(), String> {
        let tmp = path.with_extension("wasp-new");
        fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        chmod(&tmp, mode)?;
        fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// One line in the application folder's log of what was done to it.
    pub(crate) struct Journal {
        pub path: PathBuf,
        pub what: &'static str,
    }

    impl Journal {
        fn line(&self, text: &str) {
            if let Ok(mut f) = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                let _ = writeln!(f, "{} {}: {text}", now_utc(), self.what);
                let _ = chmod(&self.path, 0o600);
                // The application folder's owner keeps it, not root.
                if let Some(dir) = self.path.parent()
                    && let Ok(m) = fs::metadata(dir)
                {
                    let _ = own(&self.path, m.uid(), m.gid());
                }
            }
        }
    }

    /// What a step found or did.
    enum Outcome {
        /// Nothing to do.
        Already(String),
        /// What it will do (a plan).
        Will(String),
        /// What it did.
        Done(String),
    }

    // ---------------------------------------------------------------
    // The sites a configuration serves, and checking them.

    /// The first name of each site the configuration serves: `site.hosts`
    /// and every host profile's `hosts`.
    pub(crate) fn site_names(config: &Config) -> Vec<String> {
        let first = |key: &str| -> Option<String> {
            config
                .get::<Vec<String>>(key)
                .ok()
                .flatten()
                .and_then(|h| h.into_iter().next())
        };
        let mut names: Vec<String> = first("site.hosts").into_iter().collect();
        for profile in config.keys("host") {
            if let Some(h) = first(&format!("host.{profile}.hosts"))
                && !names.contains(&h)
            {
                names.push(h);
            }
        }
        names.retain(|n| plain(n, true));
        names
    }

    /// The address cPanel serves `name` on (`ip:` in its userdata), when
    /// this is a cPanel server and the caller may read it.
    fn served_on(name: &str) -> Option<String> {
        for account in fs::read_dir(sys("/var/cpanel/userdata"))
            .ok()?
            .filter_map(Result::ok)
        {
            if let Ok(text) = fs::read_to_string(account.path().join(name))
                && let Some(ip) = userdata_value(&text, "ip")
                && ip.parse::<std::net::IpAddr>().is_ok()
            {
                return Some(ip);
            }
        }
        None
    }

    /// `GET https://<name><path>` on this server: on the address cPanel
    /// serves the domain on (a front end may refuse its other addresses,
    /// loopback too), else wherever the name resolves. The status, or 0
    /// when nothing answered.
    pub(crate) fn status(name: &str, path: &str, extra: &[&str]) -> u16 {
        let resolve = served_on(name).map(|ip| format!("{name}:443:{ip}"));
        let url = format!("https://{name}{path}");
        let mut args = vec![
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "20",
        ];
        if let Some(r) = &resolve {
            args.extend(["--resolve", r.as_str()]);
        }
        args.extend_from_slice(extra);
        args.push(&url);
        run("curl", &args)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// `GET http://<listen>/ready` with `Host: <name>`: wasp itself, with
    /// no server in front (a systemd install). The status, or 0.
    fn status_local(listen: &str, name: &str) -> u16 {
        // A wildcard address is reached on loopback.
        let at = listen
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "[::1]:");
        let host = format!("Host: {name}");
        let url = format!("http://{at}/ready");
        // As the web server in front would ask, for a visitor (a documentation
        // address: a loopback one would be a proxy hop, not a client). Believed
        // only when wasp trusts a proxy on loopback; ignored otherwise.
        run(
            "curl",
            &[
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                "20",
                "-H",
                &host,
                "-H",
                "X-Forwarded-For: 192.0.2.1",
                "-H",
                "X-Forwarded-Proto: https",
                &url,
            ],
        )
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
    }

    /// Waits up to `within` for every site's `/ready` to answer 200 (over
    /// https, or straight from wasp on `local`): the ones that did not,
    /// with what they answered.
    pub(crate) fn check_sites(
        names: &[String],
        local: Option<&str>,
        within: Duration,
    ) -> Vec<(String, u16)> {
        let until = Instant::now() + within;
        let mut left: Vec<(String, u16)> = names.iter().map(|n| (n.clone(), 0)).collect();
        loop {
            for (name, code) in &mut left {
                *code = match local {
                    Some(listen) => status_local(listen, name),
                    None => status(name, "/ready", &[]),
                };
            }
            left.retain(|(_, code)| *code != 200);
            if left.is_empty() || Instant::now() >= until {
                return left;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    /// Restarts the application in `dir`: through Passenger when it runs
    /// it, else the systemd unit `service`.
    pub(crate) fn restart(dir: &Path, service: Option<&str>) -> Result<String, String> {
        if let Some(unit) = service {
            run("systemctl", &["restart", unit])?;
            return Ok(format!("systemctl restart {unit}"));
        }
        let mut cmd = Command::new("passenger-config");
        cmd.args(["restart-app", &dir.to_string_lossy()]);
        if sys(PASSENGER_REGISTRY).is_dir() {
            cmd.env("PASSENGER_INSTANCE_REGISTRY_DIR", sys(PASSENGER_REGISTRY));
        }
        match cmd.stdin(Stdio::null()).output() {
            Ok(out) if out.status.success() => Ok("passenger-config restart-app".to_owned()),
            Ok(out) => Err(format!(
                "passenger-config restart-app: {}",
                last_lines(&String::from_utf8_lossy(&out.stderr), 2)
            )),
            Err(_) => Err(
                "no passenger-config here: restart wasp yourself, or pass --service <systemd unit>"
                    .to_owned(),
            ),
        }
    }

    /// The configuration of the install in `dir`: `wasp.conf` beside the
    /// binary (cPanel), else `/etc/wasp/wasp.conf` (systemd).
    pub(crate) fn config_of(dir: &Path) -> PathBuf {
        let beside = dir.join("wasp.conf");
        if beside.is_file() {
            beside
        } else {
            sys("/etc/wasp/wasp.conf")
        }
    }

    pub(crate) fn read_config(path: &Path) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::from_text(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The data folder of the install in `dir`: `data/` beside the binary
    /// (cPanel), else `/var/lib/wasp` (systemd).
    pub(crate) fn data_of(dir: &Path) -> PathBuf {
        let beside = dir.join("data");
        if beside.is_dir() {
            beside
        } else {
            sys("/var/lib/wasp")
        }
    }

    /// An audit line by the installer in the install's audit file (the one
    /// the site writes its own to), owned like the data folder. A line that
    /// can't be kept is said, never fatal.
    pub(crate) fn audit(data: &Path, action: &str, detail: &str) {
        let Ok(meta) = fs::metadata(data) else {
            return;
        };
        let file = data.join(crate::events::AUDIT_FILE);
        match crate::events::append_audit(&file, "", "installer", action, "", detail) {
            Ok(()) => {
                let _ = own(&file, meta.uid(), meta.gid());
            }
            Err(why) => crate::errln!("the audit line was not kept: {why}"),
        }
    }

    /// The systemd unit an install in `dir` runs as, when it has no
    /// `wasp.conf` of its own and the unit is there.
    pub(crate) fn service_of(dir: &Path, given: Option<String>) -> Option<String> {
        given.or_else(|| {
            (!dir.join("wasp.conf").is_file() && sys(UNIT).is_file()).then(|| "wasp".to_owned())
        })
    }

    /// Where wasp listens, for checking it with no server in front.
    pub(crate) fn listen_of(config: &Config) -> String {
        config
            .get_or("gateway.listen", "127.0.0.1:8080".to_owned())
            .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
    }

    // ---------------------------------------------------------------
    // upgrade and rollback.

    /// The files a bundle puts in the application folder: the binary, the
    /// start shim, the example configuration, the notes, each theme folder.
    fn bundle_items(bundle: &Path) -> Result<Vec<PathBuf>, String> {
        let mut items = Vec::new();
        for name in ["wasp", "app.js", "wasp.conf.example"] {
            if bundle.join(name).is_file() {
                items.push(PathBuf::from(name));
            }
        }
        if !items.iter().any(|i| i == Path::new("wasp")) {
            return Err(format!("{}: no wasp binary in it", bundle.display()));
        }
        for entry in fs::read_dir(bundle).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            if Path::new(&name).extension().is_some_and(|e| e == "md") {
                items.push(PathBuf::from(name));
            }
        }
        if let Ok(themes) = fs::read_dir(bundle.join("themes")) {
            for entry in themes {
                let entry = entry.map_err(|e| e.to_string())?;
                if entry.path().is_dir() {
                    items.push(Path::new("themes").join(entry.file_name()));
                }
            }
        }
        Ok(items)
    }

    /// Puts `item` from `from` in `dir` through a name beside it, so a
    /// reader sees the old one or the new one.
    fn put(from: &Path, dir: &Path, item: &Path) -> Result<(), String> {
        let target = dir.join(item);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let new = PathBuf::from(format!("{}.wasp-new", target.display()));
        let old = PathBuf::from(format!("{}.wasp-old", target.display()));
        remove(&new)?;
        copy_tree(&from.join(item), &new)?;
        if target.is_dir() {
            remove(&old)?;
            fs::rename(&target, &old).map_err(|e| format!("{}: {e}", target.display()))?;
            fs::rename(&new, &target).map_err(|e| format!("{}: {e}", target.display()))?;
            remove(&old)
        } else {
            fs::rename(&new, &target).map_err(|e| format!("{}: {e}", target.display()))
        }
    }

    /// `wasp upgrade <bundle.tar.gz> [--dir <folder>] [--service <unit>]
    /// [--reauthenticate]`. `--reauthenticate`: the new build reauthenticates
    /// the database once, between the old one's stop and its first open
    /// (`wasp db upgrade --reauthenticate`), for an upgrade to a build whose
    /// nex-db vouches for its files and must first accept them.
    ///
    /// # Errors
    ///
    /// What stopped it, after putting the previous files back when they
    /// had been replaced.
    pub fn upgrade(args: &[String]) -> Result<String, String> {
        let mut bundle = None;
        let mut dir = None;
        let mut service = None;
        let mut commit = None;
        let mut reauthenticate = false;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--dir" => dir = it.next().map(PathBuf::from),
                "--service" => service = it.next().cloned(),
                "--commit" => commit = it.next().cloned(),
                "--reauthenticate" => reauthenticate = true,
                s if s.starts_with('-') => return Err(format!("unknown option {s}")),
                s => bundle = Some(PathBuf::from(s)),
            }
        }
        let bundle = bundle.ok_or("usage: wasp upgrade <bundle.tar.gz> [--dir <application folder>] [--service <systemd unit>] [--commit <commit>] [--reauthenticate]")?;
        let dir = match dir {
            Some(d) => d,
            None => std::env::current_exe()
                .map_err(|e| e.to_string())?
                .parent()
                .ok_or("no application folder")?
                .to_path_buf(),
        };
        let dir = fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let conf = config_of(&dir);
        let config = read_config(&conf)?;
        let names = site_names(&config);
        let service = service_of(&dir, service);
        let listen = service.as_ref().map(|_| listen_of(&config));
        let owner = fs::metadata(&dir).map_err(|e| e.to_string())?;
        let journal = Journal {
            path: dir.join("install.log"),
            what: "upgrade",
        };

        // 1. The bundle is what was built: its checksum file beside it.
        let sum = PathBuf::from(format!("{}.sha256", bundle.display()));
        if !sum.is_file() {
            return Err(format!(
                "{} is missing: download it with the bundle",
                sum.display()
            ));
        }
        let at = bundle
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let checked = Command::new("sha256sum")
            .args(["-c", &sum.file_name().unwrap_or_default().to_string_lossy()])
            .current_dir(at)
            .output()
            .map_err(|e| format!("sha256sum: {e}"))?;
        if !checked.status.success() {
            return Err(format!(
                "the bundle does not match its checksum: {}",
                last_lines(&String::from_utf8_lossy(&checked.stdout), 1)
            ));
        }
        crate::outln!("checked   the bundle matches its checksum");

        // 2. Unpacked beside the application, never over it.
        let unpack = dir.join(".upgrade");
        remove(&unpack)?;
        fs::create_dir(&unpack).map_err(|e| e.to_string())?;
        chmod(&unpack, 0o700)?;
        run(
            "tar",
            &[
                "-xzf",
                &bundle.to_string_lossy(),
                "-C",
                &unpack.to_string_lossy(),
            ],
        )?;
        let new = fs::read_dir(&unpack)
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.is_dir() && p.join("wasp").is_file())
            .ok_or("the bundle holds no wasp folder")?;
        let items = bundle_items(&new)?;

        // 3. The new binary reads the configuration before it replaces
        // anything: a key it no longer knows stops here, not at the start.
        let checked = Command::new(new.join("wasp"))
            .arg("check")
            .current_dir(&dir)
            .env("WASP_CONFIG", &conf)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("the new wasp: {e}"))?;
        if !checked.status.success() {
            remove(&unpack)?;
            return Err(format!(
                "the new wasp refuses this configuration, nothing changed: {}",
                last_lines(&String::from_utf8_lossy(&checked.stderr), 2)
            ));
        }
        crate::outln!("checked   the new wasp reads wasp.conf");

        // 3b. The new binary is the build the bundle is named for (or the
        // one `--commit` asks for): a bundle packed from a stale build is
        // refused before anything changes.
        let label = new
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let wanted = commit.or_else(|| commit_of_label(&label));
        if let Some(wanted) = wanted {
            let said = Command::new(new.join("wasp"))
                .arg("--version")
                .stdin(Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let built = commit_of_version(&said);
            if !crate::same_commit(&built, &wanted) {
                remove(&unpack)?;
                let built = if built.is_empty() {
                    "names no commit".to_owned()
                } else {
                    format!("is built from {built}")
                };
                journal.line(&format!(
                    "refused {label}: its wasp {built}, not {wanted}; nothing changed"
                ));
                return Err(format!(
                    "the bundle's wasp {built}, not {wanted}: refused, nothing changed"
                ));
            }
            crate::outln!("checked   the new wasp is built from {wanted}");
        }

        // 4. The running files, kept.
        let keep = dir.join("previous.wasp-new");
        remove(&keep)?;
        fs::create_dir(&keep).map_err(|e| e.to_string())?;
        for item in &items {
            if dir.join(item).exists() {
                if let Some(parent) = keep.join(item).parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                copy_tree(&dir.join(item), &keep.join(item))?;
            }
        }
        remove(&dir.join("previous"))?;
        fs::rename(&keep, dir.join("previous")).map_err(|e| e.to_string())?;
        chmod(&dir.join("previous"), 0o700)?;
        own_tree(&dir.join("previous"), owner.uid(), owner.gid())?;
        crate::outln!("kept      the running files in previous/");

        // 5. The new ones in.
        for item in &items {
            put(&new, &dir, item)?;
            own_tree(&dir.join(item), owner.uid(), owner.gid())?;
        }
        remove(&unpack)?;
        journal.line(&format!("{label} put in, previous files in previous/"));
        crate::outln!("put in    {label}");

        // 6. The database brought up to the new build with the site
        // stopped (`wasp db upgrade`), then restarted and checked; back to
        // the previous files if either fails or a site does not answer.
        let upgraded = upgrade_database(&dir, &conf, service.as_deref(), reauthenticate);
        if let Ok(said) = &upgraded {
            journal.line(&format!("database: {said}"));
            crate::outln!("database  {said}");
            // The previous build can't open the database once a one-way
            // change was made to its files: never put it back by itself.
            for change in crate::format::CHANGES {
                if said.contains(change.says) {
                    let _ = fs::write(
                        dir.join("previous").join(change.mark),
                        change.why_not_previous(),
                    );
                }
            }
        }
        let site = Site {
            dir: &dir,
            conf: &conf,
            uid: owner.uid(),
            gid: owner.gid(),
            names: &names,
            journal: &journal,
        };
        serve_or_go_back(
            &site,
            &label,
            upgraded,
            &|| restart(&dir, service.as_deref()),
            &|| check_sites(&names, listen.as_deref(), Duration::from_secs(90)),
        )
    }

    /// The install an upgrade or a rollback works on.
    pub(crate) struct Site<'a> {
        pub dir: &'a Path,
        pub conf: &'a Path,
        /// The application folder's owner.
        pub uid: u32,
        pub gid: u32,
        pub names: &'a [String],
        pub journal: &'a Journal,
    }

    /// The end of an upgrade: once the database step said `upgraded`, the
    /// restart and the check of every site; when either fails, the previous
    /// files back (and, when the upgrade made a one-way change to the
    /// database's files, the backup from before it with them), restarted
    /// and checked again.
    pub(crate) fn serve_or_go_back(
        site: &Site<'_>,
        label: &str,
        upgraded: Result<String, String>,
        restart: &dyn Fn() -> Result<String, String>,
        check: &dyn Fn() -> Vec<(String, u16)>,
    ) -> Result<String, String> {
        let restarted = upgraded.and_then(|_| restart()).and_then(|how| {
            let failing = check();
            if failing.is_empty() {
                Ok(how)
            } else {
                Err(format!(
                    "not answering after the restart: {}",
                    said(&failing)
                ))
            }
        });
        let why = match restarted {
            Ok(how) => {
                site.journal.line(&format!(
                    "{label} serving ({how}); checked {}",
                    site.names.join(", ")
                ));
                audit(&data_of(site.dir), "wasp_upgraded", label);
                return Ok(format!(
                    "upgraded to {label}: {} answer; `wasp rollback` goes back",
                    site.names.join(", ")
                ));
            }
            Err(why) => why,
        };
        site.journal
            .line(&format!("{label} failed: {why}; rolling back"));
        crate::errln!("failed    {why}; putting the previous files back");
        let back = if let Some(change) = previous_change(site.dir) {
            previous_on_before(site, change).map(|said| {
                crate::errln!("database  {said}");
            })
        } else {
            swap_previous(site.dir, site.uid, site.gid)
        };
        match back.and_then(|()| restart()).map(|_| check()) {
            Ok(failing) if failing.is_empty() => {
                site.journal.line("rolled back, serving");
                audit(&data_of(site.dir), "wasp_upgrade_rolled_back", label);
                // `wasp rollback` now would put the new build back in.
                let next = if why.contains("--reauthenticate") {
                    " Don't run `wasp rollback`: the earlier build is the one running. Upgrade again with --reauthenticate; its stop of the running build is the clean close the step needs."
                } else {
                    " Don't run `wasp rollback`: the earlier build is the one running."
                };
                Err(format!(
                    "{why}. The previous files are back and serving.{next}"
                ))
            }
            Ok(failing) => Err(format!(
                "{why}. The previous files are back but {} still do not answer",
                said(&failing)
            )),
            Err(e) => Err(format!(
                "{why}. Putting the previous files back failed too: {e}"
            )),
        }
    }

    /// Puts the previous build back after the upgrade that made the one-way
    /// `change` to the database's files, on the database as the backup put
    /// aside before it holds it: the previous build can't open the changed
    /// one. What was written since that backup is lost, and said so; the
    /// changed database is kept beside, never deleted. When the database
    /// can't be put back, the new build is put back too (it opens the
    /// changed one). An upgrade that made more than one change marks
    /// previous/ for each, and the backup from before the first holds the
    /// database from before them all, so every mark goes with it.
    fn previous_on_before(site: &Site<'_>, change: &Change) -> Result<String, String> {
        let previous = site.dir.join("previous");
        let marked: Vec<&Change> = crate::format::CHANGES
            .into_iter()
            .filter(|c| previous.join(c.mark).exists())
            .collect();
        let unmark = || {
            for c in &marked {
                let _ = fs::remove_file(previous.join(c.mark));
            }
        };
        let mark = || {
            for c in &marked {
                let _ = fs::write(previous.join(c.mark), c.why_not_previous());
            }
        };
        unmark();
        if let Err(e) = swap_previous(site.dir, site.uid, site.gid) {
            mark();
            return Err(e);
        }
        // The database from before a change to it; the files sent in chat
        // and the pictures unsealed in place after a change to them.
        let back = if change.files {
            Ok(None)
        } else {
            database_from_before(site, change).map(Some)
        }
        .and_then(|db| {
            let files = if marked.iter().any(|c| c.files) {
                Some(files_from_before(site)?)
            } else {
                None
            };
            Ok(db.into_iter().chain(files).collect::<Vec<_>>().join("; "))
        });
        match back {
            Ok(said) => {
                site.journal.line(&said);
                Ok(said)
            }
            Err(e) => {
                let back = swap_previous(site.dir, site.uid, site.gid);
                mark();
                Err(match back {
                    Ok(()) => format!(
                        "the backup from before {} could not be put in ({e}): the new build is back in place",
                        change.name
                    ),
                    Err(b) => format!(
                        "the backup from before {} could not be put in ({e}), and the new build could not be put back either ({b})",
                        change.name
                    ),
                })
            }
        }
    }

    /// Unseals the files sent in chat and the pictures in place, with any
    /// wasp that starts waiting and the running one stopped, for the
    /// previous build, which reads them only as they are: nothing is lost.
    /// The backups' copies lose their mark too, so a restore later reads
    /// the plain files the previous build's backups copy.
    fn files_from_before(site: &Site<'_>) -> Result<String, String> {
        let config = read_config(site.conf)?;
        let data = data_of(site.dir);
        let db: PathBuf = config
            .get("nex.path")
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| data.join("nex"));
        let wait: Duration = config
            .get_or("nex.lock_wait", crate::nex::LOCK_WAIT)
            .map_err(|e| e.to_string())?;
        let owner = fs::metadata(&data).map_err(|e| format!("{}: {e}", data.display()))?;
        let n = {
            let _waiting = crate::nex::Upgrading::begin(&db)?;
            crate::nex::stop_holder(&db, wait)?;
            crate::unseal_files(&config, &data)?
        };
        let root = crate::blob_root(&config, &data)?;
        if root.exists() {
            own_tree(&root, owner.uid(), owner.gid())?;
        }
        if let Some(settings) = crate::backup::BackupSettings::from_config(&config)? {
            use crate::blob::Objects as _;
            let copies = settings.path.join("blobs");
            for realm in fs::read_dir(&copies).into_iter().flatten().flatten() {
                if realm.path().is_dir()
                    && let Ok(files) = crate::blob::LocalFiles::open(&realm.path())
                {
                    let _ = files.set_sealed(false);
                    let _ = own_tree(&realm.path(), owner.uid(), owner.gid());
                }
            }
        }
        crate::format::forget_from(&db, &crate::format::FILE_SEALING);
        Ok(format!(
            "the files sent in chat and the pictures are unsealed again for the previous build ({n} files; nothing is lost)"
        ))
    }

    /// The one-way change the files in `previous/` came before, if any: the
    /// first, when there are more (its backup is from before them all).
    fn previous_change(dir: &Path) -> Option<&'static Change> {
        crate::format::CHANGES
            .into_iter()
            .find(|c| dir.join("previous").join(c.mark).exists())
    }

    /// Replaces the database with the one the backup put aside before
    /// `change` holds: restored beside it first, then, with any wasp that
    /// starts waiting and the running one stopped, the changed one moved
    /// aside (`<nex>.<done>-<time>`) and the restored one moved in.
    fn database_from_before(site: &Site<'_>, change: &Change) -> Result<String, String> {
        let config = read_config(site.conf)?;
        let data = data_of(site.dir);
        let db: PathBuf = config
            .get("nex.path")
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| data.join("nex"));
        let backups = crate::backup::BackupSettings::from_config(&config)?
            .ok_or_else(|| {
                format!(
                    "backup.path is not set, so there is no backup from before {}",
                    change.name
                )
            })?
            .path;
        let before = crate::backup::to_restore(&backups.join(change.aside)).ok_or_else(|| {
            format!(
                "the upgrade that made it found no backup to put in {}",
                change.aside
            )
        })?;
        if !before.join("BACKUP").is_file() {
            return Err(format!("{} holds no backup", before.display()));
        }
        let wait: Duration = config
            .get_or("nex.lock_wait", crate::nex::LOCK_WAIT)
            .map_err(|e| e.to_string())?;
        let owner = fs::metadata(&data).map_err(|e| format!("{}: {e}", data.display()))?;
        let restoring = beside(&db, "restoring");
        remove(&restoring)?;
        crate::nex::restore(&before, &restoring)
            .map_err(|e| format!("restoring {}: {e}", before.display()))?;
        own_tree(&restoring, owner.uid(), owner.gid())?;
        let at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let aside = beside(&db, &format!("{}-{at}", change.done));
        {
            let _waiting = crate::nex::Upgrading::begin(&db)?;
            crate::nex::stop_holder(&db, wait)?;
            fs::rename(&db, &aside).map_err(|e| format!("moving {} aside: {e}", db.display()))?;
            if let Err(e) = fs::rename(&restoring, &db) {
                let _ = fs::rename(&aside, &db);
                return Err(format!("moving the restored database in: {e}"));
            }
        }
        crate::format::forget_from(&db, change);
        Ok(format!(
            "WHAT WAS WRITTEN SINCE THE UPGRADE THAT {} THE DATABASE IS LOST: the database is back to the backup put aside in {}, for the previous build; the {} database is kept in {}",
            change.done.to_uppercase(),
            change.aside,
            change.done,
            aside.display()
        ))
    }

    /// `<db>.<what>`, beside the database folder `db`.
    fn beside(db: &Path, what: &str) -> PathBuf {
        let mut name = db.file_name().unwrap_or_default().to_os_string();
        name.push(".");
        name.push(what);
        db.with_file_name(name)
    }

    /// Runs the new `wasp db upgrade --stop` as the account that owns the
    /// data, in the install in `dir`: the running wasp stops (a systemd
    /// unit is stopped first), and the new one opens the database and
    /// closes it, so what it writes at its first open is not done inside a
    /// start the application server times. What it said.
    fn upgrade_database(
        dir: &Path,
        conf: &Path,
        service: Option<&str>,
        reauthenticate: bool,
    ) -> Result<String, String> {
        let data = data_of(dir);
        let uid = fs::metadata(&data)
            .map_err(|e| format!("{}: {e}", data.display()))?
            .uid();
        let account = account_of_uid(uid).ok_or_else(|| format!("no account has uid {uid}"))?;
        if let Some(unit) = service {
            run("systemctl", &["stop", unit])?;
        }
        let mut cmd = Command::new("runuser");
        cmd.args(["-u", &account, "--"])
            .arg(dir.join("wasp"))
            .args(["db", "upgrade", "--stop"])
            .args(reauthenticate.then_some("--reauthenticate"))
            .current_dir(if service.is_some() { &data } else { dir })
            .stdin(Stdio::null());
        for (key, value) in run_env(conf, service.is_some().then_some(data.as_path())) {
            cmd.env(key, value);
        }
        let out = cmd.output().map_err(|e| format!("runuser: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "the new wasp could not upgrade the database: {}",
                last_lines(&String::from_utf8_lossy(&out.stderr), 2)
            ));
        }
        // Its warnings (a copy of the folder made before the open, after an
        // unclean stop) are said here too, not lost with the rest.
        for line in String::from_utf8_lossy(&out.stderr)
            .lines()
            .filter(|l| l.starts_with("warning: "))
        {
            crate::outln!("database  {line}");
        }
        Ok(last_lines(&String::from_utf8_lossy(&out.stdout), 1))
    }

    /// The environment wasp runs with: its configuration, and for a systemd
    /// install (`data` given) the folders the unit gives it.
    fn run_env(config: &Path, data: Option<&Path>) -> Vec<(&'static str, PathBuf)> {
        let mut env = vec![("WASP_CONFIG", config.to_path_buf())];
        if let Some(data) = data {
            env.extend([
                ("WASP_DATA_DIR", data.to_path_buf()),
                ("WASP_STATE_DIR", data.join("state")),
                ("WASP_LOGS_DIR", sys("/var/log/wasp")),
                ("WASP_CACHE_DIR", sys("/var/cache/wasp")),
                ("WASP_TEMP_DIR", sys("/var/cache/wasp/tmp")),
                ("WASP_RUNTIME_DIR", sys("/var/cache/wasp/run")),
                ("WASP_CONFIG_DIR", sys("/etc/wasp")),
            ]);
        }
        env
    }

    /// The name of the account with `uid` (`getent passwd`, else
    /// `/etc/passwd`).
    fn account_of_uid(uid: u32) -> Option<String> {
        let parse = |line: &str| {
            let f: Vec<&str> = line.trim().split(':').collect();
            (f.len() >= 3 && f[2] == uid.to_string()).then(|| f[0].to_owned())
        };
        if let Ok(out) = run("getent", &["passwd", &uid.to_string()])
            && let Some(found) = out.lines().find_map(parse)
        {
            return Some(found);
        }
        fs::read_to_string("/etc/passwd")
            .ok()?
            .lines()
            .find_map(parse)
    }

    pub(crate) fn said(failing: &[(String, u16)]) -> String {
        failing
            .iter()
            .map(|(n, c)| {
                if *c == 0 {
                    format!("{n} (no answer)")
                } else {
                    format!("{n} ({c})")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Swaps every item in `previous/` with the running one, so the running
    /// ones become the previous ones.
    pub(crate) fn swap_previous(dir: &Path, uid: u32, gid: u32) -> Result<(), String> {
        let previous = dir.join("previous");
        if !previous.join("wasp").is_file() {
            return Err("there is nothing in previous/ to go back to".to_owned());
        }
        if let Some(change) = previous_change(dir) {
            return Err(change.why_not_previous());
        }
        let items = bundle_items(&previous)?;
        let swap = dir.join("previous.wasp-swap");
        remove(&swap)?;
        fs::create_dir(&swap).map_err(|e| e.to_string())?;
        for item in &items {
            if dir.join(item).exists() {
                if let Some(parent) = swap.join(item).parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                copy_tree(&dir.join(item), &swap.join(item))?;
            }
        }
        for item in &items {
            put(&previous, dir, item)?;
            own_tree(&dir.join(item), uid, gid)?;
        }
        remove(&previous)?;
        fs::rename(&swap, &previous).map_err(|e| e.to_string())?;
        chmod(&previous, 0o700)?;
        own_tree(&previous, uid, gid)
    }

    /// `wasp rollback [--dir <folder>] [--service <unit>]
    /// [--restore-before-upgrade]`. After an upgrade that made a one-way
    /// change to the database's files (content sealed, say), the previous
    /// build goes back only with `--restore-before-upgrade`, on the backup
    /// put aside before it. `--restore-before-sealing` is the older name.
    ///
    /// # Errors
    ///
    /// When there is nothing to go back to, or the sites do not answer.
    pub fn rollback(args: &[String]) -> Result<String, String> {
        let mut dir = None;
        let mut service = None;
        let mut restore_before = false;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--dir" => dir = it.next().map(PathBuf::from),
                "--service" => service = it.next().cloned(),
                "--restore-before-upgrade" | "--restore-before-sealing" => restore_before = true,
                s => return Err(format!("unknown argument {s}")),
            }
        }
        let dir = match dir {
            Some(d) => d,
            None => std::env::current_exe()
                .map_err(|e| e.to_string())?
                .parent()
                .ok_or("no application folder")?
                .to_path_buf(),
        };
        let dir = fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let config = read_config(&config_of(&dir))?;
        let names = site_names(&config);
        let service = service_of(&dir, service);
        let listen = service.as_ref().map(|_| listen_of(&config));
        let owner = fs::metadata(&dir).map_err(|e| e.to_string())?;
        let journal = Journal {
            path: dir.join("install.log"),
            what: "rollback",
        };
        // The build put back reads the configuration first, as an upgrade
        // has the new one do: a setting added for the newer build, which
        // the older one doesn't know, stops here, not at its start.
        let previous = dir.join("previous").join("wasp");
        if previous.is_file() {
            let checked = Command::new(&previous)
                .arg("check")
                .current_dir(&dir)
                .env("WASP_CONFIG", config_of(&dir))
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("the wasp in previous/: {e}"))?;
            if !checked.status.success() {
                return Err(format!(
                    "the wasp in previous/ refuses this configuration, nothing changed (take out what it doesn't know, then roll back): {}",
                    last_lines(&String::from_utf8_lossy(&checked.stderr), 2)
                ));
            }
        }
        match (previous_change(&dir), restore_before) {
            (Some(change), true) => {
                let site = Site {
                    dir: &dir,
                    conf: &config_of(&dir),
                    uid: owner.uid(),
                    gid: owner.gid(),
                    names: &names,
                    journal: &journal,
                };
                let said = previous_on_before(&site, change)?;
                crate::errln!("database  {said}");
            }
            // Files unsealed in place: nothing is lost, so no flag is
            // needed.
            (Some(change), false) if change.files => {
                let site = Site {
                    dir: &dir,
                    conf: &config_of(&dir),
                    uid: owner.uid(),
                    gid: owner.gid(),
                    names: &names,
                    journal: &journal,
                };
                let said = previous_on_before(&site, change)?;
                crate::errln!("files     {said}");
            }
            (None, true) => {
                return Err(
                    "previous/ is not from before a change to the database's files: `wasp rollback` alone puts it back"
                        .to_owned(),
                );
            }
            _ => swap_previous(&dir, owner.uid(), owner.gid())?,
        }
        journal.line("previous files put back; the ones replaced are in previous/");
        let how = restart(&dir, service.as_deref())?;
        let failing = check_sites(&names, listen.as_deref(), Duration::from_secs(90));
        if failing.is_empty() {
            journal.line(&format!("serving ({how})"));
            audit(&data_of(&dir), "wasp_rolled_back", "");
            Ok(format!(
                "rolled back: {} answer; `wasp rollback` again goes forward",
                names.join(", ")
            ))
        } else {
            journal.line(&format!("not answering: {}", said(&failing)));
            Err(format!(
                "rolled back, but not answering: {}",
                said(&failing)
            ))
        }
    }

    // ---------------------------------------------------------------
    // install.

    /// One domain the install serves.
    struct Domain {
        name: String,
        docroot: Option<PathBuf>,
        force_https: bool,
        /// The Passenger application it is registered as, if it is.
        app: Option<String>,
    }

    /// The kind of host.
    enum Host {
        /// A cPanel account, behind Apache's Passenger (and ea-nginx).
        Cpanel,
        /// A server of your own: a systemd service listening on `listen`,
        /// behind whatever web server you put in front.
        Systemd { listen: String },
    }

    /// What `wasp install` found and was asked for.
    struct Plan {
        host: Host,
        /// The cPanel account, or the service's user.
        account: String,
        /// The account's ids; `u32::MAX` until a systemd install makes it.
        uid: u32,
        gid: u32,
        /// The application folder: the binary, the shim, the themes.
        dir: PathBuf,
        /// `wasp.conf`.
        config: PathBuf,
        /// The data folder (the database, `gate.key`).
        data: PathBuf,
        name: String,
        admin: String,
        domains: Vec<Domain>,
        bundle: PathBuf,
        node: Option<PathBuf>,
        nginx: bool,
        backups: PathBuf,
        password: Option<String>,
        /// Only saying what it would do: the password is not asked.
        dry_run: bool,
    }

    impl Plan {
        fn systemd(&self) -> bool {
            matches!(self.host, Host::Systemd { .. })
        }

        fn backup(&self, path: &Path) -> Result<(), String> {
            if !path.exists() {
                return Ok(());
            }
            let to = self.backups.join(path.strip_prefix("/").unwrap_or(path));
            if to.exists() {
                return Ok(());
            }
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            chmod(&self.backups, 0o700)?;
            copy_tree(path, &to)
        }

        /// One line in this install's list of changes (`manifest.txt` in
        /// its backups folder), which `wasp uninstall` reads. Written before
        /// the change, so a change that fails halfway is undone too.
        fn note(&self, line: &str) -> Result<(), String> {
            fs::create_dir_all(&self.backups)
                .map_err(|e| format!("{}: {e}", self.backups.display()))?;
            chmod(&self.backups, 0o700)?;
            let path = self.backups.join(MANIFEST);
            let new = !path.exists();
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let mut text = String::new();
            if new {
                let host = if self.systemd() { "systemd" } else { "cpanel" };
                let _ = writeln!(text, "host {host}");
                let _ = writeln!(text, "account {}", self.account);
                let _ = writeln!(text, "data {}", self.data.display());
            }
            let _ = writeln!(text, "{line}");
            f.write_all(text.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))
        }

        /// Writes a root-owned include (644), keeping the old one.
        fn include(&self, path: &Path, text: &str, dry: bool) -> Result<Outcome, String> {
            // The same directives in place (written by hand, say, with other
            // comments) is done: nothing is rewritten and nothing restarts.
            if fs::read_to_string(path).is_ok_and(|t| directives(&t) == directives(text)) {
                return Ok(Outcome::Already(format!("{} is in place", path.display())));
            }
            if dry {
                return Ok(Outcome::Will(format!("write {}", path.display())));
            }
            let kind = if path.exists() { "changed" } else { "created" };
            self.backup(path)?;
            self.note(&format!("{kind} {}", path.display()))?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            write_file(path, text, 0o644)?;
            Ok(Outcome::Done(format!("wrote {}", path.display())))
        }

        /// The folders the install makes: path, mode, owner.
        fn folders(&self) -> Vec<(PathBuf, u32, u32, u32)> {
            match self.host {
                Host::Cpanel => vec![(self.dir.clone(), 0o700, self.uid, self.gid)],
                Host::Systemd { .. } => vec![
                    // The binary and the themes: root's, read by the service.
                    (self.dir.clone(), 0o755, 0, 0),
                    (sys("/etc/wasp"), 0o750, 0, self.gid),
                    (self.data.clone(), 0o700, self.uid, self.gid),
                    (sys("/var/log/wasp"), 0o700, self.uid, self.gid),
                    (sys("/var/cache/wasp"), 0o700, self.uid, self.gid),
                ],
            }
        }

        /// What the service's unit gives wasp: the configuration and its
        /// folders (`deploy/systemd/wasp.service`).
        fn service_env(&self) -> Vec<(&'static str, PathBuf)> {
            run_env(&self.config, self.systemd().then_some(self.data.as_path()))
        }
    }

    /// A configuration file's lines without comments, blank lines or
    /// indentation.
    pub(super) fn directives(text: &str) -> Vec<&str> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }

    /// Whether the access list of `path` lets `user` through (`x`).
    fn acl_lets_through(path: &Path, user: &str) -> bool {
        run("getfacl", &["-p", "--omit-header", &path.to_string_lossy()]).is_ok_and(|out| {
            out.lines().any(|l| {
                l.strip_prefix(&format!("user:{user}:"))
                    .is_some_and(|perms| perms.contains('x'))
            })
        })
    }

    /// A user's uid, gid and home (`getent passwd`, else `/etc/passwd`),
    /// or `None` when there is no such user.
    pub(crate) fn passwd(account: &str) -> Option<(u32, u32, PathBuf)> {
        let parse = |line: &str| {
            let f: Vec<&str> = line.trim().split(':').collect();
            (f.len() >= 7 && f[0] == account)
                .then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?, PathBuf::from(f[5]))))
                .flatten()
        };
        if let Ok(out) = run("getent", &["passwd", account])
            && let Some(found) = out.lines().find_map(parse)
        {
            return Some(found);
        }
        fs::read_to_string("/etc/passwd")
            .ok()?
            .lines()
            .find_map(parse)
    }

    /// A value from cPanel's userdata file for a domain (`documentroot`,
    /// `ssl_redirect`).
    pub(super) fn userdata_value(text: &str, key: &str) -> Option<String> {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == key).then(|| v.trim().trim_matches(['\'', '"']).to_owned())
        })
    }

    /// The newest `ea-nodejs<N>` cPanel has, N 18 or more.
    fn newest_node() -> Option<PathBuf> {
        let mut best: Option<(u32, PathBuf)> = None;
        for entry in fs::read_dir(sys("/opt/cpanel"))
            .ok()?
            .filter_map(Result::ok)
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(n) = name
                .strip_prefix("ea-nodejs")
                .and_then(|v| v.parse::<u32>().ok())
            else {
                continue;
            };
            let bin = entry.path().join("bin/node");
            if n >= NODE_MIN && bin.is_file() && best.as_ref().is_none_or(|(b, _)| n > *b) {
                best = Some((n, bin));
            }
        }
        best.map(|(_, p)| p)
    }

    /// The account's Passenger applications: name, path, domain.
    fn passenger_apps(account: &str) -> Result<Vec<(String, String, String)>, String> {
        let out = run(
            "uapi",
            &[
                &format!("--user={account}"),
                "PassengerApps",
                "list_applications",
                "--output=json",
            ],
        )?;
        let v = crate::json::parse(&out).map_err(|e| format!("uapi's answer: {e}"))?;
        let mut apps = Vec::new();
        if let Some(crate::json::Value::Obj(data)) = v.get("result").and_then(|r| r.get("data")) {
            for (name, app) in data {
                let s = |k: &str| {
                    app.get(k)
                        .and_then(crate::json::Value::as_str)
                        .unwrap_or("")
                        .to_owned()
                };
                apps.push((name.clone(), s("path"), s("domain")));
            }
        }
        Ok(apps)
    }

    /// `uapi` answered with status 1.
    fn uapi_ok(out: &str) -> Result<(), String> {
        let v = crate::json::parse(out).map_err(|e| format!("uapi's answer: {e}"))?;
        let result = v.get("result").ok_or("uapi gave no result")?;
        if result.get("status").and_then(crate::json::Value::as_int) == Some(1) {
            Ok(())
        } else {
            Err(format!(
                "uapi refused: {}",
                result
                    .get("errors")
                    .map_or_else(String::new, |e| format!("{e:?}"))
            ))
        }
    }

    /// Apache's configuration rebuilt from cPanel's includes, checked, and
    /// restarted the cPanel way.
    fn apache_rebuild() -> Result<(), String> {
        run(&sys_str("/usr/local/cpanel/scripts/rebuildhttpdconf"), &[])?;
        run("apachectl", &["-t"])?;
        run(&sys_str("/usr/local/cpanel/scripts/restartsrv_httpd"), &[])?;
        Ok(())
    }

    /// nginx's configuration for `account` rebuilt, checked and reloaded
    /// (never restarted).
    fn nginx_reload(account: &str) -> Result<(), String> {
        let ea = sys_str(EA_NGINX);
        run("nginx", &["-t"])?;
        run(&ea, &["config", account, "--no-reload"])?;
        run("nginx", &["-t"])?;
        run(&ea, &["reload"])?;
        Ok(())
    }

    /// The text of the per-domain Apache include that keeps one instance
    /// running (and, for a second domain, puts it in the first one's
    /// process group).
    pub(super) fn passenger_include(account: &str, group: Option<&str>) -> String {
        let mut text = String::from(
            "# wasp: keep the application running. Passenger stops an app process left\n\
             # idle for PassengerPoolIdleTime (server-wide, 300 s by default), which would\n\
             # drop every messenger connection and make the next visitor wait for a start.\n\
             # Written by `wasp install`.\n",
        );
        if let Some(app) = group {
            let _ = write!(
                text,
                "<Location \"/\">\n    <IfModule mod_passenger.c>\n        PassengerAppGroupName \"{account} - {app}\"\n    </IfModule>\n</Location>\n"
            );
        }
        text.push_str("<IfModule mod_passenger.c>\n    PassengerMinInstances 1\n</IfModule>\n");
        text
    }

    /// The nginx include that sends `/ws/` straight to the start shim.
    pub(super) fn nginx_include(dir: &Path) -> String {
        format!(
            "# wasp: WebSocket upgrades for the messenger (/ws/chat), straight to\n\
             # the start shim's own socket. Written by `wasp install`.\n\
             location /ws/ {{\n\
             \x20   proxy_pass http://unix:{}/run-ws/ws.sock:;\n\
             \x20   proxy_http_version 1.1;\n\
             \x20   proxy_set_header Upgrade $http_upgrade;\n\
             \x20   proxy_set_header Connection \"upgrade\";\n\
             \x20   proxy_set_header Host $host;\n\
             \x20   proxy_set_header Proxy \"\";\n\
             \x20   proxy_set_header X-Wasp-Client $remote_addr;\n\
             \x20   proxy_set_header X-Forwarded-For \"\";\n\
             \x20   proxy_buffering off;\n\
             \x20   proxy_connect_timeout 30s;\n\
             \x20   proxy_read_timeout 3600s;\n\
             \x20   proxy_send_timeout 3600s;\n\
             }}\n",
            dir.display()
        )
    }

    /// `wasp.conf` from the example, with `sets` in: each one is `(section,
    /// key, value)`, the value as it is written (quoted for a string). A key
    /// the example has is replaced where it is; one it lacks goes at the top
    /// of its section, and a section it lacks at the end.
    pub(super) fn config_from_example(example: &str, sets: &[(&str, &str, String)]) -> String {
        let mut out = String::new();
        let mut section = String::new();
        let mut done = vec![false; sets.len()];
        for line in example.lines() {
            let t = line.trim_start();
            if t.starts_with('[') {
                section = t.trim_matches(['[', ']']).trim().to_owned();
                out.push_str(line);
                out.push('\n');
                // The keys this section lacks go right under its name.
                for (i, (s, k, v)) in sets.iter().enumerate() {
                    if *s == section && !done[i] && !has_key(example, s, k) {
                        let _ = writeln!(out, "{k} = {v}");
                        done[i] = true;
                    }
                }
                continue;
            }
            let key = t.split_once('=').map(|(k, _)| k.trim());
            match sets
                .iter()
                .position(|(s, k, _)| *s == section && Some(*k) == key)
            {
                Some(i) if !done[i] => {
                    let _ = writeln!(out, "{} = {}", sets[i].1, sets[i].2);
                    done[i] = true;
                }
                _ => {
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
        let mut current = String::new();
        for (i, (s, k, v)) in sets.iter().enumerate() {
            if !done[i] {
                if current != *s {
                    let _ = write!(out, "\n[{s}]\n");
                    current = (*s).to_owned();
                }
                let _ = writeln!(out, "{k} = {v}");
            }
        }
        out
    }

    /// Whether `[section]` of `text` sets `key` (not in a comment).
    fn has_key(text: &str, section: &str, key: &str) -> bool {
        let mut current = String::new();
        text.lines().any(|line| {
            let t = line.trim_start();
            if t.starts_with('[') {
                current = t.trim_matches(['[', ']']).trim().to_owned();
                return false;
            }
            current == section && t.split_once('=').is_some_and(|(k, _)| k.trim() == key)
        })
    }

    /// A TOML string.
    fn quoted(text: &str) -> String {
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn usage() -> String {
        "usage: wasp install --account <cPanel account> --domain <domain> [--domain <another>] --admin <email> [--dir <folder in the account's home, default wasp>] [--name <application name, default wasp>] [--yes] [--dry-run]\n   or: wasp install --systemd --domain <domain> [--domain <another>] --admin <email> [--listen <address:port, default 127.0.0.1:8080>] [--yes] [--dry-run]".to_owned()
    }

    /// Asks before changing anything, unless `yes`.
    fn go_ahead(yes: bool) -> Result<bool, String> {
        if yes {
            return Ok(true);
        }
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err("not a terminal: pass --yes to go ahead without asking".to_owned());
        }
        crate::err!("Go ahead? [y/N] ");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        Ok(matches!(line.trim(), "y" | "Y" | "yes"))
    }

    /// `wasp install ...`: see the module's notes.
    ///
    /// # Errors
    ///
    /// What stopped it, and at which step; what was done before is in
    /// `install.log` and the backups folder.
    #[allow(clippy::too_many_lines)]
    pub fn install(args: &[String]) -> Result<String, String> {
        let mut account = None;
        let mut domains: Vec<String> = Vec::new();
        let mut admin = None;
        let mut dir_name = None;
        let mut name = None;
        let mut listen = None;
        let (mut yes, mut dry, mut systemd) = (false, false, false);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().cloned().ok_or_else(usage);
            match a.as_str() {
                "--account" => account = Some(value()?),
                "--domain" => domains.push(value()?.to_lowercase()),
                "--admin" => admin = Some(value()?.trim().to_lowercase()),
                "--dir" => dir_name = Some(value()?),
                "--name" => name = Some(value()?),
                "--listen" => listen = Some(value()?),
                "--systemd" => systemd = true,
                "--yes" => yes = true,
                "--dry-run" => dry = true,
                _ => return Err(usage()),
            }
        }
        let Some(admin) = admin else {
            return Err(usage());
        };
        if domains.is_empty() {
            return Err(usage());
        }
        for d in &domains {
            if !plain(d, true) || !d.contains('.') {
                return Err(format!("`{d}` is not a domain name"));
            }
        }
        if !admin.contains('@') || admin.contains(['"', '\\', ' ']) {
            return Err(format!("`{admin}` is not an email address"));
        }
        if effective_uid() != 0 {
            return Err(
                "run it as root: it writes the web server's or the service manager's files"
                    .to_owned(),
            );
        }
        let bundle = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .parent()
            .ok_or("no bundle folder")?
            .to_path_buf();
        if !bundle.join("app.js").is_file() {
            return Err(format!(
                "run it from the unpacked bundle (no app.js beside {})",
                bundle.display()
            ));
        }

        // Detect: what this server is, and what is there already.
        let cpanel = fs::read_to_string(sys("/usr/local/cpanel/version")).ok();
        let has_systemd = sys("/run/systemd/system").is_dir();
        let mut plan = if cpanel.is_some() && !systemd {
            let Some(account) = account else {
                return Err(format!(
                    "this is a cPanel server: name the account with --account\n{}",
                    usage()
                ));
            };
            if listen.is_some() {
                return Err(
                    "--listen is for a systemd install: Passenger picks the port on cPanel"
                        .to_owned(),
                );
            }
            crate::outln!(
                "found     cPanel {}",
                cpanel.as_deref().unwrap_or("").trim()
            );
            plan_cpanel(
                account,
                dir_name.unwrap_or_else(|| "wasp".to_owned()),
                name.unwrap_or_else(|| "wasp".to_owned()),
                domains,
                admin,
                bundle,
            )?
        } else if has_systemd || systemd {
            if account.is_some() || dir_name.is_some() || name.is_some() {
                return Err("--account, --dir and --name are for a cPanel install; a systemd one runs as the user wasp from /opt/wasp".to_owned());
            }
            if !has_systemd {
                return Err("systemd is not running here (no /run/systemd/system)".to_owned());
            }
            let listen = listen.unwrap_or_else(|| "127.0.0.1:8080".to_owned());
            if listen.parse::<std::net::SocketAddr>().is_err() {
                return Err(format!(
                    "--listen `{listen}`: an address and a port, such as 127.0.0.1:8080"
                ));
            }
            crate::outln!("found     systemd, no cPanel");
            plan_systemd(listen, domains, admin, bundle)
        } else {
            return Err(
                "this server has neither cPanel nor systemd: see DEPLOY.md for launchd and others"
                    .to_owned(),
            );
        };
        plan.dry_run = dry;

        // The plan, then the go-ahead.
        let mut todo = 0;
        for (step, outcome) in steps(&mut plan, true) {
            match outcome {
                Ok(Outcome::Already(m)) => crate::outln!("already   {step}: {m}"),
                Ok(Outcome::Will(m)) => {
                    todo += 1;
                    crate::outln!("will      {step}: {m}");
                }
                Ok(Outcome::Done(m)) => crate::outln!("done      {step}: {m}"),
                Err(e) => return Err(format!("{step}: {e}")),
            }
        }
        if dry {
            return Ok(format!("dry run: {todo} step(s) to do, nothing changed"));
        }
        if todo == 0 {
            return Ok("nothing to do: wasp is installed as asked".to_owned());
        }
        if !go_ahead(yes)? {
            return Ok("stopped: nothing changed".to_owned());
        }

        let journal = Journal {
            path: plan.dir.join("install.log"),
            what: "install",
        };
        for (step, outcome) in steps(&mut plan, false) {
            match outcome {
                Ok(Outcome::Already(m)) => crate::outln!("already   {step}: {m}"),
                Ok(Outcome::Done(m) | Outcome::Will(m)) => {
                    crate::outln!("done      {step}: {m}");
                    journal.line(&format!("{step}: {m}"));
                }
                Err(e) => {
                    journal.line(&format!("{step} failed: {e}"));
                    return Err(format!(
                        "{step}: {e}\nWhat was done is in {}; files changed were copied to {} first. Fix it and run the same command again, or `wasp uninstall` to undo it.",
                        journal.path.display(),
                        plan.backups.display()
                    ));
                }
            }
        }
        let names: Vec<&str> = plan.domains.iter().map(|d| d.name.as_str()).collect();
        audit(&plan.data, "wasp_installed", &names.join(", "));
        match &plan.host {
            Host::Cpanel => {
                let _ = own(&journal.path, plan.uid, plan.gid);
                Ok(format!(
                    "installed: sign in at https://{}/sign-in as {}",
                    plan.domains[0].name, plan.admin
                ))
            }
            Host::Systemd { listen } => Ok(format!(
                "installed: wasp serves on http://{listen}. Put your web server in front of it for https://{} (see DEPLOY.md), then sign in at /sign-in as {}",
                plan.domains[0].name, plan.admin
            )),
        }
    }

    /// A cPanel install: what the account, its domains and the server have.
    fn plan_cpanel(
        account: String,
        dir_name: String,
        name: String,
        domains: Vec<String>,
        admin: String,
        bundle: PathBuf,
    ) -> Result<Plan, String> {
        for (what, v) in [
            ("account", &account),
            ("--dir", &dir_name),
            ("--name", &name),
        ] {
            if !plain(v, false) || v.len() > 32 {
                return Err(format!(
                    "{what} `{v}`: lowercase letters, digits, - and _ only"
                ));
            }
        }
        let (uid, gid, home) = passwd(&account)
            .ok_or_else(|| format!("there is no account `{account}` on this server"))?;
        let dir = home.join(&dir_name);
        let apps = passenger_apps(&account)?;
        let mut found = Vec::new();
        for d in &domains {
            let ud = fs::read_to_string(sys(&format!("/var/cpanel/userdata/{account}/{d}"))).ok();
            let docroot = ud
                .as_deref()
                .and_then(|t| userdata_value(t, "documentroot"))
                .map(PathBuf::from);
            if ud.is_none() {
                return Err(format!(
                    "{d} is not a domain of {account}: add it in cPanel (Domains) first"
                ));
            }
            let force_https = ud
                .as_deref()
                .and_then(|t| userdata_value(t, "ssl_redirect"))
                .as_deref()
                == Some("1");
            let app = apps
                .iter()
                .find(|(_, path, domain)| domain == d && Path::new(path) == dir)
                .map(|(n, _, _)| n.clone());
            found.push(Domain {
                name: d.clone(),
                docroot,
                force_https,
                app,
            });
        }
        let node = newest_node();
        let nginx = sys(EA_NGINX).is_file() && sys(NGINX_USERS).is_dir();
        crate::outln!("found     account {account}, home {}", home.display());
        crate::outln!(
            "found     Node: {}",
            node.as_ref().map_or_else(
                || format!("none from {NODE_MIN} on (install ea-nodejs22 in WHM)"),
                |p| p.display().to_string()
            )
        );
        crate::outln!(
            "found     nginx in front: {}",
            if nginx { "yes (ea-nginx)" } else { "no" }
        );
        for d in &found {
            crate::outln!(
                "found     {}: document root {}, Force HTTPS {}, {}",
                d.name,
                d.docroot
                    .as_ref()
                    .map_or("?".into(), |p| p.display().to_string()),
                if d.force_https { "on" } else { "off" },
                d.app.as_ref().map_or_else(
                    || "no application yet".to_owned(),
                    |a| format!("application `{a}`")
                )
            );
        }
        if node.is_none() {
            return Err(format!(
                "no Node {NODE_MIN} or newer: install ea-nodejs22 (WHM, EasyApache 4) first"
            ));
        }
        Ok(Plan {
            host: Host::Cpanel,
            account,
            uid,
            gid,
            config: dir.join("wasp.conf"),
            data: dir.join("data"),
            dir,
            name,
            admin,
            domains: found,
            bundle,
            node,
            nginx,
            backups: sys(BACKUPS).join(stamp()),
            password: None,
            dry_run: false,
        })
    }

    /// A systemd install: the user wasp, `/opt/wasp`, `/etc/wasp`,
    /// `/var/lib/wasp`.
    fn plan_systemd(listen: String, domains: Vec<String>, admin: String, bundle: PathBuf) -> Plan {
        let user = passwd("wasp");
        crate::outln!(
            "found     user wasp: {}",
            if user.is_some() { "yes" } else { "not yet" }
        );
        let (uid, gid) = user.map_or((u32::MAX, u32::MAX), |(u, g, _)| (u, g));
        Plan {
            host: Host::Systemd { listen },
            account: "wasp".to_owned(),
            uid,
            gid,
            dir: sys("/opt/wasp"),
            config: sys("/etc/wasp/wasp.conf"),
            data: sys("/var/lib/wasp"),
            name: "wasp".to_owned(),
            admin,
            domains: domains
                .into_iter()
                .map(|name| Domain {
                    name,
                    docroot: None,
                    force_https: true,
                    app: None,
                })
                .collect(),
            bundle,
            node: None,
            nginx: false,
            backups: sys(BACKUPS).join(stamp()),
            password: None,
            dry_run: false,
        }
    }

    type Step = (&'static str, Result<Outcome, String>);

    /// Every step, each one checked first; `dry` only says what it would do.
    fn steps(p: &mut Plan, dry: bool) -> Vec<Step> {
        let mut out: Vec<Step> = Vec::new();
        macro_rules! step {
            ($name:literal, $f:expr) => {{
                let r = $f(&mut *p, dry);
                let stop = r.is_err();
                out.push(($name, r));
                if stop {
                    return out;
                }
            }};
        }
        if p.systemd() {
            step!("user", step_user);
            step!("folders", step_folder);
            step!("files", step_files);
            step!("config", step_config);
            step!("admin", step_admin);
            step!("unit", step_unit);
            step!("start", step_service);
            return out;
        }
        step!("folder", step_folder);
        step!("files", step_files);
        step!("config", step_config);
        step!("admin", step_admin);
        step!("passenger", step_passenger);
        step!("keep running", step_keep_running);
        step!("websocket", step_websocket);
        step!("https", step_https);
        step!("autossl", step_autossl);
        step!("permissions", step_permissions);
        step!("start", step_start);
        out
    }

    fn step_user(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if let Some((uid, gid, _)) = passwd(&p.account) {
            (p.uid, p.gid) = (uid, gid);
            return Ok(Outcome::Already(format!("the user {} exists", p.account)));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "make the system user {} (no login, no home of its own)",
                p.account
            )));
        }
        p.note(&format!("user {}", p.account))?;
        run(
            "useradd",
            &[
                "--system",
                "--user-group",
                "--home-dir",
                &p.data.to_string_lossy(),
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                &p.account,
            ],
        )?;
        let (uid, gid, _) = passwd(&p.account).ok_or("useradd made no user")?;
        (p.uid, p.gid) = (uid, gid);
        Ok(Outcome::Done(format!("made the system user {}", p.account)))
    }

    fn step_folder(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let todo: Vec<_> = p
            .folders()
            .into_iter()
            .filter(|(path, ..)| !path.is_dir())
            .collect();
        if todo.is_empty() {
            let all: Vec<String> = p
                .folders()
                .iter()
                .map(|(path, ..)| path.display().to_string())
                .collect();
            return Ok(Outcome::Already(format!("{} exist", all.join(", "))));
        }
        let said = todo
            .iter()
            .map(|(path, mode, ..)| format!("{} ({mode:o})", path.display()))
            .collect::<Vec<_>>()
            .join(", ");
        if dry {
            return Ok(Outcome::Will(format!("make {said}")));
        }
        for (path, mode, uid, gid) in &todo {
            p.note(&format!("folder {}", path.display()))?;
            fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
            chmod(path, *mode)?;
            own(path, *uid, *gid)?;
        }
        Ok(Outcome::Done(format!("made {said}")))
    }

    fn step_files(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if p.dir.join("wasp").is_file() {
            return Ok(Outcome::Already(
                "wasp is there (a newer one goes in with `wasp upgrade`)".to_owned(),
            ));
        }
        let items = bundle_items(&p.bundle)?;
        if dry {
            return Ok(Outcome::Will(format!(
                "copy the bundle's {} files and folders into {}",
                items.len(),
                p.dir.display()
            )));
        }
        // On cPanel the account owns them; a service's files are root's, so
        // the service can't change its own binary.
        let (uid, gid) = if p.systemd() { (0, 0) } else { (p.uid, p.gid) };
        for item in &items {
            put(&p.bundle, &p.dir, item)?;
            own_tree(&p.dir.join(item), uid, gid)?;
        }
        Ok(Outcome::Done(format!(
            "copied {} files and folders",
            items.len()
        )))
    }

    fn step_config(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let path = p.config.clone();
        if path.is_file() {
            return Ok(Outcome::Already(format!(
                "{} is there (kept as it is)",
                path.display()
            )));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "write {} for {} with admin {}",
                path.display(),
                p.domains
                    .iter()
                    .map(|d| d.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                p.admin
            )));
        }
        let example = fs::read_to_string(p.bundle.join("wasp.conf.example"))
            .map_err(|e| format!("wasp.conf.example: {e}"))?;
        let hosts = p
            .domains
            .iter()
            .map(|d| quoted(&d.name))
            .collect::<Vec<_>>()
            .join(", ");
        let mut sets = vec![
            ("site", "hosts", format!("[{hosts}]")),
            ("auth", "admin", quoted(&p.admin)),
        ];
        let (mode, uid, gid) = match &p.host {
            Host::Cpanel => (0o600, p.uid, p.gid),
            Host::Systemd { listen } => {
                // Full paths: the service starts in /opt/wasp, which it can't
                // write, and keeps its data in /var/lib/wasp.
                let theme = Config::from_text(&example)
                    .ok()
                    .and_then(|c| c.get::<String>("site.theme").ok().flatten())
                    .unwrap_or_else(|| "themes/default".to_owned());
                let theme = if Path::new(&theme).is_absolute() {
                    PathBuf::from(theme)
                } else {
                    p.dir.join(theme)
                };
                sets.push(("site", "theme", quoted(&theme.to_string_lossy())));
                sets.push(("nex", "path", quoted(&p.data.join("nex").to_string_lossy())));
                sets.push(("log", "file", "false".to_owned()));
                sets.push(("gateway", "listen", quoted(listen)));
                // On loopback, the web server in front is the only client:
                // believe it about the visitor's address and the scheme.
                if listen
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|a| a.ip().is_loopback())
                {
                    sets.push(("gateway", "ingress", quoted("proxy")));
                    sets.push((
                        "gateway",
                        "trusted_proxies",
                        r#"["127.0.0.1", "::1"]"#.to_owned(),
                    ));
                }
                // The admin socket in the runtime folder systemd makes for
                // the service (the default, `run/` beside the binary, is
                // read-only there).
                sets.push((
                    "admin",
                    "socket",
                    quoted(&sys("/run/wasp/admin.sock").to_string_lossy()),
                ));
                // Root's, read by the service's group.
                (0o640, 0, p.gid)
            }
        };
        let text = config_from_example(&example, &sets);
        Config::from_text(&text).map_err(|e| format!("the new wasp.conf: {e}"))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        write_file(&path, &text, mode)?;
        own(&path, uid, gid)?;
        Ok(Outcome::Done(format!(
            "wrote {} ({mode:o})",
            path.display()
        )))
    }

    fn step_admin(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if p.data.join("nex").exists() {
            return Ok(Outcome::Already(
                "the database exists (change a password with `wasp password`)".to_owned(),
            ));
        }
        if dry && p.dry_run {
            return Ok(Outcome::Will(format!(
                "ask for a password and make the account {}",
                p.admin
            )));
        }
        if dry {
            // Asked now, before anything changes, so a typo stops here.
            let password = match std::env::var("WASP_NEW_PASSWORD") {
                Ok(p) => p,
                Err(_) => {
                    let first = super::read_hidden(&format!(
                        "Password for {} ({PASSWORD_MIN} characters or more): ",
                        p.admin
                    ))?;
                    if super::read_hidden("The same again: ")? != first {
                        return Err("the two passwords did not match".to_owned());
                    }
                    first
                }
            };
            if password.chars().count() < PASSWORD_MIN {
                return Err(format!(
                    "the password needs {PASSWORD_MIN} characters or more"
                ));
            }
            p.password = Some(password);
            return Ok(Outcome::Will(format!(
                "make the account {} with that password",
                p.admin
            )));
        }
        let password = p.password.take().ok_or("no password given")?;
        // As the account, the password on standard input: never on a
        // command line or in the environment.
        let mut cmd = Command::new("runuser");
        cmd.args(["-u", &p.account, "--"])
            .arg(p.dir.join("wasp"))
            .args(["password", &p.admin])
            .current_dir(if p.systemd() { &p.data } else { &p.dir })
            .env_remove("WASP_NEW_PASSWORD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in p.service_env() {
            cmd.env(key, value);
        }
        let mut child = cmd.spawn().map_err(|e| format!("runuser: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{password}");
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(last_lines(&String::from_utf8_lossy(&out.stderr), 2));
        }
        Ok(Outcome::Done(format!("made {}", p.admin)))
    }

    fn step_unit(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let from = p.bundle.join("service/wasp.service");
        let text = fs::read_to_string(&from).map_err(|e| format!("{}: {e}", from.display()))?;
        let outcome = p.include(&sys(UNIT), &text, dry)?;
        if let Outcome::Done(m) = outcome {
            run("systemctl", &["daemon-reload"])?;
            return Ok(Outcome::Done(format!("{m}; systemd reloaded")));
        }
        Ok(outcome)
    }

    fn step_service(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let Host::Systemd { listen } = &p.host else {
            return Err("not a systemd install".to_owned());
        };
        let listen = listen.clone();
        let names: Vec<String> = p.domains.iter().map(|d| d.name.clone()).collect();
        let enabled = run("systemctl", &["is-enabled", "wasp"]).is_ok();
        let active = run("systemctl", &["is-active", "wasp"]).is_ok();
        if enabled && active {
            if dry {
                return Ok(Outcome::Already(
                    "wasp.service is enabled and running".to_owned(),
                ));
            }
        } else if dry {
            return Ok(Outcome::Will(format!(
                "enable and start wasp.service, then check http://{listen}/ready for {}",
                names.join(", ")
            )));
        } else {
            p.note("unit wasp.service")?;
            run("systemctl", &["enable", "--now", "wasp"])?;
        }
        let failing = check_sites(&names, Some(&listen), Duration::from_secs(60));
        if !failing.is_empty() {
            return Err(format!(
                "not answering on {listen}: {} (`journalctl -u wasp` says why)",
                said(&failing)
            ));
        }
        Ok(Outcome::Done(format!(
            "wasp.service running; {} ready on {listen}",
            names.join(", ")
        )))
    }

    fn step_passenger(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let node = p.node.clone().ok_or("no Node")?;
        let todo: Vec<usize> = (0..p.domains.len())
            .filter(|i| p.domains[*i].app.is_none())
            .collect();
        if todo.is_empty() {
            return Ok(Outcome::Already(
                "every domain has its application".to_owned(),
            ));
        }
        let mut taken: Vec<String> = passenger_apps(&p.account)?
            .into_iter()
            .map(|a| a.0)
            .collect();
        let mut said = Vec::new();
        for i in todo {
            let label = p.domains[i]
                .name
                .split('.')
                .next()
                .unwrap_or("site")
                .replace(|c: char| !c.is_ascii_alphanumeric(), "-");
            let mut app = if i == 0 {
                p.name.clone()
            } else {
                format!("{}-{label}", p.name)
            };
            let base = app.clone();
            let mut n = 2;
            while taken.contains(&app) {
                app = format!("{base}-{n}");
                n += 1;
            }
            taken.push(app.clone());
            said.push(format!("{} as `{app}`", p.domains[i].name));
            if dry {
                continue;
            }
            let out = run(
                "uapi",
                &[
                    &format!("--user={}", p.account),
                    "PassengerApps",
                    "register_application",
                    &format!("name={app}"),
                    &format!("path={}", p.dir.display()),
                    &format!("domain={}", p.domains[i].name),
                    "base_uri=/",
                    "deployment_mode=production",
                    "enabled=1",
                    &format!("nodejs={}", node.display()),
                    "envvar_name=NODE_OPTIONS",
                    &format!("envvar_value={NODE_OPTIONS}"),
                    "--output=json",
                ],
            )?;
            uapi_ok(&out)?;
            p.note(&format!("app {} {app}", p.account))?;
            p.domains[i].app = Some(app);
        }
        if dry {
            Ok(Outcome::Will(format!(
                "register {} with {}",
                said.join(", "),
                node.display()
            )))
        } else {
            Ok(Outcome::Done(format!("registered {}", said.join(", "))))
        }
    }

    fn step_keep_running(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let first = p.domains[0].app.clone().unwrap_or_else(|| p.name.clone());
        let mut done = Vec::new();
        let mut already = 0;
        for (i, d) in p.domains.iter().enumerate() {
            let (file, group) = if i == 0 {
                ("wasp-passenger.conf", None)
            } else {
                ("zz-wasp-shared.conf", Some(first.as_str()))
            };
            let text = passenger_include(&p.account, group);
            for kind in ["std", "ssl"] {
                let path = sys(&format!(
                    "{USERDATA}/{kind}/2_4/{}/{}/{file}",
                    p.account, d.name
                ));
                match p.include(&path, &text, dry)? {
                    Outcome::Already(_) => already += 1,
                    Outcome::Will(m) | Outcome::Done(m) => done.push(m),
                }
            }
        }
        if done.is_empty() {
            return Ok(Outcome::Already(format!("{already} includes in place")));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "one instance always running, one process for every domain: {}; then rebuild Apache's configuration and restart it the cPanel way",
                done.join("; ")
            )));
        }
        apache_rebuild()?;
        Ok(Outcome::Done(format!(
            "{}; Apache rebuilt and restarted",
            done.join("; ")
        )))
    }

    fn step_websocket(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if !p.nginx {
            return Ok(Outcome::Already(
                "no nginx in front: Apache's Passenger carries WebSockets".to_owned(),
            ));
        }
        let ws = p.dir.join("run-ws");
        let text = nginx_include(&p.dir);
        let mut done = Vec::new();
        if !ws.is_dir() {
            if dry {
                done.push(format!("make {} for nginx's user", ws.display()));
            } else {
                fs::create_dir(&ws).map_err(|e| format!("{}: {e}", ws.display()))?;
                chmod(&ws, 0o700)?;
                own(&ws, p.uid, p.gid)?;
                let w = ws.to_string_lossy().into_owned();
                run("setfacl", &["-m", "u:nobody:x", &w])?;
                run("setfacl", &["-d", "-m", "u:nobody:rw", &w])?;
                done.push(format!("made {}", ws.display()));
            }
        }
        // nginx's user passes through the application folder (never reads
        // it) to reach the socket, so the folder can stay closed to others.
        if !acl_lets_through(&p.dir, "nobody") {
            if dry {
                done.push(format!(
                    "let nginx's user through {} (access list, x only)",
                    p.dir.display()
                ));
            } else {
                p.note(&format!("acl {}", p.dir.display()))?;
                run("setfacl", &["-m", "u:nobody:x", &p.dir.to_string_lossy()])?;
                done.push(format!("let nginx's user through {}", p.dir.display()));
            }
        }
        for d in &p.domains {
            let path = sys(&format!(
                "{NGINX_USERS}/{}/{}/wasp-ws.conf",
                p.account, d.name
            ));
            if let Outcome::Will(m) | Outcome::Done(m) = p.include(&path, &text, dry)? {
                done.push(m);
            }
        }
        if done.is_empty() {
            return Ok(Outcome::Already(
                "nginx sends /ws/ to the start shim".to_owned(),
            ));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "{}; then nginx -t and a reload (not a restart)",
                done.join("; ")
            )));
        }
        nginx_reload(&p.account)?;
        Ok(Outcome::Done(format!(
            "{}; nginx reloaded",
            done.join("; ")
        )))
    }

    fn step_https(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let off: Vec<String> = p
            .domains
            .iter()
            .filter(|d| !d.force_https)
            .map(|d| d.name.clone())
            .collect();
        if off.is_empty() {
            return Ok(Outcome::Already("Force HTTPS is on".to_owned()));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "turn on Force HTTPS for {}",
                off.join(", ")
            )));
        }
        for d in &off {
            p.note(&format!("https {} {d}", p.account))?;
        }
        let out = run(
            "uapi",
            &[
                &format!("--user={}", p.account),
                "SSL",
                "toggle_ssl_redirect_for_domains",
                &format!("domains={}", off.join(",")),
                "state=1",
                "--output=json",
            ],
        )?;
        uapi_ok(&out)?;
        for d in &mut p.domains {
            d.force_https = true;
        }
        Ok(Outcome::Done(format!(
            "Force HTTPS on for {}",
            off.join(", ")
        )))
    }

    fn step_autossl(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if dry {
            return Ok(Outcome::Will(
                "check that AutoSSL's challenge files are still served (a test file, removed after)".to_owned(),
            ));
        }
        let mut ok = Vec::new();
        for d in &p.domains {
            let Some(root) = &d.docroot else {
                return Err(format!("{}: no document root known", d.name));
            };
            let challenge = root.join(".well-known/acme-challenge");
            fs::create_dir_all(&challenge).map_err(|e| format!("{}: {e}", challenge.display()))?;
            own(&root.join(".well-known"), p.uid, p.gid)?;
            own(&challenge, p.uid, p.gid)?;
            let token = format!("wasp-check-{}", stamp());
            let file = challenge.join(&token);
            write_file(&file, &token, 0o644)?;
            own(&file, p.uid, p.gid)?;
            let ip = served_on(&d.name);
            let resolve: Vec<String> = ip
                .iter()
                .flat_map(|ip| {
                    [
                        format!("{}:80:{ip}", d.name),
                        format!("{}:443:{ip}", d.name),
                    ]
                })
                .collect();
            let url = format!("http://{}/.well-known/acme-challenge/{token}", d.name);
            let mut args = vec!["-s", "-L", "--max-redirs", "3", "--max-time", "20"];
            for r in &resolve {
                args.extend(["--resolve", r.as_str()]);
            }
            args.push(&url);
            let got = run("curl", &args);
            let _ = fs::remove_file(&file);
            match got {
                Ok(body) if body.trim() == token => ok.push(d.name.clone()),
                _ => {
                    return Err(format!(
                        "{}: AutoSSL's challenge path is not served (a file in {} did not come back); certificates won't renew",
                        d.name,
                        challenge.display()
                    ));
                }
            }
        }
        Ok(Outcome::Done(format!(
            "challenge files served for {}",
            ok.join(", ")
        )))
    }

    fn step_permissions(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let want = [
            (p.dir.join("wasp.conf"), 0o600),
            (p.dir.join("data"), 0o700),
            (p.dir.join("run"), 0o700),
        ];
        let mut fix = Vec::new();
        // The folder: closed to others. Its group bits stay as they are:
        // with an access list they are the list's mask, which lets nginx's
        // user through to the WebSocket socket.
        if let Ok(m) = fs::metadata(&p.dir)
            && m.mode() & 0o007 != 0
        {
            fix.push((p.dir.clone(), m.mode() & 0o770 | 0o700));
        }
        for (path, mode) in want {
            if let Ok(m) = fs::metadata(&path)
                && m.mode() & 0o777 != mode
            {
                fix.push((path, mode));
            }
        }
        if fix.is_empty() {
            return Ok(Outcome::Already(
                "the folder, wasp.conf, data and run are private".to_owned(),
            ));
        }
        let said = fix
            .iter()
            .map(|(p, m)| format!("{} to {m:o}", p.display()))
            .collect::<Vec<_>>()
            .join(", ");
        if dry {
            return Ok(Outcome::Will(format!("set {said}")));
        }
        for (path, mode) in &fix {
            chmod(path, *mode)?;
        }
        Ok(Outcome::Done(format!("set {said}")))
    }

    fn step_start(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let names: Vec<String> = p.domains.iter().map(|d| d.name.clone()).collect();
        if dry {
            return Ok(Outcome::Will(format!(
                "start it and check {}: /ready, the sign-in page, a WebSocket",
                names.join(", ")
            )));
        }
        let _ = restart(&p.dir, None);
        let failing = check_sites(&names, None, Duration::from_secs(120));
        if !failing.is_empty() {
            return Err(format!(
                "not answering: {} (the log is Passenger's, in Apache's error_log)",
                said(&failing)
            ));
        }
        let mut report = Vec::new();
        for n in &names {
            let sign_in = status(n, "/sign-in", &[]);
            if sign_in != 200 {
                return Err(format!("{n}/sign-in answered {sign_in}"));
            }
            // A WebSocket upgrade a guest asks for: wasp answers it (101, or
            // a refusal of its own); a front end that drops it answers 400
            // or 502.
            let ws = status(
                n,
                "/ws/chat",
                &[
                    "-H",
                    "Connection: Upgrade",
                    "-H",
                    "Upgrade: websocket",
                    "-H",
                    "Sec-WebSocket-Version: 13",
                    "-H",
                    "Sec-WebSocket-Key: d2FzcCBpbnN0YWxsIGNoZWNr",
                    "--max-time",
                    "5",
                ],
            );
            report.push(format!("{n}: ready, sign-in 200, WebSocket {ws}"));
        }
        Ok(Outcome::Done(report.join("; ")))
    }
    // ---------------------------------------------------------------
    // uninstall.

    /// The backups folders with a list of changes not undone yet, newest
    /// first.
    fn manifests(from: Option<PathBuf>) -> Result<Vec<PathBuf>, String> {
        if let Some(folder) = from {
            if !folder.join(MANIFEST).is_file() {
                return Err(format!("{}: no {MANIFEST} in it", folder.display()));
            }
            return Ok(vec![folder]);
        }
        let Ok(entries) = fs::read_dir(sys(BACKUPS)) else {
            return Ok(Vec::new());
        };
        let mut found: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.join(MANIFEST).is_file() && !p.join("uninstalled.txt").exists())
            .collect();
        // The folders are named by time, so the newest sorts last.
        found.sort();
        found.reverse();
        Ok(found)
    }

    /// What undoing one line of a list of changes does, if it does
    /// anything: kept things (folders, users) are only said.
    fn undo_plan(folder: &Path, line: &str) -> Option<String> {
        let (what, rest) = line.split_once(' ')?;
        let said = match what {
            "changed" => format!("put back {rest} from {}", folder.display()),
            "created" => format!("take away {rest}"),
            "app" => {
                let (account, app) = rest.split_once(' ')?;
                format!("unregister {account}'s Passenger application `{app}`")
            }
            "https" => {
                let (account, domain) = rest.split_once(' ')?;
                format!("turn Force HTTPS off for {domain} ({account})")
            }
            "acl" => format!("take nginx's user off {}'s access list", rest),
            "unit" => format!("stop and disable {rest}"),
            _ => return None,
        };
        Some(said)
    }

    /// Undoes one line; says which part of the server it touched.
    fn undo(folder: &Path, line: &str, touched: &mut Touched) -> Result<(), String> {
        let Some((what, rest)) = line.split_once(' ') else {
            return Ok(());
        };
        let path = Path::new(rest);
        match what {
            "changed" => {
                let kept = folder.join(path.strip_prefix("/").unwrap_or(path));
                let meta = fs::metadata(&kept).map_err(|e| format!("{}: {e}", kept.display()))?;
                let text = fs::read(&kept).map_err(|e| format!("{}: {e}", kept.display()))?;
                let tmp = path.with_extension("wasp-new");
                fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
                chmod(&tmp, meta.mode() & 0o7777)?;
                fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
                touched.path(path);
            }
            "created" => {
                if path.is_file() {
                    fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
                }
                touched.path(path);
            }
            "app" => {
                let (account, app) = rest.split_once(' ').ok_or("a bad app line")?;
                // Gone already (an uninstall run again): nothing to do.
                if !passenger_apps(account)?
                    .iter()
                    .any(|(name, ..)| name == app)
                {
                    return Ok(());
                }
                let out = run(
                    "uapi",
                    &[
                        &format!("--user={account}"),
                        "PassengerApps",
                        "unregister_application",
                        &format!("name={app}"),
                        "--output=json",
                    ],
                )?;
                uapi_ok(&out)?;
                touched.apache = true;
            }
            "https" => {
                let (account, domain) = rest.split_once(' ').ok_or("a bad https line")?;
                let out = run(
                    "uapi",
                    &[
                        &format!("--user={account}"),
                        "SSL",
                        "toggle_ssl_redirect_for_domains",
                        &format!("domains={domain}"),
                        "state=0",
                        "--output=json",
                    ],
                )?;
                uapi_ok(&out)?;
            }
            "acl" => {
                if path.exists() {
                    run("setfacl", &["-x", "u:nobody", rest])?;
                }
            }
            "unit" => {
                // Stopped and disabled already (an uninstall run again) is
                // done.
                let on = run("systemctl", &["is-enabled", rest]).is_ok()
                    || run("systemctl", &["is-active", rest]).is_ok();
                if on {
                    run("systemctl", &["disable", "--now", rest])?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The parts of the server an uninstall changed, reloaded once at the
    /// end.
    #[derive(Default)]
    struct Touched {
        apache: bool,
        nginx: Vec<String>,
        systemd: bool,
    }

    impl Touched {
        fn path(&mut self, path: &Path) {
            if path.starts_with(sys(USERDATA)) {
                self.apache = true;
            } else if let Ok(rest) = path.strip_prefix(sys(NGINX_USERS)) {
                if let Some(account) = rest.iter().next() {
                    let account = account.to_string_lossy().into_owned();
                    if !self.nginx.contains(&account) {
                        self.nginx.push(account);
                    }
                }
            } else if path.starts_with(sys("/etc/systemd")) {
                self.systemd = true;
            }
        }
    }

    /// `wasp uninstall [--from <backups folder>] [--yes] [--dry-run]`.
    ///
    /// # Errors
    ///
    /// What could not be undone; the rest is undone all the same.
    pub fn uninstall(args: &[String]) -> Result<String, String> {
        let mut from = None;
        let (mut yes, mut dry) = (false, false);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--from" => from = it.next().map(PathBuf::from),
                "--yes" => yes = true,
                "--dry-run" => dry = true,
                _ => {
                    return Err(
                        "usage: wasp uninstall [--from <backups folder>] [--yes] [--dry-run]"
                            .to_owned(),
                    );
                }
            }
        }
        if effective_uid() != 0 {
            return Err(
                "run it as root: it puts back the web server's or the service manager's files"
                    .to_owned(),
            );
        }
        let folders = manifests(from)?;
        if folders.is_empty() {
            return Ok(format!(
                "nothing to undo: no install wrote down changes in {}",
                sys(BACKUPS).display()
            ));
        }

        // Every change, newest first: the last install's last change is
        // undone first.
        let mut todo: Vec<(PathBuf, String)> = Vec::new();
        let mut kept: Vec<String> = Vec::new();
        let mut data: Vec<PathBuf> = Vec::new();
        for folder in &folders {
            let text = fs::read_to_string(folder.join(MANIFEST)).map_err(|e| e.to_string())?;
            for line in text.lines().rev() {
                match line.split_once(' ') {
                    Some(("folder", path)) => kept.push(format!("the folder {path}")),
                    Some(("user", name)) => kept.push(format!("the user {name}")),
                    Some(("data", path)) => {
                        if !data.iter().any(|d| d == Path::new(path)) {
                            data.push(PathBuf::from(path));
                        }
                    }
                    _ => {
                        if undo_plan(folder, line).is_some() {
                            todo.push((folder.clone(), line.to_owned()));
                        }
                    }
                }
            }
        }
        for (folder, line) in &todo {
            if let Some(said) = undo_plan(folder, line) {
                crate::outln!("will      {said}");
            }
        }
        for k in &kept {
            crate::outln!("keep      {k}");
        }
        if dry {
            return Ok(format!(
                "dry run: {} change(s) to undo, nothing changed",
                todo.len()
            ));
        }
        if !go_ahead(yes)? {
            return Ok("stopped: nothing changed".to_owned());
        }

        let mut touched = Touched::default();
        let mut failed = Vec::new();
        for (folder, line) in &todo {
            let said = undo_plan(folder, line).unwrap_or_default();
            match undo(folder, line, &mut touched) {
                Ok(()) => crate::outln!("done      {said}"),
                Err(e) => {
                    crate::outln!("failed    {said}: {e}");
                    failed.push(format!("{said}: {e}"));
                }
            }
        }
        if touched.systemd {
            if let Err(e) = run("systemctl", &["daemon-reload"]) {
                failed.push(e);
            } else {
                crate::outln!("done      systemd reloaded");
            }
        }
        if touched.apache {
            if let Err(e) = apache_rebuild() {
                failed.push(e);
            } else {
                crate::outln!("done      Apache rebuilt and restarted");
            }
        }
        for account in &touched.nginx {
            if let Err(e) = nginx_reload(account) {
                failed.push(e);
            } else {
                crate::outln!("done      nginx reloaded");
            }
        }
        if !failed.is_empty() {
            return Err(format!(
                "not all of it was undone: {}. Fix that and run `wasp uninstall` again.",
                failed.join("; ")
            ));
        }
        for folder in &folders {
            let _ = fs::write(folder.join("uninstalled.txt"), format!("{}\n", now_utc()));
        }
        for d in &data {
            audit(d, "wasp_uninstalled", "");
        }
        let mut done = format!("uninstalled: {} change(s) undone", todo.len());
        if !kept.is_empty() {
            let _ = write!(
                done,
                ". Kept, with the data: {} (delete them yourself once you don't need them)",
                kept.join(", ")
            );
        }
        Ok(done)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::unix::{
        commit_of_label, commit_of_version, config_from_example, directives, nginx_include,
        passenger_include, swap_previous, userdata_value,
    };

    /// A post with this slug and body.
    #[cfg(feature = "store-nex")]
    fn post(slug: &str) -> crate::content::Stored {
        crate::content::Stored {
            kind: "post".into(),
            slug: slug.into(),
            title: slug.into(),
            summary: String::new(),
            body: format!("Body of {slug}."),
            date: "2026-12-08".into(),
            meta: crate::content::Meta::default(),
            fields: Vec::new(),
            publish: crate::content::Publish::default(),
        }
    }

    /// The slugs the database in `dir` holds.
    #[cfg(feature = "store-nex")]
    fn slugs(dir: &std::path::Path) -> Vec<String> {
        use crate::content::ContentStore as _;
        let db = crate::nex::NexDb::open(dir).expect("open");
        let mut slugs: Vec<String> = crate::nex::NexStore::new(db.clone())
            .load()
            .expect("load")
            .into_iter()
            .map(|s| s.slug)
            .collect();
        slugs.sort();
        db.close(std::time::Duration::from_secs(5)).expect("closed");
        slugs
    }

    #[cfg(feature = "store-nex")]
    #[test]
    fn a_failed_restart_after_sealing_brings_the_previous_build_back_on_the_backup_from_before() {
        recovers_on_the_backup_from_before_sealing(false);
    }

    /// An upgrade from before both changes seals and keys in one pass and
    /// marks previous/ for each: the backup from before sealing still
    /// undoes it, and both marks go.
    #[cfg(feature = "store-nex")]
    #[test]
    fn a_failed_restart_after_sealing_and_keying_at_once_goes_back_on_the_first_backup() {
        recovers_on_the_backup_from_before_sealing(true);
    }

    #[cfg(feature = "store-nex")]
    fn recovers_on_the_backup_from_before_sealing(keyed_too: bool) {
        use crate::content::ContentStore as _;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!(
            "wasp-sealed-recover-{keyed_too}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        let backups = dir.join("backups");
        let nex = data.join("nex");
        std::fs::create_dir_all(dir.join("previous")).expect("dir");
        std::fs::create_dir_all(&data).expect("dir");
        // The database before the upgrade, its backup, then a write the
        // sealed build made after it.
        {
            let db = crate::nex::NexDb::open(&nex).expect("open");
            let store = crate::nex::NexStore::new(db.clone());
            store.put(&post("before")).expect("put");
            crate::backup::make(&db, &backups).expect("backup");
            store.put(&post("after")).expect("put");
            drop(store);
            db.close(std::time::Duration::from_secs(5)).expect("closed");
        }
        crate::backup::set_aside_before(&backups, &crate::format::SEALING, &|_| Ok(()))
            .expect("aside")
            .expect("moved");
        let conf = dir.join("wasp.conf");
        std::fs::write(
            &conf,
            format!(
                "[nex]\npath = \"{}\"\nlock_wait = \"5s\"\n\n[backup]\npath = \"{}\"\n",
                nex.display(),
                backups.display()
            ),
        )
        .expect("conf");
        std::fs::write(dir.join("wasp"), "new").expect("write");
        std::fs::write(dir.join("previous/wasp"), "old").expect("write");
        std::fs::write(dir.join("previous/SEALED"), "sealed").expect("write");
        if keyed_too {
            std::fs::write(dir.join("previous/KEYED"), "keyed").expect("write");
        }
        let upgraded = if keyed_too {
            format!(
                "sealed {} (1 values); moved {} to keyed digests",
                crate::SEALED,
                crate::format::KEYING.says
            )
        } else {
            format!("sealed {} (1 values)", crate::SEALED)
        };

        // The site answers only with the previous build on a database
        // that build can open (the one from before sealing).
        let serving = || {
            std::fs::read_to_string(dir.join("wasp")).ok().as_deref() == Some("old")
                && slugs(&nex) == ["before"]
        };
        let check = || {
            if serving() {
                Vec::new()
            } else {
                vec![("example.test".to_owned(), 503)]
            }
        };
        let meta = std::fs::metadata(&dir).expect("meta");
        let journal = super::unix::Journal {
            path: dir.join("install.log"),
            what: "upgrade",
        };
        let names = vec!["example.test".to_owned()];
        let site = super::unix::Site {
            dir: &dir,
            conf: &conf,
            uid: meta.uid(),
            gid: meta.gid(),
            names: &names,
            journal: &journal,
        };
        let said = super::unix::serve_or_go_back(
            &site,
            "wasp-test",
            Ok(upgraded),
            &|| Ok("restarted".to_owned()),
            &check,
        )
        .expect_err("the upgrade failed");
        assert!(said.contains("back and serving"), "{said}");
        assert!(
            serving(),
            "the previous build serves the database from before"
        );
        // The sealed database is kept beside, with what was written after.
        let kept: Vec<_> = std::fs::read_dir(&data)
            .expect("read")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("nex.sealed-"))
            })
            .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert_eq!(slugs(&kept[0]), ["after", "before"]);
        // The new build is in previous/, and nothing marks it.
        assert_eq!(
            std::fs::read_to_string(dir.join("previous/wasp")).expect("read"),
            "new"
        );
        assert!(!dir.join("previous/SEALED").exists());
        assert!(!dir.join("previous/KEYED").exists());
        let log = std::fs::read_to_string(dir.join("install.log")).expect("log");
        assert!(
            log.contains("THE UPGRADE THAT SEALED THE DATABASE IS LOST"),
            "{log}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After the upgrade that sealed the files sent in chat, a failed
    /// restart puts the previous build back with the files unsealed in
    /// place: the database stays as it is, and nothing is lost.
    #[cfg(feature = "store-nex")]
    #[test]
    fn a_failed_restart_after_sealing_the_files_unseals_them_and_loses_nothing() {
        use crate::blob::{
            BlobKeys, BlobStore as _, LocalFiles, Objects as _, PlainBlobs, ReadObjects as _,
        };
        use crate::content::ContentStore as _;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("wasp-files-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        let nex = data.join("nex");
        let blobs = data.join("blobs");
        std::fs::create_dir_all(dir.join("previous")).expect("dir");
        std::fs::create_dir_all(&data).expect("dir");
        {
            let db = crate::nex::NexDb::open(&nex).expect("open");
            let store = crate::nex::NexStore::new(db.clone());
            store.put(&post("kept")).expect("put");
            drop(store);
            db.close(std::time::Duration::from_secs(5)).expect("closed");
        }
        // A file sent after the files were sealed.
        let master = crate::secret::read_or_create(&data.join("gate.key")).expect("secret");
        let keys = std::sync::Arc::new(BlobKeys::from_master(&master).expect("keys"));
        let files = std::sync::Arc::new(LocalFiles::open(&blobs.join("wchat")).expect("files"));
        files.set_sealed(true).expect("mark");
        let sealed = crate::blob::SealedBlobs::new(files, keys).expect("store");
        let id = sealed
            .put(&mut &b"sent after sealing"[..], 1024)
            .expect("put")
            .id;
        let conf = dir.join("wasp.conf");
        std::fs::write(
            &conf,
            format!(
                "[nex]\npath = \"{}\"\nlock_wait = \"5s\"\n\n[blobs]\npath = \"{}\"\n",
                nex.display(),
                blobs.display()
            ),
        )
        .expect("conf");
        std::fs::write(dir.join("wasp"), "new").expect("write");
        std::fs::write(dir.join("previous/wasp"), "old").expect("write");
        std::fs::write(dir.join("previous/FILES_SEALED"), "files").expect("write");
        let upgraded = format!("sealed {} (1 files)", crate::format::FILE_SEALING.says);
        // The previous build reads the files only as they are.
        let plain = || {
            crate::blob::read_all(&PlainBlobs::open(&blobs.join("wchat")).expect("store"), &id)
                .expect("read")
        };
        let serving = || {
            std::fs::read_to_string(dir.join("wasp")).ok().as_deref() == Some("old")
                && plain().as_deref() == Some(&b"sent after sealing"[..])
        };
        let check = || {
            if serving() {
                Vec::new()
            } else {
                vec![("example.test".to_owned(), 503)]
            }
        };
        let meta = std::fs::metadata(&dir).expect("meta");
        let journal = super::unix::Journal {
            path: dir.join("install.log"),
            what: "upgrade",
        };
        let names = vec!["example.test".to_owned()];
        let site = super::unix::Site {
            dir: &dir,
            conf: &conf,
            uid: meta.uid(),
            gid: meta.gid(),
            names: &names,
            journal: &journal,
        };
        let said = super::unix::serve_or_go_back(
            &site,
            "wasp-test",
            Ok(upgraded),
            &|| Ok("restarted".to_owned()),
            &check,
        )
        .expect_err("the upgrade failed");
        assert!(said.contains("back and serving"), "{said}");
        assert!(serving(), "the previous build reads the file");
        assert!(
            !LocalFiles::open(&blobs.join("wchat"))
                .expect("files")
                .sealed()
                .expect("mark")
        );
        // The database is the one the new build left: nothing restored.
        assert_eq!(slugs(&nex), ["kept"]);
        assert!(!dir.join("previous/FILES_SEALED").exists());
        let log = std::fs::read_to_string(dir.join("install.log")).expect("log");
        assert!(log.contains("nothing is lost"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_from_before_the_content_was_sealed_are_never_put_back() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("wasp-sealed-previous-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("previous")).expect("dir");
        std::fs::write(dir.join("wasp"), "new").expect("write");
        std::fs::write(dir.join("previous/wasp"), "old").expect("write");
        std::fs::write(dir.join("previous/SEALED"), "sealed").expect("write");
        let meta = std::fs::metadata(&dir).expect("meta");
        let refused = swap_previous(&dir, meta.uid(), meta.gid()).expect_err("refused");
        assert!(refused.contains("before-sealing"), "{refused}");
        assert_eq!(
            std::fs::read_to_string(dir.join("wasp")).expect("read"),
            "new"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bundle_names_its_commit_and_the_binary_says_its_own() {
        assert_eq!(
            commit_of_label("wasp-e3f2388-x86_64-linux-musl").as_deref(),
            Some("e3f2388")
        );
        assert_eq!(commit_of_label("wasp-release-x86_64-linux-musl"), None);
        assert_eq!(commit_of_label("wasp-abc-x86_64-linux-musl"), None);
        assert_eq!(commit_of_label("other-e3f2388"), None);
        assert_eq!(commit_of_version("wasp 0.1.0 (e3f2388)  "), "e3f2388");
        assert_eq!(commit_of_version("wasp 0.1.0 (no commit named)"), "");
        assert_eq!(
            commit_of_version("wasp: no command `--version` in this build"),
            ""
        );
        assert!(crate::same_commit("e3f2388", "E3F2388ab12"));
        assert!(!crate::same_commit("e3f2388", "9cc8763"));
        assert!(!crate::same_commit("", "e3f2388"));
    }

    #[test]
    fn the_example_config_gets_the_domains_and_the_admin() {
        let example = "[site]\n# CHANGE\nhosts = [\"example.com\"]\ntheme = \"t\"\n\n[auth]\nstore = \"nex\"\nadmin = \"you@example.com\"\n[chat]\nhosts = 1\n";
        let out = config_from_example(
            example,
            &[
                ("site", "hosts", r#"["a.test", "b.a.test"]"#.into()),
                ("auth", "admin", r#""me@a.test""#.into()),
            ],
        );
        assert!(
            out.contains("hosts = [\"a.test\", \"b.a.test\"]\ntheme"),
            "{out}"
        );
        assert!(out.contains("admin = \"me@a.test\""), "{out}");
        assert!(
            out.contains("[chat]\nhosts = 1"),
            "only [site]'s hosts: {out}"
        );
    }

    #[test]
    fn a_key_or_a_section_the_example_lacks_is_added() {
        let example =
            "[site]\nhosts = [\"x\"]\n# theme = \"commented\"\n\n[gateway]\nworkers = 2\n";
        let out = config_from_example(
            example,
            &[
                ("site", "theme", r#""/opt/wasp/themes/default""#.into()),
                ("gateway", "listen", r#""127.0.0.1:8080""#.into()),
                ("nex", "path", r#""/var/lib/wasp/nex""#.into()),
            ],
        );
        assert!(
            out.starts_with("[site]\ntheme = \"/opt/wasp/themes/default\"\nhosts"),
            "{out}"
        );
        assert!(out.contains("# theme = \"commented\""), "{out}");
        assert!(
            out.contains("[gateway]\nlisten = \"127.0.0.1:8080\"\nworkers = 2"),
            "{out}"
        );
        assert!(
            out.ends_with("\n[nex]\npath = \"/var/lib/wasp/nex\"\n"),
            "{out}"
        );
        assert!(
            wasp_core::suite::config::Config::from_text(&out).is_ok(),
            "{out}"
        );
    }

    #[test]
    fn includes_and_userdata_read_as_cpanel_writes_them() {
        assert_eq!(
            userdata_value(
                "---\ndocumentroot: /home/x/public_html\nssl_redirect: 1\n",
                "ssl_redirect"
            )
            .as_deref(),
            Some("1")
        );
        assert_eq!(
            userdata_value("documentroot: '/home/x/p'\n", "documentroot").as_deref(),
            Some("/home/x/p")
        );
        assert!(passenger_include("acct", None).contains("PassengerMinInstances 1"));
        assert_eq!(
            directives(
                "# by hand\n<IfModule mod_passenger.c>\n    PassengerMinInstances 1\n</IfModule>\n"
            ),
            directives(&passenger_include("acct", None))
        );
        assert!(
            passenger_include("acct", Some("wasp"))
                .contains("PassengerAppGroupName \"acct - wasp\"")
        );
        let n = nginx_include(std::path::Path::new("/home/acct/wasp"));
        assert!(
            n.contains("proxy_pass http://unix:/home/acct/wasp/run-ws/ws.sock:;"),
            "{n}"
        );
        assert!(
            n.contains("    proxy_set_header X-Wasp-Client $remote_addr;"),
            "{n}"
        );
    }
}
