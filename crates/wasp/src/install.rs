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
//! - `wasp upgrade <bundle.tar.gz>` checks the bundle's checksum, checks
//!   the configuration with the new binary, keeps the running files in
//!   `previous/`, puts the new ones in, restarts and checks every site. A
//!   site that does not answer puts the previous files back by itself.
//! - `wasp rollback` swaps `previous/` back in by hand (twice goes forward
//!   again), restarts and checks.
//!
//! The steps call the host's own tools (`uapi`, cPanel's scripts, `nginx`,
//! `setfacl`, `passenger-config`, `curl`, `tar`, `sha256sum`); nothing here
//! edits WASP's data.

use std::io::{BufRead, Write};

/// Reads a line from the terminal without showing it (`stty -echo`), after
/// `prompt` on standard error. Where the terminal can't hide it, it says so
/// and reads it shown.
///
/// # Errors
///
/// When standard input can't be read.
pub fn read_hidden(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let hidden = stty("-echo");
    if !hidden {
        eprint!("(this terminal shows it) ");
        let _ = std::io::stderr().flush();
    }
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if hidden {
        stty("echo");
        eprintln!();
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
pub use unix::{install, rollback, upgrade};

#[cfg(unix)]
mod unix {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime};

    use wasp_core::suite::config::Config;

    /// Where cPanel keeps the per-domain Apache includes.
    const USERDATA: &str = "/etc/apache2/conf.d/userdata";
    /// Where cPanel keeps the per-domain nginx includes.
    const NGINX_USERS: &str = "/etc/nginx/conf.d/users";
    /// cPanel's nginx script.
    const EA_NGINX: &str = "/usr/local/cpanel/scripts/ea-nginx";
    /// Passenger's instance registry on cPanel.
    const PASSENGER_REGISTRY: &str = "/opt/cpanel/ea-passenger/run/passenger-instreg";
    /// The oldest Node the start shim runs on.
    const NODE_MIN: u32 = 18;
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
    fn own(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
        if effective_uid() != 0 {
            return Ok(());
        }
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn own_tree(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
        own(path, uid, gid)?;
        if path.is_dir() && !path.is_symlink() {
            for entry in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
                let entry = entry.map_err(|e| e.to_string())?;
                own_tree(&entry.path(), uid, gid)?;
            }
        }
        Ok(())
    }

    fn chmod(path: &Path, mode: u32) -> Result<(), String> {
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

    fn remove(path: &Path) -> Result<(), String> {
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
    struct Journal {
        path: PathBuf,
        what: &'static str,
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
    fn site_names(config: &Config) -> Vec<String> {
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
        for account in fs::read_dir("/var/cpanel/userdata")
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
    fn status(name: &str, path: &str, extra: &[&str]) -> u16 {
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

    /// Waits up to `within` for every site's `/ready` to answer 200: the
    /// ones that did not, with what they answered.
    fn check_sites(names: &[String], within: Duration) -> Vec<(String, u16)> {
        let until = Instant::now() + within;
        let mut left: Vec<(String, u16)> = names.iter().map(|n| (n.clone(), 0)).collect();
        loop {
            for (name, code) in &mut left {
                *code = status(name, "/ready", &[]);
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
    fn restart(dir: &Path, service: Option<&str>) -> Result<String, String> {
        if let Some(unit) = service {
            run("systemctl", &["restart", unit])?;
            return Ok(format!("systemctl restart {unit}"));
        }
        let mut cmd = Command::new("passenger-config");
        cmd.args(["restart-app", &dir.to_string_lossy()]);
        if Path::new(PASSENGER_REGISTRY).is_dir() {
            cmd.env("PASSENGER_INSTANCE_REGISTRY_DIR", PASSENGER_REGISTRY);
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

    fn read_config(dir: &Path) -> Result<Config, String> {
        let path = dir.join("wasp.conf");
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::from_text(&text).map_err(|e| format!("{}: {e}", path.display()))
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

    /// `wasp upgrade <bundle.tar.gz> [--dir <folder>] [--service <unit>]`.
    ///
    /// # Errors
    ///
    /// What stopped it, after putting the previous files back when they
    /// had been replaced.
    pub fn upgrade(args: &[String]) -> Result<String, String> {
        let mut bundle = None;
        let mut dir = None;
        let mut service = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--dir" => dir = it.next().map(PathBuf::from),
                "--service" => service = it.next().cloned(),
                s if s.starts_with('-') => return Err(format!("unknown option {s}")),
                s => bundle = Some(PathBuf::from(s)),
            }
        }
        let bundle = bundle.ok_or("usage: wasp upgrade <bundle.tar.gz> [--dir <application folder>] [--service <systemd unit>]")?;
        let dir = match dir {
            Some(d) => d,
            None => std::env::current_exe()
                .map_err(|e| e.to_string())?
                .parent()
                .ok_or("no application folder")?
                .to_path_buf(),
        };
        let dir = fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let config = read_config(&dir)?;
        let names = site_names(&config);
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
        println!("checked   the bundle matches its checksum");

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
            .env("WASP_CONFIG", dir.join("wasp.conf"))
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
        println!("checked   the new wasp reads wasp.conf");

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
        println!("kept      the running files in previous/");

        // 5. The new ones in.
        for item in &items {
            put(&new, &dir, item)?;
            own_tree(&dir.join(item), owner.uid(), owner.gid())?;
        }
        remove(&unpack)?;
        let label = new
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        journal.line(&format!("{label} put in, previous files in previous/"));
        println!("put in    {label}");

        // 6. Restarted and checked; back to the previous files if a site
        // does not answer.
        let restarted = restart(&dir, service.as_deref()).and_then(|how| {
            let failing = check_sites(&names, Duration::from_secs(90));
            if failing.is_empty() {
                Ok(how)
            } else {
                Err(format!(
                    "not answering after the restart: {}",
                    said(&failing)
                ))
            }
        });
        match restarted {
            Ok(how) => {
                journal.line(&format!(
                    "{label} serving ({how}); checked {}",
                    names.join(", ")
                ));
                Ok(format!(
                    "upgraded to {label}: {} answer; `wasp rollback` goes back",
                    names.join(", ")
                ))
            }
            Err(why) => {
                journal.line(&format!("{label} failed: {why}; rolling back"));
                eprintln!("failed    {why}; putting the previous files back");
                let back = swap_previous(&dir, owner.uid(), owner.gid())
                    .and_then(|()| restart(&dir, service.as_deref()))
                    .map(|_| check_sites(&names, Duration::from_secs(90)));
                match back {
                    Ok(failing) if failing.is_empty() => {
                        journal.line("rolled back, serving");
                        Err(format!("{why}. The previous files are back and serving."))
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
        }
    }

    fn said(failing: &[(String, u16)]) -> String {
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
    fn swap_previous(dir: &Path, uid: u32, gid: u32) -> Result<(), String> {
        let previous = dir.join("previous");
        if !previous.join("wasp").is_file() {
            return Err("there is nothing in previous/ to go back to".to_owned());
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

    /// `wasp rollback [--dir <folder>] [--service <unit>]`.
    ///
    /// # Errors
    ///
    /// When there is nothing to go back to, or the sites do not answer.
    pub fn rollback(args: &[String]) -> Result<String, String> {
        let mut dir = None;
        let mut service = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--dir" => dir = it.next().map(PathBuf::from),
                "--service" => service = it.next().cloned(),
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
        let names = site_names(&read_config(&dir)?);
        let owner = fs::metadata(&dir).map_err(|e| e.to_string())?;
        let journal = Journal {
            path: dir.join("install.log"),
            what: "rollback",
        };
        swap_previous(&dir, owner.uid(), owner.gid())?;
        journal.line("previous files put back; the ones replaced are in previous/");
        let how = restart(&dir, service.as_deref())?;
        let failing = check_sites(&names, Duration::from_secs(90));
        if failing.is_empty() {
            journal.line(&format!("serving ({how})"));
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

    /// What `wasp install` found and was asked for.
    struct Plan {
        account: String,
        uid: u32,
        gid: u32,
        dir: PathBuf,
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
            self.backup(path)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            write_file(path, text, 0o644)?;
            Ok(Outcome::Done(format!("wrote {}", path.display())))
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

    /// The account's uid, gid and home, from `/etc/passwd`.
    fn passwd(account: &str) -> Result<(u32, u32, PathBuf), String> {
        let text = fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
        for line in text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 7 && f[0] == account {
                let uid = f[2].parse().map_err(|_| "a bad uid in /etc/passwd")?;
                let gid = f[3].parse().map_err(|_| "a bad gid in /etc/passwd")?;
                return Ok((uid, gid, PathBuf::from(f[5])));
            }
        }
        Err(format!("there is no account `{account}` on this server"))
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
        for entry in fs::read_dir("/opt/cpanel").ok()?.filter_map(Result::ok) {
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

    /// `wasp.conf` from the example: the domains and the admin email in.
    pub(super) fn config_from_example(example: &str, domains: &[String], admin: &str) -> String {
        let hosts = domains
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = String::new();
        let mut section = String::new();
        for line in example.lines() {
            let t = line.trim_start();
            if t.starts_with('[') {
                section = t.to_owned();
            }
            if section == "[site]" && t.starts_with("hosts =") {
                let _ = writeln!(out, "hosts = [{hosts}]");
            } else if section == "[auth]" && t.starts_with("admin =") {
                let _ = writeln!(out, "admin = \"{admin}\"");
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    fn usage() -> String {
        "usage: wasp install --account <cPanel account> --domain <domain> [--domain <another>] --admin <email> [--dir <folder in the account's home, default wasp>] [--name <application name, default wasp>] [--yes] [--dry-run]".to_owned()
    }

    /// `wasp install ...`: see the module's notes.
    ///
    /// # Errors
    ///
    /// What stopped it, and at which step; what was done before is in
    /// `install.log` and the backups folder.
    pub fn install(args: &[String]) -> Result<String, String> {
        let mut account = None;
        let mut domains: Vec<String> = Vec::new();
        let mut admin = None;
        let mut dir_name = "wasp".to_owned();
        let mut name = "wasp".to_owned();
        let (mut yes, mut dry) = (false, false);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().cloned().ok_or_else(usage);
            match a.as_str() {
                "--account" => account = Some(value()?),
                "--domain" => domains.push(value()?.to_lowercase()),
                "--admin" => admin = Some(value()?.trim().to_lowercase()),
                "--dir" => dir_name = value()?,
                "--name" => name = value()?,
                "--yes" => yes = true,
                "--dry-run" => dry = true,
                _ => return Err(usage()),
            }
        }
        let (Some(account), Some(admin)) = (account, admin) else {
            return Err(usage());
        };
        if domains.is_empty() {
            return Err(usage());
        }
        for (what, v, dots) in [
            ("account", &account, false),
            ("--dir", &dir_name, false),
            ("--name", &name, false),
        ] {
            if !plain(v, dots) || v.len() > 32 {
                return Err(format!(
                    "{what} `{v}`: lowercase letters, digits, - and _ only"
                ));
            }
        }
        for d in &domains {
            if !plain(d, true) || !d.contains('.') {
                return Err(format!("`{d}` is not a domain name"));
            }
        }
        if !admin.contains('@') || admin.contains(['"', '\\', ' ']) {
            return Err(format!("`{admin}` is not an email address"));
        }

        // Detect: what this server is, and what is there already.
        if effective_uid() != 0 {
            return Err(
                "run it as root: it writes the account's Apache and nginx includes".to_owned(),
            );
        }
        let cpanel = fs::read_to_string("/usr/local/cpanel/version")
            .map_err(|_| "this is not a cPanel server (no /usr/local/cpanel/version); see DEPLOY.md for systemd and others")?;
        let (uid, gid, home) = passwd(&account)?;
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
        let dir = home.join(&dir_name);
        let apps = passenger_apps(&account)?;
        let mut found = Vec::new();
        for d in &domains {
            let ud = fs::read_to_string(format!("/var/cpanel/userdata/{account}/{d}")).ok();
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
        let nginx = Path::new(EA_NGINX).is_file() && Path::new(NGINX_USERS).is_dir();
        println!("found     cPanel {}", cpanel.trim());
        println!("found     account {account}, home {}", home.display());
        println!(
            "found     Node: {}",
            node.as_ref().map_or_else(
                || format!("none from {NODE_MIN} on (install ea-nodejs22 in WHM)"),
                |p| p.display().to_string()
            )
        );
        println!(
            "found     nginx in front: {}",
            if nginx { "yes (ea-nginx)" } else { "no" }
        );
        for d in &found {
            println!(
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
        let Some(_) = &node else {
            return Err(format!(
                "no Node {NODE_MIN} or newer: install ea-nodejs22 (WHM, EasyApache 4) first"
            ));
        };

        let mut plan = Plan {
            account,
            uid,
            gid,
            dir,
            name,
            admin,
            domains: found,
            bundle,
            node,
            nginx,
            backups: PathBuf::from(format!("/root/wasp-install-backups/{}", stamp())),
            password: None,
            dry_run: dry,
        };

        // The plan, then the go-ahead.
        let mut todo = 0;
        for (step, outcome) in steps(&mut plan, true) {
            match outcome {
                Ok(Outcome::Already(m)) => println!("already   {step}: {m}"),
                Ok(Outcome::Will(m)) => {
                    todo += 1;
                    println!("will      {step}: {m}");
                }
                Ok(Outcome::Done(m)) => println!("done      {step}: {m}"),
                Err(e) => return Err(format!("{step}: {e}")),
            }
        }
        if dry {
            return Ok(format!("dry run: {todo} step(s) to do, nothing changed"));
        }
        if todo == 0 {
            return Ok("nothing to do: wasp is installed as asked".to_owned());
        }
        if !yes {
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() {
                return Err("not a terminal: pass --yes to go ahead without asking".to_owned());
            }
            eprint!("Go ahead? [y/N] ");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            if !matches!(line.trim(), "y" | "Y" | "yes") {
                return Ok("stopped: nothing changed".to_owned());
            }
        }

        let journal = Journal {
            path: plan.dir.join("install.log"),
            what: "install",
        };
        for (step, outcome) in steps(&mut plan, false) {
            match outcome {
                Ok(Outcome::Already(m)) => println!("already   {step}: {m}"),
                Ok(Outcome::Done(m) | Outcome::Will(m)) => {
                    println!("done      {step}: {m}");
                    journal.line(&format!("{step}: {m}"));
                }
                Err(e) => {
                    journal.line(&format!("{step} failed: {e}"));
                    return Err(format!(
                        "{step}: {e}\nWhat was done is in {}; files changed were copied to {} first. Fix it and run the same command again.",
                        journal.path.display(),
                        plan.backups.display()
                    ));
                }
            }
        }
        let _ = own(&journal.path, plan.uid, plan.gid);
        Ok(format!(
            "installed: sign in at https://{}/sign-in as {}",
            plan.domains[0].name, plan.admin
        ))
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

    fn step_folder(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if p.dir.is_dir() {
            return Ok(Outcome::Already(format!("{} exists", p.dir.display())));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "make {} (owner-only)",
                p.dir.display()
            )));
        }
        fs::create_dir(&p.dir).map_err(|e| format!("{}: {e}", p.dir.display()))?;
        chmod(&p.dir, 0o700)?;
        own(&p.dir, p.uid, p.gid)?;
        Ok(Outcome::Done(format!("made {}", p.dir.display())))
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
                "copy the bundle's {} files and folders in",
                items.len()
            )));
        }
        for item in &items {
            put(&p.bundle, &p.dir, item)?;
            own_tree(&p.dir.join(item), p.uid, p.gid)?;
        }
        Ok(Outcome::Done(format!(
            "copied {} files and folders",
            items.len()
        )))
    }

    fn step_config(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        let path = p.dir.join("wasp.conf");
        if path.is_file() {
            return Ok(Outcome::Already(
                "wasp.conf is there (kept as it is)".to_owned(),
            ));
        }
        if dry {
            return Ok(Outcome::Will(format!(
                "write wasp.conf for {} with admin {}",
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
        let names: Vec<String> = p.domains.iter().map(|d| d.name.clone()).collect();
        let text = config_from_example(&example, &names, &p.admin);
        Config::from_text(&text).map_err(|e| format!("the new wasp.conf: {e}"))?;
        write_file(&path, &text, 0o600)?;
        own(&path, p.uid, p.gid)?;
        Ok(Outcome::Done("wrote wasp.conf (600)".to_owned()))
    }

    fn step_admin(p: &mut Plan, dry: bool) -> Result<Outcome, String> {
        if p.dir.join("data").join("nex").exists() {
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
        let mut child = Command::new("runuser")
            .args(["-u", &p.account, "--"])
            .arg(p.dir.join("wasp"))
            .args(["password", &p.admin])
            .current_dir(&p.dir)
            .env("WASP_CONFIG", p.dir.join("wasp.conf"))
            .env_remove("WASP_NEW_PASSWORD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("runuser: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{password}");
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(last_lines(&String::from_utf8_lossy(&out.stderr), 2));
        }
        Ok(Outcome::Done(format!("made {}", p.admin)))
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
                    "--output=json",
                ],
            )?;
            uapi_ok(&out)?;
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
                let path = PathBuf::from(format!(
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
        run("/usr/local/cpanel/scripts/rebuildhttpdconf", &[])?;
        run("apachectl", &["-t"])?;
        run("/usr/local/cpanel/scripts/restartsrv_httpd", &[])?;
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
                run("setfacl", &["-m", "u:nobody:x", &p.dir.to_string_lossy()])?;
                done.push(format!("let nginx's user through {}", p.dir.display()));
            }
        }
        for d in &p.domains {
            let path = PathBuf::from(format!(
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
        run("nginx", &["-t"])?;
        run(EA_NGINX, &["config", &p.account, "--no-reload"])?;
        run("nginx", &["-t"])?;
        run(EA_NGINX, &["reload"])?;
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
        let failing = check_sites(&names, Duration::from_secs(120));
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
}

#[cfg(all(test, unix))]
mod tests {
    use super::unix::{
        config_from_example, directives, nginx_include, passenger_include, userdata_value,
    };

    #[test]
    fn the_example_config_gets_the_domains_and_the_admin() {
        let example = "[site]\n# CHANGE\nhosts = [\"example.com\"]\ntheme = \"t\"\n\n[auth]\nstore = \"nex\"\nadmin = \"you@example.com\"\n[chat]\nhosts = 1\n";
        let out = config_from_example(example, &["a.test".into(), "b.a.test".into()], "me@a.test");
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
