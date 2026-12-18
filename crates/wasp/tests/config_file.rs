//! The process finds `wasp.conf` in its working directory, and says so when
//! it finds no file at all; a refused boot logs the exit code it returns.

use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn folder(tag: &str) -> Folder {
    let dir = std::env::temp_dir().join(format!("wasp-conf-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    Folder(dir)
}

/// The address the gateway bound, from its `gateway open` line in `log`
/// (the configuration asks for port 0, so the system picks a free one).
fn bound(log: &Path) -> Option<SocketAddr> {
    let text = std::fs::read_to_string(log).ok()?;
    text.lines()
        .filter(|l| l.contains("gateway open"))
        .find_map(|l| {
            let rest = &l[l.find("\"listen\":\"")? + 10..];
            rest[..rest.find('"')?].parse().ok()
        })
}

/// Makes `path` this account's own on Windows, where a configuration file
/// other accounts can change is refused and a temporary folder can let them
/// (one some machines share with another group). Unix files here are made
/// owner-writable already.
fn private(path: &Path) {
    #[cfg(windows)]
    {
        let me = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(domain), Ok(user)) => format!("{domain}\\{user}"),
            (_, Ok(user)) => user,
            _ => return,
        };
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{me}:F"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    let _ = path;
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

/// The process in `dir`, with every folder it would make kept inside it
/// and no configuration named by the environment.
fn wasp(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_wasp"));
    c.current_dir(dir)
        .env_remove("WASP_CONFIG")
        .env_remove("PORT")
        .env_remove("WASP_ADMIN_PASSWORD")
        .stdin(Stdio::null());
    for kind in ["DATA", "CONFIG", "CACHE", "LOGS", "STATE", "RUNTIME"] {
        c.env(format!("WASP_{kind}_DIR"), dir.join("dirs").join(kind));
    }
    c
}

#[test]
fn wasp_conf_in_the_working_directory_is_read() {
    if wasp_core::suite::sys::process::is_elevated().unwrap_or(true) {
        // Running as root or administrator, the working directory's file
        // is not read on purpose: the next test covers what is logged.
        return;
    }
    let dir = folder("cwd");
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    std::fs::write(
        dir.0.join("wasp.conf"),
        format!(
            "[log]\nfile = false\n\n[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[gateway]\nlisten = \"127.0.0.1:0\"\nworkers = 1\n",
            slash(&theme)
        ),
    )
    .expect("config");
    private(&dir.0.join("wasp.conf"));
    let err = dir.0.join("stderr.log");
    let mut child = wasp(&dir.0)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&err).expect("stderr file"))
        .spawn()
        .expect("spawn");
    let t = Instant::now();
    let mut listening = false;
    while t.elapsed() < Duration::from_secs(30) {
        if let Some(addr) = bound(&err)
            && TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
        {
            listening = true;
            break;
        }
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    let said = std::fs::read_to_string(&err).unwrap_or_default();
    assert!(
        listening,
        "the address wasp.conf names is listening
{said}"
    );
}

#[test]
fn no_configuration_file_is_a_warning_and_a_refusal_logs_its_code() {
    let dir = folder("none");
    // Behind an application server with no file: no site.hosts, so the
    // boot is refused with 78, before anything listens (so any port does).
    let record = dir.0.join("refused");
    let out = wasp(&dir.0)
        .env("PORT", "8080")
        .env("WASP_REFUSED_FILE", &record)
        .output()
        .expect("run");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if let Ok(files) = std::fs::read_dir(dir.0.join("dirs").join("LOGS")) {
        for f in files.flatten() {
            text.push_str(&std::fs::read_to_string(f.path()).unwrap_or_default());
        }
    }
    assert_eq!(out.status.code(), Some(78), "{text}");
    assert!(text.contains("no configuration file"), "{text}");
    assert!(text.contains("\"level\":\"warn\""), "{text}");
    assert!(text.contains("refused to load"), "{text}");
    assert!(text.contains("\"exit_code\":78"), "{text}");
    // The record for the front end: the kind first, then the reason.
    let kept = std::fs::read_to_string(&record).expect("the refusal record");
    assert_eq!(kept.lines().next(), Some("refused-to-load"), "{kept}");
    assert!(kept.contains("hosts"), "{kept}");
}

/// A database that needs a person (here: a write to disk failed before)
/// refuses the boot with its own kind in the record, and a boot that loads
/// removes the record again.
#[cfg(feature = "store-nex")]
#[test]
fn a_database_that_needs_a_person_is_named_in_the_refusal_record() {
    let dir = folder("needs-person");
    let db = dir.0.join("nex");
    drop(wasp::nex::NexDb::open(&db).expect("a database"));
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    let conf = dir.0.join("site.conf");
    std::fs::write(
        &conf,
        format!(
            "[log]\nfile = false\n\n[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[gateway]\nlisten = \"127.0.0.1:0\"\nworkers = 1\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\nlock_wait = \"0s\"\n",
            slash(&theme),
            slash(&db)
        ),
    )
    .expect("config");
    private(&conf);
    // What nex-db leaves when a sync to disk failed: every open refuses.
    std::fs::write(db.join("core").join("SYNC_FAILED"), b"").expect("mark");
    let record = dir.0.join("refused");
    std::fs::write(&record, "an old record\n").expect("old record");
    let out = wasp(&dir.0)
        .env("WASP_CONFIG", &conf)
        .env("WASP_REFUSED_FILE", &record)
        .output()
        .expect("run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(78), "{text}");
    assert!(
        text.contains("\"refusal\":\"database-sync-failed\""),
        "{text}"
    );
    let kept = std::fs::read_to_string(&record).expect("the refusal record");
    assert_eq!(kept.lines().next(), Some("database-sync-failed"), "{kept}");
    assert_eq!(kept.lines().count(), 2, "{kept}");

    // Fixed: the next boot loads, and the record goes.
    std::fs::remove_file(db.join("core").join("SYNC_FAILED")).expect("unmark");
    let err = dir.0.join("stderr.log");
    let mut child = wasp(&dir.0)
        .env("WASP_CONFIG", &conf)
        .env("WASP_REFUSED_FILE", &record)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&err).expect("stderr file"))
        .spawn()
        .expect("spawn");
    let t = Instant::now();
    while record.exists() && t.elapsed() < Duration::from_secs(30) {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    let said = std::fs::read_to_string(&err).unwrap_or_default();
    assert!(
        !record.exists(),
        "a boot that loads removes the record\n{said}"
    );
}

/// A log folder others can read (mode 0755, as an older build made it)
/// refuses the boot, naming the folder and the fix.
#[cfg(unix)]
#[test]
fn a_log_folder_others_can_read_is_refused_with_the_fix() {
    use std::os::unix::fs::PermissionsExt;

    let dir = folder("open-logs");
    let logs = dir.0.join("dirs").join("LOGS");
    std::fs::create_dir_all(&logs).expect("logs");
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let out = wasp(&dir.0).output().expect("run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(77), "{text}");
    assert!(text.contains(&logs.display().to_string()), "{text}");
    assert!(text.contains("(mode 755); run: chmod 700"), "{text}");
}
