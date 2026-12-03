//! The audit file: one JSON line per account action, kept whatever the
//! log's level (G-103), in the folder that holds the database (beside
//! `nex.path`, like `gate.key`), else the data folder: it goes where the
//! site's data goes, and every process of one site (the site, `wasp
//! password` run by hand) writes the same file.
//!
//! ```text
//!  <folder>/
//!  ├─ audit.log                    the lines being written now
//!  └─ audit-<seconds>.log          earlier ones, set aside at audit_log.max_size
//!  <backup.path>/audit/            a copy of each, made with every backup
//! ```
//!
//! When `audit.log` reaches `audit_log.max_size` it is set aside under the time
//! it was, and a new one begun. Of the files set aside, the newest
//! `audit_log.keep` stay; an older one goes only once the backup holds the same
//! file. With no backup set, none goes.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use wasp_core::suite::config::Config;

/// The file being written, in the audit [`folder`].
pub const FILE: &str = "audit.log";

/// The folder the audit file is kept in: the one that holds the database
/// (`nex.path`'s parent, as `gate.key`), else `data`.
#[must_use]
pub fn folder(config: &Config, data: &Path) -> PathBuf {
    match config.get::<PathBuf>("nex.path") {
        Ok(Some(db)) => match db.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        },
        _ => data.to_path_buf(),
    }
}

/// The folder in a backup that holds the audit files.
pub const BACKUP_FOLDER: &str = "audit";

/// The keys of `[audit_log]`.
pub const KEYS: &[&str] = &["keep", "max_size"];

/// The smallest and largest `audit_log.max_size`.
const MAX_SIZE_RANGE: (u64, u64) = (64 * 1024, 1024 * 1024 * 1024);

/// The audit file's settings (`[audit_log]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSettings {
    /// The size at which `audit.log` is set aside (`audit_log.max_size`,
    /// 10 MiB).
    pub max_size: u64,
    /// How many files set aside are kept (`audit_log.keep`, 10), counting only
    /// the ones the backup already holds.
    pub keep: usize,
}

impl Default for AuditSettings {
    fn default() -> AuditSettings {
        AuditSettings {
            max_size: 10 * 1024 * 1024,
            keep: 10,
        }
    }
}

impl AuditSettings {
    /// Reads `[audit_log]`.
    ///
    /// # Errors
    ///
    /// When `audit_log.max_size` is under 64 KiB or over 1 GiB, or `audit_log.keep`
    /// is 0 or over 1000.
    pub fn from_config(config: &Config) -> Result<AuditSettings, String> {
        let d = AuditSettings::default();
        let e = |e: wasp_core::suite::Error| e.to_string();
        let max_size: u64 = config.get_or("audit_log.max_size", d.max_size).map_err(e)?;
        if !(MAX_SIZE_RANGE.0..=MAX_SIZE_RANGE.1).contains(&max_size) {
            return Err(
                "audit_log.max_size must be 65536 to 1073741824 bytes (64 KiB to 1 GiB)".to_owned(),
            );
        }
        let keep: u64 = config.get_or("audit_log.keep", d.keep as u64).map_err(e)?;
        if !(1..=1000).contains(&keep) {
            return Err("audit_log.keep must be 1 to 1000".to_owned());
        }
        Ok(AuditSettings {
            max_size,
            keep: usize::try_from(keep).unwrap_or(1000),
        })
    }
}

/// One audit line: `{"at":..,"by":..,"action":..,"account":..,"detail":..}`,
/// `at` in seconds since 1970, `detail` only when there is one.
#[must_use]
pub fn line(by: &str, action: &str, account: &str, detail: &str) -> String {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut obj = crate::api::Obj::new()
        .num("at", at)
        .str("by", by)
        .str("action", action)
        .str("account", account);
    if !detail.is_empty() {
        obj = obj.str("detail", detail);
    }
    let mut text = obj.end();
    text.push('\n');
    text
}

/// Adds `text` to the file at `path`, made owner-only.
///
/// # Errors
///
/// When the file can't be opened or written.
pub fn append(path: &Path, text: &str) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The files set aside in `data`, oldest first.
fn set_aside(data: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(data) else {
        return Vec::new();
    };
    // `audit-<at>.log`, then `audit-<at>-2.log` and on for more in the
    // same second: ordered by the time, then the number.
    let mut found: Vec<(u64, u64, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let stem = name.strip_prefix("audit-")?.strip_suffix(".log")?;
            let (at, n) = match stem.split_once('-') {
                Some((at, n)) => (at.parse().ok()?, n.parse().ok()?),
                None => (stem.parse().ok()?, 1),
            };
            Some((at, n, e.path()))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, _, p)| p).collect()
}

/// Whether the backup in `backup` holds `file` as it is (same name and
/// size: a file set aside never changes).
fn backed_up(file: &Path, backup: Option<&Path>) -> bool {
    let (Some(backup), Some(name)) = (backup, file.file_name()) else {
        return false;
    };
    match (
        std::fs::metadata(file),
        std::fs::metadata(backup.join(BACKUP_FOLDER).join(name)),
    ) {
        (Ok(a), Ok(b)) => a.len() == b.len(),
        _ => false,
    }
}

/// Sets `audit.log` in `data` aside when it has reached the size, then
/// removes the oldest files set aside beyond `audit_log.keep`, each only once
/// `backup` holds it. Says what it did, if anything.
///
/// # Errors
///
/// When the file can't be set aside (it is then written on, unrotated).
pub fn rotate(
    data: &Path,
    settings: AuditSettings,
    backup: Option<&Path>,
) -> Result<Option<String>, String> {
    let current = data.join(FILE);
    let Ok(meta) = std::fs::metadata(&current) else {
        return Ok(None);
    };
    if meta.len() < settings.max_size {
        return Ok(None);
    }
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut to = data.join(format!("audit-{at}.log"));
    let mut n = 2;
    while to.exists() {
        to = data.join(format!("audit-{at}-{n}.log"));
        n += 1;
    }
    std::fs::rename(&current, &to).map_err(|e| format!("{}: {e}", current.display()))?;
    let mut said = format!("set {} aside", to.display());
    let aside = set_aside(data);
    let extra = aside.len().saturating_sub(settings.keep);
    let mut kept_unbacked = 0;
    for old in aside.iter().take(extra) {
        if backed_up(old, backup) {
            let _ = std::fs::remove_file(old);
        } else {
            kept_unbacked += 1;
        }
    }
    if kept_unbacked > 0 {
        let _ = std::fmt::Write::write_fmt(
            &mut said,
            format_args!("; {kept_unbacked} older file(s) kept until a backup holds them"),
        );
    }
    Ok(Some(said))
}

/// Copies the audit files in `data` into `<backup>/audit/`: each file set
/// aside once, `audit.log` every time.
///
/// # Errors
///
/// When the folder can't be made or a file can't be copied.
pub fn back_up(data: &Path, backup: &Path) -> Result<usize, String> {
    let to = backup.join(BACKUP_FOLDER);
    std::fs::create_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    private(&to);
    let mut copied = 0;
    for file in set_aside(data) {
        if !backed_up(&file, Some(backup)) {
            copy(&file, &to)?;
            copied += 1;
        }
    }
    let current = data.join(FILE);
    if current.exists() {
        copy(&current, &to)?;
        copied += 1;
    }
    Ok(copied)
}

/// Puts the backup's audit files into `data`, leaving any already there.
///
/// # Errors
///
/// When a file can't be copied.
pub fn restore(backup: &Path, data: &Path) -> Result<usize, String> {
    let Ok(entries) = std::fs::read_dir(backup.join(BACKUP_FOLDER)) else {
        return Ok(0);
    };
    let mut copied = 0;
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_file() && !data.join(entry.file_name()).exists() {
            copy(&path, data)?;
            copied += 1;
        }
    }
    Ok(copied)
}

/// Copies `file` into the folder `to` through a name beside it, owner-only.
fn copy(file: &Path, to: &Path) -> Result<(), String> {
    let name = file.file_name().ok_or("no file name")?;
    let target = to.join(name);
    let tmp = to.join(format!(".{}.copying", name.to_string_lossy()));
    std::fs::copy(file, &tmp).map_err(|e| format!("{}: {e}", file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &target).map_err(|e| format!("{}: {e}", target.display()))
}

/// Makes `dir` owner-only on Unix.
fn private(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audit_file_goes_where_the_database_is() {
        let c = |t: &str| Config::from_text(t).expect("config");
        let data = Path::new("/home/me/.local/share/wasp");
        assert_eq!(
            super::folder(
                &c("[nex]
path = \"data/nex\"
"),
                data
            ),
            PathBuf::from("data")
        );
        assert_eq!(
            super::folder(
                &c("[nex]
path = \"/var/lib/wasp/nex\"
"),
                data
            ),
            PathBuf::from("/var/lib/wasp")
        );
        assert_eq!(
            super::folder(
                &c("[nex]
path = \"nex\"
"),
                data
            ),
            PathBuf::from(".")
        );
        assert_eq!(super::folder(&c(""), data), data.to_path_buf());
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wasp-audit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn fill(data: &Path, bytes: usize) {
        append(&data.join(FILE), &"x".repeat(bytes)).expect("append");
    }

    #[test]
    fn settings_have_defaults_and_bounds() {
        let c = |t: &str| Config::from_text(t).expect("config");
        assert_eq!(
            AuditSettings::from_config(&c("")).expect("defaults"),
            AuditSettings::default()
        );
        assert!(AuditSettings::from_config(&c("[audit_log]\nmax_size = 1000\n")).is_err());
        assert!(AuditSettings::from_config(&c("[audit_log]\nkeep = 0\n")).is_err());
        assert_eq!(
            AuditSettings::from_config(&c("[audit_log]\nmax_size = 65536\nkeep = 3\n"))
                .expect("set"),
            AuditSettings {
                max_size: 65_536,
                keep: 3
            }
        );
    }

    #[test]
    fn a_line_is_one_json_object() {
        let l = line(
            "admin socket",
            "password_reset_by_operator",
            "a\"b@x.test",
            "",
        );
        assert!(l.ends_with("}\n"), "{l}");
        let v = crate::json::parse(l.trim_end()).expect("json");
        assert_eq!(
            v.get("account").and_then(crate::json::Value::as_str),
            Some("a\"b@x.test")
        );
        assert!(v.get("detail").is_none());
    }

    #[test]
    fn a_full_file_is_set_aside_and_only_backed_up_ones_are_removed() {
        let data = folder("rotate-data");
        let backup = folder("rotate-backup");
        let settings = AuditSettings {
            max_size: 100,
            keep: 2,
        };
        // Under the size: nothing.
        fill(&data, 50);
        assert_eq!(
            rotate(&data, settings, Some(&backup)).expect("rotate"),
            None
        );
        // Five files set aside, none backed up: all kept.
        for i in 0..5 {
            fill(&data, 100);
            assert!(
                rotate(&data, settings, Some(&backup))
                    .expect("rotate")
                    .is_some(),
                "{i}"
            );
        }
        assert_eq!(set_aside(&data).len(), 5);
        assert!(!data.join(FILE).exists());
        // Backed up: the oldest beyond `keep` go at the next rotation.
        back_up(&data, &backup).expect("back up");
        assert_eq!(set_aside(&backup.join(BACKUP_FOLDER)).len(), 5);
        fill(&data, 100);
        rotate(&data, settings, Some(&backup)).expect("rotate");
        let left = set_aside(&data);
        // Six set aside, two kept: the four oldest are backed up and go.
        assert_eq!(left.len(), 2, "{left:?}");
        // The oldest left is backed up, but with no backup to look in,
        // nothing goes.
        fill(&data, 100);
        rotate(&data, settings, None).expect("rotate");
        assert_eq!(set_aside(&data).len(), 3);
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&backup);
    }

    #[test]
    fn a_backup_holds_the_files_and_a_restore_puts_them_back() {
        let data = folder("backup-data");
        let backup = folder("backup-backup");
        let restored = folder("backup-restored");
        append(&data.join(FILE), &line("x", "a", "b", "")).expect("append");
        assert_eq!(back_up(&data, &backup).expect("back up"), 1);
        append(&data.join(FILE), &line("x", "c", "d", "")).expect("append");
        back_up(&data, &backup).expect("again");
        let copy = std::fs::read_to_string(backup.join(BACKUP_FOLDER).join(FILE)).expect("copy");
        assert_eq!(
            copy.lines().count(),
            2,
            "the current file is copied every time"
        );
        assert_eq!(restore(&backup, &restored).expect("restore"), 1);
        assert_eq!(
            std::fs::read_to_string(restored.join(FILE)).expect("restored"),
            copy
        );
        for d in [&data, &backup, &restored] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
