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

/// One audit line:
/// `{"at":..,"realm":..,"by":..,"action":..,"account":..,"detail":..,"from":..}`,
/// `at` in seconds since 1970; `realm` (the site's realm), `detail` and
/// `from` (the client's address) only when there is one. A line with no realm (the installer's, and lines from before
/// it was kept) belongs to no one site.
#[must_use]
pub fn line(realm: &str, by: &str, action: &str, account: &str, detail: &str) -> String {
    line_from(realm, by, action, account, detail, "")
}

/// [`line()`], with the address of the client that did it (empty for none).
#[must_use]
pub fn line_from(
    realm: &str,
    by: &str,
    action: &str,
    account: &str,
    detail: &str,
    from: &str,
) -> String {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut obj = crate::api::Obj::new().num("at", at);
    if !realm.is_empty() {
        obj = obj.str("realm", realm);
    }
    let mut obj = obj
        .str("by", by)
        .str("action", action)
        .str("account", account);
    if !detail.is_empty() {
        obj = obj.str("detail", detail);
    }
    if !from.is_empty() {
        obj = obj.str("from", from);
    }
    let mut text = obj.end();
    text.push('\n');
    text
}

/// Why a line was not kept, and whether its bytes reached the file anyway
/// (only the sync after failed: written again, it would be there twice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotKept {
    /// The line is in the file, not yet synced.
    pub written: bool,
    /// What failed.
    pub why: String,
}

impl From<NotKept> for String {
    fn from(n: NotKept) -> String {
        n.why
    }
}

/// Adds `text` to the file at `path`, made owner-only. Its folder is
/// synced once per process, and again for a file this makes, with `sync`
/// or not, and until that sync works no line in the folder counts as kept.
/// With `sync`, the line is on disk when this returns.
///
/// # Errors
///
/// When the file can't be opened, written or synced.
pub fn append(path: &Path, text: &str, sync: bool) -> Result<(), NotKept> {
    let failed = |written: bool| {
        move |e: std::io::Error| NotKept {
            written,
            why: format!("{}: {e}", path.display()),
        }
    };
    let e = failed(false);
    // A file this write makes has its entry synced in its folder, synced
    // write or not: a synced line after an unsynced one that made the file
    // would find it there and not sync the folder.
    let new = !path.exists();
    let mut options = std::fs::OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(e)?;
    // A write cut short (a full disk) leaves part of a line at the end. The
    // next line starts on a line of its own, so both aren't spoiled.
    if torn(&mut file) {
        file.write_all(b"\n").map_err(failed(false))?;
    }
    file.write_all(text.as_bytes()).map_err(failed(false))?;
    if sync {
        file.sync_data().map_err(failed(true))?;
    }
    if let Some(dir) = path.parent() {
        let mut synced = SYNCED_DIRS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if new {
            synced.remove(dir);
        }
        if !synced.contains(dir) {
            crate::durable::sync_dir(dir).map_err(failed(true))?;
            synced.insert(dir.to_path_buf());
        }
    }
    Ok(())
}

/// The folders whose audit files' entries are known to be on disk: synced
/// once per process, and again when a file is made in them. One whose sync
/// failed stays out, and the next line syncs it again.
static SYNCED_DIRS: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Whether `file` ends partway through a line: not empty, and its last
/// byte not a newline.
fn torn(file: &mut std::fs::File) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut last = [0u8; 1];
    file.seek(SeekFrom::End(-1)).is_ok() && file.read_exact(&mut last).is_ok() && last[0] != b'\n'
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
/// The file is read through a handle that lets writers go on: on Windows,
/// `std::fs::copy` opens the source without write sharing, so a line
/// appended while a backup copied the log was refused and lost.
fn copy(file: &Path, to: &Path) -> Result<(), String> {
    let name = file.file_name().ok_or("no file name")?;
    let target = to.join(name);
    let tmp = to.join(format!(".{}.copying", name.to_string_lossy()));
    let from_error = |e: std::io::Error| format!("{}: {e}", file.display());
    let mut from = std::fs::File::open(file).map_err(from_error)?;
    let mut into = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::io::copy(&mut from, &mut into).map_err(from_error)?;
    into.sync_all()
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    drop(into);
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

/// The most bytes one page of the audit page reads; past it the page offers
/// older lines from where it stopped.
pub const SCAN_MAX: u64 = 4 * 1024 * 1024;

/// One line read back (see [`read_back`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// When, in seconds since 1970.
    pub at: u64,
    /// Who did it: an email, an account id, or what (`admin socket`).
    pub by: String,
    /// What.
    pub action: String,
    /// To which account.
    pub account: String,
    /// What it was done to, or empty.
    pub detail: String,
    /// The address of the client that did it, or empty.
    pub from: String,
}

/// Where a page of [`read_back`] starts: a file in the audit folder and the
/// byte the lines to read end at. Written as `<file>:<byte>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    /// `audit.log` or a file set aside.
    pub file: String,
    /// The lines read end before this byte.
    pub offset: u64,
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.file, self.offset)
    }
}

impl std::str::FromStr for Cursor {
    type Err = ();
    fn from_str(s: &str) -> Result<Cursor, ()> {
        let (file, offset) = s.rsplit_once(':').ok_or(())?;
        Ok(Cursor {
            file: file.to_owned(),
            offset: offset.parse().map_err(|_| ())?,
        })
    }
}

/// What one page asks for.
#[derive(Clone, Debug, Default)]
pub struct Query {
    /// The site's realm: only its lines are read.
    pub realm: String,
    /// Text a line's `by` or `account` holds, case ignored; empty is anyone.
    pub user: String,
    /// More values `by` or `account` may be exactly (an account's id when
    /// `user` is its email).
    pub ids: Vec<String>,
    /// The action, exactly; empty is any.
    pub action: String,
    /// Where to start; `None` is the newest line.
    pub from: Option<Cursor>,
    /// The most lines.
    pub limit: usize,
}

/// One page read back.
#[derive(Clone, Debug, Default)]
pub struct Found {
    /// The lines, the newest first.
    pub entries: Vec<Entry>,
    /// Where the next older page starts, when there may be more.
    pub more: Option<Cursor>,
    /// Every action seen in the realm's lines read, for the filter.
    pub actions: std::collections::BTreeSet<String>,
}

/// The audit files in `folder`, the newest first: `audit.log`, then the
/// ones set aside, latest first.
fn files_newest_first(folder: &Path) -> Vec<String> {
    let mut aside: Vec<(u64, u64, String)> = std::fs::read_dir(folder)
        .map(|d| {
            d.flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let stem = name.strip_prefix("audit-")?.strip_suffix(".log")?;
                    let (at, n) = match stem.split_once('-') {
                        Some((a, n)) => (a.parse().ok()?, n.parse().ok()?),
                        None => (stem.parse().ok()?, 0),
                    };
                    Some((at, n, name))
                })
                .collect()
        })
        .unwrap_or_default();
    aside.sort_unstable_by_key(|a| std::cmp::Reverse((a.0, a.1)));
    let mut out = Vec::with_capacity(aside.len() + 1);
    if folder.join(FILE).is_file() {
        out.push(FILE.to_owned());
    }
    out.extend(aside.into_iter().map(|(_, _, n)| n));
    out
}

/// Bytes `[start, end)` of `path`.
fn read_range(path: &Path, start: u64, end: u64) -> Result<Vec<u8>, String> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.seek(SeekFrom::Start(start))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    f.take(end - start)
        .read_to_end(&mut out)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(out)
}

/// One line as an [`Entry`], when it is the realm's.
fn entry_of(line: &[u8], realm: &str) -> Option<Entry> {
    let v = crate::json::parse(std::str::from_utf8(line).ok()?).ok()?;
    let s = |k: &str| {
        v.get(k)
            .and_then(crate::json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    if realm.is_empty() || s("realm") != realm {
        return None;
    }
    Some(Entry {
        at: v
            .get("at")
            .and_then(crate::json::Value::as_int)
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0),
        by: s("by"),
        action: s("action"),
        account: s("account"),
        detail: s("detail"),
        from: s("from"),
    })
}

fn wanted(e: &Entry, q: &Query) -> bool {
    if !q.action.is_empty() && e.action != q.action {
        return false;
    }
    if q.user.is_empty() {
        return true;
    }
    let user = q.user.to_lowercase();
    e.by.to_lowercase().contains(&user)
        || e.account.to_lowercase().contains(&user)
        || q.ids.iter().any(|id| e.by == *id || e.account == *id)
}

/// Reads the realm's lines back from the audit files in `folder`, the
/// newest first, at most `q.limit` and at most [`SCAN_MAX`] bytes a call.
/// Lines with no realm (the installer's, and those from before the realm
/// was kept) are never read: they belong to no one site.
///
/// # Errors
///
/// When a file can't be read.
pub fn read_back(folder: &Path, q: &Query) -> Result<Found, String> {
    read_back_within(folder, q, SCAN_MAX)
}

/// [`read_back`], reading at most `budget` bytes.
fn read_back_within(folder: &Path, q: &Query, budget: u64) -> Result<Found, String> {
    let files = files_newest_first(folder);
    let mut found = Found::default();
    let size = |name: &str| std::fs::metadata(folder.join(name)).map_or(0, |m| m.len());
    let (mut at, mut end) = match &q.from {
        // Only a file of the folder, never a path.
        Some(c) => match files.iter().position(|f| *f == c.file) {
            Some(i) => (i, c.offset.min(size(&files[i]))),
            None => return Ok(found),
        },
        None => match files.first() {
            Some(f) => (0, size(f)),
            None => return Ok(found),
        },
    };
    let mut budget = budget;
    loop {
        let name = &files[at];
        let start = end.saturating_sub(budget);
        let window = read_range(&folder.join(name), start, end)?;
        budget -= end - start;
        // A line cut by the window's start is left for the next page.
        let cut = if start == 0 {
            0
        } else {
            window
                .iter()
                .position(|b| *b == b'\n')
                .map_or(window.len(), |p| p + 1)
        };
        let mut line_end = window.len();
        while line_end > cut {
            let line_start = window[cut..line_end - 1]
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(cut, |p| cut + p + 1);
            let line = &window[line_start..line_end];
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            if let Some(e) = entry_of(line, &q.realm) {
                found.actions.insert(e.action.clone());
                if wanted(&e, q) {
                    found.entries.push(e);
                    if found.entries.len() >= q.limit {
                        found.more = Some(Cursor {
                            file: name.clone(),
                            offset: start + line_start as u64,
                        })
                        .filter(|c| c.offset > 0 || at + 1 < files.len());
                        return Ok(found);
                    }
                }
            }
            line_end = line_start;
        }
        if start > 0 {
            // Out of budget part way through a file. One line longer than
            // the whole budget is stepped over rather than read for ever.
            let next = start + cut as u64;
            found.more = Some(Cursor {
                file: name.clone(),
                offset: if next >= end { start } else { next },
            });
            return Ok(found);
        }
        at += 1;
        if at >= files.len() {
            return Ok(found);
        }
        end = size(&files[at]);
        if budget == 0 {
            found.more = Some(Cursor {
                file: files[at].clone(),
                offset: end,
            });
            return Ok(found);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_after_one_cut_short_starts_on_its_own_line() {
        let dir = std::env::temp_dir().join(format!("wasp-audit-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join(FILE);
        // A disk that filled partway through a line left this behind.
        std::fs::write(&file, "{\"by\":\"a\"}\n{\"by\":\"cut").expect("torn");
        append(&file, &line("", "b", "signed_in", "b", ""), true).expect("retry");
        append(&file, &line("", "c", "signed_in", "c", ""), false).expect("next");
        let text = std::fs::read_to_string(&file).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(lines[1], "{\"by\":\"cut");
        assert!(lines[2].contains("\"by\":\"b\"") && lines[3].contains("\"by\":\"c\""));
        assert!(text.ends_with('\n') && !text.contains("\n\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_synced_line_is_on_disk_with_its_new_file_and_a_routine_one_waits() {
        let dir = std::env::temp_dir().join(format!("wasp-audit-synced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join(FILE);
        let _ = crate::durable::test::synced();
        append(&file, "one\n", true).expect("new file");
        assert_eq!(
            crate::durable::test::synced(),
            vec![dir.clone()],
            "its folder too"
        );
        append(&file, "two\n", true).expect("there already");
        append(&file, "three\n", false).expect("routine");
        assert!(crate::durable::test::synced().is_empty());
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "one\ntwo\nthree\n"
        );
        // A routine line that makes the file (the first after a rotation)
        // syncs its folder too, so a synced line after it needn't.
        let rotated = dir.join("rotated.log");
        append(&rotated, "five\n", false).expect("routine, new file");
        assert_eq!(crate::durable::test::synced(), vec![dir.clone()]);
        append(&rotated, "six\n", true).expect("synced, file there");
        assert!(crate::durable::test::synced().is_empty());
        // A folder that won't sync fails the line, so the action isn't
        // answered as recorded.
        let fresh = dir.join("fresh.log");
        crate::durable::test::fail(true);
        let failed = append(&fresh, "four\n", true);
        crate::durable::test::fail(false);
        assert!(
            failed.expect_err("not synced").written,
            "in the file, not synced"
        );
        // The folder is still owed its sync: the next line, the file there
        // already, tries it again and counts as kept only once it works.
        let _ = crate::durable::test::synced();
        crate::durable::test::fail(true);
        assert!(append(&fresh, "five\n", true).is_err(), "still owed");
        crate::durable::test::fail(false);
        append(&fresh, "six\n", true).expect("synced now");
        assert_eq!(
            crate::durable::test::synced(),
            vec![dir.clone(), dir.clone()]
        );
        append(&fresh, "seven\n", true).expect("kept");
        assert!(crate::durable::test::synced().is_empty(), "once is enough");
        // On a mount without folder syncs, a new file's synced line is kept.
        let other = dir.join("unsupported.log");
        crate::durable::test::refuse(true);
        let kept = append(&other, "eight\n", true);
        crate::durable::test::refuse(false);
        kept.expect("as well as the mount allows");
        assert!(crate::durable::unsupported_mounts() >= 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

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
        append(&data.join(FILE), &"x".repeat(bytes), false).expect("append");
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
    fn lines_read_back_newest_first_by_realm_and_page_across_files() {
        let data = folder("read-back");
        let at = |n: u64| {
            format!(
                "{{\"at\":{n},\"realm\":\"{}\",\"by\":\"u{}@x.test\",\"action\":\"{}\",\"account\":\"\"}}\n",
                if n.is_multiple_of(2) {
                    "wchat"
                } else {
                    "users"
                },
                n % 3,
                if n.is_multiple_of(5) { "five" } else { "other" }
            )
        };
        // An older file set aside, then the current one; lines with no
        // realm are no one site's.
        let old: String = (1..=20).map(at).collect();
        std::fs::write(data.join("audit-100.log"), old).expect("old");
        let mut now: String = (21..=40).map(at).collect();
        now.push_str(
            "{\"at\":41,\"by\":\"installer\",\"action\":\"installed\",\"account\":\"\"}\n",
        );
        std::fs::write(data.join(FILE), now).expect("now");
        let q = |from: Option<Cursor>| Query {
            realm: "wchat".into(),
            limit: 6,
            from,
            ..Query::default()
        };
        let mut seen = Vec::new();
        let mut from = None;
        loop {
            let found = read_back(&data, &q(from)).expect("read");
            seen.extend(found.entries.iter().map(|e| e.at));
            match found.more {
                Some(c) => from = Some(c),
                None => break,
            }
        }
        let want: Vec<u64> = (1..=40u64).rev().filter(|n| n.is_multiple_of(2)).collect();
        assert_eq!(seen, want);
        // Filters: an action, and a user by part of an email.
        let found = read_back(
            &data,
            &Query {
                realm: "wchat".into(),
                action: "five".into(),
                user: "U1@".into(),
                limit: 50,
                ..Query::default()
            },
        )
        .expect("read");
        assert_eq!(
            found.entries.iter().map(|e| e.at).collect::<Vec<_>>(),
            [40, 10]
        );
        assert!(found.actions.contains("other") && !found.actions.contains("installed"));
        // A cursor naming anything but a file there reads nothing.
        let found = read_back(
            &data,
            &q(Some(Cursor {
                file: "../wasp.conf".into(),
                offset: 10,
            })),
        )
        .expect("read");
        assert!(found.entries.is_empty() && found.more.is_none());
        // A small budget: every page stops part way, and the pages still
        // add up to every line once, none cut in two.
        let mut seen = Vec::new();
        let mut from = None;
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages < 1000, "paging never ends");
            let found = read_back_within(&data, &q(from), 300).expect("read");
            seen.extend(found.entries.iter().map(|e| e.at));
            match found.more {
                Some(c) => from = Some(c),
                None => break,
            }
        }
        assert_eq!(seen, want);
        assert!(pages > 10, "{pages}");
    }

    #[test]
    fn a_line_is_one_json_object() {
        let l = line(
            "wchat",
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
        assert_eq!(
            v.get("realm").and_then(crate::json::Value::as_str),
            Some("wchat")
        );
        assert!(v.get("detail").is_none());
        // No realm, no field: the line belongs to no one site.
        let l = line("", "installer", "installed", "", "");
        assert!(!l.contains("realm"), "{l}");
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
    fn lines_are_kept_while_a_backup_copies_the_log() {
        let data = folder("copying-data");
        let backup = folder("copying-backup");
        let log = data.join(FILE);
        // A log big enough that its copy takes a while.
        let filler = line("", "x", "a", "b", "");
        let mut big = String::new();
        while big.len() < 48 * 1024 * 1024 {
            big.push_str(&filler);
        }
        std::fs::write(&log, &big).expect("filler");
        let copying = {
            let (data, backup) = (data.clone(), backup.clone());
            std::thread::spawn(move || {
                for _ in 0..4 {
                    back_up(&data, &backup).expect("back up");
                }
            })
        };
        let mut appended = 0;
        while !copying.is_finished() {
            append(&log, &line("", "x", "during", "copy", ""), false)
                .expect("a line during the copy");
            appended += 1;
        }
        copying.join().expect("copied");
        assert!(appended > 0);
        let kept = std::fs::read_to_string(&log).expect("log");
        assert_eq!(kept.matches("during").count(), appended);
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&backup);
    }

    #[test]
    fn a_backup_holds_the_files_and_a_restore_puts_them_back() {
        let data = folder("backup-data");
        let backup = folder("backup-backup");
        let restored = folder("backup-restored");
        append(&data.join(FILE), &line("", "x", "a", "b", ""), false).expect("append");
        assert_eq!(back_up(&data, &backup).expect("back up"), 1);
        append(&data.join(FILE), &line("", "x", "c", "d", ""), false).expect("append");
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
