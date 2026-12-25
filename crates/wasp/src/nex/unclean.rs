//! A copy of the database folder before it is opened after an unclean stop
//! or a restart of the machine.
//!
//! The database's folder holds a record, `CLOSED`, written only after the
//! database has closed, with the machine's boot id. Every open removes it
//! first, so a process killed while the database is open, while it opens,
//! or while it closes leaves the folder without one. The next open that
//! finds no record (or one from before the machine last started) copies the
//! folder first (`nex.crash-copies/<time>/` beside it, owner only, synced to
//! disk, the newest [`KEEP`] kept), since the open's recovery is what
//! changes the files: it can succeed and still remove what a later repair
//! needs. A copy that can't be made refuses the open: the folder is never
//! opened without one.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Copies kept: older ones are removed after a new one is made.
pub(super) const KEEP: usize = 5;

/// The record of a clean close, in the database's folder.
const RECORD: &str = "CLOSED";

/// How long the record may lag its holder's lock: the holder lets go of
/// the lock as the database closes and writes the record right after.
const CLOSING: Duration = Duration::from_secs(1);

/// Where the copies of the database in `dir` go: beside its folder.
pub fn copies_of(dir: &Path) -> PathBuf {
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let name = dir
        .file_name()
        .map_or_else(|| "nex".to_owned(), |n| n.to_string_lossy().into_owned());
    parent.join(format!("{name}.crash-copies"))
}

/// This boot of the machine, where the system says (Linux).
fn boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Why the database in `dir` is copied before it opens: `None` when it was
/// closed cleanly on this boot of the machine, or holds nothing yet.
fn reason(dir: &Path) -> Option<&'static str> {
    let holds = fs::read_dir(dir).is_ok_and(|mut d| {
        d.any(|e| e.is_ok_and(|e| e.file_name() != "LOCK" && e.file_name() != RECORD))
    });
    if !holds {
        return None;
    }
    let Ok(record) = fs::read_to_string(dir.join(RECORD)) else {
        return Some(
            "it was not closed cleanly the last time it was open (a kill, a crash, a power loss, or a build from before this check)",
        );
    };
    let saved = record
        .lines()
        .find_map(|l| l.strip_prefix("boot "))
        .map(str::trim);
    match (boot_id(), saved) {
        (Some(now), Some(then)) if now == then => None,
        (Some(_), _) => Some("the machine has restarted since it was closed"),
        (None, _) => None,
    }
}

/// Writes the record of a clean close when dropped, which is after the
/// database it belongs to has closed.
#[derive(Debug)]
pub(super) struct CloseRecord(PathBuf);

impl CloseRecord {
    pub(super) fn new(dir: &Path) -> CloseRecord {
        CloseRecord(dir.to_path_buf())
    }
}

impl Drop for CloseRecord {
    fn drop(&mut self) {
        // A database stopped by a failed sync to disk did not close
        // cleanly, whatever its close said: no record, so the next start
        // copies the folder before anything opens it.
        if self.0.join("core").join(super::SYNC_FAILED).exists() {
            return;
        }
        // One that can't be written makes the next open copy the folder,
        // which is the safe side.
        let text = format!(
            "boot {}\nclosed {}\n",
            boot_id().unwrap_or_default(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis())
        );
        let path = self.0.join(RECORD);
        let written = fs::File::create(&path).and_then(|f| {
            io::Write::write_all(&mut &f, text.as_bytes())?;
            f.sync_all()
        });
        if written.is_ok() {
            // Not on disk means no record, and the next open copies the
            // folder: the safe side, as above.
            let _ = crate::durable::sync_dir(&self.0);
        }
    }
}

/// Before opening the database in `dir`: copies the folder when it was
/// not closed cleanly on this boot, then removes the record of the last
/// clean close, so this open counts as unclean until it closes. `Ok(None)`
/// when nothing was copied (or another process holds the database: it is
/// that one's to close), `Ok(Some((copy, why)))` with the copy made.
///
/// # Errors
///
/// When the copy can't be made, or the record can't be removed: the
/// database must not be opened then.
pub(super) fn before_open(dir: &Path) -> Result<Option<(PathBuf, &'static str)>, String> {
    if super::holder_pid(dir).is_some() {
        return Ok(None);
    }
    // A holder that is closing lets go of the lock a moment before it
    // writes the record.
    if reason(dir).is_some() && !dir.join(RECORD).exists() {
        let until = Instant::now() + CLOSING;
        while Instant::now() < until && !dir.join(RECORD).exists() {
            if super::holder_pid(dir).is_some() {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    // The lock is held while the folder is copied and the record removed,
    // so no open can change the files under it. One that took the lock
    // first holds the database: this open waits for it.
    let lock = match fs::OpenOptions::new().read(true).open(dir.join("LOCK")) {
        Ok(file) => match file.try_lock() {
            Ok(()) => Some(file),
            Err(fs::TryLockError::WouldBlock) => return Ok(None),
            Err(fs::TryLockError::Error(e)) => {
                return Err(format!("{}: {e}", dir.join("LOCK").display()));
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", dir.join("LOCK").display())),
    };
    let copied = match reason(dir) {
        None => None,
        Some(why) => {
            let copies = copies_of(dir);
            let to = new_copy_folder(&copies).map_err(|e| format!("{}: {e}", copies.display()))?;
            if let Err(e) = copy_tree(dir, &to, true) {
                let _ = fs::remove_dir_all(&to);
                return Err(format!(
                    "copying {} to {}: {e}",
                    dir.display(),
                    to.display()
                ));
            }
            crate::durable::sync_dir_at_start(&copies)
                .map_err(|e| format!("{}: {e}", copies.display()))?;
            prune(&copies);
            Some((to, why))
        }
    };
    match fs::remove_file(dir.join(RECORD)) {
        // A removal not on disk could bring the record back after a crash,
        // and the next start would skip the copy: so it must be.
        Ok(()) => {
            crate::durable::sync_dir_at_start(dir).map_err(|e| format!("{}: {e}", dir.display()))?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", dir.join(RECORD).display())),
    }
    drop(lock);
    Ok(copied)
}

/// A new, empty, owner-only folder in `copies`, named for now.
fn new_copy_folder(copies: &Path) -> io::Result<PathBuf> {
    super::private_folder(copies)?;
    let stamp = stamp(SystemTime::now());
    for n in 1..100 {
        let name = if n == 1 {
            stamp.clone()
        } else {
            format!("{stamp}-{n:02}")
        };
        let path = copies.join(name);
        match create_private(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free name for a copy",
    ))
}

/// Makes the folder `path` (not its parents), owner-only on Unix.
fn create_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

/// The mark a log folder keeps of what in it is on disk. A copy of the
/// folder takes it after every other file and folder beside it, so a copy
/// cut short never holds the mark without what it speaks for.
const SYNCED: &str = "synced";

/// Copies every file and folder in `from` into the empty folder `to`, each
/// file and folder synced to disk, a [`SYNCED`] mark last in its folder.
/// The database's own `LOCK` (at the `top`) is left out: it only names the
/// holder, and this process holds it.
fn copy_tree(from: &Path, to: &Path, top: bool) -> io::Result<()> {
    let mut mark = None;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            create_private(&target)?;
            copy_tree(&entry.path(), &target, false)?;
        } else if top && entry.file_name() == "LOCK" {
        } else if kind.is_file() && entry.file_name() == SYNCED {
            mark = Some((entry.path(), target));
        } else if kind.is_file() {
            copy_file(&entry.path(), &target)?;
        }
    }
    if let Some((from, target)) = mark {
        copy_file(&from, &target)?;
    }
    // Windows opens no folder as a file, and its folders need no sync.
    #[cfg(unix)]
    fs::File::open(to)?.sync_all()?;
    Ok(())
}

/// Copies the file `from` to `to`, synced to disk.
fn copy_file(from: &Path, to: &Path) -> io::Result<()> {
    fs::copy(from, to)?;
    // Opened for writing: Windows flushes no file opened to read.
    fs::OpenOptions::new().write(true).open(to)?.sync_all()
}

/// Records a finished restore in `dir` as a clean close: every file and
/// folder in it synced to disk first, the record only after. A restore cut
/// short never gets here, so its first open still copies the folder.
pub(super) fn record_restored(dir: &Path) -> io::Result<()> {
    sync_tree(dir)?;
    drop(CloseRecord::new(dir));
    Ok(())
}

/// Every file and folder in `dir`, synced to disk.
fn sync_tree(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            // Opened for writing: Windows flushes no file opened to read.
            fs::OpenOptions::new()
                .write(true)
                .open(entry.path())?
                .sync_all()?;
        }
    }
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Removes the oldest copies past [`KEEP`]. Names sort by time.
fn prune(copies: &Path) {
    let Ok(entries) = fs::read_dir(copies) else {
        return;
    };
    let mut all: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    all.sort();
    let extra = all.len().saturating_sub(KEEP);
    for old in &all[..extra] {
        let _ = fs::remove_dir_all(old);
    }
    if extra > 0 {
        // An old copy back after a crash is harmless: the next prune takes it.
        let _ = crate::durable::sync_dir(copies);
    }
}

/// `t` as `20261216-010203Z`, which sorts by time.
fn stamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rest) = (secs / 86_400, secs % 86_400);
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
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nex::NexDb;

    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn folder(tag: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!(
            "wasp-unclean-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        fs::create_dir_all(&dir).expect("dir");
        Folder(dir)
    }

    fn copies(db: &Path) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = fs::read_dir(copies_of(db))
            .map(|e| e.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        all.sort();
        all
    }

    /// What a process killed with the database open leaves: no record.
    fn left_open(db: &Path) {
        fs::remove_file(db.join(RECORD)).expect("a record to remove");
    }

    #[test]
    fn a_new_database_is_not_copied_and_a_clean_close_is_recorded() {
        let dir = folder("clean");
        let db = dir.0.join("nex");
        let open = NexDb::open(&db).expect("open");
        assert!(!db.join(RECORD).exists(), "no record while it is open");
        drop(open);
        assert!(db.join(RECORD).exists(), "the close is recorded");
        drop(NexDb::open(&db).expect("open again"));
        assert!(copies(&db).is_empty(), "no copy after a clean close");
    }

    #[test]
    fn a_restored_database_opens_without_a_copy() {
        let dir = folder("restored");
        let db = dir.0.join("nex");
        let open = NexDb::open(&db).expect("open");
        open.backup(&dir.0.join("backup")).expect("backup");
        drop(open);
        let into = dir.0.join("restored");
        crate::nex::restore(&dir.0.join("backup"), &into).expect("restore");
        assert!(
            !dir.0.join("backup").join(RECORD).exists(),
            "the backup read is never written to"
        );
        drop(NexDb::open(&into).expect("open the restored copy"));
        assert!(copies(&into).is_empty(), "a restore is no crash");
    }

    #[test]
    fn a_restore_cut_short_is_copied_before_it_opens() {
        let dir = folder("cut-short");
        let db = dir.0.join("nex");
        let open = NexDb::open(&db).expect("open");
        open.backup(&dir.0.join("backup")).expect("backup");
        drop(open);
        // The files are back, but the restore stopped before its record.
        let into = dir.0.join("restored");
        nex_db::restore(dir.0.join("backup"), &into, nex_db::RestorePoint::Latest)
            .expect("restore");
        assert!(!into.join(RECORD).exists());
        drop(NexDb::open(&into).expect("open the restored copy"));
        assert_eq!(copies(&into).len(), 1, "copied before its first open");
    }

    #[test]
    fn a_database_stopped_by_a_failed_sync_records_no_clean_close() {
        let dir = folder("sync-failed");
        let db = dir.0.join("nex");
        let open = NexDb::open(&db).expect("open");
        // What nex-db leaves when a sync failed (the database stops then).
        fs::write(db.join("core").join(super::super::SYNC_FAILED), b"").expect("mark");
        drop(open);
        assert!(
            !db.join(RECORD).exists(),
            "a failed sync is never recorded as a clean close"
        );
    }

    #[test]
    fn a_record_whose_removal_cannot_be_synced_stops_the_open() {
        let dir = folder("sync-refused");
        let db = dir.0.join("nex");
        drop(NexDb::open(&db).expect("open"));
        assert!(db.join(RECORD).exists());
        crate::durable::test::fail(true);
        let opened = NexDb::open(&db);
        crate::durable::test::fail(false);
        assert!(
            opened.is_err(),
            "never opened on a removal that may come back"
        );
        // The next open finds no record, and copies first: the safe side.
        drop(NexDb::open(&db).expect("open after"));
        assert_eq!(copies(&db).len(), 1);
    }

    #[test]
    fn a_filesystem_that_refuses_folder_syncs_still_opens() {
        let dir = folder("sync-unsupported");
        let db = dir.0.join("nex");
        drop(NexDb::open(&db).expect("open"));
        crate::durable::test::refuse(true);
        let opened = NexDb::open(&db);
        crate::durable::test::refuse(false);
        drop(opened.expect("warned, and opened"));
    }

    #[test]
    fn a_database_not_closed_is_copied_before_it_opens_once() {
        let dir = folder("left");
        let db = dir.0.join("nex");
        drop(NexDb::open(&db).expect("open"));
        left_open(&db);

        let open = NexDb::open(&db).expect("open after the unclean stop");
        let made = copies(&db);
        assert_eq!(made.len(), 1, "one copy: {made:?}");
        assert!(
            made[0].join("core").is_dir(),
            "the folder's contents copied"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [copies_of(&db), made[0].clone()] {
                let mode = fs::metadata(&f).expect("meta").permissions().mode();
                assert_eq!(mode & 0o077, 0, "{} is owner-only", f.display());
            }
        }
        drop(open);
        drop(NexDb::open(&db).expect("open after a clean close"));
        assert_eq!(copies(&db).len(), 1, "no second copy");
    }

    #[test]
    fn a_copy_takes_the_logs_synced_mark_last() {
        let dir = folder("mark");
        let (from, to) = (dir.0.join("from"), dir.0.join("to"));
        let log = from.join("core").join("log");
        fs::create_dir_all(&log).expect("log");
        for name in ["a.seg", "synced", "z.seg", "zz"] {
            fs::write(log.join(name), name.repeat(1_000)).expect("file");
        }
        fs::write(from.join("LOCK"), "holder").expect("lock");
        create_private(&to).expect("to");

        copy_tree(&from, &to, true).expect("copy");

        let copied = to.join("core").join("log");
        for name in ["a.seg", "synced", "z.seg", "zz"] {
            assert_eq!(
                fs::read(copied.join(name)).expect("copied"),
                name.repeat(1_000).into_bytes(),
                "{name} copied whole"
            );
        }
        assert!(!to.join("LOCK").exists(), "the holder's LOCK left out");
        // Each file is synced as it is copied, so the mark, copied last,
        // is the newest. (Windows keeps a copy's time from the original.)
        #[cfg(target_os = "linux")]
        {
            let at = |n: &str| {
                fs::metadata(copied.join(n))
                    .and_then(|m| m.modified())
                    .expect("time")
            };
            for name in ["a.seg", "z.seg", "zz"] {
                assert!(at("synced") > at(name), "synced copied after {name}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_close_from_before_the_machine_restarted_is_copied() {
        let dir = folder("boot");
        let db = dir.0.join("nex");
        drop(NexDb::open(&db).expect("open"));
        fs::write(db.join(RECORD), "boot an-earlier-boot\nclosed 1\n").expect("record");
        drop(NexDb::open(&db).expect("open"));
        assert_eq!(copies(&db).len(), 1, "copied after a restart");
        drop(NexDb::open(&db).expect("open"));
        assert_eq!(copies(&db).len(), 1, "closed on this boot: no copy");
    }

    #[test]
    fn a_copy_that_cant_be_made_refuses_the_open() {
        let dir = folder("refuse");
        let db = dir.0.join("nex");
        drop(NexDb::open(&db).expect("open"));
        left_open(&db);
        // A file where the copies' folder goes: no copy can be made.
        fs::write(copies_of(&db), "in the way").expect("block");
        let Err(e) = NexDb::open(&db) else {
            panic!("opened without a copy");
        };
        assert!(
            e.message()
                .contains("not opened before its folder is copied"),
            "{e}"
        );
        fs::remove_file(copies_of(&db)).expect("unblock");
        drop(NexDb::open(&db).expect("opens once the copy can be made"));
        assert_eq!(copies(&db).len(), 1, "the refused open left it unclean");
    }

    #[test]
    fn only_the_newest_copies_are_kept() {
        let dir = folder("keep");
        let db = dir.0.join("nex");
        drop(NexDb::open(&db).expect("open"));
        for _ in 0..KEEP + 2 {
            left_open(&db);
            drop(NexDb::open(&db).expect("open"));
        }
        let kept = copies(&db);
        assert_eq!(kept.len(), KEEP, "{kept:?}");
    }

    #[test]
    fn a_database_in_use_is_left_to_its_holder() {
        let dir = folder("held");
        let db = dir.0.join("nex");
        let held = NexDb::open(&db).expect("open");
        assert!(
            NexDb::open_waiting(&db, Duration::ZERO).is_err(),
            "held by the first"
        );
        assert!(copies(&db).is_empty(), "no copy of a database in use");
        drop(held);
        assert!(db.join(RECORD).exists(), "its holder recorded the close");
    }

    #[test]
    fn a_stamp_sorts_by_time() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_361_622);
        assert_eq!(stamp(t), "20261215-190702Z");
        assert_eq!(stamp(SystemTime::UNIX_EPOCH), "19700101-000000Z");
    }
}
