//! Making a folder's entries durable: a file created, renamed in or
//! removed is on disk only once its folder is synced too. One helper for
//! every store, so a failed sync is never ignored by accident: it is
//! returned, and the caller fails the save, the backup or the open that
//! depended on it, or says in a comment why that one can't matter.

use std::io;
use std::path::Path;

/// Syncs `dir`'s entries to disk. On Windows there is no folder handle to
/// sync and the rename is already durable once it returns, so nothing is
/// done there.
///
/// # Errors
///
/// When the folder can't be opened or the system refuses the sync.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    if let Some(failed) = test::seen(dir) {
        return Err(failed);
    }
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// As [`sync_dir`], for the start: a filesystem that refuses folder syncs
/// altogether (it doesn't support them, or won't open the folder for one)
/// is said in the log, once per folder, and the start goes on as it did
/// before folder syncs were checked. Any other failure is returned.
///
/// # Errors
///
/// When the sync fails for another reason (an I/O error).
pub(crate) fn sync_dir_at_start(dir: &Path) -> io::Result<()> {
    match sync_dir(dir) {
        Err(e) if refused(&e) => {
            static SAID: std::sync::Mutex<std::collections::BTreeSet<std::path::PathBuf>> =
                std::sync::Mutex::new(std::collections::BTreeSet::new());
            let first = SAID
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(dir.to_path_buf());
            if first {
                crate::events::warn_always(format!(
                    "the filesystem refuses folder syncs for {} ({e}): starting anyway, but a power cut may lose a file made or removed there just before it",
                    dir.display()
                ));
            }
            Ok(())
        }
        other => other,
    }
}

/// Whether `e` says the filesystem refuses folder syncs rather than failed
/// one: not supported, an invalid request (`EINVAL`), or no permission to
/// open the folder.
fn refused(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    ) || matches!(e.raw_os_error(), Some(22 | 95))
}

/// What the folder syncs of this thread did, for tests: each folder synced,
/// and a switch that makes them fail.
#[cfg(test)]
pub(crate) mod test {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static FAIL: Cell<bool> = const { Cell::new(false) };
        static REFUSE: Cell<bool> = const { Cell::new(false) };
    }

    /// Notes `dir`, and the error to return when syncs are made to fail.
    pub(super) fn seen(dir: &Path) -> Option<io::Error> {
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
        if REFUSE.get() {
            return Some(io::Error::new(
                io::ErrorKind::Unsupported,
                "folder syncs not supported (test)",
            ));
        }
        FAIL.get()
            .then(|| io::Error::other("folder sync refused (test)"))
    }

    /// Makes every folder sync on this thread fail as on a filesystem that
    /// doesn't support them, or succeed again.
    pub(crate) fn refuse(on: bool) {
        REFUSE.set(on);
    }

    /// The folders synced on this thread since the last call, in order.
    pub(crate) fn synced() -> Vec<PathBuf> {
        SYNCED.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }

    /// Makes every folder sync on this thread fail, or succeed again.
    pub(crate) fn fail(on: bool) {
        FAIL.set(on);
    }

    #[test]
    fn a_failed_sync_is_returned() {
        let dir = std::env::temp_dir();
        let _ = synced();
        fail(true);
        let failed = super::sync_dir(&dir);
        fail(false);
        assert!(failed.is_err());
        assert!(super::sync_dir(&dir).is_ok());
        assert_eq!(synced(), vec![dir.clone(), dir]);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_is_not_there_fails_its_sync() {
        let gone = std::env::temp_dir().join("wasp-durable-not-there-ever");
        assert!(super::sync_dir(&gone).is_err());
    }
}
