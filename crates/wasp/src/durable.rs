//! Making a folder's entries durable: a file created, renamed in or
//! removed is on disk only once its folder is synced too. One helper for
//! every store, so a failed sync is never ignored by accident: it is
//! returned, and the caller fails the save, the backup or the open that
//! depended on it, or says in a comment why that one can't matter.

use std::io;
use std::path::Path;

/// Syncs `dir`'s entries to disk. On Windows there is no folder handle to
/// sync and the rename is already durable once it returns, so nothing is
/// done there. A filesystem that doesn't do folder syncs at all (it says
/// they aren't supported, or that the request is invalid) is said in the
/// log once per filesystem and counted in the status
/// (`folder_syncs_unsupported`); there the sync counts as done, since it is
/// as much as that mount can do.
///
/// # Errors
///
/// When the folder can't be opened or the sync fails (an I/O error).
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    match sync_dir_raw(dir) {
        Err(e) if unsupported(&e) => {
            mount_refuses(dir, &e);
            Ok(())
        }
        other => other,
    }
}

fn sync_dir_raw(dir: &Path) -> io::Result<()> {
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

/// As [`sync_dir`], for the start: there a folder that can't be opened for
/// its sync (no permission) is said once and passed too, so the site
/// starts as it did before folder syncs were checked. Elsewhere that stays
/// an error.
///
/// # Errors
///
/// When the sync fails for another reason (an I/O error).
pub(crate) fn sync_dir_at_start(dir: &Path) -> io::Result<()> {
    match sync_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            mount_refuses(dir, &e);
            Ok(())
        }
        other => other,
    }
}

/// Whether `e` says the filesystem doesn't do folder syncs, rather than
/// that one failed: not supported, or an invalid request (`EINVAL`,
/// `ENOTSUP`).
fn unsupported(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
    ) || matches!(e.raw_os_error(), Some(22 | 95))
}

/// The filesystems that refused a folder sync, by device (or by folder
/// where there is none), each said once.
static REFUSED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn mount_refuses(dir: &Path, e: &io::Error) {
    #[cfg(unix)]
    let key = std::fs::metadata(dir).map_or_else(
        |_| dir.display().to_string(),
        |m| format!("dev {}", std::os::unix::fs::MetadataExt::dev(&m)),
    );
    #[cfg(not(unix))]
    let key = dir.display().to_string();
    let first = REFUSED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key);
    if first {
        crate::events::warn_always(format!(
            "the filesystem of {} refuses folder syncs ({e}): files made or removed there are kept as well as it allows, and a power cut may lose one made just before it",
            dir.display()
        ));
    }
}

/// `folder_syncs_unsupported` for the status: how many filesystems refused
/// a folder sync since the start (0 on a disk that does them).
#[must_use]
pub(crate) fn unsupported_mounts() -> u64 {
    u64::try_from(
        REFUSED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
    )
    .unwrap_or(u64::MAX)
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

    #[test]
    fn a_mount_without_folder_syncs_counts_them_done_and_says_so() {
        let dir = std::env::temp_dir().join("wasp-durable-unsupported");
        refuse(true);
        let synced = super::sync_dir(&dir);
        refuse(false);
        assert!(synced.is_ok());
        assert!(super::unsupported_mounts() >= 1);
        fail(true);
        assert!(super::sync_dir(&dir).is_err(), "an I/O error stays one");
        fail(false);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_is_not_there_fails_its_sync() {
        let gone = std::env::temp_dir().join("wasp-durable-not-there-ever");
        assert!(super::sync_dir(&gone).is_err());
    }
}
