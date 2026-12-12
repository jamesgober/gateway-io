//! One-way changes to the database's files.
//!
//! Some versions of nex-db change how the database is kept on disk in a way
//! no build from before can read: content sealed at rest, store keys held
//! as keyed digests. Each such change is made the same way:
//!
//! - a marker beside the database (`<nex>.<name>`) while it is made, so a
//!   pass cut short is finished by the next one;
//! - the store files rewritten (`compact`), so no older file keeps a copy of
//!   what the change hid;
//! - every backup made before it (`nex`, `nex.<time>.old`) moved whole into
//!   `backup.path/<aside>`, never pruned, the way back, and warned about by
//!   `wasp check` and every backup while it is kept; the time of the change
//!   in `backup.path/<at_file>`, so a backup from before is named wherever
//!   it sits;
//! - the previous build marked (`previous/<mark>`) so it is never put back
//!   on the changed database: going back restores the backup from before.
//!
//! Devices bound to accounts are a change of this kind made ahead of what
//! makes it one-way, the first device bound: only by `wasp db devices`,
//! never by an upgrade or a start, and nothing binds a device before it is
//! made ([`devices_ready`]).
//!
//! Files sent in chat and pictures sealed at rest are the same kind of
//! change to the blob stores beside the database ([`Change::files`]): the
//! backups' copies of the files (`blobs`) go aside, not the database's,
//! and going back unseals the files in place, so nothing is lost.

use std::path::{Path, PathBuf};

/// One kind of one-way change.
#[derive(Debug)]
pub struct Change {
    /// What making it is called: the marker beside the database is
    /// `<nex>.<name>`.
    pub name: &'static str,
    /// What the change is made to ("the database").
    pub subject: &'static str,
    /// What it is once it is made ("sealed").
    pub done: &'static str,
    /// The folder in `backup.path` the backups from before go to.
    pub aside: &'static str,
    /// The file in `backup.path` that holds when it was made (seconds).
    pub at_file: &'static str,
    /// What the backups from before still hold that the database no longer
    /// does.
    pub holds: &'static str,
    /// Words `wasp db upgrade` says when it made the change: `wasp upgrade`
    /// reads them to mark the previous build.
    pub says: &'static str,
    /// The file in `previous/` that keeps the previous build from being put
    /// back.
    pub mark: &'static str,
    /// Made to the files sent in chat and the pictures (the blob stores),
    /// not to the database: the backups' copies of the files go aside, and
    /// going back unseals the files in place, with nothing lost.
    pub files: bool,
}

/// Content sealed at rest (nex-db 0.9.18 and later).
pub const SEALING: Change = Change {
    name: "sealing",
    subject: "the database",
    done: "sealed",
    aside: "before-sealing",
    at_file: "sealed-at",
    holds: "content from before it was sealed, unsealed",
    says: "the content stored in plaintext",
    mark: "SEALED",
    files: false,
};

/// Store keys held as keyed digests (nex-db 0.9.20 and later): route paths,
/// unique values and type names no longer readable in the files. nex-db
/// moves a store over at its first open and says so in `compact_due`.
pub const KEYING: Change = Change {
    name: "keying",
    subject: "the database",
    done: "keyed",
    aside: "before-keying",
    at_file: "keyed-at",
    holds: "record paths, unique values and type names in the clear",
    says: "the record paths, unique values and type names stored in the clear",
    mark: "KEYED",
    files: false,
};

/// Files sent in chat and pictures sealed at rest (see [`crate::blob`]):
/// each one encrypted, under a name that says nothing of it.
pub const FILE_SEALING: Change = Change {
    name: "file-sealing",
    subject: "the files sent in chat and the pictures",
    done: "sealed",
    aside: "before-file-sealing",
    at_file: "files-sealed-at",
    holds: "files sent in chat and pictures in the clear",
    says: "the files sent in chat and the pictures kept in the clear",
    mark: "FILES_SEALED",
    files: true,
};

/// Devices bound to accounts (nex-db 0.9.25 and later, `wasp db devices`): the
/// first `bind_device` writes what no build from before can read, so the
/// change is made before it, and nothing binds a device until it is
/// ([`devices_ready`]).
pub const DEVICE_BINDING: Change = Change {
    name: "device-binding",
    subject: "the database",
    done: "readied",
    aside: "before-device-binding",
    at_file: "devices-at",
    holds: "the database as it was before devices could be bound",
    says: "the database ready for sessions bound to devices",
    mark: "DEVICES",
    files: false,
};

/// Every one-way change, in the order they came: a backup from before an
/// earlier one is from before the later ones too.
pub const CHANGES: [&Change; 4] = [&SEALING, &KEYING, &FILE_SEALING, &DEVICE_BINDING];

/// Whether a device may be bound on the database `db`: [`DEVICE_BINDING`]
/// was made to the end (its record there, no pass of it halfway).
#[must_use]
pub fn devices_ready(db: &Path) -> bool {
    record(db, &DEVICE_BINDING).exists() && !marker(db, &DEVICE_BINDING).exists()
}

impl Change {
    /// Why the files in `previous/` are not put back on their own.
    #[must_use]
    pub fn why_not_previous(&self) -> String {
        if self.name == DEVICE_BINDING.name {
            return format!(
                "the files in previous/ are from before devices could be bound, and cannot open the database once one is: `wasp rollback --restore-before-upgrade` puts them back on the backup put aside in {aside} (what was written since is lost; the database as it is now is kept)",
                aside = self.aside,
            );
        }
        if self.files {
            return format!(
                "the files in previous/ are from before {subject} were {done} and cannot read them: `wasp rollback` unseals them and puts the previous files back (nothing is lost)",
                subject = self.subject,
                done = self.done,
            );
        }
        format!(
            "the files in previous/ are from before the database was {done} and cannot open it: `wasp rollback --restore-before-upgrade` puts them back on the backup put aside in {aside} (what was written since is lost; the {done} database is kept)",
            done = self.done,
            aside = self.aside,
        )
    }
}

/// The change named by `aside`, the folder its backups from before go to.
#[must_use]
pub fn by_aside(aside: &str) -> Option<&'static Change> {
    CHANGES.into_iter().find(|c| c.aside == aside)
}

/// `<db>.<what>`, beside the database folder `db`.
fn beside(db: &Path, what: &str) -> PathBuf {
    let mut name = db.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(what);
    db.with_file_name(name)
}

/// The marker beside the database `db` (`<db>.<name>`) while `change` is
/// being made.
#[must_use]
pub fn marker(db: &Path, change: &Change) -> PathBuf {
    beside(db, change.name)
}

/// The record beside the database `db` (`<db>.<name>.done`) that `change`
/// was made. Builds on nex-db 0.9.21 and 0.9.22 go by it, since nex-db did
/// not say then. Later builds ask nex-db, read the record only at the first
/// start that asks (nex-db cannot know yet), and keep writing it so an
/// older build put back finds it.
#[must_use]
pub fn record(db: &Path, change: &Change) -> PathBuf {
    beside(db, &format!("{}.done", change.name))
}

/// Records that `change` was made on the database `db`.
///
/// # Errors
///
/// When the record cannot be written.
pub fn write_record(db: &Path, change: &Change) -> Result<(), String> {
    let path = record(db, change);
    if path.exists() {
        return Ok(());
    }
    std::fs::File::create(&path)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Forgets the records and markers of `from` and every change after it,
/// once the database `db` was put back to a backup from before `from`: a
/// previous build that keeps such records makes them again.
pub fn forget_from(db: &Path, from: &Change) {
    for change in CHANGES.into_iter().skip_while(|c| c.name != from.name) {
        let _ = std::fs::remove_file(record(db, change));
        let _ = std::fs::remove_file(marker(db, change));
    }
}

/// Where this process's database and backups are, for [`readout`].
static PATHS: std::sync::OnceLock<(PathBuf, Option<PathBuf>)> = std::sync::OnceLock::new();

/// Tells [`readout`] where the database and its backups are (once, at
/// boot).
pub fn know_paths(db: &Path, backups: Option<&Path>) {
    let _ = PATHS.set((db.to_path_buf(), backups.map(Path::to_path_buf)));
}

/// Each one-way change and where this install stands with it, in words:
/// made (and when, from the time in `backup.path`), being made, or not
/// made. For the admin status page and the admin socket; empty when the
/// process has no database.
#[must_use]
pub fn readout() -> Vec<(&'static str, String)> {
    let Some((db, backups)) = PATHS.get() else {
        return Vec::new();
    };
    CHANGES
        .iter()
        .map(|c| (c.name, state(db, backups.as_deref(), c)))
        .collect()
}

fn state(db: &Path, backups: Option<&Path>, c: &Change) -> String {
    if marker(db, c).exists() {
        return "being made".to_owned();
    }
    let at = backups
        .and_then(|b| std::fs::read_to_string(b.join(c.at_file)).ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    match at {
        Some(secs) => format!(
            "{} {}",
            c.done,
            crate::site_account::when(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs)
            )
        ),
        None if record(db, c).exists() => c.done.to_owned(),
        None if backups.is_some() => "not made".to_owned(),
        None => "not known (no backup.path)".to_owned(),
    }
}

/// What this build is: wasp's version and commit, and nex-db's version.
#[must_use]
pub fn build() -> String {
    format!(
        "wasp {} ({}), nex-db {}",
        env!("CARGO_PKG_VERSION"),
        crate::COMMIT,
        nex_db::VERSION
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `wasp upgrade` marks previous/ for each change whose words what the
    /// upgrade said holds: no change's words may hold another's, and each
    /// change has its own marker, folder, time file and mark.
    #[test]
    fn each_change_is_told_apart() {
        for a in CHANGES {
            for b in CHANGES {
                if a.name == b.name {
                    continue;
                }
                assert!(!a.says.contains(b.says), "{} says {}", a.name, b.says);
                assert_ne!(a.aside, b.aside);
                assert_ne!(a.at_file, b.at_file);
                assert_ne!(a.mark, b.mark);
            }
        }
        assert_eq!(
            by_aside("before-device-binding").map(|c| c.name),
            Some("device-binding")
        );
        assert!(
            DEVICE_BINDING
                .why_not_previous()
                .contains("--restore-before-upgrade")
        );
    }

    #[test]
    fn devices_are_ready_once_the_change_was_made_to_the_end() {
        let dir = std::env::temp_dir().join(format!("wasp-format-devices-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("nex");
        assert!(!devices_ready(&db));
        std::fs::write(marker(&db, &DEVICE_BINDING), "").expect("marker");
        write_record(&db, &DEVICE_BINDING).expect("record");
        assert!(!devices_ready(&db), "a pass stopped halfway");
        std::fs::remove_file(marker(&db, &DEVICE_BINDING)).expect("marker");
        assert!(devices_ready(&db));
        // A restore from before an earlier change forgets it.
        forget_from(&db, &KEYING);
        assert!(!devices_ready(&db));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_readout_says_whether_and_when_each_change_was_made() {
        let dir = std::env::temp_dir().join(format!("wasp-format-readout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let backups = dir.join("backups");
        std::fs::create_dir_all(&backups).expect("dir");
        let db = dir.join("nex");
        assert_eq!(state(&db, Some(&backups), &KEYING), "not made");
        assert_eq!(state(&db, None, &KEYING), "not known (no backup.path)");
        write_record(&db, &KEYING).expect("record");
        assert_eq!(state(&db, None, &KEYING), "keyed");
        // 2026-12-11 17:00:16 UTC, as `wasp db devices` writes it.
        std::fs::write(backups.join(DEVICE_BINDING.at_file), "1797008416").expect("at");
        let said = state(&db, Some(&backups), &DEVICE_BINDING);
        assert!(said.starts_with("readied 2026-12-11"), "{said}");
        std::fs::write(marker(&db, &SEALING), "").expect("marker");
        assert_eq!(state(&db, Some(&backups), &SEALING), "being made");
        assert!(build().starts_with("wasp "), "{}", build());
        assert!(build().contains("nex-db "), "{}", build());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
