//! One-way changes to the database's files.
//!
//! Some versions of nex-db change how the database is kept on disk in a way
//! no build from before can read: content sealed at rest, store keys held
//! as keyed digests. Each such change is made the same way:
//!
//! - a marker beside the database (`<nex>.<name>`) while it is made, so a
//!   pass cut short is finished by the next one;
//! - where nex-db does not say whether it was made, a record beside the
//!   database (`<nex>.<name>.done`) once it is, written by wasp;
//! - the store files rewritten (`compact`), so no older file keeps a copy of
//!   what the change hid;
//! - every backup made before it (`nex`, `nex.<time>.old`) moved whole into
//!   `backup.path/<aside>`, never pruned, the way back, and warned about by
//!   `wasp check` and every backup while it is kept; the time of the change
//!   in `backup.path/<at_file>`, so a backup from before is named wherever
//!   it sits;
//! - the previous build marked (`previous/<mark>`) so it is never put back
//!   on the changed database: going back restores the backup from before.

use std::path::{Path, PathBuf};

/// One kind of one-way change.
#[derive(Debug)]
pub struct Change {
    /// What making it is called: the marker beside the database is
    /// `<nex>.<name>`.
    pub name: &'static str,
    /// What the database is once it is made ("sealed").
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
    /// nex-db makes it at the open and does not say whether it did: wasp
    /// keeps its own record (`<nex>.<name>.done`) that the rest was done.
    pub recorded: bool,
}

/// Content sealed at rest (nex-db 0.9.18 and later).
pub const SEALING: Change = Change {
    name: "sealing",
    done: "sealed",
    aside: "before-sealing",
    at_file: "sealed-at",
    holds: "content from before it was sealed, unsealed",
    says: "the content stored in plaintext",
    mark: "SEALED",
    recorded: false,
};

/// Store keys held as keyed digests (nex-db 0.9.20 and later): route paths,
/// unique values and type names no longer readable in the files. nex-db
/// moves a store over at its first open and says nothing, so wasp records
/// that the store files were rewritten after it.
pub const KEYING: Change = Change {
    name: "keying",
    done: "keyed",
    aside: "before-keying",
    at_file: "keyed-at",
    holds: "record paths, unique values and type names in the clear",
    says: "the record paths, unique values and type names stored in the clear",
    mark: "KEYED",
    recorded: true,
};

/// Every one-way change, in the order they came: a backup from before an
/// earlier one is from before the later ones too.
pub const CHANGES: [&Change; 2] = [&SEALING, &KEYING];

impl Change {
    /// Why the files in `previous/` are not put back on their own.
    #[must_use]
    pub fn why_not_previous(&self) -> String {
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
/// was made, for a change nex-db says nothing about.
#[must_use]
pub fn record(db: &Path, change: &Change) -> PathBuf {
    beside(db, &format!("{}.done", change.name))
}

/// Whether `change` still has to be made on the database `db`: `None` when
/// nex-db says (the caller asks it), else whether wasp has no record of it.
#[must_use]
pub fn unrecorded(db: &Path, change: &Change) -> Option<bool> {
    change.recorded.then(|| !record(db, change).exists())
}

/// Records that `change` was made on the database `db`.
///
/// # Errors
///
/// When the record cannot be written.
pub fn write_record(db: &Path, change: &Change) -> Result<(), String> {
    if !change.recorded {
        return Ok(());
    }
    let path = record(db, change);
    std::fs::File::create(&path)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Forgets the records of `from` and every change after it, once the
/// database `db` was put back to a backup from before `from`: the next
/// start makes them again.
pub fn forget_from(db: &Path, from: &Change) {
    for change in CHANGES.into_iter().skip_while(|c| c.name != from.name) {
        let _ = std::fs::remove_file(record(db, change));
        let _ = std::fs::remove_file(marker(db, change));
    }
}
