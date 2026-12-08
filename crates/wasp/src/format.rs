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
};

/// Every one-way change, in the order they came: a backup from before an
/// earlier one is from before the later ones too.
pub const CHANGES: [&Change; 1] = [&SEALING];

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
