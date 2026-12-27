//! Backups of a running site (G-89): nex-db's own online backup of the
//! database, so a backup restores into a site that serves the same
//! accounts, sessions, keys, content and messages.
//!
//! ```text
//!  <backup.path>/
//!  ├─ nex/        nex-db's backup: a base, then the log since, appended
//!  ├─ audit/      the audit files: each set aside once, audit.log each time
//!  ├─ blobs/      each realm's files, by realm: only new ones are copied,
//!  │              and one the site no longer has goes a week later
//!  ├─ blobs-gone/  per store, the files gone from the site and when first
//!  │              found gone, and the stores held until a person confirms
//!  └─ originals-verified/  per realm, the originals whose copy here was
//!                 checked against its SHA-256
//! ```
//!
//! Originals (photos and videos kept byte for byte, `crate::originals`)
//! are copied with the realm's other files, and each new one is then read
//! back from the backup and checked against the SHA-256 its record holds.
//! One missing or not right fails the backup (`backup failed` in the log),
//! so it is never found out at a restore.
//!
//! Files sent in chat and pictures are copied as they are kept: sealed,
//! so the backup holds none in the clear and opens them only with the
//! master secret, like the database.
//!
//! A backup holds no key: the database opens only with the master secret,
//! which stays out of it. A restore takes the secret from the file `wasp
//! secret export` wrote (`wasp restore --secret <file>`), so keep that file
//! offline and apart from the backups.
//!
//! A backup is made when the site starts, every `backup.every` while it
//! runs, and once more when it stops cleanly. nex-db writes its base while
//! writes wait (reads go on) and later backups append only what was
//! committed since. A plain copy of the database folder while the site
//! runs is not a backup: use these, or copy the folder while it is
//! stopped. `wasp restore` makes a data folder from one.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use wasp_core::suite::config::Config;
use wasp_core::suite::lifecycle::{Deadline, Failure, Link, Subsystem};
use wasp_core::suite::log;

use crate::format::{CHANGES, Change};
use crate::nex::NexDb;

/// The backups' settings (`[backup]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSettings {
    /// Where backups go (`backup.path`): a folder of their own.
    pub path: PathBuf,
    /// How often a running site backs up (`backup.every`, 1 h).
    pub every: Duration,
    /// How long after the site starts old set-aside backups may be deleted
    /// (`backup.prune_after_start`, 2 h): deleting a large folder makes
    /// the disk slow for everything else for a moment, so never while a
    /// fresh start is being watched.
    pub prune_after_start: Duration,
}

/// The keys of `[backup]`.
pub const KEYS: &[&str] = &["every", "path", "prune_after_start"];

impl BackupSettings {
    /// Reads `[backup]`: `None` when `backup.path` is not set (no backups).
    ///
    /// # Errors
    ///
    /// When `backup.every` is under a minute or over a week.
    pub fn from_config(config: &Config) -> Result<Option<BackupSettings>, String> {
        let e = |e: wasp_core::suite::Error| e.to_string();
        let Some(path) = config.get::<PathBuf>("backup.path").map_err(e)? else {
            return Ok(None);
        };
        let every: Duration = config
            .get_or("backup.every", Duration::from_secs(3600))
            .map_err(e)?;
        if every < Duration::from_secs(60) || every > Duration::from_secs(7 * 24 * 3600) {
            return Err("backup.every must be 1m to 7d".to_owned());
        }
        let prune_after_start: Duration = config
            .get_or("backup.prune_after_start", Duration::from_secs(2 * 3600))
            .map_err(e)?;
        if prune_after_start > Duration::from_secs(24 * 3600) {
            return Err("backup.prune_after_start must be 0s to 24h".to_owned());
        }
        Ok(Some(BackupSettings {
            path,
            every,
            prune_after_start,
        }))
    }
}

/// What one backup did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// Whether it appended to the backup there (else it wrote a base).
    pub incremental: bool,
    /// Backups put aside from before the database's key moved to the master
    /// secret: each still holds the old key file, and so opens with no
    /// secret. Destroy them once a new backup is in.
    pub keyed_set_aside: Vec<PathBuf>,
    /// The backup that could not be added to and was put aside, when one
    /// was.
    pub set_aside: Option<PathBuf>,
    /// How long commits waited for the backup, in milliseconds (reads never
    /// wait): while it fixed its starting point and while it added the last
    /// log records. The stores are copied while writes go on.
    pub held_ms: u64,
    /// The position of the last commit the backup holds.
    pub position: u64,
    /// How long the whole backup took, in milliseconds, a set-aside and a
    /// new base included.
    pub took_ms: u64,
    /// Bytes of old set-aside backups deleted after it, and how long that
    /// took in milliseconds (0 when none were).
    pub pruned_bytes: u64,
    /// See `pruned_bytes`.
    pub pruned_ms: u64,
}

/// In a backup folder while a backup is being made, removed once the
/// database, its files and the originals' check are all in: a backup cut
/// short leaves it, and a restore then goes back to the last one that
/// finished ([`GOOD`]).
pub const RUNNING: &str = "BACKUP-RUNNING";

/// In the database's backup (`nex`): the position of the last commit of
/// the last backup that finished, with every file its records name. Kept
/// inside it, so it moves with the backup when that is put aside, and a
/// new base (made only in an empty folder) never finds one from before.
pub const GOOD: &str = "nex.good";

/// Where the marks of the backup folder `to` are: in its database's backup.
fn marks(to: &Path) -> PathBuf {
    to.join("nex")
}

/// In a database backup put aside while the pass into it was cut short
/// before it was marked: it isn't known whether all its files were copied,
/// and a restore of it says so.
pub const UNSURE: &str = "nex.unsure";

/// Marks the database backup `nex` of the folder `to` as [`UNSURE`] before
/// it is put aside, when the folder holds a backup cut short and `nex` has
/// no marks of its own.
fn mark_unsure(to: &Path, nex: &Path) -> Result<(), String> {
    if to.join(RUNNING).exists() && !nex.join(GOOD).exists() && !nex.join(ENDED).exists() {
        write_synced(&nex.join(UNSURE), &format!("{}\n", now_secs()))?;
    }
    Ok(())
}

/// The temporary restore that reads the last commit of a backup an older
/// release made, beside it.
const READING: &str = "nex.reading";
/// How many times reading the backup made before this release failed for
/// a reason other than damage: at [`READ_TRIES_MOST`] it is put aside as
/// one that doesn't restore, so the passes after it aren't stuck on it.
const READ_TRIES: &str = "nex.read-tries";
const READ_TRIES_MOST: u32 = 2;

/// Marks `to` as holding a backup being made, on disk before it starts.
/// The first time, in a folder a release before marks made, the last
/// commit its backup holds is noted as finished first: that release
/// copied every file before it ended, and without it a first pass cut
/// short would leave nothing to restore. When that backup can't be
/// restored, it is put aside as `nex.<time>.unreadable`, and the folder
/// it went to is returned: the pass begins a new base. When it can't be
/// read for some other reason (a full disk, say), it stays where it is,
/// this pass fails and says why, and the next one reads it again.
fn mark_running(to: &Path, db: &NexDb) -> Result<Option<PathBuf>, String> {
    std::fs::create_dir_all(to).map_err(|e| format!("backup.path {}: {e}", to.display()))?;
    // Left by a stop while reading, or while removing it after: removed,
    // and counted as a try that failed, so a large backup can't hold every
    // start, and one that was never read is never built on.
    let reading = to.join(READING);
    let stopped = reading.exists();
    if stopped {
        let _ = std::fs::remove_dir_all(&reading);
        sync_parent(to);
    }
    let unreadable = if to.join(RUNNING).exists() {
        None
    } else {
        note_unmarked(to, db, stopped)?
    };
    write_synced(&to.join(RUNNING), &format!("{}\n", now_secs()))?;
    Ok(unreadable)
}

/// Whether the backup in `to` was made by a release before marks, and its
/// last commit is still to be noted.
fn needs_note(to: &Path) -> bool {
    let nex = marks(to);
    nex.join("BACKUP").exists()
        && !nex.join(GOOD).exists()
        && !nex.join(ENDED).exists()
        && !to.join(RUNNING).exists()
}

/// The second line of a [`GOOD`] noted for a backup an older release made:
/// that release may have stopped after the database's backup and before
/// its files, so the backup isn't known to be whole, and a restore of it
/// says so. A pass that finishes writes a [`GOOD`] without it.
const NOTED: &str = "not known to be whole";

/// Notes the last commit of an unmarked backup in `to` as finished, but not
/// known to be whole ([`NOTED`]), when it can be read: restored into a
/// folder beside it, read, and removed. Not tried without room for that
/// copy. A backup nex-db finds damaged, or one that failed to read
/// [`READ_TRIES_MOST`] times for another reason (a file missing from it,
/// say, or a stop while it was read: `stopped`), is put aside untouched as
/// `nex.<time>.unreadable`, returned: the pass begins a new base beside it
/// and calls for a person. A backup that wasn't read is never built on: a
/// pass that finished on it would mark as whole a backup that may not
/// restore.
///
/// # Errors
///
/// When it couldn't be read for another reason the first time, there is no
/// room beside it for the copy (or for a new base, to put it aside), its
/// last commit couldn't be noted, or it couldn't be put aside: it stays
/// where it is, to be read again, and the pass fails. When the free space
/// can't be read, it is read anyway.
fn note_unmarked(to: &Path, db: &NexDb, stopped: bool) -> Result<Option<PathBuf>, String> {
    if !needs_note(to) {
        return Ok(None);
    }
    let nex = marks(to);
    let tries = to.join(READ_TRIES);
    let failed = || {
        std::fs::read_to_string(&tries)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0)
    };
    if stopped {
        write_synced(&tries, &format!("{}\n", failed().saturating_add(1)))?;
    }
    // Room for the copy, which is also room for a new base if it is put
    // aside: without it, nothing is moved and the pass fails. When the free
    // space can't be read, it is read anyway: a read that fails is counted
    // and moves nothing.
    let size = folder_bytes(&nex);
    let no_room = || free_space(to).is_some_and(|room| room < size.saturating_add(size / 10));
    let too_full = || {
        format!(
            "the backup made before this release could not be read: there is no room beside it for a copy of it ({size} bytes and a tenth more); it is left as it is, and no backup is made on it until it is read"
        )
    };
    if no_room() {
        return Err(too_full());
    }
    if failed() >= READ_TRIES_MOST {
        crate::events::warn_always(format!(
            "a read of the backup made before this release did not end {} times (stopped part way, or failed): it is put aside as it is and a new base begun",
            failed()
        ));
        return put_aside_unread(to, &nex, &tries, "it was never read to its end").map(Some);
    }
    let scratch = Scratch(to.join(READING));
    match first_read(db, &nex, &scratch.0) {
        // Says nothing about the backup: never counted, never put aside.
        Err((e, ReadFailed::Key)) => Err(format!(
            "the backup made before this release could not be read: its copy did not open with the database's key, which says nothing about the backup itself; it is left as it is, to be read again next time: {e}"
        )),
        Ok(position) => {
            // Without it, a pass cut short would leave nothing to restore:
            // the pass fails before it marks itself, and the next one reads
            // again.
            note_good(&nex, position)?;
            let _ = std::fs::remove_file(&tries);
            Ok(None)
        }
        Err((e, ReadFailed::Other)) if failed().saturating_add(1) < READ_TRIES_MOST => {
            let _ = write_synced(&tries, &format!("{}\n", failed().saturating_add(1)));
            Err(format!(
                "the backup made before this release could not be read, so it was left as it is, to be read again next time: {e}"
            ))
        }
        Err((e, failed_as)) => {
            drop(scratch);
            if failed_as != ReadFailed::Damage {
                // Counted, so a pass with room puts it aside unread.
                let _ = write_synced(&tries, &format!("{}\n", failed().saturating_add(1)));
                if no_room() {
                    return Err(too_full());
                }
                crate::events::warn_always(format!(
                    "the backup made before this release failed to read {READ_TRIES_MOST} times ({e}): it is put aside as it is and a new base begun"
                ));
            }
            put_aside_unread(to, &nex, &tries, &format!("it does not restore ({e})")).map(Some)
        }
    }
}

/// The free space beside the backup folder `to`, in bytes, when it can be
/// read.
fn free_space(to: &Path) -> Option<u64> {
    #[cfg(test)]
    if let Some(room) = ROOM.with(std::cell::Cell::get) {
        return room;
    }
    sys_lib::disk::space(to).ok().map(|s| s.available.raw())
}

/// Notes `position` as the last commit of the backup `nex` an older release
/// made, finished but not known to be whole ([`NOTED`]).
fn note_good(nex: &Path, position: u64) -> Result<(), String> {
    #[cfg(test)]
    if GOOD_FAILS.with(std::cell::Cell::get) {
        return Err(format!(
            "{}: no space left on the device",
            nex.join(GOOD).display()
        ));
    }
    write_synced(&nex.join(GOOD), &format!("{position}\n{NOTED}\n"))
}

#[cfg(test)]
thread_local! {
    /// The free space [`free_space`] gives on this thread: `Some(None)` as
    /// when it can't be read.
    static ROOM: std::cell::Cell<Option<Option<u64>>> = const { std::cell::Cell::new(None) };
    /// Makes [`note_good`] fail on this thread.
    static GOOD_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes the open in [`first_read`] fail on this thread.
    static OPEN_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Puts the backup `nex` in `to` aside as it is, as `nex.<time>.unreadable`,
/// and forgets its tries; `why` says why, for an error.
fn put_aside_unread(to: &Path, nex: &Path, tries: &Path, why: &str) -> Result<PathBuf, String> {
    let old = to.join(format!("nex.{}.unreadable", now_secs()));
    std::fs::rename(nex, &old).map_err(|e| {
        format!("the backup made before this release could not be put aside ({why}): {e}")
    })?;
    let _ = std::fs::remove_file(tries);
    sync_parent(to);
    Ok(old)
}

/// How a first read failed ([`first_read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadFailed {
    /// nex-db found the backup damaged, restoring it or opening the copy.
    Damage,
    /// The copy refused the database's key: nothing is known about the
    /// backup.
    Key,
    /// Anything else: a full disk, a copy that doesn't read to its end.
    Other,
}

/// Restores the backup `nex` into `into` and opens it with `db`'s key, to
/// read its last commit, or says how it failed: a copy nex-db finds damaged
/// is [`ReadFailed::Damage`], one that refuses the key [`ReadFailed::Key`],
/// and anything else [`ReadFailed::Other`], read again before it is put
/// aside.
fn first_read(
    db: &NexDb,
    nex: &Path,
    into: &Path,
) -> Result<u64, (crate::content::StoreError, ReadFailed)> {
    let failed = |damaged: bool| {
        if damaged {
            ReadFailed::Damage
        } else {
            ReadFailed::Other
        }
    };
    #[cfg(test)]
    if let Some(damaged) = FIRST_READ_FAILS.with(std::cell::Cell::get) {
        return Err((
            crate::content::StoreError::new(
                crate::content::StoreErrorKind::Unavailable,
                "nex-db: no space left on the device",
            ),
            failed(damaged),
        ));
    }
    let position =
        crate::nex::restore_or_damage(nex, into, None).map_err(|(e, d)| (e, failed(d)))?;
    #[cfg(test)]
    if OPEN_FAILS.with(std::cell::Cell::get) {
        return Err((
            crate::content::StoreError::new(
                crate::content::StoreErrorKind::Other,
                "the restored copy did not open: NEX-1007: records missing (made for a test)",
            ),
            ReadFailed::Other,
        ));
    }
    let copy = db.open_own_copy(into).map_err(|e| {
        let damage = e.is_damage();
        let why = if NexDb::key_refused(&e) {
            ReadFailed::Key
        } else {
            failed(damage)
        };
        (
            crate::content::StoreError::new(
                e.kind(),
                format!("the restored copy did not open: {e}"),
            )
            .with_damage(damage),
            why,
        )
    })?;
    read_restored(&copy).map_err(|e| {
        (
            crate::content::StoreError::other(format!("the restored copy did not read: {e}")),
            ReadFailed::Other,
        )
    })?;
    drop(copy);
    Ok(position)
}

#[cfg(test)]
thread_local! {
    /// Set by a test: on this thread, [`read_restored`] fails at the first
    /// realm, as for a copy that opens but one of whose realms doesn't read.
    static REALM_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What reading a restored database found ([`read_restored`]).
struct ReadBack {
    /// Its realms, each with a line saying what its accounts are.
    realms: Vec<(String, String)>,
    /// How many content spaces were read.
    spaces: usize,
}

/// Reads every realm's accounts and every content space of the restored
/// database `db`: what `--verify` checks before the originals, and all the
/// first read of a backup from before marks checks (its files may not all
/// be there; [`NOTED`] says so).
fn read_restored(db: &NexDb) -> Result<ReadBack, String> {
    let (realms, spaces) = db.collections();
    let mut read = Vec::new();
    for realm in realms {
        #[cfg(test)]
        if REALM_FAILS.with(std::cell::Cell::get) {
            return Err(format!("realm {realm}: a read made to fail for a test"));
        }
        let auth = crate::nex::NexAuth::new(db.clone())
            .in_realm(&realm)
            .map_err(|e| format!("realm {realm}: {e}"))?;
        let accounts = auth
            .account_rows()
            .map_err(|e| format!("realm {realm}: {e}"))?;
        let damaged = auth.damaged_accounts().len();
        let line = if damaged == 0 {
            format!("{realm} {} account(s)", accounts.len())
        } else {
            format!(
                "{realm} {} account(s), and {damaged} that can't be read (a damaged slot in the data key file)",
                accounts.len()
            )
        };
        read.push((realm, line));
    }
    for space in &spaces {
        db.check_space(space)
            .map_err(|e| format!("space {space}: {e}"))?;
    }
    Ok(ReadBack {
        realms: read,
        spaces: spaces.len(),
    })
}

/// Restores the database backup `from` (of the backup in `backup`) into
/// `into`, to `point`'s commit, with the point the result is then checked
/// against ([`reached`]). A copy set aside to its finished mark whose log
/// ends before that mark (nex-db refuses the mark as a point, with no
/// damage found) is restored to its end instead, and checked as a backup
/// short of its mark: refused with the commit it reaches, unless `--up-to`
/// names exactly that commit. Never past the mark, and never to a commit
/// before the one it reaches.
fn restore_to(
    from: &Path,
    into: &Path,
    point: &RestorePoint,
    backup: &Path,
    kind: Kind,
    trusted: bool,
) -> Result<(u64, RestorePoint), String> {
    let short_of = |mark: u64| RestorePoint {
        upto: None,
        at_least: Some(mark),
        ..point.clone()
    };
    // A backup folder nex-db finds damaged (since 0.9.57 also one whose
    // files are not the ones its record names, a missing one among them)
    // names the copies set aside beside it.
    let failed = |e: crate::content::StoreError, damaged: bool| {
        let why = if damaged && kind == Kind::Folder {
            format!(
                "the backup in {} is damaged: {e}. {}. If none will do, see {VOUCH_STEPS}",
                backup.display(),
                aside_advice(backup)
            )
        } else {
            with_steps(backup, kind, e.to_string())
        };
        if !trusted && crate::nex::NexDb::backup_from_before(&e) {
            format!("{why}. {BEFORE_UPGRADE_STEPS}")
        } else {
            why
        }
    };
    // To its end, when that is short of `mark`: else the first refusal.
    let to_end = |mark: u64, e: crate::content::StoreError| {
        let _ = std::fs::remove_dir_all(into);
        match crate::nex::restore_or_damage_as(from, into, None, trusted) {
            Ok(at) if at < mark => Ok((at, short_of(mark))),
            _ => {
                let _ = std::fs::remove_dir_all(into);
                Err(failed(e, false))
            }
        }
    };
    let mark = point.upto;
    match (
        crate::nex::restore_or_damage_as(from, into, mark, trusted),
        mark,
    ) {
        (Ok(at), _) => Ok((at, point.clone())),
        (Err((e, false)), Some(mark)) => to_end(mark, e),
        (Err((e, damaged)), _) => Err(failed(e, damaged)),
    }
}

/// What a refusal of a backup nex-db no longer vouches for adds.
const BEFORE_UPGRADE_STEPS: &str = "This backup was started before an upgrade of the database. The first backup after the upgrade checks it, marks it and puts it aside as nex.<time>.before-upgrade in the backup folder: restore that copy, with --secret <the file `wasp secret export` wrote>. For any other case, see deploy/BACKUP.md, \"Restoring a copy wasp can't vouch for\"";

/// Where BACKUP.md says what to do with a backup neither nex-db nor wasp
/// can vouch for, and what the operator takes on with it. The ordinary
/// refusals point there; none offers the way past it.
const VOUCH_STEPS: &str = "deploy/BACKUP.md, \"Restoring a copy wasp can't vouch for\"";

/// `why` a restore of the backup in `backup` failed, with the steps that
/// get its finished backups back when it is a copy put aside as unreadable.
fn with_steps(backup: &Path, kind: Kind, why: String) -> String {
    if kind == Kind::Unreadable {
        format!("{why}. {}", aside_advice(backup))
    } else {
        why
    }
}

/// The refusal for a backup in `backup` whose database restores but that
/// nex-db finds damaged when it opens (`e`), with the copy set aside beside
/// it to restore instead.
fn opens_damaged(backup: &Path, e: &crate::content::StoreError) -> String {
    format!(
        "the backup in {} is damaged: its database restores, but it doesn't open ({e}). {}",
        backup.display(),
        aside_advice(backup)
    )
}

#[cfg(test)]
thread_local! {
    /// Makes [`first_read`] fail on this thread: `Some(true)` as for a
    /// damaged backup, `Some(false)` as for a full disk.
    static FIRST_READ_FAILS: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// The bytes of the files under `dir`.
fn folder_bytes(dir: &Path) -> u64 {
    let mut bytes = 0u64;
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                dirs.push(entry.path());
            } else {
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    bytes
}

/// In the database's backup (`nex`) when the last backup ran through every
/// step but some files could not be copied or checked: the position of its
/// last commit on the first line, then each missing file as
/// `<store>/<name>`, or `<store>/*` when none of a store's files could be
/// listed. A restore then goes to that commit and names them. Removed by
/// the next backup that finishes whole.
pub const ENDED: &str = "nex.ended";

/// Notes that the backup at `position` in `to` finished, then unmarks it.
fn mark_finished(to: &Path, position: u64) -> Result<(), String> {
    let at = marks(to);
    write_synced(&at.join(GOOD), &format!("{position}\n"))?;
    let ended = at.join(ENDED);
    if ended.exists() {
        std::fs::remove_file(&ended).map_err(|e| format!("{}: {e}", ended.display()))?;
        sync_dir(&at);
    }
    let running = to.join(RUNNING);
    std::fs::remove_file(&running).map_err(|e| format!("{}: {e}", running.display()))?;
    sync_dir(to);
    Ok(())
}

/// Notes that the backup at `position` in `to` ran through every step with
/// the files in `missing` not copied or not right, then unmarks it: a
/// restore goes to its last commit and names them.
fn mark_ended(to: &Path, position: u64, missing: &[String]) -> Result<(), String> {
    let mut text = format!("{position}\n");
    for name in missing {
        text.push_str(name);
        text.push('\n');
    }
    write_synced(&marks(to).join(ENDED), &text)?;
    let running = to.join(RUNNING);
    std::fs::remove_file(&running).map_err(|e| format!("{}: {e}", running.display()))?;
    sync_dir(to);
    Ok(())
}

/// Writes `text` to `path` through a name beside it, synced, and the folder
/// after the rename.
fn write_synced(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let e = |e: std::io::Error| format!("{}: {e}", path.display());
    let tmp = path.with_extension("writing");
    let mut f = std::fs::File::create(&tmp).map_err(e)?;
    f.write_all(text.as_bytes()).map_err(e)?;
    f.sync_all().map_err(e)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(e)?;
    if let Some(dir) = path.parent() {
        sync_dir(dir);
    }
    Ok(())
}

/// Syncs a folder's entries to disk, where the system can (not Windows).
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Where a restore from a backup goes up to, and why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestorePoint {
    /// The position of the commit restored to; `None` for the last commit
    /// the backup holds.
    pub upto: Option<u64>,
    /// The newest backup was cut short, so this is an earlier one.
    pub cut_short: bool,
    /// The files the backup at this point lacks, as `<store>/<name>`.
    pub missing: Vec<String>,
    /// When the backup at this point was made (unix seconds), when known.
    pub made_at: Option<u64>,
    /// It isn't known whether all its files were copied: the pass that
    /// made it was cut short before it was marked ([`UNSURE`]), or an older
    /// release made it, which this one noted as finished.
    pub unsure: bool,
    /// The commit the last pass that ran to its end reached, from its mark,
    /// when a restore goes to the last commit: it must get at least that
    /// far, or the backup is damaged.
    pub at_least: Option<u64>,
    /// No mark says which commit the last pass reached (a backup an older
    /// release made), so the commit a restore gets to can't be checked.
    pub unmarked: bool,
}

/// How many missing files a message names before it points at the list.
const MISSING_SHOWN: usize = 20;

impl RestorePoint {
    /// How old the backup at this point is, in seconds, when known.
    #[must_use]
    pub fn age_s(&self) -> Option<u64> {
        self.made_at.map(|at| now_secs().saturating_sub(at))
    }

    /// What it is, in words, with its age.
    #[must_use]
    pub fn describe(&self) -> String {
        let commit = match self.upto {
            Some(p) => format!("commit {p}"),
            None => "the last commit".to_owned(),
        };
        let age = self
            .age_s()
            .map_or_else(String::new, |s| format!(", made {} ago", say_age(s)));
        let mut said = if self.cut_short {
            format!(
                "the newest backup was cut short: a restore goes to {commit}, the last backup that ran to its end{age}"
            )
        } else {
            format!("a restore goes to {commit}{age}")
        };
        let files = self.missing_files();
        if !files.is_empty() {
            let shown: Vec<&str> = files.iter().take(MISSING_SHOWN).copied().collect();
            let more = files.len().saturating_sub(MISSING_SHOWN);
            said.push_str(&format!(
                ", without {} file(s) that backup could not copy ({}{})",
                files.len(),
                shown.join(", "),
                if more > 0 {
                    format!(" and {more} more, all listed in {ENDED}")
                } else {
                    String::new()
                }
            ));
        }
        let stores = self.missing_stores();
        if !stores.is_empty() {
            said.push_str(&format!(
                ", without any file of the store(s) that backup could not list or check: {}",
                stores.join(", ")
            ));
        }
        if self.unsure {
            said.push_str(
                ", though it is not known to be whole: it isn't known whether all its files were copied",
            );
        }
        if self.unmarked && self.upto.is_none() {
            said.push_str(
                "; no mark in it says which commit its last backup reached, so it isn't known whether the restore got that far",
            );
        }
        said
    }

    /// The single files the backup at this point lacks.
    #[must_use]
    pub fn missing_files(&self) -> Vec<&str> {
        self.missing
            .iter()
            .filter(|m| !m.ends_with("/*"))
            .map(String::as_str)
            .collect()
    }

    /// The stores none of whose files the backup at this point vouches for
    /// (named `<store>/*` in [`ENDED`]).
    #[must_use]
    pub fn missing_stores(&self) -> Vec<&str> {
        self.missing
            .iter()
            .filter_map(|m| m.strip_suffix("/*"))
            .collect()
    }
}

/// `text` with its first letter in capitals.
fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// Seconds as a short age: `40 s`, `12 min`, `5 h`, `3 days`.
fn say_age(s: u64) -> String {
    match s {
        0..120 => format!("{s} s"),
        120..7200 => format!("{} min", s / 60),
        7200..172_800 => format!("{} h", s / 3600),
        _ => format!("{} days", s / 86_400),
    }
}

/// The position on the first line of a mark file, the lines after it, and
/// when it was written.
fn read_mark(path: &Path) -> Option<(u64, Vec<String>, Option<u64>)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let position = lines.next()?.trim().parse::<u64>().ok()?;
    let rest = lines
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    Some((position, rest, written_at(path)))
}

/// When a file was last written (unix seconds).
fn written_at(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

/// Where a restore from the backup folder `backup` goes up to: the last
/// commit, or when the newest backup was cut short, the newest earlier one
/// that ran through every step, with the files it lacks when it lacked some.
///
/// # Errors
///
/// When the newest backup was cut short and none before it ran to its end.
pub fn restore_point(backup: &Path) -> Result<RestorePoint, String> {
    let at = marks(backup);
    marks_point(
        backup,
        &at.join(GOOD),
        &at.join(ENDED),
        backup.join(RUNNING).exists(),
    )
    .map_err(|_| nothing_finished(backup))
}

/// The newest copy set aside in `backup` that holds a backup and a
/// finished point of its own ([`GOOD`] or [`ENDED`] inside it): what a
/// person may restore when the newest backup there was cut short with
/// nothing finished before it. A prune always keeps it.
fn newest_finished_aside(backup: &Path) -> Option<PathBuf> {
    let mut old = set_aside_backups(backup);
    old.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    old.into_iter()
        .map(|(_, p)| p)
        .find(|p| p.join("BACKUP").exists() && (p.join(GOOD).exists() || p.join(ENDED).exists()))
}

/// Why `backup` doesn't restore when its newest backup was cut short with
/// nothing finished before it, and the copy set aside beside it to restore
/// instead, by name, when there is one. Never taken by itself: the older
/// copy brings back what was removed or taken away since.
fn nothing_finished(backup: &Path) -> String {
    let cut = format!(
        "the newest backup in {} was cut short before its files were all copied, and no backup before it there ran to its end",
        backup.display()
    );
    format!("{cut}. {}", aside_advice(backup))
}

/// Checks that a restore of the backup in `backup` to its last commit,
/// which got to `reached`, got at least to the commit its mark names. A
/// backup whose log ends short of it is taken only with `up_to` naming the
/// commit it reached, and then the commits left out are returned, said.
/// `again` is the command that takes it so, offered in the refusal (a
/// check offers none).
///
/// # Errors
///
/// When it didn't get that far, without `up_to` or with another commit: the
/// backup is damaged, said with the copy set aside beside it to restore
/// instead; and when `up_to` is given for a backup that isn't short.
fn reached(
    backup: &Path,
    point: &RestorePoint,
    reached: u64,
    up_to: Option<u64>,
    again: Option<&str>,
) -> Result<Option<String>, String> {
    let short = point.at_least.filter(|want| reached < *want);
    let Some(want) = short else {
        return match up_to {
            None => Ok(None),
            Some(n) if point.unmarked => Err(format!(
                "--up-to {n}: the backup in {} restores to commit {reached}, its last; no mark in it says which commit its last finished backup reached, so --up-to has nothing to go by: run it without --up-to",
                backup.display()
            )),
            Some(n) => Err(format!(
                "--up-to {n}: the backup in {} restores to commit {reached}, as far as its last finished backup reached: run it without --up-to",
                backup.display()
            )),
        };
    };
    if up_to == Some(reached) {
        let when = point.made_at.map_or_else(
            || "a time not known".to_owned(),
            |at| {
                crate::site_account::when(
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(at),
                )
            },
        );
        return Ok(Some(format!(
            "commits {} to {want}, the last ones the backup made at {when} holds, are not in this restore: accounts removed in them are back, and so is access taken away in them (bans, password changes, signed-out sessions), while what was made or changed in them is gone; remove, change or make them again",
            reached + 1
        )));
    }
    let wrong = match up_to {
        Some(n) => format!(" --up-to {n} is not that commit."),
        None => String::new(),
    };
    let through = match again {
        Some(cmd) => format!(
            " If no whole copy is left, this one restores up to commit {reached}, without the commits after it: {cmd}"
        ),
        None => String::new(),
    };
    Err(format!(
        "the backup in {} is damaged: its database restores only to commit {reached}, and the last backup that ran to its end reached commit {want}.{wrong} {}.{through}",
        backup.display(),
        aside_advice(backup).trim_end_matches('.')
    ))
}

/// The copy set aside in `backup` to restore instead of its newest backup,
/// by name, with when it was made, whether it is whole and the command, or
/// where to look when there is none.
fn aside_advice(backup: &Path) -> String {
    if backup
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(unreadable_name)
    {
        return format!(
            "It was put aside because it doesn't restore whole. Get the finished backups it holds back on a copy of it, never on it in place: see {DAMAGED_COPY_STEPS}."
        );
    }
    let upgrade = before_upgrade_advice(backup)
        .map(|a| format!(" {a}"))
        .unwrap_or_default();
    let Some(aside) = newest_finished_aside(backup) else {
        if !upgrade.is_empty() {
            return upgrade.trim_start().to_owned();
        }
        // A copy put aside as unreadable may still hold finished backups,
        // up to its damage.
        let damaged = unreadable_backups(backup).into_iter().rev().find(|p| {
            p.join("BACKUP").exists() && (p.join(GOOD).exists() || p.join(ENDED).exists())
        });
        return match damaged {
            Some(d) => format!(
                "No whole copy set aside beside it holds a finished backup. {} holds finished backups, but it was put aside as damaged: get them back on a copy of it, never on it in place, as {DAMAGED_COPY_STEPS} describes. Or restore from another backup folder",
                d.display()
            ),
            None => "No copy set aside beside it holds a finished backup: restore from another backup folder".to_owned(),
        };
    };
    let point = set_aside_point(&aside);
    let whole = if !point.missing.is_empty() {
        format!(
            "it ran to its end without {} file(s) its marks name as missing",
            point.missing.len()
        )
    } else if point.unsure {
        "it is not known to be whole".to_owned()
    } else {
        "it is known to be whole".to_owned()
    };
    format!(
        "The newest copy set aside there with a finished backup is {}: {whole}. To restore it: wasp restore {} <new data folder> --secret <the file `wasp secret export` wrote>. {}{upgrade}",
        aside.display(),
        aside.display(),
        set_aside_since(point.made_at)
    )
}

/// The newest copy put aside at an upgrade in the backup folder `backup`,
/// and how to restore it: a pass stopped after it was put aside and before
/// the new base finished leaves it the only backup there.
fn before_upgrade_advice(backup: &Path) -> Option<String> {
    let newest = std::fs::read_dir(backup)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let at: u64 = name
                .strip_prefix("nex.")?
                .strip_suffix(".before-upgrade")?
                .parse()
                .ok()?;
            e.path().join("BACKUP").exists().then(|| (at, e.path()))
        })
        .max_by_key(|(at, _)| *at)?
        .1;
    let how = if newest.join(crate::upgrade_mark::MARK).exists() {
        format!(
            "To restore it: wasp restore {} <new data folder> --secret <the file `wasp secret export` wrote>",
            newest.display()
        )
    } else {
        format!("It has no mark: see {VOUCH_STEPS}")
    };
    Some(format!(
        "The backup from before the last upgrade is {}. {how}.",
        newest.display()
    ))
}

/// [`restore_point`] from the marks `good` and `ended`, with `running` when
/// the newest backup was cut short.
fn marks_point(
    backup: &Path,
    good: &Path,
    ended: &Path,
    running: bool,
) -> Result<RestorePoint, String> {
    let good = read_mark(good);
    let ended = read_mark(ended);
    // A good mark noted for a backup an older release made.
    let noted = |rest: &[String]| rest.iter().any(|l| l == NOTED);
    if !running {
        let (missing, made_at, unsure, at_least) = match (&ended, &good) {
            (Some((p, missing, at)), _) => (missing.clone(), *at, false, Some(*p)),
            (None, Some((p, rest, at))) => (Vec::new(), *at, noted(rest), Some(*p)),
            (None, None) => (
                Vec::new(),
                written_at(&backup.join("nex").join("BACKUP")),
                false,
                None,
            ),
        };
        return Ok(RestorePoint {
            upto: None,
            cut_short: false,
            missing,
            made_at,
            unsure,
            unmarked: at_least.is_none(),
            at_least,
        });
    }
    // A finish removes `ended`, so with both there `ended` is the newer:
    // on the same commit too, where it names the files that one lacks.
    let newest = match (good, ended) {
        (Some(g), Some(e)) if e.0 >= g.0 => Some((e, false)),
        (Some(g), _) => Some(((g.0, Vec::new(), g.2), noted(&g.1))),
        (None, Some(e)) => Some((e, false)),
        (None, None) => None,
    };
    match newest {
        Some(((position, missing, made_at), unsure)) => Ok(RestorePoint {
            upto: Some(position),
            cut_short: true,
            missing,
            made_at,
            unsure,
            at_least: None,
            unmarked: false,
        }),
        None => Err(format!(
            "the newest backup in {} was cut short before its files were all copied, and no backup before it there ran to its end: restore from an older copy (a `nex.<time>.old` beside it, or another backup folder)",
            backup.display()
        )),
    }
}

/// Where a restore of a backup put aside as `nex.<time>.old` goes up to:
/// the point its marks name ([`GOOD`], [`ENDED`] inside it), else its last
/// commit.
fn set_aside_point(old: &Path) -> RestorePoint {
    let good = old.join(GOOD);
    let ended = old.join(ENDED);
    let marked = good.exists() || ended.exists();
    marks_point(old, &good, &ended, marked).map_or_else(
        |_| RestorePoint {
            upto: None,
            cut_short: false,
            missing: Vec::new(),
            made_at: written_at(&old.join("BACKUP")),
            unsure: false,
            at_least: None,
            unmarked: true,
        },
        |mut p| {
            p.cut_short = false;
            p.unsure = p.unsure || (!marked && old.join(UNSURE).exists());
            p
        },
    )
}

/// A backup that holds writes longer than this is a warning.
const HELD_WARN_MS: u64 = 1000;

/// When a pass must stop: never, until the stop sets the time its backups
/// end. A pass that reaches that time stops at its next safe point (before
/// the next store, before the next file) and leaves the folder as a pass cut
/// short: its running mark stays, so a restore goes back to the last backup
/// that ran to its end. The database's own copy, once begun, runs to its end.
#[derive(Debug, Default)]
pub(crate) struct Cut(std::sync::Mutex<Option<std::time::Instant>>);

impl Cut {
    /// Passes stop at `when`.
    pub(crate) fn at(&self, when: std::time::Instant) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(when);
    }

    /// Whether a pass must stop now.
    pub(crate) fn due(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|when| std::time::Instant::now() >= when)
    }
}

/// What a pass that the stop cut short says.
const CUT_SHORT: &str = "cut short: the stop's time for backups ran out";

/// Makes one backup of `db` into `to`. A backup the database can no longer add to (its log
/// moved past it) is put aside as `nex.<time>.old`, and a new one begun.
///
/// # Errors
///
/// When the folder cannot be made, or nex-db cannot back up.
pub fn make(db: &NexDb, to: &Path) -> Result<Made, String> {
    make_at(db, to, &crate::originals::used_percent)
}

/// [`make`], with how full the disk holding a path is (in percent) read
/// through `used`.
fn make_at(db: &NexDb, to: &Path, used: &dyn Fn(&Path) -> Option<f64>) -> Result<Made, String> {
    let made = make_once(db, to, used);
    // A backup that did not restore, set aside, waits for a person however
    // many backups work after it.
    if made.is_ok() && unreadable_backups(to).is_empty() {
        if std::fs::remove_file(to.join(NEEDS_A_PERSON)).is_ok() {
            sync_parent(to);
        }
        NEEDS_PERSON.store(false, Ordering::Relaxed);
    }
    made
}

/// Deletes the old set-aside backups in `to` when that is allowed now, into
/// `m`'s pruned fields. Only after a pass that ran to its end (whole, or
/// with the files it lacks named): until then the ones set aside may be
/// the only copy that did.
fn prune_after(to: &Path, m: Option<&mut Made>) {
    if !prune_allowed() {
        return;
    }
    let began = std::time::Instant::now();
    let bytes = prune_set_aside(to);
    if let Some(m) = m {
        m.pruned_bytes = bytes;
        if bytes > 0 {
            m.pruned_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Ends [`put_aside_before_upgrade`] after this step on this thread, as
    /// a kill there would: 1 after the check, 2 after the mark, 3 after the
    /// copy is put aside.
    static BEFORE_UPGRADE_STOP: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}

/// The step [`put_aside_before_upgrade`] ends after in a test.
fn stop_after(_step: u8) -> Result<(), String> {
    #[cfg(test)]
    if BEFORE_UPGRADE_STOP.with(std::cell::Cell::get) == Some(_step) {
        return Err(format!("stopped after step {_step} (a test)"));
    }
    Ok(())
}

/// Whether the backup in `to` is one from before nex-db vouched for
/// backups: it has no record (`AUTH`, nex-db 0.9.57). Its first pass then
/// reads it whole, beside the start.
fn before_upgrade_due(to: &Path) -> bool {
    let nex = to.join("nex");
    nex.join("BACKUP").exists() && !nex.join("AUTH").exists()
}

/// What became of a backup from before an upgrade at a pass.
enum BeforeUpgrade {
    /// Put aside there, marked when its check passed.
    Aside(PathBuf),
    /// Not one this build vouches for: why. It is then treated as a backup
    /// this build can't read: put aside as unreadable, a person needed.
    Refused(String),
}

/// What [`check_before_marking`] found.
enum MarkCheck {
    /// Read whole: the digest of the very bytes that were checked.
    Read([u8; 32]),
    /// Trouble that may pass (the temporary folder full or missing): the
    /// backup stays where it is, tried again at the next pass.
    Again(String),
    /// The backup itself fails the check.
    Refused(String),
}

/// Puts the backup `into` (in the folder `to`), which the database's nex-db
/// no longer adds to (`e`), aside as `nex.<time>.before-upgrade`, never
/// pruned, for a new base to begin; only while the database holds the
/// record `wasp db upgrade --reauthenticate` leaves when it accepted it
/// ([`crate::upgrade_mark::accepted`]), else refused. First it is checked
/// ([`check_before_marking`]): a private copy of it is read whole, and the
/// mark is written over the digest of that copy's bytes, so a file changed
/// meanwhile fails the mark. wasp vouches for the copy as it is now, read
/// whole by this build, and for nothing before. In that order, so a stop at
/// any step leaves the backup where a restore finds it: in place, marked
/// or not, until it is put aside, marked. Trouble that may pass leaves it
/// in place and fails the pass (the error), to try again at the next one.
fn put_aside_before_upgrade(
    db: &NexDb,
    to: &Path,
    into: &Path,
    e: &crate::content::StoreError,
) -> Result<BeforeUpgrade, String> {
    let key = db.key_copy();
    let at = now_secs();
    if crate::upgrade_mark::accepted(db.path(), key.as_deref(), at).is_none() {
        return Ok(BeforeUpgrade::Refused(format!(
            "{e}; no upgrade was accepted for this database since (`wasp db upgrade --reauthenticate` leaves a record the next backup uses up): a person must look"
        )));
    }
    // Its marks are in it, and go with it: written before the mark, which
    // covers them.
    mark_unsure(to, into)?;
    let mark_key = key
        .as_deref()
        .map(crate::upgrade_mark::key_of)
        .transpose()?;
    match &mark_key {
        // Marked already (a pass stopped after the mark): as it was.
        Some(mk) if crate::upgrade_mark::check(into, mk).is_ok() => {}
        Some(mk) => {
            let digest = match check_before_marking(db.path(), to, into, key.as_deref()) {
                MarkCheck::Read(digest) => digest,
                MarkCheck::Again(why) => {
                    return Err(format!(
                        "backup: the backup from before the upgrade in {} could not be checked ({why}); it stays where it is and is tried again at the next pass",
                        into.display()
                    ));
                }
                MarkCheck::Refused(why) => {
                    return Ok(BeforeUpgrade::Refused(format!(
                        "{e}; the backup from before the upgrade fails the check before its mark: {why}"
                    )));
                }
            };
            stop_after(1)?;
            crate::upgrade_mark::write_digest(into, mk, at, &digest).map_err(|why| {
                format!(
                    "backup: the mark for {} ({why}); tried again at the next pass",
                    into.display()
                )
            })?;
            if let Err(why) = crate::upgrade_mark::check(into, mk) {
                let _ = std::fs::remove_file(into.join(crate::upgrade_mark::MARK));
                return Err(format!(
                    "backup: {} changed while it was checked ({why}); tried again at the next pass",
                    into.display()
                ));
            }
        }
        None => crate::events::warn_always(format!(
            "backup: the backup from before the upgrade in {} gets no mark: the database opens with its own key file, and wasp holds no key to make one with",
            into.display()
        )),
    }
    stop_after(2)?;
    let mut n = at;
    let old = loop {
        let old = to.join(format!("nex.{n}.before-upgrade"));
        if !old.exists() {
            break old;
        }
        n += 1;
    };
    std::fs::rename(into, &old)
        .map_err(|why| format!("backup.path: setting {} aside: {why}", into.display()))?;
    sync_parent(to);
    crate::events::warn(format!(
        "backup: {e}; the old backup was put aside as {}, and a new base begun",
        old.display()
    ));
    stop_after(3)?;
    Ok(BeforeUpgrade::Aside(old))
}

/// Temporary folders a check left (a kill during it) after this long are
/// removed by the next check.
const MARK_CHECK_LEFT_S: u64 = 6 * 3600;

/// The check [`put_aside_before_upgrade`] makes before it marks `into`:
/// the backup folder `to` and everything in `into` belong to the account
/// that owns the database folder `db` and can be written by it alone (Unix);
/// a private copy of `into` is restored with nothing authenticated (nex-db
/// reads every record of every store), accepted, opened with the database
/// key `key` and read, every realm and space. The digest returned is that
/// copy's, taken before anything read it.
fn check_before_marking(db: &Path, to: &Path, into: &Path, key: Option<&[u8; 32]>) -> MarkCheck {
    #[cfg(not(unix))]
    let _ = (db, to);
    #[cfg(unix)]
    if let Err(why) = owned_alone(db, to, into) {
        return MarkCheck::Refused(why);
    }
    let temp = std::env::temp_dir();
    // What a kill during an earlier check left.
    if let Ok(entries) = std::fs::read_dir(&temp) {
        for entry in entries.filter_map(Result::ok) {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age.as_secs() > MARK_CHECK_LEFT_S);
            if old
                && entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("wasp-mark-check-")
            {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    // A copy, and a database restored from it, and a little more.
    let size = folder_bytes(into);
    let need = size
        .saturating_mul(2)
        .saturating_add(size / 5)
        .saturating_add(1 << 20);
    match free_space(&temp) {
        Some(room) if room < need => {
            return MarkCheck::Again(format!(
                "the temporary folder {} has {room} bytes free, {need} needed",
                temp.display()
            ));
        }
        _ => {}
    }
    static CHECKED: AtomicU64 = AtomicU64::new(0);
    let scratch = Scratch(temp.join(format!(
        "wasp-mark-check-{}-{}-{}",
        std::process::id(),
        now_millis(),
        CHECKED.fetch_add(1, Ordering::Relaxed)
    )));
    if let Err(e) = std::fs::create_dir(&scratch.0) {
        return MarkCheck::Again(format!("{}: {e}", scratch.0.display()));
    }
    private(&scratch.0);
    let copy = scratch.0.join("copy");
    if let Err(why) = copy_folder(into, &copy) {
        return MarkCheck::Again(format!("copying it: {why}"));
    }
    let digest = match crate::upgrade_mark::digest(&copy) {
        Ok(d) => d,
        Err(why) => return MarkCheck::Again(format!("reading the copy: {why}")),
    };
    // A failure of the disk rather than of the backup: tried again.
    let again_or_refused = |what: &str, why: String| {
        if why.contains("os error") {
            MarkCheck::Again(format!("{what}: {why}"))
        } else {
            MarkCheck::Refused(format!("{what}: {why}"))
        }
    };
    let db_dir = scratch.0.join("nex");
    match crate::nex::restore_or_damage_as(&copy, &db_dir, None, true) {
        Ok(_) => {}
        Err((e, true)) => return MarkCheck::Refused(format!("it doesn't restore: {e}")),
        Err((e, false)) => return again_or_refused("it didn't restore", e.to_string()),
    }
    if let Err(e) = crate::nex::reauthenticate_restored(&db_dir, key) {
        return again_or_refused("it isn't accepted", e.to_string());
    }
    let restored = match NexDb::open_restored(&db_dir, key) {
        Ok(r) => r,
        Err(e) => {
            return again_or_refused("it doesn't open with the database's key", e.to_string());
        }
    };
    let read = read_restored(&restored).map(|_| ());
    drop(restored);
    match read {
        Ok(()) => MarkCheck::Read(digest),
        Err(e) => again_or_refused("it can't be read", e),
    }
}

/// That the backup folder `to` and every folder and file in `into` belong
/// to the account owning the database folder `db`, and that no other
/// account can write them.
#[cfg(unix)]
fn owned_alone(db: &Path, to: &Path, into: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let owner = std::fs::metadata(db)
        .map_err(|e| format!("{}: {e}", db.display()))?
        .uid();
    fn walk(
        at: &Path,
        owner: u32,
        out: &mut dyn FnMut(&Path, &std::fs::Metadata) -> Result<(), String>,
    ) -> Result<(), String> {
        let meta = std::fs::symlink_metadata(at).map_err(|e| format!("{}: {e}", at.display()))?;
        out(at, &meta)?;
        if meta.is_dir() {
            for entry in std::fs::read_dir(at).map_err(|e| format!("{}: {e}", at.display()))? {
                let entry = entry.map_err(|e| format!("{}: {e}", at.display()))?;
                walk(&entry.path(), owner, out)?;
            }
        }
        Ok(())
    }
    let mut check = |path: &Path, meta: &std::fs::Metadata| {
        if meta.uid() != owner {
            return Err(format!(
                "{} belongs to another account (uid {})",
                path.display(),
                meta.uid()
            ));
        }
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} can be written by other accounts (mode {:o})",
                path.display(),
                mode & 0o777
            ));
        }
        Ok(())
    };
    let meta = std::fs::metadata(to).map_err(|e| format!("{}: {e}", to.display()))?;
    check(to, &meta)?;
    walk(into, owner, &mut check)
}

/// The status fields: `backup_failures` (the backup passes in a row that
/// did not finish whole, back to 0 only after one does),
/// `backup_needs_person` (the last failure needs a person: a backup folder
/// this build can't read, with no new base allowed beside it),
/// `backup_files_held` (files the last pass held, nothing deleted; see
/// [`status_text`] for which stores), and once a pass has run, where a
/// restore goes: `backup_restore_age_s` (how old the backup it restores
/// is), `backup_restore_cut_short` (1 when the newest was cut short and a
/// restore goes back to an earlier one), `backup_files_missing` (single
/// files that backup lacks) and `backup_stores_missing` (stores none of
/// whose files it vouches for).
#[must_use]
pub fn status_fields() -> Vec<(&'static str, u64)> {
    let held: usize = HELD_NOW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|(_, n)| n)
        .sum();
    let mut fields = vec![
        ("backup_failures", FAILURES.load(Ordering::Relaxed)),
        (
            "backup_needs_person",
            u64::from(NEEDS_PERSON.load(Ordering::Relaxed)),
        ),
        ("backup_files_held", u64::try_from(held).unwrap_or(u64::MAX)),
    ];
    let point = POINT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(point) = point {
        if let Some(age) = point.age_s() {
            fields.push(("backup_restore_age_s", age));
        }
        fields.push(("backup_restore_cut_short", u64::from(point.cut_short)));
        fields.push(("backup_files_missing", point.missing_files().len() as u64));
        fields.push(("backup_stores_missing", point.missing_stores().len() as u64));
    }
    fields
}

static FAILURES: AtomicU64 = AtomicU64::new(0);
static NEEDS_PERSON: AtomicBool = AtomicBool::new(false);
/// Where a restore of the site's backup folder goes, after the last pass.
static POINT: std::sync::Mutex<Option<RestorePoint>> = std::sync::Mutex::new(None);

/// Puts where a restore goes in the status.
fn set_point(point: Option<RestorePoint>) {
    *POINT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = point;
}

/// In the backup folder while a backup fails in a way only a person can
/// clear; it says why. Removed by the next backup that works once no
/// backup set aside as `nex.<time>.unreadable` is left in the folder.
pub const NEEDS_A_PERSON: &str = "NEEDS-A-PERSON";
/// When the last new base was made beside an unreadable backup (unix secs).
const FRESH_BASE_AT: &str = "fresh-base-at";
/// At most one new base beside an unreadable backup a day.
const FRESH_BASE_EVERY_S: u64 = 24 * 3600;
/// No new base beside an unreadable backup once the disk is this full: the
/// line where the alerts warn.
const FRESH_BASE_DISK_PCT: f64 = 80.0;
/// Unreadable backups that may stand side by side, each beside a new base:
/// going without backups is worse than a few set-aside copies. At this many
/// no new base is made until a person has looked; none is ever deleted by
/// itself.
const UNREADABLE_MOST: usize = 3;

/// Why no new base may be made beside an unreadable backup now, if not,
/// with how full the disk holding a path is (in percent) read through
/// `used`.
fn fresh_base_refused_at(to: &Path, used: &dyn Fn(&Path) -> Option<f64>) -> Option<String> {
    let kept = unreadable_backups(to);
    if kept.len() >= UNREADABLE_MOST {
        let names: Vec<String> = kept.iter().map(|p| p.display().to_string()).collect();
        return Some(format!(
            "{} backups set aside as unreadable are there already ({}): look at them, keep them elsewhere or remove them",
            kept.len(),
            names.join(", ")
        ));
    }
    let last = std::fs::read_to_string(to.join(FRESH_BASE_AT))
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok());
    if let Some(at) = last
        && now_secs().saturating_sub(at) < FRESH_BASE_EVERY_S
    {
        return Some(format!(
            "one was made at {at} (unix time), and one a day at most is made"
        ));
    }
    if let Some(used) = used(to)
        && used >= FRESH_BASE_DISK_PCT
    {
        return Some(format!("the backup disk is {used:.0}% full"));
    }
    // Room for a new base as big as the backup there, and a tenth more.
    let size = folder_bytes(&to.join("nex"));
    let need = size.saturating_add(size / 10);
    match free_space(to) {
        Some(room) if room < need => Some(format!(
            "there is no room beside it for a new base ({need} bytes needed, {room} free)"
        )),
        _ => None,
    }
}

/// Whether the restore of `from` (a backup of `kind`) goes by its mark: a
/// copy put aside at an upgrade, or the backup from before an upgrade still
/// in its folder with the mark written, when a pass stopped before it was
/// put aside.
fn marked(from: &Path, kind: Kind) -> bool {
    kind == Kind::BeforeUpgrade || from.join(crate::upgrade_mark::MARK).exists()
}

/// Whether `name` is that of a copy put aside at an upgrade
/// (`nex.<time>.before-upgrade`).
fn before_upgrade_name(name: &str) -> bool {
    name.strip_prefix("nex.")
        .and_then(|n| n.strip_suffix(".before-upgrade"))
        .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `name` is that of a backup put aside as unreadable
/// (`nex.<time>.unreadable`).
fn unreadable_name(name: &str) -> bool {
    name.strip_prefix("nex.")
        .and_then(|n| n.strip_suffix(".unreadable"))
        .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

/// Where BACKUP.md says how to get the finished backups back out of a copy
/// put aside as unreadable.
const DAMAGED_COPY_STEPS: &str =
    "deploy/BACKUP.md, \"Getting finished backups out of a damaged copy\"";

/// Backups set aside because this build couldn't read them
/// (`nex.<time>.unreadable`): never pruned, they wait for a person.
fn unreadable_backups(to: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(to) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(unreadable_name))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// Writes why a person is needed into the backup folder, and says so in
/// the status.
fn needs_a_person(to: &Path, why: &str) {
    NEEDS_PERSON.store(true, Ordering::Relaxed);
    if std::fs::write(to.join(NEEDS_A_PERSON), format!("{why}\n")).is_ok() {
        sync_parent(to);
    }
}

/// As [`needs_a_person`], keeping the reason already written when there is
/// one.
fn still_needs_a_person(to: &Path, why: &str) {
    if to.join(NEEDS_A_PERSON).exists() {
        NEEDS_PERSON.store(true, Ordering::Relaxed);
    } else {
        needs_a_person(to, why);
    }
}

/// Makes the folder's own entries durable (Unix; elsewhere nothing to do).
fn sync_parent(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn make_once(db: &NexDb, to: &Path, used: &dyn Fn(&Path) -> Option<f64>) -> Result<Made, String> {
    std::fs::create_dir_all(to).map_err(|e| format!("backup.path {}: {e}", to.display()))?;
    private(to);
    let into = to.join("nex");
    // A new base left by a stop before it was moved into place: never the
    // only copy (the folder it would replace was set aside first, or is
    // still there), and nex-db won't write into a folder that isn't empty.
    let _ = std::fs::remove_dir_all(to.join("nex.new"));
    let mut set_aside = None;
    // Marks with no backup beside them (left by a stop, or a folder copied
    // in part) speak for nothing here: put aside, so the new base begins
    // with no marks and gets its own when its pass ends.
    if !into.join("BACKUP").exists() && [GOOD, ENDED, UNSURE].iter().any(|m| into.join(m).exists())
    {
        let old = set_aside_name(to, now_secs());
        std::fs::rename(&into, &old)
            .map_err(|e| format!("backup.path: setting {} aside: {e}", into.display()))?;
        sync_parent(to);
        set_aside = Some(old);
    }
    let began = std::time::Instant::now();
    // A backup this build's nex-db no longer adds to after an upgrade: with
    // the record of an accepted upgrade, checked, marked and put aside whole
    // as `nex.<time>.before-upgrade` (see `put_aside_before_upgrade`), a new
    // base begun, and the record used up. Expected once per upgrade: no
    // person is needed. Without the record, or when the check refuses it,
    // it is a backup this build can't read (below).
    let first = match db.backup_at(&into) {
        Err(e) if crate::nex::NexDb::backup_from_before(&e) && into.exists() => {
            match put_aside_before_upgrade(db, to, &into, &e)? {
                BeforeUpgrade::Aside(old) => {
                    set_aside = Some(old);
                    let done = db.backup_at(&into).map_err(|e| e.to_string())?;
                    crate::upgrade_mark::use_up(db.path());
                    Ok(done)
                }
                // A person looks, whether or not a new base begins beside
                // it: the alarm, as for any backup this build can't read.
                BeforeUpgrade::Refused(why) => {
                    needs_a_person(to, &why);
                    Err(crate::content::StoreError::other(why))
                }
            }
        }
        other => other,
    };
    let (incremental, held, position) = match first {
        Ok(done) => done,
        Err(e) if e.kind() == crate::content::StoreErrorKind::Invalid && into.exists() => {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let old = set_aside_name(to, at);
            // Its marks are in it, and go with it.
            mark_unsure(to, &into)?;
            std::fs::rename(&into, &old)
                .map_err(|e| format!("backup.path: setting {} aside: {e}", into.display()))?;
            set_aside = Some(old);
            db.backup_at(&into).map_err(|e| e.to_string())?
        }
        // A backup there that this build can't read (damaged, or made by a
        // newer release in a format it doesn't know, or one from before an
        // upgrade with no record of one): a new base in a folder of its own
        // first. Only when that works was the folder the trouble, and it is
        // put aside whole, never pruned; else the database is, and the
        // folder stays as it was. Once a day at most, one such folder at a
        // time, and never on a nearly full disk: past that, the backup
        // fails and says a person is needed.
        Err(e) if e.kind() == crate::content::StoreErrorKind::Other && into.exists() => {
            if let Some(why) = fresh_base_refused_at(to, used) {
                let said = format!("{e}; no new base beside it: {why}");
                needs_a_person(to, &said);
                return Err(said);
            }
            let fresh = to.join("nex.new");
            let _ = std::fs::remove_dir_all(&fresh);
            match db.backup_at(&fresh) {
                Ok(done) => {
                    let at = now_secs();
                    let old = to.join(format!("nex.{at}.unreadable"));
                    // Its marks are in it, and go with it: the new base has
                    // none until its pass ends.
                    mark_unsure(to, &into)?;
                    std::fs::rename(&into, &old).map_err(|why| {
                        format!("backup.path: setting {} aside: {why}", into.display())
                    })?;
                    std::fs::rename(&fresh, &into).map_err(|why| {
                        format!(
                            "backup.path: {} to {}: {why}",
                            fresh.display(),
                            into.display()
                        )
                    })?;
                    let _ = std::fs::write(to.join(FRESH_BASE_AT), format!("{at}\n"));
                    sync_parent(to);
                    set_aside = Some(old);
                    done
                }
                Err(again) => {
                    let _ = std::fs::remove_dir_all(&fresh);
                    return Err(format!(
                        "{e} (a new base in a folder of its own failed too: {again})"
                    ));
                }
            }
        }
        Err(e) => return Err(e.to_string()),
    };
    let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let (held_ms, took_ms) = (ms(held), ms(began.elapsed()));
    // The master secret that backups before this one kept beside them.
    let _ = std::fs::remove_file(to.join("gate.key"));
    Ok(Made {
        incremental,
        keyed_set_aside: keyed_set_aside(to),
        set_aside,
        held_ms,
        position,
        took_ms,
        pruned_bytes: 0,
        pruned_ms: 0,
    })
}

/// Puts every backup in `to` aside, whole, in `to/<change.aside>`, once the
/// one-way `change` was made to the database: they were written before, so
/// they still hold what it hid, and the next backup appending to `nex`
/// would keep it there. The next backup begins a new base. `nex` goes to
/// `<aside>/nex`, the way back (`wasp restore <backup.path>/<aside>`), never
/// written over: a second one (a pass stopped halfway, then finished) goes
/// beside it as `nex.<time>.old`. The backups put aside earlier
/// (`nex.<time>.old`) go there too, under their own names. The time of the
/// change goes to `to/<change.at_file>`. `note` is told where `nex` goes
/// before it is moved there. `None` when there was no backup.
///
/// # Errors
///
/// When a backup cannot be moved, or `note` fails.
pub fn set_aside_before(
    to: &Path,
    change: &Change,
    note: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<Option<PathBuf>, String> {
    let from = to.join("nex");
    let olds = set_aside_backups(to);
    let unreadable = unreadable_backups(to);
    if !from.exists() && olds.is_empty() && unreadable.is_empty() {
        return Ok(None);
    }
    let aside = to.join(change.aside);
    std::fs::create_dir_all(&aside).map_err(|e| format!("{}: {e}", aside.display()))?;
    private(&aside);
    if from.exists() {
        let into = if aside.join("nex").exists() {
            set_aside_name(&aside, now_secs())
        } else {
            aside.join("nex")
        };
        note(&into)?;
        mark_unsure(to, &from)?;
        std::fs::rename(&from, &into)
            .map_err(|e| format!("setting {} aside: {e}", from.display()))?;
    }
    for (at, old) in olds {
        let into = set_aside_name(&aside, at);
        std::fs::rename(&old, &into)
            .map_err(|e| format!("setting {} aside: {e}", old.display()))?;
    }
    for old in unreadable {
        let Some(name) = old.file_name() else {
            continue;
        };
        let into = aside.join(name);
        std::fs::rename(&old, &into)
            .map_err(|e| format!("setting {} aside: {e}", old.display()))?;
    }
    // Kept outside the folder so it outlives it: a backup put aside before
    // this time, wherever it is, still holds what the change hid.
    let _ = std::fs::write(to.join(change.at_file), format!("{}\n", now_secs()));
    Ok(Some(aside))
}

/// Moves the backups' copies of the files sent in chat and the pictures
/// (`blobs`) whole into `to/<aside>` before `change`, a change to the
/// files: they still hold them as they were. The next backup copies the
/// files again as they are kept now. The database's backups stay: they
/// hold no files. The time of the change goes in `to/<at_file>`. `None`
/// when there were no copies.
///
/// # Errors
///
/// When the folder can't be made or the copies moved.
pub fn set_aside_files_before(to: &Path, change: &Change) -> Result<Option<PathBuf>, String> {
    let from = to.join("blobs");
    if !from.exists() {
        return Ok(None);
    }
    let aside = to.join(change.aside);
    std::fs::create_dir_all(&aside).map_err(|e| format!("{}: {e}", aside.display()))?;
    private(&aside);
    let mut into = aside.join("blobs");
    let mut at = now_secs();
    while into.exists() {
        into = aside.join(format!("blobs.{at}"));
        at += 1;
    }
    std::fs::rename(&from, &into).map_err(|e| format!("setting {} aside: {e}", from.display()))?;
    let _ = std::fs::write(to.join(change.at_file), now_secs().to_string() + "\n");
    Ok(Some(aside))
}

/// The file in a change's folder that names the backup in it to restore
/// to undo the last upgrade that made the change: the one made just before
/// it, or `none` when there was none.
pub const RESTORE: &str = "RESTORE";

/// The backup in the folder `aside` that undoes the last upgrade that made
/// its change: the one its `RESTORE` file names, else `nex` (a folder from
/// before there was one). `None` when the last upgrade had no backup.
#[must_use]
pub fn to_restore(aside: &Path) -> Option<PathBuf> {
    match std::fs::read_to_string(aside.join(RESTORE)) {
        Ok(name) if name.trim() == "none" => None,
        Ok(name) => Some(aside.join(name.trim())),
        Err(_) => Some(aside.join("nex")),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// When `change` was made, as far as `to` can tell: its time file, else
/// the time the backup put aside in its folder was last written.
fn changed_at(to: &Path, change: &Change) -> Option<u64> {
    if let Some(at) = std::fs::read_to_string(to.join(change.at_file))
        .ok()
        .and_then(|s| s.trim().parse().ok())
    {
        return Some(at);
    }
    let written = std::fs::metadata(to.join(change.aside).join("nex"))
        .and_then(|m| m.modified())
        .ok()?;
    written
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Why the backups from before a one-way change should go, while any is
/// kept in `to`: each change's folder, and any backup put aside before a
/// change that sits outside the folders (named with the first change it
/// came before). They still hold what the change hid.
#[must_use]
pub fn before_change_warning(to: &Path) -> Option<String> {
    let mut why = Vec::new();
    for change in CHANGES {
        let aside = to.join(change.aside);
        if aside.exists() {
            why.push(format!(
                "{} holds {}: destroy it once you no longer need {}",
                aside.display(),
                change.holds,
                if change.files {
                    "the backups from before"
                } else {
                    "to roll back"
                }
            ));
        }
    }
    let mut olds = set_aside_backups(to);
    olds.sort();
    for (at, old) in olds {
        // The database's backups hold no files: a change to the files
        // leaves them be.
        if let Some(change) = CHANGES
            .into_iter()
            .filter(|c| !c.files)
            .find(|c| changed_at(to, c).is_some_and(|when| at <= when))
        {
            why.push(format!(
                "{} was put aside before {} was {} and holds {}: move it into {} or destroy it",
                old.display(),
                change.subject,
                change.done,
                change.holds,
                to.join(change.aside).display()
            ));
        }
    }
    (!why.is_empty()).then(|| why.join("; "))
}

/// The backups put aside in `to` that still hold a key file of their own.
fn keyed_set_aside(to: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(to) else {
        return Vec::new();
    };
    let mut keyed: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("nex.") && n.ends_with(".old"))
                && p.join("auth").join("keys").exists()
        })
        .collect();
    keyed.sort();
    keyed
}

/// Where the backup in `to` is put aside at `at` (seconds): `nex.<at>.old`,
/// or the next second free, when two restarts in one second each began a
/// new backup.
fn set_aside_name(to: &Path, at: u64) -> PathBuf {
    let mut at = at;
    loop {
        let old = to.join(format!("nex.{at}.old"));
        if !old.exists() {
            return old;
        }
        at += 1;
    }
}

/// How many backups put aside are kept: the newest, the oldest go.
const KEEP_SET_ASIDE: usize = 2;

/// Removes the backups put aside in `to` but the newest
/// [`KEEP_SET_ASIDE`]: each restart of the database begins a new one, and
/// the old ones are complete copies. The newest one with a finished point
/// of its own ([`GOOD`] inside it), the newest known to be whole (a
/// [`GOOD`] without [`NOTED`]) and the newest with an ended one ([`ENDED`])
/// always stay, however old: one may be the last backup that ran to its
/// end.
fn prune_set_aside(to: &Path) -> u64 {
    let mut old = set_aside_backups(to);
    old.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    // Only a copy with a backup in it: marks alone restore nothing.
    let newest = |found: &dyn Fn(&Path) -> bool| {
        old.iter()
            .find(|(_, path)| found(path) && path.join("BACKUP").exists())
            .map(|(at, _)| *at)
    };
    let keep = [
        newest(&|p: &Path| p.join(GOOD).exists()),
        newest(&|p: &Path| {
            std::fs::read_to_string(p.join(GOOD))
                .is_ok_and(|g| g.lines().nth(1).is_none_or(|l| l.trim() != NOTED))
        }),
        newest(&|p: &Path| p.join(ENDED).exists()),
    ];
    let mut bytes = pruning_left(to)
        .iter()
        .map(|p| remove_dir_paced(p))
        .sum::<u64>();
    for (at, path) in old.into_iter().skip(KEEP_SET_ASIDE) {
        if keep.contains(&Some(at)) {
            continue;
        }
        // Out of sight first: a prune that stops partway leaves a folder no
        // restore takes for a backup, removed by the next one.
        let going = to.join(format!("nex.{at}.pruning"));
        if std::fs::rename(&path, &going).is_ok() {
            sync_parent(to);
            bytes += remove_dir_paced(&going);
        }
    }
    bytes
}

/// Backups put aside that a prune began removing (`nex.<time>.pruning`).
fn pruning_left(to: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(to) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("nex."))
                .and_then(|n| n.strip_suffix(".pruning"))
                .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect()
}

/// When old set-aside backups may be deleted: not before this (set when
/// the site starts; never set, as in a one-off command, means any time).
static PRUNE_NOT_BEFORE: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

fn prune_allowed() -> bool {
    PRUNE_NOT_BEFORE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_none_or(|at| std::time::Instant::now() >= at)
}

/// Files deleted between pauses when removing a backup folder.
const PRUNE_BATCH_FILES: usize = 16;
/// Bytes deleted between pauses when removing a backup folder.
const PRUNE_BATCH_BYTES: u64 = 16 << 20;
/// The pause: the disk serves the database's commits meanwhile.
const PRUNE_PAUSE: Duration = Duration::from_millis(25);

/// Removes the folder `path` a few files at a time, pausing between
/// batches, so deleting gigabytes never holds the disk long enough to slow
/// a commit. The bytes removed.
fn remove_dir_paced(path: &Path) -> u64 {
    let (mut bytes, mut batch_files, mut batch_bytes) = (0u64, 0usize, 0u64);
    let mut dirs = vec![path.to_path_buf()];
    let mut walked = Vec::new();
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                dirs.push(p);
                continue;
            }
            if std::fs::remove_file(&p).is_ok() {
                bytes += meta.len();
                batch_files += 1;
                batch_bytes += meta.len();
            }
            if batch_files >= PRUNE_BATCH_FILES || batch_bytes >= PRUNE_BATCH_BYTES {
                std::thread::sleep(PRUNE_PAUSE);
                (batch_files, batch_bytes) = (0, 0);
            }
        }
        walked.push(dir);
    }
    for dir in walked.iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }
    bytes
}

/// The backups put aside in `to` (`nex.<time>.old`), with their time.
fn set_aside_backups(to: &Path) -> Vec<(u64, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(to) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let at: u64 = name
                .strip_prefix("nex.")?
                .strip_suffix(".old")?
                .parse()
                .ok()?;
            Some((at, e.path()))
        })
        .collect()
}

/// Makes a data folder from a backup: the database into `<data>/nex`, at
/// the last commit the backup holds, the master secret beside it, and the
/// audit files. The secret comes from `secret` (the file `wasp secret
/// export` wrote), else from the backup itself (backups made before they
/// stopped keeping it).
/// Revocations the backup holds after the point it goes to are applied
/// again when the restored database first opens. What was done after the
/// backup was made it doesn't hold: accounts removed since, and access
/// taken away since, come back.
///
/// # Errors
///
/// When `<data>/nex` is not empty, a `gate.key` already there differs from
/// the one given, the database opens only with a master secret and none
/// was given, or the backup fails nex-db's checks.
pub fn restore(backup: &Path, data: &Path, secret: Option<&Path>) -> Result<Restored, String> {
    restore_into(backup, data, secret, false, None, false)
}

/// What a restore did: what it says, and each original the restored
/// database names whose file the backup doesn't hold (empty when there's
/// none). A restore with originals missing, or not checked, is not a clean
/// one: `wasp restore` exits with its own code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// What the restore did, in a line.
    pub said: String,
    /// The originals without their files, by realm, as the backup check
    /// names them.
    pub missing: Vec<String>,
    /// The files the backup's own marks name as missing (`<store>/<key>`,
    /// or `<store>/*` for a whole store).
    pub named_missing: Vec<String>,
    /// The checks of originals that couldn't run, with why (the restored
    /// database didn't open for them, or a store couldn't be read). The
    /// database is in place all the same.
    pub unchecked: Vec<String>,
    /// Why the restored database didn't open here, when it didn't for a
    /// reason other than damage (which refuses the restore): nothing in it
    /// was checked. It is in place all the same.
    pub not_opened: Option<String>,
    /// The commits left out of a restore taken short with `--up-to`
    /// ([`restore_up_to`]), and what that means.
    pub short: Option<String>,
    /// What the data folder had already at the top (a file or folder of
    /// the same name as one the restore made, `audit.log` say), left as it
    /// was. Not a loss: the restore is whole all the same.
    pub kept: Vec<String>,
}

impl Restored {
    /// Whether the restore is in place and whole, as far as it checked.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.missing.is_empty()
            && self.named_missing.is_empty()
            && self.unchecked.is_empty()
            && self.not_opened.is_none()
            && self.short.is_none()
    }
}

impl std::fmt::Display for Restored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.said)?;
        if !self.kept.is_empty() {
            write!(f, "\nkept as it was: {}", self.kept.join(", "))?;
        }
        for m in &self.missing {
            write!(f, "\nmissing: {m}")?;
        }
        for m in &self.named_missing {
            write!(f, "\nmissing, as the backup's marks say: {m}")?;
        }
        for why in &self.unchecked {
            write!(f, "\nnot checked: {why}")?;
        }
        if let Some(short) = &self.short {
            write!(f, "\nnot in it: {short}")?;
        }
        Ok(())
    }
}

/// Makes a data folder from a backup like [`restore`], with the master
/// secret read where it is and no copy of it written: the restored database
/// is opened with the key that comes from `secret`, to show it is the right
/// one, and closed again. The new folder then opens only with `[auth]
/// secret` naming that same file. Made for rehearsing a restore on a copy
/// beside a running site, where a second copy of the secret would be one
/// more place it could leak from.
///
/// # Errors
///
/// When `secret` is not a file, `<data>/nex` is not empty, `<data>` already
/// holds a `gate.key`, the backup fails nex-db's checks, or the restored
/// database does not open with the key from `secret` (the restored
/// database is removed again then).
pub fn restore_secret_in_place(
    backup: &Path,
    data: &Path,
    secret: &Path,
) -> Result<Restored, String> {
    restore_into(backup, data, Some(secret), true, None, false)
}

/// A restore like [`restore`] (or [`restore_secret_in_place`] with
/// `in_place`) of a backup whose log ends short of the commit its last
/// finished backup reached: taken only up to `up_to`, which must be the
/// commit it does reach, as the refusal without it names. The result says
/// which commits are not in it. Never for a backup that isn't short.
///
/// # Errors
///
/// As [`restore`], and when the backup isn't short or `up_to` isn't the
/// commit it reaches.
pub fn restore_up_to(
    backup: &Path,
    data: &Path,
    secret: Option<&Path>,
    in_place: bool,
    up_to: u64,
) -> Result<Restored, String> {
    restore_into(backup, data, secret, in_place, Some(up_to), false)
}

/// Any of the restores above, and with `trust_unmarked`
/// (`--trust-unmarked-copy`), of a backup nex-db can't vouch for that wasp
/// can't either: one started before nex-db vouched for backups, a copy
/// put aside at an upgrade whose mark is gone or doesn't check, or a
/// damaged copy cut at its damage. Everything in it is taken as it is, so
/// only for a copy a person knows nobody else could change. A copy put
/// aside at an upgrade whose mark checks needs no such word.
///
/// # Errors
///
/// As [`restore_up_to`].
pub fn restore_with(
    backup: &Path,
    data: &Path,
    secret: Option<&Path>,
    in_place: bool,
    up_to: Option<u64>,
    trust_unmarked: bool,
) -> Result<Restored, String> {
    restore_into(backup, data, secret, in_place, up_to, trust_unmarked)
}

/// Whether the restore of `from` (a backup of `kind`) takes it with nothing
/// authenticated, and what it says about that: a copy put aside at an
/// upgrade whose mark checks under the master secret (`master`), or any
/// copy a person vouches for. Refused for a copy put aside at an upgrade
/// whose mark doesn't check, unless vouched for.
fn trust_of(
    from: &Path,
    kind: Kind,
    master: Option<&Path>,
    trust_unmarked: bool,
) -> Result<Option<String>, String> {
    let vouched = || {
        crate::events::warn_always(format!(
            "restore: {} is taken with nothing in it checked (--trust-unmarked-copy)",
            from.display()
        ));
        "taken as it is, nothing in it checked, on your word (--trust-unmarked-copy)".to_owned()
    };
    if !marked(from, kind) {
        return Ok(trust_unmarked.then(vouched));
    }
    let checked = match master {
        None if from.join("auth").join("keys").exists() => Err(format!(
            "{} is a copy put aside at an upgrade of a database on its own key file, which wasp writes no mark for",
            from.display()
        )),
        None => Err(format!(
            "{} is a copy put aside at an upgrade: its mark is checked with the master secret, and none was given (--secret <the file `wasp secret export` wrote>)",
            from.display()
        )),
        Some(m) => crate::secret::read(m)
            .and_then(|s| crate::secret::derive(&s, crate::secret::DATABASE_KEY))
            .and_then(|k| crate::upgrade_mark::key_of(&k))
            .and_then(|k| crate::upgrade_mark::check(from, &k)),
    };
    match checked {
        Ok(at) => Ok(Some(format!(
            "from the copy put aside at the upgrade, its mark checked ({})",
            set_aside_since(Some(at))
        ))),
        Err(_) if trust_unmarked => Ok(Some(vouched())),
        Err(why) => Err(format!("{why}. Nothing was restored. See {VOUCH_STEPS}")),
    }
}

fn restore_into(
    backup: &Path,
    data: &Path,
    secret: Option<&Path>,
    in_place: bool,
    up_to: Option<u64>,
    trust_unmarked: bool,
) -> Result<Restored, String> {
    let (from, kind) = database_in(backup)?;
    // Held to the end: no pass writes the folder while it is read.
    let _lock = lock_for_reading(backup, kind)?;
    let into = data.join("nex");
    empty_or_none(&into)?;
    let key = match secret {
        Some(s) if !s.is_file() => return Err(format!("{}: no such file", s.display())),
        Some(s) => Some(s.to_path_buf()),
        // A set-aside copy keeps no key: its backup folder might.
        None => std::iter::once(backup)
            .chain(
                matches!(
                    kind,
                    Kind::SetAside | Kind::Unreadable | Kind::BeforeUpgrade
                )
                .then(|| beside(backup, kind)),
            )
            .map(|b| b.join("gate.key"))
            .find(|k| k.exists()),
    };
    let key_to = data.join("gate.key");
    if in_place && key_to.exists() {
        return Err(format!(
            "{} is there already: a restore that leaves the secret in place goes into a folder without one",
            key_to.display()
        ));
    }
    if let Some(key) = &key
        && key_to.exists()
    {
        let same = std::fs::read(key).ok() == std::fs::read(&key_to).ok();
        if !same {
            return Err(format!(
                "{} is there already and is not {}: move it away first",
                key_to.display(),
                key.display()
            ));
        }
    }
    let master = key
        .clone()
        .or_else(|| key_to.exists().then(|| key_to.clone()));
    // A copy put aside at an upgrade is copied into the restore's own
    // folder first, its mark checked there, and restored from that copy:
    // nothing can change between the check and the restore, and nex-db's
    // restore, which writes in the backup it reads, leaves the copy aside
    // as it was. Refusals that need no reading come first.
    let early = if !marked(&from, kind) || master.is_none() {
        Some(trust_of(&from, kind, master.as_deref(), trust_unmarked)?)
    } else {
        None
    };
    let point = point_of(backup, kind)?;
    // A data folder this restore makes, it removes again when it fails
    // with nothing in it.
    let made_data = !data.exists();
    std::fs::create_dir_all(data).map_err(|e| format!("{}: {e}", data.display()))?;
    private(data);
    // Everything is made in a folder of the restore's own beside `nex` and
    // moved in last, the database after the rest: a restore that fails or
    // is stopped part way leaves no `nex`, and a start refuses to open a
    // new one while this folder is there. Made here, so it is ours to
    // remove.
    let staging = data.join(format!("{RESTORING}{}", now_millis()));
    std::fs::create_dir(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    private(&staging);
    let mut moved = Vec::new();
    let source = staging.join("source");
    let outcome = (|| -> Result<Restored, String> {
        let (from_used, trust) = match early {
            Some(t) => (from.clone(), t),
            None => {
                copy_folder(&from, &source)?;
                let t =
                    trust_of(&source, kind, master.as_deref(), trust_unmarked).map_err(|e| {
                        e.replace(&source.display().to_string(), &from.display().to_string())
                    })?;
                (source.clone(), t)
            }
        };
        let staged = Staged {
            backup,
            from: &from_used,
            kind,
            point: &point,
            key: key.as_deref(),
            key_to: &key_to,
            in_place,
            up_to,
            trust: trust.as_deref(),
            source_copy: (from_used == source).then_some(source.as_path()),
        };
        staged.restore(&staging, data, &into, &mut moved)
    })();
    match outcome {
        Ok(done) => Ok(done),
        Err(why) => {
            let removed = match std::fs::remove_dir_all(&staging) {
                Ok(()) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => Some(format!(
                    "{} is left, and could not be removed: {e}; delete it before a restore into this folder or a start of it, and know it may hold a copy of the master secret",
                    staging.display()
                )),
            };
            if made_data && moved.is_empty() && removed.is_none() {
                let _ = std::fs::remove_dir(data);
            }
            let stays = if moved.is_empty() {
                None
            } else {
                let names: Vec<String> = moved
                    .iter()
                    .map(|n| {
                        if n == "gate.key" {
                            "gate.key (a copy of the master secret)".to_owned()
                        } else {
                            n.clone()
                        }
                    })
                    .collect();
                Some(format!(
                    "moved into {} already and left there: {}; the database was not moved in, and a restore again into the same folder adds to them",
                    data.display(),
                    names.join(", ")
                ))
            };
            Err(match (removed, stays) {
                (None, None) => format!("{why} (nothing was left)"),
                (left, stays) => format!(
                    "{why} ({})",
                    left.into_iter().chain(stays).collect::<Vec<_>>().join("; ")
                ),
            })
        }
    }
}

/// The start of the name of a restore's own folder beside `nex`.
pub(crate) const RESTORING: &str = "nex.restoring-";

/// Fine when `dir` is not there or is empty; anything else, a folder that
/// can't be read included, is refused.
fn empty_or_none(dir: &Path) -> Result<(), String> {
    match dir.read_dir() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "{} can't be read ({e}): restore into a new folder, never over a database",
            dir.display()
        )),
        Ok(mut d) => match d.next() {
            None => Ok(()),
            Some(_) => Err(format!(
                "{} is not empty: restore into a new folder, never over a database",
                dir.display()
            )),
        },
    }
}

fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

#[cfg(test)]
thread_local! {
    /// Run just before a restore moves its folder into place.
    static BEFORE_MOVE: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

/// What a restore works from.
struct Staged<'a> {
    backup: &'a Path,
    from: &'a Path,
    kind: Kind,
    point: &'a RestorePoint,
    key: Option<&'a Path>,
    key_to: &'a Path,
    in_place: bool,
    /// The commit to stop at in a backup whose log is short of its mark.
    up_to: Option<u64>,
    /// When the backup is taken with nothing authenticated: what the
    /// restore says about why ([`trust_of`]).
    trust: Option<&'a str>,
    /// The restore's own copy of the backup, in its folder, that `from`
    /// is: removed once the database is restored from it.
    source_copy: Option<&'a Path>,
}

impl Staged<'_> {
    /// Makes the restore in `staging` (the database in `nex`, the master
    /// secret, the audit files and the files sent in chat beside it), then
    /// moves it into `data`, the database last as `into`.
    fn restore(
        &self,
        staging: &Path,
        data: &Path,
        into: &Path,
        moved: &mut Vec<String>,
    ) -> Result<Restored, String> {
        let db = staging.join("nex");
        let trusted = self.trust.is_some();
        let (at, checked) =
            restore_to(self.from, &db, self.point, self.backup, self.kind, trusted)?;
        if let Some(copy) = self.source_copy {
            std::fs::remove_dir_all(copy).map_err(|e| format!("{}: {e}", copy.display()))?;
        }
        let secret_arg = match (self.key, self.in_place) {
            (Some(k), true) => format!(" --secret-in-place {}", k.display()),
            (Some(k), false) => format!(" --secret {}", k.display()),
            (None, _) => String::new(),
        };
        let again = format!(
            "wasp restore {} {}{secret_arg} --up-to {at}",
            self.backup.display(),
            data.display()
        );
        let short = reached(self.backup, &checked, at, self.up_to, Some(&again))?;
        // A database whose key comes from the master secret opens with
        // nothing else: without it the restore is no use.
        if self.key.is_none() && !self.key_to.exists() && !db.join("auth").join("keys").exists() {
            return Err(
                "this backup's database opens only with its master secret: run again with --secret <the file `wasp secret export` wrote>"
                    .to_owned(),
            );
        }
        let master = self
            .key
            .map(Path::to_path_buf)
            .or_else(|| self.key_to.exists().then(|| self.key_to.to_path_buf()));
        // Taken with nothing authenticated: nex-db is told to accept the
        // database restored, so that it opens.
        if trusted {
            let key = match &master {
                Some(m) => Some(
                    crate::secret::read(m)
                        .and_then(|s| crate::secret::derive(&s, crate::secret::DATABASE_KEY))?,
                ),
                None => None,
            };
            crate::nex::reauthenticate_restored(&db, key.as_deref())
                .map_err(|e| format!("the restored database was not accepted: {e}"))?;
        }
        // A wrong master secret refuses here, before any copy of it is
        // written.
        let checked = check_restored(self.backup, &db, master.as_deref(), &self.point.missing)?;
        let said = match self.key {
            Some(_) if self.in_place => {
                "with the master secret where it is (no copy written: set [auth] secret to it)"
            }
            Some(_) if self.key_to.exists() => "with the master secret already there",
            Some(key) => {
                crate::secret::copy(key, &staging.join("gate.key"))?;
                "and its master secret"
            }
            None if self.key_to.exists() => "with the master secret already there",
            None => {
                "without a master secret (none was given: open forms and remembered devices start again)"
            }
        };
        // A backup put aside before a one-way change holds the database
        // only, or the files sent in chat with it: the audit files, and the
        // files when it has none, come from the backups beside it, which
        // the change did not touch.
        let beside = beside(self.backup, self.kind);
        let audit = crate::audit::restore(beside, staging)?;
        let blobs = if self.backup.join("blobs").exists() {
            restore_blobs(self.backup, staging)?
        } else {
            restore_blobs(beside, staging)?
        };
        sync_parent(&db);
        sync_parent(staging);
        // Nothing may have come into `nex` since the first look: if it has,
        // it is left alone, and nothing is moved in.
        empty_or_none(into)?;
        let mut kept = Vec::new();
        let not_copied = move_beside(staging, data, moved, &mut kept)?;
        // On the disk before `nex` is: a power cut can't leave the database
        // in place and these gone.
        sync_parent(data);
        let blobs_in = data.join("blobs");
        sync_parent(&blobs_in);
        for realm in std::fs::read_dir(&blobs_in).into_iter().flatten().flatten() {
            sync_parent(&realm.path());
        }
        #[cfg(test)]
        if let Some(hook) = BEFORE_MOVE.with(std::cell::Cell::get) {
            hook(into);
        }
        empty_or_none(into)?;
        if into.exists() {
            // Empty: a folder can't be renamed over one everywhere.
            std::fs::remove_dir(into).map_err(|e| format!("{}: {e}", into.display()))?;
        }
        std::fs::rename(&db, into).map_err(|e| {
            format!(
                "{} could not be moved into place as {}: {e}",
                db.display(),
                into.display()
            )
        })?;
        sync_parent(data);
        // Only what `data` had already is left in it.
        let _ = std::fs::remove_dir_all(staging);
        let point = self.point;
        let cut = if point.cut_short || point.unsure || point.unmarked || !point.missing.is_empty()
        {
            format!(" ({})", point.describe())
        } else {
            String::new()
        };
        let since = if self.kind == Kind::Folder {
            String::new()
        } else {
            format!("; {}", set_aside_since(point.made_at))
        };
        let since = match self.trust {
            Some(t) => format!("{since}; {t}"),
            None => since,
        };
        Ok(Restored {
            said: format!(
                "restored {} into {}{cut}, {said}, with {audit} audit file(s) and {blobs} file(s) sent in chat{since}",
                self.backup.display(),
                into.display()
            ),
            missing: checked.missing.into_iter().chain(not_copied).collect(),
            named_missing: point.missing.clone(),
            unchecked: checked.unchecked,
            not_opened: checked.not_opened,
            short,
            kept,
        })
    }
}

/// Moves what a restore made in `staging`, but its database, into `data`,
/// each name it moved into `moved`. A file `data` has already stays as it
/// is, named in `kept`, and into a store's folder already there only the
/// files it lacks are copied: a restore adds, and never deletes what is
/// newer than the backup. The files that couldn't be copied are returned,
/// named.
fn move_beside(
    staging: &Path,
    data: &Path,
    moved: &mut Vec<String>,
    kept: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    let mut not_copied = Vec::new();
    let entries = std::fs::read_dir(staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == "nex" {
            continue;
        }
        let to = data.join(&name);
        if name == "blobs" && to.is_dir() {
            for realm in std::fs::read_dir(entry.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let realm_to = to.join(realm.file_name());
                let shown = format!("blobs/{}", realm.file_name().to_string_lossy());
                if realm_to.exists() {
                    // Named before any file goes in: an error part way
                    // through the copy still says the store has some.
                    moved.push(shown.clone());
                    let from =
                        crate::blob::LocalFiles::open(&realm.path()).map_err(|e| e.to_string())?;
                    let into =
                        crate::blob::LocalFiles::open(&realm_to).map_err(|e| e.to_string())?;
                    let copied =
                        crate::blob::copy_new_files(&from, &into).map_err(|e| e.to_string())?;
                    not_copied.extend(copied.failed.into_iter().map(|(file, why)| {
                        format!("{shown}: {file:?} from the backup could not be copied in: {why}")
                    }));
                } else {
                    std::fs::rename(realm.path(), &realm_to)
                        .map_err(|e| format!("{}: {e}", realm_to.display()))?;
                    moved.push(shown);
                }
            }
            continue;
        }
        if to.exists() {
            kept.push(name.to_string_lossy().into_owned());
            continue;
        }
        std::fs::rename(entry.path(), &to).map_err(|e| format!("{}: {e}", to.display()))?;
        moved.push(name.to_string_lossy().into_owned());
    }
    Ok(not_copied)
}

/// When `dir` (a database's folder) is not there or is empty, and a
/// restore into it didn't finish (`wasp restore`'s own folder beside it,
/// or `wasp rollback` stopped between its two moves), why it mustn't be
/// made anew.
pub(crate) fn unfinished_restore(dir: &Path) -> Option<String> {
    if empty_or_none(dir).is_err() {
        return None;
    }
    let parent = dir.parent()?;
    let name = dir.file_name()?.to_string_lossy().into_owned();
    let start = format!("{name}.{}", RESTORING.trim_start_matches("nex."));
    let rollback = format!("{name}.restoring");
    let beside: Vec<String> = std::fs::read_dir(parent)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    if let Some(left) = beside.iter().find(|n| n.starts_with(&start)) {
        return Some(format!(
            "{} is missing or empty, and a restore into it didn't finish ({} is left, and may hold a copy of the master secret): delete that folder and run the restore again",
            dir.display(),
            parent.join(left).display()
        ));
    }
    if beside.contains(&rollback) {
        // The database `wasp rollback` moved aside: `<name>.<change>-<secs>`.
        let aside = beside
            .iter()
            .filter(|n| {
                n.strip_prefix(&format!("{name}."))
                    .and_then(|rest| rest.rsplit_once('-'))
                    .is_some_and(|(what, secs)| {
                        CHANGES.iter().any(|c| c.done == what)
                            && !secs.is_empty()
                            && secs.bytes().all(|b| b.is_ascii_digit())
                    })
            })
            .max_by_key(|n| n.rsplit_once('-').and_then(|(_, s)| s.parse::<u64>().ok()));
        let restored = parent.join(&rollback);
        return Some(match aside {
            Some(aside) => format!(
                "{} is missing or empty: `wasp rollback` stopped between moving the database aside ({}) and moving the one from before the upgrade in ({}). Move {} to {} to finish the rollback, or move {} back to {} to undo it",
                dir.display(),
                parent.join(aside).display(),
                restored.display(),
                restored.display(),
                dir.display(),
                parent.join(aside).display(),
                dir.display()
            ),
            None => format!(
                "{} is missing or empty, and `wasp rollback` left {} beside it: move that to {} to finish the rollback",
                dir.display(),
                restored.display(),
                dir.display()
            ),
        });
    }
    None
}

/// What a look at a restored database found: the originals whose files
/// the backup lacks and its marks don't name, and the checks that couldn't
/// run, with why.
#[derive(Debug, Default)]
struct Checked {
    missing: Vec<String>,
    unchecked: Vec<String>,
    /// Why the restored database didn't open, when it didn't for a reason
    /// other than damage: nothing in it was checked.
    not_opened: Option<String>,
}

#[cfg(test)]
thread_local! {
    /// Makes the restored database's open for the check fail.
    static FAIL_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Opens the restored database in `db`, with the key from the master
/// secret in `master` when there is one, checks its originals against the
/// backup's files as [`verify`] does, and closes it. A refusal only when
/// the master secret doesn't open it; any other failure to open is a check
/// that couldn't run, and the database stays.
fn check_restored(
    backup: &Path,
    db: &Path,
    master: Option<&Path>,
    named: &[String],
) -> Result<Checked, String> {
    let key = match master {
        Some(s) => Some(crate::secret::derive(
            &*crate::secret::read(s)?,
            crate::secret::DATABASE_KEY,
        )?),
        None => None,
    };
    let mut checked = Checked::default();
    #[cfg(test)]
    if FAIL_OPEN.with(std::cell::Cell::get) {
        checked.not_opened = Some("a failure made for a test".to_owned());
        return Ok(checked);
    }
    let opened = match crate::nex::NexDb::open_restored(db, key.as_deref()) {
        Ok(opened) => opened,
        // A wrong secret: named by its file, not by the staging folder the
        // database was in (which is gone by the time this is read).
        Err(e) if e.message().contains(crate::nex::SECRET_REFUSED) => {
            return Err(match master {
                Some(s) => format!(
                    "the restored database did not open with {}: {}",
                    s.display(),
                    crate::nex::SECRET_REFUSED
                ),
                None => format!("the restored database did not open: {e}"),
            });
        }
        // Damaged: refused, and nothing is put in place.
        Err(e) if e.is_damage() => return Err(opens_damaged(backup, &e)),
        Err(e) => {
            checked.not_opened = Some(e.to_string());
            return Ok(checked);
        }
    };
    let (realms, _) = opened.collections();
    for realm in &realms {
        let found = crate::nex::NexAuth::new(opened.clone())
            .in_realm(realm)
            .map_err(|e| format!("realm {realm}: {e}"))
            .and_then(|auth| {
                originals_with_files(backup, master, realm, &auth, named, &senders(&auth))
            });
        match found {
            Ok((_, _, Some(unnamed))) => checked.missing.push(unnamed),
            Ok(_) => {}
            Err(why) => checked.unchecked.push(why),
        }
    }
    opened
        .close(Duration::from_secs(30))
        .map_err(|held| format!("the restored database did not close: {held} handle(s) held"))?;
    Ok(checked)
}

/// What a restore of a copy set aside, made at `made_at` (unix seconds,
/// when known), brings back: everything done after it, removals too.
fn set_aside_since(made_at: Option<u64>) -> String {
    let when = made_at.map_or_else(
        || "a time not known".to_owned(),
        |at| crate::site_account::when(std::time::UNIX_EPOCH + std::time::Duration::from_secs(at)),
    );
    format!(
        "this copy was made at {when}: accounts removed after that are back, and so is access taken away since (bans, password changes, signed-out sessions); remove or change them again"
    )
}

/// What kind of folder a backup to restore is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A backup folder (`backup.path`), its database in `nex`.
    Folder,
    /// A folder put aside before a one-way change, which names the backup
    /// in it that undoes the last upgrade.
    Change,
    /// A database backup put aside as `nex.<time>.old` in a backup folder
    /// when a new base began.
    SetAside,
    /// A database backup put aside as `nex.<time>.unreadable` because it
    /// didn't restore whole: read as a set-aside copy, and every refusal
    /// of it names the steps that get its finished backups back.
    Unreadable,
    /// A database backup put aside as `nex.<time>.before-upgrade` because
    /// the database's nex-db no longer adds to it: restored only with its
    /// mark checked ([`crate::upgrade_mark`]), or when a person vouches for
    /// it.
    BeforeUpgrade,
}

/// The folder that holds the audit files and the files sent in chat for
/// the backup in `backup`: the backup folder around it, for the kinds put
/// aside.
fn beside(backup: &Path, kind: Kind) -> &Path {
    match kind {
        Kind::Folder => backup,
        Kind::Change | Kind::SetAside | Kind::Unreadable | Kind::BeforeUpgrade => {
            backup.parent().unwrap_or(backup)
        }
    }
}

/// Where a restore of the backup in `backup` goes up to.
fn point_of(backup: &Path, kind: Kind) -> Result<RestorePoint, String> {
    match kind {
        Kind::Folder => restore_point(backup),
        // The backup its RESTORE names, up to its own marks, which went
        // with it.
        Kind::Change => Ok(
            to_restore(backup).map_or_else(RestorePoint::default, |from| set_aside_point(&from))
        ),
        Kind::SetAside | Kind::Unreadable | Kind::BeforeUpgrade => Ok(set_aside_point(backup)),
    }
}

/// The database backup in the backup folder `backup`, and what kind of
/// folder it is.
fn database_in(backup: &Path) -> Result<(PathBuf, Kind), String> {
    let name = backup.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let kind = if crate::format::by_aside(name).is_some() {
        Kind::Change
    } else if name
        .strip_prefix("nex.")
        .and_then(|n| n.strip_suffix(".old"))
        .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
    {
        Kind::SetAside
    } else if unreadable_name(name) {
        Kind::Unreadable
    } else if before_upgrade_name(name)
        || (backup.join("BACKUP").exists() && backup.join(crate::upgrade_mark::MARK).exists())
    {
        // Also the copy marked in place, given by its own folder.
        Kind::BeforeUpgrade
    } else {
        Kind::Folder
    };
    // A change's folder holds every backup from before it: the one that
    // undoes the last upgrade that made it is the one its RESTORE names.
    let from = match kind {
        Kind::Change => to_restore(backup).ok_or_else(|| {
            format!(
                "{}: the last upgrade found no backup to put there (RESTORE says none)",
                backup.display()
            )
        })?,
        Kind::SetAside | Kind::Unreadable | Kind::BeforeUpgrade => backup.to_path_buf(),
        Kind::Folder => backup.join("nex"),
    };
    if !from.join("BACKUP").exists() {
        let upgrade = if kind == Kind::Folder {
            before_upgrade_advice(backup)
                .map(|a| format!(". {a}"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        return Err(format!(
            "{} holds no backup (no {}/BACKUP){upgrade}",
            backup.display(),
            from.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    // The copy from before an upgrade, marked, where the newest backup
    // belongs (a pass stopped before it was put aside, or put back by
    // hand): never taken for the newest backup.
    if kind == Kind::Folder && from.join(crate::upgrade_mark::MARK).exists() {
        return Err(format!(
            "{} is not a backup made since the upgrade: it is the copy from before it, marked by wasp at {}. The next backup pass puts it aside and begins a new base. To restore that copy all the same, give its own folder: wasp restore {} <new data folder> --secret <the file `wasp secret export` wrote>",
            from.display(),
            crate::upgrade_mark::made_at(&from).map_or_else(
                || "a time not known".to_owned(),
                |at| crate::site_account::when(
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(at)
                )
            ),
            from.display()
        ));
    }
    Ok((from, kind))
}

/// Checks that the backup in `backup` restores and opens, without making a
/// data folder: the database is restored into a new temporary folder,
/// opened with the key derived from the master secret read where it is
/// (`secret`, never copied or written anywhere), every realm's accounts and
/// every content space read, and the folder removed after, whatever
/// happened. What it found, in counts.
///
/// # Errors
///
/// When the backup fails nex-db's checks, the database doesn't open with
/// the secret given (or without one, when none was), or a realm or space
/// can't be read.
pub fn verify(backup: &Path, secret: Option<&Path>) -> Result<String, String> {
    verify_with(backup, secret, false)
}

/// [`verify`], and with `trust_unmarked` (`--trust-unmarked-copy`) of a
/// backup neither nex-db nor wasp can vouch for, as [`restore_with`] takes
/// one: a damaged copy cut at its damage, say.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_with(
    backup: &Path,
    secret: Option<&Path>,
    trust_unmarked: bool,
) -> Result<String, String> {
    let (scratch, db, point) = open_restored(backup, secret, false, trust_unmarked)?;
    let read = read_restored(&db)?;
    let mut found = Vec::new();
    for (realm, line) in &read.realms {
        found.push(line.clone());
        let auth = crate::nex::NexAuth::new(db.clone())
            .in_realm(realm)
            .map_err(|e| format!("realm {realm}: {e}"))?;
        let who = senders(&auth);
        let (originals, named, unnamed) =
            originals_with_files(backup, secret, realm, &auth, &point.missing, &who)?;
        if let Some(unnamed) = unnamed {
            return Err(unnamed);
        }
        if named > 0 {
            found.push(format!(
                "{realm} {originals} original(s), each with its file but the {named} named missing below"
            ));
        } else if originals > 0 {
            found.push(format!(
                "{realm} {originals} original(s), each with its file"
            ));
        }
    }
    drop(db);
    let at = scratch.scratch.0.display().to_string();
    drop(scratch);
    Ok(format!(
        "{} restores and opens{}: {} realm(s) read ({}), {} content space(s) read; the copy in {at} is removed, and no key was written. {}",
        backup.display(),
        if secret.is_some() {
            " with the master secret"
        } else {
            ""
        },
        read.realms.len(),
        found.join(", "),
        read.spaces,
        capitalize(&point.describe())
    ))
}

/// Each account's email by its id, to say who sent an original; none
/// when the accounts can't be read.
fn senders(auth: &crate::nex::NexAuth) -> HashMap<u128, String> {
    auth.account_rows()
        .map(|rows| rows.into_iter().map(|r| (r.user.0, r.identifier)).collect())
        .unwrap_or_default()
}

/// The most missing originals a check names, the rest counted.
const NAMED_MOST: usize = 20;

/// How many of `realm`'s originals (not deleted) the restored database
/// names, and how many of them lack their file in the backup's copy and
/// are among the files the restore point names as missing (`missing`, as
/// `<store>/<key>` or `<store>/*`). Any other record whose file the copy
/// lacks fails the check, whatever left it so; it names them, with the
/// account that sent each when the database knows it.
fn originals_with_files(
    backup: &Path,
    secret: Option<&Path>,
    realm: &str,
    records: &dyn crate::originals::OriginalRecords,
    missing: &[String],
    who: &HashMap<u128, String>,
) -> Result<(usize, usize, Option<String>), String> {
    let live: Vec<_> = records
        .originals()
        .map_err(|e| format!("realm {realm}: originals: {e}"))?
        .into_iter()
        .filter(|o| o.deleted_ms.is_none())
        .collect();
    if live.is_empty() {
        return Ok((0, 0, None));
    }
    let store_name = format!("{realm}.originals");
    let all = format!("{store_name}/*");
    let named = |o: &crate::originals::Original| {
        let one = format!("{store_name}/{}", o.key);
        missing.iter().any(|m| *m == one || *m == all)
    };
    // A folder put aside takes its files from beside it.
    let (_, kind) = database_in(backup)?;
    let beside = beside(backup, kind);
    let base = if backup.join("blobs").exists() {
        backup
    } else {
        beside
    };
    let dir = base.join("blobs").join(&store_name);
    if !dir.is_dir() {
        if live.iter().all(named) {
            return Ok((live.len(), live.len(), None));
        }
        let unnamed = format!(
            "realm {realm}: the backup names {} original(s) and holds none of their files ({} is missing)",
            live.len(),
            dir.display()
        );
        return Ok((
            live.len(),
            live.iter().filter(|o| named(o)).count(),
            Some(unnamed),
        ));
    }
    let keys = match secret {
        Some(s) => Some(Arc::new(crate::blob::BlobKeys::from_master(
            &*crate::secret::read(s)?,
        )?)),
        None => None,
    };
    // Read as it is: a pass may be copying into this folder right now.
    let files = crate::blob::ReadOnlyFiles::open(&dir).map_err(|e| e.to_string())?;
    let (mut unnamed, mut known) = (Vec::new(), 0);
    for o in &live {
        if !files
            .holds(keys.as_deref(), &o.blob)
            .map_err(|e| format!("realm {realm}: {e}"))?
        {
            if named(o) {
                known += 1;
            } else {
                unnamed.push(match o.by.and_then(|by| who.get(&by)) {
                    Some(email) => format!("{} (sent by {email})", o.key),
                    None => o.key.to_string(),
                });
            }
        }
    }
    if !unnamed.is_empty() {
        let shown = unnamed.len().min(NAMED_MOST);
        let more = if unnamed.len() > shown {
            format!(" and {} more", unnamed.len() - shown)
        } else {
            String::new()
        };
        let said = format!(
            "realm {realm}: {} of {} original(s) the backup names have no file in it, and its marks don't name them as missing: {}{more}",
            unnamed.len(),
            live.len(),
            unnamed[..shown].join(", ")
        );
        return Ok((live.len(), known, Some(said)));
    }
    Ok((live.len(), known, None))
}

/// What one backup pass did: the database's backup (an error when any
/// step that a restore relies on failed), the audit files copied, each
/// realm whose files could not be copied, with why, whether it finished
/// whole, and where a restore of the folder goes now.
#[doc(hidden)]
#[derive(Debug)]
pub struct Pass {
    /// The database's backup, or why the backup isn't whole.
    pub made: Result<Made, String>,
    /// The audit files copied, when there are any to copy.
    pub audit: Option<Result<usize, String>>,
    /// Realms whose files were not all copied or tidied, and why.
    pub blobs: Vec<(String, String)>,
    /// Every step was done and every file copied and checked.
    pub finished: bool,
    /// Where a restore of the folder goes after this pass, or why it can't.
    pub point: Result<RestorePoint, String>,
    /// Stores held, nothing deleted from them, with why and how many files.
    pub held: Vec<(String, String, usize)>,
    /// Stores with files the site no longer lists that records still name,
    /// with how many (kept).
    pub kept: Vec<(String, usize)>,
    /// Not run: a restore or check held the folder ([`LOCK`]), and this one
    /// isn't counted as a failure yet (`made` says why).
    pub skipped: bool,
    /// Cut short by the stop ([`Cut`]): not a failure. Its running mark
    /// stays, and the next pass, after the next start, finishes the copy.
    pub cut_short: bool,
}

/// One backup into `to`, as the running site makes them, without the log:
/// marked as running, the database, the audit files, the files (only
/// added), each new original checked in the copy, marked finished or
/// ended, and only then each store's copy tidied ([`tidy_files`]: a file
/// gone from the site waits a week, a sudden loss is held) and old
/// set-aside backups pruned. A stop
/// anywhere before the finish mark leaves a folder that restores to the
/// last backup that ran to its end. A pass that ran to its end with files
/// it could not copy or check names them in [`ENDED`], and a restore goes
/// to its last commit without them. Any pass that didn't finish whole
/// counts in `backup_failures`, which goes back to 0 only when one does,
/// and so does a pass that holds a store.
#[doc(hidden)]
pub fn back_up_once(
    db: &NexDb,
    to: &Path,
    audit: Option<&Path>,
    blobs: &Blobs,
    originals: &crate::originals::OriginalStores,
) -> Pass {
    back_up_once_at(db, to, audit, blobs, originals, now_secs(), &Cut::default())
}

/// [`back_up_once`] that stops at its next safe point once `cut` is due.
pub(crate) fn back_up_once_cut(
    db: &NexDb,
    to: &Path,
    audit: Option<&Path>,
    blobs: &Blobs,
    originals: &crate::originals::OriginalStores,
    cut: &Cut,
) -> Pass {
    back_up_once_at(db, to, audit, blobs, originals, now_secs(), cut)
}

/// [`back_up_once`] at `now` (Unix seconds), the time the copy's clock for
/// files gone from the site reads.
fn back_up_once_at(
    db: &NexDb,
    to: &Path,
    audit: Option<&Path>,
    blobs: &Blobs,
    originals: &crate::originals::OriginalStores,
    now: u64,
    cut: &Cut,
) -> Pass {
    if cut.due() {
        // The stop came first: nothing begun, nothing counted.
        return Pass {
            made: Err(CUT_SHORT.to_owned()),
            audit: None,
            blobs: Vec::new(),
            finished: false,
            point: restore_point(to),
            held: Vec::new(),
            kept: Vec::new(),
            skipped: false,
            cut_short: true,
        };
    }
    // The folder's lock for the whole pass: no restore or check reads it
    // meanwhile.
    let _lock = match lock_for_pass(to) {
        PassLock::Held(file) => Some(file),
        PassLock::Unlocked => None,
        PassLock::Busy(why) => return not_run(to, why, true),
        PassLock::Failed(why) => return not_run(to, why, false),
    };
    SKIPPED.store(0, Ordering::Relaxed);
    // What each store held before the database's backup: a file gone only
    // since then may still be named by it, so it stays in the copy.
    let listed_before: Vec<Option<std::collections::HashSet<crate::blob::Name>>> = blobs
        .iter()
        .map(|(_, store)| crate::blob::names(store.as_ref()).ok())
        .collect();
    // Marked before the database's backup, unmarked once the files are
    // in: a restore never trusts a backup cut short in between.
    let mut unreadable = None;
    let mut made = mark_running(to, db).and_then(|old| {
        unreadable = old;
        make(db, to)
    });
    if let (Some(old), Ok(m)) = (&unreadable, &mut made)
        && m.set_aside.is_none()
    {
        m.set_aside = Some(old.clone());
    }
    let position = made.as_ref().ok().map(|m| m.position);
    // From here on a pass the stop cuts short stops before the next store
    // or file, its running mark left in place.
    let mut cut_short = cut.due();
    // The audit files even when the database's backup failed: they are
    // the record of what was done.
    let audit = audit.map(|data| crate::audit::back_up(data, to));
    // The originals' records before their files are copied: each one's
    // file was whole before its record was written, so it is copied.
    let originals: Vec<(
        crate::originals::Originals,
        Result<Vec<crate::originals::Original>, String>,
    )> = originals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|(_, o)| (o.clone(), o.records()))
        .collect();
    // The names each originals store's records hold: their copies are
    // never deleted while a record names them.
    type Names = std::collections::HashSet<crate::blob::Name>;
    let named: Vec<(String, Result<Names, String>)> = originals
        .iter()
        .map(|(o, records)| {
            (
                format!("{}.originals", o.realm()),
                records
                    .as_ref()
                    .map(|r| o.copy_names(r))
                    .map_err(Clone::clone),
            )
        })
        .collect();
    // Files after the database: every file its backup names is there still
    // (records go before their files), so it is copied too. Each file that
    // can't be copied is named, and the rest are copied all the same; a
    // store that can't be listed or written is named whole, `<store>/*`.
    // The originals' stores are named by the check below, by key.
    let checked_by_key: Vec<String> = originals
        .iter()
        .map(|(o, _)| format!("{}.originals", o.realm()))
        .collect();
    let mut failed: Vec<(String, String)> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut unlisted: Vec<String> = Vec::new();
    for (realm, store) in blobs {
        if cut_short || cut.due() {
            cut_short = true;
            break;
        }
        let into = to.join("blobs").join(realm);
        match crate::blob::LocalFiles::open(&into).and_then(|local| {
            crate::blob::copy_new_files_until(store.as_ref(), &local, &|| cut.due())
        }) {
            Ok(copied) if copied.cut_short => cut_short = true,
            Ok(copied) if copied.failed.is_empty() => {}
            Ok(copied) => {
                failed.push((
                    realm.clone(),
                    format!(
                        "{} file(s) not copied, the first: {}",
                        copied.failed.len(),
                        copied.failed[0].1
                    ),
                ));
                if !checked_by_key.contains(realm) {
                    missing.extend(copied.failed.iter().map(|(n, _)| format!("{realm}/{n}")));
                }
            }
            Err(e) => {
                failed.push((realm.clone(), e.to_string()));
                missing.push(format!("{realm}/*"));
                unlisted.push(realm.clone());
            }
        }
    }
    for (o, records) in originals {
        if cut_short || cut.due() {
            cut_short = true;
            break;
        }
        let before = missing.len();
        let dir = format!("{}.originals", o.realm());
        let checked = match records {
            Ok(records) => verify_originals(to, &o, &records, &mut missing),
            Err(why) => Err(why),
        };
        // A check that failed without naming a file failed before it
        // could look at them: none of that store's files are vouched for.
        if checked.is_err() && missing.len() == before {
            missing.push(format!("{dir}/*"));
        }
        if let (Err(why), Ok(_)) = (checked, &made) {
            made = Err(format!("originals of realm `{}`: {why}", o.realm()));
        }
    }
    missing.sort();
    missing.dedup();
    // Finished only with the database, every file and the originals' check
    // in. One that ran to its end with files it lacks names them, and
    // restores to its last commit; only one cut short leaves the running
    // mark, and a restore goes back to the last backup that ran to its end.
    // Whether it failed for a reason of its own, before any cut.
    let failed_itself = made.is_err() || !failed.is_empty();
    if cut_short {
        made = Err(match made {
            Ok(_) => CUT_SHORT.to_owned(),
            Err(first) => format!("{first}; {CUT_SHORT}"),
        });
    }
    let whole = made.is_ok() && failed.is_empty();
    let finished = match (position, whole) {
        // Cut short: no mark, the running mark stays.
        (Some(_), false) if cut_short => false,
        (Some(p), true) => match mark_finished(to, p) {
            Ok(()) => true,
            Err(why) => {
                made = Err(format!(
                    "the backup was made but not marked finished: {why}"
                ));
                false
            }
        },
        (Some(p), false) => {
            if let Err(why) = mark_ended(to, p, &missing) {
                made = Err(match &made {
                    Ok(_) => {
                        format!("files not all copied, and the backup not marked as ended: {why}")
                    }
                    Err(was) => format!("{was}; not marked as ended: {why}"),
                });
            }
            false
        }
        (None, _) => false,
    };
    let ended = !finished && position.is_some() && !to.join(RUNNING).exists();
    // Only now each store's copy is tidied, after a pass that ran to its
    // end (whole, or ended with files it lacks named): a file the site no
    // longer held before the database's backup waits a week and then goes,
    // and a sudden loss is held. Never a store this pass couldn't list. A
    // copy that held files before takes the site's mark only then, when
    // not held; an empty one took it before its first file went in.
    let mut held: Vec<(String, String, usize)> = Vec::new();
    let mut kept: Vec<(String, usize)> = Vec::new();
    if finished || ended {
        for ((realm, store), before) in blobs.iter().zip(&listed_before) {
            if unlisted.contains(realm) {
                // Not looked at: a hold noted before stands.
                let note = to.join(GONE_DIR).join(format!("{realm}{HELD}"));
                if let Some((why, count)) = held_note(&note) {
                    held.push((realm.clone(), why, count));
                }
                continue;
            }
            let names = match named.iter().find(|(s, _)| s == realm) {
                Some((_, Ok(names))) => Named::Names(names),
                Some((_, Err(why))) => Named::Unreadable(why.as_str()),
                // An originals store whose records this pass doesn't have.
                None if realm.ends_with(".originals") => Named::Unknown,
                None => Named::NoRecords,
            };
            match tidy_files(store.as_ref(), to, realm, names, before.as_ref(), now) {
                Ok(done) => {
                    if done.named > 0 {
                        kept.push((realm.clone(), done.named));
                    }
                    if let Some((why, count)) = done.held {
                        held.push((realm.clone(), why, count));
                    }
                }
                Err(e) => failed.push((realm.clone(), format!("tidying the copy: {e}"))),
            }
        }
        // A pass cut short looked at no store: what the last one held stands.
        *HELD_NOW
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = held
            .iter()
            .map(|(store, _, count)| (store.clone(), *count))
            .collect();
    }
    // A held store fails the pass until a person confirms: the backup may
    // be whole, but the site's files are not right. A backup that did not
    // restore, set aside, counts until a person has moved it out of the
    // folder or removed it.
    let waiting = unreadable_backups(to);
    if finished {
        LAST_FINISHED_AT.store(now_secs(), Ordering::Relaxed);
    }
    if cut_short && !failed_itself {
        // Cut short by the stop, nothing else wrong: not a failure.
    } else if finished && held.is_empty() && waiting.is_empty() {
        FAILURES.store(0, Ordering::Relaxed);
    } else {
        FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(old) = &unreadable {
        needs_a_person(
            to,
            &format!(
                "the backup made before this release does not restore: it was put aside as {}, and a new base begun. Look at it (`wasp restore --verify` names what is wrong), then keep it elsewhere or remove it",
                old.display()
            ),
        );
    } else if let Some(old) = waiting.first() {
        still_needs_a_person(
            to,
            &format!(
                "{} did not restore and waits for a person: look at it, then keep it elsewhere or remove it",
                old.display()
            ),
        );
    }
    // Only now the old set-aside backups, after a pass that ran to its end:
    // until then one of them may be the only copy that did. One file that
    // stays bad must not keep every copy forever.
    if finished || ended {
        prune_after(to, made.as_mut().ok());
    }
    if !held.is_empty() {
        let stores: Vec<String> = held
            .iter()
            .map(|(store, why, count)| format!("{store} ({count} files: {why})"))
            .collect();
        let why = format!(
            "files gone from the site are held in the backup, nothing deleted: {}; once they are meant to be gone, run `wasp backup confirm-gone`",
            stores.join(", ")
        );
        made = match made {
            Ok(_) => Err(why),
            Err(first) => Err(format!("{first}; {why}")),
        };
    }
    let point = restore_point(to);
    set_point(point.as_ref().ok().cloned());
    Pass {
        made,
        audit,
        blobs: failed,
        finished,
        point,
        held,
        kept,
        skipped: false,
        cut_short: cut_short && !failed_itself,
    }
}

/// The lock file in a backup folder. A pass holds it for its whole run; a
/// restore, a check and the log cut's preview hold it while they read the
/// folder. So a restore never reads a folder a pass is writing, and a pass
/// never changes one a restore is reading. It is never deleted or renamed:
/// whoever did would split the lock in two, one holder on the old file and
/// one on the new. A copy of the folder carries the file but not the lock.
pub const LOCK: &str = "BACKUP-LOCK";

/// How long a restore or check waits for a pass to end before it refuses.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// Passes skipped in a row because a restore or check held the folder; the
/// third, or one past [`SKIPPED_FAILS_AFTER_S`] since the last finished one,
/// counts as a failure.
static SKIPPED: AtomicU64 = AtomicU64::new(0);
/// Passes skipped in a row that count as a failure.
const SKIPPED_FAIL_AT: u64 = 3;
/// Past this long since the last finished pass, a skipped one counts as a
/// failure (the alerts warn when the newest backup is older than this).
const SKIPPED_FAILS_AFTER_S: u64 = 150 * 60;
/// When the last pass finished (Unix seconds), 0 before one has: a backup
/// made beside a set-aside copy, or with files held, is still a backup.
static LAST_FINISHED_AT: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Every file name the log cut's last copy of a backup held.
    static COPY_HELD: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Every file name under `dir`, for tests.
#[cfg(test)]
fn names_under(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                dirs.push(e.path());
            } else {
                names.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names
}

#[cfg(test)]
thread_local! {
    /// Set by a test: how long a restore or check waits for the lock.
    static LOCK_WAIT_TEST: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// Whether `e`, from taking a lock, means the file system has no locks.
fn no_locks_here(e: &std::io::Error) -> bool {
    // ENOLCK and EOPNOTSUPP on Linux (a network mount, say).
    e.kind() == std::io::ErrorKind::Unsupported
        || (cfg!(target_os = "linux") && matches!(e.raw_os_error(), Some(37 | 95)))
}

/// Who holds the lock file `lock`, when the system says: `" (held by
/// process <pid>, <command>)"`, or nothing.
fn lock_holder(lock: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(meta) = std::fs::metadata(lock) else {
            return String::new();
        };
        let ino = meta.ino().to_string();
        let locks = std::fs::read_to_string("/proc/locks").unwrap_or_default();
        for line in locks.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            // "1: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<inode> 0 EOF"
            let Some(at) = f.iter().position(|w| *w == "FLOCK") else {
                continue;
            };
            let (Some(pid), Some(file)) = (f.get(at + 3), f.get(at + 4)) else {
                continue;
            };
            if file.rsplit(':').next() != Some(ino.as_str()) {
                continue;
            }
            let command = std::fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .map(|c| {
                    c.split(|b| *b == 0)
                        .filter(|a| !a.is_empty())
                        .take(2)
                        .map(|a| {
                            let a = String::from_utf8_lossy(a);
                            a.rsplit('/').next().unwrap_or_default().to_owned()
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            return if command.is_empty() {
                format!(" (held by process {pid})")
            } else {
                format!(" (held by process {pid}, {command})")
            };
        }
        String::new()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = lock;
        String::new()
    }
}

/// What a pass got when it asked for the backup folder's lock.
enum PassLock {
    /// Held until dropped.
    Held(#[allow(dead_code)] std::fs::File),
    /// The file system has no locks (said once at start): the pass runs.
    Unlocked,
    /// A restore or check holds it: this pass is skipped, with why.
    Busy(String),
    /// The lock file can't be made or opened: the pass fails, with why.
    Failed(String),
}

/// The lock file `path` opened for a pass: made when it's missing, and
/// opened read-only when it's there but can't be written (made by another
/// account, a `wasp restore --verify` run as root, say), since a lock needs
/// only a file that can be read.
fn open_lock_file(path: &Path) -> Result<std::fs::File, String> {
    let written = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path);
    match written {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && path.exists() => {
            std::fs::File::open(path).map_err(|e| {
                format!(
                    "{}{}: {e}: no backup runs until it can be read by the account the site runs as again (never delete it)",
                    path.display(),
                    owned_by(path)
                )
            })
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Whose file `path` is, when the system says: `" (owned by <name>)"`.
fn owned_by(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(meta) = std::fs::metadata(path) else {
            return String::new();
        };
        let uid = meta.uid();
        let name = std::fs::read_to_string("/etc/passwd")
            .unwrap_or_default()
            .lines()
            .find_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                (f.nth(1)?.parse::<u32>().ok()? == uid).then(|| name.to_owned())
            });
        match name {
            Some(name) => format!(" (owned by {name})"),
            None => format!(" (owned by user {uid})"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        String::new()
    }
}

/// The lock of the backup folder `to` for a pass, never waited for.
fn lock_for_pass(to: &Path) -> PassLock {
    if let Err(e) = std::fs::create_dir_all(to) {
        return PassLock::Failed(format!("{}: {e}", to.display()));
    }
    let path = to.join(LOCK);
    let file = match open_lock_file(&path) {
        Ok(f) => f,
        Err(why) => return PassLock::Failed(why),
    };
    match file.try_lock() {
        Ok(()) => PassLock::Held(file),
        Err(std::fs::TryLockError::WouldBlock) => PassLock::Busy(format!(
            "{} is being read by a restore or a check{}",
            to.display(),
            lock_holder(&path)
        )),
        Err(std::fs::TryLockError::Error(e)) if no_locks_here(&e) => PassLock::Unlocked,
        Err(std::fs::TryLockError::Error(e)) => {
            PassLock::Failed(format!("{}: {e}", path.display()))
        }
    }
}

/// Why the file system of the backup folder `to` can't keep restores and
/// checks away from a pass, when it can't: said once when the site starts.
fn lock_unsupported(to: &Path) -> Option<String> {
    std::fs::create_dir_all(to).ok()?;
    let file = open_lock_file(&to.join(LOCK)).ok()?;
    match file.try_lock() {
        Err(std::fs::TryLockError::Error(e)) if no_locks_here(&e) => Some(format!(
            "the file system of {} has no file locks ({e}): a restore or `wasp restore --verify` of it can't be kept away from a backup pass, so check only a copy of it taken between passes",
            to.display()
        )),
        _ => None,
    }
}

/// The lock file `path` opened for a restore or check: read-only when it's
/// there, made when it isn't. One it makes can be read by every account
/// (0644 on Unix, whatever the umask), so a check run as root never leaves a
/// file the site's own passes can't lock; a file already there keeps its
/// mode.
fn open_lock_for_reading(path: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::File::open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        opened => return opened,
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            }
            Ok(file)
        }
        // Made by a pass or another check meanwhile.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::File::open(path),
        Err(e) => Err(e),
    }
}

/// The lock of the backup folder holding the backup `backup` (itself, or
/// the folder around a copy set aside in it), for a restore or check that
/// reads it: waited for while a pass runs, then refused. `None` when there
/// can be no lock (a read-only medium without the file, a file system
/// without locks): said, and the read goes on.
fn lock_for_reading(backup: &Path, kind: Kind) -> Result<Option<std::fs::File>, String> {
    let folder = beside(backup, kind);
    let path = folder.join(LOCK);
    let file = match open_lock_for_reading(&path) {
        Ok(f) => f,
        Err(e) => {
            crate::events::warn_always(format!(
                "{} can't be locked ({e}): read without a lock; make sure no backup pass writes to it now",
                folder.display()
            ));
            return Ok(None);
        }
    };
    let wait = {
        #[cfg(test)]
        {
            LOCK_WAIT_TEST
                .with(std::cell::Cell::get)
                .unwrap_or(LOCK_WAIT)
        }
        #[cfg(not(test))]
        {
            LOCK_WAIT
        }
    };
    let until = std::time::Instant::now() + wait;
    let mut said = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(std::fs::TryLockError::Error(e)) if no_locks_here(&e) => {
                crate::events::warn_always(format!(
                    "{} can't be locked on this file system ({e}): read without a lock; make sure no backup pass writes to it now",
                    folder.display()
                ));
                return Ok(None);
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("{}: {e}", path.display()));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= until {
                    return Err(format!(
                        "a backup pass is writing {}{}, still after {} s: try again once it has ended, or check a copy of the folder taken between passes",
                        folder.display(),
                        lock_holder(&path),
                        wait.as_secs()
                    ));
                }
                if !said {
                    said = true;
                    crate::events::warn_always(format!(
                        "a backup pass is writing {}{}: waiting up to {} s for it to end",
                        folder.display(),
                        lock_holder(&path),
                        wait.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Why the `n`th pass in a row skipped counts as a failure, when it does:
/// from the third, or once the last finished pass (`last`, Unix seconds, 0
/// before one has) is older than the alerts allow.
fn skip_fails(n: u64, last: u64, now: u64) -> Option<String> {
    if last > 0 && now.saturating_sub(last) > SKIPPED_FAILS_AFTER_S {
        Some(format!(
            "{n} backup pass(es) in a row skipped for it, and the last finished backup is more than {} minutes old",
            SKIPPED_FAILS_AFTER_S / 60
        ))
    } else if n >= SKIPPED_FAIL_AT {
        Some(format!("{n} backup passes in a row skipped for it"))
    } else {
        None
    }
}

/// A pass that didn't run: skipped while a restore or check held the
/// folder (counted as a failure from the third in a row, or once the last
/// finished pass is older than the alerts allow), or failed before it began.
fn not_run(to: &Path, why: String, skipped: bool) -> Pass {
    let (made, skipped) = if skipped {
        let n = SKIPPED.fetch_add(1, Ordering::Relaxed) + 1;
        let last = LAST_FINISHED_AT.load(Ordering::Relaxed);
        if let Some(fails) = skip_fails(n, last, now_secs()) {
            FAILURES.fetch_add(1, Ordering::Relaxed);
            (Err(format!("{why}: {fails}, so no backup was made")), false)
        } else {
            (
                Err(format!(
                    "{why}: this pass is skipped, the next one tries again"
                )),
                true,
            )
        }
    } else {
        FAILURES.fetch_add(1, Ordering::Relaxed);
        (Err(why), false)
    };
    let point = restore_point(to);
    Pass {
        made,
        audit: None,
        blobs: Vec::new(),
        finished: false,
        point,
        held: Vec::new(),
        kept: Vec::new(),
        skipped,
        cut_short: false,
    }
}

/// A temporary folder, removed however its use ends.
struct Scratch(PathBuf);

/// What [`open_restored`] holds while the restored copy is read: its
/// temporary folder, and the backup folder's lock (when there can be one),
/// let go after the folder is removed.
struct Restoring {
    scratch: Scratch,
    _lock: Option<std::fs::File>,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The database in the backup folder `backup` restored into a new
/// temporary folder and opened with the key derived from the master secret
/// read where it is (`secret`, never copied), up to the commit a restore
/// goes to, or with `last` the last commit it holds, whatever its marks
/// say. Drop the database before the folder.
fn open_restored(
    backup: &Path,
    secret: Option<&Path>,
    last: bool,
    trust_unmarked: bool,
) -> Result<(Restoring, NexDb, RestorePoint), String> {
    let (from, kind) = database_in(backup)?;
    let lock = lock_for_reading(backup, kind)?;
    let point = if last {
        RestorePoint::default()
    } else {
        point_of(backup, kind)?
    };
    let key = match secret {
        Some(s) => {
            let master = crate::secret::read(s)?;
            Some(crate::secret::derive(&master, crate::secret::DATABASE_KEY)?)
        }
        None => None,
    };
    // One process may open two at once: the count keeps their names apart.
    static OPENED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let n = OPENED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "wasp-verify-{}-{nanos:08x}-{n}",
        std::process::id()
    )));
    std::fs::create_dir(&scratch.0).map_err(|e| format!("{}: {e}", scratch.0.display()))?;
    private(&scratch.0);
    let into = scratch.0.join("nex");
    // A copy put aside at an upgrade is checked and read on a copy of its
    // own, as a restore does.
    let (from, trust) = if marked(&from, kind) && secret.is_some() {
        let source = scratch.0.join("source");
        copy_folder(&from, &source)?;
        let t = trust_of(&source, kind, secret, trust_unmarked)
            .map_err(|e| e.replace(&source.display().to_string(), &from.display().to_string()))?;
        (source, t)
    } else {
        let t = trust_of(&from, kind, secret, trust_unmarked)?;
        (from, t)
    };
    let trusted = trust.is_some();
    let (at, checked) = restore_to(&from, &into, &point, backup, kind, trusted)?;
    reached(backup, &checked, at, None, None)?;
    if trusted {
        crate::nex::reauthenticate_restored(&into, key.as_deref())
            .map_err(|e| format!("the restored database was not accepted: {e}"))?;
    }
    let db = crate::nex::NexDb::open_restored(&into, key.as_deref()).map_err(|e| {
        if e.is_damage() {
            opens_damaged(backup, &e)
        } else {
            format!("the restored database did not open: {e}")
        }
    })?;
    Ok((
        Restoring {
            scratch,
            _lock: lock,
        },
        db,
        point,
    ))
}

/// The last commit the newest backup in `backup` holds, as a position
/// number, whether or not that backup was cut short: the backup is restored
/// into a temporary folder, opened with the key from the master secret read
/// where it is, and removed again. Commits a backup holds stay recoverable
/// from it even when its files were not all copied, so a log cut must keep
/// them all.
///
/// # Errors
///
/// As [`verify`].
pub fn newest_position(backup: &Path, secret: Option<&Path>) -> Result<u64, String> {
    let (scratch, db, _) = open_restored(backup, secret, true, false)?;
    let at = db.position();
    drop(db);
    drop(scratch);
    Ok(at)
}

/// [`newest_position`] read on a copy of the backup's database, made under
/// the backup folder's lock beside `work` (a folder on the disk the copy
/// goes on) and removed after, so the backup folder is held only while it
/// is copied. Without room for the copy and a restore of it, read in place,
/// under the lock. With the position, how it was read, in words.
///
/// # Errors
///
/// As [`newest_position`], and a copy that fails.
pub fn newest_position_from_copy(
    backup: &Path,
    secret: Option<&Path>,
    work: &Path,
) -> Result<(u64, String), String> {
    let (from, kind) = database_in(backup)?;
    let size = folder_bytes(&from);
    let parent = work.parent().unwrap_or(work);
    // The copy, then a restore of it in the temporary folder: twice, and a
    // tenth more.
    let need = size.saturating_mul(2).saturating_add(size / 10);
    let room = free_space(parent);
    if room.is_some_and(|r| r < need) {
        let at = newest_position(backup, secret)?;
        return Ok((
            at,
            format!(
                "read in place: no room beside {} for a copy ({need} bytes needed)",
                parent.display()
            ),
        ));
    }
    let name = work
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("scratch");
    let copy = Scratch(parent.join(format!(".{name}.backup-copy-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&copy.0);
    {
        let _lock = lock_for_reading(backup, kind)?;
        std::fs::create_dir_all(&copy.0).map_err(|e| format!("{}: {e}", copy.0.display()))?;
        private(&copy.0);
        copy_folder(&from, &copy.0.join("nex"))?;
    }
    #[cfg(test)]
    COPY_HELD.with(|held| *held.borrow_mut() = names_under(&copy.0));
    let at = newest_position(&copy.0, secret)?;
    drop(copy);
    Ok((at, "read on a copy of it".to_owned()))
}

/// Copies the folder `from` into the new folder `to`, files and folders
/// only (nex-db refuses links in a backup).
fn copy_folder(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", from.display()))?;
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        let into = to.join(entry.file_name());
        if kind.is_dir() {
            copy_folder(&entry.path(), &into)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &into)
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        }
    }
    Ok(())
}

/// Each realm's files (its blob store's objects, sealed) with its realm's
/// name, for backups.
pub type Blobs = Vec<(String, Arc<dyn crate::blob::Objects>)>;

/// Checks the copy in backup `to` of each of `records` not checked there
/// before, against its SHA-256, and notes the ones that hold: how many
/// were checked now.
///
/// # Errors
///
/// The first one missing or not right (the others are still checked and
/// noted).
fn verify_originals(
    to: &Path,
    originals: &crate::originals::Originals,
    records: &[crate::originals::Original],
    missing: &mut Vec<String>,
) -> Result<usize, String> {
    use std::io::Write as _;
    let dir = format!("{}.originals", originals.realm());
    let files: Arc<dyn crate::blob::Objects> = Arc::new(
        crate::blob::LocalFiles::open(&to.join("blobs").join(&dir)).map_err(|e| e.to_string())?,
    );
    let noted_dir = to.join("originals-verified");
    let noted_path = noted_dir.join(&dir);
    let noted: std::collections::HashSet<String> = std::fs::read_to_string(&noted_path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut first_bad = None;
    let mut newly = Vec::new();
    for o in records {
        let key = o.key.to_string();
        // Checked before, and still there: originals never change.
        if noted.contains(&key) && originals.copy_exists(files.clone(), o).unwrap_or(false) {
            continue;
        }
        match originals.verify_copy(files.clone(), o) {
            Ok(()) => newly.push(key),
            Err(why) => {
                missing.push(format!("{dir}/{key}"));
                first_bad.get_or_insert(why);
            }
        }
    }
    if !newly.is_empty() {
        std::fs::create_dir_all(&noted_dir).map_err(|e| format!("{}: {e}", noted_dir.display()))?;
        private(&noted_dir);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&noted_path)
            .map_err(|e| format!("{}: {e}", noted_path.display()))?;
        for key in &newly {
            writeln!(f, "{key}").map_err(|e| format!("{}: {e}", noted_path.display()))?;
        }
        f.sync_all()
            .map_err(|e| format!("{}: {e}", noted_path.display()))?;
    }
    match first_bad {
        Some(why) => Err(why),
        None => Ok(newly.len()),
    }
}

/// Puts each realm's files from `<backup>/blobs/<realm>` into
/// `<data>/blobs/<realm>` (the default place), as they are kept; how many.
fn restore_blobs(backup: &Path, data: &Path) -> Result<usize, String> {
    let Ok(realms) = std::fs::read_dir(backup.join("blobs")) else {
        return Ok(0);
    };
    let mut count = 0;
    for realm in realms.flatten() {
        if !realm.path().is_dir() {
            continue;
        }
        // The backup's copy is read as it is: a pass may be copying into
        // it right now, and nothing of it changes.
        let from = crate::blob::ReadOnlyFiles::open(&realm.path()).map_err(|e| e.to_string())?;
        let into = crate::blob::LocalFiles::open(&data.join("blobs").join(realm.file_name()))
            .map_err(|e| e.to_string())?;
        count += crate::blob::mirror_files(&from, &into).map_err(|e| e.to_string())?;
    }
    Ok(count)
}

/// How long a file the site no longer has stays in the backup's copy: a
/// week from the first backup that found it gone.
pub const GONE_KEEP: Duration = Duration::from_secs(7 * 24 * 3600);
/// One backup that finds more than this many files gone from one store at
/// once, and more than a tenth of the store's copy ([`BULK_SHARE`]), holds
/// them: nothing is deleted from that store until a person confirms.
const BULK_FILES: usize = 20;
/// See [`BULK_FILES`]: gone files over one in this many of the copy's.
const BULK_SHARE: usize = 10;
/// The folder in the backup folder where each store's files gone from the
/// site are noted (`<store>`: name and when first found gone), with
/// `<store>.held` while a store is held (the held files' names),
/// `<store>.confirmed` once a person confirms them (the same names), and
/// `<store>.renamed` after the master secret is rotated.
pub const GONE_DIR: &str = "blobs-gone";
/// The ending of a held store's note in [`GONE_DIR`].
const HELD: &str = ".held";
/// The ending of a person's confirmation in [`GONE_DIR`].
const CONFIRMED: &str = ".confirmed";
/// The ending of the note a master-secret rotation leaves in [`GONE_DIR`].
const RENAMED: &str = ".renamed";

/// What a store's records say about which of its files are named.
#[derive(Clone, Copy, Debug)]
enum Named<'a> {
    /// The store keeps no records: no file is named.
    NoRecords,
    /// The names its records hold.
    Names(&'a std::collections::HashSet<crate::blob::Name>),
    /// Its records can't be read: the store is held.
    Unreadable(&'a str),
    /// It keeps records this pass doesn't have (not registered yet, or
    /// turned off): nothing is deleted from it, and it isn't held.
    Unknown,
}

/// What copying one store's files into the backup did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CopiedFiles {
    /// Files copied.
    copied: usize,
    /// Files deleted from the copy: gone from the site for a week.
    deleted: usize,
    /// Files gone from the site, waiting out their week in the copy.
    waiting: usize,
    /// Files the site no longer lists that a record still names: kept.
    named: usize,
    /// Why the store is held, and how many files: nothing was deleted.
    held: Option<(String, usize)>,
}

/// Files gone from the site, by name, with when a backup first found each
/// gone (Unix seconds).
type GoneBook = std::collections::BTreeMap<crate::blob::Name, u64>;

/// Reads a store's book of files gone (empty when there is none yet).
fn read_gone(path: &Path) -> Result<GoneBook, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(GoneBook::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut book = GoneBook::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let parsed = line
            .split_once(' ')
            .and_then(|(name, at)| Some((name.parse().ok()?, at.trim().parse::<u64>().ok()?)));
        let Some((name, at)) = parsed else {
            return Err(format!("{}: a line it can't read", path.display()));
        };
        book.insert(name, at);
    }
    Ok(book)
}

/// Writes `text` to `path` so a stop at any point leaves the old file or
/// the new one whole: a temporary file, synced, renamed over it, and the
/// folder synced.
fn write_whole(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let Some(dir) = path.parent() else {
        return Err(format!("{}: no folder", path.display()));
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    private(dir);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let fail = |e: std::io::Error| format!("{}: {e}", tmp.display());
    let mut f = std::fs::File::create(&tmp).map_err(fail)?;
    f.write_all(text.as_bytes()).map_err(fail)?;
    f.sync_all().map_err(fail)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    sync_parent(dir);
    Ok(())
}

/// Removes `path` if it is there, and syncs its folder when it was.
fn remove_noted(path: &Path) {
    if std::fs::remove_file(path).is_ok()
        && let Some(dir) = path.parent()
    {
        sync_parent(dir);
    }
}

/// Copies store `store`'s new files from the site (`from`) into
/// `<to>/blobs/<store>` and tidies the copy at `now`, as one pass does:
/// what the site listed first is what it held before the pass began.
#[cfg(test)]
fn copy_files(
    from: &dyn crate::blob::Objects,
    to: &Path,
    store: &str,
    named: Named<'_>,
    now: u64,
) -> Result<CopiedFiles, String> {
    let before = crate::blob::names(from).ok();
    let local =
        crate::blob::LocalFiles::open(&to.join("blobs").join(store)).map_err(|e| e.to_string())?;
    let copied = match &before {
        Some(_) => {
            crate::blob::copy_new_files_unmarked(from, &local)
                .map_err(|e| e.to_string())?
                .copied
        }
        None => 0,
    };
    let mut done = tidy_files(from, to, store, named, before.as_ref(), now)?;
    done.copied = copied;
    Ok(done)
}

/// Tidies the copy of store `store` in `<to>/blobs/<store>` at `now` (Unix
/// seconds), after a pass ran to its end. A file the copy has that the site
/// (`from`) no longer lists, and didn't list before the pass began
/// (`before`: a file gone only since then may be named by the database's
/// backup), is kept while its records name it (`named`), and otherwise
/// deleted only once [`GONE_KEEP`] has passed since a pass first found it
/// gone. A store that couldn't be listed (before the pass or now), whose
/// records can't be read, that lists none while files are newly gone, or
/// that has more than [`BULK_FILES`] files and a tenth of its copy newly
/// gone is held: nothing is deleted from it. Of the newly gone, only the
/// names a person confirmed ([`confirm_gone`]) are taken onto the clock
/// without the hold rules, and all of them after a rotation of the master
/// secret ([`expect_renamed`]) while the site still lists at least as many
/// files as are newly gone.
///
/// # Errors
///
/// When the copy can't be opened or written.
fn tidy_files(
    from: &dyn crate::blob::Objects,
    to: &Path,
    store: &str,
    named: Named<'_>,
    before: Option<&std::collections::HashSet<crate::blob::Name>>,
    now: u64,
) -> Result<CopiedFiles, String> {
    use crate::blob::{Name, Objects as _, ReadObjects as _};
    use std::collections::HashSet;
    let e = |e: crate::blob::BlobError| e.to_string();
    let local = crate::blob::LocalFiles::open(&to.join("blobs").join(store)).map_err(e)?;
    let there: HashSet<Name> = local.list().map_err(e)?.into_iter().collect();
    let gone_dir = to.join(GONE_DIR);
    let book_path = gone_dir.join(store);
    let held_path = gone_dir.join(format!("{store}{HELD}"));
    let confirmed_path = gone_dir.join(format!("{store}{CONFIRMED}"));
    let renamed_path = gone_dir.join(format!("{store}{RENAMED}"));
    let mut done = CopiedFiles::default();
    let hold = |mut done: CopiedFiles, why: String, count: usize, names: &[Name]| {
        write_whole(&held_path, &held_text(count, &why, names))?;
        done.held = Some((why, count));
        Ok::<_, String>(done)
    };
    let listed = match before {
        Some(before) => from.list().map(|now| (before, now)),
        None => Err(crate::blob::BlobError::Store(
            "not when the pass began".to_owned(),
        )),
    };
    let (before, have): (&HashSet<Name>, HashSet<Name>) = match listed {
        Ok((before, have)) => (before, have.into_iter().collect()),
        Err(why) => {
            return hold(
                done,
                format!("the site's files can't be listed: {why}"),
                there.len(),
                &[],
            );
        }
    };
    let missing: Vec<Name> = there
        .iter()
        .filter(|n| !have.contains(n) && !before.contains(n))
        .copied()
        .collect();
    let none = HashSet::new();
    let named = match named {
        Named::NoRecords => &none,
        Named::Names(names) => names,
        Named::Unreadable(why) => {
            return hold(
                done,
                format!("its records can't be read: {why}"),
                missing.len(),
                &[],
            );
        }
        Named::Unknown => {
            // Which files its records name isn't known: nothing goes, the
            // book waits for a pass that knows, and a hold stands.
            done.held = held_note(&held_path);
            if done.held.is_none() && (!have.is_empty() || there.is_empty()) {
                crate::blob::copy_mark(from, &local).map_err(e)?;
            }
            return Ok(done);
        }
    };
    let mut book = match read_gone(&book_path) {
        Ok(book) => book,
        Err(why) => return hold(done, why, missing.len(), &[]),
    };
    let before = book.clone();
    let unnamed: HashSet<Name> = missing
        .iter()
        .filter(|n| !named.contains(n))
        .copied()
        .collect();
    done.named = missing.len() - unnamed.len();
    // A file back on the site, or named by a record again, leaves the book.
    book.retain(|n, _| unnamed.contains(n));
    let mut newly: Vec<Name> = unnamed
        .iter()
        .filter(|n| !book.contains_key(n))
        .copied()
        .collect();
    newly.sort();
    // A rotation renamed every file: taken while the site still lists at
    // least as many as went.
    let renamed = renamed_path.exists() && !have.is_empty() && have.len() >= newly.len();
    // Only the names a person confirmed; anything else newly gone is
    // judged as if there were no confirmation.
    let confirmed = read_names(&confirmed_path);
    let (accepted, rest): (Vec<Name>, Vec<Name>) = newly
        .into_iter()
        .partition(|n| renamed || confirmed.contains(n));
    for name in &accepted {
        book.insert(*name, now);
    }
    let bulk = rest.len() > BULK_FILES && rest.len() * BULK_SHARE > there.len();
    let emptied = have.is_empty() && !rest.is_empty();
    if renamed {
        remove_noted(&renamed_path);
    }
    if bulk || emptied {
        if book != before {
            write_whole(&book_path, &book_text(&book))?;
        }
        // The confirmed names are on the clock now: the confirmation is
        // used.
        remove_noted(&confirmed_path);
        let why = if emptied {
            "the site lists none of its files".to_owned()
        } else {
            format!(
                "{} of the {} files in the copy are gone",
                rest.len(),
                there.len()
            )
        };
        done.waiting = book.len();
        return hold(done, why, rest.len(), &rest);
    }
    for name in rest {
        book.insert(name, now);
    }
    let due: Vec<Name> = book
        .iter()
        .filter(|(_, at)| now.saturating_sub(**at) >= GONE_KEEP.as_secs())
        .map(|(n, _)| *n)
        .collect();
    for name in due {
        local.delete(&name).map_err(e)?;
        book.remove(&name);
        done.deleted += 1;
    }
    done.waiting = book.len();
    if book != before {
        if book.is_empty() {
            remove_noted(&book_path);
        } else {
            write_whole(&book_path, &book_text(&book))?;
        }
    }
    remove_noted(&held_path);
    remove_noted(&confirmed_path);
    if there.is_empty() {
        // Nothing in the copy for a rotation to rename.
        remove_noted(&renamed_path);
    }
    // Only now the copy takes the site's mark (sealed or not): never while
    // it is held, nor from a store that lists none of the copy's files,
    // whose mark may have gone with them.
    if !have.is_empty() || there.is_empty() {
        crate::blob::copy_mark(from, &local).map_err(e)?;
    }
    Ok(done)
}

/// What a store's held note says: why, and how many files.
fn held_note(path: &Path) -> Option<(String, usize)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let count = lines.next()?.trim().parse().ok()?;
    Some((lines.next().unwrap_or_default().to_owned(), count))
}

/// A held store's note: how many files, why, then the held names, one a
/// line (none when the store couldn't be listed or its records read).
fn held_text(count: usize, why: &str, names: &[crate::blob::Name]) -> String {
    let mut text = format!("{count}\n{why}\n");
    for n in names {
        text.push_str(&format!("{n}\n"));
    }
    text
}

/// The names in a note, one a line after any lines that aren't names:
/// empty when there is none.
fn read_names(path: &Path) -> std::collections::HashSet<crate::blob::Name> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

/// A book of files gone, as written: one `<name> <unix secs>` a line.
fn book_text(book: &GoneBook) -> String {
    book.iter().map(|(n, at)| format!("{n} {at}\n")).collect()
}

/// A store a backup holds, as its note in the backup folder says.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HeldStore {
    /// The store's name (its folder under `blobs/`).
    pub store: String,
    /// How many files are held.
    pub files: usize,
    /// Why.
    pub why: String,
    /// How many of them are named, and so can be confirmed: none when the
    /// store couldn't be listed or its records read, which stays held until
    /// they can.
    pub named: usize,
}

/// The stores held in backup folder `backup`.
///
/// # Errors
///
/// When the folder can't be read.
pub fn held_stores(backup: &Path) -> Result<Vec<HeldStore>, String> {
    let dir = backup.join(GONE_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut held = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(store) = name.strip_suffix(HELD) else {
            continue;
        };
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        let mut lines = text.lines();
        let files = lines
            .next()
            .and_then(|c| c.trim().parse().ok())
            .unwrap_or(0);
        let why = lines.next().unwrap_or_default().to_owned();
        let named = lines
            .filter(|l| l.trim().parse::<crate::blob::Name>().is_ok())
            .count();
        held.push(HeldStore {
            store: store.to_owned(),
            files,
            why,
            named,
        });
    }
    held.sort();
    Ok(held)
}

/// Confirms that the files held in backup folder `backup` for `which`
/// (store names, or realm names for all of a realm's stores; empty for
/// every held store) are meant to be gone: the next backup puts the held
/// names that are still gone on their week, never deletes them at once,
/// and judges anything else gone by the usual rules. A store held because
/// it couldn't be listed or its records read names no files, so confirming
/// it confirms nothing: it stays held until it can be listed. Works with
/// the site running or stopped. What was confirmed.
///
/// # Errors
///
/// When nothing is held, a name matches no held store, nothing named is
/// held among the ones chosen, or the confirmation can't be written.
pub fn confirm_gone(backup: &Path, which: &[&str]) -> Result<String, String> {
    let held = held_stores(backup)?;
    if held.is_empty() {
        return Err(format!("no files are held in {}", backup.display()));
    }
    let mut chosen: Vec<&HeldStore> = Vec::new();
    if which.is_empty() {
        chosen.extend(held.iter());
    } else {
        for w in which {
            let matched: Vec<&HeldStore> = held
                .iter()
                .filter(|h| {
                    h.store == *w || h.store.strip_prefix(w).is_some_and(|r| r.starts_with('.'))
                })
                .collect();
            if matched.is_empty() {
                let names: Vec<&str> = held.iter().map(|h| h.store.as_str()).collect();
                return Err(format!(
                    "no files are held for `{w}`; held: {}",
                    names.join(", ")
                ));
            }
            chosen.extend(matched);
        }
    }
    chosen.sort();
    chosen.dedup();
    let mut said = Vec::new();
    let mut unnamed = Vec::new();
    for h in chosen {
        if h.named == 0 {
            unnamed.push(format!("{} ({})", h.store, h.why));
            continue;
        }
        let dir = backup.join(GONE_DIR);
        let names = read_names(&dir.join(format!("{}{HELD}", h.store)));
        let mut text = format!("{}\n", now_secs());
        let mut sorted: Vec<_> = names.into_iter().collect();
        sorted.sort();
        for n in &sorted {
            text.push_str(&format!("{n}\n"));
        }
        write_whole(&dir.join(format!("{}{CONFIRMED}", h.store)), &text)?;
        said.push(format!("{} ({} files)", h.store, sorted.len()));
    }
    let still = if unnamed.is_empty() {
        String::new()
    } else {
        format!(
            " Not confirmed, as no files are named: {}. These stay held until the site's files can be listed and their records read.",
            unnamed.join(", ")
        )
    };
    if said.is_empty() {
        return Err(format!("nothing to confirm.{still}"));
    }
    Ok(format!(
        "confirmed: {}. The next backup puts those files that are still gone on their {} days, and holds again if more are gone.{still}",
        said.join(", "),
        GONE_KEEP.as_secs() / 86_400
    ))
}

/// Tells the next backup into `backup` that every file of `stores` takes
/// a new name (the master secret is rotated): while the site still lists
/// at least as many files as are newly gone, it notes the copies under the
/// old names gone without holding them, and they leave the copy a week
/// later. Otherwise the note waits and the usual rules apply.
///
/// # Errors
///
/// When the note can't be written.
pub fn expect_renamed(backup: &Path, stores: &[String]) -> Result<(), String> {
    for store in stores {
        if backup.join("blobs").join(store).is_dir() {
            write_whole(
                &backup.join(GONE_DIR).join(format!("{store}{RENAMED}")),
                &format!("{}\n", now_secs()),
            )?;
        }
    }
    Ok(())
}

/// The stores the last backup held, with how many files each:
/// `backup_files_held` and `backup_held_stores` in the status.
static HELD_NOW: std::sync::Mutex<Vec<(String, usize)>> = std::sync::Mutex::new(Vec::new());

/// The stores the last backup held, as status text (`users 40,
/// users.pictures 3`): `None` when it held none.
#[must_use]
pub fn status_text() -> Option<(&'static str, String)> {
    let held = HELD_NOW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.is_empty() {
        return None;
    }
    let text: Vec<String> = held.iter().map(|(s, n)| format!("{s} {n}")).collect();
    Some(("backup_held_stores", text.join(", ")))
}

/// Makes `dir` owner-only on Unix (backups hold the site).
fn private(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The backups of a running site, as a subsystem: one at start, every
/// `backup.every`, one at a clean stop.
pub struct Backups {
    settings: BackupSettings,
    db: NexDb,
    audit: Option<PathBuf>,
    blobs: Blobs,
    originals: crate::originals::OriginalStores,
    stop: Arc<AtomicBool>,
    cut: Arc<Cut>,
    thread: Option<std::thread::JoinHandle<()>>,
    link: Option<Link>,
}

impl std::fmt::Debug for Backups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backups")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Backups {
    /// Backups of `db` by `settings`.
    #[must_use]
    pub fn new(settings: BackupSettings, db: NexDb) -> Backups {
        Backups {
            settings,
            db,
            audit: None,
            blobs: Vec::new(),
            originals: crate::originals::OriginalStores::default(),
            stop: Arc::new(AtomicBool::new(false)),
            cut: Arc::new(Cut::default()),
            thread: None,
            link: None,
        }
    }

    /// The same, with the audit files in the data folder `data` copied too.
    #[must_use]
    pub fn with_audit(mut self, data: Option<PathBuf>) -> Backups {
        self.audit = data;
        self
    }

    /// The same, with each realm's blob store copied too (G-113).
    #[must_use]
    pub fn with_blobs(mut self, blobs: Blobs) -> Backups {
        self.blobs = blobs;
        self
    }

    /// The same, with each realm's originals checked in the copy (their
    /// files are among the blobs).
    #[must_use]
    pub fn with_originals(mut self, originals: crate::originals::OriginalStores) -> Backups {
        self.originals = originals;
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn once(
        db: &NexDb,
        to: &Path,
        audit: Option<&Path>,
        blobs: &Blobs,
        originals: &crate::originals::OriginalStores,
        link: Option<&Link>,
        when: &str,
        cut: &Cut,
    ) {
        let Pass {
            made: result,
            audit,
            blobs,
            finished,
            point,
            held,
            kept,
            skipped,
            cut_short,
        } = back_up_once_cut(db, to, audit, blobs, originals, cut);
        let Some(link) = link else {
            return;
        };
        let log = link.foundation().log();
        if skipped {
            let reason = result.err().unwrap_or_default();
            let path = to.display().to_string();
            log::warn!(
                log,
                "backup skipped",
                when = when,
                path = path.as_str(),
                reason = reason.as_str()
            );
            return;
        }
        let shown = to.display().to_string();
        let restore = match &point {
            Ok(p) => p.describe(),
            Err(why) => format!("no restore point: {why}"),
        };
        let age_s = point
            .as_ref()
            .ok()
            .and_then(RestorePoint::age_s)
            .unwrap_or(0);
        for (realm, reason) in &blobs {
            log::warn!(
                log,
                "files not backed up",
                when = when,
                realm = realm.as_str(),
                path = shown.as_str(),
                reason = reason.as_str()
            );
        }
        for (store, reason, count) in &held {
            log::warn!(
                log,
                "files held in the backup",
                when = when,
                store = store.as_str(),
                files = u64::try_from(*count).unwrap_or(u64::MAX),
                path = shown.as_str(),
                reason = reason.as_str()
            );
        }
        for (store, count) in &kept {
            log::warn!(
                log,
                "files gone from the site kept in the backup: records still name them",
                when = when,
                store = store.as_str(),
                files = u64::try_from(*count).unwrap_or(u64::MAX),
                path = shown.as_str()
            );
        }
        for old in unreadable_backups(to) {
            let old = old.display().to_string();
            log::warn!(
                log,
                "a backup that does not restore waits for a person: keep it elsewhere or remove it",
                when = when,
                path = old.as_str()
            );
        }
        if let Some(Err(reason)) = &audit {
            log::warn!(
                log,
                "audit files not backed up",
                when = when,
                path = shown.as_str(),
                reason = reason.as_str()
            );
        }
        if cut_short {
            // Not a broken backup: the stop's time ran out mid-copy.
            log::warn!(
                log,
                "backup cut short by the stop; the next backup finishes it",
                when = when,
                path = shown.as_str(),
                restore = restore.as_str(),
                restore_age_s = age_s
            );
            return;
        }
        match result {
            Ok(made) => {
                if let Some(old) = &made.set_aside {
                    let old = old.display().to_string();
                    log::warn!(
                        log,
                        "backup begun again",
                        path = shown.as_str(),
                        set_aside = old.as_str()
                    );
                }
                if finished {
                    log::info!(
                        log,
                        "backup made",
                        when = when,
                        path = shown.as_str(),
                        incremental = made.incremental,
                        ms = made.took_ms,
                        held_ms = made.held_ms,
                        pruned_bytes = made.pruned_bytes,
                        pruned_ms = made.pruned_ms
                    );
                } else {
                    log::warn!(
                        log,
                        "backup not finished",
                        when = when,
                        path = shown.as_str(),
                        restore = restore.as_str(),
                        restore_age_s = age_s
                    );
                }
                if let Some(why) = before_change_warning(to) {
                    log::warn!(
                        log,
                        "backups from before a change to the database's files",
                        reason = why.as_str()
                    );
                }
                for old in &made.keyed_set_aside {
                    let old = old.display().to_string();
                    log::warn!(
                        log,
                        "an old backup still holds its database's key: destroy it",
                        path = old.as_str()
                    );
                }
                if made.held_ms > HELD_WARN_MS {
                    log::warn!(
                        log,
                        "backup held writes",
                        when = when,
                        path = shown.as_str(),
                        incremental = made.incremental,
                        ms = made.held_ms
                    );
                }
            }
            Err(reason) => {
                log::warn!(
                    log,
                    "backup failed",
                    when = when,
                    path = shown.as_str(),
                    reason = reason.as_str(),
                    restore = restore.as_str(),
                    restore_age_s = age_s
                );
            }
        }
    }
}

impl Subsystem for Backups {
    fn name(&self) -> &str {
        "backup"
    }

    fn start(&mut self, link: &Link) -> Result<(), Failure> {
        self.link = Some(link.clone());
        if let Some(why) = lock_unsupported(&self.settings.path) {
            log::warn!(
                link.foundation().log(),
                "backup folder without locks",
                reason = why.as_str()
            );
        }
        *PRUNE_NOT_BEFORE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(std::time::Instant::now() + self.settings.prune_after_start);
        // Where a restore goes, from the start, before the first pass ends:
        // a first pass cut short at every stop never sets it otherwise, and
        // the age of the newest finished backup must keep showing and grow.
        set_point(restore_point(&self.settings.path).ok());
        let originals = self.originals.clone();
        let cut = self.cut.clone();
        let (db, to, audit, blobs, every, stop, link) = (
            self.db.clone(),
            self.settings.path.clone(),
            self.audit.clone(),
            self.blobs.clone(),
            self.settings.every,
            self.stop.clone(),
            link.clone(),
        );
        // The first at once: a site never runs long without one. The first
        // after an upgrade from a release before marks reads that backup
        // whole, which takes long on a large one: it runs beside the start,
        // so the door never waits for it.
        // The same after an accepted upgrade whose record is still there
        // (also a second one, after going back, whose backup has a record).
        let slow = needs_note(&to)
            || to.join(READING).exists()
            || before_upgrade_due(&to)
            || db.path().join(crate::upgrade_mark::ACCEPTED).exists();
        if !slow {
            Self::once(
                &db,
                &to,
                audit.as_deref(),
                &blobs,
                &originals,
                Some(&link),
                "start",
                &cut,
            );
        }
        let thread = std::thread::Builder::new()
            .name("wasp-backup".into())
            .spawn(move || {
                if slow {
                    Self::once(
                        &db,
                        &to,
                        audit.as_deref(),
                        &blobs,
                        &originals,
                        Some(&link),
                        "start",
                        &cut,
                    );
                }
                loop {
                    // A park can end early (the platform may wake it):
                    // wait out the whole interval unless asked to stop.
                    let due = std::time::Instant::now() + every;
                    loop {
                        let now = std::time::Instant::now();
                        if stop.load(Ordering::Acquire) || now >= due {
                            break;
                        }
                        std::thread::park_timeout(due - now);
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    Self::once(
                        &db,
                        &to,
                        audit.as_deref(),
                        &blobs,
                        &originals,
                        Some(&link),
                        "every",
                        &cut,
                    );
                }
            })?;
        self.thread = Some(thread);
        Ok(())
    }

    fn stop(&mut self, deadline: Deadline) -> Result<(), Failure> {
        self.stop.store(true, Ordering::Release);
        // The database closes after this, within the same deadline
        // (`crate::CLOSE_RESERVE`): a running pass and the stop's own pass
        // end before it, cut short at a safe point if they must.
        let until = deadline
            .instant()
            .checked_sub(crate::CLOSE_RESERVE)
            .unwrap_or_else(std::time::Instant::now);
        self.cut.at(until);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            while !t.is_finished() && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            if !t.is_finished() {
                // Cut short at its next safe point; it holds the database
                // until then, and the close waits for it.
                crate::events::warn_always(
                    "backup: a pass was still running when the stop's time for backups ran out; it stops at its next safe point, cut short, no stop backup is made, and the database closes once it has".to_owned(),
                );
                return Ok(());
            }
            let _ = t.join();
        }
        if std::time::Instant::now() >= until {
            crate::events::warn_always(
                "backup: no time left for the stop backup; the newest backup is the last one made before the stop".to_owned(),
            );
            return Ok(());
        }
        // The last one after the door closed: nothing more is written.
        Self::once(
            &self.db,
            &self.settings.path,
            self.audit.as_deref(),
            &self.blobs,
            &self.originals,
            self.link.as_ref(),
            "stop",
            &self.cut,
        );
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::format::{KEYING, SEALING};

    #[test]
    fn files_sent_in_chat_come_back_with_a_restore() {
        use crate::blob::{
            BlobKeys, BlobStore, LocalFiles, Objects, ReadObjects as _, SealedBlobs,
        };
        let root = std::env::temp_dir().join(format!("wasp-restore-blobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let keys = Arc::new(BlobKeys::from_master(&[3; 32]).expect("keys"));
        let files = Arc::new(LocalFiles::open(&root.join("backup/blobs/wchat")).expect("backup"));
        files.set_sealed(true).expect("mark");
        let kept = SealedBlobs::new(files, keys.clone()).expect("store");
        let one = kept.put(&mut &b"a file"[..], 100).expect("put");
        assert_eq!(
            restore_blobs(&root.join("backup"), &root.join("data")),
            Ok(1)
        );
        let back = Arc::new(LocalFiles::open(&root.join("data/blobs/wchat")).expect("data"));
        assert!(back.sealed().expect("mark"), "restored sealed");
        let back = SealedBlobs::new(back, keys).expect("store");
        assert!(back.exists(&one.id).expect("exists"));
        assert_eq!(
            restore_blobs(&root.join("nothing"), &root.join("data")),
            Ok(0)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_backup_checks_each_new_original_once_and_fails_on_a_bad_copy() {
        use crate::blob::{BlobKeys, LocalFiles, Objects};
        use crate::originals::{OriginalRecords, Originals, tests::MemoryRecords, tests::jpeg};
        let root =
            std::env::temp_dir().join(format!("wasp-backup-originals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let keys = Arc::new(BlobKeys::from_master(&[5; 32]).expect("keys"));
        let live =
            Arc::new(LocalFiles::open(&root.join("data/blobs/users.originals")).expect("live"));
        live.set_sealed(true).expect("mark");
        let records = Arc::new(MemoryRecords::default());
        let o = Originals::new(live.clone(), Some(keys.clone()), records.clone(), "users")
            .expect("store");
        let a = o
            .put(&mut jpeg(70_000).as_slice(), None)
            .expect("a")
            .original;
        let b = o
            .put(&mut jpeg(80_000).as_slice(), None)
            .expect("b")
            .original;
        let to = root.join("backup");
        let copy_dir = to.join("blobs/users.originals");
        let copy = LocalFiles::open(&copy_dir).expect("copy");
        assert_eq!(
            crate::blob::mirror_files(live.as_ref(), &copy).expect("mirror"),
            2
        );
        // Damage b's copy before it was ever checked.
        let mut objects = Vec::new();
        let mut dirs = vec![copy_dir.clone()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).expect("dir").flatten() {
                let p = e.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n != "tmp") {
                        dirs.push(p);
                    }
                } else if p.file_name().is_some_and(|n| n != "SEALED") {
                    objects.push(p);
                }
            }
        }
        assert_eq!(objects.len(), 2);
        let sealed_b = o.verify_copy(Arc::new(LocalFiles::open(&copy_dir).expect("copy")), &b);
        assert!(sealed_b.is_ok());
        let all = records.originals().expect("all");
        // Find b's object: the one whose removal makes b's check fail.
        let mut damaged = None;
        for path in &objects {
            let bytes = std::fs::read(path).expect("read");
            let mut bad = bytes.clone();
            let at = bad.len() / 2;
            bad[at] ^= 0x55;
            std::fs::write(path, &bad).expect("write");
            if o.verify_copy(Arc::new(LocalFiles::open(&copy_dir).expect("copy")), &b)
                .is_err()
            {
                damaged = Some(path.clone());
                break;
            }
            std::fs::write(path, &bytes).expect("put back");
        }
        assert!(damaged.is_some(), "b's copy damaged");
        let why = verify_originals(&to, &o, &all, &mut Vec::new()).expect_err("b is not right");
        assert!(why.contains(&b.key.to_string()), "{why}");
        let noted =
            std::fs::read_to_string(to.join("originals-verified/users.originals")).expect("noted");
        assert_eq!(noted, format!("{}\n", a.key), "only a held");
        // a is not read again; b still fails until its copy is right.
        assert!(verify_originals(&to, &o, &all, &mut Vec::new()).is_err());
        let _ = std::fs::remove_file(damaged.expect("path"));
        let copy = LocalFiles::open(&copy_dir).expect("copy");
        assert_eq!(
            crate::blob::mirror_files(live.as_ref(), &copy).expect("mirror"),
            1
        );
        assert_eq!(verify_originals(&to, &o, &all, &mut Vec::new()), Ok(1));
        assert_eq!(
            verify_originals(&to, &o, &all, &mut Vec::new()),
            Ok(0),
            "each checked once"
        );
        // A record whose file never reached the backup.
        let c = o
            .put(&mut jpeg(90_000).as_slice(), None)
            .expect("c")
            .original;
        let why = verify_originals(&to, &o, &records.originals().expect("all"), &mut Vec::new())
            .expect_err("c is not there");
        assert!(
            why.contains("not in the copy") && why.contains(&c.key.to_string()),
            "{why}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn settings_are_off_until_a_path_is_given() {
        let read = |t: &str| BackupSettings::from_config(&Config::from_text(t).expect("toml"));
        assert_eq!(read("").expect("read"), None);
        let s = read("[backup]\npath = \"/srv/backups\"\n")
            .expect("read")
            .expect("on");
        assert_eq!(s.every, Duration::from_secs(3600));
        assert_eq!(s.prune_after_start, Duration::from_secs(2 * 3600));
        assert!(read("[backup]\npath = \"x\"\nprune_after_start = \"0s\"\n").is_ok());
        assert!(read("[backup]\npath = \"x\"\nprune_after_start = \"2d\"\n").is_err());
        assert!(read("[backup]\npath = \"x\"\nevery = \"10s\"\n").is_err());
        assert!(read("[backup]\npath = \"x\"\nevery = \"30d\"\n").is_err());
    }

    #[test]
    fn a_second_set_aside_in_the_same_second_takes_the_next_name() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nex.500.old")).expect("dir");
        std::fs::create_dir_all(dir.join("nex.501.old")).expect("dir");
        assert_eq!(set_aside_name(&dir, 500), dir.join("nex.502.old"));
        assert_eq!(set_aside_name(&dir, 600), dir.join("nex.600.old"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_backup_from_before_sealing_is_put_aside_whole_and_never_written_over() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-sealing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        assert_eq!(
            set_aside_before(&dir, &SEALING, &|_| Ok(())).expect("none"),
            None
        );
        assert_eq!(before_change_warning(&dir), None);
        std::fs::create_dir_all(dir.join("nex")).expect("dir");
        std::fs::write(dir.join("nex/BACKUP"), "first").expect("write");
        // Backups put aside earlier were written before the seal too.
        for at in [100, 200] {
            std::fs::create_dir_all(dir.join(format!("nex.{at}.old"))).expect("dir");
            std::fs::write(dir.join(format!("nex.{at}.old/BACKUP")), "older").expect("write");
        }
        let aside = set_aside_before(&dir, &SEALING, &|_| Ok(()))
            .expect("aside")
            .expect("moved");
        assert_eq!(aside, dir.join(SEALING.aside));
        for at in [100, 200] {
            assert!(!dir.join(format!("nex.{at}.old")).exists());
            assert_eq!(
                std::fs::read_to_string(aside.join(format!("nex.{at}.old/BACKUP"))).expect("read"),
                "older"
            );
        }
        assert!(
            before_change_warning(&dir).is_some_and(|w| w.contains("unsealed")),
            "warned while it is kept"
        );
        assert!(!dir.join("nex").exists());
        assert_eq!(
            std::fs::read_to_string(aside.join("nex/BACKUP")).expect("read"),
            "first"
        );
        // A second pass (the first stopped halfway): the first stays.
        std::fs::create_dir_all(dir.join("nex")).expect("dir");
        std::fs::write(dir.join("nex/BACKUP"), "second").expect("write");
        set_aside_before(&dir, &SEALING, &|_| Ok(()))
            .expect("aside")
            .expect("moved");
        assert_eq!(
            std::fs::read_to_string(aside.join("nex/BACKUP")).expect("read"),
            "first"
        );
        let olds: Vec<String> = std::fs::read_dir(&aside)
            .expect("read")
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.ends_with(".old"))
            .collect();
        assert_eq!(olds.len(), 3);
        // The set-aside backups' pruning never reaches it.
        prune_set_aside(&dir);
        assert!(aside.join("nex/BACKUP").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backups_put_aside_earlier_go_with_it_even_with_no_current_one() {
        let dir =
            std::env::temp_dir().join(format!("wasp-backup-sealing-olds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nex.300.old")).expect("dir");
        std::fs::create_dir_all(dir.join("audit")).expect("dir");
        let aside = set_aside_before(&dir, &SEALING, &|_| Ok(()))
            .expect("aside")
            .expect("moved");
        assert!(aside.join("nex.300.old").exists());
        assert!(!dir.join("nex.300.old").exists());
        assert!(dir.join("audit").exists(), "only database backups move");
        // One from before the seal outside before-sealing, wherever it came
        // from, is warned about; one put aside after the seal is not.
        std::fs::create_dir_all(dir.join("nex.150.old")).expect("dir");
        std::fs::create_dir_all(dir.join("nex.99999999999.old")).expect("dir");
        let why = before_change_warning(&dir).expect("warned");
        assert!(why.contains("nex.150.old"), "{why}");
        assert!(!why.contains("nex.99999999999.old"), "{why}");
        // With before-sealing destroyed, the time it was sealed is still known.
        std::fs::remove_dir_all(&aside).expect("rm");
        let why = before_change_warning(&dir).expect("warned");
        assert!(
            why.contains("nex.150.old") && !why.contains("roll back"),
            "{why}"
        );
        std::fs::remove_dir_all(dir.join("nex.150.old")).expect("rm");
        assert_eq!(before_change_warning(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_kept_beside_a_new_base_after_keying_is_not_warned_about() {
        let dir =
            std::env::temp_dir().join(format!("wasp-backup-keyed-olds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nex")).expect("dir");
        std::fs::write(dir.join("nex/BACKUP"), "before keying").expect("write");
        set_aside_before(&dir, &KEYING, &|_| Ok(()))
            .expect("aside")
            .expect("moved");
        let keyed_at: u64 = std::fs::read_to_string(dir.join(KEYING.at_file))
            .expect("read")
            .trim()
            .parse()
            .expect("time");
        // A later rewrite of the store files begins a new base, and the
        // backup made since keying is kept beside it: it holds keyed names
        // only, so only before-keying is warned about.
        let after = format!("nex.{}.old", keyed_at + 1);
        std::fs::create_dir_all(dir.join(&after)).expect("dir");
        let why = before_change_warning(&dir).expect("warned");
        assert!(
            why.contains("before-keying") && !why.contains(&after),
            "{why}"
        );
        // One put aside before keying, outside before-keying, still is.
        let before = format!("nex.{}.old", keyed_at - 1);
        std::fs::create_dir_all(dir.join(&before)).expect("dir");
        let why = before_change_warning(&dir).expect("warned");
        assert!(
            why.contains(&before) && why.contains("before the database was keyed"),
            "{why}"
        );
        assert!(!why.contains(&after), "{why}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_backup_that_undoes_the_last_upgrade_is_the_one_restore_names() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let aside = dir.join(SEALING.aside);
        std::fs::create_dir_all(aside.join("nex")).expect("dir");
        // A folder from before RESTORE: its nex.
        assert_eq!(to_restore(&aside), Some(aside.join("nex")));
        // A later upgrade: the backup made just before it goes beside the
        // first, and the note says where before it is moved.
        std::fs::create_dir_all(dir.join("nex")).expect("dir");
        let noted = std::cell::RefCell::new(None);
        set_aside_before(&dir, &SEALING, &|into| {
            assert!(dir.join("nex").exists(), "noted before the move");
            *noted.borrow_mut() = Some(into.to_path_buf());
            Ok(())
        })
        .expect("aside");
        let noted = noted.into_inner().expect("noted");
        assert!(noted.exists() && noted != aside.join("nex"), "{noted:?}");
        std::fs::write(
            aside.join(RESTORE),
            noted
                .file_name()
                .expect("name")
                .to_string_lossy()
                .as_bytes(),
        )
        .expect("write");
        assert_eq!(to_restore(&aside), Some(noted));
        std::fs::write(aside.join(RESTORE), "none\n").expect("write");
        assert_eq!(to_restore(&aside), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_removes_a_whole_folder_a_few_files_at_a_time() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-paced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for at in [100, 200, 300] {
            let d = dir.join(format!("nex.{at}.old/stores/a"));
            std::fs::create_dir_all(&d).expect("dir");
            for n in 0..(PRUNE_BATCH_FILES + 3) {
                std::fs::write(d.join(format!("f{n}")), vec![0u8; 1000]).expect("file");
            }
        }
        let began = std::time::Instant::now();
        let bytes = prune_set_aside(&dir);
        assert_eq!(bytes, (PRUNE_BATCH_FILES as u64 + 3) * 1000);
        assert!(began.elapsed() >= PRUNE_PAUSE, "it paused between batches");
        assert!(!dir.join("nex.100.old").exists());
        assert!(dir.join("nex.200.old/stores/a/f0").exists());
        assert_eq!(prune_set_aside(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_newest_set_aside_backups_are_kept() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for at in [100, 300, 200, 400] {
            std::fs::create_dir_all(dir.join(format!("nex.{at}.old"))).expect("dir");
        }
        std::fs::create_dir_all(dir.join("nex")).expect("dir");
        prune_set_aside(&dir);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .expect("read")
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        left.sort();
        assert_eq!(left, ["nex", "nex.300.old", "nex.400.old"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A disk with room, so the tests don't hang on how full the machine's
    /// own disk is.
    const ROOMY: fn(&Path) -> Option<f64> = |_| Some(10.0);

    #[test]
    fn a_backup_folder_this_build_cannot_read_is_put_aside_for_a_new_base() {
        let dir =
            std::env::temp_dir().join(format!("wasp-backup-unreadable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        assert!(!make_at(&db, &to, &ROOMY).expect("first").incremental);
        // The last pass there finished.
        std::fs::write(to.join("nex").join(GOOD), b"7\n").expect("good");
        // A manifest this build can't read: damaged, or a newer format.
        std::fs::write(to.join("nex/BACKUP"), b"not a manifest this build knows").expect("damage");
        let made = make_at(&db, &to, &ROOMY).expect("a new base beside it");
        assert!(!made.incremental);
        let old = made.set_aside.expect("put aside");
        // Its finished point goes with it: the new base has none until its
        // own pass finishes, so a restore never takes the old one's.
        assert!(!to.join("nex").join(GOOD).exists());
        assert_eq!(std::fs::read(old.join(GOOD)).expect("moved"), b"7\n");
        assert_eq!(
            std::fs::read(old.join("BACKUP")).expect("kept whole"),
            b"not a manifest this build knows"
        );
        assert!(!to.join("nex.new").exists());
        // A new base half written when the site stopped is cleared first.
        std::fs::create_dir_all(to.join("nex.new")).expect("leftover");
        std::fs::write(to.join("nex.new/part"), b"half").expect("leftover file");
        // The new base restores, and the next backup appends to it.
        let into = dir.join("restored");
        crate::nex::restore(&to.join("nex"), &into).expect("restores");
        assert!(make_at(&db, &to, &ROOMY).expect("append").incremental);
        assert!(!to.join("nex.new").exists(), "the leftover is cleared");
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_that_stays_unreadable_gets_up_to_three_new_bases_a_day_apart() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        make_at(&db, &to, &ROOMY).expect("first");
        let damage = || std::fs::write(to.join("nex/BACKUP"), b"unreadable").expect("damage");
        let folders = || {
            std::fs::read_dir(&to)
                .expect("list")
                .filter(|e| e.as_ref().is_ok_and(|e| e.path().is_dir()))
                .count()
        };
        let a_day_on = || {
            let day_ago = now_secs() - FRESH_BASE_EVERY_S - 1;
            std::fs::write(to.join(FRESH_BASE_AT), format!("{day_ago}\n")).expect("a day on");
        };
        damage();
        let first = make_at(&db, &to, &ROOMY).expect("one new base");
        let oldest = first.set_aside.expect("aside");
        assert!(oldest.ends_with(format!(
            "nex.{}.unreadable",
            std::fs::read_to_string(to.join(FRESH_BASE_AT)).expect("at").trim()
        )));
        // Unreadable again the same day: no second new base yet, nothing
        // more on disk, a loud failure.
        let held = folders();
        damage();
        let why = make_at(&db, &to, &ROOMY).expect_err("once a day");
        assert!(
            why.contains("no new base beside it") && why.contains("one a day at most"),
            "{why}"
        );
        assert_eq!(folders(), held);
        // A day on each time: a second and a third new base, each with the
        // damaged one set aside beside the ones before.
        for n in 2..=UNREADABLE_MOST {
            a_day_on();
            // Unique names: one set aside per second at most.
            std::thread::sleep(Duration::from_millis(1100));
            damage();
            make_at(&db, &to, &ROOMY).expect("another new base a day on");
            assert_eq!(unreadable_backups(&to).len(), n);
        }
        // The fourth waits for a person; the oldest is never deleted.
        a_day_on();
        damage();
        let held = folders();
        let why = make_at(&db, &to, &ROOMY).expect_err("needs a person");
        assert!(
            why.contains("3 backups set aside as unreadable are there already"),
            "{why}"
        );
        assert_eq!(folders(), held, "nothing more on disk");
        assert!(oldest.is_dir(), "the oldest stays");
        assert!(to.join(NEEDS_A_PERSON).exists());
        // A person keeps them elsewhere; without room for a new base, none.
        for old in unreadable_backups(&to) {
            std::fs::remove_dir_all(old).expect("kept elsewhere");
        }
        ROOM.with(|r| r.set(Some(Some(0))));
        let why = make_at(&db, &to, &ROOMY).expect_err("no room");
        ROOM.with(|r| r.set(None));
        assert!(
            why.contains("there is no room beside it for a new base"),
            "{why}"
        );
        make_at(&db, &to, &ROOMY).expect("a new base with room");
        assert_eq!(unreadable_backups(&to).len(), 1);
        make_at(&db, &to, &ROOMY).expect("works");
        assert!(to.join(NEEDS_A_PERSON).exists());
        for old in unreadable_backups(&to) {
            std::fs::remove_dir_all(old).expect("kept elsewhere");
        }
        make_at(&db, &to, &ROOMY).expect("works");
        assert!(!to.join(NEEDS_A_PERSON).exists());
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_new_base_beside_an_unreadable_backup_once_the_disk_is_80_percent_full() {
        let to = std::env::temp_dir().join(format!("wasp-backup-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(&to).expect("dir");
        assert_eq!(fresh_base_refused_at(&to, &|_| Some(79.0)), None);
        assert_eq!(fresh_base_refused_at(&to, &|_| Some(79.9)), None);
        let why = fresh_base_refused_at(&to, &|_| Some(80.0)).expect("refused at 80%");
        assert!(why.contains("80% full"), "{why}");
        assert!(fresh_base_refused_at(&to, &|_| Some(97.0)).is_some());
        // A disk the system says nothing about doesn't stop it.
        assert_eq!(fresh_base_refused_at(&to, &|_| None), None);
        let _ = std::fs::remove_dir_all(&to);
    }

    #[test]
    fn a_backup_nex_db_no_longer_adds_to_is_put_aside_with_its_mark_and_a_new_base_begun() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-before-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let key = [9u8; 32];
        let db =
            NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "Someone",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        mark_running(&to, &db).expect("mark");
        let made = make(&db, &to).expect("first");
        mark_finished(&to, made.position).expect("finished");
        // Without its record a backup reads as one from before nex-db
        // vouched for backups: it is not added to.
        for file in ["AUTH", "AUTH.pending"] {
            let _ = std::fs::remove_file(to.join("nex").join(file));
        }
        accept_upgrade(&db);
        mark_running(&to, &db).expect("mark");
        let made = make(&db, &to).expect("a new base");
        mark_finished(&to, made.position).expect("finished");
        assert!(!made.incremental, "a new base");
        let aside: Vec<PathBuf> = std::fs::read_dir(&to)
            .expect("folder")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".before-upgrade"))
            })
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        // Its mark checks under the database's key, and no person is needed.
        let mark_key = crate::upgrade_mark::key_of(&key).expect("key");
        crate::upgrade_mark::check(&aside[0], &mark_key).expect("its mark");
        assert!(unreadable_backups(&to).is_empty());
        assert!(!to.join(NEEDS_A_PERSON).exists());
        // The next pass adds to the new base, and the copy aside stays.
        mark_running(&to, &db).expect("mark");
        let made = make(&db, &to).expect("added to");
        assert!(made.incremental);
        assert!(aside[0].is_dir());
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_put_aside_at_an_upgrade_restores_only_with_its_mark_or_on_your_word() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-upgrade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        // The exported master secret, kept off the server: the data folder
        // is gone, as it usually is when a restore is needed.
        let secret = dir.join("export.key");
        crate::secret::create(&secret).expect("secret");
        let master = crate::secret::read(&secret).expect("master");
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
        let to = dir.join("backup");
        {
            let db =
                NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
            crate::nex::NexAuth::new(db.clone())
                .add_account(
                    "one@example.com",
                    "One",
                    "member",
                    Some("a long password here"),
                )
                .expect("account");
            mark_running(&to, &db).expect("mark");
            let made = make(&db, &to).expect("first");
            mark_finished(&to, made.position).expect("finished");
            for file in ["AUTH", "AUTH.pending"] {
                let _ = std::fs::remove_file(to.join("nex").join(file));
            }
            accept_upgrade(&db);
            // As before the upgrade: the folder itself is refused, naming
            // the copy to restore instead.
            let refused = restore(&to, &dir.join("r0"), Some(&secret)).expect_err("before");
            assert!(refused.contains("before-upgrade"), "{refused}");
            mark_running(&to, &db).expect("mark");
            let made = make(&db, &to).expect("a new base");
            mark_finished(&to, made.position).expect("finished");
            db.close(Duration::from_secs(5)).expect("closed");
        }
        std::fs::remove_dir_all(dir.join("data")).expect("data folder gone");
        let aside = std::fs::read_dir(&to)
            .expect("folder")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(before_upgrade_name)
            })
            .expect("put aside");
        // No secret: refused, nothing made.
        let r1 = dir.join("r1");
        let refused = restore(&aside, &r1, None).expect_err("no secret");
        assert!(refused.contains("--secret"), "{refused}");
        assert!(!r1.join("nex").exists());
        // With it: the mark checks, a check reads it, and the restore opens.
        let checked = verify(&aside, Some(&secret)).expect("checked");
        assert!(checked.contains("1 account(s)"), "{checked}");
        let done = restore(&aside, &r1, Some(&secret)).expect("restored");
        assert!(done.said.contains("its mark checked"), "{done}");
        let back = NexDb::open_keyed(&r1.join("nex"), Duration::ZERO, Some(&key)).expect("opens");
        let found = crate::nex::NexAuth::new(back.clone())
            .known("one@example.com")
            .expect("read");
        assert!(found.is_some());
        back.close(Duration::from_secs(5)).expect("closed");
        // Its mark removed: refused, never taken for an old backup.
        let mark = std::fs::read(aside.join(crate::upgrade_mark::MARK)).expect("mark");
        std::fs::remove_file(aside.join(crate::upgrade_mark::MARK)).expect("removed");
        let r2 = dir.join("r2");
        let refused = restore(&aside, &r2, Some(&secret)).expect_err("no mark");
        assert!(
            refused.contains("no mark")
                && refused.contains(VOUCH_STEPS)
                && !refused.contains("--trust-unmarked-copy"),
            "{refused}"
        );
        assert!(!r2.join("nex").exists());
        // A file in it changed: refused too.
        std::fs::write(aside.join(crate::upgrade_mark::MARK), &mark).expect("back");
        std::fs::write(aside.join("added"), b"x").expect("added");
        let refused = restore(&aside, &r2, Some(&secret)).expect_err("changed");
        assert!(refused.contains("not the ones the mark"), "{refused}");
        assert!(!r2.join("nex").exists());
        std::fs::remove_file(aside.join("added")).expect("gone");
        // Another master secret doesn't check it.
        let other = dir.join("other.key");
        crate::secret::create(&other).expect("other");
        let refused = restore(&aside, &r2, Some(&other)).expect_err("other secret");
        assert!(refused.contains("doesn't check"), "{refused}");
        assert!(!r2.join("nex").exists());
        // On the operator's word, a copy with no mark is taken.
        std::fs::remove_file(aside.join(crate::upgrade_mark::MARK)).expect("removed");
        let done = restore_with(&aside, &r2, Some(&secret), false, None, true).expect("trusted");
        assert!(done.said.contains("on your word"), "{done}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_first_pass_after_the_upgrade_stopped_at_any_step_leaves_a_backup_a_restore_finds() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for step in 1..=3u8 {
            let dir = std::env::temp_dir()
                .join(format!("wasp-backup-kill-{step}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("dir");
            let secret = dir.join("export.key");
            crate::secret::create(&secret).expect("secret");
            let master = crate::secret::read(&secret).expect("master");
            let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
            let to = dir.join("backup");
            let db =
                NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
            crate::nex::NexAuth::new(db.clone())
                .add_account(
                    "one@example.com",
                    "One",
                    "member",
                    Some("a long password here"),
                )
                .expect("account");
            mark_running(&to, &db).expect("mark");
            let made = make(&db, &to).expect("first");
            mark_finished(&to, made.position).expect("finished");
            for file in ["AUTH", "AUTH.pending"] {
                let _ = std::fs::remove_file(to.join("nex").join(file));
            }
            accept_upgrade(&db);
            assert!(before_upgrade_due(&to));
            // The first pass after the upgrade, ended after `step`.
            mark_running(&to, &db).expect("mark");
            BEFORE_UPGRADE_STOP.with(|s| s.set(Some(step)));
            let stopped = make(&db, &to);
            BEFORE_UPGRADE_STOP.with(|s| s.set(None));
            assert!(
                stopped
                    .as_ref()
                    .is_err_and(|e| e.contains("stopped after step")),
                "step {step}: {stopped:?}"
            );
            let restored = |into: &str| restore(&to, &dir.join(into), Some(&secret));
            match step {
                // Checked, not marked: the backup is as the earlier build
                // left it, in place. This build refuses it and names what
                // comes next; the earlier build still restores it.
                1 => {
                    let refused = restored("r").expect_err("unmarked");
                    assert!(refused.contains("before-upgrade"), "step 1: {refused}");
                    assert!(!to.join("nex").join(crate::upgrade_mark::MARK).exists());
                }
                // Marked in place: never taken for the newest backup; by its
                // own folder, restored by its mark.
                2 => {
                    let refused = restored("r").expect_err("not the newest backup");
                    assert!(
                        refused.contains("not a backup made since the upgrade"),
                        "{refused}"
                    );
                    assert!(verify(&to, Some(&secret)).is_err());
                    let done = restore(&to.join("nex"), &dir.join("r"), Some(&secret))
                        .expect("restores by its mark");
                    assert!(done.said.contains("its mark checked"), "{done}");
                }
                // Put aside, no new base yet: the refusal names the copy,
                // and the copy restores.
                _ => {
                    let refused = restored("r").expect_err("no backup in place");
                    assert!(
                        refused.contains("The backup from before the last upgrade is"),
                        "step 3: {refused}"
                    );
                    let aside = std::fs::read_dir(&to)
                        .expect("folder")
                        .filter_map(Result::ok)
                        .map(|e| e.path())
                        .find(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(before_upgrade_name)
                        })
                        .expect("put aside");
                    assert!(refused.contains(&aside.display().to_string()), "{refused}");
                    restore(&aside, &dir.join("r"), Some(&secret)).expect("the copy restores");
                }
            }
            // The next pass finishes the job: one copy aside, marked, and a
            // new base the pass after adds to.
            mark_running(&to, &db).expect("mark");
            let made = make(&db, &to).expect("the next pass");
            mark_finished(&to, made.position).expect("finished");
            let asides: Vec<PathBuf> = std::fs::read_dir(&to)
                .expect("folder")
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(before_upgrade_name)
                })
                .collect();
            assert_eq!(asides.len(), 1, "step {step}: {asides:?}");
            crate::upgrade_mark::check(
                &asides[0],
                &crate::upgrade_mark::key_of(&key).expect("mark key"),
            )
            .expect("marked");
            assert!(!before_upgrade_due(&to));
            mark_running(&to, &db).expect("mark");
            assert!(make(&db, &to).expect("added to").incremental, "step {step}");
            db.close(Duration::from_secs(5)).expect("closed");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Trouble in the temporary folder at the check (full, here): the backup
    /// stays where it is, unmarked, the pass fails, and the next pass with
    /// room marks it and puts it aside. The record is used up only then.
    #[test]
    fn a_full_temporary_folder_leaves_the_backup_in_place_to_check_again() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, to, secret, key, db) = site_with_backups("room");
        for f in ["AUTH", "AUTH.pending"] {
            let _ = std::fs::remove_file(to.join("nex").join(f));
        }
        accept_upgrade(&db);
        ROOM.with(|r| r.set(Some(Some(0))));
        let full = one_pass(&db, &to);
        ROOM.with(|r| r.set(None));
        let full = full.expect_err("no room for the check");
        assert!(full.contains("tried again at the next pass"), "{full}");
        assert!(to.join("nex").join("BACKUP").exists(), "still in place");
        assert!(!to.join("nex").join(crate::upgrade_mark::MARK).exists());
        assert!(before_upgrade_asides(&to).is_empty());
        assert!(
            db.path().join(crate::upgrade_mark::ACCEPTED).exists(),
            "kept for the next pass"
        );
        let made = one_pass(&db, &to).expect("room again");
        assert!(!made.incremental, "a new base");
        let aside = before_upgrade_asides(&to);
        assert_eq!(aside.len(), 1);
        let mk = crate::upgrade_mark::key_of(&key).expect("mk");
        crate::upgrade_mark::check(&aside[0], &mk).expect("marked");
        restore(&aside[0], &dir.join("r"), Some(&secret)).expect("restores by its mark");
        assert!(
            !db.path().join(crate::upgrade_mark::ACCEPTED).exists(),
            "used up"
        );
        // Used up: the same again later is a person's to look at.
        for f in ["AUTH", "AUTH.pending"] {
            let _ = std::fs::remove_file(to.join("nex").join(f));
        }
        let _ = one_pass(&db, &to);
        assert_eq!(
            before_upgrade_asides(&to).len(),
            1,
            "no second copy put aside"
        );
        assert!(to.join(NEEDS_A_PERSON).exists());
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What `wasp db upgrade --reauthenticate` leaves for the next pass.
    fn accept_upgrade(db: &NexDb) {
        crate::upgrade_mark::write_accepted(db.path(), db.key_copy().as_deref(), now_secs())
            .expect("the record");
    }

    /// A site with one account, its backup made by this build (vouched for),
    /// and the exported secret.
    fn site_with_backups(name: &str) -> (PathBuf, PathBuf, PathBuf, [u8; 32], NexDb) {
        let dir = std::env::temp_dir().join(format!("wasp-upgrade-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let secret = dir.join("export.key");
        crate::secret::create(&secret).expect("secret");
        let master = crate::secret::read(&secret).expect("master");
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
        let to = dir.join("backup");
        let db =
            NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
        add_member(&db, "one@example.com");
        let made = one_pass(&db, &to).expect("first");
        assert!(!made.incremental);
        add_member(&db, "two@example.com");
        assert!(one_pass(&db, &to).expect("second").incremental);
        let k: [u8; 32] = *key;
        (dir, to, secret, k, db)
    }

    fn add_member(db: &NexDb, who: &str) {
        crate::nex::NexAuth::new(db.clone())
            .add_account(who, "Someone", "member", Some("a long password here"))
            .expect("account");
    }

    fn one_pass(db: &NexDb, to: &Path) -> Result<Made, String> {
        mark_running(to, db).expect("mark");
        let made = make(db, to)?;
        mark_finished(to, made.position).expect("finished");
        Ok(made)
    }

    fn before_upgrade_asides(to: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(to)
            .expect("folder")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(before_upgrade_name)
            })
            .collect();
        v.sort();
        v
    }

    fn files_under(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).expect("dir").flatten() {
            if e.path().is_dir() {
                files_under(&e.path(), base, out);
            } else {
                out.push(e.path().strip_prefix(base).expect("under").to_path_buf());
            }
        }
    }

    /// Any one byte changed in a backup this build made: the next pass must
    /// never put wasp's mark on it.
    #[test]
    fn a_backup_changed_after_the_upgrade_never_gets_a_mark() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, to, secret, key, db) = site_with_backups("flip");
        let mk = crate::upgrade_mark::key_of(&key).expect("mk");
        let whole = dir.join("whole");
        copy_all(&to, &whole);
        let mut files = Vec::new();
        files_under(&whole.join("nex"), &whole.join("nex"), &mut files);
        files.sort();
        let mut marked = Vec::new();
        for f in &files {
            let _ = std::fs::remove_dir_all(&to);
            copy_all(&whole, &to);
            let at = to.join("nex").join(f);
            let mut b = std::fs::read(&at).expect("read");
            if b.is_empty() {
                continue;
            }
            let mid = b.len() / 2;
            b[mid] ^= 1;
            std::fs::write(&at, &b).expect("write");
            let _ = one_pass(&db, &to);
            let asides = before_upgrade_asides(&to);
            let ok = asides
                .iter()
                .any(|a| crate::upgrade_mark::check(a, &mk).is_ok());
            if let Some(a) = asides.first() {
                assert!(
                    restore(a, &dir.join("r"), Some(&secret)).is_err(),
                    "{}",
                    f.display()
                );
                let _ = std::fs::remove_dir_all(dir.join("r"));
            }
            if ok {
                marked.push(f.clone());
            }
        }
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(marked.is_empty(), "changed and marked: {marked:?}");
    }

    /// An older copy of the backup's files, without its record, where the
    /// backup belongs.
    #[test]
    fn an_older_copy_without_its_record_never_gets_a_mark() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, to, secret, key, db) = site_with_backups("strip");
        let old = dir.join("old");
        copy_all(&to, &old);
        add_member(&db, "three@example.com");
        one_pass(&db, &to).expect("third");
        std::fs::remove_dir_all(to.join("nex")).expect("gone");
        copy_all(&old.join("nex"), &to.join("nex"));
        for f in ["AUTH", "AUTH.pending"] {
            let _ = std::fs::remove_file(to.join("nex").join(f));
        }
        assert!(
            restore(&to, &dir.join("r0"), Some(&secret)).is_err(),
            "refused before the pass"
        );
        // No upgrade accepted: never marked, never put aside as from before
        // one; a person is needed.
        let _ = one_pass(&db, &to);
        let mk = crate::upgrade_mark::key_of(&key).expect("mk");
        let aside = before_upgrade_asides(&to);
        let marked = crate::upgrade_mark::check(&to.join("nex"), &mk);
        let needs = to.join(NEEDS_A_PERSON).exists();
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            aside.is_empty() && marked.is_err() && needs,
            "aside {aside:?}, mark {marked:?}, needs a person {needs}"
        );
    }

    /// The copy from before the upgrade put back where the newest backup
    /// belongs: neither a restore of the backup folder nor a check of it may
    /// take it for the newest backup.
    #[test]
    fn a_marked_copy_put_back_is_not_the_newest_backup() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, to, secret, _key, db) = site_with_backups("replay");
        for f in ["AUTH", "AUTH.pending"] {
            let _ = std::fs::remove_file(to.join("nex").join(f));
        }
        accept_upgrade(&db);
        one_pass(&db, &to).expect("the first pass after the upgrade");
        add_member(&db, "three@example.com");
        one_pass(&db, &to).expect("later");
        db.close(Duration::from_secs(5)).expect("closed");
        let aside = before_upgrade_asides(&to).remove(0);
        std::fs::remove_dir_all(to.join("nex")).expect("gone");
        copy_all(&aside, &to.join("nex"));
        let v = verify(&to, Some(&secret));
        let r = restore(&to, &dir.join("r"), Some(&secret)).map(|r| r.said);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(v.is_err() && r.is_err(), "check {v:?}; restore {r:?}");
    }

    #[test]
    fn a_start_refused_for_a_wrong_key_keeps_the_clean_close() {
        let dir = std::env::temp_dir().join(format!("wasp-wrong-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nex = dir.join("data/nex");
        let db = NexDb::open_keyed(&nex, Duration::ZERO, Some(&[3; 32])).expect("open");
        db.close(Duration::from_secs(5)).expect("closed");
        assert!(nex.join("CLOSED").exists());
        for _ in 0..2 {
            assert!(NexDb::open_keyed(&nex, Duration::ZERO, Some(&[4; 32])).is_err());
            assert!(
                nex.join("CLOSED").exists(),
                "nothing changed: still closed cleanly"
            );
        }
        let db = NexDb::open_keyed(&nex, Duration::ZERO, Some(&[3; 32])).expect("the right key");
        db.close(Duration::from_secs(5)).expect("closed");
        assert!(!dir.join("data/nex.crash-copies").exists(), "no crash copy");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_cut_short_restores_up_to_the_last_one_that_finished() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let add = |db: &NexDb, who: &str| {
            crate::nex::NexAuth::new(db.clone())
                .add_account(who, "Someone", "member", Some("a long password here"))
                .expect("account");
        };
        {
            let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
            // The first backup is cut short before its files are copied:
            // nothing finished, so there is nothing to restore.
            add(&db, "one@example.com");
            mark_running(&to, &db).expect("mark");
            make(&db, &to).expect("first");
            let refused = restore(&to, &dir.join("r0"), None).expect_err("refused");
            assert!(refused.contains("was cut short"), "{refused}");
            assert!(
                verify(&to, None)
                    .expect_err("refused")
                    .contains("was cut short")
            );
            // The next one finishes.
            mark_running(&to, &db).expect("mark");
            let made = make(&db, &to).expect("second");
            mark_finished(&to, made.position).expect("finished");
            assert!(!to.join(RUNNING).exists());
            // Then one is cut short: the account added before it is in the
            // database's backup, but its files never were.
            add(&db, "two@example.com");
            mark_running(&to, &db).expect("mark");
            make(&db, &to).expect("third");
            db.close(Duration::from_secs(5)).expect("closed");
        }
        let said = restore(&to, &dir.join("r1"), None).expect("restored").said;
        assert!(said.contains("the newest backup was cut short"), "{said}");
        assert!(
            verify(&to, None)
                .expect("verified")
                .contains("users 1 account(s)"),
            "the cut-short backup's account is left out"
        );
        // A later backup that finishes is trusted whole again.
        {
            let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
            mark_running(&to, &db).expect("mark");
            let made = make(&db, &to).expect("fourth");
            mark_finished(&to, made.position).expect("finished");
            db.close(Duration::from_secs(5)).expect("closed");
        }
        assert!(
            verify(&to, None)
                .expect("verified")
                .contains("users 2 account(s)")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tests that check backups, one at a time: one of them counts the
    /// temporary copies a check leaves, and others count the failed passes
    /// in a row, which any test's finished pass sets back to 0.
    pub(crate) static VERIFYING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn one_backup_pass_marks_itself_finished_once_the_files_are_in() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::blob::LocalFiles;
        use crate::originals::{Originals, tests::jpeg};
        let dir = std::env::temp_dir().join(format!("wasp-backup-pass-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = crate::nex::NexAuth::new(db.clone());
        auth.add_account(
            "one@example.com",
            "One",
            "member",
            Some("a long password here"),
        )
        .expect("account");
        let live =
            Arc::new(LocalFiles::open(&dir.join("data/blobs/users.originals")).expect("live"));
        let o = Originals::new(live.clone(), None, Arc::new(auth), "users").expect("store");
        o.put(&mut jpeg(70_000).as_slice(), None).expect("a");
        let blobs: Blobs = vec![("users.originals".to_owned(), live.clone())];
        let originals: crate::originals::OriginalStores =
            Arc::new(std::sync::Mutex::new(vec![("users".to_owned(), o.clone())]));
        let pass = back_up_once(&db, &to, None, &blobs, &originals);
        let made = pass.made.expect("made");
        assert!(pass.blobs.is_empty(), "{:?}", pass.blobs);
        assert!(!to.join(RUNNING).exists());
        assert_eq!(
            std::fs::read_to_string(to.join("nex").join(GOOD))
                .expect("good")
                .trim(),
            made.position.to_string()
        );
        let said = verify(&to, None).expect("verified");
        assert!(
            said.contains("users 1 original(s), each with its file"),
            "{said}"
        );
        drop(originals);
        drop(o);
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_that_fails_part_way_leaves_no_database() {
        let dir = std::env::temp_dir().join(format!("wasp-restore-fails-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        make(&db, &to).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
        // The base's catalog taken out: nex-db reads it while it copies.
        let catalog = walk(&to.join("nex"))
            .into_iter()
            .find(|p| p.file_name().is_some_and(|n| n == "catalog.ckpt"))
            .unwrap_or_else(|| panic!("no catalog in {:?}", walk(&to.join("nex"))));
        std::fs::remove_file(catalog).expect("rm");
        let into = dir.join("restored");
        let refused = restore(&to, &into, None).expect_err("a file missing");
        assert!(refused.contains("nothing was left"), "{refused}");
        assert!(!into.join("nex").exists(), "no half-restored database");
        assert!(!left_restoring(&into), "its own folder removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn left_restoring(data: &Path) -> bool {
        std::fs::read_dir(data)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(RESTORING))
    }

    fn one_backup(dir: &Path) -> PathBuf {
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        make(&db, &to).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
        to
    }

    #[test]
    fn a_restore_leaves_alone_what_came_into_nex_while_it_ran() {
        let dir = std::env::temp_dir().join(format!("wasp-restore-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = one_backup(&dir);
        let into = dir.join("restored");
        fn fill(nex: &Path) {
            std::fs::create_dir_all(nex).expect("nex");
            std::fs::write(nex.join("theirs"), b"a database's own bytes").expect("theirs");
        }
        BEFORE_MOVE.with(|h| h.set(Some(fill)));
        let refused = restore(&to, &into, None);
        BEFORE_MOVE.with(|h| h.set(None));
        let refused = refused.expect_err("something came into nex");
        assert!(refused.contains("is not empty"), "{refused}");
        assert_eq!(
            std::fs::read(into.join("nex/theirs")).expect("kept"),
            b"a database's own bytes"
        );
        assert_eq!(std::fs::read_dir(into.join("nex")).expect("nex").count(), 1);
        assert!(!left_restoring(&into), "only its own folder removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_restore_refuses_a_nex_it_cant_read_and_keeps_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wasp-restore-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = one_backup(&dir);
        let nex = dir.join("restored/nex");
        std::fs::create_dir_all(&nex).expect("nex");
        std::fs::write(nex.join("theirs"), b"kept").expect("theirs");
        std::fs::set_permissions(&nex, std::fs::Permissions::from_mode(0o000)).expect("mode");
        if std::fs::read_dir(&nex).is_ok() {
            // Run as root: every folder reads.
            std::fs::set_permissions(&nex, std::fs::Permissions::from_mode(0o700)).expect("mode");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let refused = restore(&to, &dir.join("restored"), None).expect_err("unreadable");
        assert!(refused.contains("can't be read"), "{refused}");
        std::fs::set_permissions(&nex, std::fs::Permissions::from_mode(0o700)).expect("mode");
        assert_eq!(std::fs::read(nex.join("theirs")).expect("kept"), b"kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wrong_secret_writes_no_copy_and_the_right_one_then_restores() {
        let dir = std::env::temp_dir().join(format!("wasp-restore-secret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let right = dir.join("right.key");
        let wrong = dir.join("wrong.key");
        std::fs::create_dir_all(&dir).expect("dir");
        let master = crate::secret::read_or_create(&right).expect("secret");
        let _ = crate::secret::read_or_create(&wrong).expect("another");
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
        let to = dir.join("backup");
        let db =
            NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        make(&db, &to).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
        let data = dir.join("restored");
        let refused = restore(&to, &data, Some(&wrong)).expect_err("the wrong secret");
        assert!(refused.contains(crate::nex::SECRET_REFUSED), "{refused}");
        assert!(!data.join("gate.key").exists(), "no copy of a wrong secret");
        assert!(!data.join("nex").exists());
        assert!(!left_restoring(&data));
        let done = restore(&to, &data, Some(&right)).expect("the right one, same folder");
        assert!(done.whole(), "{done}");
        assert_eq!(
            std::fs::read(data.join("gate.key")).expect("copied"),
            std::fs::read(&right).expect("right")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_open_that_fails_for_the_check_leaves_the_restore_in_place() {
        let dir = std::env::temp_dir().join(format!("wasp-restore-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = one_backup(&dir);
        let data = dir.join("restored");
        FAIL_OPEN.with(|f| f.set(true));
        let done = restore(&to, &data, None);
        FAIL_OPEN.with(|f| f.set(false));
        let done = done.expect("restored all the same");
        assert!(!done.whole());
        assert!(
            done.missing.is_empty(),
            "a check that couldn't run isn't missing: {done}"
        );
        assert!(done.not_opened.is_some(), "{done}");
        assert!(data.join("nex").is_dir(), "the database is in place");
        assert!(!left_restoring(&data));
        drop(NexDb::open(&data.join("nex")).expect("it opens"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_start_refuses_while_a_restore_into_its_folder_didnt_finish() {
        let dir = std::env::temp_dir().join(format!("wasp-restore-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = one_backup(&dir);
        let data = dir.join("restored");
        // As a stop before the move leaves it: the restore's own folder,
        // and no `nex`.
        let staging = data.join(format!("{RESTORING}1"));
        crate::nex::restore_at(&to.join("nex"), &staging.join("nex"), None).expect("restore");
        assert!(!data.join("nex").exists());
        let refused = NexDb::open(&data.join("nex")).expect_err("a restore didn't finish");
        assert!(
            refused
                .message()
                .contains("a restore into it didn't finish"),
            "{refused}"
        );
        assert!(!data.join("nex").exists(), "no new database made");
        // An empty `nex` beside it is the same.
        std::fs::create_dir(data.join("nex")).expect("empty nex");
        let refused = NexDb::open(&data.join("nex")).expect_err("empty, and unfinished");
        assert!(refused.message().contains("didn't finish"), "{refused}");
        assert_eq!(std::fs::read_dir(data.join("nex")).expect("nex").count(), 0);
        std::fs::remove_dir(data.join("nex")).expect("rm");
        std::fs::remove_dir_all(&staging).expect("rm");
        // `wasp rollback` stopped between its two moves.
        let done = crate::format::CHANGES[0].done;
        std::fs::create_dir(data.join("nex.restoring")).expect("rollback's");
        std::fs::create_dir(data.join(format!("nex.{done}-100"))).expect("aside");
        let refused = NexDb::open(&data.join("nex")).expect_err("rollback unfinished");
        assert!(
            refused.message().contains("`wasp rollback` stopped")
                && refused.message().contains(&format!("nex.{done}-100")),
            "{refused}"
        );
        assert!(!data.join("nex").exists());
        std::fs::remove_dir(data.join("nex.restoring")).expect("rm");
        drop(NexDb::open(&data.join("nex")).expect("opens once it's gone"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_stopped_after_its_files_moved_in_can_run_again() {
        let dir = std::env::temp_dir().join(format!("wasp-restore-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let secret = dir.join("site.key");
        std::fs::create_dir_all(&dir).expect("dir");
        let master = crate::secret::read_or_create(&secret).expect("secret");
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
        let to = dir.join("backup");
        let db =
            NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        make(&db, &to).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
        let audit = to.join(crate::audit::BACKUP_FOLDER);
        std::fs::create_dir_all(&audit).expect("audit");
        std::fs::write(audit.join("audit.log"), b"from the backup\n").expect("log");
        let data = dir.join("restored");
        // Something at `nex` after the files moved in: the last step fails.
        fn block(nex: &Path) {
            std::fs::write(nex, b"not a folder").expect("block");
        }
        BEFORE_MOVE.with(|h| h.set(Some(block)));
        let refused = restore(&to, &data, Some(&secret));
        BEFORE_MOVE.with(|h| h.set(None));
        let refused = refused.expect_err("blocked");
        assert!(
            refused.contains("gate.key (a copy of the master secret)")
                && refused.contains("the database was not moved in")
                && !refused.contains("nothing was left"),
            "{refused}"
        );
        assert!(data.join("gate.key").is_file());
        assert!(!left_restoring(&data));
        std::fs::remove_file(data.join("nex")).expect("unblock");
        // What the folder has already stays as it is, and is named.
        std::fs::write(data.join("audit.log"), b"newer than the backup\n").expect("newer");
        let done = restore(&to, &data, Some(&secret)).expect("again, same folder");
        assert!(done.whole(), "{done}");
        assert_eq!(done.kept, vec!["audit.log".to_owned()], "{done}");
        assert!(
            done.to_string().contains("\nkept as it was: audit.log"),
            "{done}"
        );
        assert_eq!(
            std::fs::read(data.join("audit.log")).expect("log"),
            b"newer than the backup\n"
        );
        assert!(data.join("nex").is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                found.extend(walk(&p));
            } else {
                found.push(p);
            }
        }
        found
    }

    #[test]
    fn a_cut_short_first_backup_names_the_copy_set_aside_and_a_prune_keeps_it() {
        let dir = std::env::temp_dir().join(format!("wasp-cut-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        std::fs::create_dir_all(to.join("nex")).expect("nex");
        std::fs::write(to.join("nex/BACKUP"), b"x").expect("base");
        std::fs::write(to.join(RUNNING), b"1\n").expect("running");
        // Nothing set aside: another folder.
        let said = restore_point(&to).expect_err("nothing finished");
        assert!(said.contains("No copy set aside beside it holds a finished backup: restore from another backup folder"), "{said}");
        let aside = |at: u64, mark: Option<&str>| {
            let p = to.join(format!("nex.{at}.old"));
            std::fs::create_dir_all(&p).expect("aside");
            std::fs::write(p.join("BACKUP"), b"x").expect("base");
            if let Some(m) = mark {
                std::fs::write(p.join(m), b"7\n").expect("mark");
            }
            p
        };
        aside(100, Some(GOOD));
        let named = aside(200, Some(ENDED));
        aside(300, None);
        aside(400, None);
        aside(500, None);
        // Marks alone restore nothing.
        let empty = to.join("nex.600.old");
        std::fs::create_dir_all(&empty).expect("empty");
        std::fs::write(empty.join(GOOD), b"7\n").expect("mark");
        let said = restore_point(&to).expect_err("nothing finished");
        assert!(
            said.contains(&format!("is {}:", named.display()))
                && said.contains(&format!(
                    "wasp restore {} <new data folder>",
                    named.display()
                ))
                && said.contains("accounts removed after that are back"),
            "{said}"
        );
        prune_set_aside(&to);
        assert!(named.join("BACKUP").exists(), "the named copy stays");
        assert!(
            to.join("nex.100.old").exists(),
            "the newest with a good mark stays"
        );
        assert!(
            !to.join("nex.300.old").exists(),
            "an unmarked older one goes"
        );
        assert_eq!(restore_point(&to).expect_err("still"), said);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every folder and file under `dir`, with each file's bytes, but for
    /// the database's own part (`nex`).
    fn as_it_is(dir: &Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn add(
            at: &Path,
            top: &Path,
            out: &mut std::collections::BTreeMap<PathBuf, Option<Vec<u8>>>,
        ) {
            for e in std::fs::read_dir(at).into_iter().flatten().flatten() {
                let p = e.path();
                if p == top.join("nex") {
                    continue;
                }
                if p.is_dir() {
                    out.insert(p.clone(), None);
                    add(&p, top, out);
                } else {
                    out.insert(p.clone(), Some(std::fs::read(&p).expect("read")));
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        add(dir, dir, &mut out);
        out
    }

    #[test]
    fn a_restore_and_a_check_change_nothing_in_the_backup() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::blob::LocalFiles;
        use crate::originals::{Originals, tests::jpeg};
        let dir = std::env::temp_dir().join(format!("wasp-backup-as-is-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = crate::nex::NexAuth::new(db.clone());
        auth.add_account(
            "one@example.com",
            "One",
            "member",
            Some("a long password here"),
        )
        .expect("account");
        let live =
            Arc::new(LocalFiles::open(&dir.join("data/blobs/users.originals")).expect("live"));
        let o = Originals::new(live.clone(), None, Arc::new(auth), "users").expect("store");
        o.put(&mut jpeg(70_000).as_slice(), None).expect("a");
        let blobs: Blobs = vec![("users.originals".to_owned(), live.clone())];
        let originals: crate::originals::OriginalStores =
            Arc::new(std::sync::Mutex::new(vec![("users".to_owned(), o.clone())]));
        assert!(back_up_once(&db, &to, None, &blobs, &originals).finished);
        // A copy a pass is writing right now.
        let tmp = to.join("blobs/users.originals/tmp");
        assert!(tmp.is_dir());
        std::fs::write(tmp.join("0123456789abcdef01234567"), b"part of a file").expect("left");
        let before = as_it_is(&to);
        verify(&to, None).expect("verified");
        assert_eq!(as_it_is(&to), before, "a check changes nothing");
        restore(&to, &dir.join("restored"), None).expect("restores");
        assert_eq!(as_it_is(&to), before, "a restore changes nothing");
        assert!(dir.join("restored/nex").is_dir());
        // A backup's store whose folder has no tmp/ at all: still none.
        std::fs::remove_dir_all(&tmp).expect("rm");
        let before = as_it_is(&to);
        verify(&to, None).expect("verified");
        restore(&to, &dir.join("restored-again"), None).expect("restores");
        assert_eq!(as_it_is(&to), before, "no folder made");
        drop(originals);
        drop(o);
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_check_fails_when_an_original_it_names_has_no_file() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::blob::LocalFiles;
        use crate::originals::{Originals, tests::jpeg};
        let dir = std::env::temp_dir().join(format!("wasp-backup-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = crate::nex::NexAuth::new(db.clone());
        auth.add_account(
            "one@example.com",
            "One",
            "member",
            Some("a long password here"),
        )
        .expect("account");
        let live =
            Arc::new(LocalFiles::open(&dir.join("data/blobs/users.originals")).expect("live"));
        let o = Originals::new(live.clone(), None, Arc::new(auth), "users").expect("store");
        o.put(&mut jpeg(70_000).as_slice(), None).expect("a");
        let copy = LocalFiles::open(&to.join("blobs/users.originals")).expect("copy");
        crate::blob::mirror_files(live.as_ref(), &copy).expect("mirror");
        let b = o.put(&mut jpeg(80_000).as_slice(), None).expect("b");
        // The database's backup names both; the copy holds the first only.
        db.backup(&to.join("nex")).expect("backup");
        let said = verify(&to, None).expect_err("a file missing");
        assert!(
            said.contains("1 of 2 original(s) the backup names have no file")
                && said.ends_with(&format!("missing: {}", b.original.key)),
            "the missing one named: {said}"
        );
        // A restore of it restores, and names what is missing the same way.
        let restored = restore(&to, &dir.join("restored"), None).expect("restores");
        assert_eq!(restored.missing.len(), 1, "{restored}");
        assert!(
            restored.missing[0].contains(&b.original.key.to_string())
                && restored.missing[0].contains("1 of 2 original(s)"),
            "{restored}"
        );
        assert!(dir.join("restored/nex").is_dir());
        // A data folder whose store has a file newer than the backup keeps
        // it: a restore only adds.
        let keep = dir.join("keep");
        let kept = LocalFiles::open(&keep.join("blobs/users.originals")).expect("keep");
        crate::blob::mirror_files(live.as_ref(), &kept).expect("mirror");
        let before: Vec<_> = walk(&keep.join("blobs/users.originals"))
            .into_iter()
            .map(|p| std::fs::read(&p).map(|b| (p, b)).expect("read"))
            .collect();
        drop(kept);
        restore(&to, &keep, None).expect("restores");
        for (p, bytes) in &before {
            assert_eq!(
                &std::fs::read(p).expect("still there"),
                bytes,
                "{}",
                p.display()
            );
        }
        assert!(
            !std::fs::read_dir(dir.join("restored"))
                .expect("restored")
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("nex.restoring"))
        );
        // A pass that ended naming another file doesn't cover it...
        let ended = to.join("nex").join(ENDED);
        std::fs::write(&ended, "1\nusers.originals/00ff\nw/ab\n").expect("ended");
        assert!(verify(&to, None).is_err());
        // ...one naming it does, by key or the whole store, and says so.
        for named in [
            format!("users.originals/{}", b.original.key),
            "users.originals/*".to_owned(),
        ] {
            std::fs::write(&ended, format!("1\n{named}\n")).expect("ended");
            let named_restore = dir.join(format!("named-{}", named.len()));
            let done = restore(&to, &named_restore, None).expect("restores");
            assert!(
                !done.whole() && done.missing.is_empty() && done.named_missing.len() == 1,
                "a file the marks name is just as missing: {done}"
            );
            let said = verify(&to, None).expect("an ended backup verifies");
            assert!(
                said.contains(
                    "users 2 original(s), each with its file but the 1 named missing below"
                ) && said.contains(named.trim_end_matches("/*")),
                "{said}"
            );
        }
        std::fs::remove_file(&ended).expect("rm");
        crate::blob::mirror_files(live.as_ref(), &copy).expect("mirror");
        let said = verify(&to, None).expect("verified");
        assert!(
            said.contains("users 2 original(s), each with its file"),
            "{said}"
        );
        drop(o);
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_check_restores_opens_and_reads_it_then_leaves_nothing() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let secret = dir.join("gate.key");
        crate::secret::create(&secret).expect("secret");
        let before = std::fs::read(&secret).expect("read");
        let master = crate::secret::read(&secret).expect("master");
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
        {
            let db =
                NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
            crate::nex::NexAuth::new(db.clone())
                .add_account(
                    "one@example.com",
                    "One",
                    "member",
                    Some("a long password here"),
                )
                .expect("account");
            db.backup(&dir.join("backup/nex")).expect("backup");
        }
        let scratch = || {
            std::fs::read_dir(std::env::temp_dir())
                .map(|e| {
                    e.flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with(&format!("wasp-verify-{}-", std::process::id()))
                        })
                        .count()
                })
                .unwrap_or(0)
        };

        let said = verify(&dir.join("backup"), Some(&secret)).expect("verified");
        assert!(
            said.contains("restores and opens with the master secret"),
            "{said}"
        );
        assert!(said.contains("users 1 account(s)"), "{said}");
        assert_eq!(scratch(), 0, "the temporary copy is gone");
        assert_eq!(
            std::fs::read(&secret).expect("read"),
            before,
            "the secret untouched"
        );

        let refused = verify(&dir.join("backup"), None).expect_err("needs the secret");
        assert!(refused.contains("did not open"), "{refused}");
        let other = dir.join("other.key");
        crate::secret::create(&other).expect("other");
        assert!(
            verify(&dir.join("backup"), Some(&other)).is_err(),
            "a wrong secret fails"
        );
        assert!(verify(&dir.join("nothing"), Some(&secret)).is_err());
        assert!(
            verify(&dir.join("backup"), Some(&dir.join("missing.key"))).is_err(),
            "a missing secret is never made"
        );
        assert!(!dir.join("missing.key").exists());
        assert_eq!(scratch(), 0, "nothing left after a failure either");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_never_goes_over_a_database() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-over-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("backup/nex")).expect("dir");
        std::fs::write(dir.join("backup/nex/BACKUP"), b"x").expect("file");
        std::fs::create_dir_all(dir.join("data/nex")).expect("dir");
        std::fs::write(dir.join("data/nex/LOCK"), b"x").expect("file");
        let refused = restore(&dir.join("backup"), &dir.join("data"), None).expect_err("refused");
        assert!(refused.contains("not empty"), "{refused}");
        assert!(restore(&dir.join("nothing"), &dir.join("new"), None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pass_db(name: &str) -> (PathBuf, NexDb, crate::nex::NexAuth) {
        let dir = std::env::temp_dir().join(format!("wasp-pass-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = crate::nex::NexAuth::new(db.clone());
        (dir, db, auth)
    }

    fn pass_add(auth: &crate::nex::NexAuth, who: &str) {
        auth.add_account(who, "One", "member", Some("a long password here"))
            .expect("account");
    }

    fn put_file(store: &crate::blob::LocalFiles, byte: u8) {
        use crate::blob::Objects as _;
        use std::io::Write as _;
        let mut w = store.create().expect("create");
        w.write_all(&[byte; 64]).expect("write");
        w.keep(&crate::blob::Name([byte; 32])).expect("keep");
    }

    fn field(name: &str) -> Option<u64> {
        status_fields()
            .into_iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }

    #[test]
    fn a_pass_with_files_it_cannot_copy_counts_and_restores_to_its_last_commit_naming_them() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("files");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        let live = Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"));
        put_file(&live, 1);
        let blobs: Blobs = vec![("w".to_owned(), live.clone())];
        let none = crate::originals::OriginalStores::default();
        let first = back_up_once(&db, &to, None, &blobs, &none);
        assert!(
            first.finished && first.blobs.is_empty(),
            "{:?}",
            first.blobs
        );
        assert_eq!(field("backup_failures"), Some(0));
        // From now on this realm's copy can't be written.
        std::fs::remove_dir_all(to.join("blobs/w")).expect("rm");
        std::fs::write(to.join("blobs/w"), b"x").expect("in the way");
        put_file(&live, 2);
        for who in ["b@example.com", "c@example.com", "d@example.com"] {
            pass_add(&auth, who);
            let pass = back_up_once(&db, &to, None, &blobs, &none);
            assert!(!pass.finished && !pass.blobs.is_empty());
            assert!(to.join("nex").join(ENDED).exists() && !to.join(RUNNING).exists());
        }
        assert_eq!(field("backup_failures"), Some(3), "three in a row");
        // The copy's folder can't be opened: the whole store is named.
        assert_eq!(field("backup_files_missing"), Some(0));
        assert_eq!(field("backup_stores_missing"), Some(1));
        assert_eq!(field("backup_restore_cut_short"), Some(0));
        assert!(field("backup_restore_age_s").is_some());
        let said = verify(&to, None).expect("verify");
        assert!(
            said.contains("A restore goes to the last commit")
                && said.contains(
                    "without any file of the store(s) that backup could not list or check: w"
                ),
            "{said}"
        );
        std::fs::remove_file(to.join("blobs/w")).expect("rm");
        let restored = restore(&to, &dir.join("restored"), None)
            .expect("restore")
            .said;
        assert!(
            restored.contains("could not list or check: w"),
            "{restored}"
        );
        let back = NexDb::open_keyed(&dir.join("restored/nex"), Duration::ZERO, None).expect("o");
        assert_eq!(
            crate::nex::NexAuth::new(back.clone())
                .accounts()
                .expect("accounts")
                .len(),
            4,
            "every account the last commit holds"
        );
        back.close(Duration::from_secs(5)).expect("closed");
        // The next pass that copies everything is whole again.
        let pass = back_up_once(&db, &to, None, &blobs, &none);
        assert!(pass.finished, "{:?}", pass.blobs);
        assert!(!to.join("nex").join(ENDED).exists() && to.join("nex").join(GOOD).exists());
        assert_eq!(field("backup_failures"), Some(0));
        assert_eq!(field("backup_files_missing"), Some(0));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_that_cannot_be_marked_running_is_counted() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, _auth) = pass_db("mark");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        assert_eq!(field("backup_failures"), Some(0));
        std::fs::create_dir_all(to.join(RUNNING).join("x")).expect("in the way");
        for _ in 0..3 {
            assert!(
                back_up_once(&db, &to, None, &Vec::new(), &none)
                    .made
                    .is_err()
            );
        }
        assert_eq!(field("backup_failures"), Some(3), "three failed in a row");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_pass_that_ran_to_its_end_prunes_and_the_newest_marked_copies_always_stay() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, _auth) = pass_db("prune");
        let to = dir.join("backup");
        let all = [50, 100, 150, 200, 300];
        for at in all {
            std::fs::create_dir_all(to.join(format!("nex.{at}.old"))).expect("dir");
            std::fs::write(to.join(format!("nex.{at}.old/BACKUP")), b"x").expect("backup");
        }
        for at in [50, 100] {
            std::fs::write(to.join(format!("nex.{at}.old")).join(GOOD), "7\n").expect("good");
        }
        std::fs::write(to.join("nex.150.old").join(ENDED), "8\nw/*\n").expect("ended");
        let kept = || -> Vec<u64> {
            let mut at: Vec<u64> = set_aside_backups(&to).into_iter().map(|(t, _)| t).collect();
            at.sort_unstable();
            at
        };
        // A pass that never got through (here its mark can't be written).
        std::fs::create_dir_all(to.join(RUNNING).join("x")).expect("in the way");
        let none = crate::originals::OriginalStores::default();
        assert!(
            back_up_once(&db, &to, None, &Vec::new(), &none)
                .made
                .is_err()
        );
        assert_eq!(kept(), all, "none pruned");
        std::fs::remove_dir_all(to.join(RUNNING)).expect("rm");
        // One that ran to its end with a store it couldn't copy: the two
        // newest stay, and the newest with each mark, however old.
        std::fs::create_dir_all(to.join("blobs")).expect("dir");
        std::fs::write(to.join("blobs/w"), b"x").expect("in the way");
        let live = Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"));
        let blobs: Blobs = vec![("w".to_owned(), live)];
        let pass = back_up_once(&db, &to, None, &blobs, &none);
        assert!(
            !pass.finished && !to.join(RUNNING).exists(),
            "{:?}",
            pass.made
        );
        assert_eq!(kept(), vec![100, 150, 200, 300]);
        assert!(to.join("nex.100.old").join(GOOD).exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_log_cut_guard_sees_the_last_commit_a_backup_cut_short_holds() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("cut");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        let first = back_up_once(&db, &to, None, &Vec::new(), &none)
            .made
            .expect("made");
        pass_add(&auth, "late@example.com");
        // Power goes after the database's backup, before the finish mark.
        mark_running(&to, &db).expect("mark");
        let held = make(&db, &to).expect("made").position;
        assert!(held > first.position);
        assert_eq!(newest_position(&to, None).expect("position"), held);
        // A restore still goes back to the last one that finished.
        assert_eq!(
            restore_point(&to).expect("point").upto,
            Some(first.position)
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_older_copy_a_refusal_names_restores_and_verifies() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("old");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        std::fs::rename(to.join("nex"), to.join("nex.100.old")).expect("aside");
        mark_running(&to, &db).expect("mark");
        db.backup(&to.join("nex")).expect("a new base, cut short");
        let refused = restore(&to, &dir.join("r1"), None).expect_err("refused");
        assert!(
            refused.contains("nex.100.old") && refused.contains("wasp restore"),
            "{refused}"
        );
        let said = restore(&to.join("nex.100.old"), &dir.join("r2"), None)
            .expect("the older copy")
            .said;
        assert!(said.contains("nex.100.old"), "{said}");
        let checked = verify(&to.join("nex.100.old"), None).expect("verified");
        assert!(checked.contains("users 1 account(s)"), "{checked}");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_cut_short_after_one_with_files_missing_restores_to_the_newer_of_the_two() {
        let dir = std::env::temp_dir().join(format!("wasp-pass-points-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nex = dir.join("nex");
        std::fs::create_dir_all(&nex).expect("dir");
        std::fs::write(nex.join(GOOD), "3\n").expect("good");
        std::fs::write(nex.join(ENDED), "5\nw/ab\n").expect("ended");
        std::fs::write(dir.join(RUNNING), "1\n").expect("running");
        let point = restore_point(&dir).expect("point");
        assert_eq!(point.upto, Some(5));
        assert!(point.cut_short);
        assert_eq!(point.missing, vec!["w/ab".to_owned()]);
        assert!(
            point
                .describe()
                .contains("without 1 file(s) that backup could not copy (w/ab)")
        );
        // On the same commit, the files the ended pass lacks are named.
        std::fs::write(nex.join(GOOD), "5\n").expect("good");
        let point = restore_point(&dir).expect("point");
        assert_eq!(point.upto, Some(5));
        assert_eq!(point.missing, vec!["w/ab".to_owned()]);
        std::fs::write(nex.join(GOOD), "9\n").expect("good");
        let point = restore_point(&dir).expect("point");
        assert_eq!(point.upto, Some(9));
        assert!(point.missing.is_empty());
        std::fs::remove_file(dir.join(RUNNING)).expect("rm");
        assert_eq!(restore_point(&dir).expect("point").upto, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store with one file that can never be read.
    /// A store whose file `1` can't be read, and that can't be listed
    /// while `2` is set.
    struct BadFile(
        Arc<crate::blob::LocalFiles>,
        crate::blob::Name,
        Arc<AtomicBool>,
    );

    impl crate::blob::ReadObjects for BadFile {
        fn open(
            &self,
            n: &crate::blob::Name,
        ) -> Result<Option<Box<dyn crate::blob::ReadSeek>>, crate::blob::BlobError> {
            if *n == self.1 {
                return Err(crate::blob::BlobError::Store("bad sector".into()));
            }
            self.0.open(n)
        }
        fn size(&self, n: &crate::blob::Name) -> Result<Option<u64>, crate::blob::BlobError> {
            self.0.size(n)
        }
        fn touched(
            &self,
            n: &crate::blob::Name,
        ) -> Result<Option<std::time::SystemTime>, crate::blob::BlobError> {
            self.0.touched(n)
        }
        fn list(&self) -> Result<Vec<crate::blob::Name>, crate::blob::BlobError> {
            if self.2.load(Ordering::Relaxed) {
                return Err(crate::blob::BlobError::Store("not mounted".into()));
            }
            self.0.list()
        }
        fn usage(&self) -> Result<crate::blob::BlobUsage, crate::blob::BlobError> {
            self.0.usage()
        }
        fn sealed(&self) -> Result<bool, crate::blob::BlobError> {
            self.0.sealed()
        }
    }

    impl crate::blob::Objects for BadFile {
        fn create(&self) -> Result<Box<dyn crate::blob::Pending>, crate::blob::BlobError> {
            self.0.create()
        }
        fn touch(&self, n: &crate::blob::Name) -> Result<bool, crate::blob::BlobError> {
            self.0.touch(n)
        }
        fn delete(&self, n: &crate::blob::Name) -> Result<(), crate::blob::BlobError> {
            self.0.delete(n)
        }
        fn remove_untouched(
            &self,
            n: &crate::blob::Name,
            cutoff: std::time::SystemTime,
        ) -> Result<bool, crate::blob::BlobError> {
            self.0.remove_untouched(n, cutoff)
        }
        fn set_sealed(&self, s: bool) -> Result<(), crate::blob::BlobError> {
            self.0.set_sealed(s)
        }
    }

    fn bad_file(live: &Arc<crate::blob::LocalFiles>, byte: u8) -> Arc<dyn crate::blob::Objects> {
        Arc::new(BadFile(
            live.clone(),
            crate::blob::Name([byte; 32]),
            Arc::new(AtomicBool::new(false)),
        ))
    }

    /// A store that can't be listed once the flag returned is set.
    fn unlistable(
        live: &Arc<crate::blob::LocalFiles>,
    ) -> (Arc<dyn crate::blob::Objects>, Arc<AtomicBool>) {
        let off = Arc::new(AtomicBool::new(false));
        let store = Arc::new(BadFile(
            live.clone(),
            crate::blob::Name([0xEE; 32]),
            off.clone(),
        ));
        (store, off)
    }

    #[test]
    fn an_ended_pass_tidies_the_stores_it_listed_and_leaves_the_others_alone() {
        use crate::blob::Objects as _;
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("tidyended");
        pass_add(&auth, "one@example.com");
        let to = dir.join("backup");
        let open = |name: &str| {
            Arc::new(
                crate::blob::LocalFiles::open(&dir.join("data/blobs").join(name)).expect("live"),
            )
        };
        let (wa, wb, wc) = (open("wa"), open("wb"), open("wc"));
        for i in 1..=5 {
            put_file(&wa, i);
        }
        put_file(&wb, 6);
        put_file(&wb, 7);
        put_file(&wc, 8);
        put_file(&wc, 9);
        let (c, unmounted) = unlistable(&wc);
        let blobs: Blobs = vec![
            ("wa".into(), wa.clone()),
            ("wb".into(), bad_file(&wb, 7)),
            ("wc".into(), c),
        ];
        let none = crate::originals::OriginalStores::default();
        let ended = |at: u64| {
            let p = back_up_once_at(&db, &to, None, &blobs, &none, at, &Cut::default());
            assert!(!p.finished, "a file that won't copy ends the pass");
            assert!(!to.join(RUNNING).exists(), "it ran to its end");
            assert!(p.held.is_empty(), "{:?}", p.held);
            p
        };
        ended(T0);
        assert_eq!(
            (copied(&to, "wa"), copied(&to, "wb"), copied(&to, "wc")),
            (5, 1, 2)
        );
        // A file goes from each of two stores, and one of them can no
        // longer be listed.
        wa.delete(&crate::blob::Name([1; 32])).expect("gone");
        wc.delete(&crate::blob::Name([8; 32])).expect("gone");
        unmounted.store(true, Ordering::Relaxed);
        ended(T0 + 60);
        assert_eq!(copied(&to, "wa"), 5, "kept within the week");
        let book = read_gone(&to.join(GONE_DIR).join("wa")).expect("book");
        assert_eq!(book.get(&crate::blob::Name([1; 32])), Some(&(T0 + 60)));
        ended(T0 + 60 + 7 * DAY);
        assert_eq!(
            copied(&to, "wa"),
            4,
            "gone a week: deleted after an ended pass"
        );
        // The store that couldn't be listed: nothing deleted, nothing noted.
        assert_eq!(copied(&to, "wc"), 2);
        assert!(!to.join(GONE_DIR).join("wc").exists());
        assert!(!to.join(GONE_DIR).join(format!("wc{HELD}")).exists());
        let point = restore_point(&to).expect("point");
        assert!(
            point.missing_stores().contains(&"wc"),
            "{:?}",
            point.missing
        );
        drop(blobs);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_set_aside_mark_with_no_backup_never_keeps_the_place_of_a_real_copy() {
        let to = std::env::temp_dir().join(format!("wasp-prune-stray-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&to);
        for at in [100, 200, 300] {
            let old = to.join(format!("nex.{at}.old"));
            std::fs::create_dir_all(&old).expect("dir");
            std::fs::write(old.join("BACKUP"), b"x").expect("backup");
        }
        std::fs::write(to.join("nex.100.old").join(GOOD), "7\n").expect("good");
        let stray = to.join("nex.400.old");
        std::fs::create_dir_all(&stray).expect("dir");
        std::fs::write(stray.join(GOOD), "9\n").expect("stray");
        prune_set_aside(&to);
        let mut kept: Vec<u64> = set_aside_backups(&to).into_iter().map(|(t, _)| t).collect();
        kept.sort_unstable();
        assert_eq!(
            kept,
            vec![100, 300, 400],
            "the copy with a backup and a mark stays"
        );
        let _ = std::fs::remove_dir_all(&to);
    }

    #[test]
    fn a_mark_with_no_backup_beside_it_never_stands_in_for_a_first_backup() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (i, mark) in [GOOD, ENDED].into_iter().enumerate() {
            let (dir, db, auth) = pass_db(&format!("stray{i}"));
            pass_add(&auth, "one@example.com");
            let to = dir.join("backup");
            std::fs::create_dir_all(to.join("nex")).expect("dir");
            std::fs::write(to.join("nex").join(mark), "999999\n").expect("stray");
            // The database's backup alone: the stray mark is put aside, and
            // the new base carries no mark of its own yet.
            let made = make(&db, &to).expect("a new base");
            assert!(!made.incremental, "{mark}");
            let aside = made.set_aside.expect("the stray mark put aside");
            assert!(aside.join(mark).exists(), "{mark}");
            assert!(to.join("nex/BACKUP").exists());
            for m in [GOOD, ENDED, UNSURE] {
                assert!(!to.join("nex").join(m).exists(), "{mark}: no {m} yet");
            }
            // Cut short now, nothing restores as if done.
            std::fs::write(to.join(RUNNING), "1\n").expect("cut short");
            assert!(restore_point(&to).is_err(), "{mark}");
            std::fs::remove_file(to.join(RUNNING)).expect("unmark");
            // The whole first pass: finished, with its own mark.
            let p = back_up_once(
                &db,
                &to,
                None,
                &Vec::new(),
                &crate::originals::OriginalStores::default(),
            );
            assert!(p.finished, "{mark}: {:?}", p.made);
            let good = std::fs::read_to_string(to.join("nex").join(GOOD)).expect("good");
            assert_ne!(good.trim(), "999999", "{mark}");
            restore(&to, &dir.join("restored"), None).expect("restores");
            drop(auth);
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn one_bad_file_never_keeps_the_good_ones_beside_it_out() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, _auth) = pass_db("badone");
        let to = dir.join("backup");
        let live = Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"));
        for i in 1..=40 {
            put_file(&live, i);
        }
        let blobs: Blobs = vec![("w".into(), bad_file(&live, 7))];
        let none = crate::originals::OriginalStores::default();
        for _ in 0..3 {
            let p = back_up_once(&db, &to, None, &blobs, &none);
            let point = p.point.expect("point");
            assert_eq!(
                point.missing,
                vec![format!("w/{}", crate::blob::Name([7; 32]))]
            );
        }
        let copy = crate::blob::LocalFiles::open(&to.join("blobs/w")).expect("copy");
        assert_eq!(crate::blob::names(&copy).expect("names").len(), 39);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_aside_copies_stay_few_while_one_file_stays_bad() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Two databases in turn: each pass finds a backup it can't add to,
        // and begins a new base.
        let (dir, db, _a) = pass_db("fewa");
        let (dir2, db2, _b) = pass_db("fewb");
        let to = dir.join("backup");
        let live = Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"));
        put_file(&live, 7);
        let blobs: Blobs = vec![("w".into(), bad_file(&live, 7))];
        let none = crate::originals::OriginalStores::default();
        for r in 0..8 {
            let p = back_up_once(
                if r % 2 == 0 { &db } else { &db2 },
                &to,
                None,
                &blobs,
                &none,
            );
            assert!(p.made.is_ok() && !p.finished, "{:?}", p.made);
            assert!(set_aside_backups(&to).len() <= KEEP_SET_ASIDE + 1);
        }
        drop(db);
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn the_first_pass_after_the_upgrade_cut_short_restores_what_was_there() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("first");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        // A whole one by the release before, which wrote no marks.
        let before = make(&db, &to).expect("made").position;
        pass_add(&auth, "b@example.com");
        mark_running(&to, &db).expect("mark");
        make(&db, &to).expect("made");
        // The older release may have stopped before its files: the commit
        // noted for it is not known to be whole.
        let point = restore_point(&to).expect("point");
        assert_eq!(point.upto, Some(before));
        assert!(point.unsure);
        let said = restore(&to, &dir.join("r1"), None).expect("restores").said;
        assert!(said.contains("not known to be whole"), "{said}");
        let back = NexDb::open_keyed(&dir.join("r1/nex"), Duration::ZERO, None).expect("o");
        assert_eq!(
            crate::nex::NexAuth::new(back.clone())
                .accounts()
                .expect("accounts")
                .len(),
            1
        );
        back.close(Duration::from_secs(5)).expect("closed");
        assert!(!to.join("nex.reading").exists());
        // A pass by this release that runs to its end is whole.
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        assert!(!restore_point(&to).expect("point").unsure);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_base_made_by_the_release_before_restores_after_rolling_forward() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("roll");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        pass_add(&auth, "a@example.com");
        // The release before begins a new base: its marks go with the old.
        std::fs::rename(to.join("nex"), to.join("nex.100.old")).expect("mv");
        db.backup_at(&to.join("nex")).expect("old release's base");
        // This release again: its first pass is cut short.
        mark_running(&to, &db).expect("mark");
        let said = restore(&to, &dir.join("r1"), None).expect("restores").said;
        assert!(!said.contains("this copy was made at"), "{said}");
        // And the whole copy put aside restores to its own marks, saying
        // what comes back with it.
        let said = restore(&to.join("nex.100.old"), &dir.join("r2"), None)
            .expect("restores")
            .said;
        assert!(said.contains("this copy was made at 20"), "{said}");
        assert!(
            said.contains("UTC: accounts removed after that are back"),
            "{said}"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn copy_all(a: &Path, b: &Path) {
        std::fs::create_dir_all(b).expect("dir");
        for e in std::fs::read_dir(a).expect("read").flatten() {
            let t = b.join(e.file_name());
            if e.path().is_dir() {
                copy_all(&e.path(), &t);
            } else {
                let _ = std::fs::copy(e.path(), &t);
            }
        }
    }

    /// Whether the restore of `from` holds what it says: every file of an
    /// account it brings back is there or named. Accounts are 1..=n, each
    /// made after its file.
    fn honest(from: &Path, scratch: &Path) -> Result<(usize, bool), String> {
        let _ = std::fs::remove_dir_all(scratch);
        let said = restore(from, scratch, None)?.said;
        let back = NexDb::open_keyed(&scratch.join("nex"), Duration::ZERO, None)
            .map_err(|e| e.to_string())?;
        let n = crate::nex::NexAuth::new(back.clone())
            .accounts()
            .map_err(|e| e.to_string())?
            .len();
        back.close(Duration::from_secs(5)).expect("closed");
        let have = crate::blob::names(
            &crate::blob::LocalFiles::open(&scratch.join("blobs/w")).expect("w"),
        )
        .expect("names");
        let whole = (1..=n).all(|i| {
            let name = crate::blob::Name([u8::try_from(i).expect("few"); 32]);
            have.contains(&name) || said.contains(&format!("w/{name}"))
        });
        Ok((n, whole))
    }

    #[test]
    fn every_stop_between_two_writes_restores_something_that_names_what_it_lacks() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let none = crate::originals::OriginalStores::default();
        let mut bad = Vec::new();
        // Passes before: 'g' whole, 'e' ended with a file missing. Then a
        // pass that adds to the backup or puts it aside and begins a new
        // base, whole or with its file missing, stopped after each write.
        for before in ["", "g", "e", "ge", "eg"] {
            for aside in [false, true] {
                if before.is_empty() && aside {
                    continue;
                }
                for whole in [true, false] {
                    let (dir, db, auth) = pass_db("walk");
                    let to = dir.join("backup");
                    let live = Arc::new(
                        crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"),
                    );
                    let mut n = 0u8;
                    let mut add = || {
                        n += 1;
                        put_file(&live, n);
                        pass_add(&auth, &format!("n{n}@example.com"));
                        n
                    };
                    for k in before.chars() {
                        let i = add();
                        let b: Blobs = vec![(
                            "w".into(),
                            if k == 'e' {
                                bad_file(&live, i)
                            } else {
                                live.clone()
                            },
                        )];
                        let p = back_up_once(&db, &to, None, &b, &none);
                        assert_eq!(p.finished, k == 'g', "{:?}", p.made);
                    }
                    let i = add();
                    let mut snaps: Vec<(String, PathBuf)> = Vec::new();
                    let mut snap = |s: &str| {
                        let d = dir.join(format!("snap{}", snaps.len()));
                        copy_all(&to, &d);
                        snaps.push((s.into(), d));
                    };
                    mark_running(&to, &db).expect("running");
                    snap("running");
                    let into = to.join("nex");
                    if aside {
                        std::fs::rename(&into, to.join("nex.500.old")).expect("aside");
                        snap("nex moved");
                        std::fs::create_dir_all(into.join("base")).expect("part");
                        snap("part of a base");
                        std::fs::remove_dir_all(&into).expect("rm");
                    }
                    let (_, _, pos) = db.backup_at(&into).expect("database");
                    snap("database");
                    let copy = crate::blob::LocalFiles::open(&to.join("blobs/w")).expect("w");
                    let have = crate::blob::names(&copy).expect("names");
                    let lacking: Vec<crate::blob::Name> = (1..=i)
                        .map(|f| crate::blob::Name([f; 32]))
                        .filter(|name| !have.contains(name))
                        .collect();
                    if whole {
                        for name in &lacking {
                            put_file(&copy, name.0[0]);
                        }
                        snap("files");
                        mark_finished(&to, pos).expect("good");
                    } else {
                        let named: Vec<String> = lacking.iter().map(|n| format!("w/{n}")).collect();
                        mark_ended(&to, pos, &named).expect("ended");
                    }
                    snap("done");
                    let ran = before.len();
                    add();
                    for (s, d) in &snaps {
                        // The state as it is, then after another pass cut
                        // once the database is in.
                        for cut in [false, true] {
                            if cut && mark_running(d, &db).and_then(|_| make(&db, d)).is_err() {
                                bad.push(format!("{before}/{aside}/{whole} {s}: pass failed"));
                                continue;
                            }
                            let tag = format!(
                                "before={before} aside={aside} whole={whole} stop after `{s}` cut={cut}"
                            );
                            let mut any = false;
                            let mut from = vec![d.clone()];
                            from.extend(
                                set_aside_backups(d)
                                    .into_iter()
                                    .map(|x| x.1)
                                    .filter(|p| p.join("BACKUP").exists()),
                            );
                            for f in from {
                                match honest(&f, &dir.join("out")) {
                                    Ok((_, true)) => any = true,
                                    Ok((_, false)) => {
                                        bad.push(format!(
                                            "{tag}: {} lacks files it doesn't name",
                                            f.display()
                                        ));
                                    }
                                    Err(_) => {}
                                }
                            }
                            if ran > 0 && !any {
                                bad.push(format!("{tag}: nothing restores"));
                            }
                        }
                        // The pass after that, whole: everything is there.
                        let b: Blobs = vec![("w".into(), live.clone())];
                        let p = back_up_once(&db, d, None, &b, &none);
                        let healed = matches!(
                            honest(d, &dir.join("out")),
                            Ok((x, true)) if x == usize::from(i) + 1
                        );
                        if !p.finished || !healed {
                            bad.push(format!(
                                "{before}/{aside}/{whole} {s}: not healed: {:?}",
                                p.made
                            ));
                        }
                    }
                    drop(auth);
                    drop(db);
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    #[test]
    fn a_copy_put_aside_after_a_first_pass_cut_short_says_it_is_not_known_whole() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("unsure");
        let (other, db2, _b) = pass_db("unsure2");
        let to = dir.join("backup");
        let live = Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"));
        put_file(&live, 1);
        pass_add(&auth, "a@example.com");
        // The first pass stops once the database is in: no file copied.
        mark_running(&to, &db).expect("mark");
        make(&db, &to).expect("made");
        // The next can't add to it, puts it aside, and stops too.
        mark_running(&to, &db).expect("mark");
        let old = make(&db2, &to).expect("made").set_aside.expect("put aside");
        assert!(old.join(UNSURE).exists());
        let point = set_aside_point(&old);
        assert!(point.unsure);
        let said = restore(&old, &dir.join("r1"), None).expect("restores").said;
        assert!(
            said.contains("isn't known whether all its files were copied"),
            "{said}"
        );
        let checked = verify(&old, None).expect("verifies");
        assert!(
            checked.contains("isn't known whether all its files were copied"),
            "{checked}"
        );
        drop((db, db2));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn a_change_folder_restores_up_to_the_marks_that_went_with_it() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("change-marks");
        let to = dir.join("backup");
        let live = Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("l"));
        put_file(&live, 1);
        pass_add(&auth, "a@example.com");
        let blobs: Blobs = vec![("w".into(), bad_file(&live, 1))];
        let none = crate::originals::OriginalStores::default();
        assert!(!back_up_once(&db, &to, None, &blobs, &none).finished);
        let aside = set_aside_before(&to, &SEALING, &|_| Ok(()))
            .expect("aside")
            .expect("moved");
        assert!(aside.join("nex").join(ENDED).exists());
        let said = restore(&aside, &dir.join("r1"), None)
            .expect("restores")
            .said;
        assert!(said.contains("without 1 file(s)"), "{said}");
        assert!(matches!(honest(&aside, &dir.join("r2")), Ok((1, true))));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_left_by_a_stop_counts_as_a_failed_try_and_is_never_built_on() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("reading-left");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        // A whole one by the release before, then a start stopped while
        // reading it: removed, counted, and read again.
        make(&db, &to).expect("made");
        std::fs::create_dir_all(to.join(READING).join("core")).expect("left");
        assert!(needs_note(&to));
        mark_running(&to, &db).expect("mark");
        assert!(!to.join(READING).exists());
        let good = std::fs::read_to_string(to.join("nex").join(GOOD)).expect("read again");
        assert!(good.ends_with(&format!("{NOTED}\n")), "{good}");
        assert!(
            !to.join(READ_TRIES).exists(),
            "a read that worked forgets the tries"
        );
        std::fs::remove_file(to.join(RUNNING)).expect("unmark");
        // Left after a pass that ran to its end: removed by the next.
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        std::fs::create_dir_all(to.join(READING).join("core")).expect("left");
        back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(!to.join(READING).exists());

        // One that doesn't restore (a base file gone), with a read of it
        // left by a stop: the next pass never marks it finished. It reads
        // it again, fails a second time, and puts it aside.
        let other = dir.join("backup2");
        old_backup(&db, &other, false);
        std::fs::create_dir_all(other.join(READING).join("core")).expect("left");
        FIRST_READ_FAILS.with(|f| f.set(Some(false)));
        let p = back_up_once(&db, &other, None, &Vec::new(), &none);
        FIRST_READ_FAILS.with(|f| f.set(None));
        let made = p.made.expect("a new base");
        let old = made.set_aside.expect("put aside");
        assert!(old.join("BACKUP").exists(), "put aside as it is");
        assert_eq!(unreadable_backups(&other), vec![old]);
        assert!(p.finished);
        verify(&other, None).expect("the newest finished backup restores");

        // Two stops while reading a large one: put aside unread.
        let third = dir.join("backup3");
        make(&db, &third).expect("made");
        std::fs::write(third.join(READ_TRIES), "1\n").expect("one try");
        std::fs::create_dir_all(third.join(READING).join("core")).expect("left");
        let p = back_up_once(&db, &third, None, &Vec::new(), &none);
        assert_eq!(unreadable_backups(&third).len(), 1, "{:?}", p.made);
        assert!(p.finished);
        assert!(!third.join(READ_TRIES).exists());
        verify(&third, None).expect("the new base restores");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A backup by the release before, in `to`: whole, or (`readable`
    /// false) with its biggest base file gone. A test database's log still
    /// holds every commit, so that one restores all the same: reads of it
    /// fail on this thread as for a file missing ([`FIRST_READ_FAILS`])
    /// until [`readable_again`].
    fn old_backup(db: &NexDb, to: &Path, readable: bool) {
        db.backup_at(&to.join("nex")).expect("old");
        if !readable {
            let gone = walk(&to.join("nex/base"))
                .into_iter()
                .max_by_key(|p| p.metadata().expect("meta").len())
                .expect("a base file");
            std::fs::remove_file(&gone).expect("gone");
        }
        FIRST_READ_FAILS.with(|f| f.set((!readable).then_some(false)));
    }

    /// Ends what [`old_backup`] set for an unreadable one.
    fn readable_again() {
        FIRST_READ_FAILS.with(|f| f.set(None));
    }

    /// Every file under `dir` with its bytes, by its path inside `dir`.
    fn contents(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        walk(dir)
            .into_iter()
            .map(|p| {
                let bytes = std::fs::read(&p).expect("read");
                (p.strip_prefix(dir).expect("inside").to_path_buf(), bytes)
            })
            .collect()
    }

    /// Runs passes into `to` until one finishes (at most four), and checks
    /// that the folder then verifies.
    fn passes_to_the_end(db: &NexDb, to: &Path, why: &str) {
        let none = crate::originals::OriginalStores::default();
        for _ in 0..4 {
            if back_up_once(db, to, None, &Vec::new(), &none).finished {
                verify(to, None).unwrap_or_else(|e| panic!("{why}: {e}"));
                return;
            }
        }
        panic!("{why}: no pass finished");
    }

    #[test]
    fn without_room_for_the_read_nothing_moves_and_the_pass_fails() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("read-room");
        pass_add(&auth, "a@example.com");
        let none = crate::originals::OriginalStores::default();
        for readable in [true, false] {
            for left in [false, true] {
                let to = dir.join(format!("full-{readable}-{left}"));
                old_backup(&db, &to, readable);
                if left {
                    std::fs::write(to.join(READ_TRIES), "1\n").expect("one try");
                    std::fs::create_dir_all(to.join(READING).join("core")).expect("left");
                }
                let before = contents(&to.join("nex"));
                let why = format!("readable {readable}, left {left}");
                ROOM.with(|r| r.set(Some(Some(0))));
                let p = back_up_once(&db, &to, None, &Vec::new(), &none);
                ROOM.with(|r| r.set(None));
                let said = p.made.expect_err("the pass fails");
                assert!(said.contains("no room beside it"), "{why}: {said}");
                assert!(!p.finished, "{why}");
                assert!(!to.join(RUNNING).exists(), "{why}");
                assert!(
                    unreadable_backups(&to).is_empty(),
                    "{why}: nothing put aside"
                );
                assert_eq!(contents(&to.join("nex")), before, "{why}: untouched");
                assert!(!to.join(READING).exists(), "{why}");
                passes_to_the_end(&db, &to, &why);
                readable_again();
                assert_eq!(
                    unreadable_backups(&to).len(),
                    usize::from(!readable || left),
                    "{why}"
                );
            }
            // The free space can't be read: read anyway.
            let to = dir.join(format!("unknown-{readable}"));
            old_backup(&db, &to, readable);
            ROOM.with(|r| r.set(Some(None)));
            let first = back_up_once(&db, &to, None, &Vec::new(), &none);
            ROOM.with(|r| r.set(None));
            if readable {
                assert!(first.finished, "{:?}", first.made);
                let good = std::fs::read_to_string(to.join("nex").join(GOOD)).expect("noted");
                assert!(!good.contains(NOTED), "a pass ran to its end on it: {good}");
            }
            passes_to_the_end(&db, &to, &format!("unknown room, readable {readable}"));
            readable_again();
            assert_eq!(unreadable_backups(&to).len(), usize::from(!readable));
        }
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_at_any_step_of_the_first_read_leaves_a_folder_that_restores() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("read-stops");
        pass_add(&auth, "a@example.com");
        // The state on disk a stop leaves at each step of mark_running, in
        // order; the last four only after a read that worked.
        type Stop = (&'static str, fn(&Path, u64));
        let stops: [Stop; 7] = [
            ("read left", |to, _| {
                std::fs::create_dir_all(to.join(READING).join("core")).expect("w");
            }),
            ("read removed", |_, _| {}),
            ("count written", |to, _| {
                std::fs::write(to.join(READ_TRIES), "1\n").expect("w");
            }),
            ("put aside", |to, _| {
                std::fs::write(to.join(READ_TRIES), "2\n").expect("w");
                std::fs::rename(to.join("nex"), to.join("nex.1.unreadable")).expect("w");
            }),
            ("tries removed", |to, _| {
                std::fs::rename(to.join("nex"), to.join("nex.1.unreadable")).expect("w");
            }),
            ("noted", |to, at| {
                std::fs::write(to.join(READ_TRIES), "1\n").expect("w");
                std::fs::write(to.join("nex").join(GOOD), format!("{at}\n{NOTED}\n")).expect("w");
            }),
            ("running", |to, at| {
                std::fs::write(to.join("nex").join(GOOD), format!("{at}\n{NOTED}\n")).expect("w");
                std::fs::write(to.join(RUNNING), "1\n").expect("w");
            }),
        ];
        for readable in [true, false] {
            for (i, (name, stop)) in stops.iter().enumerate() {
                if !readable && i >= 5 {
                    continue;
                }
                let to = dir.join(format!("stop-{readable}-{i}"));
                old_backup(&db, &to, readable);
                stop(&to, db.position());
                let why = format!("{name}, readable {readable}");
                passes_to_the_end(&db, &to, &why);
                readable_again();
                assert!(!to.join(READING).exists(), "{why}");
                // Read, or put aside after two tries (or already).
                let aside = !readable || (3..=4).contains(&i);
                assert_eq!(unreadable_backups(&to).len(), usize::from(aside), "{why}");
            }
        }
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_from_before_that_restores_but_does_not_open_is_never_built_on() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("read-opens");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        old_backup(&db, &to, true);
        // A restore that copies but doesn't open (a log file missing that
        // nex-db's restore copies past, as one was on a real backup): made
        // for the test on this thread.
        OPEN_FAILS.with(|f| f.set(true));
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        let said = p.made.expect_err("the first read fails");
        assert!(said.contains("did not open"), "{said}");
        assert!(!to.join(RUNNING).exists());
        assert!(!to.join("nex").join(GOOD).exists(), "never noted");
        passes_to_the_end(&db, &to, "a copy that doesn't open");
        OPEN_FAILS.with(|f| f.set(false));
        assert_eq!(
            unreadable_backups(&to).len(),
            1,
            "put aside after the second try"
        );
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A backup by the release before in `to`, made after a compaction as
    /// live's are, so its first log file holds commits nothing else does,
    /// and with that file gone: it restores, and nex-db finds the copy
    /// damaged when it opens. Returns its files as they are then.
    fn first_log_gone(
        db: &NexDb,
        auth: &crate::nex::NexAuth,
        to: &Path,
    ) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        for i in 0..40 {
            pass_add(auth, &format!("log-gone-{i}@example.com"));
        }
        db.compact().expect("compact");
        db.backup_at(&to.join("nex")).expect("old");
        let gone = to.join("nex/base/content/store.dump/00000000000000000000.wal");
        std::fs::remove_file(&gone).expect("the first log file");
        contents(&to.join("nex"))
    }

    #[test]
    fn a_copy_put_aside_as_unreadable_is_named_and_tried_with_the_steps_named() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("unreadable-named");
        let to = dir.join("backup");
        first_log_gone(&db, &auth, &to);
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        let old = p.made.expect("a new base").set_aside.expect("put aside");
        // As if passes into it had finished before the damage.
        std::fs::write(old.join(GOOD), "1\n").expect("a finished mark");
        let advice = aside_advice(&to);
        assert!(
            advice.contains(&old.display().to_string())
                && advice.contains("put aside as damaged")
                && advice.contains(DAMAGED_COPY_STEPS),
            "{advice}"
        );
        // A restore of the copy itself is tried, and refused with the steps.
        let refused = restore(&old, &dir.join("r"), None).expect_err("damaged");
        assert!(
            !refused.contains("holds no backup")
                && refused.contains("doesn't restore whole")
                && refused.contains(DAMAGED_COPY_STEPS),
            "{refused}"
        );
        assert!(!dir.join("r").join("nex").exists());
        let checked = verify(&old, None).expect_err("damaged");
        assert!(checked.contains(DAMAGED_COPY_STEPS), "{checked}");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_copy_cut_at_its_damage_restores_up_to_the_commit_it_reaches() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("unreadable-cut");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        let log = to.join("nex/log/00000000000000000000.wal");
        let mut ends = Vec::new();
        for pass in 0..3 {
            for i in 0..5 {
                pass_add(&auth, &format!("cut-{pass}-{i}@example.com"));
            }
            let p = back_up_once(&db, &to, None, &Vec::new(), &none);
            assert!(p.finished, "{:?}", p.made);
            ends.push((db.position(), std::fs::metadata(&log).expect("log").len()));
        }
        drop(auth);
        drop(db);
        // Put aside as unreadable, then, on a copy, its log cut where the
        // damage began: after the first pass's records.
        let aside = to.join("nex.1000.unreadable");
        std::fs::rename(to.join("nex"), &aside).expect("aside");
        let copy = dir.join("work").join("nex.1000.unreadable");
        std::fs::create_dir_all(dir.join("work")).expect("work");
        copy_folder(&aside, &copy).expect("copy");
        let (first, first_end) = ends[0];
        let (last, _) = ends[2];
        // Whole, it goes to its mark: an --up-to before that is refused,
        // naming the commit it reaches, and nothing is restored.
        let whole = dir.join("whole").join("nex.1000.unreadable");
        std::fs::create_dir_all(dir.join("whole")).expect("whole");
        copy_folder(&aside, &whole).expect("copy");
        let data = dir.join("restored");
        let refused =
            restore_up_to(&whole, &data, None, false, first).expect_err("before its mark");
        assert!(
            refused.contains(&format!("--up-to {first}"))
                && refused.contains(&format!("restores to commit {last}")),
            "{refused}"
        );
        assert!(!data.exists(), "nothing restored");
        std::fs::OpenOptions::new()
            .write(true)
            .open(copy.join("log/00000000000000000000.wal"))
            .and_then(|f| f.set_len(first_end))
            .expect("cut");
        // nex-db refuses a copy that changed, a cut one too, whole: it is
        // taken only on the operator's word, and the refusal says so.
        let checked = verify(&copy, None).expect_err("changed");
        assert!(
            checked.contains(DAMAGED_COPY_STEPS) && !checked.contains("--trust-unmarked-copy"),
            "{checked}"
        );
        let checked = verify_with(&copy, None, true).expect_err("short of its mark");
        assert!(
            checked.contains(&format!("restores only to commit {first}"))
                && checked.contains(&format!("reached commit {last}"))
                && !checked.contains("--up-to"),
            "{checked}"
        );
        let refused = restore(&copy, &data, None).expect_err("changed");
        assert!(
            refused.contains(DAMAGED_COPY_STEPS) && !refused.contains("--trust-unmarked-copy"),
            "{refused}"
        );
        assert!(!data.exists());
        let trusted = |up_to: Option<u64>| restore_with(&copy, &data, None, false, up_to, true);
        let refused = trusted(None).expect_err("short");
        assert!(refused.contains(&format!("--up-to {first}")), "{refused}");
        assert!(!data.exists());
        // Cut, it goes only to the commit it reaches: one before that is
        // refused too, naming it.
        let early = trusted(Some(first - 1)).expect_err("before its reach");
        assert!(
            early.contains(&format!("restores only to commit {first}"))
                && early.contains(&format!("--up-to {} is not that commit", first - 1)),
            "{early}"
        );
        assert!(!data.exists(), "nothing restored");
        let wrong = trusted(Some(first + 1)).expect_err("not that commit");
        assert!(
            wrong.contains(&format!("--up-to {} is not that commit", first + 1)),
            "{wrong}"
        );
        let _ = std::fs::remove_dir_all(&data);
        let done = trusted(Some(first)).expect("up to it");
        assert!(!done.whole() && done.short.is_some(), "{done}");
        assert!(done.said.contains("on your word"), "{done}");
        assert!(
            done.to_string()
                .contains(&format!("commits {} to {last}", first + 1)),
            "{done}"
        );
        // The copy in the backup folder was never touched.
        assert_eq!(
            std::fs::metadata(aside.join("log/00000000000000000000.wal"))
                .expect("log")
                .len(),
            ends[2].1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_from_before_missing_its_first_log_file_is_put_aside_at_the_first_read() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("log-gone-read");
        let to = dir.join("backup");
        let before = first_log_gone(&db, &auth, &to);
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        let made = p.made.expect("a new base");
        let old = made.set_aside.expect("put aside at once: damage");
        assert!(p.finished);
        assert_eq!(unreadable_backups(&to), vec![old.clone()]);
        let after = contents(&old);
        // nex-db's restore opens the backup's logs where they are, and an
        // open writes each log's synced mark: those, and nothing else.
        let changed: Vec<_> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .filter(|k| k.file_name().is_none_or(|n| n != "synced"))
            .collect();
        assert!(changed.is_empty(), "put aside untouched: {changed:?}");
        assert!(!to.join(READING).exists() && !to.join(READ_TRIES).exists());
        verify(&to, None).expect("the new base verifies");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_of_a_backup_missing_its_first_log_file_refuses_and_names_the_copy_aside() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("log-gone-restore");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        first_log_gone(&db, &auth, &to);
        // Nothing set aside: another folder.
        let data = dir.join("r0");
        let refused = restore(&to, &data, None).expect_err("damaged");
        assert!(
            refused.contains("is damaged")
                && refused.contains("NEX-1007")
                && refused.contains("No copy set aside beside it holds a finished backup"),
            "{refused}"
        );
        assert!(!refused.contains("Restore it from a backup"), "{refused}");
        assert!(!data.join("nex").exists() && !left_restoring(&data));
        let checked = verify(&to, None).expect_err("a check refuses too");
        assert!(checked.contains("is damaged"), "{checked}");
        // A finished copy set aside beside it: named, with its command.
        let whole = dir.join("whole");
        assert!(back_up_once(&db, &whole, None, &Vec::new(), &none).finished);
        let aside = to.join("nex.100.old");
        std::fs::rename(whole.join("nex"), &aside).expect("aside");
        let data = dir.join("r1");
        let refused = restore(&to, &data, None).expect_err("damaged");
        assert!(
            refused.contains("is damaged")
                && refused.contains(&format!(
                    "wasp restore {} <new data folder>",
                    aside.display()
                )),
            "{refused}"
        );
        assert!(!data.join("nex").exists() && !left_restoring(&data));
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_that_opens_but_one_realm_does_not_read_is_never_built_on() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("realm-unread");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        old_backup(&db, &to, true);
        let none = crate::originals::OriginalStores::default();
        REALM_FAILS.with(|f| f.set(true));
        let checked = verify(&to, None);
        let first = back_up_once(&db, &to, None, &Vec::new(), &none);
        REALM_FAILS.with(|f| f.set(false));
        let checked = checked.expect_err("a check refuses");
        assert!(checked.contains("realm "), "{checked}");
        let why = first.made.expect_err("the first pass fails");
        assert!(
            why.contains("did not read") && why.contains("realm "),
            "{why}"
        );
        assert!(!to.join(RUNNING).exists() && !to.join("nex").join(GOOD).exists());
        assert!(needs_note(&to), "read again next time");
        // The next pass reads it to its end, and builds on it.
        passes_to_the_end(&db, &to, "after a realm read again");
        assert!(unreadable_backups(&to).is_empty());
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One pass into `to`, which holds a backup from before marks: it must
    /// read it, note it and run to its end, with nothing put aside.
    fn noted_by_a_pass(db: &NexDb, to: &Path, why: &str) {
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(db, to, None, &Vec::new(), &none);
        assert!(p.finished, "{why}: {:?}", p.made);
        assert!(unreadable_backups(to).is_empty(), "{why}: put aside");
        assert!(!to.join(READ_TRIES).exists(), "{why}: counted");
        assert!(!needs_note(to), "{why}: not noted");
    }

    #[test]
    fn a_first_read_uses_the_key_the_database_opens_with_now() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = [7u8; 32];
        // Moved to the master secret at an open: the key file goes.
        let (dir, db, auth) = pass_db("key-open");
        pass_add(&auth, "a@example.com");
        let before = dir.join("before-move");
        old_backup(&db, &before, true);
        drop(auth);
        db.close(Duration::from_secs(5)).expect("closed");
        let nex = dir.join("data/nex");
        let db = NexDb::open_keyed(&nex, Duration::ZERO, Some(&key)).expect("moved");
        assert!(!nex.join("auth/keys").exists(), "the key file is gone");
        let (one, two) = (dir.join("one"), dir.join("two"));
        old_backup(&db, &one, true);
        old_backup(&db, &two, true);
        noted_by_a_pass(&db, &one, "after the move, same process");
        noted_by_a_pass(&db, &before, "made with the key file, read after the move");
        db.close(Duration::from_secs(5)).expect("closed");
        let db = NexDb::open_keyed(&nex, Duration::ZERO, Some(&key)).expect("reopened");
        noted_by_a_pass(&db, &two, "after a reopen");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        // Moved by `rekey` while open.
        let (dir, db, auth) = pass_db("key-rekey");
        pass_add(&auth, "a@example.com");
        let before = dir.join("before-rekey");
        old_backup(&db, &before, true);
        db.rekey(&key).expect("rekey");
        let (one, two) = (dir.join("one"), dir.join("two"));
        old_backup(&db, &one, true);
        old_backup(&db, &two, true);
        noted_by_a_pass(&db, &one, "after rekey, same process");
        noted_by_a_pass(&db, &before, "made before rekey, read after it");
        drop(auth);
        db.close(Duration::from_secs(5)).expect("closed");
        let db =
            NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("reopened");
        noted_by_a_pass(&db, &two, "after rekey and a reopen");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_that_refuses_the_key_fails_the_pass_but_is_never_put_aside() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-key-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // A backup made with another key in the folder this database backs
        // up into.
        let other =
            NexDb::open_keyed(&dir.join("other/nex"), Duration::ZERO, Some(&[1u8; 32])).expect("o");
        pass_add(&crate::nex::NexAuth::new(other.clone()), "o@example.com");
        let to = dir.join("backup");
        other.backup_at(&to.join("nex")).expect("old");
        other.close(Duration::from_secs(5)).expect("closed");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&[2u8; 32]))
            .expect("open");
        let none = crate::originals::OriginalStores::default();
        let before = contents(&to.join("nex"));
        for i in 0..READ_TRIES_MOST + 2 {
            let p = back_up_once(&db, &to, None, &Vec::new(), &none);
            let why = p.made.expect_err("the pass fails");
            assert!(
                why.contains("says nothing about the backup itself"),
                "{i}: {why}"
            );
            assert!(!p.finished);
            assert!(unreadable_backups(&to).is_empty(), "{i}: put aside");
            assert!(!to.join(READ_TRIES).exists(), "{i}: counted");
            assert!(!to.join(RUNNING).exists() && needs_note(&to));
        }
        let after = contents(&to.join("nex"));
        assert!(
            before
                .keys()
                .chain(after.keys())
                .filter(|k| before.get(*k) != after.get(*k))
                .all(|k| k.file_name().is_some_and(|n| n == "synced")),
            "left as it is"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_first_read_of_a_damaged_backup_leaves_the_site_counters_as_they_were() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("log-gone-counters");
        let to = dir.join("backup");
        first_log_gone(&db, &auth, &to);
        let site = |db: &NexDb| {
            let mut fields: Vec<(&str, u64)> = status_fields()
                .into_iter()
                .filter(|(k, _)| !k.starts_with("backup_"))
                .collect();
            fields.push(("db_compaction_failures", db.compaction_failures()));
            fields.push(("store_events", crate::events::store_events_seen()));
            (fields, crate::nex::refusal())
        };
        let was = site(&db);
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.made.expect("a new base").set_aside.is_some());
        assert_eq!(site(&db), was);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Holds the lock of the backup folder `to` as a pass does, until the
    /// returned file is dropped.
    fn hold_as_a_pass(to: &Path) -> std::fs::File {
        match lock_for_pass(to) {
            PassLock::Held(file) => file,
            _ => panic!("no lock for {}", to.display()),
        }
    }

    #[test]
    fn a_pass_skips_while_a_restore_holds_the_folder_and_counts_from_the_third() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-skip");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        let failures = field("backup_failures");
        let held = lock_for_reading(&to, Kind::Folder)
            .expect("lock")
            .expect("held");
        for n in 1..=2 {
            let p = back_up_once(&db, &to, None, &Vec::new(), &none);
            assert!(p.skipped && !p.finished, "{n}");
            let why = p.made.expect_err("not run");
            assert!(
                why.contains("is being read by a restore or a check")
                    && why.contains("the next one tries again"),
                "{why}"
            );
            if cfg!(target_os = "linux") {
                assert!(why.contains("held by process"), "{why}");
            }
            assert_eq!(field("backup_failures"), failures, "a skip isn't a failure");
        }
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(!p.skipped, "the third counts");
        let why = p.made.expect_err("not run");
        assert!(why.contains("3 backup passes in a row skipped"), "{why}");
        assert_eq!(field("backup_failures"), failures.map(|f| f + 1));
        drop(held);
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.finished && !p.skipped, "{:?}", p.made);
        assert_eq!(field("backup_failures"), Some(0));
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_skip_counts_from_the_third_or_once_the_last_backup_is_too_old() {
        let now = 1_000_000;
        assert_eq!(skip_fails(1, now - 60, now), None);
        assert_eq!(skip_fails(2, now - SKIPPED_FAILS_AFTER_S, now), None);
        let third = skip_fails(3, now - 60, now).expect("the third");
        assert!(third.contains("3 backup passes in a row"), "{third}");
        let late = skip_fails(1, now - SKIPPED_FAILS_AFTER_S - 1, now).expect("late");
        assert!(late.contains("more than 150 minutes old"), "{late}");
        // Before any pass has finished in this run: only the count.
        assert_eq!(skip_fails(2, 0, now), None);
        assert!(skip_fails(3, 0, now).is_some());
    }

    #[test]
    fn a_finished_pass_beside_a_copy_set_aside_still_counts_as_a_backup_made() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-finished");
        let to = dir.join("backup");
        first_log_gone(&db, &auth, &to);
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.made.expect("a new base").set_aside.is_some());
        LAST_FINISHED_AT.store(1, Ordering::Relaxed);
        let before = now_secs();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.finished, "{:?}", p.made);
        assert!(!unreadable_backups(&to).is_empty(), "the copy still waits");
        assert!(LAST_FINISHED_AT.load(Ordering::Relaxed) >= before);
        assert_ne!(
            field("backup_failures"),
            Some(0),
            "still a failure for the alerts"
        );
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lock_file_the_pass_cannot_write_is_locked_read_only() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-readonly-file");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        std::fs::create_dir_all(&to).expect("dir");
        // Made by another account, as a check run as root makes it.
        let lock = to.join(LOCK);
        std::fs::write(&lock, b"").expect("lock file");
        let mut perms = std::fs::metadata(&lock).expect("meta").permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&lock, perms).expect("read-only");
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.finished && !p.skipped, "{:?}", p.made);
        // Still a lock: a restore holding it makes the next pass skip.
        let held = lock_for_reading(&to, Kind::Folder)
            .expect("lock")
            .expect("held");
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).skipped);
        drop(held);
        let mut perms = std::fs::metadata(&lock).expect("meta").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&lock, perms).expect("writable");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_the_pass_cannot_read_fails_every_pass_and_names_its_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-unreadable-file");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        let lock = to.join(LOCK);
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).expect("mode");
        // As root every file can be read: nothing to test there.
        if std::fs::File::open(&lock).is_ok() {
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("mode");
            drop(auth);
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(!p.skipped && !p.finished);
        let why = p.made.expect_err("no lock");
        assert!(
            why.contains("(owned by ") && why.contains("never delete it"),
            "{why}"
        );
        assert!(lock.exists(), "left where it is");
        // A check still reads, without a lock.
        verify(&to, None).expect("a check goes on");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_log_cut_copy_reads_with_the_site_secret_and_never_copies_a_key_beside_it() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-cut-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let secret = dir.join("gate.key");
        crate::secret::create(&secret).expect("secret");
        let master = crate::secret::read(&secret).expect("master");
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY).expect("key");
        let to = dir.join("backup");
        let held = {
            let db =
                NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, Some(&key)).expect("open");
            crate::nex::NexAuth::new(db.clone())
                .add_account(
                    "one@example.com",
                    "One",
                    "member",
                    Some("a long password here"),
                )
                .expect("account");
            db.backup(&to.join("nex")).expect("backup");
            db.position()
        };
        // An older backup folder: the key kept beside its database.
        std::fs::copy(&secret, to.join("gate.key")).expect("key beside");
        let work = dir.join("scratch");
        let in_place = newest_position(&to, Some(&secret)).expect("in place");
        let (on_copy, how) = newest_position_from_copy(&to, Some(&secret), &work).expect("copy");
        assert_eq!(
            (in_place, on_copy, how.as_str()),
            (held, held, "read on a copy of it")
        );
        let copied = COPY_HELD.with(|h| h.borrow().clone());
        assert!(
            !copied.is_empty() && !copied.iter().any(|n| n == "gate.key"),
            "{copied:?}"
        );
        // Without the site's secret neither reads it: the key beside the
        // backup is never picked up, in place or on the copy.
        let refused = newest_position(&to, None).expect_err("needs the secret");
        let refused_copy = newest_position_from_copy(&to, None, &work).expect_err("same");
        assert!(refused.contains("did not open") && refused_copy.contains("did not open"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_a_check_makes_can_be_read_by_every_account() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wasp-lock-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        let made = dir.join("made");
        drop(open_lock_for_reading(&made).expect("made"));
        assert_eq!(mode(&made), 0o644, "whatever the umask");
        // A file already there keeps its mode.
        let there = dir.join("there");
        std::fs::write(&there, b"").expect("file");
        std::fs::set_permissions(&there, std::fs::Permissions::from_mode(0o600)).expect("mode");
        drop(open_lock_for_reading(&there).expect("opened"));
        assert_eq!(mode(&there), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_or_check_waits_for_a_pass_and_then_refuses() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-wait");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        LOCK_WAIT_TEST.with(|w| w.set(Some(Duration::from_millis(300))));
        let held = hold_as_a_pass(&to);
        let data = dir.join("r0");
        let refused = restore(&to, &data, None).expect_err("a pass holds it");
        assert!(refused.contains("a backup pass is writing"), "{refused}");
        assert!(!data.join("nex").exists() && !left_restoring(&data));
        let checked = verify(&to, None).expect_err("a pass holds it");
        assert!(checked.contains("a backup pass is writing"), "{checked}");
        // A set-aside copy is read under the lock of the folder around it.
        let aside = to.join("nex.100.old");
        copy_folder(&to.join("nex"), &aside).expect("aside");
        assert!(
            verify(&aside, None).is_err(),
            "the folder's lock covers its copies"
        );
        // A pass that ends while it waits: the restore goes ahead.
        LOCK_WAIT_TEST.with(|w| w.set(Some(Duration::from_secs(20))));
        let ends = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        restore(&to, &dir.join("r1"), None).expect("restored once the pass ended");
        ends.join().expect("joined");
        verify(&aside, None).expect("the copy set aside verifies");
        LOCK_WAIT_TEST.with(|w| w.set(None));
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_lock_file_stays_through_put_aside_and_prune_and_a_copy_carries_no_lock() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-stays");
        let to = dir.join("backup");
        first_log_gone(&db, &auth, &to);
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.made.expect("a new base").set_aside.is_some());
        assert!(to.join(LOCK).is_file(), "put aside: the lock file stays");
        std::fs::create_dir_all(to.join("nex.100.old")).expect("an old copy");
        prune_set_aside(&to);
        assert!(to.join(LOCK).is_file(), "pruned: the lock file stays");
        assert!(restore(&to, &dir.join("r"), None).is_ok());
        assert!(to.join(LOCK).is_file(), "restored: the lock file stays");
        assert!(
            !dir.join("r").join(LOCK).exists(),
            "a restore doesn't copy it"
        );
        // A copy of the folder, made while a pass holds it, carries the file
        // and not the lock.
        let held = hold_as_a_pass(&to);
        let copy = dir.join("copy");
        copy_folder(&to, &copy).expect("copy");
        assert!(copy.join(LOCK).is_file());
        LOCK_WAIT_TEST.with(|w| w.set(Some(Duration::from_millis(300))));
        verify(&copy, None).expect("the copy isn't locked");
        LOCK_WAIT_TEST.with(|w| w.set(None));
        drop(held);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_backup_on_a_medium_that_cannot_be_written_restores_without_a_lock() {
        use std::os::unix::fs::PermissionsExt as _;
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-ro");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        std::fs::remove_file(to.join(LOCK)).expect("no lock file, as on a medium written before");
        let mode = |m: u32| {
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(m)).expect("mode");
        };
        mode(0o555);
        // As root, a folder without write is written all the same: nothing
        // to test there.
        if std::fs::write(to.join("probe"), b"").is_ok() {
            let _ = std::fs::remove_file(to.join("probe"));
            mode(0o755);
            drop(auth);
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        verify(&to, None).expect("a check reads it without a lock");
        restore(&to, &dir.join("r"), None).expect("a restore too");
        // The pass needs its lock: it fails, and isn't a skip.
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(!p.skipped && !p.finished, "{:?}", p.made);
        mode(0o755);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_system_without_locks_is_known_by_its_error() {
        let unsupported = std::io::Error::from(std::io::ErrorKind::Unsupported);
        assert!(no_locks_here(&unsupported));
        assert!(!no_locks_here(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        if cfg!(target_os = "linux") {
            assert!(
                no_locks_here(&std::io::Error::from_raw_os_error(37)),
                "ENOLCK"
            );
            assert!(
                no_locks_here(&std::io::Error::from_raw_os_error(95)),
                "EOPNOTSUPP"
            );
        }
        let dir = std::env::temp_dir().join(format!("wasp-lock-support-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(lock_unsupported(&dir), None, "this one has locks");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_log_cut_reads_the_newest_backup_from_a_copy() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("lock-logcut");
        pass_add(&auth, "a@example.com");
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        let held = db.position();
        let before = contents(&to);
        let work = dir.join("scratch");
        let (at, how) = newest_position_from_copy(&to, None, &work).expect("read");
        assert_eq!((at, how.as_str()), (held, "read on a copy of it"));
        assert_eq!(contents(&to), before, "the backup folder is as it was");
        let left: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("backup-copy"))
            .collect();
        assert!(left.is_empty(), "the copy is removed");
        ROOM.with(|r| r.set(Some(Some(0))));
        let (at, how) = newest_position_from_copy(&to, None, &work).expect("read");
        ROOM.with(|r| r.set(None));
        assert_eq!(at, held);
        assert!(how.starts_with("read in place: no room"), "{how}");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn marks_renamed_by_a_rollback_are_not_marks() {
        // A rollback to a release before marks renames the marks; a copy
        // that release sets aside later keeps the renamed names.
        let dir = std::env::temp_dir().join(format!("wasp-rolled-back-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let old = dir.join("nex.100.old");
        std::fs::create_dir_all(&old).expect("dir");
        std::fs::write(old.join("BACKUP"), "base").expect("w");
        std::fs::write(old.join(format!("{GOOD}.rolled-back-99")), "7\n").expect("w");
        std::fs::write(old.join(format!("{ENDED}.rolled-back-99")), "7\nw/ab\n").expect("w");
        std::fs::write(dir.join(format!("{RUNNING}.rolled-back-99")), "1\n").expect("w");
        assert!(set_aside_point(&old).unmarked, "taken as unmarked");
        assert_eq!(
            newest_finished_aside(&dir),
            None,
            "never the newest that finished"
        );
        assert_eq!(set_aside_backups(&dir).len(), 1);
        assert!(unreadable_backups(&dir).is_empty());
        assert!(pruning_left(&dir).is_empty());
        // In the folder itself: no running mark, so not cut short.
        std::fs::create_dir_all(dir.join("nex")).expect("dir");
        std::fs::write(dir.join("nex/BACKUP"), "base").expect("w");
        std::fs::write(dir.join(format!("nex/{GOOD}.rolled-back-99")), "7\n").expect("w");
        assert!(needs_note(&dir), "read first, as any old one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_whose_mark_does_not_write_leaves_no_running_mark() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("read-good-fails");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        old_backup(&db, &to, true);
        let none = crate::originals::OriginalStores::default();
        GOOD_FAILS.with(|f| f.set(true));
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        GOOD_FAILS.with(|f| f.set(false));
        assert!(p.made.is_err());
        assert!(!to.join(RUNNING).exists());
        assert!(!to.join("nex").join(GOOD).exists());
        restore(&to, &dir.join("r"), None).expect("the old one still restores");
        passes_to_the_end(&db, &to, "after the mark failed");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_from_before_that_does_not_restore_is_put_aside_and_counts() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fn files(d: &Path, out: &mut Vec<PathBuf>) {
            for e in std::fs::read_dir(d).expect("read").flatten() {
                let p = e.path();
                if p.is_dir() {
                    files(&p, out);
                } else {
                    out.push(p);
                }
            }
        }
        let (dir, db, auth) = pass_db("before-damaged");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        // A whole one by the release before, with one byte damaged since.
        db.backup_at(&to.join("nex")).expect("old");
        let mut found = Vec::new();
        files(&to.join("nex/base"), &mut found);
        let biggest = found
            .into_iter()
            .max_by_key(|p| p.metadata().expect("meta").len())
            .expect("a file");
        let mut bytes = std::fs::read(&biggest).expect("read");
        let at = bytes.len() / 2;
        bytes[at] ^= 0x55;
        std::fs::write(&biggest, bytes).expect("write");
        assert!(
            restore(&to, &dir.join("r0"), None).is_err(),
            "still restores"
        );
        let none = crate::originals::OriginalStores::default();
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        let made = p.made.expect("a new base");
        let old = made.set_aside.expect("put aside");
        assert!(old.join("BACKUP").exists());
        assert_eq!(unreadable_backups(&to), vec![old.clone()]);
        assert!(p.finished);
        assert_ne!(field("backup_failures"), Some(0));
        assert_eq!(field("backup_needs_person"), Some(1));
        restore(&to, &dir.join("r1"), None).expect("the new base restores");
        // Passes that work keep the call for a person and the count while
        // that copy is there.
        for _ in 0..2 {
            let p = back_up_once(&db, &to, None, &Vec::new(), &none);
            assert!(p.finished, "{:?}", p.made);
            assert_eq!(field("backup_needs_person"), Some(1));
            assert_ne!(field("backup_failures"), Some(0));
            assert!(to.join(NEEDS_A_PERSON).exists());
        }
        // Once a person has moved it out of the folder, the next pass
        // clears both.
        std::fs::rename(&old, dir.join("kept")).expect("kept elsewhere");
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        assert_eq!(field("backup_needs_person"), Some(0));
        assert_eq!(field("backup_failures"), Some(0));
        assert!(!to.join(NEEDS_A_PERSON).exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trouble_reading_a_backup_from_before_leaves_it_in_place_to_read_again() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("before-trouble");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        // A whole one by the release before; the disk fills while it is read.
        make(&db, &to).expect("made");
        let none = crate::originals::OriginalStores::default();
        FIRST_READ_FAILS.with(|f| f.set(Some(false)));
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        FIRST_READ_FAILS.with(|f| f.set(None));
        let why = p.made.expect_err("the pass fails");
        assert!(why.contains("left as it is"), "{why}");
        assert!(why.contains("no space left"), "{why}");
        assert!(!p.finished);
        assert_ne!(field("backup_failures"), Some(0));
        assert!(unreadable_backups(&to).is_empty(), "nothing put aside");
        assert!(to.join("nex/BACKUP").exists());
        assert!(!to.join(READING).exists());
        assert!(needs_note(&to), "read again next time");
        // The next pass reads it, and runs to its end.
        let p = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(p.finished, "{:?}", p.made);
        assert!(unreadable_backups(&to).is_empty());
        assert_eq!(field("backup_failures"), Some(0));
        // Only one nex-db finds damaged is put aside.
        let other = dir.join("backup2");
        make(&db, &other).expect("made");
        FIRST_READ_FAILS.with(|f| f.set(Some(true)));
        let p = back_up_once(&db, &other, None, &Vec::new(), &none);
        FIRST_READ_FAILS.with(|f| f.set(None));
        assert!(p.finished, "{:?}", p.made);
        assert_eq!(unreadable_backups(&other).len(), 1);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_from_before_that_fails_to_read_twice_is_put_aside() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("before-twice");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        // A whole one by the release before, missing a file since.
        make(&db, &to).expect("made");
        let none = crate::originals::OriginalStores::default();
        FIRST_READ_FAILS.with(|f| f.set(Some(false)));
        let first = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(first.made.is_err());
        assert!(unreadable_backups(&to).is_empty(), "read again next time");
        let second = back_up_once(&db, &to, None, &Vec::new(), &none);
        FIRST_READ_FAILS.with(|f| f.set(None));
        let made = second.made.expect("a new base");
        let old = made.set_aside.expect("put aside");
        assert!(old.join("BACKUP").exists(), "put aside untouched");
        assert!(second.finished);
        assert_eq!(field("backup_needs_person"), Some(1));
        assert!(!to.join(READ_TRIES).exists());
        let said = std::fs::read_to_string(to.join(NEEDS_A_PERSON)).expect("the call");
        assert!(
            said.contains("then keep it elsewhere or remove it"),
            "{said}"
        );
        restore(&to, &dir.join("r1"), None).expect("the new base restores");
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_keeps_the_newest_copy_known_to_be_whole() {
        let dir =
            std::env::temp_dir().join(format!("wasp-backup-prune-whole-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (at, good) in [
            (100, Some("1\n")),
            (200, Some("2\nnot known to be whole\n")),
            (300, None),
            (400, None),
            (500, None),
        ] {
            let old = dir.join(format!("nex.{at}.old"));
            std::fs::create_dir_all(&old).expect("dir");
            std::fs::write(old.join("BACKUP"), "b").expect("backup");
            if let Some(g) = good {
                std::fs::write(old.join(GOOD), g).expect("good");
            }
        }
        prune_set_aside(&dir);
        assert!(dir.join("nex.100.old").exists(), "the whole one stays");
        assert!(dir.join("nex.200.old").exists());
        assert!(!dir.join("nex.300.old").exists());
        assert!(dir.join("nex.400.old").exists() && dir.join("nex.500.old").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_prune_cut_short_leaves_nothing_a_restore_takes_for_a_backup() {
        let dir = std::env::temp_dir().join(format!("wasp-pruning-{}", now_secs()));
        let left = dir.join("nex.5.pruning");
        std::fs::create_dir_all(left.join("base")).expect("left");
        std::fs::write(left.join("BACKUP"), b"x").expect("w");
        assert!(set_aside_backups(&dir).is_empty());
        prune_set_aside(&dir);
        assert!(!left.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_whose_last_counted_record_is_damaged_restores_only_when_asked() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-bitflip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = crate::nex::NexAuth::new(db.clone());
        auth.add_account(
            "one@example.com",
            "One",
            "member",
            Some("a long password here"),
        )
        .expect("one");
        auth.add_account(
            "two@example.com",
            "Two",
            "member",
            Some("a long password here"),
        )
        .expect("two");
        let none = crate::originals::OriginalStores::default();
        let pass = back_up_once(&db, &to, None, &Vec::new(), &none);
        assert!(pass.finished);
        let marked = pass.made.expect("made").position;
        drop(auth);
        db.close(Duration::from_secs(5)).expect("closed");
        // One bit of the last record in the newest log segment, as bit rot
        // would: the last byte that isn't padding.
        let mut logs: Vec<PathBuf> = walk(&to.join("nex"))
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "wal"))
            .collect();
        logs.sort();
        let log = logs.pop().expect("a log segment");
        let mut bytes = std::fs::read(&log).expect("log");
        let last = bytes.iter().rposition(|b| *b != 0).expect("records");
        bytes[last] ^= 1;
        std::fs::write(&log, &bytes).expect("flipped");
        let first = dir.join("first");
        // nex-db refuses it whole: what it holds before the damage comes
        // back only on the operator's word.
        let refused = restore(&to, &first, None).expect_err("damaged");
        assert!(
            refused.contains("is damaged")
                && refused.contains(VOUCH_STEPS)
                && !refused.contains("--trust-unmarked-copy"),
            "{refused}"
        );
        assert!(!first.join("nex").exists() && !left_restoring(&first));
        let refused =
            restore_with(&to, &first, None, false, None, true).expect_err("short of its mark");
        let reached: u64 = refused
            .split("restores only to commit ")
            .nth(1)
            .and_then(|r| r.split(',').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("names the commit it reached: {refused}"));
        assert!(reached < marked, "{reached} {marked}");
        assert!(
            refused.contains(&format!("reached commit {marked}"))
                && refused.contains(&format!("--up-to {reached}")),
            "{refused}"
        );
        // The target as it was: no database, nothing of the restore's own.
        assert!(!first.join("nex").exists() && !left_restoring(&first));
        let checked = verify(&to, None).expect_err("a check refuses too");
        assert!(
            checked.contains("is damaged") && !checked.contains("--up-to"),
            "{checked}"
        );
        let second = dir.join("second");
        let wrong =
            restore_with(&to, &second, None, false, Some(reached + 1), true).expect_err("wrong");
        assert!(wrong.contains("is not that commit"), "{wrong}");
        assert!(!second.join("nex").exists() && !left_restoring(&second));
        let done = restore_with(&to, &second, None, false, Some(reached), true).expect("up to it");
        assert!(!done.whole() && done.short.is_some(), "{done}");
        assert!(done.to_string().contains("not in it: commits"), "{done}");
        let back = NexDb::open(&second.join("nex")).expect("opens");
        let names = crate::nex::NexAuth::new(back.clone())
            .known("one@example.com")
            .expect("read");
        assert!(names.is_some(), "the first account is there");
        back.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_short_of_the_marked_commit_is_damage() {
        let dir = std::env::temp_dir().join(format!("wasp-short-{}", std::process::id()));
        let point = RestorePoint {
            at_least: Some(10),
            ..RestorePoint::default()
        };
        let said =
            reached(&dir, &point, 9, None, Some("wasp restore b d --up-to 9")).expect_err("short");
        assert!(
            said.contains("is damaged")
                && said.contains("restores only to commit 9")
                && said.contains("reached commit 10")
                && said.contains("restore from another backup folder")
                && said.ends_with("without the commits after it: wasp restore b d --up-to 9"),
            "{said}"
        );
        // The whole copy comes first, the way through last.
        assert!(
            said.find("another backup folder") < said.find("--up-to"),
            "{said}"
        );
        let check = reached(&dir, &point, 9, None, None).expect_err("a check");
        assert!(
            !check.contains("--up-to"),
            "a check offers no way through: {check}"
        );
        let wrong = reached(&dir, &point, 9, Some(8), Some("c")).expect_err("wrong");
        assert!(wrong.contains("--up-to 8 is not that commit"), "{wrong}");
        let taken = reached(&dir, &point, 9, Some(9), None).expect("taken short");
        assert!(taken.is_some_and(|s| s.starts_with("commits 10 to 10")));
        assert_eq!(reached(&dir, &point, 10, None, None), Ok(None));
        assert_eq!(
            reached(&dir, &point, 11, None, None),
            Ok(None),
            "a later commit is fine"
        );
        let not_short = reached(&dir, &point, 10, Some(10), None).expect_err("not short");
        assert!(not_short.contains("run it without --up-to"), "{not_short}");
        assert_eq!(
            reached(&dir, &RestorePoint::default(), 0, None, None),
            Ok(None)
        );
        // Marks name what it reached; a backup without them says so.
        let good = dir.join("marks");
        std::fs::create_dir_all(good.join("nex")).expect("dir");
        std::fs::write(good.join("nex/BACKUP"), b"x").expect("base");
        let p = restore_point(&good).expect("point");
        assert!(p.unmarked && p.at_least.is_none());
        assert!(
            p.describe()
                .contains("isn't known whether the restore got that far"),
            "{}",
            p.describe()
        );
        std::fs::write(good.join("nex").join(GOOD), b"42\n").expect("good");
        let p = restore_point(&good).expect("point");
        assert_eq!(p.at_least, Some(42));
        assert!(!p.unmarked && !p.describe().contains("got that far"));
        std::fs::write(good.join("nex").join(ENDED), b"50\nw/ab\n").expect("ended");
        assert_eq!(restore_point(&good).expect("point").at_least, Some(50));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_whole_store_missing_is_named_as_a_store() {
        let point = RestorePoint {
            missing: vec!["w/ab".into(), "users.originals/*".into()],
            ..RestorePoint::default()
        };
        assert_eq!(point.missing_files(), vec!["w/ab"]);
        assert_eq!(point.missing_stores(), vec!["users.originals"]);
        let said = point.describe();
        assert!(
            said.contains("without 1 file(s) that backup could not copy (w/ab)"),
            "{said}"
        );
        assert!(
            said.contains("could not list or check: users.originals"),
            "{said}"
        );
    }

    /// Files in the backup's copy of `store`.
    fn copied(to: &Path, store: &str) -> usize {
        use crate::blob::ReadObjects as _;
        crate::blob::LocalFiles::open(&to.join("blobs").join(store))
            .expect("copy")
            .list()
            .expect("list")
            .len()
    }

    /// A store on the site with `n` files in it, and their ids.
    fn live_files(
        dir: &Path,
        n: usize,
    ) -> (Arc<crate::blob::LocalFiles>, Vec<crate::blob::BlobId>) {
        use crate::blob::BlobStore as _;
        let live = Arc::new(crate::blob::LocalFiles::open(dir).expect("live"));
        let blobs = crate::blob::PlainBlobs::new(live.clone());
        let ids = (0..n)
            .map(|i| {
                blobs
                    .put(&mut format!("file {i}").as_bytes(), 1000)
                    .expect("put")
                    .id
            })
            .collect();
        (live, ids)
    }

    fn remove(live: &Arc<crate::blob::LocalFiles>, ids: &[crate::blob::BlobId]) {
        use crate::blob::BlobStore as _;
        let blobs = crate::blob::PlainBlobs::new(live.clone());
        for id in ids {
            blobs.delete(id).expect("delete");
        }
    }

    const DAY: u64 = 24 * 3600;
    const T0: u64 = 1_800_000_000;

    #[test]
    fn a_backup_keeps_files_the_site_lost_and_fails_until_a_person_looks() {
        use crate::blob::{
            BlobKeys, BlobStore as _, LocalFiles, Objects as _, ReadObjects as _, SealedBlobs,
        };
        use crate::originals::{Originals, tests::MemoryRecords, tests::jpeg};
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-lost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        let keys = Arc::new(BlobKeys::from_master(&[7; 32]).expect("keys"));
        let chat_dir = dir.join("data/blobs/wlost");
        let chat = Arc::new(LocalFiles::open(&chat_dir).expect("chat"));
        chat.set_sealed(true).expect("mark");
        SealedBlobs::new(chat.clone(), keys.clone())
            .expect("store")
            .put(&mut &b"a file sent in chat"[..], 1000)
            .expect("put");
        let orig_dir = dir.join("data/blobs/wlost.originals");
        let orig = Arc::new(LocalFiles::open(&orig_dir).expect("originals"));
        orig.set_sealed(true).expect("mark");
        let o = Originals::new(
            orig.clone(),
            Some(keys),
            Arc::new(MemoryRecords::default()),
            "wlost",
        )
        .expect("originals");
        o.put(&mut jpeg(50_000).as_slice(), None).expect("photo");
        let blobs: Blobs = vec![
            ("wlost".to_owned(), chat.clone()),
            ("wlost.originals".to_owned(), orig.clone()),
        ];
        let stores = crate::originals::OriginalStores::default();
        stores
            .lock()
            .expect("lock")
            .push(("wlost".to_owned(), o.clone()));
        let pass = back_up_once_at(&db, &to, None, &blobs, &stores, T0, &Cut::default());
        assert!(pass.made.is_ok(), "{:?}", pass.made);
        assert!(pass.held.is_empty());
        assert_eq!(
            (copied(&to, "wlost"), copied(&to, "wlost.originals")),
            (1, 1)
        );
        assert_eq!(status_text(), None);
        // The site loses both folders' files; the records stay.
        for d in [&chat_dir, &orig_dir] {
            std::fs::remove_dir_all(d).expect("lost");
            std::fs::create_dir_all(d.join("tmp")).expect("empty again");
        }
        for at in [T0 + 3600, T0 + 30 * DAY] {
            let pass = back_up_once_at(&db, &to, None, &blobs, &stores, at, &Cut::default());
            let why = pass.made.expect_err("a held store fails the backup");
            assert!(why.contains("wlost (1 files"), "{why}");
            assert_eq!(pass.held.len(), 1, "{:?}", pass.held);
            assert_eq!(pass.held[0].0, "wlost");
            assert_eq!(pass.kept, vec![("wlost.originals".to_owned(), 1)]);
            assert_eq!(
                (copied(&to, "wlost"), copied(&to, "wlost.originals")),
                (1, 1),
                "both copies kept"
            );
            assert_eq!(
                status_text(),
                Some(("backup_held_stores", "wlost 1".to_owned()))
            );
            assert!(status_fields().contains(&("backup_files_held", 1)));
            assert!(
                field("backup_failures").is_some_and(|n| n >= 1),
                "a hold counts"
            );
            // Both copies are still marked sealed.
            for store in ["wlost", "wlost.originals"] {
                let copy = LocalFiles::open(&to.join("blobs").join(store)).expect("copy");
                assert!(copy.sealed().expect("mark"), "{store}");
            }
        }
        assert_eq!(held_stores(&to).expect("held").len(), 1);
        // The files come back: nothing is held any more.
        std::fs::remove_dir_all(dir.join("data/blobs")).expect("clear");
        let pass = back_up_once_at(
            &db,
            &to,
            None,
            &Vec::new(),
            &stores,
            T0 + 31 * DAY,
            &Cut::default(),
        );
        assert!(pass.held.is_empty());
        assert_eq!(status_text(), None);
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_copy_keeps_its_sealed_mark_when_new_files_arrive() {
        use crate::blob::{LocalFiles, Objects as _, ReadObjects as _};
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("held-mark");
        let to = dir.join("backup");
        let live_dir = dir.join("data/blobs/wmark");
        let live = Arc::new(LocalFiles::open(&live_dir).expect("live"));
        live.set_sealed(true).expect("mark");
        for b in 1..=40u8 {
            put_file(&live, b);
        }
        let none = crate::originals::OriginalStores::default();
        let blobs: Blobs = vec![("wmark".to_owned(), live)];
        assert!(
            back_up_once_at(&db, &to, None, &blobs, &none, T0, &Cut::default())
                .held
                .is_empty()
        );
        let copy = || LocalFiles::open(&to.join("blobs/wmark")).expect("copy");
        assert!(copy().sealed().expect("mark"));
        // The site loses its files, mark and all, and one new file comes.
        std::fs::remove_dir_all(&live_dir).expect("lost");
        let live = Arc::new(LocalFiles::open(&live_dir).expect("again"));
        put_file(&live, 99);
        let blobs: Blobs = vec![("wmark".to_owned(), live)];
        for at in [T0 + 3600, T0 + 7200] {
            let pass = back_up_once_at(&db, &to, None, &blobs, &none, at, &Cut::default());
            assert_eq!(pass.held.len(), 1, "{:?}", pass.held);
            assert!(copy().sealed().expect("mark"), "still sealed");
        }
        assert_eq!(copied(&to, "wmark"), 41);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pass's copy step for `store`: its new files, before the tidy.
    fn copy_step(from: &dyn crate::blob::Objects, to: &Path, store: &str) {
        let local = crate::blob::LocalFiles::open(&to.join("blobs").join(store)).expect("copy");
        crate::blob::copy_new_files_unmarked(from, &local).expect("copied");
    }

    /// A sealed store on the site with one file: the store, its keys, the
    /// file's id.
    fn sealed_live(
        dir: &Path,
    ) -> (
        Arc<crate::blob::LocalFiles>,
        Arc<crate::blob::BlobKeys>,
        crate::blob::BlobId,
    ) {
        use crate::blob::{BlobKeys, BlobStore as _, LocalFiles, Objects as _, SealedBlobs};
        let keys = Arc::new(BlobKeys::from_master(&[5; 32]).expect("keys"));
        let live = Arc::new(LocalFiles::open(dir).expect("live"));
        live.set_sealed(true).expect("mark");
        let one = SealedBlobs::new(live.clone(), keys.clone())
            .expect("store")
            .put(&mut &b"a sealed file"[..], 1000)
            .expect("put");
        (live, keys, one.id)
    }

    /// The restored store in `dir` is marked sealed and opens file `id`.
    fn opens_sealed(dir: &Path, keys: &Arc<crate::blob::BlobKeys>, id: &crate::blob::BlobId) {
        use crate::blob::{BlobStore as _, LocalFiles, ReadObjects as _, SealedBlobs};
        use std::io::Read as _;
        let files = Arc::new(LocalFiles::open(dir).expect("restored"));
        assert!(files.sealed().expect("mark"), "restored sealed");
        let mut got = Vec::new();
        SealedBlobs::new(files, keys.clone())
            .expect("store")
            .open(id)
            .expect("open")
            .expect("there")
            .read_to_end(&mut got)
            .expect("read");
        assert_eq!(got, b"a sealed file");
    }

    #[test]
    fn a_first_pass_stopped_after_its_files_leaves_them_marked_sealed() {
        use crate::blob::ReadObjects as _;
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("first-mark");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        let (live, keys, id) = sealed_live(&dir.join("data/blobs/wfirst"));
        // The first pass into an empty folder: the database, the files,
        // then a stop before the tidy.
        mark_running(&to, &db).expect("mark");
        make(&db, &to).expect("made");
        copy_step(live.as_ref(), &to, "wfirst");
        let copy = crate::blob::LocalFiles::open(&to.join("blobs/wfirst")).expect("copy");
        assert!(copy.sealed().expect("mark"), "marked with its files");
        // The next pass sets that backup aside, as one cut short.
        mark_unsure(&to, &to.join("nex")).expect("unsure");
        std::fs::rename(to.join("nex"), to.join("nex.100.old")).expect("aside");
        restore(&to.join("nex.100.old"), &dir.join("r1"), None).expect("restores");
        opens_sealed(&dir.join("r1/blobs/wfirst"), &keys, &id);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_store_new_to_a_backup_stopped_after_its_files_is_marked_sealed() {
        use crate::blob::ReadObjects as _;
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("new-mark");
        let to = dir.join("backup");
        pass_add(&auth, "a@example.com");
        let none = crate::originals::OriginalStores::default();
        assert!(back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        // A store the backup hasn't seen; its first pass stops before the
        // tidy.
        let (live, keys, id) = sealed_live(&dir.join("data/blobs/wnew"));
        mark_running(&to, &db).expect("mark");
        make(&db, &to).expect("made");
        copy_step(live.as_ref(), &to, "wnew");
        let copy = crate::blob::LocalFiles::open(&to.join("blobs/wnew")).expect("copy");
        assert!(copy.sealed().expect("mark"), "marked with its files");
        restore(&to, &dir.join("r1"), None).expect("restores");
        opens_sealed(&dir.join("r1/blobs/wnew"), &keys, &id);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_store_that_cannot_be_listed_stays_in_the_status() {
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, db, auth) = pass_db("held-unlisted");
        let to = dir.join("backup");
        let (live, ids) = live_files(&dir.join("data/blobs/wunl"), 30);
        let (store, off) = unlistable(&live);
        let none = crate::originals::OriginalStores::default();
        let blobs: Blobs = vec![("wunl".to_owned(), store)];
        assert!(
            back_up_once_at(&db, &to, None, &blobs, &none, T0, &Cut::default())
                .held
                .is_empty()
        );
        remove(&live, &ids);
        let pass = back_up_once_at(&db, &to, None, &blobs, &none, T0 + 3600, &Cut::default());
        assert_eq!(pass.held.len(), 1, "{:?}", pass.held);
        let shown = Some(("backup_held_stores", "wunl 30".to_owned()));
        assert_eq!(status_text(), shown);
        // The next pass can't list it: the hold stands, in the status too.
        off.store(true, Ordering::Relaxed);
        let pass = back_up_once_at(&db, &to, None, &blobs, &none, T0 + 7200, &Cut::default());
        assert!(pass.made.is_err());
        assert_eq!(pass.held.len(), 1, "{:?}", pass.held);
        assert_eq!(status_text(), shown);
        assert_eq!(field("backup_files_held"), Some(30));
        assert_eq!(copied(&to, "wunl"), 30);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_store_that_cannot_be_listed_deletes_nothing() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-mount-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let (live, _) = live_files(&dir.join("data/blobs/wmount"), 3);
        let done = copy_files(live.as_ref(), &to, "wmount", Named::NoRecords, T0).expect("copy");
        assert_eq!(done.copied, 3);
        // The mount is not there when the pass begins.
        std::fs::remove_dir_all(dir.join("data")).expect("unmounted");
        let done = copy_files(
            live.as_ref(),
            &to,
            "wmount",
            Named::NoRecords,
            T0 + 10 * DAY,
        )
        .expect("held, not an error");
        let (why, count) = done.held.expect("held");
        assert!(why.contains("can't be listed"), "{why}");
        assert_eq!(count, 3);
        assert_eq!(copied(&to, "wmount"), 3, "nothing deleted");
        // Records that can't be read hold the store too.
        let (live, _) = live_files(&dir.join("data/blobs/wmount"), 0);
        let done = copy_files(
            live.as_ref(),
            &to,
            "wmount",
            Named::Unreadable("no database"),
            T0 + 11 * DAY,
        )
        .expect("held");
        assert!(done.held.expect("held").0.contains("records can't be read"));
        assert_eq!(copied(&to, "wmount"), 3, "nothing deleted");
        // It names no files, so there is nothing to confirm.
        let held = held_stores(&to).expect("held");
        assert_eq!((held[0].files, held[0].named), (3, 0));
        let why = confirm_gone(&to, &["wmount"]).expect_err("nothing named");
        assert!(why.contains("stay held until"), "{why}");
        assert!(
            !to.join(GONE_DIR)
                .join(format!("wmount{CONFIRMED}"))
                .exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_gone_from_the_site_leaves_the_backup_a_week_later() {
        use crate::blob::BlobStore as _;
        let dir = std::env::temp_dir().join(format!("wasp-backup-week-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let (live, ids) = live_files(&dir.join("data/blobs/wweek"), 3);
        let copy =
            |at: u64| copy_files(live.as_ref(), &to, "wweek", Named::NoRecords, at).expect("copy");
        assert_eq!(copy(T0).copied, 3);
        remove(&live, &ids[..1]);
        let gone_at = T0 + 3600;
        for at in [gone_at, gone_at + DAY, gone_at + 7 * DAY - 1] {
            let done = copy(at);
            assert_eq!((done.deleted, done.waiting, done.held), (0, 1, None));
            assert_eq!(copied(&to, "wweek"), 3, "kept within the week");
        }
        let done = copy(gone_at + 7 * DAY);
        assert_eq!((done.deleted, done.waiting), (1, 0));
        assert_eq!(copied(&to, "wweek"), 2);
        assert!(!to.join(GONE_DIR).join("wweek").exists(), "nothing noted");
        // A file that comes back leaves the book; gone again, its week
        // starts again.
        remove(&live, &ids[1..2]);
        assert_eq!(copy(T0 + 10 * DAY).waiting, 1);
        crate::blob::PlainBlobs::new(live.clone())
            .put(&mut &b"file 1"[..], 1000)
            .expect("back");
        assert_eq!(copy(T0 + 11 * DAY).waiting, 0);
        assert!(!to.join(GONE_DIR).join("wweek").exists(), "entry cleared");
        remove(&live, &ids[1..2]);
        assert_eq!(copy(T0 + 15 * DAY).waiting, 1);
        assert_eq!(copy(T0 + 17 * DAY).deleted, 0, "a week from 15, not 10");
        assert_eq!(copy(T0 + 22 * DAY).deleted, 1);
        assert_eq!(copied(&to, "wweek"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn many_files_gone_at_once_are_held_until_confirmed_then_go_a_week_later() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-bulk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let (live, ids) = live_files(&dir.join("data/blobs/wbulk"), 30);
        let copy =
            |at: u64| copy_files(live.as_ref(), &to, "wbulk", Named::NoRecords, at).expect("copy");
        assert_eq!(copy(T0).copied, 30);
        assert!(confirm_gone(&to, &[]).is_err(), "nothing held");
        // Twenty gone of thirty is not many (more than twenty is).
        remove(&live, &ids[..20]);
        assert_eq!(copy(T0 + 60).held, None);
        assert_eq!(copied(&to, "wbulk"), 30);
        // Nine more is not many either: the twenty are on their clock.
        remove(&live, &ids[20..29]);
        assert_eq!(copy(T0 + 120).held, None);
        assert_eq!(copy(T0 + 8 * DAY).deleted, 29, "all on their week");
        // The last one gone empties the store: held, however few.
        remove(&live, &ids[29..]);
        let (why, count) = copy(T0 + 9 * DAY).held.expect("held");
        assert_eq!(
            (why.as_str(), count),
            ("the site lists none of its files", 1)
        );
        assert_eq!(copied(&to, "wbulk"), 1);
        // Many at once.
        let store = "wbulk.pictures";
        let (live, ids) = live_files(&dir.join("data/blobs").join(store), 30);
        let copy =
            |at: u64| copy_files(live.as_ref(), &to, store, Named::NoRecords, at).expect("copy");
        assert_eq!(copy(T0 + 9 * DAY).copied, 30);
        remove(&live, &ids[..25]);
        for at in [T0 + 10 * DAY, T0 + 20 * DAY] {
            let (why, count) = copy(at).held.expect("held");
            assert_eq!(count, 25);
            assert!(why.contains("25 of the 30"), "{why}");
            assert_eq!(copied(&to, store), 30, "nothing deleted");
        }
        let held = held_stores(&to).expect("held");
        assert_eq!(held.len(), 2);
        assert_eq!(
            (held[1].store.as_str(), held[1].files, held[1].named),
            (store, 25, 25)
        );
        let why = confirm_gone(&to, &["other"]).expect_err("not held");
        assert!(why.contains(store), "{why}");
        // Confirmed by store name: its week starts at the next backup.
        let said = confirm_gone(&to, &[store]).expect("confirmed");
        assert!(said.contains("wbulk.pictures (25 files)"), "{said}");
        assert!(!said.contains("wbulk ("), "only the store named: {said}");
        let confirmed_at = T0 + 21 * DAY;
        let done = copy(confirmed_at);
        assert_eq!((done.held, done.deleted, done.waiting), (None, 0, 25));
        assert_eq!(held_stores(&to).expect("held").len(), 1, "wbulk still held");
        let confirmed = to.join(GONE_DIR).join(format!("{store}{CONFIRMED}"));
        assert!(!confirmed.exists(), "a confirmation is used once");
        assert_eq!(copy(confirmed_at + 7 * DAY - 1).deleted, 0);
        assert_eq!(copied(&to, store), 30);
        assert_eq!(copy(confirmed_at + 7 * DAY).deleted, 25);
        assert_eq!(copied(&to, store), 5);
        // A realm's name confirms every store of it that is held.
        let said = confirm_gone(&to, &["wbulk"]).expect("confirmed");
        assert!(said.contains("wbulk (1 files)"), "{said}");
        let (live, _) = live_files(&dir.join("data/blobs/wbulk"), 0);
        let done =
            copy_files(live.as_ref(), &to, "wbulk", Named::NoRecords, T0 + 40 * DAY).expect("copy");
        assert_eq!((done.held, done.deleted, done.waiting), (None, 0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_renamed_by_a_new_secret_are_not_held() {
        use crate::blob::{BlobKeys, BlobStore as _, LocalFiles, Objects as _, SealedBlobs};
        let dir = std::env::temp_dir().join(format!("wasp-backup-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let live = Arc::new(LocalFiles::open(&dir.join("data/blobs/wrename")).expect("live"));
        live.set_sealed(true).expect("mark");
        let old = BlobKeys::from_master(&[1; 32]).expect("old");
        let new = BlobKeys::from_master(&[2; 32]).expect("new");
        let store = SealedBlobs::new(
            live.clone(),
            Arc::new(BlobKeys::from_master(&[1; 32]).expect("old")),
        )
        .expect("store");
        for i in 0..30 {
            store
                .put(&mut format!("file {i}").as_bytes(), 1000)
                .expect("put");
        }
        let copy = |at: u64| {
            copy_files(live.as_ref(), &to, "wrename", Named::NoRecords, at).expect("copy")
        };
        assert_eq!(copy(T0).copied, 30);
        expect_renamed(&to, &["wrename".to_owned(), "wnone".to_owned()]).expect("noted");
        assert!(!to.join(GONE_DIR).join(format!("wnone{RENAMED}")).exists());
        assert_eq!(
            crate::blob::convert(live.as_ref(), Some(&old), &new, false)
                .expect("resealed")
                .resealed,
            30
        );
        let done = copy(T0 + 60);
        assert_eq!((done.copied, done.held, done.waiting), (30, None, 30));
        assert_eq!(copied(&to, "wrename"), 60, "both names for a week");
        assert_eq!(copy(T0 + 60 + 7 * DAY).deleted, 30);
        assert_eq!(copied(&to, "wrename"), 30);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn more_files_lost_after_a_confirmation_hold_the_store_again() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-more-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let (live, ids) = live_files(&dir.join("data/blobs/wmore"), 100);
        let copy =
            |at: u64| copy_files(live.as_ref(), &to, "wmore", Named::NoRecords, at).expect("copy");
        assert_eq!(copy(T0).copied, 100);
        remove(&live, &ids[..25]);
        assert_eq!(copy(T0 + 60).held.expect("held").1, 25);
        confirm_gone(&to, &["wmore"]).expect("confirmed");
        // Thirty more go before the next backup: only the 25 confirmed
        // go on their week, and the store is held again for the 30.
        remove(&live, &ids[25..55]);
        let done = copy(T0 + DAY);
        let (why, count) = done.held.expect("held again");
        assert_eq!(count, 30);
        assert!(why.contains("30 of the 100"), "{why}");
        assert_eq!(done.waiting, 25);
        let book = read_gone(&to.join(GONE_DIR).join("wmore")).expect("book");
        assert_eq!(book.len(), 25);
        assert!(book.values().all(|at| *at == T0 + DAY));
        let held = held_stores(&to).expect("held");
        assert_eq!((held[0].files, held[0].named), (30, 30));
        // Then the whole folder: still held, and nothing deleted, not
        // even the 25 once their week is up.
        remove(&live, &ids[55..]);
        let done = copy(T0 + 9 * DAY);
        let (why, count) = done.held.expect("held");
        assert_eq!(
            (why.as_str(), count),
            ("the site lists none of its files", 75)
        );
        assert_eq!((done.deleted, done.waiting), (0, 25));
        assert_eq!(copied(&to, "wmore"), 100);
        // Confirmed again, by name: all of them on their week from now.
        confirm_gone(&to, &[]).expect("confirmed");
        let done = copy(T0 + 10 * DAY);
        assert_eq!((done.held, done.deleted, done.waiting), (None, 25, 75));
        assert_eq!(copied(&to, "wmore"), 75);
        assert_eq!(copy(T0 + 17 * DAY).deleted, 75);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_lost_after_a_rotation_is_held_with_nothing_on_the_clock() {
        let dir = std::env::temp_dir().join(format!("wasp-backup-rotlost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let live_dir = dir.join("data/blobs/wrotlost");
        let (live, _) = live_files(&live_dir, 30);
        let copy = |at: u64| {
            copy_files(live.as_ref(), &to, "wrotlost", Named::NoRecords, at).expect("copy")
        };
        assert_eq!(copy(T0).copied, 30);
        expect_renamed(&to, &["wrotlost".to_owned()]).expect("noted");
        // The folder is lost instead of renamed.
        std::fs::remove_dir_all(&live_dir).expect("lost");
        std::fs::create_dir_all(live_dir.join("tmp")).expect("empty again");
        for at in [T0 + 60, T0 + 8 * DAY] {
            let done = copy(at);
            let (why, count) = done.held.expect("held");
            assert_eq!(
                (why.as_str(), count),
                ("the site lists none of its files", 30)
            );
            assert_eq!((done.waiting, done.deleted), (0, 0), "nothing on the clock");
            assert_eq!(copied(&to, "wrotlost"), 30);
            assert!(
                to.join(GONE_DIR)
                    .join(format!("wrotlost{RENAMED}"))
                    .exists()
            );
        }
        // A few gone while most are still listed is no rename either: the
        // note waits, and the usual rules apply.
        let (live, ids) = live_files(&dir.join("data/blobs/wrotfew"), 30);
        let copy = |at: u64| {
            copy_files(live.as_ref(), &to, "wrotfew", Named::NoRecords, at).expect("copy")
        };
        assert_eq!(copy(T0).copied, 30);
        expect_renamed(&to, &["wrotfew".to_owned()]).expect("noted");
        remove(&live, &ids[..25]);
        assert_eq!(copy(T0 + 60).held.expect("held").1, 25);
        assert!(to.join(GONE_DIR).join(format!("wrotfew{RENAMED}")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_originals_store_without_its_records_deletes_nothing_and_is_not_held() {
        use crate::blob::ReadObjects as _;
        let _one = VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!("wasp-backup-norec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let store = "wnorec.originals";
        let (live, ids) = live_files(&dir.join("data/blobs").join(store), 3);
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        crate::nex::NexAuth::new(db.clone())
            .add_account(
                "one@example.com",
                "One",
                "member",
                Some("a long password here"),
            )
            .expect("account");
        let blobs: Blobs = vec![(store.to_owned(), live.clone())];
        // No originals registered for the realm.
        let stores = crate::originals::OriginalStores::default();
        let pass = back_up_once_at(&db, &to, None, &blobs, &stores, T0, &Cut::default());
        assert!(pass.made.is_ok(), "{:?}", pass.made);
        assert_eq!(copied(&to, store), 3);
        remove(&live, &ids[..2]);
        for at in [T0 + 60, T0 + 30 * DAY] {
            let pass = back_up_once_at(&db, &to, None, &blobs, &stores, at, &Cut::default());
            assert!(pass.made.is_ok(), "not a failure: {:?}", pass.made);
            assert!(pass.held.is_empty());
            assert_eq!(copied(&to, store), 3, "nothing deleted");
            assert!(
                !to.join(GONE_DIR).join(store).exists(),
                "the book untouched"
            );
            assert!(!to.join(GONE_DIR).join(format!("{store}{HELD}")).exists());
        }
        // A book from before is left as it is.
        let left = live.list().expect("list");
        assert_eq!(left.len(), 1);
        std::fs::create_dir_all(to.join(GONE_DIR)).expect("dir");
        std::fs::write(
            to.join(GONE_DIR).join(store),
            format!("{} {}\n", left[0], T0),
        )
        .expect("book");
        let done =
            copy_files(live.as_ref(), &to, store, Named::Unknown, T0 + 40 * DAY).expect("copy");
        assert_eq!(done, CopiedFiles::default());
        assert_eq!(
            std::fs::read_to_string(to.join(GONE_DIR).join(store)).expect("book"),
            format!("{} {}\n", left[0], T0)
        );
        db.close(Duration::from_secs(5)).expect("closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn when_a_file_went_is_kept_across_a_restart() {
        use crate::blob::{Objects as _, ReadObjects as _};
        let dir = std::env::temp_dir().join(format!("wasp-backup-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let to = dir.join("backup");
        let live_dir = dir.join("data/blobs/wrestart");
        {
            let (live, ids) = live_files(&live_dir, 4);
            copy_files(live.as_ref(), &to, "wrestart", Named::NoRecords, T0).expect("copy");
            remove(&live, &ids[..2]);
            copy_files(live.as_ref(), &to, "wrestart", Named::NoRecords, T0 + 60).expect("copy");
        }
        // The site stops and starts: everything is read from disk again.
        let book = read_gone(&to.join(GONE_DIR).join("wrestart")).expect("book");
        assert_eq!(book.len(), 2);
        assert!(book.values().all(|at| *at == T0 + 60));
        let leftovers = std::fs::read_dir(to.join(GONE_DIR))
            .expect("dir")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
        let live = crate::blob::LocalFiles::open(&live_dir).expect("live again");
        let done =
            copy_files(&live, &to, "wrestart", Named::NoRecords, T0 + 3 * DAY).expect("copy");
        assert_eq!((done.deleted, done.waiting), (0, 2));
        let book = read_gone(&to.join(GONE_DIR).join("wrestart")).expect("book");
        assert!(book.values().all(|at| *at == T0 + 60), "first seen kept");
        let done =
            copy_files(&live, &to, "wrestart", Named::NoRecords, T0 + 60 + 7 * DAY).expect("copy");
        assert_eq!(done.deleted, 2);
        // A book that can't be read deletes nothing.
        std::fs::create_dir_all(to.join(GONE_DIR)).expect("dir");
        std::fs::write(to.join(GONE_DIR).join("wrestart"), "not a book\n").expect("damage");
        let left = live.list().expect("list");
        assert_eq!(left.len(), 2);
        live.delete(&left[0]).expect("delete");
        let done =
            copy_files(&live, &to, "wrestart", Named::NoRecords, T0 + 30 * DAY).expect("held");
        assert!(done.held.is_some());
        assert_eq!(copied(&to, "wrestart"), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
