//! nex-db as the process's durable store: one database, opened at boot and
//! shared by the content store and the accounts, held by the core as a
//! provider.
//!
//! ```text
//!  NexDb      the database (a Provider: healthy while nex-db says Ready)
//!  NexStore   content: posts at /posts/<slug>, pages at /<slug>, found by route
//!  NexAuth    the core's authenticator over nex-db sessions (cookie __Host-nex)
//! ```
//!
//! Nothing outside this module names a nex-db type: the rest of the process
//! sees the backend-neutral seams ([`ContentStore`], [`Authenticator`],
//! [`Provider`]) and the adapter's own types.
//!
//! nex-db refuses a second open of the same folder, keeps every commit that
//! returned, and stops writes after a failed write (its health is then
//! read-only: the provider reports unhealthy and the site's `/ready` answers
//! 503).

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use nex_db::{Entity, Health, Listing, PasswordCheck, Patch, SessionSpec, Validation};
use wasp_core::{
    AuthOut, Authentication, Authenticator, Identity, PermSet, Profile, Provider, ProviderError,
    RequestView, SessionId, Standing, UserId,
};

use crate::content::{
    ContentStore, FIELD_PREFIX, Meta, Publish, StoreChange, StoreError, StoreErrorKind, Stored,
};
use crate::policy::{MfaMode, Policy, PolicyCell, Rules};

mod accounts;
mod gate;

/// The time now, in Unix milliseconds: read before a password is checked,
/// for [`NexAuth::open_session_since`] and the like.
#[must_use]
pub fn now_ms() -> u64 {
    accounts::now_ms()
}

/// Saves `patch` as entity `rid`'s draft and publishes it, inside the
/// commit `tx`.
fn update_in(
    tx: &mut nex_db::Transaction<'_>,
    rid: nex_db::EntityId,
    patch: Patch,
) -> nex_db::Result<()> {
    let mut content = tx.content();
    content.save_draft(rid, patch)?;
    content.publish(rid).map(|_| ())
}

/// [`update_in`] as a commit of its own: a stop never leaves a draft that
/// the entity's next change would publish.
fn update_now(db: &nex_db::Database, rid: nex_db::EntityId, patch: &Patch) -> nex_db::Result<()> {
    db.commit(|tx| update_in(tx, rid, patch.clone()))
}

#[cfg(test)]
thread_local! {
    /// Run once by [`NexAuth::check_password_seen`] after its first password
    /// check, before it reads the secrets mark (tests).
    static PASSWORD_CHECKED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// A point inside a commit where a test can make the commit fail, as a stop
/// there would: nothing in the commit lands. Nothing happens outside tests.
fn stop_point(at: &'static str) -> nex_db::Result<()> {
    #[cfg(test)]
    if STOP_AT.with(std::cell::Cell::get) == Some(at) {
        return Err(nex_db::Error::Invalid {
            field: "test",
            reason: "stopped here",
        });
    }
    let _ = at;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The stop point this thread's commits fail at, if any.
    static STOP_AT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Makes this thread's commits fail at `at`, or at none.
#[cfg(test)]
fn stop_at(at: Option<&'static str>) {
    STOP_AT.with(|s| s.set(at));
}
pub mod chat;
mod contact;
#[cfg(feature = "devices")]
pub mod devices;
mod keys;
mod originals;
mod pictures;
mod submissions;
mod unclean;

/// Why this process last refused to open its database in a way that needs a
/// person (`database-log-damaged`, `database-sync-failed`,
/// `database-store-damaged`), for the record a refused start leaves for its
/// front end ([`refusal`]).
static REFUSAL: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

fn refused(class: &'static str) {
    if let Ok(mut r) = REFUSAL.lock() {
        *r = Some(class);
    }
}

/// Clears the last refusal, for a test.
#[cfg(test)]
fn refused_none() {
    if let Ok(mut r) = REFUSAL.lock() {
        *r = None;
    }
}

/// The kind of the last refusal to open the database that needs a person,
/// as a short name a front end or a check can act on: `database-log-damaged`
/// (a damaged record in the commit log, with good records after it),
/// `database-sync-failed` (a write to disk failed earlier) or
/// `database-store-damaged`. `None` when there was none.
#[must_use]
pub fn refusal() -> Option<&'static str> {
    REFUSAL.lock().ok().and_then(|r| *r)
}

/// The refusal of a database with a damaged store, copy first.
fn damaged(dir: &std::path::Path, says: &str) -> StoreError {
    refused("database-store-damaged");
    StoreError::unavailable(format!(
        "the database {} has a damaged store, so it is not opened, and nothing in it was removed: copy the whole folder first, and recover on the copy only, keeping the original (see BACKUP.md). The store says: {says}",
        dir.display()
    ))
}

/// What cutting a database's commit log at its first damaged record would
/// drop ([`preview_log_cut`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogCutPreview {
    /// Where the first damaged record is, in bytes; `None` when the log has
    /// none (only an unfinished last record would go).
    pub damaged_at: Option<u64>,
    /// Records the cut log keeps.
    pub kept_records: u64,
    /// The last commit the cut log keeps, as a position number; `None` when
    /// it keeps none.
    pub last_kept: Option<u64>,
    /// Bytes the cut removes, from the damage to the end.
    pub cut_bytes: u64,
}

/// Copies the commit log of the database in `dir` to `scratch` (a folder
/// that must not exist yet) and cuts the copy at its first damaged record,
/// to show what a cut would drop. The database's own files are only read.
///
/// # Errors
///
/// When `scratch` exists, `dir` has no commit log, or a file can't be read
/// or copied.
pub fn preview_log_cut(dir: &Path, scratch: &Path) -> Result<LogCutPreview, String> {
    let cut = nex_db::preview_log_cut(dir, scratch).map_err(|e| e.to_string())?;
    Ok(LogCutPreview {
        damaged_at: cut.damaged_at(),
        kept_records: cut.kept_records(),
        last_kept: cut.last_kept().map(nex_db::Position::get),
        cut_bytes: cut.cut_bytes(),
    })
}

/// What nex-db leaves in `<database>/core` when a sync to disk failed: every
/// open refuses until a person copies the folder and removes it.
const SYNC_FAILED: &str = "SYNC_FAILED";
#[cfg(feature = "mfa")]
pub use accounts::TotpOn;
pub use accounts::{
    AccountRow, Added, CLEANUP_FEW, CLEANUP_MAX, ChangeRefused, Cleanup, CodeCheck, EmailChange,
    LEVELS, PasswordChecked, REMOVAL_BATCH, Removed, SessionRow, SignInFrom, level_of,
};
pub use contact::{CONTACT_MAX, ContactMessage};
pub use gate::Class;
pub use keys::{
    DEFAULT_EXPIRY, EXPIRIES, KeyRow, MAX_KEYS, MAX_LABEL, NewKey, SCOPES, SESSION, Scope, Scopes,
};
pub use pictures::{PICTURE_MAX, PictureRefused, PictureType, ShownByAccounts};
pub use submissions::{STATUSES, Submission, UNCONFIRMED};
pub use unclean::copies_of as crash_copies_of;

/// The site in nex-db's routes.
const SITE: &str = nex_db::DEFAULT_SITE;

/// The content site wasp keeps its account directory on: one entity per
/// account it made or saw sign in, at `/<account id>`, holding the
/// identifier. nex-db finds an account by its identifier only with its
/// password; the directory lets a boot know the boot account exists, and an
/// administrator list accounts.
const DIRECTORY: &str = "wasp-accounts";

/// nex-db's default realm.
pub const DEFAULT_REALM: &str = "users";

/// The directory's entity type.
const DIRECTORY_KIND: &str = "account";

/// The session cookie (`__Host-`: secure, whole site, no domain).
pub const SESSION_COOKIE: &str = "__Host-nex";

/// A guest's pre-session cookie: what the sign-in form's CSRF token is bound
/// to before there is a session.
pub const PRE_COOKIE: &str = "__Host-nexpre";

/// Set on a request whose session is bound to a device and needs a fresh
/// proof of the device's key: the page's script proves it and loads the
/// page again. Not a secret, and readable by the page's script.
pub const PROVE_COOKIE: &str = "__Host-nexprove";

/// What a request carries when its session is bound to a device whose proof
/// is not fresh: nothing in it is a secret.
fn prove_cookie() -> String {
    format!("{PROVE_COOKIE}=1; Path=/; Secure; SameSite=Lax; Max-Age=600")
}

/// The device a new session is bound to, when it is bound to one (only
/// with the `devices` feature).
#[cfg(feature = "devices")]
pub type BoundTo = Option<nex_db::DeviceId>;
/// The device a new session is bound to: never, without the `devices`
/// feature.
#[cfg(not(feature = "devices"))]
pub type BoundTo = Option<std::convert::Infallible>;

/// The role every account that may use the site holds.
pub const MEMBER_ROLE: &str = "member";

/// What [`NexAuth::register`] did. Whoever signs up is told the same thing
/// for [`Made`](Registered::Made) and [`Taken`](Registered::Taken).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Registered {
    /// A new member account.
    Made(UserId),
    /// The email has an account already: nothing changed.
    Taken,
    /// The password breaks the members' rules: why.
    Weak(String),
}

/// The longest name an account shows others, in characters.
pub const NAME_MAX: usize = 32;

/// The role that may edit the content.
pub const EDITOR_ROLE: &str = "editor";

/// The role that manages the accounts.
pub const ADMIN_ROLE: &str = "admin";

/// What the authenticator keeps for the web service: the value CSRF tokens
/// are bound to (the session's id, or a guest's pre-session cookie; empty
/// when there is neither).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NexToken {
    binding: [u8; 48],
    len: u8,
    via: Via,
}

/// How a request's caller came in, for the API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Via {
    /// A browser: no credential, or a session cookie.
    #[default]
    Browser,
    /// An API key that counts, with its scopes.
    Key(Scopes),
    /// A bearer key that does not count: malformed, unknown, revoked,
    /// expired, or its account gone. The request is a guest's.
    BadKey,
    /// A key whose account may not sign in now (disabled, locked out). The
    /// request is a guest's.
    KeyRefused,
}

impl NexToken {
    fn new(bytes: &[u8]) -> NexToken {
        let mut binding = [0u8; 48];
        let len = bytes.len().min(48);
        binding[..len].copy_from_slice(&bytes[..len]);
        NexToken {
            binding,
            len: u8::try_from(len).unwrap_or(48),
            via: Via::Browser,
        }
    }

    /// A program's token: no CSRF binding (a key never posts a form).
    fn by_key(via: Via) -> NexToken {
        NexToken {
            via,
            ..NexToken::new(&[])
        }
    }

    /// How the caller came in.
    #[must_use]
    pub fn via(&self) -> Via {
        self.via
    }

    /// No binding.
    #[must_use]
    pub fn empty() -> NexToken {
        NexToken::new(&[])
    }

    /// The CSRF binding, or empty.
    #[must_use]
    pub fn binding(&self) -> &[u8] {
        &self.binding[..usize::from(self.len)]
    }
}

/// The most entries read from one listing at boot.
const MAX_ENTRIES: usize = 100_000;

/// How long a boot waits for another process to let go of the database
/// (`nex.lock_wait`): a restart can overlap the old process's drain. Longer
/// than the start shim gives a stop (20 s) before it ends wasp outright.
pub const LOCK_WAIT: Duration = Duration::from_secs(30);

/// ` (pid N)` when the database's lock file names the process holding it,
/// else nothing.
fn holder(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("LOCK"))
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .map(|pid| format!(" (pid {pid})"))
        .unwrap_or_default()
}

/// The process holding the database in `dir`, when one does: its lock file
/// is locked now, and names the pid it was written by. A pid left in the
/// file by a process that has ended is not a holder.
#[must_use]
pub fn holder_pid(dir: &Path) -> Option<u32> {
    let file = std::fs::File::open(dir.join("LOCK")).ok()?;
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            None
        }
        Err(std::fs::TryLockError::WouldBlock) => std::fs::read_to_string(dir.join("LOCK"))
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok()),
        Err(std::fs::TryLockError::Error(_)) => None,
    }
}

/// The marker `wasp db upgrade` keeps in the database folder while it
/// works: locked by it, and naming its pid.
const UPGRADING: &str = "UPGRADING";

/// The pid of the `wasp db upgrade` working on the database in `dir` now,
/// when another process is. A marker left by one that ended is not locked,
/// and is ignored.
fn upgrading(dir: &Path) -> Option<u32> {
    let path = dir.join(UPGRADING);
    if held_here().contains(&path) {
        return None;
    }
    let file = std::fs::File::open(&path).ok()?;
    // Windows keeps a locked file from being read: then no pid to name.
    let pid = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok());
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            None
        }
        Err(std::fs::TryLockError::WouldBlock) => Some(pid.unwrap_or(0)),
        Err(std::fs::TryLockError::Error(_)) => None,
    }
}

/// The markers this process holds: its own opens go ahead.
fn held_here() -> std::sync::MutexGuard<'static, Vec<std::path::PathBuf>> {
    static HELD: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());
    HELD.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Held by `wasp db upgrade` while it works: a wasp that starts meanwhile
/// waits for it (see [`NexDb::open_waiting`]) instead of opening the
/// database first. Removed when dropped.
#[derive(Debug)]
pub struct Upgrading {
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
}

impl Upgrading {
    /// Puts the marker in `dir`.
    ///
    /// # Errors
    ///
    /// When it can't be written, or another `wasp db upgrade` holds it.
    pub fn begin(dir: &Path) -> Result<Upgrading, String> {
        use std::io::Write as _;
        let path = dir.join(UPGRADING);
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "another `wasp db upgrade` is working on {}",
                    dir.display()
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("{}: {e}", path.display()));
            }
        }
        file.set_len(0)
            .and_then(|()| write!(file, "{}", std::process::id()))
            .and_then(|()| file.flush())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        held_here().push(path.clone());
        Ok(Upgrading {
            path,
            file: Some(file),
        })
    }
}

impl Drop for Upgrading {
    fn drop(&mut self) {
        // Closed first: Windows removes no file that is open.
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.path);
        held_here().retain(|p| *p != self.path);
    }
}

/// Asks the wasp holding the database in `dir` to stop (SIGTERM, the clean
/// stop) and waits at most `wait` for it to end. `None` when nothing holds
/// it; the pid and how long it took to end otherwise. A holder that is not
/// a wasp is left alone, and refused.
///
/// # Errors
///
/// When the holder is not a wasp, can't be signalled, or is still running
/// after `wait`.
#[cfg(unix)]
pub fn stop_holder(dir: &Path, wait: Duration) -> Result<Option<(u32, Duration)>, String> {
    let Some(pid) = holder_pid(dir) else {
        return Ok(None);
    };
    let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
    let name = std::fs::read_to_string(proc.join("comm")).unwrap_or_default();
    if name.trim() != "wasp" {
        return Err(format!(
            "{} is held by pid {pid}, which is `{}`, not a wasp: not stopping it",
            dir.display(),
            name.trim()
        ));
    }
    let started = std::time::Instant::now();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("kill: {e}"))?;
    if !sent.success() {
        return Err(format!("could not signal wasp (pid {pid})"));
    }
    while holder_pid(dir) == Some(pid) {
        if started.elapsed() >= wait {
            return Err(format!(
                "wasp (pid {pid}) still holds {} after {} s",
                dir.display(),
                wait.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(Some((pid, started.elapsed())))
}

/// Makes `dir` (and any missing parent) and keeps it to its owner: on Unix,
/// mode 0700, tightened when it is open to the group or others.
fn private_folder(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let mode = std::fs::metadata(dir)?.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & 0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn nex(e: nex_db::Error) -> StoreError {
    StoreError::new(kind_of(&e), format!("nex-db: {}", open_words(&e))).with_damage(is_damage(&e))
}

/// Whether nex-db's error `e` means the data is damaged, or in a format this
/// build doesn't know, as against trouble that may pass (a full disk, a
/// lock): a checksum or a check that failed, a damaged log or store, a newer
/// format, or a file it needs that isn't there. The one place a backup, a
/// restore and its check tell damage from other failures.
pub(crate) fn is_damage(e: &nex_db::Error) -> bool {
    match e {
        nex_db::Error::Corrupt { .. }
        | nex_db::Error::LogDamaged { .. }
        | nex_db::Error::StoreDamaged { .. }
        | nex_db::Error::NewerFormat { .. } => true,
        nex_db::Error::Storage { source, .. } => source
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound),
        _ => false,
    }
}

/// Lets nex-db vouch for the database in `dir` again after it was last
/// written by an earlier build (nex-db's `reauthenticate`), with the site
/// stopped. Only for a folder closed cleanly on this boot: after a crash a
/// database opens without it, so a refusal then means something changed
/// the files. What it did, in a line; nothing at all when the database
/// opens as it is.
///
/// # Errors
///
/// When the folder was not closed cleanly, the database is in use, or
/// nex-db refuses (a sealed database, or a check that fails).
pub fn reauthenticate(dir: &Path, key: Option<&[u8; 32]>) -> Result<String, StoreError> {
    // The earlier build opens it in either case, and its clean stop is what
    // this step needs; the new one can't, as it refuses the folder.
    const AGAIN: &str = "If `wasp upgrade` ran this step, it puts the earlier build back and \
                         starts it by itself: once that runs, upgrade again with \
                         --reauthenticate (stopping it is the clean close this needs). Run by \
                         hand, start the earlier build once (`wasp rollback` first if the new \
                         one is in place) and stop it cleanly, then run this again. The earlier \
                         build recovers the folder and loses nothing; restore a backup only if \
                         it refuses the folder too";
    match unclean::why_unclean(dir) {
        None => {}
        Some(unclean::RESTARTED) => {
            return Err(StoreError::unavailable(format!(
                "the database {} was closed cleanly, but the server has restarted since, so it \
                 is not reauthenticated: nothing shows its last writes were on the disk before \
                 the restart. {AGAIN}",
                dir.display()
            )));
        }
        Some(_) => {
            return Err(StoreError::unavailable(format!(
                "the database {} was not closed cleanly, so it is not reauthenticated (a kill, a \
                 crash or a power loss since its last close). {AGAIN}",
                dir.display()
            )));
        }
    }
    let keys = match key {
        Some(k) => {
            let mut copy = *k;
            nex_db::Keys::secret(&mut copy)
        }
        None => nex_db::Keys::in_directory(),
    };
    // The record the first backup pass after it needs (it may put the
    // backup from before aside, marked, once, on this record; never
    // without it): on the disk before nex-db accepts anything, so a stop
    // between the two never leaves an accepted database without it. Only
    // the new build reads it, and it opens only an accepted database. One
    // that holds from an earlier run is kept as it is; one this run wrote
    // goes again when nothing was accepted, so no second one arises.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let wrote = if crate::upgrade_mark::accepted(dir, key, now).is_some() {
        false
    } else {
        crate::upgrade_mark::write_accepted(dir, key, now).map_err(|e| {
            StoreError::unavailable(format!(
                "the database {} is not reauthenticated: the record the first backup after it needs could not be written ({e}); nothing changed, fix that and run this again",
                dir.display()
            ))
        })?;
        true
    };
    let answer = nex_db::reauthenticate(dir, keys);
    if wrote && answer.is_err() {
        crate::upgrade_mark::use_up(dir);
    }
    match answer {
        Ok(done) => {
            let auth = done.stores.iter().filter(|s| s.engine == "auth").count();
            let said = format!(
                "reauthenticated the database {}: {} stores accepted ({auth} account, {} content)",
                dir.display(),
                done.stores.len(),
                done.stores.len() - auth
            );
            crate::events::warn_always(said.clone());
            Ok(said)
        }
        Err(nex_db::Error::AlreadyAuthenticated) => Ok(format!(
            "the database {} opens as it is: nothing to reauthenticate",
            dir.display()
        )),
        Err(nex_db::Error::Locked) => Err(StoreError::unavailable(format!(
            "the database {} is in use: stop the site first",
            dir.display()
        ))),
        // A write that didn't reach the disk: no build opens the folder
        // until a person has looked.
        Err(nex_db::Error::SyncFailed) => Err(StoreError::unavailable(format!(
            "writing the database {} to disk failed while it was reauthenticated, so no build opens it until someone looks: copy the whole folder somewhere safe, check the disk (free space first), remove {}, then start the earlier build once and stop it cleanly, and upgrade again with --reauthenticate",
            dir.display(),
            dir.join("core").join(SYNC_FAILED).display()
        ))),
        // Not the running site's words: nothing runs on the folder now.
        Err(nex_db::Error::KeyUnavailable) => Err(StoreError::unavailable(match key {
            None => format!(
                "{}: no master secret was found (`auth.secret`, or gate.key beside the database), and the database {} needs one; nothing changed: put the secret back where wasp.conf says, then run this again. Don't restore a backup because of this",
                nex_db::Error::KeyUnavailable.code(),
                dir.display()
            ),
            Some(_) => format!(
                "{}: the master secret doesn't open the database {}: it is not the one the database was keyed with; nothing changed: put the right secret back where wasp.conf says (`auth.secret`, or gate.key beside the database; a copy of your export works, owner-only), then run this again. Don't restore a backup because of this",
                nex_db::Error::KeyUnavailable.code(),
                dir.display()
            ),
        })),
        Err(e) => Err(nex(e)),
    }
}

/// Whether `e`, from [`reauthenticate`], refused a folder not closed
/// cleanly on this boot (nothing was done).
#[must_use]
pub fn refused_unclean(e: &StoreError) -> bool {
    e.message().contains(UNCLEAN_REFUSED)
}

/// In both of [`reauthenticate`]'s refusals of a folder not closed cleanly.
const UNCLEAN_REFUSED: &str = "so it is not reauthenticated";

/// What to do when nex-db refuses to open a database it can't vouch for
/// (nex-db 0.9.57). Never "run it again": the step it asks for is a
/// person's, only for a folder they know is whole.
pub(crate) fn refusal_words(e: &nex_db::Error) -> String {
    const STEP: &str = "if the site was just upgraded, or brought back to this build after a rollback, \
                        and was stopped cleanly for it with no restart of the server since, run \
                        `wasp db upgrade --reauthenticate` once with the site stopped (`wasp upgrade \
                        --reauthenticate` does it as part of the upgrade). After a crash, a kill or \
                        a server restart since that stop, start the earlier build once and stop it \
                        cleanly, then upgrade again with --reauthenticate: the earlier build \
                        recovers the folder and loses nothing. Restore a backup only if the earlier \
                        build refuses the folder too, or if nobody upgraded the site: then \
                        something else changed its files";
    match e {
        nex_db::Error::Unauthenticated { what } | nex_db::Error::WrittenByOlderVersion { what } => {
            format!(
                "{}: nex-db can't vouch for {what}, as after an upgrade from an earlier build; {STEP}",
                e.code()
            )
        }
        nex_db::Error::BackupBeforeAuthentication => format!(
            "{}: the database was restored from a backup made before this build; run \
             `wasp db upgrade --reauthenticate` once with the site stopped, only if that backup is \
             one you trust",
            e.code()
        ),
        nex_db::Error::RekeyUnfinished { .. } => format!(
            "{}: a change of key that the earlier build began has not finished: put the earlier \
             build back, start it once and stop it so it finishes, then upgrade again",
            e.code()
        ),
        e => e.to_string(),
    }
}

/// Whether nex-db's error `e` says that one stored record failed its check
/// while the database runs: `Unreadable` since nex-db 0.9.56, `Corrupt`
/// before. Only the call that needed the record fails: the site, and every
/// other account, go on. One bad record must never keep the site down.
pub(crate) fn record_unreadable(e: &nex_db::Error) -> bool {
    matches!(
        e,
        nex_db::Error::Corrupt { .. } | nex_db::Error::Unreadable { .. }
    )
}

/// What the site says after nex-db's error `e`, while the database is
/// open. For `Corrupt` and `KeyUnavailable` nex-db's own text ends "the
/// database stays closed. Restore it from a backup", which holds when it
/// fails to open; read in a running site's log or alert mail, it would
/// send someone to restore an old backup over a database that works. So
/// for those, only what failed, and the site's own words.
pub(crate) fn open_words(e: &nex_db::Error) -> String {
    const KEEP: &str = "the site keeps running; don't restore a backup or copy the key file \
                        because of this; see nex-db's docs/RECOVERY.md";
    match e {
        nex_db::Error::Corrupt { what, at } | nex_db::Error::Unreadable { what, at } => {
            format!("{}: {what} failed a check at {at}; {KEEP}", e.code())
        }
        nex_db::Error::KeyUnavailable => {
            format!("{}: a database key can't be read; {KEEP}", e.code())
        }
        e => e.to_string(),
    }
}

/// Issues a session, again after a short wait when another sign-in of the
/// same account won the commit. Two sign-ins under a session cap conflict
/// by design (that is how the cap holds); a conflict never means the
/// password was wrong. Still conflicting after the last try, the answer is
/// "unavailable, try again shortly".
fn issue_retrying<T>(mut issue: impl FnMut() -> nex_db::Result<T>) -> Result<T, StoreError> {
    const WAITS_MS: [u64; 3] = [10, 40, 120];
    let mut tries = 0;
    loop {
        match issue() {
            Err(nex_db::Error::Conflict) if tries < WAITS_MS.len() => {
                // Up to half the wait again, so the sign-ins that met do not
                // meet again.
                let jitter = u64::from(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |d| d.subsec_nanos()),
                ) % (WAITS_MS[tries] / 2 + 1);
                std::thread::sleep(Duration::from_millis(WAITS_MS[tries] + jitter));
                tries += 1;
            }
            Err(nex_db::Error::Conflict) => {
                return Err(StoreError::new(
                    StoreErrorKind::Unavailable,
                    "nex-db: sign-ins of one account kept meeting; try again shortly",
                ));
            }
            other => return other.map_err(nex),
        }
    }
}

/// The backend-neutral kind of a nex-db error.
fn kind_of(e: &nex_db::Error) -> StoreErrorKind {
    use nex_db::Error as E;
    match e {
        E::Locked | E::Busy { .. } | E::KeyUnavailable | E::Storage { .. } => {
            StoreErrorKind::Unavailable
        }
        E::SnapshotTooOld => StoreErrorKind::Timeout,
        E::Conflict | E::AlreadyExists { .. } | E::Restricted { .. } => StoreErrorKind::Conflict,
        E::Invalid { .. } => StoreErrorKind::Invalid,
        _ => StoreErrorKind::Other,
    }
}

/// The shared database.
#[derive(Clone)]
pub struct NexDb {
    // Dropped before `temporary`: the last handle closes the database, then
    // removes its folder.
    db: Arc<Held>,
    temporary: Option<Arc<TemporaryFolder>>,
}

/// The open database and the record of its clean close. Fields drop in
/// order: the database closes first, and only then is the record written,
/// so a process killed while closing leaves none for the next open to find.
struct Held {
    db: nex_db::Database,
    _closed: unclean::CloseRecord,
    /// The key it opens with now, when wasp holds it: the one it was opened
    /// with, or the one a re-key moved it to. A restored copy of its backup
    /// is opened with it to read it ([`NexDb::open_own_copy`]).
    key: std::sync::Mutex<Option<crypt_io::Zeroizing<[u8; 32]>>>,
}

impl std::ops::Deref for Held {
    type Target = nex_db::Database;

    fn deref(&self) -> &nex_db::Database {
        &self.db
    }
}

/// What the database holds in memory now, by structure (nex-db's report,
/// summed over the realms and spaces this process hosts). Counts, except
/// where the name says bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DbMemory {
    /// Routes held decoded (bounded).
    pub routes_cached: u64,
    /// Entities whose entries are held decoded (bounded).
    pub entries_cached: u64,
    /// Entities indexed for search.
    pub search_documents: u64,
    /// Distinct words in the search indexes.
    pub search_words: u64,
    /// Keys whose older versions are kept for running snapshots.
    pub snapshot_keys: u64,
    /// Heap those versions hold.
    pub snapshot_bytes: u64,
    /// Sessions held in memory.
    pub sessions: u64,
    /// Heap the session table holds: live sessions and tombstones, their
    /// indexes, device bindings and rotation links (nex-db 0.9.38). It
    /// keeps the space of expired entries for reuse, as the heap does.
    pub session_bytes: u64,
    /// Stores open.
    pub stores: u64,
    /// Heap the stores hold now: the four below together.
    pub store_held_bytes: u64,
    /// The stores' write buffers (each empties at a flush).
    pub store_write_buffer_bytes: u64,
    /// The stores' block caches, the index blocks they keep included.
    pub store_cache_bytes: u64,
    /// The top levels of the stores' run indexes, and their filters (the
    /// rest of an index is read through the block cache).
    pub store_index_bytes: u64,
    /// A running compaction's buffers.
    pub store_compaction_bytes: u64,
    /// Runs (files) the stores read.
    pub store_runs: u64,
    /// Runs replaced but still held by a reader.
    pub store_retired_runs: u64,
    /// Recent commits kept for read replicas.
    pub ship_buffer_bytes: u64,
    /// Commits the change feed keeps.
    pub feed_commits: u64,
    /// Heap the change feed keeps.
    pub feed_bytes: u64,
    /// The memory budget for the caches and write buffers.
    pub budget_bytes: u64,
    /// What the parts in the budget hold now.
    pub budget_held_bytes: u64,
    /// The spaces' entry caches.
    pub entry_cache_bytes: u64,
    /// The spaces' route caches.
    pub route_cache_bytes: u64,
}

impl DbMemory {
    /// The report as `(name, value)` pairs, in the order of the fields.
    #[must_use]
    pub fn fields(&self) -> [(&'static str, u64); 23] {
        [
            ("routes_cached", self.routes_cached),
            ("entries_cached", self.entries_cached),
            ("search_documents", self.search_documents),
            ("search_words", self.search_words),
            ("snapshot_keys", self.snapshot_keys),
            ("snapshot_bytes", self.snapshot_bytes),
            ("sessions", self.sessions),
            ("session_bytes", self.session_bytes),
            ("stores", self.stores),
            ("store_held_bytes", self.store_held_bytes),
            ("store_write_buffer_bytes", self.store_write_buffer_bytes),
            ("store_cache_bytes", self.store_cache_bytes),
            ("store_index_bytes", self.store_index_bytes),
            ("store_compaction_bytes", self.store_compaction_bytes),
            ("store_runs", self.store_runs),
            ("store_retired_runs", self.store_retired_runs),
            ("ship_buffer_bytes", self.ship_buffer_bytes),
            ("feed_commits", self.feed_commits),
            ("feed_bytes", self.feed_bytes),
            ("budget_bytes", self.budget_bytes),
            ("budget_held_bytes", self.budget_held_bytes),
            ("entry_cache_bytes", self.entry_cache_bytes),
            ("route_cache_bytes", self.route_cache_bytes),
        ]
    }

    fn of(db: &nex_db::Database) -> DbMemory {
        let m = db.memory();
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        DbMemory {
            routes_cached: n(m.routes_cached()),
            entries_cached: n(m.entries_cached()),
            search_documents: n(m.search_documents()),
            search_words: n(m.search_words()),
            snapshot_keys: n(m.snapshot_keys()),
            snapshot_bytes: n(m.snapshot_bytes()),
            sessions: n(m.sessions()),
            session_bytes: n(m.session_bytes()),
            stores: n(m.stores()),
            store_held_bytes: n(m.store_held_bytes()),
            store_write_buffer_bytes: n(m.store_write_buffer_bytes()),
            store_cache_bytes: n(m.store_cache_bytes()),
            store_index_bytes: n(m.store_index_bytes()),
            store_compaction_bytes: n(m.store_compaction_bytes()),
            store_runs: n(m.store_runs()),
            store_retired_runs: n(m.store_retired_runs()),
            ship_buffer_bytes: n(m.ship_buffer_bytes()),
            feed_commits: n(m.feed_commits()),
            feed_bytes: n(m.feed_bytes()),
            budget_bytes: n(m.budget_bytes()),
            budget_held_bytes: n(m.budget_held_bytes()),
            entry_cache_bytes: n(m.entry_cache_bytes()),
            route_cache_bytes: n(m.route_cache_bytes()),
        }
    }
}

/// What an open refused for its key says.
const KEY_REFUSED: &str = "the root key is missing or is not this database's";

/// What an open refused for the master secret's key says.
pub(crate) const SECRET_REFUSED: &str = "the master secret does not open the database";

/// A folder removed when the last handle to its database is dropped.
struct TemporaryFolder(std::path::PathBuf);

impl Drop for TemporaryFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl NexDb {
    /// Opens (or creates) the database in `dir`. Refused while another
    /// process holds it (after waiting [`LOCK_WAIT`] for it to let go: a
    /// restart can overlap the old process's drain), or when it is not ready
    /// to serve.
    pub fn open(dir: &Path) -> Result<NexDb, StoreError> {
        NexDb::open_waiting(dir, LOCK_WAIT)
    }

    /// [`open`](Self::open), waiting at most `wait` for another process to
    /// let go of the database.
    pub fn open_waiting(dir: &Path, wait: Duration) -> Result<NexDb, StoreError> {
        NexDb::open_keyed(dir, wait, None)
    }

    /// Opens a site's database in `dir` from outside the site (tools, the
    /// soak), with its key from the master secret `gate.key` beside it, as
    /// the site keeps it by default. With no `gate.key` there (a database
    /// not yet moved, or a tool's own), with the database's own key file.
    /// A site whose `auth.secret` is elsewhere opens through [`crate::wire`].
    pub fn open_beside_secret(dir: &Path) -> Result<NexDb, StoreError> {
        let secret = dir
            .parent()
            .map(|p| p.join("gate.key"))
            .filter(|s| s.is_file());
        let Some(secret) = secret else {
            return NexDb::open(dir);
        };
        let master = crate::secret::read_or_create(&secret).map_err(StoreError::unavailable)?;
        let key = crate::secret::derive(&master, crate::secret::DATABASE_KEY)
            .map_err(StoreError::unavailable)?;
        NexDb::open_keyed(dir, LOCK_WAIT, Some(&key))
    }

    /// [`open_waiting`](Self::open_waiting) with the database's root key
    /// held by wasp (derived from the master secret) rather than in a file
    /// in the database folder. A database still on its own key file
    /// (`auth/keys`, every database before this) is opened with it once and
    /// re-keyed to `key`: nex-db overwrites and deletes the file, and
    /// backups from then on hold no key. A re-key a crash cut short finishes
    /// at the next open, which then opens with `key`.
    pub fn open_keyed(
        dir: &Path,
        wait: Duration,
        key: Option<&[u8; 32]>,
    ) -> Result<NexDb, StoreError> {
        NexDb::open_keyed_as(dir, wait, key, false)
    }

    /// [`open_keyed`](Self::open_keyed) for a database restored from a
    /// backup into a folder of its own, to check it: never waits, and a
    /// refusal is only an error ([`is_damage`](StoreError::is_damage) when
    /// nex-db found it damaged), never the kind the site's start reports.
    pub(crate) fn open_restored(dir: &Path, key: Option<&[u8; 32]>) -> Result<NexDb, StoreError> {
        NexDb::open_keyed_as(dir, Duration::ZERO, key, true)
    }

    /// [`open_restored`](Self::open_restored) with the key this database
    /// was opened with, which stays in memory: for a copy of its own backup.
    pub(crate) fn open_own_copy(&self, dir: &Path) -> Result<NexDb, StoreError> {
        let key = self
            .db
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        NexDb::open_restored(dir, key.as_deref())
    }

    /// The key the marks of backups put aside at an upgrade are made with
    /// ([`crate::upgrade_mark`]), from the key this database opens with:
    /// `None` for a database on its own key file, which wasp holds no key
    /// for.
    ///
    /// # Errors
    ///
    /// When the derivation fails.
    pub fn mark_key(&self) -> Result<Option<crypt_io::Zeroizing<[u8; 32]>>, String> {
        self.key_copy()
            .as_deref()
            .map(crate::upgrade_mark::key_of)
            .transpose()
    }

    /// A copy of the key this database opens with, when wasp holds it.
    pub(crate) fn key_copy(&self) -> Option<crypt_io::Zeroizing<[u8; 32]>> {
        self.db
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_deref()
            .map(|k| crypt_io::Zeroizing::new(*k))
    }

    /// Whether `e` is nex-db's answer for a backup folder it no longer adds
    /// to after an upgrade (NEX-1023: made before it vouched for backups;
    /// NEX-1025: an earlier build added to it after a rollback): put it
    /// aside and begin a new base.
    pub(crate) fn backup_from_before(e: &StoreError) -> bool {
        let m = e.message();
        m.contains("NEX-1023") || m.contains("NEX-1025")
    }

    /// Notes that the database now opens with `key`.
    fn keyed(&self, key: &[u8; 32]) {
        *self
            .db
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(crypt_io::Zeroizing::new(*key));
    }

    fn open_keyed_as(
        dir: &Path,
        wait: Duration,
        key: Option<&[u8; 32]>,
        copy: bool,
    ) -> Result<NexDb, StoreError> {
        if let Some(why) = crate::backup::unfinished_restore(dir) {
            return Err(StoreError::unavailable(why));
        }
        match NexDb::open_with(dir, wait, key, copy, false) {
            Err(e)
                if key.is_some()
                    && e.message().contains(KEY_REFUSED)
                    && dir.join("auth").join("keys").is_file() =>
            {
                // The open just refused already checked for an unclean
                // close (and copied the folder if it found one), and took
                // the record of the clean one with it: checking again would
                // copy a folder closed cleanly.
                let db = NexDb::open_with(dir, wait, None, copy, true)?;
                // A copy made before the database moved to the master
                // secret opens with its key file, and is read as it is.
                if copy {
                    return Ok(db);
                }
                let Some(key) = key else {
                    return Ok(db);
                };
                db.rekey(key)?;
                crate::events::warn(format!(
                    "{}: the database's key now comes from the master secret; its key file is gone",
                    dir.display()
                ));
                Ok(db)
            }
            Err(e) if key.is_some() && e.message().contains(KEY_REFUSED) => {
                Err(StoreError::unavailable(format!(
                    "{SECRET_REFUSED} {}: put back the master secret it was made with (from `wasp secret export`)",
                    dir.display()
                )))
            }
            other => other,
        }
    }

    /// `copy`: a restored copy, opened to check it (see
    /// [`open_restored`](Self::open_restored)). `checked`: this open's
    /// check for an unclean close has run already.
    fn open_with(
        dir: &Path,
        wait: Duration,
        key: Option<&[u8; 32]>,
        copy: bool,
        checked: bool,
    ) -> Result<NexDb, StoreError> {
        private_folder(dir)
            .map_err(|e| StoreError::unavailable(format!("nex-db {}: {e}", dir.display())))?;
        let until = std::time::Instant::now() + wait;
        let mut warned = false;
        let db = loop {
            // `wasp db upgrade` has it, between stopping the old wasp and
            // letting go: wait for it as for a lock.
            if let Some(by) = upgrading(dir) {
                if std::time::Instant::now() < until {
                    if !warned {
                        warned = true;
                        crate::events::warn(format!(
                            "{} is being upgraded by `wasp db upgrade` (pid {by}); waiting up to {} s for it to finish",
                            dir.display(),
                            wait.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                return Err(StoreError::unavailable(format!(
                    "the database {} is still being upgraded by `wasp db upgrade` (pid {by}) after {} s",
                    dir.display(),
                    wait.as_secs()
                )));
            }
            // Whether the folder was closed cleanly before this open: a
            // refusal that changes nothing (below) leaves it so.
            let clean_before = !copy && !checked && unclean::closed_cleanly(dir);
            // Not closed cleanly on this boot: the folder is copied before
            // this open's recovery changes it.
            // A restored copy is made new from a backup: there is no
            // recovery to keep a copy from.
            match if copy || checked {
                Ok(None)
            } else {
                unclean::before_open(dir)
            } {
                Ok(None) => {}
                Ok(Some((copy, why))) => crate::events::warn_always(format!(
                    "{}: {why}; the folder was copied to {} before this open",
                    dir.display(),
                    copy.display()
                )),
                Err(why) => {
                    return Err(StoreError::unavailable(format!(
                        "the database {} was not closed cleanly, and it is not opened before its folder is copied, which failed: {why}. Free space or fix the folders' permissions and start again",
                        dir.display()
                    )));
                }
            }
            let keys = match key {
                Some(k) => {
                    let mut copy = *k;
                    nex_db::Keys::secret(&mut copy)
                }
                None => nex_db::Keys::in_directory(),
            };
            // A copy's events are not the site's: none of them may count in
            // its status, its alerts or its audit trail. What failed comes
            // back in the error.
            let builder = nex_db::Database::builder(dir);
            let builder = if copy {
                builder
            } else {
                builder.observer(crate::events::StoreEvents)
            };
            match builder.keys(keys).open() {
                Ok(db) => break db,
                Err(nex_db::Error::Locked) if std::time::Instant::now() < until => {
                    if !warned {
                        warned = true;
                        crate::events::warn(format!(
                            "{} is locked by another process{}; waiting up to {} s for it to finish",
                            dir.display(),
                            holder(dir),
                            wait.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(nex_db::Error::Locked) => {
                    let waited = if wait.is_zero() {
                        String::new()
                    } else {
                        format!(", still after {} s", wait.as_secs())
                    };
                    return Err(StoreError::unavailable(format!(
                        "the database {} is in use by another process{}{waited} (its lock file is {}): another wasp is probably still running on this data folder; stop it, or give this one its own `nex.path`",
                        dir.display(),
                        holder(dir),
                        dir.join("LOCK").display()
                    )));
                }
                // Refused before any store opens, nothing changed: a folder
                // closed cleanly stays so, and a start again with the right
                // key makes no crash copy.
                Err(nex_db::Error::KeyUnavailable) => {
                    if clean_before {
                        drop(unclean::CloseRecord::new(dir));
                    }
                    return Err(StoreError::unavailable(format!(
                        "nex-db {}: {KEY_REFUSED}",
                        dir.display()
                    )));
                }
                // Never retried: a person copies the folder first.
                Err(nex_db::Error::SyncFailed) => {
                    if !copy {
                        refused("database-sync-failed");
                    }
                    return Err(StoreError::unavailable(format!(
                        "the database {} stopped because writing it to disk failed, and it is not opened again until someone looks: copy the whole folder somewhere safe first, check the disk, then remove {} and start again",
                        dir.display(),
                        dir.join("core").join(SYNC_FAILED).display()
                    )));
                }
                Err(e @ nex_db::Error::LogDamaged { .. }) if copy => {
                    return Err(StoreError::other(format!("nex-db {}: {e}", dir.display()))
                        .with_damage(true));
                }
                Err(nex_db::Error::LogDamaged { at }) => {
                    refused("database-log-damaged");
                    return Err(StoreError::unavailable(format!(
                        "the database {} has a damaged record in its log at byte {at}, with good records after it, so it is not opened and nothing in it was changed: copy the whole folder, then see `wasp db log-cut` and the steps in BACKUP.md",
                        dir.display()
                    ))
                    .with_damage(true));
                }
                // A damaged store: never retried, a person copies the folder
                // first. Every store that fails its check at open comes as
                // NEX-1018, with nothing in it removed.
                Err(e @ nex_db::Error::StoreDamaged { .. }) if copy => {
                    return Err(StoreError::other(format!("nex-db {}: {e}", dir.display()))
                        .with_damage(true));
                }
                Err(nex_db::Error::StoreDamaged { store, reason }) => {
                    return Err(
                        damaged(dir, &format!("{}: {reason}", store.display())).with_damage(true)
                    );
                }
                // nex-db refuses these and changes nothing (NEX-1022 only
                // once the stores are open, which writes nothing to a
                // folder closed cleanly): a folder closed cleanly before
                // this open still is, so the next open makes no copy of it
                // and the step it asks for can tell it was not a crash.
                Err(
                    e @ (nex_db::Error::Unauthenticated { .. }
                    | nex_db::Error::WrittenByOlderVersion { .. }
                    | nex_db::Error::BackupBeforeAuthentication
                    | nex_db::Error::RekeyUnfinished { .. }),
                ) => {
                    if clean_before {
                        drop(unclean::CloseRecord::new(dir));
                    }
                    if !copy {
                        refused("database-not-authenticated");
                    }
                    return Err(StoreError::unavailable(format!(
                        "nex-db {}: {}",
                        dir.display(),
                        refusal_words(&e)
                    )));
                }
                Err(other) => {
                    // A copy's refusal is read in a running site's log too:
                    // nex-db's "restore it from a backup" is not for it.
                    let says = match &other {
                        nex_db::Error::Corrupt { what, at } if copy => {
                            format!("{}: {what} failed a check at {at}", other.code())
                        }
                        _ => other.to_string(),
                    };
                    return Err(StoreError::new(
                        kind_of(&other),
                        format!("nex-db {}: {says}", dir.display()),
                    )
                    .with_damage(is_damage(&other)));
                }
            }
        };
        match db.health() {
            Health::Ready => Ok(NexDb {
                db: Arc::new(Held {
                    db,
                    _closed: unclean::CloseRecord::new(dir),
                    key: std::sync::Mutex::new(key.map(|k| crypt_io::Zeroizing::new(*k))),
                }),
                temporary: None,
            }),
            other => Err(StoreError::unavailable(format!(
                "nex-db {} is not ready: {other:?}",
                dir.display()
            ))),
        }
    }

    /// A database in a new temporary folder, removed when the last handle
    /// is dropped: for tests and tools that wire the process without a data
    /// folder.
    pub fn open_temporary() -> Result<NexDb, StoreError> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir =
            std::env::temp_dir().join(format!("wasp-nex-{}-{n}-{nanos:08x}", std::process::id()));
        let guard = TemporaryFolder(dir.clone());
        let mut db = NexDb::open(&dir)?;
        db.temporary = Some(Arc::new(guard));
        Ok(db)
    }

    /// Moves the database to the root key `key`: from now on only `key`
    /// opens it. nex-db finishes the work at the checkpoint the call ends
    /// with, or (after a crash) at the next open.
    pub fn rekey(&self, key: &[u8; 32]) -> Result<(), StoreError> {
        let mut copy = *key;
        self.db
            .rekey(nex_db::Keys::secret(&mut copy))
            .map_err(nex)?;
        self.keyed(key);
        Ok(())
    }

    /// Whether `e`, from opening a restored copy, is the copy refusing the
    /// key it was opened with: that says nothing about the backup's data.
    pub(crate) fn key_refused(e: &StoreError) -> bool {
        e.message().contains(SECRET_REFUSED) || e.message().contains(KEY_REFUSED)
    }

    /// Seals, to the end now, the content stored in plaintext before
    /// content was encrypted at rest, then rewrites every store file and
    /// overwrites the ones it replaces, so no file keeps the plaintext (the
    /// log's too): the number of values sealed. Checkpoints seal a few
    /// thousand values at a time but leave the old files to compaction;
    /// this finishes both. Run again after a stop halfway, it does what is
    /// left.
    pub fn seal_content(&self) -> Result<u64, StoreError> {
        if self.content_sealing() {
            self.db.encrypt_content().map_err(nex)?;
        }
        let sealed = self.db.key_status().map_or(0, |s| s.content_resealed());
        self.db.compact().map_err(nex)?;
        Ok(sealed)
    }

    /// Rewrites every store file and the log, so none keeps a value
    /// deleted or overwritten before, nor a key in the form it had before.
    ///
    /// # Errors
    ///
    /// When nex-db fails.
    pub fn compact(&self) -> Result<(), StoreError> {
        self.db.compact().map_err(nex)
    }

    /// Why nex-db asks for `compact`: content sealed from plaintext, and
    /// store keys moved to keyed digests, whose older files still hold what
    /// was there before. Right from the open on, and after a crash.
    #[must_use]
    pub fn compact_due(&self) -> nex_db::CompactDue {
        self.db.compact_due()
    }

    /// The database's folder.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        self.db.path()
    }

    /// Whether content stored in plaintext (from before content was
    /// encrypted at rest) is still being sealed.
    #[must_use]
    pub fn content_sealing(&self) -> bool {
        self.db.key_status().is_some_and(|s| s.content_sealing())
    }

    /// How many other handles to the database are held: the close waits
    /// for none.
    #[must_use]
    pub fn handles(&self) -> usize {
        Arc::strong_count(&self.db) - 1
    }

    /// Closes the database once this is its last handle, waiting at most
    /// `wait` for the others to be let go: the close writes a checkpoint, so
    /// the next start replays nothing and every realm's records are on
    /// disk. `Err` with the number of handles still held when they were not
    /// let go in time (the database then closes when the process ends,
    /// without that checkpoint).
    pub fn close(self, wait: Duration) -> Result<(), usize> {
        let until = std::time::Instant::now() + wait;
        let NexDb { mut db, temporary } = self;
        loop {
            // Taken only when this is the last handle, in one step: a store
            // looked up by name can't get the database back in between.
            match Arc::try_unwrap(db) {
                Ok(held) => {
                    drop(held);
                    drop(temporary);
                    return Ok(());
                }
                Err(still) => db = still,
            }
            if std::time::Instant::now() >= until {
                return Err(Arc::strong_count(&db) - 1);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The database, for this adapter only: nothing outside it names nex-db.
    /// The last commit the database holds, as a number: comparable with a
    /// cut's [`LogCutPreview::last_kept`].
    #[must_use]
    pub fn position(&self) -> u64 {
        self.db().position().get()
    }

    fn db(&self) -> &nex_db::Database {
        &self.db
    }

    /// The realms' and the content spaces' names, each sorted.
    #[must_use]
    pub fn collections(&self) -> (Vec<String>, Vec<String>) {
        let (mut realms, mut spaces) = (Vec::new(), Vec::new());
        for c in self.db.collections() {
            match c.kind() {
                nex_db::CollectionKind::Realm => realms.push(c.name().to_owned()),
                nex_db::CollectionKind::Space => spaces.push(c.name().to_owned()),
                _ => {}
            }
        }
        realms.sort();
        spaces.sort();
        (realms, spaces)
    }

    /// Opens the content space `name`: refused when its key can't be had.
    ///
    /// # Errors
    ///
    /// When there is no such space or it can't be read.
    pub fn check_space(&self, name: &str) -> Result<(), StoreError> {
        self.db.content_space(name).map(|_| ()).map_err(nex)
    }

    /// What the database holds in memory now.
    #[must_use]
    pub fn memory(&self) -> DbMemory {
        DbMemory::of(&self.db)
    }

    /// Background compactions that failed since the database opened, each
    /// not yet reported logged first (see [`crate::events::StoreEvents`]).
    /// Nothing is lost by one, but a count that keeps rising means a store
    /// can't compact and its reads grow.
    #[must_use]
    pub fn compaction_failures(&self) -> u64 {
        self.db.compaction_failures()
    }

    /// Backs the database up into `to` while it runs: a base into an empty
    /// folder (writes wait while it is written; reads go on), then only
    /// what was committed since. `true` when it appended.
    ///
    /// # Errors
    ///
    /// [`StoreErrorKind::Invalid`] when `to` holds something that is not a
    /// backup of this database, or one its log moved past.
    /// [`StoreErrorKind::Unavailable`] when another backup into `to` is
    /// running.
    pub fn backup(&self, to: &std::path::Path) -> Result<bool, StoreError> {
        self.backup_at(to).map(|(incremental, _, _)| incremental)
    }

    /// As [`backup`](Self::backup), with how long commits waited for it
    /// and the position of the last commit it holds, for [`restore_at`].
    ///
    /// # Errors
    ///
    /// As [`backup`](Self::backup).
    pub fn backup_at(
        &self,
        to: &std::path::Path,
    ) -> Result<(bool, std::time::Duration, u64), StoreError> {
        match self.db.backup(to) {
            Ok(info) => Ok((info.incremental(), info.held(), info.position().get())),
            Err(nex_db::Error::Locked) => Err(StoreError::new(
                StoreErrorKind::Unavailable,
                format!("a backup into {} is already running", to.display()),
            )),
            Err(e) => Err(nex(e)),
        }
    }
}

/// Makes a database in `into` (empty) from the backup in `backup`, at the
/// last commit it holds. Revocations committed after that point are
/// applied again when it first opens.
///
/// # Errors
///
/// When `into` is not empty or the backup fails nex-db's checks.
pub fn restore(backup: &std::path::Path, into: &std::path::Path) -> Result<(), StoreError> {
    restore_at(backup, into, None).map(|_| ())
}

/// As [`restore`], up to and including the commit at `position` when one
/// is given (a position [`NexDb::backup_at`] gave), else the last: the
/// position of the last commit restored.
///
/// # Errors
///
/// As [`restore`], and when `position` is outside what the backup holds.
pub fn restore_at(
    backup: &std::path::Path,
    into: &std::path::Path,
    position: Option<u64>,
) -> Result<u64, StoreError> {
    restore_or_damage(backup, into, position).map_err(|(e, _)| e)
}

/// As [`restore_or_damage`], and when `trusted`, with nothing in the backup
/// authenticated (nex-db's `restore_unauthenticated`): only for a copy
/// whose files wasp knows nobody changed, or that a person vouches for.
/// The database restored that way opens only once
/// [`reauthenticate_restored`] accepts it.
pub(crate) fn restore_or_damage_as(
    backup: &std::path::Path,
    into: &std::path::Path,
    position: Option<u64>,
    trusted: bool,
) -> Result<u64, (StoreError, bool)> {
    if !trusted {
        return restore_or_damage(backup, into, position);
    }
    let point = position.map_or(nex_db::RestorePoint::Latest, |p| {
        nex_db::RestorePoint::Position(nex_db::Position::from_u64(p))
    });
    let at = nex_db::restore_unauthenticated(backup, into, point).map_err(|e| {
        let damaged = is_damage(&e);
        (nex(e), damaged)
    })?;
    unclean::record_restored(into).map_err(|e| {
        let e = StoreError::other(format!(
            "the database was restored into {}, but it could not be written to disk: {e}",
            into.display()
        ));
        (e, false)
    })?;
    Ok(at.get())
}

/// Accepts a database just restored with [`restore_or_damage_as`] from a
/// trusted copy, so that it opens: with `key` (derived from the master
/// secret), or the key file in it when `None`. Nothing else ever calls
/// nex-db's reauthenticate on a restore.
pub(crate) fn reauthenticate_restored(
    dir: &Path,
    key: Option<&[u8; 32]>,
) -> Result<usize, StoreError> {
    let keys = match key {
        Some(k) => {
            let mut copy = *k;
            nex_db::Keys::secret(&mut copy)
        }
        None => nex_db::Keys::in_directory(),
    };
    match nex_db::reauthenticate(dir, keys) {
        Ok(done) => Ok(done.stores.len()),
        Err(nex_db::Error::AlreadyAuthenticated) => Ok(0),
        Err(e) => Err(nex(e)),
    }
}

/// As [`restore_at`], with whether a failure means the backup is damaged,
/// or in a format this build doesn't know (`true`), as against trouble
/// reading or writing it, a full disk say, that may pass (`false`).
pub(crate) fn restore_or_damage(
    backup: &std::path::Path,
    into: &std::path::Path,
    position: Option<u64>,
) -> Result<u64, (StoreError, bool)> {
    let point = position.map_or(nex_db::RestorePoint::Latest, |p| {
        nex_db::RestorePoint::Position(nex_db::Position::from_u64(p))
    });
    let at = nex_db::restore(backup, into, point).map_err(|e| {
        let damaged = is_damage(&e);
        (nex(e), damaged)
    })?;
    // A finished restore is a whole database, not one left by a crash: once
    // it is all on disk, its first open has nothing to copy.
    unclean::record_restored(into).map_err(|e| {
        let e = StoreError::other(format!(
            "the database was restored into {}, but it could not be written to disk: {e}",
            into.display()
        ));
        (e, false)
    })?;
    Ok(at.get())
}

impl std::fmt::Debug for NexDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NexDb")
            .field("path", &self.db.path())
            .finish()
    }
}

impl Provider for NexDb {
    fn name(&self) -> &str {
        "nex-db"
    }

    /// Every commit that returned is durable already; a database that went
    /// read-only (a failed write) is reported.
    fn flush(&self) -> Result<(), ProviderError> {
        match self.db.health() {
            Health::ReadOnly { .. } => Err(ProviderError(
                "nex-db is read-only after a failed write".into(),
            )),
            _ => Ok(()),
        }
    }

    fn healthy(&self) -> bool {
        matches!(self.db.health(), Health::Ready)
    }
}

/// Content in nex-db: one entity per entry, published at its path.
#[derive(Clone, Debug)]
pub struct NexStore {
    db: NexDb,
    site: Arc<str>,
    /// The kinds the site declares besides `post` and `page`.
    kinds: Arc<[String]>,
}

impl NexStore {
    /// The content store over `db`, on nex-db's default content site.
    #[must_use]
    pub fn new(db: NexDb) -> NexStore {
        NexStore {
            db,
            site: Arc::from(SITE),
            kinds: Arc::from(Vec::new()),
        }
    }

    /// The same store on the content site `site` (a host profile's own).
    #[must_use]
    pub fn on_site(mut self, site: &str) -> NexStore {
        self.site = Arc::from(site);
        self
    }

    /// The store, told the kinds the site declares (`[content.kind]`), so
    /// that removing an entry or changing its kind finds it under any.
    #[must_use]
    pub fn with_kinds(mut self, kinds: Vec<String>) -> NexStore {
        self.kinds = Arc::from(kinds);
        self
    }

    /// Every kind an entry can be: `post`, `page` and the declared ones.
    fn every_kind(&self) -> impl Iterator<Item = &str> {
        ["post", "page"]
            .into_iter()
            .chain(self.kinds.iter().map(String::as_str))
    }

    /// Every entry kept, read only: for the admin socket's `content_list`,
    /// to find a post kept under two slugs or a draft never published.
    pub fn listing(&self) -> Result<Vec<Listed>, StoreError> {
        let content = self.db.db().content();
        let mut out = Vec::new();
        for kind in self.every_kind() {
            let mut page = content
                .list(&Listing::latest(kind).site(self.site.as_ref()).limit(1000))
                .map_err(nex)?;
            loop {
                for e in page.items() {
                    let text = |name: &str| {
                        e.field(name)
                            .and_then(nex_db::Value::as_text)
                            .unwrap_or("")
                            .to_owned()
                    };
                    // A working draft that differs from what is published:
                    // saved, and never published.
                    let draft_differs = match content.draft(e.id()).map_err(nex)? {
                        Some(d) => d.route() != e.route() || d.fields().ne(e.fields()),
                        None => false,
                    };
                    out.push(Listed {
                        kind: kind.to_owned(),
                        path: e.route().map(|(_, p)| p.to_owned()).unwrap_or_default(),
                        slug: text("slug"),
                        status: text("status"),
                        title: text("title"),
                        draft_differs,
                    });
                    if out.len() > MAX_ENTRIES {
                        return Err(StoreError::other(format!(
                            "more than {MAX_ENTRIES} entries"
                        )));
                    }
                }
                let next = match page.next() {
                    Some(cursor) => content.next_page(cursor).map_err(nex)?,
                    None => break,
                };
                page = next;
            }
        }
        Ok(out)
    }
}

/// One entry in [`NexStore::listing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Its kind.
    pub kind: String,
    /// The path it is published at.
    pub path: String,
    /// Its slug field.
    pub slug: String,
    /// Its status field (`draft` for one kept unpublished by an editor).
    pub status: String,
    /// Its title.
    pub title: String,
    /// Whether its working draft differs from what is published.
    pub draft_differs: bool,
}

/// The content stores the running site made, by label, for the admin
/// socket's `content_list`. Held weakly: this list never keeps a database
/// open, so a site that stops closes its database as before.
static CONTENT_STORES: std::sync::Mutex<Vec<(String, WeakStore)>> =
    std::sync::Mutex::new(Vec::new());

/// A [`NexStore`] that does not keep its database open.
struct WeakStore {
    db: std::sync::Weak<Held>,
    site: Arc<str>,
    kinds: Arc<[String]>,
}

/// Keeps `store`, the site's content store labelled `label`, for
/// [`content_store_named`]; a reload's store replaces the one before.
pub fn register_content(label: &str, store: &NexStore) {
    let mut stores = CONTENT_STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    stores.retain(|(l, s)| l != label && s.db.strong_count() > 0);
    stores.push((
        label.to_owned(),
        WeakStore {
            db: Arc::downgrade(&store.db.db),
            site: store.site.clone(),
            kinds: store.kinds.clone(),
        },
    ));
}

/// The content store labelled `label`, while the site that made it runs.
#[must_use]
pub fn content_store_named(label: &str) -> Option<NexStore> {
    let stores = CONTENT_STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_, s) = stores.iter().find(|(l, _)| l == label)?;
    Some(NexStore {
        db: NexDb {
            db: s.db.upgrade()?,
            temporary: None,
        },
        site: s.site.clone(),
        kinds: s.kinds.clone(),
    })
}

/// The status an entry of a kind with owners is read with. Every save
/// writes it beside the draft mark and keeps the two in step: a draft
/// unless the status is public. When they disagree, the draft mark was
/// written later by a build that keeps no status (one rolled back to), so
/// the mark wins: the status is left empty and read from it, and an entry
/// that build took off the site stays off. A status this build doesn't know
/// (one a later build added, rolled back from) is read from the mark too,
/// which that build wrote with it, so one entry never stops the site from
/// starting; the record keeps it until the entry is saved.
fn status_read(draft: bool, state: String) -> String {
    let known = crate::content::STATUSES.contains(&state.as_str());
    if !state.is_empty() && (!known || crate::content::status_public(&state) == draft) {
        String::new()
    } else {
        state
    }
}

fn path_of(kind: &str, slug: &str) -> String {
    match kind {
        "post" => format!("/posts/{slug}"),
        "page" => format!("/{slug}"),
        // A declared kind under its own name, never among the pages.
        other => format!("/{other}/{slug}"),
    }
}

impl Provider for NexStore {
    fn name(&self) -> &str {
        "content-nex"
    }
    fn flush(&self) -> Result<(), ProviderError> {
        self.db.flush()
    }
    fn healthy(&self) -> bool {
        self.db.healthy()
    }
}

impl ContentStore for NexStore {
    /// Every post, page and entry of a declared kind. A slug held by two
    /// kinds (an entry whose kind changed, saved by an older build) reads
    /// as the one that changed last.
    fn load(&self) -> Result<Vec<Stored>, StoreError> {
        let content = self.db.db().content();
        let mut out: Vec<Stored> = Vec::new();
        let mut changed: std::collections::HashMap<String, (usize, SystemTime)> =
            std::collections::HashMap::new();
        for kind in self.every_kind() {
            let mut page = content
                .list(&Listing::latest(kind).site(self.site.as_ref()).limit(1000))
                .map_err(nex)?;
            loop {
                for e in page.items() {
                    let text = |name: &str| {
                        e.field(name)
                            .and_then(nex_db::Value::as_text)
                            .unwrap_or("")
                            .to_owned()
                    };
                    let mut meta = Meta::default();
                    for name in Meta::FIELDS {
                        if let Some(f) = meta.get_mut(name) {
                            *f = text(name);
                        }
                    }
                    let stored = Stored {
                        kind: kind.to_owned(),
                        slug: text("slug"),
                        title: text("title"),
                        summary: text("summary"),
                        body: text("body"),
                        date: text("date"),
                        meta,
                        fields: e
                            .fields()
                            .filter_map(|(k, v)| {
                                let name = k.strip_prefix(FIELD_PREFIX)?;
                                Some((name.to_owned(), v.as_text()?.to_owned()))
                            })
                            .collect(),
                        publish: Publish {
                            draft: text("status") == "draft",
                            at: text("publish_at"),
                            owner: text("owner"),
                            status: status_read(text("status") == "draft", text("state")),
                        },
                    };
                    let at = e.updated_at();
                    match changed.get(&stored.slug).copied() {
                        Some((i, before)) => {
                            if at > before {
                                changed.insert(stored.slug.clone(), (i, at));
                                out[i] = stored;
                            }
                        }
                        None => {
                            changed.insert(stored.slug.clone(), (out.len(), at));
                            out.push(stored);
                        }
                    }
                    if out.len() > MAX_ENTRIES {
                        return Err(StoreError::other(format!(
                            "more than {MAX_ENTRIES} entries"
                        )));
                    }
                }
                let next = match page.next() {
                    Some(cursor) => content.next_page(cursor).map_err(nex)?,
                    None => break,
                };
                page = next;
            }
        }
        Ok(out)
    }

    fn put(&self, entry: &Stored) -> Result<(), StoreError> {
        let mut steps = Vec::new();
        self.plan_put(entry, &mut steps)?;
        self.commit(&steps)
    }

    fn remove(&self, slug: &str) -> Result<bool, StoreError> {
        let mut steps = Vec::new();
        let any = self.plan_remove(slug, &mut steps)?;
        self.commit(&steps)?;
        Ok(any)
    }

    /// Every change in one nex-db commit: all are stored, or none is.
    fn apply_all(&self, changes: &[StoreChange<'_>]) -> Option<Result<(), StoreError>> {
        let mut steps = Vec::new();
        let planned = changes.iter().try_for_each(|change| match change {
            StoreChange::Put(entry) => self.plan_put(entry, &mut steps),
            StoreChange::Remove(slug) => self.plan_remove(slug, &mut steps).map(|_| ()),
        });
        Some(planned.and_then(|()| self.commit(&steps)))
    }
}

/// One step of a content commit. Routes are found before the commit: a
/// batch never holds one slug twice, and only the writer changes content,
/// so what they point at can't change before it.
enum Step {
    /// Change an entry's draft and take it live.
    Update(nex_db::EntityId, Patch),
    /// Make an entry and take it live.
    Create(Entity),
    /// Remove an entry.
    Delete(nex_db::EntityId),
}

impl NexStore {
    /// The steps that store `entry`, replacing the one with its slug.
    fn plan_put(&self, entry: &Stored, steps: &mut Vec<Step>) -> Result<(), StoreError> {
        let content = self.db.db().content();
        let path = path_of(&entry.kind, &entry.slug);
        let mut fields: Vec<(&str, &str)> = vec![
            ("slug", &entry.slug),
            ("title", &entry.title),
            ("summary", &entry.summary),
            ("body", &entry.body),
            ("date", &entry.date),
        ];
        for name in Meta::FIELDS {
            fields.push((name, entry.meta.get(name).unwrap_or("")));
        }
        // Always written, so taking a draft live clears the mark (G-151).
        fields.push(("status", if entry.publish.draft { "draft" } else { "" }));
        // A kind with owners: its whole status beside the draft mark above,
        // which stays `draft` for anything off the site, so a build that
        // reads only `status` hides exactly what it should. A save of a kind
        // with owners always has a status; a kind without (`owners` taken
        // out, or never set) leaves a stored status and owner as they are,
        // for when `owners` comes back.
        if !entry.publish.status.is_empty() {
            fields.push(("state", &entry.publish.status));
            fields.push(("owner", &entry.publish.owner));
        }
        fields.push(("publish_at", &entry.publish.at));
        let custom: Vec<(String, &str)> = entry
            .fields
            .iter()
            .map(|(n, v)| (format!("{FIELD_PREFIX}{n}"), v.as_str()))
            .collect();
        for (name, value) in &custom {
            fields.push((name.as_str(), value));
        }
        match content.resolve(&self.site, &path).map_err(nex)? {
            Some(route) => {
                let patch = fields.iter().fold(Patch::new(), |p, (k, v)| p.set(*k, *v));
                steps.push(Step::Update(route.entity(), patch));
            }
            None => {
                let entity = fields
                    .iter()
                    .fold(Entity::new(entry.kind.as_str()), |e, (k, v)| {
                        e.field(*k, *v)
                    })
                    .site(self.site.as_ref())
                    .path(path);
                steps.push(Step::Create(entity));
            }
        }
        // A slug is one entry: when its kind changed, the other kinds'
        // routes go, or the next boot could read the old one back.
        for other in self.every_kind().filter(|k| *k != entry.kind) {
            if let Some(route) = content
                .resolve(&self.site, &path_of(other, &entry.slug))
                .map_err(nex)?
            {
                steps.push(Step::Delete(route.entity()));
            }
        }
        Ok(())
    }

    /// The steps that remove the entry with this slug; `false` when there
    /// is none.
    fn plan_remove(&self, slug: &str, steps: &mut Vec<Step>) -> Result<bool, StoreError> {
        let content = self.db.db().content();
        let mut any = false;
        for kind in self.every_kind() {
            if let Some(route) = content
                .resolve(&self.site, &path_of(kind, slug))
                .map_err(nex)?
            {
                steps.push(Step::Delete(route.entity()));
                any = true;
            }
        }
        Ok(any)
    }

    /// Makes the steps in one commit.
    fn commit(&self, steps: &[Step]) -> Result<(), StoreError> {
        if steps.is_empty() {
            return Ok(());
        }
        self.db
            .db()
            .commit(|tx| {
                let mut content = tx.content();
                for step in steps {
                    match step {
                        Step::Update(id, patch) => {
                            content.save_draft(*id, patch.clone())?;
                            content.publish(*id)?;
                        }
                        Step::Create(entity) => {
                            content.put(entity.clone())?;
                        }
                        Step::Delete(id) => content.delete(*id)?,
                    }
                }
                Ok(())
            })
            .map_err(nex)
    }
}

/// The core's authenticator over nex-db sessions.
///
/// The session cookie holds nex-db's token. A valid session becomes
/// `Identity::user`: the account (`AccountId`'s 128 bits as `UserId`), the
/// session (a digest of the token as `SessionId`), and the permission bits
/// written into the session at sign-in. The account's standing is read
/// again every `auth.session.recheck` (`recheck_at`): a ban refuses the
/// request (403), a suspension marks the identity, and an account whose
/// roles now require two-step sign-in it has not set up is signed out. Any
/// other token is a guest whose cookie is cleared.
///
/// The sign-in settings (`[auth.*]`, see [`crate::policy`]) are read from a
/// [`PolicyCell`] a configuration reload swaps.
#[derive(Clone, Debug)]
pub struct NexAuth {
    db: NexDb,
    roles: Arc<[(Box<str>, u64)]>,
    checked: Arc<Checked>,
    policy: PolicyCell,
    failures: Arc<accounts::Failures>,
    /// The realm its accounts and sessions are in (`users`, nex-db's
    /// default, or a host profile's own).
    realm: Arc<str>,
    /// The realm's account directory (a content site of its own).
    directory: Arc<str>,
    /// Ends open WebSockets (and running requests) when an account, a
    /// session or a key is revoked.
    revoker: gateway_io::Revoker,
    /// The realm's profile fields (`[account]`, or a host profile's own).
    profile: Arc<crate::profile::ProfileFields>,
    /// The realm's picture store, once the site has given it one.
    picture_files: pictures::PictureFiles,
    /// Where the sweep of the realm's session records is.
    sweep: Arc<accounts::Sweep>,
    /// Accounts removed in this process, every realm counted: the
    /// messenger reads its groups again when it changes.
    removals: Arc<std::sync::atomic::AtomicU64>,
    /// Whose bound sessions are open, by token, for the audit line of a
    /// failed proof (nex-db doesn't say whose a token is before it is
    /// proved).
    #[cfg(feature = "devices")]
    owners: Arc<devices::Owners>,
    /// The accounts the last listing left out because they can't be read.
    damaged: Arc<Damaged>,
    /// The realm's counts of wrong passwords, kept in front of nex-db's.
    gate: Arc<gate::Gate>,
    /// Every realm's counts, shared by every clone of this authenticator:
    /// one count per realm, however many authenticators sign in there.
    gates: Arc<gate::Gates>,
}

/// Logs that a sign-in was refused because nex-db answered `Corrupt`, with
/// its own words: at most once a minute, however many sign-ins it refuses.
fn corrupt_sign_in(realm: &str, e: &nex_db::Error) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
        return;
    }
    *last = Some(std::time::Instant::now());
    drop(last);
    crate::events::warn_always(corrupt_sign_in_line(realm, e));
}

fn damaged_line(identifier: &str, realm: &str, said: &str) -> String {
    format!(
        "account {identifier} in realm {realm} can't be read, so it is left out of account lists \
         until it is repaired: {said}"
    )
}

fn corrupt_sign_in_line(realm: &str, e: &nex_db::Error) -> String {
    format!(
        "a sign-in in realm {realm} was refused because nex-db can't read the account: {}",
        open_words(e)
    )
}

/// The identifiers of accounts whose data key slot is damaged: nex-db
/// answers `Corrupt` for them, so listings leave them out rather than stop.
/// Each is logged once per process, and the administrator's account list
/// names them.
#[derive(Debug, Default)]
struct Damaged(std::sync::Mutex<std::collections::BTreeMap<String, (UserId, String)>>);

impl Damaged {
    /// The listing just made found `now`: keeps it, and logs those not
    /// seen before.
    fn found(&self, realm: &str, now: std::collections::BTreeMap<String, (UserId, String)>) {
        // Logged once per process, whichever handle on the realm finds it.
        static LOGGED: std::sync::Mutex<std::collections::BTreeSet<(String, String)>> =
            std::sync::Mutex::new(std::collections::BTreeSet::new());
        let mut logged = LOGGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (identifier, (_, said)) in &now {
            if !logged.insert((realm.to_owned(), identifier.clone())) {
                continue;
            }
            crate::events::warn_always(damaged_line(identifier, realm, said));
        }
        drop(logged);
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = now;
    }

    fn list(&self) -> Vec<(String, UserId)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(i, (u, _))| (i.clone(), *u))
            .collect()
    }
}

/// What a session's last recheck read (its account's permissions and
/// standing), so the store is read at most once per recheck per session.
#[derive(Debug, Default)]
struct Checked(std::sync::Mutex<CheckedInner>);

#[derive(Debug, Default)]
struct CheckedInner {
    map: std::collections::HashMap<SessionId, (std::time::Instant, PermSet, Standing)>,
    /// Moved on by every change of an account's roles or standing: a read
    /// that began before one is not kept after it.
    changes: u64,
    /// Accounts whose roles or standing changed, and when: for one recheck
    /// after it, their sessions read the store instead of trusting what
    /// they were given at sign-in.
    touched: std::collections::HashMap<u128, std::time::Instant>,
}

/// Sessions whose last recheck is kept at once; past it, older ones go.
const CHECKED: usize = 100_000;

/// One for the process: every authenticator, made apart or cloned, sees
/// every change to an account's roles or standing made through any of them.
static CHECKED_ALL: std::sync::LazyLock<Arc<Checked>> = std::sync::LazyLock::new(Arc::default);

impl Checked {
    fn lock(&self) -> std::sync::MutexGuard<'_, CheckedInner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn get(&self, session: SessionId, recheck: Duration) -> Option<(PermSet, Standing)> {
        self.lock()
            .map
            .get(&session)
            .filter(|(at, _, _)| at.elapsed() < recheck)
            .map(|(_, p, s)| (*p, *s))
    }

    /// The change count, taken before a read of the store.
    fn mark(&self) -> u64 {
        self.lock().changes
    }

    /// Keeps what a read that began at `mark` found, unless a change came
    /// since.
    fn put(
        &self,
        mark: u64,
        session: SessionId,
        perms: PermSet,
        standing: Standing,
        recheck: Duration,
    ) {
        let mut inner = self.lock();
        if inner.changes != mark {
            return;
        }
        if inner.map.len() >= CHECKED {
            inner.map.retain(|_, (at, _, _)| at.elapsed() < recheck);
            if inner.map.len() >= CHECKED {
                inner.map.clear();
            }
        }
        inner
            .map
            .insert(session, (std::time::Instant::now(), perms, standing));
    }

    /// Called after `user`'s roles or standing changed in the store: every
    /// session is read again at its next request, and `user`'s for one
    /// recheck, even those not yet due.
    fn changed(&self, user: UserId) {
        let mut inner = self.lock();
        inner.map.clear();
        inner.changes = inner.changes.wrapping_add(1);
        if inner.touched.len() >= CHECKED {
            inner.touched.retain(|_, at| at.elapsed() < MAX_RECHECK);
            if inner.touched.len() >= CHECKED {
                inner.touched.clear();
            }
        }
        inner.touched.insert(user.0, std::time::Instant::now());
    }

    /// Whether `user`'s roles or standing changed within the last `recheck`.
    fn touched(&self, user: UserId, recheck: Duration) -> bool {
        self.lock()
            .touched
            .get(&user.0)
            .is_some_and(|at| at.elapsed() < recheck)
    }
}

/// The longest `auth.session.recheck` the settings allow.
const MAX_RECHECK: Duration = Duration::from_secs(60 * 60);

/// Held by every change an administrator makes to an account, from the
/// check that the caller is still an administrator to the write, and by
/// every change that can take that right away: so a change is never made
/// on a check from before a lower level, a disable, a ban or a removal that
/// was already answered. One lock for the process; held on one thread, it
/// may be taken again there. Password hashing stays outside it.
static ADMIN_CHANGES: std::sync::Mutex<()> = std::sync::Mutex::new(());

thread_local! {
    static ADMIN_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The lock every change an administrator makes to an account holds, from
/// the check that the caller is still an administrator to the write; every
/// lower level, disable, ban and removal holds it too. Held until dropped;
/// nothing when this thread already holds it.
#[must_use]
pub struct AdminChanges(Option<std::sync::MutexGuard<'static, ()>>);

impl AdminChanges {
    /// Takes the lock, or nothing when this thread holds it already.
    pub fn take() -> AdminChanges {
        if ADMIN_HELD.with(std::cell::Cell::get) {
            return AdminChanges(None);
        }
        let guard = ADMIN_CHANGES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ADMIN_HELD.with(|h| h.set(true));
        AdminChanges(Some(guard))
    }
}

impl Drop for AdminChanges {
    fn drop(&mut self) {
        if self.0.is_some() {
            ADMIN_HELD.with(|h| h.set(false));
        }
    }
}

impl std::fmt::Debug for AdminChanges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminChanges").finish_non_exhaustive()
    }
}

/// Rights beyond a member's: never taken from what a session found before,
/// always read from the store.
fn staff(perms: PermSet) -> bool {
    perms.0 & (crate::site_nex::EDITOR.0 | crate::site_nex::ADMIN.0) != 0
}

/// The shortest boot account password made from `WASP_ADMIN_PASSWORD`, in
/// characters, under the default settings (the `admin` role's
/// `[auth.password]` rules apply).
pub const MIN_ADMIN_PASSWORD: usize = 12;

/// How long a session lasts without a request, under the default settings.
pub const IDLE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What a matching password leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordStep {
    /// Signed in: open the session.
    Done(UserId),
    /// The account has two-step sign-in on: ask for a code.
    Code(UserId),
    /// The account's roles require two-step sign-in it has not set up.
    Setup(UserId),
    /// Wrong identifier or password, or the account may not sign in.
    Refused,
}

impl NexAuth {
    /// The authenticator over `db`, with `member` granting permission bit 0
    /// (the site's account page), `editor` bit 1 (the content editor), and
    /// `admin` bit 2 (the accounts), under the default sign-in settings.
    #[must_use]
    pub fn new(db: NexDb) -> NexAuth {
        NexAuth::with_roles(db, &[(MEMBER_ROLE, 1), (EDITOR_ROLE, 2), (ADMIN_ROLE, 4)])
    }

    /// The authenticator over `db`, with a role-to-permission-bits table.
    #[must_use]
    pub fn with_roles(db: NexDb, roles: &[(&str, u64)]) -> NexAuth {
        NexAuth {
            db,
            roles: roles.iter().map(|(n, b)| (Box::from(*n), *b)).collect(),
            checked: Arc::clone(&CHECKED_ALL),
            policy: PolicyCell::default(),
            failures: Arc::default(),
            realm: Arc::from(DEFAULT_REALM),
            directory: Arc::from(DIRECTORY),
            revoker: gateway_io::Revoker::new(),
            profile: Arc::default(),
            picture_files: pictures::PictureFiles::default(),
            sweep: Arc::default(),
            removals: Arc::default(),
            #[cfg(feature = "devices")]
            owners: Arc::default(),
            damaged: Arc::default(),
            gate: Arc::default(),
            gates: Arc::default(),
        }
        .with_gate()
    }

    fn with_gate(mut self) -> NexAuth {
        self.gate = self.gates.of(&self.realm);
        self
    }

    /// The same authenticator over the realm `name` (made when it is not
    /// there yet): its own accounts, sessions, keys and account directory,
    /// apart from every other realm's. `users` is nex-db's default realm.
    pub fn in_realm(mut self, name: &str) -> Result<NexAuth, StoreError> {
        if name != DEFAULT_REALM {
            match self
                .db
                .db()
                .define_realm(name, realm_policy(&self.policy().lockout))
            {
                Ok(()) | Err(nex_db::Error::AlreadyExists { .. }) => {}
                Err(e) => return Err(nex(e)),
            }
            self.directory = Arc::from(format!("{DIRECTORY}-{name}"));
        } else {
            self.directory = Arc::from(DIRECTORY);
        }
        self.realm = Arc::from(name);
        // A realm has its own pictures, its own session records and its
        // own damaged accounts.
        self.picture_files = pictures::PictureFiles::default();
        self.sweep = Arc::default();
        self.damaged = Arc::default();
        self.gate = self.gates.of(name);
        // Every call goes through `auth`, which fails rather than fall back
        // to another realm.
        let _ = self.auth()?;
        Ok(self)
    }

    /// The realm's name.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// How many accounts were removed in this process, in any realm.
    #[must_use]
    pub fn removals(&self) -> u64 {
        self.removals.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// What the whole database (every realm) holds in memory now.
    #[must_use]
    pub fn memory(&self) -> DbMemory {
        self.db.memory()
    }

    /// Background compactions that failed since the database opened.
    #[must_use]
    pub fn compaction_failures(&self) -> u64 {
        self.db.compaction_failures()
    }

    /// The realm's auth engine.
    fn auth(&self) -> Result<nex_db::Auth<'_>, StoreError> {
        if &*self.realm == DEFAULT_REALM {
            Ok(self.db.db().auth())
        } else {
            self.db.db().auth_realm(&self.realm).map_err(nex)
        }
    }

    /// This realm's account operations inside the transaction `tx`, for a
    /// change that must land in one commit with others.
    fn auth_in<'t, 'db>(
        &self,
        tx: &'t mut nex_db::Transaction<'db>,
    ) -> nex_db::Result<nex_db::AuthTx<'t, 'db>> {
        if &*self.realm == DEFAULT_REALM {
            Ok(tx.auth())
        } else {
            tx.auth_realm(&self.realm)
        }
    }

    /// The same authenticator, ending open WebSockets through `revoker` on
    /// account, session and key events.
    #[must_use]
    pub fn with_revoker(mut self, revoker: gateway_io::Revoker) -> NexAuth {
        self.revoker = revoker;
        self
    }

    /// The same authenticator, its accounts having the profile fields
    /// `fields`.
    #[must_use]
    pub fn with_profile(mut self, fields: Arc<crate::profile::ProfileFields>) -> NexAuth {
        self.profile = fields;
        self
    }

    /// The realm's profile fields.
    #[must_use]
    pub fn profile_fields(&self) -> &crate::profile::ProfileFields {
        &self.profile
    }

    /// The same authenticator, reading its settings from `policy`.
    #[must_use]
    pub fn with_policy(mut self, policy: PolicyCell) -> NexAuth {
        self.policy = policy;
        self
    }

    /// The sign-in settings in force.
    #[must_use]
    pub fn policy(&self) -> Arc<Policy> {
        self.policy.get()
    }

    /// Writes the lockout settings into the database (they apply to every
    /// sign-in from now on).
    pub fn apply_lockout(&self) -> Result<(), StoreError> {
        self.db
            .db()
            .set_realm_policy(&self.realm, realm_policy(&self.policy().lockout))
            .map_err(nex)
    }

    /// The permission bits the account's roles grant, and the roles' names.
    fn roles_of(&self, account: nex_db::AccountId) -> Result<(PermSet, Vec<String>), StoreError> {
        let auth = self.auth()?;
        let mut bits = 0u64;
        let mut names = Vec::new();
        for id in auth.roles(account).map_err(nex)? {
            if let Some(role) = auth.role(id) {
                for (name, b) in self.roles.iter() {
                    if role.name() == &**name {
                        bits |= *b;
                    }
                }
                names.push(role.name().to_owned());
            }
        }
        Ok((PermSet(bits), names))
    }

    /// The messenger's store for this realm.
    #[must_use]
    pub fn chat_store(&self) -> chat::NexChat {
        chat::NexChat::new(self.db.clone(), &self.realm)
    }

    /// The names of `user`'s roles.
    pub fn role_names(&self, user: UserId) -> Result<Vec<String>, StoreError> {
        self.roles_of(account_of(user)).map(|(_, names)| names)
    }

    /// The sign-in rules for `user` (its roles' strictest).
    pub fn rules(&self, user: UserId) -> Result<Rules, StoreError> {
        let (_, names) = self.roles_of(account_of(user))?;
        Ok(self.policy().rules_for(names.iter().map(String::as_str)))
    }

    /// The role ids for `roles`, defined when missing.
    fn role_ids(&self, roles: &[&str]) -> Result<Vec<nex_db::RoleId>, StoreError> {
        let auth = self.auth()?;
        let mut ids = Vec::with_capacity(roles.len());
        for role in roles {
            ids.push(match auth.role_named(role) {
                Some(id) => id,
                None => auth.define_role(nex_db::Role::new(*role)).map_err(nex)?,
            });
        }
        Ok(ids)
    }

    /// Gives `account` every role in `ids` it lacks.
    fn grant(&self, account: nex_db::AccountId, ids: &[nex_db::RoleId]) -> Result<(), StoreError> {
        let auth = self.auth()?;
        let held = auth.roles(account).map_err(nex)?;
        if ids.iter().any(|id| !held.contains(id)) {
            let mut all = held;
            all.extend(
                ids.iter()
                    .filter(|id| !all.contains(id))
                    .collect::<Vec<_>>(),
            );
            auth.assign_roles(account, &all).map_err(nex)?;
            self.checked.changed(user_of(account));
        }
        Ok(())
    }

    /// Makes `identifier` an account with `password` holding `roles`, when
    /// there is none yet (the boot account): the new account's id, or `None`
    /// when it existed already. A new account's password must keep the
    /// `[auth.password]` rules of `roles`. When the account exists, any of
    /// `roles` it lacks is given back (the boot account names its roles in
    /// the configuration, whatever its password is now).
    pub fn ensure_account(
        &self,
        identifier: &str,
        password: &str,
        roles: &[&str],
    ) -> Result<Option<UserId>, StoreError> {
        let ids = self.role_ids(roles)?;
        if let Some(user) = self.known(identifier)? {
            self.grant(account_of(user), &ids)?;
            return Ok(None);
        }
        let auth = self.auth()?;
        let verified = |auth: &nex_db::Auth<'_>| match auth.verify_password(identifier, password) {
            Ok(PasswordCheck::Verified(a) | PasswordCheck::NeedsSecondFactor { account: a }) => {
                Some(a)
            }
            _ => None,
        };
        let rules = self.policy().rules_for(roles.iter().copied());
        if let Some(why) = rules.refuse(password) {
            // An account another tool made with this password still joins.
            if verified(&auth).is_none() {
                return Err(StoreError::new(
                    StoreErrorKind::Invalid,
                    format!("the boot account's password: {why}"),
                ));
            }
        }
        match auth.sign_up(identifier, password) {
            Ok(account) => {
                auth.assign_roles(account, &ids).map_err(nex)?;
                self.record(identifier, account)?;
                Ok(Some(user_of(account)))
            }
            Err(nex_db::Error::AlreadyExists { .. }) => {
                if let Some(account) = verified(&auth) {
                    self.record(identifier, account)?;
                    self.grant(account, &ids)?;
                }
                Ok(None)
            }
            Err(e) => Err(nex(e)),
        }
    }

    /// Gives `user` every role in `roles` it lacks.
    pub fn grant_roles(&self, user: UserId, roles: &[&str]) -> Result<(), StoreError> {
        let ids = self.role_ids(roles)?;
        self.grant(account_of(user), &ids)
    }

    /// Gives the account `identifier` names every role in `roles` it lacks;
    /// `false` when the directory does not know it.
    pub fn ensure_roles(&self, identifier: &str, roles: &[&str]) -> Result<bool, StoreError> {
        let Some(user) = self.known(identifier)? else {
            return Ok(false);
        };
        let ids = self.role_ids(roles)?;
        self.grant(account_of(user), &ids)?;
        Ok(true)
    }

    /// Makes a member account for someone signing up: `identifier` with
    /// `password`, showing `name` to others. The password is hashed first
    /// whether or not the email is free, so a taken email takes as long to
    /// answer as a new one, and the account that has it is not touched (no
    /// failed sign-in is counted against it). The password must keep the
    /// members' `[auth.password]` rules: [`Registered::Weak`] says why not.
    pub fn register(
        &self,
        identifier: &str,
        name: &str,
        password: &str,
    ) -> Result<Registered, StoreError> {
        self.make_member(identifier, name, password, false)
    }

    /// [`register`](Self::register), the account held until its email is
    /// confirmed or an administrator approves it (see
    /// [`hold_new`](Self::hold_new)). The hold comes before the member
    /// role, so a stop partway leaves an account that may not post.
    pub fn register_held(
        &self,
        identifier: &str,
        name: &str,
        password: &str,
    ) -> Result<Registered, StoreError> {
        self.make_member(identifier, name, password, true)
    }

    fn make_member(
        &self,
        identifier: &str,
        name: &str,
        password: &str,
        hold: bool,
    ) -> Result<Registered, StoreError> {
        let identifier = identifier.trim().to_lowercase();
        if let Some(why) = self.policy().rules_for([MEMBER_ROLE]).refuse(password) {
            return Ok(Registered::Weak(why));
        }
        let ids = self.role_ids(&[MEMBER_ROLE])?;
        let hashed = self.auth()?.hash_password(password).map_err(nex)?;
        if let Some(user) = self.known(&identifier)? {
            // A sign-up stopped before its role, tried again by the same
            // person (the same password): finished now, so the email is
            // never left stuck. Anyone else is told it is taken.
            let account = account_of(user);
            if self.auth()?.roles(account).map_err(nex)?.is_empty()
                && self.password_is_as(user, password, Class::Unknown)?
            {
                if hold {
                    self.hold_new(user)?;
                }
                self.first_roles(account, &ids)?;
                return Ok(Registered::Made(user));
            }
            return Ok(Registered::Taken);
        }
        let Some(account) = self.create_listed(&identifier, &hashed, Some(name))? else {
            return Ok(Registered::Taken);
        };
        let user = user_of(account);
        // Never left able to post: an account that can't be held goes
        // again (it holds no role yet either way).
        if hold && let Err(e) = self.hold_new(user) {
            let _ = self.remove(user);
            return Err(e);
        }
        self.first_roles(account, &ids)?;
        Ok(Registered::Made(user))
    }

    /// In one commit: an account for `identifier` and its directory entry,
    /// so an account is never made that the directory (and the admin page)
    /// does not show. It holds no role yet, so it may not post: roles come
    /// last, in [`first_roles`](Self::first_roles). `None` when another
    /// account has `identifier`.
    fn create_listed(
        &self,
        identifier: &str,
        hashed: &nex_db::HashedPassword,
        name: Option<&str>,
    ) -> Result<Option<nex_db::AccountId>, StoreError> {
        let made = self.db.db().commit(|tx| {
            let account = self.auth_in(tx)?.create_account(identifier, hashed)?;
            let entity = Entity::new(DIRECTORY_KIND)
                .site(self.directory.as_ref())
                .path(format!("/{}", hex_of(account)))
                .field("identifier", identifier.to_owned());
            let entity = match name {
                Some(n) if !n.is_empty() => entity.field("name", n.to_owned()),
                _ => entity,
            };
            stop_point("account: made, not yet listed")?;
            tx.content().put(entity)?;
            Ok(account)
        });
        match made {
            Ok(account) => {
                // An account's email from now on, with the tries made at
                // it before.
                self.gate.add_real(identifier);
                Ok(Some(account))
            }
            Err(nex_db::Error::AlreadyExists { what: "identifier" }) => Ok(None),
            Err(e) => Err(nex(e)),
        }
    }

    /// Gives the new `account` its roles: the last step of making one, so a
    /// stop before it leaves an account that may not post.
    fn first_roles(
        &self,
        account: nex_db::AccountId,
        ids: &[nex_db::RoleId],
    ) -> Result<(), StoreError> {
        stop_point("account: listed, no roles yet").map_err(nex)?;
        self.auth()?.assign_roles(account, ids).map_err(nex)
    }

    /// Lists in the directory the account `identifier` names when nex-db
    /// has it and the directory does not: an account made before account
    /// and entry were one commit, by a run stopped between the two. Once
    /// listed, the admin page and tool show it, and can remove it or set
    /// its password. `None` when no account has `identifier`; `Some(false)`
    /// when it was listed already.
    pub fn list_unlisted(&self, identifier: &str) -> Result<Option<bool>, StoreError> {
        let identifier = identifier.trim().to_lowercase();
        if self.known(&identifier)?.is_some() {
            return Ok(Some(false));
        }
        // A single-use token for the identifier, redeemed at once, names
        // its account (nex-db keeps only a digest of the identifier).
        let auth = self.auth()?;
        let Some(token) = auth
            .single_use_token_for(
                &identifier,
                nex_db::Purpose::Custom(0x7a),
                Duration::from_secs(60),
            )
            .map_err(nex)?
        else {
            return Ok(None);
        };
        let Some(account) = auth
            .redeem(&token, nex_db::Purpose::Custom(0x7a))
            .map_err(nex)?
        else {
            return Ok(None);
        };
        self.record(&identifier, account)?;
        Ok(Some(true))
    }

    /// Puts `identifier`'s account in the directory, when it is not there.
    fn record(&self, identifier: &str, account: nex_db::AccountId) -> Result<(), StoreError> {
        self.record_named(identifier, account, None)
    }

    /// [`record`](Self::record), with the name the account shows others.
    fn record_named(
        &self,
        identifier: &str,
        account: nex_db::AccountId,
        name: Option<&str>,
    ) -> Result<(), StoreError> {
        let content = self.db.db().content();
        let path = format!("/{}", hex_of(account));
        if content
            .resolve(&self.directory, &path)
            .map_err(nex)?
            .is_some()
        {
            return Ok(());
        }
        let entity = Entity::new(DIRECTORY_KIND)
            .site(self.directory.as_ref())
            .path(path)
            .field("identifier", identifier.trim().to_lowercase());
        self.gate.add_real(identifier);
        let entity = match name {
            Some(n) => entity.field("name", n.to_owned()),
            None => entity,
        };
        match content.put(entity) {
            // Two sign-ins of a new account at once: the other one wrote it.
            Ok(_) | Err(nex_db::Error::AlreadyExists { .. } | nex_db::Error::Conflict) => Ok(()),
            Err(e) => Err(nex(e)),
        }
    }

    /// Every account in the directory that still exists, with its
    /// identifier. An account that can't be read (a damaged slot in the
    /// data key file) is left out, so one such account never stops the
    /// rest; [`NexAuth::damaged_accounts`] names those.
    pub fn accounts(&self) -> Result<Vec<(String, UserId)>, StoreError> {
        let content = self.db.db().content();
        let auth = self.auth()?;
        let mut out = Vec::new();
        let mut damaged = std::collections::BTreeMap::new();
        let mut page = content
            .list(
                &Listing::latest(DIRECTORY_KIND)
                    .site(self.directory.as_ref())
                    .limit(1000),
            )
            .map_err(nex)?;
        loop {
            for e in page.items() {
                let Some(identifier) = e.field("identifier").and_then(nex_db::Value::as_text)
                else {
                    continue;
                };
                let Some(account) = e
                    .route()
                    .and_then(|(_, p)| account_of_hex(p.trim_start_matches('/')))
                else {
                    continue;
                };
                match auth.account(account) {
                    Ok(Some(_)) => out.push((identifier.to_owned(), user_of(account))),
                    Ok(None) => {}
                    Err(e) if record_unreadable(&e) => {
                        damaged.insert(identifier.to_owned(), (user_of(account), open_words(&e)));
                    }
                    Err(e) => return Err(nex(e)),
                }
                if out.len() > MAX_ENTRIES {
                    return Err(StoreError::other(format!(
                        "more than {MAX_ENTRIES} accounts"
                    )));
                }
            }
            let next = match page.next() {
                Some(cursor) => content.next_page(cursor).map_err(nex)?,
                None => break,
            };
            page = next;
        }
        self.damaged.found(&self.realm, damaged);
        Ok(out)
    }

    /// The identifiers of the accounts the last listing left out because
    /// they can't be read, sorted.
    #[must_use]
    pub fn damaged_accounts(&self) -> Vec<String> {
        self.damaged.list().into_iter().map(|(i, _)| i).collect()
    }

    /// The identifier of the realm's boot account, when the last listing
    /// left it out because it can't be read. Its directory entry, which
    /// holds the boot mark, still reads.
    pub fn damaged_boot(&self) -> Result<Option<String>, StoreError> {
        for (identifier, user) in self.damaged.list() {
            if self.is_boot(user)? {
                return Ok(Some(identifier));
            }
        }
        Ok(None)
    }

    /// The account `identifier` names, when the directory knows it and it
    /// still exists.
    pub fn known(&self, identifier: &str) -> Result<Option<UserId>, StoreError> {
        let want = identifier.trim().to_lowercase();
        Ok(self
            .accounts()?
            .into_iter()
            .find(|(i, _)| *i == want)
            .map(|(_, u)| u))
    }

    /// Bans the account: every session it holds ends in the same commit.
    pub fn ban(&self, user: UserId) -> Result<(), StoreError> {
        let _admin = AdminChanges::take();
        self.auth()?
            .set_standing(
                account_of(user),
                nex_db::Standing::Banned { reason: 1 },
                None,
            )
            .map_err(nex)?;
        self.checked.changed(user);
        self.revoker.account(user.0);
        Ok(())
    }

    /// Whether `user` may use the admin pages now, as the store says: an
    /// account in good standing whose roles grant `admin`. Asked again in
    /// the step that changes an account, so a request that began before
    /// its caller lost the right changes nothing after.
    pub fn may_admin(&self, user: UserId) -> Result<bool, StoreError> {
        let account = account_of(user);
        match self.auth()?.standing(account).map_err(nex)? {
            None | Some(nex_db::Standing::Banned { .. } | nex_db::Standing::Suspended { .. }) => {
                return Ok(false);
            }
            Some(_) => {}
        }
        Ok(self.roles_of(account)?.0.contains(crate::site_nex::ADMIN))
    }

    /// The first step of a sign-in: `identifier` and `password`. Every
    /// refusal (wrong password, unknown account, locked out) is the same
    /// answer.
    pub fn check_password(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<PasswordStep, StoreError> {
        self.check_password_marked(identifier, password, Class::Unknown)
            .map(|(step, _)| step)
    }

    /// Runs `check`, a check of `password` for `identifier` by `class`,
    /// through the realm's counts of wrong passwords (see
    /// `auth.lockout.attempts`): past its class's count, `refused` after the
    /// same work as a check, and nex-db isn't asked. A place is kept only
    /// when `wrong` says the check failed.
    pub(crate) fn gated<R>(
        &self,
        identifier: &str,
        password: &str,
        class: Class,
        check: impl FnOnce() -> Result<R, StoreError>,
        wrong: impl FnOnce(&R) -> bool,
        refused: impl FnOnce() -> R,
    ) -> Result<R, StoreError> {
        let lockout = self.policy().lockout;
        let Some((unknown, known)) = gate::shares(lockout.attempts) else {
            return check();
        };
        if let Some(_reading) = self.gate.start_real() {
            self.read_real();
        }
        let limit = match class {
            Class::Unknown => unknown,
            Class::Known => known,
        };
        let Some(slot) = self.gate.reserve(identifier, class, limit, lockout.window) else {
            // The work of a check: one hash, under the realm's policy, and
            // the same answer as a check when hashing is full.
            self.auth()?.hash_password(password).map_err(nex)?;
            return Ok(refused());
        };
        let found = check()?;
        if wrong(&found) {
            slot.keep();
        }
        Ok(found)
    }

    /// How long after a wrong password its place in a count comes back: the
    /// lockout's window and the count's minute more.
    #[must_use]
    pub fn wrong_password_wait(&self) -> std::time::Duration {
        self.policy().lockout.window + gate::MARGIN
    }

    /// Reads the realm's account emails into its counts, once it works.
    fn read_real(&self) {
        match self.accounts() {
            Ok(all) => self.gate.set_real(all.iter().map(|(i, _)| i.as_str())),
            Err(e) => {
                // Counted as other emails until a read works, a minute on
                // at the soonest, so this line comes at most once a minute.
                crate::events::warn_always(format!(
                    "the account emails could not be read for the sign-in counts, read again in a minute: {e}"
                ));
                self.gate.real_failed();
            }
        }
    }

    /// As [`check_password`](Self::check_password), by `class`, with
    /// nex-db's mark of the check when the password matched.
    fn check_password_marked(
        &self,
        identifier: &str,
        password: &str,
        class: Class,
    ) -> Result<(PasswordStep, Option<nex_db::PasswordMark>), StoreError> {
        self.gated(
            identifier,
            password,
            class,
            || self.check_password_ungated(identifier, password),
            |(step, _)| *step == PasswordStep::Refused,
            || (PasswordStep::Refused, None),
        )
    }

    fn check_password_ungated(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<(PasswordStep, Option<nex_db::PasswordMark>), StoreError> {
        let auth = self.auth()?;
        let (check, mark) = match auth.verify_password_marked(identifier, password) {
            Ok(checked) => checked,
            // An account nex-db can't read (a damaged slot in the data key
            // file) can't sign in: the same answer as a wrong password. What
            // nex-db said goes to the log, at most once a minute, so damage
            // wider than one account is heard of.
            Err(e) if record_unreadable(&e) => {
                corrupt_sign_in(&self.realm, &e);
                return Ok((PasswordStep::Refused, None));
            }
            Err(e) => return Err(nex(e)),
        };
        let step = match check {
            PasswordCheck::Verified(account) => {
                // An account made before the directory, or by another tool,
                // joins it the first time it signs in.
                self.record(identifier, account)?;
                let user = user_of(account);
                // The directory says two-step is on and nex-db does not
                // (left by an older version stopped while turning it off):
                // the stricter side wins, and a code is asked for. A
                // recovery code still signs in.
                if self.totp_on(user)? {
                    PasswordStep::Code(user)
                } else if self.rules(user)?.mfa == MfaMode::Required {
                    PasswordStep::Setup(user)
                } else {
                    PasswordStep::Done(user)
                }
            }
            PasswordCheck::NeedsSecondFactor { account } => {
                self.record(identifier, account)?;
                let user = user_of(account);
                // nex-db asks for a code and the directory says two-step is
                // off (left by an older version stopped while turning it
                // on): the stricter side wins, and the directory is set to
                // match, so the account page and role checks agree.
                if !self.totp_on(user)? {
                    self.set_field(user, "totp", "on")?;
                }
                PasswordStep::Code(user)
            }
            _ => PasswordStep::Refused,
        };
        Ok((step, mark))
    }

    /// As [`check_password`](Self::check_password), with the account's
    /// secrets mark as it stood for the check, for
    /// [`open_session_since`](Self::open_session_since). The mark is read
    /// after the check; when it moved too close to the check's start to
    /// tell which came first, the mark is read again and the password
    /// checked once more against what is there now.
    pub fn check_password_seen(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<(PasswordStep, PasswordChecked), StoreError> {
        self.check_password_seen_as(identifier, password, Class::Unknown)
    }

    /// As [`check_password_seen`](Self::check_password_seen), counted for
    /// `class`.
    pub fn check_password_seen_as(
        &self,
        identifier: &str,
        password: &str,
        class: Class,
    ) -> Result<(PasswordStep, PasswordChecked), StoreError> {
        let started = accounts::now_ms();
        let (step, mark) = self.check_password_marked(identifier, password, class)?;
        #[cfg(test)]
        if let Some(hook) = PASSWORD_CHECKED.with(|h| h.borrow_mut().take()) {
            hook();
        }
        let user = match step {
            PasswordStep::Done(u) | PasswordStep::Code(u) | PasswordStep::Setup(u) => u,
            PasswordStep::Refused => return Ok((step, PasswordChecked::at(0))),
        };
        let seen = self.secrets_changed_ms(user)?;
        if seen < started.saturating_sub(accounts::SECRETS_SLACK_MS) {
            return Ok((step, PasswordChecked(seen, mark)));
        }
        let seen = self.secrets_changed_ms(user)?;
        let (again, mark) = self.check_password_marked(identifier, password, class)?;
        let same = match again {
            PasswordStep::Done(u) | PasswordStep::Code(u) | PasswordStep::Setup(u) => u == user,
            PasswordStep::Refused => false,
        };
        if !same {
            return Ok((PasswordStep::Refused, PasswordChecked::at(seen)));
        }
        Ok((again, PasswordChecked(seen, mark)))
    }

    /// Opens a session for `user` (its password, and its code when it needs
    /// one, already checked), signed in `from` a device and address: the
    /// session cookie's value. Past the account's session cap, its oldest
    /// sessions end.
    ///
    /// The new session's id comes from nex-db itself (`Session::id`), so its
    /// device and address are kept with the right session whatever else signs
    /// in at the same moment.
    pub fn open_session(&self, user: UserId, from: &SignInFrom) -> Result<String, StoreError> {
        self.open_session_on(user, from, None)
    }

    /// As [`open_session`](Self::open_session), bound to `device` when it
    /// names one: the session then holds only while the device proves it
    /// has its key, and is kept with where it signed in from at its first
    /// proof.
    pub fn open_session_on(
        &self,
        user: UserId,
        from: &SignInFrom,
        device: BoundTo,
    ) -> Result<String, StoreError> {
        self.issue(user, from, device, None)?.ok_or_else(|| {
            StoreError::new(StoreErrorKind::Unavailable, "the session was not issued")
        })
    }

    /// Issues the session for [`open_session_on`](Self::open_session_on);
    /// with `mark`, through nex-db's marked issue: `None`, and no session,
    /// when the password or the account's sign-out epoch changed since the
    /// check that made the mark.
    fn issue(
        &self,
        user: UserId,
        from: &SignInFrom,
        device: BoundTo,
        mark: Option<&nex_db::PasswordMark>,
    ) -> Result<Option<String>, StoreError> {
        let account = account_of(user);
        let (spec, lasts) = self.session_spec(user, device)?;
        let auth = self.auth()?;
        let token = match mark {
            Some(mark) => {
                let issued = issue_retrying(|| {
                    self.db
                        .db()
                        .commit(|tx| self.auth_in(tx)?.issue_session_marked(mark, spec))
                })?;
                let Some(token) = issued else {
                    return Ok(None);
                };
                token
            }
            None => issue_retrying(|| auth.issue_session(account, spec))?,
        };
        self.issued(user, &token, from, device, lasts).map(Some)
    }

    /// The session `user` gets, bound to `device` when it names one: its
    /// spec under the account's roles' rules, and how long it lasts.
    fn session_spec(
        &self,
        user: UserId,
        device: BoundTo,
    ) -> Result<(SessionSpec, Duration), StoreError> {
        let account = account_of(user);
        let policy = self.policy();
        let (perms, names) = self.roles_of(account)?;
        let rules = policy.rules_for(names.iter().map(String::as_str));
        // Past the cap, nex-db ends the oldest sessions in the commit that
        // issues this one, so the cap holds however many sign in at once.
        let spec = SessionSpec::new(rules.absolute)
            .map_err(nex)?
            .idle(rules.idle)
            .recheck_after(policy.recheck)
            .max_per_account(rules.max_sessions)
            .payload(&session_payload(perms)?)
            .map_err(nex)?;
        #[cfg(feature = "devices")]
        let spec = match device {
            Some(d) => spec.device(d),
            None => spec,
        };
        #[cfg(not(feature = "devices"))]
        let _ = device;
        Ok((spec, rules.absolute))
    }

    /// What follows a session issued for `user`: its owner kept when it is
    /// bound, where it signed in from kept, and the session cookie's value.
    fn issued(
        &self,
        user: UserId,
        token: &nex_db::Token,
        from: &SignInFrom,
        device: BoundTo,
        lasts: Duration,
    ) -> Result<String, StoreError> {
        #[cfg(feature = "devices")]
        if device.is_some() {
            self.owners.put(session_id(token.as_str()), user);
        }
        #[cfg(not(feature = "devices"))]
        let _ = device;
        if let Validation::Valid(s) = self.auth()?.validate(token.as_str()).map_err(nex)? {
            self.record_session(user, s.id(), identity_id(&s, token.as_str()), from)?;
        }
        Ok(session_cookie(token.as_str(), lasts))
    }

    /// As [`open_session_on`](Self::open_session_on), for a password
    /// `checked` ([`check_password_seen`](Self::check_password_seen)):
    /// `None`, with the new session ended again, when the password changed
    /// or the devices were forgotten since then. A request that checked the
    /// old password never leaves a session the change didn't end.
    pub fn open_session_since(
        &self,
        user: UserId,
        from: &SignInFrom,
        device: BoundTo,
        checked: PasswordChecked,
    ) -> Result<Option<String>, StoreError> {
        // nex-db's mark, when the check was made in this request: the
        // session is issued only while that password still stands.
        let mark = checked.1.filter(|m| m.account() == account_of(user));
        let Some(cookie) = self.issue(user, from, device, mark.as_ref())? else {
            return Ok(None);
        };
        if !self.secrets_moved(user, checked)? {
            return Ok(Some(cookie));
        }
        let token = cookie
            .split_once('=')
            .and_then(|(_, rest)| rest.split(';').next())
            .unwrap_or_default();
        let _ = self.auth()?.revoke(token).map_err(nex)?;
        Ok(None)
    }

    /// Signs `identifier` in with `password`, when no second step is
    /// needed: the session cookie's value. `None` for any refusal, and for
    /// an account that needs a code or two-step set-up first.
    pub fn sign_in(&self, identifier: &str, password: &str) -> Result<Option<String>, StoreError> {
        match self.check_password_seen(identifier, password)? {
            (PasswordStep::Done(user), seen) => {
                self.open_session_since(user, &SignInFrom::default(), None, seen)
            }
            _ => Ok(None),
        }
    }

    /// nex-db's id for the session `token` names, when it is live and
    /// proved: how the account's session list knows `this one`, from the
    /// session itself rather than wasp's record of it, which a stop can
    /// leave missing.
    pub fn session_of(&self, token: &str) -> Result<Option<nex_db::SessionId>, StoreError> {
        match self.auth()?.validate(token).map_err(nex)? {
            Validation::Valid(s) => Ok(Some(s.id())),
            _ => Ok(None),
        }
    }

    /// Ends the session `token` names and deletes wasp's record of it, in
    /// one commit; the cookie value that clears it.
    pub fn sign_out(&self, token: &str) -> Result<String, StoreError> {
        let auth = self.auth()?;
        // The session's id names its record. Validating first raises
        // nex-db's alarm for a decoy, as its own revoke would.
        match auth.validate(token).map_err(nex)? {
            Validation::Valid(s) => {
                let _ = self.revoke_with_record(token, &s)?;
            }
            // Live, but not proved here: ended, and its record goes in the
            // sweep.
            Validation::ProofNeeded => {
                let _ = auth.revoke(token).map_err(nex)?;
            }
            // Nothing live to end.
            _ => {}
        }
        Ok(clear_cookie())
    }
}

/// What a realm is opened with: the lockout `l` sets, and nex-db's own
/// limit on listing sessions and keys, which counts each account apart.
/// The security page has its own limits on top (`auth.lockout.security_loads`,
/// `auth.session.page_sessions`, `page_keys`).
fn realm_policy(l: &crate::policy::Lockout) -> nex_db::RealmPolicy {
    nex_db::RealmPolicy::new().lockout(l.attempts, l.window, l.duration)
}

/// The value that clears the session cookie.
pub fn clear_session_cookie() -> String {
    clear_cookie()
}

fn clear_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
}

/// The value of the cookie `want` in a `Cookie` header, when it appears once.
pub fn cookie<'a>(header: &'a [u8], want: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(header).ok()?;
    let mut found = None;
    for pair in text.split(';') {
        // A cookie set without `=` (another script's flag) is not ours.
        let Some((name, value)) = pair.trim().split_once('=') else {
            continue;
        };
        if name == want {
            if found.is_some() {
                return None; // planted twice: never pick one
            }
            found = Some(value);
        }
    }
    found
}

/// An account id as 32 lowercase hex digits.
fn hex_of(account: nex_db::AccountId) -> String {
    format!("{:032x}", u128::from_be_bytes(*account.as_bytes()))
}

/// The account id 32 hex digits spell.
fn account_of_hex(hex: &str) -> Option<nex_db::AccountId> {
    if hex.len() != 32 {
        return None;
    }
    let n = u128::from_str_radix(hex, 16).ok()?;
    Some(nex_db::AccountId::from_bytes(n.to_be_bytes()))
}

fn account_of(user: UserId) -> nex_db::AccountId {
    nex_db::AccountId::from_bytes(user.0.to_be_bytes())
}

fn user_of(account: nex_db::AccountId) -> UserId {
    UserId(u128::from_be_bytes(*account.as_bytes()))
}

fn session_id(token: &str) -> SessionId {
    let digest = crypt_io::hash::blake3(token.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    SessionId(u128::from_le_bytes(b))
}

/// What a new session carries inside nex-db: its permissions (8 bytes),
/// then 16 random bytes that are its id for the life of the session.
fn session_payload(perms: PermSet) -> Result<[u8; 24], StoreError> {
    let random = crypt_io::generate_key().map_err(|e| {
        StoreError::new(
            StoreErrorKind::Unavailable,
            format!("random session id: {e}"),
        )
    })?;
    let mut payload = [0u8; 24];
    payload[..8].copy_from_slice(&perms.0.to_le_bytes());
    payload[8..].copy_from_slice(&random[..16]);
    Ok(payload)
}

/// The id wasp knows session `s` by: the random one in its payload, which
/// stays when the token is replaced, never leaves the server, and can't be
/// worked out from the cookie. A session issued before it was there is
/// known by its token's digest, as it always was (such a session is never
/// replaced).
fn identity_id(s: &nex_db::Session, token: &str) -> SessionId {
    lasting_id(s).unwrap_or_else(|| session_id(token))
}

/// The random id in session `s`'s payload, when it has one.
fn lasting_id(s: &nex_db::Session) -> Option<SessionId> {
    let b = <[u8; 16]>::try_from(s.payload().get(8..24)?).ok()?;
    Some(SessionId(u128::from_le_bytes(b)))
}

/// The session cookie for `token`, for `life`.
fn session_cookie(token: &str, life: Duration) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        life.as_secs()
    )
}

fn unix(t: SystemTime) -> Option<u64> {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// What a session may do now, as [`NexAuth::rights`] found it.
#[derive(Debug, PartialEq, Eq)]
enum Rights {
    /// Its permissions and standing.
    Known(PermSet, Standing),
    /// Its account is banned.
    Banned,
    /// Its account is gone, or it was just signed out.
    Ended,
    /// The store cannot answer: never the last answer instead.
    Unavailable,
}

impl NexAuth {
    /// What `session` (`id`, from `token`) may do now. A member's rights:
    /// the permissions written at sign-in until the first recheck, then the
    /// account's roles and standing as read at most one recheck ago, or
    /// since its last change here. Rights beyond a member's are read from
    /// the store on every request, so a lower level or a suspension holds
    /// at the next one.
    fn rights(
        &self,
        auth: &nex_db::Auth<'_>,
        session: &nex_db::Session,
        id: SessionId,
        token: &str,
    ) -> Rights {
        let account = session.account();
        let recheck = self.policy().recheck;
        let due = session
            .recheck_at()
            .is_some_and(|at| SystemTime::now() >= at);
        // Changed here since: what the sign-in gave is old.
        let touched = !due && self.checked.touched(user_of(account), recheck);
        let known = if due || touched {
            self.checked.get(id, recheck)
        } else {
            let perms = session
                .payload()
                .get(..8)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map_or(PermSet::NONE, |b| PermSet(u64::from_le_bytes(b)));
            Some((perms, Standing::Good))
        };
        if let Some((perms, standing)) = known
            && !staff(perms)
        {
            return Rights::Known(perms, standing);
        }
        let mark = self.checked.mark();
        let standing = match auth.standing(account) {
            Ok(Some(nex_db::Standing::Banned { .. })) => return Rights::Banned,
            Ok(Some(nex_db::Standing::Suspended { until, .. })) => Standing::Suspended {
                until: until.and_then(unix),
            },
            Ok(Some(_)) => Standing::Good,
            Ok(None) => return Rights::Ended,
            Err(_) => return Rights::Unavailable,
        };
        let Ok((perms, names)) = self.roles_of(account) else {
            return Rights::Unavailable;
        };
        // Two-step sign-in now required of a role the account holds, and
        // not set up: signed out, to set it up at the next sign-in. Asked at
        // every read of the roles, so a role is never used without it.
        let rules = self.policy().rules_for(names.iter().map(String::as_str));
        if rules.mfa == MfaMode::Required {
            match self.totp_on(user_of(account)) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = auth.revoke(token);
                    return Rights::Ended;
                }
                Err(_) => return Rights::Unavailable,
            }
        }
        if due || touched {
            self.checked.put(mark, id, perms, standing, recheck);
        }
        Rights::Known(perms, standing)
    }
}

impl Authenticator for NexAuth {
    fn authenticate(
        &self,
        request: RequestView<'_>,
        _profile: &Profile,
        out: &mut AuthOut,
    ) -> Authentication {
        let _client: Option<IpAddr> = request.trip().client;
        // A program: judged by its key alone, whatever cookie it sends.
        if let Some(key) = request.head().header("authorization").and_then(bearer) {
            return self.authenticate_key(key, out);
        }
        let header = request.head().header("cookie");
        let guest = |out: &mut AuthOut| {
            // A guest's binding is the pre-session cookie, when it is one.
            let pre = header
                .and_then(|h| cookie(h, PRE_COOKIE))
                .filter(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()));
            out.keep(NexToken::new(pre.map_or(&[][..], str::as_bytes)));
            Authentication::Identified(Identity::guest())
        };
        let Some(token) = header.and_then(|h| cookie(h, SESSION_COOKIE)) else {
            return guest(out);
        };
        let Ok(auth) = self.auth() else {
            return Authentication::Unavailable;
        };
        let session = match auth.validate(token) {
            Ok(Validation::Valid(s)) => s,
            // Bound to a device whose proof is not fresh: a guest for now,
            // the cookie kept, and the page's script told to prove it.
            Ok(Validation::ProofNeeded) => {
                let a = guest(out);
                out.set_cookie(prove_cookie().as_bytes());
                return a;
            }
            // Replaced by a newer token at a device's proof. The cookie is
            // left alone: this may be the browser's own request, sent just
            // before the new token arrived, and clearing it here could undo
            // the new one. A guest, and the page's script told to prove,
            // which shows it again with the new token. A copy elsewhere
            // can't prove, and stays a guest.
            Ok(Validation::Revoked {
                reason: nex_db::RevokeReason::Rotated,
            }) => {
                let a = guest(out);
                out.set_cookie(prove_cookie().as_bytes());
                return a;
            }
            Ok(_) => {
                let a = guest(out);
                out.set_cookie(clear_cookie().as_bytes());
                return a;
            }
            // The store cannot answer: neither a guest nor signed in (503),
            // nothing cleared.
            Err(_) => return Authentication::Unavailable,
        };
        let account = session.account();
        let id = identity_id(&session, token);
        let (perms, standing) = match self.rights(&auth, &session, id, token) {
            Rights::Known(perms, standing) => (perms, standing),
            Rights::Banned => {
                out.set_cookie(clear_cookie().as_bytes());
                return Authentication::Refused(wasp_core::Refusal::status(403));
            }
            Rights::Ended => {
                let a = guest(out);
                out.set_cookie(clear_cookie().as_bytes());
                return a;
            }
            Rights::Unavailable => return Authentication::Unavailable,
        };
        let user = user_of(account);
        let session = id;
        out.keep(NexToken::new(&session.0.to_le_bytes()));
        // Only a session cookie reaches the account and admin pages.
        let perms = PermSet(perms.0 | SESSION.0);
        Authentication::Identified(Identity::user(user, session, perms).with_standing(standing))
    }
}

/// The key in an `Authorization: Bearer <key>` field; `Some("")` for a
/// bearer field without a usable key (it counts as a bad key), `None` for
/// any other scheme.
fn bearer(field: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(field).ok()?.trim();
    let (scheme, rest) = text.split_once(' ').unwrap_or((text, ""));
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let key = rest.trim();
    let usable = !key.is_empty() && key.len() <= 512 && key.bytes().all(|b| b.is_ascii_graphic());
    Some(if usable { key } else { "" })
}

impl NexAuth {
    /// A request with an API key: its account, with the account's roles cut
    /// down to the key's scopes; a guest marked as such when the key does
    /// not count.
    fn authenticate_key(&self, key: &str, out: &mut AuthOut) -> Authentication {
        let refused = |out: &mut AuthOut, via: Via| {
            out.keep(NexToken::by_key(via));
            Authentication::Identified(Identity::guest())
        };
        let Ok(auth) = self.auth() else {
            return Authentication::Unavailable;
        };
        let (account, id, scopes) = match auth.validate_api_key(key) {
            Ok(nex_db::ApiKeyCheck::Valid {
                account,
                id,
                scopes,
            }) => (account, id, Scopes::of_stored(&scopes)),
            // A disabled or banned account: nex-db stops its keys itself
            // and doesn't say which, so both get the disabled answer (403).
            Ok(nex_db::ApiKeyCheck::Blocked) => return refused(out, Via::KeyRefused),
            Ok(_) => return refused(out, Via::BadKey),
            Err(_) => return Authentication::Unavailable,
        };
        let session = keys::key_session(id);
        // The account's standing and roles, read on every request with a
        // key: a ban, a disable or a removed role stops its keys at once.
        match auth.standing(account) {
            Ok(Some(nex_db::Standing::Banned { .. })) => {
                return Authentication::Refused(wasp_core::Refusal::status(403));
            }
            // Disabled by an administrator.
            Ok(Some(nex_db::Standing::Suspended { .. })) => {
                return refused(out, Via::KeyRefused);
            }
            // Locked out by wrong passwords: the key still works, so no
            // one can stop an account's programs by failing to sign in.
            Ok(Some(_)) => {}
            Ok(None) => return refused(out, Via::BadKey),
            Err(_) => return Authentication::Unavailable,
        }
        let Ok((perms, _)) = self.roles_of(account) else {
            return Authentication::Unavailable;
        };
        out.keep(NexToken::by_key(Via::Key(scopes)));
        let perms = PermSet(perms.0 & scopes.perms().0);
        Authentication::Identified(Identity::user(user_of(account), session, perms))
    }
}

#[cfg(test)]
mod tests {
    /// An administrator, signed in: the site, the account and its token.
    fn signed_in_admin() -> (super::NexAuth, wasp_core::UserId, String) {
        use super::{Added, NexAuth, NexDb};
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        let (email, password) = ("ann@example.com", "a long password here");
        let Added::Made(user) = auth
            .add_account(email, "Ann", "admin", Some(password))
            .expect("add")
        else {
            panic!("not made");
        };
        let cookie = auth.sign_in(email, password).expect("sign in").expect("in");
        let token = cookie
            .split_once('=')
            .and_then(|(_, rest)| rest.split(';').next())
            .expect("token")
            .to_owned();
        (auth, user, token)
    }

    #[test]
    fn admin_rights_are_read_at_every_request() {
        use super::{Rights, account_of, identity_id};
        let admin = crate::site_nex::ADMIN;
        let (auth, user, token) = signed_in_admin();
        let a = auth.auth().expect("auth");
        let Ok(nex_db::Validation::Valid(session)) = a.validate(&token) else {
            panic!("valid");
        };
        let id = identity_id(&session, &token);
        let Rights::Known(perms, _) = auth.rights(&a, &session, id, &token) else {
            panic!("known");
        };
        assert!(perms.contains(admin));
        // Made a member by another tool: no session ended, nothing told.
        let member = auth.role_ids(&[super::MEMBER_ROLE]).expect("role");
        a.assign_roles(account_of(user), &member).expect("roles");
        let Rights::Known(perms, _) = auth.rights(&a, &session, id, &token) else {
            panic!("known");
        };
        assert!(!perms.contains(admin), "the next request has the new roles");
        assert!(!auth.may_admin(user).expect("read"));
        let refused = auth
            .add_account_by(
                Some(user),
                "bo@example.com",
                "Bo",
                "admin",
                Some("a long password here"),
            )
            .expect("add");
        assert_eq!(refused, super::Added::Refused);
        assert!(auth.known("bo@example.com").expect("read").is_none());
    }

    #[test]
    fn a_suspension_holds_at_the_next_admin_request() {
        use super::{Rights, account_of, identity_id};
        let (auth, user, token) = signed_in_admin();
        let a = auth.auth().expect("auth");
        let Ok(nex_db::Validation::Valid(session)) = a.validate(&token) else {
            panic!("valid");
        };
        let id = identity_id(&session, &token);
        a.set_standing(
            account_of(user),
            nex_db::Standing::Suspended {
                until: None,
                reason: 7,
            },
            None,
        )
        .expect("suspended");
        assert!(matches!(
            auth.rights(&a, &session, id, &token),
            Rights::Known(_, wasp_core::Standing::Suspended { .. })
        ));
        assert!(!auth.may_admin(user).expect("read"));
    }

    #[test]
    fn a_read_from_before_a_change_is_not_kept() {
        use super::{Checked, SessionId, Standing};
        let checked = Checked::default();
        let (id, wait) = (SessionId(7), std::time::Duration::from_secs(60));
        let mark = checked.mark();
        checked.changed(super::UserId(1));
        checked.put(mark, id, crate::site_nex::ADMIN, Standing::Good, wait);
        assert!(checked.get(id, wait).is_none());
        let mark = checked.mark();
        checked.put(mark, id, crate::site_nex::MEMBER, Standing::Good, wait);
        assert!(checked.get(id, wait).is_some());
        checked.changed(super::UserId(1));
        assert!(
            checked.get(id, wait).is_none(),
            "a change clears what was kept"
        );
        assert!(checked.touched(super::UserId(1), wait));
        assert!(!checked.touched(super::UserId(2), wait));
    }

    #[test]
    fn a_running_site_never_says_restore_a_backup_for_a_damaged_key() {
        // What nex-db answers for a damaged key slot while it runs
        // (`Unreadable` since 0.9.56), and what it answered before.
        let what = "an account record whose data key is missing (the data key file is damaged)";
        let damaged = nex_db::Error::Unreadable { what, at: 0 };
        let older = nex_db::Error::Corrupt { what, at: 0 };
        assert!(super::record_unreadable(&damaged) && super::record_unreadable(&older));
        let lines = [
            super::open_words(&damaged),
            super::open_words(&nex_db::Error::KeyUnavailable),
            super::nex(nex_db::Error::KeyUnavailable).to_string(),
            super::corrupt_sign_in_line("users", &damaged),
            super::damaged_line("bob@example.com", "users", &super::open_words(&damaged)),
            super::open_words(&older),
            super::nex(older).to_string(),
            super::nex(damaged).to_string(),
        ];
        for line in &lines {
            assert!(!line.contains("Restore"), "{line}");
            assert!(!line.contains("stays closed"), "{line}");
            assert!(
                line.contains("the site keeps running; don't restore a backup"),
                "{line}"
            );
        }
        assert!(lines[0].starts_with("NEX-1019: an account record whose data key is missing"));
        assert!(lines[5].starts_with("NEX-1007: an account record whose data key is missing"));
        assert!(lines[0].contains("failed a check at 0"));
        assert!(lines[1].starts_with("NEX-1005: "));
        // Every other error keeps nex-db's words.
        let invalid = nex_db::Error::Invalid {
            field: "f",
            reason: "r",
        };
        assert_eq!(super::open_words(&invalid), invalid.to_string());
    }

    use super::bearer;
    use super::{NexDb, Upgrading, upgrading};
    use std::time::Duration;

    #[test]
    fn a_damaged_copy_never_counts_as_the_site_refusing_to_start() {
        let dir = std::env::temp_dir().join(format!("wasp-copy-refusal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nex = dir.join("nex");
        let db = NexDb::open(&nex).expect("open");
        let auth = super::NexAuth::new(db.clone());
        for i in 0..20 {
            auth.add_account(&format!("a{i}@example.com"), "A", "member", None)
                .expect("account");
        }
        drop(auth);
        db.close(Duration::from_secs(5)).expect("closed");
        // A record three quarters into the log damaged, whole ones after it.
        let mut segments: Vec<_> = std::fs::read_dir(nex.join("core/log"))
            .expect("log")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && std::fs::metadata(p).map_or(0, |m| m.len()) > 4096)
            .collect();
        segments.sort();
        let segment = segments.last().expect("a log segment").clone();
        let mut bytes = std::fs::read(&segment).expect("segment");
        let at = bytes.len() * 3 / 4;
        bytes[at] ^= 0xff;
        std::fs::write(&segment, &bytes).expect("damage");
        super::refused_none();
        let refused = NexDb::open_restored(&nex, None).expect_err("damaged");
        assert!(refused.is_damage(), "{refused}");
        assert_eq!(super::refusal(), None, "a copy's refusal");
        let refused = NexDb::open_keyed(&nex, Duration::ZERO, None).expect_err("damaged");
        assert!(refused.is_damage(), "{refused}");
        assert_eq!(super::refusal(), Some("database-log-damaged"));
        super::refused_none();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restore_to_before_an_account_was_removed_brings_back_none_of_its_access() {
        #[cfg(feature = "devices")]
        use super::account_of;
        use super::{Added, NexAuth};
        let dir = std::env::temp_dir().join(format!("wasp-nex-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = NexAuth::new(db.clone());
        let (email, password) = ("gone@example.com", "a long password here");
        let Added::Made(user) = auth
            .add_account(email, "Gone", "member", Some(password))
            .expect("add")
        else {
            panic!("not made");
        };
        let cookie = auth.sign_in(email, password).expect("sign in").expect("in");
        let token = cookie
            .split_once('=')
            .and_then(|(_, rest)| rest.split(';').next())
            .expect("token")
            .to_owned();
        let scopes = super::Scopes::parse(["account:read"]).expect("scopes");
        let key = auth
            .create_api_key(user, "key", scopes, 30)
            .expect("key")
            .expect("made")
            .text
            .clone();
        #[cfg(feature = "devices")]
        let device = nex_db::DeviceKey::ed25519(&[
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ])
        .expect("device key");
        #[cfg(feature = "devices")]
        auth.auth()
            .expect("auth")
            .bind_device(account_of(user), &device)
            .expect("bound");
        // A backup that finishes, then the account goes, then a backup is
        // cut short: a restore goes back to the one from before. Its passes
        // run with the backup tests', one at a time.
        let _one = crate::backup::tests::VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(crate::backup::back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        auth.remove(user).expect("removed");
        crate::backup::make(&db, &to).expect("made");
        std::fs::write(to.join(crate::backup::RUNNING), "1\n").expect("cut short");
        let said = crate::backup::restore(&to, &dir.join("restored"), None)
            .expect("restored")
            .said;
        assert!(said.contains("cut short"), "{said}");
        let back =
            NexDb::open_keyed(&dir.join("restored/nex"), Duration::ZERO, None).expect("reopen");
        let restored = NexAuth::new(back.clone());
        {
            let a = restored.auth().expect("auth");
            assert!(
                !matches!(a.validate(&token), Ok(nex_db::Validation::Valid(_))),
                "its session is gone"
            );
            assert!(
                !matches!(
                    a.validate_api_key(&key),
                    Ok(nex_db::ApiKeyCheck::Valid { .. })
                ),
                "its key is gone"
            );
            #[cfg(feature = "devices")]
            assert!(
                a.devices(account_of(user)).map_or(true, |d| d.is_empty()),
                "its device is gone"
            );
        }
        assert!(
            restored.known(email).expect("known").is_none(),
            "email free"
        );
        assert!(matches!(
            restored
                .add_account(email, "New", "member", Some(password))
                .expect("add"),
            Added::Made(_)
        ));
        drop(restored);
        drop(back);
        drop(auth);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An administrator's change runs from its check to its write with no
    /// lower level of that administrator in between: once the lower level is
    /// answered, nothing that administrator started is still to land.
    #[test]
    fn no_change_by_an_administrator_lands_after_its_lower_level_is_answered() {
        use super::{Added, NexAuth};
        use std::sync::{Arc, Barrier};
        const PASSWORD: &str = "a long password here";
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        let Added::Made(x) = auth
            .add_account("x@example.com", "Xena", "admin", Some(PASSWORD))
            .expect("add")
        else {
            panic!("not made");
        };
        let mut before = 0;
        for round in 0..40 {
            assert!(auth.set_level(x, "admin").expect("level"));
            let email = format!("made{round}@example.com");
            let start = Arc::new(Barrier::new(2));
            let adding = {
                let (auth, start, email) = (auth.clone(), Arc::clone(&start), email.clone());
                std::thread::spawn(move || {
                    if round % 2 == 0 {
                        // Lowered while it is between its check and its write.
                        let start = Arc::clone(&start);
                        super::accounts::ADMIN_CHECKED.with(|f| {
                            *f.borrow_mut() = Some(Box::new(move || {
                                start.wait();
                                std::thread::sleep(Duration::from_millis(20));
                            }));
                        });
                    } else {
                        start.wait();
                    }
                    auth.add_account_by(Some(x), &email, "", "admin", Some(PASSWORD))
                        .expect("add")
                })
            };
            start.wait();
            assert!(auth.set_level(x, "member").expect("lowered"));
            let answered = auth.known(&email).expect("read").is_some();
            let added = adding.join().expect("thread");
            let landed = auth.known(&email).expect("read").is_some();
            assert!(
                answered || !landed,
                "round {round}: made after the lower level was answered ({added:?})"
            );
            if answered {
                before += 1;
            }
        }
        // The pause rounds all land before the lower level, which waits.
        assert!(before >= 20, "{before} of 40 made before the lower level");
    }

    /// What a restore to before a lower level brings back.
    #[test]
    fn a_restore_to_before_a_lower_level_keeps_the_account_lowered() {
        use super::{Added, NexAuth};
        let dir = std::env::temp_dir().join(format!("wasp-nex-lowered-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let auth = NexAuth::new(db.clone());
        let (email, password) = ("low@example.com", "a long password here");
        let Added::Made(user) = auth
            .add_account(email, "Low", "admin", Some(password))
            .expect("add")
        else {
            panic!("not made");
        };
        let cookie = auth.sign_in(email, password).expect("sign in").expect("in");
        let token = cookie
            .split_once('=')
            .and_then(|(_, r)| r.split(';').next())
            .expect("token")
            .to_owned();
        let _one = crate::backup::tests::VERIFYING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let to = dir.join("backup");
        let none = crate::originals::OriginalStores::default();
        assert!(crate::backup::back_up_once(&db, &to, None, &Vec::new(), &none).finished);
        assert!(auth.set_level(user, "member").expect("lowered"));
        crate::backup::make(&db, &to).expect("made");
        std::fs::write(to.join(crate::backup::RUNNING), "1\n").expect("cut short");
        crate::backup::restore(&to, &dir.join("restored"), None).expect("restored");
        let back =
            NexDb::open_keyed(&dir.join("restored/nex"), Duration::ZERO, None).expect("reopen");
        let restored = NexAuth::new(back.clone());
        let live = matches!(
            restored.auth().expect("auth").validate(&token),
            Ok(nex_db::Validation::Valid(_))
        );
        let admin = restored.may_admin(user).expect("read");
        assert!(!live, "its session stays ended");
        assert!(!admin, "an administrator again after the restore");
    }

    #[test]
    fn the_content_listing_finds_a_post_under_two_slugs_and_a_draft_never_published() {
        let db = NexDb::open_temporary().expect("open");
        let store = super::NexStore::new(db.clone());
        let content = db.db().content();
        for slug in ["old-name", "new-name", "other"] {
            let title = if slug == "other" { "Other" } else { "Hello" };
            content
                .put(
                    nex_db::Entity::new("post")
                        .site(super::SITE)
                        .path(format!("/{slug}"))
                        .field("slug", slug)
                        .field("title", title),
                )
                .expect("put");
        }
        let listed = store.listing().expect("list");
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|e| !e.draft_differs));
        let rid = content
            .resolve(super::SITE, "/other")
            .expect("resolve")
            .expect("there")
            .entity();
        content
            .save_draft(rid, nex_db::Patch::new().set("title", "Other, edited"))
            .expect("draft");
        let listed = store.listing().expect("list");
        let other = listed.iter().find(|e| e.slug == "other").expect("other");
        assert!(other.draft_differs, "{other:?}");
        assert_eq!(other.title, "Other", "what is published");
        assert_eq!(
            listed.iter().filter(|e| e.title == "Hello").count(),
            2,
            "one post under two slugs"
        );
    }

    /// A listing's record as a build before owners and statuses writes it:
    /// every field but `state` and `owner`.
    fn put_as_an_older_build(content: &nex_db::Content<'_>, slug: &str, draft: bool) {
        content
            .put(
                nex_db::Entity::new("listing")
                    .site(super::SITE)
                    .path(format!("/listing/{slug}"))
                    .field("slug", slug)
                    .field("title", "Boat")
                    .field("body", "Body.")
                    .field("status", if draft { "draft" } else { "" }),
            )
            .expect("put");
    }

    fn listing(slug: &str, status: &str) -> crate::content::Stored {
        crate::content::Stored {
            kind: "listing".into(),
            slug: slug.into(),
            title: "Boat".into(),
            summary: String::new(),
            body: "Body.".into(),
            date: String::new(),
            meta: crate::content::Meta::default(),
            fields: Vec::new(),
            publish: crate::content::Publish {
                draft: !crate::content::status_public(status),
                owner: "42".into(),
                status: status.into(),
                ..crate::content::Publish::default()
            },
        }
    }

    fn read(store: &super::NexStore) -> Vec<(String, bool, String, String)> {
        use crate::content::ContentStore as _;
        let mut got: Vec<_> = store
            .load()
            .expect("load")
            .into_iter()
            .map(|s| (s.slug, s.publish.draft, s.publish.status, s.publish.owner))
            .collect();
        got.sort();
        got
    }

    #[test]
    fn a_listing_from_before_statuses_reads_its_status_from_its_draft_mark() {
        let db = NexDb::open_temporary().expect("open");
        let store = super::NexStore::new(db.clone()).with_kinds(vec!["listing".into()]);
        let content = db.db().content();
        put_as_an_older_build(&content, "hidden", true);
        put_as_an_older_build(&content, "shown", false);
        // No status and no owner: the status comes from the draft mark
        // (draft or live, when the entry is prepared), the owner is none.
        assert_eq!(
            read(&store),
            [
                ("hidden".into(), true, String::new(), String::new()),
                ("shown".into(), false, String::new(), String::new()),
            ]
        );
    }

    #[test]
    fn an_older_builds_draft_mark_wins_over_the_status_after_a_rollback() {
        use crate::content::ContentStore as _;
        let db = NexDb::open_temporary().expect("open");
        let store = super::NexStore::new(db.clone()).with_kinds(vec!["listing".into()]);
        for (slug, status) in [
            ("sold", "sold"),
            ("review", "review"),
            ("pending", "pending"),
            ("removed", "removed"),
        ] {
            store.put(&listing(slug, status)).expect(slug);
        }
        // Rolled back: the older build edits by its draft mark alone and
        // leaves `state` and `owner` as they were.
        let content = db.db().content();
        let edit = |slug: &str, draft: bool| {
            let rid = content
                .resolve(super::SITE, &format!("/listing/{slug}"))
                .expect("resolve")
                .expect("there")
                .entity();
            super::update_now(
                db.db(),
                rid,
                &nex_db::Patch::new()
                    .set("title", "Boat, edited")
                    .set("status", if draft { "draft" } else { "" }),
            )
            .expect("edit");
        };
        edit("sold", true); // taken off the site
        edit("review", false); // put on the site
        edit("pending", false); // edited, still on the site
        edit("removed", true); // edited, still off
        // Back on this build: an entry whose draft mark disagrees with its
        // status reads by the mark; one that agrees keeps its status.
        assert_eq!(
            read(&store),
            [
                ("pending".into(), false, "pending".into(), "42".into()),
                ("removed".into(), true, "removed".into(), "42".into()),
                ("review".into(), false, String::new(), "42".into()),
                ("sold".into(), true, String::new(), "42".into()),
            ]
        );
    }

    #[test]
    fn a_status_a_later_build_wrote_keeps_its_entry_off_and_the_site_up() {
        use crate::content::{ContentStore as _, Fields, Manifest};
        let db = NexDb::open_temporary().expect("open");
        let store = super::NexStore::new(db).with_kinds(vec!["listing".into()]);
        store.put(&listing("fine", "live")).expect("fine");
        store.put(&listing("later", "expired")).expect("later");
        let conf =
            wasp_core::suite::config::Config::from_text("[content.kind.listing]\nowners = true\n")
                .expect("toml");
        let m = Manifest::open_with(
            std::sync::Arc::new(store),
            "",
            false,
            Fields::from_config(&conf).expect("fields"),
        )
        .expect("the site opens");
        assert!(m.find("fine").is_some());
        assert!(m.find("later").is_none() && m.find_any("later").is_some_and(|e| e.draft));
    }

    #[test]
    fn the_content_list_registry_never_keeps_a_database_open() {
        let db = NexDb::open_temporary().expect("open");
        let store = super::NexStore::new(db.clone());
        super::register_content("registry-test", &store);
        assert!(super::content_store_named("registry-test").is_some());
        drop(store);
        db.close(Duration::from_secs(5))
            .expect("closes with the store registered");
        assert!(super::content_store_named("registry-test").is_none());
    }

    #[test]
    fn a_damaged_store_is_refused_with_copy_first_steps() {
        let dir = std::env::temp_dir().join(format!("wasp-nex-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = dir.join("nex");
        drop(NexDb::open(&db).expect("open"));
        let mut runs = Vec::new();
        let mut todo = vec![db.clone()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).expect("read").flatten() {
                let p = e.path();
                if p.is_dir() {
                    todo.push(p);
                } else if p.extension().is_some_and(|x| x == "sst") {
                    runs.push(p);
                }
            }
        }
        assert!(!runs.is_empty(), "no sorted run to damage");
        for run in &runs {
            let mut bytes = std::fs::read(run).expect("run");
            let n = bytes.len().min(16);
            bytes[..n].fill(0);
            std::fs::write(run, bytes).expect("damage");
        }
        // Runs damaged with no other run beside them: NEX-1018, copy-first.
        let refused = NexDb::open(&db).expect_err("a damaged store opens");
        let said = refused.to_string();
        assert!(
            said.contains("damaged store") && said.contains("copy the whole folder first"),
            "{said}"
        );
        for run in &runs {
            assert!(run.exists(), "a refused open removed {}", run.display());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_start_waits_while_the_database_is_upgraded() {
        let db = NexDb::open_temporary().expect("open");
        let dir = db.temporary.as_ref().expect("temporary").0.clone();
        // The folder outlives this handle while the test holds `keep`.
        let keep = db.temporary.clone();
        db.close(Duration::from_secs(5)).expect("close");
        let marker = Upgrading::begin(&dir).expect("marker");
        // This process wrote it: its own opens go ahead.
        assert_eq!(upgrading(&dir), None);
        assert!(
            Upgrading::begin(&dir).is_err(),
            "a second upgrader is refused"
        );
        drop(marker);
        assert!(!dir.join("UPGRADING").exists());
        // Another process's marker, still locked: a start waits for it and
        // gives up after its wait.
        std::fs::write(dir.join("UPGRADING"), "1").expect("write");
        let other = std::fs::File::open(dir.join("UPGRADING")).expect("open");
        other.lock().expect("lock");
        let err = NexDb::open_waiting(&dir, Duration::from_millis(300)).expect_err("waits");
        assert!(err.to_string().contains("being upgraded"), "{err}");
        // It ended: the marker it left is ignored.
        drop(other);
        assert_eq!(upgrading(&dir), None);
        NexDb::open_waiting(&dir, Duration::ZERO)
            .expect("open after the upgrade")
            .close(Duration::from_secs(5))
            .expect("close");
        drop(keep);
    }

    #[test]
    fn a_bearer_field_gives_its_key_and_other_schemes_nothing() {
        assert_eq!(bearer(b"Bearer abc.DEF-1"), Some("abc.DEF-1"));
        assert_eq!(bearer(b"  bearer   abc  "), Some("abc"));
        assert_eq!(bearer(b"BEARER abc"), Some("abc"));
        // A bearer field without a usable key counts as a bad key.
        assert_eq!(bearer(b"Bearer"), Some(""));
        assert_eq!(bearer(b"Bearer a b"), Some(""));
        assert_eq!(bearer("Bearer caf\u{e9}".as_bytes()), Some(""));
        assert_eq!(
            bearer(format!("Bearer {}", "k".repeat(513)).as_bytes()),
            Some("")
        );
        // Another scheme is not a key: the cookie decides.
        assert_eq!(bearer(b"Basic dTpw"), None);
        assert_eq!(bearer(b"Bearerabc"), None);
        assert_eq!(bearer(b"\xff"), None);
    }
}
