//! The admin socket: account changes while the site runs, from the `wasp`
//! command on the same machine, so setting a password or an email needs
//! no stop.
//!
//! A Unix socket (`admin.socket`, default `run/admin.sock`, relative to the
//! folder the site runs in) inside a folder only the site's own account may
//! open: mode 700 and owned by that account, or the socket is not opened.
//! Each connection carries one request, a line of JSON, and gets one line
//! back.
//!
//! | `op` | fields | does |
//! |---|---|---|
//! | `ping` | | answers that the site runs |
//! | `status` | | the running process's numbers: a JSON object in the message (`version`, `uptime_s`, `memory`, `peak`, `per_minute`, `total`, `p50_ms`, `p99_ms`, `last_start`; a number the system doesn't give is left out), and what the database holds in memory (`db_routes_cached`, `db_entries_cached`, `db_search_documents`, `db_search_words`, `db_snapshot_keys`, `db_snapshot_bytes`, `db_sessions`, `db_stores`, `db_store_held_bytes`, `db_store_write_buffer_bytes`, `db_store_cache_bytes`, `db_store_index_bytes`, `db_store_compaction_bytes`, `db_store_runs`, `db_store_retired_runs`, `db_ship_buffer_bytes`, `db_feed_commits`, `db_feed_bytes`, `db_budget_bytes`, `db_budget_held_bytes`, `db_entry_cache_bytes`, `db_route_cache_bytes`), and how full the disks are in whole percent (`disk_data_pct`, `disk_files_pct`, `disk_backup_pct`), and the backups that failed in a row, whether the last failure needs a person, and the files the last backup held from deletion with the stores that hold them (`backup_failures`, `backup_needs_person`, `backup_files_held`, and `backup_held_stores` while any are held) |
//! | `password` | `account`, `password`, `realm`? | as `wasp password` |
//! | `email` | `account`, `new`, `realm`? | gives the account a new email |
//! | `account_add` | `account`, `password`, `name`?, `level`?, `realm`? | makes an account (`member` when no level is given) |
//! | `account_remove` | `account`, `realm`? | removes an account, as the admin page does, and says how many of its session records are left for `account_cleanup` when a later commit of the removal failed |
//! | `account_list` | `match`?, `realm`? | the realm's account emails, one a line (those holding `match` when given) |
//! | `account_held` | `realm`? | the accounts waiting to be confirmed before they may post, one a line |
//! | `account_approve` | `account`, `realm`? | lets a waiting account post, as **Approve** on the admin page does |
//! | `account_cleanup` | `clear`?, `many`?, `realm`? | counts the records of accounts that no longer exist (`wasp account cleanup`); with `clear` (`true`) clears them too, but not when no directory entry has an account, nor more than 20 directory entries that are also more than a tenth of the realm's, unless `many` (`true`) |
//! | `content_list` | `site`? | every entry the content store keeps, read only: a count line (`entries`, `same_title`, `same_slug`, `drafts_unpublished`), then one line each (kind, path, status, whether a saved draft differs from what is published, title) |
//! | `account_repair` | `account`, `realm`? | lists an account the admin page can't see because an earlier version stopped while making it, so it can be removed or given a password |
//! | `pictures_sweep` | `realm`? | removes the realm's pictures no entry shows that have gone unshown for a day (`wasp pictures sweep`), and says what it did |
//! | `originals_add` | `path`, `realm`? | keeps the file at `path` (read by the site's own account) as an original, byte for byte (`wasp originals add`) |
//! | `originals_list` | `realm`? | every original, the newest first: key, type, bytes, when added, and when deleted |
//! | `originals_delete` | `key`, `realm`? | deletes an original: hidden at once, removed 30 days later |
//! | `originals_restore` | `key`, `realm`? | brings back a deleted original within its 30 days |
//! | `originals_sweep` | `realm`? | removes the originals deleted more than 30 days ago and files no record names |
//! | `originals_check` | `sample`?, `since_ms`?, `realm`? | checks every original's file is there and reads byte for byte those added since `since_ms` and `sample` more (counts only); refused when one is missing or damaged |
//! | `open_admin` | `realm`? | a one-time token that signs the browser posting it to `/admin/open` in as the realm's boot account, for a minute (the cPanel page's **Open admin**) |
//!
//! The socket is net-io's: it reads who connected from the kernel at
//! accept (`SO_PEERCRED` on Linux, `getpeereid` on macOS). The site's own
//! account and root may send any request; any other account, or a caller
//! the kernel says nothing about, is refused.
//!
//! The answer is `{"result":"ok"|"refused","message":"..."}`. Every change
//! writes an audit line by `admin socket`. `realm` is the realm's name
//! (`users` when left out).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use net_io::{Limits, LocalOptions, PeerCredentials, UnixListener};
use wasp_core::suite::config::Config;
use wasp_core::suite::lifecycle::{Deadline, Failure, Link, Subsystem};
use wasp_core::suite::log;

use crate::api::Obj;
use crate::json::{self, Value};
use crate::nex::{Added, DEFAULT_REALM, LEVELS, MEMBER_ROLE, NexAuth};
use crate::originals::{OriginalKey, OriginalStores};
use crate::site_account::CookieKeys;
use crate::site_media::PictureSweeps;

/// The realms' stores the socket works on besides their accounts.
#[derive(Clone, Default)]
pub struct Kept {
    /// The picture stores, for `pictures_sweep`.
    pub pictures: PictureSweeps,
    /// The originals, for the `originals_` ops.
    pub originals: OriginalStores,
}

/// Where the socket is when `admin.socket` is not set.
pub const DEFAULT_PATH: &str = "run/admin.sock";

/// The longest request, in bytes.
const MAX_REQUEST: u64 = 16 * 1024;

/// How long one connection may take to send its request or read the answer.
const IO_WAIT: Duration = Duration::from_secs(10);

/// How often the listener looks for a stop between connections.
const POLL: Duration = Duration::from_millis(200);

/// Who the audit lines name.
const BY: &str = "admin socket";

/// The socket's path from `admin.socket`: `None` when it is set to `""`.
pub fn path(config: &Config) -> Result<Option<PathBuf>, String> {
    let p: String = config
        .get_or("admin.socket", DEFAULT_PATH.to_owned())
        .map_err(|e| e.to_string())?;
    Ok((!p.trim().is_empty()).then(|| PathBuf::from(p.trim())))
}

/// The admin socket, a kernel subsystem: started with the site, closed
/// and removed when it stops.
pub struct AdminSocket {
    path: PathBuf,
    realms: Arc<Vec<NexAuth>>,
    /// The sites' sealed cookie keys, for `open_admin`.
    keys: Option<CookieKeys>,
    /// The realms' picture stores and originals.
    kept: Kept,
    stop: Arc<AtomicBool>,
    /// The thread that holds the listener: its socket file goes when the
    /// listener does, and only while it is still this one, not a newer
    /// process's.
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for AdminSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminSocket")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl AdminSocket {
    /// The socket at `path`, changing accounts in `realms`.
    #[must_use]
    pub fn new(path: PathBuf, realms: Vec<NexAuth>) -> AdminSocket {
        AdminSocket {
            path,
            realms: Arc::new(realms),
            keys: None,
            kept: Kept::default(),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
        }
    }

    /// With the sites' sealed cookie keys, so `open_admin` can make a token
    /// they open. Without them, `open_admin` is refused.
    #[must_use]
    pub fn with_keys(mut self, keys: CookieKeys) -> AdminSocket {
        self.keys = Some(keys);
        self
    }

    /// With the realms' picture stores (filled as the sites are made), so
    /// `pictures_sweep` can sweep them.
    #[must_use]
    pub fn with_pictures(mut self, pictures: PictureSweeps) -> AdminSocket {
        self.kept.pictures = pictures;
        self
    }

    /// With the realms' originals (filled as the sites are made), for the
    /// `originals_` ops.
    #[must_use]
    pub fn with_originals(mut self, originals: OriginalStores) -> AdminSocket {
        self.kept.originals = originals;
        self
    }

    /// What a connection sending `request` (one line of JSON) is answered,
    /// here, without the socket: whether it was done, and the message.
    #[must_use]
    pub fn answer_here(&self, request: &str) -> (bool, String) {
        match json::parse(request.trim_end()) {
            Ok(v) => answer_any(&self.realms, self.keys.as_ref(), &self.kept, &v),
            Err(_) => (false, "the request is not JSON".to_owned()),
        }
    }

    /// Opens the socket, once its folder is checked: the listener, and the
    /// account it belongs to (the account this process runs as).
    fn bind(&self) -> Result<(UnixListener, u32), String> {
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let folder = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if folder.mode() & 0o077 != 0 {
            return Err(format!(
                "{} may be opened by other accounts (mode {:o}): make it 700",
                dir.display(),
                folder.mode() & 0o777
            ));
        }
        // A socket left by a process that is gone, or by the one this
        // process takes over from (it let go of the database already).
        match std::fs::symlink_metadata(&self.path) {
            Ok(m) if m.file_type().is_dir() => {
                return Err(format!("{} is a folder", self.path.display()));
            }
            Ok(_) => {
                std::fs::remove_file(&self.path)
                    .map_err(|e| format!("{}: {e}", self.path.display()))?;
            }
            Err(_) => {}
        }
        let listener = UnixListener::bind_with(&self.path, LocalOptions::new().mode(0o600))
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let file = std::fs::metadata(&self.path).map_err(|e| e.to_string())?;
        // The socket is this process's: its folder must be this account's.
        if file.uid() != folder.uid() {
            return Err(format!(
                "{} belongs to another account than this process",
                dir.display()
            ));
        }
        Ok((listener, file.uid()))
    }
}

impl Subsystem for AdminSocket {
    fn name(&self) -> &str {
        "admin-socket"
    }

    fn start(&mut self, link: &Link) -> Result<(), Failure> {
        let log = link.foundation().log();
        let shown = self.path.display().to_string();
        // A site without its admin socket still serves: say why and go on.
        let (listener, owner) = match self.bind() {
            Ok(x) => x,
            Err(reason) => {
                log::warn!(
                    log,
                    "admin socket not opened",
                    path = shown.as_str(),
                    reason = reason.as_str()
                );
                return Ok(());
            }
        };
        log::info!(log, "admin socket open", path = shown.as_str());
        let (realms, keys, stop) = (self.realms.clone(), self.keys.clone(), self.stop.clone());
        let kept = self.kept.clone();
        let thread = std::thread::Builder::new()
            .name("wasp-admin-socket".into())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept_timeout(POLL) {
                        Ok(Some((mut conn, info))) => {
                            let may = may_ask(info.peer_credentials, owner);
                            conn.set_limits(io_limits());
                            serve(&realms, keys.as_ref(), &kept, may, &mut conn);
                        }
                        Ok(None) => {}
                        Err(_) => std::thread::sleep(POLL),
                    }
                }
            })?;
        self.thread = Some(thread);
        Ok(())
    }

    fn stop(&mut self, _deadline: Deadline) -> Result<(), Failure> {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        Ok(())
    }
}

/// Whether the caller may use the socket, from what the kernel said at
/// accept (`SO_PEERCRED` on Linux, `getpeereid` on macOS and the BSDs), for
/// a socket that belongs to `owner`: that account, or root (an operator's
/// `wasp` commands on a systemd install, the WHM page), which can read the
/// data and the config anyway. Any other account is refused, and so is a
/// caller the kernel says nothing about.
fn may_ask(credentials: Option<PeerCredentials>, owner: u32) -> bool {
    credentials
        .and_then(|c| c.uid)
        .is_some_and(|uid| uid == owner || uid == 0)
}

/// How long one connection may take to send its request and read the
/// answer.
fn io_limits() -> Limits {
    Limits::builder()
        .read_timeout(IO_WAIT)
        .write_timeout(IO_WAIT)
        .build()
        .unwrap_or_default()
}

/// One connection: a request line in, an answer line out. `may`: the
/// caller may use the socket.
fn serve<S: Read + Write>(
    realms: &[NexAuth],
    keys: Option<&CookieKeys>,
    kept: &Kept,
    may: bool,
    stream: &mut S,
) {
    let mut line = String::new();
    let read = BufReader::new((&mut *stream).take(MAX_REQUEST)).read_line(&mut line);
    let (ok, message) = match read {
        Ok(_) if line.ends_with('\n') => match json::parse(line.trim_end()) {
            Ok(_) if !may => (false, "this account may not use this socket".to_owned()),
            Ok(request) => answer_any(realms, keys, kept, &request),
            Err(_) => (false, "the request is not JSON".to_owned()),
        },
        Ok(_) => (false, "the request is too long or has no end".to_owned()),
        Err(_) => return,
    };
    let reply = Obj::new()
        .str("result", if ok { "ok" } else { "refused" })
        .str("message", &message)
        .end();
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
}

/// [`answer`], with the realms' picture stores for `pictures_sweep` and
/// their originals for the `originals_` ops.
fn answer_any(
    realms: &[NexAuth],
    keys: Option<&CookieKeys>,
    kept: &Kept,
    request: &Value,
) -> (bool, String) {
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if let Some(what) = op.strip_prefix("originals_") {
        return answer_originals(&kept.originals, what, request);
    }
    if op == "content_list" {
        let site = request
            .get("site")
            .and_then(Value::as_str)
            .unwrap_or(crate::DEFAULT_CONTENT);
        return match content_list(site) {
            Ok(said) => (true, said),
            Err(why) => (false, why),
        };
    }
    if op != "pictures_sweep" {
        return answer(realms, keys, request);
    }
    let pictures = &kept.pictures;
    let realm = request
        .get("realm")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_REALM);
    let sweep = pictures
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(r, _)| r == realm)
        .map(|(_, s)| s.clone());
    let Some(sweep) = sweep else {
        return (false, format!("realm `{realm}` keeps no pictures"));
    };
    match sweep.sweep() {
        Ok(swept) => {
            if swept.removed > 0 {
                crate::events::audit_with(
                    realm,
                    BY,
                    "pictures_swept",
                    "",
                    &format!("{} removed", swept.removed),
                );
            }
            (true, swept.words())
        }
        Err(why) => (false, why),
    }
}

/// What a request asks for, done: whether it was, and what to tell the
/// operator.
fn answer(realms: &[NexAuth], keys: Option<&CookieKeys>, request: &Value) -> (bool, String) {
    let text = |k: &str| request.get(k).and_then(Value::as_str);
    let op = text("op").unwrap_or_default();
    if op == "ping" {
        return (true, "wasp is running".to_owned());
    }
    if op == "status" {
        return (true, status_line(realms));
    }
    if !matches!(
        op,
        "password"
            | "email"
            | "account_add"
            | "account_remove"
            | "account_list"
            | "account_held"
            | "account_approve"
            | "account_cleanup"
            | "account_repair"
            | "open_admin"
            | "device_bind"
            | "device_list"
            | "device_remove"
    ) {
        return (false, format!("unknown op `{op}`"));
    }
    let realm = text("realm").unwrap_or(DEFAULT_REALM);
    let Some(auth) = realms.iter().find(|a| a.realm() == realm) else {
        return (false, format!("this site has no realm `{realm}`"));
    };
    if op == "account_list" {
        return match list(auth, text("match").unwrap_or_default()) {
            Ok(said) => (true, said),
            Err(why) => (false, why),
        };
    }
    if op == "open_admin" {
        return match open_admin(auth, keys) {
            Ok(token) => (true, token),
            Err(why) => (false, why),
        };
    }
    if op == "account_held" {
        return match held(auth) {
            Ok(said) => (true, said),
            Err(why) => (false, why),
        };
    }
    if op == "account_cleanup" {
        let flag = |k: &str| request.get(k).and_then(Value::as_bool).unwrap_or(false);
        return match auth.cleanup(flag("clear"), flag("many")) {
            Ok(done) => {
                // Counting changes nothing; a clear, or one refused, is an
                // audit line.
                if done.clear {
                    let detail = if done.refused {
                        format!(
                            "{} found, refused without --many: {} ({} of {} directory entries)",
                            done.found(),
                            done.refusal().unwrap_or_default(),
                            done.entries,
                            done.directory
                        )
                    } else {
                        format!("{} found, {} cleared", done.found(), done.cleared)
                    };
                    crate::events::audit_with(auth.realm(), BY, "accounts_cleaned", "", &detail);
                }
                (!done.refused, done.words())
            }
            Err(why) => (false, why.to_string()),
        };
    }
    if op == "account_remove" {
        let Some(account) = text("account") else {
            return (false, "no account named".to_owned());
        };
        return match remove(auth, account) {
            Ok((said, removed)) => {
                if removed.left > 0 {
                    crate::events::audit_with(
                        auth.realm(),
                        BY,
                        "account_removed",
                        account,
                        &format!("{} session records left", removed.left),
                    );
                } else {
                    crate::events::audit(auth.realm(), BY, "account_removed", account);
                }
                (true, said)
            }
            Err(why) => (false, why),
        };
    }
    let Some(account) = text("account") else {
        return (false, "no account named".to_owned());
    };
    if op.starts_with("device_") {
        return devices(auth, op, account, text("key"), text("device"));
    }
    let level = text("level").unwrap_or(MEMBER_ROLE);
    let result = match op {
        "password" => {
            let Some(password) = text("password") else {
                return (false, "no password given".to_owned());
            };
            crate::set_password_with(auth, account, password)
        }
        "email" => {
            let Some(new) = text("new") else {
                return (false, "no new email given".to_owned());
            };
            crate::change_email_with(auth, account, new)
        }
        "account_add" => {
            let Some(password) = text("password") else {
                return (false, "no password given".to_owned());
            };
            add(
                auth,
                account,
                text("name").unwrap_or_default(),
                level,
                password,
            )
        }
        "account_repair" => repair(auth, account),
        "account_approve" => approve(auth, account),
        // An op added to the list above without an arm here does nothing.
        _ => return (false, format!("unknown op `{op}`")),
    };
    match result {
        Ok(done) => {
            match op {
                "password" => {
                    crate::events::audit(auth.realm(), BY, "password_reset_by_operator", account);
                }
                "email" => crate::events::audit_with(
                    auth.realm(),
                    BY,
                    "email_changed",
                    new_of(request),
                    account,
                ),
                "account_add" => {
                    crate::events::audit_with(auth.realm(), BY, "account_added", account, level);
                }
                "account_repair" => {
                    crate::events::audit(auth.realm(), BY, "account_repaired", account);
                }
                "account_approve" => {
                    crate::events::audit(auth.realm(), BY, "account_approved", account);
                }
                _ => {}
            }
            (true, done)
        }
        Err(why) => (false, why),
    }
}

/// A device op on `email`'s account: `device_bind` (`key`, hex: a P-256
/// key as 65 bytes of uncompressed SEC1, or an Ed25519 key as 32 bytes),
/// `device_list`, `device_remove` (`device`, its id). Binding is refused
/// until the database was made ready for devices.
#[cfg(feature = "devices")]
fn devices(
    auth: &NexAuth,
    op: &str,
    email: &str,
    key: Option<&str>,
    device: Option<&str>,
) -> (bool, String) {
    let email = email.trim();
    let e = |e: crate::content::StoreError| e.to_string();
    let user = match auth.known(email).map_err(e) {
        Ok(Some(user)) => user,
        Ok(None) => return (false, format!("there is no account `{email}`")),
        Err(why) => return (false, why),
    };
    let done = match op {
        "device_bind" => {
            let Some(key) = key.map(str::trim) else {
                return (false, "no key given".to_owned());
            };
            let Some(bytes) = from_hex(key) else {
                return (false, "the key is not hex".to_owned());
            };
            auth.bind_device(user, &bytes).map(|id| {
                crate::events::audit_with(auth.realm(), BY, "device_bound", email, &id);
                format!("device {id} is bound to {email}")
            })
        }
        "device_list" => auth.devices(user).map(|ids| {
            if ids.is_empty() {
                format!("{email} has no devices")
            } else {
                format!("{email}'s devices: {}", ids.join(", "))
            }
        }),
        _ => {
            let Some(id) = device else {
                return (false, "no device named".to_owned());
            };
            auth.remove_device(user, id).map(|removed| {
                if removed {
                    crate::events::audit_with(auth.realm(), BY, "device_removed", email, id.trim());
                    format!("device {} is removed from {email}", id.trim())
                } else {
                    format!("{email} has no device {}", id.trim())
                }
            })
        }
    };
    match done {
        Ok(said) => (true, said),
        Err(why) => (false, why.to_string()),
    }
}

/// A device op in a build without devices.
#[cfg(not(feature = "devices"))]
fn devices(_: &NexAuth, _: &str, _: &str, _: Option<&str>, _: Option<&str>) -> (bool, String) {
    (
        false,
        "this build cannot bind devices: build wasp with the `devices` feature".to_owned(),
    )
}

/// The bytes `hex` spells, two digits each.
#[cfg(feature = "devices")]
fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Makes `email`'s account in `auth`'s realm at `level`: what to tell the
/// operator, or why not.
fn add(
    auth: &NexAuth,
    email: &str,
    name: &str,
    level: &str,
    password: &str,
) -> Result<String, String> {
    let email = email.trim().to_lowercase();
    let name = name.trim();
    if !name.is_empty() && !crate::site_register::name_ok(name) {
        return Err("a name is 2 to 32 characters, and not a reserved word".to_owned());
    }
    match auth
        .add_account(&email, name, level, Some(password))
        .map_err(|e| e.to_string())?
    {
        Added::Made(_) => Ok(format!("{email} is made, at {level}")),
        Added::Taken => Err(format!("another account has {email}")),
        Added::Weak(why) => Err(why),
        Added::Invalid => Err(format!(
            "`{email}` is not an email address, or `{level}` is not a level ({})",
            LEVELS.join(", ")
        )),
        // Only asked of an administrator on the admin page.
        Added::Refused => Err("refused".to_owned()),
    }
}

/// Removes `email`'s account in `auth`'s realm, as the admin page does
/// ([`NexAuth::remove`]): what to say, and what it left. The boot account
/// stays.
fn remove(auth: &NexAuth, email: &str) -> Result<(String, crate::nex::Removed), String> {
    let e = |e: crate::content::StoreError| e.to_string();
    let email = email.trim();
    let Some(user) = auth.known(email).map_err(e)? else {
        return Err(format!("there is no account `{email}`"));
    };
    if auth.is_boot(user).map_err(e)? {
        return Err(format!("{email} is the boot account: it is not removed"));
    }
    let removed = auth.remove(user).map_err(e)?;
    let said = match removed.words() {
        Some(words) => format!("{email} is removed; {words}"),
        None => format!("{email} is removed"),
    };
    Ok((said, removed))
}

/// Lets `email`'s account post when it is waiting to be confirmed, as an
/// administrator's **Approve** does.
fn approve(auth: &NexAuth, email: &str) -> Result<String, String> {
    let e = |e: crate::content::StoreError| e.to_string();
    let email = email.trim();
    let Some(user) = auth.known(email).map_err(e)? else {
        return Err(format!("there is no account `{email}`"));
    };
    if auth.confirm(user, None).map_err(e)? {
        Ok(format!("{email} is approved: it may post now"))
    } else {
        Err(format!("{email} is not waiting to be confirmed"))
    }
}

/// Every entry of the content store labelled `site`, read only: a count
/// line, then one line each.
fn content_list(site: &str) -> Result<String, String> {
    let Some(store) = crate::nex::content_store_named(site) else {
        return Err(format!("this site keeps no content `{site}` in nex-db"));
    };
    let entries = store.listing().map_err(|e| e.to_string())?;
    let mut titles: std::collections::HashMap<(&str, &str), usize> =
        std::collections::HashMap::new();
    let mut slugs: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for e in &entries {
        if !e.title.is_empty() {
            *titles
                .entry((e.kind.as_str(), e.title.as_str()))
                .or_default() += 1;
        }
        *slugs.entry(e.slug.as_str()).or_default() += 1;
    }
    let same_title: usize = titles.values().filter(|n| **n > 1).sum();
    let same_slug: usize = slugs.values().filter(|n| **n > 1).sum();
    let drafts = entries.iter().filter(|e| e.draft_differs).count();
    let mut out = format!(
        "entries={} same_title={same_title} same_slug={same_slug} drafts_unpublished={drafts}",
        entries.len()
    );
    for e in &entries {
        out.push_str(&format!(
            "\n{}\t{}\t{}\t{}\t{}",
            e.kind,
            e.path,
            if e.status.is_empty() { "-" } else { &e.status },
            if e.draft_differs {
                "draft-differs"
            } else {
                "-"
            },
            e.title
        ));
    }
    Ok(out)
}

/// The request that lists the content store labelled `site` (the default
/// one when `None`).
#[must_use]
pub fn content_list_request(site: Option<&str>) -> String {
    let o = Obj::new().str("op", "content_list");
    match site {
        Some(s) => o.str("site", s).end(),
        None => o.end(),
    }
}

/// Lists `email`'s account in the directory when nex-db has it and the
/// directory does not (made by an earlier version that stopped partway),
/// so the admin page and tool can remove it or set its password.
fn repair(auth: &NexAuth, email: &str) -> Result<String, String> {
    let email = email.trim();
    match auth.list_unlisted(email).map_err(|e| e.to_string())? {
        Some(true) => Ok(format!(
            "{email} is listed again: remove it, or give it a password"
        )),
        Some(false) => Ok(format!("{email} is listed already: nothing to repair")),
        None => Err(format!("there is no account `{email}`")),
    }
}

/// The emails of `auth`'s accounts waiting to be confirmed, sorted, one a
/// line, after a count.
fn held(auth: &NexAuth) -> Result<String, String> {
    let e = |e: crate::content::StoreError| e.to_string();
    let mut emails = Vec::new();
    for (email, user) in auth.accounts().map_err(e)? {
        if auth.is_held(user).map_err(e)? {
            emails.push(email);
        }
    }
    emails.sort();
    let mut said = format!(
        "{} account{} waiting in realm {}",
        emails.len(),
        if emails.len() == 1 { "" } else { "s" },
        auth.realm()
    );
    for e in &emails {
        said.push('\n');
        said.push_str(e);
    }
    Ok(said)
}

/// The emails of `auth`'s accounts that hold `matching` (all when it is
/// empty), sorted, one a line, after a count.
fn list(auth: &NexAuth, matching: &str) -> Result<String, String> {
    let matching = matching.trim().to_lowercase();
    let mut emails: Vec<String> = auth
        .accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(email, _)| email)
        .filter(|e| e.contains(&matching))
        .collect();
    emails.sort();
    let mut said = format!(
        "{} account{} in realm {}",
        emails.len(),
        if emails.len() == 1 { "" } else { "s" },
        auth.realm()
    );
    for e in &emails {
        said.push('\n');
        said.push_str(e);
    }
    Ok(said)
}

fn new_of(request: &Value) -> &str {
    request
        .get("new")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Sends `request` to the running site's socket at `path`: `None` when no
/// site answers there (it is stopped, or has no socket), so the caller can
/// work on the database itself; else whether it was done, and the message.
pub fn ask(path: &Path, request: &str) -> Option<(bool, String)> {
    ask_within(path, request, Duration::from_secs(60))
}

/// [`ask`], giving up when no answer comes within `wait`.
#[must_use]
pub fn ask_within(path: &Path, request: &str, wait: Duration) -> Option<(bool, String)> {
    let mut stream = UnixStream::connect(path).ok()?;
    let _ = stream.set_read_timeout(Some(wait));
    let _ = stream.set_write_timeout(Some(IO_WAIT));
    stream.write_all(request.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    let mut line = String::new();
    BufReader::new(stream.take(MAX_REQUEST))
        .read_line(&mut line)
        .ok()?;
    let reply = json::parse(line.trim_end()).ok()?;
    let ok = reply.get("result").and_then(Value::as_str) == Some("ok");
    let message = reply
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Some((ok, message))
}

/// The request that sets `account`'s password.
#[must_use]
pub fn password_request(account: &str, realm: Option<&str>, password: &str) -> String {
    let o = Obj::new()
        .str("op", "password")
        .str("account", account)
        .str("password", password);
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that gives `account` the email `new`.
#[must_use]
pub fn email_request(account: &str, new: &str, realm: Option<&str>) -> String {
    let o = Obj::new()
        .str("op", "email")
        .str("account", account)
        .str("new", new);
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that makes `account` with `password`, showing `name`
/// (none when empty), at `level` (`member` when `None`).
#[must_use]
pub fn add_request(
    account: &str,
    name: &str,
    level: Option<&str>,
    realm: Option<&str>,
    password: &str,
) -> String {
    let mut o = Obj::new()
        .str("op", "account_add")
        .str("account", account)
        .str("password", password);
    if !name.is_empty() {
        o = o.str("name", name);
    }
    if let Some(l) = level {
        o = o.str("level", l);
    }
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// A one-time token for `auth`'s boot account (the `open_admin` op).
fn open_admin(auth: &NexAuth, keys: Option<&CookieKeys>) -> Result<String, String> {
    let Some(keys) = keys else {
        return Err("this site keeps no secret file, so it can't make a sign-in token".to_owned());
    };
    let Some((user, _)) = auth.boot_user().map_err(|e| e.to_string())? else {
        return Err(format!("realm {} has no boot account", auth.realm()));
    };
    let token = crate::site_open::token(keys, auth.realm(), user)
        .ok_or_else(|| "no token could be made".to_owned())?;
    crate::events::audit(auth.realm(), BY, "admin_open_token", "boot account");
    Ok(token)
}

/// The running process's numbers, as one JSON object (the `status` op),
/// with what the database holds in memory (`db_` and nex-db's name) when
/// the site has one.
fn status_line(realms: &[NexAuth]) -> String {
    let mut o = Obj::new()
        .str("version", env!("CARGO_PKG_VERSION"))
        .str("build", &crate::format::build());
    for (name, state) in crate::format::readout() {
        o = o.str(&format!("format_{}", name.replace('-', "_")), &state);
    }
    if let Some(auth) = realms.first() {
        for (k, v) in auth.memory().fields() {
            o = o.num(&format!("db_{k}"), v);
        }
        o = o.num("db_compaction_failures", auth.compaction_failures());
    }
    for (k, v) in crate::save_stats::fields() {
        o = o.num(k, v);
    }
    {
        let first = crate::save_stats::listing_totals().first;
        if !first.is_empty() {
            o = o.str("listing_refused_first", &first);
        }
    }
    o = o.num("chat_list_read_failures", crate::chat::list_read_failures());
    for (k, v) in crate::status::disk_fields() {
        o = o.num(&k, v);
    }
    for (k, v) in crate::backup::status_fields() {
        o = o.num(k, v);
    }
    if let Some((k, v)) = crate::backup::status_text() {
        o = o.str(k, &v);
    }
    if let Some((limit, busy)) = crate::status::hashing_now() {
        o = o
            .num("hash_limit", limit as u64)
            .num("hash_busy_total", busy);
    }
    let Some(s) = crate::status::snapshot() else {
        return o.end();
    };
    o = o.num("uptime_s", s.uptime.as_secs());
    for (k, v) in [
        ("memory", s.memory),
        ("peak", s.peak),
        ("per_minute", s.per_minute),
        ("total", s.total),
    ] {
        if let Some(v) = v {
            o = o.num(k, v);
        }
    }
    if let Some((p50, p99)) = s.times {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        o = o.num("p50_ms", ms(p50)).num("p99_ms", ms(p99));
    }
    o.str("last_start", &s.last_start).end()
}

/// The request for a one-time token that opens `realm`'s admin as its boot
/// account.
#[must_use]
pub fn open_admin_request(realm: Option<&str>) -> String {
    let o = Obj::new().str("op", "open_admin");
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that asks the running site for its numbers.
#[must_use]
pub fn status_request() -> String {
    Obj::new().str("op", "status").end()
}

/// The request that lists the accounts whose email holds `matching`.
#[must_use]
pub fn list_request(matching: &str, realm: Option<&str>) -> String {
    let o = Obj::new().str("op", "account_list").str("match", matching);
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that lets a waiting `account` post.
#[must_use]
pub fn approve_request(account: &str, realm: Option<&str>) -> String {
    let o = Obj::new()
        .str("op", "account_approve")
        .str("account", account);
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that lists an account an earlier version left out of the
/// directory.
#[must_use]
pub fn repair_request(account: &str, realm: Option<&str>) -> String {
    let o = Obj::new()
        .str("op", "account_repair")
        .str("account", account);
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// A device request on `account`: `op` is `device_bind` (`arg` the key in
/// hex), `device_list`, or `device_remove` (`arg` the device's id).
#[must_use]
pub fn device_request(op: &str, account: &str, arg: Option<&str>, realm: Option<&str>) -> String {
    let mut o = Obj::new().str("op", op).str("account", account);
    match (op, arg) {
        ("device_bind", Some(key)) => o = o.str("key", key),
        ("device_remove", Some(id)) => o = o.str("device", id),
        _ => {}
    }
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// What an `originals_` op asks for, done.
fn answer_originals(stores: &OriginalStores, what: &str, request: &Value) -> (bool, String) {
    let text = |k: &str| request.get(k).and_then(Value::as_str);
    let realm = text("realm").unwrap_or(DEFAULT_REALM);
    let Some(originals) = crate::originals::find(stores, realm) else {
        return (false, format!("realm `{realm}` keeps no originals"));
    };
    let key = || -> Result<OriginalKey, String> {
        text("key")
            .ok_or_else(|| "which original? give its key".to_owned())?
            .parse()
    };
    let number = |k: &str| {
        request
            .get(k)
            .and_then(Value::as_str)
            .and_then(|t| t.parse::<u64>().ok())
    };
    match what {
        "add" => {
            let Some(path) = text("path") else {
                return (false, "which file? give its path".to_owned());
            };
            let mut file = match std::fs::File::open(path) {
                Ok(f) => f,
                Err(e) => return (false, format!("{path}: {e}")),
            };
            match originals.put(&mut file, None) {
                Ok(added) => {
                    let o = &added.original;
                    if added.new {
                        crate::events::audit_with(
                            realm,
                            BY,
                            "original_added",
                            "",
                            &format!("{} {} bytes", o.key, o.bytes),
                        );
                    }
                    (
                        true,
                        format!(
                            "{} {} ({}, {} bytes)",
                            if added.new { "kept" } else { "kept already:" },
                            o.key,
                            o.kind.name(),
                            o.bytes
                        ),
                    )
                }
                Err(e) => (false, e.to_string()),
            }
        }
        "list" => match originals.list() {
            Ok(all) => (
                true,
                all.iter()
                    .map(|o| {
                        let mut line =
                            format!("{} {} {} {}", o.key, o.kind.name(), o.bytes, o.at_ms);
                        if let Some(d) = o.deleted_ms {
                            line.push_str(&format!(" deleted {d}"));
                        }
                        line
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            Err(e) => (false, e.to_string()),
        },
        "delete" | "restore" => {
            let key = match key() {
                Ok(k) => k,
                Err(why) => return (false, why),
            };
            let done = if what == "delete" {
                originals.delete(&key)
            } else {
                originals.restore(&key)
            };
            match done {
                Ok(true) => {
                    let action = if what == "delete" {
                        "original_deleted"
                    } else {
                        "original_restored"
                    };
                    crate::events::audit_with(realm, BY, action, "", &key.to_string());
                    (true, format!("{key} {what}d"))
                }
                Ok(false) if what == "delete" => {
                    (false, format!("no original {key}, or deleted already"))
                }
                Ok(false) => (
                    false,
                    format!(
                        "no deleted original {key} (not deleted, or removed after its 30 days)"
                    ),
                ),
                Err(e) => (false, e.to_string()),
            }
        }
        "sweep" => match originals.sweep() {
            Ok(s) => (
                true,
                format!(
                    "{} removed ({} bytes), {} files no record named removed",
                    s.removed, s.bytes, s.orphans
                ),
            ),
            Err(why) => (false, why),
        },
        "check" => {
            let sample = number("sample").map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
            match originals.check(sample, number("since_ms")) {
                Ok(c) => (c.clean(), c.line()),
                Err(why) => (false, why),
            }
        }
        _ => (false, format!("no op `originals_{what}`")),
    }
}

/// The request for an `originals_` op (`add`, `list`, `delete`,
/// `restore`, `sweep`, `check`), with its fields.
#[must_use]
pub fn originals_request(what: &str, fields: &[(&str, &str)], realm: Option<&str>) -> String {
    let mut o = Obj::new().str("op", &format!("originals_{what}"));
    for (k, v) in fields {
        o = o.str(k, v);
    }
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that sweeps the realm's pictures no entry shows.
#[must_use]
pub fn pictures_sweep_request(realm: Option<&str>) -> String {
    let o = Obj::new().str("op", "pictures_sweep");
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that lists the accounts waiting to be confirmed.
#[must_use]
pub fn held_request(realm: Option<&str>) -> String {
    let o = Obj::new().str("op", "account_held");
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that counts what removed accounts left behind, and with
/// `clear` clears it (with `many` even when that is a large share of the
/// directory).
#[must_use]
pub fn cleanup_request(realm: Option<&str>, clear: bool, many: bool) -> String {
    let mut o = Obj::new().str("op", "account_cleanup");
    if clear {
        o = o.raw("clear", "true");
    }
    if many {
        o = o.raw("many", "true");
    }
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

/// The request that removes `account`.
#[must_use]
pub fn remove_request(account: &str, realm: Option<&str>) -> String {
    let o = Obj::new()
        .str("op", "account_remove")
        .str("account", account);
    match realm {
        Some(r) => o.str("realm", r).end(),
        None => o.end(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pictures_sweep_answers_for_a_realm_that_keeps_pictures() {
        let kept = Kept::default();
        let pictures = kept.pictures.clone();
        let request = json::parse(&pictures_sweep_request(None)).expect("json");
        let (ok, why) = answer_any(&[], None, &kept, &request);
        assert!(!ok && why.contains("keeps no pictures"), "{why}");
        let dir = std::env::temp_dir().join(format!("wasp-admin-pictures-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::blob::PlainBlobs::open(&dir).expect("store");
        let sweep = crate::site_media::PictureSweep::new(Arc::new(store));
        let content = Arc::new(crate::content::Content::new(crate::content::Manifest::new()));
        sweep.watch(&content);
        pictures
            .lock()
            .expect("lock")
            .push((DEFAULT_REALM.to_owned(), sweep));
        let (ok, said) = answer_any(&[], None, &kept, &request);
        assert!(ok && said.starts_with("0 removed"), "{said}");
        let other = json::parse(&pictures_sweep_request(Some("blog"))).expect("json");
        assert!(!answer_any(&[], None, &kept, &other).0);
        // Every other op is answered as before.
        let status = json::parse(&status_request()).expect("json");
        assert!(answer_any(&[], None, &kept, &status).0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn originals_ops_keep_list_delete_restore_and_check() {
        let kept = Kept::default();
        let ask = |what: &str, fields: &[(&str, &str)]| {
            let request = json::parse(&originals_request(what, fields, None)).expect("json");
            answer_any(&[], None, &kept, &request)
        };
        let (ok, why) = ask("list", &[]);
        assert!(!ok && why.contains("keeps no originals"), "{why}");
        let store = crate::originals::Originals::new(
            Arc::new(crate::blob::MemoryObjects::default()),
            None,
            Arc::new(crate::originals::tests::MemoryRecords::default()),
            DEFAULT_REALM,
        )
        .expect("store");
        kept.originals
            .lock()
            .expect("lock")
            .push((DEFAULT_REALM.to_owned(), store));
        let file =
            std::env::temp_dir().join(format!("wasp-admin-original-{}.jpg", std::process::id()));
        let bytes = crate::originals::tests::jpeg(4000);
        std::fs::write(&file, &bytes).expect("write");
        let path = file.display().to_string();
        let (ok, said) = ask("add", &[("path", &path)]);
        let key = crate::originals::OriginalKey::of(&bytes).to_string();
        assert!(
            ok && said == format!("kept {key} (jpeg, 4004 bytes)"),
            "{said}"
        );
        let (ok, said) = ask("add", &[("path", &path)]);
        assert!(ok && said.starts_with("kept already:"), "{said}");
        let (ok, said) = ask("list", &[]);
        assert!(
            ok && said.starts_with(&format!("{key} jpeg 4004 ")),
            "{said}"
        );
        let (ok, said) = ask("check", &[("sample", "5")]);
        assert!(
            ok && said.contains("records 1 (deleted 0), files 1, bytes"),
            "{said}"
        );
        assert!(said.contains("checked 1, missing 0, damaged 0"), "{said}");
        assert!(ask("delete", &[("key", &key)]).0);
        let (ok, said) = ask("delete", &[("key", &key)]);
        assert!(!ok && said.contains("deleted already"), "{said}");
        assert!(ask("list", &[]).1.contains(" deleted "));
        assert!(ask("restore", &[("key", &key)]).0);
        assert!(!ask("restore", &[("key", &key)]).0);
        assert!(!ask("delete", &[("key", "nope")]).0);
        let (ok, said) = ask("sweep", &[]);
        assert!(ok && said.starts_with("0 removed"), "{said}");
        assert!(!ask("add", &[("path", "/no/such/file")]).0);
        assert!(!ask("frobnicate", &[]).0);
        let _ = std::fs::remove_file(file);
    }

    #[test]
    fn requests_are_json_lines_the_reader_takes() {
        let r = password_request("a@b.test", Some("chat"), "pa\"ss\nword");
        assert!(!r.contains('\n'));
        let v = json::parse(&r).expect("json");
        assert_eq!(
            v.get("password").and_then(Value::as_str),
            Some("pa\"ss\nword")
        );
        assert_eq!(v.get("realm").and_then(Value::as_str), Some("chat"));
        let e = json::parse(&email_request("a@b.test", "c@d.test", None)).expect("json");
        assert_eq!(e.get("op").and_then(Value::as_str), Some("email"));
        assert!(e.get("realm").is_none());
    }

    #[test]
    fn only_the_owner_and_root_use_the_socket() {
        let may = |uid| {
            may_ask(
                Some(PeerCredentials {
                    pid: Some(1),
                    uid,
                    gid: None,
                }),
                1000,
            )
        };
        assert!(may(Some(1000)));
        assert!(may(Some(0)));
        assert!(!may(Some(1001)));
        assert!(!may(None));
        assert!(!may_ask(None, 1000));
        // A refused caller gets an answer and nothing is done.
        let mut talk = std::io::Cursor::new(b"{\"op\":\"ping\"}\n".to_vec());
        serve(&[], None, &Kept::default(), false, &mut talk);
        let said = String::from_utf8(talk.into_inner()).expect("utf-8");
        assert!(
            said.contains("\"refused\"") && said.contains("may not use"),
            "{said}"
        );
    }

    #[test]
    fn an_unknown_op_or_realm_is_refused() {
        let v = json::parse(r#"{"op":"drop"}"#).expect("json");
        assert!(!answer(&[], None, &v).0);
        let v = json::parse(r#"{"op":"ping"}"#).expect("json");
        let (ok, said) = answer(&[], None, &json::parse(&status_request()).expect("json"));
        assert!(ok);
        // Read as `wasp status` and the host tools read it: an answer may
        // hold more members than a request.
        let numbers = json::parse_answer(&said).expect("a JSON object");
        assert_eq!(
            numbers.get("version").and_then(Value::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert!(answer(&[], None, &v).0);
        let v =
            json::parse(r#"{"op":"email","account":"a@b.test","new":"c@d.test"}"#).expect("json");
        let (ok, why) = answer(&[], None, &v);
        assert!(!ok && why.contains("no realm"));
    }

    #[test]
    fn status_says_what_the_database_holds_in_memory() {
        use crate::nex::NexDb;
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        let request = json::parse(&status_request()).expect("json");
        let (ok, said) = answer(std::slice::from_ref(&auth), None, &request);
        assert!(ok);
        // As the cPanel and WHM pages read it.
        let numbers = json::parse_answer(&said).expect("a JSON object");
        for (k, _) in auth.memory().fields() {
            let key = format!("db_{k}");
            assert!(numbers.get(&key).is_some(), "{key} missing from {said}");
        }
        // Where saves wait, counted since the start, always there.
        for (key, _) in crate::save_stats::fields() {
            assert!(numbers.get(key).is_some(), "{key} missing from {said}");
        }
        // Live adds its process readings and the format lines: room for
        // them, and more, in what the cPanel and WHM pages accept.
        if let Value::Obj(members) = &numbers {
            assert!(members.len() + 32 <= json::MAX_ANSWER_MEMBERS, "{said}");
        }
        let (_, without) = answer(&[], None, &request);
        assert!(!without.contains("db_"));
    }

    #[test]
    fn a_waiting_account_is_listed_and_approved() {
        use crate::nex::{MEMBER_ROLE, NexDb};
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        for who in ["ann@example.com", "bob@example.com"] {
            auth.ensure_account(who, "correct horse battery staple", &[MEMBER_ROLE])
                .expect("account");
        }
        let bob = auth.known("bob@example.com").expect("known").expect("bob");
        auth.hold_new(bob).expect("hold");
        let realms = [auth.clone()];
        let ask = |r: &str| answer(&realms, None, &json::parse(r).expect("json"));
        assert_eq!(
            ask(&held_request(None)),
            (
                true,
                "1 account waiting in realm users\nbob@example.com".to_owned()
            )
        );
        let (ok, said) = ask(&approve_request("ann@example.com", None));
        assert!(!ok && said.contains("not waiting"), "{said}");
        let (ok, said) = ask(&approve_request(" bob@example.com", None));
        assert!(ok, "{said}");
        assert!(!auth.is_held(bob).expect("held"));
        assert_eq!(
            ask(&held_request(None)),
            (true, "0 accounts waiting in realm users".to_owned())
        );
        let (ok, said) = ask(&approve_request("nobody@example.com", None));
        assert!(!ok && said.contains("no account"), "{said}");
        let (ok, said) = ask(&held_request(Some("elsewhere")));
        assert!(!ok && said.contains("no realm"), "{said}");
    }

    #[test]
    fn cleanup_counts_and_clears_only_when_asked() {
        use crate::nex::{MEMBER_ROLE, NexDb};
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        for who in ["ann@example.com", "bob@example.com", "cara@example.com"] {
            auth.ensure_account(who, "correct horse battery staple", &[MEMBER_ROLE])
                .expect("account");
        }
        let realms = [auth.clone()];
        let ask = |r: &str| answer(&realms, None, &json::parse(r).expect("json"));
        let (ok, said) = ask(&cleanup_request(None, false, false));
        assert!(ok, "{said}");
        assert!(said.starts_with("found 0 records"), "{said}");
        let (ok, said) = ask(&remove_request("bob@example.com", None));
        assert_eq!((ok, said.as_str()), (true, "bob@example.com is removed"));
        // Ann's account as an older removal left it: erased, its directory
        // entry still there.
        let ann = auth.known("ann@example.com").expect("known").expect("ann");
        auth.erase_only(ann);
        let (ok, said) = ask(&cleanup_request(None, false, false));
        assert!(ok, "{said}");
        assert!(
            said.starts_with("found 1 records of removed accounts (1 of 2 directory entries")
                && said.ends_with("add --clear to clear them"),
            "{said}"
        );
        let (ok, said) = ask(&cleanup_request(None, true, false));
        assert!(ok && said.ends_with("cleared 1"), "{said}");
        let (ok, said) = ask(&cleanup_request(None, true, false));
        assert!(ok && said.starts_with("found 0 records"), "{said}");
        // Cara's account as the wrong or an empty auth store shows it: not
        // one entry has an account.
        let cara = auth
            .known("cara@example.com")
            .expect("known")
            .expect("cara");
        auth.erase_only(cara);
        let (ok, said) = ask(&cleanup_request(None, true, false));
        assert!(
            !ok && said.contains("no directory entry has an account")
                && said.ends_with("refused without --many"),
            "{said}"
        );
        let (ok, said) = ask(&cleanup_request(None, true, true));
        assert!(ok && said.ends_with("cleared 1"), "{said}");
        let (ok, said) = ask(&cleanup_request(Some("elsewhere"), true, true));
        assert!(!ok && said.contains("no realm"), "{said}");
        assert_eq!(
            cleanup_request(Some("staff"), true, true),
            r#"{"op":"account_cleanup","clear":true,"many":true,"realm":"staff"}"#
        );
    }

    #[cfg(feature = "devices")]
    #[test]
    fn a_device_is_bound_through_the_socket_only_once_the_database_is_ready() {
        use crate::format::{DEVICE_BINDING, record, write_record};
        use crate::nex::{MEMBER_ROLE, NexDb};
        let db = NexDb::open_temporary().expect("db");
        let auth = NexAuth::new(db.clone());
        auth.ensure_account(
            "ann@example.com",
            "correct horse battery staple",
            &[MEMBER_ROLE],
        )
        .expect("account");
        let realms = [auth.clone()];
        let ask = |r: &str| answer(&realms, None, &json::parse(r).expect("json"));
        // An Ed25519 public key (RFC 8032, test 1).
        let key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let bind = device_request("device_bind", "ann@example.com", Some(key), None);
        let (ok, said) = ask(&bind);
        assert!(!ok && said.contains("not made ready"), "{said}");
        let (ok, said) = ask(&device_request(
            "device_list",
            "ann@example.com",
            None,
            None,
        ));
        assert!(ok && said.contains("no devices"), "{said}");

        write_record(db.path(), &DEVICE_BINDING).expect("ready");
        let (ok, said) = ask(&bind);
        assert!(ok, "{said}");
        let id = said.split_whitespace().nth(1).expect("id").to_owned();
        assert_eq!(id.len(), 32, "{said}");
        let (ok, said) = ask(&device_request(
            "device_list",
            "ann@example.com",
            None,
            None,
        ));
        assert!(ok && said.contains(&id), "{said}");
        let (ok, said) = ask(&device_request(
            "device_bind",
            "ann@example.com",
            Some("not hex"),
            None,
        ));
        assert!(!ok && said.contains("hex"), "{said}");
        let (ok, said) = ask(&device_request(
            "device_bind",
            "ann@example.com",
            None,
            None,
        ));
        assert!(!ok && said.contains("no key"), "{said}");
        let (ok, said) = ask(&device_request(
            "device_remove",
            "ann@example.com",
            Some(&id),
            None,
        ));
        assert!(ok && said.contains("is removed"), "{said}");
        let (ok, said) = ask(&device_request(
            "device_list",
            "ann@example.com",
            None,
            None,
        ));
        assert!(ok && said.contains("no devices"), "{said}");
        let (ok, said) = ask(&device_request(
            "device_list",
            "nobody@example.com",
            None,
            None,
        ));
        assert!(!ok && said.contains("no account"), "{said}");
        let _ = std::fs::remove_file(record(db.path(), &DEVICE_BINDING));
    }

    #[test]
    fn a_running_site_sets_a_password_and_an_email_through_the_socket() {
        use std::os::unix::fs::PermissionsExt;

        use crate::nex::{MEMBER_ROLE, NexDb, PasswordStep};
        let dir = std::env::temp_dir().join(format!("wasp-admin-socket-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        auth.ensure_account(
            "ann@example.com",
            "correct horse battery staple",
            &[MEMBER_ROLE],
        )
        .expect("ann");
        let path = dir.join("run").join("admin.sock");
        assert!(ask(&path, &password_request("ann@example.com", None, "x")).is_none());

        let socket = AdminSocket::new(path.clone(), vec![auth.clone()]);
        let (listener, owner) = socket.bind().expect("bind");
        let folder = std::fs::metadata(dir.join("run")).expect("run");
        assert_eq!(folder.mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(&path).expect("socket").mode() & 0o777,
            0o600
        );
        let realms = socket.realms.clone();
        let server = std::thread::spawn(move || {
            let mut served = 0;
            while served < 9 {
                if let Ok(Some((mut conn, info))) = listener.accept_timeout(POLL) {
                    // This test's own connections: the kernel says they are
                    // the owner's.
                    let may = may_ask(info.peer_credentials, owner);
                    assert!(may);
                    serve(&realms, None, &Kept::default(), may, &mut conn);
                    served += 1;
                }
            }
        });
        let (ok, msg) = ask(
            &path,
            &password_request("ann@example.com", None, "a whole new password"),
        )
        .expect("answer");
        assert!(ok, "{msg}");
        let (ok, msg) = ask(
            &path,
            &email_request("ann@example.com", "anna@example.com", Some("users")),
        )
        .expect("answer");
        assert!(ok, "{msg}");
        let (ok, msg) =
            ask(&path, &password_request("anna@example.com", None, "short")).expect("answer");
        assert!(!ok, "{msg}");

        // An account made and removed through the socket.
        let (ok, msg) = ask(
            &path,
            &add_request(
                "check-1@example.invalid",
                "Check One",
                None,
                None,
                "a long enough password",
            ),
        )
        .expect("answer");
        assert!(ok, "{msg}");
        let made = auth
            .known("check-1@example.invalid")
            .expect("known")
            .expect("made");
        let (ok, msg) = ask(&path, &list_request("check-", None)).expect("answer");
        assert!(ok, "{msg}");
        assert_eq!(msg, "1 account in realm users\ncheck-1@example.invalid");
        let (ok, msg) = ask(&path, &list_request("", None)).expect("answer");
        assert!(ok && msg.starts_with("2 accounts"), "{msg}");
        let (ok, msg) = ask(
            &path,
            &add_request(
                "check-1@example.invalid",
                "",
                None,
                None,
                "a long enough password",
            ),
        )
        .expect("answer");
        assert!(!ok && msg.contains("another account"), "{msg}");
        let (ok, msg) =
            ask(&path, &remove_request("check-1@example.invalid", None)).expect("answer");
        assert!(ok, "{msg}");
        assert_eq!(auth.known("check-1@example.invalid").expect("known"), None);
        assert_eq!(auth.identifier_of(made).expect("identifier"), None);
        let (ok, msg) =
            ask(&path, &remove_request("check-1@example.invalid", None)).expect("answer");
        assert!(!ok && msg.contains("no account"), "{msg}");
        server.join().expect("server");
        assert!(matches!(
            auth.check_password("anna@example.com", "a whole new password")
                .expect("check"),
            PasswordStep::Done(_)
        ));
        assert_eq!(auth.known("ann@example.com").expect("known"), None);

        // A folder other accounts may open: no socket.
        std::fs::set_permissions(dir.join("run"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        assert!(AdminSocket::new(path, Vec::new()).bind().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
