//! What the site and its stores report, in the log: web-net's refusals and
//! failures (with the reference a visitor's error page shows) and nex-db's
//! security events (failed sign-ins, lockouts).
//!
//! ```text
//!  web-net Events, nex-db Observer ─▶ a bounded queue (full: dropped)
//!  one thread (started by `connect`): the queue ─▶ the foundation's log
//! ```
//!
//! Until [`connect`] runs (tests, tools) every event is dropped.

use std::cell::RefCell;
use std::sync::OnceLock;
use std::sync::mpsc::{self, SyncSender};

use wasp_core::suite::Foundation;
use wasp_core::suite::log;

/// Events waiting to be written, at most.
const QUEUE: usize = 1024;

/// One event, owned.
#[derive(Debug)]
enum Line {
    Site {
        kind: &'static str,
        reference: String,
        route: String,
        status: u16,
        code: &'static str,
        cause: String,
    },
    #[cfg(feature = "store-nex")]
    Security(&'static str),
    #[cfg(feature = "store-nex")]
    Warn(String),
    #[cfg(feature = "store-nex")]
    Audit {
        realm: String,
        by: String,
        action: &'static str,
        account: String,
        detail: String,
        /// The client's address, or empty.
        from: String,
        /// Written and synced already, by the request that did it (see
        /// [`audit_synced`]), with the rotation that made room, if any.
        kept: Option<Option<String>>,
        /// The request's synced write failed: this is the second try.
        rewrite: bool,
    },
}

static QUEUE_TX: OnceLock<SyncSender<Line>> = OnceLock::new();

/// The folder the audit files are written to, once [`connect`] ran.
#[cfg(feature = "store-nex")]
static AUDIT_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

/// The audit file's writer, shared by the events thread (routine lines)
/// and the requests whose lines must be on disk before they answer.
#[cfg(feature = "store-nex")]
static AUDIT_OUT: OnceLock<std::sync::Mutex<AuditOut>> = OnceLock::new();

/// Security lines whose synced write failed on the request's thread, and
/// those whose second write, on the events thread, failed too: a line
/// lost, which is an alert.
#[cfg(feature = "store-nex")]
static AUDIT_SYNC_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "store-nex")]
static AUDIT_REWRITE_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `audit_sync_failures` and `audit_rewrite_failures` for the status: the
/// security lines not synced before their answer, and those then not
/// written at all; and `folder_syncs_unsupported`, the filesystems that
/// don't do folder syncs (0 on a disk that does).
#[cfg(feature = "store-nex")]
#[must_use]
pub fn audit_status_fields() -> [(&'static str, u64); 3] {
    use std::sync::atomic::Ordering::Relaxed;
    [
        ("audit_sync_failures", AUDIT_SYNC_FAILURES.load(Relaxed)),
        (
            "audit_rewrite_failures",
            AUDIT_REWRITE_FAILURES.load(Relaxed),
        ),
        (
            "folder_syncs_unsupported",
            crate::durable::unsupported_mounts(),
        ),
    ]
}

/// Reads audit files from `folder` when the events thread never ran (a
/// test serving a site without it). The first folder set wins.
#[cfg(feature = "store-nex")]
#[doc(hidden)]
pub fn read_audit_from(folder: std::path::PathBuf) {
    let _ = AUDIT_DIR.set(folder);
}

/// Sends this process's audit lines, as they would be written, to the
/// returned channel instead of a file (a test serving a site without the
/// events thread), and each of the database's security events as
/// `{"security":"<event>"}`. `None` when the events thread already runs.
#[cfg(feature = "store-nex")]
#[doc(hidden)]
pub fn capture_audit() -> Option<mpsc::Receiver<String>> {
    let (tx, rx) = mpsc::sync_channel::<Line>(QUEUE);
    QUEUE_TX.set(tx).ok()?;
    let (out, lines) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("wasp-audit-capture".into())
        .spawn(move || {
            while let Ok(line) = rx.recv() {
                let sent = match line {
                    Line::Audit {
                        realm,
                        by,
                        action,
                        account,
                        detail,
                        from,
                        ..
                    } => out.send(crate::audit::line_from(
                        &realm, &by, action, &account, &detail, &from,
                    )),
                    Line::Security(what) => out.send(format!("{{\"security\":\"{what}\"}}")),
                    _ => Ok(()),
                };
                if sent.is_err() {
                    break;
                }
            }
        });
    Some(lines)
}

/// The folder the running site writes its audit files to (for the admin
/// page that reads them back), once the events thread runs.
#[cfg(feature = "store-nex")]
pub fn audit_folder() -> Option<&'static std::path::Path> {
    AUDIT_DIR.get().map(std::path::PathBuf::as_path)
}

fn push(line: Line) {
    if let Some(tx) = QUEUE_TX.get() {
        let _ = tx.try_send(line);
    }
}

/// The database's security events that go to the log at warn, so a site
/// logging at warn still records each one: a rotated token used again (a
/// stolen copy), a revoked session presented, lockouts, blocked sign-ins,
/// canaries and decoys, and any event this build doesn't name. A failed
/// sign-in stays at info: the audit file has each one.
#[cfg(feature = "store-nex")]
#[must_use]
pub fn security_warns(event: &str) -> bool {
    event != "sign_in_failed"
}

/// The audit actions whose line is written and synced to disk before
/// the request that did them answers: sign-ins, what lets someone in,
/// roles and access given or taken away, deletions and restores. Refusals
/// go through the events thread like routine lines (forms, profile
/// changes), written soon after: a refusal opens nothing, and a flood of
/// bad requests never waits on the disk. So does `registered`, a new
/// account by sign-up: anyone can start one, and it opens nothing an
/// administrator gave.
#[cfg(feature = "store-nex")]
#[must_use]
pub fn audit_synced(action: &str) -> bool {
    matches!(
        action,
        // Sign-ins, and the admin pages opened. Their refusals are not
        // here: they go through the queue.
        "signed_in"
            | "admin_opened"
            | "admin_open_token"
            // What lets someone in: passwords, two-step, keys, devices,
            // sessions.
            | "password_changed"
            | "password_reset"
            | "password_reset_by_operator"
            | "email_changed"
            | "two_step_on"
            | "two_step_off"
            | "recovery_codes_made"
            | "recovery_code_used"
            | "api_key_made"
            | "api_key_revoked"
            | "device_bound"
            | "device_unbound"
            | "device_removed"
            | "devices_forgotten"
            | "session_revoked"
            | "other_sessions_revoked"
            | "signed_out_everywhere"
            // Roles and access.
            | "account_added"
            | "account_approved"
            | "account_enabled"
            | "account_disabled"
            | "level_changed"
            | "chat.role"
            | "chat.room_role"
            | "chat.transfer"
            | "chat.ban"
            | "chat.room_ban"
            | "chat.staff_ban_account"
            | "chat.staff_room_ban"
            | "chat.unban"
            | "chat.room_unban"
            | "chat.report_ban"
            | "chat.kick"
            | "account_repaired"
            // Deletions and restores.
            | "account_removed"
            | "original_deleted"
            | "original_restored"
            | "original_removed"
            | "chat.message_deleted"
            | "chat.group_deleted"
            | "chat.staff_delete_room"
            | "chat.delete_room"
            | "accounts_cleaned"
            | "form_deleted"
    )
}

/// The audit actions that go to the log at warn as well as to the audit
/// file: sessions ended by their owner or the operator, devices removed,
/// and a device's proof that did not hold. Routine ones (a device bound at
/// sign-in, a sign-in without a device key) stay at info.
#[cfg(feature = "store-nex")]
#[must_use]
pub fn audit_warns(action: &str) -> bool {
    matches!(
        action,
        "signed_out_everywhere"
            | "session_revoked"
            | "other_sessions_revoked"
            | "devices_forgotten"
            | "device_removed"
            | "device_proof_failed"
    )
}

/// Writes every event to `foundation`'s log from now on: server failures
/// and panics at warn, a missing page at debug, other refusals and denials
/// at info. Security events and audit actions go at warn or info, as
/// `security_warns` and `audit_warns` say (both with `store-nex`). The
/// first call wins.
pub fn connect(foundation: &Foundation) {
    let (tx, rx) = mpsc::sync_channel::<Line>(QUEUE);
    if QUEUE_TX.set(tx).is_err() {
        return;
    }
    let f = foundation.clone();
    #[cfg(feature = "store-nex")]
    let audit = AuditOut {
        data: AUDIT_DIR
            .get_or_init(|| crate::audit::folder(&foundation.config(), foundation.paths().data()))
            .clone(),
        settings: crate::audit::AuditSettings::from_config(&foundation.config())
            .unwrap_or_default(),
        backup: crate::backup::BackupSettings::from_config(&foundation.config())
            .ok()
            .flatten()
            .map(|b| b.path),
    };
    #[cfg(feature = "store-nex")]
    let _ = AUDIT_OUT.set(std::sync::Mutex::new(audit));
    let _ = std::thread::Builder::new()
        .name("wasp-events".into())
        .spawn(move || {
            // `pre`: what writing an audit line under the batch's lock gave.
            let handle = |line: Line, pre: Option<Result<Option<String>, String>>| {
                #[cfg(not(feature = "store-nex"))]
                let _ = &pre;
                match line {
                    Line::Site {
                        kind,
                        reference,
                        route,
                        status,
                        code,
                        cause,
                    } => {
                        if kind == "failed" && status == 404 {
                            // A missing page (a browser's /favicon.ico, an
                            // old link) is not the site failing.
                            log::debug!(
                                f.log(),
                                "site",
                                event = kind,
                                reference = reference.as_str(),
                                route = route.as_str(),
                                status = u64::from(status),
                                code = code
                            );
                        } else if kind == "panicked" || (kind == "failed" && status >= 500) {
                            log::warn!(
                                f.log(),
                                "site",
                                event = kind,
                                reference = reference.as_str(),
                                route = route.as_str(),
                                status = u64::from(status),
                                code = code,
                                cause = cause.as_str()
                            );
                        } else {
                            log::info!(
                                f.log(),
                                "site",
                                event = kind,
                                reference = reference.as_str(),
                                route = route.as_str(),
                                status = u64::from(status),
                                code = code
                            );
                        }
                    }
                    #[cfg(feature = "store-nex")]
                    Line::Security(what) => {
                        if security_warns(what) {
                            log::warn!(f.log(), "security", event = what);
                        } else {
                            log::info!(f.log(), "security", event = what);
                        }
                    }
                    #[cfg(feature = "store-nex")]
                    Line::Warn(message) => {
                        log::warn!(f.log(), "store", detail = message.as_str());
                    }
                    #[cfg(feature = "store-nex")]
                    Line::Audit {
                        realm,
                        by,
                        action,
                        account,
                        detail,
                        from,
                        kept,
                        rewrite,
                    } => {
                        // Kept whatever the log's level: the audit file is
                        // the record, the log line a copy for whoever reads
                        // the log. A line the request synced is not written
                        // again.
                        let written = match (kept, pre) {
                            (Some(rotated), _) => Ok(rotated),
                            (None, Some(written)) => written,
                            (None, None) => write_later(
                                AUDIT_OUT.get(),
                                &realm,
                                &by,
                                action,
                                &account,
                                &detail,
                                &from,
                                rewrite,
                            ),
                        };
                        match written {
                            Ok(Some(rotated)) => {
                                log::info!(f.log(), "audit file", rotated = rotated.as_str());
                            }
                            Ok(None) => {}
                            Err(why) => {
                                log::warn!(
                                    f.log(),
                                    "audit line not kept",
                                    action = action,
                                    reason = why.as_str()
                                );
                            }
                        }
                        if audit_warns(action) {
                            log::warn!(
                                f.log(),
                                "audit",
                                realm = realm.as_str(),
                                by = by.as_str(),
                                action = action,
                                account = account.as_str(),
                                detail = detail.as_str(),
                                from = from.as_str()
                            );
                        } else if detail.is_empty() {
                            log::info!(
                                f.log(),
                                "audit",
                                realm = realm.as_str(),
                                by = by.as_str(),
                                action = action,
                                account = account.as_str(),
                                from = from.as_str()
                            );
                        } else {
                            log::info!(
                                f.log(),
                                "audit",
                                realm = realm.as_str(),
                                by = by.as_str(),
                                action = action,
                                account = account.as_str(),
                                detail = detail.as_str(),
                                from = from.as_str()
                            );
                        }
                    }
                }
            };
            // The lines waiting, up to a batch: their audit lines written
            // under one hold of the writer's lock, so a request's synced
            // line waits for one batch at most, never for a lock taken
            // again for each line.
            let run = |batch: Vec<Line>| {
                #[cfg(feature = "store-nex")]
                let pre = write_batch(AUDIT_OUT.get(), &batch);
                #[cfg(not(feature = "store-nex"))]
                let pre = vec![None; batch.len()];
                for (line, pre) in batch.into_iter().zip(pre) {
                    handle(line, pre);
                }
            };
            while let Ok(first) = rx.recv() {
                let mut batch = vec![first];
                while batch.len() < EVENTS_BATCH
                    && let Ok(line) = rx.try_recv()
                {
                    batch.push(line);
                }
                run(batch);
                // What waited in the overflow while the queue was full, then
                // a count of what even that had no room for.
                #[cfg(feature = "store-nex")]
                {
                    let mut rest = AUDIT_SPILL.take();
                    while !rest.is_empty() {
                        let after = rest.split_off(rest.len().min(EVENTS_BATCH));
                        run(rest);
                        rest = after;
                    }
                    let lost = AUDIT_SPILL.take_lost();
                    if lost > 0 {
                        log::warn!(f.log(), "audit lines lost", count = lost);
                        run(vec![Line::Audit {
                            realm: String::new(),
                            by: "wasp".to_owned(),
                            action: "audit_lines_lost",
                            account: String::new(),
                            detail: lost.to_string(),
                            from: String::new(),
                            kept: None,
                            rewrite: false,
                        }]);
                    }
                }
            }
        });
}

/// Lines the events thread handles at most under one hold of the audit
/// writer's lock.
const EVENTS_BATCH: usize = 256;

/// Writes the audit lines in `lines` the request didn't write, under one
/// hold of the writer's lock, in appends of at most [`BATCH_BYTES`] with the
/// rotate size checked before each, so a batch takes the file past that
/// size by one append at most. For each line, what writing it gave (a
/// rotation is said by the first line it came before), or `None` for a line
/// with nothing to write (or no writer set up, which the line's own write
/// then says). An append that fails with nothing written is tried again a
/// line at a time, so one failure gives up only the lines that fail on
/// their own; one that may have reached the file is the answer for each of
/// its lines, and none is written twice.
#[cfg(feature = "store-nex")]
fn write_batch(
    out: Option<&std::sync::Mutex<AuditOut>>,
    lines: &[Line],
) -> Vec<Option<Result<Option<String>, String>>> {
    let todo = |l: &Line| matches!(l, Line::Audit { kept: None, .. });
    let Some(out) = out.filter(|_| lines.iter().any(todo)) else {
        return vec![None; lines.len()];
    };
    // The appends: their text, and the lines each holds, each line's text
    // kept for a try on its own.
    let mut appends: Vec<(String, Vec<usize>)> = Vec::new();
    let mut texts: Vec<String> = vec![String::new(); lines.len()];
    for (i, l) in lines.iter().enumerate() {
        if let Line::Audit {
            realm,
            by,
            action,
            account,
            detail,
            from,
            kept: None,
            ..
        } = l
        {
            let line = crate::audit::line_from(realm, by, action, account, detail, from);
            texts[i].clone_from(&line);
            match appends.last_mut() {
                Some((text, held)) if text.len() + line.len() <= BATCH_BYTES => {
                    text.push_str(&line);
                    held.push(i);
                }
                _ => appends.push((line, vec![i])),
            }
        }
    }
    let mut answers: Vec<Option<Result<Option<String>, String>>> = vec![None; lines.len()];
    let held = out
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (text, those) in &appends {
        match held.write_text(text) {
            Ok(mut rotated) => {
                for &i in those {
                    answers[i] = Some(Ok(rotated.take()));
                }
            }
            Err(not) if !not.written && those.len() > 1 => {
                for &i in those {
                    answers[i] = Some(held.write_text(&texts[i]).map_err(String::from));
                }
            }
            Err(not) => {
                let why = String::from(not);
                for &i in those {
                    answers[i] = Some(Err(why.clone()));
                }
            }
        }
    }
    drop(held);
    for (l, answer) in lines.iter().zip(&answers) {
        if let (Line::Audit { rewrite: true, .. }, Some(Err(_))) = (l, answer) {
            AUDIT_REWRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    answers
}

/// The most bytes of audit lines the events thread adds in one append.
#[cfg(feature = "store-nex")]
const BATCH_BYTES: usize = 64 * 1024;

/// Where the events thread writes audit lines.
#[cfg(feature = "store-nex")]
struct AuditOut {
    data: std::path::PathBuf,
    settings: crate::audit::AuditSettings,
    backup: Option<std::path::PathBuf>,
}

#[cfg(feature = "store-nex")]
impl AuditOut {
    /// Sets a full file aside first, then adds the line, synced to disk
    /// when `sync`. Says a rotation.
    #[allow(clippy::too_many_arguments)]
    fn write(
        &self,
        realm: &str,
        by: &str,
        action: &str,
        account: &str,
        detail: &str,
        from: &str,
        sync: bool,
    ) -> Result<Option<String>, crate::audit::NotKept> {
        let rotated = crate::audit::rotate(&self.data, self.settings, self.backup.as_deref())
            .unwrap_or_else(|why| Some(format!("not set aside: {why}")));
        crate::audit::append(
            &self.data.join(crate::audit::FILE),
            &crate::audit::line_from(realm, by, action, account, detail, from),
            sync,
        )?;
        Ok(rotated)
    }

    /// As [`write`](Self::write), for whole lines already made, added in
    /// one write and not synced.
    fn write_text(&self, text: &str) -> Result<Option<String>, crate::audit::NotKept> {
        #[cfg(test)]
        if APPENDS_FAIL.with(|n| n.replace(n.get().saturating_sub(1))) > 0 {
            return Err(crate::audit::NotKept {
                written: false,
                why: "the append was refused (test)".to_owned(),
            });
        }
        let rotated = crate::audit::rotate(&self.data, self.settings, self.backup.as_deref())
            .unwrap_or_else(|why| Some(format!("not set aside: {why}")));
        crate::audit::append(&self.data.join(crate::audit::FILE), text, false)?;
        Ok(rotated)
    }
}

#[cfg(all(test, feature = "store-nex"))]
thread_local! {
    /// Makes this many of the events thread's next appends on this thread
    /// fail with nothing written.
    static APPENDS_FAIL: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Writes one line through the shared writer `out`, one writer at a time.
#[cfg(feature = "store-nex")]
#[allow(clippy::too_many_arguments)]
fn keep_audit(
    out: Option<&std::sync::Mutex<AuditOut>>,
    realm: &str,
    by: &str,
    action: &str,
    account: &str,
    detail: &str,
    from: &str,
    sync: bool,
) -> Result<Option<String>, crate::audit::NotKept> {
    out.ok_or_else(|| crate::audit::NotKept {
        written: false,
        why: "the audit file is not set up".to_owned(),
    })?
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
    .write(realm, by, action, account, detail, from, sync)
}

/// A security line's synced write, on the request's thread: what it wrote
/// (with the rotation, if any), or `None` when it wasn't written and the
/// events thread is to write it again. A failure is counted either way; a
/// line written whose sync failed is not written twice.
#[cfg(feature = "store-nex")]
fn write_now(
    out: Option<&std::sync::Mutex<AuditOut>>,
    realm: &str,
    by: &str,
    action: &str,
    account: &str,
    detail: &str,
    from: &str,
) -> Option<Option<String>> {
    match keep_audit(out, realm, by, action, account, detail, from, true) {
        Ok(rotated) => Some(rotated),
        Err(not) => {
            let n = AUDIT_SYNC_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            sync_failed_said(&not.why, n);
            not.written.then_some(None)
        }
    }
}

/// When a failed audit sync was last said in the log, in seconds since the
/// Unix epoch, plus one (0: never).
#[cfg(feature = "store-nex")]
static SYNC_FAILED_SAID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Says a failed audit sync in the log, at most once a minute, with how
/// many there have been (`audit_sync_failures`).
#[cfg(feature = "store-nex")]
fn sync_failed_said(why: &str, count: u64) {
    use std::sync::atomic::Ordering::Relaxed;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .saturating_add(1);
    let last = SYNC_FAILED_SAID.load(Relaxed);
    if (last == 0 || now.saturating_sub(last) >= 60)
        && SYNC_FAILED_SAID
            .compare_exchange(last, now, Relaxed, Relaxed)
            .is_ok()
    {
        warn(format!(
            "a security audit line could not be synced to disk ({why}); {count} so far (audit_sync_failures)"
        ));
    }
}

/// A line's write on the events thread; a second try that fails too is
/// counted, as a line lost.
#[cfg(feature = "store-nex")]
#[allow(clippy::too_many_arguments)]
fn write_later(
    out: Option<&std::sync::Mutex<AuditOut>>,
    realm: &str,
    by: &str,
    action: &str,
    account: &str,
    detail: &str,
    from: &str,
    rewrite: bool,
) -> Result<Option<String>, String> {
    let written =
        keep_audit(out, realm, by, action, account, detail, from, false).map_err(String::from);
    if rewrite && written.is_err() {
        AUDIT_REWRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    written
}

/// How long an audit line waits for room in a full queue before it goes to
/// the overflow: a request thread is never held longer.
#[cfg(feature = "store-nex")]
const AUDIT_WAIT: std::time::Duration = std::time::Duration::from_millis(20);

/// Audit lines the overflow holds at most; past that they are counted.
#[cfg(feature = "store-nex")]
const AUDIT_SPILL_MAX: usize = 4096;

#[cfg(feature = "store-nex")]
static AUDIT_SPILL: Spill<Line> = Spill::new(AUDIT_SPILL_MAX);

/// Where an item goes when the queue stays full: a bounded overflow the
/// queue's reader empties, then a count of what didn't fit.
#[cfg(feature = "store-nex")]
struct Spill<T> {
    items: std::sync::Mutex<std::collections::VecDeque<T>>,
    max: usize,
    lost: std::sync::atomic::AtomicU64,
}

#[cfg(feature = "store-nex")]
impl<T> Spill<T> {
    const fn new(max: usize) -> Spill<T> {
        Spill {
            items: std::sync::Mutex::new(std::collections::VecDeque::new()),
            max,
            lost: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn take(&self) -> Vec<T> {
        let mut items = self
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        items.drain(..).collect()
    }

    fn take_lost(&self) -> u64 {
        self.lost.swap(0, std::sync::atomic::Ordering::AcqRel)
    }
}

/// What became of an item offered to a queue.
#[cfg(feature = "store-nex")]
#[derive(Debug, PartialEq, Eq)]
enum Offered {
    Queued,
    Spilled,
    Lost,
}

/// Puts `item` on the queue, waiting at most `wait` for room; then in the
/// overflow; then, with that full too, counts it as lost. Never blocks
/// longer than `wait`.
#[cfg(feature = "store-nex")]
fn offer<T>(tx: &SyncSender<T>, spill: &Spill<T>, item: T, wait: std::time::Duration) -> Offered {
    let until = std::time::Instant::now() + wait;
    let mut item = item;
    loop {
        match tx.try_send(item) {
            Ok(()) => return Offered::Queued,
            Err(mpsc::TrySendError::Full(back)) if std::time::Instant::now() < until => {
                item = back;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(mpsc::TrySendError::Full(back) | mpsc::TrySendError::Disconnected(back)) => {
                let mut items = spill
                    .items
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if items.len() < spill.max {
                    items.push_back(back);
                    return Offered::Spilled;
                }
                spill.lost.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                return Offered::Lost;
            }
        }
    }
}

/// A warning from a store while the process boots or runs (a database
/// another process holds), in the log.
#[cfg(feature = "store-nex")]
pub fn warn(message: String) {
    push(Line::Warn(message));
}

/// [`warn`], or on standard error when no log is connected (a command such
/// as `wasp upgrade` or `wasp password` opening the database), so the
/// warning is never lost.
#[cfg(feature = "store-nex")]
pub fn warn_always(message: String) {
    if QUEUE_TX.get().is_some() {
        warn(message);
    } else {
        crate::errln!("warning: {message}");
    }
}

/// The audit file in the data folder (see [`crate::audit`]).
#[cfg(feature = "store-nex")]
pub const AUDIT_FILE: &str = crate::audit::FILE;

/// Adds one line to the audit file at `path` (made owner-only), for the
/// commands that change a stopped site and for the installer; the running
/// site writes its own through [`audit`].
///
/// # Errors
///
/// When the file can't be opened or written.
#[cfg(feature = "store-nex")]
pub fn append_audit(
    path: &std::path::Path,
    realm: &str,
    by: &str,
    action: &str,
    account: &str,
    detail: &str,
) -> Result<(), String> {
    // Rare, and each one changes the site: on disk before it answers.
    crate::audit::append(
        path,
        &crate::audit::line(realm, by, action, account, detail),
        true,
    )
    .map_err(String::from)
}

/// An account action, in the audit file (see [`AUDIT_FILE`]) and in the
/// log as an `audit` line: who did it (an
/// email), what (`password_changed`, `signed_out_everywhere`,
/// `two_step_on`, `two_step_off`, `recovery_codes_made`,
/// `recovery_code_used`, `devices_forgotten`, `account_disabled`,
/// `account_enabled`, `account_removed`, `api_key_made`,
/// `api_key_revoked`), and to which account.
#[cfg(feature = "store-nex")]
pub fn audit(realm: &str, by: &str, action: &'static str, account: &str) {
    audit_with(realm, by, action, account, "");
}

/// [`audit`], with what it was done to (an API key's id and label).
#[cfg(feature = "store-nex")]
pub fn audit_with(realm: &str, by: &str, action: &'static str, account: &str, detail: &str) {
    audit_from(realm, by, action, account, detail, None);
}

/// The request's own part of an audit line: a security action's line is
/// written and synced through `out` before the request answers; any other
/// line, refusals included, is left to the queue and never takes the lock.
/// Says what was kept, and whether the events thread is to write it again
/// (the synced write failed before the line was written).
#[cfg(feature = "store-nex")]
fn keep_first(
    out: Option<&std::sync::Mutex<AuditOut>>,
    realm: &str,
    by: &str,
    action: &str,
    account: &str,
    detail: &str,
    from: &str,
) -> (Option<Option<String>>, bool) {
    if !audit_synced(action) || out.is_none() {
        return (None, false);
    }
    // If the synced write fails, the events thread tries it again and logs
    // why it failed if it fails there too.
    let kept = write_now(out, realm, by, action, account, detail, from);
    let rewrite = kept.is_none();
    (kept, rewrite)
}

/// [`audit_with`], with the address of the client that did it.
#[cfg(feature = "store-nex")]
pub fn audit_from(
    realm: &str,
    by: &str,
    action: &'static str,
    account: &str,
    detail: &str,
    from: Option<std::net::IpAddr>,
) {
    let from = from.map(|a| a.to_string()).unwrap_or_default();
    let (kept, rewrite) = keep_first(AUDIT_OUT.get(), realm, by, action, account, detail, &from);
    // An audit line is a record: it waits a moment for room, then goes to
    // the overflow, and is counted if even that is full. Never dropped
    // silently, and the caller is never held for long.
    if let Some(tx) = QUEUE_TX.get() {
        let _ = offer(
            tx,
            &AUDIT_SPILL,
            Line::Audit {
                realm: realm.to_owned(),
                by: by.to_owned(),
                action,
                account: account.to_owned(),
                detail: detail.to_owned(),
                from,
                rewrite,
                kept,
            },
            AUDIT_WAIT,
        );
    }
}

/// web-net's events, for the site's builder.
#[derive(Clone, Copy, Debug, Default)]
pub struct SiteEvents;

thread_local! {
    /// The reference of the request web-net just refused for its CSRF
    /// token, on this thread: web-net reports the refusal, then renders its
    /// error page on the same thread, and the page names no code.
    static EXPIRED_FORM: RefCell<String> = const { RefCell::new(String::new()) };

    /// The application's error code web-net last reported on this thread,
    /// with the request's reference.
    static LAST_CODE: RefCell<(String, &'static str)> = const { RefCell::new((String::new(), "")) };

    /// The message a handler gave with `site::fail`, with the request's
    /// reference.
    static FAILED: RefCell<(String, String)> = const { RefCell::new((String::new(), String::new())) };
}

/// The application's error code of the request `reference` names, as
/// web-net reported it on this thread (for its error page). Asked once.
pub fn code_of(reference: &str) -> Option<&'static str> {
    LAST_CODE.with(|c| {
        let mut c = c.borrow_mut();
        let hit = (!c.0.is_empty() && c.0 == reference).then_some(c.1);
        c.0.clear();
        hit
    })
}

/// Keeps `message` as what the error page of the request `reference` says
/// (see `site::fail`).
pub fn fail_with(reference: &str, message: &str) {
    FAILED.with(|f| {
        let mut f = f.borrow_mut();
        f.0.clear();
        f.0.push_str(reference);
        f.1.clear();
        f.1.push_str(message);
    });
}

/// The message a handler gave for the request `reference` names, if it
/// gave one. Asked once.
pub fn failed_message(reference: &str) -> Option<String> {
    FAILED.with(|f| {
        let mut f = f.borrow_mut();
        let hit = (!f.0.is_empty() && f.0 == reference).then(|| std::mem::take(&mut f.1));
        f.0.clear();
        hit
    })
}

/// Whether web-net refused the request `reference` names for its form's
/// token (expired, from before a key change, missing), so its error page
/// can say so instead of reading like a permissions error. Asked once.
pub fn form_expired(reference: &str) -> bool {
    EXPIRED_FORM.with(|r| {
        let mut r = r.borrow_mut();
        let hit = !r.is_empty() && *r == reference;
        r.clear();
        hit
    })
}

/// A refusal of the token itself, not of where the request came from (a
/// cross-site post stays a plain refusal).
fn token_refused(code: &str) -> bool {
    matches!(
        code,
        "csrf.missing"
            | "csrf.malformed"
            | "csrf.unknown_key"
            | "csrf.bad_mac"
            | "csrf.stale_session"
            | "csrf.expired"
            | "csrf.not_yet_valid"
            | "csrf.wrong_scope"
    )
}

impl web_net::Events for SiteEvents {
    fn event(&self, e: &web_net::Event<'_>) {
        let reference = e.id.to_string();
        if e.kind == web_net::EventKind::Denied && token_refused(e.code) {
            EXPIRED_FORM.with(|r| *r.borrow_mut() = reference.clone());
        }
        // For the error page web-net renders next on this thread, and for
        // the gateway's log.
        LAST_CODE.with(|c| *c.borrow_mut() = (reference.clone(), e.code));
        gateway_io::note::note(e.code, "", &reference);
        if QUEUE_TX.get().is_none() {
            return;
        }
        let kind = match e.kind {
            web_net::EventKind::Refused => "refused",
            web_net::EventKind::Denied => "denied",
            web_net::EventKind::Failed => "failed",
            web_net::EventKind::Panicked => "panicked",
            web_net::EventKind::Revoked => "revoked",
            _ => "other",
        };
        push(Line::Site {
            kind,
            reference,
            route: e.route.unwrap_or("").to_owned(),
            status: e.status,
            code: e.code,
            cause: e.source.map(ToString::to_string).unwrap_or_default(),
        });
    }
}

/// nex-db's security events, for the database's builder.
#[cfg(feature = "store-nex")]
#[derive(Clone, Copy, Debug, Default)]
pub struct StoreEvents;

#[cfg(feature = "store-nex")]
impl nex_db::Observer for StoreEvents {
    fn on_security_event(&self, event: &nex_db::SecurityEvent) {
        use nex_db::SecurityEvent as S;
        let what = match event {
            S::SignInFailed { .. } => "sign_in_failed",
            S::LockedOut { .. } => "locked_out",
            S::SignInBlocked => "sign_in_blocked",
            S::RevokedSessionPresented => "revoked_session_presented",
            S::RotatedTokenReused { .. } => "rotated_token_reused",
            S::CanaryRequested => "canary_requested",
            S::DecoyPresented => "decoy_presented",
            _ => "other",
        };
        push(Line::Security(what));
    }

    /// A background compaction that failed: logged as a warning with the
    /// store and the count so far. Nothing is lost, and it is retried; a
    /// count that keeps rising means the store can't compact (a full disk,
    /// a damaged run) and its reads grow.
    fn on_storage_event(&self, event: &nex_db::StorageEvent) {
        if let nex_db::StorageEvent::CompactionFailed {
            store,
            failures,
            error,
        } = event
        {
            warn_always(format!(
                "a compaction failed in the store {}: {failures} since the database opened ({error}); nothing is lost, but its reads grow until it compacts",
                store.display()
            ));
        }
    }
}

#[cfg(all(test, feature = "store-nex"))]
mod tests {
    use super::{Offered, Spill, offer};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn security_actions_are_synced_and_routine_ones_are_not() {
        for action in [
            "signed_in",
            "admin_opened",
            "level_changed",
            "chat.room_role",
            "account_removed",
            "original_deleted",
            "original_restored",
            "password_changed",
            "api_key_made",
            "chat.unban",
            "chat.room_unban",
            "chat.report_ban",
            "chat.kick",
            "account_repaired",
            "accounts_cleaned",
            "chat.delete_room",
            "form_deleted",
        ] {
            assert!(super::audit_synced(action), "{action}");
        }
        for action in [
            "form_received",
            "contact_refused_bot",
            "register_refused_busy",
            "name_changed",
            "picture_changed",
            "audit_lines_lost",
            "registered",
        ] {
            assert!(!super::audit_synced(action), "{action}");
        }
    }

    #[test]
    fn queued_audit_lines_are_written_in_one_hold_of_the_lock() {
        let dir = std::env::temp_dir().join(format!("wasp-events-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let out = std::sync::Mutex::new(super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        });
        let line = |action: &'static str, kept: Option<Option<String>>| super::Line::Audit {
            realm: String::new(),
            by: "a".to_owned(),
            action,
            account: String::new(),
            detail: String::new(),
            from: String::new(),
            kept,
            rewrite: false,
        };
        let batch = vec![
            line("signed_in", None),
            line("signed_out", Some(None)),
            super::Line::Warn("w".to_owned()),
            line("sign_in_failed", None),
        ];
        let written = super::write_batch(Some(&out), &batch);
        assert!(matches!(written[0], Some(Ok(_))));
        assert!(written[1].is_none() && written[2].is_none());
        assert!(matches!(written[3], Some(Ok(_))));
        let file = std::fs::read_to_string(dir.join(crate::audit::FILE)).expect("file");
        assert_eq!(file.lines().count(), 2, "{file}");
        assert!(file.contains("signed_in") && file.contains("sign_in_failed"));
        // Nothing to write: the lock isn't taken.
        let held = out.lock().expect("held");
        assert!(
            super::write_batch(Some(&out), &batch[1..3])
                .iter()
                .all(Option::is_none)
        );
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn queued(action: &'static str, detail: String) -> super::Line {
        super::Line::Audit {
            realm: String::new(),
            by: "a".to_owned(),
            action,
            account: String::new(),
            detail,
            from: String::new(),
            kept: None,
            // Not a second try: the lost-line count is shared with other tests.
            rewrite: false,
        }
    }

    #[test]
    fn a_batch_whose_append_fails_says_so_for_every_line() {
        let dir = std::env::temp_dir().join(format!("wasp-events-fails-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        // The audit folder is a file: nothing can be added to it.
        let data = dir.join("not-a-folder");
        std::fs::write(&data, b"x").expect("file");
        let out = std::sync::Mutex::new(super::AuditOut {
            data,
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        });
        let batch: Vec<super::Line> = (0..5)
            .map(|_| queued("sign_in_failed", String::new()))
            .collect();
        let written = super::write_batch(Some(&out), &batch);
        assert!(
            written.iter().all(|w| matches!(w, Some(Err(_)))),
            "{written:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_batch_whose_append_fails_tries_each_line_on_its_own() {
        let dir = std::env::temp_dir().join(format!("wasp-events-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let out = std::sync::Mutex::new(super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        });
        let batch: Vec<super::Line> = (0..5)
            .map(|n| queued("sign_in_failed", format!("try {n}")))
            .collect();
        // The batch's one append fails, then the first two lines' own tries.
        super::APPENDS_FAIL.with(|n| n.set(3));
        let written = super::write_batch(Some(&out), &batch);
        super::APPENDS_FAIL.with(|n| n.set(0));
        let failed: Vec<usize> = (0..5)
            .filter(|&i| matches!(written[i], Some(Err(_))))
            .collect();
        assert_eq!(failed, vec![0, 1], "{written:?}");
        let file = std::fs::read_to_string(dir.join(crate::audit::FILE)).expect("file");
        assert_eq!(file.lines().count(), 3, "{file}");
        for n in 2..5 {
            assert!(file.contains(&format!("try {n}")), "{file}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_batch_after_a_line_cut_short_starts_on_its_own_line() {
        let dir = std::env::temp_dir().join(format!("wasp-events-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        // A stop partway through an earlier batch left half a line.
        std::fs::write(
            dir.join(crate::audit::FILE),
            b"{\"at\":1,\"by\":\"a\",\"act",
        )
        .expect("torn");
        let out = std::sync::Mutex::new(super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        });
        let batch = vec![
            queued("signed_in", String::new()),
            queued("signed_out", String::new()),
        ];
        let written = super::write_batch(Some(&out), &batch);
        assert!(
            written.iter().all(|w| matches!(w, Some(Ok(_)))),
            "{written:?}"
        );
        let file = std::fs::read_to_string(dir.join(crate::audit::FILE)).expect("file");
        let lines: Vec<&str> = file.lines().collect();
        assert_eq!(lines.len(), 3, "{file}");
        assert!(
            lines[1].starts_with('{') && lines[1].contains("signed_in"),
            "{file}"
        );
        assert!(
            lines[2].starts_with('{') && lines[2].contains("signed_out"),
            "{file}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_batch_never_takes_the_file_far_past_its_rotate_size() {
        let dir = std::env::temp_dir().join(format!("wasp-events-size-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let max = 32 * 1024;
        let out = std::sync::Mutex::new(super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings {
                max_size: max,
                ..crate::audit::AuditSettings::default()
            },
            backup: None,
        });
        // A full batch of long lines: about 512 KiB in all.
        let batch: Vec<super::Line> = (0..super::EVENTS_BATCH)
            .map(|_| queued("form_received", "d".repeat(2000)))
            .collect();
        let written = super::write_batch(Some(&out), &batch);
        assert!(
            written.iter().all(|w| matches!(w, Some(Ok(_)))),
            "{written:?}"
        );
        let rotations = written
            .iter()
            .filter(|w| matches!(w, Some(Ok(Some(_)))))
            .count();
        assert!(
            rotations > 1,
            "the file was set aside as it filled: {rotations}"
        );
        let line = 2100;
        let mut total = 0;
        for entry in std::fs::read_dir(&dir).expect("dir").flatten() {
            let size = entry.metadata().expect("meta").len();
            total += size;
            assert!(
                size <= max + (super::BATCH_BYTES + line) as u64,
                "{:?} is {size} bytes",
                entry.file_name()
            );
        }
        assert!(
            total >= (super::EVENTS_BATCH * 2000) as u64,
            "every line kept: {total}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sign_in_line_is_written_while_refusals_flood_the_writer() {
        let dir = std::env::temp_dir().join(format!("wasp-events-flood-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let out = std::sync::Mutex::new(super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        });
        let refusal = || super::Line::Audit {
            realm: String::new(),
            by: "-".to_owned(),
            action: "admin_open_refused",
            account: String::new(),
            detail: String::new(),
            from: String::new(),
            kept: None,
            rewrite: false,
        };
        // No flood; refusals written a line per hold of the lock; and as
        // the events thread writes them, a batch per hold.
        for flood in ["none", "per line", "batched"] {
            let stop = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|s| {
                if flood != "none" {
                    s.spawn(|| {
                        let mut n = 0usize;
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            if flood == "per line" {
                                let _ = super::write_later(
                                    Some(&out),
                                    "",
                                    "-",
                                    "admin_open_refused",
                                    "",
                                    "",
                                    "",
                                    false,
                                );
                                n += 1;
                            } else {
                                let batch: Vec<super::Line> =
                                    (0..super::EVENTS_BATCH).map(|_| refusal()).collect();
                                n += super::write_batch(Some(&out), &batch).len();
                            }
                        }
                        println!("{flood}: refusals written meanwhile: {n}");
                    });
                    std::thread::sleep(Duration::from_millis(50));
                }
                let mut waits: Vec<u128> = (0..200)
                    .map(|_| {
                        let at = Instant::now();
                        let wrote = super::write_now(Some(&out), "", "a", "signed_in", "a", "", "");
                        let waited = at.elapsed().as_micros();
                        assert!(wrote.is_some(), "the sign-in's line was written");
                        std::thread::sleep(Duration::from_millis(2));
                        waited
                    })
                    .collect();
                waits.sort_unstable();
                println!(
                    "{flood}: a sign-in's line waits p50 {} us, p99 {} us, most {} us",
                    waits[100], waits[197], waits[199]
                );
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
            });
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refusal_never_waits_on_a_sync() {
        // A refused admin token or sign-in opens nothing: its line goes
        // through the queue, so a flood of them never holds a request on
        // the disk or on the lock the security lines share.
        for action in ["admin_open_refused", "sign_in_failed", "sign_in_refused"] {
            assert!(!super::audit_synced(action), "{action}");
        }
        // With the shared writer held by another line, a refusal returns
        // at once, and writes nothing on the request's thread...
        let dir = std::env::temp_dir().join(format!("wasp-events-refusal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let out = std::sync::Mutex::new(super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        });
        let held = out.lock().expect("held");
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            let out = &out;
            let tx2 = tx.clone();
            s.spawn(move || {
                let kept = super::keep_first(Some(out), "", "-", "admin_open_refused", "", "", "");
                let _ = tx2.send(("refused", kept));
            });
            let (what, kept) = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("never waited");
            assert_eq!((what, kept), ("refused", (None, false)));
            // ...while a sign-in that lets someone in waits for its sync.
            s.spawn(move || {
                let kept = super::keep_first(Some(out), "", "-", "signed_in", "", "", "");
                let _ = tx.send(("signed_in", kept));
            });
            assert!(
                rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "waits its turn"
            );
            drop(held);
            let (what, (kept, rewrite)) = rx.recv_timeout(Duration::from_secs(5)).expect("written");
            assert_eq!(what, "signed_in");
            assert!(kept.is_some() && !rewrite);
        });
        let file = std::fs::read_to_string(dir.join(crate::audit::FILE)).expect("file");
        assert!(file.contains("signed_in") && !file.contains("admin_open_refused"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_synced_write_is_written_again_and_both_failures_are_counted() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = std::env::temp_dir().join(format!("wasp-events-rewrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = |data: std::path::PathBuf| {
            std::sync::Mutex::new(super::AuditOut {
                data,
                settings: crate::audit::AuditSettings::default(),
                backup: None,
            })
        };
        let line = |o, who| super::write_now(Some(o), "users", who, "signed_in", who, "", "");
        let again =
            |o, who| super::write_later(Some(o), "users", who, "signed_in", who, "", "", true);
        let lines = |who: &str| {
            std::fs::read_to_string(dir.join(crate::audit::FILE))
                .unwrap_or_default()
                .lines()
                .filter(|l| l.contains(&format!("\"by\":\"{who}\"")))
                .count()
        };
        let sync0 = super::AUDIT_SYNC_FAILURES.load(Relaxed);
        let rewrite0 = super::AUDIT_REWRITE_FAILURES.load(Relaxed);
        // Not written (the folder isn't there yet): counted, then written
        // again by the events thread, once.
        let here = out(dir.clone());
        assert_eq!(line(&here, "a@x.test"), None);
        assert_eq!(super::AUDIT_SYNC_FAILURES.load(Relaxed), sync0 + 1);
        std::fs::create_dir_all(&dir).expect("dir");
        again(&here, "a@x.test").expect("written again");
        assert_eq!(lines("a@x.test"), 1);
        assert_eq!(super::AUDIT_REWRITE_FAILURES.load(Relaxed), rewrite0);
        // Written, but its sync failed: counted, and never written twice.
        std::fs::remove_file(dir.join(crate::audit::FILE)).expect("a new file");
        crate::durable::test::fail(true);
        let kept = line(&here, "b@x.test");
        crate::durable::test::fail(false);
        assert_eq!(kept, Some(None));
        assert_eq!(super::AUDIT_SYNC_FAILURES.load(Relaxed), sync0 + 2);
        assert_eq!(lines("b@x.test"), 1);
        // A second write that fails too is a line lost, and counted.
        let gone = out(dir.join("not-there"));
        assert_eq!(line(&gone, "c@x.test"), None);
        assert!(again(&gone, "c@x.test").is_err());
        assert_eq!(super::AUDIT_SYNC_FAILURES.load(Relaxed), sync0 + 3);
        assert_eq!(super::AUDIT_REWRITE_FAILURES.load(Relaxed), rewrite0 + 1);
        assert_eq!(
            super::audit_status_fields()[1],
            ("audit_rewrite_failures", rewrite0 + 1)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_synced_write_is_in_the_file_when_it_returns() {
        let dir = std::env::temp_dir().join(format!("wasp-events-synced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let out = super::AuditOut {
            data: dir.clone(),
            settings: crate::audit::AuditSettings::default(),
            backup: None,
        };
        let _ = crate::durable::test::synced();
        out.write(
            "users",
            "a@example.com",
            "signed_in",
            "a@example.com",
            "",
            "",
            true,
        )
        .expect("written");
        assert_eq!(crate::durable::test::synced(), vec![dir.clone()]);
        let text = std::fs::read_to_string(dir.join(crate::audit::FILE)).expect("read");
        assert!(text.contains("\"action\":\"signed_in\""), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stalled_writer_never_holds_the_caller_and_nothing_goes_silently() {
        // A queue of one whose reader never reads: the writer is stalled
        // (a full or slow disk).
        let (tx, rx) = mpsc::sync_channel::<u32>(1);
        let spill = Spill::new(2);
        let wait = Duration::from_millis(20);
        assert_eq!(offer(&tx, &spill, 1, wait), Offered::Queued);
        let started = Instant::now();
        assert_eq!(offer(&tx, &spill, 2, wait), Offered::Spilled);
        assert_eq!(offer(&tx, &spill, 3, wait), Offered::Spilled);
        assert_eq!(offer(&tx, &spill, 4, wait), Offered::Lost);
        assert_eq!(offer(&tx, &spill, 5, wait), Offered::Lost);
        // Four offers to a full queue, each held about `wait`, never more.
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        // The reader comes back: the queue, then the overflow, then the count.
        assert_eq!(rx.try_recv(), Ok(1));
        assert_eq!(spill.take(), vec![2, 3]);
        assert_eq!(spill.take_lost(), 2);
        assert_eq!(spill.take_lost(), 0, "counted once");
        // With room again, an item is queued.
        assert_eq!(offer(&tx, &spill, 6, wait), Offered::Queued);
        // A reader that is gone: the overflow, not a hang.
        drop(rx);
        assert_eq!(offer(&tx, &spill, 7, wait), Offered::Spilled);
    }
}
