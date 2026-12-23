//! What an account does to itself, and what an administrator does to
//! accounts: change a password, sign out everywhere, two-step sign-in (TOTP
//! and recovery codes, through nex-db), remembered devices, and disable,
//! enable, remove.
//!
//! The account directory (`wasp-accounts`) holds, beside each account's
//! identifier, two fields wasp keeps itself: `totp` (`on` while two-step
//! sign-in is on) and `devices_after` (Unix milliseconds: a device
//! remembered at or before it no longer skips the code).

use std::time::{Duration, SystemTime};

use nex_db::Patch;
use wasp_core::UserId;

use super::{
    ADMIN_ROLE, DEFAULT_REALM, EDITOR_ROLE, MAX_ENTRIES, MEMBER_ROLE, NexAuth, StoreError,
    StoreErrorKind, account_of, hex_of, nex, user_of,
};
use crate::policy::Rules;
use wasp_core::SessionId;

/// Wrong codes per account, counted toward `[auth.lockout]`: nex-db counts
/// wrong passwords itself, and a wrong code here locks the account the same
/// way.
#[derive(Debug, Default)]
pub(super) struct Failures(
    std::sync::Mutex<std::collections::HashMap<UserId, (std::time::Instant, u32)>>,
);

impl Failures {
    /// Counts one wrong code: `true` when that reaches `attempts` within
    /// `window`.
    fn count(&self, user: UserId, attempts: u32, window: Duration) -> bool {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        if map.len() >= MAX_ENTRIES {
            map.retain(|_, (since, _)| now.duration_since(*since) < window);
        }
        let entry = map.entry(user).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 >= attempts {
            map.remove(&user);
            return true;
        }
        false
    }

    fn clear(&self, user: UserId) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&user);
    }
}

/// How a code at the second step went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeCheck {
    /// A good code from the authenticator app.
    Code,
    /// A good recovery code, now used up.
    Recovery,
    /// Wrong.
    Wrong,
    /// The account is locked out, suspended, or banned.
    Blocked,
}

/// One account as the administrator's list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRow {
    /// The account.
    pub user: UserId,
    /// Its email (lower case).
    pub identifier: String,
    /// Its roles, by name.
    pub roles: Vec<String>,
    /// `active`, `disabled`, `locked`, `banned`, or `pending`.
    pub standing: &'static str,
    /// Whether two-step sign-in is on.
    pub totp: bool,
    /// The name it shows others (empty when it has none of its own).
    pub name: String,
    /// Its level: `member`, `editor`, `admin`, or `""` with none of them.
    pub level: &'static str,
}

/// The levels an administrator gives an account, lowest first. A level is
/// the site's roles and nothing else: each holds the roles of the ones
/// below it, and any other role an account has is left alone.
pub const LEVELS: [&str; 3] = [MEMBER_ROLE, EDITOR_ROLE, ADMIN_ROLE];

/// The roles of `level`, when it is one.
fn level_roles(level: &str) -> Option<&'static [&'static str]> {
    let at = LEVELS.iter().position(|l| *l == level)?;
    Some(&LEVELS[..=at])
}

/// The level of an account holding `roles`: the highest it has.
#[must_use]
pub fn level_of(roles: &[String]) -> &'static str {
    LEVELS
        .iter()
        .rev()
        .find(|l| roles.iter().any(|r| r == **l))
        .copied()
        .unwrap_or("")
}

/// What [`NexAuth::add_account`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Added {
    /// The new account.
    Made(UserId),
    /// Another account has the email: nothing made.
    Taken,
    /// The password breaks the level's rules: why.
    Weak(String),
    /// Not an email address, or not a level.
    Invalid,
}

/// Where a sign-in came from: kept with its session for the account page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInFrom {
    /// The device, named from its user agent (`Firefox on Windows`).
    pub device: String,
    /// The client's address.
    pub address: Option<std::net::IpAddr>,
}

impl SignInFrom {
    /// From a request's `User-Agent` and client address.
    #[must_use]
    pub fn new(user_agent: Option<&str>, address: Option<std::net::IpAddr>) -> SignInFrom {
        SignInFrom {
            device: device_of(user_agent.unwrap_or("")),
            address,
        }
    }
}

/// A short name for the device a user agent describes.
#[must_use]
pub fn device_of(ua: &str) -> String {
    let has = |s: &str| ua.contains(s);
    let browser = if has("Edg/") {
        "Edge"
    } else if has("OPR/") {
        "Opera"
    } else if has("Firefox/") {
        "Firefox"
    } else if has("Chrome/") {
        "Chrome"
    } else if has("Safari/") {
        "Safari"
    } else if has("curl/") {
        "curl"
    } else {
        ""
    };
    let system = if has("iPhone") || has("iPad") {
        "iOS"
    } else if has("Android") {
        "Android"
    } else if has("Windows") {
        "Windows"
    } else if has("Mac OS X") || has("Macintosh") {
        "macOS"
    } else if has("Linux") {
        "Linux"
    } else {
        ""
    };
    match (browser, system) {
        ("", "") => "Unknown device".to_owned(),
        (b, "") => b.to_owned(),
        ("", s) => format!("A browser on {s}"),
        (b, s) => format!("{b} on {s}"),
    }
}

#[cfg(test)]
mod device_tests {
    use super::device_of;

    #[test]
    fn devices_are_named_from_the_user_agent() {
        for (ua, name) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
                "Firefox on Windows",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
                "Safari on macOS",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36",
                "Chrome on Android",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/130.0 Safari/537.36 Edg/130.0",
                "Edge on Windows",
            ),
            ("curl/8.5.0", "curl"),
            ("", "Unknown device"),
        ] {
            assert_eq!(device_of(ua), name, "{ua}");
        }
    }
}

/// One session of an account, for its page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRow {
    /// nex-db's id for it (32 hex digits), for the revoke button.
    pub id: String,
    /// The device it signed in from, or empty when not known.
    pub device: String,
    /// The address it signed in from, or empty.
    pub address: String,
    /// When it signed in.
    pub signed_in: SystemTime,
    /// When it was last used.
    pub last_used: SystemTime,
    /// The session that asked (`this one`).
    pub current: bool,
}

/// The directory's session records: `/<account>/s/<session>`.
const SESSION_KIND: &str = "session";

/// What [`NexAuth::change_email`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmailChange {
    /// The account signs in with the new email now, not with `old`.
    Changed {
        /// The email it had.
        old: String,
    },
    /// The account has that email already: nothing changed.
    Same,
    /// Another account has the email: nothing changed.
    Taken,
    /// Not an email address: nothing changed.
    Invalid,
}

/// The suspension reason a disable writes.
const DISABLED: u32 = 2;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether `code` is an authenticator app's code (six digits) rather than a
/// recovery code.
fn app_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

impl NexAuth {
    /// The directory entry of `user`: its entity and published fields.
    fn entry(&self, user: UserId) -> Result<Option<(nex_db::EntityId, nex_db::Entry)>, StoreError> {
        let content = self.db.db().content();
        let path = format!("/{}", hex_of(account_of(user)));
        let Some(route) = content.resolve(&self.directory, &path).map_err(nex)? else {
            return Ok(None);
        };
        let rid = route.entity();
        Ok(content.get(rid).map_err(nex)?.map(|e| (rid, e)))
    }

    fn field(&self, user: UserId, name: &str) -> Result<Option<String>, StoreError> {
        Ok(self.entry(user)?.and_then(|(_, e)| {
            e.field(name)
                .and_then(nex_db::Value::as_text)
                .map(str::to_owned)
        }))
    }

    pub(super) fn set_field(
        &self,
        user: UserId,
        name: &str,
        value: &str,
    ) -> Result<(), StoreError> {
        let Some((rid, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let content = self.db.db().content();
        content
            .save_draft(rid, Patch::new().set(name, value))
            .map_err(nex)?;
        content.publish(rid).map_err(nex)?;
        Ok(())
    }

    /// The email `user` signs in with, when the directory knows it.
    pub fn identifier_of(&self, user: UserId) -> Result<Option<String>, StoreError> {
        self.field(user, "identifier")
    }

    /// The name `user` shows others: the one it signed up with, else the
    /// part of its email before the `@` (a boot account, which never signs
    /// up).
    pub fn display_name(&self, user: UserId) -> Result<Option<String>, StoreError> {
        if let Some(name) = self.field(user, "name")? {
            return Ok(Some(name));
        }
        Ok(self
            .field(user, "identifier")?
            .and_then(|i| i.split('@').next().map(str::to_owned))
            .filter(|n| !n.is_empty()))
    }

    /// Whether `user` has two-step sign-in on.
    pub fn totp_on(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.field(user, "totp")?.as_deref() == Some("on"))
    }

    /// Whether `user` gets mail about chat messages it missed: on unless it
    /// turned it off.
    pub fn chat_mail_on(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.field(user, "chat_mail")?.as_deref() != Some("off"))
    }

    /// Turns mail about missed chat messages on or off for `user`.
    pub fn set_chat_mail(&self, user: UserId, on: bool) -> Result<(), StoreError> {
        self.set_field(user, "chat_mail", if on { "" } else { "off" })
    }

    /// Whether a device remembered for `user` at `set_at` (Unix
    /// milliseconds) still skips the code under `rules`.
    pub fn remembered(&self, user: UserId, set_at: u64, rules: &Rules) -> Result<bool, StoreError> {
        if rules.every_login || rules.remember.is_zero() {
            return Ok(false);
        }
        let after: u64 = self
            .field(user, "devices_after")?
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let remember = u64::try_from(rules.remember.as_millis()).unwrap_or(u64::MAX);
        Ok(set_at > after && now_ms() < set_at.saturating_add(remember))
    }

    /// When `user`'s password last changed or its devices were forgotten,
    /// in Unix milliseconds (0 when never): a password reset link made
    /// before then no longer works, so a link works once.
    pub fn secrets_changed_ms(&self, user: UserId) -> Result<u64, StoreError> {
        Ok(self
            .field(user, "devices_after")?
            .and_then(|t| t.parse().ok())
            .unwrap_or(0))
    }

    /// Every device remembered for `user` until now asks for a code again.
    pub fn forget_devices(&self, user: UserId) -> Result<(), StoreError> {
        self.set_field(user, "devices_after", &now_ms().to_string())
    }

    /// Holds `user`, just signed up, until its email is confirmed or an
    /// administrator approves it: it signs in and reads, and may not post.
    pub fn hold_new(&self, user: UserId) -> Result<(), StoreError> {
        self.auth()?
            .set_standing(
                account_of(user),
                nex_db::Standing::PendingVerification,
                None,
            )
            .map_err(nex)?;
        Ok(())
    }

    /// Whether `user` is held, waiting to be confirmed.
    pub fn is_held(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(matches!(
            self.auth()?.standing(account_of(user)).map_err(nex)?,
            Some(nex_db::Standing::PendingVerification)
        ))
    }

    /// Lets a held `user` post, `by` an administrator or by its own
    /// confirmed email: `false`, and nothing changed, for any other
    /// standing.
    pub fn confirm(&self, user: UserId, by: Option<UserId>) -> Result<bool, StoreError> {
        let auth = self.auth()?;
        let account = account_of(user);
        if !matches!(
            auth.standing(account).map_err(nex)?,
            Some(nex_db::Standing::PendingVerification)
        ) {
            return Ok(false);
        }
        auth.set_standing(account, nex_db::Standing::Active, by.map(account_of))
            .map_err(nex)?;
        Ok(true)
    }

    /// Whether `user` is still an account here: `false` once removed.
    pub fn exists(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self
            .auth()?
            .standing(account_of(user))
            .map_err(nex)?
            .is_some())
    }

    /// Whether `user` may sign in now: active, or not yet verified (not
    /// locked out, disabled, banned, or gone).
    pub fn may_sign_in(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(matches!(
            self.auth()?.standing(account_of(user)).map_err(nex)?,
            Some(nex_db::Standing::Active | nex_db::Standing::PendingVerification)
        ))
    }

    /// The second step of a sign-in: a code from the authenticator app, or
    /// a recovery code. Wrong codes count toward the lockout.
    pub fn check_code(&self, user: UserId, code: &str) -> Result<CodeCheck, StoreError> {
        let account = account_of(user);
        let auth = self.auth()?;
        if !self.may_sign_in(user)? {
            return Ok(CodeCheck::Blocked);
        }
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let good = if app_code(&code) {
            self.app_code_good(account, &code)?
                .then_some(CodeCheck::Code)
        } else if !code.is_empty() && code.len() <= 32 {
            auth.use_recovery_code(account, &code)
                .map_err(nex)?
                .then_some(CodeCheck::Recovery)
        } else {
            None
        };
        if let Some(good) = good {
            self.failures.clear(user);
            return Ok(good);
        }
        let l = self.policy().lockout;
        if self.failures.count(user, l.attempts, l.window) {
            let until = SystemTime::now() + l.duration;
            auth.set_standing(account, nex_db::Standing::LockedOut { until }, None)
                .map_err(nex)?;
            return Ok(CodeCheck::Blocked);
        }
        Ok(CodeCheck::Wrong)
    }

    #[cfg(feature = "mfa")]
    fn app_code_good(&self, account: nex_db::AccountId, code: &str) -> Result<bool, StoreError> {
        self.auth()?.check_totp(account, code).map_err(nex)
    }

    #[cfg(not(feature = "mfa"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn app_code_good(&self, _account: nex_db::AccountId, _code: &str) -> Result<bool, StoreError> {
        Ok(false)
    }

    /// Whether `password` is `user`'s password now.
    pub fn password_is(&self, user: UserId, password: &str) -> Result<bool, StoreError> {
        let Some(identifier) = self.identifier_of(user)? else {
            return Ok(false);
        };
        Ok(matches!(
            self.auth()?
                .verify_password(&identifier, password)
                .map_err(nex)?,
            nex_db::PasswordCheck::Verified(a) | nex_db::PasswordCheck::NeedsSecondFactor { account: a }
                if a == account_of(user)
        ))
    }

    /// Changes `user`'s password: `current` must be its password now and
    /// `new` must keep its rules. Every session of the account ends and the
    /// remembered devices are forgotten; the new session's cookie value comes
    /// back, bound to `device` when it names one. `Ok(Err(why))` when it is
    /// refused, in words for the person.
    pub fn change_password(
        &self,
        user: UserId,
        current: &str,
        new: &str,
        from: &SignInFrom,
        device: super::BoundTo,
    ) -> Result<Result<String, String>, StoreError> {
        if !self.password_is(user, current)? {
            return Ok(Err("The current password is not right.".to_owned()));
        }
        if let Some(why) = self.rules(user)?.refuse(new) {
            return Ok(Err(why));
        }
        let auth = self.auth()?;
        let hashed = auth.hash_password(new).map_err(nex)?;
        let account = account_of(user);
        // A key made by whoever had the old password goes with it, and so
        // does everything open with the old sessions. The keys go first:
        // when they cannot be listed now, nothing has changed yet and the
        // person tries again, never left with a new password and old keys.
        self.revoke_api_keys(user)?;
        auth.set_password(account, &hashed).map_err(nex)?;
        let _ = auth.revoke_all(account).map_err(nex)?;
        self.forget_devices(user)?;
        self.revoker.account_sockets(user.0);
        self.open_session_on(user, from, device).map(Ok)
    }

    /// Keeps where session `id` of `user` signed in from, when, and the id
    /// wasp knows it by (to tell "this one" on the account page, and to
    /// close what it opened when it is revoked).
    pub(super) fn record_session(
        &self,
        user: UserId,
        id: nex_db::SessionId,
        token: SessionId,
        from: &SignInFrom,
    ) -> Result<(), StoreError> {
        let content = self.db.db().content();
        let entity = nex_db::Entity::new(SESSION_KIND)
            .site(self.directory.as_ref())
            .path(format!("/{}/s/{id}", hex_of(account_of(user))))
            .field("token", format!("{:032x}", token.0))
            .field(
                "signed_in",
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
                    .to_string(),
            )
            .field("device", from.device.as_str())
            .field(
                "address",
                from.address.map(|a| a.to_string()).unwrap_or_default(),
            );
        match content.put(entity) {
            Ok(_) | Err(nex_db::Error::AlreadyExists { .. }) => Ok(()),
            Err(e) => Err(nex(e)),
        }
    }

    /// Moves `user`'s record of session `old` to `new`, the id nex-db gave
    /// the session when its token was replaced: the same sign-in, so where
    /// and when it signed in stay.
    #[cfg(feature = "devices")]
    pub(super) fn move_session_record(
        &self,
        user: UserId,
        old: nex_db::SessionId,
        new: nex_db::SessionId,
    ) -> Result<(), StoreError> {
        let account = account_of(user);
        let content = self.db.db().content();
        let at = |id: nex_db::SessionId| format!("/{}/s/{id}", hex_of(account));
        let Some(route) = content.resolve(&self.directory, &at(old)).map_err(nex)? else {
            return Ok(());
        };
        let Some(record) = content.get(route.entity()).map_err(nex)? else {
            return Ok(());
        };
        let mut entity = nex_db::Entity::new(SESSION_KIND)
            .site(self.directory.as_ref())
            .path(at(new));
        for name in ["token", "signed_in", "device", "address"] {
            if let Some(v) = record.field(name).and_then(nex_db::Value::as_text) {
                entity = entity.field(name, v);
            }
        }
        match content.put(entity) {
            Ok(_) | Err(nex_db::Error::AlreadyExists { .. }) => {}
            Err(e) => return Err(nex(e)),
        }
        let _ = content.delete(route.entity());
        Ok(())
    }

    /// Every live session of `user`, newest first, `current` marking the
    /// one with the token digest `this`. Records of sessions that ended go.
    pub fn sessions_of(
        &self,
        user: UserId,
        this: SessionId,
    ) -> Result<Vec<SessionRow>, StoreError> {
        let account = account_of(user);
        let content = self.db.db().content();
        let live = self.auth()?.sessions(account).map_err(nex)?;
        let prefix = format!("/{}/s/", hex_of(account));
        let mut rows = Vec::with_capacity(live.len());
        for s in &live {
            let path = format!("{prefix}{}", s.id());
            let record = match content.resolve(&self.directory, &path).map_err(nex)? {
                Some(route) => content.get(route.entity()).map_err(nex)?,
                None => None,
            };
            let field = |name: &str| {
                record
                    .as_ref()
                    .and_then(|r| r.field(name))
                    .and_then(nex_db::Value::as_text)
                    .unwrap_or("")
                    .to_owned()
            };
            rows.push(SessionRow {
                id: s.id().to_string(),
                current: field("token") == format!("{:032x}", this.0),
                device: field("device"),
                address: field("address"),
                // nex-db's time is the newest token's; the record keeps when
                // the session signed in.
                signed_in: field("signed_in").parse::<u64>().ok().map_or_else(
                    || s.created_at(),
                    |t| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(t),
                ),
                last_used: s.last_used_at(),
            });
        }
        // Records of sessions nex-db no longer has.
        let mut page = content
            .list(
                &nex_db::Listing::latest(SESSION_KIND)
                    .site(self.directory.as_ref())
                    .limit(1000),
            )
            .map_err(nex)?;
        let mut gone = Vec::new();
        loop {
            for e in page.items() {
                if let Some((_, p)) = e.route()
                    && let Some(id) = p.strip_prefix(&prefix)
                    && !live.iter().any(|s| s.id().to_string() == id)
                {
                    gone.push(e.id());
                }
            }
            match page.next() {
                Some(c) => page = content.next_page(c).map_err(nex)?,
                None => break,
            }
        }
        for rid in gone {
            let _ = content.delete(rid);
        }
        rows.sort_by_key(|r| std::cmp::Reverse(r.signed_in));
        Ok(rows)
    }

    /// Ends `user`'s session `id` (32 hex digits): `false` when it has no
    /// such session.
    pub fn revoke_session(&self, user: UserId, id: &str) -> Result<bool, StoreError> {
        let Ok(sid) = id.parse::<nex_db::SessionId>() else {
            return Ok(false);
        };
        let account = account_of(user);
        let ended = self.auth()?.revoke_session(account, sid).map_err(nex)?;
        let content = self.db.db().content();
        let path = format!("/{}/s/{sid}", hex_of(account));
        if let Some(route) = content.resolve(&self.directory, &path).map_err(nex)? {
            // What the session opened (a WebSocket) ends with it, by the id
            // the authenticator gave it: its token's digest, kept here.
            let digest = content.get(route.entity()).ok().flatten().and_then(|r| {
                r.field("token")
                    .and_then(nex_db::Value::as_text)
                    .and_then(|t| u128::from_str_radix(t, 16).ok())
            });
            if let Some(d) = digest {
                self.revoker.session(d);
            }
            let _ = content.delete(route.entity());
        }
        Ok(ended)
    }

    /// Ends every session of `user` but the one with the token digest
    /// `this`; how many ended.
    pub fn revoke_others(&self, user: UserId, this: SessionId) -> Result<usize, StoreError> {
        let mut ended = 0;
        for row in self.sessions_of(user, this)? {
            if !row.current && self.revoke_session(user, &row.id)? {
                ended += 1;
            }
        }
        Ok(ended)
    }

    /// Ends every session `user` holds (this one too), forgets its
    /// remembered devices and revokes its API keys; how many sessions
    /// ended.
    pub fn sign_out_everywhere(&self, user: UserId) -> Result<u32, StoreError> {
        // Keys first, as for a password change.
        self.revoke_api_keys(user)?;
        let ended = self.auth()?.revoke_all(account_of(user)).map_err(nex)?;
        self.forget_devices(user)?;
        self.revoker.account_sockets(user.0);
        Ok(ended)
    }

    /// Starts two-step sign-in for `user`: the secret to type into an
    /// authenticator app, and the `otpauth://` link a QR code would carry.
    /// Codes are not asked for until one is confirmed.
    #[cfg(feature = "mfa")]
    pub fn start_totp(
        &self,
        user: UserId,
        issuer: &str,
    ) -> Result<(crypt_io::Zeroizing<String>, crypt_io::Zeroizing<String>), StoreError> {
        let label = self.identifier_of(user)?.unwrap_or_default();
        let enrollment = self.auth()?.add_totp(account_of(user)).map_err(nex)?;
        Ok((enrollment.secret(), enrollment.uri(issuer, &label)))
    }

    /// Confirms two-step sign-in with a code from the app: the recovery
    /// codes to show once (`[auth.mfa] recovery_codes` of them), or `None`
    /// when the code is wrong. Remembered devices are forgotten.
    #[cfg(feature = "mfa")]
    pub fn confirm_totp(
        &self,
        user: UserId,
        code: &str,
    ) -> Result<Option<Vec<String>>, StoreError> {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let account = account_of(user);
        let auth = self.auth()?;
        if !app_code(&code) || !auth.confirm_totp(account, &code).map_err(nex)? {
            return Ok(None);
        }
        self.set_field(user, "totp", "on")?;
        self.forget_devices(user)?;
        self.recovery_codes(user).map(Some)
    }

    /// New recovery codes for `user`, replacing the old ones: the ones to
    /// show (nex-db makes ten; the rest are never shown, so never usable).
    pub fn recovery_codes(&self, user: UserId) -> Result<Vec<String>, StoreError> {
        let show = self.policy().recovery_codes;
        let codes = self
            .auth()?
            .new_recovery_codes(account_of(user))
            .map_err(nex)?;
        Ok(codes.codes().take(show).map(str::to_owned).collect())
    }

    /// Turns two-step sign-in off for `user`.
    #[cfg(feature = "mfa")]
    pub fn remove_totp(&self, user: UserId) -> Result<(), StoreError> {
        let _ = self.auth()?.remove_totp(account_of(user)).map_err(nex)?;
        self.set_field(user, "totp", "")?;
        self.forget_devices(user)
    }

    /// Every account, for the administrator.
    pub fn account_rows(&self) -> Result<Vec<AccountRow>, StoreError> {
        let auth = self.auth()?;
        let mut rows = Vec::new();
        for (identifier, user) in self.accounts()? {
            let account = account_of(user);
            let (_, roles) = self.roles_of(account)?;
            let standing = match auth.standing(account).map_err(nex)? {
                Some(nex_db::Standing::Active) => "active",
                Some(nex_db::Standing::PendingVerification) => "pending",
                Some(nex_db::Standing::LockedOut { .. }) => "locked",
                Some(nex_db::Standing::Suspended { .. }) => "disabled",
                Some(nex_db::Standing::Banned { .. }) => "banned",
                Some(_) | None => continue,
            };
            rows.push(AccountRow {
                user,
                identifier,
                level: level_of(&roles),
                roles,
                standing,
                totp: self.totp_on(user)?,
                name: self.field(user, "name")?.unwrap_or_default(),
            });
        }
        rows.sort_by(|a, b| a.identifier.cmp(&b.identifier));
        Ok(rows)
    }

    /// Sets the password of the account `identifier` names, for someone who
    /// has lost it (`wasp password`, run while the site is stopped). The
    /// account's own password rules apply. Every session ends, remembered
    /// devices are forgotten, its API keys go, and a lockout is lifted; a
    /// ban or a disable stays. `Ok(Err(why))` when it is refused.
    pub fn reset_password(
        &self,
        identifier: &str,
        new: &str,
    ) -> Result<Result<(), String>, StoreError> {
        let Some(user) = self.known(identifier)? else {
            return Ok(Err(format!("there is no account `{}`", identifier.trim())));
        };
        if let Some(why) = self.rules(user)?.refuse(new) {
            return Ok(Err(why));
        }
        let auth = self.auth()?;
        let hashed = auth.hash_password(new).map_err(nex)?;
        let account = account_of(user);
        // Keys first, as for a password change.
        self.revoke_api_keys(user)?;
        auth.set_password(account, &hashed).map_err(nex)?;
        let _ = auth.revoke_all(account).map_err(nex)?;
        if matches!(
            auth.standing(account).map_err(nex)?,
            Some(nex_db::Standing::LockedOut { .. })
        ) {
            auth.set_standing(account, nex_db::Standing::Active, None)
                .map_err(nex)?;
        }
        self.failures.clear(user);
        self.forget_devices(user)?;
        self.revoker.account_sockets(user.0);
        Ok(Ok(()))
    }

    /// Disables `user` until enabled: every session it holds ends, and its
    /// remembered devices are forgotten.
    pub fn disable(&self, user: UserId, by: UserId) -> Result<(), StoreError> {
        let auth = self.auth()?;
        let account = account_of(user);
        auth.set_standing(
            account,
            nex_db::Standing::Suspended {
                until: None,
                reason: DISABLED,
            },
            Some(account_of(by)),
        )
        .map_err(nex)?;
        let _ = auth.revoke_all(account).map_err(nex)?;
        self.revoker.account(user.0);
        self.forget_devices(user)
    }

    /// Lets `user` sign in again after a disable or a lockout: `false`, and
    /// nothing changed, for any other standing (a ban, an unverified account
    /// stay as they are).
    pub fn enable(&self, user: UserId, by: UserId) -> Result<bool, StoreError> {
        let auth = self.auth()?;
        let account = account_of(user);
        if !matches!(
            auth.standing(account).map_err(nex)?,
            Some(nex_db::Standing::Suspended { .. } | nex_db::Standing::LockedOut { .. })
        ) {
            return Ok(false);
        }
        self.failures.clear(user);
        auth.set_standing(account, nex_db::Standing::Active, Some(account_of(by)))
            .map_err(nex)?;
        Ok(true)
    }

    /// Gives `user` the email `new` to sign in with, in place of the one it
    /// has. One commit adds the new email and drops the old one, in the
    /// account and in the directory, and nex-db refuses an email another
    /// account has inside that commit: two changes to the same email at
    /// once can never both win. Sessions, password and roles stay.
    pub fn change_email(&self, user: UserId, new: &str) -> Result<EmailChange, StoreError> {
        let new = new.trim().to_lowercase();
        if !crate::site_register::email_ok(&new) {
            return Ok(EmailChange::Invalid);
        }
        let Some((rid, entry)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let old = entry
            .field("identifier")
            .and_then(nex_db::Value::as_text)
            .unwrap_or_default()
            .to_owned();
        if old == new {
            return Ok(EmailChange::Same);
        }
        let account = account_of(user);
        let realm = self.realm.clone();
        let result = self.db.db().commit(|tx| {
            {
                let mut auth = if &*realm == DEFAULT_REALM {
                    tx.auth()
                } else {
                    tx.auth_realm(&realm)?
                };
                auth.add_identifier(account, &new)?;
                if !auth.remove_identifier(account, &old)? {
                    return Err(nex_db::Error::Invalid {
                        field: "identifier",
                        reason: "the directory's email is not the account's",
                    });
                }
            }
            let mut content = tx.content();
            content.save_draft(rid, Patch::new().set("identifier", new.as_str()))?;
            content.publish(rid)?;
            Ok(())
        });
        match result {
            Ok(()) => Ok(EmailChange::Changed { old }),
            Err(nex_db::Error::AlreadyExists { what: "identifier" }) => Ok(EmailChange::Taken),
            Err(e) => Err(nex(e)),
        }
    }

    /// Makes an account for `email` at `level`, showing `name`, for an
    /// administrator. Without a password the account gets a random one
    /// nobody knows, for a set-password link to replace.
    pub fn add_account(
        &self,
        email: &str,
        name: &str,
        level: &str,
        password: Option<&str>,
    ) -> Result<Added, StoreError> {
        let email = email.trim().to_lowercase();
        let Some(roles) = level_roles(level) else {
            return Ok(Added::Invalid);
        };
        if !crate::site_register::email_ok(&email) {
            return Ok(Added::Invalid);
        }
        let random;
        let password = match password {
            Some(p) => {
                if let Some(why) = self.policy().rules_for(roles.iter().copied()).refuse(p) {
                    return Ok(Added::Weak(why));
                }
                p
            }
            None => {
                let key = crypt_io::generate_key()
                    .map_err(|e| StoreError::other(format!("random password: {e}")))?;
                random = crypt_io::Zeroizing::new(
                    key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                );
                random.as_str()
            }
        };
        if self.known(&email)?.is_some() {
            return Ok(Added::Taken);
        }
        let ids = self.role_ids(roles)?;
        let auth = self.auth()?;
        let hashed = auth.hash_password(password).map_err(nex)?;
        match auth.create_account(&email, &hashed) {
            Ok(account) => {
                auth.assign_roles(account, &ids).map_err(nex)?;
                let name = name.trim();
                self.record_named(&email, account, (!name.is_empty()).then_some(name))?;
                Ok(Added::Made(user_of(account)))
            }
            Err(nex_db::Error::AlreadyExists { .. }) => Ok(Added::Taken),
            Err(e) => Err(nex(e)),
        }
    }

    /// Gives `user` the level `level`: that level's roles of the three, any
    /// other role it holds kept. Its open WebSockets end at once; its
    /// sessions take the new level at their next recheck. `false`, and
    /// nothing changed, when `level` is not one.
    pub fn set_level(&self, user: UserId, level: &str) -> Result<bool, StoreError> {
        let Some(want) = level_roles(level) else {
            return Ok(false);
        };
        let every = self.role_ids(&LEVELS)?;
        let want = self.role_ids(want)?;
        let auth = self.auth()?;
        let account = account_of(user);
        let mut all: Vec<_> = auth
            .roles(account)
            .map_err(nex)?
            .into_iter()
            .filter(|id| !every.contains(id))
            .collect();
        all.extend(want);
        auth.assign_roles(account, &all).map_err(nex)?;
        self.revoker.account_sockets(user.0);
        Ok(true)
    }

    /// Sets the name `user` shows others.
    pub fn set_name(&self, user: UserId, name: &str) -> Result<(), StoreError> {
        self.set_field(user, "name", name.trim())
    }

    /// `user`'s name (as [`NexAuth::display_name`]) and the value of each of
    /// the realm's profile fields, in their order (empty when unset);
    /// `None` when the directory does not know it.
    pub fn profile_of(&self, user: UserId) -> Result<Option<(String, Vec<String>)>, StoreError> {
        let Some((_, e)) = self.entry(user)? else {
            return Ok(None);
        };
        let text = |k: &str| {
            e.field(k)
                .and_then(nex_db::Value::as_text)
                .map(str::to_owned)
        };
        let name = text("name")
            .or_else(|| text("identifier").and_then(|i| i.split('@').next().map(str::to_owned)))
            .unwrap_or_default();
        let values = self
            .profile_fields()
            .all()
            .iter()
            .map(|f| text(&f.key()).unwrap_or_default())
            .collect();
        Ok(Some((name, values)))
    }

    /// Sets `user`'s name and every profile field in one write: `values`
    /// in the fields' order, a missing one empty. `Ok(Err(why))`, and
    /// nothing changed, when one is refused.
    pub fn set_profile(
        &self,
        user: UserId,
        name: &str,
        values: &[String],
    ) -> Result<Result<(), String>, StoreError> {
        let name = name.trim();
        if !crate::site_register::name_ok(name) {
            return Ok(Err(
                "A name is 2 to 32 characters, and not a reserved word.".to_owned(),
            ));
        }
        let mut patch = Patch::new().set("name", name);
        let empty = String::new();
        for (i, f) in self.profile_fields().all().iter().enumerate() {
            // The picture changes only by an upload (`set_picture`).
            if f.decl.name == crate::profile::AVATAR {
                continue;
            }
            match crate::profile::check(f, values.get(i).unwrap_or(&empty)) {
                Ok(v) => patch = patch.set(f.key().as_str(), v.as_str()),
                Err(why) => return Ok(Err(format!("{} {why}.", f.decl.label))),
            }
        }
        let Some((rid, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let content = self.db.db().content();
        content.save_draft(rid, patch).map_err(nex)?;
        content.publish(rid).map_err(nex)?;
        Ok(Ok(()))
    }

    /// The realm's boot account, found by the mark a boot leaves on it (not
    /// by its email, which can change), with the boot setting it was last
    /// started with.
    pub fn boot_user(&self) -> Result<Option<(UserId, String)>, StoreError> {
        for (_, user) in self.accounts()? {
            if let Some(setting) = self.field(user, "boot")?
                && !setting.is_empty()
            {
                return Ok(Some((user, setting)));
            }
        }
        Ok(None)
    }

    /// Marks `user` as the realm's boot account, started with the boot
    /// setting `setting`.
    pub fn mark_boot(&self, user: UserId, setting: &str) -> Result<(), StoreError> {
        self.set_field(user, "boot", setting)
    }

    /// Whether `user` is the realm's boot account.
    pub fn is_boot(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.field(user, "boot")?.is_some_and(|b| !b.is_empty()))
    }

    /// Removes `user`. The first commit erases the account with its
    /// sessions, secrets, API keys and devices (nex-db erases those) and
    /// deletes what wasp kept beside it: its directory entry, its keys'
    /// labels, its picture's record (the picture's file goes at the store's
    /// next sweep after its grace) and up to [`REMOVAL_BATCH`] records of
    /// where its sessions signed in. Any more of those go after it, in
    /// commits of [`REMOVAL_BATCH`], so no commit grows past the database's
    /// limit however many sessions the account opened. What it wrote stays.
    /// Everything it had open ends after the first commit, and the messenger
    /// treats it as gone from every group from then on.
    ///
    /// A later commit that fails does not fail the removal: the account is
    /// gone, and [`Removed::left`] says how many session records are left
    /// for [`cleanup`](Self::cleanup) to clear.
    ///
    /// The admin page and the admin socket both remove an account through
    /// this.
    ///
    /// # Errors
    ///
    /// The database's, from the first commit or before it: then nothing
    /// was removed.
    pub fn remove(&self, user: UserId) -> Result<Removed, StoreError> {
        let account = account_of(user);
        let (first, rest) = self.left_by(account)?;
        let realm = self.realm.clone();
        self.db
            .db()
            .commit(|tx| {
                {
                    let mut auth = if &*realm == DEFAULT_REALM {
                        tx.auth()
                    } else {
                        tx.auth_realm(&realm)?
                    };
                    auth.erase_account(account)?;
                }
                let mut content = tx.content();
                for &rid in &first {
                    // One the account page pruned meanwhile is gone already.
                    gone_or(content.delete(rid))?;
                }
                Ok(())
            })
            .map_err(nex)?;
        self.revoker.account(user.0);
        self.removals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut left = rest.len();
        for (n, batch) in rest.chunks(REMOVAL_BATCH).enumerate() {
            if stop_before(n) {
                break;
            }
            if let Err(e) = self.delete_records(batch) {
                crate::events::warn(format!(
                    "a removal left {left} session records for `wasp account cleanup`: {e}"
                ));
                break;
            }
            left -= batch.len();
        }
        Ok(Removed { left })
    }

    /// Deletes `records` in one commit; one that is gone already is
    /// skipped.
    fn delete_records(&self, records: &[nex_db::EntityId]) -> Result<(), StoreError> {
        self.db
            .db()
            .commit(|tx| {
                let mut content = tx.content();
                for &rid in records {
                    gone_or(content.delete(rid))?;
                }
                Ok(())
            })
            .map_err(nex)
    }

    /// The records wasp keeps beside `account`, as a removal deletes them:
    /// first its directory entry, its picture's record, its key records and
    /// up to [`REMOVAL_BATCH`] session records, then the session records
    /// past those.
    fn left_by(
        &self,
        account: nex_db::AccountId,
    ) -> Result<(Vec<nex_db::EntityId>, Vec<nex_db::EntityId>), StoreError> {
        let content = self.db.db().content();
        let hex = hex_of(account);
        let mut first = Vec::new();
        for (site, path) in [
            (self.directory.to_string(), format!("/{hex}")),
            (self.pictures_site(), format!("/{hex}")),
        ] {
            if let Some(route) = content.resolve(&site, &path).map_err(nex)? {
                first.push(route.entity());
            }
        }
        let prefix = format!("/{hex}/");
        // At most `MAX_KEYS`.
        self.each_record(&self.directory, super::keys::KEY_KIND, |e, path| {
            if path.starts_with(&prefix) {
                first.push(e.id());
            }
        })?;
        let mut sessions = Vec::new();
        self.each_record(&self.directory, SESSION_KIND, |e, path| {
            if path.starts_with(&prefix) {
                sessions.push(e.id());
            }
        })?;
        let rest = sessions.split_off(sessions.len().min(REMOVAL_BATCH));
        first.append(&mut sessions);
        Ok((first, rest))
    }

    /// Calls `f` with every published record of `kind` on content site
    /// `site`, and its path there.
    pub(super) fn each_record(
        &self,
        site: &str,
        kind: &str,
        mut f: impl FnMut(&nex_db::Entry, &str),
    ) -> Result<(), StoreError> {
        let content = self.db.db().content();
        let mut page = content
            .list(&nex_db::Listing::latest(kind).site(site).limit(1000))
            .map_err(nex)?;
        loop {
            for e in page.items() {
                if let Some((_, path)) = e.route() {
                    f(e, path);
                }
            }
            match page.next() {
                Some(c) => page = content.next_page(c).map_err(nex)?,
                None => return Ok(()),
            }
        }
    }

    /// Finds what removed accounts left behind: the directory entries,
    /// session and key records, and picture records of accounts that no
    /// longer exist (`wasp account cleanup`). It only counts them unless
    /// `clear`. Then it deletes up to [`CLEANUP_MAX`] in one run, in commits
    /// of [`REMOVAL_BATCH`], and [`Cleanup::more`] says when another run has
    /// more to do. Group memberships need nothing here: the messenger treats
    /// a member whose account is gone as absent wherever it reads a group.
    ///
    /// A realm opened with the wrong auth store, or an empty one, shows
    /// every account as gone. So it does not clear when no directory entry
    /// has an account (a real realm always has its boot account), nor when
    /// that would delete more than [`CLEANUP_FEW`] directory entries that
    /// are also more than a tenth of the realm's, unless `many` says they
    /// are right ([`Cleanup::refusal`]).
    ///
    /// # Errors
    ///
    /// The database's. What went before the error stays gone.
    pub fn cleanup(&self, clear: bool, many: bool) -> Result<Cleanup, StoreError> {
        let auth = self.auth()?;
        let mut here: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        let mut gone = |path: &str| -> Result<bool, StoreError> {
            let hex = path
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap_or_default();
            // Not an account's record: left alone.
            let Some(account) = super::account_of_hex(hex) else {
                return Ok(false);
            };
            if let Some(&exists) = here.get(hex) {
                return Ok(!exists);
            }
            if here.len() >= super::MAX_ENTRIES {
                here.clear();
            }
            let exists = auth.account(account).map_err(nex)?.is_some();
            here.insert(hex.to_owned(), exists);
            Ok(!exists)
        };
        let mut out = Cleanup {
            clear,
            ..Cleanup::default()
        };
        let mut doomed = Vec::new();
        let mut failed = None;
        let pictures = self.pictures_site();
        for (site, kind, count) in [
            (&*self.directory, super::DIRECTORY_KIND, 0),
            (&*self.directory, SESSION_KIND, 1),
            (&*self.directory, super::keys::KEY_KIND, 2),
            (pictures.as_str(), super::pictures::PICTURE_KIND, 3),
        ] {
            self.each_record(site, kind, |e, path| {
                if failed.is_some() {
                    return;
                }
                if count == 0 {
                    out.directory += 1;
                }
                match gone(path) {
                    Ok(false) => {}
                    Ok(true) => {
                        let n = match count {
                            0 => &mut out.entries,
                            1 => &mut out.sessions,
                            2 => &mut out.keys,
                            _ => &mut out.pictures,
                        };
                        *n += 1;
                        if clear {
                            if doomed.len() < CLEANUP_MAX {
                                doomed.push(e.id());
                            } else {
                                out.more = true;
                            }
                        }
                    }
                    Err(err) => failed = Some(err),
                }
            })?;
        }
        if let Some(err) = failed {
            return Err(err);
        }
        if clear && !many && out.refusal().is_some() {
            out.refused = true;
            out.more = false;
            return Ok(out);
        }
        for batch in doomed.chunks(REMOVAL_BATCH) {
            self.delete_records(batch)?;
            out.cleared += batch.len();
        }
        Ok(out)
    }
}

/// A delete's result, where an entity that is not there is gone already.
fn gone_or(deleted: nex_db::Result<()>) -> nex_db::Result<()> {
    match deleted {
        Err(nex_db::Error::Invalid {
            field: "entity",
            reason: "no such entity",
        }) => Ok(()),
        other => other,
    }
}

#[cfg(test)]
impl NexAuth {
    /// Erases `user` as removals before [`NexAuth::remove`] did: the
    /// account in nex-db, and nothing wasp kept beside it.
    pub(crate) fn erase_only(&self, user: UserId) {
        self.auth()
            .and_then(|a| a.erase_account(account_of(user)).map_err(nex))
            .expect("erased");
    }
}

#[cfg(test)]
thread_local! {
    /// In tests: how many later commits a removal makes on this thread
    /// before it stops, as a process stopped there would leave it.
    static STOP_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Whether a removal stops before its later commit `n` (from 0): only
/// ever in tests.
#[cfg(test)]
fn stop_before(n: usize) -> bool {
    STOP_AFTER.with(|s| s.get().is_some_and(|after| n >= after))
}

/// Whether a removal stops before its later commit `n`: never.
#[cfg(not(test))]
const fn stop_before(_: usize) -> bool {
    false
}

/// Session records deleted in one commit of [`NexAuth::remove`] (and
/// records in one commit of [`NexAuth::cleanup`]).
pub const REMOVAL_BATCH: usize = 1_000;

/// The most records [`NexAuth::cleanup`] clears in one run.
pub const CLEANUP_MAX: usize = 10_000;

/// Directory entries [`NexAuth::cleanup`] clears without `many`, however
/// large a share of the realm's they are.
pub const CLEANUP_FEW: usize = 20;

/// What [`NexAuth::remove`] left for [`NexAuth::cleanup`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// Session records a later commit did not delete.
    pub left: usize,
}

impl Removed {
    /// What is left, in words for the operator: `None` when nothing is.
    #[must_use]
    pub fn words(&self) -> Option<String> {
        (self.left > 0).then(|| {
            format!(
                "{} of its session records are left: wasp account cleanup --clear clears them",
                self.left
            )
        })
    }
}

/// What [`NexAuth::cleanup`] found and cleared: counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cleanup {
    /// Directory entries of accounts that no longer exist.
    pub entries: usize,
    /// Session records of such accounts.
    pub sessions: usize,
    /// Key records of such accounts.
    pub keys: usize,
    /// Picture records of such accounts.
    pub pictures: usize,
    /// Every directory entry in the realm, of accounts there or not.
    pub directory: usize,
    /// Whether it was asked to clear them.
    pub clear: bool,
    /// Whether it was asked to clear and did not, for the
    /// [`refusal`](Self::refusal).
    pub refused: bool,
    /// How many were cleared.
    pub cleared: usize,
    /// Whether more were found than one run clears.
    pub more: bool,
}

impl Cleanup {
    /// Every record found.
    #[must_use]
    pub fn found(&self) -> usize {
        self.entries + self.sessions + self.keys + self.pictures
    }

    /// Whether clearing would delete more than [`CLEANUP_FEW`] directory
    /// entries that are also more than a tenth of the realm's.
    #[must_use]
    pub fn too_many(&self) -> bool {
        self.entries > CLEANUP_FEW && self.entries.saturating_mul(10) > self.directory
    }

    /// Whether something was found and no directory entry has an account.
    #[must_use]
    pub fn none_here(&self) -> bool {
        self.found() > 0 && self.entries == self.directory
    }

    /// Why clearing what was found needs `many`, if it does: no directory
    /// entry has an account ([`none_here`](Self::none_here)), or too many
    /// look gone ([`too_many`](Self::too_many)).
    #[must_use]
    pub fn refusal(&self) -> Option<&'static str> {
        if self.none_here() {
            Some("no directory entry has an account")
        } else if self.too_many() {
            Some("more than a tenth of the directory looks gone")
        } else {
            None
        }
    }

    /// What it did, in words for the operator.
    #[must_use]
    pub fn words(&self) -> String {
        let mut s = format!(
            "found {} records of removed accounts ({} of {} directory entries, {} sessions, {} keys, {} pictures)",
            self.found(),
            self.entries,
            self.directory,
            self.sessions,
            self.keys,
            self.pictures,
        );
        if self.refused {
            s.push_str(&format!(
                "; cleared none: {}, as when the realm is opened with the wrong or an empty auth store; refused without --many",
                self.refusal().unwrap_or_default()
            ));
        } else if !self.clear {
            if self.found() > 0 {
                s.push_str("; add --clear to clear them");
            }
        } else {
            s.push_str(&format!(", cleared {}", self.cleared));
            if self.more {
                s.push_str("; run it again for the rest");
            }
        }
        s
    }
}

#[cfg(test)]
mod removal_tests {
    use std::sync::Arc;

    use super::super::{MEMBER_ROLE, NexDb, keys::Scopes};
    use super::*;
    use crate::blob::{BlobStore, MemoryObjects, PlainBlobs};

    const PASSWORD: &str = "correct horse battery staple";

    fn png(n: u8) -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        p.extend((0..500u32).map(|i| (i as u8).wrapping_mul(n)));
        p
    }

    /// A realm with a picture store in memory.
    fn realm() -> (NexAuth, Arc<dyn BlobStore>) {
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        let store: Arc<dyn BlobStore> =
            Arc::new(PlainBlobs::new(Arc::new(MemoryObjects::default())));
        let _ = auth.use_picture_files(store.clone());
        (auth, store)
    }

    /// An account with two sessions, an API key and a picture.
    fn busy(auth: &NexAuth, email: &str, picture: u8) -> UserId {
        let user = auth
            .ensure_account(email, PASSWORD, &[MEMBER_ROLE])
            .expect("account")
            .expect("new");
        for _ in 0..2 {
            auth.open_session(user, &SignInFrom::new(Some("curl/8"), None))
                .expect("session");
        }
        auth.create_api_key(user, "bot", Scopes::parse(["chat"]).expect("scope"), 30)
            .expect("store")
            .expect("key");
        auth.set_picture(user, &png(picture))
            .expect("store")
            .expect("kept");
        user
    }

    /// The records wasp keeps beside `user`, by kind.
    fn left(auth: &NexAuth, user: UserId) -> (usize, usize, bool, bool) {
        let prefix = format!("/{}/", hex_of(account_of(user)));
        let count = |kind: &str| {
            let mut n = 0;
            auth.each_record(&auth.directory, kind, |_, p| {
                if p.starts_with(&prefix) {
                    n += 1;
                }
            })
            .expect("listed");
            n
        };
        let sessions = count(SESSION_KIND);
        let keys = count(super::super::keys::KEY_KIND);
        let content = auth.db.db().content();
        let path = format!("/{}", hex_of(account_of(user)));
        // A deleted record leaves its path gone: the route stays, the record
        // doesn't.
        let picture = content
            .resolve(&auth.pictures_site(), &path)
            .expect("resolve")
            .is_some_and(|r| content.get(r.entity()).expect("get").is_some());
        let entry = auth.entry(user).expect("entry").is_some();
        (sessions, keys, picture, entry)
    }

    /// `n` more records of where `user`'s sessions signed in, as years of
    /// sign-ins leave them.
    fn sign_ins(auth: &NexAuth, user: UserId, n: usize) {
        let hex = hex_of(account_of(user));
        let site = auth.directory.to_string();
        for from in (0..n).step_by(500) {
            auth.db
                .db()
                .commit(|tx| {
                    let mut content = tx.content();
                    for i in from..n.min(from + 500) {
                        content.put(
                            nex_db::Entity::new(SESSION_KIND)
                                .site(site.as_str())
                                .path(format!("/{hex}/s/old{i}"))
                                .field("device", "curl/8"),
                        )?;
                    }
                    Ok(())
                })
                .expect("written");
        }
    }

    /// The changes since `from`, in order.
    fn changes_since(
        auth: &NexAuth,
        from: nex_db::Position,
    ) -> Vec<(nex_db::Position, nex_db::Change)> {
        let mut feed = auth.db.db().feed(from).expect("feed");
        let mut changes = Vec::new();
        while let Some(c) = feed.try_next().expect("feed") {
            changes.push(c);
        }
        changes
    }

    #[test]
    fn a_removal_leaves_no_session_key_picture_or_directory_record() {
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 3);
        let bob = busy(&auth, "bob@example.com", 5);
        assert_eq!(left(&auth, ann), (2, 1, true, true));
        let before = auth.removals();

        let removed = auth.remove(ann).expect("removed");
        assert_eq!(removed, Removed { left: 0 });
        assert_eq!(removed.words(), None);
        assert_eq!(left(&auth, ann), (0, 0, false, false));
        assert!(!auth.exists(ann).expect("exists"));
        assert!(auth.picture(ann.0).expect("store").is_none());
        assert_eq!(auth.removals(), before + 1);
        assert!(crate::chat::Directory::gone(&auth, ann.0));
        // Another account keeps everything.
        assert_eq!(left(&auth, bob), (2, 1, true, true));
        assert!(auth.picture(bob.0).expect("store").is_some());
    }

    #[test]
    fn a_removal_is_one_commit() {
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 3);
        let (first, rest) = auth.left_by(account_of(ann)).expect("records");
        // The directory entry, the picture record, a key record and two
        // session records.
        assert_eq!((first.len(), rest.len()), (5, 0));
        let from = auth.db.db().position();
        auth.remove(ann).expect("removed");
        let changes = changes_since(&auth, from);
        let at: std::collections::HashSet<_> = changes.iter().map(|(p, _)| *p).collect();
        assert_eq!(at.len(), 1, "one commit: {changes:?}");
        assert!(
            changes
                .iter()
                .any(|(_, c)| matches!(c, nex_db::Change::AccountErased { .. })),
            "{changes:?}"
        );
        // Every record went in it.
        for rid in first {
            assert!(
                changes.iter().any(
                    |(_, c)| matches!(c, nex_db::Change::EntityChanged { entity, .. } if *entity == rid)
                ),
                "{changes:?}"
            );
        }
    }

    #[test]
    fn a_removal_with_many_sessions_goes_in_commits_of_a_thousand() {
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 3);
        sign_ins(&auth, ann, 2 * REMOVAL_BATCH + 500);
        let (first, rest) = auth.left_by(account_of(ann)).expect("records");
        // The directory entry, the picture record, the key record and a
        // thousand session records, then the other 1,502.
        assert_eq!(first.len(), 3 + REMOVAL_BATCH);
        assert_eq!(rest.len(), REMOVAL_BATCH + 502);

        let from = auth.db.db().position();
        assert_eq!(auth.remove(ann).expect("removed"), Removed { left: 0 });
        let changes = changes_since(&auth, from);
        let mut commits: Vec<_> = changes.iter().map(|(p, _)| *p).collect();
        commits.dedup();
        assert_eq!(commits.len(), 3, "the first commit and two more");
        let in_commit = |rid: nex_db::EntityId| {
            changes.iter().find_map(|(p, c)| match c {
                nex_db::Change::EntityChanged { entity, .. } if *entity == rid => Some(*p),
                _ => None,
            })
        };
        // The account goes in the first commit, with what it holds.
        assert!(changes.iter().any(
            |(p, c)| *p == commits[0] && matches!(c, nex_db::Change::AccountErased { .. })
        ));
        assert!(first.iter().all(|&rid| in_commit(rid) == Some(commits[0])));
        assert!(
            rest[..REMOVAL_BATCH]
                .iter()
                .all(|&rid| in_commit(rid) == Some(commits[1]))
        );
        assert!(
            rest[REMOVAL_BATCH..]
                .iter()
                .all(|&rid| in_commit(rid) == Some(commits[2]))
        );
        assert_eq!(left(&auth, ann), (0, 0, false, false));
    }

    #[test]
    fn a_removal_stopped_between_commits_is_finished_by_cleanup() {
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 3);
        let bob = busy(&auth, "bob@example.com", 5);
        sign_ins(&auth, ann, 2 * REMOVAL_BATCH + 500);

        // It stops after the first of the two later commits.
        STOP_AFTER.with(|s| s.set(Some(1)));
        let removed = auth.remove(ann).expect("removed");
        STOP_AFTER.with(|s| s.set(None));
        assert_eq!(removed, Removed { left: 502 });
        assert_eq!(
            removed.words().as_deref(),
            Some("502 of its session records are left: wasp account cleanup --clear clears them")
        );
        assert!(!auth.exists(ann).expect("exists"));
        assert_eq!(left(&auth, ann), (502, 0, false, false));

        // Counted, and nothing cleared until asked.
        let found = auth.cleanup(false, false).expect("found");
        assert_eq!(
            found,
            Cleanup {
                sessions: 502,
                directory: 1,
                ..Cleanup::default()
            }
        );
        assert_eq!(left(&auth, ann).0, 502);
        let done = auth.cleanup(true, false).expect("cleared");
        assert_eq!(
            done,
            Cleanup {
                sessions: 502,
                directory: 1,
                clear: true,
                cleared: 502,
                ..Cleanup::default()
            }
        );
        assert_eq!(left(&auth, ann), (0, 0, false, false));
        assert_eq!(left(&auth, bob), (2, 1, true, true));
    }

    #[test]
    fn records_of_accounts_removed_the_old_way_are_cleaned_up() {
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 3);
        let bob = busy(&auth, "bob@example.com", 5);
        let cara = busy(&auth, "cara@example.com", 7);
        // As removals before this one left them: the account erased, and
        // for Cara the directory entry deleted after it.
        for user in [ann, cara] {
            auth.erase_only(user);
        }
        let (rid, _) = auth.entry(cara).expect("entry").expect("there");
        auth.db.db().content().delete(rid).expect("deleted");
        assert_eq!(left(&auth, ann), (2, 1, true, true));
        // A removed account's picture is not served before the cleanup.
        assert!(auth.picture(ann.0).expect("store").is_none());

        let found = Cleanup {
            entries: 1,
            sessions: 4,
            keys: 2,
            pictures: 2,
            directory: 2,
            ..Cleanup::default()
        };
        let report = auth.cleanup(false, false).expect("found");
        assert_eq!(report, found);
        assert_eq!(
            report.words(),
            "found 9 records of removed accounts (1 of 2 directory entries, 4 sessions, 2 keys, 2 pictures); add --clear to clear them"
        );
        assert_eq!(left(&auth, ann), (2, 1, true, true), "only counted");

        let done = auth.cleanup(true, false).expect("cleared");
        assert_eq!(
            done,
            Cleanup {
                clear: true,
                cleared: 9,
                ..found
            }
        );
        assert_eq!(
            done.words(),
            "found 9 records of removed accounts (1 of 2 directory entries, 4 sessions, 2 keys, 2 pictures), cleared 9"
        );
        for user in [ann, cara] {
            assert_eq!(left(&auth, user), (0, 0, false, false));
        }
        assert_eq!(left(&auth, bob), (2, 1, true, true));
        // Nothing left to do.
        assert_eq!(
            auth.cleanup(true, false).expect("again"),
            Cleanup {
                directory: 1,
                clear: true,
                ..Cleanup::default()
            }
        );
    }

    #[test]
    fn cleanup_keeps_a_directory_that_looks_opened_with_the_wrong_auth_store() {
        let (auth, _store) = realm();
        let bob = busy(&auth, "bob@example.com", 5);
        // Thirty entries whose accounts this auth store does not hold, as a
        // realm opened with the wrong or an empty auth store sees them.
        missing_entries(&auth, 30);
        let found = Cleanup {
            entries: 30,
            directory: 31,
            ..Cleanup::default()
        };
        assert_eq!(auth.cleanup(false, false).expect("found"), found);

        let refused = auth.cleanup(true, false).expect("refused");
        assert_eq!(
            refused,
            Cleanup {
                clear: true,
                refused: true,
                ..found
            }
        );
        assert_eq!(
            refused.words(),
            "found 30 records of removed accounts (30 of 31 directory entries, 0 sessions, 0 keys, 0 pictures); cleared none: more than a tenth of the directory looks gone, as when the realm is opened with the wrong or an empty auth store; refused without --many"
        );
        assert_eq!(auth.cleanup(false, false).expect("found"), found, "kept");

        let done = auth.cleanup(true, true).expect("cleared");
        assert_eq!(
            done,
            Cleanup {
                clear: true,
                cleared: 30,
                ..found
            }
        );
        assert_eq!(
            auth.cleanup(false, false).expect("found"),
            Cleanup {
                directory: 1,
                ..Cleanup::default()
            }
        );
        assert_eq!(left(&auth, bob), (2, 1, true, true));

        // More than 20 entries and more than a tenth of the directory.
        let many = |entries, directory| {
            Cleanup {
                entries,
                directory,
                ..Cleanup::default()
            }
            .too_many()
        };
        assert!(!many(20, 20));
        assert!(many(21, 209));
        assert!(!many(21, 210));
        assert!(!many(21, 10_000));
    }

    /// `n` directory entries whose accounts this auth store does not hold.
    fn missing_entries(auth: &NexAuth, n: u128) {
        for n in 1..=n {
            auth.record(
                &format!("p{n}@example.com"),
                account_of(UserId((n << 64) | n)),
            )
            .expect("entry");
        }
    }

    #[test]
    fn cleanup_keeps_a_small_directory_where_no_entry_has_an_account() {
        // Five entries and not one account: the wrong or an empty auth
        // store.
        let (auth, _store) = realm();
        missing_entries(&auth, 5);
        let found = Cleanup {
            entries: 5,
            directory: 5,
            ..Cleanup::default()
        };
        assert_eq!(auth.cleanup(false, false).expect("found"), found);

        let refused = auth.cleanup(true, false).expect("refused");
        assert_eq!(
            refused,
            Cleanup {
                clear: true,
                refused: true,
                ..found
            }
        );
        assert_eq!(refused.refusal(), Some("no directory entry has an account"));
        assert_eq!(
            refused.words(),
            "found 5 records of removed accounts (5 of 5 directory entries, 0 sessions, 0 keys, 0 pictures); cleared none: no directory entry has an account, as when the realm is opened with the wrong or an empty auth store; refused without --many"
        );
        assert_eq!(auth.cleanup(false, false).expect("found"), found, "kept");

        assert_eq!(
            auth.cleanup(true, true).expect("cleared"),
            Cleanup {
                clear: true,
                cleared: 5,
                ..found
            }
        );
        assert_eq!(
            auth.cleanup(false, false).expect("found"),
            Cleanup::default()
        );
    }

    #[test]
    fn cleanup_clears_a_small_directory_with_one_account_left() {
        let (auth, _store) = realm();
        let bob = busy(&auth, "bob@example.com", 5);
        missing_entries(&auth, 4);
        let done = auth.cleanup(true, false).expect("cleared");
        assert_eq!(
            done,
            Cleanup {
                entries: 4,
                directory: 5,
                clear: true,
                cleared: 4,
                ..Cleanup::default()
            }
        );
        assert_eq!(done.refusal(), None);
        assert_eq!(
            auth.cleanup(false, false).expect("found"),
            Cleanup {
                directory: 1,
                ..Cleanup::default()
            }
        );
        assert_eq!(left(&auth, bob), (2, 1, true, true));
    }

    #[cfg(feature = "devices")]
    #[test]
    fn a_removal_leaves_no_device() {
        // An Ed25519 public key (RFC 8032, test 1).
        const KEY: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 3);
        let account = account_of(ann);
        let key = nex_db::DeviceKey::ed25519(&KEY).expect("key");
        auth.auth()
            .expect("auth")
            .bind_device(account, &key)
            .expect("bound");
        assert_eq!(
            auth.auth()
                .expect("auth")
                .devices(account)
                .expect("devices")
                .len(),
            1
        );
        auth.remove(ann).expect("removed");
        assert!(
            auth.auth()
                .expect("auth")
                .devices(account)
                .expect("devices")
                .is_empty()
        );
    }
}
