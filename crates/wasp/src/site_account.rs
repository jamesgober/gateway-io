//! The account and sign-in security routes on the nex-db site. Every page
//! here renders from the admin theme, is never cached, and carries the admin
//! pages' content security policy.
//!
//! | Path | Who | What |
//! |---|---|---|
//! | `POST /sign-in` | guests | the password; then a session, or the second step |
//! | `GET`, `POST /sign-in/code` | guests mid sign-in | a code from the app, or a recovery code |
//! | `GET`, `POST /sign-in/setup` | guests mid sign-in | two-step set-up a role requires |
//! | `GET /account/security` | signed in | password, two-step sign-in, sessions, API keys |
//! | `POST /account/password` | signed in | changes the password; every other session ends |
//! | `POST /account/sign-out-everywhere` | signed in | ends every session of the account |
//! | `POST /account/forget-devices` | signed in | remembered devices ask for a code again |
//! | `GET`, `POST /account/two-factor` | signed in | turns two-step sign-in on (then the recovery codes) |
//! | `POST /account/two-factor/off` | signed in | turns it off (with the password) |
//! | `POST /account/recovery-codes` | signed in | new recovery codes (with the password) |
//! | `POST /account/keys` | signed in, with the API on | makes an API key (its text shown once) |
//! | `POST /account/keys/revoke` | signed in, with the API on | revokes one of the account's keys |
//! | `GET /admin/accounts` | `admin` | every account |
//! | `POST /admin/accounts/disable`, `enable`, `remove` | `admin` | never the viewer's own account or the boot account |
//!
//! Between the two steps of a sign-in the browser holds `__Host-nexstep`:
//! the account, the step, when it ends (five minutes), and a random nonce,
//! sealed with a key derived from the master secret and bound to the
//! visitor's pre-session cookie. A step is good once: completing it spends
//! its nonce, and the set-up step refuses an account that already has
//! two-step sign-in on or may not sign in. "Remember this device" sets `__Host-nexdev`: the account and when
//! it was set, sealed with another derived key.
//!
//! Each sign-in attempt and each password change counts toward its client
//! address (`auth.lockout.address_attempts`, an IPv6 address by its /64).
//! A sign-in counts toward its account once it completes
//! (`auth.lockout.account_sign_ins`): with the right password, and the right
//! code when the account has two-step sign-in on. Past either limit the
//! answer is 429 with `Retry-After`. Each password change counts toward its
//! account too (`auth.lockout.password_changes`).
//!
//! The security page lists the account's sessions and API keys, a bounded
//! number of each (`auth.session.page_sessions`, `page_keys`), and one
//! account loads it at most `auth.lockout.security_loads` times a minute:
//! past it a load is answered 429 with `Retry-After`, and a form's answer
//! leaves the lists out until the minute ends. The other pages here list
//! neither.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crypt_io::Zeroizing;
use wasp_core::{PermSet, Rule, Subject, UserId};
use web_net::form_net::{self, Secret};
use web_net::{get, post};

use crate::nex::{
    Added, ChangeRefused, CodeCheck, EmailChange, LEVELS, NexAuth, PRE_COOKIE, PasswordChecked,
    PasswordStep, SESSION, SESSION_COOKIE, SignInFrom, cookie, level_of,
};
use crate::policy::{Lockout, MfaMode};
use crate::site::{Pages, address_key, query_value};
use crate::site_nex::{ADMIN, Attempts, Counted, EDITOR, NexCx, NexRoute, hash_slot};
use crate::theme::{ADMIN_CSP, AccountView, Choice, KeyView, ScopeView, Security, SessionView};

/// The half-done sign-in's cookie.
pub const STEP_COOKIE: &str = "__Host-nexstep";

/// The remembered device's cookie.
pub const DEVICE_COOKIE: &str = "__Host-nexdev";

/// How long the second step of a sign-in waits for its code.
const STEP_TTL: Duration = Duration::from_secs(5 * 60);

/// Whether this build has two-step sign-in.
const MFA_BUILT: bool = cfg!(feature = "mfa");

/// Any account signed in with a session cookie (never an API key).
pub(crate) const SIGNED_IN: Rule = Rule::needs(6, SESSION);

/// The accounts page's rule.
pub(crate) const ADMINING: Rule = Rule::needs(7, PermSet(ADMIN.0 | SESSION.0));

const STEP_AAD: &[u8] = b"wasp sign-in step v1";
const DEVICE_AAD: &[u8] = b"wasp device v1";

/// The sealed cookies' keys, derived from the master secret.
#[derive(Clone)]
pub struct CookieKeys {
    step: Arc<Zeroizing<[u8; 32]>>,
    device: Arc<Zeroizing<[u8; 32]>>,
    seen: Arc<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for CookieKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CookieKeys(..)")
    }
}

impl CookieKeys {
    /// The keys, from three derived keys: the half-done sign-in's, the
    /// remembered device's, and the "has signed in here" cookie's.
    #[must_use]
    pub fn new(
        step: Zeroizing<[u8; 32]>,
        device: Zeroizing<[u8; 32]>,
        seen: Zeroizing<[u8; 32]>,
    ) -> CookieKeys {
        CookieKeys {
            step: Arc::new(step),
            device: Arc::new(device),
            seen: Arc::new(seen),
        }
    }

    /// The "has signed in here" cookie's key.
    pub(crate) fn seen_key(&self) -> &[u8; 32] {
        &self.seen
    }
}

impl CookieKeys {
    /// The key a sign-up form's ticket is sealed with (the step key, under
    /// an AAD of its own).
    pub(crate) fn ticket_key(&self) -> &[u8; 32] {
        &self.step
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() > 1024 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

pub(crate) fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Option<String> {
    crypt_io::Crypt::new()
        .seal_with_aad(key, plain, aad)
        .ok()
        .map(|s| hex(&s))
}

pub(crate) fn open(key: &[u8; 32], aad: &[u8], text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let sealed = unhex(text)?;
    crypt_io::Crypt::new()
        .open_with_aad(key, &sealed, aad)
        .ok()
        .map(Zeroizing::new)
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Which second step a half-done sign-in is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Code = 1,
    Setup = 2,
}

/// A half-done sign-in's nonce: spent when the step completes.
type Nonce = [u8; 16];

/// The nonces of completed steps, kept until their cookies have expired.
#[derive(Debug, Default)]
pub(crate) struct Spent(std::sync::Mutex<std::collections::HashMap<Nonce, std::time::Instant>>);

/// Completed steps remembered at once; past it (after the expired ones go)
/// a completion is refused for now rather than forgotten.
const SPENT_CAP: usize = 100_000;

impl Spent {
    fn is_spent(&self, nonce: &Nonce) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(nonce)
    }

    /// Spends `nonce`: `false` when it was spent already, or when the set
    /// is full of live steps.
    pub(crate) fn spend(&self, nonce: Nonce) -> bool {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= SPENT_CAP {
            map.retain(|_, at| at.elapsed() < STEP_TTL);
            if map.len() >= SPENT_CAP {
                return false;
            }
        }
        map.insert(nonce, std::time::Instant::now()).is_none()
    }
}

/// nex-db's id for the session the request's cookie names, read from the
/// session itself: `this one` in the account's session list.
fn this_session(
    auth: &NexAuth,
    cx: &NexCx<'_>,
) -> Result<Option<nex_db::SessionId>, web_net::Error> {
    match cx.header("cookie").and_then(|h| cookie(h, SESSION_COOKIE)) {
        Some(token) => auth.session_of(token).map_err(store),
        None => Ok(None),
    }
}

fn step_cookie(
    keys: &CookieKeys,
    step: Step,
    user: UserId,
    seen: PasswordChecked,
    binding: &[u8],
) -> Option<String> {
    let random = crypt_io::generate_key().ok()?;
    let mut plain = Vec::with_capacity(49 + binding.len());
    plain.push(step as u8);
    plain.extend_from_slice(&user.0.to_be_bytes());
    plain.extend_from_slice(&(now_secs() + STEP_TTL.as_secs()).to_be_bytes());
    plain.extend_from_slice(&seen.0.to_be_bytes());
    plain.extend_from_slice(&random[..16]);
    plain.extend_from_slice(binding);
    let value = seal(&keys.step, STEP_AAD, &plain)?;
    Some(format!(
        "{STEP_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        STEP_TTL.as_secs()
    ))
}

fn clear(name: &str) -> String {
    format!("{name}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
}

/// The half-done sign-in this visitor holds at `want`, when it is still
/// good, not spent, and bound to the visitor's pre-session cookie: its
/// account, its nonce, and the account's secrets mark its password step
/// saw.
fn read_step(
    cx: &NexCx<'_>,
    keys: &CookieKeys,
    spent: &Spent,
    want: Step,
) -> Option<(UserId, Nonce, PasswordChecked)> {
    let binding = web_net::Identity::csrf_binding(cx.identity())?;
    let value = cx.header("cookie").and_then(|h| cookie(h, STEP_COOKIE))?;
    let plain = open(&keys.step, STEP_AAD, value)?;
    let (head, rest) = plain.split_at_checked(49)?;
    let user = UserId(u128::from_be_bytes(head.get(1..17)?.try_into().ok()?));
    let until = u64::from_be_bytes(head.get(17..25)?.try_into().ok()?);
    let seen = PasswordChecked::at(u64::from_be_bytes(head.get(25..33)?.try_into().ok()?));
    let nonce: Nonce = head.get(33..49)?.try_into().ok()?;
    (head[0] == want as u8 && rest == binding && now_secs() < until && !spent.is_spent(&nonce))
        .then_some((user, nonce, seen))
}

fn device_cookie(keys: &CookieKeys, user: UserId, remember: Duration) -> Option<String> {
    let mut plain = Vec::with_capacity(24);
    plain.extend_from_slice(&user.0.to_be_bytes());
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    plain.extend_from_slice(&now_ms.to_be_bytes());
    let value = seal(&keys.device, DEVICE_AAD, &plain)?;
    Some(format!(
        "{DEVICE_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        remember.as_secs()
    ))
}

/// The account and the time (Unix milliseconds) this browser was
/// remembered for it, if it was.
fn read_device(cx: &NexCx<'_>, keys: &CookieKeys) -> Option<(UserId, u64)> {
    let value = cx.header("cookie").and_then(|h| cookie(h, DEVICE_COOKIE))?;
    let plain = open(&keys.device, DEVICE_AAD, value)?;
    let user = UserId(u128::from_be_bytes(plain.get(..16)?.try_into().ok()?));
    let at = u64::from_be_bytes(plain.get(16..24)?.try_into().ok()?);
    Some((user, at))
}

form_net::form! {
    /// The sign-in form.
    struct SignInForm {
        email: String,
        password: Secret,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// The second step.
    struct CodeForm {
        code: String,
        remember: bool,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// The password change.
    struct PasswordForm {
        current: Secret,
        new: Secret,
        again: Secret,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// Turning two-step sign-in on from the account page: the code, and the
    /// password, so a borrowed session cannot.
    struct EnrollForm {
        code: String,
        password: Secret,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// A form that only asks for the password.
    struct PasswordOnly {
        password: Secret,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// A session's revoke button.
    struct SessionForm {
        session: String,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// A key's revoke button.
    struct KeyRevokeForm {
        key: String,
    }
    ignore = ["csrf_token"];
}

/// The make-a-key form: a label, how many days, any number of `scope` boxes,
/// and the current password (web-net checked its `csrf_token` before the
/// handler).
#[derive(Debug, Default)]
struct KeyForm {
    label: String,
    days: String,
    scopes: Vec<String>,
    password: Zeroizing<String>,
}

#[derive(Default)]
struct KeyFormBuilder {
    form: KeyForm,
    seen: (bool, bool, bool),
}

impl form_net::FormBuilder for KeyFormBuilder {
    type Output = KeyForm;

    fn text(&mut self, name: &str, value: &str) -> Result<(), form_net::FormError> {
        use form_net::{ExtractError, FormError};
        let refuse = |reason| FormError::Extract {
            reason,
            field: None,
        };
        match name {
            "csrf_token" => {}
            "label" if !self.seen.0 => {
                self.seen.0 = true;
                value.clone_into(&mut self.form.label);
            }
            "days" if !self.seen.1 => {
                self.seen.1 = true;
                value.clone_into(&mut self.form.days);
            }
            "password" if !self.seen.2 => {
                self.seen.2 = true;
                self.form.password = Zeroizing::new(value.to_owned());
            }
            "scope" => {
                if self.form.scopes.len() >= crate::nex::SCOPES.len() {
                    return Err(refuse(ExtractError::Invalid("too many scopes")));
                }
                self.form.scopes.push(value.to_owned());
            }
            "label" | "days" | "password" => return Err(refuse(ExtractError::Duplicate)),
            _ => return Err(refuse(ExtractError::Unknown)),
        }
        Ok(())
    }

    fn file(
        &mut self,
        _name: &str,
        _file: form_net::FileValue<'_>,
    ) -> Result<(), form_net::FormError> {
        Err(form_net::FormError::Extract {
            reason: form_net::ExtractError::WrongKind,
            field: None,
        })
    }

    fn finish(self) -> Result<KeyForm, form_net::FormError> {
        Ok(self.form)
    }
}

impl form_net::FromForm for KeyForm {
    type Builder = KeyFormBuilder;
}

form_net::form! {
    /// An administrator's button on one account.
    struct AccountForm {
        account: String,
        confirm: bool,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// An administrator's new account: a password, or none for a link.
    struct AddForm {
        email: String,
        name: String,
        level: String,
        password: Secret,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// An administrator's change to an account's level and name.
    struct EditForm {
        account: String,
        name: String,
        level: String,
    }
    ignore = ["csrf_token"];
}

form_net::form! {
    /// An administrator's change to an account's email.
    struct EmailForm {
        account: String,
        email: String,
    }
    ignore = ["csrf_token"];
}

pub(crate) fn store(_: crate::content::StoreError) -> web_net::Error {
    web_net::Error::unavailable("auth.unavailable")
}

/// Where this request signs in from.
fn from(cx: &NexCx<'_>) -> SignInFrom {
    let ua = cx
        .header("user-agent")
        .and_then(|h| std::str::from_utf8(h).ok());
    SignInFrom::new(ua, cx.request().client().addr())
}

/// `t` as `2026-11-20 14:05 UTC`.
pub(crate) fn when(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

pub(crate) fn me(cx: &NexCx<'_>) -> Result<UserId, web_net::Error> {
    match cx.identity().identity.subject() {
        Subject::User(u) => Ok(u),
        _ => Err(web_net::Error::forbidden("account.signed_out")),
    }
}

/// Never cached, and under the admin pages' content security policy.
pub(crate) fn guard(cx: &mut NexCx<'_>) {
    cx.set_header("cache-control", "no-store");
    cx.set_header("content-security-policy", ADMIN_CSP);
}

/// The sign-in form, shown again with a message (from the site's sign-in
/// route).
pub(crate) type ShowSignIn =
    Arc<dyn Fn(&mut NexCx<'_>, &str, &str) -> web_net::Result + Send + Sync>;

/// What the account routes share.
#[derive(Clone)]
pub(crate) struct Accounts {
    /// The authenticator.
    pub(crate) auth: NexAuth,
    /// The pages.
    pub(crate) pages: Pages,
    /// The sealed cookies' keys.
    pub(crate) keys: CookieKeys,
    /// Sign-in attempts per client address, and sign-ins and password
    /// changes per account.
    pub(crate) limits: Arc<Limits>,
    /// Failed sign-ins' audit lines per client address.
    pub(crate) failures: Arc<FailLines>,
    /// Passwords being hashed now.
    pub(crate) hashing: Arc<crate::site_nex::Hashing>,
    /// The boot account (`auth.admin`), never disabled or removed from here.
    pub(crate) boot: Option<String>,
    /// The sign-in form.
    pub(crate) show: ShowSignIn,
    /// The completed sign-in steps.
    pub(crate) spent: Arc<Spent>,
    /// The site has the API: accounts make and revoke keys here.
    pub(crate) api: bool,
    /// Anyone may make an account at `/register`.
    pub(crate) register: bool,
    /// A contact form at `/contact`.
    pub(crate) contact: bool,
    /// The forms the site declares.
    pub(crate) forms: Arc<crate::forms::Forms>,
    /// Contact messages per client address.
    pub(crate) contacts: Arc<Attempts>,
    /// The whole site's contact messages.
    pub(crate) contact_pace: Arc<crate::site_nex::Pace>,
    /// How sign-up is held back.
    pub(crate) signup: crate::site::SignupRules,
    /// When the last "too many sign-ups" audit line was written, in
    /// seconds: at most one a minute.
    pub(crate) busy_logged: Arc<std::sync::atomic::AtomicU64>,
    /// The whole site's sign-ups (`register_per_hour`).
    pub(crate) pace: Arc<crate::site_nex::Pace>,
    /// Sign-ups per client address and per email (`/register`).
    pub(crate) signups: Arc<Attempts>,
    /// Password reset requests per client address (`/forgot`).
    pub(crate) resets: Arc<Attempts>,
    /// Picture uploads per account (`/account/picture`).
    pub(crate) pictures: Arc<Attempts>,
    /// How the site sends mail; `/forgot` is on with this.
    pub(crate) mail: Option<crate::site::Mail>,
    /// Password reset mail sent, per email and for the whole site.
    pub(crate) reset_mail: Arc<crate::site_reset_mail::ResetMail>,
    /// Where a new account goes after signing in: the messenger, when the
    /// site has it, else the account page.
    pub(crate) welcome: String,
    /// The realm's messenger, when the site has one (its reports page).
    pub(crate) chat: Option<Arc<crate::chat::Chat>>,
}

impl Accounts {
    /// The account security view, with every address filled in, and
    /// without the sessions and API keys (only the security page lists
    /// them: [`listed_view`](Self::listed_view)).
    pub(crate) fn view(
        &self,
        cx: &mut NexCx<'_>,
        user: UserId,
    ) -> Result<Security, web_net::Error> {
        let a = &self.auth;
        let rules = a.rules(user).map_err(store)?;
        let perms = cx.identity().identity.perms();
        Ok(Security {
            identifier: a.identifier_of(user).map_err(store)?.unwrap_or_default(),
            csrf: cx.csrf_token()?,
            password: cx.url("/account/password")?,
            everywhere: cx.url("/account/sign-out-everywhere")?,
            devices: cx.url("/account/forget-devices")?,
            two_factor: cx.url("/account/two-factor")?,
            two_factor_off: cx.url("/account/two-factor/off")?,
            new_codes: cx.url("/account/recovery-codes")?,
            totp: a.totp_on(user).map_err(store)?,
            offered: MFA_BUILT && rules.mfa != MfaMode::Off,
            required: rules.mfa == MfaMode::Required,
            min_length: i64::try_from(rules.min_length).unwrap_or(i64::MAX),
            editor: perms.contains(EDITOR),
            admin: perms.contains(ADMIN),
            chat: self.chat.is_some(),
            contact: self.contact,
            forms: !self.forms.is_empty(),
            revoke: cx.url("/account/sessions/revoke")?,
            revoke_others: cx.url("/account/sessions/revoke-others")?,
            mail: self.mail.is_some(),
            email_change: cx.url("/account/email")?,
            email_confirm: cx.url("/account/email/confirm")?,
            ..self.keys_view(cx)?
        })
    }

    /// The view with the account's sessions and API keys, at most
    /// `auth.session.page_sessions` and `page_keys` of them, for the
    /// security page. Each one counts toward the account's
    /// `auth.lockout.security_loads`: past it the lists are left out, and a
    /// load of the page (a `GET`) is answered 429 with `Retry-After`.
    pub(crate) fn listed_view(
        &self,
        cx: &mut NexCx<'_>,
        user: UserId,
    ) -> Result<Security, web_net::Error> {
        let view = self.view(cx, user)?;
        let policy = self.auth.policy();
        if let Err(wait) = self
            .limits
            .page_load(user, std::time::Instant::now(), &policy.lockout)
        {
            if cx.method() == serve_net::Method::Get {
                cx.status(429);
                cx.set_header("retry-after", wait.as_secs().max(1).to_string());
            }
            return Ok(Security {
                unlisted: true,
                ..view
            });
        }
        let this = this_session(&self.auth, cx)?;
        let (sessions, sessions_more) = self
            .auth
            .session_rows(user, this, policy.page_sessions)
            .map_err(store)?;
        let sessions = sessions
            .into_iter()
            .map(|s| {
                Arc::new(SessionView {
                    id: s.id,
                    device: if s.device.is_empty() {
                        "Unknown device".to_owned()
                    } else {
                        s.device
                    },
                    address: s.address,
                    signed_in: when(s.signed_in),
                    last_used: when(s.last_used),
                    current: s.current,
                })
            })
            .collect();
        let (keys, keys_more) = if self.api {
            let now = SystemTime::now();
            let all = self.auth.api_keys(user).map_err(store)?;
            let more = all.len().saturating_sub(policy.page_keys);
            let keys = all
                .into_iter()
                .take(policy.page_keys)
                .map(|k| {
                    Arc::new(KeyView {
                        id: k.id,
                        label: k.label,
                        scopes: k.scopes.join(", "),
                        created: when(k.created),
                        expires: when(k.expires),
                        expired: k.expires <= now,
                    })
                })
                .collect();
            (keys, more)
        } else {
            (Vec::new(), 0)
        };
        Ok(Security {
            sessions: Arc::new(sessions),
            sessions_more: i64::try_from(sessions_more).unwrap_or(i64::MAX),
            keys: Arc::new(keys),
            keys_more: i64::try_from(keys_more).unwrap_or(i64::MAX),
            ..view
        })
    }

    /// The API keys part of the view, but the keys themselves (empty
    /// without the API).
    fn keys_view(&self, cx: &NexCx<'_>) -> Result<Security, web_net::Error> {
        if !self.api {
            return Ok(Security::default());
        }
        Ok(Security {
            api: true,
            key_create: cx.url("/account/keys")?,
            key_revoke: cx.url("/account/keys/revoke")?,
            scopes: Arc::new(
                crate::nex::SCOPES
                    .iter()
                    .map(|s| {
                        Arc::new(ScopeView {
                            name: s.name.to_owned(),
                            label: s.label.to_owned(),
                        })
                    })
                    .collect(),
            ),
            expiries: Arc::new(
                crate::nex::EXPIRIES
                    .iter()
                    .map(|d| {
                        Arc::new(Choice {
                            value: d.to_string(),
                            selected: *d == crate::nex::DEFAULT_EXPIRY,
                        })
                    })
                    .collect(),
            ),
            max_keys: i64::try_from(crate::nex::MAX_KEYS).unwrap_or(i64::MAX),
            ..Security::default()
        })
    }

    pub(crate) fn security_page(
        &self,
        cx: &mut NexCx<'_>,
        user: UserId,
        error: &str,
        notice: &str,
    ) -> web_net::Result {
        guard(cx);
        let view = Security {
            error: error.to_owned(),
            notice: notice.to_owned(),
            ..self.listed_view(cx, user)?
        };
        cx.render_named(
            "admin/security",
            &self.pages.security_page("Security", view),
        )
    }

    /// The security page asking to confirm `new` as the account's email,
    /// from a followed link.
    pub(crate) fn email_confirm_page(
        &self,
        cx: &mut NexCx<'_>,
        user: UserId,
        new: &str,
        token: &str,
    ) -> web_net::Result {
        guard(cx);
        cx.set_header("referrer-policy", "no-referrer");
        let view = Security {
            pending: new.to_owned(),
            token: token.to_owned(),
            ..self.listed_view(cx, user)?
        };
        cx.render_named(
            "admin/security",
            &self.pages.security_page("Security", view),
        )
    }

    /// Whether `user` may set two-step sign-in up at sign-in: it may sign
    /// in, and has no two-step sign-in on yet.
    #[cfg_attr(not(feature = "mfa"), allow(dead_code))]
    fn setup_allowed(&self, user: UserId) -> Result<bool, web_net::Error> {
        Ok(self.auth.may_sign_in(user).map_err(store)?
            && !self.auth.totp_on(user).map_err(store)?)
    }

    /// An audit line for something this request's client did.
    pub(crate) fn audit_here(
        &self,
        cx: &NexCx<'_>,
        by: &str,
        action: &'static str,
        account: &str,
        detail: &str,
    ) {
        crate::events::audit_from(
            self.auth.realm(),
            by,
            action,
            account,
            detail,
            cx.request().client().addr(),
        );
    }

    /// The audit line of a failed sign-in by `identifier`: it names the
    /// account only when there is one, else `unknown`. At most
    /// [`FAIL_LINES`] from one address in [`FAIL_WINDOW`]; the rest are
    /// counted, and the next line written says how many were not.
    fn audit_failure(&self, cx: &NexCx<'_>, action: &'static str, identifier: &str, detail: &str) {
        self.audit_held(cx, action, detail, || match self.auth.known(identifier) {
            Ok(Some(user)) => self.who(user),
            _ => "unknown".to_owned(),
        });
    }

    /// The audit line of a refusal for `user`, held back as
    /// [`audit_failure`](Self::audit_failure)'s are.
    fn audit_refused(&self, cx: &NexCx<'_>, action: &'static str, user: UserId, detail: &str) {
        self.audit_held(cx, action, detail, || self.who(user));
    }

    fn audit_held(
        &self,
        cx: &NexCx<'_>,
        action: &'static str,
        detail: &str,
        who: impl FnOnce() -> String,
    ) {
        let from = cx.request().client().addr();
        let Some(held) = self
            .failures
            .admit(from.map(address_key), std::time::Instant::now())
        else {
            return;
        };
        let who = who();
        let detail = match held {
            0 => detail.to_owned(),
            1 => format!("{detail} (1 more failure from this address was not written)"),
            n => format!("{detail} ({n} more failures from this address were not written)"),
        };
        crate::events::audit_from(self.auth.realm(), &who, action, &who, &detail, from);
    }

    /// The email of `user`, for an audit line.
    pub(crate) fn who(&self, user: UserId) -> String {
        self.auth
            .identifier_of(user)
            .ok()
            .flatten()
            .unwrap_or_else(|| format!("{:032x}", user.0))
    }

    /// The end of a sign-in: the session (bound to this browser's key when
    /// devices are on here and it sent one), the half-done sign-in and the
    /// pre-session cookies cleared, the device remembered when asked. What
    /// the session is bound to, for [`crate::site_device::go_on`]. With
    /// `checked`, when the password was checked: `None`, and no session,
    /// when the password changed since then.
    pub(crate) fn finish(
        &self,
        cx: &mut NexCx<'_>,
        user: UserId,
        remember: bool,
        checked: Option<crate::nex::PasswordChecked>,
    ) -> Result<Option<crate::nex::BoundTo>, web_net::Error> {
        let found = crate::site_device::sign_in_device(&self.auth, cx, user);
        let device = found.bound;
        let who = self.who(user);
        if found.unbound {
            self.audit_here(
                cx,
                &who,
                "device_unbound",
                &who,
                "signed in without a device key from this browser",
            );
        }
        if found.made {
            self.audit_here(cx, &who, "device_bound", &who, "a new device, at sign-in");
        }
        let set = match checked {
            Some(at) => self
                .auth
                .open_session_since(user, &from(cx), device, at)
                .map_err(store)?,
            None => Some(
                self.auth
                    .open_session_on(user, &from(cx), device)
                    .map_err(store)?,
            ),
        };
        let Some(set) = set else {
            // The password changed after it was checked here: sign in again.
            cx.set_header("set-cookie", clear(STEP_COOKIE));
            return Ok(None);
        };
        self.audit_here(
            cx,
            &who,
            "signed_in",
            &who,
            if device.is_some() {
                "bound to this browser's device"
            } else {
                ""
            },
        );
        cx.set_header("set-cookie", set);
        let rules = self.auth.rules(user).map_err(store)?;
        for c in crate::site_device::cookies_for(&device, rules.absolute.as_secs()) {
            cx.set_header("set-cookie", c);
        }
        cx.set_header("set-cookie", clear(PRE_COOKIE));
        cx.set_header("set-cookie", clear(STEP_COOKIE));
        crate::site_seen::remember(self, cx, user);
        if remember {
            let rules = self.auth.rules(user).map_err(store)?;
            if !rules.every_login
                && !rules.remember.is_zero()
                && let Some(c) = device_cookie(&self.keys, user, rules.remember)
            {
                cx.set_header("set-cookie", c);
            }
        }
        Ok(Some(device))
    }

    /// What every refused sign-in says, whatever the reason: the same words
    /// for all, whether a count was reached or not.
    pub(crate) fn not_right(&self) -> String {
        format!(
            "Those sign-in details are not right. Please try again. {}",
            self.after_wrong()
        )
    }

    /// What a signed-in form says to a password that isn't right.
    pub(crate) fn wrong_password(&self) -> String {
        format!("The password is not right. {}", self.after_wrong())
    }

    /// The sentence every refused password or code gets: how long a wrong
    /// one counts, and the reset link where the site sends mail.
    fn after_wrong(&self) -> String {
        let minutes = self.auth.wrong_password_wait().as_secs().div_ceil(60);
        let reset = if self.mail.is_some() {
            " or use the reset link"
        } else {
            ""
        };
        format!("After several wrong tries, wait {minutes} minutes{reset}.")
    }

    /// `path`, keeping this request's `next`.
    fn with_next(cx: &NexCx<'_>, path: &str) -> Result<String, web_net::Error> {
        Ok(match cx.next_path()? {
            Some(next) => format!("{path}?next={}", query_value(&cx.url(&next)?)),
            None => path.to_owned(),
        })
    }

    /// Counts one attempt from the client's address: `false` past the
    /// limit.
    fn admit(&self, cx: &NexCx<'_>) -> bool {
        self.limits.address(
            cx.request().client().addr(),
            std::time::Instant::now(),
            &self.auth.policy().lockout,
        )
    }

    /// Counts one completed sign-in of `user`: `Err` with how long to wait
    /// past `auth.lockout.account_sign_ins`.
    fn count_sign_in(&self, user: UserId) -> Result<Counted, Duration> {
        self.limits
            .sign_in(user, std::time::Instant::now(), &self.auth.policy().lockout)
    }

    /// Takes back a sign-in [`count_sign_in`](Self::count_sign_in) counted
    /// for `user` that did not complete.
    fn uncount_sign_in(&self, user: UserId, counted: Counted) {
        self.limits.not_signed_in(user, counted);
    }

    /// How long until `user` may complete a sign-in again, when it has
    /// completed all `auth.lockout.account_sign_ins` for now.
    fn sign_ins_spent(&self, user: UserId) -> Option<Duration> {
        self.limits
            .sign_ins_spent(user, std::time::Instant::now(), &self.auth.policy().lockout)
    }

    /// A sign-in of `user` past its account's limit: the audit line, 429
    /// and `Retry-After`; the words for the page.
    fn too_many_sign_ins(&self, cx: &mut NexCx<'_>, user: UserId, wait: Duration) -> &'static str {
        self.audit_refused(
            cx,
            "sign_in_refused",
            user,
            "too many sign-ins for this account",
        );
        cx.status(429);
        cx.set_header("retry-after", wait.as_secs().max(1).to_string());
        "Too many sign-ins for this account. Please wait a while, then try again."
    }
}

/// The counts behind the sign-in limits: attempts per client address (an
/// IPv6 address by its /64), and per account the sign-ins it completed, the
/// password changes it tried, and its loads of the security page. In
/// memory, each bounded in size.
#[derive(Debug, Default)]
pub(crate) struct Limits {
    addresses: Attempts,
    sign_ins: Attempts<UserId>,
    changes: Attempts<UserId>,
    pages: Attempts<UserId>,
}

/// The limit a password change met, and how long until it may go again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Over {
    /// `auth.lockout.address_attempts`.
    Address(Duration),
    /// `auth.lockout.password_changes`.
    Account(Duration),
}

impl Limits {
    /// Counts one attempt from `client`: `false` past
    /// `address_attempts` within `address_window`.
    pub(crate) fn address(
        &self,
        client: Option<std::net::IpAddr>,
        now: std::time::Instant,
        l: &Lockout,
    ) -> bool {
        client.is_none_or(|c| {
            self.addresses
                .admit(address_key(c), now, l.address_attempts, l.address_window)
        })
    }

    /// Counts one completed sign-in of `user`: `Err` with how long until
    /// its count starts again past `account_sign_ins` within
    /// `account_window`.
    pub(crate) fn sign_in(
        &self,
        user: UserId,
        now: std::time::Instant,
        l: &Lockout,
    ) -> Result<Counted, Duration> {
        self.sign_ins
            .count(user, now, l.account_sign_ins, l.account_window)
            .ok_or_else(|| self.sign_ins.wait(user, now, l.account_window))
    }

    /// Takes back a sign-in [`sign_in`](Self::sign_in) counted that did not
    /// complete, while its window lasts.
    pub(crate) fn not_signed_in(&self, user: UserId, counted: Counted) {
        self.sign_ins.give_back(user, counted);
    }

    /// How long until `user` may complete a sign-in again, when it has
    /// used all of `account_sign_ins` for now; counts nothing.
    pub(crate) fn sign_ins_spent(
        &self,
        user: UserId,
        now: std::time::Instant,
        l: &Lockout,
    ) -> Option<Duration> {
        self.sign_ins
            .spent(user, now, l.account_sign_ins, l.account_window)
            .then(|| self.sign_ins.wait(user, now, l.account_window))
    }

    /// Counts one load of the security page by `user`: `Err` with how long
    /// until its count starts again past `security_loads` a minute.
    pub(crate) fn page_load(
        &self,
        user: UserId,
        now: std::time::Instant,
        l: &Lockout,
    ) -> Result<(), Duration> {
        const MINUTE: Duration = Duration::from_secs(60);
        if self.pages.admit(user, now, l.security_loads, MINUTE) {
            Ok(())
        } else {
            Err(self.pages.wait(user, now, MINUTE))
        }
    }

    /// Takes back a password change [`password_change`](Self::password_change)
    /// counted for `user` that checked nothing, while its window lasts (the
    /// address keeps its attempt).
    pub(crate) fn not_changed(&self, user: UserId, counted: Counted) {
        self.changes.give_back(user, counted);
    }

    /// Counts one password change `user` tries from `client`: toward the
    /// address's attempts and the account's changes.
    pub(crate) fn password_change(
        &self,
        client: Option<std::net::IpAddr>,
        user: UserId,
        now: std::time::Instant,
        l: &Lockout,
    ) -> Result<Counted, Over> {
        let address = match client {
            Some(c) => {
                let key = address_key(c);
                match self
                    .addresses
                    .count(key, now, l.address_attempts, l.address_window)
                {
                    Some(counted) => Some((key, counted)),
                    None => {
                        let wait = self.addresses.wait(key, now, l.address_window);
                        return Err(Over::Address(wait));
                    }
                }
            }
            None => None,
        };
        match self
            .changes
            .count(user, now, l.password_changes, l.password_window)
        {
            Some(counted) => Ok(counted),
            None => {
                // Nothing is hashed: the address doesn't keep that attempt.
                if let Some((key, counted)) = address {
                    self.addresses.give_back(key, counted);
                }
                Err(Over::Account(self.changes.wait(
                    user,
                    now,
                    l.password_window,
                )))
            }
        }
    }
}

/// Failed sign-in lines one address writes at most in [`FAIL_WINDOW`].
pub(crate) const FAIL_LINES: u32 = 10;

/// The window [`FAIL_LINES`] are counted in.
pub(crate) const FAIL_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

/// Addresses whose failed sign-ins are counted at once.
const FAIL_ADDRESSES: usize = 4096;

/// Failed sign-ins' audit lines per client address, so a flood of wrong
/// passwords can't fill the audit file.
#[derive(Debug, Default)]
pub(crate) struct FailLines(
    std::sync::Mutex<
        std::collections::HashMap<Option<std::net::IpAddr>, (std::time::Instant, u32, u64)>,
    >,
);

impl FailLines {
    /// Whether a failure line from `from` is written now: `Some` with how
    /// many were held back before it, `None` to hold this one back.
    pub(crate) fn admit(
        &self,
        from: Option<std::net::IpAddr>,
        now: std::time::Instant,
    ) -> Option<u64> {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= FAIL_ADDRESSES && !map.contains_key(&from) {
            map.retain(|_, (since, _, _)| now.duration_since(*since) < FAIL_WINDOW);
            if map.len() >= FAIL_ADDRESSES {
                return None;
            }
        }
        let entry = map.entry(from).or_insert((now, 0, 0));
        if now.duration_since(entry.0) >= FAIL_WINDOW {
            entry.0 = now;
            entry.1 = 0;
        }
        if entry.1 < FAIL_LINES {
            entry.1 += 1;
            Some(std::mem::take(&mut entry.2))
        } else {
            entry.2 = entry.2.saturating_add(1);
            None
        }
    }
}

/// The sign-in POST and its second steps.
fn sign_in_routes(acc: &Accounts) -> Vec<NexRoute> {
    let s = acc.clone();
    let sign_in_post: NexRoute = post("/sign-in", move |cx: &mut NexCx<'_>| {
        let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
        if !cx.identity().identity.is_guest() {
            return cx.redirect(303, &next);
        }
        let form: SignInForm = cx.form()?;
        if !s.admit(cx) {
            s.audit_failure(cx, "sign_in_refused", &form.email, "too many attempts from this address");
            cx.status(429);
            cx.set_header("retry-after", "600");
            return (s.show)(
                cx,
                "Too many sign-in attempts from your address. Please wait a few minutes, then try again.",
                &form.email,
            );
        }
        // Argon2id runs here, on this worker, at most a few at once.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        let binding = web_net::Identity::csrf_binding(cx.identity())
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let (step, seen) = s
            .auth
            .check_password_seen_as(
                &form.email,
                form.password.expose(),
                crate::site_seen::class_for(&s, cx, &form.email),
            )
            .map_err(store)?;
        match step {
            PasswordStep::Done(user) => {
                let counted = match s.count_sign_in(user) {
                    Ok(counted) => counted,
                    Err(wait) => {
                        let why = s.too_many_sign_ins(cx, user, wait);
                        return (s.show)(cx, why, &form.email);
                    }
                };
                let Some(device) = s.finish(cx, user, false, Some(seen))? else {
                    s.uncount_sign_in(user, counted);
                    return cx.redirect(303, "/sign-in");
                };
                crate::site_device::go_on(cx, &device, &next)
            }
            PasswordStep::Code(user) => {
                let rules = s.auth.rules(user).map_err(store)?;
                if let Some((who, at)) = read_device(cx, &s.keys)
                    && who == user
                    && s.auth.remembered(user, at, &rules).map_err(store)?
                {
                    let counted = match s.count_sign_in(user) {
                        Ok(counted) => counted,
                        Err(wait) => {
                            let why = s.too_many_sign_ins(cx, user, wait);
                            return (s.show)(cx, why, &form.email);
                        }
                    };
                    let Some(device) = s.finish(cx, user, false, Some(seen))? else {
                        s.uncount_sign_in(user, counted);
                        return cx.redirect(303, "/sign-in");
                    };
                    return crate::site_device::go_on(cx, &device, &next);
                }
                // No second step for an account that can't complete one.
                if let Some(wait) = s.sign_ins_spent(user) {
                    let why = s.too_many_sign_ins(cx, user, wait);
                    return (s.show)(cx, why, &form.email);
                }
                let set = step_cookie(&s.keys, Step::Code, user, seen, &binding)
                    .ok_or_else(|| web_net::Error::internal("sign_in.seal"))?;
                cx.set_header("set-cookie", set);
                let to = Accounts::with_next(cx, "/sign-in/code")?;
                cx.redirect(303, &to)
            }
            PasswordStep::Setup(user) => {
                if let Some(wait) = s.sign_ins_spent(user) {
                    let why = s.too_many_sign_ins(cx, user, wait);
                    return (s.show)(cx, why, &form.email);
                }
                let set = step_cookie(&s.keys, Step::Setup, user, seen, &binding)
                    .ok_or_else(|| web_net::Error::internal("sign_in.seal"))?;
                cx.set_header("set-cookie", set);
                let to = Accounts::with_next(cx, "/sign-in/setup")?;
                cx.redirect(303, &to)
            }
            PasswordStep::Refused => {
                s.audit_failure(cx, "sign_in_failed", &form.email, "wrong email or password, or the account may not sign in now");
                cx.status(401);
                let why = s.not_right();
                (s.show)(cx, &why, &form.email)
            }
        }
    })
    .public()
    .template("sign-in")
    .name("sign-in-post")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let code_page = |s: &Accounts, cx: &mut NexCx<'_>, user: UserId, error: &str| {
        guard(cx);
        let rules = s.auth.rules(user).map_err(store)?;
        let days = if rules.every_login {
            0
        } else {
            rules.remember.as_secs().div_ceil(86_400)
        };
        let view = Security {
            csrf: cx.csrf_token()?,
            error: error.to_owned(),
            action: cx.url(&Accounts::with_next(cx, "/sign-in/code")?)?,
            remember_days: i64::try_from(days).unwrap_or(0),
            ..Security::default()
        };
        cx.render_named("admin/code", &s.pages.security_page("Sign-in code", view))
    };

    let s = acc.clone();
    let code_get: NexRoute = get("/sign-in/code", move |cx: &mut NexCx<'_>| {
        let Some((user, _, _)) = read_step(cx, &s.keys, &s.spent, Step::Code) else {
            return cx.redirect(303, "/sign-in");
        };
        code_page(&s, cx, user, "")
    })
    .public()
    .template("admin/code")
    .name("sign-in-code");

    let s = acc.clone();
    let code_post: NexRoute = post("/sign-in/code", move |cx: &mut NexCx<'_>| {
        let Some((user, nonce, seen)) = read_step(cx, &s.keys, &s.spent, Step::Code) else {
            return cx.redirect(303, "/sign-in");
        };
        let form: CodeForm = cx.form()?;
        if !s.admit(cx) {
            s.audit_failure(
                cx,
                "sign_in_refused",
                &s.who(user),
                "too many attempts from this address, at the code",
            );
            cx.status(429);
            cx.set_header("retry-after", "600");
            return code_page(
                &s,
                cx,
                user,
                "Too many attempts from your address. Please wait a few minutes, then try again.",
            );
        }
        // Counted before the code is read, so a recovery code is never used
        // up by a sign-in that is then refused; given back when the step
        // does not complete.
        let counted = match s.count_sign_in(user) {
            Ok(counted) => counted,
            Err(wait) => {
                let why = s.too_many_sign_ins(cx, user, wait);
                return code_page(&s, cx, user, why);
            }
        };
        let check = match s.auth.check_code(user, &form.code) {
            Ok(check) => check,
            Err(e) => {
                s.uncount_sign_in(user, counted);
                return Err(store(e));
            }
        };
        if !matches!(check, CodeCheck::Code | CodeCheck::Recovery) {
            s.uncount_sign_in(user, counted);
        }
        if matches!(
            check,
            CodeCheck::Code | CodeCheck::Recovery | CodeCheck::Blocked
        ) && !s.spent.spend(nonce)
        {
            // Spent by another request at the same moment.
            if check != CodeCheck::Blocked {
                s.uncount_sign_in(user, counted);
            }
            return cx.redirect(303, "/sign-in");
        }
        match check {
            CodeCheck::Code => {
                let Some(device) = s.finish(cx, user, form.remember, Some(seen))? else {
                    s.uncount_sign_in(user, counted);
                    return cx.redirect(303, "/sign-in");
                };
                let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
                crate::site_device::go_on(cx, &device, &next)
            }
            CodeCheck::Recovery => {
                let Some(device) = s.finish(cx, user, form.remember, Some(seen))? else {
                    s.uncount_sign_in(user, counted);
                    return cx.redirect(303, "/sign-in");
                };
                let who = s.who(user);
                crate::events::audit(s.auth.realm(), &who, "recovery_code_used", &who);
                crate::site_device::go_on(cx, &device, "/account/security?used=recovery")
            }
            CodeCheck::Wrong => {
                s.audit_failure(
                    cx,
                    "sign_in_failed",
                    &s.who(user),
                    "right password, wrong code",
                );
                cx.status(401);
                code_page(
                    &s,
                    cx,
                    user,
                    &format!(
                        "That code is not right. Please try again. {}",
                        s.after_wrong()
                    ),
                )
            }
            CodeCheck::Blocked => {
                s.audit_failure(
                    cx,
                    "sign_in_failed",
                    &s.who(user),
                    "right password, too many wrong codes",
                );
                cx.set_header("set-cookie", clear(STEP_COOKIE));
                cx.status(401);
                (s.show)(cx, &s.not_right(), "")
            }
        }
    })
    .public()
    .template("admin/code")
    .name("sign-in-code-post");

    let mut routes = vec![sign_in_post, code_get, code_post];
    routes.extend(setup_routes(acc));
    routes
}

/// Two-step set-up at sign-in, for a role that requires it.
#[cfg(feature = "mfa")]
fn setup_routes(acc: &Accounts) -> Vec<NexRoute> {
    let setup_page = |s: &Accounts,
                      cx: &mut NexCx<'_>,
                      user: UserId,
                      fresh: bool,
                      error: &str|
     -> web_net::Result {
        guard(cx);
        let (secret, uri) = if fresh {
            let (secret, uri) = s
                .auth
                .start_totp(user, s.pages.site_name())
                .map_err(store)?;
            (secret.to_string(), uri.to_string())
        } else {
            (String::new(), String::new())
        };
        let view = Security {
            csrf: cx.csrf_token()?,
            error: error.to_owned(),
            action: cx.url(&Accounts::with_next(cx, "/sign-in/setup")?)?,
            two_factor: cx.url(&Accounts::with_next(cx, "/sign-in/setup")?)?,
            required: true,
            secret,
            uri,
            ..Security::default()
        };
        cx.render_named(
            "admin/two-factor",
            &s.pages.security_page("Set up two-step sign-in", view),
        )
    };

    let s = acc.clone();
    let get_setup: NexRoute = get("/sign-in/setup", move |cx: &mut NexCx<'_>| {
        let Some((user, _, _)) = read_step(cx, &s.keys, &s.spent, Step::Setup) else {
            return cx.redirect(303, "/sign-in");
        };
        if !s.setup_allowed(user)? {
            cx.set_header("set-cookie", clear(STEP_COOKIE));
            return cx.redirect(303, "/sign-in");
        }
        setup_page(&s, cx, user, true, "")
    })
    .public()
    .template("admin/two-factor")
    .name("sign-in-setup");

    let s = acc.clone();
    let post_setup: NexRoute = post("/sign-in/setup", move |cx: &mut NexCx<'_>| {
        let Some((user, nonce, seen)) = read_step(cx, &s.keys, &s.spent, Step::Setup) else {
            return cx.redirect(303, "/sign-in");
        };
        if !s.setup_allowed(user)? {
            cx.set_header("set-cookie", clear(STEP_COOKIE));
            return cx.redirect(303, "/sign-in");
        }
        let form: CodeForm = cx.form()?;
        if !s.admit(cx) {
            s.audit_failure(cx, "sign_in_refused", &s.who(user), "too many attempts from this address, at the code");
            cx.status(429);
            return setup_page(
                &s,
                cx,
                user,
                false,
                "Too many attempts from your address. Please wait a few minutes, then try again.",
            );
        }
        let counted = match s.count_sign_in(user) {
            Ok(counted) => counted,
            Err(wait) => {
                let why = s.too_many_sign_ins(cx, user, wait);
                return setup_page(&s, cx, user, false, why);
            }
        };
        let confirmed = match s.auth.confirm_totp_at(user, &form.code, Some(seen)) {
            Ok(c) => c,
            Err(e) => {
                s.uncount_sign_in(user, counted);
                return Err(store(e));
            }
        };
        match confirmed {
            // The password changed since it was checked: sign in again.
            crate::nex::TotpOn::Moved => {
                s.uncount_sign_in(user, counted);
                cx.set_header("set-cookie", clear(STEP_COOKIE));
                cx.redirect(303, "/sign-in")
            }
            crate::nex::TotpOn::On(codes, wrote) => {
                if !s.spent.spend(nonce) {
                    s.uncount_sign_in(user, counted);
                    return cx.redirect(303, "/sign-in");
                }
                // Turning two-step on moved the account's cut-off itself:
                // only a change after that one refuses the session.
                if s.finish(cx, user, false, Some(PasswordChecked::at(wrote)))?
                    .is_none()
                {
                    s.uncount_sign_in(user, counted);
                    return cx.redirect(303, "/sign-in");
                }
                let who = s.who(user);
                crate::events::audit(s.auth.realm(), &who, "two_step_on", &who);
                let next = cx.next_path()?.unwrap_or_else(|| "/account".to_owned());
                guard(cx);
                let view = Security {
                    codes,
                    next: cx.url(&next)?,
                    notice: "Two-step sign-in is on, and you are signed in.".to_owned(),
                    ..Security::default()
                };
                cx.render_named(
                    "admin/codes",
                    &s.pages.security_page("Your recovery codes", view),
                )
            }
            crate::nex::TotpOn::WrongCode => {
                s.uncount_sign_in(user, counted);
                cx.status(422);
                setup_page(
                    &s,
                    cx,
                    user,
                    false,
                    "That code is not right. Check the time on your phone, then type the code the app shows now.",
                )
            }
        }
    })
    .public()
    .template("admin/two-factor")
    .name("sign-in-setup-post");

    vec![get_setup, post_setup]
}

#[cfg(not(feature = "mfa"))]
fn setup_routes(_acc: &Accounts) -> Vec<NexRoute> {
    Vec::new()
}

/// The signed-in account's own security routes.
fn own_routes(acc: &Accounts) -> Vec<NexRoute> {
    let s = acc.clone();
    let page: NexRoute = get("/account/security", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        crate::site_seen::catch_up(&s.auth, s.keys.seen_key(), cx, user);
        let notice = if cx.query("used")?.as_deref() == Some("recovery") {
            "You signed in with a recovery code, and it is now used up. If you lost your authenticator app, turn two-step sign-in off and on again with a new one, and make new recovery codes."
        } else {
            ""
        };
        s.security_page(cx, user, "", notice)
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-security");

    let s = acc.clone();
    let password: NexRoute = post("/account/password", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: PasswordForm = cx.form()?;
        if form.new.expose() != form.again.expose() {
            cx.status(422);
            return s.security_page(cx, user, "The two new passwords are not the same.", "");
        }
        // The hashing slot first: a change answered busy counts nothing.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        let counted = match s.limits.password_change(
            cx.request().client().addr(),
            user,
            std::time::Instant::now(),
            &s.auth.policy().lockout,
        ) {
            Ok(counted) => counted,
            Err(over) => {
            let (wait, detail, why) = match over {
                Over::Address(wait) => (
                    wait,
                    "too many attempts from this address",
                    "Too many attempts from your address. Please wait a few minutes, then try again.",
                ),
                Over::Account(wait) => (
                    wait,
                    "too many password changes for this account",
                    "Too many password changes for this account. Please wait a while, then try again.",
                ),
            };
            s.audit_refused(cx, "password_change_refused", user, detail);
            cx.status(429);
            cx.set_header("retry-after", wait.as_secs().max(1).to_string());
            return s.security_page(cx, user, why, "");
            }
        };
        let found = crate::site_device::sign_in_device(&s.auth, cx, user);
        let device = found.bound;
        if found.made {
            let who = s.who(user);
            s.audit_here(cx, &who, "device_bound", &who, "a new device, at a password change");
        }
        match s
            .auth
            .change_password(
                user,
                form.current.expose(),
                form.new.expose(),
                &from(cx),
                device,
            )
            .map_err(store)?
        {
            Ok(set) => {
                cx.set_header("set-cookie", set);
                let rules = s.auth.rules(user).map_err(store)?;
                for c in crate::site_device::cookies_for(&device, rules.absolute.as_secs()) {
                    cx.set_header("set-cookie", c);
                }
                crate::site_seen::remember(&s, cx, user);
                let who = s.who(user);
                s.audit_here(cx, &who, "password_changed", &who, "");
                s.security_page(
                    cx,
                    user,
                    "",
                    "Your password is changed. You are signed out everywhere else, and your API keys are revoked.",
                )
            }
            Err(ChangeRefused::Wrong) => {
                cx.status(422);
                let why = format!("The current password is not right. {}", s.after_wrong());
                s.security_page(cx, user, &why, "")
            }
            Err(ChangeRefused::Why(why)) => {
                cx.status(422);
                s.security_page(cx, user, &why, "")
            }
            Err(ChangeRefused::Locked(until)) => {
                // Not one of the account's changes: nothing was checked.
                // Said only here, to the account's own signed-in owner.
                s.limits.not_changed(user, counted);
                s.audit_refused(cx, "password_change_refused", user, "sign-in locked");
                cx.status(429);
                let wait = until
                    .and_then(|u| u.duration_since(SystemTime::now()).ok())
                    .map_or(60, |d| d.as_secs().max(1));
                cx.set_header("retry-after", wait.to_string());
                let why = if s.mail.is_some() {
                    "Sign-in to this account is locked for a while after too many wrong passwords, so the password can't be changed here until it opens. A reset link from the sign-in page also opens it."
                } else {
                    "Sign-in to this account is locked for a while after too many wrong passwords, so the password can't be changed here until it opens."
                };
                s.security_page(cx, user, why, "")
            }
        }
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-password")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let s = acc.clone();
    let everywhere: NexRoute = post("/account/sign-out-everywhere", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let who = s.who(user);
        s.auth.sign_out_everywhere(user).map_err(store)?;
        // This browser signs in again as one that has before.
        crate::site_seen::remember(&s, cx, user);
        s.audit_here(cx, &who, "signed_out_everywhere", &who, "");
        cx.set_header("set-cookie", clear(SESSION_COOKIE));
        cx.set_header("set-cookie", clear(DEVICE_COOKIE));
        cx.redirect(303, "/")
    })
    .allow(SIGNED_IN)
    .name("account-sign-out-everywhere");

    let s = acc.clone();
    let devices: NexRoute = post("/account/forget-devices", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        s.auth.forget_devices(user).map_err(store)?;
        crate::site_seen::remember(&s, cx, user);
        let who = s.who(user);
        s.audit_here(cx, &who, "devices_forgotten", &who, "");
        cx.set_header("set-cookie", clear(DEVICE_COOKIE));
        s.security_page(
            cx,
            user,
            "",
            "Every remembered device asks for a code again.",
        )
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-forget-devices");

    let s = acc.clone();
    let revoke: NexRoute = post("/account/sessions/revoke", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: SessionForm = cx.form()?;
        let who = s.who(user);
        if s.auth
            .revoke_session(user, form.session.trim())
            .map_err(store)?
        {
            s.audit_here(cx, &who, "session_revoked", &who, "");
            s.security_page(cx, user, "", "That session is signed out.")
        } else {
            cx.status(404);
            s.security_page(cx, user, "That session has already ended.", "")
        }
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-session-revoke");

    let s = acc.clone();
    let others: NexRoute = post(
        "/account/sessions/revoke-others",
        move |cx: &mut NexCx<'_>| {
            let user = me(cx)?;
            let this = this_session(&s.auth, cx)?
                .ok_or_else(|| web_net::Error::forbidden("account.no_session"))?;
            let n = s.auth.revoke_others(user, this).map_err(store)?;
            let who = s.who(user);
            s.audit_here(cx, &who, "other_sessions_revoked", &who, "");
            let notice = match n {
                0 => "There were no other sessions.".to_owned(),
                1 => "One other session is signed out.".to_owned(),
                n => format!("{n} other sessions are signed out."),
            };
            s.security_page(cx, user, "", &notice)
        },
    )
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-session-revoke-others");

    let mut routes = vec![page, password, everywhere, devices, revoke, others];
    routes.extend(two_factor_routes(acc));
    if acc.api {
        routes.extend(key_routes(acc));
    }
    routes
}

/// Making and revoking API keys.
fn key_routes(acc: &Accounts) -> Vec<NexRoute> {
    let s = acc.clone();
    let make: NexRoute = post("/account/keys", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: KeyForm = cx.form()?;
        let refused = |cx: &mut NexCx<'_>, why: &str| {
            cx.status(422);
            s.security_page(cx, user, why, "")
        };
        let scopes = match crate::nex::Scopes::parse(form.scopes.iter().map(String::as_str)) {
            Ok(scopes) => scopes,
            Err(why) => return refused(cx, &why),
        };
        let Ok(days) = form.days.trim().parse::<u32>() else {
            return refused(cx, "Choose how long the key lasts.");
        };
        // The password, so a session someone else got hold of cannot make
        // a key that outlives it.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        let seen = s.auth.secrets_changed_ms(user).map_err(store)?;
        if form.password.is_empty() || !s.auth.password_is(user, &form.password).map_err(store)? {
            return refused(cx, &s.wrong_password());
        }
        match s
            .auth
            .create_api_key_after(user, &form.label, scopes, days, Some(seen))
            .map_err(store)?
        {
            Ok(new) => {
                let who = s.who(user);
                crate::events::audit_with(
                    s.auth.realm(),
                    &who,
                    "api_key_made",
                    &who,
                    &format!("{} {}", new.row.id, new.row.label),
                );
                guard(cx);
                let view = Security {
                    notice: format!(
                        "Made the key {}. It works until {}.",
                        new.row.label,
                        when(new.row.expires)
                    ),
                    new_key: new.text.clone(),
                    ..s.listed_view(cx, user)?
                };
                cx.render_named("admin/security", &s.pages.security_page("Security", view))
            }
            Err(why) => refused(cx, &why),
        }
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-key-make")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let s = acc.clone();
    let revoke: NexRoute = post("/account/keys/revoke", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: KeyRevokeForm = cx.form()?;
        let id = form.key.trim();
        match s.auth.revoke_api_key(user, id).map_err(store)? {
            Some(label) => {
                let who = s.who(user);
                crate::events::audit_with(
                    s.auth.realm(),
                    &who,
                    "api_key_revoked",
                    &who,
                    &format!("{id} {label}"),
                );
                s.security_page(
                    cx,
                    user,
                    "",
                    &format!("Revoked the key {label}. It no longer works."),
                )
            }
            None => {
                cx.status(404);
                s.security_page(
                    cx,
                    user,
                    "That key is not one of yours, or it was revoked already.",
                    "",
                )
            }
        }
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-key-revoke");

    vec![make, revoke]
}

/// Turning two-step sign-in on and off, and new recovery codes.
#[cfg(feature = "mfa")]
fn two_factor_routes(acc: &Accounts) -> Vec<NexRoute> {
    let enroll_page = |s: &Accounts,
                       cx: &mut NexCx<'_>,
                       user: UserId,
                       fresh: bool,
                       error: &str|
     -> web_net::Result {
        guard(cx);
        let (secret, uri) = if fresh {
            let (secret, uri) = s
                .auth
                .start_totp(user, s.pages.site_name())
                .map_err(store)?;
            (secret.to_string(), uri.to_string())
        } else {
            (String::new(), String::new())
        };
        let view = Security {
            error: error.to_owned(),
            action: cx.url("/account/two-factor")?,
            ask_password: true,
            secret,
            uri,
            ..s.view(cx, user)?
        };
        cx.render_named(
            "admin/two-factor",
            &s.pages.security_page("Turn on two-step sign-in", view),
        )
    };

    let s = acc.clone();
    let start: NexRoute = get("/account/two-factor", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let rules = s.auth.rules(user).map_err(store)?;
        if rules.mfa == MfaMode::Off {
            return Err(web_net::Error::not_found("account.two_factor_off"));
        }
        if s.auth.totp_on(user).map_err(store)? {
            return cx.redirect(303, "/account/security");
        }
        enroll_page(&s, cx, user, true, "")
    })
    .allow(SIGNED_IN)
    .template("admin/two-factor")
    .name("account-two-factor");

    let s = acc.clone();
    let confirm: NexRoute = post("/account/two-factor", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: EnrollForm = cx.form()?;
        if s.auth.rules(user).map_err(store)?.mfa == MfaMode::Off {
            return Err(web_net::Error::not_found("account.two_factor_off"));
        }
        if s.auth.totp_on(user).map_err(store)? {
            return cx.redirect(303, "/account/security");
        }
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        if !s
            .auth
            .password_is(user, form.password.expose())
            .map_err(store)?
        {
            cx.status(422);
            return enroll_page(&s, cx, user, false, &s.wrong_password());
        }
        match s.auth.confirm_totp(user, &form.code).map_err(store)? {
            Some(codes) => {
                crate::site_seen::remember(&s, cx, user);
                let who = s.who(user);
                crate::events::audit(s.auth.realm(), &who, "two_step_on", &who);
                guard(cx);
                let view = Security {
                    codes,
                    next: cx.url("/account/security")?,
                    notice: "Two-step sign-in is on.".to_owned(),
                    ..s.view(cx, user)?
                };
                cx.render_named(
                    "admin/codes",
                    &s.pages.security_page("Your recovery codes", view),
                )
            }
            None => {
                cx.status(422);
                enroll_page(
                    &s,
                    cx,
                    user,
                    false,
                    "That code is not right. Check the time on your phone, then type the code the app shows now.",
                )
            }
        }
    })
    .allow(SIGNED_IN)
    .template("admin/two-factor")
    .name("account-two-factor-post")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let s = acc.clone();
    let off: NexRoute = post("/account/two-factor/off", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: PasswordOnly = cx.form()?;
        if s.auth.rules(user).map_err(store)?.mfa == MfaMode::Required {
            cx.status(403);
            return s.security_page(
                cx,
                user,
                "Your account needs two-step sign-in: it cannot be turned off.",
                "",
            );
        }
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        if !s
            .auth
            .password_is(user, form.password.expose())
            .map_err(store)?
        {
            cx.status(422);
            return s.security_page(cx, user, &s.wrong_password(), "");
        }
        s.auth.remove_totp(user).map_err(store)?;
        crate::site_seen::remember(&s, cx, user);
        let who = s.who(user);
        crate::events::audit(s.auth.realm(), &who, "two_step_off", &who);
        cx.set_header("set-cookie", clear(DEVICE_COOKIE));
        s.security_page(cx, user, "", "Two-step sign-in is off.")
    })
    .allow(SIGNED_IN)
    .template("admin/security")
    .name("account-two-factor-off")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let s = acc.clone();
    let codes: NexRoute = post("/account/recovery-codes", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: PasswordOnly = cx.form()?;
        if !s.auth.totp_on(user).map_err(store)? {
            return cx.redirect(303, "/account/security");
        }
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        if !s
            .auth
            .password_is(user, form.password.expose())
            .map_err(store)?
        {
            cx.status(422);
            return s.security_page(cx, user, &s.wrong_password(), "");
        }
        let codes = s.auth.recovery_codes(user).map_err(store)?;
        let who = s.who(user);
        crate::events::audit(s.auth.realm(), &who, "recovery_codes_made", &who);
        guard(cx);
        let view = Security {
            codes,
            next: cx.url("/account/security")?,
            notice: "New recovery codes. The old ones no longer work.".to_owned(),
            ..s.view(cx, user)?
        };
        cx.render_named(
            "admin/codes",
            &s.pages.security_page("Your recovery codes", view),
        )
    })
    .allow(SIGNED_IN)
    .template("admin/codes")
    .name("account-recovery-codes")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    vec![start, confirm, off, codes]
}

#[cfg(not(feature = "mfa"))]
fn two_factor_routes(_acc: &Accounts) -> Vec<NexRoute> {
    Vec::new()
}

/// The administrator's account routes: the list (by level), adding an
/// account, its level and name, its email, and disabling, enabling or
/// removing it. Nobody changes their own account here, nor the boot
/// account, and every change is an audit line.
fn admin_routes(acc: &Accounts) -> Vec<NexRoute> {
    let list = |s: &Accounts,
                cx: &mut NexCx<'_>,
                user: UserId,
                error: &str,
                notice: &str|
     -> web_net::Result {
        guard(cx);
        let filter = cx
            .query("level")?
            .map(|l| l.into_owned())
            .filter(|l| LEVELS.contains(&&**l))
            .unwrap_or_default();
        // Words to find in the email or the name, and the page of the
        // matches to show.
        let q: String = cx
            .query("q")?
            .map(|q| q.trim().chars().take(200).collect())
            .unwrap_or_default();
        let wanted = cx
            .query("page")?
            .and_then(|p| p.parse::<usize>().ok())
            .unwrap_or(1)
            .max(1);
        let needle = q.to_lowercase();
        let boot = s.boot.as_deref().map(|b| b.trim().to_lowercase());
        let rows: Vec<_> = s
            .auth
            .account_rows()
            .map_err(store)?
            .into_iter()
            .filter(|r| filter.is_empty() || r.level == filter)
            .filter(|r| {
                needle.is_empty()
                    || r.identifier.to_lowercase().contains(&needle)
                    || r.name.to_lowercase().contains(&needle)
            })
            .collect();
        let count = rows.len();
        let pages = count.div_ceil(ACCOUNTS_PER_PAGE).max(1);
        let page = wanted.min(pages);
        let base = cx.url("/admin/accounts")?;
        let at = |n: usize| {
            format!(
                "{base}?level={}&q={}&page={n}",
                query_value(&filter),
                query_value(&q)
            )
        };
        let mut accounts = Vec::with_capacity(ACCOUNTS_PER_PAGE);
        for r in rows
            .into_iter()
            .skip((page - 1) * ACCOUNTS_PER_PAGE)
            .take(ACCOUNTS_PER_PAGE)
        {
            let managed = r.user != user
                && boot.as_deref() != Some(r.identifier.as_str())
                && !s.auth.is_boot(r.user).map_err(store)?;
            accounts.push(Arc::new(AccountView {
                id: format!("{:032x}", r.user.0),
                managed,
                levels: levels(r.level),
                level: r.level.to_owned(),
                name: r.name,
                identifier: r.identifier,
                roles: r.roles.join(", "),
                standing: r.standing.to_owned(),
                totp: r.totp,
            }));
        }
        let view = Security {
            error: error.to_owned(),
            notice: notice.to_owned(),
            accounts: Arc::new(accounts),
            disable: cx.url("/admin/accounts/disable")?,
            enable: cx.url("/admin/accounts/enable")?,
            remove: cx.url("/admin/accounts/remove")?,
            add: cx.url("/admin/accounts/add")?,
            edit: cx.url("/admin/accounts/edit")?,
            email: cx.url("/admin/accounts/email")?,
            levels: levels(&filter),
            account_count: i64::try_from(count).unwrap_or(i64::MAX),
            account_pages: if pages > 1 {
                format!("Page {page} of {pages}")
            } else {
                String::new()
            },
            account_prev: if page > 1 {
                at(page - 1)
            } else {
                String::new()
            },
            account_next: if page < pages {
                at(page + 1)
            } else {
                String::new()
            },
            account_q: q,
            account_damaged: s.auth.damaged_accounts(),
            filter,
            mail: s.mail.is_some(),
            ..s.view(cx, user)?
        };
        cx.render_named("admin/accounts", &s.pages.security_page("Accounts", view))
    };

    let s = acc.clone();
    let page: NexRoute = get("/admin/accounts", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        list(&s, cx, user, "", "")
    })
    .allow(ADMINING)
    .template("admin/accounts")
    .name("admin-accounts");

    // The account a form names, when this administrator may change it.
    let target = move |s: &Accounts,
                       cx: &mut NexCx<'_>,
                       user: UserId,
                       account: &str|
          -> Result<Result<(UserId, String), web_net::Result>, web_net::Error> {
        // Decided on the caller's rights as the store has them now; the
        // caller holds `AdminChanges` from before this check to its write.
        if !s.auth.may_admin(user).map_err(store)? {
            return Err(web_net::Error::forbidden("admin.not_allowed"));
        }
        let target = u128::from_str_radix(account.trim(), 16)
            .ok()
            .filter(|_| account.trim().len() == 32)
            .map(UserId)
            .ok_or_else(|| web_net::Error::unprocessable("admin.account"))?;
        let Some(identifier) = s.auth.identifier_of(target).map_err(store)? else {
            return Err(web_net::Error::not_found("admin.unknown_account"));
        };
        let boot = s
            .boot
            .as_deref()
            .is_some_and(|b| b.trim().eq_ignore_ascii_case(&identifier))
            || s.auth.is_boot(target).map_err(store)?;
        if target == user || boot {
            cx.status(403);
            return Ok(Err(list(
                s,
                cx,
                user,
                "Your own account and the boot account cannot be changed here.",
                "",
            )));
        }
        Ok(Ok((target, identifier)))
    };

    let action = |path: &'static str, name: &'static str, what: &'static str| {
        let s = acc.clone();
        post(path, move |cx: &mut NexCx<'_>| {
            let user = me(cx)?;
            let form: AccountForm = cx.form()?;
            let _admin = crate::nex::AdminChanges::take();
            let (target, identifier) = match target(&s, cx, user, &form.account)? {
                Ok(t) => t,
                Err(page) => return page,
            };
            let mut removed = crate::nex::Removed::default();
            let notice = match what {
                "disable" => {
                    s.auth.disable(target, user).map_err(store)?;
                    "account_disabled"
                }
                "enable" => {
                    // A new account waiting to be confirmed is approved.
                    if s.auth.confirm(target, Some(user)).map_err(store)? {
                        "account_approved"
                    } else if s.auth.enable(target, user).map_err(store)? {
                        "account_enabled"
                    } else {
                        cx.status(422);
                        return list(
                            &s,
                            cx,
                            user,
                            "Only a disabled, locked or waiting account can be enabled here.",
                            "",
                        );
                    }
                }
                _ => {
                    if !form.confirm {
                        cx.status(422);
                        return list(&s, cx, user, "Tick the box to confirm the removal.", "");
                    }
                    removed = s.auth.remove(target).map_err(store)?;
                    "account_removed"
                }
            };
            if let Some(words) = removed.words() {
                // Said on the page rather than after a redirect: the
                // administrator sees what is left to clear.
                crate::events::audit_with(
                    s.auth.realm(),
                    &s.who(user),
                    notice,
                    &identifier,
                    &format!("{} session records left", removed.left),
                );
                return list(
                    &s,
                    cx,
                    user,
                    "",
                    &format!("{identifier} is removed. {words}."),
                );
            }
            crate::events::audit(s.auth.realm(), &s.who(user), notice, &identifier);
            cx.redirect(303, "/admin/accounts")
        })
        .allow(ADMINING)
        .template("admin/accounts")
        .name(name)
    };

    let s = acc.clone();
    let add: NexRoute = post("/admin/accounts/add", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: AddForm = cx.form()?;
        let email = form.email.trim().to_lowercase();
        let name = form.name.trim().to_owned();
        if !name.is_empty() && !crate::site_register::name_ok(&name) {
            cx.status(422);
            return list(
                &s,
                cx,
                user,
                "A name is 2 to 32 characters, and not a reserved word.",
                "",
            );
        }
        let password = form.password.expose();
        let link = password.is_empty();
        if link && s.mail.is_none() {
            cx.status(422);
            return list(
                &s,
                cx,
                user,
                "Give the account a password: this site has no mail to send a link with.",
                "",
            );
        }
        // Argon2id runs here, on this worker, at most a few at once.
        let Some(_slot) = hash_slot(&s.hashing) else {
            cx.set_header("retry-after", "2");
            return Err(web_net::Error::unavailable("auth.busy"));
        };
        let made = s
            .auth
            .add_account_by(
                Some(user),
                &email,
                &name,
                form.level.trim(),
                (!link).then_some(password),
            )
            .map_err(store)?;
        let new = match made {
            Added::Made(new) => new,
            Added::Taken => {
                cx.status(422);
                return list(&s, cx, user, "Another account has that email.", "");
            }
            Added::Weak(why) => {
                cx.status(422);
                return list(&s, cx, user, &why, "");
            }
            Added::Invalid => {
                cx.status(422);
                return list(
                    &s,
                    cx,
                    user,
                    "Give an email address and a level for the account.",
                    "",
                );
            }
            Added::Refused => return Err(web_net::Error::forbidden("admin.not_allowed")),
        };
        let by = s.who(user);
        crate::events::audit_with(s.auth.realm(), &by, "account_added", &email, form.level.trim());
        let notice = if link {
            if crate::site_forgot::mail_link(&s, cx, new, &email, true, None)? {
                crate::events::audit(s.auth.realm(), &by, "set_password_link_sent", &email);
                "The account is made, and a link to choose its password is on its way to it."
            } else {
                "The account is made, but the link could not be sent. Set its password with `wasp password`."
            }
        } else {
            "The account is made."
        };
        list(&s, cx, user, "", notice)
    })
    .allow(ADMINING)
    .template("admin/accounts")
    .name("admin-accounts-add")
    // Argon2id: answered on the gateway's CPU pool, off the worker.
    .work(serve_net::WorkClass::Cpu);

    let s = acc.clone();
    let edit: NexRoute = post("/admin/accounts/edit", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: EditForm = cx.form()?;
        let _admin = crate::nex::AdminChanges::take();
        let (who, identifier) = match target(&s, cx, user, &form.account)? {
            Ok(t) => t,
            Err(page) => return page,
        };
        let name = form.name.trim().to_owned();
        if !name.is_empty() && !crate::site_register::name_ok(&name) {
            cx.status(422);
            return list(
                &s,
                cx,
                user,
                "A name is 2 to 32 characters, and not a reserved word.",
                "",
            );
        }
        let by = s.who(user);
        let before = level_of(&s.auth.role_names(who).map_err(store)?);
        let level = form.level.trim();
        if level != before {
            if !s.auth.set_level(who, level).map_err(store)? {
                cx.status(422);
                return list(&s, cx, user, "That is not a level.", "");
            }
            crate::events::audit_with(
                s.auth.realm(),
                &by,
                "level_changed",
                &identifier,
                &format!("{before} to {level}"),
            );
        }
        let old = s.auth.display_name(who).map_err(store)?.unwrap_or_default();
        if !name.is_empty() && name != old {
            s.auth.set_name(who, &name).map_err(store)?;
            crate::events::audit_with(s.auth.realm(), &by, "name_changed", &identifier, &name);
        }
        cx.redirect(303, "/admin/accounts")
    })
    .allow(ADMINING)
    .template("admin/accounts")
    .name("admin-accounts-edit");

    let s = acc.clone();
    let email: NexRoute = post("/admin/accounts/email", move |cx: &mut NexCx<'_>| {
        let user = me(cx)?;
        let form: EmailForm = cx.form()?;
        let _admin = crate::nex::AdminChanges::take();
        let (who, identifier) = match target(&s, cx, user, &form.account)? {
            Ok(t) => t,
            Err(page) => return page,
        };
        let error = match s.auth.change_email(who, &form.email).map_err(store)? {
            EmailChange::Changed { .. } => {
                crate::events::audit_with(
                    s.auth.realm(),
                    &s.who(user),
                    "email_changed",
                    &form.email.trim().to_lowercase(),
                    &identifier,
                );
                return cx.redirect(303, "/admin/accounts");
            }
            EmailChange::Same => return cx.redirect(303, "/admin/accounts"),
            EmailChange::Taken => "Another account has that email.",
            EmailChange::Invalid => "That email address does not look right.",
        };
        cx.status(422);
        list(&s, cx, user, error, "")
    })
    .allow(ADMINING)
    .template("admin/accounts")
    .name("admin-accounts-email");

    vec![
        page,
        add,
        edit,
        email,
        action(
            "/admin/accounts/disable",
            "admin-accounts-disable",
            "disable",
        ),
        action("/admin/accounts/enable", "admin-accounts-enable", "enable"),
        action("/admin/accounts/remove", "admin-accounts-remove", "remove"),
    ]
}

/// The levels as choices, `selected` the chosen one.
/// How many accounts one page of the administrator's list shows.
const ACCOUNTS_PER_PAGE: usize = 50;

fn levels(selected: &str) -> Arc<Vec<Arc<Choice>>> {
    Arc::new(
        LEVELS
            .iter()
            .map(|l| {
                Arc::new(Choice {
                    value: (*l).to_owned(),
                    selected: *l == selected,
                })
            })
            .collect(),
    )
}

/// Every account and sign-in security route.
#[must_use]
pub(crate) fn routes(acc: &Accounts) -> Vec<NexRoute> {
    let mut all = sign_in_routes(acc);
    all.extend(crate::site_register::routes(acc));
    all.extend(crate::site_contact::routes(acc));
    all.extend(crate::site_forms::routes(acc));
    all.extend(crate::site_forgot::routes(acc));
    all.extend(crate::site_email::routes(acc));
    all.extend(crate::site_chat_mail::routes(acc));
    all.extend(crate::site_confirm::routes(acc));
    all.extend(crate::site_open::routes(acc));
    all.extend(crate::site_profile::routes(acc));
    all.extend(own_routes(acc));
    all.extend(admin_routes(acc));
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::Instant;

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().expect("ip"))
    }

    #[test]
    fn an_account_completes_thirty_sign_ins_an_hour_and_no_more() {
        let limits = Limits::default();
        let l = Lockout::default();
        assert_eq!(l.account_sign_ins, 30);
        assert_eq!(l.account_window, Duration::from_secs(3600));
        let user = UserId(7);
        let t = Instant::now();
        for n in 0..30 {
            assert!(limits.sign_in(user, t, &l).is_ok(), "sign-in {}", n + 1);
        }
        assert_eq!(
            limits.sign_ins_spent(user, t, &l),
            Some(l.account_window),
            "all thirty used"
        );
        assert_eq!(
            limits.sign_in(user, t + Duration::from_secs(60), &l),
            Err(Duration::from_secs(3540)),
            "the 31st waits for the window's end"
        );
        let later = t + l.account_window;
        assert_eq!(limits.sign_ins_spent(user, later, &l), None);
        assert!(limits.sign_in(user, later, &l).is_ok(), "a new window");
    }

    #[test]
    fn a_sign_in_that_does_not_complete_is_given_back() {
        let limits = Limits::default();
        let l = Lockout::default();
        let user = UserId(7);
        let t = Instant::now();
        for _ in 0..29 {
            limits.sign_in(user, t, &l).expect("in");
        }
        // The 30th is counted at the code, and the code is wrong.
        let counted = limits.sign_in(user, t, &l).expect("counted");
        limits.not_signed_in(user, counted);
        assert_eq!(limits.sign_ins_spent(user, t, &l), None);
        assert!(limits.sign_in(user, t, &l).is_ok(), "the 30th");
        assert!(limits.sign_in(user, t, &l).is_err(), "the 31st");
    }

    #[test]
    fn a_refused_sign_in_adds_nothing() {
        let limits = Limits::default();
        let l = Lockout {
            account_sign_ins: 3,
            ..Lockout::default()
        };
        let user = UserId(7);
        let t = Instant::now();
        let first = limits.sign_in(user, t, &l).expect("1");
        limits.sign_in(user, t, &l).expect("2");
        limits.sign_in(user, t, &l).expect("3");
        for _ in 0..3 {
            assert!(limits.sign_in(user, t, &l).is_err(), "refused");
        }
        // One of the three did not complete: one more completes, as the
        // refused ones were never added.
        limits.not_signed_in(user, first);
        assert!(limits.sign_in(user, t, &l).is_ok(), "the one given back");
        assert!(limits.sign_in(user, t, &l).is_err());
    }

    #[test]
    fn a_give_back_goes_only_to_the_window_it_was_counted_in() {
        let limits = Limits::default();
        let l = Lockout {
            account_sign_ins: 2,
            ..Lockout::default()
        };
        let user = UserId(7);
        let t = Instant::now();
        let old = limits.sign_in(user, t, &l).expect("in the first window");
        let later = t + l.account_window;
        limits.sign_in(user, later, &l).expect("1");
        limits.sign_in(user, later, &l).expect("2");
        limits.not_signed_in(user, old);
        assert!(
            limits.sign_in(user, later, &l).is_err(),
            "the new window keeps its own count"
        );
    }

    #[test]
    fn two_addresses_for_one_account_share_its_count() {
        let limits = Limits::default();
        let l = Lockout {
            account_sign_ins: 4,
            ..Lockout::default()
        };
        let user = UserId(7);
        let t = Instant::now();
        for n in 0..4 {
            let from = if n % 2 == 0 {
                "198.51.100.7"
            } else {
                "203.0.113.9"
            };
            assert!(limits.address(ip(from), t, &l));
            assert!(limits.sign_in(user, t, &l).is_ok());
        }
        assert!(limits.address(ip("192.0.2.44"), t, &l), "a third address");
        assert!(
            limits.sign_in(user, t, &l).is_err(),
            "the account's count is the same from every address"
        );
    }

    #[test]
    fn two_accounts_from_one_address_have_their_own_counts_and_share_its_count() {
        let limits = Limits::default();
        let l = Lockout {
            address_attempts: 10,
            account_sign_ins: 5,
            ..Lockout::default()
        };
        let (ann, bob) = (UserId(1), UserId(2));
        let from = ip("198.51.100.7");
        let t = Instant::now();
        for user in [ann, bob] {
            for _ in 0..5 {
                assert!(limits.address(from, t, &l));
                assert!(limits.sign_in(user, t, &l).is_ok());
            }
        }
        assert!(
            limits.sign_in(ann, t, &l).is_err(),
            "ann's own five are used"
        );
        assert!(limits.sign_in(bob, t, &l).is_err(), "and bob's");
        assert!(
            !limits.address(from, t, &l),
            "the ten from the address count for both accounts"
        );
        assert!(limits.address(ip("198.51.100.8"), t, &l));
    }

    #[test]
    fn ipv6_addresses_count_by_their_64() {
        let limits = Limits::default();
        let l = Lockout {
            address_attempts: 2,
            ..Lockout::default()
        };
        let t = Instant::now();
        assert!(limits.address(ip("2001:db8:1:2::1"), t, &l));
        assert!(limits.address(ip("2001:db8:1:2:ffff:ffff:ffff:9"), t, &l));
        assert!(
            !limits.address(ip("2001:db8:1:2::77"), t, &l),
            "the same /64"
        );
        assert!(
            limits.address(ip("2001:db8:1:3::1"), t, &l),
            "another /64 has its own"
        );
        // IPv4 by the whole address.
        assert!(limits.address(ip("198.51.100.7"), t, &l));
        assert!(limits.address(ip("198.51.100.7"), t, &l));
        assert!(!limits.address(ip("198.51.100.7"), t, &l));
        assert!(limits.address(ip("198.51.100.8"), t, &l));
        // A password change keys the address the same way.
        assert_eq!(
            limits.password_change(ip("2001:db8:1:2::99"), UserId(3), t, &l),
            Err(Over::Address(l.address_window))
        );
    }

    #[test]
    fn an_account_tries_five_password_changes_an_hour_each_counted_for_its_address() {
        let limits = Limits::default();
        let l = Lockout::default();
        assert_eq!(l.password_changes, 5);
        assert_eq!(l.password_window, Duration::from_secs(3600));
        let user = UserId(7);
        let from = ip("198.51.100.7");
        let t = Instant::now();
        for n in 0..5 {
            assert!(
                limits.password_change(from, user, t, &l).is_ok(),
                "change {}",
                n + 1
            );
        }
        assert_eq!(
            limits.password_change(from, user, t, &l),
            Err(Over::Account(l.password_window)),
            "the 6th"
        );
        // Five of the address's ten went to the changes (the refused one
        // hashed nothing and is given back).
        for _ in 0..5 {
            assert!(limits.address(from, t, &l));
        }
        assert!(!limits.address(from, t, &l));
        let later = t + l.password_window;
        assert!(
            limits.password_change(from, user, later, &l).is_ok(),
            "a new window"
        );
    }

    #[test]
    fn a_password_change_that_checked_nothing_is_given_back() {
        let limits = Limits::default();
        let l = Lockout::default();
        let user = UserId(7);
        let t = Instant::now();
        for _ in 0..4 {
            limits.password_change(None, user, t, &l).expect("counted");
        }
        let fifth = limits.password_change(None, user, t, &l).expect("5th");
        limits.not_changed(user, fifth);
        assert!(
            limits.password_change(None, user, t, &l).is_ok(),
            "the 5th again"
        );
        assert!(
            limits.password_change(None, user, t, &l).is_err(),
            "the 6th"
        );
    }

    #[test]
    fn a_password_change_past_the_address_count_leaves_the_account_count() {
        let limits = Limits::default();
        let l = Lockout::default();
        let user = UserId(7);
        let from = ip("198.51.100.7");
        let t = Instant::now();
        for _ in 0..l.address_attempts {
            assert!(limits.address(from, t, &l));
        }
        assert_eq!(
            limits.password_change(from, user, t, &l),
            Err(Over::Address(l.address_window))
        );
        let later = t + l.address_window;
        for _ in 0..5 {
            assert!(limits.password_change(from, user, later, &l).is_ok());
        }
    }

    #[test]
    fn the_security_page_loads_twenty_times_a_minute_per_account() {
        let limits = Limits::default();
        let l = Lockout::default();
        assert_eq!(l.security_loads, 20);
        let t = Instant::now();
        for _ in 0..20 {
            assert_eq!(limits.page_load(UserId(1), t, &l), Ok(()));
        }
        assert_eq!(
            limits.page_load(UserId(1), t + Duration::from_secs(15), &l),
            Err(Duration::from_secs(45))
        );
        assert_eq!(
            limits.page_load(UserId(2), t, &l),
            Ok(()),
            "another account has its own"
        );
        assert_eq!(
            limits.page_load(UserId(1), t + Duration::from_secs(60), &l),
            Ok(())
        );
    }
}
