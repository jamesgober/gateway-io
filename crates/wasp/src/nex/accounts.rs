//! What an account does to itself, and what an administrator does to
//! accounts: change a password, sign out everywhere, two-step sign-in (TOTP
//! and recovery codes, through nex-db), remembered devices, and disable,
//! enable, remove.
//!
//! The account directory (`wasp-accounts`) holds, beside each account's
//! identifier, two fields wasp keeps itself: `totp` (`on` while two-step
//! sign-in is on) and `devices_after` (Unix milliseconds: a device
//! remembered at or before it no longer skips the code).
//!
//! Beside them it keeps a record of each session, at
//! `/<account>/s/<session>`: where and when it signed in. A sign-out, a
//! session signed out from the account page, and the end of every session
//! (a password change, a reset, signing out everywhere, a disable) delete the
//! records with the sessions. Records of sessions nex-db ended itself (one
//! that expired, or the oldest past the session cap) go in a sweep that
//! the sessions page moves on by a small step at a time.

use std::time::{Duration, SystemTime};

use nex_db::Patch;
use wasp_core::UserId;

use super::{
    ADMIN_ROLE, DEFAULT_REALM, EDITOR_ROLE, MAX_ENTRIES, MEMBER_ROLE, NexAuth, StoreError,
    StoreErrorKind, account_of, account_of_hex, hex_of, nex, user_of,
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
    /// The administrator asking may no longer make accounts: nothing made.
    Refused,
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

/// An account's secrets mark ([`NexAuth::secrets_changed_ms`]) as a
/// request saw it with its password checked, for
/// [`NexAuth::secrets_moved`]: any other value later means a password
/// change, a reset or forgotten devices landed after the check.
///
/// Within the request that checked the password it also holds nex-db's
/// mark of the check, so the session is issued only while the password
/// and the account's sign-out epoch it read still stand. A half-done
/// sign-in carried to a later request (the code step) keeps only the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordChecked(pub u64, pub(crate) Option<nex_db::PasswordMark>);

impl PasswordChecked {
    /// The secrets mark `at`, without nex-db's mark of a check.
    #[must_use]
    pub const fn at(at: u64) -> PasswordChecked {
        PasswordChecked(at, None)
    }
}

/// How close to the start of a password check a change's time may be and
/// still count as overlapping it. The change's time is read inside its
/// commit, and the commit lands after its sync, which a slow disk or a held
/// backup can delay well past a second.
pub(super) const SECRETS_SLACK_MS: u64 = 60_000;

/// Whether two-step sign-in was turned on, by
/// [`NexAuth::confirm_totp_at`].
#[cfg(feature = "mfa")]
#[derive(Debug)]
pub enum TotpOn {
    /// It is on: the recovery codes to show once, and the secrets mark it
    /// wrote.
    On(Vec<String>, u64),
    /// The code was wrong; nothing changed.
    WrongCode,
    /// The password changed, or the devices were forgotten, since the
    /// password was checked; nothing changed.
    Moved,
}

#[cfg(test)]
thread_local! {
    /// Run by a password change once it has listed the keys, before its
    /// commit (tests).
    static LISTED: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
    /// Run once by a password change right after its commit landed
    /// (tests).
    static SECRETS_RETIRED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// Run once by two-step set-up inside its commit, after it read the
    /// secrets mark (tests).
    static MARK_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// Set, keeping where a session signed in from fails (tests).
    static RECORD_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod stop_tests {
    use super::super::{NexAuth, NexDb, stop_at};
    use super::Added;

    fn auth_with(email: &str, password: &str) -> (NexAuth, wasp_core::UserId) {
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        let Added::Made(user) = auth
            .add_account(email, "One", "member", Some(password))
            .expect("add")
        else {
            panic!("not made");
        };
        (auth, user)
    }

    fn refused(auth: &NexAuth, email: &str, password: &str) -> bool {
        auth.check_password(email, password).expect("check") == super::super::PasswordStep::Refused
    }

    #[test]
    fn a_password_reset_clears_the_counts_of_wrong_passwords() {
        let (auth, _) = auth_with("nine@example.com", "the first long password");
        // The default lockout: 10 attempts, 5 of them for other browsers.
        for n in 0..5 {
            assert!(refused(&auth, "nine@example.com", &format!("not it {n}")));
        }
        assert!(refused(
            &auth,
            "nine@example.com",
            "the first long password"
        ));
        auth.reset_password("nine@example.com", "the second long password")
            .expect("no error")
            .expect("reset");
        assert!(!refused(
            &auth,
            "nine@example.com",
            "the second long password"
        ));
    }

    #[test]
    fn enabling_a_disabled_account_makes_its_devices_ask_for_a_code() {
        let (auth, user) = auth_with("eleven@example.com", "the first long password");
        let before = auth.secrets_changed_ms(user).expect("mark");
        // Disabled by its standing alone.
        auth.auth()
            .expect("auth")
            .set_standing(
                super::super::account_of(user),
                nex_db::Standing::Suspended {
                    until: None,
                    reason: super::DISABLED,
                },
                None,
            )
            .expect("suspended");
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(auth.enable(user, user).expect("enable"));
        assert!(
            auth.secrets_changed_ms(user).expect("mark") > before,
            "every remembered device asks for a code again"
        );
        assert!(auth.may_sign_in(user).expect("standing"));
    }

    #[test]
    fn fifty_checks_at_once_from_both_classes_stay_under_the_lockout() {
        use super::super::Class;
        let (auth, _) = auth_with("race@example.com", "the first long password");
        std::thread::scope(|s| {
            for n in 0..50 {
                let auth = auth.clone();
                s.spawn(move || {
                    let class = if n % 2 == 0 {
                        Class::Known
                    } else {
                        Class::Unknown
                    };
                    // A small machine has fewer hashing places than fifty:
                    // a busy answer gives its place back, and is asked again.
                    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
                    let step = loop {
                        match auth.check_password_seen_as(
                            "race@example.com",
                            &format!("not it {n}"),
                            class,
                        ) {
                            Ok((step, _)) => break step,
                            Err(e) if e.kind() == crate::content::StoreErrorKind::Unavailable => {
                                assert!(
                                    std::time::Instant::now() < until,
                                    "busy for a minute: {e}"
                                );
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                            Err(e) => panic!("check: {e}"),
                        }
                    };
                    assert_eq!(step, super::super::PasswordStep::Refused);
                });
            }
        });
        // nex-db itself, asked past the counts: not locked.
        let checked = auth
            .auth()
            .expect("auth")
            .verify_password("race@example.com", "the first long password")
            .expect("verify");
        assert!(
            matches!(checked, nex_db::PasswordCheck::Verified(_)),
            "{checked:?}"
        );
        assert_eq!(auth.gate.held("race@example.com", Class::Unknown), 5);
        assert_eq!(auth.gate.held("race@example.com", Class::Known), 4);
    }

    #[cfg(feature = "mfa")]
    #[test]
    fn wrong_app_codes_count_with_known_browsers() {
        use super::super::Class;
        let pw = "the first long password";
        let (auth, user) = auth_with("codes@example.com", pw);
        let (secret, _) = auth.start_totp(user, "test").expect("start");
        assert!(
            auth.confirm_totp(user, &code_now(&secret))
                .expect("confirm")
                .is_some()
        );
        // Five wrong passwords from other browsers.
        for n in 0..5 {
            assert!(refused(&auth, "codes@example.com", &format!("not it {n}")));
        }
        let wrong = if code_now(&secret) == "000000" {
            "111111"
        } else {
            "000000"
        };
        for _ in 0..6 {
            assert_eq!(
                auth.check_code(user, wrong).expect("code"),
                super::CodeCheck::Wrong
            );
        }
        assert_eq!(auth.gate.held("codes@example.com", Class::Known), 4);
        // Nine in all reached nex-db: the right password still opens.
        let checked = auth
            .auth()
            .expect("auth")
            .verify_password("codes@example.com", pw)
            .expect("verify");
        assert!(
            matches!(checked, nex_db::PasswordCheck::NeedsSecondFactor { .. }),
            "{checked:?}"
        );
    }

    #[cfg(feature = "mfa")]
    #[test]
    fn a_code_check_first_after_a_start_counts_with_the_account() {
        use super::super::Class;
        let pw = "the first long password";
        let (mut auth, user) = auth_with("first@example.com", pw);
        let (secret, _) = auth.start_totp(user, "test").expect("start");
        assert!(
            auth.confirm_totp(user, &code_now(&secret))
                .expect("confirm")
                .is_some()
        );
        // As after a start: counts empty, the account emails not read yet.
        auth.gate = std::sync::Arc::default();
        assert!(auth.gate.wants_real());
        let wrong = if code_now(&secret) == "000000" {
            "111111"
        } else {
            "000000"
        };
        assert_eq!(
            auth.check_code(user, wrong).expect("code"),
            super::CodeCheck::Wrong
        );
        assert!(!auth.gate.wants_real(), "the emails were read first");
        assert_eq!(auth.gate.held("first@example.com", Class::Known), 1);
        assert_eq!(auth.gate.held("first@example.com", Class::Unknown), 0);
    }

    #[test]
    fn every_authenticator_for_a_realm_shares_its_counts() {
        let (auth, _) = auth_with("ten@example.com", "the first long password");
        let again = auth
            .clone()
            .in_realm(super::super::DEFAULT_REALM)
            .expect("realm");
        let other = auth.clone().in_realm("elsewhere").expect("realm");
        for n in 0..3 {
            assert!(refused(&auth, "ten@example.com", &format!("not it {n}")));
            assert!(refused(&again, "ten@example.com", &format!("not it {n}")));
        }
        assert!(
            refused(&auth, "ten@example.com", "the first long password"),
            "six wrong passwords across the two, past the five"
        );
        assert_eq!(
            other
                .gate
                .held("ten@example.com", super::super::Class::Unknown),
            0
        );
    }

    #[test]
    fn a_key_asked_for_with_the_old_password_before_a_change_is_refused() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        let scopes = crate::nex::Scopes::parse(["account:read"]).expect("scopes");
        // The request that makes a key: the mark, then the password...
        let checked = auth.secrets_changed_ms(user).expect("mark");
        assert!(
            auth.password_is(user, "the first long password")
                .expect("is")
        );
        // ...the whole change, from another request...
        auth.reset_password("one@example.com", "the second long password")
            .expect("reset")
            .expect("done");
        // ...and the key: refused, and nothing left that works.
        let made = auth
            .create_api_key_after(user, "late", scopes, 30, Some(checked))
            .expect("key");
        assert!(made.is_err(), "refused");
        assert!(auth.api_keys(user).expect("keys").is_empty());
    }

    #[test]
    fn a_sign_in_that_checked_the_old_password_before_a_change_opens_no_session() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        let checked = super::PasswordChecked::at(auth.secrets_changed_ms(user).expect("mark"));
        assert!(matches!(
            auth.check_password("one@example.com", "the first long password")
                .expect("check"),
            super::super::PasswordStep::Done(u) if u == user
        ));
        auth.reset_password("one@example.com", "the second long password")
            .expect("reset")
            .expect("done");
        let opened = auth
            .open_session_since(user, &super::super::SignInFrom::default(), None, checked)
            .expect("open");
        assert!(opened.is_none());
        let sessions = auth
            .auth()
            .expect("auth")
            .sessions(super::super::account_of(user))
            .expect("sessions")
            .len();
        assert_eq!(sessions, 0, "the session it opened was ended again");
    }

    #[test]
    fn a_sign_in_right_after_a_change_with_the_new_password_opens_its_session() {
        let (auth, _) = auth_with("one@example.com", "the first long password");
        auth.reset_password("one@example.com", "the second long password")
            .expect("reset")
            .expect("done");
        assert!(
            auth.sign_in("one@example.com", "the second long password")
                .expect("sign in")
                .is_some()
        );
        assert!(
            auth.sign_in("one@example.com", "the first long password")
                .expect("sign in")
                .is_none()
        );
    }

    #[test]
    fn a_change_whose_time_was_read_seconds_before_a_check_still_ends_its_session() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        // The change read its time 5 s before the sign-in's check started,
        // then sat behind a slow sync and landed during the check.
        let other = auth.clone();
        super::super::PASSWORD_CHECKED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                other
                    .reset_password("one@example.com", "the second long password")
                    .expect("reset")
                    .expect("done");
                let early = crate::nex::now_ms() - 5_000;
                other
                    .set_field(user, "devices_after", &early.to_string())
                    .expect("set");
            }));
        });
        let opened = auth
            .sign_in("one@example.com", "the first long password")
            .expect("sign in");
        super::super::PASSWORD_CHECKED.with(|h| *h.borrow_mut() = None);
        assert!(opened.is_none());
        let sessions = auth
            .auth()
            .expect("auth")
            .sessions(super::super::account_of(user))
            .expect("sessions")
            .len();
        assert_eq!(sessions, 0);
    }

    /// A password set, or every session ended, straight in nex-db while a
    /// sign-in checks the password: wasp's own mark doesn't move, so only
    /// nex-db's mark of the check stands between the old password and a
    /// session.
    fn sign_in_while(during: impl FnOnce(&NexAuth, nex_db::AccountId) + 'static) {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        let other = auth.clone();
        let account = super::super::account_of(user);
        super::super::PASSWORD_CHECKED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || during(&other, account)));
        });
        let opened = auth
            .sign_in("one@example.com", "the first long password")
            .expect("sign in");
        super::super::PASSWORD_CHECKED.with(|h| *h.borrow_mut() = None);
        assert!(opened.is_none(), "no session for the checked password");
        let sessions = auth
            .auth()
            .expect("auth")
            .sessions(account)
            .expect("sessions")
            .len();
        assert_eq!(sessions, 0, "none was issued");
        assert_eq!(
            auth.secrets_changed_ms(user).expect("mark"),
            0,
            "wasp's mark never moved"
        );
    }

    #[test]
    fn a_password_set_in_nex_db_during_a_sign_in_issues_no_session() {
        sign_in_while(|auth, account| {
            let a = auth.auth().expect("auth");
            let hashed = a.hash_password("the second long password").expect("hash");
            a.set_password(account, &hashed).expect("set");
        });
    }

    #[test]
    fn signing_out_everywhere_in_nex_db_during_a_sign_in_issues_no_session() {
        sign_in_while(|auth, account| {
            let _ = auth
                .auth()
                .expect("auth")
                .revoke_all(account)
                .expect("revoke all");
        });
    }

    #[test]
    fn a_second_password_change_right_after_the_first_ends_the_first_ones_session() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        let from = super::super::SignInFrom::default();
        // The second change lands right after the first one's commit, before
        // the first one answers.
        let other = auth.clone();
        let second = std::rc::Rc::new(std::cell::RefCell::new(None));
        let theirs = second.clone();
        super::SECRETS_RETIRED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let from = super::super::SignInFrom::default();
                let cookie = other
                    .change_password(
                        user,
                        "the second long password",
                        "the third long password",
                        &from,
                        None,
                    )
                    .expect("change")
                    .expect("changed");
                *theirs.borrow_mut() = Some(cookie);
            }));
        });
        let first = auth
            .change_password(
                user,
                "the first long password",
                "the second long password",
                &from,
                None,
            )
            .expect("change")
            .expect("changed");
        super::SECRETS_RETIRED.with(|h| *h.borrow_mut() = None);
        let second = second.borrow_mut().take().expect("the second change ran");
        let token = |cookie: &str| {
            cookie
                .split_once('=')
                .and_then(|(_, rest)| rest.split(';').next())
                .unwrap_or_default()
                .to_owned()
        };
        let a = auth.auth().expect("auth");
        assert!(
            !matches!(
                a.validate(token(&first)).expect("validate"),
                nex_db::Validation::Valid(_)
            ),
            "the first change's session ended with the second change"
        );
        assert!(matches!(
            a.validate(token(&second)).expect("validate"),
            nex_db::Validation::Valid(_)
        ));
        assert_eq!(
            a.sessions(super::super::account_of(user))
                .expect("sessions")
                .len(),
            1
        );
        assert!(
            auth.password_is(user, "the third long password")
                .expect("is")
        );
    }

    #[test]
    fn a_password_change_whose_session_is_not_recorded_still_answers_as_done() {
        let (auth, user) = auth_with("rec@example.com", "the first long password");
        let from = super::super::SignInFrom::default();
        let before = auth.open_session_on(user, &from, None).expect("signed in");
        super::RECORD_FAILS.with(|f| f.set(true));
        let answer = auth.change_password(
            user,
            "the first long password",
            "the second long password",
            &from,
            None,
        );
        super::RECORD_FAILS.with(|f| f.set(false));
        let cookie = answer.expect("no error").expect("changed");
        let token = |cookie: &str| {
            cookie
                .split_once('=')
                .and_then(|(_, rest)| rest.split(';').next())
                .unwrap_or_default()
                .to_owned()
        };
        let a = auth.auth().expect("auth");
        assert!(matches!(
            a.validate(token(&cookie)).expect("validate"),
            nex_db::Validation::Valid(_)
        ));
        assert!(!matches!(
            a.validate(token(&before)).expect("validate"),
            nex_db::Validation::Valid(_)
        ));
        assert!(
            auth.password_is(user, "the second long password")
                .expect("is")
        );
        // The account's session list still shows it, without where from,
        // and marks it as this one: known from its token, not its record.
        let this = auth.session_of(&token(&cookie)).expect("read");
        assert!(this.is_some());
        let rows = auth.sessions_of(user, this).expect("sessions");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].device.is_empty() && rows[0].address.is_empty());
        assert!(rows[0].current);
        // Ending the others leaves it.
        assert_eq!(
            auth.revoke_others(user, this.expect("id")).expect("others"),
            0
        );
        assert!(matches!(
            a.validate(token(&cookie)).expect("validate"),
            nex_db::Validation::Valid(_)
        ));
    }

    #[test]
    fn a_password_change_that_landed_is_never_answered_as_failed() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        let during = auth.clone();
        super::LISTED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                // Others' listings use up the realm's minute.
                let a = during.auth().expect("auth");
                while a.api_keys(super::super::account_of(user)).is_ok() {}
            }));
        });
        let said = auth.reset_password("one@example.com", "the second long password");
        super::LISTED.with(|hook| *hook.borrow_mut() = None);
        assert!(matches!(said, Ok(Ok(()))), "{said:?}");
        assert!(
            auth.password_is(user, "the second long password")
                .expect("is")
        );
    }

    #[test]
    fn a_key_made_while_a_password_reset_runs_is_revoked_with_the_rest() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        let scopes = crate::nex::Scopes::parse(["account:read"]).expect("scopes");
        auth.create_api_key(user, "before", scopes, 30)
            .expect("key")
            .expect("made");
        let during = auth.clone();
        super::LISTED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                during
                    .create_api_key(user, "during", scopes, 30)
                    .expect("key")
                    .expect("made");
            }));
        });
        let reset = auth.reset_password("one@example.com", "the second long password");
        super::LISTED.with(|hook| *hook.borrow_mut() = None);
        reset.expect("reset").expect("done");
        assert!(auth.api_keys(user).expect("keys").is_empty(), "none left");
        // One made after the change is the account's new key.
        auth.create_api_key(user, "after", scopes, 30)
            .expect("key")
            .expect("made");
        assert_eq!(auth.api_keys(user).expect("keys").len(), 1);
    }

    #[test]
    fn a_password_reset_stopped_partway_changes_nothing_and_a_whole_one_everything() {
        let (auth, user) = auth_with("one@example.com", "the first long password");
        auth.sign_in("one@example.com", "the first long password")
            .expect("sign in")
            .expect("signed in");
        let sessions = || {
            auth.auth()
                .expect("auth")
                .sessions(super::super::account_of(user))
                .expect("sessions")
                .len()
        };
        assert_eq!(sessions(), 1);
        let before = auth.secrets_changed_ms(user).expect("before");
        std::thread::sleep(std::time::Duration::from_millis(5));
        stop_at(Some("secrets: password set, devices not yet"));
        let stopped = auth.reset_password("one@example.com", "the second long password");
        stop_at(None);
        assert!(stopped.is_err(), "the commit stopped");
        // Nothing landed: the old password, the session, the devices and
        // the reset links all as they were.
        assert!(
            auth.password_is(user, "the first long password")
                .expect("old")
        );
        assert_eq!(auth.secrets_changed_ms(user).expect("same"), before);
        assert_eq!(sessions(), 1, "the session holds");
        // Whole: every part at once.
        auth.reset_password("one@example.com", "the second long password")
            .expect("reset")
            .expect("allowed");
        assert!(
            auth.password_is(user, "the second long password")
                .expect("new")
        );
        assert!(
            !auth
                .password_is(user, "the first long password")
                .expect("old")
        );
        assert!(auth.secrets_changed_ms(user).expect("after") > before);
        assert_eq!(sessions(), 0, "the session ended");
    }

    /// The code an authenticator app shows now for the base32 `secret`.
    #[cfg(feature = "mfa")]
    fn code_now(secret: &str) -> String {
        let mut bits = 0u64;
        let mut n = 0;
        let mut key = Vec::new();
        for c in secret.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => continue,
            };
            bits = (bits << 5) | u64::from(v);
            n += 5;
            if n >= 8 {
                n -= 8;
                key.push((bits >> n) as u8);
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        format!("{:06}", crypt_io::otp::totp(&key, now, 6).expect("totp"))
    }

    #[cfg(feature = "mfa")]
    fn step(auth: &NexAuth, email: &str, password: &str) -> &'static str {
        match auth.check_password(email, password).expect("check") {
            super::super::PasswordStep::Done(_) => "done",
            super::super::PasswordStep::Code(_) => "code",
            super::super::PasswordStep::Setup(_) => "setup",
            _ => "refused",
        }
    }

    #[cfg(feature = "mfa")]
    #[test]
    fn turning_two_step_on_at_sign_in_keeps_its_session_and_a_change_after_ends_it() {
        let pw = "the first long password";
        let (auth, user) = auth_with("seven@example.com", pw);
        let seen = super::PasswordChecked::at(auth.secrets_changed_ms(user).expect("mark"));
        let (secret, _) = auth.start_totp(user, "test").expect("start");
        let super::TotpOn::On(_, wrote) = auth
            .confirm_totp_at(user, &code_now(&secret), Some(seen))
            .expect("confirm")
        else {
            panic!("not on");
        };
        // Its own write moved the mark the password step saw...
        assert!(auth.secrets_moved(user, seen).expect("moved"));
        // ...so the setup step goes on from the mark it wrote itself.
        let from = super::super::SignInFrom::default();
        let ok = super::PasswordChecked::at(wrote);
        assert!(
            auth.open_session_since(user, &from, None, ok)
                .expect("open")
                .is_some()
        );
        std::thread::sleep(std::time::Duration::from_millis(3));
        auth.forget_devices(user).expect("forget");
        assert!(
            auth.open_session_since(user, &from, None, ok)
                .expect("open")
                .is_none()
        );
    }

    #[cfg(feature = "mfa")]
    #[test]
    fn a_reset_landing_while_two_step_is_turned_on_at_sign_in_keeps_it_off() {
        let pw = "the first long password";
        let (auth, user) = auth_with("eight@example.com", pw);
        let seen = super::PasswordChecked::at(auth.secrets_changed_ms(user).expect("mark"));
        let (secret, _) = auth.start_totp(user, "test").expect("start");
        // The reset lands after the set-up read the mark, before its commit.
        let other = auth.clone();
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&ran);
        super::MARK_READ.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                std::thread::spawn(move || {
                    other
                        .reset_password("eight@example.com", "the second long password")
                        .expect("reset")
                        .expect("done");
                })
                .join()
                .expect("join");
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
        });
        let got = auth
            .confirm_totp_at(user, &code_now(&secret), Some(seen))
            .expect("confirm");
        super::MARK_READ.with(|h| *h.borrow_mut() = None);
        assert!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            "the reset ran"
        );
        assert!(matches!(got, super::TotpOn::Moved), "{got:?}");
        assert!(!auth.totp_on(user).expect("on"), "two-step still off");
        let sessions = auth
            .auth()
            .expect("auth")
            .sessions(super::super::account_of(user))
            .expect("sessions")
            .len();
        assert_eq!(sessions, 0);
        assert!(
            auth.sign_in("eight@example.com", "the second long password")
                .expect("sign in")
                .is_some(),
            "the new password works"
        );
    }

    #[cfg(feature = "mfa")]
    #[test]
    fn two_step_stopped_while_turning_on_or_off_stays_as_it_was() {
        let pw = "the first long password";
        let (auth, user) = auth_with("six@example.com", pw);
        let (secret, _) = auth.start_totp(user, "test").expect("start");
        // Stopped while turning on: still off on both sides, nothing asked.
        stop_at(Some("two-step: confirmed, not yet marked on"));
        assert!(auth.confirm_totp(user, &code_now(&secret)).is_err());
        stop_at(None);
        assert!(!auth.totp_on(user).expect("field"));
        assert_eq!(step(&auth, "six@example.com", pw), "done");
        // Whole: on on both sides, with recovery codes.
        std::thread::sleep(std::time::Duration::from_secs(1));
        let codes = auth
            .confirm_totp(user, &code_now(&secret))
            .expect("confirm")
            .expect("right code");
        assert!(!codes.is_empty());
        assert!(auth.totp_on(user).expect("field"));
        assert_eq!(step(&auth, "six@example.com", pw), "code");
        // Stopped while turning off: still on on both sides.
        stop_at(Some("two-step off: marked off, not yet removed"));
        assert!(auth.remove_totp(user).is_err());
        stop_at(None);
        assert!(auth.totp_on(user).expect("field"));
        assert_eq!(step(&auth, "six@example.com", pw), "code");
        // Whole: off on both sides.
        auth.remove_totp(user).expect("off");
        assert!(!auth.totp_on(user).expect("field"));
        assert_eq!(step(&auth, "six@example.com", pw), "done");
    }

    #[cfg(feature = "mfa")]
    #[test]
    fn when_nex_db_and_the_directory_disagree_on_two_step_the_stricter_side_wins() {
        let pw = "the first long password";
        // The directory says on, nex-db says off: a code is asked for.
        let (auth, user) = auth_with("seven@example.com", pw);
        auth.set_field(user, "totp", "on").expect("field");
        assert_eq!(step(&auth, "seven@example.com", pw), "code");
        // nex-db says on, the directory off: a code is asked for, and the
        // directory comes to say on.
        let (secret, _) = auth.start_totp(user, "test").expect("start");
        auth.set_field(user, "totp", "").expect("field");
        assert!(
            auth.auth()
                .expect("auth")
                .confirm_totp(super::super::account_of(user), &code_now(&secret))
                .expect("confirm")
        );
        assert!(!auth.totp_on(user).expect("field"));
        assert_eq!(step(&auth, "seven@example.com", pw), "code");
        assert!(auth.totp_on(user).expect("now on"));
    }

    fn roles(auth: &NexAuth, user: wasp_core::UserId) -> usize {
        auth.auth()
            .expect("auth")
            .roles(super::super::account_of(user))
            .expect("roles")
            .len()
    }

    #[test]
    fn an_account_stopped_while_being_made_is_listed_and_may_not_post() {
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        // Stopped inside the commit: no account, no entry, the email free.
        stop_at(Some("account: made, not yet listed"));
        assert!(
            auth.add_account(
                "two@example.com",
                "Two",
                "member",
                Some("a long enough password")
            )
            .is_err()
        );
        stop_at(None);
        assert_eq!(auth.known("two@example.com").expect("known"), None);
        // Stopped after it, before the roles: listed, holding none.
        stop_at(Some("account: listed, no roles yet"));
        assert!(
            auth.add_account(
                "two@example.com",
                "Two",
                "member",
                Some("a long enough password")
            )
            .is_err()
        );
        stop_at(None);
        let user = auth
            .known("two@example.com")
            .expect("known")
            .expect("listed");
        assert_eq!(roles(&auth, user), 0, "no role, so it may not post");
        // The admin page can remove it, and the email can be used again.
        auth.remove(user).expect("remove");
        assert!(matches!(
            auth.add_account(
                "two@example.com",
                "Two",
                "member",
                Some("a long enough password")
            ),
            Ok(Added::Made(_))
        ));
    }

    #[test]
    fn a_held_sign_up_stopped_before_its_role_is_held_with_none() {
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        stop_at(Some("account: listed, no roles yet"));
        assert!(
            auth.register_held("three@example.com", "Three", "a long enough password")
                .is_err()
        );
        stop_at(None);
        let user = auth
            .known("three@example.com")
            .expect("known")
            .expect("listed");
        assert!(auth.is_held(user).expect("held"), "held before any role");
        assert_eq!(roles(&auth, user), 0);
        // Someone else trying that email is told it is taken; the same
        // person trying again finishes it.
        assert!(matches!(
            auth.register_held("three@example.com", "Three", "a different long password"),
            Ok(super::super::Registered::Taken)
        ));
        assert_eq!(roles(&auth, user), 0);
        assert!(matches!(
            auth.register_held("three@example.com", "Three", "a long enough password"),
            Ok(super::super::Registered::Made(u)) if u == user
        ));
        assert!(auth.is_held(user).expect("held"));
        assert_eq!(roles(&auth, user), 1);
        // Whole: held, with the member role.
        let made = auth
            .register_held("four@example.com", "Four", "a long enough password")
            .expect("register");
        let super::super::Registered::Made(four) = made else {
            panic!("not made");
        };
        assert!(auth.is_held(four).expect("held"));
        assert_eq!(roles(&auth, four), 1);
    }

    #[test]
    fn an_account_missing_from_the_directory_is_listed_again_by_repair() {
        let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
        // As an older version left one: in nex-db, not in the directory.
        let hashed = auth
            .auth()
            .expect("auth")
            .hash_password("a long enough password")
            .expect("hash");
        auth.auth()
            .expect("auth")
            .create_account("five@example.com", &hashed)
            .expect("create");
        assert_eq!(auth.known("five@example.com").expect("known"), None);
        assert!(matches!(
            auth.add_account(
                "five@example.com",
                "Five",
                "member",
                Some("a long enough password")
            ),
            Ok(Added::Taken)
        ));
        assert_eq!(
            auth.list_unlisted("five@example.com").expect("repair"),
            Some(true)
        );
        let user = auth
            .known("five@example.com")
            .expect("known")
            .expect("listed");
        assert_eq!(
            auth.list_unlisted("five@example.com").expect("again"),
            Some(false)
        );
        assert_eq!(
            auth.list_unlisted("nobody@example.com").expect("none"),
            None
        );
        auth.remove(user).expect("remove");
        assert!(matches!(
            auth.add_account(
                "five@example.com",
                "Five",
                "member",
                Some("a long enough password")
            ),
            Ok(Added::Made(_))
        ));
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
    /// The session that asked (`this one`), known from its token, so it is
    /// marked even when its record is missing.
    pub current: bool,
}

/// The directory's session records: `/<account>/s/<session>`.
const SESSION_KIND: &str = "session";

/// Session records one step of the sweep reads at most. nex-db lists the
/// records of every account together, newest first, so a step reads this
/// many whoever's they are, and looks up the live sessions of at most this
/// many accounts.
pub(super) const SWEEP_RECORDS: usize = 20;

/// The least time between two steps of the sweep, for the whole realm.
pub(super) const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// The records one commit deletes with the sessions it ends, at most; the
/// sweep takes any past it.
const RECORDS_PER_COMMIT: usize = 1000;

/// Where the sweep of session records is: when its last step ran, and the
/// page it reads next (`None`: from the newest again).
#[derive(Debug, Default)]
pub(super) struct Sweep(std::sync::Mutex<(Option<std::time::Instant>, Option<nex_db::Cursor>)>);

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

/// The time now, in Unix milliseconds.
pub(super) fn now_ms() -> u64 {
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
    pub(super) fn entry(
        &self,
        user: UserId,
    ) -> Result<Option<(nex_db::EntityId, nex_db::Entry)>, StoreError> {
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
        super::update_now(self.db.db(), rid, &Patch::new().set(name, value)).map_err(nex)
    }

    /// In one commit: `user`'s API keys revoked, every session ended and its
    /// record deleted, the devices remembered and the reset links made
    /// before now retired, and,
    /// when given, the new password set and a lockout lifted. All of it
    /// lands or none does, so a stop never leaves a new password beside old
    /// keys, sessions or links. How many sessions ended.
    fn retire_secrets(
        &self,
        user: UserId,
        password: Option<&nex_db::HashedPassword>,
        unlock: bool,
    ) -> Result<u32, StoreError> {
        self.retire_secrets_then(user, password, unlock, None)
            .map(|(ended, _)| ended)
    }

    /// [`retire_secrets`](Self::retire_secrets), and with `session`, a new
    /// session issued in the same commit after every other one ended: the
    /// session of whoever made the change. A change that lands after this
    /// one ends it like any other; issued after the commit instead, it
    /// could outlive a second change that landed in between.
    fn retire_secrets_then(
        &self,
        user: UserId,
        password: Option<&nex_db::HashedPassword>,
        unlock: bool,
        session: Option<nex_db::SessionSpec>,
    ) -> Result<(u32, Option<nex_db::Token>), StoreError> {
        let Some((rid, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let account = account_of(user);
        // The records of the sessions that end go in the same commit; one
        // that can't be listed or read now is left for the sweep.
        let ids = self.live_ids(user)?;
        let records = self.records_at(
            ids.iter()
                .take(RECORDS_PER_COMMIT)
                .map(|id| format!("/{}/s/{id}", hex_of(account))),
        );
        let auth = self.auth()?;
        let keys: Vec<nex_db::ApiKeyId> = auth
            .api_keys(account)
            .map_err(nex)?
            .iter()
            .filter(|k| k.revoked_at().is_none())
            .map(nex_db::ApiKeyInfo::id)
            .collect();
        let locked = unlock
            && matches!(
                auth.standing(account).map_err(nex)?,
                Some(nex_db::Standing::LockedOut { .. })
            );
        #[cfg(test)]
        LISTED.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook();
            }
        });
        // The record deletes go with the first try only: a sign-out of one
        // of those sessions at the same moment conflicts with them, and the
        // sweep takes what a later try leaves.
        let first = std::cell::Cell::new(true);
        let retire = || {
            let records: &[nex_db::EntityId] = if first.replace(false) { &records } else { &[] };
            self.db.db().commit(|tx| {
                let (ended, token) = {
                    let mut auth = self.auth_in(tx)?;
                    for &kid in &keys {
                        auth.revoke_api_key(kid)?;
                    }
                    if let Some(hashed) = password {
                        auth.set_password(account, hashed)?;
                    }
                    let ended = auth.revoke_all(account)?;
                    if locked {
                        auth.set_standing(account, nex_db::Standing::Active, None)?;
                    }
                    let token = match session {
                        Some(spec) => Some(auth.issue_session(account, spec)?),
                        None => None,
                    };
                    (ended, token)
                };
                super::stop_point("secrets: password set, devices not yet")?;
                // Read here, in the commit: a device remembered while the
                // keys were listed is from before it too.
                let now = now_ms().to_string();
                let mut content = tx.content();
                content.save_draft(rid, Patch::new().set("devices_after", now.as_str()))?;
                content.publish(rid)?;
                for r in records {
                    // A delete refused (a record gone meanwhile) stages
                    // nothing: the sessions end all the same.
                    let _ = content.delete(*r);
                }
                Ok((ended, token))
            })
        };
        // A sign-in or a sign-out of the same account at the same moment
        // can conflict with this commit: tried again, as a sign-in is.
        let (ended, token) = super::issue_retrying(retire)?;
        #[cfg(test)]
        if let Some(hook) = SECRETS_RETIRED.with(|h| h.borrow_mut().take()) {
            hook();
        }
        // A password set clears nex-db's counts of wrong passwords for the
        // account: its counts here go with them.
        if password.is_some()
            && let Ok(Some(identifier)) = self.identifier_of(user)
        {
            self.gate.forget(&identifier);
        }
        // The change has landed: nothing after this turns it into a
        // failure. What the keys and the account's sockets had open ends
        // first, then the revoked keys leave the account's list (a row left
        // by a stop names a revoked key, and goes with the next revoke).
        self.revoker.account_sockets(user.0);
        for &kid in &keys {
            self.revoker.session(super::keys::key_session(kid).0);
            let path = format!("/{}/k/{kid}", hex_of(account));
            let content = self.db.db().content();
            if let Ok(Some(route)) = content.resolve(&self.directory, &path) {
                let _ = content.delete(route.entity());
            }
        }
        // A key saved after the listing above and before the commit, by a
        // request that checked the old password and read the time before
        // the commit, slipped past both: it goes too, at best effort. One
        // made after the commit is the new owner's.
        let cut = std::time::SystemTime::now();
        if let Ok(auth) = self.auth()
            && let Ok(all) = auth.api_keys(account)
        {
            for k in all.iter().filter(|k| {
                k.revoked_at().is_none() && k.created_at() <= cut && !keys.contains(&k.id())
            }) {
                let _ = self.drop_key(account, k.id());
            }
        }
        Ok((ended, token))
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

    /// Whether `user`'s password changed, or its devices were forgotten,
    /// since its password was `checked`: a session or key made on that
    /// check then belongs to the old password and must not outlive it.
    pub fn secrets_moved(
        &self,
        user: UserId,
        checked: PasswordChecked,
    ) -> Result<bool, StoreError> {
        Ok(self.secrets_changed_ms(user)? != checked.0)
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
            // nex-db counts a wrong app code with wrong passwords: it takes a
            // place in the count of browsers that have signed in before,
            // which the password just shown proves.
            let identifier = self.identifier_of(user)?;
            let place = match identifier.as_deref() {
                Some(id) => match self.code_place(id) {
                    Some(place) => place,
                    None => return Ok(CodeCheck::Wrong),
                },
                None => None,
            };
            let good = self.app_code_good(account, &code)?;
            if !good && let Some(place) = place {
                place.keep();
            }
            good.then_some(CodeCheck::Code)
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

    /// A place for an app code check in `identifier`'s count of browsers
    /// that have signed in before: `Some(None)` when there is no count to
    /// take one in, `None` when its places are taken.
    fn code_place(&self, identifier: &str) -> Option<Option<super::gate::Slot<'_>>> {
        let lockout = self.policy().lockout;
        let Some((_, known)) = super::gate::shares(lockout.attempts) else {
            return Some(None);
        };
        if let Some(_reading) = self.gate.start_real() {
            self.read_real();
        }
        self.gate
            .reserve(identifier, super::Class::Known, known, lockout.window)
            .map(Some)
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

    /// Whether `password` is `user`'s password now, asked by `user` from a
    /// signed-in page (counted as a browser that has signed in before).
    pub fn password_is(&self, user: UserId, password: &str) -> Result<bool, StoreError> {
        self.password_is_as(user, password, super::Class::Known)
    }

    /// As [`password_is`](Self::password_is), counted for `class`.
    pub fn password_is_as(
        &self,
        user: UserId,
        password: &str,
        class: super::Class,
    ) -> Result<bool, StoreError> {
        Ok(self.check_current(user, password, class)? == Current::Right)
    }

    /// Checks `password` against `user`'s password now, through its sign-in
    /// email, counted for `class`: [`Current::Locked`] while sign-in by that
    /// email is locked after wrong passwords, when nothing was checked.
    fn check_current(
        &self,
        user: UserId,
        password: &str,
        class: super::Class,
    ) -> Result<Current, StoreError> {
        let Some(identifier) = self.identifier_of(user)? else {
            return Ok(Current::Wrong);
        };
        self.gated(
            &identifier,
            password,
            class,
            || self.check_current_ungated(user, &identifier, password),
            |c| *c != Current::Right,
            || Current::Wrong,
        )
    }

    fn check_current_ungated(
        &self,
        user: UserId,
        identifier: &str,
        password: &str,
    ) -> Result<Current, StoreError> {
        Ok(
            match self
                .auth()?
                .verify_password(identifier, password)
                .map_err(nex)?
            {
                nex_db::PasswordCheck::Verified(a)
                | nex_db::PasswordCheck::NeedsSecondFactor { account: a }
                    if a == account_of(user) =>
                {
                    Current::Right
                }
                nex_db::PasswordCheck::LockedOut { until } => Current::Locked(until),
                _ => Current::Wrong,
            },
        )
    }

    /// Changes `user`'s password: `current` must be its password now and
    /// `new` must keep its rules. Every session of the account ends and the
    /// remembered devices are forgotten; the new session's cookie value comes
    /// back, bound to `device` when it names one. `Ok(Err(_))` when it is
    /// refused.
    pub fn change_password(
        &self,
        user: UserId,
        current: &str,
        new: &str,
        from: &SignInFrom,
        device: super::BoundTo,
    ) -> Result<Result<String, ChangeRefused>, StoreError> {
        match self.check_current(user, current, super::Class::Known)? {
            Current::Right => {}
            Current::Wrong => return Ok(Err(ChangeRefused::Wrong)),
            Current::Locked(until) => return Ok(Err(ChangeRefused::Locked(until))),
        }
        if let Some(why) = self.rules(user)?.refuse(new) {
            return Ok(Err(ChangeRefused::Why(why)));
        }
        let hashed = self.auth()?.hash_password(new).map_err(nex)?;
        // A key made by whoever had the old password goes with it, and so
        // does everything open with the old sessions, and this person's new
        // session is issued: one commit.
        let (spec, lasts) = self.session_spec(user, device)?;
        let (_, token) = self.retire_secrets_then(user, Some(&hashed), false, Some(spec))?;
        let token = token.ok_or_else(|| {
            StoreError::new(StoreErrorKind::Unavailable, "the session was not issued")
        })?;
        // The change has landed and the session is valid: what follows only
        // keeps where it signed in from. Failing, it is logged and the
        // change still answers as done. A session without its record is
        // what a stop between issuing and recording leaves on any sign-in:
        // it works, and the account's session list shows it without its
        // device and address.
        match self.issued(user, &token, from, device, lasts) {
            Ok(cookie) => Ok(Ok(cookie)),
            Err(e) => {
                crate::events::warn_always(format!(
                    "a password change landed, but its new session was not recorded: {e}"
                ));
                Ok(Ok(super::session_cookie(token.as_str(), lasts)))
            }
        }
    }

    /// The ids of `user`'s live sessions, which name their records: none
    /// when nex-db can't list them now (the sessions still end, and the
    /// sweep takes the records).
    fn live_ids(&self, user: UserId) -> Result<Vec<nex_db::SessionId>, StoreError> {
        Ok(self
            .auth()?
            .sessions(account_of(user))
            .map(|live| live.iter().map(nex_db::SessionInfo::id).collect())
            .unwrap_or_default())
    }

    /// Ends every session of `user` and deletes the records of `ids`, in
    /// one commit: how many sessions ended.
    fn end_sessions(&self, user: UserId, ids: &[nex_db::SessionId]) -> Result<u32, StoreError> {
        let account = account_of(user);
        let records = self.session_records(user, ids);
        self.with_records(&records, |auth| auth.revoke_all(account))
    }

    /// The records of `user`'s sessions `ids`, as many as one commit takes.
    fn session_records(&self, user: UserId, ids: &[nex_db::SessionId]) -> Vec<nex_db::EntityId> {
        let account = account_of(user);
        self.records_at(
            ids.iter()
                .take(RECORDS_PER_COMMIT)
                .map(|id| format!("/{}/s/{id}", hex_of(account))),
        )
    }

    /// Commits what `change` does to the realm's sessions, with the session
    /// records `records` deleted in the same commit on the first try. A
    /// sign-out or a revoke of one of those sessions at the same moment
    /// conflicts with the deletes: tried again without them, as a sign-in
    /// is, and the sweep takes the records.
    fn with_records<T>(
        &self,
        records: &[nex_db::EntityId],
        change: impl Fn(&mut nex_db::AuthTx<'_, '_>) -> nex_db::Result<T>,
    ) -> Result<T, StoreError> {
        let first = std::cell::Cell::new(true);
        super::issue_retrying(|| {
            let records: &[nex_db::EntityId] = if first.replace(false) { records } else { &[] };
            self.db.db().commit(|tx| {
                let done = change(&mut self.auth_in(tx)?)?;
                let mut content = tx.content();
                for r in records {
                    // A delete refused (a record gone meanwhile) stages
                    // nothing: the sessions end all the same.
                    let _ = content.delete(*r);
                }
                Ok(done)
            })
        })
    }

    /// The entities of the session records at `paths` that are there (a
    /// path that can't be read now is left for the sweep).
    fn records_at(&self, paths: impl Iterator<Item = String>) -> Vec<nex_db::EntityId> {
        let content = self.db.db().content();
        paths
            .filter_map(|p| content.resolve(&self.directory, &p).ok().flatten())
            .map(|route| route.entity())
            .collect()
    }

    /// Ends the session `token` names, `session` as nex-db validated it,
    /// and deletes its record, in one commit.
    pub(super) fn revoke_with_record(
        &self,
        token: &str,
        session: &nex_db::Session,
    ) -> Result<bool, StoreError> {
        let records = self.records_at(std::iter::once(format!(
            "/{}/s/{}",
            hex_of(session.account()),
            session.id()
        )));
        self.with_records(&records, |auth| auth.revoke(token))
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
        #[cfg(test)]
        if RECORD_FAILS.with(std::cell::Cell::get) {
            return Err(StoreError::new(
                StoreErrorKind::Unavailable,
                "recording sessions fails (test)",
            ));
        }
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

    /// Every live session of `user`, newest first, `current` marking
    /// `this`, nex-db's id for the session that asked (see
    /// [`session_of`](Self::session_of)). It reads the records of `user`'s
    /// live sessions only, and moves the sweep of records whose sessions
    /// ended on by one step.
    pub fn sessions_of(
        &self,
        user: UserId,
        this: Option<nex_db::SessionId>,
    ) -> Result<Vec<SessionRow>, StoreError> {
        self.session_rows(user, this, usize::MAX)
            .map(|(rows, _)| rows)
    }

    /// As [`sessions_of`](Self::sessions_of), the newest `limit` sessions
    /// only (their records alone are read), and how many more there are.
    pub fn session_rows(
        &self,
        user: UserId,
        this: Option<nex_db::SessionId>,
        limit: usize,
    ) -> Result<(Vec<SessionRow>, usize), StoreError> {
        let account = account_of(user);
        let content = self.db.db().content();
        // Newest first.
        let live = self.auth()?.sessions(account).map_err(nex)?;
        let more = live.len().saturating_sub(limit);
        let prefix = format!("/{}/s/", hex_of(account));
        let mut rows = Vec::with_capacity(live.len().min(limit));
        for s in live.iter().take(limit) {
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
                current: this == Some(s.id()),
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
        // The sweep never fails the page: a step that can't run now is
        // taken by a later visit.
        let ids = live.iter().map(|s| s.id().to_string()).collect();
        let _ = self.sweep_records(std::time::Instant::now(), Some((account, ids)));
        rows.sort_by_key(|r| std::cmp::Reverse(r.signed_in));
        Ok((rows, more))
    }

    /// One step of the sweep of session records whose sessions ended: the
    /// next [`SWEEP_RECORDS`] records of the realm, newest first and on from
    /// where the last step stopped (from the newest again after the
    /// oldest), each deleted when nex-db no longer has its session. At most
    /// one step runs at a time, and at most one every [`SWEEP_EVERY`];
    /// another visit meanwhile skips it. `known`: an account's live session
    /// ids, already read. How many records the step read.
    pub(super) fn sweep_records(
        &self,
        now: std::time::Instant,
        known: Option<(nex_db::AccountId, Vec<String>)>,
    ) -> Result<usize, StoreError> {
        let mut at = match self.sweep.0.try_lock() {
            Ok(at) => at,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(0),
        };
        if at
            .0
            .is_some_and(|last| now.saturating_duration_since(last) < SWEEP_EVERY)
        {
            return Ok(0);
        }
        at.0 = Some(now);
        let content = self.db.db().content();
        let page = match &at.1 {
            Some(cursor) => content.next_page(cursor),
            None => content.list(
                &nex_db::Listing::latest(SESSION_KIND)
                    .site(self.directory.as_ref())
                    .limit(SWEEP_RECORDS),
            ),
        }
        .map_err(nex)?;
        let auth = self.auth()?;
        // `known` was listed before this page was read: a session issued
        // since may have a record here and not be in it, so an id it lacks
        // is looked up again before its record goes.
        let mut stale = known.as_ref().map(|(account, _)| *account);
        let mut live: std::collections::HashMap<nex_db::AccountId, Vec<String>> =
            known.into_iter().collect();
        let list = |account| -> Result<Vec<String>, StoreError> {
            Ok(auth
                .sessions(account)
                .map_err(nex)?
                .iter()
                .map(|s| s.id().to_string())
                .collect())
        };
        let mut gone = Vec::new();
        for e in page.items() {
            let Some((hex, id)) = e
                .route()
                .and_then(|(_, p)| p.strip_prefix('/'))
                .and_then(|p| p.split_once("/s/"))
            else {
                continue;
            };
            let Some(account) = account_of_hex(hex) else {
                continue;
            };
            // A failed look-up leaves the cursor where it was: the next
            // step reads this page again.
            let ids = match live.entry(account) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => v.insert(list(account)?),
            };
            if stale == Some(account) && !ids.iter().any(|s| s == id) {
                stale = None;
                *ids = list(account)?;
            }
            if !ids.iter().any(|s| s == id) {
                gone.push(e.id());
            }
        }
        if !gone.is_empty() {
            let _ = self.db.db().commit(|tx| {
                let mut content = tx.content();
                for rid in &gone {
                    // A delete refused stages nothing; the next pass tries it
                    // again.
                    let _ = content.delete(*rid);
                }
                Ok(())
            });
        }
        at.1 = page.next().cloned();
        Ok(page.items().len())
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

    /// Ends every session of `user` but `this`, nex-db's id for the
    /// session that asked (see [`session_of`](Self::session_of)); how many
    /// ended.
    pub fn revoke_others(
        &self,
        user: UserId,
        this: nex_db::SessionId,
    ) -> Result<usize, StoreError> {
        // A sign-in while the list is worked through is not in it: listed
        // again until none is left, a few rounds at most.
        const ROUNDS: usize = 4;
        let mut ended = 0;
        for _ in 0..ROUNDS {
            let others: Vec<nex_db::SessionId> = self
                .auth()?
                .sessions(account_of(user))
                .map_err(nex)?
                .iter()
                .map(nex_db::SessionInfo::id)
                .filter(|id| *id != this)
                .collect();
            if others.is_empty() {
                break;
            }
            for id in others {
                if self.revoke_session(user, &id.to_string())? {
                    ended += 1;
                }
            }
        }
        Ok(ended)
    }

    /// Ends every session `user` holds (this one too), forgets its
    /// remembered devices and revokes its API keys; how many sessions
    /// ended.
    pub fn sign_out_everywhere(&self, user: UserId) -> Result<u32, StoreError> {
        self.retire_secrets(user, None, false)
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
        Ok(match self.confirm_totp_at(user, code, None)? {
            TotpOn::On(codes, _) => Some(codes),
            TotpOn::WrongCode | TotpOn::Moved => None,
        })
    }

    /// As [`confirm_totp`](Self::confirm_totp), for a password `checked`
    /// at sign-in: the account's secrets mark is compared with it inside the
    /// same commit, so a change that lands first leaves two-step off and
    /// the sign-in refused. On, it gives the mark it wrote, for
    /// [`PasswordChecked`].
    #[cfg(feature = "mfa")]
    pub fn confirm_totp_at(
        &self,
        user: UserId,
        code: &str,
        checked: Option<PasswordChecked>,
    ) -> Result<TotpOn, StoreError> {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if !app_code(&code) {
            return Ok(TotpOn::WrongCode);
        }
        let Some((rid, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let account = account_of(user);
        let show = self.policy().recovery_codes;
        let wrote = now_ms();
        let now = wrote.to_string();
        // One commit: the recovery codes, remembered devices forgotten, and
        // two-step turned on in nex-db and in the directory together. Until
        // it lands, the secret is only pending and nothing asks for codes.
        // It reads the secrets mark, so a password change or reset that
        // lands meanwhile makes it run again and see the new mark.
        self.db
            .db()
            .commit_serializable(|tx| {
                if let Some(checked) = checked {
                    let mark = tx
                        .content()
                        .draft(rid)?
                        .and_then(|e| {
                            e.field("devices_after")
                                .and_then(nex_db::Value::as_text)
                                .and_then(|t| t.parse::<u64>().ok())
                        })
                        .unwrap_or(0);
                    #[cfg(test)]
                    if let Some(hook) = MARK_READ.with(|h| h.borrow_mut().take()) {
                        hook();
                    }
                    if mark != checked.0 {
                        return Ok(TotpOn::Moved);
                    }
                }
                let codes = {
                    let mut auth = self.auth_in(tx)?;
                    if !auth.confirm_totp(account, &code)? {
                        return Ok(TotpOn::WrongCode);
                    }
                    auth.new_recovery_codes(account)?
                };
                super::stop_point("two-step: confirmed, not yet marked on")?;
                let mut content = tx.content();
                content.save_draft(
                    rid,
                    Patch::new()
                        .set("totp", "on")
                        .set("devices_after", now.as_str()),
                )?;
                content.publish(rid)?;
                Ok(TotpOn::On(
                    codes.codes().take(show).map(str::to_owned).collect(),
                    wrote,
                ))
            })
            .map_err(nex)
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
        let Some((rid, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let account = account_of(user);
        let now = now_ms().to_string();
        // One commit: remembered devices forgotten, and two-step turned off
        // in the directory and in nex-db together.
        self.db
            .db()
            .commit(|tx| {
                {
                    let mut content = tx.content();
                    content.save_draft(
                        rid,
                        Patch::new()
                            .set("totp", "")
                            .set("devices_after", now.as_str()),
                    )?;
                    content.publish(rid)?;
                }
                super::stop_point("two-step off: marked off, not yet removed")?;
                self.auth_in(tx)?.remove_totp(account).map(|_| ())
            })
            .map_err(nex)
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
        let hashed = self.auth()?.hash_password(new).map_err(nex)?;
        // As for a password change, in one commit, with a lockout lifted.
        self.retire_secrets(user, Some(&hashed), true)?;
        self.failures.clear(user);
        Ok(Ok(()))
    }

    /// Disables `user` until enabled: every session it holds ends, and its
    /// remembered devices are forgotten.
    pub fn disable(&self, user: UserId, by: UserId) -> Result<(), StoreError> {
        let _admin = super::AdminChanges::take();
        let auth = self.auth()?;
        let account = account_of(user);
        let ids = self.live_ids(user)?;
        auth.set_standing(
            account,
            nex_db::Standing::Suspended {
                until: None,
                reason: DISABLED,
            },
            Some(account_of(by)),
        )
        .map_err(nex)?;
        // The suspension has landed and ended every session: the rest is
        // done whatever the records' commit says, and records it leaves go
        // in the sweep.
        let records = self.end_sessions(user, &ids);
        self.checked.changed(user);
        self.revoker.account(user.0);
        let forgot = self.forget_devices(user);
        if let Err(e) = records {
            crate::events::warn_always(format!(
                "an account was disabled; the records of its sessions are left for the sweep: {e}"
            ));
        }
        forgot
    }

    /// Lets `user` sign in again after a disable or a lockout: `false`, and
    /// nothing changed, for any other standing (a ban, an unverified account
    /// stay as they are). Enabling an account that was disabled makes its
    /// remembered devices ask for a code again.
    pub fn enable(&self, user: UserId, by: UserId) -> Result<bool, StoreError> {
        let auth = self.auth()?;
        let account = account_of(user);
        match auth.standing(account).map_err(nex)? {
            Some(nex_db::Standing::Suspended { .. }) => self.forget_devices(user)?,
            Some(nex_db::Standing::LockedOut { .. }) => {}
            _ => return Ok(false),
        }
        self.failures.clear(user);
        auth.set_standing(account, nex_db::Standing::Active, Some(account_of(by)))
            .map_err(nex)?;
        self.checked.changed(user);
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
            Ok(()) => {
                // nex-db goes on counting against the account: so does the
                // count here, under the new email.
                self.gate.rename(&old, &new);
                Ok(EmailChange::Changed { old })
            }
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
        self.add_account_by(None, email, name, level, password)
    }

    /// As [`add_account`](Self::add_account), for the administrator `by`
    /// when there is one: asked again whether `by` may make accounts after
    /// the password is hashed, just before the account is written
    /// ([`Added::Refused`] when it no longer may).
    pub fn add_account_by(
        &self,
        by: Option<UserId>,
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
        let hashed = self.auth()?.hash_password(password).map_err(nex)?;
        // From the check to the write, no lower level, disable or removal
        // of `by` comes between: the hash is made before.
        let _admin = by.map(|_| super::AdminChanges::take());
        if let Some(by) = by
            && !self.may_admin(by)?
        {
            return Ok(Added::Refused);
        }
        #[cfg(test)]
        if by.is_some() {
            ADMIN_CHECKED.with(|f| {
                if let Some(f) = f.borrow().as_ref() {
                    f();
                }
            });
        }
        // The account and its directory entry in one commit, the roles last:
        // a stop partway leaves an account the admin page shows and can
        // remove, holding no role.
        let Some(account) = self.create_listed(&email, &hashed, Some(name.trim()))? else {
            return Ok(Added::Taken);
        };
        self.first_roles(account, &ids)?;
        Ok(Added::Made(user_of(account)))
    }

    /// Gives `user` the level `level`: that level's roles of the three, any
    /// other role it holds kept. A lower level ends every session the
    /// account holds in the same commit, and its open WebSockets; a higher
    /// one ends its WebSockets and holds for its sessions' next request.
    /// `false`, and nothing changed, when `level` is not one.
    pub fn set_level(&self, user: UserId, level: &str) -> Result<bool, StoreError> {
        let _admin = super::AdminChanges::take();
        let Some(want) = level_roles(level) else {
            return Ok(false);
        };
        let every = self.role_ids(&LEVELS)?;
        let want = self.role_ids(want)?;
        let account = account_of(user);
        let held = self.auth()?.roles(account).map_err(nex)?;
        let lower = held
            .iter()
            .any(|id| every.contains(id) && !want.contains(id));
        let mut all: Vec<_> = held.into_iter().filter(|id| !every.contains(id)).collect();
        all.extend(want);
        if lower {
            let ids = self.live_ids(user)?;
            let records = self.session_records(user, &ids);
            self.with_records(&records, |auth| {
                auth.assign_roles(account, &all)?;
                auth.revoke_all(account)
            })?;
            self.checked.changed(user);
            self.revoker.account(user.0);
        } else {
            self.auth()?.assign_roles(account, &all).map_err(nex)?;
            self.checked.changed(user);
            self.revoker.account_sockets(user.0);
        }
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
        super::update_now(self.db.db(), rid, &patch).map_err(nex)?;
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
        let _admin = super::AdminChanges::take();
        let account = account_of(user);
        // nex-db can't erase an account it can't read: nothing is done.
        let unreadable = |e: nex_db::Error| match e {
            e if super::record_unreadable(&e) => StoreError::new(
                StoreErrorKind::Invalid,
                format!(
                    "this account can't be removed while it can't be read, and nothing was changed: {}",
                    super::open_words(&e)
                ),
            ),
            e => nex(e),
        };
        self.auth()?.account(account).map_err(unreadable)?;
        // Every key is read before anything is changed, so a removal is
        // refused as a whole.
        keys_read(self.auth()?.api_keys(account)).map_err(|e| match e {
            nex_db::Error::Busy { .. } => StoreError::new(
                StoreErrorKind::Unavailable,
                "this removal can't be done right now, and nothing was changed; try again in a minute",
            ),
            e if super::record_unreadable(&e) => StoreError::new(
                StoreErrorKind::Invalid,
                format!(
                    "this removal can't be done now, and nothing was changed: {}",
                    super::open_words(&e)
                ),
            ),
            e => nex(e),
        })?;
        let (first, rest) = self.left_by(account)?;
        self.db
            .db()
            .commit(|tx| {
                self.auth_in(tx)?.erase_account(account)?;
                let mut content = tx.content();
                for &rid in &first {
                    // One the account page pruned meanwhile is gone already.
                    gone_or(content.delete(rid))?;
                }
                Ok(())
            })
            .map_err(unreadable)?;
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
        // Accounts nex-db can't read (a damaged slot in the data key file):
        // they exist, so everything of theirs stays.
        let mut unreadable = std::collections::HashSet::new();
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
            let exists = match auth.account(account) {
                Ok(found) => found.is_some(),
                Err(e) if super::record_unreadable(&e) => {
                    if unreadable.len() < super::MAX_ENTRIES {
                        unreadable.insert(hex.to_owned());
                    }
                    true
                }
                Err(e) => return Err(nex(e)),
            };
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
        out.unreadable = unreadable.len();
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

#[cfg(test)]
thread_local! {
    /// In tests: a removal's read of the account's keys meets one it can't
    /// read.
    static KEY_UNREADABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A removal's read of the account's keys, or in tests one that meets a
/// key it can't read.
#[cfg(test)]
fn keys_read<T>(read: nex_db::Result<T>) -> nex_db::Result<T> {
    if KEY_UNREADABLE.with(std::cell::Cell::get) {
        return Err(nex_db::Error::Corrupt {
            what: "a sealed account record",
            at: 0,
        });
    }
    read
}

/// A removal's read of the account's keys.
#[cfg(not(test))]
fn keys_read<T>(read: nex_db::Result<T>) -> nex_db::Result<T> {
    read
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
    /// Accounts nex-db can't read (a damaged slot in the data key file),
    /// whose records it left alone: they still exist.
    pub unreadable: usize,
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
        if self.unreadable > 0 {
            s.push_str(&format!(
                "; left alone the records of {} account(s) that can't be read (a damaged slot in the data key file, see nex-db's docs/RECOVERY.md)",
                self.unreadable
            ));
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

    /// A realm in a folder of its own, kept across closing and opening.
    struct Kept(std::path::PathBuf);
    impl Drop for Kept {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn open_at(dir: &std::path::Path) -> (NexAuth, Arc<dyn BlobStore>) {
        let auth = NexAuth::new(NexDb::open(dir).expect("db"));
        let store: Arc<dyn BlobStore> =
            Arc::new(PlainBlobs::new(Arc::new(MemoryObjects::default())));
        let _ = auth.use_picture_files(store.clone());
        (auth, store)
    }

    /// Damages `user`'s slot in the realm's data key file (its account id),
    /// as a bad disk might: nex-db then answers `Corrupt` for it.
    fn damage(dir: &std::path::Path, user: UserId) {
        let path = dir.join("auth").join("account-keys");
        let mut bytes = std::fs::read(&path).expect("key file");
        let id = user.0.to_be_bytes();
        let at = (16..bytes.len())
            .step_by(96)
            .find(|&at| bytes.get(at..at + 16) == Some(&id[..]))
            .expect("its slot");
        bytes[at] ^= 1;
        std::fs::write(&path, bytes).expect("write");
    }

    #[test]
    fn cleanup_and_removal_leave_an_account_that_cant_be_read_alone() {
        let dir = Kept(std::env::temp_dir().join(format!(
            "wasp-unreadable-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        let (auth, store) = open_at(&dir.0);
        let boss = busy(&auth, "boss@example.com", 1);
        auth.mark_boot(boss, "boss@example.com").expect("boot");
        let ann = busy(&auth, "ann@example.com", 2);
        let bob = busy(&auth, "bob@example.com", 3);
        let carl = busy(&auth, "carl@example.com", 4);
        // Carl is removed as older versions did: only in nex-db.
        auth.erase_only(carl);
        drop((auth, store));

        // Bob's slot is damaged.
        damage(&dir.0, bob);
        let (auth, store) = open_at(&dir.0);
        assert_eq!(left(&auth, bob), (2, 1, true, true));
        let counted = auth.cleanup(false, false).expect("counted");
        assert_eq!((counted.entries, counted.unreadable), (1, 1), "{counted:?}");
        let done = auth.cleanup(true, false).expect("cleared");
        assert_eq!(done.entries, 1, "only carl's entry: {done:?}");
        assert_eq!(done.cleared, done.found());
        assert_eq!(done.unreadable, 1);
        assert!(
            done.words()
                .contains("left alone the records of 1 account(s) that can't be read")
        );
        assert_eq!(
            left(&auth, carl),
            (0, 0, false, false),
            "carl's records went"
        );
        assert_eq!(left(&auth, bob), (2, 1, true, true), "bob's all stay");
        assert_eq!(left(&auth, ann), (2, 1, true, true));

        // Removing it is refused, with nothing done.
        let refused = auth.remove(bob).expect_err("refused").to_string();
        assert!(
            refused.contains("can't be removed while it can't be read"),
            "{refused}"
        );
        assert!(!refused.contains("Restore"), "{refused}");
        assert!(refused.contains("the site keeps running"), "{refused}");
        assert_eq!(left(&auth, bob), (2, 1, true, true));
        let _ = auth.accounts().expect("listed");
        assert_eq!(auth.damaged_accounts(), ["bob@example.com"]);
        drop((auth, store));

        // Now the boot account too, and ann removed as older versions did:
        // even with --many, only ann's records go, and the boot account's
        // entry stays with its mark.
        damage(&dir.0, boss);
        let (auth, store) = open_at(&dir.0);
        auth.erase_only(ann);
        let done = auth.cleanup(true, true).expect("cleared");
        assert_eq!((done.entries, done.unreadable), (1, 2), "{done:?}");
        assert!(!done.refused);
        assert_eq!(left(&auth, ann), (0, 0, false, false));
        assert_eq!(left(&auth, boss), (2, 1, true, true));
        assert_eq!(left(&auth, bob), (2, 1, true, true));
        // As at the start: listing the accounts finds the damaged ones.
        let _ = auth.accounts().expect("listed");
        assert_eq!(
            auth.damaged_boot().expect("boot").as_deref(),
            Some("boss@example.com")
        );
        drop((auth, store));
    }

    #[test]
    fn a_removal_that_meets_a_key_it_cant_read_changes_nothing() {
        let dir = Kept(std::env::temp_dir().join(format!(
            "wasp-key-unreadable-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        let (auth, store) = open_at(&dir.0);
        let ann = busy(&auth, "ann@example.com", 1);
        let bob = busy(&auth, "bob@example.com", 2);

        KEY_UNREADABLE.with(|k| k.set(true));
        let refused = auth.remove(ann);
        KEY_UNREADABLE.with(|k| k.set(false));
        let refused = refused.expect_err("refused");
        assert_eq!(refused.kind(), StoreErrorKind::Invalid);
        let said = refused.to_string();
        assert!(
            said.contains("this removal can't be done now, and nothing was changed"),
            "{said}"
        );
        assert!(said.contains("the site keeps running"), "{said}");
        assert!(!said.contains("Restore"), "{said}");
        assert_eq!(left(&auth, ann), (2, 1, true, true), "nothing went");
        let keys = |auth: &NexAuth, user| {
            auth.auth()
                .expect("auth")
                .api_keys(account_of(user))
                .expect("keys")
                .len()
        };
        assert_eq!(keys(&auth, ann), 1);

        // The database still takes writes, and opens again.
        auth.create_api_key(bob, "more", Scopes::parse(["chat"]).expect("scope"), 30)
            .expect("store")
            .expect("key");
        drop((auth, store));
        let (auth, store) = open_at(&dir.0);
        assert_eq!(keys(&auth, bob), 2);
        assert_eq!(left(&auth, ann), (2, 1, true, true));
        auth.remove(ann).expect("removed");
        assert_eq!(left(&auth, ann), (0, 0, false, false));
        assert_eq!(left(&auth, bob), (2, 2, true, true), "bob's all stay");
        drop((auth, store));
    }

    #[test]
    fn a_removal_with_the_minute_s_listings_used_up_changes_nothing() {
        let (auth, _store) = realm();
        let ann = busy(&auth, "ann@example.com", 1);
        let a = auth.auth().expect("auth");
        // The budget is per clock minute: a minute boundary between the
        // listings that used it up and the removal gives the removal a new
        // budget, and then it goes through. So the lock other removals hold
        // is taken before it (a removal on this thread doesn't wait for it
        // again), and with less than ten seconds of the minute left, the
        // listings start again in the next.
        let ms_left = || {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_millis();
            60_000 - (now % 60_000) as u64
        };
        let _admin = loop {
            while a.api_keys(account_of(ann)).is_ok() {}
            let admin = crate::nex::AdminChanges::take();
            let left = ms_left();
            if left > 10_000 {
                break admin;
            }
            drop(admin);
            std::thread::sleep(std::time::Duration::from_millis(left + 100));
        };

        let refused = auth.remove(ann).expect_err("refused");
        assert_eq!(refused.kind(), StoreErrorKind::Unavailable);
        let said = refused.to_string();
        assert!(said.contains("nothing was changed"), "{said}");
        assert!(said.contains("try again in a minute"), "{said}");
        assert_eq!(left(&auth, ann), (2, 1, true, true), "nothing went");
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

/// What a check of an account's own password found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Current {
    Right,
    Wrong,
    /// Sign-in by its email is locked after wrong passwords, until then
    /// (`None`: no end known); nothing was checked.
    Locked(Option<SystemTime>),
}

/// Why [`NexAuth::change_password`] changed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeRefused {
    /// The current password is not right.
    Wrong,
    /// In words for the person: the new password breaks a rule.
    Why(String),
    /// Sign-in to the account is locked after wrong passwords, until then
    /// (`None`: no end known), so the current password was not checked.
    Locked(Option<SystemTime>),
}

#[cfg(test)]
thread_local! {
    /// Run between an administrator's check and its write (tests only).
    pub(crate) static ADMIN_CHECKED: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nex::NexDb;

    const PASSWORD: &str = "correct horse battery staple";

    fn auth() -> NexAuth {
        NexAuth::new(NexDb::open_temporary().expect("database"))
    }

    fn account(auth: &NexAuth, email: &str) -> UserId {
        auth.ensure_account(email, PASSWORD, &[MEMBER_ROLE])
            .expect("account")
            .expect("new")
    }

    /// The token in a session cookie.
    fn token(set: &str) -> String {
        set.split(';')
            .next()
            .and_then(|c| c.split_once('='))
            .expect("cookie")
            .1
            .to_owned()
    }

    fn valid(auth: &NexAuth, token: &str) -> bool {
        matches!(
            auth.auth()
                .expect("auth")
                .validate(token)
                .expect("validate"),
            nex_db::Validation::Valid(_)
        )
    }

    /// How many session records `user` has.
    fn records(auth: &NexAuth, user: UserId) -> usize {
        let content = auth.db.db().content();
        let prefix = format!("/{}/s/", hex_of(account_of(user)));
        let mut page = content
            .list(
                &nex_db::Listing::latest(SESSION_KIND)
                    .site(auth.directory.as_ref())
                    .limit(1000),
            )
            .expect("list");
        let mut n = 0;
        loop {
            n += page
                .items()
                .iter()
                .filter(|e| e.route().is_some_and(|(_, p)| p.starts_with(&prefix)))
                .count();
            match page.next() {
                Some(c) => page = content.next_page(c).expect("page"),
                None => return n,
            }
        }
    }

    fn from() -> SignInFrom {
        SignInFrom::new(Some("Firefox/132.0 (Windows)"), None)
    }

    #[test]
    fn a_sign_out_deletes_the_session_record() {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        let kept = token(&auth.open_session(ann, &from()).expect("session"));
        let ended = token(&auth.open_session(ann, &from()).expect("session"));
        assert_eq!(records(&auth, ann), 2);
        auth.sign_out(&ended).expect("sign out");
        assert!(!valid(&auth, &ended));
        assert_eq!(records(&auth, ann), 1, "its record went with it");
        assert!(valid(&auth, &kept), "the other session stays");
        // Signing out a session that has ended changes nothing.
        auth.sign_out(&ended).expect("again");
        assert_eq!(records(&auth, ann), 1);
    }

    #[test]
    fn ending_every_session_deletes_their_records() {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        let bob = account(&auth, "bob@example.com");
        for _ in 0..3 {
            auth.open_session(ann, &from()).expect("session");
        }
        let bobs = token(&auth.open_session(bob, &from()).expect("session"));
        assert_eq!(auth.sign_out_everywhere(ann).expect("everywhere"), 3);
        assert_eq!(records(&auth, ann), 0);
        assert_eq!(records(&auth, bob), 1, "another account's stay");
        assert!(valid(&auth, &bobs));

        for _ in 0..2 {
            auth.open_session(ann, &from()).expect("session");
        }
        let set = auth
            .change_password(ann, PASSWORD, "another long password", &from(), None)
            .expect("store")
            .expect("changed");
        assert!(valid(&auth, &token(&set)));
        assert_eq!(records(&auth, ann), 1, "the new session's alone");

        let others: Vec<String> = (0..2)
            .map(|_| token(&auth.open_session(ann, &from()).expect("session")))
            .collect();
        assert_eq!(records(&auth, ann), 3);
        auth.reset_password("ann@example.com", "a third long password")
            .expect("store")
            .expect("reset");
        assert_eq!(records(&auth, ann), 0);
        assert!(others.iter().all(|t| !valid(&auth, t)));
    }

    #[test]
    fn the_default_cap_is_fifty_sessions_and_the_oldest_ends_first() {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        assert_eq!(auth.rules(ann).expect("rules").max_sessions, 50);
        let tokens: Vec<String> = (0..51)
            .map(|_| token(&auth.open_session(ann, &from()).expect("session")))
            .collect();
        assert!(!valid(&auth, &tokens[0]), "the oldest ended");
        assert!(tokens[1..].iter().all(|t| valid(&auth, t)), "fifty stay");
        assert_eq!(
            auth.auth()
                .expect("auth")
                .sessions(account_of(ann))
                .expect("sessions")
                .len(),
            50
        );
    }

    #[test]
    fn one_visit_to_the_sessions_page_reads_at_most_one_small_step() {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        let bob = account(&auth, "bob@example.com");
        // Records of bob's whose sessions are gone.
        for n in 1..=50u128 {
            let id: nex_db::SessionId = format!("{n:032x}").parse().expect("id");
            auth.record_session(bob, id, SessionId(n), &from())
                .expect("record");
        }
        let _ = auth.open_session(ann, &from()).expect("session");
        assert_eq!(records(&auth, bob), 50);

        let rows = auth.sessions_of(ann, None).expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].device, "Firefox on Windows");
        let left = records(&auth, bob);
        assert!(
            left < 50 && 50 - left <= SWEEP_RECORDS,
            "one visit read at most {SWEEP_RECORDS} records: {left} of bob's are left"
        );
        // A visit straight after reads none.
        let _ = auth.sessions_of(ann, None).expect("rows");
        assert_eq!(records(&auth, bob), left);

        // Each later step reads at most its share, until none are left.
        let t = std::time::Instant::now();
        for k in 1..=10u32 {
            let read = auth.sweep_records(t + SWEEP_EVERY * k, None).expect("step");
            assert!(read <= SWEEP_RECORDS, "{read}");
            if records(&auth, bob) == 0 {
                break;
            }
        }
        assert_eq!(records(&auth, bob), 0);
        assert_eq!(records(&auth, ann), 1, "a live session's record stays");
    }

    /// Twelve sessions of one account, `singles` of them signed out one by
    /// one and, with more than one, six others revoked, while a reset or a
    /// sign out everywhere runs: each lands, and no session made before it
    /// or on the old password is live after it.
    fn changes_land_while_sessions_sign_out(singles: usize) {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        let mut pw = PASSWORD.to_owned();
        for round in 0..60u32 {
            let held: Vec<String> = (0..12)
                .map(|_| token(&auth.open_session(ann, &from()).expect("session")))
                .collect();
            let ids: Vec<String> = auth
                .auth()
                .expect("auth")
                .sessions(account_of(ann))
                .expect("listed")
                .iter()
                .map(|s| s.id().to_string())
                .collect();
            let new = format!("a long new password {round}");
            let mut late = Vec::new();
            let mut answer = Ok(());
            std::thread::scope(|s| {
                let (a, old, h, ids) = (&auth, pw.clone(), &held, &ids);
                let sign = s.spawn(move || {
                    (0..2)
                        .filter_map(|_| a.sign_in("ann@example.com", &old).ok().flatten())
                        .collect::<Vec<_>>()
                });
                s.spawn(move || {
                    for t in &h[..singles] {
                        let _ = a.sign_out(t);
                    }
                });
                if singles > 1 {
                    s.spawn(move || {
                        for id in &ids[..6] {
                            let _ = a.revoke_session(ann, id);
                        }
                    });
                }
                std::thread::sleep(Duration::from_millis(u64::from(round % 30) * 2));
                answer = if round % 2 == 0 {
                    a.reset_password("ann@example.com", &new).map(|r| {
                        r.expect("reset");
                    })
                } else {
                    a.sign_out_everywhere(ann).map(|_| ())
                };
                late = sign.join().expect("join");
            });
            answer.unwrap_or_else(|e| panic!("round {round}: {e}"));
            let live = held.iter().filter(|t| valid(&auth, t)).count();
            assert_eq!(live, 0, "round {round}: sessions from before it");
            if round % 2 == 0 {
                let live = late.iter().filter(|c| valid(&auth, &token(c))).count();
                assert_eq!(live, 0, "round {round}: sessions on the old password");
                pw = new;
            }
        }
    }

    #[test]
    fn changes_land_while_one_session_signs_out() {
        changes_land_while_sessions_sign_out(1);
    }

    #[test]
    fn changes_land_while_many_sessions_sign_out() {
        changes_land_while_sessions_sign_out(6);
    }

    #[test]
    fn a_sweep_keeps_the_record_of_a_session_made_after_its_list() {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        let listed: Vec<String> = auth
            .live_ids(ann)
            .expect("ids")
            .iter()
            .map(ToString::to_string)
            .collect();
        let t = token(&auth.open_session(ann, &from()).expect("session"));
        auth.sweep_records(std::time::Instant::now(), Some((account_of(ann), listed)))
            .expect("swept");
        assert!(valid(&auth, &t));
        assert_eq!(records(&auth, ann), 1, "its record stays");
    }

    #[test]
    fn a_disable_lands_whole_while_sessions_sign_out() {
        let auth = auth();
        let ann = account(&auth, "ann@example.com");
        let boss = account(&auth, "boss@example.com");
        for round in 0..60u32 {
            let held: Vec<String> = (0..12)
                .map(|_| token(&auth.open_session(ann, &from()).expect("session")))
                .collect();
            let ids: Vec<String> = auth
                .auth()
                .expect("auth")
                .sessions(account_of(ann))
                .expect("listed")
                .iter()
                .map(|s| s.id().to_string())
                .collect();
            let before = auth.secrets_changed_ms(ann).expect("ms");
            std::thread::sleep(Duration::from_millis(3));
            let mut answer = Ok(());
            std::thread::scope(|s| {
                let (a, h, ids) = (&auth, &held, &ids);
                s.spawn(move || {
                    for t in &h[..6] {
                        let _ = a.sign_out(t);
                    }
                });
                s.spawn(move || {
                    for id in &ids[..6] {
                        let _ = a.revoke_session(ann, id);
                    }
                });
                std::thread::sleep(Duration::from_millis(u64::from(round % 10)));
                answer = a.disable(ann, boss);
            });
            answer.unwrap_or_else(|e| panic!("round {round}: {e}"));
            let live = held.iter().filter(|t| valid(&auth, t)).count();
            assert_eq!(live, 0, "round {round}: sessions live after a disable");
            assert_ne!(
                auth.secrets_changed_ms(ann).expect("ms"),
                before,
                "round {round}: remembered devices forgotten"
            );
            assert!(auth.enable(ann, boss).expect("enable"), "it was disabled");
        }
    }
}
