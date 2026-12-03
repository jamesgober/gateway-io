//! Changing the email an account signs in with: one commit, refused when
//! another account has it (even two changes at the same moment), and the
//! boot account found by its mark rather than its email, so renaming it
//! never makes a second one or loses its roles.

#![cfg(feature = "store-nex")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wasp::nex::{ADMIN_ROLE, EmailChange, MEMBER_ROLE, NexAuth, NexDb, PasswordStep, Registered};
use wasp_core::suite::config::Config;

const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("wasp-email-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    TempDir(dir)
}

fn slash(p: &Path) -> String {
    p.display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn config(data: &Path, admin: &str) -> Config {
    let theme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/default");
    Config::from_text(&format!(
        "[site]\ntheme = \"{}\"\ntheme_poll = \"0s\"\n\n[auth]\nstore = \"nex\"\nadmin = \"{admin}\"\n\n[content]\nstore = \"nex\"\n\n[nex]\npath = \"{}\"\n",
        slash(&theme),
        slash(&data.join("nex"))
    ))
    .expect("config")
}

/// Wires the site (the boot runs), waiting out the last one's close.
fn boot(conf: &Config, password: Option<&str>) -> wasp::Wiring {
    let t = Instant::now();
    loop {
        match wasp::wire_with_passwords(conf, password, &|_| None) {
            Ok(w) => return w,
            Err(e)
                if e.contains("in use by another process")
                    && t.elapsed() < Duration::from_secs(10) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("wiring: {e}"),
        }
    }
}

fn signs_in(auth: &NexAuth, email: &str) -> bool {
    matches!(
        auth.check_password(email, PASSWORD).expect("check"),
        PasswordStep::Done(_)
    )
}

#[test]
fn the_boot_account_follows_its_setting_and_is_never_made_twice() {
    let dir = temp_dir("boot");
    let data = dir.0.clone();

    // The first start makes it.
    let w = boot(&config(&data, "boss@example.com"), Some(PASSWORD));
    let auth = NexAuth::new(w.nex.clone().expect("nex"));
    let user = auth
        .known("boss@example.com")
        .expect("known")
        .expect("made");
    assert!(auth.is_boot(user).expect("boot"));
    drop(auth);
    drop(w);

    // The setting changes: the same account takes the new email, with its
    // password and roles, and no password is needed.
    let w = boot(&config(&data, "chief@example.com"), None);
    assert!(
        w.notices
            .iter()
            .any(|n| n.contains("is now chief@example.com")),
        "{:?}",
        w.notices
    );
    let auth = NexAuth::new(w.nex.clone().expect("nex"));
    assert_eq!(auth.known("chief@example.com").expect("k"), Some(user));
    assert_eq!(auth.known("boss@example.com").expect("k"), None);
    assert!(signs_in(&auth, "chief@example.com"));
    assert!(!signs_in(&auth, "boss@example.com"));
    assert!(
        auth.role_names(user)
            .expect("roles")
            .iter()
            .any(|r| r == ADMIN_ROLE)
    );
    drop(auth);
    drop(w);

    // Renamed by the command while the setting stays: the account keeps its
    // new email and its roles, the start says to fix the setting, and no
    // account is made under the old email.
    let done = wasp::change_email(
        &config(&data, "chief@example.com"),
        &data,
        "chief@example.com",
        "head@example.com",
        None,
    )
    .expect("renamed");
    assert!(done.contains("boot account"), "{done}");
    let w = boot(&config(&data, "chief@example.com"), None);
    assert!(
        w.notices
            .iter()
            .any(|n| n.contains("set auth.admin = \"head@example.com\"")),
        "{:?}",
        w.notices
    );
    let auth = NexAuth::new(w.nex.clone().expect("nex"));
    assert_eq!(auth.known("head@example.com").expect("k"), Some(user));
    assert_eq!(auth.known("chief@example.com").expect("k"), None);
    assert!(signs_in(&auth, "head@example.com"));

    // Someone signs up with the email the setting still names: they never
    // get the boot account's roles.
    let Registered::Made(stranger) = auth
        .register("chief@example.com", "Stranger", PASSWORD)
        .expect("register")
    else {
        panic!("sign-up refused");
    };
    drop(auth);
    drop(w);
    let w = boot(&config(&data, "chief@example.com"), None);
    let auth = NexAuth::new(w.nex.clone().expect("nex"));
    assert_eq!(
        auth.role_names(stranger).expect("roles"),
        vec![MEMBER_ROLE.to_owned()]
    );
    assert!(
        auth.role_names(user)
            .expect("roles")
            .iter()
            .any(|r| r == ADMIN_ROLE)
    );
    assert!(auth.is_boot(user).expect("boot"));
    assert!(!auth.is_boot(stranger).expect("boot"));
    drop(auth);
    drop(w);

    // The setting catches up: nothing changes, and the notice is gone.
    let w = boot(&config(&data, "head@example.com"), None);
    assert!(
        !w.notices.iter().any(|n| n.contains("boot account")),
        "{:?}",
        w.notices
    );
}

#[test]
fn a_held_account_signs_in_and_waits_until_it_is_confirmed() {
    let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
    let Registered::Made(user) = auth
        .register("new@example.com", "New", PASSWORD)
        .expect("register")
    else {
        panic!("sign-up refused");
    };
    assert!(!auth.is_held(user).expect("held"));
    auth.hold_new(user).expect("hold");
    assert!(auth.is_held(user).expect("held"));
    assert!(
        auth.may_sign_in(user).expect("may"),
        "it signs in and reads"
    );
    assert!(signs_in(&auth, "new@example.com"));
    assert!(auth.confirm(user, None).expect("confirm"));
    assert!(!auth.is_held(user).expect("held"));
    assert!(!auth.confirm(user, None).expect("again"), "once");
    // A disabled account is not confirmed into an active one.
    auth.hold_new(user).expect("hold");
    let admin = auth
        .ensure_account("boss@example.com", PASSWORD, &[MEMBER_ROLE])
        .expect("admin")
        .expect("made");
    auth.disable(user, admin).expect("disable");
    assert!(!auth.confirm(user, Some(admin)).expect("confirm"));
    assert!(!auth.is_held(user).expect("held"));
}

#[test]
fn an_email_another_account_has_is_refused_even_at_the_same_moment() {
    let auth = NexAuth::new(NexDb::open_temporary().expect("db"));
    let mut users = Vec::new();
    for i in 0..8 {
        let email = format!("p{i}@example.com");
        auth.ensure_account(&email, PASSWORD, &[MEMBER_ROLE])
            .expect("account");
        users.push(auth.known(&email).expect("k").expect("made"));
    }
    assert_eq!(
        auth.change_email(users[0], "p1@example.com")
            .expect("change"),
        EmailChange::Taken
    );
    assert_eq!(
        auth.change_email(users[0], "P0@Example.com")
            .expect("change"),
        EmailChange::Same
    );
    assert_eq!(
        auth.change_email(users[0], "not an email").expect("change"),
        EmailChange::Invalid
    );

    // Every account at once wants the same new email: one gets it.
    let auth = Arc::new(auth);
    let start = Arc::new(std::sync::Barrier::new(users.len()));
    let threads: Vec<_> = users
        .iter()
        .map(|&u| {
            let (auth, start) = (auth.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                auth.change_email(u, "wanted@example.com").expect("change")
            })
        })
        .collect();
    let results: Vec<EmailChange> = threads
        .into_iter()
        .map(|t| t.join().expect("thread"))
        .collect();
    let won = results
        .iter()
        .filter(|r| matches!(r, EmailChange::Changed { .. }))
        .count();
    assert_eq!(won, 1, "{results:?}");
    assert_eq!(
        results.iter().filter(|r| **r == EmailChange::Taken).count(),
        users.len() - 1
    );
    let winner = auth
        .known("wanted@example.com")
        .expect("k")
        .expect("someone");
    assert!(signs_in(&auth, "wanted@example.com"));
    // Everyone else still signs in with their own email.
    for (i, u) in users.iter().enumerate() {
        if *u != winner {
            assert!(signs_in(&auth, &format!("p{i}@example.com")));
        }
    }
}
