//! The command line: a word the build has no command for never starts the
//! site, and `wasp check` reads a configuration without opening anything.

use std::process::Command;

#[test]
fn an_unknown_command_is_refused_and_nothing_starts() {
    let out = Command::new(env!("CARGO_BIN_EXE_wasp"))
        .arg("rollbak")
        .output()
        .expect("run wasp");
    assert_eq!(out.status.code(), Some(64), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("no command `rollbak`"), "{said}");
    assert!(said.contains("check"), "{said}");
}

#[test]
fn a_reader_that_goes_away_never_makes_a_command_fail() {
    use std::process::Stdio;
    let dir = std::env::temp_dir().join(format!("wasp-cli-pipe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let conf = dir.join("wasp.conf");
    std::fs::write(&conf, "[site]\nhosts = [\"a.test\"]\n").expect("write");
    for _ in 0..3 {
        // `wasp check | head -0`: the reading end is closed before the
        // command writes its line.
        let mut child = Command::new(env!("CARGO_BIN_EXE_wasp"))
            .arg("check")
            .env("WASP_CONFIG", &conf)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run wasp");
        drop(child.stdout.take());
        let out = child.wait_with_output().expect("wait");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!said.contains("panicked"), "{said}");
        assert_eq!(out.status.code(), Some(0), "{said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_reads_the_configuration_and_names_a_typo() {
    let dir = std::env::temp_dir().join(format!("wasp-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let conf = dir.join("wasp.conf");
    std::fs::write(&conf, "[site]\nhosts = [\"a.test\"]\n\n[sitee]\nx = 1\n").expect("write");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_wasp"))
            .arg("check")
            .env("WASP_CONFIG", &conf)
            .output()
            .expect("run wasp")
    };
    let out = run();
    assert_eq!(out.status.code(), Some(78), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("sitee"),
        "{out:?}"
    );
    std::fs::write(&conf, "[site]\nhosts = [\"a.test\"]\n").expect("write");
    let out = run();
    assert!(out.status.success(), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

// Every command the site answers through its admin socket gets past the
// gate: with no site running, `wasp pictures sweep` says so, rather than
// calling `pictures` an unknown command.
#[cfg(all(unix, feature = "store-nex"))]
#[test]
fn pictures_sweep_is_a_command() {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!("wasp-cli-pictures-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .expect("dir");
    let conf = dir.join("wasp.conf");
    std::fs::write(&conf, "[site]\nhosts = [\"a.test\"]\n").expect("write");
    let mut run = Command::new(env!("CARGO_BIN_EXE_wasp"));
    run.args(["pictures", "sweep"])
        .env("WASP_CONFIG", &conf)
        .env("HOME", &dir);
    for (name, sub) in [
        ("WASP_DATA_DIR", "data"),
        ("WASP_STATE_DIR", "state"),
        ("WASP_LOGS_DIR", "logs"),
        ("WASP_CACHE_DIR", "cache"),
        ("WASP_TEMP_DIR", "tmp"),
        ("WASP_RUNTIME_DIR", "run"),
        ("WASP_CONFIG_DIR", "etc"),
    ] {
        run.env(name, dir.join(sub));
    }
    let out = run.output().expect("run wasp");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!said.contains("no command"), "{said}");
    assert!(said.contains("not swept"), "{said}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every way a key could be written out as text: hex both cases, base64
/// with and without padding, standard and URL-safe.
#[cfg(all(unix, feature = "store-nex"))]
fn renderings(key: &[u8]) -> Vec<Vec<u8>> {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let mut b64 = Vec::new();
    for chunk in key.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            b64.push(STD[(n >> (18 - 6 * i) & 63) as usize]);
        }
    }
    let url: Vec<u8> = b64
        .iter()
        .map(|c| match c {
            b'+' => b'-',
            b'/' => b'_',
            c => *c,
        })
        .collect();
    // The first 40 characters of each are enough to find any of them, padded
    // or not.
    vec![
        key.to_vec(),
        hex.as_bytes().to_vec(),
        hex.to_uppercase().into_bytes(),
        b64[..40].to_vec(),
        url[..40].to_vec(),
    ]
}

// `wasp secret export` and `wasp secret rotate` write the key to the export
// file and the secret file only: never to the terminal or a log. (Unix:
// a configuration file the test writes on Windows is refused for its
// inherited write access.)
#[cfg(all(unix, feature = "store-nex"))]
#[test]
fn the_master_secret_never_reaches_the_terminal_or_a_log() {
    let dir = std::env::temp_dir().join(format!("wasp-cli-secret-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let away = dir.join("away");
    for d in [&dir, &away] {
        std::fs::create_dir_all(d).expect("dir");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("700");
    }
    let conf = dir.join("wasp.conf");
    std::fs::write(&conf, "[site]\nhosts = [\"a.test\"]\n").expect("write");
    // A site's database, keyed from its master secret.
    let data = dir.join("data");
    let secret = data.join("gate.key");
    let first = wasp::secret::read_or_create(&secret).expect("secret");
    {
        let key = wasp::secret::derive(&first, wasp::secret::DATABASE_KEY).expect("key");
        let db = wasp::nex::NexDb::open_keyed(
            &data.join("nex"),
            std::time::Duration::from_secs(5),
            Some(&key),
        )
        .expect("database");
        db.close(std::time::Duration::from_secs(5)).expect("closed");
    }
    let run = |args: &[&str]| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_wasp"));
        run.args(args).env("WASP_CONFIG", &conf).env("HOME", &dir);
        for (name, sub) in [
            ("WASP_DATA_DIR", "data"),
            ("WASP_STATE_DIR", "state"),
            ("WASP_LOGS_DIR", "logs"),
            ("WASP_CACHE_DIR", "cache"),
            ("WASP_TEMP_DIR", "tmp"),
            ("WASP_RUNTIME_DIR", "run"),
            ("WASP_CONFIG_DIR", "etc"),
        ] {
            run.env(name, dir.join(sub));
        }
        run.output().expect("run wasp")
    };
    let mut said = Vec::new();
    for args in [
        &[
            "secret",
            "export",
            away.join("one.key").to_str().expect("utf-8"),
        ][..],
        &["secret", "rotate"],
        &[
            "secret",
            "export",
            away.join("two.key").to_str().expect("utf-8"),
        ],
        &["check"],
    ] {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        said.extend_from_slice(&out.stdout);
        said.extend_from_slice(&out.stderr);
    }
    let second = std::fs::read(&secret).expect("secret");
    assert_ne!(&second[..], &first[..], "rotated");
    assert_eq!(std::fs::read(away.join("two.key")).expect("export"), second);

    // Everything written outside the secret, its exports and the database.
    let mut texts = vec![said];
    for sub in ["state", "logs", "cache", "tmp", "run", "etc"] {
        let mut stack = vec![dir.join(sub)];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(bytes) = std::fs::read(&path) {
                    texts.push(bytes);
                }
            }
        }
    }
    let mut keys = vec![first.to_vec(), second.clone()];
    for master in [&first[..], &second[..]] {
        let master: [u8; 32] = master.try_into().expect("32 bytes");
        keys.push(
            wasp::secret::derive(&master, wasp::secret::DATABASE_KEY)
                .expect("key")
                .to_vec(),
        );
    }
    for key in &keys {
        for shown in renderings(key) {
            for text in &texts {
                assert!(
                    !text.windows(shown.len()).any(|w| w == &shown[..]),
                    "a key was written out: {}",
                    String::from_utf8_lossy(text)
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// After the move to the master secret, every command that opens the
// database from the command line opens it: none reaches for nex-db's own
// key file, which is gone.
#[cfg(all(unix, feature = "store-nex"))]
#[test]
fn every_command_that_opens_the_database_opens_it_after_the_move() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("wasp-cli-opens-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let away = dir.join("away");
    for d in [&dir, &away] {
        std::fs::create_dir_all(d).expect("dir");
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("700");
    }
    let conf = dir.join("wasp.conf");
    std::fs::write(
        &conf,
        "[site]\nhosts = [\"a.test\"]\n\n[content]\nstore = \"nex\"\n\n[auth]\nstore = \"nex\"\n",
    )
    .expect("write");
    let data = dir.join("data");
    let db_dir = data.join("nex");
    // A database from before: on its own key file, with an account.
    {
        let db = wasp::nex::NexDb::open(&db_dir).expect("a database as before");
        wasp::nex::NexAuth::new(db.clone())
            .ensure_account(
                "old@example.com",
                "a password from before it moved",
                &["member"],
            )
            .expect("account");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    assert!(db_dir.join("auth").join("keys").is_file());
    let pages = dir.join("import").join("pages");
    std::fs::create_dir_all(&pages).expect("pages");
    std::fs::write(
        pages.join("hello.md"),
        "title: Hello\n\nImported after the move.\n",
    )
    .expect("page");

    let run = |args: &[&str], new_password: Option<&str>| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_wasp"));
        run.args(args).env("WASP_CONFIG", &conf).env("HOME", &dir);
        for (name, sub) in [
            ("WASP_DATA_DIR", "data"),
            ("WASP_STATE_DIR", "state"),
            ("WASP_LOGS_DIR", "logs"),
            ("WASP_CACHE_DIR", "cache"),
            ("WASP_TEMP_DIR", "tmp"),
            ("WASP_RUNTIME_DIR", "run"),
            ("WASP_CONFIG_DIR", "etc"),
        ] {
            run.env(name, dir.join(sub));
        }
        if let Some(p) = new_password {
            run.env("WASP_NEW_PASSWORD", p);
        }
        let out = run.output().expect("run wasp");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!said.contains("root key"), "{args:?}: {said}");
        (out.status.code(), said)
    };
    let ok = |args: &[&str], new_password: Option<&str>| {
        let (code, said) = run(args, new_password);
        assert_eq!(code, Some(0), "{args:?}: {said}");
    };

    // The move, as `wasp upgrade` runs it.
    ok(&["db", "upgrade"], None);
    assert!(!db_dir.join("auth").join("keys").exists(), "moved");
    assert!(data.join("gate.key").is_file(), "the master secret");
    let new_password = "a new password after the move";
    ok(&["password", "old@example.com"], Some(new_password));
    ok(
        &["account", "email", "old@example.com", "new@example.com"],
        None,
    );
    let import = dir.join("import");
    ok(&["import", import.to_str().expect("utf-8")], None);
    ok(
        &[
            "secret",
            "export",
            away.join("one.key").to_str().expect("utf-8"),
        ],
        None,
    );
    ok(&["secret", "rotate"], None);
    ok(&["db", "upgrade"], None);

    // A backup of the moved database restores with the secret, and only
    // with it.
    let position = {
        let db = wasp::nex::NexDb::open_beside_secret(&db_dir).expect("open");
        let made = wasp::backup::make(&db, &dir.join("backups")).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
        made.position
    };
    let backups = dir.join("backups");
    let (code, said) = run(
        &[
            "restore",
            backups.to_str().expect("utf-8"),
            dir.join("bare").to_str().expect("utf-8"),
        ],
        None,
    );
    assert_ne!(code, Some(0), "restored without the secret: {said}");
    assert!(said.contains("--secret"), "{said}");
    let restored = dir.join("restored");
    let secret = data.join("gate.key");
    ok(
        &[
            "restore",
            backups.to_str().expect("utf-8"),
            restored.to_str().expect("utf-8"),
            "--secret",
            secret.to_str().expect("utf-8"),
        ],
        None,
    );

    // With the secret left in place: no copy beside the database, and it
    // opens with the key from the secret where it is. A secret from before
    // the rotation is refused, and leaves no database behind.
    let stale = dir.join("stale");
    let (code, said) = run(
        &[
            "restore",
            backups.to_str().expect("utf-8"),
            stale.to_str().expect("utf-8"),
            "--secret-in-place",
            away.join("one.key").to_str().expect("utf-8"),
        ],
        None,
    );
    assert_ne!(code, Some(0), "opened with the old secret: {said}");
    assert!(said.contains("did not open"), "{said}");
    assert!(!stale.join("nex").exists(), "{said}");
    assert!(!stale.join("gate.key").exists(), "{said}");
    let in_place = dir.join("in-place");
    ok(
        &[
            "restore",
            backups.to_str().expect("utf-8"),
            in_place.to_str().expect("utf-8"),
            "--secret-in-place",
            secret.to_str().expect("utf-8"),
        ],
        None,
    );
    assert!(!in_place.join("gate.key").exists(), "a copy of the secret");

    // In place but incomplete (a file the backup's marks name as missing)
    // is 65, as for any restore: a rehearsal that lacks files isn't a
    // success.
    let ended = backups.join("nex").join(wasp::backup::ENDED);
    std::fs::write(&ended, format!("{position}\nusers.originals/ab\n")).expect("ended");
    let (code, said) = run(
        &[
            "restore",
            backups.to_str().expect("utf-8"),
            dir.join("in-place-short").to_str().expect("utf-8"),
            "--secret-in-place",
            secret.to_str().expect("utf-8"),
        ],
        None,
    );
    assert_eq!(code, Some(65), "{said}");
    assert!(
        said.contains("missing, as the backup's marks say: users.originals/ab")
            && said.contains("in place but incomplete"),
        "{said}"
    );
    std::fs::remove_file(&ended).expect("unmark");
    {
        let master = wasp::secret::read(&secret).expect("secret");
        let key = wasp::secret::derive(&master, wasp::secret::DATABASE_KEY).expect("key");
        let db = wasp::nex::NexDb::open_keyed(&in_place.join("nex"), Duration::ZERO, Some(&*key))
            .expect("opens with the secret where it is");
        assert!(
            wasp::nex::NexAuth::new(db.clone())
                .sign_in("new@example.com", new_password)
                .expect("sign in")
                .is_some(),
            "in place"
        );
        db.close(Duration::from_secs(5)).expect("closed");
    }

    // Both open with the master secret, and the account signs in with what
    // the commands set.
    for d in [&db_dir, &restored.join("nex")] {
        let db = wasp::nex::NexDb::open_beside_secret(d).expect("opens with the secret");
        assert!(
            wasp::nex::NexAuth::new(db.clone())
                .sign_in("new@example.com", new_password)
                .expect("sign in")
                .is_some(),
            "{}",
            d.display()
        );
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// A check run from the command line waits while another process holds the
// backup folder's lock, as a backup pass of the running site does, and goes
// ahead once it lets go.
#[cfg(feature = "store-nex")]
#[test]
fn a_check_waits_for_a_backup_pass_in_another_process() {
    use std::io::{BufRead as _, BufReader};
    use std::process::Stdio;
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("wasp-cli-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let backups = dir.join("backups");
    {
        let db =
            wasp::nex::NexDb::open_keyed(&dir.join("nex"), Duration::ZERO, None).expect("open");
        wasp::nex::NexAuth::new(db.clone())
            .ensure_account("one@example.com", "a long password here", &["member"])
            .expect("account");
        wasp::backup::make(&db, &backups).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(backups.join(wasp::backup::LOCK))
        .expect("lock file");
    lock.lock().expect("held, as a pass holds it");
    let mut child = Command::new(env!("CARGO_BIN_EXE_wasp"))
        .args(["restore", "--verify"])
        .arg(&backups)
        .env("HOME", &dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run wasp");
    let mut stderr = BufReader::new(child.stderr.take().expect("stderr"));
    let mut said = String::new();
    loop {
        let mut line = String::new();
        let n = stderr.read_line(&mut line).expect("read");
        said.push_str(&line);
        assert!(n > 0, "wasp ended without waiting: {said}");
        if line.contains("a backup pass is writing") {
            break;
        }
    }
    assert!(child.try_wait().expect("state").is_none(), "still waiting");
    std::thread::sleep(Duration::from_millis(300));
    drop(lock);
    let out = child.wait_with_output().expect("wait");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut rest).expect("rest");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{said}{rest}{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("restores and opens"));
    let _ = std::fs::remove_dir_all(&dir);
}

// A check run under a strict umask (root's 077, say) makes the backup
// folder's lock file readable by every account, so the site's passes can
// still lock it.
#[cfg(all(unix, feature = "store-nex"))]
#[test]
fn a_check_under_a_strict_umask_leaves_a_lock_file_every_account_can_read() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("wasp-cli-umask-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let backups = dir.join("backups");
    {
        let db =
            wasp::nex::NexDb::open_keyed(&dir.join("nex"), Duration::ZERO, None).expect("open");
        wasp::nex::NexAuth::new(db.clone())
            .ensure_account("one@example.com", "a long password here", &["member"])
            .expect("account");
        wasp::backup::make(&db, &backups).expect("backup");
        db.close(Duration::from_secs(5)).expect("closed");
    }
    let lock = backups.join(wasp::backup::LOCK);
    let _ = std::fs::remove_file(&lock);
    let out = Command::new("sh")
        .arg("-c")
        .arg("umask 077 && exec \"$0\" restore --verify \"$1\"")
        .arg(env!("CARGO_BIN_EXE_wasp"))
        .arg(&backups)
        .env("HOME", &dir)
        .output()
        .expect("run wasp");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&lock).expect("made").permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    let _ = std::fs::remove_dir_all(&dir);
}
