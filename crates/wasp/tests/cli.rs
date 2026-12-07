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
