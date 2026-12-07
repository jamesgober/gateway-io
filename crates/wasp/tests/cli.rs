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
