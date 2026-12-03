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
