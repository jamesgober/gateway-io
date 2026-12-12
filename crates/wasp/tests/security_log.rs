//! A site that logs at warn (the usual level in production) still records
//! every theft detection and every session or device taken away: the
//! database's `rotated_token_reused` and the like reach the log at warn,
//! while routine device lines stay at info and so stay out. Its own test
//! binary: events go to one place per process.

#![cfg(feature = "store-nex")]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nex_db::{AccountId, Observer, SecurityEvent};
use wasp_core::suite::System;

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn find_log(dir: &Path) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_log(&path) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|n| n == "wasp.log") {
            return Some(path);
        }
    }
    None
}

fn log_text(root: &Path) -> String {
    find_log(root)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default()
}

#[test]
fn a_warn_level_log_records_theft_detections_and_sessions_taken_away() {
    let root = std::env::temp_dir().join(format!(
        "wasp-security-log-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    // The audit file goes in the data folder.
    std::fs::create_dir_all(root.join("data")).expect("temp dir");
    let _clean = TempDir(root.clone());
    let boot = System::builder("wasp")
        .portable(&root)
        .config_str("[log]\nlevel = \"warn\"\nstderr = false\nfile = true\n")
        .single_instance(false)
        .boot()
        .expect("boot");
    wasp::events::connect(boot.foundation());

    let account = AccountId::from_bytes([7; 16]);
    wasp::events::StoreEvents.on_security_event(&SecurityEvent::RotatedTokenReused { account });
    wasp::events::StoreEvents.on_security_event(&SecurityEvent::RevokedSessionPresented);
    wasp::events::audit(
        "users",
        "ann@example.com",
        "signed_out_everywhere",
        "ann@example.com",
    );
    wasp::events::audit_with(
        "users",
        "operator",
        "device_removed",
        "ann@example.com",
        "0123456789abcdef0123456789abcdef",
    );
    // Routine: at info, so not in a warn-level log.
    wasp::events::audit_with(
        "users",
        "ann@example.com",
        "device_bound",
        "ann@example.com",
        "a new device, at sign-in",
    );
    wasp::events::audit_with(
        "users",
        "ann@example.com",
        "device_unbound",
        "ann@example.com",
        "signed in without a device key from this browser",
    );

    let wanted = [
        "rotated_token_reused",
        "revoked_session_presented",
        "signed_out_everywhere",
        "device_removed",
    ];
    let deadline = Instant::now() + Duration::from_secs(20);
    // The log file is written through a buffer: flushed on each look.
    let read = || {
        let _ = boot.foundation().log().flush();
        log_text(&root)
    };
    let mut text = read();
    while !wanted.iter().all(|w| text.contains(w)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        text = read();
    }
    // The routine lines were sent last: a moment more for them, had they
    // been logged.
    std::thread::sleep(Duration::from_millis(200));
    text = read();
    for w in wanted {
        assert!(text.contains(w), "a warn-level log has no {w}:\n{text}");
    }
    assert!(
        !text.contains("not kept"),
        "the audit file kept every line:\n{text}"
    );
    assert!(
        !text.contains("\"action\":\"device_bound\""),
        "device_bound is routine, at info:\n{text}"
    );
    assert!(
        !text.contains("\"action\":\"device_unbound\""),
        "device_unbound is routine, at info:\n{text}"
    );
    // And the audit file has each action, whatever the log's level.
    let audit = std::fs::read_to_string(root.join("data").join("audit.log")).unwrap_or_default();
    for a in [
        "signed_out_everywhere",
        "device_removed",
        "device_bound",
        "device_unbound",
    ] {
        assert!(audit.contains(a), "the audit file has no {a}:\n{audit}");
    }
}

#[test]
fn the_levels_of_security_events_and_audit_actions() {
    assert!(wasp::events::security_warns("rotated_token_reused"));
    assert!(wasp::events::security_warns("revoked_session_presented"));
    assert!(wasp::events::security_warns("locked_out"));
    assert!(wasp::events::security_warns("other"));
    assert!(!wasp::events::security_warns("sign_in_failed"));
    for a in [
        "signed_out_everywhere",
        "session_revoked",
        "other_sessions_revoked",
        "devices_forgotten",
        "device_removed",
        "device_proof_failed",
    ] {
        assert!(wasp::events::audit_warns(a), "{a}");
    }
    for a in [
        "device_bound",
        "device_unbound",
        "sign_in_failed",
        "password_changed",
    ] {
        assert!(!wasp::events::audit_warns(a), "{a}");
    }
}
