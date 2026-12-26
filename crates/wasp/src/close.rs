//! Closing the database inside the stop.
//!
//! [`CloseAtStop`] is a subsystem started before every other one, so it is
//! the last to stop: every other subsystem has stopped and let go of the
//! database by then. The stop's signal handling is still in place there.
//! Past it, the operating system's default action for a further SIGTERM
//! ends the process at once, and a host's service manager stopping the web
//! server sends one to every process left a moment after the front end asked
//! wasp to stop. A close after the stop could be cut off by it.
//!
//! When something still holds the database at the stop's deadline, the
//! close is left for after the stop ([`CloseState::after_run`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wasp_core::suite::lifecycle::{Deadline, Failure, Link, Subsystem};

use crate::nex::NexDb;

/// How long the close waits for the last other handles once it starts.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The subsystem that closes the database as the stop's last step. Start it
/// first.
pub struct CloseAtStop {
    state: Arc<CloseState>,
}

/// The database to close, shared by [`CloseAtStop`] and the end of the run.
pub struct CloseState {
    nex: Mutex<Option<NexDb>>,
    closed: AtomicBool,
}

impl CloseAtStop {
    /// Closes `nex`, if any, at the stop.
    #[must_use]
    pub fn new(nex: Option<NexDb>) -> CloseAtStop {
        CloseAtStop {
            state: Arc::new(CloseState {
                nex: Mutex::new(nex),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// The state to finish with after the run ([`CloseState::after_run`]).
    #[must_use]
    pub fn state(&self) -> Arc<CloseState> {
        Arc::clone(&self.state)
    }
}

impl CloseState {
    /// After the stop: when the database did not close in it, it is closed
    /// now, once everything else lets go of it, and a clean stop noted. A
    /// close the stop's deadline left running holds the lock: this waits for
    /// it, so the process never ends in the middle of it.
    pub fn after_run(&self) {
        let mut slot = self.nex.lock().unwrap_or_else(PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let Some(nex) = slot.take() else {
            return;
        };
        drop(slot);
        if close(nex) {
            crate::status::stopped();
        }
    }

    /// Whether the database closed cleanly in the stop.
    #[must_use]
    pub fn closed_in_the_stop(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Subsystem for CloseAtStop {
    fn name(&self) -> &str {
        "database"
    }

    fn start(&mut self, _link: &Link) -> Result<(), Failure> {
        Ok(())
    }

    fn stop(&mut self, deadline: Deadline) -> Result<(), Failure> {
        let mut slot = self
            .state
            .nex
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(nex) = slot.as_ref() else {
            return Ok(());
        };
        while nex.handles() > 0 && Instant::now() < deadline.instant() {
            std::thread::sleep(Duration::from_millis(20));
        }
        if nex.handles() > 0 {
            crate::errln!(
                "wasp: the database is still held by {} handle(s) at the end of the stop: it closes after it",
                nex.handles()
            );
            return Ok(());
        }
        if let Some(nex) = slot.take() {
            let closed = close(nex);
            if closed {
                // Nothing after this touches the database: a signal that
                // ends the process from here on loses nothing.
                crate::status::stopped();
            }
            self.state.closed.store(closed, Ordering::Release);
        }
        Ok(())
    }
}

/// Closes the database: its checkpoint means the next start replays
/// nothing. Said on standard error, which outlives the log. `false` when it
/// did not close.
fn close(nex: NexDb) -> bool {
    let began = Instant::now();
    match nex.close(CLOSE_WAIT) {
        Ok(()) => {
            crate::errln!(
                "wasp: the database closed cleanly ({} ms)",
                began.elapsed().as_millis()
            );
            true
        }
        Err(held) => {
            crate::errln!(
                "wasp: the database did not close: {held} handle(s) still held after the stop; the next start copies its folder and replays its log"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasp_core::suite::{Member, System};

    /// A subsystem whose stop fails, panics, or holds a handle to the
    /// database for a while.
    struct Other {
        name: &'static str,
        how: How,
        held: Option<NexDb>,
    }

    #[derive(Clone, Copy)]
    enum How {
        Fails,
        Panics,
        LetsGoAfter(Duration),
        KeepsIt,
    }

    impl Subsystem for Other {
        fn name(&self) -> &str {
            self.name
        }

        fn start(&mut self, _link: &Link) -> Result<(), Failure> {
            Ok(())
        }

        fn stop(&mut self, _deadline: Deadline) -> Result<(), Failure> {
            match self.how {
                How::Fails => Err(Failure::new("this stop fails")),
                How::Panics => panic!("this stop panics"),
                How::LetsGoAfter(wait) => {
                    std::thread::sleep(wait);
                    self.held = None;
                    Ok(())
                }
                How::KeepsIt => Ok(()),
            }
        }
    }

    fn system(dir: &std::path::Path, deadline: Duration) -> wasp_core::suite::Boot {
        System::builder("wasp-close-test")
            .portable(dir.join("root"))
            .shutdown_deadline(deadline)
            .process_wide(false)
            .crash_capture(false)
            .disable(Member::Signals)
            .boot()
            .unwrap_or_else(|e| panic!("boot: {e}"))
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wasp-close-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn a_stop_that_fails_or_panics_before_it_does_not_skip_the_close() {
        let dir = folder("panics");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let mut boot = system(&dir, Duration::from_secs(10));
        let closer = CloseAtStop::new(Some(db.clone()));
        let state = closer.state();
        boot.start(closer).expect("close");
        for (name, how) in [
            ("lets-go", How::LetsGoAfter(Duration::from_millis(200))),
            ("panics", How::Panics),
            ("fails", How::Fails),
        ] {
            boot.start(Other {
                name,
                how,
                held: Some(db.clone()),
            })
            .expect("other");
        }
        drop(db);
        let system = boot.ready().expect("ready");
        let _ = system.shutdown();
        // The panicking subsystem's handle went with its stop thread; the
        // failing one's with the subsystem itself, once stopped.
        assert!(state.closed_in_the_stop());
        assert!(dir.join("data/nex/CLOSED").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_handle_held_past_the_deadline_leaves_the_close_for_after_the_stop() {
        let dir = folder("held");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let kept = db.clone();
        let mut boot = system(&dir, Duration::from_secs(3));
        let closer = CloseAtStop::new(Some(db.clone()));
        let state = closer.state();
        boot.start(closer).expect("close");
        boot.start(Other {
            name: "keeps-it",
            how: How::KeepsIt,
            held: None,
        })
        .expect("other");
        drop(db);
        let system = boot.ready().expect("ready");
        let began = Instant::now();
        let _ = system.shutdown();
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{:?}",
            began.elapsed()
        );
        assert!(!state.closed_in_the_stop());
        assert!(!dir.join("data/nex/CLOSED").exists());
        // Let go later: the close after the stop takes it.
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(kept);
        });
        state.after_run();
        late.join().expect("join");
        assert!(dir.join("data/nex/CLOSED").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The site's files, each read slowly: a backup of many of them
    /// outlasts the stop's time for backups.
    struct Slow(Arc<crate::blob::LocalFiles>, Duration);

    impl crate::blob::ReadObjects for Slow {
        fn open(
            &self,
            name: &crate::blob::Name,
        ) -> Result<Option<Box<dyn crate::blob::ReadSeek>>, crate::blob::BlobError> {
            std::thread::sleep(self.1);
            self.0.open(name)
        }
        fn size(&self, name: &crate::blob::Name) -> Result<Option<u64>, crate::blob::BlobError> {
            self.0.size(name)
        }
        fn touched(
            &self,
            name: &crate::blob::Name,
        ) -> Result<Option<std::time::SystemTime>, crate::blob::BlobError> {
            self.0.touched(name)
        }
        fn list(&self) -> Result<Vec<crate::blob::Name>, crate::blob::BlobError> {
            self.0.list()
        }
        fn usage(&self) -> Result<crate::blob::BlobUsage, crate::blob::BlobError> {
            self.0.usage()
        }
        fn sealed(&self) -> Result<bool, crate::blob::BlobError> {
            self.0.sealed()
        }
    }

    impl crate::blob::Objects for Slow {
        fn create(&self) -> Result<Box<dyn crate::blob::Pending>, crate::blob::BlobError> {
            self.0.create()
        }
        fn touch(&self, name: &crate::blob::Name) -> Result<bool, crate::blob::BlobError> {
            self.0.touch(name)
        }
        fn delete(&self, name: &crate::blob::Name) -> Result<(), crate::blob::BlobError> {
            self.0.delete(name)
        }
        fn remove_untouched(
            &self,
            name: &crate::blob::Name,
            cutoff: std::time::SystemTime,
        ) -> Result<bool, crate::blob::BlobError> {
            self.0.remove_untouched(name, cutoff)
        }
        fn set_sealed(&self, sealed: bool) -> Result<(), crate::blob::BlobError> {
            self.0.set_sealed(sealed)
        }
    }

    /// A backup field in the status.
    fn field(name: &str) -> Option<u64> {
        crate::backup::status_fields()
            .into_iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }

    #[test]
    fn a_pass_cut_short_at_every_stop_is_no_failure_but_the_restore_age_keeps_growing() {
        use crate::blob::Objects as _;
        use std::io::Write as _;
        let _one = crate::backup::tests::VERIFYING
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let dir = folder("every-stop");
        let to = dir.join("backups");
        let none = crate::originals::OriginalStores::default();
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let site =
            Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("files"));
        let fast: crate::backup::Blobs = vec![("w".to_owned(), site.clone())];
        let slow: crate::backup::Blobs = vec![(
            "w".to_owned(),
            Arc::new(Slow(site.clone(), Duration::from_millis(100))),
        )];
        assert!(crate::backup::back_up_once(&db, &to, None, &fast, &none).finished);
        // That finished backup was three hours ago.
        let hours = Duration::from_secs(3 * 3600);
        std::fs::File::options()
            .write(true)
            .open(to.join("nex").join(crate::backup::GOOD))
            .expect("good mark")
            .set_modified(std::time::SystemTime::now() - hours)
            .expect("age it");
        let mut last = 0;
        for round in 0..3u32 {
            for i in 0..30u32 {
                let mut name = [9u8; 32];
                name[..4].copy_from_slice(&(round * 100 + i).to_le_bytes());
                let mut w = site.create().expect("create");
                w.write_all(&[2u8; 64]).expect("write");
                w.keep(&crate::blob::Name(name)).expect("keep");
            }
            // A stop that comes while it copies.
            let cut = crate::backup::Cut::default();
            cut.at(Instant::now() + Duration::from_millis(250));
            let pass = crate::backup::back_up_once_cut(&db, &to, None, &slow, &none, &cut);
            assert!(pass.cut_short, "round {round}: {:?}", pass.made);
            assert!(!pass.finished);
            assert!(to.join(crate::backup::RUNNING).exists());
            // The database's copy is fresh each time, the restore point is not.
            let copy = std::fs::metadata(to.join("nex/BACKUP"))
                .and_then(|m| m.modified())
                .expect("backup time");
            assert!(copy.elapsed().unwrap_or_default() < Duration::from_secs(60));
            assert_eq!(field("backup_failures"), Some(0), "round {round}");
            assert_eq!(field("backup_restore_cut_short"), Some(1));
            let age = field("backup_restore_age_s").expect("age");
            assert!(
                age >= hours.as_secs() && age >= last,
                "round {round}: {age} s"
            );
            last = age;
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Passenger shim's SIGKILL, `WASP_STOP_TIMEOUT` (20 s by default)
    /// after its SIGTERM.
    const SHIM_KILL: Duration = Duration::from_secs(20);

    #[test]
    fn a_backup_that_outlasts_the_stops_time_is_cut_short_and_the_database_closes_before_the_shims_kill()
     {
        use crate::blob::{Objects as _, ReadObjects as _};
        use std::io::Write as _;
        // Its passes count as failures and set the backup statistics the
        // backup tests read: one at a time with them.
        let _one = crate::backup::tests::VERIFYING
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let dir = folder("outlasts");
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("open");
        let site =
            Arc::new(crate::blob::LocalFiles::open(&dir.join("data/blobs/w")).expect("files"));
        // 100 ms a file: 400 files take 40 s, far past the 8 s backups get.
        let blobs: crate::backup::Blobs = vec![(
            "w".to_owned(),
            Arc::new(Slow(site.clone(), Duration::from_millis(100))),
        )];
        let settings = crate::backup::BackupSettings {
            path: dir.join("backups"),
            every: Duration::from_secs(3600),
            // Pruning is never held off for the tests that prune.
            prune_after_start: Duration::ZERO,
        };
        let mut boot = System::builder("wasp-close-test")
            .portable(dir.join("root"))
            .shutdown_deadline(crate::STOP_TIME)
            .member_reserve(crate::STOP_RESERVE)
            .process_wide(false)
            .crash_capture(false)
            .disable(Member::Signals)
            .boot()
            .unwrap_or_else(|e| panic!("boot: {e}"));
        let closer = CloseAtStop::new(Some(db.clone()));
        let state = closer.state();
        boot.start(closer).expect("close");
        // The start pass has no files to copy, so it ends at once.
        boot.start(crate::backup::Backups::new(settings, db.clone()).with_blobs(blobs.clone()))
            .expect("backups");
        drop(db);
        let system = boot.ready().expect("ready");
        assert!(
            !dir.join("backups/BACKUP-RUNNING").exists(),
            "the start pass finished"
        );
        for i in 0..400u32 {
            let mut name = [7u8; 32];
            name[..4].copy_from_slice(&i.to_le_bytes());
            let mut w = site.create().expect("create");
            w.write_all(&[1u8; 64]).expect("write");
            w.keep(&crate::blob::Name(name)).expect("keep");
        }
        // The stop's own pass copies them, slowly, until it is cut short.
        let began = Instant::now();
        let _ = system.shutdown();
        let took = began.elapsed();
        assert!(
            dir.join("data/nex/CLOSED").exists(),
            "closed after {took:?}"
        );
        assert!(state.closed_in_the_stop(), "closed in the stop");
        assert!(took < crate::STOP_TIME, "the stop took {took:?}");
        assert!(took < SHIM_KILL);
        // It was cut short: its running mark stays, and some files wait.
        assert!(
            took > Duration::from_secs(7),
            "the pass ran until its time: {took:?}"
        );
        assert!(dir.join("backups/BACKUP-RUNNING").exists(), "cut short");
        // Cut short by the stop is not a failure.
        let failures = crate::backup::status_fields()
            .into_iter()
            .find(|(k, _)| *k == "backup_failures")
            .map(|(_, v)| v);
        assert_eq!(failures, Some(0));
        // But the status shows it: a restore goes to the start pass, as
        // old as the stop took at least.
        assert_eq!(field("backup_restore_cut_short"), Some(1));
        assert!(field("backup_restore_age_s").is_some_and(|age| age >= 7));
        let copied = crate::blob::LocalFiles::open(&dir.join("backups/blobs/w"))
            .expect("copy")
            .list()
            .expect("list")
            .len();
        assert!(copied > 0 && copied < 400, "{copied} files copied");
        // The next pass, after a start, finishes what it left.
        let db = NexDb::open_keyed(&dir.join("data/nex"), Duration::ZERO, None).expect("reopen");
        let fast: crate::backup::Blobs = vec![("w".to_owned(), site.clone())];
        let pass = crate::backup::back_up_once(
            &db,
            &dir.join("backups"),
            None,
            &fast,
            &crate::originals::OriginalStores::default(),
        );
        assert!(pass.finished, "{:?}", pass.made.err());
        assert!(!dir.join("backups/BACKUP-RUNNING").exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
