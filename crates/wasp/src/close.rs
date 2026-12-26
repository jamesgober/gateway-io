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
}
