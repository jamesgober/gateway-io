//! Dropping big things off the path that made them: the content and search
//! index a publish replaces are freed on a thread of their own, so a save
//! doesn't wait for it. At most one waits for that thread; when one is
//! already waiting, the next is freed where it is, so memory can't pile up
//! under a burst of publishes.

use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};

/// Something to free.
type Old = Box<dyn Send>;

/// A thread that frees what it is handed, with room for one waiting.
pub(crate) struct Dropper {
    tx: Option<SyncSender<Old>>,
}

impl Dropper {
    /// A dropper with its thread named `name`; one that frees everything
    /// inline when the thread can't start.
    pub(crate) fn new(name: &str) -> Dropper {
        let (tx, rx): (SyncSender<Old>, Receiver<Old>) = sync_channel(1);
        let started = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                for old in rx {
                    drop(old);
                }
            });
        Dropper {
            tx: started.is_ok().then_some(tx),
        }
    }

    /// Frees `old` on the thread, or here when one already waits there;
    /// whether it went to the thread.
    pub(crate) fn later(&self, old: Old) -> bool {
        let Some(tx) = &self.tx else {
            drop(old);
            return false;
        };
        match tx.try_send(old) {
            Ok(()) => true,
            Err(TrySendError::Full(old) | TrySendError::Disconnected(old)) => {
                drop(old);
                false
            }
        }
    }
}

/// The process's dropper for what a publish replaces.
pub(crate) fn publishes() -> &'static Dropper {
    static ONE: OnceLock<Dropper> = OnceLock::new();
    ONE.get_or_init(|| Dropper::new("wasp-drop"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Sender, channel};
    use std::sync::{Arc, Mutex};

    /// Tells when its drop starts, then waits to be let go.
    struct Slow {
        started: Sender<()>,
        go: Arc<Mutex<()>>,
    }

    impl Drop for Slow {
        fn drop(&mut self) {
            let _ = self.started.send(());
            drop(self.go.lock());
        }
    }

    #[test]
    fn at_most_one_waits_and_the_rest_are_freed_inline() {
        let d = Dropper::new("wasp-drop-test");
        let go = Arc::new(Mutex::new(()));
        let held = go.lock().unwrap();
        let (started_tx, started) = channel();
        let slow = || -> Old {
            Box::new(Slow {
                started: started_tx.clone(),
                go: Arc::clone(&go),
            })
        };
        assert!(d.later(slow()), "the first goes to the thread");
        started.recv().unwrap(); // the thread is freeing it, stuck
        assert!(d.later(slow()), "one may wait");
        // A third would wait too: it is freed here instead, at once.
        let (tx, here) = channel();
        assert!(!d.later(Box::new(Slow {
            started: tx,
            go: Arc::new(Mutex::new(())),
        })));
        here.try_recv().expect("freed inline");
        drop(held);
        started.recv().unwrap(); // the waiting one is freed in turn
    }

    #[test]
    fn everything_handed_over_is_freed() {
        let d = Dropper::new("wasp-drop-test");
        let counted = Arc::new(());
        for _ in 0..1_000 {
            d.later(Box::new(Arc::clone(&counted)));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while Arc::strong_count(&counted) > 1 {
            assert!(std::time::Instant::now() < deadline, "not freed");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}
