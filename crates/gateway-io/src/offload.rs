//! The gateway's pools: a few threads that answer the requests whose route
//! is marked `WorkClass::Cpu` (password hashing), and a pool for the routes
//! marked `WorkClass::Io` (saves that wait on the database), so the
//! reactor worker that holds the connection goes straight back to its other
//! connections, and a burst of one kind never takes the other's threads.
//!
//! The queue is bounded: a request is placed only after a place in the queue
//! is reserved, and a full queue is answered 503 on the worker instead.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};

/// One request's work on a pool thread.
pub(crate) type Job = Box<dyn FnOnce() + Send + 'static>;

/// Requests that may wait per thread.
pub const QUEUE_PER_THREAD: usize = 16;

/// The pool. Its threads end when the last handle on the pool is gone (the
/// queue closes); they are never joined, so a job that drops the last handle
/// cannot wait on itself.
pub(crate) struct CpuPool {
    tx: Mutex<Sender<Job>>,
    /// Jobs placed and not finished (queued or running).
    pending: Arc<AtomicUsize>,
    cap: usize,
}

impl std::fmt::Debug for CpuPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CpuPool")
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

/// A place in the queue, given back if no job takes it.
pub(crate) struct Place<'a> {
    pool: &'a CpuPool,
    used: bool,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        if !self.used {
            self.pool.pending.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Place<'_> {
    /// Places `job` in the queue.
    pub(crate) fn submit(mut self, job: Job) -> Result<(), Job> {
        let sent = self
            .pool
            .tx
            .lock()
            .map_err(|_| ())
            .and_then(|tx| tx.send(job).map_err(|e| drop(e.0)));
        match sent {
            Ok(()) => {
                self.used = true;
                Ok(())
            }
            // The pool is gone (only while the process stops): nothing ran.
            Err(()) => Err(Box::new(|| {})),
        }
    }
}

impl CpuPool {
    /// `threads` threads named `<name>-<n>`, with room for
    /// `queue` × [`QUEUE_PER_THREAD`] requests placed and not finished;
    /// `None` for no threads.
    pub(crate) fn start(
        threads: u16,
        queue: u16,
        name: &str,
    ) -> std::io::Result<Option<Arc<CpuPool>>> {
        if threads == 0 {
            return Ok(None);
        }
        let (tx, rx) = channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        let pending = Arc::new(AtomicUsize::new(0));
        for n in 0..threads {
            let rx = Arc::clone(&rx);
            let pending = Arc::clone(&pending);
            std::thread::Builder::new()
                .name(format!("{name}-{n}"))
                .spawn(move || work(&rx, &pending))?;
        }
        Ok(Some(Arc::new(CpuPool {
            tx: Mutex::new(tx),
            pending,
            cap: usize::from(queue.max(threads)) * QUEUE_PER_THREAD,
        })))
    }

    /// A place in the queue, or `None` when it is full.
    pub(crate) fn reserve(&self) -> Option<Place<'_>> {
        let mut n = self.pending.load(Ordering::Acquire);
        loop {
            if n >= self.cap {
                return None;
            }
            match self
                .pending
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(Place {
                        pool: self,
                        used: false,
                    });
                }
                Err(now) => n = now,
            }
        }
    }

    /// Jobs placed and not finished.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }
}

/// What a job is, for the shared budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Password checks and other CPU-bound routes.
    Cpu = 0,
    /// Saves and deletes.
    Io = 1,
}

/// One budget of jobs running at once, shared by both pools: as many as
/// `gateway.cpu_threads`, the same CPU a single pool took, so page views
/// on the workers keep what they had. Jobs take places in the order they
/// arrived, whatever their kind, as one queue did, except that a save goes
/// first when no save is under way, so a burst of sign-ins never stops
/// saves. A job already running always finishes.
#[derive(Debug)]
pub(crate) struct Budget {
    state: Mutex<BudgetState>,
    freed: Condvar,
    total: usize,
    /// How long jobs waited and ran.
    times: Arc<crate::observe::SlowWork>,
}

#[derive(Debug, Default)]
struct BudgetState {
    running: usize,
    /// Saves running now.
    saves: usize,
    /// The next arrival's turn.
    next: u64,
    /// Turns of jobs waiting for a place, oldest first.
    queue: std::collections::BTreeSet<u64>,
    /// Turns of saves waiting for a place, oldest first.
    queued_saves: std::collections::BTreeSet<u64>,
}

/// A place in the budget, given back when dropped.
pub(crate) struct Running<'a>(&'a Budget, Kind, std::time::Instant);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let ran = self.2.elapsed();
        match self.1 {
            Kind::Cpu => self.0.times.cpu_run.record(ran),
            Kind::Io => self.0.times.io_run.record(ran),
        }
        if let Ok(mut st) = self.0.state.lock() {
            st.running = st.running.saturating_sub(1);
            if self.1 == Kind::Io {
                st.saves = st.saves.saturating_sub(1);
            }
        }
        self.0.freed.notify_all();
    }
}

impl Budget {
    /// Up to `total` jobs at once (at least one), timed into `times`.
    pub(crate) fn new(total: usize, times: Arc<crate::observe::SlowWork>) -> Budget {
        Budget {
            state: Mutex::new(BudgetState::default()),
            freed: Condvar::new(),
            total: total.max(1),
            times,
        }
    }

    /// Waits for a place to run one job of `kind`, handed to its pool at
    /// `queued`; `None` when `give_up` says nobody waits for it any more
    /// (checked at least every 10 ms).
    pub(crate) fn start(
        &self,
        kind: Kind,
        queued: std::time::Instant,
        give_up: &dyn Fn() -> bool,
    ) -> Option<Running<'_>> {
        let mut st = self.state.lock().ok()?;
        let turn = st.next;
        st.next += 1;
        st.queue.insert(turn);
        if kind == Kind::Io {
            st.queued_saves.insert(turn);
        }
        loop {
            let first = st.queue.first() == Some(&turn);
            // With no save under way, the oldest waiting save goes first.
            let floor = kind == Kind::Io && st.saves == 0 && st.queued_saves.first() == Some(&turn);
            if st.running < self.total && (first || floor) {
                st.queue.remove(&turn);
                st.queued_saves.remove(&turn);
                st.running += 1;
                if kind == Kind::Io {
                    st.saves += 1;
                }
                drop(st);
                // The next in line may fit in a place still free.
                self.freed.notify_all();
                let now = std::time::Instant::now();
                match kind {
                    Kind::Cpu => self.times.cpu_wait.record(now - queued),
                    Kind::Io => self.times.io_wait.record(now - queued),
                }
                return Some(Running(self, kind, now));
            }
            if give_up() {
                st.queue.remove(&turn);
                st.queued_saves.remove(&turn);
                drop(st);
                // A job behind this one may go now.
                self.freed.notify_all();
                return None;
            }
            st = self
                .freed
                .wait_timeout(st, std::time::Duration::from_millis(10))
                .ok()?
                .0;
        }
    }
}

/// A pool thread: one job at a time until the queue closes. A job that
/// panics is caught, so the thread and its place in the count survive.
fn work(rx: &Mutex<Receiver<Job>>, pending: &AtomicUsize) {
    loop {
        let job = match rx.lock() {
            Ok(rx) => rx.recv(),
            Err(_) => return,
        };
        let Ok(job) = job else {
            return;
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        pending.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::{Budget, Kind};

    #[test]
    fn both_kinds_share_one_budget() {
        let b = Budget::new(2, Default::default());
        let one = b
            .start(Kind::Io, std::time::Instant::now(), &|| false)
            .expect("free");
        let two = b
            .start(Kind::Cpu, std::time::Instant::now(), &|| false)
            .expect("free");
        assert!(
            b.start(Kind::Io, std::time::Instant::now(), &|| true)
                .is_none(),
            "full: never a third"
        );
        drop(one);
        assert!(
            b.start(Kind::Io, std::time::Instant::now(), &|| false)
                .is_some(),
            "a place came back"
        );
        drop(two);
    }

    #[test]
    fn one_kind_alone_uses_the_whole_budget() {
        let b = Budget::new(4, Default::default());
        // No sign-ins waiting: saves take every place at once.
        let saves: Vec<_> = (0..4)
            .map(|_| {
                b.start(Kind::Io, std::time::Instant::now(), &|| false)
                    .expect("a free place")
            })
            .collect();
        assert!(
            b.start(Kind::Io, std::time::Instant::now(), &|| true)
                .is_none(),
            "never past the budget"
        );
        drop(saves);
        let checks: Vec<_> = (0..4)
            .map(|_| {
                b.start(Kind::Cpu, std::time::Instant::now(), &|| false)
                    .expect("a free place")
            })
            .collect();
        assert_eq!(checks.len(), 4);
    }

    #[test]
    fn many_short_jobs_all_finish_within_the_budget() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        const TOTAL: usize = 3;
        let b = Arc::new(Budget::new(TOTAL, Default::default()));
        let now = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));
        let hs: Vec<_> = (0..16)
            .map(|t| {
                let (b, now, most, done) = (
                    Arc::clone(&b),
                    Arc::clone(&now),
                    Arc::clone(&most),
                    Arc::clone(&done),
                );
                std::thread::spawn(move || {
                    let kind = if t % 2 == 0 { Kind::Io } else { Kind::Cpu };
                    for i in 0..400 {
                        let _r = b
                            .start(kind, std::time::Instant::now(), &|| false)
                            .expect("runs");
                        let n = now.fetch_add(1, Ordering::AcqRel) + 1;
                        most.fetch_max(n, Ordering::AcqRel);
                        if i % 50 == 0 {
                            std::thread::sleep(std::time::Duration::from_micros(200));
                        } else {
                            std::thread::yield_now();
                        }
                        now.fetch_sub(1, Ordering::AcqRel);
                        done.fetch_add(1, Ordering::AcqRel);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().expect("no job lost");
        }
        assert_eq!(done.load(Ordering::Acquire), 16 * 400);
        assert!(most.load(Ordering::Acquire) <= TOTAL, "past the budget");
        assert_eq!(b.state.lock().unwrap().running, 0);
        let times = b.times.summary();
        assert_eq!(times.cpu_run.count + times.io_run.count, 16 * 400);
        assert_eq!(
            times.cpu_wait.count, times.cpu_run.count,
            "each job timed once"
        );
    }

    /// Puts a job of `kind` in line as if it waited; returns its turn.
    fn fake_waiter(b: &Budget, kind: Kind) -> u64 {
        let mut st = b.state.lock().unwrap();
        let turn = st.next;
        st.next += 1;
        st.queue.insert(turn);
        if kind == Kind::Io {
            st.queued_saves.insert(turn);
        }
        turn
    }

    fn drop_waiter(b: &Budget, turn: u64) {
        let mut st = b.state.lock().unwrap();
        st.queue.remove(&turn);
        st.queued_saves.remove(&turn);
    }

    #[test]
    fn jobs_take_places_in_the_order_they_came() {
        let now = std::time::Instant::now;
        let b = Budget::new(1, Default::default());
        let save = b.start(Kind::Io, now(), &|| false).expect("free");
        let check = fake_waiter(&b, Kind::Cpu);
        drop(save);
        // A save that came after the sign-in still goes first: no save
        // is under way.
        let floor = b.start(Kind::Io, now(), &|| true);
        assert!(floor.is_some(), "with no save under way a save goes first");
        // A sign-in that came after a waiting sign-in waits its turn.
        assert!(
            b.start(Kind::Cpu, now(), &|| true).is_none(),
            "full, and behind the earlier sign-in"
        );
        drop(floor);
        assert!(
            b.start(Kind::Cpu, now(), &|| true).is_none(),
            "a place is free, but the earlier sign-in is first"
        );
        drop_waiter(&b, check);
        assert!(b.start(Kind::Cpu, now(), &|| true).is_some());
        let st = b.state.lock().unwrap();
        assert_eq!((st.running, st.saves, st.queue.len()), (0, 0, 0));
    }

    #[test]
    fn a_save_waits_its_turn_while_another_save_runs() {
        let now = std::time::Instant::now;
        let b = Budget::new(2, Default::default());
        let save = b.start(Kind::Io, now(), &|| false).expect("free");
        let check = fake_waiter(&b, Kind::Cpu);
        assert!(
            b.start(Kind::Io, now(), &|| true).is_none(),
            "a place is free, but a save runs and the sign-in came first"
        );
        drop_waiter(&b, check);
        let second = b.start(Kind::Io, now(), &|| true);
        assert!(second.is_some(), "first in line now");
        drop((save, second));
        let st = b.state.lock().unwrap();
        assert_eq!((st.running, st.saves, st.queue.len()), (0, 0, 0));
    }

    #[test]
    fn a_sign_in_queued_behind_a_save_waits_for_it() {
        use std::sync::Arc;
        let now = std::time::Instant::now;
        let b = Arc::new(Budget::new(1, Default::default()));
        let check = b.start(Kind::Cpu, now(), &|| false).expect("free");
        let save = fake_waiter(&b, Kind::Io);
        drop(check);
        assert!(
            b.start(Kind::Cpu, now(), &|| true).is_none(),
            "the save came first"
        );
        drop_waiter(&b, save);
        assert!(b.start(Kind::Cpu, now(), &|| true).is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn the_queue_is_bounded_and_places_come_back() {
        let pool = CpuPool::start(1, 1, "gateway-cpu")
            .expect("start")
            .expect("a pool");
        let (hold, wait) = std::sync::mpsc::channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        // Fill every place: the first job blocks the thread.
        for _ in 0..QUEUE_PER_THREAD {
            let place = pool.reserve().expect("room");
            let wait = Arc::clone(&wait);
            place
                .submit(Box::new(move || {
                    let _ = wait.lock().map(|w| w.recv_timeout(Duration::from_secs(5)));
                }))
                .map_err(|_| ())
                .expect("placed");
        }
        assert!(pool.reserve().is_none(), "full");
        // A place reserved and not used comes back.
        for _ in 0..QUEUE_PER_THREAD {
            let _ = hold.send(());
        }
        let t = Instant::now();
        while pool.pending() > 0 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(pool.pending(), 0);
        drop(pool.reserve().expect("room again"));
        assert_eq!(pool.pending(), 0, "an unused place is given back");
        // A panicking job leaves the thread working.
        let (done, got) = std::sync::mpsc::channel();
        pool.reserve()
            .expect("room")
            .submit(Box::new(|| panic!("a handler panicked")))
            .map_err(|_| ())
            .expect("placed");
        pool.reserve()
            .expect("room")
            .submit(Box::new(move || {
                let _ = done.send(());
            }))
            .map_err(|_| ())
            .expect("placed");
        assert!(got.recv_timeout(Duration::from_secs(5)).is_ok());
        assert!(CpuPool::start(0, 0, "gateway-cpu").expect("none").is_none());
    }
}
