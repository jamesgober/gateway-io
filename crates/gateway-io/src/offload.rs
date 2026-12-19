//! The gateway's pools: a few threads that answer the requests whose route
//! is marked `WorkClass::Cpu` (password hashing), and a pool for the routes
//! marked `WorkClass::Io` (saves that wait on the database), so the
//! reactor worker that holds the connection goes straight back to its other
//! connections, and a burst of one kind never takes the other's threads.
//!
//! The queue is bounded: a request is placed only after a place in the queue
//! is reserved, and a full queue is answered 503 on the worker instead.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
/// on the workers keep what they had. Each kind keeps its own queue. A
/// waiting password check goes first, since it is short and someone is
/// waiting at the sign-in form, but one save at a time always runs, so a
/// burst of sign-ins never stops saves. A job already running always
/// finishes.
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
    waiting: [usize; 2],
    /// Jobs taking a place again after a wait (see [`step_aside`]).
    resuming: usize,
    /// Saves started and not yet finished, holding a place or not.
    started_saves: usize,
}

/// A place in the budget, given back when dropped (unless the job stepped
/// aside and never came back: its place was given back then).
pub(crate) struct Running {
    budget: Arc<Budget>,
    kind: Kind,
    began: std::time::Instant,
    /// Set while the job holds no place (see [`step_aside`]).
    aside: Arc<AtomicBool>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let ran = self.began.elapsed();
        match self.kind {
            Kind::Cpu => self.budget.times.cpu_run.record(ran),
            Kind::Io => self.budget.times.io_run.record(ran),
        }
        let holds = !self.aside.swap(true, Ordering::AcqRel);
        self.budget.finish(self.kind, holds);
        let _ = HELD.try_with(|h| {
            let mut h = h.borrow_mut();
            if h.as_ref()
                .is_some_and(|x| Arc::ptr_eq(&x.aside, &self.aside))
            {
                *h = None;
            }
        });
    }
}

/// The job this pool thread runs now, for [`step_aside`].
struct Held {
    budget: Arc<Budget>,
    kind: Kind,
    aside: Arc<AtomicBool>,
}

thread_local! {
    static HELD: std::cell::RefCell<Option<Held>> = const { std::cell::RefCell::new(None) };
}

/// Gives this job's place in the shared budget back while it waits on
/// something that uses no CPU, such as a lock another save holds while it
/// publishes, so a sign-in or another save can run meanwhile. Call
/// [`StepAside::resume`] once the wait is over and CPU work follows: it
/// takes a place again, ahead of jobs that have not started. Dropped
/// without `resume`, the rest of the job runs outside the budget, which
/// suits a job that only has its short reply left. Does nothing outside a
/// gateway pool thread.
#[doc(hidden)]
#[must_use = "resume once the wait is over"]
pub fn step_aside() -> StepAside {
    let held = HELD
        .try_with(|h| {
            h.borrow()
                .as_ref()
                .map(|x| (Arc::clone(&x.budget), x.kind, Arc::clone(&x.aside)))
        })
        .ok()
        .flatten();
    match held {
        Some((budget, kind, aside)) if !aside.swap(true, Ordering::AcqRel) => {
            budget.release(kind);
            StepAside(Some((budget, kind, aside)))
        }
        _ => StepAside(None),
    }
}

/// A job out of the budget for a wait; see [`step_aside`].
#[doc(hidden)]
#[derive(Debug)]
pub struct StepAside(Option<(Arc<Budget>, Kind, Arc<AtomicBool>)>);

impl StepAside {
    /// Takes a place in the budget again, waiting for one if all are taken.
    pub fn resume(mut self) {
        if let Some((budget, kind, aside)) = self.0.take() {
            budget.retake(kind);
            aside.store(false, Ordering::Release);
        }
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
    /// (checked at least every 10 ms). The place is this thread's job's,
    /// for [`step_aside`].
    pub(crate) fn start(
        self: &Arc<Self>,
        kind: Kind,
        queued: std::time::Instant,
        give_up: &dyn Fn() -> bool,
    ) -> Option<Running> {
        let me = kind as usize;
        let mut st = self.state.lock().ok()?;
        st.waiting[me] += 1;
        loop {
            let free = st.running < self.total;
            let go = match kind {
                // A save coming back from a wait while no save runs holds
                // the lock the other saves wait on: it goes first.
                Kind::Cpu => free && !(st.resuming > 0 && st.saves == 0),
                // Behind a waiting password check, unless no save is under
                // way (a save waiting aside still counts), and behind saves
                // coming back from a wait.
                Kind::Io => {
                    free && st.resuming == 0
                        && (st.waiting[Kind::Cpu as usize] == 0 || st.started_saves == 0)
                }
            };
            if go {
                st.waiting[me] -= 1;
                st.running += 1;
                if kind == Kind::Io {
                    st.saves += 1;
                    st.started_saves += 1;
                }
                drop(st);
                let now = std::time::Instant::now();
                match kind {
                    Kind::Cpu => self.times.cpu_wait.record(now - queued),
                    Kind::Io => self.times.io_wait.record(now - queued),
                }
                let aside = Arc::new(AtomicBool::new(false));
                let _ = HELD.try_with(|h| {
                    *h.borrow_mut() = Some(Held {
                        budget: Arc::clone(self),
                        kind,
                        aside: Arc::clone(&aside),
                    });
                });
                return Some(Running {
                    budget: Arc::clone(self),
                    kind,
                    began: now,
                    aside,
                });
            }
            if give_up() {
                st.waiting[me] -= 1;
                drop(st);
                // A save may have been held back by this check.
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

    /// A job is done: gives its place back if it still holds one.
    fn finish(&self, kind: Kind, holds: bool) {
        if let Ok(mut st) = self.state.lock() {
            if holds {
                st.running = st.running.saturating_sub(1);
            }
            if kind == Kind::Io {
                if holds {
                    st.saves = st.saves.saturating_sub(1);
                }
                st.started_saves = st.started_saves.saturating_sub(1);
            }
        }
        self.freed.notify_all();
    }

    /// Gives one running job's place back.
    fn release(&self, kind: Kind) {
        if let Ok(mut st) = self.state.lock() {
            st.running = st.running.saturating_sub(1);
            if kind == Kind::Io {
                st.saves = st.saves.saturating_sub(1);
            }
        }
        self.freed.notify_all();
    }

    /// Takes a place again for a job that stepped aside: ahead of saves
    /// not yet started, behind a waiting password check unless no save
    /// runs. Never gives up, since the job already runs.
    fn retake(&self, kind: Kind) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        st.resuming += 1;
        loop {
            let free = st.running < self.total;
            let go = match kind {
                Kind::Cpu => free,
                Kind::Io => free && (st.waiting[Kind::Cpu as usize] == 0 || st.saves == 0),
            };
            if go {
                break;
            }
            st = match self
                .freed
                .wait_timeout(st, std::time::Duration::from_millis(10))
            {
                Ok(r) => r.0,
                Err(_) => return,
            };
        }
        st.resuming -= 1;
        st.running += 1;
        if kind == Kind::Io {
            st.saves += 1;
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
    use super::{Budget, BudgetState, Kind};

    #[test]
    fn both_kinds_share_one_budget() {
        let b = std::sync::Arc::new(Budget::new(2, Default::default()));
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
        let b = std::sync::Arc::new(Budget::new(4, Default::default()));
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

    #[test]
    fn a_waiting_sign_in_goes_first_and_a_save_still_moves() {
        let b = std::sync::Arc::new(Budget::new(2, Default::default()));
        let save = b
            .start(Kind::Io, std::time::Instant::now(), &|| false)
            .expect("free");
        let check = b
            .start(Kind::Cpu, std::time::Instant::now(), &|| false)
            .expect("free");
        // Full. A sign-in now waits; a save behind it is held back
        // while a save already runs.
        std::thread::scope(|s| {
            let waiting = s.spawn(|| {
                b.start(Kind::Cpu, std::time::Instant::now(), &|| false)
                    .map(|_| ())
            });
            while b.state.lock().unwrap().waiting[Kind::Cpu as usize] == 0 {
                std::thread::yield_now();
            }
            drop(check);
            assert!(waiting.join().unwrap().is_some(), "the sign-in went first");
        });
        // With no save running, a save goes even while sign-ins wait.
        drop(save);
        let busy: Vec<_> = (0..2)
            .map(|_| {
                b.start(Kind::Cpu, std::time::Instant::now(), &|| false)
                    .unwrap()
            })
            .collect();
        {
            let mut st = b.state.lock().unwrap();
            st.waiting[Kind::Cpu as usize] += 1; // a sign-in waiting
        }
        drop(busy);
        let first = b.start(Kind::Io, std::time::Instant::now(), &|| true);
        assert!(first.is_some(), "saves never stop");
        // But a second save waits behind the sign-in while the first runs.
        assert!(
            b.start(Kind::Io, std::time::Instant::now(), &|| true)
                .is_none(),
            "one save at a time behind a sign-in"
        );
        drop(first);
        b.state.lock().unwrap().waiting[Kind::Cpu as usize] -= 1;
    }
    #[test]
    fn a_save_waiting_aside_still_holds_back_new_saves_behind_a_sign_in() {
        let now = std::time::Instant::now;
        let b = std::sync::Arc::new(Budget::new(2, Default::default()));
        let r = b.start(Kind::Io, now(), &|| false).expect("free");
        let aside = super::step_aside();
        b.state.lock().unwrap().waiting[Kind::Cpu as usize] += 1; // a sign-in waiting
        // No place is taken, but a save is under way: a new save waits.
        assert!(
            b.start(Kind::Io, now(), &|| true).is_none(),
            "a save waiting aside still counts for the one-save floor"
        );
        drop(aside);
        drop(r);
        // Now no save is under way: the floor lets one through.
        let next = b.start(Kind::Io, now(), &|| true);
        assert!(next.is_some(), "saves never stop");
        drop(next);
        b.state.lock().unwrap().waiting[Kind::Cpu as usize] -= 1;
        let st = b.state.lock().unwrap();
        assert_eq!(
            (st.running, st.saves, st.resuming, st.started_saves),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn a_job_that_steps_aside_frees_its_place_and_comes_back_first() {
        use std::sync::Arc;
        let b = Arc::new(Budget::new(1, Default::default()));
        std::thread::scope(|s| {
            let b2 = Arc::clone(&b);
            let (tx, rx) = std::sync::mpsc::channel();
            let (back_tx, back_rx) = std::sync::mpsc::channel::<()>();
            let saver = s.spawn(move || {
                let _r = b2
                    .start(Kind::Io, std::time::Instant::now(), &|| false)
                    .unwrap();
                let aside = super::step_aside();
                tx.send(()).unwrap();
                back_rx.recv().unwrap();
                aside.resume();
                assert_eq!(b2.state.lock().unwrap().running, 1);
            });
            rx.recv().unwrap();
            // The only place is free while the save waits.
            let check = b
                .start(Kind::Cpu, std::time::Instant::now(), &|| true)
                .expect("the place came back");
            back_tx.send(()).unwrap();
            // The save waits to come back; a new job may not jump it.
            while b.state.lock().unwrap().resuming == 0 {
                std::thread::yield_now();
            }
            drop(check);
            saver.join().unwrap();
        });
        let st = b.state.lock().unwrap();
        assert_eq!(
            (st.running, st.saves, st.resuming, st.started_saves),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn stepping_aside_without_coming_back_gives_the_place_back_once() {
        use std::sync::Arc;
        let b = Arc::new(Budget::new(2, Default::default()));
        let r = b
            .start(Kind::Io, std::time::Instant::now(), &|| false)
            .unwrap();
        drop(super::step_aside());
        assert_eq!(b.state.lock().unwrap().running, 0);
        // A second step aside in the same job does nothing.
        drop(super::step_aside());
        drop(r);
        let st = b.state.lock().unwrap();
        assert_eq!((st.running, st.saves), (0, 0));
        drop(st);
        // Outside a job it does nothing either.
        super::step_aside().resume();
        assert_eq!(b.state.lock().unwrap().running, 0);
    }

    /// Saves that step aside around a shared lock, as publishing does,
    /// with sign-ins between: every job finishes (no deadlock) and never
    /// more than the budget hold a place at once.
    fn steppers(total: usize) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let b = Arc::new(Budget::new(total, Default::default()));
        let busy = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let lock = Arc::new(std::sync::Mutex::new(0u64));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        const THREADS: usize = 12;
        for t in 0..THREADS {
            let (b, busy, most, lock, done_tx) = (
                Arc::clone(&b),
                Arc::clone(&busy),
                Arc::clone(&most),
                Arc::clone(&lock),
                done_tx.clone(),
            );
            std::thread::spawn(move || {
                let kind = if t % 3 == 0 { Kind::Cpu } else { Kind::Io };
                for i in 0..300 {
                    let _r = b.start(kind, std::time::Instant::now(), &|| false).unwrap();
                    let work = || {
                        let n = busy.fetch_add(1, Ordering::AcqRel) + 1;
                        most.fetch_max(n, Ordering::AcqRel);
                        std::thread::yield_now();
                        busy.fetch_sub(1, Ordering::AcqRel);
                    };
                    work();
                    if kind == Kind::Io {
                        let aside = super::step_aside();
                        let mut g = lock.lock().unwrap();
                        if i % 4 == 0 {
                            drop(aside); // published already: the reply is all that is left
                        } else {
                            aside.resume(); // waits for a place while holding the lock
                            work();
                        }
                        *g += 1;
                    }
                }
                done_tx.send(()).unwrap();
            });
        }
        for _ in 0..THREADS {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(60))
                .expect("every job finishes: no deadlock");
        }
        assert!(most.load(Ordering::Acquire) <= total, "past the budget");
        let st = b.state.lock().unwrap();
        assert_eq!(
            (st.running, st.saves, st.resuming, st.started_saves),
            (0, 0, 0, 0)
        );
        assert_eq!(st.waiting, [0, 0]);
        assert_eq!(*lock.lock().unwrap(), 8 * 300);
    }

    #[test]
    fn many_jobs_stepping_aside_finish_within_a_budget_of_one() {
        steppers(1);
    }

    #[test]
    fn many_jobs_stepping_aside_finish_within_a_budget_of_two() {
        steppers(2);
    }

    #[test]
    fn many_jobs_stepping_aside_finish_within_a_budget_of_four() {
        steppers(4);
    }

    #[test]
    fn a_panic_while_aside_or_after_coming_back_leaves_the_count_right() {
        use std::sync::Arc;
        let b = Arc::new(Budget::new(2, Default::default()));
        let running = || b.state.lock().unwrap().running;
        // Panics while aside: the place was given back once, and the job's
        // end gives nothing back again.
        let r = b
            .start(Kind::Io, std::time::Instant::now(), &|| false)
            .unwrap();
        let caught = std::panic::catch_unwind(|| {
            let _aside = super::step_aside();
            panic!("inside the wait");
        });
        assert!(caught.is_err());
        assert_eq!(running(), 0);
        drop(r);
        assert_eq!(running(), 0, "never given back twice");
        // Panics after coming back: the job holds its place until its end.
        let r = b
            .start(Kind::Io, std::time::Instant::now(), &|| false)
            .unwrap();
        let caught = std::panic::catch_unwind(|| {
            super::step_aside().resume();
            panic!("after the wait");
        });
        assert!(caught.is_err());
        assert_eq!(running(), 1);
        drop(r);
        let st = b.state.lock().unwrap();
        assert_eq!(
            (st.running, st.saves, st.resuming, st.started_saves),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn a_save_coming_back_waits_behind_a_sign_in_unless_no_save_runs() {
        use std::sync::Arc;
        use std::sync::mpsc::channel;
        let now = std::time::Instant::now;
        let b = Arc::new(Budget::new(2, Default::default()));
        let state = |f: &dyn Fn(&BudgetState) -> bool| {
            while !f(&b.state.lock().unwrap()) {
                std::thread::yield_now();
            }
        };
        std::thread::scope(|s| {
            // A save steps aside; another save and a sign-in fill the budget.
            let (go_tx, go_rx) = channel::<()>();
            let (fin_tx, fin_rx) = channel::<()>();
            let (aside_tx, aside_rx) = channel::<()>();
            let b1 = Arc::clone(&b);
            let back = s.spawn(move || {
                let _r = b1.start(Kind::Io, now(), &|| false).unwrap();
                let aside = super::step_aside();
                aside_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                aside.resume();
                fin_rx.recv().unwrap();
            });
            aside_rx.recv().unwrap();
            let other = b.start(Kind::Io, now(), &|| false).unwrap();
            let check = b.start(Kind::Cpu, now(), &|| false).unwrap();
            go_tx.send(()).unwrap();
            state(&|st| st.resuming == 1);
            // A sign-in now waits too; a place frees: the sign-in goes,
            // since a save still runs.
            let (hold_tx, hold_rx) = channel::<()>();
            let b2 = Arc::clone(&b);
            let signin = s.spawn(move || {
                let _r = b2.start(Kind::Cpu, now(), &|| false).unwrap();
                hold_rx.recv().unwrap();
            });
            state(&|st| st.waiting[Kind::Cpu as usize] == 1);
            drop(check);
            state(&|st| st.waiting[Kind::Cpu as usize] == 0 && st.running == 2);
            assert_eq!(
                b.state.lock().unwrap().resuming,
                1,
                "the sign-in went first"
            );
            // Once no save runs, the save coming back goes ahead of sign-ins.
            let b3 = Arc::clone(&b);
            let late = s.spawn(move || b3.start(Kind::Cpu, now(), &|| false).map(|_| ()));
            state(&|st| st.waiting[Kind::Cpu as usize] == 1);
            drop(other);
            state(&|st| st.resuming == 0);
            assert_eq!(
                b.state.lock().unwrap().waiting[Kind::Cpu as usize],
                1,
                "the save came back first"
            );
            fin_tx.send(()).unwrap();
            hold_tx.send(()).unwrap();
            signin.join().unwrap();
            back.join().unwrap();
            assert!(late.join().unwrap().is_some());
        });
        let st = b.state.lock().unwrap();
        assert_eq!(
            (st.running, st.saves, st.resuming, st.started_saves),
            (0, 0, 0, 0)
        );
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
