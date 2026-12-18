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
use std::sync::{Arc, Mutex};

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

/// How many saves run at once, by how busy the workers are: up to `high`
/// while page views have the CPUs to themselves, `low` (at least one) while
/// the workers are answering as many requests as there are CPUs, so pages
/// would wait for CPU behind saves. Checked as each save starts, with one
/// atomic load; a save already running always finishes, so nothing it
/// writes is cut short, and a save held back waits on its pool thread.
#[derive(Debug)]
pub(crate) struct SaveGate {
    /// Requests being answered on the workers now.
    on_workers: AtomicUsize,
    /// Saves running now.
    running: AtomicUsize,
    /// The CPUs this process may use: that many requests on the workers
    /// and pages wait for CPU.
    cpus: usize,
    low: usize,
    high: usize,
}

/// A request counted on the workers until dropped.
pub(crate) struct OnWorker<'a>(&'a SaveGate);

impl Drop for OnWorker<'_> {
    fn drop(&mut self) {
        self.0.on_workers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A save counted as running until dropped.
pub(crate) struct Running<'a>(&'a SaveGate);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SaveGate {
    /// Up to `high` saves at once, `low` (at least one) while the workers
    /// keep `cpus` requests busy.
    pub(crate) fn new(cpus: usize, low: usize, high: usize) -> SaveGate {
        let low = low.max(1);
        SaveGate {
            on_workers: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            cpus: cpus.max(1),
            low,
            high: high.max(low),
        }
    }

    /// Counts a request answered on a worker until the guard drops.
    pub(crate) fn on_worker(&self) -> OnWorker<'_> {
        self.on_workers.fetch_add(1, Ordering::AcqRel);
        OnWorker(self)
    }

    /// How many saves may run now.
    fn limit(&self) -> usize {
        if self.on_workers.load(Ordering::Acquire) >= self.cpus {
            self.low
        } else {
            self.high
        }
    }

    /// A place to run one save, if there is one now.
    pub(crate) fn try_start(&self) -> Option<Running<'_>> {
        let limit = self.limit();
        let mut n = self.running.load(Ordering::Acquire);
        loop {
            if n >= limit {
                return None;
            }
            match self
                .running
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(Running(self)),
                Err(now) => n = now,
            }
        }
    }

    /// Waits for a place to run one save, rechecking each millisecond;
    /// `None` when `give_up` says nobody waits for it any more.
    pub(crate) fn start(&self, give_up: &dyn Fn() -> bool) -> Option<Running<'_>> {
        loop {
            if let Some(r) = self.try_start() {
                return Some(r);
            }
            if give_up() {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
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
mod gate_tests {
    use super::SaveGate;

    #[test]
    fn saves_use_idle_cpus_and_give_way_to_pages() {
        // 2 CPUs, 1 save at once when pages are busy, 8 when they aren't.
        let g = SaveGate::new(2, 1, 8);
        let idle: Vec<_> = (0..8).map(|_| g.try_start().expect("idle")).collect();
        assert!(g.try_start().is_none(), "never past the high mark");
        drop(idle);
        // Two requests on the workers: as many as CPUs, so pages are waiting.
        let a = g.on_worker();
        let b = g.on_worker();
        let first = g.try_start().expect("always at least one");
        assert!(g.try_start().is_none(), "one at a time while pages wait");
        // A save already running is never stopped; the next waits.
        drop(a);
        let second = g.try_start().expect("pages no longer wait");
        drop((b, first, second));
        assert!(g.start(&|| true).is_some(), "a place free: started at once");
    }

    #[test]
    fn a_held_save_gives_up_when_nobody_waits() {
        let g = SaveGate::new(1, 1, 1);
        let _busy = g.try_start().expect("first");
        assert!(g.start(&|| true).is_none());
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
