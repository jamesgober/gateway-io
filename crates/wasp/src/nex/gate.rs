//! The count of wrong passwords kept in front of nex-db's own.
//!
//! nex-db locks an account after `auth.lockout.attempts` wrong passwords
//! within `window`. Here every check of a password first takes a place in
//! a rolling count of its email, kept apart for browsers that have signed
//! in to that account before (and signed-in pages) and for every other
//! one, the two together one short of `attempts`. A right password gives
//! its place back. Past its count a check is answered as a wrong password
//! after the same work, and nex-db is not asked.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// The most emails each count holds: real accounts' emails in one, every
/// other email in another, so made-up ones never push out a real one.
pub(crate) const MAX_TRACKED: usize = 100_000;

/// Added to `window`: nex-db counts by the wall clock, which may step back.
pub(crate) const MARGIN: Duration = Duration::from_secs(60);

/// How long after a failed read of the account emails they are read again.
const REAL_RETRY: Duration = Duration::from_secs(60);

/// The realm's account emails as the counts know them.
#[derive(Debug, Default)]
struct Real {
    /// By digest; `None` until first read from the directory.
    set: Option<HashSet<u64>>,
    /// Emails that became an account's before the first read answered: the
    /// read may have missed them, so they join its answer.
    early: HashSet<u64>,
    /// When the last read failed: nothing is kept from it, only the wait
    /// before the next.
    failed: Option<Instant>,
    /// A read is running: checks meanwhile use what is there.
    reading: bool,
}

/// The one read of the account emails running now: when it ends, read or
/// not, the next may start.
#[must_use]
pub(crate) struct RealRead<'a>(&'a Gate);

impl Drop for RealRead<'_> {
    fn drop(&mut self) {
        self.0
            .real
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .reading = false;
    }
}

/// Every realm's [`Gate`], by realm name.
#[derive(Debug, Default)]
pub(crate) struct Gates(Mutex<HashMap<String, Arc<Gate>>>);

impl Gates {
    /// `realm`'s gate, made the first time it is asked for.
    pub(crate) fn of(&self, realm: &str) -> Arc<Gate> {
        Arc::clone(
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(realm.to_owned())
                .or_default(),
        )
    }
}

/// Whose check of a password it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A browser that hasn't signed in to the account before, or can't
    /// show it.
    Unknown,
    /// A browser that has signed in to the account before, since its
    /// password last changed, or a signed-in page.
    Known,
}

/// How many wrong passwords each class may have within the window, for
/// `attempts`: `None` below 3, where there is no room to split them.
#[must_use]
pub(crate) fn shares(attempts: u32) -> Option<(u32, u32)> {
    if attempts < 3 {
        return None;
    }
    let known = (attempts - 1) / 2;
    Some((attempts - 1 - known, known))
}

/// One place in a count: when it was taken (seconds from the gate's
/// start), and whether its check has finished wrong. A place whose check is
/// still running counts as well.
#[derive(Clone, Copy, Debug)]
struct Mark {
    at: u32,
    kept: bool,
}

#[derive(Debug, Default)]
struct Logs {
    unknown: Vec<Mark>,
    known: Vec<Mark>,
}

impl Logs {
    fn of(&mut self, class: Class) -> &mut Vec<Mark> {
        match class {
            Class::Unknown => &mut self.unknown,
            Class::Known => &mut self.known,
        }
    }

    fn live(&self, now: u32, window: u32) -> bool {
        self.unknown
            .iter()
            .chain(&self.known)
            .any(|m| now.saturating_sub(m.at) < window)
    }

    fn join(&mut self, other: Logs) {
        self.unknown.extend(other.unknown);
        self.known.extend(other.known);
    }

    fn is_empty(&self) -> bool {
        self.unknown.is_empty() && self.known.is_empty()
    }
}

#[derive(Debug, Default)]
struct Map {
    logs: HashMap<u64, Logs>,
    /// When stale entries were last dropped (seconds), so a full map isn't
    /// walked on every check.
    tidied: Option<u32>,
}

/// The counts of one realm.
#[derive(Debug)]
pub(crate) struct Gate {
    start: Instant,
    hasher: std::hash::RandomState,
    /// The emails of the realm's accounts.
    real: RwLock<Real>,
    real_retry: Duration,
    accounts: Mutex<Map>,
    others: Mutex<Map>,
    cap: usize,
}

impl Default for Gate {
    fn default() -> Gate {
        Gate::with_cap(MAX_TRACKED)
    }
}

/// The same normal form nex-db gives an identifier.
#[must_use]
pub(crate) fn normal(identifier: &str) -> String {
    identifier.trim().to_lowercase()
}

impl Gate {
    pub(crate) fn with_cap(cap: usize) -> Gate {
        Gate {
            start: Instant::now(),
            hasher: std::hash::RandomState::new(),
            real: RwLock::new(Real::default()),
            real_retry: REAL_RETRY,
            accounts: Mutex::default(),
            others: Mutex::default(),
            cap,
        }
    }

    /// The digest `identifier` is counted by.
    pub(crate) fn key(&self, identifier: &str) -> u64 {
        self.hasher.hash_one(normal(identifier))
    }

    fn now(&self) -> u32 {
        u32::try_from(self.start.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    /// Whether the account emails should be read from the directory now:
    /// not read yet, no read running, and no failed read in the last minute.
    #[cfg(test)]
    pub(crate) fn wants_real(&self) -> bool {
        Self::wants(
            &self.real.read().unwrap_or_else(PoisonError::into_inner),
            self.real_retry,
        )
    }

    fn wants(real: &Real, retry: Duration) -> bool {
        real.set.is_none() && !real.reading && real.failed.is_none_or(|at| at.elapsed() >= retry)
    }

    /// The read of the account emails, when one should start now and no
    /// other is running; `None` otherwise, and the check goes on with what
    /// is there. One read at a time.
    pub(crate) fn start_real(&self) -> Option<RealRead<'_>> {
        let mut real = self.real.write().unwrap_or_else(PoisonError::into_inner);
        if !Self::wants(&real, self.real_retry) {
            return None;
        }
        real.reading = true;
        Some(RealRead(self))
    }

    /// The account emails, read from the directory, with those that became
    /// an account's while it was read.
    pub(crate) fn set_real<'a>(&self, emails: impl Iterator<Item = &'a str>) {
        let read: HashSet<u64> = emails.map(|e| self.key(e)).collect();
        let mut real = self.real.write().unwrap_or_else(PoisonError::into_inner);
        let early = std::mem::take(&mut real.early);
        real.failed = None;
        let set = real.set.get_or_insert_with(HashSet::new);
        set.extend(read);
        set.extend(early);
        // Tries already counted at an email among other emails come with
        // it: those made before the read, while a failed read was waited
        // out, and at emails that became an account's meanwhile. Moved while
        // the set is held, so no check counts in between.
        let held: Vec<u64> = self
            .others
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logs
            .keys()
            .filter(|key| set.contains(key))
            .copied()
            .collect();
        for key in held {
            self.adopt(key);
        }
    }

    /// The account emails could not be read: they are read again after a
    /// wait, and every email counts as another email until then.
    pub(crate) fn real_failed(&self) {
        self.real
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .failed = Some(Instant::now());
    }

    /// One more account email (a new account, or a changed email). What
    /// the email already holds among other emails comes with it: nex-db
    /// counted those tries against the email too.
    pub(crate) fn add_real(&self, identifier: &str) {
        let key = self.key(identifier);
        let mut real = self.real.write().unwrap_or_else(PoisonError::into_inner);
        let Some(set) = real.set.as_mut() else {
            // Not read yet, or a read is running: it joins the read's answer.
            if real.early.len() < self.cap {
                real.early.insert(key);
            }
            return;
        };
        if !set.insert(key) {
            return;
        }
        // Moved while the set is held, so no check counts in between.
        self.adopt(key);
    }

    /// What `key` held among other emails moves to the account emails'
    /// count: nex-db counted those tries against it too. Called with the
    /// set held.
    fn adopt(&self, key: u64) {
        let held = self
            .others
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logs
            .remove(&key);
        if let Some(held) = held {
            self.accounts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .logs
                .entry(key)
                .or_default()
                .join(held);
        }
    }

    fn is_real(&self, key: u64) -> bool {
        self.real
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .set
            .as_ref()
            .is_some_and(|set| set.contains(&key))
    }

    fn map(&self, real: bool) -> &Mutex<Map> {
        if real { &self.accounts } else { &self.others }
    }

    /// Takes a place in `identifier`'s count for `class`, or `None` when its
    /// `limit` places within `window` are taken. The place is given back
    /// when the [`Slot`] is dropped, unless it is [kept](Slot::keep).
    pub(crate) fn reserve(
        &self,
        identifier: &str,
        class: Class,
        limit: u32,
        window: Duration,
    ) -> Option<Slot<'_>> {
        self.reserve_at(identifier, class, limit, window, self.now())
    }

    /// As [`reserve`](Self::reserve), at `now` seconds from the gate's start.
    fn reserve_at(
        &self,
        identifier: &str,
        class: Class,
        limit: u32,
        window: Duration,
        now: u32,
    ) -> Option<Slot<'_>> {
        let key = self.key(identifier);
        let real = self.is_real(key);
        let span = u32::try_from((window + MARGIN).as_secs()).unwrap_or(u32::MAX);
        let mut map = self
            .map(real)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.logs.len() >= self.cap && !map.logs.contains_key(&key) {
            if map.tidied.is_none_or(|t| now.saturating_sub(t) >= 1) {
                map.tidied = Some(now);
                map.logs.retain(|_, l| l.live(now, span));
            }
            if map.logs.len() >= self.cap {
                // Still full of live counts: one goes, whichever.
                if let Some(k) = map.logs.keys().next().copied() {
                    map.logs.remove(&k);
                }
            }
        }
        let log = map.logs.entry(key).or_default().of(class);
        log.retain(|m| now.saturating_sub(m.at) < span);
        if log.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
            return None;
        }
        log.push(Mark {
            at: now,
            kept: false,
        });
        Some(Slot {
            gate: self,
            real,
            key,
            class,
            at: now,
            kept: false,
        })
    }

    /// Forgets `identifier`'s finished counts: its account's password was
    /// set, which clears nex-db's too. A check still running keeps its
    /// place, since nex-db counts it if it ends wrong.
    pub(crate) fn forget(&self, identifier: &str) {
        let key = self.key(identifier);
        for real in [true, false] {
            let mut map = self
                .map(real)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(logs) = map.logs.get_mut(&key) {
                logs.unknown.retain(|m| !m.kept);
                logs.known.retain(|m| !m.kept);
                if logs.is_empty() {
                    map.logs.remove(&key);
                }
            }
        }
    }

    /// Moves `old`'s counts to `new`, joined to what `new` already held:
    /// the account's email changed, and nex-db goes on counting against the
    /// new email, tries made at it before included.
    pub(crate) fn rename(&self, old: &str, new: &str) {
        let (from, to) = (self.key(old), self.key(new));
        if from == to {
            return;
        }
        // `new` becomes an account's email, bringing what it held.
        self.add_real(new);
        let mut moved = Logs::default();
        for real in [true, false] {
            if let Some(l) = self
                .map(real)
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .logs
                .remove(&from)
            {
                moved.join(l);
            }
        }
        if moved.is_empty() {
            return;
        }
        let real = self.is_real(to);
        self.map(real)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logs
            .entry(to)
            .or_default()
            .join(moved);
    }

    /// Finds the place a [`Slot`] took, in the map it was taken in or, moved
    /// since, the other one, and keeps it (`keep`) or gives it back.
    fn settle(&self, real: bool, key: u64, class: Class, at: u32, keep: bool) {
        for real in [real, !real] {
            let mut map = self
                .map(real)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(logs) = map.logs.get_mut(&key) else {
                continue;
            };
            let log = logs.of(class);
            if let Some(i) = log.iter().rposition(|m| m.at == at && !m.kept) {
                if keep {
                    log[i].kept = true;
                } else {
                    log.swap_remove(i);
                }
                return;
            }
        }
    }

    /// How many places `identifier`'s count for `class` holds now.
    #[cfg(test)]
    pub(crate) fn held(&self, identifier: &str, class: Class) -> usize {
        let key = self.key(identifier);
        let real = self.is_real(key);
        self.map(real)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logs
            .get_mut(&key)
            .map_or(0, |l| l.of(class).len())
    }

    /// How many emails each map holds: (accounts, others).
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        let n = |m: &Mutex<Map>| m.lock().unwrap_or_else(PoisonError::into_inner).logs.len();
        (n(&self.accounts), n(&self.others))
    }
}

/// A place taken in a count: given back when dropped (a right password, an
/// error, a panic, a request dropped partway), unless kept.
#[derive(Debug)]
pub(crate) struct Slot<'g> {
    gate: &'g Gate,
    real: bool,
    key: u64,
    class: Class,
    at: u32,
    kept: bool,
}

impl Slot<'_> {
    /// Keeps the place: the password was wrong.
    pub(crate) fn keep(mut self) {
        self.kept = true;
        self.gate
            .settle(self.real, self.key, self.class, self.at, true);
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.gate
                .settle(self.real, self.key, self.class, self.at, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(900);

    #[test]
    fn the_shares_follow_attempts_and_stay_one_short() {
        assert_eq!(shares(10), Some((5, 4)));
        assert_eq!(shares(3), Some((1, 1)));
        assert_eq!(shares(4), Some((2, 1)));
        assert_eq!(shares(20), Some((10, 9)));
        assert_eq!(shares(2), None);
        assert_eq!(shares(1), None);
        for n in 3..=20 {
            let (u, k) = shares(n).expect("split");
            assert_eq!(u + k, n - 1, "{n}");
            assert!(k >= 1 && u >= k, "{n}");
        }
    }

    #[test]
    fn a_kept_place_counts_and_a_dropped_one_is_given_back() {
        let g = Gate::default();
        for _ in 0..5 {
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .expect("a place")
                .keep();
        }
        assert!(
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .is_none()
        );
        // The other class has its own.
        let right = g
            .reserve("ann@example.com", Class::Known, 4, WINDOW)
            .expect("known");
        drop(right);
        assert_eq!(g.held("ann@example.com", Class::Known), 0, "given back");
        assert_eq!(g.held("ann@example.com", Class::Unknown), 5);
    }

    #[test]
    fn spellings_of_one_email_share_a_count() {
        let g = Gate::default();
        for e in ["Ann@Example.com", " ann@example.com ", "ANN@EXAMPLE.COM"] {
            g.reserve(e, Class::Unknown, 3, WINDOW)
                .expect("place")
                .keep();
        }
        assert!(
            g.reserve("ann@example.com", Class::Unknown, 3, WINDOW)
                .is_none()
        );
    }

    #[test]
    fn a_panic_gives_the_place_back() {
        let g = Gate::default();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = g.reserve("ann@example.com", Class::Unknown, 5, WINDOW);
            panic!("in the check");
        }));
        assert!(caught.is_err());
        assert_eq!(g.held("ann@example.com", Class::Unknown), 0);
    }

    #[test]
    fn made_up_emails_never_push_out_an_accounts_count() {
        let g = Gate::with_cap(50);
        g.set_real(["ann@example.com"].into_iter());
        for _ in 0..4 {
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .expect("place")
                .keep();
        }
        for n in 0..500 {
            g.reserve(
                &format!("made-up-{n}@example.com"),
                Class::Unknown,
                5,
                WINDOW,
            )
            .expect("place")
            .keep();
        }
        assert_eq!(g.held("ann@example.com", Class::Unknown), 4);
        let (accounts, others) = g.sizes();
        assert_eq!(accounts, 1);
        assert!(others <= 50, "{others}");
    }

    #[test]
    fn the_window_rolls() {
        let g = Gate::default();
        let span = u32::try_from((WINDOW + MARGIN).as_secs()).expect("span");
        for at in [0, 100, 200, 300, 400] {
            g.reserve_at("ann@example.com", Class::Unknown, 5, WINDOW, at)
                .expect("place")
                .keep();
        }
        // Half a window on: none of the five has rolled off.
        assert!(
            g.reserve_at("ann@example.com", Class::Unknown, 5, WINDOW, span / 2)
                .is_none()
        );
        // The first has: one place, and only one.
        g.reserve_at("ann@example.com", Class::Unknown, 5, WINDOW, span)
            .expect("the first rolled off")
            .keep();
        assert!(
            g.reserve_at("ann@example.com", Class::Unknown, 5, WINDOW, span + 50)
                .is_none()
        );
        assert!(
            g.reserve_at("ann@example.com", Class::Unknown, 5, WINDOW, span + 100)
                .is_some()
        );
    }

    #[test]
    fn a_changed_email_keeps_the_accounts_count() {
        let g = Gate::default();
        g.set_real(["ann@example.com"].into_iter());
        for _ in 0..3 {
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .expect("u")
                .keep();
        }
        g.add_real("ann.new@example.com");
        g.rename("ann@example.com", "ann.new@example.com");
        assert_eq!(g.held("ann.new@example.com", Class::Unknown), 3);
        assert_eq!(g.held("ann@example.com", Class::Unknown), 0);
    }

    #[test]
    fn a_new_email_brings_the_tries_made_at_it_before() {
        let g = Gate::default();
        g.set_real(["ann@example.com"].into_iter());
        for _ in 0..5 {
            g.reserve("taken.next@example.com", Class::Unknown, 5, WINDOW)
                .expect("u")
                .keep();
        }
        g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
            .expect("u")
            .keep();
        g.rename("ann@example.com", "taken.next@example.com");
        // Six tries nex-db counts against the new email, and none left.
        assert_eq!(g.held("taken.next@example.com", Class::Unknown), 6);
        assert!(
            g.reserve("taken.next@example.com", Class::Unknown, 5, WINDOW)
                .is_none()
        );
        let (accounts, others) = g.sizes();
        assert_eq!((accounts, others), (1, 0));
    }

    #[test]
    fn an_account_made_while_the_emails_are_read_is_one_of_them() {
        let g = Gate::default();
        // Made after the read looked, before its answer was kept.
        for _ in 0..2 {
            g.reserve("new@example.com", Class::Unknown, 5, WINDOW)
                .expect("u")
                .keep();
        }
        g.add_real("New@example.com");
        g.set_real(["ann@example.com"].into_iter());
        assert!(g.is_real(g.key("new@example.com")));
        assert!(g.is_real(g.key("ann@example.com")));
        assert_eq!(
            g.held("new@example.com", Class::Unknown),
            2,
            "its tries came with it"
        );
        assert_eq!(g.sizes(), (1, 0));
        // A second answer adds to the first and drops nothing.
        g.add_real("later@example.com");
        g.set_real(["ann@example.com"].into_iter());
        assert!(g.is_real(g.key("later@example.com")));
    }

    #[test]
    fn a_failed_read_of_the_emails_is_read_again_and_kept_as_nothing() {
        let mut g = Gate::default();
        assert!(g.wants_real());
        g.real_failed();
        assert!(!g.wants_real(), "not again at once");
        assert!(!g.is_real(g.key("ann@example.com")));
        g.real_retry = Duration::ZERO;
        assert!(g.wants_real(), "read again after the wait");
        g.set_real(["ann@example.com"].into_iter());
        assert!(!g.wants_real());
        assert!(g.is_real(g.key("ann@example.com")));
    }

    #[test]
    fn tries_counted_while_the_emails_were_unread_stay_counted() {
        let g = Gate::default();
        g.real_failed();
        for _ in 0..5 {
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .expect("u")
                .keep();
        }
        assert!(
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .is_none()
        );
        // The read a minute later works.
        g.set_real(["ann@example.com"].into_iter());
        assert!(
            g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
                .is_none(),
            "five more tries would reach nex-db's own count"
        );
        assert_eq!(g.held("ann@example.com", Class::Unknown), 5);
        assert_eq!(g.sizes(), (1, 0));
    }

    #[test]
    fn one_read_of_the_emails_runs_at_a_time() {
        let mut g = Gate::default();
        let first = g.start_real().expect("the first read starts");
        assert!(
            g.start_real().is_none(),
            "a second waits for nothing and reads nothing"
        );
        assert!(!g.wants_real());
        // The first fails: the next starts after the wait, not before.
        g.real_failed();
        drop(first);
        assert!(g.start_real().is_none());
        g.real_retry = Duration::ZERO;
        let again = g.start_real().expect("read again after the wait");
        assert!(g.start_real().is_none());
        g.set_real(["ann@example.com"].into_iter());
        drop(again);
        assert!(g.start_real().is_none(), "read: no more reads");
        // A read that ends without an answer (a panic) lets the next start.
        let g = Gate::default();
        drop(g.start_real().expect("starts"));
        assert!(g.start_real().is_some());
    }

    #[test]
    fn a_new_account_brings_the_tries_made_at_its_email_before() {
        let g = Gate::default();
        g.set_real(std::iter::empty());
        for _ in 0..3 {
            g.reserve("new@example.com", Class::Unknown, 5, WINDOW)
                .expect("u")
                .keep();
        }
        g.add_real("New@example.com");
        assert_eq!(g.held("new@example.com", Class::Unknown), 3);
        assert_eq!(g.sizes(), (1, 0));
        // A place taken before, settled after, finds where it went.
        let slot = g
            .reserve("later@example.com", Class::Unknown, 5, WINDOW)
            .expect("u");
        g.add_real("later@example.com");
        drop(slot);
        assert_eq!(g.held("later@example.com", Class::Unknown), 0);
    }

    #[test]
    fn a_check_running_while_the_password_is_set_keeps_its_place() {
        let g = Gate::default();
        g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
            .expect("u")
            .keep();
        let running = g
            .reserve("ann@example.com", Class::Unknown, 5, WINDOW)
            .expect("u");
        g.forget("ann@example.com");
        assert_eq!(g.held("ann@example.com", Class::Unknown), 1);
        // It ends wrong: nex-db counts it, and so does the gate.
        running.keep();
        assert_eq!(g.held("ann@example.com", Class::Unknown), 1);
        // Another that ends right gives its place back.
        let right = g
            .reserve("ann@example.com", Class::Known, 4, WINDOW)
            .expect("k");
        g.forget("ann@example.com");
        drop(right);
        assert_eq!(g.held("ann@example.com", Class::Known), 0);
    }

    #[test]
    fn forgetting_clears_both_classes() {
        let g = Gate::default();
        g.reserve("ann@example.com", Class::Unknown, 5, WINDOW)
            .expect("u")
            .keep();
        g.reserve("ann@example.com", Class::Known, 4, WINDOW)
            .expect("k")
            .keep();
        g.forget("Ann@example.com");
        assert_eq!(g.held("ann@example.com", Class::Unknown), 0);
        assert_eq!(g.held("ann@example.com", Class::Known), 0);
    }
}
