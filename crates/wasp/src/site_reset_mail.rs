//! How much password reset mail goes out: per email, and for the whole
//! site, each counted apart for browsers that have signed in to the account
//! before and for the rest.
//!
//! - Every count rolls over [`ROLL`], which is the link's own life. So when
//!   an email's count is full, the oldest mail it counts was sent less than
//!   a link's life ago, and its link still works: nobody can use up an
//!   owner's resets without mailing the owner a link that works.
//! - A mail counts only once `sendmail` takes it: a send that fails gives
//!   its place back. While it is being sent, it holds its place.
//! - Past a count the request gets the same page as any other, and no mail.
//! - The whole site's count of other browsers' mail shows on the admin
//!   status page, and at 80% of `mail.reset_per_hour` a `warn` line says so,
//!   at most once an hour.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a reset link works, in milliseconds.
pub(crate) const LINK_MS: u64 = 3_600_000;
/// The span every count here rolls over: never longer than a link works.
pub(crate) const ROLL: Duration = Duration::from_millis(LINK_MS);
/// Reset mails for one email within [`ROLL`], for each kind of browser.
pub(crate) const PER_EMAIL: usize = 3;
/// The most emails counted at once; past it, new emails are not counted
/// (the whole site's count still holds them back).
const MAX_EMAILS: usize = 100_000;
/// How often the 80% warning may be written, in seconds.
const WARN_EVERY: u64 = 3600;

/// Who asked for a reset mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Asker {
    /// A browser that hasn't signed in to the account before.
    Other,
    /// A browser that has.
    Known,
}

/// Why no mail goes out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// The email's count is full.
    Email,
    /// The whole site's count is full.
    Site,
}

/// The counts, shared by the site's routes.
#[derive(Debug)]
pub(crate) struct ResetMail {
    start: Instant,
    emails: Mutex<HashMap<(IpAddr, Asker), VecDeque<Instant>>>,
    others: Mutex<VecDeque<Instant>>,
    known: Mutex<VecDeque<Instant>>,
    /// `mail.reset_per_hour`: other browsers' mails within [`ROLL`].
    others_budget: usize,
    /// `mail.reset_known_per_hour`: known browsers' mails within [`ROLL`].
    known_budget: usize,
    /// When the 80% warning was last written, in seconds from `start`,
    /// plus one (0: never).
    warned: AtomicU64,
}

/// A mail's place in the counts, given back when it is dropped before
/// [`sent`](Pending::sent).
#[derive(Debug)]
#[must_use = "a place not marked sent is given back"]
pub(crate) struct Pending {
    owner: Arc<ResetMail>,
    key: (IpAddr, Asker),
    at: Instant,
    kept: bool,
}

impl Pending {
    /// `sendmail` took the mail: it keeps its place.
    pub(crate) fn sent(mut self) {
        self.kept = true;
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.kept {
            self.owner.give_back(self.key, self.at);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn roll(log: &mut VecDeque<Instant>, now: Instant) {
    while log.front().is_some_and(|t| now.duration_since(*t) >= ROLL) {
        log.pop_front();
    }
}

fn remove(log: &mut VecDeque<Instant>, at: Instant) {
    if let Some(i) = log.iter().rposition(|t| *t == at) {
        log.remove(i);
    }
}

impl ResetMail {
    /// Counts allowing `others` and `known` mails within [`ROLL`] for the
    /// whole site.
    pub(crate) fn new(others: usize, known: usize) -> ResetMail {
        ResetMail {
            start: Instant::now(),
            emails: Mutex::default(),
            others: Mutex::default(),
            known: Mutex::default(),
            others_budget: others,
            known_budget: known,
            warned: AtomicU64::new(0),
        }
    }

    /// The counts for a site with `mail`, its budgets in the start log once
    /// per process.
    pub(crate) fn for_site(mail: Option<&crate::site::Mail>) -> ResetMail {
        static SAID: std::sync::Once = std::sync::Once::new();
        let Some(m) = mail else {
            return ResetMail::new(1, 1);
        };
        SAID.call_once(|| {
            crate::outln!(
                "mail: password reset mail at most {} an hour (mail.reset_per_hour), and {} for browsers that signed in before (mail.reset_known_per_hour)",
                m.reset_per_hour,
                m.reset_known_per_hour
            );
        });
        ResetMail::new(m.reset_per_hour, m.reset_known_per_hour)
    }

    fn site(&self, asker: Asker) -> (&Mutex<VecDeque<Instant>>, usize) {
        match asker {
            Asker::Other => (&self.others, self.others_budget),
            Asker::Known => (&self.known, self.known_budget),
        }
    }

    /// A place for a mail to `email` (its key), asked by `asker`; why not,
    /// when a count is full.
    pub(crate) fn reserve(self: &Arc<Self>, email: IpAddr, asker: Asker) -> Result<Pending, Held> {
        self.reserve_at(email, asker, Instant::now())
    }

    fn reserve_at(
        self: &Arc<Self>,
        email: IpAddr,
        asker: Asker,
        now: Instant,
    ) -> Result<Pending, Held> {
        let key = (email, asker);
        let mut emails = lock(&self.emails);
        if let Some(log) = emails.get_mut(&key) {
            roll(log, now);
            if log.len() >= PER_EMAIL {
                return Err(Held::Email);
            }
        }
        let (site, budget) = self.site(asker);
        let used = {
            let mut site = lock(site);
            roll(&mut site, now);
            if site.len() >= budget {
                return Err(Held::Site);
            }
            site.push_back(now);
            site.len()
        };
        if emails.len() >= MAX_EMAILS && !emails.contains_key(&key) {
            emails.retain(|_, log| {
                roll(log, now);
                !log.is_empty()
            });
        }
        if emails.len() < MAX_EMAILS || emails.contains_key(&key) {
            emails.entry(key).or_default().push_back(now);
        }
        drop(emails);
        if asker == Asker::Other {
            self.warn_near(used, now);
        }
        Ok(Pending {
            owner: Arc::clone(self),
            key,
            at: now,
            kept: false,
        })
    }

    fn give_back(&self, key: (IpAddr, Asker), at: Instant) {
        if let Some(log) = lock(&self.emails).get_mut(&key) {
            remove(log, at);
        }
        remove(&mut lock(self.site(key.1).0), at);
    }

    fn warn_near(&self, used: usize, now: Instant) {
        if used.saturating_mul(5) < self.others_budget.saturating_mul(4) {
            return;
        }
        let secs = now.duration_since(self.start).as_secs().saturating_add(1);
        let last = self.warned.load(Ordering::Relaxed);
        if (last == 0 || secs.saturating_sub(last) >= WARN_EVERY)
            && self
                .warned
                .compare_exchange(last, secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            crate::events::warn_always(format!(
                "password reset mail is at {used} of mail.reset_per_hour ({}) for this hour; past it, requests get the usual page and no mail",
                self.others_budget
            ));
        }
    }

    /// The admin status page's line: other browsers' and known browsers'
    /// reset mails within the last hour, and whether the first is at 80%.
    pub(crate) fn status(&self) -> (bool, String) {
        let now = Instant::now();
        let count = |asker| {
            let (site, budget) = self.site(asker);
            let mut site = lock(site);
            roll(&mut site, now);
            (site.len(), budget)
        };
        let (others, others_budget) = count(Asker::Other);
        let (known, known_budget) = count(Asker::Known);
        let near = others.saturating_mul(5) >= others_budget.saturating_mul(4);
        (
            near,
            format!(
                "Password reset mail in the last hour: {others} of {others_budget}, and {known} of {known_budget} from browsers that signed in before."
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> IpAddr {
        IpAddr::from([n, 0, 0, 0])
    }

    #[test]
    fn the_counts_roll_over_no_more_than_a_link_works() {
        assert!(
            ROLL.as_millis() <= u128::from(LINK_MS),
            "a full count must leave a link that works"
        );
        assert_eq!(super::super::site_forgot::link_life(), LINK_MS);
    }

    #[test]
    fn three_per_email_for_each_kind_of_browser() {
        let r = Arc::new(ResetMail::new(100, 100));
        let t = Instant::now();
        for _ in 0..PER_EMAIL {
            r.reserve_at(key(1), Asker::Other, t).expect("place").sent();
        }
        assert_eq!(
            r.reserve_at(key(1), Asker::Other, t).err(),
            Some(Held::Email)
        );
        // A known browser and another email have their own.
        r.reserve_at(key(1), Asker::Known, t).expect("known").sent();
        r.reserve_at(key(2), Asker::Other, t)
            .expect("other email")
            .sent();
    }

    #[test]
    fn a_failed_send_gives_its_place_back() {
        let r = Arc::new(ResetMail::new(1, 1));
        let t = Instant::now();
        drop(r.reserve_at(key(1), Asker::Other, t).expect("place"));
        let p = r.reserve_at(key(1), Asker::Other, t).expect("given back");
        // While a mail is being sent, it holds its place.
        assert_eq!(
            r.reserve_at(key(2), Asker::Other, t).err(),
            Some(Held::Site)
        );
        p.sent();
        assert_eq!(
            r.reserve_at(key(2), Asker::Other, t).err(),
            Some(Held::Site)
        );
    }

    #[test]
    fn the_counts_roll() {
        let r = Arc::new(ResetMail::new(100, 100));
        let t = Instant::now();
        for n in 0..PER_EMAIL {
            let at = t + Duration::from_secs(60 * n as u64);
            r.reserve_at(key(1), Asker::Other, at)
                .expect("place")
                .sent();
        }
        let later = t + ROLL - Duration::from_secs(1);
        assert!(r.reserve_at(key(1), Asker::Other, later).is_err());
        r.reserve_at(key(1), Asker::Other, t + ROLL)
            .expect("the first rolled off")
            .sent();
        assert!(r.reserve_at(key(1), Asker::Other, t + ROLL).is_err());
    }

    #[test]
    fn the_whole_sites_counts_are_apart() {
        let r = Arc::new(ResetMail::new(2, 1));
        let t = Instant::now();
        r.reserve_at(key(1), Asker::Other, t).expect("1").sent();
        r.reserve_at(key(2), Asker::Other, t).expect("2").sent();
        assert_eq!(
            r.reserve_at(key(3), Asker::Other, t).err(),
            Some(Held::Site)
        );
        r.reserve_at(key(3), Asker::Known, t)
            .expect("known browsers have their own part")
            .sent();
        assert_eq!(
            r.reserve_at(key(4), Asker::Known, t).err(),
            Some(Held::Site)
        );
        let (near, line) = r.status();
        assert!(near);
        assert!(line.contains("2 of 2"), "{line}");
    }
}
