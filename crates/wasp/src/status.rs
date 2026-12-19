//! What `/admin/status` shows about this process: how long it has run, its
//! memory, how many requests it answers a minute, and why it last started.
//!
//! The reason comes from what is already on disk: a small record in the
//! database's folder (`last-run`, beside the audit file), written when the
//! process starts and again when it stops cleanly, and the installer's
//! journal (`install.log` beside the binary), which names an upgrade or a
//! rollback.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The record's file, in the data folder.
const RECORD: &str = "last-run";
/// How often the request count is read.
const EVERY: Duration = Duration::from_secs(10);
/// The readings kept: a little over a minute.
const SAMPLES: usize = 8;
/// An installer line this long before the last stop, or after it, is what
/// the restart was for.
const JOURNAL_NEAR_MS: u64 = 10 * 60 * 1000;

struct State {
    began: Instant,
    started: SystemTime,
    started_ms: u64,
    last_start: String,
    record: PathBuf,
    samples: Mutex<VecDeque<(Instant, u64)>>,
}

static STATE: OnceLock<State> = OnceLock::new();

/// What the status page shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// How long this process has run.
    pub uptime: Duration,
    /// When it started.
    pub started: SystemTime,
    /// Its resident memory now, in bytes, when the system says.
    pub memory: Option<u64>,
    /// The most it has held, in bytes, when the system says.
    pub peak: Option<u64>,
    /// Requests answered in the last minute; `None` until a minute of
    /// readings is in.
    pub per_minute: Option<u64>,
    /// Requests answered since it started.
    pub total: Option<u64>,
    /// The typical answer time and the slowest 1%, since it started.
    pub times: Option<(Duration, Duration)>,
    /// Why it last started, in words.
    pub last_start: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A duration in words: `3 d 4 h`, `2 h 5 min`, `4 min`, `12 s`.
#[must_use]
pub fn words(d: Duration) -> String {
    let s = d.as_secs();
    let (days, hours, mins) = (s / 86_400, (s / 3600) % 24, (s / 60) % 60);
    if days > 0 {
        format!("{days} d {hours} h")
    } else if hours > 0 {
        format!("{hours} h {mins} min")
    } else if mins > 0 {
        format!("{mins} min")
    } else {
        format!("{s} s")
    }
}

/// Notes this process starting: reads what the last run left in `data`,
/// then writes this run's record. Once per process; later calls do nothing.
pub fn began(data: &Path) {
    if STATE.get().is_some() {
        return;
    }
    let record = data.join(RECORD);
    let started_ms = now_ms();
    let before = std::fs::read_to_string(&record).ok();
    let journal = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("install.log")))
        .and_then(|p| last_line(&p));
    let last_start = reason(before.as_deref(), journal.as_deref(), started_ms);
    let _ = write(&record, &format!("started {started_ms}\n"));
    let _ = STATE.set(State {
        began: Instant::now(),
        started: SystemTime::now(),
        started_ms,
        last_start,
        record,
        samples: Mutex::new(VecDeque::new()),
    });
}

/// Notes a clean stop, once the database has closed: the next start says so.
pub fn stopped() {
    if let Some(s) = STATE.get() {
        let _ = write(
            &s.record,
            &format!("started {}\nstopped {}\n", s.started_ms, now_ms()),
        );
    }
}

/// Reads the gateway's request count every ten seconds from now on, on a
/// thread of its own.
pub fn watch(time: gateway_io::ServerTimeHandle) {
    if TIME.set(time.clone()).is_err() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("wasp-status".into())
        .spawn(move || {
            let mut quiet = Quiet::default();
            loop {
                if let (Some(s), Some(t)) = (STATE.get(), time.get()) {
                    let count = t.summary().count;
                    {
                        let mut samples = s.samples.lock().unwrap_or_else(PoisonError::into_inner);
                        if samples.len() >= SAMPLES {
                            samples.pop_front();
                        }
                        samples.push_back((Instant::now(), count));
                    }
                    if quiet.release_now(count) {
                        release_free_memory();
                    }
                }
                std::thread::sleep(EVERY);
            }
        });
}

static TIME: OnceLock<gateway_io::ServerTimeHandle> = OnceLock::new();

static SLOW: OnceLock<std::sync::Arc<gateway_io::SlowWork>> = OnceLock::new();

/// Shows how long the slow routes waited for a place and ran; the first
/// start's in a process stays.
pub fn slow_work(slow: std::sync::Arc<gateway_io::SlowWork>) {
    let _ = SLOW.set(slow);
}

/// The slow routes' times as status fields, in microseconds: for password
/// checks (`slow_cpu_*`) and saves (`slow_io_*`), the jobs, and the mean
/// and p99 of waiting for a place and of running.
#[must_use]
pub fn slow_fields() -> Vec<(&'static str, u64)> {
    let Some(s) = SLOW.get() else {
        return Vec::new();
    };
    let s = s.summary();
    let us = |d: std::time::Duration| u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
    vec![
        ("slow_cpu_jobs", s.cpu_run.count),
        ("slow_cpu_wait_us", us(s.cpu_wait.mean)),
        ("slow_cpu_wait_p99_us", us(s.cpu_wait.p99)),
        ("slow_cpu_run_us", us(s.cpu_run.mean)),
        ("slow_cpu_run_p99_us", us(s.cpu_run.p99)),
        ("slow_io_jobs", s.io_run.count),
        ("slow_io_wait_us", us(s.io_wait.mean)),
        ("slow_io_wait_p99_us", us(s.io_wait.p99)),
        ("slow_io_run_us", us(s.io_run.mean)),
        ("slow_io_run_p99_us", us(s.io_run.p99)),
    ]
}

#[cfg(feature = "store-nex")]
static HASHING: OnceLock<std::sync::Arc<crate::site_nex::Hashing>> = OnceLock::new();

#[cfg(feature = "store-nex")]
/// Shows `hashing`'s limit and how many it answered busy; the first start's
/// in a process stays.
pub fn hashing(hashing: &std::sync::Arc<crate::site_nex::Hashing>) {
    let _ = HASHING.set(hashing.clone());
}

/// The disks the status reads how full they are, by name.
#[cfg(feature = "store-nex")]
static DISKS: Mutex<Vec<(&'static str, PathBuf)>> = Mutex::new(Vec::new());

/// Has the status say how full the disk holding `path` is, as
/// `disk_<name>_pct` (in place of one of that name before).
#[cfg(feature = "store-nex")]
pub fn watch_disk(name: &'static str, path: &Path) {
    let mut disks = DISKS.lock().unwrap_or_else(PoisonError::into_inner);
    disks.retain(|(n, _)| *n != name);
    disks.push((name, path.to_path_buf()));
}

/// How full each watched disk is, in whole percent: `disk_<name>_pct`; a
/// disk the system says nothing about is left out.
#[cfg(feature = "store-nex")]
#[must_use]
pub fn disk_fields() -> Vec<(String, u64)> {
    let disks = DISKS.lock().unwrap_or_else(PoisonError::into_inner).clone();
    disks
        .into_iter()
        .filter_map(|(name, path)| {
            let used = crate::originals::used_percent(&path)?;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Some((
                format!("disk_{name}_pct"),
                used.round().clamp(0.0, 100.0) as u64,
            ))
        })
        .collect()
}

/// The password hashing limit and the checks answered busy, once a site
/// has started.
#[cfg(feature = "store-nex")]
#[must_use]
pub fn hashing_now() -> Option<(usize, u64)> {
    HASHING.get().map(|h| (h.limit(), h.refused()))
}

/// When the site has gone quiet: no request answered between two readings
/// after some were. Freed heap is handed back to the system once then,
/// never on a request's path and never again until the site has been busy.
#[derive(Debug, Default)]
struct Quiet {
    /// The request count at the last reading.
    last: Option<u64>,
    /// The request count when freed heap was last handed back.
    released_at: Option<u64>,
}

impl Quiet {
    /// Whether to hand freed heap back now, at a reading of `count`.
    fn release_now(&mut self, count: u64) -> bool {
        let quiet = self.last == Some(count) && self.released_at != Some(count);
        self.last = Some(count);
        if quiet {
            self.released_at = Some(count);
        }
        quiet
    }
}

/// Hands the heap the process has freed back to the system: with glibc,
/// memory freed after a busy spell otherwise stays counted as the
/// process's. Nothing elsewhere (musl, macOS, other allocators).
fn release_free_memory() {
    #[cfg(unix)]
    let _ = net_io::release_free_memory();
}

/// What the status page shows; `None` before [`began`].
#[must_use]
pub fn snapshot() -> Option<Snapshot> {
    let s = STATE.get()?;
    let summary = TIME.get().and_then(|t| t.get()).map(|t| t.summary());
    let samples = s.samples.lock().unwrap_or_else(PoisonError::into_inner);
    let per_minute = per_minute(&samples, summary.map(|m| m.count), Instant::now());
    let mem = wasp_core::suite::sys::process::memory()
        .ok()
        .map(|b| b.raw());
    let peak = wasp_core::suite::sys::process::peak_memory()
        .ok()
        .map(|b| b.raw());
    Some(Snapshot {
        uptime: s.began.elapsed(),
        started: s.started,
        memory: mem,
        peak,
        per_minute,
        total: summary.map(|m| m.count),
        times: summary.filter(|m| m.count > 0).map(|m| (m.p50, m.p99)),
        last_start: s.last_start.clone(),
    })
}

/// Requests in the last minute: from the reading a minute back (or the
/// oldest, scaled to a minute) to `now_count`. `None` until 50 seconds of
/// readings are in.
fn per_minute(
    samples: &VecDeque<(Instant, u64)>,
    now_count: Option<u64>,
    now: Instant,
) -> Option<u64> {
    let count = now_count?;
    let (at, then) = samples
        .iter()
        .find(|(at, _)| now.duration_since(*at) <= Duration::from_secs(60))
        .copied()?;
    let span = now.duration_since(at).as_secs_f64();
    if span < 50.0 {
        return None;
    }
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let n = (count.saturating_sub(then) as f64 * 60.0 / span).round() as u64;
    Some(n)
}

/// The last line of a file, read from its end.
fn last_line(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let from = len.saturating_sub(4096);
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut tail = String::new();
    f.take(4096).read_to_string(&mut tail).ok()?;
    tail.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(str::to_owned)
}

/// `2026-12-03T15:04:42Z` in Unix milliseconds.
fn utc_ms(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[19] != b'Z' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| text.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from 1970-01-01 to y-m-d (the civil calendar).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs).ok()?.checked_mul(1000)
}

/// Why this process started, from the last run's record and the
/// installer's last line, at `now` (Unix milliseconds).
fn reason(before: Option<&str>, journal: Option<&str>, now: u64) -> String {
    let field = |name: &str| {
        before?
            .lines()
            .find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok())
    };
    let (Some(started), stopped) = (field("started "), field("stopped ")) else {
        return "First start here: there is no record of an earlier run.".to_owned();
    };
    // The installer's last line, when it was written around the last stop.
    let near = stopped.unwrap_or(started);
    let install = journal.and_then(|line| {
        let (at, what) = line.split_once(' ')?;
        let at = utc_ms(at)?;
        (at + JOURNAL_NEAR_MS >= near && at <= now.saturating_add(60_000))
            .then(|| what.trim().to_owned())
    });
    let ran = |to: u64| words(Duration::from_millis(to.saturating_sub(started)));
    match (stopped, install) {
        (Some(at), Some(what)) => format!(
            "The installer: {what}. The run before stopped cleanly after {}.",
            ran(at)
        ),
        (Some(at), None) => format!(
            "The run before stopped cleanly after {}: a restart by the server (Passenger, systemd) or a stop signal.",
            ran(at)
        ),
        (None, Some(what)) => format!(
            "The installer: {what}. The run before did not stop cleanly; it had started {} before this one.",
            ran(now)
        ),
        (None, None) => format!(
            "The run before did not stop cleanly: it crashed, was killed, or the server went down. It had started {} before this one.",
            ran(now)
        ),
    }
}

/// Writes `text` to `path` through a file beside it, so a stop half way
/// never leaves half a record.
fn write(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journal_time_is_read() {
        assert_eq!(utc_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(utc_ms("2026-12-03T15:04:42Z"), Some(1_796_310_282_000));
        assert_eq!(utc_ms("2024-02-29T12:00:00Z"), Some(1_709_208_000_000));
        assert_eq!(utc_ms("2026-13-03T15:04:42Z"), None);
        assert_eq!(utc_ms("yesterday"), None);
    }

    #[test]
    fn the_reason_says_how_the_run_before_ended() {
        let now = 10 * 3_600_000;
        assert!(reason(None, None, now).starts_with("First start"));
        let clean = format!("started {}\nstopped {}\n", now - 3_600_000, now - 60_000);
        let r = reason(Some(&clean), None, now);
        assert!(r.contains("stopped cleanly after 59 min"), "{r}");
        let crashed = format!("started {}\n", now - 7_200_000);
        let r = reason(Some(&crashed), None, now);
        assert!(
            r.contains("did not stop cleanly") && r.contains("2 h 0 min"),
            "{r}"
        );
        // An upgrade a minute before the stop names itself.
        let line = "1970-01-01T09:59:00Z upgrade: wasp-abc put in, previous files in previous/";
        let r = reason(Some(&clean), Some(line), now);
        assert!(
            r.starts_with("The installer: upgrade: wasp-abc put in"),
            "{r}"
        );
        // One from long ago does not.
        let old = "1970-01-01T01:00:00Z upgrade: wasp-old serving";
        assert!(!reason(Some(&clean), Some(old), now).contains("wasp-old"));
    }

    #[test]
    fn freed_heap_goes_back_once_per_quiet_spell() {
        let mut q = Quiet::default();
        // The first reading has nothing to compare with.
        assert!(!q.release_now(0));
        // Quiet from the start: once.
        assert!(q.release_now(0));
        assert!(!q.release_now(0));
        // Busy, then quiet: once again.
        assert!(!q.release_now(40));
        assert!(!q.release_now(90));
        assert!(q.release_now(90));
        assert!(!q.release_now(90));
        assert!(!q.release_now(90));
    }

    #[test]
    fn requests_a_minute_come_from_the_reading_a_minute_back() {
        let t = Instant::now();
        let mut s = VecDeque::new();
        assert_eq!(per_minute(&s, Some(5), t), None);
        s.push_back((t, 100));
        assert_eq!(per_minute(&s, Some(400), t + Duration::from_secs(30)), None);
        assert_eq!(
            per_minute(&s, Some(400), t + Duration::from_secs(60)),
            Some(300)
        );
        s.push_back((t + Duration::from_secs(10), 120));
        assert_eq!(
            per_minute(&s, Some(400), t + Duration::from_secs(70)),
            Some(280)
        );
    }

    #[test]
    fn durations_read_as_words() {
        assert_eq!(words(Duration::from_secs(12)), "12 s");
        assert_eq!(words(Duration::from_secs(4 * 60 + 5)), "4 min");
        assert_eq!(words(Duration::from_secs(2 * 3600 + 5 * 60)), "2 h 5 min");
        assert_eq!(words(Duration::from_secs(3 * 86_400 + 4 * 3600)), "3 d 4 h");
    }
}
