//! Pictures in posts and pages (G-155): an editor adds one in the entry
//! form, the site keeps its bytes in the realm's picture store, and the
//! body names it as `![alt text](/media/<hash>.<ext>)`.
//!
//! | Path | Who | What |
//! |---|---|---|
//! | `GET /media/<hash>.<ext>` | anyone | the picture, kept by browsers and caches for a year; one only drafts name, to editors and those drafts' owners only, never kept (G-180) |
//!
//! A picture is known by the hash of its bytes, so its address never
//! changes what it shows and can't be guessed. Only PNG, JPEG, WebP and GIF
//! are kept, judged by the bytes and never by the name or the browser's
//! word; an SVG (which can carry a script) is refused. A picture is served
//! with its type from its bytes, `nosniff`, and a policy that runs nothing.
//!
//! A picture no entry shows (live, scheduled or a draft) is removed by a
//! sweep once [`PICTURE_GRACE`] has passed since it was last added, by the
//! store's own time, so a picture just added, in a form that has not been
//! saved yet, is never taken, on this server or another sharing the store;
//! one several entries show stays until the last of them lets it go. The
//! sweep runs in the background once an hour, and on asking (`wasp
//! pictures sweep`).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use web_net::{Body, get};

use crate::blob::{BlobError, BlobId, BlobStore};
use crate::chat::files::{FileKind, sniff};
use crate::content::{Content, Entry};
use crate::site_nex::{NexCx, NexRoute};

/// The largest entry form with a picture of at most `max` bytes: one a
/// little over the largest (so it is told so in words) and the text. The
/// gateway lets `/admin/save` carry this much.
#[must_use]
pub fn save_body_max(max: u64) -> u64 {
    2 * max + 2 * 1024 * 1024
}

/// Pictures one editor may add at once after a quiet spell.
pub const PICTURE_BURST: u32 = 20;

/// How often an editor's budget gains a picture back.
pub const PICTURE_EVERY: Duration = Duration::from_secs(3);

/// The budgets kept at most; past it the full ones are let go.
const BUDGETS: usize = 4096;

/// How long after it was last added a picture no entry shows may be
/// removed: time to save the form it was added in.
pub const PICTURE_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

/// How often the background sweep looks.
const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);

/// The site's picture store: its largest picture, all its pictures' bytes
/// together, and each editor's budget.
#[derive(Clone)]
pub struct Pictures {
    store: Arc<dyn BlobStore>,
    max_bytes: u64,
    quota_bytes: u64,
    burst: u32,
    every: Duration,
    /// The store's sweep, shared by every site using the store.
    sweep: PictureSweep,
    budgets: Arc<Mutex<HashMap<u128, (f64, Instant)>>>,
}

/// The sweep of one picture store: it removes the pictures no entry of the
/// sites using the store shows, once [`PICTURE_GRACE`] has passed since the
/// store last had each put. Clones share it.
#[derive(Clone)]
pub struct PictureSweep {
    inner: Arc<SweepInner>,
}

struct SweepInner {
    store: Arc<dyn BlobStore>,
    grace: Duration,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    /// The bytes kept, read from the store the first time it is needed and
    /// again after a sweep removed some.
    used: Mutex<Option<u64>>,
    /// When this process last kept each picture: no sweep here takes one
    /// within its grace, whatever the store says.
    kept: Mutex<HashMap<BlobId, SystemTime>>,
    /// The content of every site whose entries show these pictures.
    contents: Mutex<Vec<Weak<Content>>>,
    /// Whatever else shows pictures from the store (a realm's profile
    /// pictures).
    others: Mutex<Vec<Weak<dyn Shows>>>,
    /// Whether the background sweep has started.
    started: AtomicBool,
}

/// What a sweep did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Pictures removed.
    pub removed: usize,
    /// Their bytes.
    pub freed: u64,
    /// Pictures an entry shows.
    pub shown: usize,
    /// Pictures no entry shows, added within their grace (or in a store
    /// that can't say when).
    pub waiting: usize,
}

impl Swept {
    /// What the operator is told.
    #[must_use]
    pub fn words(&self) -> String {
        format!(
            "{} removed ({} KB), {} shown in entries, {} not shown and kept for now",
            self.removed,
            self.freed.div_ceil(1024),
            self.shown,
            self.waiting
        )
    }
}

/// Something other than entries that shows pictures from a store, for its
/// sweep: what it names is never taken.
pub trait Shows: Send + Sync {
    /// Every picture it names now.
    ///
    /// # Errors
    ///
    /// Why it can't say (nothing is removed then).
    fn shown(&self) -> Result<HashSet<BlobId>, String>;
}

/// The picture stores of a running site by realm, for the admin socket.
pub type PictureSweeps = Arc<Mutex<Vec<(String, PictureSweep)>>>;

impl PictureSweep {
    /// The sweep of `store`.
    #[must_use]
    pub fn new(store: Arc<dyn BlobStore>) -> PictureSweep {
        PictureSweep::with_clock(store, PICTURE_GRACE, Arc::new(SystemTime::now))
    }

    /// The same, with its own grace and clock (for tests).
    #[must_use]
    pub fn with_clock(
        store: Arc<dyn BlobStore>,
        grace: Duration,
        clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    ) -> PictureSweep {
        PictureSweep {
            inner: Arc::new(SweepInner {
                store,
                grace,
                clock,
                used: Mutex::new(None),
                kept: Mutex::new(HashMap::new()),
                contents: Mutex::new(Vec::new()),
                others: Mutex::new(Vec::new()),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// The store it sweeps.
    #[must_use]
    pub fn store(&self) -> Arc<dyn BlobStore> {
        self.inner.store.clone()
    }

    /// Counts `content`'s entries in every sweep, and starts the background
    /// sweep (once), which ends when no site using the store is left.
    pub fn watch(&self, content: &Arc<Content>) {
        lock(&self.inner.contents).push(Arc::downgrade(content));
        self.start();
    }

    /// Counts what `shows` names in every sweep, as [`watch`](Self::watch)
    /// does entries; the sweep keeps it only while something else holds it.
    pub fn watch_shows(&self, shows: &Arc<dyn Shows>) {
        let weak = Arc::downgrade(shows);
        {
            let mut others = lock(&self.inner.others);
            if !others.iter().any(|o| o.ptr_eq(&weak)) {
                others.push(weak);
            }
        }
        self.start();
    }

    /// Starts the background sweep, once.
    fn start(&self) {
        if self.inner.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = Arc::downgrade(&self.inner);
        let _ = std::thread::Builder::new()
            .name("wasp-pictures".into())
            .spawn(move || sweep_loop(&me));
    }

    /// Marks `id` as just kept: no sweep here takes it within its grace,
    /// even one that has already listed it.
    fn kept(&self, id: &BlobId) {
        let now = (self.inner.clock)();
        lock(&self.inner.kept).insert(*id, now);
    }

    /// Removes the pictures no entry shows that the store last had put
    /// more than the grace ago, and this process has not kept within it.
    ///
    /// # Errors
    ///
    /// The store's, or that a site using the store is not there to say what
    /// its entries show (nothing is removed then).
    pub fn sweep(&self) -> Result<Swept, String> {
        self.sweep_with(|| self.shown())
    }

    /// Every picture an entry of a site using the store names.
    fn shown(&self) -> Result<HashSet<BlobId>, String> {
        let contents = lock(&self.inner.contents).clone();
        let others = lock(&self.inner.others).clone();
        if contents.is_empty() && others.is_empty() {
            return Err("no site shows these pictures yet".to_owned());
        }
        let mut ids = HashSet::new();
        for other in others {
            let other = other
                .upgrade()
                .ok_or_else(|| "a site that shows these pictures has stopped".to_owned())?;
            ids.extend(other.shown()?);
        }
        for content in contents {
            let content = content
                .upgrade()
                .ok_or_else(|| "a site that shows these pictures has stopped".to_owned())?;
            for entry in content.snapshot().all_any() {
                shown_in(&entry, &mut ids);
            }
        }
        Ok(ids)
    }

    /// [`sweep`](Self::sweep), with what the entries show from `shown`,
    /// read after the store is listed: a picture kept and saved in an entry
    /// before that read is counted as shown, and one kept after it was not
    /// listed, is marked kept, or has a new time in the store.
    fn sweep_with(
        &self,
        shown: impl FnOnce() -> Result<HashSet<BlobId>, String>,
    ) -> Result<Swept, String> {
        let store = &self.inner.store;
        let listed: HashSet<BlobId> = store
            .list()
            .map_err(|e| format!("listing the pictures: {e}"))?
            .into_iter()
            .collect();
        let shown = shown()?;
        let grace = self.inner.grace;
        let mut out = Swept::default();
        let mut failed = None;
        {
            // Held while removing, so a picture kept here meanwhile is either
            // marked before it is looked at, or put again after it went.
            let mut kept = lock(&self.inner.kept);
            let now = (self.inner.clock)();
            let age = |at: SystemTime| now.duration_since(at).unwrap_or(Duration::ZERO);
            kept.retain(|_, at| age(*at) < grace);
            for id in &listed {
                if shown.contains(id) {
                    out.shown += 1;
                    continue;
                }
                if kept.contains_key(id) {
                    out.waiting += 1;
                    continue;
                }
                // The store's time first, to leave a recent one alone at no
                // cost; then the removal, which reads it again as one step
                // against a put or touch of it on any server sharing the
                // store.
                match store.touched(id) {
                    Ok(Some(at)) if age(at) >= grace => {}
                    Ok(_) => {
                        out.waiting += 1;
                        continue;
                    }
                    Err(e) => {
                        failed = Some(format!("reading a picture's time: {e}"));
                        continue;
                    }
                }
                let size = store.size(id).ok().flatten().unwrap_or(0);
                let cutoff = now.checked_sub(grace).unwrap_or(SystemTime::UNIX_EPOCH);
                match store.remove_untouched(id, cutoff) {
                    Ok(true) => {
                        out.removed += 1;
                        out.freed += size;
                    }
                    Ok(false) => out.waiting += 1,
                    Err(e) => failed = Some(format!("removing a picture: {e}")),
                }
            }
        }
        if out.removed > 0 {
            // Read again the next time a picture is kept.
            *lock(&self.inner.used) = None;
        }
        match failed {
            Some(why) => Err(why),
            None => Ok(out),
        }
    }
}

/// The background sweep: once every [`SWEEP_EVERY`], until the store's
/// sweep is gone or no site using it is left.
fn sweep_loop(me: &Weak<SweepInner>) {
    loop {
        std::thread::park_timeout(SWEEP_EVERY);
        let Some(inner) = me.upgrade() else {
            return;
        };
        if lock(&inner.contents).iter().all(|c| c.strong_count() == 0)
            && lock(&inner.others).iter().all(|o| o.strong_count() == 0)
        {
            return;
        }
        if let Err(why) = (PictureSweep { inner }).sweep() {
            crate::events::warn(format!("pictures: the sweep stopped: {why}"));
        }
    }
}

/// Adds the pictures `entry` names, in any of its text, to `ids`.
fn shown_in(entry: &Entry, ids: &mut HashSet<BlobId>) {
    let fields = entry.all_fields.iter().map(|f| f.value.as_str());
    for text in [
        entry.text.as_str(),
        entry.body.as_str(),
        entry.summary.as_str(),
        entry.meta.og_image.as_str(),
        entry.meta.canonical.as_str(),
    ]
    .into_iter()
    .chain(fields)
    {
        named_in(text, ids);
    }
}

/// Adds every `/media/<hash>` in `text` to `ids`.
fn named_in(text: &str, ids: &mut HashSet<BlobId>) {
    let mut rest = text;
    while let Some(at) = rest.find(crate::content::PICTURES) {
        rest = &rest[at + crate::content::PICTURES.len()..];
        if let Some(hex) = rest.get(..64)
            && let Ok(id) = hex.parse::<BlobId>()
        {
            ids.insert(id);
        }
    }
}

/// Why a picture was not kept.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Empty, or bigger than the site takes.
    Size(u64),
    /// Not a PNG, JPEG, WebP or GIF, or one whose parts don't add up.
    Type,
    /// The site's pictures would pass its quota, in bytes.
    Quota(u64),
    /// The editor sent too many at once: how long to wait, in ms.
    SlowDown(u64),
    /// The store failed.
    Store(String),
}

impl Refused {
    /// What the editor is told.
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Refused::Size(max) => format!(
                "That picture is empty or too big: the largest is {} KB.",
                max / 1024
            ),
            Refused::Type => "That isn't a picture the site takes: PNG, JPEG, WebP or GIF.".into(),
            Refused::Quota(quota) => format!(
                "The site's pictures are at their limit of {} MB. An administrator can raise it.",
                quota / (1024 * 1024)
            ),
            Refused::SlowDown(ms) => format!(
                "Too many pictures at once. Try again in {} seconds.",
                ms.div_ceil(1000).max(1)
            ),
            Refused::Store(_) => "The picture could not be kept. Try again in a moment.".into(),
        }
    }
}

impl Pictures {
    /// Pictures kept in `store`, each at most `max_bytes`, all of them at
    /// most `quota_bytes`.
    #[must_use]
    pub fn new(store: Arc<dyn BlobStore>, max_bytes: u64, quota_bytes: u64) -> Pictures {
        Pictures {
            sweep: PictureSweep::new(store.clone()),
            store,
            max_bytes,
            quota_bytes,
            burst: PICTURE_BURST,
            every: PICTURE_EVERY,
            budgets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The same, swept by `sweep` (made for the same store): every site
    /// using one store shares its sweep, so a picture one site's entries
    /// show is never taken for another's.
    #[must_use]
    pub fn sharing(mut self, sweep: &PictureSweep) -> Pictures {
        self.sweep = sweep.clone();
        self
    }

    /// The store's sweep.
    #[must_use]
    pub fn sweeper(&self) -> &PictureSweep {
        &self.sweep
    }

    /// The same, with each editor's budget `burst` pictures, one back
    /// every `every` (for tests).
    #[must_use]
    pub fn with_budget(mut self, burst: u32, every: Duration) -> Pictures {
        self.burst = burst.max(1);
        self.every = every;
        self
    }

    /// The largest picture, in bytes.
    #[must_use]
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Keeps `bytes`, sent by `account`, as a picture: its file name under
    /// `/media/`, without its camera details and text ([`strip_metadata`]).
    ///
    /// # Errors
    ///
    /// Why it was refused. A refused picture spends nothing.
    pub fn keep(&self, account: u128, bytes: &[u8]) -> Result<String, Refused> {
        if bytes.is_empty() || bytes.len() as u64 > self.max_bytes {
            return Err(Refused::Size(self.max_bytes));
        }
        let ext = picture_kind(bytes).ok_or(Refused::Type)?.1;
        let clean = strip_metadata(bytes).ok_or(Refused::Type)?;
        self.charge(account)?;
        let store = |e| match e {
            BlobError::TooBig => Refused::Size(self.max_bytes),
            BlobError::Store(why) => Refused::Store(why),
        };
        let id = BlobId::of(&clean);
        // Before the store is asked, so a sweep here under way doesn't take
        // it; the store's own time keeps it from other servers' sweeps.
        self.sweep.kept(&id);
        // The quota counts each kept set of bytes once.
        let mut used = lock(&self.sweep.inner.used);
        let total = match *used {
            Some(n) => n,
            None => self.store.usage().map_err(store)?.bytes,
        };
        *used = Some(total);
        // The same bytes kept again are put again: their time is now.
        if !self.store.touch(&id).map_err(store)? {
            if total.saturating_add(clean.len() as u64) > self.quota_bytes {
                return Err(Refused::Quota(self.quota_bytes));
            }
            let stored = self
                .store
                .put(&mut &clean[..], self.max_bytes)
                .map_err(store)?;
            *used = Some(total.saturating_add(stored.size));
        }
        Ok(format!("{id}.{ext}"))
    }

    /// Takes one picture from `account`'s budget, or says how long to wait.
    fn charge(&self, account: u128) -> Result<(), Refused> {
        let now = Instant::now();
        let burst = f64::from(self.burst);
        let per = self.every.as_secs_f64().max(f64::MIN_POSITIVE);
        let mut budgets = lock(&self.budgets);
        if budgets.len() >= BUDGETS && !budgets.contains_key(&account) {
            budgets.retain(|_, (tokens, at)| {
                *tokens + now.duration_since(*at).as_secs_f64() / per < burst
            });
        }
        let (tokens, at) = budgets.entry(account).or_insert((burst, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() / per).min(burst);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Ok(())
        } else {
            let wait = (1.0 - *tokens) * per * 1000.0;
            Err(Refused::SlowDown((wait.ceil() as u64).max(1)))
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A picture without what a camera or an editor wrote into it besides the
/// picture: where and when it was taken, the camera, the author, comments
/// and other text. Only which way up it goes is kept, written new (never a
/// copy of the old EXIF, so nothing else in it can come along), with any
/// colour profile; the image data is copied as it is, never decoded.
///
/// Only parts known to be the picture are kept; anything else goes, so a
/// new kind of metadata goes too:
///
/// - JPEG: APP0 (JFIF), APP2 when it is a colour profile, APP14 (Adobe) and
///   the segments that make the picture. Every other APP segment (EXIF,
///   XMP, IPTC and the rest) and comments go, wherever they are (between
///   the scans of a progressive JPEG too), and so does anything after the
///   end (where phones keep more pictures, with their own EXIF).
/// - PNG: `IHDR`, `PLTE`, `IDAT`, `IEND`, `tRNS`, the colour chunks
///   (`cHRM`, `gAMA`, `iCCP`, `sBIT`, `sRGB`, `cICP`, `mDCV`, `cLLI`) and
///   the animation chunks (`acTL`, `fcTL`, `fdAT`); every other chunk and
///   anything after the end go.
/// - WebP: `VP8 `, `VP8L`, `VP8X`, `ALPH`, `ANIM`, `ANMF` and `ICCP`; the
///   `VP8X` flags and size are made to match.
/// - GIF: as it is (it has no camera details).
///
/// `None` for anything else, or when its parts don't add up.
#[must_use]
pub fn strip_metadata(bytes: &[u8]) -> Option<Vec<u8>> {
    match picture_kind(bytes)?.1 {
        "jpg" => strip_jpeg(bytes),
        "png" => strip_png(bytes),
        "webp" => strip_webp(bytes),
        _ => Some(bytes.to_vec()),
    }
}

/// A JPEG with only its picture segments, APP0, APP14 and a colour profile, and
/// with a small EXIF of its own when the old one turned the picture: read
/// segment by segment up to the scan, which is kept as it is. `None` when
/// the segments don't add up.
fn strip_jpeg(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 4 || b[0] != 0xFF || b[1] != 0xD8 {
        return None;
    }
    let mut kept = Vec::with_capacity(b.len());
    let mut turn = None;
    // Where the new EXIF goes: after the JFIF segment, which must come
    // first, or first when there is none.
    let mut after_jfif = None;
    // Whether a scan has started: a restart marker after fill bytes then
    // goes back to the scan's data.
    let mut scanned = false;
    let mut i = 2;
    loop {
        if i >= b.len() || b[i] != 0xFF {
            return None;
        }
        // Fill bytes before a marker.
        let mut m = i + 1;
        while m < b.len() && b[m] == 0xFF {
            m += 1;
        }
        let marker = *b.get(m)?;
        match marker {
            // Never a marker: after fill bytes it would read as stuffed
            // scan data once the fill bytes are gone.
            0x00 => return None,
            0xD9 => {
                kept.extend_from_slice(&[0xFF, 0xD9]);
                break;
            }
            0xD0..=0xD7 if scanned => {
                kept.extend_from_slice(&[0xFF, marker]);
                let data = scan_end(b, m + 1)?;
                kept.extend_from_slice(&b[m + 1..data]);
                i = data;
                continue;
            }
            0x01 | 0xD0..=0xD7 => {
                kept.extend_from_slice(&[0xFF, marker]);
                i = m + 1;
                continue;
            }
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes([*b.get(m + 1)?, *b.get(m + 2)?]));
        let end = (m + 1).checked_add(len)?;
        if len < 2 || end > b.len() {
            return None;
        }
        if marker == 0xDA {
            // The scan's header, then its data as it is, up to the next
            // marker: segments between scans (a progressive JPEG) are kept
            // or dropped like any other.
            scanned = true;
            kept.push(0xFF);
            kept.extend_from_slice(&b[m..end]);
            let data = scan_end(b, end)?;
            kept.extend_from_slice(&b[end..data]);
            i = data;
            continue;
        }
        let segment = &b[m + 3..end];
        let profile = marker == 0xE2 && segment.starts_with(b"ICC_PROFILE\0");
        if marker == 0xE1 {
            // Only from an EXIF at least as big as the one written for it,
            // so a picture never grows.
            turn = turn.or_else(|| orientation(segment).filter(|_| segment.len() + 4 >= 36));
        } else if !matches!(marker, 0xE1..=0xEF | 0xFE) || profile || marker == 0xEE {
            kept.extend_from_slice(&[0xFF, marker]);
            kept.extend_from_slice(&b[m + 1..end]);
            if marker == 0xE0 && after_jfif.is_none() && segment.starts_with(b"JFIF\0") {
                after_jfif = Some(kept.len());
            }
        }
        i = end;
    }
    let at = after_jfif.unwrap_or(0);
    let mut out = Vec::with_capacity(kept.len() + 40);
    out.extend_from_slice(&[0xFF, 0xD8]);
    out.extend_from_slice(&kept[..at]);
    if let Some(o) = turn {
        out.extend_from_slice(&exif_turned(o));
    }
    out.extend_from_slice(&kept[at..]);
    Some(out)
}

/// Where a scan's data ends: at the first marker past `from` (the start of
/// its data). Inside the data a 0xFF byte is followed by 0x00 or a restart
/// marker; anything else (fill bytes included) starts the next marker.
/// `None` when the file ends first.
fn scan_end(b: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 1 < b.len() {
        if b[i] == 0xFF && !matches!(b[i + 1], 0x00 | 0xD0..=0xD7) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The EXIF orientation (2 to 8) in an APP1 segment's data, when it turns
/// the picture.
fn orientation(app1: &[u8]) -> Option<u16> {
    orientation_in(app1.strip_prefix(&[b'E', b'x', b'i', b'f', 0, 0])?)
}

/// The same, in the TIFF data of a PNG `eXIf` or WebP `EXIF` chunk (some
/// WebP writers put `Exif\0\0` before it).
fn orientation_in(tiff: &[u8]) -> Option<u16> {
    let tiff = tiff
        .strip_prefix(&[b'E', b'x', b'i', b'f', 0, 0])
        .unwrap_or(tiff);
    let big = match tiff.get(..2)? {
        b"MM" => true,
        b"II" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let two = [*tiff.get(at)?, *tiff.get(at + 1)?];
        Some(if big {
            u16::from_be_bytes(two)
        } else {
            u16::from_le_bytes(two)
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let four = [
            *tiff.get(at)?,
            *tiff.get(at + 1)?,
            *tiff.get(at + 2)?,
            *tiff.get(at + 3)?,
        ];
        Some(if big {
            u32::from_be_bytes(four)
        } else {
            u32::from_le_bytes(four)
        })
    };
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    let count = usize::from(u16_at(ifd)?).min(512);
    (0..count).find_map(|n| {
        let e = ifd + 2 + n * 12;
        (u16_at(e)? == 0x0112 && u16_at(e + 2)? == 3)
            .then(|| u16_at(e + 8))
            .flatten()
            .filter(|o| (2..=8).contains(o))
    })
}

/// An APP1 segment holding only an orientation.
fn exif_turned(o: u16) -> Vec<u8> {
    let mut s = vec![0xFF, 0xE1, 0, 34, b'E', b'x', b'i', b'f', 0, 0];
    s.extend_from_slice(&tiff_turned(o));
    s
}

/// TIFF data holding only an orientation: one IFD with one entry, little
/// endian.
fn tiff_turned(o: u16) -> [u8; 26] {
    let [lo, hi] = o.to_le_bytes();
    [
        b'I', b'I', 42, 0, 8, 0, 0, 0, 1, 0, 0x12, 0x01, 3, 0, 1, 0, 0, 0, lo, hi, 0, 0, 0, 0, 0, 0,
    ]
}

/// The CRC of a PNG chunk's type and data.
fn png_crc(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in bytes {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// A WebP with only its picture chunks and colour profile, its size and
/// its `VP8X` flags made to match; `None` when the chunks don't add up.
fn strip_webp(b: &[u8]) -> Option<Vec<u8>> {
    if b.get(..4)? != b"RIFF" || b.get(8..12)? != b"WEBP" {
        return None;
    }
    let total = usize::try_from(u32::from_le_bytes(b.get(4..8)?.try_into().ok()?)).ok()?;
    let body = b.get(12..total.checked_add(8)?)?;
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    let mut image = false;
    let mut turn = None;
    let mut flags = None;
    let mut i = 0;
    while i < body.len() {
        let len =
            usize::try_from(u32::from_le_bytes(body.get(i + 4..i + 8)?.try_into().ok()?)).ok()?;
        let end = i.checked_add(8)?.checked_add(len)?.checked_add(len % 2)?;
        let chunk = body.get(i..end.min(body.len()))?;
        if chunk.len() < 8 + len {
            return None;
        }
        match &chunk[..4] {
            b"EXIF" => {
                turn = turn.or_else(|| orientation_in(&chunk[8..8 + len]).filter(|_| len >= 26));
            }
            // The extended header is 10 bytes: a shorter one isn't a WebP.
            b"VP8X" if len < 10 => return None,
            b"VP8X" => {
                let at = out.len();
                out.extend_from_slice(chunk);
                // No metadata flags (EXIF 0x08, XMP 0x04) for chunks gone.
                out[at + 8] &= !0x0C;
                flags = flags.or(Some(at + 8));
                image = true;
            }
            b"VP8 " | b"VP8L" => {
                out.extend_from_slice(chunk);
                image = true;
            }
            b"ALPH" | b"ANIM" | b"ANMF" | b"ICCP" => {
                out.extend_from_slice(chunk);
            }
            _ => {}
        }
        i = end;
    }
    // An image is still there: a chunk counts only when it is kept, so
    // what comes out is judged the same way again.
    if !image {
        return None;
    }
    // Which way up, as an EXIF chunk of its own (only an extended WebP has
    // one), after the image.
    if let (Some(o), Some(at)) = (turn, flags) {
        out[at] |= 0x08;
        out.extend_from_slice(b"EXIF");
        out.extend_from_slice(&26u32.to_le_bytes());
        out.extend_from_slice(&tiff_turned(o));
    }
    let size = u32::try_from(out.len() - 8).ok()?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Some(out)
}

/// A PNG with only its picture, colour and animation chunks, chunk by
/// chunk, with an `eXIf` of its own before its data when the old one turned
/// the picture; `None` when the chunks don't add up.
fn strip_png(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = b.get(..8)?.to_vec();
    if b.get(12..16)? != b"IHDR" {
        return None;
    }
    let mut turn = None;
    let mut first_data = None;
    let mut i = 8;
    let mut ended = false;
    while i < b.len() {
        let len = usize::try_from(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?)).ok()?;
        let end = i.checked_add(12)?.checked_add(len)?;
        let chunk = b.get(i..end)?;
        let kind = &chunk[4..8];
        if kind == b"IDAT" && first_data.is_none() {
            first_data = Some(out.len());
        }
        match kind {
            b"eXIf" => {
                turn = turn.or_else(|| orientation_in(&chunk[8..8 + len]).filter(|_| len >= 26));
            }
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS" | b"cHRM" | b"gAMA" | b"iCCP"
            | b"sBIT" | b"sRGB" | b"cICP" | b"mDCV" | b"cLLI" | b"acTL" | b"fcTL" | b"fdAT" => {
                out.extend_from_slice(chunk);
            }
            _ => {}
        }
        i = end;
        if kind == b"IEND" {
            ended = true;
            break;
        }
    }
    if !ended {
        return None;
    }
    if let Some(o) = turn {
        let mut c = Vec::with_capacity(38);
        c.extend_from_slice(&26u32.to_be_bytes());
        c.extend_from_slice(b"eXIf");
        c.extend_from_slice(&tiff_turned(o));
        let crc = png_crc(&c[4..]);
        c.extend_from_slice(&crc.to_be_bytes());
        let at = first_data?;
        out.splice(at..at, c);
    }
    Some(out)
}

/// The media type and file extension of a picture the site keeps, from its
/// first bytes.
fn picture_kind(head: &[u8]) -> Option<(&'static str, &'static str)> {
    match sniff(head)? {
        (FileKind::Image, media) => {
            let ext = match media {
                "image/png" => "png",
                "image/jpeg" => "jpg",
                "image/webp" => "webp",
                "image/gif" => "gif",
                _ => return None,
            };
            Some((media, ext))
        }
        _ => None,
    }
}

/// The pictures only drafts name (G-180), each with the owners of those
/// drafts: an entry with its draft mark set (a draft, or for a kind with
/// owners one in review or removed) and no entry without it. Worked out
/// once per manifest.
type Hidden = HashMap<BlobId, Vec<String>>;

/// [`Hidden`] with the manifest it was worked out from.
type HiddenOf = (Arc<crate::content::Manifest>, Arc<Hidden>);

fn hidden_of(manifest: &crate::content::Manifest) -> Hidden {
    let mut hidden: Hidden = HashMap::new();
    let mut shown = HashSet::new();
    for entry in manifest.all_any() {
        if entry.draft {
            let mut ids = HashSet::new();
            shown_in(&entry, &mut ids);
            for id in ids {
                let owners = hidden.entry(id).or_default();
                if !entry.owner.is_empty() && !owners.contains(&entry.owner) {
                    owners.push(entry.owner.clone());
                }
            }
        } else {
            shown_in(&entry, &mut shown);
        }
    }
    hidden.retain(|id, _| !shown.contains(id));
    hidden
}

/// The picture route; on a private site, for signed-in people only. A
/// picture only drafts of `content` name goes only to editors and to those
/// drafts' owners, never kept by a cache.
pub(crate) fn routes(pictures: &Pictures, content: &Arc<Content>, private: bool) -> Vec<NexRoute> {
    let p = pictures.clone();
    let content = content.clone();
    let cache: Arc<Mutex<Option<HiddenOf>>> = Arc::default();
    let serve: NexRoute = get("/media/:file", move |cx: &mut NexCx<'_>| {
        let none = || web_net::Error::not_found("media.unknown");
        let file = cx.param("file")?.into_owned();
        if !crate::content::picture_file_ok(&file) {
            return Err(none());
        }
        let (id, ext) = file.split_once('.').ok_or_else(none)?;
        let id: BlobId = id.parse().map_err(|()| none())?;
        let hidden = {
            let snapshot = content.snapshot();
            let mut cached = lock(&cache);
            match &*cached {
                Some((of, h)) if Arc::ptr_eq(of, &snapshot) => h.clone(),
                _ => {
                    let h = Arc::new(hidden_of(&snapshot));
                    *cached = Some((snapshot, h.clone()));
                    h
                }
            }
        };
        let only_some = match hidden.get(&id) {
            None => false,
            Some(owners) => {
                let who = &cx.identity().identity;
                let me = match who.subject() {
                    wasp_core::Subject::User(u) => u.0.to_string(),
                    _ => String::new(),
                };
                let editor = who.perms().contains(crate::site_nex::EDITOR);
                if !editor && (me.is_empty() || !owners.contains(&me)) {
                    return Err(none());
                }
                true
            }
        };
        let reader = p
            .store
            .open_at(&id)
            .map_err(|_| web_net::Error::internal("media: the store failed"))?;
        let Some((mut reader, size)) = reader else {
            return Err(none());
        };
        // Its type from its own bytes, and the address must say the same.
        let mut head = [0u8; 16];
        let mut got = 0;
        while got < head.len() {
            match reader.read(&mut head[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => return Err(web_net::Error::internal("media: the store failed")),
            }
        }
        let Some((media, kind)) = picture_kind(&head[..got]) else {
            return Err(none());
        };
        if kind != ext {
            return Err(none());
        }
        cx.set_header("x-content-type-options", "nosniff");
        cx.set_header("content-security-policy", "default-src 'none'; sandbox");
        // The address is the hash of the bytes: they never change. A
        // private site's pictures stay in the member's own browser.
        cx.set_header(
            "cache-control",
            if only_some {
                "private, no-store"
            } else if private {
                "private, max-age=31536000, immutable"
            } else {
                "public, max-age=31536000, immutable"
            },
        );
        if cx.not_modified(&format!("{id}")) {
            return Ok(());
        }
        // From the start again; a Range request gets only its part.
        reader
            .seek(std::io::SeekFrom::Start(0))
            .map_err(|_| web_net::Error::internal("media: the store failed"))?;
        cx.stream(200, media, Body::from_seekable(reader, size))
    });
    let serve = if private {
        serve.allow(crate::site_account::SIGNED_IN)
    } else {
        serve.public()
    };
    vec![serve.name("media")]
}

/// Checks [`strip_metadata`] on one input, for the fuzz target and the
/// tests; panics when a rule is broken. The first byte picks how the rest
/// is used: as a file as it is, or as what goes into every part a JPEG
/// (with a second picture after its end, as phones write), PNG or WebP
/// keeps besides its picture, each marked with [`CANARY`]. Whatever comes
/// out is never bigger than what went in, comes out the same when
/// stripped again, and never holds a canary (nothing of those parts is
/// kept, so no GPS tag in them either).
#[doc(hidden)]
pub fn fuzz_strip(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => strip_check(rest, false),
        1 => strip_check(&fuzz_jpeg(rest), true),
        2 => strip_check(&fuzz_png(rest), true),
        _ => strip_check(&fuzz_webp(rest), true),
    }
}

/// What marks every part [`fuzz_strip`] puts metadata in.
#[doc(hidden)]
pub const CANARY: &[u8; 16] = b"\0GPS-CANARY-7f3\0";

fn strip_check(input: &[u8], marked: bool) {
    let Some(out) = strip_metadata(input) else {
        return;
    };
    assert!(
        out.len() <= input.len(),
        "grew from {} to {} bytes",
        input.len(),
        out.len()
    );
    assert_eq!(
        strip_metadata(&out).as_deref(),
        Some(&out[..]),
        "not the same when stripped again"
    );
    if marked {
        assert!(
            !out.windows(CANARY.len()).any(|w| w == CANARY),
            "metadata was kept"
        );
    }
}

/// What a metadata part of a fuzz picture holds: the canary and the bytes.
fn fuzz_payload(p: &[u8]) -> Vec<u8> {
    let mut v = CANARY.to_vec();
    v.extend_from_slice(&p[..p.len().min(60_000)]);
    v
}

/// TIFF data with an orientation (from the bytes) and a GPS tag pointing
/// at the payload.
fn fuzz_tiff(p: &[u8]) -> Vec<u8> {
    let o = u16::from(p.first().map_or(6, |b| b % 9));
    let mut t = vec![b'I', b'I', 42, 0, 8, 0, 0, 0, 2, 0];
    t.extend_from_slice(&[0x12, 0x01, 3, 0, 1, 0, 0, 0]);
    t.extend_from_slice(&o.to_le_bytes());
    t.extend_from_slice(&[0, 0]);
    t.extend_from_slice(&[0x25, 0x88, 4, 0, 1, 0, 0, 0, 38, 0, 0, 0]);
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(&fuzz_payload(p));
    t
}

fn fuzz_segment(out: &mut Vec<u8>, marker: u8, data: &[u8]) {
    let data = &data[..data.len().min(65_533)];
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(
        &u16::try_from(data.len() + 2)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(data);
}

fn fuzz_jpeg(p: &[u8]) -> Vec<u8> {
    let mut b = vec![0xFF, 0xD8];
    fuzz_segment(&mut b, 0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    let mut exif = b"Exif\0\0".to_vec();
    exif.extend_from_slice(&fuzz_tiff(p));
    fuzz_segment(&mut b, 0xE1, &exif);
    let mut xmp = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp.extend_from_slice(&fuzz_payload(p));
    fuzz_segment(&mut b, 0xE1, &xmp);
    let mut mpf = b"MPF\0".to_vec();
    mpf.extend_from_slice(CANARY);
    fuzz_segment(&mut b, 0xE2, &mpf);
    let mut iptc = b"Photoshop 3.0\0".to_vec();
    iptc.extend_from_slice(&fuzz_payload(p));
    fuzz_segment(&mut b, 0xED, &iptc);
    fuzz_segment(&mut b, 0xEC, &fuzz_payload(p));
    fuzz_segment(&mut b, 0xFE, &fuzz_payload(p));
    fuzz_segment(&mut b, 0xDB, &[0; 65]);
    fuzz_segment(&mut b, 0xDA, &[1, 1, 0, 0, 63, 0]);
    b.extend_from_slice(&[0x12, 0x34, 0x56, 0xFF, 0x00, 0x78, 0xFF, 0xD0, 0x9A]);
    // Between the scans of a progressive JPEG: metadata, with fill bytes
    // before one marker, then a table and the next scan.
    fuzz_segment(&mut b, 0xFE, &fuzz_payload(p));
    b.extend_from_slice(&[0xFF, 0xFF]);
    fuzz_segment(&mut b, 0xE1, &exif);
    fuzz_segment(&mut b, 0xEB, &fuzz_payload(p));
    fuzz_segment(&mut b, 0xC4, &[0; 17]);
    fuzz_segment(&mut b, 0xDA, &[1, 1, 0, 1, 63, 0]);
    b.extend_from_slice(&[0xBC, 0xFF, 0x00, 0xDE]);
    b.extend_from_slice(&[0xFF, 0xD9]);
    // A second picture after the end, with its own EXIF.
    b.extend_from_slice(&[0xFF, 0xD8]);
    fuzz_segment(&mut b, 0xE1, &exif);
    b.extend_from_slice(&fuzz_payload(p));
    b.extend_from_slice(&[0xFF, 0xD9]);
    b
}

fn fuzz_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0; 4]);
}

fn fuzz_png(p: &[u8]) -> Vec<u8> {
    let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
    fuzz_chunk(&mut b, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    fuzz_chunk(&mut b, b"eXIf", &fuzz_tiff(p));
    fuzz_chunk(&mut b, b"tEXt", &fuzz_payload(p));
    fuzz_chunk(&mut b, b"zTXt", &fuzz_payload(p));
    fuzz_chunk(&mut b, b"iTXt", &fuzz_payload(p));
    fuzz_chunk(&mut b, b"waSp", &fuzz_payload(p));
    fuzz_chunk(&mut b, b"IDAT", b"pixels");
    fuzz_chunk(&mut b, b"IEND", b"");
    b.extend_from_slice(&fuzz_payload(p));
    b
}

fn fuzz_riff(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(kind);
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
}

fn fuzz_webp(p: &[u8]) -> Vec<u8> {
    let mut b = b"RIFF\0\0\0\0WEBP".to_vec();
    fuzz_riff(&mut b, b"VP8X", &[0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    fuzz_riff(&mut b, b"VP8L", &[0x2F, 0, 0, 0, 0]);
    fuzz_riff(&mut b, b"EXIF", &fuzz_tiff(p));
    fuzz_riff(&mut b, b"XMP ", &fuzz_payload(p));
    fuzz_riff(&mut b, b"zzzz", &fuzz_payload(p));
    let size = u32::try_from(b.len() - 8).unwrap_or(0);
    b[4..8].copy_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&fuzz_payload(p));
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pictures(name: &str, max: u64, quota: u64) -> (Pictures, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wasp-pictures-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::blob::PlainBlobs::open(&dir).expect("store");
        (Pictures::new(Arc::new(store), max, quota), dir)
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut c = u32::try_from(data.len())
            .expect("len")
            .to_be_bytes()
            .to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&[0, 0, 0, 0]);
        c
    }

    /// A PNG with `extra` chunks between its header and its end.
    fn png(extra: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10];
        b.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        for c in extra {
            b.extend_from_slice(c);
        }
        b.extend(png_chunk(b"IDAT", b"pixels"));
        b.extend(png_chunk(b"IEND", b""));
        b
    }

    fn segment(marker: u8, data: &[u8]) -> Vec<u8> {
        let len = u16::try_from(data.len() + 2).expect("len");
        let mut s = vec![0xFF, marker];
        s.extend_from_slice(&len.to_be_bytes());
        s.extend_from_slice(data);
        s
    }

    /// An EXIF APP1 with an orientation and a stand-in for GPS data.
    fn exif(orientation: u16, little: bool) -> Vec<u8> {
        let mut d = vec![b'E', b'x', b'i', b'f', 0, 0];
        let u16b = |n: u16| {
            if little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            }
        };
        let u32b = |n: u32| {
            if little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            }
        };
        d.extend_from_slice(if little { b"II" } else { b"MM" });
        d.extend_from_slice(&u16b(42));
        d.extend_from_slice(&u32b(8));
        d.extend_from_slice(&u16b(2));
        d.extend_from_slice(&u16b(0x010F)); // the camera's make
        d.extend_from_slice(&u16b(2));
        d.extend_from_slice(&u32b(4));
        d.extend_from_slice(b"Cam\0");
        d.extend_from_slice(&u16b(0x0112));
        d.extend_from_slice(&u16b(3));
        d.extend_from_slice(&u32b(1));
        d.extend_from_slice(&u16b(orientation));
        d.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        d.extend_from_slice(b"GPS 51.5N 0.1W");
        segment(0xE1, &d)
    }

    fn jpeg(app: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0xFF, 0xD8];
        b.extend(segment(0xE0, b"JFIF\0\x01\x01"));
        for s in app {
            b.extend_from_slice(s);
        }
        b.extend(segment(0xDB, &[0; 65]));
        b.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        b.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        b.extend_from_slice(&[0xFF, 0xD9]);
        b
    }

    fn kept(dir: &std::path::Path, file: &str) -> Vec<u8> {
        let id: BlobId = file.split('.').next().expect("id").parse().expect("hash");
        let store = crate::blob::PlainBlobs::open(dir).expect("store");
        crate::blob::read_all(&store, &id)
            .expect("read")
            .expect("there")
    }

    #[test]
    fn only_pictures_by_their_bytes_and_within_the_size_are_kept() {
        let (p, dir) = pictures("keep", 256, 1 << 20);
        let png = png(&[]);
        let file = p.keep(1, &png).expect("a PNG");
        assert!(crate::content::picture_file_ok(&file), "{file}");
        assert!(file.ends_with(".png"));
        assert_eq!(
            p.keep(1, &png).expect("again"),
            file,
            "the same bytes, the same name"
        );
        assert!(p.keep(1, &jpeg(&[])).expect("JPEG").ends_with(".jpg"));
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;";
        assert!(p.keep(1, gif).expect("GIF").ends_with(".gif"));
        for bad in [
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"[..],
            b"%PDF-1.7",
            b"just text",
            // Magic bytes with nothing that adds up behind them.
            b"\x89PNG\r\n\x1a\nnot chunks",
            &[0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF],
            b"RIFF\x04\x00\x00\x00WEBP",
        ] {
            assert_eq!(p.keep(1, bad), Err(Refused::Type), "{bad:?}");
        }
        assert_eq!(p.keep(1, b""), Err(Refused::Size(256)));
        let mut big = png.clone();
        big.resize(257, 0);
        assert_eq!(p.keep(1, &big), Err(Refused::Size(256)));
        assert!(Refused::Size(4096 * 1024).words().contains("4096 KB"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn camera_details_are_taken_out_and_the_way_up_is_kept() {
        let (p, dir) = pictures("strip", 1 << 16, 1 << 20);
        for little in [false, true] {
            let photo = jpeg(&[exif(6, little), segment(0xED, b"Photoshop 3.0 IPTC")]);
            let file = p.keep(1, &photo).expect("JPEG");
            let got = kept(&dir, &file);
            let has = |needle: &[u8]| got.windows(needle.len()).any(|w| w == needle);
            assert!(!has(b"GPS 51.5N"), "the EXIF is gone");
            assert!(!has(b"Cam"), "the camera's make is gone");
            assert!(!has(b"Photoshop"), "APP13 is gone");
            assert!(has(b"JFIF"), "other segments stay");
            assert!(got.starts_with(&[0xFF, 0xD8]) && got.ends_with(&[0xFF, 0xD9]));
            assert!(has(&exif_turned(6)), "the orientation stays");
            assert_eq!(orientation(&exif_turned(6)[4..]), Some(6));
            assert!(
                has(&[
                    0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56
                ]),
                "the scan is kept as it is"
            );
        }
        // Upright: no EXIF of its own.
        let file = p.keep(1, &jpeg(&[exif(1, false)])).expect("JPEG");
        assert!(!kept(&dir, &file).windows(4).any(|w| w == b"Exif"));

        // A JPEG's comment.
        let file = p
            .keep(
                1,
                &jpeg(&[
                    segment(0xFE, b"taken at 51.5N"),
                    segment(0xE2, b"ICC_PROFILE\0x"),
                ]),
            )
            .expect("JPEG");
        let got = kept(&dir, &file);
        assert!(
            !got.windows(5).any(|w| w == b"taken"),
            "the comment is gone"
        );
        assert!(
            got.windows(11).any(|w| w == b"ICC_PROFILE"),
            "the colour profile stays"
        );

        // Other APP segments, and a second picture after the end with EXIF
        // of its own, as phones write.
        let mut photo = jpeg(&[segment(0xEC, b"Ducky GPS 51.5N"), segment(0xE2, b"MPF\0x")]);
        photo.extend_from_slice(&jpeg(&[exif(1, false)]));
        let got = kept(&dir, &p.keep(1, &photo).expect("JPEG"));
        assert!(
            !got.windows(5)
                .any(|w| w == b"Ducky" || w == b"MPF\0x" || w == b"Exif\0")
        );
        assert!(got.ends_with(&[0xFF, 0xD9]));
        assert_eq!(got, jpeg(&[]), "only the picture");

        // A PNG's eXIf and text chunks, and anything after its end; its
        // colour chunks stay.
        let mut with = png(&[
            png_chunk(b"eXIf", b"GPS 51.5N"),
            png_chunk(b"tEXt", b"Title\0x"),
            png_chunk(b"zTXt", b"Author\0\0x"),
            png_chunk(b"iTXt", b"GPS\0\0\0\0\0x"),
            png_chunk(b"tIME", &[7, 234, 12, 12, 10, 0, 0]),
            png_chunk(b"iCCP", b"sRGB\0\0x"),
            png_chunk(b"gAMA", &[0, 0, 177, 143]),
            png_chunk(b"waSp", b"a private chunk"),
        ]);
        with.extend_from_slice(b"<script>after the end</script>");
        let got = kept(&dir, &p.keep(1, &with).expect("PNG"));
        assert_eq!(
            got,
            png(&[
                png_chunk(b"iCCP", b"sRGB\0\0x"),
                png_chunk(b"gAMA", &[0, 0, 177, 143])
            ])
        );

        // A WebP's EXIF and XMP chunks, its size and flags to match.
        let mut webp = b"RIFF\0\0\0\0WEBP".to_vec();
        webp.extend_from_slice(b"VP8X\x0a\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        webp.extend_from_slice(b"VP8L\x05\x00\x00\x00\x2f\x00\x00\x00\x00\x00");
        webp.extend_from_slice(b"EXIF\x09\x00\x00\x00GPS 51.5N\x00");
        webp.extend_from_slice(b"XMP \x04\x00\x00\x00<x/>");
        let size = u32::try_from(webp.len() - 8).expect("size");
        webp[4..8].copy_from_slice(&size.to_le_bytes());
        let got = kept(&dir, &p.keep(1, &webp).expect("WebP"));
        assert!(
            !got.windows(4).any(|w| w == b"EXIF" || w == b"XMP "),
            "{got:?}"
        );
        assert_eq!(got[20], 0, "no metadata flags");
        assert_eq!(
            u32::from_le_bytes(got[4..8].try_into().expect("4")) as usize,
            got.len() - 8
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn metadata_between_the_scans_goes_and_the_new_exif_follows_jfif() {
        let mut photo = jpeg(&[exif(6, false)]);
        // A comment and an EXIF between two scans, as a progressive JPEG
        // can carry them.
        let eoi = photo.len() - 2;
        let mut between = segment(0xFE, b"GPS 47.6N");
        between.extend(exif(3, true));
        between.extend(segment(0xDA, &[1, 1, 0, 1, 63, 0]));
        between.extend_from_slice(&[0x77, 0xFF, 0x00]);
        photo.splice(eoi..eoi, between);
        let out = strip_metadata(&photo).expect("JPEG");
        let has = |needle: &[u8]| out.windows(needle.len()).any(|w| w == needle);
        assert!(!has(b"GPS 47.6N") && !has(b"GPS 51.5N"), "{out:?}");
        assert!(has(&[
            0xFF, 0xDA, 0, 8, 1, 1, 0, 1, 63, 0, 0x77, 0xFF, 0x00, 0xFF, 0xD9
        ]));
        // JFIF first, then the new EXIF, from the first block with one.
        let jfif = segment(0xE0, b"JFIF\0\x01\x01");
        assert_eq!(&out[2..2 + jfif.len()], &jfif[..]);
        assert!(out[2 + jfif.len()..].starts_with(&exif_turned(6)));
        assert_eq!(out.windows(4).filter(|w| *w == b"Exif").count(), 1);
        // Without JFIF, the EXIF comes first.
        let mut bare = vec![0xFF, 0xD8];
        bare.extend(exif(8, false));
        bare.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        bare.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        let out = strip_metadata(&bare).expect("JPEG");
        assert!(out[2..].starts_with(&exif_turned(8)), "{out:?}");
    }

    #[test]
    fn a_webp_whose_only_image_chunk_is_dropped_is_refused() {
        // An empty VP8X (dropped) beside an empty ALPH and ICCP (kept):
        // nothing that is a picture would come out.
        let mut b = b"RIFF\0\0\0\0WEBP".to_vec();
        for (kind, len) in [(b"ALPH", 0u32), (b"VP8X", 0), (b"ICCP", 0)] {
            b.extend_from_slice(kind);
            b.extend_from_slice(&len.to_le_bytes());
        }
        let size = u32::try_from(b.len() - 8).expect("size");
        b[4..8].copy_from_slice(&size.to_le_bytes());
        assert_eq!(strip_metadata(&b), None);
        // A VP8X shorter than its 10-byte header is refused, with or
        // without a picture after it; a whole one is stable.
        for len in 0..=10u32 {
            for with_picture in [false, true] {
                let mut w = b"RIFF\0\0\0\0WEBP".to_vec();
                w.extend_from_slice(b"VP8X");
                w.extend_from_slice(&len.to_le_bytes());
                w.extend(std::iter::repeat_n(0u8, len as usize + len as usize % 2));
                if with_picture {
                    w.extend_from_slice(b"VP8L");
                    w.extend_from_slice(&2u32.to_le_bytes());
                    w.extend_from_slice(&[0x2F, 0]);
                }
                let size = u32::try_from(w.len() - 8).expect("size");
                w[4..8].copy_from_slice(&size.to_le_bytes());
                match strip_metadata(&w) {
                    None => assert!(len < 10, "{len} {with_picture}"),
                    Some(out) => {
                        assert_eq!(len, 10, "{with_picture}");
                        assert_eq!(strip_metadata(&out), Some(out.clone()));
                    }
                }
            }
        }
    }

    #[test]
    fn fill_bytes_before_a_restart_marker_keep_the_scan_going() {
        let mut b = vec![0xFF, 0xD8];
        b.extend(segment(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        b.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        b.extend_from_slice(&[0x12, 0xFF, 0xFF, 0xD0, 0x34, 0xFF, 0xD9]);
        let out = strip_metadata(&b).expect("a JPEG");
        assert!(
            out.ends_with(&[0x12, 0xFF, 0xD0, 0x34, 0xFF, 0xD9]),
            "{out:?}"
        );
        assert_eq!(strip_metadata(&out), Some(out));
        // Before any scan, a restart marker is no way past the walk.
        let mut early = vec![0xFF, 0xD8, 0xFF, 0xD0, b'h', b'i'];
        early.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        early.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        assert_eq!(strip_metadata(&early), None);
    }

    #[test]
    fn a_zero_after_fill_bytes_is_not_a_marker() {
        // Scan data, fill bytes, then 0x00 where a marker should be.
        let mut b = vec![0xFF, 0xD8];
        b.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        b.extend_from_slice(&[0x12, 0xFF, 0xFF, 0x00, 0x00, 0x04, 0x80, 0x48, 0xFF, 0xD9]);
        assert_eq!(strip_metadata(&b), None);
    }

    #[test]
    fn stripping_never_grows_never_keeps_metadata_and_is_the_same_twice() {
        // A small xorshift: the same inputs every run.
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let payloads: [&[u8]; 4] = [b"", b"x", &[0xFF; 40], b"GPS 51.5N 0.1W, a camera, a name"];
        for p in payloads {
            for mode in 1u8..4 {
                let mut data = vec![mode];
                data.extend_from_slice(p);
                fuzz_strip(&data);
                let file = match mode {
                    1 => fuzz_jpeg(p),
                    2 => fuzz_png(p),
                    _ => fuzz_webp(p),
                };
                assert!(strip_metadata(&file).is_some(), "mode {mode} is a picture");
                // Every file cut short, and the same with bytes changed.
                for cut in 0..=file.len() {
                    fuzz_strip(&[&[0][..], &file[..cut]].concat());
                }
                for _ in 0..2000 {
                    let mut m = file.clone();
                    for _ in 0..1 + next() % 4 {
                        let at = usize::try_from(next() % m.len() as u64).expect("index");
                        m[at] = u8::try_from(next() & 0xFF).expect("byte");
                    }
                    fuzz_strip(&[&[0][..], &m].concat());
                }
            }
        }
        // Orientation from a crafted EXIF smaller than the one written is
        // dropped, so the picture still doesn't grow.
        let mut tiny = vec![0xFF, 0xD8];
        fuzz_segment(
            &mut tiny,
            0xE1,
            b"Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0",
        );
        fuzz_segment(&mut tiny, 0xDA, &[1, 1, 0, 0, 63, 0]);
        tiny.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        let out = strip_metadata(&tiny).expect("JPEG");
        assert!(out.len() <= tiny.len());
        assert!(!out.windows(4).any(|w| w == b"Exif"));
    }

    #[test]
    fn png_and_webp_keep_which_way_up_and_nothing_else_of_their_exif() {
        let (p, dir) = pictures("turn", 1 << 16, 1 << 20);
        // The TIFF data of an EXIF that turns the picture, with a make and
        // a stand-in for GPS data.
        let tiff = exif(8, true)[10..].to_vec();
        let got = kept(
            &dir,
            &p.keep(1, &png(&[png_chunk(b"eXIf", &tiff)])).expect("PNG"),
        );
        let has = |got: &[u8], needle: &[u8]| got.windows(needle.len()).any(|w| w == needle);
        assert!(!has(&got, b"GPS 51.5N") && !has(&got, b"Cam"));
        // Before the data, here right after the header, with a good CRC.
        let at = 8 + 25;
        assert_eq!(&got[at + 4..at + 8], b"eXIf");
        assert_eq!(&got[at + 8..at + 34], &tiff_turned(8));
        assert_eq!(
            u32::from_be_bytes(got[at + 34..at + 38].try_into().expect("4")),
            png_crc(&got[at + 4..at + 34])
        );
        assert_eq!(orientation_in(&got[at + 8..at + 34]), Some(8));
        // A PNG chunk's CRC, by the standard's own example: "IEND".
        assert_eq!(png_crc(b"IEND"), 0xAE42_6082);

        let mut webp = b"RIFF\0\0\0\0WEBP".to_vec();
        webp.extend_from_slice(b"VP8X\x0a\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        webp.extend_from_slice(b"VP8L\x05\x00\x00\x00\x2f\x00\x00\x00\x00\x00");
        let mut exif_chunk = b"EXIF".to_vec();
        let with_head = exif(3, false)[4..].to_vec();
        exif_chunk.extend_from_slice(&u32::try_from(with_head.len()).expect("len").to_le_bytes());
        exif_chunk.extend_from_slice(&with_head);
        if with_head.len() % 2 == 1 {
            exif_chunk.push(0);
        }
        webp.extend_from_slice(&exif_chunk);
        let size = u32::try_from(webp.len() - 8).expect("size");
        webp[4..8].copy_from_slice(&size.to_le_bytes());
        let got = kept(&dir, &p.keep(1, &webp).expect("WebP"));
        assert!(!has(&got, b"GPS 51.5N") && !has(&got, b"Cam"));
        assert_eq!(got[20], 0x08, "the EXIF flag, for the new chunk only");
        assert!(got.ends_with(&tiff_turned(3)));
        assert_eq!(
            u32::from_le_bytes(got[4..8].try_into().expect("4")) as usize,
            got.len() - 8
        );
        // A simple WebP (no VP8X) can't hold EXIF: it is only dropped.
        let mut simple = b"RIFF\0\0\0\0WEBPVP8L\x05\x00\x00\x00\x2f\x00\x00\x00\x00\x00".to_vec();
        simple.extend_from_slice(&exif_chunk);
        let size = u32::try_from(simple.len() - 8).expect("size");
        simple[4..8].copy_from_slice(&size.to_le_bytes());
        let got = kept(&dir, &p.keep(1, &simple).expect("WebP"));
        assert!(!has(&got, b"EXIF"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn each_editor_has_a_budget_and_a_refused_picture_spends_nothing() {
        let (p, dir) = pictures("budget", 1 << 16, 1 << 20);
        let p = p.with_budget(2, Duration::from_secs(3600));
        for _ in 0..5 {
            assert_eq!(p.keep(7, b"not a picture"), Err(Refused::Type));
        }
        p.keep(7, &png(&[])).expect("one");
        p.keep(7, &jpeg(&[])).expect("two");
        match p.keep(7, &png(&[])) {
            Err(Refused::SlowDown(ms)) => assert!(ms > 1000, "{ms}"),
            other => panic!("{other:?}"),
        }
        assert!(Refused::SlowDown(2500).words().contains("3 seconds"));
        p.keep(8, &png(&[])).expect("another editor's own budget");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_site_quota_counts_each_kept_picture_once() {
        let one = png(&[]);
        let (p, dir) = pictures("quota", 1 << 16, one.len() as u64 + 10);
        p.keep(1, &one).expect("fits");
        p.keep(1, &one).expect("the same bytes again cost nothing");
        assert_eq!(
            p.keep(1, &jpeg(&[])),
            Err(Refused::Quota(one.len() as u64 + 10))
        );
        assert!(
            Refused::Quota(1024 * 1024 * 1024)
                .words()
                .contains("1024 MB")
        );
        // A store opened again counts what is there.
        let again = Pictures::new(
            Arc::new(crate::blob::PlainBlobs::open(&dir).expect("store")),
            1 << 16,
            one.len() as u64 + 10,
        );
        assert!(matches!(again.keep(1, &jpeg(&[])), Err(Refused::Quota(_))));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A site with a sweep of its own: a grace of 100 s, and a clock the
    /// test moves (`ahead`, in seconds).
    struct Site {
        p: Pictures,
        content: Arc<Content>,
        ahead: Arc<std::sync::atomic::AtomicU64>,
        dir: std::path::PathBuf,
    }

    const GRACE: u64 = 100;

    /// Names what it holds, as a realm's profile pictures do.
    struct Named(Mutex<HashSet<BlobId>>);

    impl Shows for Named {
        fn shown(&self) -> Result<HashSet<BlobId>, String> {
            Ok(lock(&self.0).clone())
        }
    }

    /// A sweep whose clock runs `ahead` seconds past the real one. Not past
    /// a moment taken here: the store's times are real ones, so a slow
    /// machine between this and a put would leave the picture younger than
    /// the test means it to be, and a picture "past its grace" inside it.
    fn ahead_of_now(
        store: &Arc<dyn BlobStore>,
        ahead: &Arc<std::sync::atomic::AtomicU64>,
    ) -> PictureSweep {
        let a = ahead.clone();
        PictureSweep::with_clock(
            store.clone(),
            Duration::from_secs(GRACE),
            Arc::new(move || SystemTime::now() + Duration::from_secs(a.load(Ordering::SeqCst))),
        )
    }

    #[test]
    fn the_sweep_keeps_what_profile_pictures_name() {
        let store: Arc<dyn BlobStore> = Arc::new(crate::blob::PlainBlobs::new(Arc::new(
            crate::blob::MemoryObjects::default(),
        )));
        let ahead = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sweep = ahead_of_now(&store, &ahead);
        let named = store.put(&mut &b"named"[..], 100).expect("put").id;
        let old = store.put(&mut &b"old"[..], 100).expect("put").id;
        let shows: Arc<dyn Shows> = Arc::new(Named(Mutex::new(HashSet::from([named]))));
        sweep.watch_shows(&shows);
        // Twice is once.
        sweep.watch_shows(&shows);
        assert_eq!(lock(&sweep.inner.others).len(), 1);

        // Within the grace nothing goes.
        assert_eq!(sweep.sweep().expect("swept").removed, 0);
        ahead.store(GRACE + 1, Ordering::SeqCst);
        let swept = sweep.sweep().expect("swept");
        assert_eq!((swept.removed, swept.shown), (1, 1));
        assert!(store.exists(&named).expect("store"));
        assert!(!store.exists(&old).expect("store"));

        // Once nothing says what is named, nothing is removed.
        drop(shows);
        assert!(sweep.sweep().is_err());
        assert!(store.exists(&named).expect("store"));
    }

    #[test]
    fn memory_objects_keep_touch_and_remove() {
        use crate::blob::{MemoryObjects, Name, Objects};
        let objects = MemoryObjects::default();
        let name = Name([7; 32]);
        let mut w = objects.create().expect("create");
        std::io::Write::write_all(&mut w, b"abc").expect("write");
        assert!(w.keep(&name).expect("kept"));
        let mut again = objects.create().expect("create");
        std::io::Write::write_all(&mut again, b"other").expect("write");
        assert!(!again.keep(&name).expect("kept"));
        let mut read = String::new();
        std::io::Read::read_to_string(
            &mut objects.open(&name).expect("open").expect("there"),
            &mut read,
        )
        .expect("read");
        assert_eq!(read, "abc");
        assert_eq!(objects.size(&name).expect("size"), Some(3));
        assert!(objects.touch(&name).expect("touch"));
        let before = SystemTime::now() - Duration::from_secs(60);
        assert!(!objects.remove_untouched(&name, before).expect("kept"));
        assert!(
            objects
                .remove_untouched(&name, SystemTime::now())
                .expect("gone")
        );
        assert_eq!(objects.list().expect("list"), Vec::new());
    }

    fn swept_site(name: &str, quota: u64) -> Site {
        swept_site_with(name, quota, crate::content::Fields::default())
    }

    /// [`swept_site`], its entries with the custom fields `fields` declares.
    fn swept_site_with(name: &str, quota: u64, fields: crate::content::Fields) -> Site {
        // A folder of its own each time: the pictures here are the same
        // bytes on every run, so a folder left by an earlier process with
        // the same id would hold the same pictures with old times.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "wasp-sweep-{name}-{}-{nanos}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("a fresh folder");
        }
        let store: Arc<dyn BlobStore> =
            Arc::new(crate::blob::PlainBlobs::open(&dir).expect("store"));
        let ahead = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sweep = ahead_of_now(&store, &ahead);
        let p = Pictures::new(store, 1 << 16, quota).sharing(&sweep);
        let content = Arc::new(Content::new(
            crate::content::Manifest::new().with_fields(fields),
        ));
        sweep.watch(&content);
        Site {
            p,
            content,
            ahead,
            dir,
        }
    }

    impl Site {
        fn at(&self, secs: u64) {
            self.ahead.store(secs, Ordering::SeqCst);
        }
        fn sweep(&self) -> Swept {
            self.p.sweeper().sweep().expect("swept")
        }
        fn post(&self, slug: &str, files: &[&str]) {
            post_in(&self.content, slug, files);
        }
        /// What a sweep would see, for a failure to say: the pictures the
        /// entries show, and each picture in the store with its age.
        fn listing(&self) -> String {
            let now = SystemTime::now() + Duration::from_secs(self.ahead.load(Ordering::SeqCst));
            let mut shown = HashSet::new();
            for entry in self.content.snapshot().all_any() {
                shown_in(&entry, &mut shown);
            }
            let mut out = format!("{} shown by entries:", shown.len());
            for id in &shown {
                out.push_str(&format!(" {id}"));
            }
            out.push_str("; in the store:");
            for id in self.p.store.list().unwrap_or_default() {
                let age = match self.p.store.touched(&id) {
                    Ok(Some(at)) => match now.duration_since(at) {
                        Ok(d) => format!("{} s old", d.as_secs()),
                        Err(e) => format!("{} s ahead", e.duration().as_secs()),
                    },
                    other => format!("{other:?}"),
                };
                out.push_str(&format!(" {id} ({age})"));
            }
            out
        }
        fn there(&self, file: &str) -> bool {
            let id: BlobId = file.split('.').next().expect("id").parse().expect("hash");
            self.p.store.exists(&id).expect("store")
        }
    }

    /// Saves a post in `content` showing `files`.
    fn post_in(content: &Content, slug: &str, files: &[&str]) {
        let body: Vec<String> = std::iter::once("Some text.".to_owned())
            .chain(
                files
                    .iter()
                    .map(|f| crate::content::picture_markup("A picture", f)),
            )
            .collect();
        let body = body.join("\n\n");
        content
            .save(
                &crate::content::Draft {
                    kind: crate::content::Kind::Post,
                    slug,
                    title: "A post",
                    summary: "",
                    body: &body,
                    date: "2026-12-04",
                    meta: crate::content::Meta::default(),
                    fields: Vec::new(),
                    publish: crate::content::Publish::default(),
                },
                None,
            )
            .expect("saved");
    }

    /// A PNG of its own, told apart by `note`.
    /// A PNG told apart by its data.
    fn png_of(note: &str) -> Vec<u8> {
        let mut b = png(&[]);
        let at = b.len() - 12;
        b.splice(at..at, png_chunk(b"IDAT", note.as_bytes()));
        b
    }

    #[test]
    fn a_picture_no_entry_shows_goes_after_its_grace_and_a_shown_one_stays() {
        let site = swept_site("grace", 1 << 20);
        let shown = site.p.keep(1, &png_of("shown")).expect("kept");
        let unsaved = site.p.keep(1, &png_of("unsaved")).expect("kept");
        site.post("one", &[&shown]);
        let before = site.listing();
        let first = site.sweep();
        assert_eq!(
            (first.shown, first.waiting, first.removed),
            (1, 1, 0),
            "before the sweep: {before}"
        );
        // Well inside its grace: still there.
        site.at(GRACE - 30);
        assert_eq!(site.sweep().removed, 0);
        assert!(site.there(&unsaved));
        // Past it: gone, and the shown one stays.
        site.at(GRACE + 1);
        let swept = site.sweep();
        assert_eq!((swept.removed, swept.shown, swept.waiting), (1, 1, 0));
        assert!(swept.freed > 0);
        assert!(!site.there(&unsaved));
        assert!(site.there(&shown));
        // A draft shows its pictures too.
        let draft_pic = site.p.keep(1, &png_of("draft")).expect("kept");
        site.content
            .save(
                &crate::content::Draft {
                    kind: crate::content::Kind::Post,
                    slug: "plan",
                    title: "A plan",
                    summary: "",
                    body: &crate::content::picture_markup("", &draft_pic),
                    date: "2026-12-04",
                    meta: crate::content::Meta::default(),
                    fields: Vec::new(),
                    publish: crate::content::Publish {
                        draft: true,
                        ..crate::content::Publish::default()
                    },
                },
                None,
            )
            .expect("draft");
        site.at(10 * GRACE);
        assert_eq!(site.sweep().removed, 0);
        assert!(site.there(&draft_pic));
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    #[test]
    fn a_picture_named_only_in_an_owner_only_field_stays() {
        let config = wasp_core::suite::config::Config::from_text(
            "[content.fields.post.papers]\ntype = \"media\"\nvisible = \"owner\"\n",
        )
        .expect("config");
        let fields = crate::content::Fields::from_config(&config).expect("fields");
        let site = swept_site_with("owner-only", 1 << 20, fields);
        let papers = site.p.keep(1, &png_of("papers")).expect("kept");
        site.content
            .save(
                &crate::content::Draft {
                    kind: crate::content::Kind::Post,
                    slug: "boat",
                    title: "A boat",
                    summary: "",
                    body: "No picture in the text.",
                    date: "2026-12-04",
                    meta: crate::content::Meta::default(),
                    fields: vec![(
                        "papers".to_owned(),
                        format!("{}{papers}", crate::content::PICTURES),
                    )],
                    publish: crate::content::Publish::default(),
                },
                None,
            )
            .expect("saved");
        assert!(
            site.content
                .snapshot()
                .find("boat")
                .is_some_and(|e| e.fields.is_empty()),
            "the field is owner-only: not in the public list"
        );
        site.at(10 * GRACE);
        let before = site.listing();
        let swept = site.sweep();
        assert_eq!((swept.removed, swept.shown), (0, 1), "{before}");
        assert!(site.there(&papers));
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    #[test]
    fn a_picture_only_drafts_name_is_hidden_with_their_owners() {
        let config =
            wasp_core::suite::config::Config::from_text("[content.kind.listing]\nowners = true\n")
                .expect("config");
        let fields = crate::content::Fields::from_config(&config).expect("fields");
        let site = swept_site_with("hidden", 1 << 20, fields);
        let Some(listing) = site.content.snapshot().fields().kind("listing") else {
            panic!("kind");
        };
        let a = site.p.keep(1, &png_of("only-a-draft")).expect("kept");
        let b = site.p.keep(1, &png_of("draft-and-live")).expect("kept");
        let save = |slug: &str, files: &[&str], status: &str, owner: &str| {
            let body: Vec<String> = files
                .iter()
                .map(|f| crate::content::picture_markup("", f))
                .collect();
            site.content
                .save(
                    &crate::content::Draft {
                        kind: listing,
                        slug,
                        title: slug,
                        summary: "",
                        body: &body.join("\n\n"),
                        date: "2026-12-04",
                        meta: crate::content::Meta::default(),
                        fields: Vec::new(),
                        publish: crate::content::Publish {
                            owner: owner.to_owned(),
                            status: status.to_owned(),
                            ..crate::content::Publish::default()
                        },
                    },
                    None,
                )
                .expect("saved");
        };
        save("one", &[&a, &b], "review", "7");
        save("two", &[&a], "removed", "9");
        save("three", &[&b], "live", "7");
        let hidden = hidden_of(&site.content.snapshot());
        let id = |f: &str| {
            f.split('.')
                .next()
                .expect("id")
                .parse::<BlobId>()
                .expect("hash")
        };
        assert_eq!(hidden.len(), 1, "{hidden:?}");
        assert_eq!(
            hidden.get(&id(&a)),
            Some(&vec!["7".to_owned(), "9".to_owned()])
        );
        assert!(!hidden.contains_key(&id(&b)), "a live entry shows it");
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    #[test]
    fn a_picture_two_entries_show_stays_until_neither_does() {
        let one = png_of("one");
        let other = png_of("two");
        assert_eq!(one.len(), other.len());
        // Room for one of them.
        let site = swept_site("shared", one.len() as u64 + 8);
        let file = site.p.keep(1, &one).expect("kept");
        assert_eq!(site.p.keep(2, &one).expect("again"), file, "one hash");
        site.post("first", &[&file]);
        site.post("second", &[&file]);
        assert!(matches!(site.p.keep(1, &other), Err(Refused::Quota(_))));
        site.content.remove("first").expect("removed");
        site.at(GRACE + 1);
        let swept = site.sweep();
        assert_eq!((swept.removed, swept.shown), (0, 1), "the second shows it");
        assert!(site.there(&file));
        site.content.remove("second").expect("removed");
        assert_eq!(site.sweep().removed, 1, "added longer ago than its grace");
        assert!(!site.there(&file));
        // Its bytes no longer count against the quota.
        site.p.keep(1, &other).expect("room again");
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    #[test]
    fn a_picture_kept_while_a_sweep_runs_is_never_taken() {
        let site = swept_site("race", 1 << 20);
        let old = png_of("old");
        let old_file = site.p.keep(1, &old).expect("kept");
        assert_eq!(site.sweep().waiting, 1);
        site.at(5 * GRACE);
        // The store is listed, and then, before the sweep decides, the same
        // picture is added again and a new one too.
        let mut new_file = String::new();
        let swept = site
            .p
            .sweeper()
            .sweep_with(|| {
                assert_eq!(site.p.keep(1, &old).expect("again"), old_file);
                new_file = site.p.keep(1, &png_of("new")).expect("kept");
                site.p.sweeper().shown()
            })
            .expect("swept");
        assert_eq!(swept.removed, 0, "{swept:?}");
        assert!(site.there(&old_file) && site.there(&new_file));
        // Saved within the grace: shown from then on.
        site.post("late", &[&old_file, &new_file]);
        site.at(20 * GRACE);
        let swept = site.sweep();
        assert_eq!((swept.removed, swept.shown), (0, 2));

        // Pictures added from another thread while sweeps run: none goes.
        let stop = Arc::new(AtomicBool::new(false));
        let adder = {
            let (p, stop) = (site.p.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut files = Vec::new();
                for n in 0..200 {
                    files.push(p.keep(n, &png_of(&format!("busy {n}"))).expect("kept"));
                }
                stop.store(true, Ordering::SeqCst);
                files
            })
        };
        let mut sweeps = 0;
        while !stop.load(Ordering::SeqCst) || sweeps == 0 {
            let swept = site.sweep();
            assert_eq!(swept.removed, 0, "{swept:?}");
            sweeps += 1;
        }
        let files = adder.join().expect("adder");
        assert!(files.iter().all(|f| site.there(f)));
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    /// Sets the time the store last had `file` put to `ago` before now, as
    /// if it was added then.
    fn back_date(dir: &std::path::Path, file: &str, ago: Duration) {
        let hex = file.split('.').next().expect("id");
        let path = dir.join(&hex[..2]).join(&hex[2..4]).join(hex);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(SystemTime::now() - ago)
            .expect("back-dated");
    }

    #[test]
    fn a_picture_added_again_on_another_server_is_never_taken() {
        let site = swept_site("two-servers", 1 << 20);
        // Two pictures another server added long ago, that no entry shows.
        let (gone, again) = (png_of("gone"), png_of("again"));
        let mut files = Vec::new();
        for bytes in [&gone, &again] {
            let stored = site.p.store.put(&mut &bytes[..], 1 << 16).expect("put");
            files.push(format!("{}.png", stored.id));
            back_date(
                &site.dir,
                &files[files.len() - 1],
                Duration::from_secs(10 * GRACE),
            );
        }
        // That server adds one of them again, through its own handle on the
        // same folder, with a sweep of its own: nothing here hears of it.
        let other: Arc<dyn BlobStore> =
            Arc::new(crate::blob::PlainBlobs::open(&site.dir).expect("store"));
        let other = Pictures::new(other, 1 << 16, 1 << 20);
        assert_eq!(other.keep(1, &again).expect("kept"), files[1]);
        // A sweep here, as just after a restart, judges by the store's time.
        let swept = site.sweep();
        assert_eq!((swept.removed, swept.waiting), (1, 1), "{swept:?}");
        assert!(!site.there(&files[0]));
        assert!(site.there(&files[1]));
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    #[test]
    fn sites_sharing_a_store_each_count_their_entries() {
        let site = swept_site("two-sites", 1 << 20);
        let other = Arc::new(Content::new(crate::content::Manifest::new()));
        site.p.sweeper().watch(&other);
        let theirs = site.p.keep(1, &png_of("theirs")).expect("kept");
        post_in(&other, "elsewhere", &[&theirs]);
        site.sweep();
        site.at(5 * GRACE);
        let swept = site.sweep();
        assert_eq!((swept.removed, swept.shown), (0, 1));
        // With a site gone, nothing is swept: its entries can't be read.
        drop(other);
        assert!(site.p.sweeper().sweep().is_err());
        assert!(site.there(&theirs));
        let _ = std::fs::remove_dir_all(&site.dir);
    }

    #[test]
    fn pictures_are_found_wherever_an_entry_names_them() {
        let hash = "ab".repeat(32);
        let mut ids = HashSet::new();
        named_in(&format!("![x](/media/{hash}.png)"), &mut ids);
        named_in(
            &format!("https://example.test/blog/media/{}.jpg", "cd".repeat(32)),
            &mut ids,
        );
        named_in("/media/not-a-hash.png and /media/", &mut ids);
        named_in(&format!("/media/{}", "AB".repeat(32)), &mut ids);
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&hash.parse().expect("hash")));
        // A sweep with no site never removes anything.
        let (p, dir) = pictures("no-site", 1 << 16, 1 << 20);
        p.keep(1, &png(&[])).expect("kept");
        assert!(p.sweeper().sweep().is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
