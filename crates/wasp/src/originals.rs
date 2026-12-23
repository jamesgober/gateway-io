//! The originals store: photos and videos kept byte for byte, as they
//! came, under the SHA-256 of their bytes.
//!
//! An original is never changed. Resized and re-encoded copies are made
//! from it and can always be made again; the original is the one copy that
//! can't. So:
//!
//! - Its bytes go to a file of their own first: written to a temporary
//!   file, synced, then renamed into place, so no half file is ever seen
//!   under a final name. Only then is its record written to the database,
//!   with the SHA-256, the size and the type in the same commit. A crash
//!   between the two leaves a file no record names, which the sweep
//!   removes a day later; never a record without its file.
//! - Reads check the bytes against the SHA-256 ([`Originals::read`]), and
//!   [`Originals::check`] checks every file is there and a sample of them
//!   byte for byte, for the readings around a roll.
//! - A delete only marks the record. The original is hidden at once and
//!   can be brought back for [`DELETE_GRACE`] (30 days); after that the
//!   sweep removes the file and the record, and writes each removal to the
//!   audit file.
//! - A new original is refused once the disk it is kept on is
//!   [`REFUSE_PERCENT`] full, with a warning in the log from
//!   [`WARN_PERCENT`], so a full disk never takes the database and the
//!   backups down with it.
//!
//! The bytes are kept in a blob store of their own beside the realm's
//! others (`<blobs>/<realm>.originals`), sealed like them on a site with a
//! master secret: the files on disk and in every backup are ciphertext,
//! and only the database knows which original is which. Backups copy them
//! with the realm's other files and check each new one against its
//! SHA-256 as they do ([`Originals::verify_copy`]).
//!
//! Only JPEG, PNG, WebP, GIF, TIFF, HEIC and AVIF pictures and MP4,
//! QuickTime and WebM videos are kept, judged by their first bytes.

use std::collections::HashSet;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypt_io::hash::Sha256Hasher;

use crate::blob::{BlobError, BlobId, BlobKeys, BlobStore, Name, Objects};

/// How long a deleted original can be brought back before the sweep
/// removes it.
pub const DELETE_GRACE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long a file no record names (a crash between the file and its
/// record) is left before the sweep removes it.
pub const ORPHAN_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

/// The largest original, unless the site says otherwise.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// From how full the disk is warned about, in percent.
pub const WARN_PERCENT: f64 = 80.0;

/// From how full new originals are refused, in percent.
pub const REFUSE_PERCENT: f64 = 95.0;

/// How often the disk warning goes to the log at most.
const WARN_EVERY: Duration = Duration::from_secs(60 * 60);

/// The bytes read to tell an original's type.
const HEAD: usize = 64;

/// How often the background sweep runs.
const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);

/// Each realm's originals, by realm name, filled as the sites are made:
/// for the admin socket, the backups and the sweep.
pub type OriginalStores = Arc<Mutex<Vec<(String, Originals)>>>;

/// Realm `realm`'s originals in `stores`.
#[must_use]
pub fn find(stores: &OriginalStores, realm: &str) -> Option<Originals> {
    stores
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(r, _)| r == realm)
        .map(|(_, o)| o.clone())
}

/// Sweeps every realm's originals in `stores` once an hour, in a thread of
/// its own, until `stores` is gone.
pub fn start_sweeps(stores: &OriginalStores) {
    let me: Weak<Mutex<Vec<(String, Originals)>>> = Arc::downgrade(stores);
    let _ = std::thread::Builder::new()
        .name("wasp-originals".into())
        .spawn(move || {
            loop {
                std::thread::park_timeout(SWEEP_EVERY);
                let Some(stores) = me.upgrade() else {
                    return;
                };
                let all: Vec<Originals> = stores
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .map(|(_, o)| o.clone())
                    .collect();
                drop(stores);
                for o in all {
                    if let Err(why) = o.sweep() {
                        crate::events::warn(format!(
                            "originals of realm `{}`: the sweep stopped: {why}",
                            o.realm
                        ));
                    }
                }
            }
        });
}

/// An original's key: the SHA-256 of its bytes, written as 64 lowercase
/// hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OriginalKey(pub [u8; 32]);

impl OriginalKey {
    /// The key of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> OriginalKey {
        OriginalKey(crypt_io::hash::sha256(bytes))
    }
}

impl fmt::Display for OriginalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for OriginalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::str::FromStr for OriginalKey {
    type Err = String;

    /// Exactly 64 lowercase hex digits.
    fn from_str(s: &str) -> Result<OriginalKey, String> {
        let bad = || format!("`{s}` is not an original's key (64 lowercase hex digits)");
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        for (i, pair) in s.as_bytes().chunks(2).enumerate() {
            let text = std::str::from_utf8(pair).map_err(|_| bad())?;
            out[i] = u8::from_str_radix(text, 16).map_err(|_| bad())?;
        }
        Ok(OriginalKey(out))
    }
}

/// What an original is, by its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginalType {
    /// `image/jpeg`.
    Jpeg,
    /// `image/png`.
    Png,
    /// `image/webp`.
    Webp,
    /// `image/gif`.
    Gif,
    /// `image/tiff`.
    Tiff,
    /// `image/heic`.
    Heic,
    /// `image/avif`.
    Avif,
    /// `video/mp4`.
    Mp4,
    /// `video/quicktime`.
    Mov,
    /// `video/webm`.
    Webm,
}

const TYPES: [(OriginalType, &str, &str); 10] = [
    (OriginalType::Jpeg, "jpeg", "image/jpeg"),
    (OriginalType::Png, "png", "image/png"),
    (OriginalType::Webp, "webp", "image/webp"),
    (OriginalType::Gif, "gif", "image/gif"),
    (OriginalType::Tiff, "tiff", "image/tiff"),
    (OriginalType::Heic, "heic", "image/heic"),
    (OriginalType::Avif, "avif", "image/avif"),
    (OriginalType::Mp4, "mp4", "video/mp4"),
    (OriginalType::Mov, "mov", "video/quicktime"),
    (OriginalType::Webm, "webm", "video/webm"),
];

impl OriginalType {
    /// The type of a file starting with `head`, or `None` when it is not
    /// one kept.
    #[must_use]
    pub fn sniff(head: &[u8]) -> Option<OriginalType> {
        if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Some(OriginalType::Jpeg);
        }
        if head.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Some(OriginalType::Png);
        }
        if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
            return Some(OriginalType::Webp);
        }
        if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
            return Some(OriginalType::Gif);
        }
        if head.starts_with(b"II*\0") || head.starts_with(b"MM\0*") {
            return Some(OriginalType::Tiff);
        }
        if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            // Matroska; only its WebM kind is kept.
            return head
                .windows(4)
                .any(|w| w == b"webm")
                .then_some(OriginalType::Webm);
        }
        if head.len() >= 12 && &head[4..8] == b"ftyp" {
            let size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            let end = size.clamp(12, head.len());
            let major = &head[8..12];
            let compatible = head.get(16..end).unwrap_or(&[]);
            let brands: Vec<&[u8]> = std::iter::once(major)
                .chain(
                    compatible
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(<[u8; 4]>::as_slice),
                )
                .collect();
            let any = |names: &[&[u8; 4]]| brands.iter().any(|b| names.iter().any(|n| *b == *n));
            if any(&[b"avif", b"avis"]) {
                return Some(OriginalType::Avif);
            }
            if any(&[
                b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1",
            ]) {
                return Some(OriginalType::Heic);
            }
            if major == b"qt  " {
                return Some(OriginalType::Mov);
            }
            if any(&[
                b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1", b"M4V ",
                b"dash", b"3gp4", b"3gp5", b"3g2a",
            ]) {
                return Some(OriginalType::Mp4);
            }
        }
        None
    }

    /// Its name in the record (`jpeg`, `mp4`, ...).
    #[must_use]
    pub fn name(self) -> &'static str {
        TYPES
            .iter()
            .find(|(t, _, _)| *t == self)
            .map_or("", |(_, n, _)| n)
    }

    /// Its media type.
    #[must_use]
    pub fn media_type(self) -> &'static str {
        TYPES
            .iter()
            .find(|(t, _, _)| *t == self)
            .map_or("", |(_, _, m)| m)
    }

    /// The type named `name` in a record.
    #[must_use]
    pub fn parse(name: &str) -> Option<OriginalType> {
        TYPES
            .iter()
            .find(|(_, n, _)| *n == name)
            .map(|(t, _, _)| *t)
    }

    /// Whether it is a video.
    #[must_use]
    pub fn is_video(self) -> bool {
        matches!(
            self,
            OriginalType::Mp4 | OriginalType::Mov | OriginalType::Webm
        )
    }
}

/// An original's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Original {
    /// Its key: the SHA-256 of its bytes.
    pub key: OriginalKey,
    /// The blob its bytes are kept as.
    pub blob: BlobId,
    /// Its size in bytes.
    pub bytes: u64,
    /// What it is.
    pub kind: OriginalType,
    /// When it was first kept, in Unix milliseconds.
    pub at_ms: u64,
    /// The account that added it, when one did.
    pub by: Option<u128>,
    /// When it was deleted, in Unix milliseconds: hidden since, removed
    /// [`DELETE_GRACE`] later.
    pub deleted_ms: Option<u64>,
}

/// Where originals' records are kept: the database, at the same commit as
/// what else is written with them.
pub trait OriginalRecords: Send + Sync {
    /// Keeps `original`'s record, in place of the one with its key.
    ///
    /// # Errors
    ///
    /// The database's.
    fn put_original(&self, original: &Original) -> Result<(), String>;

    /// The record of the original keyed `key`, deleted or not.
    ///
    /// # Errors
    ///
    /// The database's.
    fn original(&self, key: &OriginalKey) -> Result<Option<Original>, String>;

    /// Removes the record of the original keyed `key`: `false` when there
    /// is none.
    ///
    /// # Errors
    ///
    /// The database's.
    fn remove_original(&self, key: &OriginalKey) -> Result<bool, String>;

    /// Every record, deleted ones too, in no order.
    ///
    /// # Errors
    ///
    /// The database's.
    fn originals(&self) -> Result<Vec<Original>, String>;
}

/// Why an original was not kept or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginalError {
    /// Not a type kept.
    Refused,
    /// Over the most allowed, in bytes.
    TooBig(u64),
    /// The disk is too full to keep more.
    DiskFull(String),
    /// Its bytes are not the ones its record names.
    Damaged(String),
    /// The store or the database failed.
    Store(String),
}

impl fmt::Display for OriginalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OriginalError::Refused => f.write_str(
                "only JPEG, PNG, WebP, GIF, TIFF, HEIC and AVIF pictures and MP4, QuickTime and WebM videos are kept",
            ),
            OriginalError::TooBig(max) => write!(f, "the file is over the most kept, {max} bytes"),
            OriginalError::DiskFull(why) | OriginalError::Damaged(why) | OriginalError::Store(why) => {
                f.write_str(why)
            }
        }
    }
}

impl std::error::Error for OriginalError {}

impl From<BlobError> for OriginalError {
    fn from(e: BlobError) -> OriginalError {
        OriginalError::Store(e.to_string())
    }
}

/// How full the disk at `path` is, in percent of the space a program may
/// use, as `df` shows it; `None` when the system doesn't say.
#[must_use]
pub fn used_percent(path: &Path) -> Option<f64> {
    let s = sys_lib::disk::space(path).ok()?;
    let used = s.total.raw().saturating_sub(s.free.raw());
    let usable = used.saturating_add(s.available.raw());
    if usable == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    Some(used as f64 * 100.0 / usable as f64)
}

type Reading = Arc<dyn Fn(&Path) -> Option<f64> + Send + Sync>;

/// The check before a new file is kept: refused from [`REFUSE_PERCENT`],
/// a warning in the log (at most hourly) from [`WARN_PERCENT`].
#[derive(Clone)]
pub struct DiskGuard {
    path: PathBuf,
    reading: Reading,
    warned: Arc<AtomicU64>,
}

impl fmt::Debug for DiskGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskGuard")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl DiskGuard {
    /// The check of the disk `path` is on.
    #[must_use]
    pub fn new(path: &Path) -> DiskGuard {
        DiskGuard::with_reading(path, Arc::new(used_percent))
    }

    /// The same, reading how full the disk is with `reading` (for tests).
    #[must_use]
    pub fn with_reading(path: &Path, reading: Reading) -> DiskGuard {
        DiskGuard {
            path: path.to_path_buf(),
            reading,
            warned: Arc::new(AtomicU64::new(0)),
        }
    }

    /// `Ok` when a new file may be kept; why not otherwise. A disk the
    /// system says nothing about is let through.
    ///
    /// # Errors
    ///
    /// When the disk is [`REFUSE_PERCENT`] full or more.
    pub fn check(&self) -> Result<(), String> {
        let Some(used) = (self.reading)(&self.path) else {
            return Ok(());
        };
        if used >= REFUSE_PERCENT {
            return Err(format!(
                "the disk is {used:.0}% full, so new files are refused until space is freed (from {REFUSE_PERCENT:.0}%)"
            ));
        }
        if used >= WARN_PERCENT {
            let now = secs(SystemTime::now());
            let last = self.warned.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= WARN_EVERY.as_secs()
                && self
                    .warned
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                crate::events::warn(format!(
                    "the disk holding {} is {used:.0}% full: new files are refused from {REFUSE_PERCENT:.0}%",
                    self.path.display()
                ));
            }
        }
        Ok(())
    }
}

/// An original as kept by [`Originals::put`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Added {
    /// Its record.
    pub original: Original,
    /// Whether it was new (`false`: the same bytes were kept already).
    pub new: bool,
}

/// What a sweep removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Originals deleted more than [`DELETE_GRACE`] ago, removed.
    pub removed: usize,
    /// Their bytes.
    pub bytes: u64,
    /// Files no record named, removed after [`ORPHAN_GRACE`].
    pub orphans: usize,
}

/// What [`Originals::check`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    /// Records, deleted ones too.
    pub records: usize,
    /// Of them, deleted.
    pub deleted: usize,
    /// Files in the store.
    pub files: u64,
    /// Their bytes, as kept.
    pub bytes: u64,
    /// Originals read and checked byte for byte.
    pub checked: usize,
    /// Records whose file is not there.
    pub missing: Vec<OriginalKey>,
    /// Originals whose bytes are not the ones their record names.
    pub damaged: Vec<OriginalKey>,
}

impl Checked {
    /// Whether every file is there and every one read was right.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.missing.is_empty() && self.damaged.is_empty()
    }

    /// One line, counts only.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "records {} (deleted {}), files {}, bytes {}, checked {}, missing {}, damaged {}",
            self.records,
            self.deleted,
            self.files,
            self.bytes,
            self.checked,
            self.missing.len(),
            self.damaged.len()
        )
    }
}

/// One realm's originals: their bytes in a blob store of their own, their
/// records in the database.
#[derive(Clone)]
pub struct Originals {
    store: Arc<dyn BlobStore>,
    files: Arc<dyn Objects>,
    keys: Option<Arc<BlobKeys>>,
    records: Arc<dyn OriginalRecords>,
    realm: String,
    max_bytes: u64,
    disk: Option<DiskGuard>,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
}

impl fmt::Debug for Originals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Originals")
            .field("realm", &self.realm)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl Originals {
    /// Realm `realm`'s originals: bytes in `files` (sealed under `keys`
    /// when given), records in `records`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn new(
        files: Arc<dyn Objects>,
        keys: Option<Arc<BlobKeys>>,
        records: Arc<dyn OriginalRecords>,
        realm: &str,
    ) -> Result<Originals, BlobError> {
        let store = crate::blob::over(files.clone(), keys.as_ref())?;
        Ok(Originals {
            store,
            files,
            keys,
            records,
            realm: realm.to_owned(),
            max_bytes: MAX_BYTES,
            disk: None,
            clock: Arc::new(SystemTime::now),
        })
    }

    /// The same, refusing originals over `max` bytes.
    #[must_use]
    pub fn with_max_bytes(mut self, max: u64) -> Originals {
        self.max_bytes = max;
        self
    }

    /// The same, refusing new originals when `disk` says so.
    #[must_use]
    pub fn with_disk(mut self, disk: DiskGuard) -> Originals {
        self.disk = Some(disk);
        self
    }

    /// The same, on `clock`'s time (for tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> SystemTime + Send + Sync>) -> Originals {
        self.clock = clock;
        self
    }

    /// The realm they are of.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The files their bytes are kept in (for backups).
    #[must_use]
    pub fn files(&self) -> Arc<dyn Objects> {
        self.files.clone()
    }

    /// Keeps the original `from` gives, byte for byte, added by `by`.
    /// The same bytes again keep the record there (and bring back a
    /// deleted one).
    ///
    /// # Errors
    ///
    /// [`OriginalError::Refused`] for a type not kept,
    /// [`OriginalError::TooBig`], [`OriginalError::DiskFull`], or the
    /// store's or the database's.
    pub fn put(&self, from: &mut dyn Read, by: Option<u128>) -> Result<Added, OriginalError> {
        if let Some(disk) = &self.disk {
            disk.check().map_err(OriginalError::DiskFull)?;
        }
        let mut head = Vec::with_capacity(HEAD);
        (&mut *from)
            .take(HEAD as u64)
            .read_to_end(&mut head)
            .map_err(|e| OriginalError::Store(format!("reading the file: {e}")))?;
        let kind = OriginalType::sniff(&head).ok_or(OriginalError::Refused)?;
        let mut tee = Tee {
            head: io::Cursor::new(head),
            rest: from,
            sha: Sha256Hasher::new(),
            read: 0,
        };
        let stored = self
            .store
            .put(&mut tee, self.max_bytes)
            .map_err(|e| match e {
                BlobError::TooBig => OriginalError::TooBig(self.max_bytes),
                BlobError::Store(why) => OriginalError::Store(why),
            })?;
        let Tee { sha, read, .. } = tee;
        if read != stored.size {
            return Err(OriginalError::Store(format!(
                "read {read} bytes but the store kept {}",
                stored.size
            )));
        }
        let key = OriginalKey(sha.finalize());
        // The file is whole and synced: now its record, with its SHA-256.
        if let Some(mut was) = self.records.original(&key).map_err(OriginalError::Store)? {
            if was.blob != stored.id || was.bytes != stored.size {
                return Err(OriginalError::Damaged(format!(
                    "original {key}: its record names other bytes than the ones with its SHA-256"
                )));
            }
            if was.deleted_ms.take().is_some() {
                self.records
                    .put_original(&was)
                    .map_err(OriginalError::Store)?;
            }
            return Ok(Added {
                original: was,
                new: false,
            });
        }
        let original = Original {
            key,
            blob: stored.id,
            bytes: stored.size,
            kind,
            at_ms: ms((self.clock)()),
            by,
            deleted_ms: None,
        };
        self.records
            .put_original(&original)
            .map_err(OriginalError::Store)?;
        Ok(Added {
            original,
            new: true,
        })
    }

    /// The record of original `key`, when it is there and not deleted.
    ///
    /// # Errors
    ///
    /// The database's.
    pub fn get(&self, key: &OriginalKey) -> Result<Option<Original>, OriginalError> {
        Ok(self
            .records
            .original(key)
            .map_err(OriginalError::Store)?
            .filter(|o| o.deleted_ms.is_none()))
    }

    /// Original `key`'s record and bytes, checked against its SHA-256;
    /// `None` when it is not there or deleted.
    ///
    /// # Errors
    ///
    /// [`OriginalError::Damaged`] when the bytes are not the ones its
    /// record names (or its file is gone), or the store's.
    pub fn read(&self, key: &OriginalKey) -> Result<Option<(Original, Vec<u8>)>, OriginalError> {
        let Some(original) = self.get(key)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        let Some(mut r) = self.store.open(&original.blob)? else {
            return Err(OriginalError::Damaged(format!(
                "original {key}: its file is missing"
            )));
        };
        r.read_to_end(&mut bytes)
            .map_err(|e| OriginalError::Damaged(format!("original {key}: {e}")))?;
        if bytes.len() as u64 != original.bytes || OriginalKey::of(&bytes) != *key {
            return Err(OriginalError::Damaged(format!(
                "original {key}: its bytes are not the ones its record names"
            )));
        }
        Ok(Some((original, bytes)))
    }

    /// Deletes original `key`: hidden at once, removed by the sweep after
    /// [`DELETE_GRACE`]. `false` when it is not there or deleted already.
    ///
    /// # Errors
    ///
    /// The database's.
    pub fn delete(&self, key: &OriginalKey) -> Result<bool, OriginalError> {
        let Some(mut original) = self.get(key)? else {
            return Ok(false);
        };
        original.deleted_ms = Some(ms((self.clock)()));
        self.records
            .put_original(&original)
            .map_err(OriginalError::Store)?;
        Ok(true)
    }

    /// Brings back deleted original `key`: `false` when it is not there or
    /// not deleted.
    ///
    /// # Errors
    ///
    /// The database's.
    pub fn restore(&self, key: &OriginalKey) -> Result<bool, OriginalError> {
        let Some(mut original) = self.records.original(key).map_err(OriginalError::Store)? else {
            return Ok(false);
        };
        if original.deleted_ms.take().is_none() {
            return Ok(false);
        }
        self.records
            .put_original(&original)
            .map_err(OriginalError::Store)?;
        Ok(true)
    }

    /// Every record, deleted ones too, the newest first.
    ///
    /// # Errors
    ///
    /// The database's.
    pub fn list(&self) -> Result<Vec<Original>, OriginalError> {
        let mut all = self.records.originals().map_err(OriginalError::Store)?;
        all.sort_by(|a, b| b.at_ms.cmp(&a.at_ms).then(a.key.cmp(&b.key)));
        Ok(all)
    }

    /// Removes the originals deleted more than [`DELETE_GRACE`] ago (the
    /// record first, then the file) and the files no record names that
    /// were last kept more than [`ORPHAN_GRACE`] ago. Each removal goes to
    /// the audit file.
    ///
    /// # Errors
    ///
    /// The store's or the database's; what was removed before stays
    /// removed.
    pub fn sweep(&self) -> Result<Swept, String> {
        let now = (self.clock)();
        let now_ms = ms(now);
        let grace_ms = u64::try_from(DELETE_GRACE.as_millis()).unwrap_or(u64::MAX);
        let mut swept = Swept::default();
        let mut named = HashSet::new();
        for o in self.records.originals()? {
            let Some(deleted) = o
                .deleted_ms
                .filter(|d| now_ms >= d.saturating_add(grace_ms))
            else {
                named.insert(o.blob);
                continue;
            };
            if !self.records.remove_original(&o.key)? {
                continue;
            }
            // The file only when nothing kept it again since the delete:
            // the same bytes put again make a new record of their own.
            let cutoff = UNIX_EPOCH + Duration::from_millis(deleted);
            let gone = self
                .store
                .remove_untouched(&o.blob, cutoff)
                .map_err(|e| e.to_string())?;
            swept.removed += 1;
            swept.bytes += o.bytes;
            crate::events::audit_with(
                &self.realm,
                "sweep",
                "original_removed",
                "",
                &format!(
                    "{} {} bytes, deleted at {deleted} ms{}",
                    o.key,
                    o.bytes,
                    if gone {
                        ""
                    } else {
                        ", file kept (added again)"
                    }
                ),
            );
        }
        let cutoff = now.checked_sub(ORPHAN_GRACE).unwrap_or(UNIX_EPOCH);
        for id in self.store.list().map_err(|e| e.to_string())? {
            if named.contains(&id) {
                continue;
            }
            if self
                .store
                .remove_untouched(&id, cutoff)
                .map_err(|e| e.to_string())?
            {
                swept.orphans += 1;
                crate::events::audit_with(
                    &self.realm,
                    "sweep",
                    "original_orphan_removed",
                    "",
                    "a file no record named",
                );
            }
        }
        Ok(swept)
    }

    /// Checks every record's file is there, and reads byte for byte every
    /// original added since `since_ms` and `sample` more picked at random.
    ///
    /// # Errors
    ///
    /// The store's or the database's (not a damaged or missing file:
    /// those are in what it returns).
    pub fn check(&self, sample: usize, since_ms: Option<u64>) -> Result<Checked, String> {
        let all = self.records.originals()?;
        let usage = self.store.usage().map_err(|e| e.to_string())?;
        let mut out = Checked {
            records: all.len(),
            deleted: all.iter().filter(|o| o.deleted_ms.is_some()).count(),
            files: usage.blobs,
            bytes: usage.bytes,
            ..Checked::default()
        };
        let mut rest = Vec::new();
        let mut pick = Vec::new();
        for o in &all {
            if !self.store.exists(&o.blob).map_err(|e| e.to_string())? {
                out.missing.push(o.key);
            } else if since_ms.is_some_and(|s| o.at_ms >= s) {
                pick.push(o);
            } else {
                rest.push(o);
            }
        }
        let mut seed = seed();
        let take = sample.min(rest.len());
        for i in 0..take {
            let j = i + usize::try_from(next(&mut seed) % (rest.len() - i) as u64).unwrap_or(0);
            rest.swap(i, j);
        }
        pick.extend(rest.into_iter().take(take));
        for o in pick {
            out.checked += 1;
            match verify_in(self.store.as_ref(), o) {
                Ok(()) => {}
                Err(Verdict::Missing) => out.missing.push(o.key),
                Err(Verdict::Damaged(_)) => out.damaged.push(o.key),
            }
        }
        Ok(out)
    }

    /// Checks `original`'s copy in `files` (a backup's copy of the store)
    /// byte for byte against its SHA-256.
    ///
    /// # Errors
    ///
    /// Why the copy is missing or not right.
    pub fn verify_copy(&self, files: Arc<dyn Objects>, original: &Original) -> Result<(), String> {
        let store = crate::blob::over(files, self.keys.as_ref()).map_err(|e| e.to_string())?;
        verify_in(store.as_ref(), original).map_err(|v| match v {
            Verdict::Missing => format!("original {}: not in the copy", original.key),
            Verdict::Damaged(why) => why,
        })
    }

    /// Whether `original`'s copy in `files` is there, without reading it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn copy_exists(
        &self,
        files: Arc<dyn Objects>,
        original: &Original,
    ) -> Result<bool, String> {
        let store = crate::blob::over(files, self.keys.as_ref()).map_err(|e| e.to_string())?;
        store.exists(&original.blob).map_err(|e| e.to_string())
    }

    /// Every record, for backups (deleted ones too: their files are kept
    /// until the sweep).
    ///
    /// # Errors
    ///
    /// The database's.
    pub fn records(&self) -> Result<Vec<Original>, String> {
        self.records.originals()
    }

    /// The names the files of `records` are kept under in this store and
    /// in a backup's copy of it: a backup never deletes a copy one of them
    /// names. A sealed store names both the sealed name and the plain one
    /// (plain files can still be there until the store is marked sealed).
    #[must_use]
    pub fn copy_names(&self, records: &[Original]) -> HashSet<Name> {
        let mut names = HashSet::with_capacity(records.len() * 2);
        for o in records {
            names.insert(Name(o.blob.0));
            if let Some(keys) = &self.keys {
                names.insert(keys.name(&o.blob));
            }
        }
        names
    }
}

enum Verdict {
    Missing,
    Damaged(String),
}

/// Reads `original`'s blob from `store` and checks its size and SHA-256.
fn verify_in(store: &dyn BlobStore, original: &Original) -> Result<(), Verdict> {
    let key = original.key;
    let mut r = match store.open(&original.blob) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(Verdict::Missing),
        Err(e) => return Err(Verdict::Damaged(format!("original {key}: {e}"))),
    };
    let mut sha = Sha256Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut read = 0u64;
    loop {
        let n = r
            .read(&mut buf)
            .map_err(|e| Verdict::Damaged(format!("original {key}: {e}")))?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        read += n as u64;
    }
    if read != original.bytes || sha.finalize() != key.0 {
        return Err(Verdict::Damaged(format!(
            "original {key}: its bytes are not the ones its record names"
        )));
    }
    Ok(())
}

/// The bytes already read to tell the type, then the rest, hashed and
/// counted as the store takes them.
struct Tee<'a> {
    head: io::Cursor<Vec<u8>>,
    rest: &'a mut dyn Read,
    sha: Sha256Hasher,
    read: u64,
}

impl Read for Tee<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = self.head.read(buf)?;
        if n == 0 {
            n = self.rest.read(buf)?;
        }
        self.sha.update(&buf[..n]);
        self.read += n as u64;
        Ok(n)
    }
}

fn ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A seed for picking the sample: not secret, only different each time.
fn seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    u64::from(nanos) ^ 0x9E37_79B9_7F4A_7C15 ^ (std::process::id() as u64).rotate_left(32)
}

/// splitmix64.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::blob::MemoryObjects;
    use std::collections::HashMap;

    /// Records kept in memory.
    #[derive(Default)]
    pub(crate) struct MemoryRecords(Mutex<HashMap<OriginalKey, Original>>);

    impl OriginalRecords for MemoryRecords {
        fn put_original(&self, o: &Original) -> Result<(), String> {
            self.0.lock().expect("lock").insert(o.key, o.clone());
            Ok(())
        }
        fn original(&self, key: &OriginalKey) -> Result<Option<Original>, String> {
            Ok(self.0.lock().expect("lock").get(key).cloned())
        }
        fn remove_original(&self, key: &OriginalKey) -> Result<bool, String> {
            Ok(self.0.lock().expect("lock").remove(key).is_some())
        }
        fn originals(&self) -> Result<Vec<Original>, String> {
            Ok(self.0.lock().expect("lock").values().cloned().collect())
        }
    }

    pub(crate) fn jpeg(n: usize) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8, 0xFF, 0xE0];
        v.extend((0..n).map(|i| u8::try_from(i % 251).unwrap_or(0)));
        v
    }

    fn at(clock: &Arc<Mutex<SystemTime>>) -> Arc<dyn Fn() -> SystemTime + Send + Sync> {
        let c = clock.clone();
        Arc::new(move || *c.lock().expect("lock"))
    }

    fn store(clock: &Arc<Mutex<SystemTime>>) -> (Originals, Arc<MemoryRecords>) {
        let records = Arc::new(MemoryRecords::default());
        let o = Originals::new(
            Arc::new(MemoryObjects::default()),
            None,
            records.clone(),
            "users",
        )
        .expect("store")
        .with_clock(at(clock));
        (o, records)
    }

    #[test]
    fn keys_are_sha256_in_lowercase_hex() {
        let k = OriginalKey::of(b"abc");
        assert_eq!(
            k.to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(k.to_string().parse::<OriginalKey>(), Ok(k));
        assert!(k.to_string().to_uppercase().parse::<OriginalKey>().is_err());
        assert!("ab".parse::<OriginalKey>().is_err());
        assert!(format!("{k}0").parse::<OriginalKey>().is_err());
    }

    #[test]
    fn types_are_told_by_their_first_bytes() {
        let ftyp = |major: &[u8; 4], compat: &[&[u8; 4]]| {
            let mut v = Vec::new();
            let size = 16 + 4 * compat.len();
            v.extend(u32::try_from(size).expect("size").to_be_bytes());
            v.extend(b"ftyp");
            v.extend(major);
            v.extend([0, 0, 0, 0]);
            for c in compat {
                v.extend(*c);
            }
            v.extend([0u8; 8]);
            v
        };
        let cases: Vec<(Vec<u8>, Option<OriginalType>)> = vec![
            (jpeg(10), Some(OriginalType::Jpeg)),
            (b"\x89PNG\r\n\x1a\n....".to_vec(), Some(OriginalType::Png)),
            (b"RIFF\0\0\0\0WEBPVP8 ".to_vec(), Some(OriginalType::Webp)),
            (b"GIF89a..".to_vec(), Some(OriginalType::Gif)),
            (b"II*\0....".to_vec(), Some(OriginalType::Tiff)),
            (ftyp(b"heic", &[b"mif1"]), Some(OriginalType::Heic)),
            (ftyp(b"mif1", &[b"avif"]), Some(OriginalType::Avif)),
            (ftyp(b"avif", &[]), Some(OriginalType::Avif)),
            (ftyp(b"qt  ", &[b"qt  "]), Some(OriginalType::Mov)),
            (ftyp(b"isom", &[b"mp41"]), Some(OriginalType::Mp4)),
            (ftyp(b"M4A ", &[b"M4A "]), None),
            (
                [&[0x1A, 0x45, 0xDF, 0xA3][..], b"\x42\x82\x84webm"].concat(),
                Some(OriginalType::Webm),
            ),
            (
                [&[0x1A, 0x45, 0xDF, 0xA3][..], b"\x42\x82\x88matroska"].concat(),
                None,
            ),
            (b"<svg xmlns=".to_vec(), None),
            (b"%PDF-1.7".to_vec(), None),
            (Vec::new(), None),
        ];
        for (bytes, want) in cases {
            assert_eq!(OriginalType::sniff(&bytes), want, "{bytes:?}");
        }
        for (t, name, _) in TYPES {
            assert_eq!(OriginalType::parse(name), Some(t));
            assert_eq!(t.name(), name);
        }
        assert!(OriginalType::Mov.is_video() && !OriginalType::Heic.is_video());
    }

    #[test]
    fn an_original_is_kept_byte_for_byte_once() {
        let clock = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_000_000)));
        let (o, records) = store(&clock);
        let bytes = jpeg(200_000);
        let added = o.put(&mut bytes.as_slice(), Some(7)).expect("put");
        assert!(added.new);
        assert_eq!(added.original.key, OriginalKey::of(&bytes));
        assert_eq!(added.original.bytes, bytes.len() as u64);
        assert_eq!(added.original.kind, OriginalType::Jpeg);
        assert_eq!(added.original.by, Some(7));
        let (rec, back) = o.read(&added.original.key).expect("read").expect("there");
        assert_eq!((rec, back), (added.original.clone(), bytes.clone()));
        let again = o.put(&mut bytes.as_slice(), None).expect("again");
        assert!(!again.new);
        assert_eq!(again.original, added.original, "the first record stays");
        assert_eq!(records.originals().expect("all").len(), 1);
        assert_eq!(
            o.put(&mut &b"<svg onload=x>"[..], None),
            Err(OriginalError::Refused)
        );
        let small = o.clone().with_max_bytes(100);
        assert_eq!(
            small.put(&mut jpeg(500).as_slice(), None),
            Err(OriginalError::TooBig(100))
        );
        assert_eq!(records.originals().expect("all").len(), 1);
    }

    #[test]
    fn a_full_disk_refuses_new_originals() {
        let clock = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_000_000)));
        let (o, _) = store(&clock);
        let level = Arc::new(Mutex::new(Some(50.0)));
        let l = level.clone();
        let o = o.with_disk(DiskGuard::with_reading(
            Path::new("."),
            Arc::new(move |_| *l.lock().expect("lock")),
        ));
        assert!(o.put(&mut jpeg(10).as_slice(), None).is_ok());
        *level.lock().expect("lock") = Some(90.0);
        assert!(o.put(&mut jpeg(11).as_slice(), None).is_ok(), "only warned");
        *level.lock().expect("lock") = Some(95.0);
        let refused = o.put(&mut jpeg(12).as_slice(), None);
        assert!(
            matches!(&refused, Err(OriginalError::DiskFull(why)) if why.contains("95% full")),
            "{refused:?}"
        );
        *level.lock().expect("lock") = None;
        assert!(o.put(&mut jpeg(13).as_slice(), None).is_ok(), "no reading");
    }

    #[test]
    fn a_delete_hides_at_once_and_the_sweep_removes_after_the_grace() {
        // Files are stamped by the real clock: the delete comes after.
        let clock = Arc::new(Mutex::new(SystemTime::now() + Duration::from_secs(10)));
        let (o, records) = store(&clock);
        let keep = o.put(&mut jpeg(1000).as_slice(), None).expect("keep");
        let gone = o.put(&mut jpeg(2000).as_slice(), None).expect("gone");
        let key = gone.original.key;
        assert!(o.delete(&key).expect("deleted"));
        assert!(!o.delete(&key).expect("once"));
        assert_eq!(o.get(&key).expect("get"), None);
        assert_eq!(o.read(&key).expect("read"), None);
        assert!(o.restore(&key).expect("restored"));
        assert!(!o.restore(&key).expect("not deleted"));
        assert!(o.get(&key).expect("get").is_some());
        assert!(o.delete(&key).expect("deleted"));
        *clock.lock().expect("lock") += DELETE_GRACE - Duration::from_secs(1);
        assert_eq!(o.sweep().expect("sweep"), Swept::default());
        assert!(o.restore(&key).expect("still within the grace"));
        assert!(o.delete(&key).expect("deleted"));
        *clock.lock().expect("lock") += DELETE_GRACE;
        let swept = o.sweep().expect("sweep");
        assert_eq!((swept.removed, swept.bytes), (1, gone.original.bytes));
        assert_eq!(records.originals().expect("all").len(), 1);
        assert!(!o.restore(&key).expect("gone"));
        let check = o.check(10, None).expect("check");
        assert!(check.clean(), "{check:?}");
        assert_eq!((check.records, check.files), (1, 1));
        assert!(o.read(&keep.original.key).expect("read").is_some());
    }

    #[test]
    fn a_file_no_record_names_is_removed_after_a_day() {
        let clock = Arc::new(Mutex::new(SystemTime::now()));
        let (o, records) = store(&clock);
        let added = o.put(&mut jpeg(300).as_slice(), None).expect("put");
        // A crash between the file and its record.
        records.remove_original(&added.original.key).expect("rm");
        assert_eq!(o.sweep().expect("sweep").orphans, 0, "touched just now");
        *clock.lock().expect("lock") += ORPHAN_GRACE + Duration::from_secs(60);
        assert_eq!(o.sweep().expect("sweep").orphans, 1);
        assert_eq!(o.check(0, None).expect("check").files, 0);
    }

    #[test]
    fn the_check_finds_missing_and_damaged_files() {
        let clock = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_000_000)));
        let records = Arc::new(MemoryRecords::default());
        let files = Arc::new(MemoryObjects::default());
        let o = Originals::new(files.clone(), None, records.clone(), "users")
            .expect("store")
            .with_clock(at(&clock));
        let mut keys = Vec::new();
        for n in 0..5 {
            keys.push(
                o.put(&mut jpeg(100 + n).as_slice(), None)
                    .expect("put")
                    .original,
            );
        }
        let all = o.check(0, None).expect("check");
        assert_eq!((all.records, all.files, all.checked), (5, 5, 0));
        let all = o.check(100, None).expect("check");
        assert_eq!(all.checked, 5);
        assert!(all.clean());
        let since = o.check(0, Some(keys[0].at_ms)).expect("check");
        assert_eq!(since.checked, 5, "every one added since");
        // A record naming other bytes, and one with no file.
        let mut wrong = keys[1].clone();
        wrong.key = OriginalKey::of(b"other");
        records.put_original(&wrong).expect("put");
        let mut lost = keys[2].clone();
        lost.key = OriginalKey::of(b"lost");
        lost.blob = BlobId([9; 32]);
        records.put_original(&lost).expect("put");
        let found = o.check(100, None).expect("check");
        assert_eq!(found.damaged, vec![wrong.key]);
        assert_eq!(found.missing, vec![lost.key]);
        assert!(!found.clean());
        assert!(
            found.line().contains("missing 1, damaged 1"),
            "{}",
            found.line()
        );
        assert!(matches!(o.read(&wrong.key), Err(OriginalError::Damaged(_))));
        assert!(o.verify_copy(files.clone(), &keys[3]).is_ok());
        assert!(o.verify_copy(files.clone(), &wrong).is_err());
        let empty: Arc<dyn Objects> = Arc::new(MemoryObjects::default());
        assert!(
            o.verify_copy(empty, &keys[3])
                .expect_err("not there")
                .contains("not in the copy")
        );
    }
}
