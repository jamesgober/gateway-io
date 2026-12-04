//! The blob store (G-113): bytes kept apart from the database, known by
//! the hash of what they are.
//!
//! Callers know a blob only by its [`BlobId`] (BLAKE3-256 of its bytes),
//! never by a path, so a shared store can stand behind [`BlobStore`]
//! without them changing. [`LocalBlobs`] is the first store: files on
//! disk beside the database.
//!
//! ```text
//!  <data>/blobs/
//!  ├─ tmp/          bytes being written, renamed into place when whole
//!  └─ ab/cd/<id>    one file per blob, owner-only, never changed
//! ```
//!
//! What points at a blob, and how many things do, is the caller's to keep
//! (the messenger keeps a count per blob in the database); the store only
//! keeps bytes, so a remote one can be a plain key-value store.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// A blob's id: the BLAKE3-256 hash of its bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobId(pub [u8; 32]);

impl BlobId {
    /// The id of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> BlobId {
        BlobId(crypt_io::hash::blake3(bytes))
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobId({self})")
    }
}

impl std::str::FromStr for BlobId {
    type Err = ();

    /// 64 lowercase hex digits.
    fn from_str(s: &str) -> Result<BlobId, ()> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(());
        }
        let mut id = [0u8; 32];
        for (i, out) in id.iter_mut().enumerate() {
            *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| ())?;
        }
        Ok(BlobId(id))
    }
}

/// A blob as put: its id and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    /// Its id.
    pub id: BlobId,
    /// Its size in bytes.
    pub size: u64,
}

/// Why the store failed.
#[derive(Debug)]
pub enum BlobError {
    /// More than the most the caller allowed.
    TooBig,
    /// The store could not do it.
    Store(String),
}

impl fmt::Display for BlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlobError::TooBig => f.write_str("the blob is bigger than allowed"),
            BlobError::Store(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for BlobError {}

/// Where blobs are kept. Every method is safe to call from many threads
/// (and, for a shared store, many processes) at once.
pub trait BlobStore: Send + Sync {
    /// Keeps the bytes `from` gives, at most `max` of them, hashing them as
    /// they come. The same bytes put again are kept once.
    ///
    /// # Errors
    ///
    /// [`BlobError::TooBig`] past `max` (nothing is kept), or the store's.
    fn put(&self, from: &mut dyn Read, max: u64) -> Result<Stored, BlobError>;

    /// Blob `id`'s bytes, to read in pieces; `None` when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn open(&self, id: &BlobId) -> Result<Option<Box<dyn Read + Send>>, BlobError>;

    /// Whether blob `id` is here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn exists(&self, id: &BlobId) -> Result<bool, BlobError>;

    /// Blob `id`'s size in bytes, when the store can tell without reading
    /// it; `None` when it can't or the blob is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn size(&self, id: &BlobId) -> Result<Option<u64>, BlobError> {
        let _ = id;
        Ok(None)
    }

    /// When blob `id` was last put, or put again: `None` when it is not
    /// here or the store can't tell. Every server sharing the store reads
    /// the same time (a file's modified time on disk, an object's
    /// last-modified in a remote store).
    ///
    /// # Errors
    ///
    /// The store's.
    fn touched(&self, id: &BlobId) -> Result<Option<SystemTime>, BlobError> {
        let _ = id;
        Ok(None)
    }

    /// Blob `id` put again: its [`touched`](Self::touched) time becomes
    /// now. `false` when it is not here (nothing is done).
    ///
    /// # Errors
    ///
    /// The store's.
    fn touch(&self, id: &BlobId) -> Result<bool, BlobError> {
        self.exists(id)
    }

    /// Deletes blob `id`; nothing when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn delete(&self, id: &BlobId) -> Result<(), BlobError>;

    /// Deletes blob `id` only when the store last had it put at or before
    /// `cutoff`, as one step against every server sharing the store: a put
    /// or [`touch`](Self::touch) of it that lands while it is being
    /// removed keeps it. `true` when it is gone. A store that can't promise
    /// that removes nothing (the default); a remote store keeps it with a
    /// delete conditional on the object's last-modified time.
    /// [`LocalBlobs`] is the reference: it renames the file aside, reads its
    /// time again, and puts it back when it was touched.
    ///
    /// # Errors
    ///
    /// The store's.
    fn remove_untouched(&self, id: &BlobId, cutoff: SystemTime) -> Result<bool, BlobError> {
        let _ = (id, cutoff);
        Ok(false)
    }

    /// Every blob here, in no order (for backups).
    ///
    /// # Errors
    ///
    /// The store's.
    fn list(&self) -> Result<Vec<BlobId>, BlobError>;

    /// How many blobs are here and their bytes in all (for the admin page).
    ///
    /// # Errors
    ///
    /// The store's.
    fn usage(&self) -> Result<BlobUsage, BlobError>;
}

/// What a store holds (see [`BlobStore::usage`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobUsage {
    /// How many blobs.
    pub blobs: u64,
    /// Their bytes in all.
    pub bytes: u64,
}

/// Reads all of blob `id` from `store`.
///
/// # Errors
///
/// The store's, or a read that failed part way.
pub fn read_all(store: &dyn BlobStore, id: &BlobId) -> Result<Option<Vec<u8>>, BlobError> {
    let Some(mut r) = store.open(id)? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    r.read_to_end(&mut out)
        .map_err(|e| BlobError::Store(format!("blob {id}: {e}")))?;
    Ok(Some(out))
}

/// Copies every blob `from` has that `to` does not, and deletes from `to`
/// the ones `from` no longer has. A blob never changes, so what is there
/// already is never copied again. Returns how many were copied.
///
/// # Errors
///
/// Either store's.
pub fn mirror(from: &dyn BlobStore, to: &dyn BlobStore) -> Result<usize, BlobError> {
    let have: std::collections::HashSet<BlobId> = from.list()?.into_iter().collect();
    let mut copied = 0;
    for id in &have {
        if to.exists(id)? {
            continue;
        }
        let Some(mut r) = from.open(id)? else {
            continue;
        };
        let got = to.put(&mut r, u64::MAX)?;
        if got.id != *id {
            to.delete(&got.id)?;
            return Err(BlobError::Store(format!("blob {id} does not match its id")));
        }
        copied += 1;
    }
    for id in to.list()? {
        if !have.contains(&id) {
            to.delete(&id)?;
        }
    }
    Ok(copied)
}

/// Blobs as files under one folder on this machine.
pub struct LocalBlobs {
    root: PathBuf,
    /// Called with the file set aside, between setting it aside and reading
    /// its time again (for tests).
    #[cfg(test)]
    aside: std::sync::Mutex<Option<AsideHook>>,
}

/// What a test runs while a file is set aside.
#[cfg(test)]
type AsideHook = Box<dyn Fn(&Path) + Send + Sync>;

impl fmt::Debug for LocalBlobs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalBlobs")
            .field("root", &self.root)
            .finish()
    }
}

/// The ending of a blob's file while it is being removed.
const ASIDE: &str = "sweeping";

impl LocalBlobs {
    /// The store in `root`, made (owner-only) when it is not there.
    ///
    /// # Errors
    ///
    /// When the folder can't be made.
    pub fn open(root: &Path) -> Result<LocalBlobs, BlobError> {
        let tmp = root.join("tmp");
        fs::create_dir_all(&tmp)
            .map_err(|e| BlobError::Store(format!("{}: {e}", tmp.display())))?;
        private_dir(root);
        private_dir(&tmp);
        // A put cut short by a crash leaves a temporary file; nothing points
        // at one, so they go.
        if let Ok(left) = fs::read_dir(&tmp) {
            for f in left.flatten() {
                let _ = fs::remove_file(f.path());
            }
        }
        let store = LocalBlobs {
            root: root.to_path_buf(),
            #[cfg(test)]
            aside: std::sync::Mutex::new(None),
        };
        store.restore_aside();
        Ok(store)
    }

    /// Puts back the files a removal cut short left set aside: a sweep
    /// that still wants one gone takes it again later. One whose blob was
    /// put again meanwhile just goes.
    fn restore_aside(&self) {
        let Ok(top) = fs::read_dir(&self.root) else {
            return;
        };
        for a in top.flatten().filter(|a| a.path().is_dir()) {
            for b in fs::read_dir(a.path()).into_iter().flatten().flatten() {
                for f in fs::read_dir(b.path()).into_iter().flatten().flatten() {
                    let aside = f.path();
                    if aside.extension().and_then(|e| e.to_str()) != Some(ASIDE) {
                        continue;
                    }
                    let back = aside.with_extension("");
                    if back.exists() {
                        let _ = fs::remove_file(&aside);
                    } else {
                        let _ = fs::rename(&aside, &back);
                    }
                }
            }
        }
    }

    /// Calls `f` with the file set aside during each removal, before its
    /// time is read again.
    #[cfg(test)]
    fn on_aside(&self, f: impl Fn(&Path) + Send + Sync + 'static) {
        *self
            .aside
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    fn path(&self, id: &BlobId) -> PathBuf {
        let hex = id.to_string();
        self.root.join(&hex[..2]).join(&hex[2..4]).join(hex)
    }

    fn fail(path: &Path, e: &io::Error) -> BlobError {
        BlobError::Store(format!("{}: {e}", path.display()))
    }
}

impl BlobStore for LocalBlobs {
    fn put(&self, from: &mut dyn Read, max: u64) -> Result<Stored, BlobError> {
        let name = crypt_io::generate_key()
            .map(|k| {
                k.iter()
                    .take(12)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            })
            .map_err(|e| BlobError::Store(format!("no randomness for a temporary name: {e}")))?;
        let tmp = self.root.join("tmp").join(name);
        let result = (|| {
            let mut out = new_private_file(&tmp).map_err(|e| Self::fail(&tmp, &e))?;
            let mut hasher = crypt_io::hash::Blake3Hasher::new();
            let mut size = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match from.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(BlobError::Store(format!("reading the blob: {e}"))),
                };
                size += n as u64;
                if size > max {
                    return Err(BlobError::TooBig);
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n]).map_err(|e| Self::fail(&tmp, &e))?;
            }
            out.sync_all().map_err(|e| Self::fail(&tmp, &e))?;
            Ok(Stored {
                id: BlobId(hasher.finalize()),
                size,
            })
        })();
        let stored = match result {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let to = self.path(&stored.id);
        if to.exists() {
            // Kept already: the same bytes, by their hash, put again now.
            let _ = fs::remove_file(&tmp);
            let _ = touch_file(&to);
            return Ok(stored);
        }
        let dir = to.parent().unwrap_or(&self.root);
        if let Err(e) = fs::create_dir_all(dir) {
            let _ = fs::remove_file(&tmp);
            return Err(Self::fail(dir, &e));
        }
        if let Some(mid) = dir.parent() {
            private_dir(mid);
        }
        private_dir(dir);
        if let Err(e) = fs::rename(&tmp, &to) {
            let _ = fs::remove_file(&tmp);
            return Err(Self::fail(&to, &e));
        }
        sync_dir(dir);
        Ok(stored)
    }

    fn open(&self, id: &BlobId) -> Result<Option<Box<dyn Read + Send>>, BlobError> {
        let path = self.path(id);
        match File::open(&path) {
            Ok(f) => Ok(Some(Box::new(io::BufReader::new(f)))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Self::fail(&path, &e)),
        }
    }

    fn exists(&self, id: &BlobId) -> Result<bool, BlobError> {
        Ok(self.path(id).is_file())
    }

    fn size(&self, id: &BlobId) -> Result<Option<u64>, BlobError> {
        let path = self.path(id);
        match fs::metadata(&path) {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Self::fail(&path, &e)),
        }
    }

    fn touched(&self, id: &BlobId) -> Result<Option<SystemTime>, BlobError> {
        let path = self.path(id);
        match fs::metadata(&path) {
            Ok(m) if m.is_file() => m.modified().map(Some).map_err(|e| Self::fail(&path, &e)),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Self::fail(&path, &e)),
        }
    }

    fn touch(&self, id: &BlobId) -> Result<bool, BlobError> {
        let path = self.path(id);
        match touch_file(&path) {
            // Still under its name after the touch: a removal that set it
            // aside meanwhile reads the new time or finds it gone, and then
            // the caller puts it again.
            Ok(()) => Ok(path.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Self::fail(&path, &e)),
        }
    }

    fn remove_untouched(&self, id: &BlobId, cutoff: SystemTime) -> Result<bool, BlobError> {
        let path = self.path(id);
        let aside = path.with_extension(ASIDE);
        // Set aside in one step: a put from here on finds no file and
        // writes a new one, and a touch finds none and says so.
        match fs::rename(&path, &aside) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(Self::fail(&path, &e)),
        }
        #[cfg(test)]
        if let Some(f) = self
            .aside
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            f(&aside);
        }
        let at = match fs::metadata(&aside).and_then(|m| m.modified()) {
            Ok(at) => at,
            // Put back by a store opening meanwhile.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(Self::fail(&aside, &e)),
        };
        if at <= cutoff {
            fs::remove_file(&aside).map_err(|e| Self::fail(&aside, &e))?;
            // A put since it was set aside wrote it again.
            return Ok(!path.exists());
        }
        // Touched just before it was set aside: back under its name, unless
        // a put has written it there again.
        if path.exists() {
            let _ = fs::remove_file(&aside);
        } else {
            fs::rename(&aside, &path).map_err(|e| Self::fail(&path, &e))?;
        }
        Ok(false)
    }

    fn delete(&self, id: &BlobId) -> Result<(), BlobError> {
        let path = self.path(id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Self::fail(&path, &e)),
        }
    }

    fn list(&self) -> Result<Vec<BlobId>, BlobError> {
        let mut out = Vec::new();
        let read = |p: &Path| fs::read_dir(p).map_err(|e| Self::fail(p, &e));
        for a in read(&self.root)?.flatten() {
            let name = a.file_name();
            let name = name.to_string_lossy();
            if name.len() != 2 || !a.path().is_dir() {
                continue;
            }
            for b in read(&a.path())?.flatten() {
                if !b.path().is_dir() {
                    continue;
                }
                for f in read(&b.path())?.flatten() {
                    if let Ok(id) = f.file_name().to_string_lossy().parse::<BlobId>() {
                        out.push(id);
                    }
                }
            }
        }
        Ok(out)
    }

    fn usage(&self) -> Result<BlobUsage, BlobError> {
        let mut usage = BlobUsage::default();
        for id in self.list()? {
            // One deleted since it was listed is simply not counted.
            if let Ok(m) = fs::metadata(self.path(&id)) {
                usage.blobs += 1;
                usage.bytes += m.len();
            }
        }
        Ok(usage)
    }
}

/// A new file only its owner can read or write.
fn new_private_file(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Makes `dir` owner-only on Unix.
fn private_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Makes a rename in `dir` durable (Unix; Windows has no folder handle to
/// sync).
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Sets `path`'s modified time to now.
fn touch_file(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open(path)?
        .set_modified(SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wasp-blob-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn putting_the_same_bytes_again_makes_their_time_now() {
        let dir = temp("touched");
        let s = LocalBlobs::open(&dir).expect("open");
        let id = s.put(&mut &b"a picture"[..], 1024).expect("put").id;
        let long_ago = SystemTime::now() - std::time::Duration::from_secs(86_400);
        let back = |s: &LocalBlobs| {
            OpenOptions::new()
                .write(true)
                .open(s.path(&id))
                .expect("open")
                .set_modified(long_ago)
                .expect("back-dated");
        };
        let recent = |s: &LocalBlobs| {
            let at = s.touched(&id).expect("time").expect("there");
            at.elapsed().unwrap_or_default() < std::time::Duration::from_secs(3_600)
        };
        back(&s);
        assert!(!recent(&s));
        // Put again, by another handle on the same folder.
        let other = LocalBlobs::open(&dir).expect("open");
        assert_eq!(other.put(&mut &b"a picture"[..], 1024).expect("put").id, id);
        assert!(recent(&s));
        back(&s);
        assert!(other.touch(&id).expect("touch"));
        assert!(recent(&s));
        let missing = BlobId::of(b"never put");
        assert!(!s.touch(&missing).expect("touch"));
        assert_eq!(s.touched(&missing).expect("time"), None);
        let _ = fs::remove_dir_all(dir);
    }

    /// `id`'s file in `s`, put an hour ago.
    fn an_hour_old(s: &LocalBlobs, id: &BlobId) {
        OpenOptions::new()
            .write(true)
            .open(s.path(id))
            .expect("open")
            .set_modified(SystemTime::now() - std::time::Duration::from_secs(3_600))
            .expect("back-dated");
    }

    fn half_an_hour_ago() -> SystemTime {
        SystemTime::now() - std::time::Duration::from_secs(1_800)
    }

    #[test]
    fn an_untouched_blob_is_removed_and_a_recent_one_stays() {
        let dir = temp("untouched");
        let s = LocalBlobs::open(&dir).expect("open");
        let old = s.put(&mut &b"old"[..], 64).expect("put").id;
        let new = s.put(&mut &b"new"[..], 64).expect("put").id;
        an_hour_old(&s, &old);
        assert!(
            s.remove_untouched(&old, half_an_hour_ago())
                .expect("removed")
        );
        assert!(!s.exists(&old).expect("exists"));
        assert!(!s.remove_untouched(&new, half_an_hour_ago()).expect("kept"));
        assert!(s.exists(&new).expect("exists"));
        assert!(!s.remove_untouched(&old, half_an_hour_ago()).expect("gone"));
        assert_eq!(s.list().expect("list"), vec![new]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_put_or_touch_on_another_server_during_a_removal_keeps_the_blob() {
        let dir = temp("aside");
        let s = LocalBlobs::open(&dir).expect("open");
        let other = Arc::new(LocalBlobs::open(&dir).expect("open"));
        let id = s.put(&mut &b"a picture"[..], 64).expect("put").id;

        // Put again by the other server after it was set aside: a new file.
        an_hour_old(&s, &id);
        let o = other.clone();
        s.on_aside(move |_| {
            assert_eq!(o.put(&mut &b"a picture"[..], 64).expect("put").id, id);
        });
        assert!(!s.remove_untouched(&id, half_an_hour_ago()).expect("kept"));
        assert_eq!(
            read_all(&s, &id).expect("read").as_deref(),
            Some(&b"a picture"[..])
        );

        // Touched there after it was set aside: the touch says it is not
        // there, so that server puts it again.
        an_hour_old(&s, &id);
        let o = other.clone();
        s.on_aside(move |_| {
            assert!(!o.touch(&id).expect("touch"), "not under its name");
            o.put(&mut &b"a picture"[..], 64).expect("put");
        });
        assert!(!s.remove_untouched(&id, half_an_hour_ago()).expect("kept"));
        assert!(s.exists(&id).expect("exists"));

        // Touched just before it was set aside (the time lands on the file
        // set aside): put back under its name.
        an_hour_old(&s, &id);
        s.on_aside(|aside| {
            OpenOptions::new()
                .write(true)
                .open(aside)
                .expect("open")
                .set_modified(SystemTime::now())
                .expect("touched");
        });
        assert!(!s.remove_untouched(&id, half_an_hour_ago()).expect("kept"));
        assert!(s.exists(&id).expect("exists"));
        assert_eq!(s.list().expect("list"), vec![id]);

        // Nothing comes along: removed.
        an_hour_old(&s, &id);
        s.on_aside(|_| {});
        assert!(
            s.remove_untouched(&id, half_an_hour_ago())
                .expect("removed")
        );
        assert!(!s.exists(&id).expect("exists"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_blob_left_aside_is_put_back_when_the_store_opens() {
        let dir = temp("left-aside");
        let s = LocalBlobs::open(&dir).expect("open");
        let left = s.put(&mut &b"left"[..], 64).expect("put").id;
        let both = s.put(&mut &b"both"[..], 64).expect("put").id;
        fs::rename(s.path(&left), s.path(&left).with_extension(ASIDE)).expect("aside");
        fs::copy(s.path(&both), s.path(&both).with_extension(ASIDE)).expect("copy");
        assert_eq!(s.list().expect("list"), vec![both]);
        let again = LocalBlobs::open(&dir).expect("open");
        let mut listed = again.list().expect("list");
        listed.sort();
        let mut want = vec![left, both];
        want.sort();
        assert_eq!(listed, want);
        assert!(!s.path(&left).with_extension(ASIDE).exists());
        assert!(!s.path(&both).with_extension(ASIDE).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bytes_go_in_and_come_out_by_their_hash() {
        let dir = temp("roundtrip");
        let s = LocalBlobs::open(&dir).expect("open");
        let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let got = s.put(&mut &bytes[..], 1 << 20).expect("put");
        assert_eq!(got.id, BlobId::of(&bytes));
        assert_eq!(got.size, bytes.len() as u64);
        assert_eq!(read_all(&s, &got.id).expect("read"), Some(bytes.clone()));
        // The same bytes again: one copy.
        assert_eq!(s.put(&mut &bytes[..], 1 << 20).expect("again"), got);
        assert_eq!(s.list().expect("list"), vec![got.id]);
        assert_eq!(fs::read_dir(dir.join("tmp")).expect("tmp").count(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(s.path(&got.id))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        s.delete(&got.id).expect("delete");
        assert!(!s.exists(&got.id).expect("exists"));
        assert_eq!(read_all(&s, &got.id).expect("read"), None);
        s.delete(&got.id).expect("twice is fine");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_much_is_refused_and_leaves_nothing() {
        let dir = temp("toobig");
        let s = LocalBlobs::open(&dir).expect("open");
        let err = s.put(&mut &[7u8; 1000][..], 999).expect_err("too big");
        assert!(matches!(err, BlobError::TooBig));
        assert!(s.list().expect("list").is_empty());
        assert_eq!(fs::read_dir(dir.join("tmp")).expect("tmp").count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mirror_copies_only_what_is_new_and_drops_what_is_gone() {
        let (a, b) = (temp("mirror-a"), temp("mirror-b"));
        let from = LocalBlobs::open(&a).expect("a");
        let to = LocalBlobs::open(&b).expect("b");
        let one = from.put(&mut &b"one"[..], 10).expect("one");
        let two = from.put(&mut &b"two"[..], 10).expect("two");
        assert_eq!(mirror(&from, &to).expect("mirror"), 2);
        assert_eq!(mirror(&from, &to).expect("again"), 0);
        from.delete(&one.id).expect("delete");
        assert_eq!(mirror(&from, &to).expect("after"), 0);
        assert!(!to.exists(&one.id).expect("gone"));
        assert_eq!(read_all(&to, &two.id).expect("read"), Some(b"two".to_vec()));
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn an_id_reads_back_from_its_text() {
        let id = BlobId::of(b"x");
        assert_eq!(id.to_string().parse::<BlobId>(), Ok(id));
        assert!("ABC".parse::<BlobId>().is_err());
        assert!("g".repeat(64).parse::<BlobId>().is_err());
    }
}
