//! The blob store (G-113): bytes kept apart from the database, known by
//! the hash of what they are.
//!
//! Callers know a blob only by its [`BlobId`] (BLAKE3-256 of its bytes),
//! never by a path, so a shared store can stand behind [`BlobStore`]
//! without them changing.
//!
//! A store is two layers. Below, [`Objects`] keeps bytes under names the
//! layer above picks, and knows nothing of blobs: [`LocalFiles`] is files
//! on disk beside the database, and a remote store is a plain key-value
//! store. Above, a [`BlobStore`] turns blobs into objects:
//!
//! - [`SealedBlobs`], on every site with a master secret: each blob
//!   encrypted under a key of its own, under a name that says nothing of
//!   it, so the objects below (and every backup and remote copy of them)
//!   are ciphertext only;
//! - [`PlainBlobs`], with no master secret (a temporary site): each blob as
//!   it is, under its id.
//!
//! ```text
//!  <data>/blobs/<realm>/
//!  ├─ SEALED        there once every blob here is sealed
//!  ├─ tmp/          bytes being written, renamed into place when whole
//!  └─ ab/cd/<name>  one file per blob, owner-only, never changed
//! ```
//!
//! What points at a blob, and how many things do, is the caller's to keep
//! (the messenger keeps a count per blob in the database); the store only
//! keeps bytes.
//!
//! # A sealed blob
//!
//! ```text
//!  magic (8) | salt (32) | stream (crypt-io STREAM, 64 KiB chunks) | id sealed (72)
//! ```
//!
//! The blob's key is HKDF-SHA256 of the store's sealing key with the
//! blob's own random salt, so no two blobs share a key. The bytes are
//! crypt-io's STREAM construction (ChaCha20-Poly1305 in authenticated
//! chunks), which reads from any point without the chunks before it: a
//! Range request decrypts only the chunks it covers. The last 72 bytes are
//! the blob's id, sealed (XChaCha20-Poly1305) under the same key with the
//! first 64 bytes as associated data: a blob opened by its id is the one
//! asked for, and the id comes back without the names key (for
//! [`BlobStore::list`]). The object's name is the id under a keyed BLAKE3
//! of its own key, so the same bytes put twice are kept once, and nothing
//! outside learns which files are the same as a file it has.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use crypt_io::Zeroizing;
use crypt_io::stream::{StreamEncryptor, StreamReader};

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
        hex(&self.0, f)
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
        unhex(s).map(BlobId)
    }
}

/// The name an object is kept under in [`Objects`]: 32 bytes, shown as 64
/// hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(pub [u8; 32]);

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, f)
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

impl std::str::FromStr for Name {
    type Err = ();

    /// 64 lowercase hex digits.
    fn from_str(s: &str) -> Result<Name, ()> {
        unhex(s).map(Name)
    }
}

fn hex(bytes: &[u8; 32], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

fn unhex(s: &str) -> Result<[u8; 32], ()> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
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

/// Something to read from any point.
pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

/// A blob opened to read from any point, with its size.
pub type Opened = (Box<dyn ReadSeek>, u64);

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

    /// Blob `id`'s bytes, to read from any point (a Range request), with
    /// its size; `None` when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn open_at(&self, id: &BlobId) -> Result<Option<Opened>, BlobError>;

    /// Blob `id`'s bytes, to read in pieces; `None` when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn open(&self, id: &BlobId) -> Result<Option<Box<dyn Read + Send>>, BlobError> {
        Ok(self
            .open_at(id)?
            .map(|(r, _)| Box::new(io::BufReader::new(r)) as Box<dyn Read + Send>))
    }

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
    /// [`LocalFiles`] is the reference: it renames the file aside, reads
    /// its time again, and puts it back when it was touched.
    ///
    /// # Errors
    ///
    /// The store's.
    fn remove_untouched(&self, id: &BlobId, cutoff: SystemTime) -> Result<bool, BlobError> {
        let _ = (id, cutoff);
        Ok(false)
    }

    /// Every blob here, in no order.
    ///
    /// # Errors
    ///
    /// The store's.
    fn list(&self) -> Result<Vec<BlobId>, BlobError>;

    /// How many blobs are here and their bytes in all, as kept (for the
    /// admin page and quotas).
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

/// Bytes kept under names the caller picks: what a [`BlobStore`] keeps its
/// blobs in. Every method is safe to call from many threads (and, for a
/// shared store, many processes) at once. What is kept under a name never
/// changes.
pub trait Objects: Send + Sync {
    /// Somewhere to write a new object, kept by [`Pending::keep`]; dropped
    /// before that, nothing is kept.
    ///
    /// # Errors
    ///
    /// The store's.
    fn create(&self) -> Result<Box<dyn Pending>, BlobError>;

    /// The object `name`, to read from any point; `None` when it is not
    /// here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn open(&self, name: &Name) -> Result<Option<Box<dyn ReadSeek>>, BlobError>;

    /// Object `name`'s size in bytes; `None` when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn size(&self, name: &Name) -> Result<Option<u64>, BlobError>;

    /// When object `name` was last kept or touched; `None` when it is not
    /// here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn touched(&self, name: &Name) -> Result<Option<SystemTime>, BlobError>;

    /// Object `name`'s [`touched`](Self::touched) time made now; `false`
    /// when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn touch(&self, name: &Name) -> Result<bool, BlobError>;

    /// Deletes object `name`; nothing when it is not here.
    ///
    /// # Errors
    ///
    /// The store's.
    fn delete(&self, name: &Name) -> Result<(), BlobError>;

    /// See [`BlobStore::remove_untouched`].
    ///
    /// # Errors
    ///
    /// The store's.
    fn remove_untouched(&self, name: &Name, cutoff: SystemTime) -> Result<bool, BlobError>;

    /// Every object here, in no order.
    ///
    /// # Errors
    ///
    /// The store's.
    fn list(&self) -> Result<Vec<Name>, BlobError>;

    /// How many objects are here and their bytes in all.
    ///
    /// # Errors
    ///
    /// The store's.
    fn usage(&self) -> Result<BlobUsage, BlobError>;

    /// Whether every blob here is sealed ([`convert`] marks it once it
    /// is): a [`SealedBlobs`] then never reads a plain one.
    ///
    /// # Errors
    ///
    /// The store's.
    fn sealed(&self) -> Result<bool, BlobError>;

    /// Marks the store sealed, or not (a copy of a store's objects carries
    /// its mark: [`mirror_files`]).
    ///
    /// # Errors
    ///
    /// The store's.
    fn set_sealed(&self, sealed: bool) -> Result<(), BlobError>;
}

/// An object being written (see [`Objects::create`]).
pub trait Pending: Write + Send {
    /// Keeps what was written under `name`: `true` when it is new, `false`
    /// when an object was there already (that one is kept, its time made
    /// now, and what was written goes).
    ///
    /// # Errors
    ///
    /// The store's (nothing is kept).
    fn keep(self: Box<Self>, name: &Name) -> Result<bool, BlobError>;
}

/// Copies every object `from` has that `to` does not, deletes from `to` the
/// ones `from` no longer has, and gives `to` the mark `from` has (for
/// backups, and restoring them). What is kept under a name never changes,
/// so what is there already is never copied again; sealed objects are
/// copied as they are, never opened. Returns how many were copied.
///
/// # Errors
///
/// Either store's.
pub fn mirror_files(from: &dyn Objects, to: &dyn Objects) -> Result<usize, BlobError> {
    let copied = copy_new_files(from, to)?;
    if let Some((name, why)) = copied.failed.first() {
        return Err(BlobError::Store(format!(
            "{} file(s) not copied, the first {name}: {why}",
            copied.failed.len()
        )));
    }
    let copied = copied.copied;
    let have: HashSet<Name> = from.list()?.into_iter().collect();
    drop_files_gone(from, to, &have)?;
    Ok(copied)
}

/// The names `from` holds now, for [`drop_files_gone`].
///
/// # Errors
///
/// When `from` can't be listed.
pub fn names(from: &dyn Objects) -> Result<HashSet<Name>, BlobError> {
    Ok(from.list()?.into_iter().collect())
}

/// What [`copy_new_files`] did.
#[derive(Debug, Default)]
pub struct Copied {
    /// How many files it copied.
    pub copied: usize,
    /// Each file it could not copy, and why.
    pub failed: Vec<(Name, String)>,
}

/// Copies into `to` each file of `from` it lacks, deleting nothing, and
/// marks `to` sealed as `from` is. A file that can't be copied is noted
/// and the rest are copied all the same.
///
/// # Errors
///
/// When either store can't be listed, or `to` can't be marked.
pub fn copy_new_files(from: &dyn Objects, to: &dyn Objects) -> Result<Copied, BlobError> {
    let (done, have, there) = copy_files_in(from, to, false)?;
    // The copy takes the site's mark, except from a store that lists none
    // of the copy's files: a folder emptied by accident has lost its mark
    // too.
    if !have.is_empty() || there.is_empty() {
        copy_mark(from, to)?;
    }
    Ok(done)
}

/// As [`copy_new_files`], except that a copy holding files already keeps
/// its mark (a backup sets it with [`copy_mark`] once it has judged what
/// the site lists). An empty copy takes `from`'s mark before the first
/// file goes in, so no file is ever in it without its mark.
///
/// # Errors
///
/// When either store can't be listed, or an empty `to` can't be marked.
pub fn copy_new_files_unmarked(from: &dyn Objects, to: &dyn Objects) -> Result<Copied, BlobError> {
    copy_files_in(from, to, true).map(|(done, _, _)| done)
}

/// Copies into `to` each file of `from` it lacks, first giving `to` the
/// mark of `from` when `mark_empty` and `to` holds nothing: what it did,
/// what `from` listed and what `to` held before.
fn copy_files_in(
    from: &dyn Objects,
    to: &dyn Objects,
    mark_empty: bool,
) -> Result<(Copied, HashSet<Name>, HashSet<Name>), BlobError> {
    let have: HashSet<Name> = from.list()?.into_iter().collect();
    let there: HashSet<Name> = to.list()?.into_iter().collect();
    if mark_empty && there.is_empty() {
        copy_mark(from, to)?;
    }
    let mut done = Copied::default();
    for name in &have {
        if there.contains(name) {
            continue;
        }
        match copy_one(from, to, name) {
            Ok(true) => done.copied += 1,
            Ok(false) => {}
            Err(e) => done.failed.push((*name, e.to_string())),
        }
    }
    Ok((done, have, there))
}

/// Gives `to` the mark `from` has (sealed or not).
///
/// # Errors
///
/// When either mark can't be read, or `to`'s written.
pub fn copy_mark(from: &dyn Objects, to: &dyn Objects) -> Result<(), BlobError> {
    let sealed = from.sealed()?;
    if to.sealed()? != sealed {
        to.set_sealed(sealed)?;
    }
    Ok(())
}

/// Copies `name` from `from` into `to`: `false` when `from` no longer has it.
fn copy_one(from: &dyn Objects, to: &dyn Objects, name: &Name) -> Result<bool, BlobError> {
    let Some(mut r) = from.open(name)? else {
        return Ok(false);
    };
    let mut into = to.create()?;
    io::copy(&mut r, &mut into).map_err(|e| BlobError::Store(format!("copying {name}: {e}")))?;
    into.keep(name)?;
    Ok(true)
}

/// Deletes from `to` each file that `from` no longer holds and that was
/// not among `held_before` either: how many it deleted. A backup passes
/// the names held before its database's backup began, so a file gone only
/// since then (its record may still be in that backup) stays.
///
/// # Errors
///
/// When a file can't be deleted or listed.
pub fn drop_files_gone(
    from: &dyn Objects,
    to: &dyn Objects,
    held_before: &HashSet<Name>,
) -> Result<usize, BlobError> {
    let have: HashSet<Name> = from.list()?.into_iter().collect();
    let mut dropped = 0;
    for name in to.list()? {
        if !have.contains(&name) && !held_before.contains(&name) {
            to.delete(&name)?;
            dropped += 1;
        }
    }
    Ok(dropped)
}

/// Objects as files under one folder on this machine.
pub struct LocalFiles {
    root: PathBuf,
    /// The folders whose own entry is known to be on disk in the folder
    /// above, synced by this process.
    known: Known,
    /// Called with the file set aside, between setting it aside and reading
    /// its time again (for tests).
    #[cfg(test)]
    aside: std::sync::Mutex<Option<AsideHook>>,
}

/// Folders whose entry in the one above this process has synced.
type Known = std::sync::Arc<std::sync::Mutex<std::collections::HashSet<PathBuf>>>;

/// What a test runs while a file is set aside.
#[cfg(test)]
type AsideHook = Box<dyn Fn(&Path) + Send + Sync>;

impl fmt::Debug for LocalFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalFiles")
            .field("root", &self.root)
            .finish()
    }
}

/// The ending of a blob's file while it is being removed.
const ASIDE: &str = "sweeping";

/// The file in a store's folder that marks it sealed.
const SEALED_MARK: &str = "SEALED";

/// The folder that holds `dir`'s entry: `.` for a relative path with one
/// part, none for the top of a file system.
fn folder_above(dir: &Path) -> Option<&Path> {
    match dir.parent() {
        Some(p) if p.as_os_str().is_empty() => Some(Path::new(".")),
        above => above,
    }
}

impl LocalFiles {
    /// The store in `root`, made (owner-only) when it is not there.
    ///
    /// # Errors
    ///
    /// When the folder can't be made.
    pub fn open(root: &Path) -> Result<LocalFiles, BlobError> {
        // The folders this makes, deepest first, and the store's own folder
        // every time (a process killed after making it may have left its
        // entry unsynced): each one's entry in the folder above goes to
        // disk before the store is used.
        let mut entries = vec![root.to_path_buf()];
        let mut at = root.parent();
        while let Some(p) = at
            && !p.as_os_str().is_empty()
            && !p.exists()
        {
            entries.push(p.to_path_buf());
            at = p.parent();
        }
        let tmp = root.join("tmp");
        fs::create_dir_all(&tmp).map_err(|e| fail(&tmp, &e))?;
        private_dir(root);
        private_dir(&tmp);
        for dir in entries.iter().rev() {
            if let Some(above) = folder_above(dir) {
                crate::durable::sync_dir_at_start(above).map_err(|e| fail(above, &e))?;
            }
        }
        // A put cut short by a crash leaves a temporary file; nothing points
        // at one, so they go.
        if let Ok(left) = fs::read_dir(&tmp) {
            for f in left.flatten() {
                let _ = fs::remove_file(f.path());
            }
        }
        let store = LocalFiles {
            root: root.to_path_buf(),
            known: Known::default(),
            #[cfg(test)]
            aside: std::sync::Mutex::new(None),
        };
        store.restore_aside();
        Ok(store)
    }

    /// The folder.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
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

    fn path(&self, name: &Name) -> PathBuf {
        object_path(&self.root, name)
    }
}

/// Where object `name` is kept in the folder `root`: `ab/cd/<name>`.
fn object_path(root: &Path, name: &Name) -> PathBuf {
    let hex = name.to_string();
    root.join(&hex[..2]).join(&hex[2..4]).join(hex)
}

fn fail(path: &Path, e: &io::Error) -> BlobError {
    BlobError::Store(format!("{}: {e}", path.display()))
}

/// A file being written in a [`LocalFiles`]' `tmp/`.
struct LocalPending {
    file: Option<File>,
    tmp: PathBuf,
    root: PathBuf,
    known: Known,
}

impl Write for LocalPending {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.file {
            Some(f) => f.write(buf),
            None => Err(io::Error::other("kept already")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.file {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

impl Pending for LocalPending {
    fn keep(mut self: Box<Self>, name: &Name) -> Result<bool, BlobError> {
        let Some(file) = self.file.take() else {
            return Err(BlobError::Store("kept already".to_owned()));
        };
        file.sync_all().map_err(|e| fail(&self.tmp, &e))?;
        drop(file);
        let to = object_path(&self.root, name);
        let dir = to.parent().unwrap_or(&self.root);
        let mid = dir.parent().unwrap_or(&self.root);
        let kept = to.exists();
        // A folder made by this put is new on disk, whatever this process
        // synced under that name before (someone may have removed it).
        let (mut dir_new, mut mid_new) = (false, false);
        if kept {
            // Kept already: the same blob put again now. Its folder is
            // synced again, in case the put that renamed it failed after.
            let _ = touch_file(&to);
        } else {
            mid_new = !mid.exists();
            dir_new = mid_new || !dir.exists();
            fs::create_dir_all(dir).map_err(|e| fail(dir, &e))?;
            private_dir(mid);
            private_dir(dir);
            fs::rename(&self.tmp, &to).map_err(|e| fail(&to, &e))?;
        }
        // The file's name in its folder, then each folder's own name in the
        // one above, unless this process has synced that already: all on
        // disk before the save is answered, or the save fails. A folder
        // another put just made is synced here too, so neither answers
        // before it is on disk.
        crate::durable::sync_dir(dir).map_err(|e| fail(dir, &e))?;
        let known = |f: &Path| {
            self.known
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(f)
        };
        let (dir_known, mid_known) = (!dir_new && known(dir), !mid_new && known(mid));
        if !dir_known {
            crate::durable::sync_dir(mid).map_err(|e| fail(mid, &e))?;
        }
        if !mid_known {
            crate::durable::sync_dir(&self.root).map_err(|e| fail(&self.root, &e))?;
        }
        if !(dir_known && mid_known) {
            let mut set = self
                .known
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            set.insert(dir.to_path_buf());
            set.insert(mid.to_path_buf());
        }
        Ok(!kept)
    }
}

impl Drop for LocalPending {
    fn drop(&mut self) {
        // Not kept, or kept elsewhere already: the temporary file goes.
        self.file = None;
        let _ = fs::remove_file(&self.tmp);
    }
}

impl Objects for LocalFiles {
    fn create(&self) -> Result<Box<dyn Pending>, BlobError> {
        let name = crypt_io::generate_key()
            .map(|k| {
                k.iter()
                    .take(12)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            })
            .map_err(|e| BlobError::Store(format!("no randomness for a temporary name: {e}")))?;
        let tmp = self.root.join("tmp").join(name);
        let file = new_private_file(&tmp).map_err(|e| fail(&tmp, &e))?;
        Ok(Box::new(LocalPending {
            file: Some(file),
            tmp,
            root: self.root.clone(),
            known: self.known.clone(),
        }))
    }

    fn open(&self, name: &Name) -> Result<Option<Box<dyn ReadSeek>>, BlobError> {
        let path = self.path(name);
        match File::open(&path) {
            Ok(f) => Ok(Some(Box::new(f))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(fail(&path, &e)),
        }
    }

    fn size(&self, name: &Name) -> Result<Option<u64>, BlobError> {
        let path = self.path(name);
        match fs::metadata(&path) {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(fail(&path, &e)),
        }
    }

    fn touched(&self, name: &Name) -> Result<Option<SystemTime>, BlobError> {
        let path = self.path(name);
        match fs::metadata(&path) {
            Ok(m) if m.is_file() => m.modified().map(Some).map_err(|e| fail(&path, &e)),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(fail(&path, &e)),
        }
    }

    fn touch(&self, name: &Name) -> Result<bool, BlobError> {
        let path = self.path(name);
        match touch_file(&path) {
            // Still under its name after the touch: a removal that set it
            // aside meanwhile reads the new time or finds it gone, and then
            // the caller puts it again.
            Ok(()) => Ok(path.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(fail(&path, &e)),
        }
    }

    fn remove_untouched(&self, name: &Name, cutoff: SystemTime) -> Result<bool, BlobError> {
        let path = self.path(name);
        let aside = path.with_extension(ASIDE);
        // Set aside in one step: a put from here on finds no file and
        // writes a new one, and a touch finds none and says so.
        match fs::rename(&path, &aside) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(fail(&path, &e)),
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
            Err(e) => return Err(fail(&aside, &e)),
        };
        if at <= cutoff {
            fs::remove_file(&aside).map_err(|e| fail(&aside, &e))?;
            // A put since it was set aside wrote it again.
            return Ok(!path.exists());
        }
        // Touched just before it was set aside: back under its name, unless
        // a put has written it there again.
        if path.exists() {
            let _ = fs::remove_file(&aside);
        } else {
            fs::rename(&aside, &path).map_err(|e| fail(&path, &e))?;
        }
        Ok(false)
    }

    fn delete(&self, name: &Name) -> Result<(), BlobError> {
        let path = self.path(name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(fail(&path, &e)),
        }
    }

    fn list(&self) -> Result<Vec<Name>, BlobError> {
        let mut out = Vec::new();
        let read = |p: &Path| fs::read_dir(p).map_err(|e| fail(p, &e));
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
                    if let Ok(name) = f.file_name().to_string_lossy().parse::<Name>() {
                        out.push(name);
                    }
                }
            }
        }
        Ok(out)
    }

    fn usage(&self) -> Result<BlobUsage, BlobError> {
        let mut usage = BlobUsage::default();
        for name in self.list()? {
            // One deleted since it was listed is simply not counted.
            if let Ok(m) = fs::metadata(self.path(&name)) {
                usage.blobs += 1;
                usage.bytes += m.len();
            }
        }
        Ok(usage)
    }

    fn sealed(&self) -> Result<bool, BlobError> {
        Ok(self.root.join(SEALED_MARK).is_file())
    }

    fn set_sealed(&self, sealed: bool) -> Result<(), BlobError> {
        let mark = self.root.join(SEALED_MARK);
        if sealed {
            File::create(&mark)
                .and_then(|mut f| {
                    f.write_all(
                        b"Every file here is sealed: wasp opens them only with the site's master secret.\n",
                    )?;
                    f.sync_all()
                })
                .map_err(|e| fail(&mark, &e))?;
        } else {
            match fs::remove_file(&mark) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(fail(&mark, &e)),
            }
        }
        crate::durable::sync_dir(&self.root).map_err(|e| fail(&self.root, &e))?;
        Ok(())
    }
}

/// Hashes what `from` gives into `out`, at most `max` bytes.
fn copy_hashed(from: &mut dyn Read, max: u64, out: &mut dyn Write) -> Result<Stored, BlobError> {
    let mut hasher = crypt_io::hash::Blake3Hasher::new();
    let mut size = 0u64;
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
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
        out.write_all(&buf[..n])
            .map_err(|e| BlobError::Store(format!("writing the blob: {e}")))?;
    }
    Ok(Stored {
        id: BlobId(hasher.finalize()),
        size,
    })
}

/// What [`MemoryObjects`] keeps: each object's bytes and when it was kept.
type MemoryMap = std::collections::HashMap<Name, (Arc<Vec<u8>>, SystemTime)>;

/// Objects kept in memory: for a temporary site, which has no folder for
/// blobs. Gone when the process ends, as the site's database is.
#[derive(Clone, Default)]
pub struct MemoryObjects {
    objects: Arc<std::sync::Mutex<MemoryMap>>,
    sealed: Arc<AtomicBool>,
}

impl MemoryObjects {
    fn map(&self) -> std::sync::MutexGuard<'_, MemoryMap> {
        self.objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// An object being written into [`MemoryObjects`].
struct MemoryPending {
    bytes: Vec<u8>,
    into: MemoryObjects,
}

impl Write for MemoryPending {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Pending for MemoryPending {
    fn keep(self: Box<Self>, name: &Name) -> Result<bool, BlobError> {
        let mut map = self.into.map();
        let now = SystemTime::now();
        if let Some(have) = map.get_mut(name) {
            have.1 = now;
            return Ok(false);
        }
        map.insert(*name, (Arc::new(self.bytes), now));
        Ok(true)
    }
}

impl Objects for MemoryObjects {
    fn create(&self) -> Result<Box<dyn Pending>, BlobError> {
        Ok(Box::new(MemoryPending {
            bytes: Vec::new(),
            into: self.clone(),
        }))
    }

    fn open(&self, name: &Name) -> Result<Option<Box<dyn ReadSeek>>, BlobError> {
        Ok(self.map().get(name).map(|(bytes, _)| {
            Box::new(io::Cursor::new(bytes.as_ref().clone())) as Box<dyn ReadSeek>
        }))
    }

    fn size(&self, name: &Name) -> Result<Option<u64>, BlobError> {
        Ok(self.map().get(name).map(|(bytes, _)| bytes.len() as u64))
    }

    fn touched(&self, name: &Name) -> Result<Option<SystemTime>, BlobError> {
        Ok(self.map().get(name).map(|(_, at)| *at))
    }

    fn touch(&self, name: &Name) -> Result<bool, BlobError> {
        Ok(self
            .map()
            .get_mut(name)
            .map(|have| have.1 = SystemTime::now())
            .is_some())
    }

    fn delete(&self, name: &Name) -> Result<(), BlobError> {
        self.map().remove(name);
        Ok(())
    }

    fn remove_untouched(&self, name: &Name, cutoff: SystemTime) -> Result<bool, BlobError> {
        let mut map = self.map();
        match map.get(name) {
            Some((_, at)) if *at <= cutoff => {
                map.remove(name);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn list(&self) -> Result<Vec<Name>, BlobError> {
        Ok(self.map().keys().copied().collect())
    }

    fn usage(&self) -> Result<BlobUsage, BlobError> {
        let map = self.map();
        Ok(BlobUsage {
            blobs: map.len() as u64,
            bytes: map.values().map(|(b, _)| b.len() as u64).sum(),
        })
    }

    fn sealed(&self) -> Result<bool, BlobError> {
        Ok(self.sealed.load(Ordering::Acquire))
    }

    fn set_sealed(&self, sealed: bool) -> Result<(), BlobError> {
        self.sealed.store(sealed, Ordering::Release);
        Ok(())
    }
}

/// Blobs as they are, each under its id: for a site with no master secret.
#[derive(Clone)]
pub struct PlainBlobs {
    files: Arc<dyn Objects>,
}

impl fmt::Debug for PlainBlobs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlainBlobs")
    }
}

impl PlainBlobs {
    /// Blobs kept in `files`.
    #[must_use]
    pub fn new(files: Arc<dyn Objects>) -> PlainBlobs {
        PlainBlobs { files }
    }

    /// Blobs kept as files in `root` ([`LocalFiles`]).
    ///
    /// # Errors
    ///
    /// When the folder can't be made.
    pub fn open(root: &Path) -> Result<PlainBlobs, BlobError> {
        Ok(PlainBlobs::new(Arc::new(LocalFiles::open(root)?)))
    }
}

impl BlobStore for PlainBlobs {
    fn put(&self, from: &mut dyn Read, max: u64) -> Result<Stored, BlobError> {
        let mut into = self.files.create()?;
        let stored = copy_hashed(from, max, &mut into)?;
        into.keep(&Name(stored.id.0))?;
        Ok(stored)
    }

    fn open_at(&self, id: &BlobId) -> Result<Option<Opened>, BlobError> {
        let Some(mut r) = self.files.open(&Name(id.0))? else {
            return Ok(None);
        };
        let len = r
            .seek(SeekFrom::End(0))
            .and_then(|len| r.seek(SeekFrom::Start(0)).map(|_| len))
            .map_err(|e| BlobError::Store(format!("blob {id}: {e}")))?;
        Ok(Some((r, len)))
    }

    fn exists(&self, id: &BlobId) -> Result<bool, BlobError> {
        Ok(self.files.size(&Name(id.0))?.is_some())
    }

    fn size(&self, id: &BlobId) -> Result<Option<u64>, BlobError> {
        self.files.size(&Name(id.0))
    }

    fn touched(&self, id: &BlobId) -> Result<Option<SystemTime>, BlobError> {
        self.files.touched(&Name(id.0))
    }

    fn touch(&self, id: &BlobId) -> Result<bool, BlobError> {
        self.files.touch(&Name(id.0))
    }

    fn delete(&self, id: &BlobId) -> Result<(), BlobError> {
        self.files.delete(&Name(id.0))
    }

    fn remove_untouched(&self, id: &BlobId, cutoff: SystemTime) -> Result<bool, BlobError> {
        self.files.remove_untouched(&Name(id.0), cutoff)
    }

    fn list(&self) -> Result<Vec<BlobId>, BlobError> {
        Ok(self
            .files
            .list()?
            .into_iter()
            .map(|n| BlobId(n.0))
            .collect())
    }

    fn usage(&self) -> Result<BlobUsage, BlobError> {
        self.files.usage()
    }
}

/// What a sealed blob begins with.
const MAGIC: [u8; 8] = [0x89, b'W', b'B', b'L', b'O', b'B', b'0', b'1'];
/// The blob's own salt, after the magic.
const SALT_LEN: usize = 32;
/// Where the stream begins: after the magic and the salt.
const STREAM_AT: u64 = (MAGIC.len() + SALT_LEN) as u64;
/// The magic, the salt and the stream's header: what the id is sealed
/// with.
const HEAD_LEN: usize = MAGIC.len() + SALT_LEN + crypt_io::stream::HEADER_LEN;
/// The id sealed: nonce, id, tag.
const TRAILER_LEN: usize = 24 + 32 + 16;
/// What a blob's key is derived for.
const BLOB_KEY_INFO: &[u8] = b"wasp blob v1";
/// The purposes the two keys of [`BlobKeys`] are derived from the master
/// secret for.
const SEAL_PURPOSE: &str = "wasp blobs v1";
const NAMES_PURPOSE: &str = "wasp blob names v1";

/// The keys a [`SealedBlobs`] seals and names blobs with, from the site's
/// master secret.
pub struct BlobKeys {
    seal: Zeroizing<[u8; 32]>,
    names: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for BlobKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobKeys(..)")
    }
}

impl BlobKeys {
    /// The keys of the master secret `master`.
    ///
    /// # Errors
    ///
    /// When a key can't be derived.
    pub fn from_master(master: &[u8; crate::secret::LEN]) -> Result<BlobKeys, String> {
        Ok(BlobKeys {
            seal: crate::secret::derive(master, SEAL_PURPOSE)?,
            names: crate::secret::derive(master, NAMES_PURPOSE)?,
        })
    }

    /// The name blob `id` is kept under.
    pub(crate) fn name(&self, id: &BlobId) -> Name {
        Name(crypt_io::mac::blake3_keyed(&self.names, &id.0))
    }

    /// The key of the blob with the salt `salt`.
    fn key(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, BlobError> {
        let mut key = Zeroizing::new([0u8; 32]);
        crypt_io::kdf::hkdf_sha256_into(&self.seal[..], Some(salt), BLOB_KEY_INFO, &mut key[..])
            .map_err(|e| BlobError::Store(format!("deriving a blob's key: {e}")))?;
        Ok(key)
    }
}

fn crypto(e: &crypt_io::Error) -> BlobError {
    BlobError::Store(format!("sealing the blob: {e}"))
}

/// Seals what `from` gives into `out`, at most `max` bytes, under `keys`.
fn seal_into(
    keys: &BlobKeys,
    from: &mut dyn Read,
    max: u64,
    out: &mut dyn Write,
) -> Result<Stored, BlobError> {
    let salt = crypt_io::generate_key().map_err(|e| crypto(&e))?;
    let key = keys.key(&salt[..])?;
    let (enc, header) = StreamEncryptor::new(&key[..], crypt_io::Algorithm::ChaCha20Poly1305)
        .map_err(|e| crypto(&e))?;
    let mut head = Vec::with_capacity(HEAD_LEN);
    head.extend_from_slice(&MAGIC);
    head.extend_from_slice(&salt[..]);
    head.extend_from_slice(&header);
    let write = |out: &mut dyn Write, bytes: &[u8]| {
        out.write_all(bytes)
            .map_err(|e| BlobError::Store(format!("writing the blob: {e}")))
    };
    write(out, &head)?;
    let mut sealing = Sealing {
        enc: Some(enc),
        out,
        sealed: Vec::with_capacity(80 * 1024),
    };
    let stored = copy_hashed(from, max, &mut sealing)?;
    let Sealing {
        enc, out, sealed, ..
    } = sealing;
    let mut sealed = sealed;
    sealed.clear();
    enc.ok_or_else(|| BlobError::Store("sealed twice".to_owned()))?
        .finalize_into(&mut sealed)
        .map_err(|e| crypto(&e))?;
    write(out, &sealed)?;
    let trailer = crypt_io::Crypt::xchacha20_poly1305()
        .encrypt_with_aad(&key[..], &stored.id.0, &head)
        .map_err(|e| crypto(&e))?;
    debug_assert_eq!(trailer.len(), TRAILER_LEN);
    write(out, &trailer)?;
    Ok(stored)
}

/// Plaintext in, sealed chunks out.
struct Sealing<'a> {
    enc: Option<StreamEncryptor>,
    out: &'a mut dyn Write,
    sealed: Vec<u8>,
}

impl Write for Sealing<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(enc) = self.enc.as_mut() else {
            return Err(io::Error::other("sealed already"));
        };
        self.sealed.clear();
        enc.update_into(buf, &mut self.sealed)
            .map_err(io::Error::other)?;
        self.out.write_all(&self.sealed)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// What the start and end of a sealed object say.
struct Seal {
    id: BlobId,
    key: Zeroizing<[u8; 32]>,
    head: [u8; HEAD_LEN],
    len: u64,
}

impl Seal {
    /// The stream's length in the object.
    fn stream_len(&self) -> u64 {
        self.len - STREAM_AT - TRAILER_LEN as u64
    }

    /// The blob's size, from the stream's header and length.
    fn size(&self) -> Result<u64, BlobError> {
        crypt_io::stream::plaintext_len(&self.head[STREAM_AT as usize..], self.stream_len())
            .map_err(|e| BlobError::Store(format!("blob {}: {e}", self.id)))
    }
}

/// The blob `r` holds when it is sealed under `keys`; `None` when it is
/// not (plain, under other keys, or not a blob).
fn read_seal(keys: &BlobKeys, r: &mut dyn ReadSeek) -> Result<Option<Seal>, BlobError> {
    let io = |e: io::Error| BlobError::Store(format!("reading a blob: {e}"));
    let len = r.seek(SeekFrom::End(0)).map_err(io)?;
    // The head, a final chunk (its tag at least) and the trailer.
    if len < (HEAD_LEN + crypt_io::stream::SALT_LEN + 16 + TRAILER_LEN) as u64 {
        return Ok(None);
    }
    let mut head = [0u8; HEAD_LEN];
    r.seek(SeekFrom::Start(0)).map_err(io)?;
    r.read_exact(&mut head).map_err(io)?;
    if head[..MAGIC.len()] != MAGIC {
        return Ok(None);
    }
    let key = keys.key(&head[MAGIC.len()..STREAM_AT as usize])?;
    let mut trailer = [0u8; TRAILER_LEN];
    r.seek(SeekFrom::Start(len - TRAILER_LEN as u64))
        .map_err(io)?;
    r.read_exact(&mut trailer).map_err(io)?;
    let Ok(id) = crypt_io::Crypt::xchacha20_poly1305().decrypt_with_aad(&key[..], &trailer, &head)
    else {
        return Ok(None);
    };
    let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) else {
        return Ok(None);
    };
    Ok(Some(Seal {
        id: BlobId(id),
        key,
        head,
        len,
    }))
}

/// The blob in `r`, sealed as `seal` says, to read from any point.
fn unseal(seal: &Seal, r: Box<dyn ReadSeek>) -> Result<Opened, BlobError> {
    let end = STREAM_AT + seal.stream_len();
    let window = Window::new(r, STREAM_AT, end)
        .map_err(|e| BlobError::Store(format!("blob {}: {e}", seal.id)))?;
    let reader = StreamReader::new(&seal.key[..], window)
        .map_err(|e| BlobError::Store(format!("blob {} is damaged: {e}", seal.id)))?;
    let size = reader.plaintext_len();
    Ok((Box::new(reader), size))
}

/// The part `start..end` of an object, read and sought as if it were all
/// of it.
struct Window {
    inner: Box<dyn ReadSeek>,
    start: u64,
    len: u64,
    pos: u64,
}

impl Window {
    fn new(mut inner: Box<dyn ReadSeek>, start: u64, end: u64) -> io::Result<Window> {
        inner.seek(SeekFrom::Start(start))?;
        Ok(Window {
            inner,
            start,
            len: end.saturating_sub(start),
            pos: 0,
        })
    }
}

impl Read for Window {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        if want == 0 {
            return Ok(0);
        }
        let n = self.inner.read(&mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Window {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "before the start"))?;
        self.inner.seek(SeekFrom::Start(self.start + pos))?;
        self.pos = pos;
        Ok(pos)
    }
}

/// Blobs sealed at rest: each under a key of its own, in an object named
/// by a keyed hash of its id (see the module's notes). The objects below
/// are ciphertext only, so the folder, its backups and any remote store
/// behind [`Objects`] never hold a file in the clear.
///
/// A store not yet marked sealed (blobs from before sealing, being
/// converted) still reads its plain blobs, under their ids; once
/// [`convert`] has sealed them all and marked it, only sealed ones.
pub struct SealedBlobs {
    files: Arc<dyn Objects>,
    keys: Arc<BlobKeys>,
    sealed: AtomicBool,
}

impl fmt::Debug for SealedBlobs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedBlobs")
            .field("sealed", &self.sealed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl SealedBlobs {
    /// Blobs in `files`, sealed under `keys`.
    ///
    /// # Errors
    ///
    /// When the store can't say whether it is marked sealed.
    pub fn new(files: Arc<dyn Objects>, keys: Arc<BlobKeys>) -> Result<SealedBlobs, BlobError> {
        let sealed = files.sealed()?;
        Ok(SealedBlobs {
            files,
            keys,
            sealed: AtomicBool::new(sealed),
        })
    }

    /// Plain blobs may still be here: not marked sealed, as far as this
    /// store has seen (it reads the mark again when it finds none).
    fn plain_too(&self) -> Result<bool, BlobError> {
        if self.sealed.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let sealed = self.files.sealed()?;
        if sealed {
            self.sealed.store(true, Ordering::Relaxed);
        }
        Ok(!sealed)
    }

    /// Blob `id`'s sealed object, opened and checked: `None` when there is
    /// none, an error when the one under its name is not it.
    #[allow(clippy::type_complexity)]
    fn open_sealed(&self, id: &BlobId) -> Result<Option<(Seal, Box<dyn ReadSeek>)>, BlobError> {
        let Some(mut r) = self.files.open(&self.keys.name(id))? else {
            return Ok(None);
        };
        match read_seal(&self.keys, r.as_mut())? {
            Some(seal) if seal.id == *id => Ok(Some((seal, r))),
            _ => Err(BlobError::Store(format!(
                "blob {id}: the file under its name is not it"
            ))),
        }
    }
}

impl BlobStore for SealedBlobs {
    fn put(&self, from: &mut dyn Read, max: u64) -> Result<Stored, BlobError> {
        let mut into = self.files.create()?;
        let stored = seal_into(&self.keys, from, max, &mut into)?;
        into.keep(&self.keys.name(&stored.id))?;
        Ok(stored)
    }

    fn open_at(&self, id: &BlobId) -> Result<Option<Opened>, BlobError> {
        if let Some((seal, r)) = self.open_sealed(id)? {
            return unseal(&seal, r).map(Some);
        }
        if self.plain_too()? {
            return PlainBlobs::new(self.files.clone()).open_at(id);
        }
        Ok(None)
    }

    fn exists(&self, id: &BlobId) -> Result<bool, BlobError> {
        if self.files.size(&self.keys.name(id))?.is_some() {
            return Ok(true);
        }
        Ok(self.plain_too()? && self.files.size(&Name(id.0))?.is_some())
    }

    fn size(&self, id: &BlobId) -> Result<Option<u64>, BlobError> {
        if let Some((seal, _)) = self.open_sealed(id)? {
            return seal.size().map(Some);
        }
        if self.plain_too()? {
            return self.files.size(&Name(id.0));
        }
        Ok(None)
    }

    fn touched(&self, id: &BlobId) -> Result<Option<SystemTime>, BlobError> {
        match self.files.touched(&self.keys.name(id))? {
            Some(at) => Ok(Some(at)),
            None if self.plain_too()? => self.files.touched(&Name(id.0)),
            None => Ok(None),
        }
    }

    fn touch(&self, id: &BlobId) -> Result<bool, BlobError> {
        if self.files.touch(&self.keys.name(id))? {
            return Ok(true);
        }
        Ok(self.plain_too()? && self.files.touch(&Name(id.0))?)
    }

    fn delete(&self, id: &BlobId) -> Result<(), BlobError> {
        self.files.delete(&self.keys.name(id))?;
        if self.plain_too()? {
            self.files.delete(&Name(id.0))?;
        }
        Ok(())
    }

    fn remove_untouched(&self, id: &BlobId, cutoff: SystemTime) -> Result<bool, BlobError> {
        let mut removed = self.files.remove_untouched(&self.keys.name(id), cutoff)?;
        if self.plain_too()? {
            removed |= self.files.remove_untouched(&Name(id.0), cutoff)?;
        }
        Ok(removed && !self.exists(id)?)
    }

    fn list(&self) -> Result<Vec<BlobId>, BlobError> {
        let plain_too = self.plain_too()?;
        let mut out = Vec::new();
        for name in self.files.list()? {
            let Some(mut r) = self.files.open(&name)? else {
                continue;
            };
            match read_seal(&self.keys, r.as_mut())? {
                Some(seal) if self.keys.name(&seal.id) == name => out.push(seal.id),
                Some(_) => {}
                // A plain blob, by its name.
                None if plain_too => out.push(BlobId(name.0)),
                None => {}
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    fn usage(&self) -> Result<BlobUsage, BlobError> {
        self.files.usage()
    }
}

/// The blob store over `files`: sealed under `keys` when there are keys
/// (a site with a master secret), else plain.
///
/// # Errors
///
/// The store's.
pub fn over(
    files: Arc<dyn Objects>,
    keys: Option<&Arc<BlobKeys>>,
) -> Result<Arc<dyn BlobStore>, BlobError> {
    Ok(match keys {
        Some(keys) => Arc::new(SealedBlobs::new(files, keys.clone())?),
        None => Arc::new(PlainBlobs::new(files)),
    })
}

/// What [`convert`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Converted {
    /// Plain blobs sealed.
    pub sealed: usize,
    /// Blobs sealed under the keys before, sealed under the new ones.
    pub resealed: usize,
    /// Files that are not blobs this store can read (left as they are).
    pub left: usize,
}

/// Seals every blob in `files` under `to`: with `plain`, the plain ones
/// (kept before blobs were sealed, only while the store is not marked
/// sealed), and the ones sealed under `from` (the keys of the master secret
/// before a new one). Each is sealed under its new name before its old file goes, so a
/// pass cut short anywhere is finished by the next, and a blob is read
/// whole and checked against its id before it is kept. Then, with `plain`,
/// the store is marked sealed. A file that is neither (not a blob, or
/// sealed under other keys) is left as it is and counted; without `plain`,
/// so is a plain blob.
///
/// # Errors
///
/// The store's, or a blob that does not open.
pub fn convert(
    files: &dyn Objects,
    from: Option<&BlobKeys>,
    to: &BlobKeys,
    plain: bool,
) -> Result<Converted, BlobError> {
    let plain_too = plain && !files.sealed()?;
    let mut did = Converted::default();
    for name in files.list()? {
        let Some(mut r) = files.open(&name)? else {
            continue;
        };
        if let Some(seal) = read_seal(to, r.as_mut())? {
            if to.name(&seal.id) == name {
                continue;
            }
            // Sealed under these keys but kept under another name.
            let (blob, _) = unseal(&seal, r)?;
            if reseal(files, to, blob, seal.id)? {
                files.delete(&name)?;
                did.resealed += 1;
            } else {
                did.left += 1;
            }
            continue;
        }
        if let Some(from) = from
            && let Some(seal) = read_seal(from, r.as_mut())?
        {
            let (blob, _) = unseal(&seal, r)?;
            if reseal(files, to, blob, seal.id)? {
                files.delete(&name)?;
                did.resealed += 1;
            } else {
                did.left += 1;
            }
            continue;
        }
        if plain_too {
            r.seek(SeekFrom::Start(0))
                .map_err(|e| BlobError::Store(format!("reading {name}: {e}")))?;
            if reseal(files, to, r, BlobId(name.0))? {
                files.delete(&name)?;
                did.sealed += 1;
                continue;
            }
        }
        did.left += 1;
    }
    if plain_too {
        files.set_sealed(true)?;
    }
    Ok(did)
}

/// Puts every blob sealed under `keys` in `files` back as it is, under its
/// id, and takes the store's mark off: for going back to a build from
/// before blobs were sealed. Each is kept plain before its sealed object
/// goes, so a pass cut short is finished by the next. How many.
///
/// # Errors
///
/// The store's, or a blob that does not open.
pub fn unseal_all(files: &dyn Objects, keys: &BlobKeys) -> Result<usize, BlobError> {
    let mut n = 0;
    for name in files.list()? {
        let Some(mut r) = files.open(&name)? else {
            continue;
        };
        let Some(seal) = read_seal(keys, r.as_mut())? else {
            continue;
        };
        if keys.name(&seal.id) != name {
            continue;
        }
        let id = seal.id;
        let (mut blob, _) = unseal(&seal, r)?;
        let mut into = files.create()?;
        if copy_hashed(&mut blob, u64::MAX, &mut into)?.id != id {
            return Err(BlobError::Store(format!("blob {id} does not match its id")));
        }
        into.keep(&Name(id.0))?;
        files.delete(&name)?;
        n += 1;
    }
    files.set_sealed(false)?;
    Ok(n)
}

/// Seals the blob `from` reads into `files` under `keys`, when its bytes
/// are `id`'s: `false` (nothing kept) when they are not.
fn reseal(
    files: &dyn Objects,
    keys: &BlobKeys,
    mut from: Box<dyn ReadSeek>,
    id: BlobId,
) -> Result<bool, BlobError> {
    let mut into = files.create()?;
    let stored = seal_into(keys, &mut from, u64::MAX, &mut into)?;
    if stored.id != id {
        return Ok(false);
    }
    into.keep(&keys.name(&id))?;
    Ok(true)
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

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wasp-blob-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn keys(n: u8) -> BlobKeys {
        BlobKeys::from_master(&[n; 32]).expect("keys")
    }

    /// A plain store and its files.
    fn plain(dir: &Path) -> (PlainBlobs, Arc<LocalFiles>) {
        let files = Arc::new(LocalFiles::open(dir).expect("open"));
        (PlainBlobs::new(files.clone()), files)
    }

    /// A sealed store under `keys(n)` and its files.
    fn sealed(dir: &Path, n: u8) -> (SealedBlobs, Arc<LocalFiles>) {
        let files = Arc::new(LocalFiles::open(dir).expect("open"));
        let store = SealedBlobs::new(files.clone(), Arc::new(keys(n))).expect("sealed");
        (store, files)
    }

    /// The file blob `id` is kept in, plain.
    fn plain_path(files: &LocalFiles, id: &BlobId) -> PathBuf {
        files.path(&Name(id.0))
    }

    #[test]
    fn a_new_blob_and_each_folder_made_for_it_are_synced_before_the_put_returns() {
        let dir = temp("synced");
        let (s, files) = plain(&dir);
        let _ = crate::durable::test::synced();
        let id = s.put(&mut &b"first"[..], 64).expect("put").id;
        let path = plain_path(&files, &id);
        let leaf = path.parent().expect("leaf").to_path_buf();
        let mid = leaf.parent().expect("mid").to_path_buf();
        let root = mid.parent().expect("root").to_path_buf();
        assert_eq!(
            crate::durable::test::synced(),
            vec![leaf.clone(), mid, root],
            "the file's folder, then each new folder in the one above"
        );
        s.put(&mut &b"first"[..], 64).expect("again");
        assert_eq!(crate::durable::test::synced(), vec![leaf], "kept already");
    }

    #[test]
    fn a_folder_another_put_made_is_synced_before_this_one_answers() {
        let dir = temp("synced-shared");
        let (s, files) = plain(&dir);
        let id = s.put(&mut &b"one"[..], 64).expect("put").id;
        let leaf = plain_path(&files, &id)
            .parent()
            .expect("leaf")
            .to_path_buf();
        let mid = leaf.parent().expect("mid").to_path_buf();
        let root = mid.parent().expect("root").to_path_buf();
        // The same store opened again stands for a put whose folders were
        // made by another, not yet known synced: it syncs them itself.
        let (again, _) = plain(&dir);
        let _ = crate::durable::test::synced();
        again.put(&mut &b"one"[..], 64).expect("again");
        assert_eq!(
            crate::durable::test::synced(),
            vec![leaf.clone(), mid.clone(), root],
            "not known synced: every folder up to the store's"
        );
        again.put(&mut &b"one"[..], 64).expect("known now");
        assert_eq!(crate::durable::test::synced(), vec![leaf.clone()]);
        // A sync that failed is never taken as done.
        let (third, _) = plain(&dir);
        crate::durable::test::fail(true);
        assert!(third.put(&mut &b"one"[..], 64).is_err());
        crate::durable::test::fail(false);
        let _ = crate::durable::test::synced();
        third.put(&mut &b"one"[..], 64).expect("after");
        assert_eq!(crate::durable::test::synced().len(), 3, "synced again");
    }

    #[test]
    fn a_folder_removed_while_the_store_is_open_is_synced_when_made_again() {
        let dir = temp("synced-removed");
        let (s, files) = plain(&dir);
        let id = s.put(&mut &b"one"[..], 64).expect("put").id;
        let leaf = plain_path(&files, &id)
            .parent()
            .expect("leaf")
            .to_path_buf();
        std::fs::remove_dir_all(&leaf).expect("rm");
        let _ = crate::durable::test::synced();
        s.put(&mut &b"one"[..], 64).expect("again");
        let synced = crate::durable::test::synced();
        assert!(
            synced.contains(&leaf.parent().expect("mid").to_path_buf()),
            "the folder's own entry: {synced:?}"
        );
    }

    #[test]
    fn a_new_stores_own_folder_is_synced_in_the_one_above() {
        let dir = temp("synced-root");
        std::fs::create_dir_all(&dir).expect("dir");
        let _ = crate::durable::test::synced();
        let _store = LocalFiles::open(&dir.join("blobs/newrealm")).expect("open");
        let synced = crate::durable::test::synced();
        assert!(synced.contains(&dir.join("blobs")), "{synced:?}");
        assert!(synced.contains(&dir), "{synced:?}");
        // Open again: only the store's own folder, in case a process killed
        // after making it left its entry unsynced.
        let _again = LocalFiles::open(&dir.join("blobs/newrealm")).expect("open");
        assert_eq!(crate::durable::test::synced(), vec![dir.join("blobs")]);
    }

    #[test]
    fn a_relative_store_whose_first_folder_is_missing_syncs_the_current_one() {
        // A path like `backups/blobs/x`: the folder above `backups` is the
        // current one, synced as `.` (an empty path can't be opened).
        let top = std::path::PathBuf::from(format!("wasp-rel-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let _ = crate::durable::test::synced();
        let opened = LocalFiles::open(&top.join("blobs").join("x"));
        let synced = crate::durable::test::synced();
        let _ = std::fs::remove_dir_all(&top);
        opened.expect("open");
        assert_eq!(
            synced.first().map(PathBuf::as_path),
            Some(Path::new(".")),
            "{synced:?}"
        );
        assert!(
            synced.iter().all(|p| !p.as_os_str().is_empty()),
            "{synced:?}"
        );
        assert!(synced.contains(&top.join("blobs")), "{synced:?}");
    }

    #[test]
    fn a_put_on_a_mount_without_folder_syncs_is_kept() {
        let dir = temp("sync-unsupported-put");
        let (s, _files) = plain(&dir);
        crate::durable::test::refuse(true);
        let put = s.put(&mut &b"kept"[..], 64);
        crate::durable::test::refuse(false);
        let id = put.expect("as well as the mount allows").id;
        assert!(s.exists(&id).expect("exists"));
        assert!(crate::durable::unsupported_mounts() >= 1);
    }

    #[test]
    fn a_folder_sync_that_fails_fails_the_put() {
        let dir = temp("sync-refused");
        let (s, _files) = plain(&dir);
        crate::durable::test::fail(true);
        let put = s.put(&mut &b"refused"[..], 64);
        crate::durable::test::fail(false);
        assert!(put.is_err(), "never answered as kept");
    }

    #[test]
    fn a_filesystem_that_refuses_folder_syncs_still_opens_the_store() {
        let dir = temp("sync-unsupported");
        crate::durable::test::refuse(true);
        let opened = LocalFiles::open(&dir.join("files"));
        crate::durable::test::refuse(false);
        assert!(opened.is_ok(), "warned, and opened");
        crate::durable::test::fail(true);
        let failed = LocalFiles::open(&dir.join("other"));
        crate::durable::test::fail(false);
        assert!(failed.is_err(), "an I/O error still stops it");
    }

    #[test]
    fn putting_the_same_bytes_again_makes_their_time_now() {
        let dir = temp("touched");
        let (s, files) = plain(&dir);
        let id = s.put(&mut &b"a picture"[..], 1024).expect("put").id;
        let long_ago = SystemTime::now() - std::time::Duration::from_secs(86_400);
        let back = || {
            OpenOptions::new()
                .write(true)
                .open(plain_path(&files, &id))
                .expect("open")
                .set_modified(long_ago)
                .expect("back-dated");
        };
        let recent = |s: &PlainBlobs| {
            let at = s.touched(&id).expect("time").expect("there");
            at.elapsed().unwrap_or_default() < std::time::Duration::from_secs(3_600)
        };
        back();
        assert!(!recent(&s));
        // Put again, by another handle on the same folder.
        let (other, _) = plain(&dir);
        assert_eq!(other.put(&mut &b"a picture"[..], 1024).expect("put").id, id);
        assert!(recent(&s));
        back();
        assert!(other.touch(&id).expect("touch"));
        assert!(recent(&s));
        let missing = BlobId::of(b"never put");
        assert!(!s.touch(&missing).expect("touch"));
        assert_eq!(s.touched(&missing).expect("time"), None);
        let _ = fs::remove_dir_all(dir);
    }

    /// `path`, put an hour ago.
    fn an_hour_old(path: &Path) {
        OpenOptions::new()
            .write(true)
            .open(path)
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
        let (s, files) = plain(&dir);
        let old = s.put(&mut &b"old"[..], 64).expect("put").id;
        let new = s.put(&mut &b"new"[..], 64).expect("put").id;
        an_hour_old(&plain_path(&files, &old));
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
        let (s, files) = plain(&dir);
        let other = Arc::new(plain(&dir).0);
        let id = s.put(&mut &b"a picture"[..], 64).expect("put").id;
        let path = plain_path(&files, &id);

        // Put again by the other server after it was set aside: a new file.
        an_hour_old(&path);
        let o = other.clone();
        files.on_aside(move |_| {
            assert_eq!(o.put(&mut &b"a picture"[..], 64).expect("put").id, id);
        });
        assert!(!s.remove_untouched(&id, half_an_hour_ago()).expect("kept"));
        assert_eq!(
            read_all(&s, &id).expect("read").as_deref(),
            Some(&b"a picture"[..])
        );

        // Touched there after it was set aside: the touch says it is not
        // there, so that server puts it again.
        an_hour_old(&path);
        let o = other.clone();
        files.on_aside(move |_| {
            assert!(!o.touch(&id).expect("touch"), "not under its name");
            o.put(&mut &b"a picture"[..], 64).expect("put");
        });
        assert!(!s.remove_untouched(&id, half_an_hour_ago()).expect("kept"));
        assert!(s.exists(&id).expect("exists"));

        // Touched just before it was set aside (the time lands on the file
        // set aside): put back under its name.
        an_hour_old(&path);
        files.on_aside(|aside| {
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
        an_hour_old(&path);
        files.on_aside(|_| {});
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
        let (s, files) = plain(&dir);
        let left = s.put(&mut &b"left"[..], 64).expect("put").id;
        let both = s.put(&mut &b"both"[..], 64).expect("put").id;
        let (lp, bp) = (plain_path(&files, &left), plain_path(&files, &both));
        fs::rename(&lp, lp.with_extension(ASIDE)).expect("aside");
        fs::copy(&bp, bp.with_extension(ASIDE)).expect("copy");
        assert_eq!(s.list().expect("list"), vec![both]);
        let (again, _) = plain(&dir);
        let mut listed = again.list().expect("list");
        listed.sort();
        let mut want = vec![left, both];
        want.sort();
        assert_eq!(listed, want);
        assert!(!lp.with_extension(ASIDE).exists());
        assert!(!bp.with_extension(ASIDE).exists());
        let _ = fs::remove_dir_all(dir);
    }

    fn some_bytes(n: u32) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn bytes_go_in_and_come_out_by_their_hash() {
        let dir = temp("roundtrip");
        let (s, files) = plain(&dir);
        let bytes = some_bytes(300_000);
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
            let mode = fs::metadata(plain_path(&files, &got.id))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        #[cfg(not(unix))]
        let _ = files;
        s.delete(&got.id).expect("delete");
        assert!(!s.exists(&got.id).expect("exists"));
        assert_eq!(read_all(&s, &got.id).expect("read"), None);
        s.delete(&got.id).expect("twice is fine");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_much_is_refused_and_leaves_nothing() {
        let dir = temp("toobig");
        for n in [0u8, 1] {
            let store: Box<dyn BlobStore> = if n == 0 {
                Box::new(plain(&dir).0)
            } else {
                Box::new(sealed(&dir, 1).0)
            };
            let err = store.put(&mut &[7u8; 1000][..], 999).expect_err("too big");
            assert!(matches!(err, BlobError::TooBig));
            assert!(store.list().expect("list").is_empty());
            assert_eq!(fs::read_dir(dir.join("tmp")).expect("tmp").count(), 0);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_gone_only_since_a_backup_began_stays_in_the_copy() {
        let (a, b) = (temp("tidy-a"), temp("tidy-b"));
        let (from, from_files) = sealed(&a, 1);
        let to = LocalFiles::open(&b).expect("b");
        let one = from.put(&mut &b"one"[..], 10).expect("one");
        let two = from.put(&mut &b"two"[..], 10).expect("two");
        assert_eq!(
            copy_new_files(from_files.as_ref(), &to)
                .expect("copy")
                .copied,
            2
        );
        // The backup begins holding both; then one goes from the site.
        let before = names(from_files.as_ref()).expect("names");
        from.delete(&one.id).expect("delete");
        assert_eq!(
            copy_new_files(from_files.as_ref(), &to)
                .expect("again")
                .copied,
            0
        );
        assert_eq!(to.list().expect("list").len(), 2, "copying deletes nothing");
        assert_eq!(
            drop_files_gone(from_files.as_ref(), &to, &before).expect("tidy"),
            0,
            "gone only since the backup began: it stays"
        );
        // The next backup began without it: now it goes.
        let before = names(from_files.as_ref()).expect("names");
        assert_eq!(
            drop_files_gone(from_files.as_ref(), &to, &before).expect("tidy"),
            1
        );
        let copy = SealedBlobs::new(Arc::new(to), Arc::new(keys(1))).expect("copy");
        assert!(!copy.exists(&one.id).expect("gone"));
        assert!(copy.exists(&two.id).expect("kept"));
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn a_mirror_copies_only_what_is_new_and_drops_what_is_gone() {
        let (a, b) = (temp("mirror-a"), temp("mirror-b"));
        let (from, from_files) = sealed(&a, 1);
        let to = LocalFiles::open(&b).expect("b");
        let one = from.put(&mut &b"one"[..], 10).expect("one");
        let two = from.put(&mut &b"two"[..], 10).expect("two");
        from_files.set_sealed(true).expect("mark");
        assert_eq!(mirror_files(from_files.as_ref(), &to).expect("mirror"), 2);
        assert_eq!(mirror_files(from_files.as_ref(), &to).expect("again"), 0);
        assert!(to.sealed().expect("mark"), "the mark comes too");
        from.delete(&one.id).expect("delete");
        assert_eq!(mirror_files(from_files.as_ref(), &to).expect("after"), 0);
        // The copy opens with the same keys, and holds no file in the clear.
        let copy = SealedBlobs::new(Arc::new(to), Arc::new(keys(1))).expect("copy");
        assert!(!copy.exists(&one.id).expect("gone"));
        assert_eq!(
            read_all(&copy, &two.id).expect("read"),
            Some(b"two".to_vec())
        );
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

    /// Whether any file under `dir` holds `needle`.
    fn anywhere(dir: &Path, needle: &[u8]) -> bool {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).expect("read").flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if fs::read(&p)
                    .expect("read")
                    .windows(needle.len())
                    .any(|w| w == needle)
                {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn a_sealed_blob_holds_nothing_of_it_in_the_clear_and_reads_back() {
        let dir = temp("sealed");
        let (s, files) = sealed(&dir, 1);
        let mut bytes = some_bytes(200_000);
        bytes.extend_from_slice(b"a sentence only this file holds");
        let got = s.put(&mut &bytes[..], 1 << 20).expect("put");
        assert_eq!(got.id, BlobId::of(&bytes));
        assert_eq!(read_all(&s, &got.id).expect("read"), Some(bytes.clone()));
        assert_eq!(s.size(&got.id).expect("size"), Some(bytes.len() as u64));
        assert_eq!(s.list().expect("list"), vec![got.id]);
        assert!(!anywhere(&dir, b"a sentence only this file holds"));
        // Neither the id nor its hex names the file.
        let hex = got.id.to_string();
        assert!(!files.path(&Name(got.id.0)).exists());
        assert!(!anywhere(&dir, hex.as_bytes()) && !anywhere(&dir, &got.id.0));
        // The same bytes again: one copy.
        assert_eq!(s.put(&mut &bytes[..], 1 << 20).expect("again"), got);
        assert_eq!(files.list().expect("list").len(), 1);
        // Another master secret opens nothing.
        files.set_sealed(true).expect("mark");
        let (other, _) = sealed(&dir, 2);
        assert!(!other.exists(&got.id).expect("exists"));
        assert_eq!(other.list().expect("list"), vec![]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sealed_blob_reads_from_any_point() {
        let dir = temp("range");
        let (s, _) = sealed(&dir, 1);
        let bytes = some_bytes(300_000);
        let id = s.put(&mut &bytes[..], 1 << 20).expect("put").id;
        let (mut r, size) = s.open_at(&id).expect("open").expect("there");
        assert_eq!(size, 300_000);
        for (from, len) in [(200_000u64, 100usize), (0, 10), (65_530, 20), (299_990, 10)] {
            r.seek(SeekFrom::Start(from)).expect("seek");
            let mut part = vec![0u8; len];
            r.read_exact(&mut part).expect("read");
            let at = usize::try_from(from).expect("fits");
            assert_eq!(part, &bytes[at..at + len]);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sealed_blob_changed_or_swapped_is_refused() {
        let dir = temp("tampered");
        let (s, files) = sealed(&dir, 1);
        let a = s.put(&mut &some_bytes(100_000)[..], 1 << 20).expect("a").id;
        let b = s.put(&mut &b"another"[..], 1 << 20).expect("b").id;
        let keys = keys(1);
        let (pa, pb) = (files.path(&keys.name(&a)), files.path(&keys.name(&b)));
        // One file in the place of another: refused, never served as it.
        let kept = fs::read(&pb).expect("read");
        fs::copy(&pa, &pb).expect("swap");
        assert!(s.open_at(&b).is_err());
        fs::write(&pb, kept).expect("back");
        assert_eq!(read_all(&s, &b).expect("read"), Some(b"another".to_vec()));
        // A byte changed in the middle: the read that reaches it fails.
        let mut bytes = fs::read(&pa).expect("read");
        bytes[100] ^= 1;
        fs::write(&pa, &bytes).expect("write");
        assert!(read_all(&s, &a).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Where a sealed object's chunks start: the head, then the stream's
    /// own salt.
    const CHUNKS_AT: usize = HEAD_LEN + crypt_io::stream::SALT_LEN;
    /// One full chunk as kept: 64 KiB and its tag.
    const FRAME: usize = (64 << 10) + 16;

    /// A sealed object's chunks.
    fn frames(object: &[u8]) -> Vec<Vec<u8>> {
        object[CHUNKS_AT..object.len() - TRAILER_LEN]
            .chunks(FRAME)
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// `object` with its chunks replaced by `chunks`, head and trailer kept.
    fn with_frames(object: &[u8], chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = object[..CHUNKS_AT].to_vec();
        for c in chunks {
            out.extend_from_slice(c);
        }
        out.extend_from_slice(&object[object.len() - TRAILER_LEN..]);
        out
    }

    /// Blob `id` is refused: an error, never all of it and never a byte
    /// that is not `want`'s (a read may give the true bytes before the
    /// first bad chunk, then fail).
    fn refused(s: &dyn BlobStore, id: &BlobId, want: &[u8], what: &str) {
        let Some((mut r, _)) = s.open_at(id).unwrap_or(None) else {
            return;
        };
        let mut got = Vec::new();
        let read = r.read_to_end(&mut got);
        assert!(read.is_err(), "{what}: read whole ({} bytes)", got.len());
        assert!(want.starts_with(&got), "{what}: a wrong byte came out");
    }

    /// Bytes `from..from + len` of blob `id` are refused the same way.
    fn range_refused(
        s: &dyn BlobStore,
        id: &BlobId,
        want: &[u8],
        from: usize,
        len: usize,
        what: &str,
    ) {
        let Some((mut r, _)) = s.open_at(id).unwrap_or(None) else {
            return;
        };
        r.seek(SeekFrom::Start(from as u64)).expect("seek");
        let mut got = Vec::new();
        let read = (&mut r).take(len as u64).read_to_end(&mut got);
        assert!(read.is_err(), "{what}: the range read whole");
        assert!(
            want[from..].starts_with(&got),
            "{what}: a wrong byte came out"
        );
    }

    #[test]
    fn every_change_to_a_sealed_blob_is_refused() {
        let dir = temp("every-change");
        let (s, files) = sealed(&dir, 1);
        let a_bytes = some_bytes(300_000);
        let mut b_bytes = some_bytes(200_000);
        b_bytes.reverse();
        let a = s.put(&mut &a_bytes[..], 1 << 20).expect("a").id;
        let b = s.put(&mut &b_bytes[..], 1 << 20).expect("b").id;
        let (ours, theirs_keys) = (keys(1), keys(2));
        let (pa, pb) = (files.path(&ours.name(&a)), files.path(&ours.name(&b)));
        let (oa, ob) = (fs::read(&pa).expect("a"), fs::read(&pb).expect("b"));
        // The layout the cases below rely on: four full chunks and a short
        // last one.
        assert_eq!(
            oa.len(),
            CHUNKS_AT + 4 * FRAME + (300_000 - 4 * 65_536 + 16) + TRAILER_LEN
        );
        let fa = frames(&oa);
        assert_eq!(fa.len(), 5);
        let put_back = || {
            fs::write(&pa, &oa).expect("a back");
            fs::write(&pb, &ob).expect("b back");
            assert_eq!(read_all(&s, &a).expect("a"), Some(a_bytes.clone()));
            assert_eq!(read_all(&s, &b).expect("b"), Some(b_bytes.clone()));
        };
        put_back();

        // One byte flipped anywhere: the head (magic, salt, stream header),
        // the stream's salt, every chunk, the trailer.
        let mut at = vec![0, 8, 39, 40, 63, 64, 95];
        at.extend((0..5).flat_map(|i| {
            [
                CHUNKS_AT + i * FRAME + 7,
                CHUNKS_AT + i * FRAME + FRAME.min(oa.len() - TRAILER_LEN - CHUNKS_AT - i * FRAME)
                    - 1,
            ]
        }));
        at.extend([oa.len() - TRAILER_LEN, oa.len() - 40, oa.len() - 1]);
        for i in at {
            let mut o = oa.clone();
            o[i] ^= 0x40;
            fs::write(&pa, &o).expect("flip");
            refused(&s, &a, &a_bytes, &format!("byte {i} flipped"));
        }
        put_back();

        // A Range read over a changed chunk, and one that runs into it.
        let mut o = oa.clone();
        o[CHUNKS_AT + 2 * FRAME + 500] ^= 1;
        fs::write(&pa, &o).expect("flip");
        range_refused(
            &s,
            &a,
            &a_bytes,
            2 * 65_536 + 10,
            100,
            "a range over chunk 2",
        );
        range_refused(
            &s,
            &a,
            &a_bytes,
            2 * 65_536 - 50,
            100,
            "a range running into chunk 2",
        );
        put_back();

        // Truncated, by a byte, by the trailer, into the last chunk, by
        // whole chunks, to the head alone.
        for cut in [
            1,
            TRAILER_LEN,
            TRAILER_LEN + 1,
            TRAILER_LEN + 100,
            FRAME,
            2 * FRAME + 5,
            oa.len() - CHUNKS_AT,
            oa.len() - HEAD_LEN,
        ] {
            fs::write(&pa, &oa[..oa.len() - cut]).expect("cut");
            refused(&s, &a, &a_bytes, &format!("{cut} bytes cut off"));
            range_refused(
                &s,
                &a,
                &a_bytes,
                0,
                100,
                &format!("a range of the start, {cut} bytes cut off"),
            );
        }
        put_back();

        // The last chunk dropped, or the last two, the trailer kept: what is
        // left is never taken for the whole.
        for keep in [4, 3, 1] {
            fs::write(&pa, with_frames(&oa, &fa[..keep])).expect("drop");
            refused(&s, &a, &a_bytes, &format!("only {keep} chunks kept"));
            range_refused(
                &s,
                &a,
                &a_bytes,
                0,
                100,
                &format!("a range of the start, {keep} chunks kept"),
            );
        }
        // The short last chunk put in place of a full one.
        let mut moved = fa.clone();
        moved.swap(3, 4);
        fs::write(&pa, with_frames(&oa, &moved)).expect("move");
        refused(&s, &a, &a_bytes, "the last chunk moved up");
        put_back();

        // Chunks reordered.
        for (i, j) in [(0, 1), (1, 2), (2, 3)] {
            let mut cs = fa.clone();
            cs.swap(i, j);
            fs::write(&pa, with_frames(&oa, &cs)).expect("swap");
            refused(&s, &a, &a_bytes, &format!("chunks {i} and {j} swapped"));
            range_refused(
                &s,
                &a,
                &a_bytes,
                i * 65_536 + 3,
                100,
                &format!("a range over swapped chunk {i}"),
            );
        }
        // A chunk repeated in another's place.
        let mut cs = fa.clone();
        cs[2] = fa[1].clone();
        fs::write(&pa, with_frames(&oa, &cs)).expect("repeat");
        refused(&s, &a, &a_bytes, "chunk 1 repeated as chunk 2");
        put_back();

        // Another blob's chunks swapped in, at the same place.
        let fb = frames(&ob);
        for i in 0..3 {
            let mut cs = fa.clone();
            cs[i] = fb[i].clone();
            fs::write(&pa, with_frames(&oa, &cs)).expect("graft");
            refused(&s, &a, &a_bytes, &format!("b's chunk {i} in a"));
            range_refused(
                &s,
                &a,
                &a_bytes,
                i * 65_536 + 3,
                100,
                &format!("a range over b's chunk {i} in a"),
            );
        }
        // Another blob's head with this one's chunks, and the other way.
        let mut o = ob[..CHUNKS_AT].to_vec();
        o.extend_from_slice(&oa[CHUNKS_AT..]);
        fs::write(&pa, &o).expect("head");
        refused(&s, &a, &a_bytes, "b's head on a's chunks");
        // Another blob's trailer on this one.
        let mut o = oa[..oa.len() - TRAILER_LEN].to_vec();
        o.extend_from_slice(&ob[ob.len() - TRAILER_LEN..]);
        fs::write(&pa, &o).expect("trailer");
        refused(&s, &a, &a_bytes, "b's trailer on a");
        put_back();

        // A blob copied to another's name.
        fs::write(&pb, &oa).expect("copy");
        refused(&s, &b, &b_bytes, "a under b's name");
        put_back();

        // The same blob sealed on another site (another master secret), put
        // under this site's name for it.
        let other_dir = temp("every-change-other");
        let (other, other_files) = sealed(&other_dir, 2);
        assert_eq!(other.put(&mut &a_bytes[..], 1 << 20).expect("other").id, a);
        let theirs = fs::read(other_files.path(&theirs_keys.name(&a))).expect("theirs");
        fs::write(&pa, &theirs).expect("theirs in");
        refused(&s, &a, &a_bytes, "another site's copy");
        range_refused(
            &s,
            &a,
            &a_bytes,
            70_000,
            100,
            "a range of another site's copy",
        );
        // And this site's copy put on the other site.
        fs::write(other_files.path(&theirs_keys.name(&a)), &oa).expect("ours there");
        refused(&other, &a, &a_bytes, "this site's copy on another");
        put_back();

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&other_dir);
    }

    #[test]
    fn plain_blobs_are_read_until_converted_and_then_sealed() {
        let dir = temp("convert");
        let (p, files) = plain(&dir);
        let one = p
            .put(&mut &b"plain one, in the clear"[..], 64)
            .expect("one")
            .id;
        let two = p
            .put(&mut &some_bytes(150_000)[..], 1 << 20)
            .expect("two")
            .id;
        // A file that is no blob.
        let mut junk = files.create().expect("create");
        junk.write_all(b"not a blob").expect("write");
        junk.keep(&Name([9; 32])).expect("keep");

        let (s, _) = sealed(&dir, 1);
        assert_eq!(
            read_all(&s, &one).expect("read").as_deref(),
            Some(&b"plain one, in the clear"[..])
        );
        let three = s.put(&mut &b"sealed three"[..], 64).expect("three").id;
        let mut listed = s.list().expect("list");
        listed.sort();
        let mut want = vec![one, two, three, BlobId([9; 32])];
        want.sort();
        assert_eq!(
            listed, want,
            "the plain ones by their names, until converted"
        );

        let did = convert(files.as_ref(), None, &keys(1), true).expect("convert");
        assert_eq!(
            did,
            Converted {
                sealed: 2,
                resealed: 0,
                left: 1
            }
        );
        assert!(files.sealed().expect("mark"));
        assert!(!anywhere(&dir, b"plain one, in the clear"));
        // A pass again finds nothing to do.
        assert_eq!(
            convert(files.as_ref(), None, &keys(1), true).expect("again"),
            Converted {
                left: 1,
                ..Converted::default()
            }
        );
        // The store sees the mark and reads only sealed blobs.
        let mut listed = s.list().expect("list");
        listed.sort();
        let mut want = vec![one, two, three];
        want.sort();
        assert_eq!(listed, want);
        assert_eq!(read_all(&s, &two).expect("read"), Some(some_bytes(150_000)));
        // A plain file put in afterwards is never read.
        let planted = p.put(&mut &b"planted"[..], 64).expect("planted").id;
        assert!(!s.exists(&planted).expect("exists"));
        assert_eq!(read_all(&s, &planted).expect("read"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsealing_puts_every_blob_back_as_it_was() {
        let dir = temp("unseal");
        let (s, files) = sealed(&dir, 1);
        let one = s.put(&mut &b"one, sealed"[..], 64).expect("one").id;
        let two = s
            .put(&mut &some_bytes(90_000)[..], 1 << 20)
            .expect("two")
            .id;
        files.set_sealed(true).expect("mark");
        assert_eq!(unseal_all(files.as_ref(), &keys(1)).expect("unseal"), 2);
        assert!(!files.sealed().expect("mark"));
        let (p, _) = plain(&dir);
        let mut listed = p.list().expect("list");
        listed.sort();
        let mut want = vec![one, two];
        want.sort();
        assert_eq!(listed, want);
        assert_eq!(
            read_all(&p, &one).expect("read"),
            Some(b"one, sealed".to_vec())
        );
        assert_eq!(unseal_all(files.as_ref(), &keys(1)).expect("again"), 0);
        // Without `plain`, a plain blob is left, and the store not marked.
        let did = convert(files.as_ref(), Some(&keys(2)), &keys(1), false).expect("convert");
        assert_eq!(did.left, 2);
        assert!(!files.sealed().expect("mark"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_master_secret_seals_every_blob_again() {
        let dir = temp("rotate");
        let (s, files) = sealed(&dir, 1);
        let one = s.put(&mut &b"one"[..], 64).expect("one").id;
        let two = s
            .put(&mut &some_bytes(70_000)[..], 1 << 20)
            .expect("two")
            .id;
        files.set_sealed(true).expect("mark");
        let before: Vec<Vec<u8>> = files
            .list()
            .expect("list")
            .iter()
            .map(|n| fs::read(files.path(n)).expect("read"))
            .collect();
        // Cut short after one blob: the next pass finishes it.
        let first = files.list().expect("list")[0];
        let mut r = files.open(&first).expect("open").expect("there");
        let seal = read_seal(&keys(1), r.as_mut())
            .expect("seal")
            .expect("ours");
        let (blob, _) = unseal(&seal, r).expect("unseal");
        assert!(reseal(files.as_ref(), &keys(2), blob, seal.id).expect("reseal"));
        let did = convert(files.as_ref(), Some(&keys(1)), &keys(2), false).expect("convert");
        assert_eq!(
            did.resealed, 2,
            "the half-done one again, its copy kept once"
        );
        assert_eq!(did.left, 0);
        let (after, _) = sealed(&dir, 2);
        assert_eq!(read_all(&after, &one).expect("read"), Some(b"one".to_vec()));
        assert_eq!(
            read_all(&after, &two).expect("read"),
            Some(some_bytes(70_000))
        );
        assert_eq!(files.list().expect("list").len(), 2);
        let (old, _) = sealed(&dir, 1);
        assert_eq!(old.list().expect("list"), vec![]);
        for bytes in before {
            for n in files.list().expect("list") {
                assert_ne!(fs::read(files.path(&n)).expect("read"), bytes);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
