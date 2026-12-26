//! Files in chat: a member uploads a file to a conversation they can read
//! (`POST /chat/files`, the way a profile picture is uploaded), then sends
//! it as a span `{"text":"<name>","marks":["file"],"file":"<id>"}`.
//!
//! A file is checked by its first bytes, never by the name or type the
//! browser sent, against the site's allowed kinds (`[chat.files] types`):
//! pictures (PNG, JPEG, WebP, GIF), PDF, ZIP (which covers office
//! documents), and plain UTF-8 text. One file is at most `max_kb`, and one
//! account keeps at most `quota_mb` of them; deleting the message that sent
//! a file deletes the file and gives its room back. An upload costs a send
//! from the budgets.
//!
//! `GET /chat/files/<id>` serves a file to whoever may read its
//! conversation, never across a block they made: a picture shown in the
//! page, anything else only as a download (`Content-Disposition:
//! attachment`), never sniffed, in a sandbox.

use wasp_core::PermSet;
use wasp_core::suite::config::Config;

use super::store::ChatFile;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{Chat, ConvId, Message, Span, error, lock, now_ms, stripe, unavailable};
use crate::blob::{BlobId, BlobStore};

/// The most characters in a file's name.
pub const NAME_MAX: usize = 120;

/// The kinds of file chat may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// PNG, JPEG, WebP or GIF: shown in the page.
    Image,
    /// PDF.
    Pdf,
    /// ZIP, and the office documents that are ZIP inside.
    Zip,
    /// Plain UTF-8 text.
    Text,
}

impl FileKind {
    /// Every kind, in the order they are named.
    pub const ALL: [FileKind; 4] = [
        FileKind::Image,
        FileKind::Pdf,
        FileKind::Zip,
        FileKind::Text,
    ];

    /// Its name in `[chat.files] types`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            FileKind::Image => "image",
            FileKind::Pdf => "pdf",
            FileKind::Zip => "zip",
            FileKind::Text => "text",
        }
    }

    fn from_name(name: &str) -> Option<FileKind> {
        FileKind::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// What `bytes` are, by their first bytes (and for text, all of them):
/// the kind and the media type it is served as.
#[must_use]
pub fn sniff(bytes: &[u8]) -> Option<(FileKind, &'static str)> {
    let image = |m| Some((FileKind::Image, m));
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        image("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        image("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        image("image/webp")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        image("image/gif")
    } else if bytes.starts_with(b"%PDF-") {
        Some((FileKind::Pdf, "application/pdf"))
    } else if bytes.starts_with(b"PK\x03\x04") {
        Some((FileKind::Zip, "application/zip"))
    } else if !bytes.is_empty()
        && std::str::from_utf8(bytes).is_ok_and(|t| {
            !t.chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        })
    {
        Some((FileKind::Text, "text/plain; charset=utf-8"))
    } else {
        None
    }
}

/// As [`sniff`], for the first bytes of a longer file (`whole` false): a
/// character cut at the end is not counted against text.
#[must_use]
pub fn sniff_start(head: &[u8], whole: bool) -> Option<(FileKind, &'static str)> {
    let head = match std::str::from_utf8(head) {
        Err(e) if !whole && e.error_len().is_none() => &head[..e.valid_up_to()],
        _ => head,
    };
    sniff(head)
}

/// How much of a file is read to check it on the way out.
const HEAD: usize = 4096;

/// A file on its way out: its record, whether it is a picture, and its
/// bytes as a reader, so a large one never sits whole in memory.
pub struct Download {
    /// The file's record.
    pub file: ChatFile,
    /// A picture, shown in place; anything else is only downloaded.
    pub image: bool,
    /// The bytes, `file.size` of them, to read from any point (a Range
    /// request).
    pub body: Box<dyn crate::blob::ReadSeek>,
}

impl std::fmt::Debug for Download {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Download")
            .field("file", &self.file)
            .field("image", &self.image)
            .finish_non_exhaustive()
    }
}

/// Up to [`HEAD`] bytes from `r`: fewer only at its end.
fn head_of(r: &mut dyn std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut head = vec![0u8; HEAD];
    let mut got = 0;
    while got < HEAD {
        match r.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    head.truncate(got);
    Ok(head)
}

/// A file's name as kept: the last part of a path, without control
/// characters, quotes or backslashes, at most [`NAME_MAX`] characters;
/// `file` when nothing is left.
#[must_use]
pub fn clean_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let kept: String = last
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\'))
        .take(NAME_MAX)
        .collect();
    let kept = kept.trim();
    if kept.is_empty() || kept.chars().all(|c| c == '.') {
        "file".to_owned()
    } else {
        kept.to_owned()
    }
}

/// Files in chat (`[chat.files]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSettings {
    /// The largest file, in bytes (`max_kb`, 4,096 KB; 0 turns uploads
    /// off; at most 16,384 KB).
    pub max_bytes: u64,
    /// The most bytes of files one account keeps (`quota_mb`, 100 MB, at
    /// most 10,240 MB).
    pub quota_bytes: u64,
    /// The kinds allowed (`types`, all of `image`, `pdf`, `zip`, `text`).
    pub types: Vec<FileKind>,
}

impl Default for FileSettings {
    fn default() -> FileSettings {
        FileSettings {
            max_bytes: 4096 * 1024,
            quota_bytes: 100 * 1024 * 1024,
            types: FileKind::ALL.to_vec(),
        }
    }
}

/// The keys of `[chat.files]`.
pub const FILE_KEYS: &[&str] = &["max_kb", "quota_mb", "types"];

impl FileSettings {
    /// Reads `[chat.files]`.
    pub fn from_config(config: &Config) -> Result<FileSettings, String> {
        let d = FileSettings::default();
        let e = |e: wasp_core::suite::Error| e.to_string();
        if let Some(k) = config
            .keys("chat.files")
            .into_iter()
            .find(|k| !FILE_KEYS.contains(k))
        {
            return Err(format!(
                "unknown key `chat.files.{k}`: the keys are {}",
                FILE_KEYS.join(", ")
            ));
        }
        let max_kb: u64 = config
            .get_or("chat.files.max_kb", d.max_bytes / 1024)
            .map_err(e)?;
        if max_kb > 16_384 {
            return Err(format!(
                "chat.files.max_kb must be 0 to 16384, not {max_kb}"
            ));
        }
        let quota_mb: u64 = config
            .get_or("chat.files.quota_mb", d.quota_bytes / (1024 * 1024))
            .map_err(e)?;
        if !(1..=10_240).contains(&quota_mb) {
            return Err(format!(
                "chat.files.quota_mb must be 1 to 10240, not {quota_mb}"
            ));
        }
        let names: Option<Vec<String>> = config.get("chat.files.types").map_err(e)?;
        let types = match names {
            None => d.types,
            Some(names) => {
                let mut types = Vec::new();
                for n in &names {
                    let k = FileKind::from_name(n).ok_or_else(|| {
                        format!("chat.files.types: `{n}` is not one of image, pdf, zip, text")
                    })?;
                    if !types.contains(&k) {
                        types.push(k);
                    }
                }
                types
            }
        };
        Ok(FileSettings {
            max_bytes: max_kb * 1024,
            quota_bytes: quota_mb * 1024 * 1024,
            types,
        })
    }

    /// Whether files may be sent at all.
    #[must_use]
    pub fn on(&self) -> bool {
        self.max_bytes > 0 && !self.types.is_empty()
    }
}

/// Why an upload was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The site takes no files.
    Off,
    /// Empty, or over the largest.
    Size,
    /// Not a kind the site allows.
    Type,
    /// The account's files would pass its quota.
    Quota,
    /// Not a conversation the account can read.
    Conversation,
    /// Too many at once: try again in this many milliseconds.
    SlowDown(u64),
    /// The store failed.
    Unavailable,
    /// The account waits to be confirmed after sign-up.
    Unconfirmed,
}

impl Refused {
    /// The error code, as the socket's errors have them.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Refused::Off => "chat.no_files",
            Refused::Size => "chat.file_size",
            Refused::Type => "chat.file_type",
            Refused::Quota => "chat.file_quota",
            Refused::Conversation => "chat.not_a_member",
            Refused::SlowDown(_) => "chat.slow_down",
            Refused::Unavailable => "chat.unavailable",
            Refused::Unconfirmed => "chat.unconfirmed",
        }
    }

    /// The HTTP status it is answered with.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Refused::Off | Refused::Conversation => 404,
            Refused::Size => 413,
            Refused::Type => 415,
            Refused::Quota => 507,
            Refused::SlowDown(_) => 429,
            Refused::Unavailable => 503,
            Refused::Unconfirmed => 403,
        }
    }

    /// What to tell the person, in words.
    #[must_use]
    pub fn words(&self, s: &FileSettings) -> String {
        match self {
            Refused::Off => "This site doesn't take files in chat.".to_owned(),
            Refused::Size => format!(
                "That file is empty or too big: the largest is {} KB.",
                s.max_bytes / 1024
            ),
            Refused::Type => {
                let names: Vec<&str> = s.types.iter().map(|k| k.name()).collect();
                format!(
                    "That kind of file can't be sent here. These can: {}.",
                    names.join(", ")
                )
            }
            Refused::Quota => format!(
                "You keep {} MB of files already. Delete some messages with files to make room.",
                s.quota_bytes / (1024 * 1024)
            ),
            Refused::Conversation => "There is no such conversation of yours.".to_owned(),
            Refused::SlowDown(_) => "Too many at once. Try again in a moment.".to_owned(),
            Refused::Unavailable => "Chat is not available right now.".to_owned(),
            Refused::Unconfirmed => super::UNCONFIRMED.to_owned(),
        }
    }
}

/// The rank an account's permissions give: 0 member, 1 editor, 2 admin.
fn rank(perms: PermSet) -> u8 {
    if perms.contains(crate::site_nex::ADMIN) {
        2
    } else {
        u8::from(perms.contains(crate::site_nex::EDITOR))
    }
}

/// The file span `body` names, each once.
pub(super) fn files_in(body: &[Span]) -> Vec<u128> {
    let mut out: Vec<u128> = Vec::new();
    for f in body.iter().filter_map(|s| s.file) {
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

impl Chat {
    /// The files settings.
    #[must_use]
    pub fn file_settings(&self) -> &FileSettings {
        &self.settings.files
    }

    /// Keeps `bytes`, named `name`, as a file `account` may send to
    /// `conversation`.
    ///
    /// # Errors
    ///
    /// Why it was refused.
    pub fn upload(
        &self,
        account: u128,
        perms: PermSet,
        conversation: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<ChatFile, Refused> {
        let s = &self.settings.files;
        if !s.on() {
            return Err(Refused::Off);
        }
        if !self.may_post(account) {
            return Err(Refused::Unconfirmed);
        }
        if bytes.is_empty() || bytes.len() as u64 > s.max_bytes {
            return Err(Refused::Size);
        }
        let Some((kind, media)) = sniff(bytes) else {
            return Err(Refused::Type);
        };
        if !s.types.contains(&kind) {
            return Err(Refused::Type);
        }
        // A photo goes without where it was taken, the camera and other
        // details it carries, as a picture kept on the site does; any other
        // file, or a picture whose parts don't add up, is kept as it was sent.
        let cleaned = match media {
            "image/jpeg" | "image/png" | "image/webp" => crate::site_media::strip_metadata(bytes),
            _ => None,
        };
        let bytes = cleaned.as_deref().unwrap_or(bytes);
        let id: ConvId = conversation.parse().map_err(|()| Refused::Conversation)?;
        self.access(&id, account, rank(perms))
            .map_err(|_| Refused::Conversation)?;
        self.charge(account, 0).map_err(Refused::SlowDown)?;
        let file_id = ConvId::random().ok_or(Refused::Unavailable)?;
        let file = ChatFile {
            id: u128::from_be_bytes(file_id.0),
            owner: account,
            conversation: id,
            name: clean_name(name),
            media: media.to_owned(),
            size: bytes.len() as u64,
            at_ms: now_ms(),
            blob: None,
        };
        let mut file = file;
        let _quota = lock(stripe(&self.account_locks, account as u64));
        let used = self
            .store
            .files_used(account)
            .map_err(|_| Refused::Unavailable)?;
        if used.saturating_add(file.size) > s.quota_bytes {
            return Err(Refused::Quota);
        }
        match self.blobs.get() {
            Some(blobs) => {
                // The bytes first, then the count, then the record: a record
                // never names a blob that is not there.
                let stored = blobs
                    .put(&mut &bytes[..], s.max_bytes)
                    .map_err(|_| Refused::Unavailable)?;
                self.hold_blob(&stored.id)
                    .map_err(|()| Refused::Unavailable)?;
                file.blob = Some(stored.id);
                if self.store.put_file(&file, &[]).is_err() {
                    self.release_blob(&stored.id);
                    return Err(Refused::Unavailable);
                }
            }
            None => self
                .store
                .put_file(&file, bytes)
                .map_err(|_| Refused::Unavailable)?,
        }
        self.store
            .set_files_used(account, used + file.size)
            .map_err(|_| Refused::Unavailable)?;
        self.sweep_blobs();
        Ok(file)
    }

    /// What the realm's blob store holds, and how many blobs wait to be
    /// swept: `None` when it keeps no files.
    ///
    /// # Errors
    ///
    /// The blob store's or the chat store's.
    pub fn file_usage(&self) -> Result<Option<(crate::blob::BlobUsage, u64)>, String> {
        let Some(blobs) = self.blobs.get() else {
            return Ok(None);
        };
        let usage = blobs.usage().map_err(|e| e.to_string())?;
        let waiting = self
            .store
            .unreferenced_blobs()
            .map_err(|e| e.to_string())?
            .len();
        Ok(Some((usage, waiting as u64)))
    }

    /// Lets the messenger keep files' bytes in `blobs` from now on (G-113).
    /// Files kept the old way move there the first time they are read.
    pub fn use_blobs(&self, blobs: Arc<dyn BlobStore>) {
        let _ = self.blobs.set(blobs);
    }

    /// One more file points at blob `id`.
    fn hold_blob(&self, id: &BlobId) -> Result<(), ()> {
        let _blob = lock(stripe(&self.blob_locks, blob_key(id)));
        let refs = self.store.blob_refs(id).map_err(|_| ())?;
        self.store
            .set_blob_refs(id, refs + 1, now_ms())
            .map_err(|_| ())
    }

    /// One file less points at blob `id`; at none, the sweep takes it an
    /// hour later.
    fn release_blob(&self, id: &BlobId) {
        let _blob = lock(stripe(&self.blob_locks, blob_key(id)));
        if let Ok(refs) = self.store.blob_refs(id) {
            let _ = self
                .store
                .set_blob_refs(id, refs.saturating_sub(1), now_ms());
        }
    }

    /// Deletes blobs nothing has pointed at for an hour; at most once a
    /// minute. The hour means a blob put again meanwhile (here or on another
    /// node sharing the store) is counted before it could go.
    pub(super) fn sweep_blobs(&self) {
        let Some(blobs) = self.blobs.get() else {
            return;
        };
        let now = now_ms();
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 60_000
            || self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let Ok(waiting) = self.store.unreferenced_blobs() else {
            return;
        };
        for (id, since) in waiting {
            if now.saturating_sub(since) < SWEEP_AFTER_MS {
                continue;
            }
            let _blob = lock(stripe(&self.blob_locks, blob_key(&id)));
            if self.store.blob_refs(&id).ok() != Some(0) {
                continue;
            }
            if blobs.delete(&id).is_ok() {
                let _ = self.store.forget_blob(&id);
            }
        }
    }

    /// The bytes of `file`, from the blob store or (for a file from before
    /// it) beside the record, which then moves it to the blob store.
    fn bytes_of(&self, file: &ChatFile) -> Result<Option<Vec<u8>>, Refused> {
        if let (Some(id), Some(blobs)) = (file.blob, self.blobs.get()) {
            return crate::blob::read_all(blobs.as_ref(), &id).map_err(|_| Refused::Unavailable);
        }
        let Some(bytes) = self
            .store
            .file_bytes(file.id)
            .map_err(|_| Refused::Unavailable)?
        else {
            return Ok(None);
        };
        if let Some(blobs) = self.blobs.get() {
            // Under its owner's lock, read again: two first reads at once
            // move it once.
            let _quota = lock(stripe(&self.account_locks, file.owner as u64));
            if let Ok(Some(now)) = self.store.file(file.id)
                && now.blob.is_none()
                && let Ok(stored) = blobs.put(&mut &bytes[..], u64::MAX)
                && self.hold_blob(&stored.id).is_ok()
            {
                let moved = ChatFile {
                    blob: Some(stored.id),
                    ..now
                };
                if self.store.file_moved(&moved).is_err() {
                    self.release_blob(&stored.id);
                }
            }
        }
        Ok(Some(bytes))
    }

    /// File `id` to send, when `account` may read where it was sent and
    /// did not block who sent it; `None` otherwise, never saying which. A
    /// file in the blob store is read from there as it is sent.
    ///
    /// # Errors
    ///
    /// [`Refused::Unavailable`] when the store failed.
    pub fn download(
        &self,
        account: u128,
        perms: PermSet,
        id: u128,
    ) -> Result<Option<Download>, Refused> {
        let Some(file) = self.store.file(id).map_err(|_| Refused::Unavailable)? else {
            return Ok(None);
        };
        if self
            .access(&file.conversation, account, rank(perms))
            .is_err()
        {
            return Ok(None);
        }
        if account != file.owner
            && self
                .blocks_read(account)
                .map_err(|_| Refused::Unavailable)?
                .contains(&file.owner)
        {
            return Ok(None);
        }
        // Checked again on the way out: what is served starts as its type
        // says (all of it, for a file read whole).
        let fits = |kind: Option<(FileKind, &'static str)>| {
            kind.filter(|(_, m)| *m == file.media.as_str())
                .map(|(k, _)| k == FileKind::Image)
        };
        if let (Some(blob), Some(blobs)) = (file.blob, self.blobs.get()) {
            let Some((mut body, len)) = blobs.open_at(&blob).map_err(|_| Refused::Unavailable)?
            else {
                return Ok(None);
            };
            if len != file.size {
                return Err(Refused::Unavailable);
            }
            let head = head_of(&mut body).map_err(|_| Refused::Unavailable)?;
            let Some(image) = fits(sniff_start(&head, head.len() < HEAD)) else {
                return Ok(None);
            };
            body.seek(std::io::SeekFrom::Start(0))
                .map_err(|_| Refused::Unavailable)?;
            return Ok(Some(Download { file, image, body }));
        }
        let Some(bytes) = self.bytes_of(&file)? else {
            return Ok(None);
        };
        let Some(image) = fits(sniff(&bytes)) else {
            return Ok(None);
        };
        let body = Box::new(std::io::Cursor::new(bytes));
        Ok(Some(Download { file, image, body }))
    }

    /// Refuses a body that names a file `author` did not upload to
    /// conversation `id`.
    pub(super) fn check_files(
        &self,
        author: u128,
        id: &ConvId,
        body: &[Span],
    ) -> Result<(), String> {
        for f in files_in(body) {
            match self.store.file(f).map_err(|_| unavailable())? {
                Some(file) if file.owner == author && file.conversation == *id => {}
                _ => {
                    return Err(error(
                        "chat.bad_file",
                        "That file is not one you sent here.",
                        None,
                    ));
                }
            }
        }
        Ok(())
    }

    /// The files message `m` sent: its author's own, sent to its
    /// conversation.
    pub(super) fn files_of(&self, m: &Message) -> Result<Vec<ChatFile>, String> {
        let mut out = Vec::new();
        for f in files_in(&m.body) {
            match self.store.file(f).map_err(|_| unavailable())? {
                Some(file) if file.owner == m.author && file.conversation == m.conversation => {
                    out.push(file);
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Lets go of `files`, whose records went with the message that sent
    /// them: their bytes, and their owners' room back.
    pub(super) fn drop_files(&self, files: &[ChatFile]) {
        for file in files {
            self.drop_file(file);
        }
    }

    /// Deletes the files message `m` sent (its author's own), giving their
    /// room back, without the sweep after: a purge sweeps once at its end.
    pub(super) fn let_go_files(&self, m: &Message) {
        for f in files_in(&m.body) {
            let Ok(Some(file)) = self.store.file(f) else {
                continue;
            };
            if file.owner != m.author || file.conversation != m.conversation {
                continue;
            }
            self.drop_file(&file);
        }
    }

    /// Deletes `file`'s record, giving its owner the room back and letting
    /// go of its bytes.
    fn drop_file(&self, file: &ChatFile) {
        let _quota = lock(stripe(&self.account_locks, file.owner as u64));
        if self.store.delete_file(file.id).is_ok() {
            let used = self.store.files_used(file.owner).unwrap_or(0);
            let _ = self
                .store
                .set_files_used(file.owner, used.saturating_sub(file.size));
            if let Some(id) = file.blob {
                self.release_blob(&id);
            }
        }
    }

    /// The files `body` names, shared into conversation `to` for `account`
    /// to forward (G-147): each a new record of theirs there pointing at the
    /// same bytes, so the copy follows the rules of where it now is and
    /// outlives the original. Like an upload it costs a send and counts
    /// against their quota. Returns `body` naming the new records, and the
    /// records, for [`Chat::unshare`] when the message is not sent after
    /// all.
    pub(super) fn share_files(
        &self,
        account: u128,
        to: &ConvId,
        mut body: Vec<Span>,
    ) -> Result<(Vec<Span>, Vec<ChatFile>), String> {
        let ids = files_in(&body);
        if ids.is_empty() {
            return Ok((body, Vec::new()));
        }
        let s = &self.settings.files;
        if !s.on() {
            return Err(error(Refused::Off.code(), &Refused::Off.words(s), None));
        }
        self.charge(account, 0).map_err(super::room::slow_down)?;
        let mut copies: Vec<ChatFile> = Vec::new();
        for f in ids {
            match self.share_file(account, to, f) {
                Ok(copy) => {
                    for span in body.iter_mut().filter(|x| x.file == Some(f)) {
                        span.file = Some(copy.id);
                    }
                    copies.push(copy);
                }
                Err(e) => {
                    self.unshare(&copies);
                    return Err(e);
                }
            }
        }
        Ok((body, copies))
    }

    /// One file shared as [`Chat::share_files`] says.
    fn share_file(&self, account: u128, to: &ConvId, id: u128) -> Result<ChatFile, String> {
        let s = &self.settings.files;
        let refused = |r: Refused| error(r.code(), &r.words(s), None);
        let gone = || {
            error(
                "chat.bad_file",
                "A file in that message is gone, so it can't be forwarded.",
                None,
            )
        };
        let file = self
            .store
            .file(id)
            .map_err(|_| unavailable())?
            .ok_or_else(gone)?;
        if !s.types.iter().any(|k| kind_fits(*k, &file.media)) {
            return Err(refused(Refused::Type));
        }
        // Bytes kept beside the record are read first, with no lock held:
        // reading may move them, under their owner's lock.
        let original = file.blob;
        let bytes = match (original, self.blobs.get()) {
            (Some(_), Some(_)) => None,
            _ => Some(self.bytes_of(&file).map_err(refused)?.ok_or_else(gone)?),
        };
        let copy_id = ConvId::random().ok_or_else(unavailable)?;
        let mut copy = ChatFile {
            id: u128::from_be_bytes(copy_id.0),
            owner: account,
            conversation: *to,
            at_ms: now_ms(),
            blob: None,
            ..file
        };
        let _quota = lock(stripe(&self.account_locks, account as u64));
        let used = self.store.files_used(account).map_err(|_| unavailable())?;
        if used.saturating_add(copy.size) > s.quota_bytes {
            return Err(refused(Refused::Quota));
        }
        match (self.blobs.get(), bytes) {
            (None, Some(bytes)) => self
                .store
                .put_file(&copy, &bytes)
                .map_err(|_| unavailable())?,
            (Some(blobs), bytes) => {
                let blob = match (original, bytes) {
                    (Some(blob), None) => blob,
                    (_, Some(bytes)) => {
                        blobs
                            .put(&mut &bytes[..], u64::MAX)
                            .map_err(|_| unavailable())?
                            .id
                    }
                    (None, None) => return Err(gone()),
                };
                self.hold_blob(&blob).map_err(|()| unavailable())?;
                copy.blob = Some(blob);
                if self.store.put_file(&copy, &[]).is_err() {
                    self.release_blob(&blob);
                    return Err(unavailable());
                }
            }
            (None, None) => return Err(gone()),
        }
        self.store
            .set_files_used(account, used + copy.size)
            .map_err(|_| unavailable())?;
        Ok(copy)
    }

    /// Takes back files [`Chat::share_files`] made for a message that was
    /// not sent.
    pub(super) fn unshare(&self, copies: &[ChatFile]) {
        for f in copies {
            self.drop_file(f);
        }
    }
}

/// Whether a file served as `media` is of `kind`.
fn kind_fits(kind: FileKind, media: &str) -> bool {
    match kind {
        FileKind::Image => media.starts_with("image/"),
        FileKind::Pdf => media == "application/pdf",
        FileKind::Zip => media == "application/zip",
        FileKind::Text => media.starts_with("text/plain"),
    }
}

/// How long a blob nothing points at is kept before the sweep deletes it.
const SWEEP_AFTER_MS: u64 = 60 * 60 * 1000;

/// A blob's lock stripe.
fn blob_key(id: &BlobId) -> u64 {
    let mut k = [0u8; 8];
    k.copy_from_slice(&id.0[..8]);
    u64::from_le_bytes(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_of_a_long_file_is_checked_without_its_end() {
        // A character cut by the end of the head is still text.
        let cut = "caf\u{e9}".as_bytes();
        let cut = &cut[..cut.len() - 1];
        assert_eq!(sniff_start(cut, false).map(|x| x.0), Some(FileKind::Text));
        assert_eq!(sniff_start(cut, true), None, "the whole file ends badly");
        // A bad byte in the middle is never text, cut or not.
        assert_eq!(sniff_start(b"ab\xFFcd", false), None);
        assert_eq!(
            sniff_start(b"\x89PNG\r\n\x1a\n\xF0", false).map(|x| x.1),
            Some("image/png")
        );
    }

    #[test]
    fn files_are_known_by_their_bytes() {
        assert_eq!(
            sniff(b"\x89PNG\r\n\x1a\n..").map(|x| x.1),
            Some("image/png")
        );
        assert_eq!(sniff(b"GIF89a..").map(|x| x.0), Some(FileKind::Image));
        assert_eq!(sniff(b"%PDF-1.7").map(|x| x.0), Some(FileKind::Pdf));
        assert_eq!(sniff(b"PK\x03\x04..").map(|x| x.0), Some(FileKind::Zip));
        assert_eq!(
            sniff(b"hello\r\nthere\t").map(|x| x.0),
            Some(FileKind::Text)
        );
        assert_eq!(sniff(b"<svg onload=x>").map(|x| x.0), Some(FileKind::Text));
        assert_eq!(sniff(b"MZ\x90\x00\x03"), None);
        assert_eq!(sniff(b"\x7fELF"), None);
        assert_eq!(sniff(b""), None);
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("C:\\Users\\me\\report.pdf"), "report.pdf");
        assert_eq!(clean_name("../../etc/passwd"), "passwd");
        assert_eq!(clean_name("a\"b\u{0}c.txt"), "abc.txt");
        assert_eq!(clean_name(".."), "file");
        assert_eq!(clean_name(""), "file");
        assert_eq!(clean_name(&"x".repeat(500)).chars().count(), NAME_MAX);
    }
}
