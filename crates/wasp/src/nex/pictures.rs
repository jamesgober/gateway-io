//! Profile pictures kept on the site: one per account, in a content site of
//! their own beside the account directory (`wasp-pictures`, or
//! `wasp-pictures-<realm>`), so reading a profile never reads an image.
//!
//! A picture is checked by its first bytes, never by the name or type the
//! browser sent: PNG, JPEG and WebP only, at most [`PICTURE_MAX`] bytes. Its
//! bytes are a file in the realm's picture store (the one pictures in
//! entries use, [`crate::site_media`]), and the record here names the file
//! (`blob`) with the time it was written for (`blob_at`). The account's
//! `f_avatar` field points at it with that time as a version, so a new
//! picture is a new address.
//!
//! The release before this one also kept the image in the record as base64
//! text (`data`), so going back to a build before the store still showed
//! every picture. That release reads the file, so going back to it needs
//! no text copy: this build writes none, and takes the copy out of each
//! record at start ([`NexAuth::move_pictures_to_files`]). A record with
//! `data` and no file for its time (from before the store, or set by a
//! build before it) is still served from the text until that start copies
//! it into the store.
//!
//! A file no record names any more is removed by the store's sweep, after
//! its grace, like a picture no entry shows.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use crate::blob::{BlobId, BlobStore};

use nex_db::{Entity, Patch};
use wasp_core::UserId;

use super::{NexAuth, StoreError, StoreErrorKind, account_of, hex_of, nex};
use crate::profile::AVATAR;

/// The largest picture, in bytes.
pub const PICTURE_MAX: usize = 512 * 1024;

const PICTURES: &str = "wasp-pictures";
pub(super) const PICTURE_KIND: &str = "picture";

/// The image types a picture may be, by their first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureType {
    /// `image/png`.
    Png,
    /// `image/jpeg`.
    Jpeg,
    /// `image/webp`.
    Webp,
}

impl PictureType {
    /// The type of `bytes` by their signature, or `None`.
    #[must_use]
    pub fn sniff(bytes: &[u8]) -> Option<PictureType> {
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(PictureType::Png)
        } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(PictureType::Jpeg)
        } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            Some(PictureType::Webp)
        } else {
            None
        }
    }

    /// Its media type.
    #[must_use]
    pub fn media_type(self) -> &'static str {
        match self {
            PictureType::Png => "image/png",
            PictureType::Jpeg => "image/jpeg",
            PictureType::Webp => "image/webp",
        }
    }

    fn parse(media: &str) -> Option<PictureType> {
        Some(match media {
            "image/png" => PictureType::Png,
            "image/jpeg" => PictureType::Jpeg,
            "image/webp" => PictureType::Webp,
            _ => return None,
        })
    }
}

/// Why a picture was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureRefused {
    /// Empty, or over [`PICTURE_MAX`].
    Size,
    /// Not a PNG, JPEG or WebP.
    Type,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(super) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
    let t = text.as_bytes();
    if !t.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| B64.iter().position(|x| *x == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(t.len() / 4 * 3);
    for (i, q) in t.chunks(4).enumerate() {
        let last = i + 1 == t.len() / 4;
        let pad = q.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (j, c) in q.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(*c)? };
            n = (n << 6) | v;
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

/// Whether the record's file is the picture it holds now.
fn in_store(e: &nex_db::Entry) -> bool {
    !text_of(e, "blob").is_empty() && text_of(e, "blob_at") == text_of(e, "at")
}

fn text_of<'a>(e: &'a nex_db::Entry, k: &str) -> &'a str {
    e.field(k).and_then(nex_db::Value::as_text).unwrap_or("")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The realm's picture store, once the site has given it one, and what
/// tells the store's sweep which files the realm's records name; shared by
/// every handle on the realm, and gone with the last.
#[derive(Clone, Default)]
pub struct PictureFiles(Arc<OnceLock<PictureStore>>);

/// A realm's picture store and what tells its sweep which files are named.
type PictureStore = (Arc<dyn BlobStore>, Arc<ShownByAccounts>);

impl std::fmt::Debug for PictureFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() {
            "PictureFiles(set)"
        } else {
            "PictureFiles(none)"
        })
    }
}

/// The picture files a realm's records name, for the store's sweep: only
/// those of accounts that still exist, so a removed account's picture goes
/// like any other no one uses.
pub struct ShownByAccounts {
    db: super::NexDb,
    site: String,
    realm: Arc<str>,
}

impl crate::site_media::Shows for ShownByAccounts {
    fn shown(&self) -> Result<HashSet<BlobId>, String> {
        let db = self.db.db();
        let auth = if &*self.realm == super::DEFAULT_REALM {
            db.auth()
        } else {
            db.auth_realm(&self.realm)
                .map_err(|e| super::open_words(&e))?
        };
        let mut ids = HashSet::new();
        let mut failed = None;
        each_picture(&self.db, &self.site, |e| {
            let Ok(id) = text_of(e, "blob").parse::<BlobId>() else {
                return;
            };
            if !in_store(e) {
                return;
            }
            let account = e
                .route()
                .and_then(|(_, p)| super::account_of_hex(p.trim_start_matches('/')));
            // A record that names no account is counted, to be safe.
            // So is one of an account nex-db can't read (a damaged slot in
            // the data key file): it still exists.
            let exists = match account {
                Some(a) => match auth.account(a) {
                    Err(nex_db::Error::Corrupt { .. }) => Ok(true),
                    other => other.map(|a| a.is_some()),
                },
                None => Ok(true),
            };
            match exists {
                Ok(true) => {
                    ids.insert(id);
                }
                Ok(false) => {}
                Err(err) => failed = Some(super::open_words(&err)),
            }
        })
        .map_err(|e| e.to_string())?;
        match failed {
            Some(why) => Err(why),
            None => Ok(ids),
        }
    }
}

/// Calls `f` with every picture record of content site `site`.
fn each_picture(
    db: &super::NexDb,
    site: &str,
    mut f: impl FnMut(&nex_db::Entry),
) -> Result<(), StoreError> {
    let content = db.db().content();
    let mut page = content
        .list(&nex_db::Listing::latest(PICTURE_KIND).site(site).limit(1000))
        .map_err(nex)?;
    loop {
        for e in page.items() {
            f(e);
        }
        match page.next() {
            Some(c) => page = content.next_page(c).map_err(nex)?,
            None => return Ok(()),
        }
    }
}

impl NexAuth {
    /// Keeps the realm's pictures in `store` from now on (the first store
    /// given is the one kept), and gives what tells the store's sweep which
    /// files the realm's records name: the sweep holds it weakly, and it
    /// lasts while any handle on the realm does.
    pub fn use_picture_files(
        &self,
        store: Arc<dyn BlobStore>,
    ) -> Arc<dyn crate::site_media::Shows> {
        let shown = Arc::new(ShownByAccounts {
            db: self.db.clone(),
            site: self.pictures_site(),
            realm: self.realm.clone(),
        });
        let (_, kept) = self.picture_files.0.get_or_init(|| (store, shown));
        kept.clone()
    }

    fn picture_store(&self) -> Result<&Arc<dyn BlobStore>, StoreError> {
        self.picture_files.0.get().map(|(s, _)| s).ok_or_else(|| {
            StoreError::new(
                StoreErrorKind::Unavailable,
                "the site has no store for pictures",
            )
        })
    }

    /// Takes the text copy out of every picture record that has one: a
    /// picture with no file for its current time (one from before the
    /// store, or set by a build before it) is copied into the store first
    /// and the record names the file. How many records lost their text
    /// copy. Done at start (see the module's notes).
    ///
    /// # Errors
    ///
    /// The database's or the store's.
    pub fn move_pictures_to_files(&self) -> Result<usize, StoreError> {
        let store = self.picture_store()?.clone();
        let mut old = Vec::new();
        each_picture(&self.db, &self.pictures_site(), |e| {
            if !text_of(e, "data").is_empty() {
                old.push(e.id());
            }
        })?;
        let content = self.db.db().content();
        let mut moved = 0;
        for rid in old {
            let Some(e) = content.get(rid).map_err(nex)? else {
                continue;
            };
            if text_of(&e, "data").is_empty() {
                continue;
            }
            let patch = if in_store(&e) {
                // The file is there already: only the text goes.
                Patch::new().set("data", "")
            } else {
                // Text that doesn't decode is left as it is.
                let Some(bytes) = decode(text_of(&e, "data")) else {
                    continue;
                };
                let kept = store
                    .put(&mut bytes.as_slice(), PICTURE_MAX as u64)
                    .map_err(|e| StoreError::other(format!("keeping a picture: {e}")))?;
                Patch::new()
                    .set("blob", kept.id.to_string().as_str())
                    .set("blob_at", text_of(&e, "at"))
                    .set("data", "")
            };
            super::update_now(self.db.db(), rid, &patch).map_err(nex)?;
            moved += 1;
        }
        Ok(moved)
    }

    /// The content site the realm's pictures are kept in.
    pub(super) fn pictures_site(&self) -> String {
        match self.directory.strip_prefix(super::DIRECTORY) {
            Some(rest) => format!("{PICTURES}{rest}"),
            None => PICTURES.to_owned(),
        }
    }

    /// The address `user`'s picture is served at, versioned by `at`.
    #[must_use]
    pub fn picture_address(user: UserId, at: u64) -> String {
        format!("/account/picture/{:032x}?v={at:x}", user.0)
    }

    /// Keeps `bytes` as `user`'s picture, in place of any other, and points
    /// its picture field at it: the new address, or why it was refused.
    pub fn set_picture(
        &self,
        user: UserId,
        bytes: &[u8],
    ) -> Result<Result<String, PictureRefused>, StoreError> {
        if bytes.is_empty() || bytes.len() > PICTURE_MAX {
            return Ok(Err(PictureRefused::Size));
        }
        let Some(kind) = PictureType::sniff(bytes) else {
            return Ok(Err(PictureRefused::Type));
        };
        if self.profile_of(user)?.is_none() {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        }
        let at = now_ms();
        // The image is a file the record names, and nothing more.
        let kept = self
            .picture_store()?
            .put(&mut &bytes[..], PICTURE_MAX as u64)
            .map_err(|e| StoreError::other(format!("keeping a picture: {e}")))?;
        let blob = kept.id.to_string();
        let site = self.pictures_site();
        let path = format!("/{}", hex_of(account_of(user)));
        let content = self.db.db().content();
        let record = content
            .resolve(&site, &path)
            .map_err(nex)?
            .map(|r| r.entity());
        let Some((entry, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let address = NexAuth::picture_address(user, at);
        let at = at.to_string();
        let avatar = format!("{}{AVATAR}", crate::content::FIELD_PREFIX);
        // The picture's record and the account's picture field in one
        // commit: the field never names a picture that isn't kept.
        self.db
            .db()
            .commit(|tx| {
                match record {
                    Some(rid) => super::update_in(
                        tx,
                        rid,
                        Patch::new()
                            .set("type", kind.media_type())
                            .set("blob", blob.as_str())
                            .set("blob_at", at.as_str())
                            .set("data", "")
                            .set("at", at.as_str()),
                    )?,
                    None => {
                        let entity = Entity::new(PICTURE_KIND)
                            .site(site.as_str())
                            .path(path.as_str())
                            .field("type", kind.media_type().to_owned())
                            .field("blob", blob.as_str())
                            .field("blob_at", at.as_str())
                            .field("at", at.as_str());
                        tx.content().put(entity)?;
                    }
                }
                super::update_in(
                    tx,
                    entry,
                    Patch::new().set(avatar.as_str(), address.as_str()),
                )
            })
            .map_err(nex)?;
        Ok(Ok(address))
    }

    /// Takes `user`'s picture away: the stored image is emptied and the
    /// picture field cleared.
    pub fn remove_picture(&self, user: UserId) -> Result<(), StoreError> {
        let site = self.pictures_site();
        let path = format!("/{}", hex_of(account_of(user)));
        let content = self.db.db().content();
        let record = content
            .resolve(&site, &path)
            .map_err(nex)?
            .map(|r| r.entity());
        let Some((entry, _)) = self.entry(user)? else {
            return Err(StoreError::new(
                StoreErrorKind::Invalid,
                "the account is not in the directory",
            ));
        };
        let avatar = format!("{}{AVATAR}", crate::content::FIELD_PREFIX);
        // The account's picture field and the stored image cleared in one
        // commit.
        self.db
            .db()
            .commit(|tx| {
                super::update_in(tx, entry, Patch::new().set(avatar.as_str(), ""))?;
                super::stop_point("picture: field cleared, image not yet")?;
                if let Some(rid) = record {
                    super::update_in(
                        tx,
                        rid,
                        Patch::new()
                            .set("type", "")
                            .set("blob", "")
                            .set("blob_at", "")
                            .set("data", ""),
                    )?;
                }
                Ok(())
            })
            .map_err(nex)
    }

    /// `account`'s picture, when it has one: its type, bytes, and when it
    /// was set (the version in its address). An account that no longer
    /// exists has none.
    pub fn picture(
        &self,
        account: u128,
    ) -> Result<Option<(PictureType, Vec<u8>, u64)>, StoreError> {
        if !self.exists(UserId(account))? {
            return Ok(None);
        }
        let site = self.pictures_site();
        let path = format!("/{account:032x}");
        let content = self.db.db().content();
        let Some(route) = content.resolve(&site, &path).map_err(nex)? else {
            return Ok(None);
        };
        let Some(e) = content.get(route.entity()).map_err(nex)? else {
            return Ok(None);
        };
        let text = |k: &str| text_of(&e, k);
        let Some(kind) = PictureType::parse(text("type")) else {
            return Ok(None);
        };
        let file = match text("blob").parse::<BlobId>() {
            Ok(id) if in_store(&e) => crate::blob::read_all(self.picture_store()?.as_ref(), &id)
                .map_err(|e| StoreError::other(format!("reading a picture: {e}")))?,
            _ => None,
        };
        // A record with no file for its time: from before the store, or set
        // by a build before it.
        let bytes = file.or_else(|| decode(text("data")));
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        // Checked again on the way out: what is served is always what its
        // type says.
        if PictureType::sniff(&bytes) != Some(kind) {
            return Ok(None);
        }
        Ok(Some((kind, bytes, text("at").parse().unwrap_or(0))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{MemoryObjects, PlainBlobs};
    use crate::site_media::Shows;

    fn png(n: u8) -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        p.extend((0..2000u32).map(|i| (i as u8).wrapping_mul(n)));
        p
    }

    /// A realm with one account and a picture store in memory.
    fn realm() -> (NexAuth, UserId, Arc<dyn BlobStore>, Arc<dyn Shows>) {
        let auth = NexAuth::new(super::super::NexDb::open_temporary().expect("db"));
        let user = auth
            .ensure_account(
                "ann@example.com",
                "correct horse battery staple",
                &[super::super::MEMBER_ROLE],
            )
            .expect("account")
            .expect("new");
        let store: Arc<dyn BlobStore> =
            Arc::new(PlainBlobs::new(Arc::new(MemoryObjects::default())));
        let shows = auth.use_picture_files(store.clone());
        (auth, user, store, shows)
    }

    /// `user`'s picture record's field `k`.
    fn field(auth: &NexAuth, user: UserId, k: &str) -> String {
        let content = auth.db.db().content();
        let path = format!("/{}", hex_of(account_of(user)));
        let route = content
            .resolve(&auth.pictures_site(), &path)
            .expect("resolve")
            .expect("a record");
        let e = content.get(route.entity()).expect("get").expect("entry");
        text_of(&e, k).to_owned()
    }

    #[test]
    fn a_picture_is_a_file_and_its_record_only_names_it() {
        let (auth, user, store, shows) = realm();
        auth.set_picture(user, &png(3))
            .expect("store")
            .expect("kept");
        let first = BlobId::of(&png(3));
        assert_eq!(field(&auth, user, "blob"), first.to_string());
        // No text copy.
        assert_eq!(field(&auth, user, "data"), "");
        assert!(store.exists(&first).expect("store"));
        let (kind, bytes, _) = auth.picture(user.0).expect("store").expect("a picture");
        assert_eq!((kind, bytes), (PictureType::Png, png(3)));
        assert_eq!(shows.shown().expect("shown"), HashSet::from([first]));

        // A new picture: the record names the new file only, and the old
        // one is left for the sweep.
        auth.set_picture(user, &png(5))
            .expect("store")
            .expect("kept");
        let second = BlobId::of(&png(5));
        assert_eq!(shows.shown().expect("shown"), HashSet::from([second]));
        assert_eq!(
            auth.picture(user.0).expect("store").expect("a picture").1,
            png(5)
        );

        auth.remove_picture(user).expect("removed");
        assert!(auth.picture(user.0).expect("store").is_none());
        assert!(shows.shown().expect("shown").is_empty());
    }

    #[test]
    fn a_picture_kept_in_its_record_moves_into_the_store_once() {
        let (auth, user, store, shows) = realm();
        // As a record was written before the store.
        let content = auth.db.db().content();
        content
            .put(
                Entity::new(PICTURE_KIND)
                    .site(auth.pictures_site().as_str())
                    .path(format!("/{}", hex_of(account_of(user))))
                    .field("type", "image/png".to_owned())
                    .field("data", encode(&png(7)))
                    .field("at", "1".to_owned()),
            )
            .expect("put");
        // Served from the record before it moves.
        assert_eq!(
            auth.picture(user.0).expect("store").expect("a picture").1,
            png(7)
        );
        assert_eq!(auth.move_pictures_to_files().expect("moved"), 1);
        assert_eq!(field(&auth, user, "data"), "", "the text copy is gone");
        let id = BlobId::of(&png(7));
        assert!(store.exists(&id).expect("store"));
        assert_eq!(shows.shown().expect("shown"), HashSet::from([id]));
        assert_eq!(
            auth.picture(user.0).expect("store").expect("a picture"),
            (PictureType::Png, png(7), 1)
        );
        assert_eq!(auth.move_pictures_to_files().expect("moved"), 0);
    }

    #[test]
    fn a_picture_changed_by_a_build_before_the_store_is_served_and_copied_again() {
        let (auth, user, store, shows) = realm();
        auth.set_picture(user, &png(3))
            .expect("store")
            .expect("kept");
        // What a build before the store writes: the text and the time.
        let content = auth.db.db().content();
        let route = content
            .resolve(
                &auth.pictures_site(),
                &format!("/{}", hex_of(account_of(user))),
            )
            .expect("resolve")
            .expect("a record");
        content
            .save_draft(
                route.entity(),
                Patch::new()
                    .set("type", "image/png")
                    .set("data", encode(&png(9)).as_str())
                    .set("at", "99"),
            )
            .expect("draft");
        content.publish(route.entity()).expect("publish");
        // The file is for an older time: the text is served, and the old
        // file is no longer named.
        assert_eq!(
            auth.picture(user.0).expect("store").expect("a picture").1,
            png(9)
        );
        assert!(shows.shown().expect("shown").is_empty());
        assert_eq!(auth.move_pictures_to_files().expect("moved"), 1);
        let id = BlobId::of(&png(9));
        assert!(store.exists(&id).expect("store"));
        assert_eq!(shows.shown().expect("shown"), HashSet::from([id]));
        assert_eq!(
            auth.picture(user.0).expect("store").expect("a picture").1,
            png(9)
        );
    }

    #[test]
    fn a_picture_removal_stopped_partway_leaves_the_picture_whole() {
        let (auth, user, _store, _shows) = realm();
        let address = auth
            .set_picture(user, &png(5))
            .expect("store")
            .expect("kept");
        let avatar = format!("{}{AVATAR}", crate::content::FIELD_PREFIX);
        let shown = |auth: &NexAuth| {
            auth.entry(user)
                .expect("entry")
                .and_then(|(_, e)| {
                    e.field(&avatar)
                        .and_then(nex_db::Value::as_text)
                        .map(str::to_owned)
                })
                .unwrap_or_default()
        };
        assert_eq!(shown(&auth), address);
        super::super::stop_at(Some("picture: field cleared, image not yet"));
        assert!(auth.remove_picture(user).is_err());
        super::super::stop_at(None);
        assert_eq!(shown(&auth), address, "the field still names it");
        assert!(auth.picture(user.0).expect("store").is_some());
        auth.remove_picture(user).expect("remove");
        assert_eq!(shown(&auth), "");
        assert_eq!(field(&auth, user, "blob"), "");
    }

    #[test]
    fn the_text_copy_the_release_before_kept_goes_at_start() {
        let (auth, user, _store, _shows) = realm();
        auth.set_picture(user, &png(4))
            .expect("store")
            .expect("kept");
        // As the release before wrote it: the file, and the text as well.
        let content = auth.db.db().content();
        let route = content
            .resolve(
                &auth.pictures_site(),
                &format!("/{}", hex_of(account_of(user))),
            )
            .expect("resolve")
            .expect("a record");
        content
            .save_draft(
                route.entity(),
                Patch::new().set("data", encode(&png(4)).as_str()),
            )
            .expect("draft");
        content.publish(route.entity()).expect("publish");
        let blob = field(&auth, user, "blob");
        assert_eq!(auth.move_pictures_to_files().expect("moved"), 1);
        assert_eq!(field(&auth, user, "data"), "");
        assert_eq!(field(&auth, user, "blob"), blob, "the same file");
        assert_eq!(
            auth.picture(user.0).expect("store").expect("a picture").1,
            png(4)
        );
        assert_eq!(auth.move_pictures_to_files().expect("moved"), 0);
    }

    #[test]
    fn a_removed_accounts_picture_file_goes_at_the_next_sweep() {
        let (auth, ann, store, shows) = realm();
        let bob = auth
            .ensure_account(
                "bob@example.com",
                "correct horse battery staple",
                &[super::super::MEMBER_ROLE],
            )
            .expect("account")
            .expect("new");
        let cara = auth
            .ensure_account(
                "cara@example.com",
                "correct horse battery staple",
                &[super::super::MEMBER_ROLE],
            )
            .expect("account")
            .expect("new");
        for (user, n) in [(ann, 3), (bob, 5), (cara, 7)] {
            auth.set_picture(user, &png(n))
                .expect("store")
                .expect("kept");
        }
        // Swept as the site does, a day after the grace began.
        let day = std::time::Duration::from_secs(86_400);
        let sweep = crate::site_media::PictureSweep::with_clock(
            store.clone(),
            day,
            Arc::new(move || SystemTime::now() + 2 * day),
        );
        sweep.watch_shows(&shows);
        assert_eq!(sweep.sweep().expect("swept").removed, 0);

        // Ann removed; Bob removed by an older wasp, which left his record.
        auth.remove(ann).expect("removed");
        auth.auth()
            .expect("auth")
            .erase_account(account_of(bob))
            .expect("erased");
        assert_eq!(
            shows.shown().expect("shown"),
            HashSet::from([BlobId::of(&png(7))])
        );
        assert_eq!(sweep.sweep().expect("swept").removed, 2);
        assert!(!store.exists(&BlobId::of(&png(3))).expect("store"));
        assert!(!store.exists(&BlobId::of(&png(5))).expect("store"));
        assert!(store.exists(&BlobId::of(&png(7))).expect("store"));
        assert!(auth.picture(bob.0).expect("store").is_none());
    }

    #[test]
    fn without_a_store_a_picture_is_refused_not_kept_in_the_database() {
        let auth = NexAuth::new(super::super::NexDb::open_temporary().expect("db"));
        let user = auth
            .ensure_account(
                "ann@example.com",
                "correct horse battery staple",
                &[super::super::MEMBER_ROLE],
            )
            .expect("account")
            .expect("new");
        assert!(auth.set_picture(user, &png(3)).is_err());
    }

    #[test]
    fn base64_round_trips() {
        for n in 0..40 {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(decode(&encode(&bytes)), Some(bytes), "{n}");
        }
        assert_eq!(encode(b"Man"), "TWFu");
        assert_eq!(encode(b"Ma"), "TWE=");
        assert_eq!(decode("TQ=="), Some(b"M".to_vec()));
        assert_eq!(decode("TQ="), None);
        assert_eq!(decode("T=Q="), None);
        assert_eq!(decode("TQ==TWFu"), None);
        assert_eq!(decode("T!Fu"), None);
    }

    #[test]
    fn pictures_are_known_by_their_first_bytes() {
        assert_eq!(
            PictureType::sniff(b"\x89PNG\r\n\x1a\n...."),
            Some(PictureType::Png)
        );
        assert_eq!(
            PictureType::sniff(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(PictureType::Jpeg)
        );
        assert_eq!(
            PictureType::sniff(b"RIFF\0\0\0\0WEBPVP8 "),
            Some(PictureType::Webp)
        );
        assert_eq!(PictureType::sniff(b"RIFF\0\0\0\0WAVEfmt "), None);
        assert_eq!(PictureType::sniff(b"<svg xmlns="), None);
        assert_eq!(PictureType::sniff(b"GIF89a"), None);
        assert_eq!(PictureType::sniff(b""), None);
    }
}
