//! Profile pictures kept on the site: one per account, in a content site of
//! their own beside the account directory (`wasp-pictures`, or
//! `wasp-pictures-<realm>`), so reading a profile never reads an image.
//!
//! A picture is checked by its first bytes, never by the name or type the
//! browser sent: PNG, JPEG and WebP only, at most [`PICTURE_MAX`] bytes. It
//! is kept as base64 text (the content engine stores text), with its type
//! and when it was set; the account's `f_avatar` field points at it with
//! that time as a version, so a new picture is a new address.

use std::time::SystemTime;

use nex_db::{Entity, Patch};
use wasp_core::UserId;

use super::{NexAuth, StoreError, StoreErrorKind, account_of, hex_of, nex};
use crate::profile::AVATAR;

/// The largest picture, in bytes.
pub const PICTURE_MAX: usize = 512 * 1024;

const PICTURES: &str = "wasp-pictures";
const PICTURE_KIND: &str = "picture";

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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl NexAuth {
    /// The content site the realm's pictures are kept in.
    fn pictures_site(&self) -> String {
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
        let data = encode(bytes);
        let site = self.pictures_site();
        let path = format!("/{}", hex_of(account_of(user)));
        let content = self.db.db().content();
        match content.resolve(&site, &path).map_err(nex)? {
            Some(route) => {
                let rid = route.entity();
                content
                    .save_draft(
                        rid,
                        Patch::new()
                            .set("type", kind.media_type())
                            .set("data", data.as_str())
                            .set("at", at.to_string().as_str()),
                    )
                    .map_err(nex)?;
                content.publish(rid).map_err(nex)?;
            }
            None => {
                let entity = Entity::new(PICTURE_KIND)
                    .site(site.as_str())
                    .path(path)
                    .field("type", kind.media_type().to_owned())
                    .field("data", data)
                    .field("at", at.to_string());
                content.put(entity).map_err(nex)?;
            }
        }
        let address = NexAuth::picture_address(user, at);
        self.set_field(
            user,
            &format!("{}{AVATAR}", crate::content::FIELD_PREFIX),
            &address,
        )?;
        Ok(Ok(address))
    }

    /// Takes `user`'s picture away: the stored image is emptied and the
    /// picture field cleared.
    pub fn remove_picture(&self, user: UserId) -> Result<(), StoreError> {
        let site = self.pictures_site();
        let path = format!("/{}", hex_of(account_of(user)));
        let content = self.db.db().content();
        if let Some(route) = content.resolve(&site, &path).map_err(nex)? {
            let rid = route.entity();
            content
                .save_draft(rid, Patch::new().set("type", "").set("data", ""))
                .map_err(nex)?;
            content.publish(rid).map_err(nex)?;
        }
        self.set_field(
            user,
            &format!("{}{AVATAR}", crate::content::FIELD_PREFIX),
            "",
        )
    }

    /// `account`'s picture, when it has one: its type, bytes, and when it
    /// was set (the version in its address).
    pub fn picture(
        &self,
        account: u128,
    ) -> Result<Option<(PictureType, Vec<u8>, u64)>, StoreError> {
        let site = self.pictures_site();
        let path = format!("/{account:032x}");
        let content = self.db.db().content();
        let Some(route) = content.resolve(&site, &path).map_err(nex)? else {
            return Ok(None);
        };
        let Some(e) = content.get(route.entity()).map_err(nex)? else {
            return Ok(None);
        };
        let text = |k: &str| e.field(k).and_then(nex_db::Value::as_text).unwrap_or("");
        let (Some(kind), Some(bytes)) = (PictureType::parse(text("type")), decode(text("data")))
        else {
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
