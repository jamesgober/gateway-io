//! Pictures in posts and pages (G-155): an editor adds one in the entry
//! form, the site keeps its bytes in the realm's picture store, and the
//! body names it as `![alt text](/media/<hash>.<ext>)`.
//!
//! | Path | Who | What |
//! |---|---|---|
//! | `GET /media/<hash>.<ext>` | anyone | the picture, kept by browsers and caches for a year |
//!
//! A picture is known by the hash of its bytes, so its address never
//! changes what it shows and can't be guessed. Only PNG, JPEG, WebP and GIF
//! are kept, judged by the bytes and never by the name or the browser's
//! word; an SVG (which can carry a script) is refused. A picture is served
//! with its type from its bytes, `nosniff`, and a policy that runs nothing.
//!
//! Pictures stay when the entry that shows them is edited or removed: one
//! may be shown by several entries, and an address once published keeps
//! working.

use std::io::Read;
use std::sync::Arc;

use web_net::{Body, get};

use crate::blob::{BlobError, BlobId, BlobStore};
use crate::chat::files::{FileKind, sniff};
use crate::site_nex::{NexCx, NexRoute};

/// The largest entry form with a picture of at most `max` bytes: one a
/// little over the largest (so it is told so in words) and the text. The
/// gateway lets `/admin/save` carry this much.
#[must_use]
pub fn save_body_max(max: u64) -> u64 {
    2 * max + 2 * 1024 * 1024
}

/// The site's picture store and its largest picture.
#[derive(Clone)]
pub struct Pictures {
    store: Arc<dyn BlobStore>,
    max_bytes: u64,
}

/// Why a picture was not kept.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Empty, or bigger than the site takes.
    Size(u64),
    /// Not a PNG, JPEG, WebP or GIF.
    Type,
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
            Refused::Store(_) => "The picture could not be kept. Try again in a moment.".into(),
        }
    }
}

impl Pictures {
    /// Pictures kept in `store`, each at most `max_bytes`.
    #[must_use]
    pub fn new(store: Arc<dyn BlobStore>, max_bytes: u64) -> Pictures {
        Pictures { store, max_bytes }
    }

    /// The largest picture, in bytes.
    #[must_use]
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Keeps `bytes` as a picture: its file name under `/media/`.
    ///
    /// # Errors
    ///
    /// Why it was refused.
    pub fn keep(&self, bytes: &[u8]) -> Result<String, Refused> {
        if bytes.is_empty() || bytes.len() as u64 > self.max_bytes {
            return Err(Refused::Size(self.max_bytes));
        }
        let ext = picture_kind(bytes).ok_or(Refused::Type)?.1;
        let stored = self
            .store
            .put(&mut &bytes[..], self.max_bytes)
            .map_err(|e| match e {
                BlobError::TooBig => Refused::Size(self.max_bytes),
                BlobError::Store(why) => Refused::Store(why),
            })?;
        Ok(format!("{}.{ext}", stored.id))
    }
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

/// The picture route.
pub(crate) fn routes(pictures: &Pictures) -> Vec<NexRoute> {
    let p = pictures.clone();
    let serve: NexRoute = get("/media/:file", move |cx: &mut NexCx<'_>| {
        let none = || web_net::Error::not_found("media.unknown");
        let file = cx.param("file")?.into_owned();
        if !crate::content::picture_file_ok(&file) {
            return Err(none());
        }
        let (id, ext) = file.split_once('.').ok_or_else(none)?;
        let id: BlobId = id.parse().map_err(|()| none())?;
        let reader = p
            .store
            .open(&id)
            .map_err(|_| web_net::Error::internal("media: the store failed"))?;
        let Some(mut reader) = reader else {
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
        // The address is the hash of the bytes: they never change.
        cx.set_header("cache-control", "public, max-age=31536000, immutable");
        if cx.not_modified(&format!("{id}")) {
            return Ok(());
        }
        let size = p.store.size(&id).ok().flatten();
        let body = std::io::Cursor::new(head[..got].to_vec()).chain(reader);
        cx.stream(200, media, Body::from_reader(body, size))
    })
    .public()
    .name("media");
    vec![serve]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pictures(name: &str, max: u64) -> (Pictures, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wasp-pictures-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::blob::LocalBlobs::open(&dir).expect("store");
        (Pictures::new(Arc::new(store), max), dir)
    }

    #[test]
    fn only_pictures_by_their_bytes_and_within_the_size_are_kept() {
        let (p, dir) = pictures("keep", 64);
        let png = b"\x89PNG\r\n\x1a\nrest of it";
        let file = p.keep(png).expect("a PNG");
        assert!(crate::content::picture_file_ok(&file), "{file}");
        assert!(file.ends_with(".png"));
        assert_eq!(
            p.keep(png).expect("again"),
            file,
            "the same bytes, the same name"
        );
        assert_eq!(
            p.keep(&[0xFF, 0xD8, 0xFF, 0])
                .expect("JPEG")
                .rsplit('.')
                .next(),
            Some("jpg")
        );
        for bad in [
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"[..],
            b"%PDF-1.7",
            b"just text",
        ] {
            assert_eq!(p.keep(bad), Err(Refused::Type));
        }
        assert_eq!(p.keep(b""), Err(Refused::Size(64)));
        let mut big = png.to_vec();
        big.resize(65, 0);
        assert_eq!(p.keep(&big), Err(Refused::Size(64)));
        assert!(Refused::Size(4096 * 1024).words().contains("4096 KB"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
