//! The theme's stylesheet and icon at addresses that name their bytes.
//!
//! `site.css` and `favicon.svg` from the theme's `static` folder are served
//! at `/_v/<hash>/<name>`, where `<hash>` is the first 16 hex digits of the
//! SHA-256 of the file. Pages link to that address, so a browser keeps the
//! file for a year and never asks again: a change to the file is a new
//! address. Everything else in the theme folder, and `site.css` at its plain
//! `/theme/` address, keeps `no-cache` (kept, and checked with its tag).
//!
//! The theme folder can change while the site runs (`site.theme_poll`).
//! The files are looked at again at most once per poll, so a page made
//! after an edit links the new address. An address whose hash is not the
//! file's (a page made before the edit) still gets the file, but with
//! `no-cache`: only an address that names the bytes it answers is kept.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// The files that get an address of their own.
pub(crate) const NAMES: [&str; 2] = ["site.css", "favicon.svg"];

/// The largest file kept in memory for its address; a larger one keeps its
/// plain address.
const MAX_BYTES: u64 = 1024 * 1024;

/// What a fingerprinted address answers.
pub(crate) const IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// One file as last read.
#[derive(Debug)]
pub(crate) struct Version {
    len: u64,
    modified: Option<SystemTime>,
    /// 16 lower case hex digits.
    pub(crate) hash: String,
    pub(crate) bytes: Arc<[u8]>,
}

#[derive(Debug)]
struct State {
    checked: Option<Instant>,
    files: [Option<Arc<Version>>; 2],
}

/// The theme's fingerprinted files, read again at most once per `poll`
/// (never again when `poll` is zero: the theme doesn't change).
#[derive(Debug)]
pub(crate) struct AssetVersions {
    dir: PathBuf,
    poll: Duration,
    state: RwLock<State>,
}

impl AssetVersions {
    /// The files of `theme`'s `static` folder.
    pub(crate) fn new(theme: &Path, poll: Duration) -> AssetVersions {
        AssetVersions {
            dir: theme.join("static"),
            poll,
            state: RwLock::new(State {
                checked: None,
                files: [None, None],
            }),
        }
    }

    /// The current version of `name` (one of [`NAMES`]), or `None` when it
    /// is missing, too large, or unreadable.
    pub(crate) fn get(&self, name: &str) -> Option<Arc<Version>> {
        let i = NAMES.iter().position(|n| *n == name)?;
        self.refresh();
        self.state.read().ok()?.files[i].clone()
    }

    /// The address a page links for `name`: `{base}/_v/<hash>/<name>`, or
    /// the plain `{base}/theme/<name>` when it has no version.
    pub(crate) fn url(&self, base: &str, name: &str) -> String {
        match self.get(name) {
            Some(v) => format!("{base}/_v/{}/{name}", v.hash),
            None => format!("{base}/theme/{name}"),
        }
    }

    fn refresh(&self) {
        let due = |s: &State| match s.checked {
            None => true,
            Some(at) => !self.poll.is_zero() && at.elapsed() >= self.poll,
        };
        if !self.state.read().is_ok_and(|s| due(&s)) {
            return;
        }
        let Ok(mut s) = self.state.write() else {
            return;
        };
        if !due(&s) {
            return;
        }
        s.checked = Some(Instant::now());
        for (i, name) in NAMES.iter().enumerate() {
            let path = self.dir.join(name);
            let Ok(md) = std::fs::symlink_metadata(&path) else {
                s.files[i] = None;
                continue;
            };
            let modified = md.modified().ok();
            if s.files[i]
                .as_ref()
                .is_some_and(|v| v.len == md.len() && v.modified == modified)
            {
                continue;
            }
            s.files[i] = if md.is_file() && md.len() <= MAX_BYTES {
                std::fs::read(&path).ok().map(|bytes| {
                    Arc::new(Version {
                        len: md.len(),
                        modified,
                        hash: hash_of(&bytes),
                        bytes: bytes.into(),
                    })
                })
            } else {
                None
            };
        }
    }
}

/// The first 16 hex digits of the SHA-256 of `bytes`.
fn hash_of(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = crypt_io::hash::sha256(bytes);
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The content type of one of [`NAMES`].
pub(crate) fn kind_of(name: &str) -> &'static str {
    if name.ends_with(".css") {
        "text/css; charset=utf-8"
    } else {
        "image/svg+xml"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wasp-assets-{tag}-{}-{}",
            std::process::id(),
            nanos()
        ));
        std::fs::create_dir_all(dir.join("static")).unwrap();
        dir
    }

    fn nanos() -> u128 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[test]
    fn a_file_gets_an_address_that_names_its_bytes() {
        let dir = folder("named");
        std::fs::write(dir.join("static/site.css"), "body { margin: 0 }").unwrap();
        let v = AssetVersions::new(&dir, Duration::ZERO);
        let url = v.url("/blog", "site.css");
        let hash = hash_of(b"body { margin: 0 }");
        assert_eq!(url, format!("/blog/_v/{hash}/site.css"));
        assert_eq!(hash.len(), 16);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(&*v.get("site.css").unwrap().bytes, b"body { margin: 0 }");
        // No icon: its plain address.
        assert_eq!(v.url("", "favicon.svg"), "/theme/favicon.svg");
        // Only the two names.
        assert!(v.get("chat.js").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_edit_is_a_new_address_after_the_poll() {
        let dir = folder("edit");
        std::fs::write(dir.join("static/site.css"), "a{}").unwrap();
        let v = AssetVersions::new(&dir, Duration::from_millis(1));
        let first = v.url("", "site.css");
        std::fs::write(dir.join("static/site.css"), "a { color: red }").unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let second = v.url("", "site.css");
        assert_ne!(first, second);
        assert!(second.contains(&hash_of(b"a { color: red }")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_poll_the_first_reading_stays() {
        let dir = folder("still");
        std::fs::write(dir.join("static/site.css"), "a{}").unwrap();
        let v = AssetVersions::new(&dir, Duration::ZERO);
        let first = v.url("", "site.css");
        std::fs::write(dir.join("static/site.css"), "b{}").unwrap();
        assert_eq!(v.url("", "site.css"), first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_large_file_keeps_its_plain_address() {
        let dir = folder("large");
        std::fs::write(
            dir.join("static/site.css"),
            vec![b' '; MAX_BYTES as usize + 1],
        )
        .unwrap();
        let v = AssetVersions::new(&dir, Duration::ZERO);
        assert_eq!(v.url("", "site.css"), "/theme/site.css");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
