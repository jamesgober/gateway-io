//! The site's master secret: 32 random bytes in a file, made on the first
//! run (owner-only on Unix) and read on every later one. Keys that must
//! outlive a restart (the gates', the CSRF tokens') come from it, each
//! derived for its own purpose, so a form opened before a restart still
//! posts after it.
//!
//! | Key | Default | Meaning |
//! |---|---|---|
//! | `auth.secret` | `gate.key` beside `nex.path` with nex-db, else `<data folder>/gate.key` | the master secret's file |
//!
//! Rotating it on purpose: stop the site, move the file away, start again.
//! Every open form (and, with the gatekeeper, every session) is then
//! refused once. The chat's notification key comes from it too, so every
//! browser's notification subscription is dropped at its next push, and
//! each subscribes again the next time it opens the chat.

use std::io::Write;
use std::path::Path;

use crypt_io::Zeroizing;

/// A master secret's length.
pub const LEN: usize = 32;

/// The purpose the nex-db database's root key is derived for.
pub const DATABASE_KEY: &str = "wasp nex-db v1";

/// 32 fresh random bytes.
pub fn fresh() -> Result<Zeroizing<[u8; LEN]>, String> {
    crypt_io::generate_key().map_err(|e| format!("random master secret: {e}"))
}

/// Makes `dir` and any folder missing on the way to it, each owner-only
/// (0700 on Unix): the folder a secret is the first thing written to is
/// often the site's data folder. Folders already there are left as they are.
fn owner_only_dirs(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Writes a new secret to `path`, owner-only on Unix. Never replaces an
/// existing file, and never shows a half-written one where it can help it:
/// the secret is written to a file of its own first and linked into place,
/// so of two processes starting at once one makes it and the other reads
/// that one. On a file system without hard links (some network and FAT
/// mounts) the secret is written in place, created only if it is not there;
/// a reader that finds it still short waits a moment for it.
pub fn create(path: &Path) -> Result<(), String> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let fail = |e: std::io::Error| format!("auth.secret {}: {e}", path.display());
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        owner_only_dirs(dir).map_err(fail)?;
    }
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}-{n}.new", std::process::id()));
    let draft = path.with_file_name(name);
    let secret = fresh()?;
    let linked = write_new(&draft, &secret[..]).and_then(|()| std::fs::hard_link(&draft, path));
    let _ = std::fs::remove_file(&draft);
    match linked {
        Ok(()) => Ok(()),
        // Another process made it first: its secret is the one.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        // No hard links here: created in place, only if it is not there.
        Err(_) => match write_new(path, &secret[..]) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            other => other.map_err(fail),
        },
    }
}

/// Copies the secret at `from` to `to` (owner-only on Unix), replacing what
/// is there: written to a file of its own first and renamed into place.
///
/// # Errors
///
/// When `from` is not a secret ([`LEN`] bytes) or a file cannot be written.
#[cfg(feature = "store-nex")]
pub fn copy(from: &Path, to: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", to.display());
    let bytes =
        Zeroizing::new(std::fs::read(from).map_err(|e| format!("{}: {e}", from.display()))?);
    if bytes.len() != LEN {
        return Err(format!("{} is not a master secret", from.display()));
    }
    let mut name = to.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.new", std::process::id()));
    let draft = to.with_file_name(name);
    let _ = std::fs::remove_file(&draft);
    write_new(&draft, &bytes).map_err(fail)?;
    std::fs::rename(&draft, to).map_err(|e| {
        let _ = std::fs::remove_file(&draft);
        fail(e)
    })
}

/// Writes `bytes` to a new file at `path` (owner-only on Unix), synced.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// How long a reader waits for a secret another process is still writing
/// in place.
#[cfg(feature = "store-nex")]
const SHORT_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// The secret in `path`, made first when there is none. Refused when the
/// file is not exactly [`LEN`] bytes, or (on Unix) when others may read it.
#[cfg(feature = "store-nex")]
pub fn read_or_create(path: &Path) -> Result<Zeroizing<[u8; LEN]>, String> {
    if !path.exists() {
        create(path)?;
    }
    read(path)
}

/// The secret in `path`, read where it is: nothing is made or written.
/// Refused as [`read_or_create`] refuses.
#[cfg(feature = "store-nex")]
pub fn read(path: &Path) -> Result<Zeroizing<[u8; LEN]>, String> {
    use std::io::Read;

    let fail = |e: std::io::Error| format!("auth.secret {}: {e}", path.display());
    let until = std::time::Instant::now() + SHORT_WAIT;
    let bytes = loop {
        let mut file = std::fs::File::open(path).map_err(fail)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata().map_err(fail)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "auth.secret {} can be read by other users: make it owner-only (chmod 600)",
                    path.display()
                ));
            }
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(LEN + 1));
        (&mut file)
            .take(LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(fail)?;
        // Still being written in place by another process: wait for it.
        if bytes.len() < LEN && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        }
        break bytes;
    };
    if bytes.len() != LEN {
        return Err(format!(
            "auth.secret {} is not a {LEN}-byte secret: move it away to have a new one made",
            path.display()
        ));
    }
    let mut secret = Zeroizing::new([0u8; LEN]);
    secret.copy_from_slice(&bytes);
    Ok(secret)
}

/// The key for `purpose`, derived from `master` (HKDF-SHA256).
#[cfg(feature = "store-nex")]
pub fn derive(master: &[u8; LEN], purpose: &str) -> Result<Zeroizing<[u8; LEN]>, String> {
    let mut key = Zeroizing::new([0u8; LEN]);
    crypt_io::kdf::hkdf_sha256_into(master, None, purpose.as_bytes(), &mut key[..])
        .map_err(|e| format!("deriving the {purpose} key: {e}"))?;
    Ok(key)
}

/// Moves the secret at `old` to `new` when only `old` has one: copied
/// (owner-only, into a folder made owner-only when it is new), compared,
/// and only then removed from `old`, with its export time. A move a crash
/// cut short leaves the same secret in both places, and the next call
/// removes the one at `old`. What it did, if anything.
///
/// # Errors
///
/// When both places hold a secret and they differ (which one the database
/// opens with is for the operator to say), or a file cannot be written.
#[cfg(feature = "store-nex")]
pub fn settle(old: &Path, new: &Path) -> Result<Option<String>, String> {
    if !old.exists() {
        return Ok(None);
    }
    if new.exists() {
        let same = std::fs::read(old).ok().map(Zeroizing::new)
            == std::fs::read(new).ok().map(Zeroizing::new);
        if !same {
            return Err(format!(
                "two master secrets, {} and {} (auth.secret), and they differ: keep the one this site was using and move the other away",
                old.display(),
                new.display()
            ));
        }
    } else {
        if let Some(dir) = new.parent().filter(|d| !d.as_os_str().is_empty())
            && !dir.exists()
        {
            owner_only_dirs(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        copy(old, new)?;
        // The same secret, made when it was made: an export taken before
        // the move still counts.
        if let Ok(made) = std::fs::metadata(old).and_then(|m| m.modified()) {
            let _ = std::fs::File::options()
                .write(true)
                .open(new)
                .and_then(|f| f.set_modified(made));
        }
        let same = std::fs::read(old).ok().map(Zeroizing::new)
            == std::fs::read(new).ok().map(Zeroizing::new);
        if !same {
            return Err(format!(
                "the master secret copied to {} does not read back the same: {} is kept",
                new.display(),
                old.display()
            ));
        }
    }
    let (old_mark, new_mark) = (export_mark(old), export_mark(new));
    if old_mark.exists() {
        if !new_mark.exists() {
            std::fs::copy(&old_mark, &new_mark)
                .map_err(|e| format!("{}: {e}", new_mark.display()))?;
        }
        let _ = std::fs::remove_file(&old_mark);
    }
    std::fs::remove_file(old).map_err(|e| format!("{}: {e}", old.display()))?;
    Ok(Some(format!(
        "the master secret moved from {} to {} (auth.secret)",
        old.display(),
        new.display()
    )))
}

/// The file beside the secret that says when it was last exported: the
/// time only, never anything of the key.
#[cfg(feature = "store-nex")]
fn export_mark(secret: &Path) -> std::path::PathBuf {
    let mut name = secret.file_name().unwrap_or_default().to_owned();
    name.push(".exported");
    secret.with_file_name(name)
}

/// Forgets the last export of the secret at `secret`, once a new secret
/// has taken its place: the old export no longer opens anything.
///
/// # Errors
///
/// When the mark is there and can't be removed.
#[cfg(feature = "store-nex")]
pub fn forget_export(secret: &Path) -> Result<(), String> {
    let mark = export_mark(secret);
    match std::fs::remove_file(&mark) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", mark.display()))
        }
        _ => Ok(()),
    }
}

/// Writes the secret at `secret` to a new file at `to` (owner-only on Unix,
/// synced), for keeping offline, and records the time of the export beside
/// the secret. Refused when `to` exists, when it is inside one of `inside`
/// (the data folder, the database's folder: a copy there travels with the
/// data and its backups), or (on Unix) when others may read its folder.
/// The key is never shown: only the file has it.
///
/// # Errors
///
/// As above, and when there is no secret yet or a file cannot be written.
#[cfg(feature = "store-nex")]
pub fn export(secret: &Path, to: &Path, inside: &[&Path]) -> Result<(), String> {
    if !secret.exists() {
        return Err(format!(
            "there is no master secret at {} yet: start the site once to make it",
            secret.display()
        ));
    }
    let folder = match to.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => d.to_path_buf(),
        None => std::env::current_dir().map_err(|e| format!("this folder: {e}"))?,
    };
    let folder = folder
        .canonicalize()
        .map_err(|e| format!("{}: {e}", folder.display()))?;
    for data in inside {
        if let Ok(data) = data.canonicalize()
            && folder.starts_with(&data)
        {
            return Err(format!(
                "{} is inside {}: an export there goes wherever the data and its backups go. Write it somewhere else and keep it offline",
                to.display(),
                data.display()
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&folder)
            .map_err(|e| format!("{}: {e}", folder.display()))?
            .permissions()
            .mode();
        if mode & 0o007 != 0 {
            return Err(format!(
                "{} can be read or written by every user: export into a folder only you can open",
                folder.display()
            ));
        }
    }
    let master = read_or_create(secret)?;
    write_new(to, &master[..]).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            format!("{} already exists: name a new file", to.display())
        }
        _ => format!("{}: {e}", to.display()),
    })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mark = export_mark(secret);
    std::fs::write(&mark, format!("{now}\n")).map_err(|e| format!("{}: {e}", mark.display()))
}

/// Why the secret at `secret` should be exported: never exported, or made
/// (a new secret after a rotation) since the last export. `None` when an
/// export is newer than the secret, or there is no secret yet.
#[cfg(feature = "store-nex")]
pub fn export_warning(secret: &Path) -> Option<String> {
    let made = std::fs::metadata(secret).and_then(|m| m.modified()).ok()?;
    let exported = std::fs::read_to_string(export_mark(secret))
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .map(|s| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s));
    let what = match exported {
        None => "has never been exported",
        // Seconds in the mark: a secret made in the same second counts as
        // exported only when the export came after it.
        Some(at) if at + std::time::Duration::from_secs(1) <= made => {
            "is newer than its last export"
        }
        Some(_) => return None,
    };
    Some(format!(
        "the master secret {} {what}. Without it the database can't be opened: run `wasp secret export <file>` and keep that file offline, apart from the backups",
        secret.display()
    ))
}

#[cfg(all(test, feature = "store-nex"))]
mod tests {
    use super::*;

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_folders_made_for_a_secret_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            TempDir(std::env::temp_dir().join(format!("wasp-secret-dirs-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        let secret = dir.0.join("data").join("gate.key");
        create(&secret).expect("made");
        for d in [&dir.0, &dir.0.join("data")] {
            let mode = std::fs::metadata(d).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", d.display());
        }
    }

    #[test]
    fn the_secret_is_made_once_and_read_after() {
        let dir = TempDir(std::env::temp_dir().join(format!("wasp-secret-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        let path = dir.0.join("gate.key");
        let first = read_or_create(&path).expect("made");
        let again = read_or_create(&path).expect("read");
        assert_eq!(*first, *again, "the same secret after a restart");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let a = derive(&first, "wasp csrf v1").expect("csrf");
        let b = derive(&first, "something else").expect("other");
        assert_ne!(*a, *b, "one key per purpose");
        assert_ne!(*a, *first, "never the secret itself");

        // Processes starting at once on a new data folder: one secret, never
        // a half-written file.
        let race = dir.0.join("race").join("gate.key");
        let made: Vec<[u8; LEN]> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| s.spawn(|| *read_or_create(&race).expect("made or read")))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("thread"))
                .collect()
        });
        assert!(made.iter().all(|m| *m == made[0]), "one secret for all");
        let left: Vec<_> = std::fs::read_dir(dir.0.join("race"))
            .expect("dir")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "no draft left behind: {left:?}");

        std::fs::write(&path, b"short").expect("write");
        let err = read_or_create(&path).expect_err("not 32 bytes");
        assert!(err.contains("32-byte"), "{err}");
    }

    #[test]
    fn an_export_is_a_new_owner_only_file_outside_the_data_and_only_its_time_is_kept() {
        let dir = TempDir(std::env::temp_dir().join(format!("wasp-export-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        let data = dir.0.join("data");
        let away = dir.0.join("away");
        std::fs::create_dir_all(&data).expect("data");
        std::fs::create_dir_all(&away).expect("away");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&away, std::fs::Permissions::from_mode(0o700)).expect("700");
        }
        let secret = data.join("gate.key");
        let to = away.join("wasp-secret");

        let none = export(&secret, &to, &[&data]).expect_err("no secret yet");
        assert!(none.contains("start the site once"), "{none}");
        let master = read_or_create(&secret).expect("made");
        assert!(
            export_warning(&secret)
                .expect("warns")
                .contains("never been exported")
        );

        let inside = export(&secret, &data.join("copy"), &[&data]).expect_err("inside the data");
        assert!(inside.contains("inside"), "{inside}");
        assert!(!data.join("copy").exists());

        export(&secret, &to, &[&data]).expect("exported");
        assert_eq!(
            std::fs::read(&to).expect("read"),
            master[..],
            "the secret itself"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&to).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(export_warning(&secret), None, "exported");
        // Beside the secret only the time: nothing of the key.
        let mark = std::fs::read(export_mark(&secret)).expect("mark");
        assert!(
            mark.iter().all(|b| b.is_ascii_digit() || *b == b'\n'),
            "{mark:?}"
        );
        for w in master.windows(4) {
            assert!(!mark.windows(4).any(|m| m == w));
        }

        let again = export(&secret, &to, &[&data]).expect_err("never replaced");
        assert!(again.contains("already exists"), "{again}");

        // A new secret (a rotation) is newer than the export: warned again.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::remove_file(&secret).expect("rotate");
        read_or_create(&secret).expect("new secret");
        assert!(
            export_warning(&secret)
                .expect("warns")
                .contains("newer than its last export")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open = dir.0.join("open");
            std::fs::create_dir_all(&open).expect("open");
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).expect("755");
            let shared = export(&secret, &open.join("k"), &[&data]).expect_err("others can read");
            assert!(shared.contains("every user"), "{shared}");
        }
    }

    #[test]
    fn a_secret_moves_to_its_new_place_once_and_two_different_ones_are_refused() {
        let dir = TempDir(std::env::temp_dir().join(format!("wasp-settle-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        let old = dir.0.join("data").join("gate.key");
        let new = dir.0.join("config").join("wasp").join("gate.key");
        assert_eq!(
            settle(&old, &new).expect("nothing"),
            None,
            "nothing to move"
        );
        let master = read_or_create(&old).expect("made");
        let away = dir.0.join("away");
        std::fs::create_dir_all(&away).expect("away");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&away, std::fs::Permissions::from_mode(0o700)).expect("700");
        }
        export(&old, &away.join("k"), &[]).expect("exported");

        let said = settle(&old, &new).expect("moved").expect("said");
        assert!(said.contains("moved"), "{said}");
        assert!(
            !old.exists() && !export_mark(&old).exists(),
            "nothing left behind"
        );
        assert_eq!(
            *read_or_create(&new).expect("read"),
            *master,
            "the same secret"
        );
        assert_eq!(
            export_warning(&new),
            None,
            "the export from before still counts"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(new.parent().expect("dir"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "a new folder is owner-only");
        }

        // A move a crash cut short: the same secret in both places.
        copy(&new, &old).expect("copy back");
        settle(&old, &new).expect("finished");
        assert!(!old.exists());

        // Two different secrets: the operator says which.
        std::fs::remove_file(&old).ok();
        create(&old).expect("another");
        let err = settle(&old, &new).expect_err("two secrets");
        assert!(err.contains("differ"), "{err}");
        assert!(old.exists() && new.exists(), "neither touched");
    }
}
