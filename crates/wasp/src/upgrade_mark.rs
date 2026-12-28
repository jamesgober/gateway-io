//! The mark wasp writes into a database backup it puts aside because the
//! database's nex-db no longer adds to it: a backup made before nex-db
//! vouched for its backups' files, or one an earlier build added to after
//! a rollback. nex-db restores such a copy only through
//! `restore_unauthenticated`, which trusts every byte of it, so wasp takes
//! that path only for a copy it put aside itself, unchanged since.
//!
//! The mark lives in the copy, not in the data folder: a restore is most
//! often needed when the data folder is gone, and the master secret, which
//! the operator keeps exported, is all it takes to check it. It holds a
//! digest of every file in the copy and a MAC under a key derived from the
//! database key (so from the master secret). It is written once, when the
//! first backup after the upgrade has read the copy whole, and checked at
//! every restore or check of it; a copy with no mark, or one whose files
//! changed since, is not restored this way.
//!
//! A backup is only marked and put aside while the database holds a record
//! that `wasp db upgrade --reauthenticate` accepted it ([`ACCEPTED`]); the
//! pass that begins the new base uses it up. Without it, a backup nex-db no
//! longer adds to waits for a person, as any backup this build can't read.

use std::io::Read;
use std::path::{Path, PathBuf};

use crypt_io::Zeroizing;

/// The mark's file, in the copy put aside.
pub const MARK: &str = "before-upgrade.mark";
/// What the mark key is derived for, from the database key.
const PURPOSE: &[u8] = b"wasp before-upgrade backup mark v1";
/// The mark's first line.
const HEADER: &str = "wasp before-upgrade mark 1";

/// The key marks are made and checked with, from the database key (the one
/// `secret::DATABASE_KEY` derives from the master secret).
///
/// # Errors
///
/// When the derivation fails.
pub fn key_of(database_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    crypt_io::kdf::hkdf_sha256_into(database_key, None, PURPOSE, &mut key[..])
        .map_err(|e| format!("deriving the mark key: {e}"))?;
    Ok(key)
}

/// Every file under `dir` but the mark, as paths relative to it with `/`
/// between parts, sorted.
fn files(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<String>) -> Result<(), String> {
        let entries = std::fs::read_dir(at).map_err(|e| format!("{}: {e}", at.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", at.display()))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_dir() {
                walk(root, &path, out)?;
            } else if kind.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                let rel = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                if rel != MARK {
                    out.push(rel);
                }
            } else {
                // A link or anything else is not what wasp puts aside.
                return Err(format!("{} is neither a file nor a folder", path.display()));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// BLAKE3 over every file in `dir` but the mark: each one's path, size
/// and bytes, in path order.
///
/// # Errors
///
/// When a file can't be read, or something in it is not a file or folder.
pub fn digest(dir: &Path) -> Result<[u8; 32], String> {
    let mut hasher = crypt_io::hash::Blake3Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    for rel in files(dir)? {
        let path: PathBuf = dir.join(&rel);
        let mut file =
            std::fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let size = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        hasher.update(rel.as_bytes());
        hasher.update(&[0]);
        hasher.update(&size.to_le_bytes());
        let mut read = 0u64;
        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("{}: {e}", path.display())),
            };
            read += n as u64;
            hasher.update(&buf[..n]);
        }
        if read != size {
            return Err(format!("{} changed while it was read", path.display()));
        }
    }
    Ok(hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// What the MAC covers.
fn signed(at: u64, digest: &[u8; 32]) -> Vec<u8> {
    format!("{HEADER}\nat {at}\ndigest {}\n", hex(digest)).into_bytes()
}

/// Writes the mark into `dir`, a copy just put aside, at `at` (seconds
/// since 1970), synced to disk.
///
/// # Errors
///
/// When the copy can't be read or the mark can't be written.
pub fn write(dir: &Path, key: &[u8; 32], at: u64) -> Result<(), String> {
    write_digest(dir, key, at, &digest(dir)?)
}

/// As [`write()`], over `digest`, taken from the very bytes that were
/// checked: a file changed since then fails the mark's check.
///
/// # Errors
///
/// When the mark can't be written.
pub fn write_digest(dir: &Path, key: &[u8; 32], at: u64, digest: &[u8; 32]) -> Result<(), String> {
    let digest = *digest;
    let tag = crypt_io::mac::blake3_keyed(key, &signed(at, &digest));
    let text = format!(
        "{HEADER}\nat {at}\ndigest {}\nmac {}\n",
        hex(&digest),
        hex(&tag)
    );
    let path = dir.join(MARK);
    let file = std::fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    std::io::Write::write_all(&mut &file, text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Checks the mark in `dir`: that it is there, that its MAC holds under
/// `key`, and that the files are the ones it was made over. When it was
/// made (seconds since 1970).
///
/// # Errors
///
/// What is wrong, in words a person can act on.
pub fn check(dir: &Path, key: &[u8; 32]) -> Result<u64, String> {
    let path = dir.join(MARK);
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "{} has no mark from the upgrade ({e}): wasp didn't put this copy aside, or the mark was removed",
            dir.display()
        )
    })?;
    let mut lines = text.lines();
    let bad = || format!("the mark in {} is not one wasp wrote", dir.display());
    if lines.next() != Some(HEADER) {
        return Err(bad());
    }
    let at: u64 = lines
        .next()
        .and_then(|l| l.strip_prefix("at "))
        .and_then(|t| t.parse().ok())
        .ok_or_else(bad)?;
    let made_over: [u8; 32] = lines
        .next()
        .and_then(|l| l.strip_prefix("digest "))
        .and_then(unhex)
        .and_then(|d| d.try_into().ok())
        .ok_or_else(bad)?;
    let tag = lines
        .next()
        .and_then(|l| l.strip_prefix("mac "))
        .and_then(unhex)
        .ok_or_else(bad)?;
    if lines.next().is_some() {
        return Err(bad());
    }
    crypt_io::mac::blake3_keyed_check(key, &signed(at, &made_over), &tag).map_err(|_| {
        format!(
            "the mark in {} doesn't check under this master secret: it was made with another one, or not by wasp",
            dir.display()
        )
    })?;
    if digest(dir)? != made_over {
        return Err(format!(
            "the files in {} are not the ones the mark was made over: something changed the copy after it was put aside",
            dir.display()
        ));
    }
    Ok(at)
}

/// When the mark in `dir` says it was made, unchecked: only for words to a
/// person, never to decide anything.
#[must_use]
pub fn made_at(dir: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(dir.join(MARK)).ok()?;
    let mut lines = text.lines();
    (lines.next()? == HEADER).then_some(())?;
    lines.next()?.strip_prefix("at ")?.parse().ok()
}

/// The record `wasp db upgrade --reauthenticate` leaves in the database's
/// folder: written before nex-db accepts the database, and taken away again
/// when it accepted nothing. The first backup pass after it may then mark
/// the backup from before and put it aside, once.
pub const ACCEPTED: &str = "REAUTHENTICATED";
/// What the record's MAC covers first.
const ACCEPTED_HEADER: &str = "wasp reauthenticated 1";
/// How long the record holds: the first pass runs as the site starts.
pub const ACCEPTED_FOR_S: u64 = 7 * 24 * 3600;

fn accepted_signed(db: &Path, at: u64) -> Vec<u8> {
    let at_dir = std::fs::canonicalize(db).unwrap_or_else(|_| db.to_path_buf());
    let mut v = format!("{ACCEPTED_HEADER}\nat {at}\ndir ").into_bytes();
    v.extend_from_slice(at_dir.as_os_str().as_encoded_bytes());
    v.push(b'\n');
    v
}

/// Writes the record into the database folder `db`, at `at`, bound to the
/// folder and, with `key` (the database key), to the database's key.
///
/// # Errors
///
/// When it can't be written to disk.
pub fn write_accepted(db: &Path, key: Option<&[u8; 32]>, at: u64) -> Result<(), String> {
    let mac = match key {
        Some(k) => hex(&crypt_io::mac::blake3_keyed(
            &*key_of(k)?,
            &accepted_signed(db, at),
        )),
        None => "-".to_owned(),
    };
    // Whole or not at all: written beside it, then put in its place, so a
    // stop part way never leaves a record that no longer holds over one
    // that did.
    let path = db.join(ACCEPTED);
    let part = db.join(format!("{ACCEPTED}.part"));
    let file = std::fs::File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
    std::io::Write::write_all(
        &mut &file,
        format!("{ACCEPTED_HEADER}\nat {at}\nmac {mac}\n").as_bytes(),
    )
    .and_then(|()| file.sync_all())
    .map_err(|e| format!("{}: {e}", part.display()))?;
    drop(file);
    std::fs::rename(&part, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Counts: the record must be on the disk before what it vouches for.
    #[cfg(unix)]
    std::fs::File::open(db)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", db.display()))?;
    Ok(())
}

/// When the record in `db` was written, if there is one that holds: made
/// for this folder (and under `key`, when there is one), at most
/// [`ACCEPTED_FOR_S`] old, and not from the future.
#[must_use]
pub fn accepted(db: &Path, key: Option<&[u8; 32]>, now: u64) -> Option<u64> {
    let text = std::fs::read_to_string(db.join(ACCEPTED)).ok()?;
    let mut lines = text.lines();
    if lines.next() != Some(ACCEPTED_HEADER) {
        return None;
    }
    let at: u64 = lines.next()?.strip_prefix("at ")?.parse().ok()?;
    let mac = lines.next()?.strip_prefix("mac ")?;
    if lines.next().is_some()
        || at > now.saturating_add(60)
        || now.saturating_sub(at) > ACCEPTED_FOR_S
    {
        return None;
    }
    match key {
        Some(k) => {
            let tag = unhex(mac)?;
            let mk = key_of(k).ok()?;
            crypt_io::mac::blake3_keyed_check(&mk, &accepted_signed(db, at), &tag).ok()?;
        }
        None if mac != "-" => return None,
        None => {}
    }
    Some(at)
}

/// Removes the record from `db`: used up.
pub fn use_up(db: &Path) {
    if std::fs::remove_file(db.join(ACCEPTED)).is_ok() {
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(db) {
            let _ = d.sync_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wasp-mark-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("core")).expect("dir");
        std::fs::write(dir.join("BACKUP"), b"a backup").expect("file");
        std::fs::write(dir.join("core").join("log"), b"records").expect("file");
        dir
    }

    #[test]
    fn a_mark_checks_only_with_its_key_and_its_files() {
        let dir = temp("checks");
        let key = key_of(&[7; 32]).expect("key");
        write(&dir, &key, 1_798_000_000).expect("written");
        assert_eq!(check(&dir, &key), Ok(1_798_000_000));

        // Another master secret.
        let other = key_of(&[8; 32]).expect("key");
        let e = check(&dir, &other).expect_err("other key");
        assert!(e.contains("doesn't check"), "{e}");

        // A file changed, added, or removed.
        std::fs::write(dir.join("core").join("log"), b"recordz").expect("changed");
        assert!(
            check(&dir, &key)
                .expect_err("changed")
                .contains("not the ones")
        );
        std::fs::write(dir.join("core").join("log"), b"records").expect("back");
        assert_eq!(check(&dir, &key), Ok(1_798_000_000));
        std::fs::write(dir.join("BACKUP.extra"), b"x").expect("added");
        assert!(
            check(&dir, &key)
                .expect_err("added")
                .contains("not the ones")
        );
        std::fs::remove_file(dir.join("BACKUP.extra")).expect("gone");

        // The mark edited: a later time keeps the digest but breaks the MAC.
        let text = std::fs::read_to_string(dir.join(MARK)).expect("mark");
        std::fs::write(
            dir.join(MARK),
            text.replace("at 1798000000", "at 1798000001"),
        )
        .expect("edited");
        assert!(
            check(&dir, &key)
                .expect_err("edited")
                .contains("doesn't check")
        );

        // No mark: never taken.
        std::fs::remove_file(dir.join(MARK)).expect("removed");
        assert!(check(&dir, &key).expect_err("none").contains("no mark"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mark_covers_the_bytes_that_were_checked() {
        let dir = std::env::temp_dir().join(format!("wasp-mark-bytes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("a"), b"one").expect("a");
        let key = [7u8; 32];
        let checked = digest(&dir).expect("digest");
        std::fs::write(dir.join("a"), b"two").expect("changed after the check");
        write_digest(&dir, &key, 5, &checked).expect("mark");
        assert!(check(&dir, &key).is_err(), "changed since the check: no");
        std::fs::write(dir.join("a"), b"one").expect("back");
        assert_eq!(check(&dir, &key), Ok(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_record_of_an_accepted_upgrade_holds_only_where_and_when_it_was_made() {
        let root = std::env::temp_dir().join(format!("wasp-accepted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (one, two) = (root.join("one"), root.join("two"));
        std::fs::create_dir_all(&one).expect("one");
        std::fs::create_dir_all(&two).expect("two");
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let now = 1_000_000;
        write_accepted(&one, Some(&a), now).expect("written");
        assert_eq!(accepted(&one, Some(&a), now + 10), Some(now));
        assert_eq!(accepted(&one, Some(&b), now), None, "another key");
        assert_eq!(accepted(&one, None, now), None, "made with a key");
        assert_eq!(
            accepted(&one, Some(&a), now - 3600),
            None,
            "from the future"
        );
        assert_eq!(
            accepted(&one, Some(&a), now + ACCEPTED_FOR_S + 1),
            None,
            "too old"
        );
        std::fs::copy(one.join(ACCEPTED), two.join(ACCEPTED)).expect("copied");
        assert_eq!(accepted(&two, Some(&a), now), None, "another folder");
        use_up(&one);
        assert_eq!(accepted(&one, Some(&a), now), None, "used up");
        write_accepted(&two, None, now).expect("no key");
        assert_eq!(accepted(&two, None, now), Some(now));
        assert_eq!(accepted(&two, Some(&a), now), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
