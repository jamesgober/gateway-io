//! App bundles: a product built on wasp (a chatroom, a shop) shipped as
//! one signed file and added to an existing install as a host profile
//! (G-115).
//!
//! ```text
//!  wasp app key  <seed file>                         a signing key (prints its public half)
//!  wasp app pack <source folder> <out.wasp> --key <seed file>
//!  wasp app install <app.wasp> --host <name>... [--name <profile>] [--admin <email>]
//!  wasp app upgrade <app.wasp> [--name <profile>]
//!  wasp app remove  <profile>
//!  wasp app list
//! ```
//!
//! A bundle is a tar file of plain files:
//!
//! | Path | What |
//! |---|---|
//! | `manifest` | `wasp-app 1`, then `name`, `version`, `title`, `theme`, `needs-wasp`? lines, then a `file <sha256> <path>` line for every other file |
//! | `signature` | `ed25519 <public key> <signature of manifest>`, in hex |
//! | `themes/<theme>/...` | the theme the profile serves |
//! | `config/host.toml` | the profile's settings: plain `key = value` lines and `[section]` lines, inside `[host.<profile>]` |
//! | `seeds/pages/*.md`, `seeds/posts/*.md` | content put in the profile's content site once, as `wasp import` reads it |
//! | `migrations/<version>.txt` | `rename <key> <key>` and `remove <key>` lines, for an upgrade to that version |
//!
//! Nothing in a bundle runs: no program, no script, no hook. It is files
//! the wasp binary reads (a theme, settings, content), so a bundle can't do
//! more on a server than its settings allow. A bundle is opened only when
//! its signature is good and its key trusted (the keys wasp ships with and
//! `apps.keys`), every file it holds is in the manifest with its checksum,
//! and every path is one of the above. The settings land only inside the
//! profile's own block of `wasp.conf`, between two marker lines; an
//! upgrade keeps every value an operator changed there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The public keys (hex) whose bundles every wasp trusts.
pub const SHIPPED_KEYS: &[&str] = &[];

/// The format line every manifest starts with.
const FORMAT: &str = "wasp-app 1";
/// The most files a bundle holds.
const MAX_FILES: usize = 4000;
/// The largest file in a bundle.
const MAX_FILE: usize = 16 << 20;
/// The largest bundle.
const MAX_BUNDLE: usize = 96 << 20;
/// The keys the installer writes itself, never a bundle.
const INSTALLER_KEYS: &[&str] = &["hosts", "theme", "seeds", "admin"];

// ------------------------------------------------------------------
// Versions and names.

/// `major.minor.patch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// Reads `1.2.3`.
    ///
    /// # Errors
    ///
    /// When it is not three numbers with dots between.
    pub fn parse(text: &str) -> Result<Version, String> {
        let parts: Vec<&str> = text.trim().split('.').collect();
        let n = |s: &str| {
            (!s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u32>().ok())
                .flatten()
        };
        match parts.as_slice() {
            [a, b, c] => match (n(a), n(b), n(c)) {
                (Some(a), Some(b), Some(c)) => Ok(Version(a, b, c)),
                _ => Err(format!("`{text}` is not a version (1.2.3)")),
            },
            _ => Err(format!("`{text}` is not a version (1.2.3)")),
        }
    }

    /// This wasp's own version.
    #[must_use]
    pub fn wasp() -> Version {
        Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Version(0, 0, 0))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// An app's name and a profile's: lower case letters, digits and `-`,
/// starting with a letter, as host profiles name themselves.
#[must_use]
pub fn name_ok(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One part of a path in a bundle: letters, digits, `.`, `_`, `-`, not
/// starting with a dot.
fn part_ok(part: &str) -> bool {
    (1..=100).contains(&part.len())
        && !part.starts_with('.')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `path` is somewhere a bundle may put a file, for an app whose
/// theme is `theme`.
fn path_ok(path: &str, theme: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    if path.len() > 240 || parts.len() > 16 || !parts.iter().all(|p| part_ok(p)) {
        return false;
    }
    match parts.as_slice() {
        ["themes", t, _, ..] => *t == theme,
        ["config", "host.toml"] => true,
        ["seeds", "pages" | "posts", file] => file.ends_with(".md"),
        ["migrations", file] => file
            .strip_suffix(".txt")
            .is_some_and(|v| Version::parse(v).is_ok()),
        _ => false,
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let t = text.trim();
    if t.len() != N * 2 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    crypt_io::hash::sha256(data)
}

// ------------------------------------------------------------------
// The manifest.

/// What a bundle says it is and holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The app's name, and the profile's unless the install names another.
    pub name: String,
    /// Its version.
    pub version: Version,
    /// What people call it.
    pub title: String,
    /// The theme folder under `themes/` the profile serves.
    pub theme: String,
    /// The oldest wasp that runs it.
    pub needs: Option<Version>,
    /// Every other file, with its SHA-256.
    pub files: BTreeMap<String, [u8; 32]>,
}

impl Manifest {
    /// The manifest as it is signed.
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = format!(
            "{FORMAT}\nname {}\nversion {}\ntitle {}\ntheme {}\n",
            self.name, self.version, self.title, self.theme
        );
        if let Some(n) = self.needs {
            s.push_str(&format!("needs-wasp {n}\n"));
        }
        for (path, sum) in &self.files {
            s.push_str(&format!("file {} {path}\n", hex(sum)));
        }
        s
    }

    /// Reads a manifest: the `file` lines when `files`, else only the
    /// head (the `app` file of a source folder).
    ///
    /// # Errors
    ///
    /// A line it doesn't know, a field missing or wrong.
    pub fn parse(text: &str, files: bool) -> Result<Manifest, String> {
        let mut lines = text.lines();
        if files && lines.next() != Some(FORMAT) {
            return Err(format!("the manifest does not start with `{FORMAT}`"));
        }
        let (mut name, mut version, mut title, mut theme, mut needs) =
            (None, None, None, None, None);
        let mut list = BTreeMap::new();
        for line in lines {
            if line.trim().is_empty() || (!files && line.starts_with('#')) {
                continue;
            }
            let (key, rest) = line.split_once(' ').unwrap_or((line, ""));
            let rest = rest.trim();
            match key {
                "name" if name.is_none() => name = Some(rest.to_owned()),
                "version" if version.is_none() => version = Some(Version::parse(rest)?),
                "title" if title.is_none() => title = Some(rest.to_owned()),
                "theme" if theme.is_none() => theme = Some(rest.to_owned()),
                "needs-wasp" if needs.is_none() => needs = Some(Version::parse(rest)?),
                "file" if files => {
                    let (sum, path) = rest
                        .split_once(' ')
                        .ok_or_else(|| format!("manifest line `{line}`"))?;
                    let sum = unhex::<32>(sum).ok_or_else(|| format!("manifest line `{line}`"))?;
                    if list.insert(path.to_owned(), sum).is_some() {
                        return Err(format!("{path} is in the manifest twice"));
                    }
                }
                _ => return Err(format!("manifest line `{line}` is not understood")),
            }
        }
        let name = name.ok_or("the manifest has no name")?;
        if !name_ok(&name) {
            return Err(format!(
                "`{name}` is not an app name (lower case letters, digits, `-`)"
            ));
        }
        let title = title.unwrap_or_else(|| name.clone());
        if title.is_empty() || title.chars().count() > 80 || title.chars().any(char::is_control) {
            return Err("the title is 1 to 80 characters".to_owned());
        }
        let theme = theme.ok_or("the manifest names no theme")?;
        if !part_ok(&theme) {
            return Err(format!("`{theme}` is not a theme folder name"));
        }
        Ok(Manifest {
            name,
            version: version.ok_or("the manifest has no version")?,
            title,
            theme,
            needs,
            files: list,
        })
    }
}

// ------------------------------------------------------------------
// Signing keys.

/// A new signing key's seed (hex, kept in a file only its owner reads)
/// and its public key (hex, for `apps.keys`).
///
/// # Errors
///
/// When no random bytes can be had.
pub fn new_key() -> Result<(String, String), String> {
    let seed = crypt_io::generate_key().map_err(|e| format!("random key: {e}"))?;
    let mut s = [0u8; 32];
    s.copy_from_slice(&seed[..32]);
    let key = crypt_io::sign::Ed25519SigningKey::from_seed(&s).map_err(|e| e.to_string())?;
    let out = (hex(&s), hex(&key.public_key()));
    crypt_io::wipe(&mut s);
    Ok(out)
}

/// The keys a site trusts: the shipped ones and `apps.keys`.
///
/// # Errors
///
/// A key in `apps.keys` that is not 64 hex digits.
pub fn trusted(config: &wasp_core::suite::config::Config) -> Result<Vec<[u8; 32]>, String> {
    let mut keys: Vec<String> = SHIPPED_KEYS.iter().map(|k| (*k).to_owned()).collect();
    keys.extend(
        config
            .get::<Vec<String>>("apps.keys")
            .map_err(|e| e.to_string())?
            .unwrap_or_default(),
    );
    keys.iter()
        .map(|k| {
            unhex::<32>(k)
                .ok_or_else(|| format!("apps.keys: `{k}` is not a public key (64 hex digits)"))
        })
        .collect()
}

// ------------------------------------------------------------------
// Tar, files and folders only.

const BLOCK: usize = 512;

fn tar_header(path: &str, size: usize) -> Result<[u8; BLOCK], String> {
    let mut h = [0u8; BLOCK];
    let (prefix, name) = if path.len() <= 100 {
        ("", path)
    } else {
        let cut = path[..path.len().min(156)]
            .rfind('/')
            .filter(|&i| path.len() - i - 1 <= 100)
            .ok_or_else(|| format!("{path}: too long for a tar name"))?;
        (&path[..cut], &path[cut + 1..])
    };
    h[..name.len()].copy_from_slice(name.as_bytes());
    let octal = |h: &mut [u8; BLOCK], at: usize, len: usize, v: u64| {
        let s = format!("{v:0w$o}", w = len - 1);
        h[at..at + len - 1].copy_from_slice(s.as_bytes());
    };
    octal(&mut h, 100, 8, 0o644);
    octal(&mut h, 108, 8, 0);
    octal(&mut h, 116, 8, 0);
    octal(&mut h, 124, 12, size as u64);
    octal(&mut h, 136, 12, 0);
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    Ok(h)
}

/// A tar file of `files`, in order, each `0644`, owned by 0, dated 0.
///
/// # Errors
///
/// A path too long for a tar header.
pub fn tar_write(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (path, data) in files {
        out.extend_from_slice(&tar_header(path, data.len())?);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    }
    out.resize(out.len() + 2 * BLOCK, 0);
    Ok(out)
}

/// The files in a tar file. Folders are skipped; a link, a device or
/// anything else that is not a plain file is refused, as is a name given
/// twice.
///
/// # Errors
///
/// What is wrong with it.
pub fn tar_read(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let field = |h: &[u8], at: usize, len: usize| -> String {
        let f = &h[at..at + len];
        let end = f.iter().position(|&b| b == 0).unwrap_or(len);
        String::from_utf8_lossy(&f[..end]).into_owned()
    };
    let number = |h: &[u8], at: usize, len: usize| -> Result<u64, String> {
        let t = field(h, at, len);
        let t = t.trim();
        if t.is_empty() {
            return Ok(0);
        }
        u64::from_str_radix(t, 8).map_err(|_| "a tar header number is not octal".to_owned())
    };
    let mut files = Vec::new();
    let mut names = BTreeSet::new();
    let mut at = 0;
    while at + BLOCK <= bytes.len() {
        let h = &bytes[at..at + BLOCK];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(b)
                }
            })
            .sum();
        if number(h, 148, 8)? != sum {
            return Err("a tar header's checksum is wrong".to_owned());
        }
        let size = usize::try_from(number(h, 124, 12)?).map_err(|_| "a file is too large")?;
        if size > MAX_FILE {
            return Err(format!("a file is over {MAX_FILE} bytes"));
        }
        let prefix = field(h, 345, 155);
        let name = field(h, 0, 100);
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let path = path.trim_start_matches("./").to_owned();
        let start = at + BLOCK;
        let end = start
            .checked_add(size)
            .filter(|&e| e <= bytes.len())
            .ok_or("the tar file is cut short")?;
        match h[156] {
            b'0' | 0 => {
                if !names.insert(path.clone()) {
                    return Err(format!("{path} is in the bundle twice"));
                }
                files.push((path, bytes[start..end].to_vec()));
                if files.len() > MAX_FILES {
                    return Err(format!("more than {MAX_FILES} files"));
                }
            }
            b'5' => {}
            _ => return Err(format!("{path}: a bundle holds plain files only")),
        }
        at = start + size.div_ceil(BLOCK) * BLOCK;
    }
    Ok(files)
}

// ------------------------------------------------------------------
// Bundles.

/// A bundle whose signature, key and files were checked.
#[derive(Clone, Debug)]
pub struct Bundle {
    /// What it is.
    pub manifest: Manifest,
    /// The public key that signed it.
    pub signer: [u8; 32],
    /// The manifest and signature as they came, kept with the install.
    pub manifest_text: String,
    /// The signature line.
    pub signature: String,
    /// Every other file.
    pub files: BTreeMap<String, Vec<u8>>,
}

impl Bundle {
    /// Checks `bytes` against `trusted`.
    ///
    /// # Errors
    ///
    /// Why the bundle is refused: no signature, a key nobody trusts, a
    /// signature that does not match, a file not in the manifest or not
    /// matching it, a path a bundle may not have.
    pub fn open(bytes: &[u8], trusted: &[[u8; 32]]) -> Result<Bundle, String> {
        if bytes.len() > MAX_BUNDLE {
            return Err(format!("the bundle is over {MAX_BUNDLE} bytes"));
        }
        let mut files: BTreeMap<String, Vec<u8>> = tar_read(bytes)?.into_iter().collect();
        let manifest_text = String::from_utf8(files.remove("manifest").ok_or("no manifest")?)
            .map_err(|_| "the manifest is not UTF-8")?;
        let signature =
            String::from_utf8(files.remove("signature").ok_or(
                "no signature: the bundle is not signed, and wasp opens only signed ones",
            )?)
            .map_err(|_| "the signature is not UTF-8")?;
        let signer = check_signature(&manifest_text, &signature, trusted)?;
        let manifest = Manifest::parse(&manifest_text, true)?;
        for (path, data) in &files {
            let want = manifest
                .files
                .get(path)
                .ok_or_else(|| format!("{path} is in the bundle but not in its manifest"))?;
            if sha256(data) != *want {
                return Err(format!(
                    "{path} does not match the manifest: the bundle was changed"
                ));
            }
        }
        for path in manifest.files.keys() {
            if !files.contains_key(path) {
                return Err(format!("{path} is in the manifest but not in the bundle"));
            }
            if !path_ok(path, &manifest.theme) {
                return Err(format!(
                    "{path}: a bundle holds themes/{}/, config/host.toml, seeds/ and migrations/ only",
                    manifest.theme
                ));
            }
        }
        if !manifest
            .files
            .keys()
            .any(|p| p.starts_with(&format!("themes/{}/", manifest.theme)))
        {
            return Err(format!("the bundle has no themes/{}/", manifest.theme));
        }
        if let Some(text) = files.get("config/host.toml") {
            fragment(std::str::from_utf8(text).map_err(|_| "config/host.toml is not UTF-8")?)?;
        }
        Ok(Bundle {
            manifest,
            signer,
            manifest_text,
            signature,
            files,
        })
    }

    /// The profile's settings the bundle brings.
    #[must_use]
    pub fn settings(&self) -> Vec<Setting> {
        self.files
            .get("config/host.toml")
            .and_then(|t| std::str::from_utf8(t).ok())
            .and_then(|t| fragment(t).ok())
            .unwrap_or_default()
    }

    /// The migrations for an upgrade from `from`: those after it up to
    /// this version, oldest first.
    #[must_use]
    pub fn migrations_from(&self, from: Version) -> Vec<(Version, String)> {
        let mut out: Vec<(Version, String)> = self
            .files
            .iter()
            .filter_map(|(p, d)| {
                let v =
                    Version::parse(p.strip_prefix("migrations/")?.strip_suffix(".txt")?).ok()?;
                (v > from && v <= self.manifest.version)
                    .then(|| (v, String::from_utf8_lossy(d).into_owned()))
            })
            .collect();
        out.sort_by_key(|(v, _)| *v);
        out
    }
}

fn check_signature(manifest: &str, line: &str, trusted: &[[u8; 32]]) -> Result<[u8; 32], String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let ["ed25519", key, sig] = parts.as_slice() else {
        return Err("the signature line is not `ed25519 <key> <signature>`".to_owned());
    };
    let key = unhex::<32>(key).ok_or("the signing key is not 64 hex digits")?;
    let sig = unhex::<64>(sig).ok_or("the signature is not 128 hex digits")?;
    if !trusted.contains(&key) {
        return Err(format!(
            "signed by {}, a key this site does not trust: add it to apps.keys if you trust its maker",
            hex(&key)
        ));
    }
    crypt_io::sign::Ed25519PublicKey::from_bytes(&key)
        .and_then(|k| k.check(manifest.as_bytes(), &sig))
        .map_err(|_| {
            "the signature does not match: the bundle was changed after it was signed".to_owned()
        })?;
    Ok(key)
}

/// Builds a signed bundle from a source folder: an `app` file (the
/// manifest's head: `name`, `version`, `title`, `theme`, `needs-wasp`
/// lines), `themes/<theme>/`, and when the app has them
/// `config/host.toml`, `seeds/` and `migrations/`. `seed` is the signing
/// key's seed.
///
/// # Errors
///
/// What is missing or not allowed, before anything is written.
pub fn pack(folder: &Path, seed: &[u8; 32]) -> Result<(Vec<u8>, Manifest), String> {
    let head = std::fs::read_to_string(folder.join("app"))
        .map_err(|e| format!("{}: {e}", folder.join("app").display()))?;
    let mut manifest = Manifest::parse(&head, false)?;
    let mut files = Vec::new();
    for top in ["themes", "config", "seeds", "migrations"] {
        walk(folder, &folder.join(top), &mut files)?;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, data) in &files {
        if !path_ok(path, &manifest.theme) {
            return Err(format!(
                "{path}: a bundle holds themes/{}/, config/host.toml, seeds/ and migrations/ only",
                manifest.theme
            ));
        }
        manifest.files.insert(path.clone(), sha256(data));
    }
    if let Some((_, text)) = files.iter().find(|(p, _)| p == "config/host.toml") {
        fragment(std::str::from_utf8(text).map_err(|_| "config/host.toml is not UTF-8")?)?;
    }
    let text = manifest.render();
    let key = crypt_io::sign::Ed25519SigningKey::from_seed(seed).map_err(|e| e.to_string())?;
    let signature = format!(
        "ed25519 {} {}\n",
        hex(&key.public_key()),
        hex(&key.sign(text.as_bytes()))
    );
    let mut all = vec![
        ("manifest".to_owned(), text.into_bytes()),
        ("signature".to_owned(), signature.into_bytes()),
    ];
    all.extend(files);
    Ok((tar_write(&all)?, manifest))
}

fn walk(root: &Path, at: &Path, out: &mut Vec<(String, Vec<u8>)>) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(at) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", at.display())),
    };
    if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(at)
            .map_err(|e| format!("{}: {e}", at.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        for e in entries {
            walk(root, &e, out)?;
        }
        Ok(())
    } else if meta.is_file() {
        let rel = at
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let data = std::fs::read(at).map_err(|e| format!("{}: {e}", at.display()))?;
        out.push((rel, data));
        Ok(())
    } else {
        Err(format!("{}: a bundle holds plain files only", at.display()))
    }
}

// ------------------------------------------------------------------
// Settings and the profile's block in wasp.conf.

/// One setting of a profile: `section` is under `[host.<profile>]` (empty
/// for the profile's own table), `value` is the TOML value as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    /// The table under the profile (`chat`, `account.fields.about`), or
    /// empty.
    pub section: String,
    /// The key.
    pub key: String,
    /// The value, as TOML text on one line.
    pub value: String,
}

impl Setting {
    fn path(&self) -> String {
        if self.section.is_empty() {
            self.key.clone()
        } else {
            format!("{}.{}", self.section, self.key)
        }
    }
}

fn key_ok(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Reads settings written as `[section]` lines and one-line `key = value`
/// lines (comments and blank lines skipped). Values are checked as TOML
/// when the whole configuration is.
///
/// # Errors
///
/// A line that isn't one of those, a key the installer writes itself, or
/// a key set twice.
pub fn fragment(text: &str) -> Result<Vec<Setting>, String> {
    let mut section = String::new();
    let mut out: Vec<Setting> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let at = n + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[') {
            let inner = inner
                .strip_suffix(']')
                .filter(|i| !i.starts_with('['))
                .ok_or_else(|| format!("line {at}: `{line}` is not a [section] line"))?;
            if !inner.split('.').all(key_ok) {
                return Err(format!("line {at}: `[{inner}]` is not a section name"));
            }
            section = inner.to_owned();
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {at}: `{line}` is not `key = value`"))?;
        let (key, value) = (key.trim(), value.trim());
        if !key_ok(key) || value.is_empty() {
            return Err(format!("line {at}: `{line}` is not `key = value`"));
        }
        // One line each: an array or a string carried over lines, or a
        // table written in place, is refused.
        let open = |o: char, c: char| value.starts_with(o) && !value.ends_with(c);
        if open('[', ']')
            || open('{', '}')
            || value.starts_with("\"\"\"")
            || value.starts_with("'''")
        {
            return Err(format!(
                "line {at}: `{key}`: a value is written on one line"
            ));
        }
        if section.is_empty() && INSTALLER_KEYS.contains(&key) {
            return Err(format!(
                "line {at}: `{key}` is set by the installer, not by a bundle"
            ));
        }
        let s = Setting {
            section: section.clone(),
            key: key.to_owned(),
            value: value.to_owned(),
        };
        if out.iter().any(|o| o.path() == s.path()) {
            return Err(format!("line {at}: `{}` is set twice", s.path()));
        }
        out.push(s);
    }
    Ok(out)
}

/// The first marker line of `profile`'s block, up to its version.
fn begin_of(profile: &str) -> String {
    format!("# >>> app {profile} ")
}

/// The last marker line of `profile`'s block.
fn end_of(profile: &str) -> String {
    format!("# <<< app {profile}")
}

/// `profile`'s block in `conf`: where it starts and ends (byte offsets,
/// whole lines) and the app and version its first line names.
///
/// # Errors
///
/// A block with no end, or two blocks.
pub fn find_block(
    conf: &str,
    profile: &str,
) -> Result<Option<(usize, usize, String, Version)>, String> {
    let begin = begin_of(profile);
    let end = end_of(profile);
    let mut found = None;
    let mut offset = 0;
    let mut open: Option<(usize, String, Version)> = None;
    for line in conf.split_inclusive('\n') {
        let t = line.trim_end();
        if let Some(rest) = t.strip_prefix(&begin) {
            if open.is_some() || found.is_some() {
                return Err(format!("wasp.conf has app {profile}'s block twice"));
            }
            // `<app> <version>: ...`
            let mut words = rest.split([' ', ':']).filter(|w| !w.is_empty());
            let app = words.next().unwrap_or_default().to_owned();
            let version = Version::parse(words.next().unwrap_or_default())?;
            open = Some((offset, app, version));
        } else if t == end {
            let (start, app, version) = open
                .take()
                .ok_or_else(|| format!("wasp.conf: `{end}` with no start"))?;
            found = Some((start, offset + line.len(), app, version));
        }
        offset += line.len();
    }
    if open.is_some() {
        return Err(format!(
            "wasp.conf: app {profile}'s block has no `{end}` line"
        ));
    }
    Ok(found)
}

/// The settings in a block (`[host.<profile>...]` tables), the installer's
/// keys apart.
///
/// # Errors
///
/// A line the block may not hold (an operator's multi-line value, a
/// table outside the profile).
pub fn block_settings(block: &str, profile: &str) -> Result<(Vec<Setting>, Vec<Setting>), String> {
    let at = format!("host.{profile}");
    let mut relative = String::new();
    for line in block.lines() {
        let t = line.trim();
        if let Some(inner) = t.strip_prefix('[').and_then(|i| i.strip_suffix(']')) {
            let rest = if inner == at {
                String::new()
            } else if let Some(r) = inner.strip_prefix(&format!("{at}.")) {
                r.to_owned()
            } else {
                return Err(format!(
                    "wasp.conf: [{inner}] is inside app {profile}'s block; only [{at}...] tables belong there"
                ));
            };
            if rest.is_empty() {
                relative.push_str("[@root]\n");
            } else {
                relative.push_str(&format!("[{rest}]\n"));
            }
        } else if !t.starts_with('#') {
            relative.push_str(t);
            relative.push('\n');
        }
    }
    let mut installer = Vec::new();
    let mut others = Vec::new();
    let mut section = String::new();
    for line in relative.lines() {
        if line == "[@root]" {
            section.clear();
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|i| i.strip_suffix(']')) {
            section = inner.to_owned();
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let mut text = String::new();
        if !section.is_empty() {
            text.push_str(&format!("[{section}]\n"));
        }
        text.push_str(line);
        let (key, value) = line
            .split_once('=')
            .map_or((line, ""), |(k, v)| (k.trim(), v.trim()));
        if section.is_empty() && INSTALLER_KEYS.contains(&key) {
            installer.push(Setting {
                section: String::new(),
                key: key.to_owned(),
                value: value.to_owned(),
            });
            continue;
        }
        others
            .extend(fragment(&text).map_err(|e| format!("wasp.conf, app {profile}'s block: {e}"))?);
    }
    Ok((installer, others))
}

/// The block for `profile`, running `app` at `version`.
#[must_use]
pub fn render_block(
    profile: &str,
    app: &str,
    version: Version,
    installer: &[Setting],
    settings: &[Setting],
) -> String {
    let mut s = format!(
        "{}{app} {version}: written by `wasp app`. A value changed here is kept on upgrade.\n",
        begin_of(profile)
    );
    let mut sections: Vec<&str> = vec![""];
    for x in settings {
        if !sections.contains(&x.section.as_str()) {
            sections.push(&x.section);
        }
    }
    for section in sections {
        if section.is_empty() {
            s.push_str(&format!("[host.{profile}]\n"));
            for x in installer {
                s.push_str(&format!("{} = {}\n", x.key, x.value));
            }
        } else {
            s.push_str(&format!("\n[host.{profile}.{section}]\n"));
        }
        for x in settings.iter().filter(|x| x.section == section) {
            s.push_str(&format!("{} = {}\n", x.key, x.value));
        }
    }
    s.push_str(&end_of(profile));
    s.push('\n');
    s
}

/// `new` (a block just rendered) with the comment lines that sat directly
/// above a key in `old` (the block or tables it replaces) put back above
/// the same key, so an operator's note on a value survives a rewrite. A
/// note on a key the new block no longer has goes with it.
#[must_use]
pub fn keep_notes(old: &str, new: &str) -> String {
    fn key_of(t: &str) -> Option<&str> {
        if t.starts_with('#') || t.starts_with('[') {
            return None;
        }
        t.split_once('=').map(|(k, _)| k.trim())
    }
    let marker = |t: &str| t.starts_with("# >>> app ") || t.starts_with("# <<< app ");
    let mut notes: Vec<(String, String, String)> = Vec::new();
    let mut table = String::new();
    let mut held = String::new();
    for line in old.lines() {
        let t = line.trim();
        if let Some(name) = table_name(t) {
            table = name.to_owned();
            held.clear();
        } else if t.starts_with('#') && !marker(t) {
            held.push_str(t);
            held.push('\n');
        } else if let Some(key) = key_of(t) {
            if !held.is_empty() {
                notes.push((table.clone(), key.to_owned(), std::mem::take(&mut held)));
            }
        } else {
            held.clear();
        }
    }
    if notes.is_empty() {
        return new.to_owned();
    }
    let mut out = String::with_capacity(new.len());
    let mut table = String::new();
    for line in new.split_inclusive('\n') {
        let t = line.trim();
        if let Some(name) = table_name(t) {
            table = name.to_owned();
        } else if let Some(key) = key_of(t)
            && let Some((_, _, note)) = notes.iter().find(|(s, k, _)| *s == table && k == key)
        {
            out.push_str(note);
        }
        out.push_str(line);
    }
    out
}

/// A TOML string.
#[must_use]
pub fn quoted(text: &str) -> String {
    let mut s = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            c if c.is_control() => s.push_str(&format!("\\u{:04x}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// Applies a migration (`rename <key> <key>`, `remove <key>` lines, keys
/// under the profile with dots: `chat.lobby`).
///
/// # Errors
///
/// A line it doesn't know.
pub fn migrate(settings: &mut Vec<Setting>, text: &str) -> Result<(), String> {
    let split = |path: &str| -> Result<(String, String), String> {
        let (section, key) = path.rsplit_once('.').unwrap_or(("", path));
        if !key_ok(key) || !(section.is_empty() || section.split('.').all(key_ok)) {
            return Err(format!("migration: `{path}` is not a key"));
        }
        Ok((section.to_owned(), key.to_owned()))
    };
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["rename", from, to] => {
                let (fs, fk) = split(from)?;
                let (ts, tk) = split(to)?;
                for s in settings.iter_mut() {
                    if s.section == fs && s.key == fk {
                        s.section.clone_from(&ts);
                        s.key.clone_from(&tk);
                    }
                }
            }
            ["remove", key] => {
                let (s, k) = split(key)?;
                settings.retain(|x| !(x.section == s && x.key == k));
            }
            _ => {
                return Err(format!(
                    "migration line `{line}` is not `rename a b` or `remove a`"
                ));
            }
        }
    }
    Ok(())
}

/// The settings after an upgrade: the new bundle's, with every value the
/// operator set (one that differs from the old bundle's, or one it didn't
/// have) kept, after the migrations moved them.
#[must_use]
pub fn merge(old_bundle: &[Setting], current: &[Setting], new_bundle: &[Setting]) -> Vec<Setting> {
    let mut out: Vec<Setting> = new_bundle.to_vec();
    for c in current {
        let was = old_bundle.iter().find(|o| o.path() == c.path());
        let changed = was.is_none_or(|o| o.value != c.value);
        // An unchanged value follows the new bundle (its new default, or
        // gone when the new bundle dropped it).
        if !changed {
            continue;
        }
        match out.iter_mut().find(|o| o.path() == c.path()) {
            Some(o) => o.value.clone_from(&c.value),
            None => out.push(c.clone()),
        }
    }
    out
}

/// A table header line's name (`[a.b]` gives `a.b`); `None` for any other
/// line, and for an array of tables (`[[a]]`, which gives an error from
/// [`take_tables`] when it is the profile's).
fn table_name(line: &str) -> Option<&str> {
    let t = line.trim();
    if t.starts_with("[[") {
        return None;
    }
    t.strip_prefix('[')?.strip_suffix(']').map(str::trim)
}

/// Takes `profile`'s hand-written tables (`[host.<profile>]` and
/// `[host.<profile>.*]`, wherever they are in `conf`) out of it, for an app
/// to adopt: the rest of `conf`, the tables' text, and where in the rest
/// the first one was. Comments and blank lines just above another table
/// stay with it. `None` when there are none.
///
/// # Errors
///
/// An array of tables under the profile, or the profile inside an app's
/// block already.
pub fn take_tables(conf: &str, profile: &str) -> Result<Option<(String, String, usize)>, String> {
    if find_block(conf, profile)?.is_some() {
        return Err(format!("{profile} is in an app's block already"));
    }
    let at = format!("host.{profile}");
    let ours = |name: &str| name == at || name.starts_with(&format!("{at}."));
    let mut rest = String::new();
    let mut tables = String::new();
    let mut first = None;
    let mut inside = false;
    // Comment and blank lines not yet known to be inside a table of ours
    // or above the next table.
    let mut held = String::new();
    for line in conf.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with("[[") && t.trim_start_matches('[').starts_with(&at) {
            return Err(format!(
                "wasp.conf has an array of tables under [{at}]: an app can't take it over"
            ));
        }
        if let Some(name) = table_name(line) {
            // What was held stays between two tables of ours, or goes
            // with the table that comes next.
            if inside && ours(name) {
                tables.push_str(&held);
            } else {
                rest.push_str(&held);
            }
            held.clear();
            inside = ours(name);
            if inside {
                first.get_or_insert(rest.len());
                tables.push_str(line);
            } else {
                rest.push_str(line);
            }
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            if inside {
                held.push_str(line);
            } else {
                rest.push_str(line);
            }
            continue;
        }
        if inside {
            tables.push_str(&held);
            held.clear();
            tables.push_str(line);
        } else {
            rest.push_str(line);
        }
    }
    rest.push_str(&held);
    Ok(first.map(|at| (rest, tables, at)))
}

/// `conf` with `block` in place of `profile`'s block, or added at the end.
///
/// # Errors
///
/// A broken block already there.
pub fn put_block(conf: &str, profile: &str, block: Option<&str>) -> Result<String, String> {
    match find_block(conf, profile)? {
        Some((start, end, _, _)) => {
            let mut s = conf[..start].to_owned();
            if let Some(b) = block {
                s.push_str(b);
            } else if s.ends_with("\n\n") {
                s.pop();
            }
            s.push_str(&conf[end..]);
            Ok(s)
        }
        None => {
            let mut s = conf.to_owned();
            if let Some(b) = block {
                if !s.ends_with('\n') && !s.is_empty() {
                    s.push('\n');
                }
                s.push('\n');
                s.push_str(b);
            }
            Ok(s)
        }
    }
}

/// The configuration `text` would make, checked as a start checks it.
///
/// # Errors
///
/// Why a start would refuse it.
pub fn check_text(text: &str) -> Result<wasp_core::suite::config::Config, String> {
    let config = wasp_core::suite::config::Config::from_text(text)
        .map_err(|e| format!("the new wasp.conf: {e}"))?;
    crate::check_config(&config).map_err(|e| format!("the new wasp.conf: {e}"))?;
    crate::hosts::HostProfiles::from_config(&config)
        .map_err(|e| format!("the new wasp.conf: {e}"))?;
    Ok(config)
}

#[cfg(unix)]
pub use unix::command;

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        Bundle, Manifest, Setting, Version, block_settings, check_text, find_block, keep_notes,
        merge, migrate, name_ok, put_block, quoted, render_block, take_tables, trusted,
    };
    use crate::install::unix as host;

    /// How long the sites get to answer after a restart.
    const WAIT: Duration = Duration::from_secs(90);

    struct Args {
        words: Vec<String>,
        hosts: Vec<String>,
        name: Option<String>,
        admin: Option<String>,
        key: Option<PathBuf>,
        dir: Option<PathBuf>,
        service: Option<String>,
        check: bool,
    }

    fn args(raw: &[String]) -> Result<Args, String> {
        let mut a = Args {
            words: Vec::new(),
            hosts: Vec::new(),
            name: None,
            admin: None,
            key: None,
            dir: None,
            service: None,
            check: false,
        };
        let mut it = raw.iter();
        while let Some(x) = it.next() {
            let mut value = || {
                it.next()
                    .cloned()
                    .ok_or_else(|| format!("{x} needs a value"))
            };
            match x.as_str() {
                "--host" => a.hosts.push(value()?.to_ascii_lowercase()),
                "--name" => a.name = Some(value()?),
                "--admin" => a.admin = Some(value()?.trim().to_lowercase()),
                "--key" => a.key = Some(PathBuf::from(value()?)),
                "--dir" => a.dir = Some(PathBuf::from(value()?)),
                "--service" => a.service = Some(value()?),
                "--check" => a.check = true,
                s if s.starts_with('-') => return Err(format!("unknown option {s}")),
                s => a.words.push(s.to_owned()),
            }
        }
        Ok(a)
    }

    const USAGE: &str = "usage: wasp app key <seed file>
       wasp app pack <source folder> <out.wasp> --key <seed file>
       wasp app install <app.wasp> --host <name> [--host <name>...] [--name <profile>] [--admin <email>]
       wasp app upgrade <app.wasp> [--name <profile>]
       wasp app adopt <app.wasp> [--name <profile>] [--check]
       wasp app remove <profile>
       wasp app list
  (install, upgrade, remove, list: [--dir <application folder>] [--service <systemd unit>])";

    /// `wasp app ...`.
    ///
    /// # Errors
    ///
    /// What stopped it; a failed restart puts the previous state back
    /// first.
    pub fn command(raw: &[String]) -> Result<String, String> {
        let a = args(raw)?;
        match a.words.first().map(String::as_str) {
            Some("key") => key(&a),
            Some("pack") => pack(&a),
            Some("install") => install(&a),
            Some("upgrade") => upgrade(&a),
            Some("adopt") => adopt(&a),
            Some("remove") => remove(&a),
            Some("list") => list(&a),
            _ => Err(USAGE.to_owned()),
        }
    }

    fn key(a: &Args) -> Result<String, String> {
        let path = PathBuf::from(a.words.get(1).ok_or(USAGE)?);
        if path.exists() {
            return Err(format!(
                "{} is there already: never overwritten",
                path.display()
            ));
        }
        let (seed, public) = super::new_key()?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode_600()
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        std::io::Write::write_all(&mut f, format!("{seed}\n").as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(format!(
            "signing key written to {} (only you may read it; keep a copy offline).\npublic key: {public}\nA site trusts its bundles with apps.keys = [\"{public}\"]",
            path.display()
        ))
    }

    trait Mode600 {
        fn mode_600(&mut self) -> &mut Self;
    }

    impl Mode600 for fs::OpenOptions {
        fn mode_600(&mut self) -> &mut Self {
            std::os::unix::fs::OpenOptionsExt::mode(self, 0o600)
        }
    }

    /// The new admin's password: `WASP_NEW_PASSWORD`, else typed twice,
    /// hidden.
    fn password_for(email: &str) -> Result<String, String> {
        if let Ok(p) = std::env::var("WASP_NEW_PASSWORD") {
            return Ok(p);
        }
        let first = crate::install::read_hidden(&format!("Password for {email}: "))?;
        if first.is_empty() {
            return Err("no password given".to_owned());
        }
        if crate::install::read_hidden("The same again: ")? != first {
            return Err("the two did not match".to_owned());
        }
        Ok(first)
    }

    fn read_seed(path: &Path) -> Result<[u8; 32], String> {
        let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "{} may be read by other accounts (mode {:o}): chmod 600 it",
                path.display(),
                meta.mode() & 0o777
            ));
        }
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        super::unhex::<32>(&text).ok_or_else(|| format!("{}: not a signing key", path.display()))
    }

    fn pack(a: &Args) -> Result<String, String> {
        let (Some(folder), Some(out)) = (a.words.get(1), a.words.get(2)) else {
            return Err(USAGE.to_owned());
        };
        let seed = read_seed(
            a.key
                .as_deref()
                .ok_or("--key <seed file> is needed to sign")?,
        )?;
        let (bytes, m) = super::pack(Path::new(folder), &seed)?;
        let out = Path::new(out);
        if out.exists() {
            return Err(format!("{} is there already", out.display()));
        }
        fs::write(out, &bytes).map_err(|e| format!("{}: {e}", out.display()))?;
        Ok(format!(
            "{} {} ({} files, {} bytes) signed into {}",
            m.name,
            m.version,
            m.files.len(),
            bytes.len(),
            out.display()
        ))
    }

    /// The install the command works on.
    struct Site {
        dir: PathBuf,
        conf: PathBuf,
        text: String,
        config: wasp_core::suite::config::Config,
        service: Option<String>,
        owner: fs::Metadata,
    }

    fn site(a: &Args) -> Result<Site, String> {
        let dir = match &a.dir {
            Some(d) => d.clone(),
            None => std::env::current_exe()
                .map_err(|e| e.to_string())?
                .parent()
                .ok_or("no application folder")?
                .to_path_buf(),
        };
        let dir = fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let conf = host::config_of(&dir);
        let text = fs::read_to_string(&conf).map_err(|e| format!("{}: {e}", conf.display()))?;
        let config = host::read_config(&conf)?;
        let service = host::service_of(&dir, a.service.clone());
        let owner = fs::metadata(&dir).map_err(|e| e.to_string())?;
        Ok(Site {
            dir,
            conf,
            text,
            config,
            service,
            owner,
        })
    }

    impl Site {
        fn apps(&self) -> PathBuf {
            self.dir.join("apps")
        }

        /// Writes the configuration as it was owned and moded.
        fn write_conf(&self, text: &str) -> Result<(), String> {
            let meta = fs::metadata(&self.conf).map_err(|e| e.to_string())?;
            let tmp = self.conf.with_extension("wasp-new");
            fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(meta.mode() & 0o777))
                .map_err(|e| e.to_string())?;
            host::own(&tmp, meta.uid(), meta.gid())?;
            fs::rename(&tmp, &self.conf).map_err(|e| format!("{}: {e}", self.conf.display()))
        }

        /// Restarts and checks the sites `names`; on failure, `undo`, then
        /// restarts again.
        fn restart_or(
            &self,
            names: &[String],
            undo: impl FnOnce() -> Result<(), String>,
        ) -> Result<String, String> {
            let listen = self.service.as_ref().map(|_| host::listen_of(&self.config));
            let done = host::restart(&self.dir, self.service.as_deref()).and_then(|how| {
                let failing = host::check_sites(names, listen.as_deref(), WAIT);
                if failing.is_empty() {
                    Ok(how)
                } else {
                    Err(format!(
                        "not answering after the restart: {}",
                        host::said(&failing)
                    ))
                }
            });
            match done {
                Ok(how) => Ok(how),
                Err(why) => {
                    crate::errln!("failed    {why}; putting it back as it was");
                    match undo().and_then(|()| host::restart(&self.dir, self.service.as_deref())) {
                        Ok(_) => {
                            let failing = host::check_sites(names, listen.as_deref(), WAIT);
                            if failing.is_empty() {
                                Err(format!("{why}. It is back as it was, and serving."))
                            } else {
                                Err(format!(
                                    "{why}. It is back as it was, but {} still do not answer",
                                    host::said(&failing)
                                ))
                            }
                        }
                        Err(e) => Err(format!("{why}. Putting it back failed too: {e}")),
                    }
                }
            }
        }

        /// Puts a bundle's files in `apps/<profile>.wasp-new`, owned like
        /// the application folder, readable by the site.
        fn stage(&self, profile: &str, b: &Bundle) -> Result<PathBuf, String> {
            let apps = self.apps();
            fs::create_dir_all(&apps).map_err(|e| format!("{}: {e}", apps.display()))?;
            host::chmod(&apps, 0o755)?;
            host::own(&apps, self.owner.uid(), self.owner.gid())?;
            let new = apps.join(format!("{profile}.wasp-new"));
            host::remove(&new)?;
            for (path, data) in b
                .files
                .iter()
                .map(|(p, d)| (p.as_str(), d.as_slice()))
                .chain([
                    ("manifest", b.manifest_text.as_bytes()),
                    ("signature", b.signature.as_bytes()),
                ])
            {
                let target = new.join(path);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
                }
                fs::write(&target, data).map_err(|e| format!("{}: {e}", target.display()))?;
                host::chmod(&target, 0o644)?;
            }
            set_dirs(&new)?;
            host::own_tree(&new, self.owner.uid(), self.owner.gid())?;
            Ok(new)
        }
    }

    fn set_dirs(dir: &Path) -> Result<(), String> {
        host::chmod(dir, 0o755)?;
        for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let p = e.map_err(|e| e.to_string())?.path();
            if p.is_dir() {
                set_dirs(&p)?;
            }
        }
        Ok(())
    }

    fn open_bundle(path: &str, s: &Site) -> Result<Bundle, String> {
        let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let b = Bundle::open(&bytes, &trusted(&s.config)?)?;
        if let Some(needs) = b.manifest.needs
            && Version::wasp() < needs
        {
            return Err(format!(
                "{} {} needs wasp {needs} or newer; this is {}: upgrade wasp first",
                b.manifest.name,
                b.manifest.version,
                Version::wasp()
            ));
        }
        crate::outln!(
            "checked   {} {}: signed by {}, {} files match",
            b.manifest.name,
            b.manifest.version,
            super::hex(&b.signer),
            b.files.len()
        );
        Ok(b)
    }

    fn install(a: &Args) -> Result<String, String> {
        let path = a.words.get(1).ok_or(USAGE)?;
        let s = site(a)?;
        let b = open_bundle(path, &s)?;
        let profile = a.name.clone().unwrap_or_else(|| b.manifest.name.clone());
        if !name_ok(&profile) {
            return Err(format!(
                "`{profile}` is not a profile name (lower case letters, digits, `-`)"
            ));
        }
        if a.hosts.is_empty() {
            return Err("--host <name> is needed: the names the app answers on".to_owned());
        }
        let folder = s.apps().join(&profile);
        if find_block(&s.text, &profile)?.is_some() || folder.exists() {
            return Err(format!(
                "{profile} is installed already: `wasp app upgrade` updates it"
            ));
        }
        if s.config.contains(&format!("host.{profile}")) {
            return Err(format!(
                "wasp.conf has a [host.{profile}] of its own: install with --name <another profile>, or take it out first"
            ));
        }
        let settings = b.settings();
        let realm = settings
            .iter()
            .find(|x| x.section.is_empty() && x.key == "realm")
            .map(|x| x.value.trim_matches('"').to_owned());
        // The admin's password, read now: nothing has changed yet.
        let admin = match &a.admin {
            None => None,
            Some(email) => {
                let realm = realm.clone().filter(|r| r != "shared").ok_or(
                    "--admin is for an app with a realm of its own; this one signs in with the site's accounts",
                )?;
                let password = password_for(email)?;
                Some((email.clone(), realm, password))
            }
        };

        // The profile's block: the installer's keys, then the bundle's.
        let mut installer = vec![
            Setting {
                section: String::new(),
                key: "hosts".to_owned(),
                value: format!(
                    "[{}]",
                    a.hosts
                        .iter()
                        .map(|h| quoted(h))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            },
            Setting {
                section: String::new(),
                key: "theme".to_owned(),
                value: quoted(
                    &folder
                        .join("themes")
                        .join(&b.manifest.theme)
                        .to_string_lossy(),
                ),
            },
        ];
        if b.files.keys().any(|p| p.starts_with("seeds/")) {
            installer.push(Setting {
                section: String::new(),
                key: "seeds".to_owned(),
                value: quoted(&folder.join("seeds").to_string_lossy()),
            });
        }
        let mut text = s.text.clone();
        // A site of one profile from [site] gets that profile written out
        // first, so adding the app does not take its names away.
        if crate::hosts::HostProfiles::from_config(&s.config)?.is_none() {
            let names: Vec<String> = s
                .config
                .get::<Vec<String>>("site.hosts")
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            if names.is_empty() {
                return Err("this site answers any name ([site] with no hosts): give it a host profile first ([host.main] with its hosts), then install the app".to_owned());
            }
            if s.config.contains("host.main") || profile == "main" {
                return Err("install with --name <profile>: `main` is the site's own".to_owned());
            }
            text.push_str(&format!(
                "\n# The site's own names, as [site] served them before an app was added.\n[host.main]\nhosts = [{}]\ncontent = \"{}\"\n",
                names.iter().map(|h| quoted(h)).collect::<Vec<_>>().join(", "),
                crate::DEFAULT_CONTENT
            ));
        }
        let block = render_block(
            &profile,
            &b.manifest.name,
            b.manifest.version,
            &installer,
            &settings,
        );
        let new_text = put_block(&text, &profile, Some(&block))?;
        let new_config = check_text(&new_text)?;
        crate::outln!(
            "checked   wasp.conf with [host.{profile}] for {}",
            a.hosts.join(", ")
        );

        let staged = s.stage(&profile, &b)?;
        fs::rename(&staged, &folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        s.write_conf(&new_text)?;
        crate::outln!(
            "put in    {} and [host.{profile}] in wasp.conf",
            folder.display()
        );

        let names = host::site_names(&s.config);
        let old_text = s.text.clone();
        let how = s.restart_or(&names, || {
            s.write_conf(&old_text)?;
            host::remove(&folder)
        })?;
        crate::outln!("restarted {how}; {} answer", names.join(", "));
        let mut said = format!(
            "{} {} installed as [host.{profile}] on {}",
            b.manifest.name,
            b.manifest.version,
            a.hosts.join(", ")
        );
        host::audit(
            &host::data_of(&s.dir),
            "app_installed",
            &format!("{profile} {} {}", b.manifest.name, b.manifest.version),
        );
        let fresh = Site {
            text: new_text,
            config: new_config,
            ..s
        };
        if let Some((email, realm, password)) = admin {
            add_admin(&fresh, &profile, &email, &realm, &password)?;
            said.push_str(&format!("; {email} is its admin"));
        }
        Ok(said)
    }

    /// Makes `email` the admin of `realm` through the running site's admin
    /// socket, and its boot account from the next start.
    fn add_admin(
        s: &Site,
        profile: &str,
        email: &str,
        realm: &str,
        password: &str,
    ) -> Result<(), String> {
        let socket = crate::admin_socket::path(&s.config)?
            .ok_or("admin.socket is off: make the admin with the admin page")?;
        let socket = if socket.is_relative() {
            s.dir.join(socket)
        } else {
            socket
        };
        let request =
            crate::admin_socket::add_request(email, "", Some("admin"), Some(realm), password);
        match crate::admin_socket::ask(&socket, &request) {
            Some((true, _)) => {}
            Some((false, why)) => return Err(format!("the app is installed, but its admin was not made: {why}")),
            None => return Err("the app is installed, but the site's admin socket did not answer: make its admin with `wasp account add`".to_owned()),
        }
        let (start, end, app, version) =
            find_block(&s.text, profile)?.ok_or("the block went away")?;
        let (mut installer, settings) = block_settings(&s.text[start..end], profile)?;
        installer.retain(|x| x.key != "admin");
        installer.push(Setting {
            section: String::new(),
            key: "admin".to_owned(),
            value: quoted(email),
        });
        let text = put_block(
            &s.text,
            profile,
            Some(&keep_notes(
                &s.text[start..end],
                &render_block(profile, &app, version, &installer, &settings),
            )),
        )?;
        check_text(&text)?;
        s.write_conf(&text)
    }

    fn installed(
        s: &Site,
        profile: &str,
    ) -> Result<(usize, usize, String, Version, Bundle), String> {
        let (start, end, app, version) = find_block(&s.text, profile)?
            .ok_or_else(|| format!("{profile} is not an installed app (`wasp app list`)"))?;
        let folder = s.apps().join(profile);
        let read = |name: &str| {
            fs::read_to_string(folder.join(name))
                .map_err(|e| format!("{}: {e}", folder.join(name).display()))
        };
        let manifest = Manifest::parse(&read("manifest")?, true)?;
        let mut files = std::collections::BTreeMap::new();
        for path in manifest.files.keys() {
            files.insert(
                path.clone(),
                fs::read(folder.join(path)).map_err(|e| format!("{path}: {e}"))?,
            );
        }
        let signature = read("signature")?;
        let signer = super::unhex::<32>(signature.split_whitespace().nth(1).unwrap_or_default())
            .unwrap_or([0; 32]);
        let old = Bundle {
            manifest,
            signer,
            manifest_text: String::new(),
            signature,
            files,
        };
        Ok((start, end, app, version, old))
    }

    fn upgrade(a: &Args) -> Result<String, String> {
        let path = a.words.get(1).ok_or(USAGE)?;
        let s = site(a)?;
        let b = open_bundle(path, &s)?;
        let profile = a.name.clone().unwrap_or_else(|| b.manifest.name.clone());
        let (start, end, app, version, old) = installed(&s, &profile)?;
        if app != b.manifest.name {
            return Err(format!(
                "[host.{profile}] runs {app}, not {}",
                b.manifest.name
            ));
        }
        if b.manifest.version <= version {
            return Err(format!(
                "{profile} runs {app} {version} already; this bundle is {}",
                b.manifest.version
            ));
        }
        let (installer, mut current) = block_settings(&s.text[start..end], &profile)?;
        let mut old_settings = old.settings();
        for (v, m) in b.migrations_from(version) {
            migrate(&mut current, &m).map_err(|e| format!("migrations/{v}.txt: {e}"))?;
            migrate(&mut old_settings, &m).map_err(|e| format!("migrations/{v}.txt: {e}"))?;
        }
        let settings = merge(&old_settings, &current, &b.settings());
        let folder = s.apps().join(&profile);
        let mut installer = installer;
        // The theme and seeds follow the new bundle.
        for x in &mut installer {
            if x.key == "theme" {
                x.value = quoted(
                    &folder
                        .join("themes")
                        .join(&b.manifest.theme)
                        .to_string_lossy(),
                );
            }
        }
        installer.retain(|x| x.key != "seeds");
        if b.files.keys().any(|p| p.starts_with("seeds/")) {
            installer.push(Setting {
                section: String::new(),
                key: "seeds".to_owned(),
                value: quoted(&folder.join("seeds").to_string_lossy()),
            });
        }
        let block = keep_notes(
            &s.text[start..end],
            &render_block(&profile, &app, b.manifest.version, &installer, &settings),
        );
        let new_text = put_block(&s.text, &profile, Some(&block))?;
        check_text(&new_text)?;
        crate::outln!(
            "checked   wasp.conf for {app} {}; changed values kept",
            b.manifest.version
        );

        let staged = s.stage(&profile, &b)?;
        let previous = s.apps().join(format!("{profile}.previous"));
        host::remove(&previous)?;
        fs::rename(&folder, &previous).map_err(|e| format!("{}: {e}", folder.display()))?;
        fs::rename(&staged, &folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        s.write_conf(&new_text)?;
        crate::outln!(
            "put in    {app} {} (the previous in {})",
            b.manifest.version,
            previous.display()
        );

        let names = host::site_names(&s.config);
        let old_text = s.text.clone();
        let restarted = std::time::SystemTime::now();
        let how = s.restart_or(&names, || {
            s.write_conf(&old_text)?;
            host::remove(&folder)?;
            fs::rename(&previous, &folder).map_err(|e| e.to_string())
        })?;
        // The site's pages from the app: which followed it, which were kept.
        // The site writes this in its own data folder, which a site under
        // an application server finds as its user does (path-lib's rules).
        let report = format!("{profile}.seed-report");
        let seeded = data_folders(&s.dir)
            .into_iter()
            .map(|d| d.join("apps").join(&report))
            .find(|p| {
                fs::metadata(p)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t >= restarted)
            });
        if let Some(seeded) = seeded {
            for line in fs::read_to_string(&seeded).unwrap_or_default().lines() {
                match line.split_once(' ') {
                    Some(("updated", slug)) => {
                        crate::outln!("updated   page {slug}: no one had changed it");
                    }
                    Some(("kept", slug)) => crate::outln!("kept      your edited page: {slug}"),
                    _ => {}
                }
            }
        }
        host::audit(
            &host::data_of(&s.dir),
            "app_upgraded",
            &format!("{profile} {app} {version} {}", b.manifest.version),
        );
        Ok(format!(
            "{profile}: {app} {version} to {} ({how}); {} answer",
            b.manifest.version,
            names.join(", ")
        ))
    }

    /// Where a site of this install may keep its data: `WASP_DATA_DIR`, the
    /// user's data folder (`$XDG_DATA_HOME/wasp`, `~/.local/share/wasp`),
    /// then the install's own.
    fn data_folders(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let set = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        if let Some(d) = set("WASP_DATA_DIR") {
            out.push(d);
        }
        match set("XDG_DATA_HOME") {
            Some(x) => out.push(x.join("wasp")),
            None => {
                if let Some(home) = set("HOME") {
                    out.push(home.join(".local/share/wasp"));
                }
            }
        }
        out.push(host::data_of(dir));
        out
    }

    /// Puts a profile written by hand under an app: its tables become the
    /// app's block, every value as it was (the theme apart, which becomes
    /// the bundle's), and the bundle goes in `apps/<profile>` as an install
    /// puts it. Its realm, accounts and content are not touched. From then
    /// on, `upgrade` keeps every value that differs from this bundle's.
    fn adopt(a: &Args) -> Result<String, String> {
        let path = a.words.get(1).ok_or(USAGE)?;
        let s = site(a)?;
        let b = open_bundle(path, &s)?;
        let profile = a.name.clone().unwrap_or_else(|| b.manifest.name.clone());
        if !name_ok(&profile) {
            return Err(format!(
                "`{profile}` is not a profile name (lower case letters, digits, `-`)"
            ));
        }
        let folder = s.apps().join(&profile);
        if folder.exists() {
            return Err(format!(
                "{} is there already: `wasp app upgrade` updates an installed app",
                folder.display()
            ));
        }
        let (rest, tables, at) = take_tables(&s.text, &profile)?.ok_or_else(|| {
            format!(
                "wasp.conf has no [host.{profile}] to adopt: `wasp app install` puts in a new one"
            )
        })?;
        let (mut installer, settings) = block_settings(&tables, &profile)?;
        if !installer.iter().any(|x| x.key == "hosts") {
            return Err(format!(
                "[host.{profile}] has no hosts: give it the names it answers on first"
            ));
        }
        let theme = Setting {
            section: String::new(),
            key: "theme".to_owned(),
            value: quoted(
                &folder
                    .join("themes")
                    .join(&b.manifest.theme)
                    .to_string_lossy(),
            ),
        };
        let was = installer
            .iter()
            .find(|x| x.key == "theme")
            .map(|x| x.value.clone());
        installer.retain(|x| x.key != "theme" && x.key != "seeds");
        installer.push(theme);
        if b.files.keys().any(|p| p.starts_with("seeds/")) {
            installer.push(Setting {
                section: String::new(),
                key: "seeds".to_owned(),
                value: quoted(&folder.join("seeds").to_string_lossy()),
            });
        }
        let block = keep_notes(
            &tables,
            &render_block(
                &profile,
                &b.manifest.name,
                b.manifest.version,
                &installer,
                &settings,
            ),
        );
        let mut new_text = rest[..at].to_owned();
        if !new_text.is_empty() && !new_text.ends_with("\n\n") {
            if !new_text.ends_with('\n') {
                new_text.push('\n');
            }
            new_text.push('\n');
        }
        new_text.push_str(&block);
        let after = &rest[at..];
        if !after.is_empty() && !after.starts_with('\n') {
            new_text.push('\n');
        }
        new_text.push_str(after);
        check_text(&new_text)?;
        // The block holds every value the tables did (the theme apart).
        let (_, kept) = block_settings(&block, &profile)?;
        if kept.len() != settings.len()
            || kept
                .iter()
                .zip(&settings)
                .any(|(x, y)| x.path() != y.path() || x.value != y.value)
        {
            return Err("the block would not hold the same values: nothing changed".to_owned());
        }
        crate::outln!(
            "checked   wasp.conf with [host.{profile}] as {} {}: {} values kept, the theme from the bundle (was {})",
            b.manifest.name,
            b.manifest.version,
            settings.len() + installer.len() - 1,
            was.as_deref().unwrap_or("not set")
        );
        if a.check {
            return Ok(format!(
                "--check: nothing changed. The block would be:\n{block}"
            ));
        }

        let staged = s.stage(&profile, &b)?;
        fs::rename(&staged, &folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        s.write_conf(&new_text)?;
        crate::outln!(
            "put in    {} and the block for [host.{profile}] in wasp.conf",
            folder.display()
        );
        let names = host::site_names(&s.config);
        let old_text = s.text.clone();
        let how = s.restart_or(&names, || {
            s.write_conf(&old_text)?;
            host::remove(&folder)
        })?;
        host::audit(
            &host::data_of(&s.dir),
            "app_adopted",
            &format!("{profile} {} {}", b.manifest.name, b.manifest.version),
        );
        Ok(format!(
            "[host.{profile}] is now {} {} ({how}); {} answer",
            b.manifest.name,
            b.manifest.version,
            names.join(", ")
        ))
    }

    fn remove(a: &Args) -> Result<String, String> {
        let profile = a.words.get(1).ok_or(USAGE)?.clone();
        let s = site(a)?;
        let (_, _, app, version, _) = installed(&s, &profile)?;
        let new_text = put_block(&s.text, &profile, None)?;
        check_text(&new_text)?;
        s.write_conf(&new_text)?;
        let names: Vec<String> = host::site_names(&s.config)
            .into_iter()
            .filter(|n| {
                s.config
                    .get::<Vec<String>>(&format!("host.{profile}.hosts"))
                    .ok()
                    .flatten()
                    .is_none_or(|h| !h.contains(n))
            })
            .collect();
        let old_text = s.text.clone();
        let how = s.restart_or(&names, || s.write_conf(&old_text))?;
        let folder = s.apps().join(&profile);
        let kept = s.apps().join(format!("{profile}.removed"));
        host::remove(&kept)?;
        fs::rename(&folder, &kept).map_err(|e| e.to_string())?;
        host::remove(&s.apps().join(format!("{profile}.previous")))?;
        host::audit(
            &host::data_of(&s.dir),
            "app_removed",
            &format!("{profile} {app} {version}"),
        );
        Ok(format!(
            "{profile} ({app} {version}) removed ({how}); its files are in {} until the next removal, and its accounts and content stay in the database",
            kept.display()
        ))
    }

    fn list(a: &Args) -> Result<String, String> {
        let s = site(a)?;
        let mut out = Vec::new();
        for profile in s.config.keys("host") {
            if let Some((_, _, app, version)) = find_block(&s.text, profile)? {
                let hosts = s
                    .config
                    .get::<Vec<String>>(&format!("host.{profile}.hosts"))
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let signer = fs::read_to_string(s.apps().join(profile).join("signature"))
                    .ok()
                    .and_then(|t| t.split_whitespace().nth(1).map(str::to_owned))
                    .unwrap_or_else(|| "?".to_owned());
                out.push(format!(
                    "{profile}  {app} {version}  {}  signed by {signer}",
                    hosts.join(", ")
                ));
            }
        }
        if out.is_empty() {
            Ok("no apps installed".to_owned())
        } else {
            Ok(out.join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; 32] {
        [7u8; 32]
    }

    #[test]
    fn hand_written_tables_are_taken_out_wherever_they_are() {
        let conf = "[site]\nname = \"x\"\n\n[host.main]\nhosts = [\"a.test\"]\n\n[host.chat]\nhosts = [\"c.test\"]\nrealm = \"chat\"\n# inside\nregister = true\n\n[host.chat.chat]\nlobby = \"L\"\n\n# About the content store.\n[content]\nstore = \"nex\"\n\n[host.chat.account]\navatar = true\n";
        let (rest, tables, at) = take_tables(conf, "chat").expect("ok").expect("found");
        assert_eq!(
            rest,
            "[site]\nname = \"x\"\n\n[host.main]\nhosts = [\"a.test\"]\n\n\n# About the content store.\n[content]\nstore = \"nex\"\n\n"
        );
        assert_eq!(&rest[at..at + 9], "\n# About ");
        assert_eq!(
            tables,
            "[host.chat]\nhosts = [\"c.test\"]\nrealm = \"chat\"\n# inside\nregister = true\n\n[host.chat.chat]\nlobby = \"L\"\n[host.chat.account]\navatar = true\n"
        );
        let (installer, settings) = block_settings(&tables, "chat").expect("settings");
        assert_eq!(installer.len(), 1);
        assert_eq!(settings.len(), 4);
        // [host.chatter] is someone else's.
        assert!(
            take_tables("[host.chatter]\nhosts = []\n", "chat")
                .expect("ok")
                .is_none()
        );
        assert!(take_tables("[[host.chat.x]]\na = 1\n", "chat").is_err());
        let block = "# >>> app chat chat 1.0.0: x\n[host.chat]\n# <<< app chat\n";
        assert!(take_tables(block, "chat").is_err());
    }

    fn public() -> [u8; 32] {
        crypt_io::sign::Ed25519SigningKey::from_seed(&seed())
            .expect("key")
            .public_key()
    }

    fn source(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        for (p, t) in [
            (
                "app",
                "name chat\nversion 1.0.0\ntitle A chat\ntheme chat\n",
            ),
            ("themes/chat/pages/home.html", "<p>hi</p>"),
            (
                "config/host.toml",
                "realm = \"chat\"\nregister = true\n\n[chat]\nlobby = \"The lobby\"\n",
            ),
            ("seeds/pages/about.md", "title: About\n\nHello."),
            ("migrations/1.1.0.txt", "rename chat.lobby chat.room\n"),
        ] {
            let path = dir.join(p);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, t).expect("write");
        }
    }

    #[test]
    fn a_packed_bundle_opens_and_a_changed_one_does_not() {
        let dir = std::env::temp_dir().join(format!("wasp-app-{}", std::process::id()));
        source(&dir);
        let (bytes, m) = pack(&dir, &seed()).expect("pack");
        assert_eq!((m.name.as_str(), m.version), ("chat", Version(1, 0, 0)));
        let b = Bundle::open(&bytes, &[public()]).expect("open");
        assert_eq!(b.signer, public());
        assert_eq!(b.settings().len(), 3);
        assert_eq!(b.migrations_from(Version(0, 9, 0)).len(), 0);

        // Nobody trusts the key: refused.
        let e = Bundle::open(&bytes, &[[1u8; 32]]).expect_err("untrusted");
        assert!(e.contains("does not trust"), "{e}");

        // One byte of a file changed: refused.
        let mut evil = bytes.clone();
        let at = evil
            .windows(9)
            .position(|w| w == b"<p>hi</p>")
            .expect("found");
        evil[at + 3] = b'X';
        let e = Bundle::open(&evil, &[public()]).expect_err("tampered");
        assert!(
            e.contains("does not match") || e.contains("checksum"),
            "{e}"
        );

        // The manifest changed (a file added to it): the signature fails.
        let mut files = tar_read(&bytes).expect("read");
        let m = files
            .iter_mut()
            .find(|(p, _)| p == "manifest")
            .expect("manifest");
        m.1.extend_from_slice(b"file 00 themes/chat/x\n");
        let e = Bundle::open(&tar_write(&files).expect("tar"), &[public()]).expect_err("signature");
        assert!(e.contains("signature"), "{e}");

        // A file the manifest doesn't list: refused.
        let mut files = tar_read(&bytes).expect("read");
        files.push(("themes/chat/extra.html".into(), b"x".to_vec()));
        let e = Bundle::open(&tar_write(&files).expect("tar"), &[public()]).expect_err("extra");
        assert!(e.contains("not in its manifest"), "{e}");

        // No signature: refused.
        let files: Vec<_> = tar_read(&bytes)
            .expect("read")
            .into_iter()
            .filter(|(p, _)| p != "signature")
            .collect();
        let e = Bundle::open(&tar_write(&files).expect("tar"), &[public()]).expect_err("unsigned");
        assert!(e.contains("not signed"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paths_a_bundle_may_not_hold_are_refused() {
        for bad in [
            "../etc/passwd",
            "/etc/passwd",
            "themes/other/x.html",
            "themes/chat/../../x",
            "themes/chat/.hidden",
            "bin/run.sh",
            "seeds/pages/x.html",
            "migrations/next.txt",
            "config/other.toml",
        ] {
            assert!(!path_ok(bad, "chat"), "{bad}");
        }
        for good in [
            "themes/chat/pages/home.html",
            "config/host.toml",
            "seeds/posts/hello.md",
            "migrations/1.2.0.txt",
        ] {
            assert!(path_ok(good, "chat"), "{good}");
        }
    }

    #[test]
    fn a_link_in_the_tar_is_refused() {
        let mut bytes = tar_write(&[("themes/chat/a".into(), b"x".to_vec())]).expect("tar");
        bytes[156] = b'2';
        let sum: u32 = bytes[..512]
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u32::from(b)
                }
            })
            .sum();
        bytes[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        assert!(tar_read(&bytes).expect_err("link").contains("plain files"));
    }

    #[test]
    fn a_fragment_takes_one_line_values_and_never_installer_keys() {
        assert!(fragment("hosts = [\"evil.example\"]").is_err());
        assert!(fragment("theme = \"/etc\"").is_err());
        assert!(fragment("names = [\n\"a\"]").is_err());
        assert!(fragment("[chat]\nlobby = \"x\"\nlobby = \"y\"").is_err());
        assert!(fragment("[a b]\nx = 1").is_err());
        let s = fragment("register = true\n[account.fields.about]\nlabel = \"About\"").expect("ok");
        assert_eq!(s[1].section, "account.fields.about");
    }

    #[test]
    fn an_upgrade_keeps_what_the_operator_changed_and_migrates_it() {
        let old =
            fragment("register = true\nname = \"Chat\"\n[chat]\nlobby = \"The lobby\"\nold = 1")
                .expect("old");
        let new = fragment("register = true\nname = \"Chat 2\"\n[chat]\nroom = \"Lobby\"\nnew = 2")
            .expect("new");
        // The operator turned sign-up off and renamed the lobby; the name
        // they left alone.
        let mut current =
            fragment("register = false\nname = \"Chat\"\n[chat]\nlobby = \"Main hall\"\nold = 1")
                .expect("current");
        let mut old_m = old.clone();
        let m = "rename chat.lobby chat.room\nremove chat.old\n";
        migrate(&mut current, m).expect("migrate");
        migrate(&mut old_m, m).expect("migrate");
        let out = merge(&old_m, &current, &new);
        let get = |p: &str| out.iter().find(|s| s.path() == p).map(|s| s.value.as_str());
        assert_eq!(get("register"), Some("false"));
        assert_eq!(get("name"), Some("\"Chat 2\""));
        assert_eq!(get("chat.room"), Some("\"Main hall\""));
        assert_eq!(get("chat.new"), Some("2"));
        assert_eq!(get("chat.old"), None);
        assert_eq!(get("chat.lobby"), None);
    }

    #[test]
    fn the_block_goes_in_reads_back_and_comes_out() {
        let conf = "[site]\nname = \"x\"\n";
        let installer = vec![Setting {
            section: String::new(),
            key: "hosts".into(),
            value: "[\"chat.example.com\"]".into(),
        }];
        let settings = fragment("realm = \"chat\"\n[chat]\nlobby = \"L\"").expect("f");
        let block = render_block("chat", "chat", Version(1, 0, 0), &installer, &settings);
        let with = put_block(conf, "chat", Some(&block)).expect("put");
        let (start, end, app, v) = find_block(&with, "chat").expect("find").expect("found");
        assert_eq!((app.as_str(), v), ("chat", Version(1, 0, 0)));
        let (inst, sets) = block_settings(&with[start..end], "chat").expect("read");
        assert_eq!(inst, installer);
        assert_eq!(sets, settings);
        assert_eq!(put_block(&with, "chat", None).expect("out"), conf);
        // An operator's table that is not the profile's, inside the block:
        // refused rather than lost.
        let broken = with.replace("[host.chat.chat]", "[gateway]");
        let (start, end, _, _) = find_block(&broken, "chat").expect("find").expect("found");
        assert!(block_settings(&broken[start..end], "chat").is_err());
    }

    #[test]
    fn a_note_above_a_value_survives_the_block_being_written_again() {
        let installer = vec![Setting {
            section: String::new(),
            key: "hosts".into(),
            value: "[\"chat.example.com\"]".into(),
        }];
        let settings = fragment(
            "register = true
register_verify = \"none\"
[chat]
lobby = \"L\"",
        )
        .expect("f");
        let block = render_block("chat", "chat", Version(1, 0, 0), &installer, &settings);
        let noted = block
            .replace(
                "register_verify = \"none\"
",
                "# off until reverse DNS is set
register_verify = \"none\"
",
            )
            .replace(
                "lobby = ",
                "# the first room
# people see
lobby = ",
            );
        assert_ne!(noted, block);
        // Written again at a new version: both notes stay above their keys,
        // the marker lines are not copied.
        let again = keep_notes(
            &noted,
            &render_block("chat", "chat", Version(1, 1, 0), &installer, &settings),
        );
        assert!(again.contains(
            "# off until reverse DNS is set
register_verify = \"none\"
"
        ));
        assert!(again.contains(
            "# the first room
# people see
lobby = \"L\"
"
        ));
        assert_eq!(again.matches("# >>> app").count(), 1);
        assert_eq!(again.matches("# <<< app").count(), 1);
        let (_, sets) = block_settings(&again, "chat").expect("read");
        assert_eq!(sets, settings);
        // A note on a key that went goes too; a blank line ends a note.
        let gone = keep_notes(
            &noted,
            &render_block("chat", "chat", Version(1, 1, 0), &installer, &settings[..1]),
        );
        assert!(!gone.contains("reverse DNS") && !gone.contains("first room"));
        let apart = noted.replace(
            "# off until reverse DNS is set
",
            "# off until reverse DNS is set

",
        );
        assert!(!keep_notes(&apart, &block).contains("reverse DNS"));
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(Version::parse("1.10.0").expect("v") > Version::parse("1.9.9").expect("v"));
        assert!(Version::parse("1.0").is_err());
        assert!(Version::parse("1.0.x").is_err());
    }
}
