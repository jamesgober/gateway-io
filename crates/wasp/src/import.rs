//! Content import: posts and pages from files into the content store,
//! through the same validation and preparation as any save.
//!
//! ```text
//!  <folder>/posts/<slug>.md     a post   (title and date required)
//!  <folder>/pages/<slug>.md     a page   (title required)
//! ```
//!
//! Each file starts with a short header of `key: value` lines, ends the
//! header with a blank line, and the rest is the body: plain text, blank
//! lines between paragraphs (it is escaped, never trusted as HTML).
//!
//! ```text
//! title: Hello from a file
//! date: 2026-11-18
//! summary: One line for the listing.
//! description: The line search results show under the title.
//!
//! The first paragraph.
//!
//! The second.
//! ```
//!
//! The search and sharing fields are header keys too: `seo_title`,
//! `description`, `og_title`, `og_description`, `canonical`, `robots`,
//! `og_image`, `twitter_card`.
//!
//! A declared custom field is a header line too, its name with `f_` in
//! front (`f_author: Ann`); one nothing declares is refused.
//!
//! A file whose slug, header, or fields do not pass is reported and skipped;
//! the rest are saved. An entry with a slug already in the store is
//! replaced.

use std::path::{Path, PathBuf};

use crate::content::{Draft, Entry, FIELD_PREFIX, Kind, Manifest, Meta};

/// The largest file read.
pub const MAX_FILE_BYTES: u64 = 1 << 20;

/// The most files read in one import.
pub const MAX_FILES: usize = 10_000;

/// What an import did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The slugs saved, in the order they were read.
    pub saved: Vec<String>,
    /// The files skipped, with why.
    pub refused: Vec<(String, String)>,
    /// Seeded pages no one had changed, brought up to the app's new
    /// version (seeding only).
    pub updated: Vec<String>,
    /// Seeded pages someone edited, kept as they are though the app has a
    /// new version of them (seeding only).
    pub kept: Vec<String>,
}

/// One file, parsed.
struct Parsed {
    title: String,
    date: String,
    summary: String,
    body: String,
    meta: Meta,
    fields: Vec<(String, String)>,
}

fn parse(text: &str) -> Result<Parsed, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parsed = Parsed {
        title: String::new(),
        date: String::new(),
        summary: String::new(),
        body: String::new(),
        meta: Meta::default(),
        fields: Vec::new(),
    };
    let mut lines = text.lines();
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("header line `{line}` is not `key: value`"));
        };
        let value = value.trim().to_owned();
        match key.trim() {
            "title" => parsed.title = value,
            "date" => parsed.date = value,
            "summary" => parsed.summary = value,
            other if other.starts_with(FIELD_PREFIX) => {
                let name = &other[FIELD_PREFIX.len()..];
                if parsed.fields.iter().any(|(n, _)| n == name) {
                    return Err(format!("header `{other}` is given twice"));
                }
                parsed.fields.push((name.to_owned(), value));
            }
            other => match parsed.meta.get_mut(other) {
                Some(field) => *field = value,
                None => {
                    return Err(format!(
                        "unknown header `{other}` (title, date, summary, {})",
                        Meta::FIELDS.join(", ")
                    ));
                }
            },
        }
    }
    parsed.body = lines.collect::<Vec<_>>().join("\n");
    Ok(parsed)
}

/// Reads `<from>/posts` and `<from>/pages` into `manifest` (and so its
/// store). A missing folder of the two is skipped; `from` itself must exist.
pub fn import_into(manifest: &mut Manifest, from: &Path) -> Result<Report, String> {
    let mut report = Report::default();
    for f in files_of(from, &mut report)? {
        match read(&f.path) {
            Err(e) => report.refused.push((f.shown, e)),
            Ok((_, p)) => match manifest.save(&draft(f.kind, &f.slug, &p)) {
                Ok(()) => report.saved.push(f.slug),
                Err(e) => report.refused.push((f.shown, e.to_string())),
            },
        }
    }
    Ok(report)
}

/// An app's seed content (`[host.<name>] seeds`, a folder as
/// [`import_into`] reads it) into `manifest`. `marker` lists the files
/// seeded before (`pages/<slug>`, then a hash of the page as it was put in
/// and a hash of the file it came from). A new file goes in when its slug is
/// free. A file the app changed replaces its page only when the page is
/// still as it was put in: a page someone edited is kept (and listed in
/// [`Report::kept`]), and one they deleted stays deleted. So edits by hand
/// win and untouched pages follow the app, as the settings do.
///
/// A page seeded before the marker kept hashes counts as untouched when it
/// matches this version's file or the previous version's (`previous`, the
/// seeds of `apps/<name>.previous`); otherwise it is kept.
///
/// # Errors
///
/// When the folder or the marker can't be read or written.
pub fn seed(
    manifest: &mut Manifest,
    from: &Path,
    previous: Option<&Path>,
    marker: &Path,
) -> Result<Report, String> {
    let before = match std::fs::read_to_string(marker) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", marker.display())),
    };
    // id -> (page hash, file hash), or none for a line from before hashes.
    let mut lines: Vec<(String, Option<(String, String)>)> = Vec::new();
    for line in before.lines() {
        let mut w = line.split_whitespace();
        let Some(id) = w.next() else { continue };
        let hashes = match (w.next(), w.next()) {
            (Some(e), Some(f)) => Some((e.to_owned(), f.to_owned())),
            _ => None,
        };
        if !lines.iter().any(|(i, _)| i == id) {
            lines.push((id.to_owned(), hashes));
        }
    }
    let mut report = Report::default();
    let mut changed = false;
    for f in files_of(from, &mut report)? {
        let id = format!("{}/{}", f.folder, f.slug);
        let at = lines.iter().position(|(i, _)| *i == id);
        let now = manifest.get(f.kind, &f.slug);
        if at.is_some() && now.is_none() {
            // Seeded once, deleted since: it stays deleted.
            continue;
        }
        let (bytes, parsed) = match read(&f.path) {
            Ok(x) => x,
            Err(e) => {
                report.refused.push((f.shown, e));
                continue;
            }
        };
        let file = sha_hex(&bytes);
        let d = draft(f.kind, &f.slug, &parsed);
        let fresh = entry_hash(&manifest.prepare(&d));
        let next = match (at.map(|i| lines[i].1.clone()), now) {
            // The site had a page of that slug first: never the app's.
            (None, Some(_)) => ("-".to_owned(), file),
            (None, None) => match manifest.save(&d) {
                Ok(()) => {
                    report.saved.push(f.slug.clone());
                    (fresh, file)
                }
                Err(e) => {
                    report.refused.push((f.shown, e.to_string()));
                    continue;
                }
            },
            (Some(record), Some(entry)) => {
                let current = entry_hash(&entry);
                let untouched = match &record {
                    Some((page, was)) => {
                        if *was == file {
                            continue;
                        }
                        *page == current
                    }
                    None => {
                        current == fresh
                            || previous_hash(previous, &f, manifest).as_deref()
                                == Some(current.as_str())
                    }
                };
                if !untouched {
                    report.kept.push(f.slug.clone());
                    (
                        record.map_or_else(|| "-".to_owned(), |(page, _)| page),
                        file,
                    )
                } else if current == fresh {
                    (current, file)
                } else {
                    match manifest.save(&d) {
                        Ok(()) => {
                            report.updated.push(f.slug.clone());
                            (fresh, file)
                        }
                        Err(e) => {
                            report.refused.push((f.shown, e.to_string()));
                            continue;
                        }
                    }
                }
            }
            (Some(_), None) => continue,
        };
        match at {
            Some(i) => lines[i].1 = Some(next),
            None => lines.push((id, Some(next))),
        }
        changed = true;
    }
    if changed {
        if let Some(parent) = marker.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let mut text = String::new();
        for (id, hashes) in &lines {
            text.push_str(id);
            if let Some((page, file)) = hashes {
                text.push(' ');
                text.push_str(page);
                text.push(' ');
                text.push_str(file);
            }
            text.push('\n');
        }
        // Synced before it takes the old one's place: a marker lost to a
        // power cut would seed again the pages an administrator deleted.
        let tmp = marker.with_extension("seeded-new");
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()
        };
        write().map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, marker).map_err(|e| format!("{}: {e}", marker.display()))?;
        // The rename on disk too: a sync that fails fails the seed, which
        // runs again at the next start.
        #[cfg(unix)]
        if let Some(parent) = marker.parent() {
            std::fs::File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    Ok(report)
}

/// The page the previous version's file of the same name would make, hashed.
fn previous_hash(previous: Option<&Path>, f: &SeedFile, manifest: &Manifest) -> Option<String> {
    let path = previous?.join(f.folder).join(format!("{}.md", f.slug));
    let (_, p) = read(&path).ok()?;
    Some(entry_hash(&manifest.prepare(&draft(f.kind, &f.slug, &p))))
}

fn sha_hex(bytes: &[u8]) -> String {
    crypt_io::hash::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A hash of what a person sees and edits on a page: its title, summary,
/// text, date, search fields and custom fields.
fn entry_hash(e: &Entry) -> String {
    let mut s = String::new();
    for part in [&e.kind, &e.slug, &e.title, &e.summary, &e.text, &e.date] {
        s.push_str(part);
        s.push('\0');
    }
    for name in Meta::FIELDS {
        s.push_str(e.meta.get(name).unwrap_or_default());
        s.push('\0');
    }
    for f in e.all_fields.iter() {
        s.push_str(&f.name);
        s.push('=');
        s.push_str(&f.value);
        s.push('\0');
    }
    sha_hex(s.as_bytes())
}

/// One file of an import, found.
struct SeedFile {
    folder: &'static str,
    kind: Kind,
    slug: String,
    path: PathBuf,
    shown: String,
}

/// The `.md` files of `<from>/posts` and `<from>/pages`, in order. A file
/// whose name is not UTF-8 goes in the report's refusals.
fn files_of(from: &Path, report: &mut Report) -> Result<Vec<SeedFile>, String> {
    if !from.is_dir() {
        return Err(format!("{} is not a folder", from.display()));
    }
    let mut out = Vec::new();
    let mut seen = 0;
    for (folder, kind) in [("posts", Kind::Post), ("pages", Kind::Page)] {
        let dir = from.join(folder);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "md"))
            .collect();
        files.sort();
        for path in files {
            seen += 1;
            if seen > MAX_FILES {
                return Err(format!("more than {MAX_FILES} files"));
            }
            let shown = format!(
                "{folder}/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            match path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) {
                Some(slug) => out.push(SeedFile {
                    folder,
                    kind,
                    slug,
                    path,
                    shown,
                }),
                None => report
                    .refused
                    .push((shown, "the file name is not UTF-8".into())),
            }
        }
    }
    Ok(out)
}

/// One file's bytes and what they say. Never a symbolic link, never over
/// [`MAX_FILE_BYTES`].
fn read(path: &Path) -> Result<(Vec<u8>, Parsed), String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err("symbolic links are not read".into());
        }
        Ok(m) if m.len() > MAX_FILE_BYTES => {
            return Err(format!("over {MAX_FILE_BYTES} bytes"));
        }
        Ok(_) => {}
        Err(e) => return Err(e.to_string()),
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let parsed = parse(std::str::from_utf8(&bytes).map_err(|e| e.to_string())?)?;
    Ok((bytes, parsed))
}

fn draft<'a>(kind: Kind, slug: &'a str, p: &'a Parsed) -> Draft<'a> {
    Draft {
        kind,
        slug,
        title: &p.title,
        summary: &p.summary,
        body: &p.body,
        date: &p.date,
        meta: p.meta.clone(),
        fields: p.fields.clone(),
        publish: crate::content::Publish::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_go_in_once_and_never_over_a_change() {
        use std::sync::Arc;

        use crate::content::{ContentStore, MemoryStore};
        let dir = std::env::temp_dir().join(format!("wasp-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("seeds/pages")).expect("dir");
        std::fs::write(
            dir.join("seeds/pages/about.md"),
            "title: About

Seeded.",
        )
        .expect("w");
        let marker = dir.join("data/apps/x.seeded");
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open(store, "", false).expect("manifest");

        let r = seed(&mut m, &dir.join("seeds"), None, &marker).expect("seed");
        assert_eq!(r.saved, ["about"]);
        // Deleted by the site's people: not put back.
        assert!(m.remove("about").expect("remove"));
        let r = seed(&mut m, &dir.join("seeds"), None, &marker).expect("again");
        assert!(r.saved.is_empty());
        assert!(m.get(Kind::Page, "about").is_none());
        // A new seed (an upgrade's) comes in; one whose slug is taken
        // leaves the page as it is.
        std::fs::write(
            dir.join("seeds/pages/help.md"),
            "title: Help

Seeded.",
        )
        .expect("w");
        std::fs::write(
            dir.join("seeds/pages/home.md"),
            "title: Home

Seeded.",
        )
        .expect("w");
        let draft = Draft {
            kind: Kind::Page,
            slug: "home",
            title: "Ours",
            summary: "",
            body: "Ours.",
            date: "",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: crate::content::Publish::default(),
        };
        m.save(&draft).expect("save");
        let r = seed(&mut m, &dir.join("seeds"), None, &marker).expect("upgrade");
        assert_eq!(r.saved, ["help"]);
        assert_eq!(m.get(Kind::Page, "home").expect("home").title, "Ours");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_seed_hash_is_sha256() {
        // The marker keeps these: a change of hash would make every seeded
        // page look edited.
        assert_eq!(
            sha_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            sha_hex(&million),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    fn page(m: &Manifest, slug: &str) -> String {
        m.get(Kind::Page, slug).expect("page").text.clone()
    }

    fn own(m: &mut Manifest, slug: &str, text: &str) {
        let draft = Draft {
            kind: Kind::Page,
            slug,
            title: "Ours",
            summary: "",
            body: text,
            date: "",
            meta: Meta::default(),
            fields: Vec::new(),
            publish: crate::content::Publish::default(),
        };
        m.save(&draft).expect("save");
    }

    #[test]
    fn untouched_seeds_follow_the_app_and_edited_ones_are_kept() {
        use std::sync::Arc;

        use crate::content::{ContentStore, MemoryStore};
        let dir = std::env::temp_dir().join(format!("wasp-seed-follow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let seeds = dir.join("seeds");
        std::fs::create_dir_all(seeds.join("pages")).expect("dir");
        let put = |slug: &str, text: &str| {
            std::fs::write(
                seeds.join(format!("pages/{slug}.md")),
                format!("title: {slug}\n\n{text}"),
            )
            .expect("w");
        };
        put("help", "One.");
        put("about", "One.");
        let marker = dir.join("data/apps/x.seeded");
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open(store, "", false).expect("manifest");
        let r = seed(&mut m, &seeds, None, &marker).expect("seed");
        assert_eq!(r.saved, ["about", "help"]);
        let kept = std::fs::read_to_string(&marker).expect("marker");
        assert!(kept.lines().all(|l| l.split(' ').count() == 3), "{kept}");

        // Someone edits About; the app's next version changes both.
        own(&mut m, "about", "Ours.");
        put("help", "Two.");
        put("about", "Two.");
        let r = seed(&mut m, &seeds, None, &marker).expect("upgrade");
        assert_eq!(
            (r.updated.as_slice(), r.kept.as_slice()),
            (&["help".to_owned()][..], &["about".to_owned()][..])
        );
        assert!(r.saved.is_empty());
        assert_eq!(
            (page(&m, "help"), page(&m, "about")),
            ("Two.".to_owned(), "Ours.".to_owned())
        );
        // Nothing new: nothing said.
        let r = seed(&mut m, &seeds, None, &marker).expect("again");
        assert!(r.updated.is_empty() && r.kept.is_empty() && r.saved.is_empty());
        // The next change of an edited page is said once more; Help, still
        // untouched, keeps following.
        put("about", "Three.");
        put("help", "Three.");
        let r = seed(&mut m, &seeds, None, &marker).expect("third");
        assert_eq!(
            (r.updated, r.kept),
            (vec!["help".to_owned()], vec!["about".to_owned()])
        );
        assert_eq!(page(&m, "about"), "Ours.");
        // Deleted stays deleted.
        assert!(m.remove("help").expect("remove"));
        put("help", "Four.");
        let r = seed(&mut m, &seeds, None, &marker).expect("fourth");
        assert!(r.updated.is_empty() && r.saved.is_empty());
        assert!(m.get(Kind::Page, "help").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pages_seeded_before_hashes_follow_only_when_they_match_a_version() {
        use std::sync::Arc;

        use crate::content::{ContentStore, MemoryStore};
        let dir = std::env::temp_dir().join(format!("wasp-seed-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (old, new) = (dir.join("x.previous/seeds"), dir.join("x/seeds"));
        for d in [&old, &new] {
            std::fs::create_dir_all(d.join("pages")).expect("dir");
        }
        for slug in ["help", "faq", "rules", "same"] {
            std::fs::write(
                old.join(format!("pages/{slug}.md")),
                format!("title: {slug}\n\nOld."),
            )
            .expect("w");
        }
        for slug in ["help", "faq", "rules"] {
            std::fs::write(
                new.join(format!("pages/{slug}.md")),
                format!("title: {slug}\n\nNew."),
            )
            .expect("w");
        }
        std::fs::write(new.join("pages/same.md"), "title: same\n\nOld.").expect("w");
        let store: Arc<dyn ContentStore> = Arc::new(MemoryStore::new());
        let mut m = Manifest::open(store, "", false).expect("manifest");
        // As an earlier wasp seeded them: from the old files, a marker
        // without hashes. Then FAQ was edited and Rules made by hand first.
        let marker = dir.join("data/apps/x.seeded");
        let r = seed(&mut m, &old, None, &marker).expect("old seed");
        assert_eq!(r.saved.len(), 4);
        std::fs::write(&marker, "pages/faq\npages/help\npages/rules\npages/same\n").expect("w");
        own(&mut m, "faq", "Ours.");
        own(&mut m, "rules", "Ours too.");
        let r = seed(&mut m, &new, Some(&old), &marker).expect("upgrade");
        assert_eq!(r.updated, ["help"]);
        assert_eq!(r.kept, ["faq", "rules"]);
        assert_eq!(page(&m, "help"), "New.");
        assert_eq!(page(&m, "faq"), "Ours.");
        assert_eq!(page(&m, "same"), "Old.");
        // Without the previous version, an old page that matches neither is kept.
        let r = seed(&mut m, &new, None, &marker).expect("again");
        assert!(r.updated.is_empty() && r.kept.is_empty(), "{r:?}");
        let kept = std::fs::read_to_string(&marker).expect("marker");
        assert!(kept.lines().all(|l| l.split(' ').count() == 3), "{kept}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_header_then_a_body() {
        let p = parse("title: Hi\ndate: 2026-11-18\n\nOne.\n\nTwo.").expect("parsed");
        assert_eq!((p.title.as_str(), p.date.as_str()), ("Hi", "2026-11-18"));
        assert_eq!(p.body, "One.\n\nTwo.");
        assert!(
            parse("tilte: typo\n\nx").is_err(),
            "unknown keys are refused"
        );
        assert!(parse("no colon here\n\nx").is_err());
        assert_eq!(parse("\u{feff}title: Bom\n\nx").expect("bom").title, "Bom");
    }
}
