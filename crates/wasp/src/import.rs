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

use std::path::Path;

use crate::content::{Draft, FIELD_PREFIX, Kind, Manifest, Meta};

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
    import_some(manifest, from, None).map(|(report, _)| report)
}

/// An app's seed content (`[host.<name>] seeds`, a folder as
/// [`import_into`] reads it) into `manifest`, each file once: `marker`
/// lists the files seeded before (`pages/<slug>`, one a line), and a slug
/// the store has already is left as it is. So a page the site's people
/// changed or deleted stays that way, and an upgrade's new seeds come in.
///
/// # Errors
///
/// When the folder or the marker can't be read or written.
pub fn seed(manifest: &mut Manifest, from: &Path, marker: &Path) -> Result<Report, String> {
    let before = match std::fs::read_to_string(marker) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", marker.display())),
    };
    let done: std::collections::BTreeSet<&str> = before.lines().map(str::trim).collect();
    let (report, seen) = import_some(manifest, from, Some(&done))?;
    let new: Vec<&String> = seen.iter().filter(|s| !done.contains(s.as_str())).collect();
    if !new.is_empty() {
        if let Some(parent) = marker.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let mut text = before.clone();
        for s in new {
            text.push_str(s);
            text.push('\n');
        }
        std::fs::write(marker, text).map_err(|e| format!("{}: {e}", marker.display()))?;
    }
    Ok(report)
}

/// [`import_into`]; with `done`, only the files it does not list and whose
/// slug the store does not hold. Also the files looked at (`pages/<slug>`).
fn import_some(
    manifest: &mut Manifest,
    from: &Path,
    done: Option<&std::collections::BTreeSet<&str>>,
) -> Result<(Report, Vec<String>), String> {
    if !from.is_dir() {
        return Err(format!("{} is not a folder", from.display()));
    }
    let mut seen_ids = Vec::new();
    let mut report = Report::default();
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
            let Some(slug) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
                report
                    .refused
                    .push((shown, "the file name is not UTF-8".into()));
                continue;
            };
            if let Some(done) = done {
                let id = format!("{folder}/{slug}");
                if done.contains(id.as_str()) {
                    continue;
                }
                seen_ids.push(id);
                if manifest.get(kind, &slug).is_some() {
                    continue;
                }
            }
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() => {
                    report
                        .refused
                        .push((shown, "symbolic links are not read".into()));
                    continue;
                }
                Ok(m) => m,
                Err(e) => {
                    report.refused.push((shown, e.to_string()));
                    continue;
                }
            };
            if meta.len() > MAX_FILE_BYTES {
                report
                    .refused
                    .push((shown, format!("over {MAX_FILE_BYTES} bytes")));
                continue;
            }
            let parsed = match std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|t| parse(&t))
            {
                Ok(p) => p,
                Err(e) => {
                    report.refused.push((shown, e));
                    continue;
                }
            };
            let draft = Draft {
                kind,
                slug: &slug,
                title: &parsed.title,
                summary: &parsed.summary,
                body: &parsed.body,
                date: &parsed.date,
                meta: parsed.meta.clone(),
                fields: parsed.fields.clone(),
            };
            match manifest.save(&draft) {
                Ok(()) => report.saved.push(slug),
                Err(e) => report.refused.push((shown, e.to_string())),
            }
        }
    }
    Ok((report, seen_ids))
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

        let r = seed(&mut m, &dir.join("seeds"), &marker).expect("seed");
        assert_eq!(r.saved, ["about"]);
        // Deleted by the site's people: not put back.
        assert!(m.remove("about").expect("remove"));
        let r = seed(&mut m, &dir.join("seeds"), &marker).expect("again");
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
        };
        m.save(&draft).expect("save");
        let r = seed(&mut m, &dir.join("seeds"), &marker).expect("upgrade");
        assert_eq!(r.saved, ["help"]);
        assert_eq!(m.get(Kind::Page, "home").expect("home").title, "Ours");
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
