//! Every message of every conversation in a nex-db folder, one line each,
//! read through the chat store: a dump taken before the messages move into
//! buckets and one taken after must be the same.
//!
//! ```text
//! cargo run --release -p wasp --features store-nex --example chat_dump -- <nex folder> > messages.txt
//! cargo run --release -p wasp --features store-nex --example chat_dump -- <nex folder> --bucket
//! ```
//!
//! `--bucket` moves any messages still kept one per entity into buckets
//! first (no backup: run it on a copy).

#[cfg(feature = "store-nex")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use wasp::chat::{ChatStore, ConvId};
    use wasp::nex::NexDb;
    use wasp::nex::chat::NexChat;

    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(
        args.next()
            .ok_or("usage: chat_dump <nex folder> [--bucket]")?,
    );
    let bucket = args.next().as_deref() == Some("--bucket");

    // The conversations, by realm, from the database itself: the chat
    // store has no list of them all.
    let mut convs: std::collections::BTreeMap<String, Vec<(ConvId, u64)>> = Default::default();
    {
        let db = nex_db::Database::builder(&dir).open()?;
        for e in db.content().stream(nex_db::Listing::latest("chat_conv")) {
            let e = e?;
            let Some((site, path)) = e.route() else {
                continue;
            };
            let Some(id) = path.strip_prefix("/c/").filter(|p| !p.contains('/')) else {
                continue;
            };
            let realm = match site.strip_prefix("wasp-chat") {
                Some("") => wasp::nex::DEFAULT_REALM.to_owned(),
                Some(rest) => rest.trim_start_matches('-').to_owned(),
                None => continue,
            };
            let last = e
                .field("last")
                .and_then(nex_db::Value::as_text)
                .and_then(|t| t.parse().ok())
                .unwrap_or(0);
            let id: ConvId = id.parse().map_err(|()| format!("conversation id {id}"))?;
            convs.entry(realm).or_default().push((id, last));
        }
    }

    let db = NexDb::open(&dir)?;
    let out = std::io::stdout();
    let mut out = out.lock();
    let mut total = 0u64;
    for (realm, list) in &convs {
        let chat = NexChat::new(db.clone(), realm);
        if bucket {
            let t = std::time::Instant::now();
            let moved = chat.bucket_messages()?;
            eprintln!(
                "{realm}: {moved} messages moved in {} ms",
                t.elapsed().as_millis()
            );
        }
        for (id, last) in list {
            for number in 1..=*last {
                if let Some(m) = chat.message(id, number)? {
                    writeln!(out, "{realm} {m:?}")?;
                    total += 1;
                }
                if let Some(t) = chat.thread(id, number)? {
                    writeln!(out, "{realm} {id:?} thread {number} {t:?}")?;
                }
            }
        }
    }
    eprintln!(
        "{} realm(s), {} conversation(s), {total} message(s)",
        convs.len(),
        convs.values().map(Vec::len).sum::<usize>()
    );
    Ok(())
}

#[cfg(not(feature = "store-nex"))]
fn main() {
    eprintln!("chat_dump needs --features store-nex");
}
