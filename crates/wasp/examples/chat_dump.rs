//! Every message of every conversation in a nex-db folder, one line each,
//! read through the chat store: a dump taken before the messages move into
//! buckets and one taken after must be the same.
//!
//! ```text
//! cargo run --release -p wasp --features store-nex --example chat_dump -- <nex folder> [realm ...] > messages.txt
//! cargo run --release -p wasp --features store-nex --example chat_dump -- <nex folder> --bucket [realm ...]
//! ```
//!
//! The realms default to `users`. `--bucket` moves any messages still kept
//! one per entity into buckets first (no backup: run it on a copy).

#[cfg(feature = "store-nex")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use wasp::chat::{ChatStore, ConvId};
    use wasp::nex::NexDb;
    use wasp::nex::chat::NexChat;

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Err("usage: chat_dump <nex folder> [--bucket] [realm ...]".into());
    }
    let dir = std::path::PathBuf::from(args.remove(0));
    let bucket = args.first().map(String::as_str) == Some("--bucket");
    if bucket {
        args.remove(0);
    }
    if args.is_empty() {
        args.push(wasp::nex::DEFAULT_REALM.to_owned());
    }

    // The conversations, by realm, from the database itself: the chat
    // store has no list of them all.
    let mut convs: std::collections::BTreeMap<String, Vec<(ConvId, u64)>> = Default::default();
    {
        let db = nex_db::Database::builder(&dir).open()?;
        for realm in &args {
            let site = if realm == wasp::nex::DEFAULT_REALM {
                "wasp-chat".to_owned()
            } else {
                format!("wasp-chat-{realm}")
            };
            let list = convs.entry(realm.clone()).or_default();
            for e in db
                .content()
                .stream(nex_db::Listing::latest("chat_conv").site(site))
            {
                let e = e?;
                let Some((_, path)) = e.route() else {
                    continue;
                };
                let Some(id) = path.strip_prefix("/c/").filter(|p| !p.contains('/')) else {
                    continue;
                };
                let last = e
                    .field("last")
                    .and_then(nex_db::Value::as_text)
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0);
                let id: ConvId = id.parse().map_err(|()| format!("conversation id {id}"))?;
                list.push((id, last));
            }
        }
    }

    let db = NexDb::open_beside_secret(&dir)?;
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
