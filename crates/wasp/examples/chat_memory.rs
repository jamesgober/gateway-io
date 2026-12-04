//! What the messenger's messages cost in resident memory and in writes.
//!
//! `write` puts `count` messages into `convs` conversations through the
//! nex-db chat store and reports the time per message and the process's
//! resident memory before and after. `open`, run as a new process on the
//! same folder, opens the database the way a restart does, reads the last
//! 50 messages of each conversation, and reports the resident memory that
//! costs: what a site holds for its messages once it runs again.
//!
//! ```text
//! cargo run --release -p wasp --features store-nex --example chat_memory -- write <dir> [count] [convs]
//! cargo run --release -p wasp --features store-nex --example chat_memory -- open <dir>
//! ```
//!
//! Linux only for the memory (it reads `/proc/self/status`); elsewhere it
//! shows 0.

#[cfg(feature = "store-nex")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: chat_memory write <dir> [count] [convs] | open <dir>";
    let mode = args.next().ok_or(usage)?;
    let dir = std::path::PathBuf::from(args.next().ok_or(usage)?);
    match mode.as_str() {
        "write" => {
            let count: u64 = args.next().map_or(Ok(50_000), |s| s.parse())?;
            let convs: u64 = args.next().map_or(Ok(100), |s| s.parse())?;
            write(&dir, count, convs)
        }
        "open" => open(&dir),
        _ => Err(usage.into()),
    }
}

#[cfg(feature = "store-nex")]
fn ids(convs: u64) -> Vec<wasp::chat::ConvId> {
    (0..convs)
        .map(|i| {
            let mut b = [0u8; 16];
            b[8..].copy_from_slice(&(i + 1).to_be_bytes());
            wasp::chat::ConvId(b)
        })
        .collect()
}

#[cfg(feature = "store-nex")]
fn write(dir: &std::path::Path, count: u64, convs: u64) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};
    use wasp::chat::{ChatStore, ConvKind, Conversation, Message, Span};
    use wasp::nex::NexDb;
    use wasp::nex::chat::NexChat;

    if dir.exists() {
        return Err(format!("{} exists", dir.display()).into());
    }
    std::fs::write(dir.with_extension("convs"), convs.to_string())?;
    let ids = ids(convs);
    let start = rss();
    let db = NexDb::open(&dir.join("nex"))?;
    let chat = NexChat::new(db.clone(), wasp::nex::DEFAULT_REALM);
    for (i, id) in ids.iter().enumerate() {
        chat.create(&Conversation {
            id: *id,
            kind: ConvKind::Direct,
            members: vec![1, 2 + i as u128],
            last: 0,
            at_ms: 0,
        })?;
    }
    let empty = rss();
    let started = Instant::now();
    let mut slowest = Duration::ZERO;
    for n in 0..count {
        let id = ids[(n % convs) as usize];
        let number = n / convs + 1;
        let t = Instant::now();
        let fresh = chat.append(&Message {
            conversation: id,
            number,
            author: 1,
            at_ms: 1_796_000_000_000 + n,
            body: vec![Span {
                text: format!("soak message {n}: a line of about sixty characters, like chat"),
                ..Span::default()
            }],
            edited_ms: 0,
            deleted_by: None,
            reactions: Vec::new(),
            thread: None,
            replies: 0,
            reply_ms: 0,
            poll: None,
        })?;
        assert!(fresh, "message {number} of {id} was taken");
        chat.set_last(&id, number, 1_796_000_000_000 + n)?;
        slowest = slowest.max(t.elapsed());
    }
    let took = started.elapsed();
    let written = rss();
    for n in (0..count).step_by(997) {
        let id = ids[(n % convs) as usize];
        assert!(
            chat.message(&id, n / convs + 1)?.is_some(),
            "message {n} reads back"
        );
    }
    println!("messages {count} in {convs} conversations");
    println!(
        "write: {:.1} us per message (append + last), slowest {:.1} ms",
        took.as_secs_f64() * 1e6 / count as f64,
        slowest.as_secs_f64() * 1e3
    );
    println!(
        "rss while writing: start {:.1} MiB, open {:.1} MiB, written {:.1} MiB ({:.2} MiB per 10k messages)",
        mib(start),
        mib(empty),
        mib(written),
        mib(written.saturating_sub(empty)) * 10_000.0 / count as f64
    );
    drop(chat);
    drop(db);
    println!("disk: {:.1} MiB", mib(size(&dir.join("nex"))));
    std::fs::write(dir.with_extension("count"), count.to_string())?;
    Ok(())
}

#[cfg(feature = "store-nex")]
fn open(dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Instant;
    use wasp::chat::ChatStore;
    use wasp::nex::NexDb;
    use wasp::nex::chat::NexChat;

    let convs: u64 = std::fs::read_to_string(dir.with_extension("convs"))?
        .trim()
        .parse()?;
    let count: u64 = std::fs::read_to_string(dir.with_extension("count"))?
        .trim()
        .parse()?;
    let ids = ids(convs);
    let start = rss();
    let t = Instant::now();
    let db = NexDb::open(&dir.join("nex"))?;
    let opened = rss();
    let open_took = t.elapsed();
    let chat = NexChat::new(db.clone(), wasp::nex::DEFAULT_REALM);
    let t = Instant::now();
    let mut found = 0u64;
    for id in &ids {
        let last = chat.conversation(id)?.map_or(0, |c| c.last);
        for number in last.saturating_sub(49)..=last {
            found += u64::from(chat.message(id, number)?.is_some());
        }
    }
    let page = t.elapsed();
    let read = rss();
    println!(
        "reopen: {:.0} ms; rss start {:.1} MiB, open {:.1} MiB, after reading {:.1} MiB",
        open_took.as_secs_f64() * 1e3,
        mib(start),
        mib(opened),
        mib(read)
    );
    println!(
        "held for {count} messages after a restart: {:.1} MiB ({:.2} MiB per 10k messages)",
        mib(read.saturating_sub(start)),
        mib(read.saturating_sub(start)) * 10_000.0 / count as f64
    );
    println!(
        "read: the last 50 of each conversation, {found} messages in {:.1} ms",
        page.as_secs_f64() * 1e3
    );
    Ok(())
}

/// The process's resident memory in bytes (Linux), or 0.
#[cfg(feature = "store-nex")]
fn rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        })
        .map_or(0, |kb| kb * 1024)
}

#[cfg(feature = "store-nex")]
fn mib(bytes: u64) -> f64 {
    bytes as f64 / 1024.0 / 1024.0
}

#[cfg(feature = "store-nex")]
fn size(p: &std::path::Path) -> u64 {
    std::fs::read_dir(p).map_or(0, |d| {
        d.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => size(&e.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    })
}

#[cfg(not(feature = "store-nex"))]
fn main() {
    eprintln!("chat_memory needs --features store-nex");
}
