//! The messenger's store on nex-db (G-83): one content site per realm
//! (`wasp-chat`, or `wasp-chat-<realm>`), an entity per conversation, per
//! read marker, per mute, per block and per account's usage, an index entry
//! per member authored by its account, and the messages in buckets of
//! [`BUCKET`] per entity (G-134).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{NexDb, StoreError, nex};
use crate::blob::BlobId;
use crate::chat::push::PushSub;
use crate::chat::store::{ChatFile, ChatStore, Conversation, Report, Status, Thread, Usage};
use crate::chat::{ConvId, Group, Message, Room};

const CONV_KIND: &str = "chat_conv";
const MEMBER_KIND: &str = "chat_member";
/// One message per entity (`/c/<id>/m/<number>`), before G-134; read only
/// to move them into buckets.
const MESSAGE_KIND: &str = "chat_msg";
/// Messages `BUCKET * k` to `BUCKET * k + BUCKET - 1` of a conversation,
/// one field each (`m<number>`), at `/c/<id>/k/<k>`.
const BUCKET_KIND: &str = "chat_msgs";
/// Messages per bucket. nex-db holds about 800 bytes of memory per entity
/// for its route and listing rows whatever the entity holds, so a bucket
/// cuts that per message by this much; each send rewrites its bucket, so
/// more costs more per send. Measured in G-134; at most 256 (nex-db's
/// fields per entity).
pub const BUCKET: u64 = 64;
/// The most bytes of records one bucket holds, so a send never rewrites
/// more than this whatever `chat.max_length` allows. A message that would
/// take its bucket past it is kept in an entity of its own
/// (`/c/<id>/b/<number>`, its record in the field `r`), and its bucket
/// keeps [`BIG`] in its place.
const BUCKET_BYTES: usize = 256 << 10;
const BIG_KIND: &str = "chat_msg_big";
/// What a bucket keeps for a message kept in an entity of its own.
const BIG: &str = "b";
/// While messages move into buckets, a commit carries at most about this
/// many bytes of messages too big for their bucket (nex-db takes 16 MiB).
const MOVE_BYTES: usize = 8 << 20;
/// The most bytes of buckets kept parsed in memory for reads.
const CACHE_BYTES: usize = 4 << 20;
/// Conversations are written one at a time per stripe.
const STRIPES: usize = 64;
const READ_KIND: &str = "chat_read";
const MUTE_KIND: &str = "chat_mute";
const BLOCK_KIND: &str = "chat_block";
/// Someone an account muted (`/h/<who>/<whom>`).
const HUSH_KIND: &str = "chat_hush";
/// A message an account saved for later
/// (`/a/<account>/s/<conversation>/<number>`).
const SAVE_KIND: &str = "chat_save";
/// What an account says about itself for now (`/a/<account>/status`).
const STATUS_KIND: &str = "chat_status";
/// An account's Web Push subscriptions, at `/a/<account>/push`: one line
/// each, when it was made, the site's public key it was made under, and
/// its endpoint. A line with no key (two fields) reads as made under none.
const PUSH_KIND: &str = "chat_push";
const USAGE_KIND: &str = "chat_usage";
const GROUP_KIND: &str = "chat_group";
const INVITE_KIND: &str = "chat_invite";
const ROOM_KIND: &str = "chat_room";
const MENTION_KIND: &str = "chat_mention";
/// The replies under a message and who follows them (`/c/<id>/t/<parent>`).
const THREAD_KIND: &str = "chat_thread";
/// Replies an account has not read in one thread
/// (`/a/<account>/u/<id>/<parent>`).
const THREAD_UNREAD_KIND: &str = "chat_thread_unread";
const FILE_KIND: &str = "chat_file";
const BLOB_KIND: &str = "chat_blob";
/// A file's bytes go in parts of this many: one part, base64, stays under
/// the content engine's 1 MiB field.
const PART: usize = 512 * 1024;
const FILES_USED_KIND: &str = "chat_files_used";
/// How many files point at a blob (`/b/<blob>`).
const BLOB_REFS_KIND: &str = "chat_blob_refs";
/// A blob nothing points at, and since when (`/z/<blob>`).
const UNREFERENCED_KIND: &str = "chat_blob_unreferenced";
/// A report for the admins (`/r/<id>`), authored by whoever made it.
const REPORT_KIND: &str = "chat_report";
/// The versions edits replaced of one room message, at `/c/<id>/e/<number>`:
/// field `v`, one line each, its time, a tab, and its body's JSON.
const EDITS_KIND: &str = "chat_edits";
const TAB: char = '\t';
const NEWLINE: &str = "\n";

/// The messenger's store for one realm.
#[derive(Clone, Debug)]
pub struct NexChat {
    db: NexDb,
    site: Arc<str>,
    /// Where files' bytes are kept (`<site>-files`), so reading the
    /// messenger's records never reads a file.
    files: Arc<str>,
    /// A bucket is read, changed and written again under its
    /// conversation's stripe, so two sends never lose one another.
    stripes: Arc<[Mutex<()>]>,
    /// Buckets read lately.
    cache: Arc<Mutex<Cache>>,
}

/// One bucket's messages, each as its stored record.
#[derive(Debug, Default)]
struct Bucket {
    rid: Option<nex_db::EntityId>,
    records: BTreeMap<u64, String>,
}

impl Bucket {
    fn bytes(&self) -> usize {
        self.records.values().map(|r| r.len() + 48).sum::<usize>() + 64
    }
}

/// Buckets read lately, at most [`CACHE_BYTES`] of them. A writer puts what
/// it wrote; a reader puts what it read only when no write came meanwhile.
#[derive(Debug, Default)]
struct Cache {
    map: HashMap<(ConvId, u64), (Arc<Bucket>, u64)>,
    bytes: usize,
    tick: u64,
    writes: u64,
}

impl Cache {
    fn get(&mut self, key: &(ConvId, u64)) -> Option<Arc<Bucket>> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(key).map(|(b, t)| {
            *t = tick;
            b.clone()
        })
    }

    fn put(&mut self, key: (ConvId, u64), bucket: Arc<Bucket>) {
        self.forget(&key);
        let size = bucket.bytes();
        if size > CACHE_BYTES / 4 {
            return;
        }
        while self.bytes + size > CACHE_BYTES {
            let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.forget(&oldest);
        }
        self.tick += 1;
        self.bytes += size;
        self.map.insert(key, (bucket, self.tick));
    }

    fn forget(&mut self, key: &(ConvId, u64)) {
        if let Some((b, _)) = self.map.remove(key) {
            self.bytes -= b.bytes();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A message as its bucket keeps it: a format mark, then tab-separated
/// author, time, edit time, who deleted it, reactions, thread, replies,
/// last reply, and the body's JSON last (JSON has no raw tab). A poll
/// (format 2) comes before the body; a message without one keeps format 1,
/// which every earlier build reads.
fn record(m: &Message) -> String {
    let poll = m
        .poll
        .as_ref()
        .map(|p| format!("{}\t", p.text()))
        .unwrap_or_default();
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{poll}{}",
        if m.poll.is_some() { 2 } else { 1 },
        hex(m.author),
        m.at_ms,
        m.edited_ms,
        m.deleted_by.map(hex).unwrap_or_default(),
        crate::chat::reactions_text(&m.reactions),
        m.thread.map(|t| t.to_string()).unwrap_or_default(),
        m.replies,
        m.reply_ms,
        crate::chat::spans_json(&m.body),
    )
}

fn from_record(conversation: ConvId, number: u64, text: &str) -> Option<Message> {
    let version = text.split_once('\t')?.0;
    let mut p = text.splitn(if version == "2" { 11 } else { 10 }, '\t');
    if !matches!(p.next()?, "1" | "2") {
        return None;
    }
    let author = u128::from_str_radix(p.next()?, 16).ok()?;
    let at_ms = p.next()?.parse().ok()?;
    let edited_ms = p.next()?.parse().ok()?;
    let deleted_by = u128::from_str_radix(p.next()?, 16).ok();
    let reactions = crate::chat::reactions_from_text(p.next()?);
    let thread = p.next()?.parse().ok();
    let replies = p.next()?.parse().ok()?;
    let reply_ms = p.next()?.parse().ok()?;
    let poll = if version == "2" {
        crate::chat::Poll::from_text(p.next()?).map(Box::new)
    } else {
        None
    };
    let body = crate::chat::spans_from_json(p.next()?).unwrap_or_default();
    Some(Message {
        conversation,
        number,
        author,
        at_ms,
        body,
        edited_ms,
        deleted_by,
        reactions,
        thread,
        replies,
        reply_ms,
        poll,
    })
}

fn hex(account: u128) -> String {
    format!("{account:032x}")
}

fn account_id(account: u128) -> nex_db::AccountId {
    nex_db::AccountId::from_bytes(account.to_be_bytes())
}

/// A message on its way into its bucket: its number, the entity it was
/// kept in, and its record.
type Moving = (u64, nex_db::EntityId, String);

impl NexChat {
    /// The store for `realm` (`users`, nex-db's default, or a realm of its
    /// own).
    #[must_use]
    pub fn new(db: NexDb, realm: &str) -> NexChat {
        let site = if realm == super::DEFAULT_REALM {
            "wasp-chat".to_owned()
        } else {
            format!("wasp-chat-{realm}")
        };
        NexChat {
            db,
            files: Arc::from(format!("{site}-files")),
            site: Arc::from(site),
            stripes: (0..STRIPES).map(|_| Mutex::new(())).collect(),
            cache: Arc::default(),
        }
    }

    fn stripe(&self, id: &ConvId) -> MutexGuard<'_, ()> {
        let at =
            id.0.iter()
                .fold(0usize, |h, b| h.wrapping_mul(31) ^ usize::from(*b));
        lock(&self.stripes[at % STRIPES])
    }

    fn bucket_path(id: &ConvId, k: u64) -> String {
        format!("/c/{id}/k/{k:016}")
    }

    /// Bucket `k` of `id` from the database; an empty one when there is
    /// none.
    fn read_bucket(&self, id: &ConvId, k: u64) -> Result<Bucket, StoreError> {
        let Some((rid, e)) = self.entry(&Self::bucket_path(id, k))? else {
            return Ok(Bucket::default());
        };
        let records = e
            .fields()
            .filter_map(|(name, v)| {
                let n = name.strip_prefix('m')?.parse().ok()?;
                Some((n, v.as_text()?.to_owned()))
            })
            .collect();
        Ok(Bucket {
            rid: Some(rid),
            records,
        })
    }

    /// Bucket `k` of `id`, from the cache when it is there.
    fn bucket(&self, id: &ConvId, k: u64) -> Result<Arc<Bucket>, StoreError> {
        let writes = {
            let mut c = lock(&self.cache);
            if let Some(b) = c.get(&(*id, k)) {
                return Ok(b);
            }
            c.writes
        };
        let b = Arc::new(self.read_bucket(id, k)?);
        let mut c = lock(&self.cache);
        if c.writes == writes && b.rid.is_some() {
            c.put((*id, k), b.clone());
        }
        Ok(b)
    }

    fn big_path(id: &ConvId, number: u64) -> String {
        format!("/c/{id}/b/{number}")
    }

    /// Puts record `r` in `records` as message `number`; when that would
    /// take the bucket past [`BUCKET_BYTES`], puts [`BIG`] there instead
    /// and returns the entity of its own to write with the bucket.
    fn place(
        &self,
        id: &ConvId,
        records: &mut BTreeMap<u64, String>,
        number: u64,
        r: String,
    ) -> Option<nex_db::Entity> {
        let used: usize = records
            .iter()
            .filter(|(n, _)| **n != number)
            .map(|(_, r)| r.len())
            .sum();
        if used + r.len() <= BUCKET_BYTES {
            records.insert(number, r);
            return None;
        }
        records.insert(number, BIG.to_owned());
        Some(
            nex_db::Entity::new(BIG_KIND)
                .site(self.site.as_ref())
                .path(Self::big_path(id, number))
                .field("r", r.as_str()),
        )
    }

    /// The entity of message `number`'s own, when it has one.
    fn big_entity(&self, id: &ConvId, number: u64) -> Result<Option<nex_db::EntityId>, StoreError> {
        Ok(self.entry(&Self::big_path(id, number))?.map(|(rid, _)| rid))
    }

    /// Writes bucket `k` of `id` as `records` in one commit: the old
    /// bucket (and the entities in `also`) deleted, the new one put (none
    /// when it is empty) with the messages of their own in `big`. Returns
    /// the new bucket's id. The caller holds the conversation's stripe.
    fn write_bucket(
        &self,
        id: &ConvId,
        k: u64,
        old: Option<nex_db::EntityId>,
        records: BTreeMap<u64, String>,
        also: &[nex_db::EntityId],
        big: Vec<nex_db::Entity>,
    ) -> Result<Option<nex_db::EntityId>, StoreError> {
        let path = Self::bucket_path(id, k);
        let entity = (!records.is_empty()).then(|| {
            records.iter().fold(
                nex_db::Entity::new(BUCKET_KIND)
                    .site(self.site.as_ref())
                    .path(path.as_str()),
                |e, (n, r)| e.field(format!("m{n}"), r.as_str()),
            )
        });
        let rid = self
            .db
            .db()
            .commit(|tx| {
                let mut c = tx.content();
                if let Some(r) = old {
                    c.delete(r)?;
                }
                for r in also {
                    c.delete(*r)?;
                }
                super::stop_point("chat: old bucket gone, new one not yet written")?;
                for e in &big {
                    c.put(e.clone())?;
                }
                entity.clone().map(|e| c.put(e)).transpose()
            })
            .map_err(nex)?;
        let mut c = lock(&self.cache);
        c.writes += 1;
        if rid.is_some() {
            c.put((*id, k), Arc::new(Bucket { rid, records }));
        } else {
            c.forget(&(*id, k));
        }
        Ok(rid)
    }

    /// Whether messages are still kept one per entity, as before G-134.
    pub fn has_unbucketed_messages(&self) -> Result<bool, StoreError> {
        let page = self
            .content()
            .list(
                &nex_db::Listing::latest(MESSAGE_KIND)
                    .site(self.site.as_ref())
                    .limit(1),
            )
            .map_err(nex)?;
        Ok(!page.items().is_empty())
    }

    /// Moves every message kept one per entity into its bucket, each
    /// bucket in one commit with the entities it takes in deleted, so a
    /// stop halfway loses nothing and the next run goes on. Numbers, and so
    /// every link to a message, stay as they were. Returns how many moved.
    pub fn bucket_messages(&self) -> Result<u64, StoreError> {
        let mut moved = 0u64;
        loop {
            let page = self
                .content()
                .list(
                    &nex_db::Listing::latest(MESSAGE_KIND)
                        .site(self.site.as_ref())
                        .limit(512),
                )
                .map_err(nex)?;
            if page.items().is_empty() {
                return Ok(moved);
            }
            let mut groups: BTreeMap<(ConvId, u64), Vec<Moving>> = BTreeMap::new();
            let mut strays = Vec::new();
            for item in page.items() {
                let place = item.route().and_then(|(_, p)| {
                    let (conv, number) = p.strip_prefix("/c/")?.split_once("/m/")?;
                    Some((conv.parse::<ConvId>().ok()?, number.parse::<u64>().ok()?))
                });
                let Some((conv, number)) = place else {
                    strays.push(item.id());
                    continue;
                };
                let m = Self::old_message(conv, number, item);
                groups.entry((conv, number / BUCKET)).or_default().push((
                    number,
                    item.id(),
                    record(&m),
                ));
            }
            for ((conv, k), items) in groups {
                let _held = self.stripe(&conv);
                let b = self.read_bucket(&conv, k)?;
                let (mut at, mut records) = (b.rid, b.records);
                let (mut rids, mut big, mut big_bytes) = (Vec::new(), Vec::new(), 0);
                let last = items.len() - 1;
                for (i, (number, rid, r)) in items.into_iter().enumerate() {
                    // One already in its bucket stays as it is there.
                    if !records.contains_key(&number) {
                        let len = r.len();
                        if let Some(e) = self.place(&conv, &mut records, number, r) {
                            big.push(e);
                            big_bytes += len;
                        }
                    }
                    rids.push(rid);
                    moved += 1;
                    // Each commit takes its old entities with it, so a stop
                    // between two loses nothing.
                    if i == last || big_bytes >= MOVE_BYTES {
                        let big = std::mem::take(&mut big);
                        at = self.write_bucket(&conv, k, at, records.clone(), &rids, big)?;
                        rids.clear();
                        big_bytes = 0;
                    }
                }
            }
            if !strays.is_empty() {
                self.db
                    .db()
                    .commit(|tx| {
                        let mut c = tx.content();
                        strays.iter().try_for_each(|r| c.delete(*r))
                    })
                    .map_err(nex)?;
            }
        }
    }

    /// A message as it was kept one per entity, before G-134.
    fn old_message(conversation: ConvId, number: u64, e: &nex_db::Entry) -> Message {
        Message {
            conversation,
            number,
            author: u128::from_str_radix(&Self::text(e, "author"), 16).unwrap_or(0),
            at_ms: Self::number(e, "at"),
            body: crate::chat::spans_from_json(&Self::text(e, "body")).unwrap_or_default(),
            edited_ms: Self::number(e, "edited"),
            deleted_by: u128::from_str_radix(&Self::text(e, "deleted"), 16).ok(),
            reactions: crate::chat::reactions_from_text(&Self::text(e, "reactions")),
            thread: Self::text(e, "thread").parse().ok(),
            replies: Self::number(e, "replies"),
            reply_ms: Self::number(e, "reply_at"),
            poll: None,
        }
    }

    fn content(&self) -> nex_db::Content<'_> {
        self.db.db().content()
    }

    /// The published entry at `path`, when there is one: the route and
    /// its entity read at one snapshot, so a record that
    /// [`upsert`](Self::upsert) replaces (a delete and a put in one commit)
    /// is seen whole, as it was or as it is.
    fn entry(&self, path: &str) -> Result<Option<(nex_db::EntityId, nex_db::Entry)>, StoreError> {
        self.db
            .db()
            .read(|r| {
                let content = r.content();
                let Some(route) = content.resolve(&self.site, path)? else {
                    return Ok(None);
                };
                let rid = route.entity();
                Ok(content.get(rid)?.map(|e| (rid, e)))
            })
            .map_err(nex)
    }

    fn text(entry: &nex_db::Entry, name: &str) -> String {
        entry
            .field(name)
            .and_then(nex_db::Value::as_text)
            .unwrap_or("")
            .to_owned()
    }

    fn number(entry: &nex_db::Entry, name: &str) -> u64 {
        Self::text(entry, name).parse().unwrap_or(0)
    }

    /// A new entity at `path`: `false` when the path is taken.
    fn put(
        &self,
        kind: &str,
        path: &str,
        author: Option<u128>,
        fields: &[(&str, String)],
    ) -> Result<bool, StoreError> {
        let mut entity = nex_db::Entity::new(kind)
            .site(self.site.as_ref())
            .path(path);
        if let Some(a) = author {
            entity = entity.author(account_id(a));
        }
        for (k, v) in fields {
            entity = entity.field(*k, v.as_str());
        }
        match self.content().put(entity) {
            Ok(_) => Ok(true),
            Err(nex_db::Error::AlreadyExists { .. }) => Ok(false),
            Err(e) => Err(nex(e)),
        }
    }

    /// Makes the entity at `path` hold exactly `fields`, keeping no
    /// history: nex-db keeps a revision of every changed publish, so a
    /// record changed again and again (a group's members, a read marker, a
    /// conversation's last number) is never published over. The old entity
    /// is deleted, with its revisions, and the new one put, in one commit.
    /// Nothing is written when the entity already holds `fields`.
    /// Everyone `who` named in records of `kind` at `/<letter>/<who>/<whom>`
    /// (blocks, mutes), at most 10,000.
    fn pairs_of(&self, kind: &str, letter: &str, who: u128) -> Result<Vec<u128>, StoreError> {
        let content = self.content();
        let mut page = content
            .list(
                &nex_db::Listing::latest(kind)
                    .site(self.site.as_ref())
                    .by_author(account_id(who))
                    .limit(1000),
            )
            .map_err(nex)?;
        let prefix = format!("/{letter}/{}/", hex(who));
        let mut out = Vec::new();
        loop {
            for item in page.items() {
                if let Some(a) = item
                    .route()
                    .and_then(|(_, p)| p.strip_prefix(&prefix))
                    .and_then(|h| u128::from_str_radix(h, 16).ok())
                {
                    out.push(a);
                }
            }
            if out.len() >= 10_000 {
                break;
            }
            match page.next() {
                Some(c) => page = content.next_page(c).map_err(nex)?,
                None => break,
            }
        }
        Ok(out)
    }

    fn upsert(
        &self,
        kind: &str,
        path: &str,
        author: Option<u128>,
        fields: &[(&str, String)],
    ) -> Result<(), StoreError> {
        let mut entity = nex_db::Entity::new(kind)
            .site(self.site.as_ref())
            .path(path);
        if let Some(a) = author {
            entity = entity.author(account_id(a));
        }
        for (k, v) in fields {
            entity = entity.field(*k, v.as_str());
        }
        // Another writer of the same path may come between the read and
        // the commit: read again and retry.
        for _ in 0..4 {
            let result = match self.entry(path)? {
                Some((_, e)) if fields.iter().all(|(k, v)| Self::text(&e, k) == *v) => {
                    return Ok(());
                }
                Some((rid, _)) => self
                    .db
                    .db()
                    .commit(|tx| {
                        let mut c = tx.content();
                        c.delete(rid)?;
                        c.put(entity.clone())
                    })
                    .map(|_| ()),
                None => self.content().put(entity.clone()).map(|_| ()),
            };
            match result {
                Ok(()) => return Ok(()),
                Err(
                    nex_db::Error::AlreadyExists { .. }
                    | nex_db::Error::Conflict
                    | nex_db::Error::Invalid { .. },
                ) => {}
                Err(e) => return Err(nex(e)),
            }
        }
        Err(StoreError::new(
            crate::content::StoreErrorKind::Conflict,
            "another writer kept changing the same record",
        ))
    }

    fn remove(&self, path: &str) -> Result<(), StoreError> {
        if let Some((rid, _)) = self.entry(path)? {
            self.content().delete(rid).map_err(nex)?;
        }
        Ok(())
    }
}

impl ChatStore for NexChat {
    fn conversation(&self, id: &ConvId) -> Result<Option<Conversation>, StoreError> {
        let Some((_, e)) = self.entry(&format!("/c/{id}"))? else {
            return Ok(None);
        };
        let members = Self::text(&e, "members")
            .split_whitespace()
            .filter_map(|h| u128::from_str_radix(h, 16).ok())
            .collect();
        Ok(Some(Conversation {
            id: *id,
            kind: crate::chat::store::ConvKind::from_name(&Self::text(&e, "kind")),
            members,
            last: Self::number(&e, "last"),
            at_ms: Self::number(&e, "at"),
        }))
    }

    fn create(&self, c: &Conversation) -> Result<bool, StoreError> {
        let members = c
            .members
            .iter()
            .map(|m| hex(*m))
            .collect::<Vec<_>>()
            .join(" ");
        self.put(
            CONV_KIND,
            &format!("/c/{}", c.id),
            None,
            &[
                ("kind", c.kind.as_str().to_owned()),
                ("members", members),
                ("last", "0".to_owned()),
                ("at", "0".to_owned()),
            ],
        )
    }

    fn index(&self, account: u128, id: &ConvId) -> Result<(), StoreError> {
        // Published again, the entry moves to the front of the listing.
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        self.upsert(
            MEMBER_KIND,
            &format!("/a/{}/{id}", hex(account)),
            Some(account),
            &[("conversation", id.to_string()), ("at", at.to_string())],
        )
    }

    fn conversations_of(
        &self,
        account: u128,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ConvId>, Option<String>), StoreError> {
        let content = self.content();
        let page = match after {
            None => content
                .list(
                    &nex_db::Listing::latest(MEMBER_KIND)
                        .updated()
                        .site(self.site.as_ref())
                        .by_author(account_id(account))
                        .limit(limit),
                )
                .map_err(nex)?,
            Some(text) => {
                let cursor = nex_db::Cursor::parse(text)
                    .map_err(|_| StoreError::invalid("not a place in the list"))?;
                content.next_page(&cursor).map_err(nex)?
            }
        };
        // Only this account's entries, whatever a cursor says.
        let prefix = format!("/a/{}/", hex(account));
        let ids = page
            .items()
            .iter()
            .filter_map(|item| {
                item.route()
                    .filter(|(site, _)| *site == &*self.site)
                    .and_then(|(_, p)| p.strip_prefix(&prefix))
                    .and_then(|h| h.parse::<ConvId>().ok())
            })
            .collect();
        Ok((ids, page.next().map(ToString::to_string)))
    }

    fn append(&self, m: &Message) -> Result<bool, StoreError> {
        let (id, k) = (m.conversation, m.number / BUCKET);
        let _held = self.stripe(&id);
        // The cache is right for a bucket while its stripe is held: every
        // write to it holds the stripe and puts what it wrote.
        let b = self.bucket(&id, k)?;
        if b.records.contains_key(&m.number) {
            return Ok(false);
        }
        let mut records = b.records.clone();
        let big = self.place(&id, &mut records, m.number, record(m));
        self.write_bucket(&id, k, b.rid, records, &[], big.into_iter().collect())?;
        Ok(true)
    }

    fn replace(&self, m: &Message) -> Result<bool, StoreError> {
        let (id, k) = (m.conversation, m.number / BUCKET);
        let _held = self.stripe(&id);
        let b = self.bucket(&id, k)?;
        let was_big = match b.records.get(&m.number) {
            None => return Ok(false),
            Some(r) => r == BIG,
        };
        // No revision is kept: an edited or deleted message's old text is
        // gone from the database. One kept on its own may come back into
        // its bucket, or one in its bucket go out on its own.
        let also: Vec<_> = if was_big {
            self.big_entity(&id, m.number)?.into_iter().collect()
        } else {
            Vec::new()
        };
        let mut records = b.records.clone();
        let big = self.place(&id, &mut records, m.number, record(m));
        self.write_bucket(&id, k, b.rid, records, &also, big.into_iter().collect())?;
        Ok(true)
    }

    fn replace_dropping(&self, m: &Message, files: &[u128]) -> Result<bool, StoreError> {
        let (id, k) = (m.conversation, m.number / BUCKET);
        let _held = self.stripe(&id);
        let b = self.bucket(&id, k)?;
        let was_big = match b.records.get(&m.number) {
            None => return Ok(false),
            Some(r) => r == BIG,
        };
        // The message and its files' records in one commit: the bucket's
        // write deletes the records with the old bucket.
        let mut also: Vec<_> = if was_big {
            self.big_entity(&id, m.number)?.into_iter().collect()
        } else {
            Vec::new()
        };
        for f in files {
            if let Some((rid, _)) = self.entry(&format!("/f/{}", hex(*f)))? {
                also.push(rid);
            }
        }
        let mut records = b.records.clone();
        let big = self.place(&id, &mut records, m.number, record(m));
        self.write_bucket(&id, k, b.rid, records, &also, big.into_iter().collect())?;
        Ok(true)
    }

    fn set_last(&self, id: &ConvId, number: u64, at_ms: u64) -> Result<(), StoreError> {
        let Some((_, e)) = self.entry(&format!("/c/{id}"))? else {
            return Ok(());
        };
        if number <= Self::number(&e, "last") {
            return Ok(());
        }
        self.upsert(
            CONV_KIND,
            &format!("/c/{id}"),
            None,
            &[
                ("kind", Self::text(&e, "kind")),
                ("members", Self::text(&e, "members")),
                ("last", number.to_string()),
                ("at", at_ms.to_string()),
            ],
        )
    }

    fn message(&self, id: &ConvId, number: u64) -> Result<Option<Message>, StoreError> {
        let b = self.bucket(id, number / BUCKET)?;
        match b.records.get(&number) {
            None => Ok(None),
            Some(r) if r == BIG => Ok(self
                .entry(&Self::big_path(id, number))?
                .and_then(|(_, e)| from_record(*id, number, &Self::text(&e, "r")))),
            Some(r) => Ok(from_record(*id, number, r)),
        }
    }

    fn read_marker(&self, id: &ConvId, account: u128) -> Result<u64, StoreError> {
        Ok(self
            .entry(&format!("/c/{id}/r/{}", hex(account)))?
            .map_or(0, |(_, e)| Self::number(&e, "n")))
    }

    fn set_read(&self, id: &ConvId, account: u128, number: u64) -> Result<(), StoreError> {
        self.upsert(
            READ_KIND,
            &format!("/c/{id}/r/{}", hex(account)),
            Some(account),
            &[("n", number.to_string())],
        )
    }

    fn muted(&self, id: &ConvId, account: u128) -> Result<bool, StoreError> {
        Ok(self
            .entry(&format!("/c/{id}/mute/{}", hex(account)))?
            .is_some())
    }

    fn set_muted(&self, id: &ConvId, account: u128, on: bool) -> Result<(), StoreError> {
        let path = format!("/c/{id}/mute/{}", hex(account));
        if on {
            self.upsert(MUTE_KIND, &path, Some(account), &[("on", "1".to_owned())])
        } else {
            self.remove(&path)
        }
    }

    fn blocked(&self, who: u128, whom: u128) -> Result<bool, StoreError> {
        Ok(self
            .entry(&format!("/b/{}/{}", hex(who), hex(whom)))?
            .is_some())
    }

    fn set_blocked(&self, who: u128, whom: u128, on: bool) -> Result<(), StoreError> {
        let path = format!("/b/{}/{}", hex(who), hex(whom));
        if on {
            self.upsert(BLOCK_KIND, &path, Some(who), &[("on", "1".to_owned())])
        } else {
            self.remove(&path)
        }
    }

    fn blocks_of(&self, who: u128) -> Result<Vec<u128>, StoreError> {
        self.pairs_of(BLOCK_KIND, "b", who)
    }

    fn set_hushed(&self, who: u128, whom: u128, on: bool) -> Result<(), StoreError> {
        let path = format!("/h/{}/{}", hex(who), hex(whom));
        if on {
            self.upsert(HUSH_KIND, &path, Some(who), &[("on", "1".to_owned())])
        } else {
            self.remove(&path)
        }
    }

    fn hushed_of(&self, who: u128) -> Result<Vec<u128>, StoreError> {
        self.pairs_of(HUSH_KIND, "h", who)
    }

    fn set_saved(
        &self,
        account: u128,
        id: &ConvId,
        number: u64,
        at_ms: u64,
        on: bool,
    ) -> Result<(), StoreError> {
        let path = format!("/a/{}/s/{id}/{number:020}", hex(account));
        if !on {
            return self.remove(&path);
        }
        // Saved again: it keeps the time it was first saved.
        if self.entry(&path)?.is_some() {
            return Ok(());
        }
        self.upsert(
            SAVE_KIND,
            &path,
            Some(account),
            &[("at", at_ms.to_string())],
        )
    }

    fn saved_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64)>, StoreError> {
        let content = self.content();
        let page = content
            .list(
                &nex_db::Listing::latest(SAVE_KIND)
                    .site(self.site.as_ref())
                    .by_author(account_id(account))
                    .limit(1000),
            )
            .map_err(nex)?;
        let prefix = format!("/a/{}/s/", hex(account));
        let mut out = Vec::new();
        for item in page.items() {
            let Some(path) = item
                .route()
                .filter(|(site, _)| *site == &*self.site)
                .map(|(_, p)| p.to_owned())
            else {
                continue;
            };
            let Some((id, number)) = path.strip_prefix(&prefix).and_then(|rest| {
                let (id, n) = rest.split_once('/')?;
                Some((id.parse::<ConvId>().ok()?, n.parse::<u64>().ok()?))
            }) else {
                continue;
            };
            if let Some((_, e)) = self.entry(&path)? {
                out.push((id, number, Self::number(&e, "at")));
            }
        }
        Ok(out)
    }

    fn push_subs(&self, account: u128) -> Result<Vec<PushSub>, StoreError> {
        let Some((_, e)) = self.entry(&format!("/a/{}/push", hex(account)))? else {
            return Ok(Vec::new());
        };
        Ok(Self::text(&e, "subs")
            .split(NEWLINE)
            .filter_map(|line| {
                let mut parts = line.split(' ');
                let made = parts.next()?.parse().ok()?;
                let (key, endpoint) = match (parts.next()?, parts.next()) {
                    (key, Some(endpoint)) => (key, endpoint),
                    (endpoint, None) => ("", endpoint),
                };
                Some(PushSub {
                    endpoint: endpoint.to_owned(),
                    key: key.to_owned(),
                    made_ms: made,
                })
            })
            .collect())
    }

    fn set_push_subs(&self, account: u128, subs: &[PushSub]) -> Result<(), StoreError> {
        let path = format!("/a/{}/push", hex(account));
        if subs.is_empty() {
            return self.remove(&path);
        }
        let lines: Vec<String> = subs
            .iter()
            .map(|p| format!("{} {} {}", p.made_ms, p.key, p.endpoint))
            .collect();
        self.upsert(
            PUSH_KIND,
            &path,
            Some(account),
            &[("subs", lines.join(NEWLINE))],
        )
    }

    fn status(&self, account: u128) -> Result<Option<Status>, StoreError> {
        Ok(self
            .entry(&format!("/a/{}/status", hex(account)))?
            .map(|(_, e)| Status {
                text: Self::text(&e, "text"),
                emoji: Self::text(&e, "emoji"),
                until_ms: Self::number(&e, "until"),
            }))
    }

    fn set_status(&self, account: u128, status: Option<&Status>) -> Result<(), StoreError> {
        let path = format!("/a/{}/status", hex(account));
        match status {
            None => self.remove(&path),
            Some(s) => self.upsert(
                STATUS_KIND,
                &path,
                Some(account),
                &[
                    ("text", s.text.clone()),
                    ("emoji", s.emoji.clone()),
                    ("until", s.until_ms.to_string()),
                ],
            ),
        }
    }

    fn usage(&self, account: u128) -> Result<Usage, StoreError> {
        Ok(self
            .entry(&format!("/q/{}", hex(account)))?
            .map(|(_, e)| Usage {
                started: Self::number(&e, "started"),
                messages: Self::number(&e, "messages"),
                seen_ms: Self::number(&e, "seen"),
            })
            .unwrap_or_default())
    }

    fn set_usage(&self, account: u128, usage: Usage) -> Result<(), StoreError> {
        self.upsert(
            USAGE_KIND,
            &format!("/q/{}", hex(account)),
            Some(account),
            &[
                ("started", usage.started.to_string()),
                ("messages", usage.messages.to_string()),
                ("seen", usage.seen_ms.to_string()),
            ],
        )
    }

    fn group(&self, id: &ConvId) -> Result<Option<Group>, StoreError> {
        Ok(self
            .entry(&format!("/c/{id}/g"))?
            .and_then(|(_, e)| Group::from_json(&Self::text(&e, "record"))))
    }

    fn put_group(&self, id: &ConvId, group: &Group) -> Result<(), StoreError> {
        self.upsert(
            GROUP_KIND,
            &format!("/c/{id}/g"),
            None,
            &[("record", group.to_json())],
        )
    }

    fn unindex(&self, account: u128, id: &ConvId) -> Result<(), StoreError> {
        self.remove(&format!("/a/{}/{id}", hex(account)))
    }

    fn set_invited(&self, account: u128, id: &ConvId, on: bool) -> Result<(), StoreError> {
        let path = format!("/i/{}/{id}", hex(account));
        if on {
            self.upsert(
                INVITE_KIND,
                &path,
                Some(account),
                &[("conversation", id.to_string())],
            )
        } else {
            self.remove(&path)
        }
    }

    fn invites_of(&self, account: u128) -> Result<Vec<ConvId>, StoreError> {
        let page = self
            .content()
            .list(
                &nex_db::Listing::latest(INVITE_KIND)
                    .site(self.site.as_ref())
                    .by_author(account_id(account))
                    .limit(1000),
            )
            .map_err(nex)?;
        let prefix = format!("/i/{}/", hex(account));
        Ok(page
            .items()
            .iter()
            .filter_map(|item| {
                item.route()
                    .and_then(|(_, p)| p.strip_prefix(&prefix))
                    .and_then(|h| h.parse::<ConvId>().ok())
            })
            .collect())
    }

    fn delete_conversation(&self, id: &ConvId) -> Result<(), StoreError> {
        // The conversation and its group or room record in one commit: a
        // room is never listed whose conversation is gone.
        let mut gone = Vec::new();
        for path in [
            format!("/c/{id}"),
            format!("/c/{id}/g"),
            format!("/c/{id}/room"),
        ] {
            if let Some((rid, _)) = self.entry(&path)? {
                gone.push(rid);
            }
        }
        if gone.is_empty() {
            return Ok(());
        }
        self.db
            .db()
            .commit(|tx| {
                let mut c = tx.content();
                for (n, rid) in gone.iter().enumerate() {
                    if n == 1 {
                        super::stop_point("chat: conversation gone, its record not yet")?;
                    }
                    c.delete(*rid)?;
                }
                Ok(())
            })
            .map_err(nex)
    }

    fn forget_member(&self, id: &ConvId, account: u128) -> Result<(), StoreError> {
        self.remove(&format!("/c/{id}/r/{}", hex(account)))?;
        self.remove(&format!("/c/{id}/mute/{}", hex(account)))
    }

    fn room(&self, id: &ConvId) -> Result<Option<Room>, StoreError> {
        Ok(self
            .entry(&format!("/c/{id}/room"))?
            .and_then(|(_, e)| Room::from_json(&Self::text(&e, "record"))))
    }

    fn put_room(&self, id: &ConvId, room: &Room) -> Result<(), StoreError> {
        self.upsert(
            ROOM_KIND,
            &format!("/c/{id}/room"),
            None,
            &[("record", room.to_json())],
        )
    }

    fn rooms(&self) -> Result<Vec<(ConvId, Room)>, StoreError> {
        let content = self.content();
        let mut page = content
            .list(
                &nex_db::Listing::latest(ROOM_KIND)
                    .site(self.site.as_ref())
                    .limit(1000),
            )
            .map_err(nex)?;
        let mut out = Vec::new();
        loop {
            for item in page.items() {
                let id = item
                    .route()
                    .and_then(|(_, p)| p.strip_prefix("/c/"))
                    .and_then(|p| p.strip_suffix("/room"))
                    .and_then(|h| h.parse::<ConvId>().ok());
                let record = item
                    .field("record")
                    .and_then(nex_db::Value::as_text)
                    .and_then(Room::from_json);
                if let (Some(id), Some(r)) = (id, record) {
                    out.push((id, r));
                }
            }
            if out.len() >= 1_000_000 {
                break;
            }
            match page.next() {
                Some(c) => page = content.next_page(c).map_err(nex)?,
                None => break,
            }
        }
        Ok(out)
    }

    fn add_mention(&self, account: u128, id: &ConvId, number: u64) -> Result<(), StoreError> {
        let path = format!("/a/{}/n/{id}", hex(account));
        let (count, last) = self.entry(&path)?.map_or((0, 0), |(_, e)| {
            (Self::number(&e, "count"), Self::number(&e, "last"))
        });
        self.upsert(
            MENTION_KIND,
            &path,
            Some(account),
            &[
                ("conversation", id.to_string()),
                ("count", (count + 1).to_string()),
                ("last", last.max(number).to_string()),
            ],
        )
    }

    fn mentions_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64)>, StoreError> {
        let content = self.content();
        let page = content
            .list(
                &nex_db::Listing::latest(MENTION_KIND)
                    .updated()
                    .site(self.site.as_ref())
                    .by_author(account_id(account))
                    .limit(1000),
            )
            .map_err(nex)?;
        let prefix = format!("/a/{}/n/", hex(account));
        let mut out = Vec::new();
        for item in page.items() {
            let Some(path) = item
                .route()
                .filter(|(site, _)| *site == &*self.site)
                .map(|(_, p)| p.to_owned())
            else {
                continue;
            };
            let Some(id) = path
                .strip_prefix(&prefix)
                .and_then(|h| h.parse::<ConvId>().ok())
            else {
                continue;
            };
            if let Some((_, e)) = self.entry(&path)? {
                out.push((id, Self::number(&e, "count"), Self::number(&e, "last")));
            }
        }
        Ok(out)
    }

    fn clear_mentions(&self, account: u128, id: &ConvId) -> Result<(), StoreError> {
        self.remove(&format!("/a/{}/n/{id}", hex(account)))
    }

    fn thread(&self, id: &ConvId, parent: u64) -> Result<Option<Thread>, StoreError> {
        let Some((_, e)) = self.entry(&format!("/c/{id}/t/{parent:020}"))? else {
            return Ok(None);
        };
        Ok(Some(Thread {
            replies: Self::text(&e, "replies")
                .split_whitespace()
                .filter_map(|n| n.parse().ok())
                .collect(),
            followers: Self::text(&e, "followers")
                .split_whitespace()
                .filter_map(|h| u128::from_str_radix(h, 16).ok())
                .collect(),
        }))
    }

    fn set_thread(&self, id: &ConvId, parent: u64, thread: &Thread) -> Result<(), StoreError> {
        let replies = thread
            .replies
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let followers = thread
            .followers
            .iter()
            .map(|a| hex(*a))
            .collect::<Vec<_>>()
            .join(" ");
        self.upsert(
            THREAD_KIND,
            &format!("/c/{id}/t/{parent:020}"),
            None,
            &[("replies", replies), ("followers", followers)],
        )
    }

    fn add_thread_unread(
        &self,
        account: u128,
        id: &ConvId,
        parent: u64,
        number: u64,
    ) -> Result<u64, StoreError> {
        let path = format!("/a/{}/u/{id}/{parent:020}", hex(account));
        let (count, last) = self.entry(&path)?.map_or((0, 0), |(_, e)| {
            (Self::number(&e, "count"), Self::number(&e, "last"))
        });
        self.upsert(
            THREAD_UNREAD_KIND,
            &path,
            Some(account),
            &[
                ("conversation", id.to_string()),
                ("parent", parent.to_string()),
                ("count", (count + 1).to_string()),
                ("last", last.max(number).to_string()),
            ],
        )?;
        Ok(count + 1)
    }

    fn thread_unread_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64, u64)>, StoreError> {
        let content = self.content();
        let page = content
            .list(
                &nex_db::Listing::latest(THREAD_UNREAD_KIND)
                    .updated()
                    .site(self.site.as_ref())
                    .by_author(account_id(account))
                    .limit(1000),
            )
            .map_err(nex)?;
        let prefix = format!("/a/{}/u/", hex(account));
        let mut out = Vec::new();
        for item in page.items() {
            let Some(path) = item
                .route()
                .filter(|(site, _)| *site == &*self.site)
                .map(|(_, p)| p.to_owned())
            else {
                continue;
            };
            let Some((id, parent)) = path.strip_prefix(&prefix).and_then(|rest| {
                let (c, p) = rest.split_once('/')?;
                Some((c.parse::<ConvId>().ok()?, p.parse::<u64>().ok()?))
            }) else {
                continue;
            };
            if let Some((_, e)) = self.entry(&path)? {
                out.push((
                    id,
                    parent,
                    Self::number(&e, "count"),
                    Self::number(&e, "last"),
                ));
            }
        }
        Ok(out)
    }

    fn clear_thread_unread(
        &self,
        account: u128,
        id: &ConvId,
        parent: u64,
    ) -> Result<(), StoreError> {
        self.remove(&format!("/a/{}/u/{id}/{parent:020}", hex(account)))
    }

    fn delete_messages(&self, id: &ConvId, from: u64, to: u64) -> Result<(), StoreError> {
        if from > to {
            return Ok(());
        }
        {
            let _held = self.stripe(id);
            for k in from / BUCKET..=to / BUCKET {
                let b = self.read_bucket(id, k)?;
                if b.rid.is_none() {
                    continue;
                }
                let mut also = Vec::new();
                for (n, r) in b.records.range(from..=to) {
                    if r == BIG {
                        also.extend(self.big_entity(id, *n)?);
                    }
                }
                let mut records = b.records;
                let before = records.len();
                records.retain(|n, _| *n < from || *n > to);
                if records.len() != before {
                    self.write_bucket(id, k, b.rid, records, &also, Vec::new())?;
                }
            }
        }
        for n in from..=to {
            // A thread goes with its parent, and the old text with it.
            self.remove(&format!("/c/{id}/t/{n:020}"))?;
            self.remove(&format!("/c/{id}/e/{n:020}"))?;
        }
        Ok(())
    }

    fn add_edit(
        &self,
        id: &ConvId,
        number: u64,
        at_ms: u64,
        body: &[crate::chat::Span],
    ) -> Result<(), StoreError> {
        let path = format!("/c/{id}/e/{number:020}");
        let _held = self.stripe(id);
        let mut kept = self.edits(id, number)?;
        kept.push((at_ms, body.to_vec()));
        if kept.len() > crate::chat::store::EDITS_KEPT {
            kept.drain(..kept.len() - crate::chat::store::EDITS_KEPT);
        }
        let v: Vec<String> = kept
            .iter()
            .map(|(at, b)| format!("{at}{TAB}{}", crate::chat::spans_json(b)))
            .collect();
        self.upsert(EDITS_KIND, &path, None, &[("v", v.join(NEWLINE))])
    }

    fn edits(
        &self,
        id: &ConvId,
        number: u64,
    ) -> Result<Vec<crate::chat::store::Version>, StoreError> {
        let Some((_, e)) = self.entry(&format!("/c/{id}/e/{number:020}"))? else {
            return Ok(Vec::new());
        };
        Ok(Self::text(&e, "v")
            .lines()
            .filter_map(|l| {
                let (at, body) = l.split_once(TAB)?;
                Some((at.parse().ok()?, crate::chat::spans_from_json(body)?))
            })
            .collect())
    }

    fn forget_edits(&self, id: &ConvId, number: u64) -> Result<(), StoreError> {
        self.remove(&format!("/c/{id}/e/{number:020}"))
    }

    fn put_file(&self, file: &ChatFile, bytes: &[u8]) -> Result<(), StoreError> {
        let id = hex(file.id);
        // The bytes first, in parts: a record never points at nothing, and a
        // part that fails takes the ones before it away. A file in the blob
        // store has none here.
        for (n, part) in bytes.chunks(PART).enumerate() {
            let blob = nex_db::Entity::new(BLOB_KIND)
                .site(self.files.as_ref())
                .path(format!("/{id}/{n}"))
                .author(account_id(file.owner))
                .field("data", super::pictures::encode(part));
            if let Err(e) = self.content().put(blob) {
                let _ = self.delete_parts(&id);
                return Err(nex(e));
            }
        }
        self.put(
            FILE_KIND,
            &format!("/f/{id}"),
            Some(file.owner),
            &[
                ("owner", hex(file.owner)),
                ("conversation", file.conversation.to_string()),
                ("name", file.name.clone()),
                ("type", file.media.clone()),
                ("size", file.size.to_string()),
                ("at", file.at_ms.to_string()),
                ("blob", file.blob.map(|b| b.to_string()).unwrap_or_default()),
            ],
        )?;
        Ok(())
    }

    fn file_moved(&self, file: &ChatFile) -> Result<(), StoreError> {
        let id = hex(file.id);
        self.upsert(
            FILE_KIND,
            &format!("/f/{id}"),
            Some(file.owner),
            &[
                ("owner", hex(file.owner)),
                ("conversation", file.conversation.to_string()),
                ("name", file.name.clone()),
                ("type", file.media.clone()),
                ("size", file.size.to_string()),
                ("at", file.at_ms.to_string()),
                ("blob", file.blob.map(|b| b.to_string()).unwrap_or_default()),
            ],
        )?;
        self.delete_parts(&id)
    }

    fn blob_refs(&self, id: &BlobId) -> Result<u64, StoreError> {
        Ok(self
            .entry(&format!("/b/{id}"))?
            .map_or(0, |(_, e)| Self::number(&e, "refs")))
    }

    fn set_blob_refs(&self, id: &BlobId, refs: u64, at_ms: u64) -> Result<(), StoreError> {
        if refs == 0 {
            self.remove(&format!("/b/{id}"))?;
            self.upsert(
                UNREFERENCED_KIND,
                &format!("/z/{id}"),
                None,
                &[("at", at_ms.to_string())],
            )
        } else {
            self.upsert(
                BLOB_REFS_KIND,
                &format!("/b/{id}"),
                None,
                &[("refs", refs.to_string())],
            )?;
            self.remove(&format!("/z/{id}"))
        }
    }

    fn unreferenced_blobs(&self) -> Result<Vec<(BlobId, u64)>, StoreError> {
        let content = self.content();
        let page = content
            .list(
                &nex_db::Listing::latest(UNREFERENCED_KIND)
                    .updated()
                    .site(self.site.as_ref())
                    .limit(1000),
            )
            .map_err(nex)?;
        let mut out = Vec::new();
        for item in page.items() {
            let Some(path) = item
                .route()
                .filter(|(site, _)| *site == &*self.site)
                .map(|(_, path)| path.to_owned())
            else {
                continue;
            };
            let Some(id) = path
                .strip_prefix("/z/")
                .and_then(|h| h.parse::<BlobId>().ok())
            else {
                continue;
            };
            if let Some((_, e)) = self.entry(&path)? {
                out.push((id, Self::number(&e, "at")));
            }
        }
        Ok(out)
    }

    fn forget_blob(&self, id: &BlobId) -> Result<(), StoreError> {
        self.remove(&format!("/z/{id}"))
    }

    fn file(&self, id: u128) -> Result<Option<ChatFile>, StoreError> {
        let Some((_, e)) = self.entry(&format!("/f/{}", hex(id)))? else {
            return Ok(None);
        };
        let (Ok(owner), Ok(conversation)) = (
            u128::from_str_radix(&Self::text(&e, "owner"), 16),
            Self::text(&e, "conversation").parse::<ConvId>(),
        ) else {
            return Ok(None);
        };
        Ok(Some(ChatFile {
            id,
            owner,
            conversation,
            name: Self::text(&e, "name"),
            media: Self::text(&e, "type"),
            size: Self::number(&e, "size"),
            at_ms: Self::number(&e, "at"),
            blob: Self::text(&e, "blob").parse().ok(),
        }))
    }

    fn file_bytes(&self, id: u128) -> Result<Option<Vec<u8>>, StoreError> {
        let id = hex(id);
        // A file from before parts is one blob at `/<id>`.
        if let Some(whole) = self.blob(&format!("/{id}"))? {
            return Ok(Some(whole));
        }
        let mut bytes = Vec::new();
        for n in 0.. {
            match self.blob(&format!("/{id}/{n}"))? {
                Some(part) => bytes.extend_from_slice(&part),
                None if n == 0 => return Ok(None),
                None => break,
            }
        }
        Ok(Some(bytes))
    }

    fn delete_file(&self, id: u128) -> Result<(), StoreError> {
        let id = hex(id);
        self.remove(&format!("/f/{id}"))?;
        self.delete_parts(&id)
    }

    fn files_used(&self, owner: u128) -> Result<u64, StoreError> {
        Ok(self
            .entry(&format!("/a/{}/files", hex(owner)))?
            .map_or(0, |(_, e)| Self::number(&e, "bytes")))
    }

    fn set_files_used(&self, owner: u128, bytes: u64) -> Result<(), StoreError> {
        self.upsert(
            FILES_USED_KIND,
            &format!("/a/{}/files", hex(owner)),
            Some(owner),
            &[("bytes", bytes.to_string())],
        )
    }

    fn add_report(&self, r: &Report) -> Result<(), StoreError> {
        let mut fields = vec![
            ("by", hex(r.by)),
            ("account", hex(r.account)),
            ("at", r.at_ms.to_string()),
            ("reason", r.reason.clone()),
        ];
        if let Some(c) = r.conversation {
            fields.push(("conversation", c.to_string()));
            fields.push(("number", r.number.to_string()));
            fields.push(("excerpt", r.excerpt.clone()));
        }
        self.upsert(
            REPORT_KIND,
            &format!("/r/{}", hex(r.id)),
            Some(r.by),
            &fields,
        )
    }

    fn reports(&self, limit: usize) -> Result<Vec<Report>, StoreError> {
        let content = self.content();
        let page = content
            .list(
                &nex_db::Listing::latest(REPORT_KIND)
                    .updated()
                    .site(self.site.as_ref())
                    .limit(limit.clamp(1, 1000)),
            )
            .map_err(nex)?;
        let mut out = Vec::new();
        for item in page.items() {
            let Some(path) = item
                .route()
                .filter(|(site, _)| *site == &*self.site)
                .map(|(_, path)| path.to_owned())
            else {
                continue;
            };
            let Some(id) = path
                .strip_prefix("/r/")
                .and_then(|h| u128::from_str_radix(h, 16).ok())
            else {
                continue;
            };
            let Some((_, e)) = self.entry(&path)? else {
                continue;
            };
            let (Ok(by), Ok(account)) = (
                u128::from_str_radix(&Self::text(&e, "by"), 16),
                u128::from_str_radix(&Self::text(&e, "account"), 16),
            ) else {
                continue;
            };
            out.push(Report {
                id,
                at_ms: Self::number(&e, "at"),
                by,
                account,
                conversation: Self::text(&e, "conversation").parse().ok(),
                number: Self::number(&e, "number"),
                reason: Self::text(&e, "reason"),
                excerpt: Self::text(&e, "excerpt"),
            });
        }
        out.sort_by(|a, b| b.at_ms.cmp(&a.at_ms).then(b.id.cmp(&a.id)));
        out.truncate(limit);
        Ok(out)
    }

    fn remove_report(&self, id: u128) -> Result<bool, StoreError> {
        let path = format!("/r/{}", hex(id));
        if self.entry(&path)?.is_none() {
            return Ok(false);
        }
        self.remove(&path)?;
        Ok(true)
    }
}

impl NexChat {
    /// The bytes of the blob at `path` in the files site.
    fn blob(&self, path: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let content = self.content();
        let Some(route) = content.resolve(&self.files, path).map_err(nex)? else {
            return Ok(None);
        };
        let Some(e) = content.get(route.entity()).map_err(nex)? else {
            return Ok(None);
        };
        Ok(e.field("data")
            .and_then(nex_db::Value::as_text)
            .and_then(super::pictures::decode))
    }

    /// Deletes the blob at `path` in the files site; `false` when there was
    /// none.
    fn delete_blob(&self, path: &str) -> Result<bool, StoreError> {
        let content = self.content();
        match super::page_of(content.resolve(&self.files, path).map_err(nex)?) {
            Some(rid) => {
                content.delete(rid).map_err(nex)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Deletes file `id`'s bytes: the parts in order until one is missing,
    /// and the one blob of a file from before parts.
    fn delete_parts(&self, id: &str) -> Result<(), StoreError> {
        self.delete_blob(&format!("/{id}"))?;
        for n in 0.. {
            if !self.delete_blob(&format!("/{id}/{n}"))? {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{Group, GroupMember, GroupRole, GroupSettings};

    fn group(name: &str, banned: Vec<u128>) -> Group {
        Group {
            name: name.to_owned(),
            members: vec![GroupMember {
                account: 1,
                role: GroupRole::Owner,
                joined: 0,
            }],
            invited: Vec::new(),
            banned,
            settings: GroupSettings {
                cap: 50,
                advanced: false,
                history: 0,
                before_join: false,
                members_invite: false,
            },
        }
    }

    #[test]
    fn earlier_versions_are_kept_the_newest_ten_and_go_with_the_message() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([5; 16]);
        let said = |t: &str| {
            vec![crate::chat::Span {
                text: t.to_owned(),
                marks: 0,
                href: None,
                mention: None,
                file: None,
                from: None,
            }]
        };
        assert!(chat.edits(&id, 3).expect("none").is_empty());
        for n in 0..12u64 {
            chat.add_edit(&id, 3, n, &said(&format!("line {n}\nand \"more\"")))
                .expect("add");
        }
        let kept = chat.edits(&id, 3).expect("kept");
        assert_eq!(kept.len(), crate::chat::store::EDITS_KEPT);
        assert_eq!(kept[0].0, 2, "the oldest two went");
        assert_eq!(kept[9].1, said("line 11\nand \"more\""));
        chat.add_edit(&id, 4, 1, &said("four")).expect("add");
        chat.forget_edits(&id, 4).expect("forget");
        assert!(chat.edits(&id, 4).expect("gone").is_empty());
        chat.delete_messages(&id, 1, 3).expect("delete");
        assert!(chat.edits(&id, 3).expect("gone").is_empty());
    }

    #[test]
    fn push_subscriptions_round_trip_and_clear() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        assert!(chat.push_subs(1).expect("none").is_empty());
        let subs = vec![
            PushSub {
                endpoint: "https://fcm.googleapis.com/fcm/send/a".to_owned(),
                key: "BKeyOne".to_owned(),
                made_ms: 5,
            },
            PushSub {
                endpoint: "https://web.push.apple.com/b".to_owned(),
                key: "BKeyTwo".to_owned(),
                made_ms: 9,
            },
        ];
        chat.set_push_subs(1, &subs).expect("set");
        assert_eq!(chat.push_subs(1).expect("read"), subs);
        assert!(chat.push_subs(2).expect("other").is_empty());
        chat.set_push_subs(1, &subs[1..]).expect("set");
        assert_eq!(chat.push_subs(1).expect("read"), subs[1..].to_vec());
        chat.set_push_subs(1, &[]).expect("clear");
        assert!(chat.push_subs(1).expect("cleared").is_empty());
    }

    #[test]
    fn saved_messages_keep_their_first_time_and_stay_per_account() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let a = ConvId([1; 16]);
        let b = ConvId([2; 16]);
        chat.set_saved(1, &a, 7, 100, true).expect("save");
        chat.set_saved(1, &a, 7, 900, true)
            .expect("again keeps the first time");
        chat.set_saved(1, &b, 12, 200, true).expect("save");
        chat.set_saved(2, &a, 7, 300, true).expect("someone else's");
        let mut mine = chat.saved_of(1).expect("list");
        mine.sort();
        assert_eq!(mine, vec![(a, 7, 100), (b, 12, 200)]);
        assert_eq!(chat.saved_of(2).expect("list"), vec![(a, 7, 300)]);
        chat.set_saved(1, &a, 7, 0, false).expect("off");
        chat.set_saved(1, &a, 8, 0, false).expect("never saved");
        assert_eq!(chat.saved_of(1).expect("list"), vec![(b, 12, 200)]);
        assert!(chat.saved_of(3).expect("list").is_empty());
    }

    #[test]
    fn a_status_is_kept_replaced_and_cleared_per_account() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        assert_eq!(chat.status(1).expect("read"), None);
        let first = Status {
            text: "In a meeting".to_owned(),
            emoji: "📅".to_owned(),
            until_ms: 1_800_000_000_000,
        };
        chat.set_status(1, Some(&first)).expect("set");
        assert_eq!(chat.status(1).expect("read"), Some(first));
        let second = Status {
            text: String::new(),
            emoji: "🌴".to_owned(),
            until_ms: 0,
        };
        chat.set_status(1, Some(&second)).expect("replace");
        assert_eq!(chat.status(1).expect("read"), Some(second));
        assert_eq!(chat.status(2).expect("someone else"), None);
        chat.set_status(1, None).expect("clear");
        chat.set_status(1, None).expect("clear again");
        assert_eq!(chat.status(1).expect("read"), None);
    }

    #[test]
    fn mutes_and_blocks_are_kept_apart_per_person() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        chat.set_hushed(1, 2, true).expect("mute");
        chat.set_hushed(1, 3, true).expect("mute");
        chat.set_hushed(1, 3, true).expect("twice is once");
        chat.set_hushed(4, 1, true).expect("someone else's");
        chat.set_blocked(1, 5, true).expect("block");
        let mut muted = chat.hushed_of(1).expect("list");
        muted.sort_unstable();
        assert_eq!(muted, vec![2, 3]);
        assert_eq!(chat.blocks_of(1).expect("list"), vec![5]);
        assert_eq!(chat.hushed_of(4).expect("list"), vec![1]);
        chat.set_hushed(1, 2, false).expect("unmute");
        chat.set_hushed(1, 9, false).expect("never muted");
        assert_eq!(chat.hushed_of(1).expect("list"), vec![3]);
        assert!(chat.hushed_of(7).expect("list").is_empty());
    }

    #[test]
    fn reports_are_kept_listed_newest_first_and_removed() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let first = Report {
            id: 0x11,
            at_ms: 5,
            by: 1,
            account: 2,
            conversation: Some(ConvId([3; 16])),
            number: 7,
            reason: "spam".to_owned(),
            excerpt: "buy now".to_owned(),
        };
        let second = Report {
            id: 0x22,
            at_ms: 9,
            by: 4,
            account: 2,
            conversation: None,
            number: 0,
            reason: String::new(),
            excerpt: String::new(),
        };
        chat.add_report(&first).expect("add");
        chat.add_report(&second).expect("add");
        assert_eq!(
            chat.reports(10).expect("list"),
            vec![second.clone(), first.clone()]
        );
        assert_eq!(chat.reports(1).expect("list"), vec![second]);
        assert!(chat.remove_report(0x22).expect("remove"));
        assert!(!chat.remove_report(0x22).expect("remove"));
        assert_eq!(chat.reports(10).expect("list"), vec![first]);
    }

    #[test]
    fn a_file_is_kept_apart_and_deleted_whole() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let file = ChatFile {
            id: 0xabc,
            owner: 5,
            conversation: ConvId([9; 16]),
            name: "notes.txt".to_owned(),
            media: "text/plain; charset=utf-8".to_owned(),
            size: 3,
            at_ms: 1,
            blob: None,
        };
        chat.put_file(&file, b"hey").expect("put");
        assert_eq!(chat.file(0xabc).expect("read"), Some(file));
        assert_eq!(chat.file_bytes(0xabc).expect("read"), Some(b"hey".to_vec()));
        chat.set_files_used(5, 3).expect("used");
        assert_eq!(chat.files_used(5).expect("used"), 3);
        chat.delete_file(0xabc).expect("delete");
        assert_eq!(chat.file(0xabc).expect("read"), None);
        assert_eq!(chat.file_bytes(0xabc).expect("read"), None);
    }

    #[test]
    fn blob_counts_are_kept_and_an_unreferenced_blob_is_listed() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = BlobId::of(b"x");
        assert_eq!(chat.blob_refs(&id).expect("refs"), 0);
        chat.set_blob_refs(&id, 2, 5).expect("set");
        assert_eq!(chat.blob_refs(&id).expect("refs"), 2);
        assert!(chat.unreferenced_blobs().expect("list").is_empty());
        chat.set_blob_refs(&id, 0, 7).expect("none");
        assert_eq!(chat.blob_refs(&id).expect("refs"), 0);
        assert_eq!(chat.unreferenced_blobs().expect("list"), vec![(id, 7)]);
        chat.set_blob_refs(&id, 1, 8).expect("again");
        assert!(chat.unreferenced_blobs().expect("list").is_empty());
        chat.set_blob_refs(&id, 0, 9).expect("none");
        chat.forget_blob(&id).expect("forget");
        assert!(chat.unreferenced_blobs().expect("list").is_empty());
        // A file record names its blob.
        let file = ChatFile {
            id: 0xf11e,
            owner: 5,
            conversation: ConvId([9; 16]),
            name: "a.txt".to_owned(),
            media: "text/plain; charset=utf-8".to_owned(),
            size: 1,
            at_ms: 1,
            blob: Some(id),
        };
        chat.put_file(&file, &[]).expect("put");
        assert_eq!(chat.file(0xf11e).expect("read"), Some(file));
    }

    #[test]
    fn a_big_file_is_kept_in_parts_and_deleted_whole() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        // Over the content engine's 1 MiB field many times, and not a whole
        // number of parts.
        let bytes: Vec<u8> = (0..(3 * PART + 1234))
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let file = ChatFile {
            id: 0xb16,
            owner: 5,
            conversation: ConvId([9; 16]),
            name: "big.png".to_owned(),
            media: "image/png".to_owned(),
            size: bytes.len() as u64,
            at_ms: 1,
            blob: None,
        };
        chat.put_file(&file, &bytes).expect("put");
        assert_eq!(chat.file_bytes(0xb16).expect("read"), Some(bytes));
        chat.delete_file(0xb16).expect("delete");
        assert_eq!(chat.file_bytes(0xb16).expect("read"), None);
        for n in 0..5 {
            assert_eq!(
                chat.blob(&format!("/{}/{n}", hex(0xb16))).expect("read"),
                None
            );
        }
    }

    #[test]
    fn a_file_from_before_parts_is_still_read_and_deleted() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = hex(0xd1d);
        let blob = nex_db::Entity::new(BLOB_KIND)
            .site(chat.files.as_ref())
            .path(format!("/{id}"))
            .author(account_id(5))
            .field("data", super::super::pictures::encode(b"old"));
        chat.content().put(blob).expect("put");
        assert_eq!(chat.file_bytes(0xd1d).expect("read"), Some(b"old".to_vec()));
        chat.delete_file(0xd1d).expect("delete");
        assert_eq!(chat.file_bytes(0xd1d).expect("read"), None);
    }

    #[test]
    fn a_message_deleted_takes_its_files_records_in_the_same_commit() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([7; 16]);
        let file = ChatFile {
            id: 0xf11e,
            owner: 0xa11,
            conversation: id,
            name: "notes.txt".to_owned(),
            media: "text/plain; charset=utf-8".to_owned(),
            size: 3,
            at_ms: 1,
            blob: None,
        };
        chat.put_file(&file, b"hey").expect("put");
        let mut m = msg(id, 1, "here");
        m.body.push(crate::chat::Span {
            text: "notes.txt".to_owned(),
            marks: 256, // a file span
            file: Some(0xf11e),
            ..crate::chat::Span::default()
        });
        assert!(chat.append(&m).expect("append"));
        lock(&chat.cache).forget(&(id, 0));
        let m = chat.message(&id, 1).expect("read").expect("kept");
        assert!(m.body.iter().any(|s| s.file == Some(0xf11e)), "{m:?}");
        let mut gone = m.clone();
        gone.body.clear();
        gone.deleted_by = Some(0xa11);
        // Stopped inside the commit: the message and its file as they were.
        super::super::stop_at(Some("chat: old bucket gone, new one not yet written"));
        assert!(chat.replace_dropping(&gone, &[0xf11e]).is_err());
        super::super::stop_at(None);
        lock(&chat.cache).forget(&(id, 0));
        assert_eq!(chat.message(&id, 1).expect("read"), Some(m));
        assert!(chat.file(0xf11e).expect("file").is_some());
        // Whole: the message gone and the record with it, so the file is
        // never served again; its bytes wait to be let go.
        assert!(chat.replace_dropping(&gone, &[0xf11e]).expect("replace"));
        lock(&chat.cache).forget(&(id, 0));
        assert_eq!(chat.message(&id, 1).expect("read"), Some(gone));
        assert_eq!(chat.file(0xf11e).expect("file"), None);
        assert_eq!(
            chat.file_bytes(0xf11e).expect("bytes"),
            Some(b"hey".to_vec())
        );
        chat.delete_file(0xf11e).expect("let go");
        assert_eq!(chat.file_bytes(0xf11e).expect("bytes"), None);
    }

    #[test]
    fn a_group_deleted_goes_with_its_conversation_in_one_commit() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([5; 16]);
        let c = crate::chat::Conversation {
            id,
            kind: crate::chat::ConvKind::Group,
            members: vec![1, 2],
            last: 0,
            at_ms: 0,
        };
        assert!(chat.create(&c).expect("create"));
        chat.put_group(&id, &group("Crew", Vec::new()))
            .expect("group");
        super::super::stop_at(Some("chat: conversation gone, its record not yet"));
        assert!(chat.delete_conversation(&id).is_err());
        super::super::stop_at(None);
        assert!(chat.conversation(&id).expect("read").is_some());
        assert!(chat.group(&id).expect("group").is_some());
        chat.delete_conversation(&id).expect("delete");
        assert!(chat.conversation(&id).expect("read").is_none());
        assert!(chat.group(&id).expect("group").is_none());
    }

    fn msg(id: ConvId, number: u64, text: &str) -> Message {
        Message {
            conversation: id,
            number,
            author: 0xa11,
            at_ms: 1000 + number,
            body: vec![crate::chat::Span {
                text: text.to_owned(),
                ..crate::chat::Span::default()
            }],
            edited_ms: 0,
            deleted_by: None,
            reactions: Vec::new(),
            thread: None,
            replies: 0,
            reply_ms: 0,
            poll: None,
        }
    }

    /// How many entities of `kind` the chat's site holds.
    fn count(chat: &NexChat, kind: &str) -> usize {
        let content = chat.content();
        let mut page = content
            .list(
                &nex_db::Listing::latest(kind)
                    .site(chat.site.as_ref())
                    .limit(1000),
            )
            .expect("list");
        let mut n = page.items().len();
        while let Some(c) = page.next() {
            page = content.next_page(c).expect("page");
            n += page.items().len();
        }
        n
    }

    #[test]
    fn messages_live_in_buckets_and_read_back_as_written() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([5; 16]);
        let total = BUCKET * 3 + 5;
        let text = |n: u64| format!("line {n}\nand a \"quote\" \\ too");
        for n in 1..=total {
            assert!(chat.append(&msg(id, n, &text(n))).expect("append"));
        }
        assert!(
            !chat.append(&msg(id, 7, "again")).expect("append"),
            "a number is taken once"
        );
        assert_eq!(
            count(&chat, BUCKET_KIND),
            4,
            "{total} messages in four buckets"
        );
        for n in 1..=total {
            assert_eq!(
                chat.message(&id, n).expect("read"),
                Some(msg(id, n, &text(n)))
            );
        }
        assert_eq!(chat.message(&id, total + 1).expect("read"), None);
        assert_eq!(chat.message(&ConvId([6; 16]), 1).expect("read"), None);

        // Edits, reactions, threads and deletion are kept with the rest.
        let mut m = msg(id, 70, "edited");
        m.edited_ms = 9;
        m.deleted_by = Some(0xb0b);
        m.reactions = vec![(crate::chat::REACTIONS[2].to_owned(), vec![1, 2])];
        m.thread = Some(3);
        m.replies = 4;
        m.reply_ms = 5;
        m.poll = Some(Box::new(crate::chat::Poll {
            options: vec!["Yes".to_owned(), "No	tab".to_owned()],
            multi: true,
            ends_ms: 7,
            closed_ms: 0,
            votes: vec![(1, 3), (2, 1)],
        }));
        m.body.push(crate::chat::Span {
            text: " and more".to_owned(),
            ..crate::chat::Span::default()
        });
        assert!(chat.replace(&m).expect("replace"));
        assert_eq!(chat.message(&id, 70).expect("read"), Some(m));
        assert!(
            !chat.replace(&msg(id, total + 9, "none")).expect("replace"),
            "nothing to replace"
        );

        // A range across a bucket's edge goes, and nothing else.
        chat.delete_messages(&id, BUCKET - 2, BUCKET + 1)
            .expect("delete");
        for n in 1..=total {
            let gone = (BUCKET - 2..=BUCKET + 1).contains(&n);
            assert_eq!(
                chat.message(&id, n).expect("read").is_none(),
                gone,
                "message {n}"
            );
        }
        // A bucket left empty goes too.
        chat.delete_messages(&id, BUCKET * 3, total)
            .expect("delete");
        assert_eq!(count(&chat, BUCKET_KIND), 3);
    }

    #[test]
    fn messages_too_big_for_their_bucket_are_kept_on_their_own() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([4; 16]);
        let big = |n: u64| format!("{n} {}", "x".repeat(100_000));
        for n in 1..=5 {
            assert!(chat.append(&msg(id, n, &big(n))).expect("append"));
        }
        // Two fit in a bucket's 256 KiB; the rest are kept on their own.
        assert_eq!(count(&chat, BUCKET_KIND), 1);
        assert_eq!(count(&chat, BIG_KIND), 3);
        assert!(
            !chat.append(&msg(id, 4, "again")).expect("append"),
            "a number kept on its own is taken"
        );
        for n in 1..=5 {
            assert_eq!(
                chat.message(&id, n).expect("read"),
                Some(msg(id, n, &big(n)))
            );
        }
        // An edit that makes one small brings it back into its bucket;
        // one that stays big stays on its own.
        assert!(chat.replace(&msg(id, 4, "small")).expect("replace"));
        assert_eq!(count(&chat, BIG_KIND), 2);
        assert_eq!(
            chat.message(&id, 4).expect("read"),
            Some(msg(id, 4, "small"))
        );
        assert!(chat.replace(&msg(id, 5, &big(50))).expect("replace"));
        assert_eq!(count(&chat, BIG_KIND), 2);
        assert_eq!(
            chat.message(&id, 5).expect("read"),
            Some(msg(id, 5, &big(50)))
        );
        // One in its bucket that grows goes out on its own.
        assert!(chat.replace(&msg(id, 4, &big(40))).expect("replace"));
        assert_eq!(count(&chat, BIG_KIND), 3);
        assert_eq!(
            chat.message(&id, 4).expect("read"),
            Some(msg(id, 4, &big(40)))
        );
        // Deleting them takes those kept on their own too.
        chat.delete_messages(&id, 1, 5).expect("delete");
        assert_eq!(count(&chat, BIG_KIND), 0);
        assert_eq!(count(&chat, BUCKET_KIND), 0);
    }

    #[test]
    fn two_writers_in_one_conversation_lose_nothing() {
        let db = NexDb::open_temporary().expect("db");
        let chat = std::sync::Arc::new(NexChat::new(db, super::super::DEFAULT_REALM));
        let id = ConvId([8; 16]);
        let writers: Vec<_> = (0..4u64)
            .map(|w| {
                let chat = chat.clone();
                std::thread::spawn(move || {
                    for i in 0..100u64 {
                        let n = i * 4 + w + 1;
                        assert!(chat.append(&msg(id, n, "x")).expect("append"));
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().expect("writer");
        }
        for n in 1..=400 {
            assert!(chat.message(&id, n).expect("read").is_some(), "message {n}");
        }
    }

    #[test]
    fn messages_kept_one_per_entity_move_into_buckets_as_they_were() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let (a, b) = (ConvId([1; 16]), ConvId([2; 16]));
        // As messages were kept before buckets.
        let old = |m: &Message| {
            let mut fields = vec![
                ("author", hex(m.author)),
                ("at", m.at_ms.to_string()),
                ("body", crate::chat::spans_json(&m.body)),
            ];
            if m.edited_ms > 0 {
                fields.push(("edited", m.edited_ms.to_string()));
            }
            if let Some(by) = m.deleted_by {
                fields.push(("deleted", hex(by)));
            }
            if !m.reactions.is_empty() {
                fields.push(("reactions", crate::chat::reactions_text(&m.reactions)));
            }
            if let Some(t) = m.thread {
                fields.push(("thread", t.to_string()));
            }
            if m.replies > 0 {
                fields.push(("replies", m.replies.to_string()));
                fields.push(("reply_at", m.reply_ms.to_string()));
            }
            assert!(
                chat.put(
                    MESSAGE_KIND,
                    &format!("/c/{}/m/{:020}", m.conversation, m.number),
                    Some(m.author),
                    &fields,
                )
                .expect("put")
            );
        };
        let mut kept = Vec::new();
        for n in 1..=150 {
            let mut m = msg(a, n, &format!("a{n}"));
            if n % 7 == 0 {
                m.edited_ms = 3;
                m.reactions = vec![(crate::chat::REACTIONS[0].to_owned(), vec![9])];
            }
            if n == 20 {
                m.deleted_by = Some(0xa11);
                m.body.clear();
            }
            if (10..=12).contains(&n) {
                m.body[0].text = format!("{n} {}", "y".repeat(150_000));
            }
            old(&m);
            kept.push(m);
        }
        for n in 1..=3 {
            let m = msg(b, n, "b");
            old(&m);
            kept.push(m);
        }
        assert!(chat.has_unbucketed_messages().expect("check"));
        assert_eq!(chat.bucket_messages().expect("move"), 153);
        assert!(!chat.has_unbucketed_messages().expect("check"));
        assert_eq!(count(&chat, MESSAGE_KIND), 0);
        assert_eq!(count(&chat, BUCKET_KIND), 4, "a: 0, 1, 2; b: 0");
        assert_eq!(count(&chat, BIG_KIND), 2, "one of the three big ones fits");
        for m in &kept {
            assert_eq!(
                chat.message(&m.conversation, m.number)
                    .expect("read")
                    .as_ref(),
                Some(m)
            );
        }
        // New messages go on after them, and a second run has nothing to do.
        assert!(chat.append(&msg(a, 151, "after")).expect("append"));
        assert_eq!(chat.bucket_messages().expect("move"), 0);
    }

    #[test]
    fn a_conversation_being_rewritten_is_always_found() {
        use crate::chat::store::{ConvKind, Conversation};
        let db = NexDb::open_temporary().expect("db");
        let chat = std::sync::Arc::new(NexChat::new(db, super::super::DEFAULT_REALM));
        let id = ConvId([9; 16]);
        chat.create(&Conversation {
            id,
            kind: ConvKind::Direct,
            members: vec![1, 2],
            last: 0,
            at_ms: 0,
        })
        .expect("create");
        // One writer moves the conversation on, as every message does; the
        // reader, as every send does, must find it each time.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (chat, stop) = (chat.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) && n < 3000 {
                    n += 1;
                    chat.set_last(&id, n, n).expect("set_last");
                }
            })
        };
        let mut missed = 0;
        for _ in 0..3000 {
            match chat.conversation(&id).expect("read") {
                Some(c) => assert_eq!(c.members, vec![1, 2]),
                None => missed += 1,
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().expect("writer");
        assert_eq!(
            missed, 0,
            "reads found no conversation while it was rewritten"
        );
    }

    #[test]
    fn records_are_overwritten_without_history() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([7; 16]);
        let revisions = |chat: &NexChat, path: &str| {
            let (rid, _) = chat.entry(path).expect("read").expect("there");
            chat.content().revisions(rid).expect("revisions").len()
        };
        // A record changed again and again keeps one revision, never a
        // history that grows with each change.
        for n in 0..20u128 {
            chat.put_group(&id, &group("Team", (0..n).collect()))
                .expect("put");
        }
        let path = format!("/c/{id}/g");
        assert_eq!(revisions(&chat, &path), 1);
        assert_eq!(
            chat.group(&id).expect("read").map(|g| g.banned.len()),
            Some(19)
        );
        // Writing what is there already writes nothing.
        let (before, _) = chat.entry(&path).expect("read").expect("there");
        chat.put_group(&id, &group("Team", (0..19).collect()))
            .expect("put");
        let (after, _) = chat.entry(&path).expect("read").expect("there");
        assert_eq!(before, after, "the same entity, untouched");
        // So does every hot record: a read marker, a usage count.
        for n in 1..=20 {
            chat.set_read(&id, 2, n).expect("read marker");
            chat.set_usage(
                2,
                crate::chat::Usage {
                    started: 1,
                    messages: n,
                    seen_ms: 0,
                },
            )
            .expect("usage");
        }
        assert_eq!(revisions(&chat, &format!("/c/{id}/r/{:032x}", 2)), 1);
        assert_eq!(revisions(&chat, &format!("/q/{:032x}", 2)), 1);
        assert_eq!(chat.read_marker(&id, 2).expect("read"), 20);
        // What a leaver kept goes.
        chat.forget_member(&id, 2).expect("forget");
        assert_eq!(chat.read_marker(&id, 2).expect("read"), 0);
    }

    #[test]
    fn threads_and_what_is_unread_in_them_are_kept() {
        let db = NexDb::open_temporary().expect("db");
        let chat = NexChat::new(db, super::super::DEFAULT_REALM);
        let id = ConvId([7; 16]);
        let parent = Message {
            conversation: id,
            number: 3,
            author: 1,
            at_ms: 5,
            body: Vec::new(),
            edited_ms: 0,
            deleted_by: None,
            reactions: Vec::new(),
            thread: None,
            replies: 2,
            reply_ms: 9,
            poll: None,
        };
        let reply = Message {
            number: 4,
            thread: Some(3),
            replies: 0,
            reply_ms: 0,
            ..parent.clone()
        };
        assert!(chat.append(&parent).expect("append"));
        assert!(chat.append(&reply).expect("append"));
        assert_eq!(chat.message(&id, 3).expect("read"), Some(parent));
        assert_eq!(chat.message(&id, 4).expect("read"), Some(reply));
        assert_eq!(chat.thread(&id, 3).expect("read"), None);
        let t = Thread {
            replies: vec![4, 9],
            followers: vec![1, 0xabc],
        };
        chat.set_thread(&id, 3, &t).expect("put");
        assert_eq!(chat.thread(&id, 3).expect("read"), Some(t));
        assert_eq!(chat.add_thread_unread(1, &id, 3, 4).expect("add"), 1);
        assert_eq!(chat.add_thread_unread(1, &id, 3, 9).expect("add"), 2);
        assert_eq!(chat.thread_unread_of(1).expect("list"), vec![(id, 3, 2, 9)]);
        assert!(chat.thread_unread_of(2).expect("list").is_empty());
        chat.clear_thread_unread(1, &id, 3).expect("clear");
        assert!(chat.thread_unread_of(1).expect("list").is_empty());
        // A thread goes with its parent.
        chat.delete_messages(&id, 3, 3).expect("delete");
        assert_eq!(chat.thread(&id, 3).expect("read"), None);
    }

    #[test]
    fn a_poll_and_its_end_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!(
            "wasp-poll-restart-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        let id = ConvId([7; 16]);
        let mut m = msg(id, 1, "Which day?");
        m.poll = Some(Box::new(crate::chat::Poll {
            options: vec!["Mon".to_owned(), "Tue".to_owned()],
            multi: false,
            ends_ms: 4_102_444_800_000,
            closed_ms: 0,
            votes: vec![(0xa11, 1), (0xb0b, 2)],
        }));
        {
            let db = NexDb::open(&dir).expect("db");
            let chat = NexChat::new(db.clone(), super::super::DEFAULT_REALM);
            assert!(chat.append(&m).expect("append"));
            drop(chat);
            db.close(std::time::Duration::from_secs(5)).expect("closed");
        }
        let db = NexDb::open(&dir).expect("reopened");
        let chat = NexChat::new(db.clone(), super::super::DEFAULT_REALM);
        let back = chat.message(&id, 1).expect("read").expect("kept");
        assert_eq!(
            back.poll, m.poll,
            "its answers, votes and end, as they were"
        );
        assert!(!back.poll.as_ref().expect("poll").closed(1_800_000_000_000));
        assert!(back.poll.as_ref().expect("poll").closed(4_102_444_800_000));
        drop(chat);
        let _ = db.close(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
