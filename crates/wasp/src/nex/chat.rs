//! The messenger's store on nex-db (G-83): one content site per realm
//! (`wasp-chat`, or `wasp-chat-<realm>`), an entity per conversation, per
//! message, per read marker, per mute, per block and per account's usage, and
//! an index entry per member authored by its account.

use std::sync::Arc;

use super::{NexDb, StoreError, nex};
use crate::blob::BlobId;
use crate::chat::store::{ChatFile, ChatStore, Conversation, Report, Thread, Usage};
use crate::chat::{ConvId, Group, Message, Room};

/// How often [`NexChat::entry`] reads a route with nothing behind it
/// again: a few yields, then a few 1 ms waits, while a commit is applied.
const ENTRY_TRIES: u32 = 24;

const CONV_KIND: &str = "chat_conv";
const MEMBER_KIND: &str = "chat_member";
const MESSAGE_KIND: &str = "chat_msg";
const READ_KIND: &str = "chat_read";
const MUTE_KIND: &str = "chat_mute";
const BLOCK_KIND: &str = "chat_block";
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

/// The messenger's store for one realm.
#[derive(Clone, Debug)]
pub struct NexChat {
    db: NexDb,
    site: Arc<str>,
    /// Where files' bytes are kept (`<site>-files`), so reading the
    /// messenger's records never reads a file.
    files: Arc<str>,
}

fn hex(account: u128) -> String {
    format!("{account:032x}")
}

fn account_id(account: u128) -> nex_db::AccountId {
    nex_db::AccountId::from_bytes(account.to_be_bytes())
}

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
        }
    }

    fn content(&self) -> nex_db::Content<'_> {
        self.db.db().content()
    }

    /// The published entry at `path`, when there is one.
    ///
    /// [`upsert`](Self::upsert) replaces a record with a new entity in one
    /// commit, and while that commit is applied the route can still point
    /// at the old entity, already gone. A route with nothing behind it is
    /// read again, briefly, so a conversation in use never seems not to
    /// exist; a path with no route answers at once.
    fn entry(&self, path: &str) -> Result<Option<(nex_db::EntityId, nex_db::Entry)>, StoreError> {
        let content = self.content();
        for attempt in 0..ENTRY_TRIES {
            let Some(route) = content.resolve(&self.site, path).map_err(nex)? else {
                return Ok(None);
            };
            let rid = route.entity();
            if let Some(e) = content.get(rid).map_err(nex)? {
                return Ok(Some((rid, e)));
            }
            if attempt < 8 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        Ok(None)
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

    /// A message's fields; `edited` and `deleted` only when there is
    /// something to say, so older records read the same.
    fn message_fields(m: &Message) -> Vec<(&'static str, String)> {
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
        if let Some(parent) = m.thread {
            fields.push(("thread", parent.to_string()));
        }
        if m.replies > 0 {
            fields.push(("replies", m.replies.to_string()));
            fields.push(("reply_at", m.reply_ms.to_string()));
        }
        fields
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
        self.put(
            MESSAGE_KIND,
            &format!("/c/{}/m/{:020}", m.conversation, m.number),
            Some(m.author),
            &Self::message_fields(m),
        )
    }

    fn replace(&self, m: &Message) -> Result<bool, StoreError> {
        let path = format!("/c/{}/m/{:020}", m.conversation, m.number);
        if self.entry(&path)?.is_none() {
            return Ok(false);
        }
        // No revision is kept: an edited or deleted message's old text is
        // gone from the database.
        self.upsert(
            MESSAGE_KIND,
            &path,
            Some(m.author),
            &Self::message_fields(m),
        )?;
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
        let Some((_, e)) = self.entry(&format!("/c/{id}/m/{number:020}"))? else {
            return Ok(None);
        };
        let body = crate::chat::spans_from_json(&Self::text(&e, "body")).unwrap_or_default();
        Ok(Some(Message {
            conversation: *id,
            number,
            author: u128::from_str_radix(&Self::text(&e, "author"), 16).unwrap_or(0),
            at_ms: Self::number(&e, "at"),
            body,
            edited_ms: Self::number(&e, "edited"),
            deleted_by: u128::from_str_radix(&Self::text(&e, "deleted"), 16).ok(),
            reactions: crate::chat::reactions_from_text(&Self::text(&e, "reactions")),
            thread: Self::text(&e, "thread").parse().ok(),
            replies: Self::number(&e, "replies"),
            reply_ms: Self::number(&e, "reply_at"),
        }))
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
        let content = self.content();
        let mut page = content
            .list(
                &nex_db::Listing::latest(BLOCK_KIND)
                    .site(self.site.as_ref())
                    .by_author(account_id(who))
                    .limit(1000),
            )
            .map_err(nex)?;
        let prefix = format!("/b/{}/", hex(who));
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
        self.remove(&format!("/c/{id}"))?;
        self.remove(&format!("/c/{id}/g"))?;
        self.remove(&format!("/c/{id}/room"))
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
        for n in from..=to {
            self.remove(&format!("/c/{id}/m/{n:020}"))?;
            // A thread goes with its parent.
            self.remove(&format!("/c/{id}/t/{n:020}"))?;
        }
        Ok(())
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
        match content.resolve(&self.files, path).map_err(nex)? {
            Some(route) => {
                content.delete(route.entity()).map_err(nex)?;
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
}
