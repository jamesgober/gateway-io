//! Where the messenger keeps its conversations: a backend-neutral trait, so
//! the messenger is tied to no one database (G-83), and a store in memory.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use crate::content::StoreError;

use super::push::PushSub;
use super::{ConvId, Group, Message, Room, Span};
use crate::blob::BlobId;

/// What a conversation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConvKind {
    /// Two accounts (G-83).
    Direct,
    /// A group with a record of its members (G-84).
    Group,
    /// A room people walk into (G-85).
    Room,
}

impl ConvKind {
    /// Its name in records and frames.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ConvKind::Direct => "direct",
            ConvKind::Group => "group",
            ConvKind::Room => "room",
        }
    }

    /// The kind `name` names; a record without one is direct.
    #[must_use]
    pub fn from_name(name: &str) -> ConvKind {
        match name {
            "group" => ConvKind::Group,
            "room" => ConvKind::Room,
            _ => ConvKind::Direct,
        }
    }
}

/// One conversation: its id, its members, and its last message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    /// Its id.
    pub id: ConvId,
    /// What it is (a group's members are in its group record, a room's
    /// rules in its room record).
    pub kind: ConvKind,
    /// A direct conversation's two members, in order; empty for a group.
    pub members: Vec<u128>,
    /// The number of its last message; 0 for none.
    pub last: u64,
    /// When its last message was sent (ms since 1970); 0 for none.
    pub at_ms: u64,
}

/// What one account has used of its quotas.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Conversations it started.
    pub started: u64,
    /// Messages it sent.
    pub messages: u64,
    /// When its last connection closed, in ms since the epoch; 0 for never.
    pub seen_ms: u64,
}

/// What an account says about itself for now (G-146): a line of text, an
/// emoji, and when it ends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Plain text, at most [`STATUS_TEXT_MAX`](super::status::STATUS_TEXT_MAX)
    /// characters; may be empty when there is an emoji.
    pub text: String,
    /// One emoji, or empty.
    pub emoji: String,
    /// When it ends, in ms since the epoch; 0 for when it is cleared.
    pub until_ms: u64,
}

impl Status {
    /// Whether it still holds at `now_ms`.
    #[must_use]
    pub fn holds(&self, now_ms: u64) -> bool {
        self.until_ms == 0 || self.until_ms > now_ms
    }
}

/// The messenger's storage. Every call is one account's or one
/// conversation's. Numbering is the caller's: `append` is told the number
/// and keeps the message only while that number is free, so a number is
/// never written twice, even by two processes.
pub trait ChatStore: Send + Sync + 'static {
    /// The conversation `id`, when there is one.
    fn conversation(&self, id: &ConvId) -> Result<Option<Conversation>, StoreError>;
    /// Keeps `c` when there is no conversation with its id yet: `false`
    /// when there was one (nothing changes then).
    fn create(&self, c: &Conversation) -> Result<bool, StoreError>;
    /// Puts conversation `id` at the front of `account`'s list, adding it
    /// when it is not there.
    fn index(&self, account: u128, id: &ConvId) -> Result<(), StoreError>;
    /// One page of `account`'s list, the most recent first, from `after`
    /// (what the page before gave): the ids, and where the next page starts.
    ///
    /// # Errors
    ///
    /// [`StoreErrorKind::Invalid`](crate::content::StoreErrorKind) when
    /// `after` is not one.
    fn conversations_of(
        &self,
        account: u128,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ConvId>, Option<String>), StoreError>;
    /// Keeps `message` when its number is free in its conversation: `false`
    /// when the number is taken (nothing is written then).
    fn append(&self, message: &Message) -> Result<bool, StoreError>;
    /// The conversation's last message is `number`, sent at `at_ms`; a
    /// lower number than the one kept changes nothing.
    fn set_last(&self, id: &ConvId, number: u64, at_ms: u64) -> Result<(), StoreError>;
    /// Message `number` of the conversation.
    fn message(&self, id: &ConvId, number: u64) -> Result<Option<Message>, StoreError>;
    /// Writes `message` over the one kept with its number, keeping nothing
    /// of the old one: `false` when there is none (nothing is written then).
    fn replace(&self, message: &Message) -> Result<bool, StoreError>;
    /// [`replace`](Self::replace), and the records of `files` deleted with
    /// it, so a file is never fetched once the message that sent it is
    /// gone. A store that can do both in one commit should; this default
    /// deletes the records first, so a stop between leaves the message
    /// naming files that are gone, never a gone message's file. Their
    /// bytes, and the room they took, are let go after, with
    /// [`delete_file`](Self::delete_file).
    fn replace_dropping(&self, message: &Message, files: &[u128]) -> Result<bool, StoreError> {
        if self
            .message(&message.conversation, message.number)?
            .is_none()
        {
            return Ok(false);
        }
        for f in files {
            self.delete_file(*f)?;
        }
        self.replace(message)
    }
    /// The last message `account` read there; 0 for none.
    fn read_marker(&self, id: &ConvId, account: u128) -> Result<u64, StoreError>;
    /// `account` read up to `number` there.
    fn set_read(&self, id: &ConvId, account: u128, number: u64) -> Result<(), StoreError>;
    /// Whether `account` muted the conversation.
    fn muted(&self, id: &ConvId, account: u128) -> Result<bool, StoreError>;
    /// Mutes or unmutes it for `account`.
    fn set_muted(&self, id: &ConvId, account: u128, on: bool) -> Result<(), StoreError>;
    /// Whether `who` blocked `whom`.
    fn blocked(&self, who: u128, whom: u128) -> Result<bool, StoreError>;
    /// `who` blocks or unblocks `whom`.
    fn set_blocked(&self, who: u128, whom: u128, on: bool) -> Result<(), StoreError>;
    /// Everyone `who` blocked (at most 10,000).
    fn blocks_of(&self, who: u128) -> Result<Vec<u128>, StoreError>;
    /// `who` mutes or unmutes `whom`: lighter than a block, only `who`
    /// stops seeing and hearing from `whom` in rooms.
    fn set_hushed(&self, who: u128, whom: u128, on: bool) -> Result<(), StoreError>;
    /// Everyone `who` muted (at most 10,000).
    fn hushed_of(&self, who: u128) -> Result<Vec<u128>, StoreError>;
    /// `account` saves message `number` of conversation `id` for later,
    /// at `at_ms`, or takes it off its saved list.
    fn set_saved(
        &self,
        account: u128,
        id: &ConvId,
        number: u64,
        at_ms: u64,
        on: bool,
    ) -> Result<(), StoreError>;
    /// What `account` saved: each conversation, message number, and when
    /// it was saved, in no set order (at most 1,000).
    fn saved_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64)>, StoreError>;
    /// The browsers `account` asked to be notified in while away (Web
    /// Push), the oldest first.
    fn push_subs(&self, account: u128) -> Result<Vec<PushSub>, StoreError>;
    /// Keeps `subs` as `account`'s list, in place of the one kept; empty
    /// forgets it.
    fn set_push_subs(&self, account: u128, subs: &[PushSub]) -> Result<(), StoreError>;
    /// `account`'s status as it was kept, ended or not.
    fn status(&self, account: u128) -> Result<Option<Status>, StoreError>;
    /// Keeps `account`'s status, or clears it with `None`.
    fn set_status(&self, account: u128, status: Option<&Status>) -> Result<(), StoreError>;
    /// What `account` has used of its quotas.
    fn usage(&self, account: u128) -> Result<Usage, StoreError>;
    /// Keeps what `account` has used.
    fn set_usage(&self, account: u128, usage: Usage) -> Result<(), StoreError>;
    /// The record of group `id`, when there is one.
    fn group(&self, id: &ConvId) -> Result<Option<Group>, StoreError>;
    /// Keeps group `id`'s record.
    fn put_group(&self, id: &ConvId, group: &Group) -> Result<(), StoreError>;
    /// Takes conversation `id` out of `account`'s list.
    fn unindex(&self, account: u128, id: &ConvId) -> Result<(), StoreError>;
    /// Notes, or forgets, that `account` holds an invite to group `id`.
    fn set_invited(&self, account: u128, id: &ConvId, on: bool) -> Result<(), StoreError>;
    /// The groups `account` holds invites to (at most 1,000).
    fn invites_of(&self, account: u128) -> Result<Vec<ConvId>, StoreError>;
    /// Deletes conversation `id`'s record and its group or room record, so
    /// no one reaches it from now on. Its messages go with
    /// [`delete_messages`](Self::delete_messages), and each member's marks
    /// with [`forget_member`](Self::forget_member).
    fn delete_conversation(&self, id: &ConvId) -> Result<(), StoreError>;
    /// Forgets what `account` kept in conversation `id`: its read marker and
    /// its mute.
    fn forget_member(&self, id: &ConvId, account: u128) -> Result<(), StoreError>;
    /// The record of room `id`, when there is one.
    fn room(&self, id: &ConvId) -> Result<Option<Room>, StoreError>;
    /// Keeps room `id`'s record.
    fn put_room(&self, id: &ConvId, room: &Room) -> Result<(), StoreError>;
    /// Every room (at most 1,000,000).
    fn rooms(&self) -> Result<Vec<(ConvId, Room)>, StoreError>;
    /// Deletes messages `from` to `to` (both included) of conversation
    /// `id`, those that are there.
    fn delete_messages(&self, id: &ConvId, from: u64, to: u64) -> Result<(), StoreError>;
    /// Keeps `body`, what message `number` of room `id` said from `at_ms`
    /// until an edit replaced it, for the site's admins: the newest
    /// [`EDITS_KEPT`] such versions of one message.
    fn add_edit(
        &self,
        id: &ConvId,
        number: u64,
        at_ms: u64,
        body: &[Span],
    ) -> Result<(), StoreError>;
    /// The versions edits replaced, the oldest first: when each was
    /// written, and what it said.
    fn edits(&self, id: &ConvId, number: u64) -> Result<Vec<Version>, StoreError>;
    /// Forgets them: the message is deleted, and its old text with it.
    fn forget_edits(&self, id: &ConvId, number: u64) -> Result<(), StoreError>;
    /// Notes that message `number` of conversation `id` mentions `account`.
    fn add_mention(&self, account: u128, id: &ConvId, number: u64) -> Result<(), StoreError>;
    /// Where `account` is mentioned and not read since: each conversation,
    /// how many times, and the last message that did (at most 1,000).
    fn mentions_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64)>, StoreError>;
    /// Forgets the mentions of `account` in conversation `id`.
    fn clear_mentions(&self, account: u128, id: &ConvId) -> Result<(), StoreError>;
    /// The thread under message `parent` of conversation `id`, when it has
    /// one.
    fn thread(&self, id: &ConvId, parent: u64) -> Result<Option<Thread>, StoreError>;
    /// Keeps the thread under message `parent` of conversation `id`.
    fn set_thread(&self, id: &ConvId, parent: u64, thread: &Thread) -> Result<(), StoreError>;
    /// Notes reply `number` in the thread under `parent` as unread by
    /// `account`; how many are unread there now.
    fn add_thread_unread(
        &self,
        account: u128,
        id: &ConvId,
        parent: u64,
        number: u64,
    ) -> Result<u64, StoreError>;
    /// The threads with replies `account` has not read: each one's
    /// conversation, parent, how many and the last (at most 1,000).
    fn thread_unread_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64, u64)>, StoreError>;
    /// Forgets what `account` has not read in the thread under `parent`.
    fn clear_thread_unread(
        &self,
        account: u128,
        id: &ConvId,
        parent: u64,
    ) -> Result<(), StoreError>;
    /// Keeps a file sent in chat: its record, and `bytes` with it when the
    /// file has no blob (empty when it has). Ids are random and never
    /// reused.
    fn put_file(&self, file: &ChatFile, bytes: &[u8]) -> Result<(), StoreError>;
    /// Rewrites file `file.id`'s record (now naming its blob) and deletes
    /// the bytes kept for it beside the record.
    fn file_moved(&self, file: &ChatFile) -> Result<(), StoreError>;
    /// How many files point at blob `id`.
    fn blob_refs(&self, id: &BlobId) -> Result<u64, StoreError>;
    /// Sets how many files point at blob `id`. At 0 the blob is noted as
    /// unreferenced since `at_ms`, for the sweep.
    fn set_blob_refs(&self, id: &BlobId, refs: u64, at_ms: u64) -> Result<(), StoreError>;
    /// Blobs nothing points at, with when that began (at most 1,000).
    fn unreferenced_blobs(&self) -> Result<Vec<(BlobId, u64)>, StoreError>;
    /// Forgets blob `id`, swept from the store.
    fn forget_blob(&self, id: &BlobId) -> Result<(), StoreError>;
    /// File `id`'s record.
    fn file(&self, id: u128) -> Result<Option<ChatFile>, StoreError>;
    /// File `id`'s bytes.
    fn file_bytes(&self, id: u128) -> Result<Option<Vec<u8>>, StoreError>;
    /// Deletes file `id`, record and bytes, when it is there.
    fn delete_file(&self, id: u128) -> Result<(), StoreError>;
    /// The bytes of files `owner` keeps, as last set.
    fn files_used(&self, owner: u128) -> Result<u64, StoreError>;
    /// Sets the bytes of files `owner` keeps.
    fn set_files_used(&self, owner: u128, bytes: u64) -> Result<(), StoreError>;
    /// Keeps a report for the admins.
    fn add_report(&self, report: &Report) -> Result<(), StoreError>;
    /// The reports waiting for an admin, the newest first, at most `limit`.
    fn reports(&self, limit: usize) -> Result<Vec<Report>, StoreError>;
    /// Deletes report `id`: `false` when it was not there.
    fn remove_report(&self, id: u128) -> Result<bool, StoreError>;
}

/// What someone reported to the site's admins: an account, and the message
/// that made them report it when there was one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Its id, random.
    pub id: u128,
    /// When it was made (ms since 1970).
    pub at_ms: u64,
    /// Who reported.
    pub by: u128,
    /// Whom.
    pub account: u128,
    /// Where the message was, when a message was reported.
    pub conversation: Option<ConvId>,
    /// The message's number there; 0 for none.
    pub number: u64,
    /// What the reporter said, plain text; may be empty.
    pub reason: String,
    /// The message's text when it was reported, cut short; empty for none.
    pub excerpt: String,
}

/// A file sent in chat: who sent it, where, and what it is. Its bytes are
/// kept apart, so reading the record never reads the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatFile {
    /// Its id, random.
    pub id: u128,
    /// Who sent it.
    pub owner: u128,
    /// The conversation it was sent to; only that conversation's readers
    /// may fetch it.
    pub conversation: ConvId,
    /// Its name, cleaned: no path, no control characters or quotes.
    pub name: String,
    /// Its media type, from its first bytes.
    pub media: String,
    /// Its size in bytes.
    pub size: u64,
    /// When it was sent (ms since 1970).
    pub at_ms: u64,
    /// Its bytes in the blob store; `None` for a file whose bytes are kept
    /// beside its record (from before the blob store, moved at first read).
    pub blob: Option<BlobId>,
}

#[cfg(test)]
thread_local! {
    /// Run once, on the reading thread, right after the next read of
    /// blocks, mutes, a status or a group has taken its data: a change made while a
    /// reader holds what it read (tests).
    pub(crate) static AFTER_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);

    /// While set, reading anyone's blocks or mutes fails on this thread
    /// (tests).
    pub(crate) static LISTS_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether reads of blocks and mutes fail now (tests).
fn lists_fail() -> Result<(), StoreError> {
    #[cfg(test)]
    if LISTS_FAIL.with(std::cell::Cell::get) {
        return Err(StoreError::new(
            crate::content::StoreErrorKind::Unavailable,
            "the lists can't be read (test)",
        ));
    }
    Ok(())
}

/// Runs the armed [`AFTER_READ`] step, if any (tests).
fn after_read() {
    #[cfg(test)]
    if let Some(f) = AFTER_READ.with(|a| a.borrow_mut().take()) {
        f();
    }
}

/// Everything in memory: gone at a restart. For tests and trials.
#[derive(Debug, Default)]
pub struct MemoryChat {
    inner: Mutex<Inner>,
}

/// The replies under one message, and who follows them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Thread {
    /// The replies' numbers, in order.
    pub replies: Vec<u64>,
    /// Who hears of each reply: the parent's author, whoever replied, and
    /// whoever opened the thread (until they stop following it).
    pub followers: Vec<u128>,
}

#[derive(Debug, Default)]
struct Inner {
    conversations: HashMap<ConvId, Conversation>,
    messages: HashMap<ConvId, BTreeMap<u64, Message>>,
    /// Each account's list: conversation and when it last moved up.
    lists: HashMap<u128, HashMap<ConvId, u64>>,
    tick: u64,
    read: HashMap<(ConvId, u128), u64>,
    muted: BTreeSet<(ConvId, u128)>,
    blocked: BTreeSet<(u128, u128)>,
    hushed: BTreeSet<(u128, u128)>,
    saved: BTreeMap<(u128, ConvId, u64), u64>,
    statuses: HashMap<u128, Status>,
    usage: HashMap<u128, Usage>,
    groups: HashMap<ConvId, Group>,
    invites: BTreeSet<(u128, ConvId)>,
    rooms: HashMap<ConvId, Room>,
    mentions: BTreeMap<(u128, ConvId), (u64, u64)>,
    threads: HashMap<(ConvId, u64), Thread>,
    thread_unread: BTreeMap<(u128, ConvId, u64), (u64, u64)>,
    files: HashMap<u128, (ChatFile, Vec<u8>)>,
    files_used: HashMap<u128, u64>,
    reports: BTreeMap<u128, Report>,
    blob_refs: HashMap<BlobId, u64>,
    unreferenced: HashMap<BlobId, u64>,
    edits: HashMap<(ConvId, u64), Vec<Version>>,
    push: HashMap<u128, Vec<PushSub>>,
}

/// The most earlier versions kept of one edited message.
pub const EDITS_KEPT: usize = 10;

/// A version an edit replaced: when it was written, and what it said.
pub type Version = (u64, Vec<Span>);

impl MemoryChat {
    /// An empty store.
    #[must_use]
    pub fn new() -> MemoryChat {
        MemoryChat::default()
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut inner)
    }
}

impl ChatStore for MemoryChat {
    fn conversation(&self, id: &ConvId) -> Result<Option<Conversation>, StoreError> {
        Ok(self.with(|i| i.conversations.get(id).cloned()))
    }

    fn create(&self, c: &Conversation) -> Result<bool, StoreError> {
        Ok(self.with(|i| {
            if i.conversations.contains_key(&c.id) {
                return false;
            }
            i.conversations.insert(c.id, c.clone());
            true
        }))
    }

    fn index(&self, account: u128, id: &ConvId) -> Result<(), StoreError> {
        self.with(|i| {
            i.tick += 1;
            let tick = i.tick;
            i.lists.entry(account).or_default().insert(*id, tick);
        });
        Ok(())
    }

    fn conversations_of(
        &self,
        account: u128,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ConvId>, Option<String>), StoreError> {
        let from = match after {
            None => 0,
            Some(a) => a
                .parse::<usize>()
                .map_err(|_| StoreError::invalid("not a place in the list"))?,
        };
        Ok(self.with(|i| {
            let mut all: Vec<(u64, ConvId)> = i
                .lists
                .get(&account)
                .map(|l| l.iter().map(|(id, t)| (*t, *id)).collect())
                .unwrap_or_default();
            all.sort_by(|a, b| b.cmp(a));
            let page: Vec<ConvId> = all
                .iter()
                .skip(from)
                .take(limit)
                .map(|(_, id)| *id)
                .collect();
            let next = (from + page.len() < all.len()).then(|| (from + page.len()).to_string());
            (page, next)
        }))
    }

    fn append(&self, message: &Message) -> Result<bool, StoreError> {
        Ok(self.with(|i| {
            let m = i.messages.entry(message.conversation).or_default();
            if m.contains_key(&message.number) {
                return false;
            }
            m.insert(message.number, message.clone());
            true
        }))
    }

    fn set_last(&self, id: &ConvId, number: u64, at_ms: u64) -> Result<(), StoreError> {
        self.with(|i| {
            if let Some(c) = i.conversations.get_mut(id)
                && number > c.last
            {
                c.last = number;
                c.at_ms = at_ms;
            }
        });
        Ok(())
    }

    fn message(&self, id: &ConvId, number: u64) -> Result<Option<Message>, StoreError> {
        Ok(self.with(|i| i.messages.get(id).and_then(|m| m.get(&number)).cloned()))
    }

    fn replace(&self, message: &Message) -> Result<bool, StoreError> {
        Ok(self.with(|i| {
            match i
                .messages
                .get_mut(&message.conversation)
                .and_then(|m| m.get_mut(&message.number))
            {
                Some(kept) => {
                    *kept = message.clone();
                    true
                }
                None => false,
            }
        }))
    }

    fn read_marker(&self, id: &ConvId, account: u128) -> Result<u64, StoreError> {
        Ok(self.with(|i| i.read.get(&(*id, account)).copied().unwrap_or(0)))
    }

    fn set_read(&self, id: &ConvId, account: u128, number: u64) -> Result<(), StoreError> {
        self.with(|i| {
            i.read.insert((*id, account), number);
        });
        Ok(())
    }

    fn muted(&self, id: &ConvId, account: u128) -> Result<bool, StoreError> {
        Ok(self.with(|i| i.muted.contains(&(*id, account))))
    }

    fn set_muted(&self, id: &ConvId, account: u128, on: bool) -> Result<(), StoreError> {
        self.with(|i| {
            if on {
                i.muted.insert((*id, account));
            } else {
                i.muted.remove(&(*id, account));
            }
        });
        Ok(())
    }

    fn blocked(&self, who: u128, whom: u128) -> Result<bool, StoreError> {
        Ok(self.with(|i| i.blocked.contains(&(who, whom))))
    }

    fn set_blocked(&self, who: u128, whom: u128, on: bool) -> Result<(), StoreError> {
        self.with(|i| {
            if on {
                i.blocked.insert((who, whom));
            } else {
                i.blocked.remove(&(who, whom));
            }
        });
        Ok(())
    }

    fn blocks_of(&self, who: u128) -> Result<Vec<u128>, StoreError> {
        lists_fail()?;
        let read = self.with(|i| {
            i.blocked
                .iter()
                .filter(|(a, _)| *a == who)
                .map(|(_, b)| *b)
                .take(10_000)
                .collect()
        });
        after_read();
        Ok(read)
    }

    fn set_hushed(&self, who: u128, whom: u128, on: bool) -> Result<(), StoreError> {
        self.with(|i| {
            if on {
                i.hushed.insert((who, whom));
            } else {
                i.hushed.remove(&(who, whom));
            }
        });
        Ok(())
    }

    fn hushed_of(&self, who: u128) -> Result<Vec<u128>, StoreError> {
        lists_fail()?;
        let read = self.with(|i| {
            i.hushed
                .range((who, 0)..=(who, u128::MAX))
                .map(|(_, b)| *b)
                .take(10_000)
                .collect()
        });
        after_read();
        Ok(read)
    }

    fn set_saved(
        &self,
        account: u128,
        id: &ConvId,
        number: u64,
        at_ms: u64,
        on: bool,
    ) -> Result<(), StoreError> {
        self.with(|i| {
            if on {
                i.saved.insert((account, *id, number), at_ms);
            } else {
                i.saved.remove(&(account, *id, number));
            }
        });
        Ok(())
    }

    fn saved_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64)>, StoreError> {
        Ok(self.with(|i| {
            i.saved
                .range((account, ConvId([0; 16]), 0)..=(account, ConvId([0xff; 16]), u64::MAX))
                .map(|((_, id, n), at)| (*id, *n, *at))
                .take(1000)
                .collect()
        }))
    }

    fn push_subs(&self, account: u128) -> Result<Vec<PushSub>, StoreError> {
        Ok(self.with(|i| i.push.get(&account).cloned().unwrap_or_default()))
    }

    fn set_push_subs(&self, account: u128, subs: &[PushSub]) -> Result<(), StoreError> {
        self.with(|i| {
            if subs.is_empty() {
                i.push.remove(&account);
            } else {
                i.push.insert(account, subs.to_vec());
            }
        });
        Ok(())
    }

    fn status(&self, account: u128) -> Result<Option<Status>, StoreError> {
        let read = self.with(|i| i.statuses.get(&account).cloned());
        after_read();
        Ok(read)
    }

    fn set_status(&self, account: u128, status: Option<&Status>) -> Result<(), StoreError> {
        self.with(|i| match status {
            Some(s) => {
                i.statuses.insert(account, s.clone());
            }
            None => {
                i.statuses.remove(&account);
            }
        });
        Ok(())
    }

    fn usage(&self, account: u128) -> Result<Usage, StoreError> {
        Ok(self.with(|i| i.usage.get(&account).copied().unwrap_or_default()))
    }

    fn set_usage(&self, account: u128, usage: Usage) -> Result<(), StoreError> {
        self.with(|i| {
            i.usage.insert(account, usage);
        });
        Ok(())
    }

    fn group(&self, id: &ConvId) -> Result<Option<Group>, StoreError> {
        let read = self.with(|i| i.groups.get(id).cloned());
        after_read();
        Ok(read)
    }

    fn put_group(&self, id: &ConvId, group: &Group) -> Result<(), StoreError> {
        self.with(|i| {
            i.groups.insert(*id, group.clone());
        });
        Ok(())
    }

    fn unindex(&self, account: u128, id: &ConvId) -> Result<(), StoreError> {
        self.with(|i| {
            if let Some(l) = i.lists.get_mut(&account) {
                l.remove(id);
            }
        });
        Ok(())
    }

    fn set_invited(&self, account: u128, id: &ConvId, on: bool) -> Result<(), StoreError> {
        self.with(|i| {
            if on {
                i.invites.insert((account, *id));
            } else {
                i.invites.remove(&(account, *id));
            }
        });
        Ok(())
    }

    fn invites_of(&self, account: u128) -> Result<Vec<ConvId>, StoreError> {
        Ok(self.with(|i| {
            i.invites
                .iter()
                .filter(|(a, _)| *a == account)
                .map(|(_, id)| *id)
                .take(1000)
                .collect()
        }))
    }

    fn delete_conversation(&self, id: &ConvId) -> Result<(), StoreError> {
        self.with(|i| {
            i.conversations.remove(id);
            i.groups.remove(id);
            i.rooms.remove(id);
            for l in i.lists.values_mut() {
                l.remove(id);
            }
        });
        Ok(())
    }

    fn forget_member(&self, id: &ConvId, account: u128) -> Result<(), StoreError> {
        self.with(|i| {
            i.read.remove(&(*id, account));
            i.muted.remove(&(*id, account));
        });
        Ok(())
    }

    fn room(&self, id: &ConvId) -> Result<Option<Room>, StoreError> {
        Ok(self.with(|i| i.rooms.get(id).cloned()))
    }

    fn put_room(&self, id: &ConvId, room: &Room) -> Result<(), StoreError> {
        self.with(|i| {
            i.rooms.insert(*id, room.clone());
        });
        Ok(())
    }

    fn rooms(&self) -> Result<Vec<(ConvId, Room)>, StoreError> {
        Ok(self.with(|i| i.rooms.iter().map(|(k, v)| (*k, v.clone())).collect()))
    }

    fn add_mention(&self, account: u128, id: &ConvId, number: u64) -> Result<(), StoreError> {
        self.with(|i| {
            let m = i.mentions.entry((account, *id)).or_insert((0, 0));
            m.0 += 1;
            m.1 = m.1.max(number);
        });
        Ok(())
    }

    fn mentions_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64)>, StoreError> {
        Ok(self.with(|i| {
            i.mentions
                .range((account, ConvId([0; 16]))..=(account, ConvId([0xff; 16])))
                .map(|((_, id), (n, last))| (*id, *n, *last))
                .take(1000)
                .collect()
        }))
    }

    fn clear_mentions(&self, account: u128, id: &ConvId) -> Result<(), StoreError> {
        self.with(|i| {
            i.mentions.remove(&(account, *id));
        });
        Ok(())
    }

    fn thread(&self, id: &ConvId, parent: u64) -> Result<Option<Thread>, StoreError> {
        Ok(self.with(|i| i.threads.get(&(*id, parent)).cloned()))
    }

    fn set_thread(&self, id: &ConvId, parent: u64, thread: &Thread) -> Result<(), StoreError> {
        self.with(|i| {
            i.threads.insert((*id, parent), thread.clone());
        });
        Ok(())
    }

    fn add_thread_unread(
        &self,
        account: u128,
        id: &ConvId,
        parent: u64,
        number: u64,
    ) -> Result<u64, StoreError> {
        Ok(self.with(|i| {
            let t = i
                .thread_unread
                .entry((account, *id, parent))
                .or_insert((0, 0));
            t.0 += 1;
            t.1 = t.1.max(number);
            t.0
        }))
    }

    fn thread_unread_of(&self, account: u128) -> Result<Vec<(ConvId, u64, u64, u64)>, StoreError> {
        Ok(self.with(|i| {
            i.thread_unread
                .range((account, ConvId([0; 16]), 0)..=(account, ConvId([0xff; 16]), u64::MAX))
                .map(|((_, id, p), (n, last))| (*id, *p, *n, *last))
                .take(1000)
                .collect()
        }))
    }

    fn clear_thread_unread(
        &self,
        account: u128,
        id: &ConvId,
        parent: u64,
    ) -> Result<(), StoreError> {
        self.with(|i| {
            i.thread_unread.remove(&(account, *id, parent));
        });
        Ok(())
    }

    fn put_file(&self, file: &ChatFile, bytes: &[u8]) -> Result<(), StoreError> {
        self.with(|i| {
            i.files.insert(file.id, (file.clone(), bytes.to_vec()));
        });
        Ok(())
    }

    fn file(&self, id: u128) -> Result<Option<ChatFile>, StoreError> {
        Ok(self.with(|i| i.files.get(&id).map(|(f, _)| f.clone())))
    }

    fn file_bytes(&self, id: u128) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.with(|i| i.files.get(&id).map(|(_, b)| b.clone())))
    }

    fn delete_file(&self, id: u128) -> Result<(), StoreError> {
        self.with(|i| {
            i.files.remove(&id);
        });
        Ok(())
    }

    fn file_moved(&self, file: &ChatFile) -> Result<(), StoreError> {
        self.with(|i| {
            i.files.insert(file.id, (file.clone(), Vec::new()));
        });
        Ok(())
    }

    fn blob_refs(&self, id: &BlobId) -> Result<u64, StoreError> {
        Ok(self.with(|i| i.blob_refs.get(id).copied().unwrap_or(0)))
    }

    fn set_blob_refs(&self, id: &BlobId, refs: u64, at_ms: u64) -> Result<(), StoreError> {
        self.with(|i| {
            if refs == 0 {
                i.blob_refs.remove(id);
                i.unreferenced.insert(*id, at_ms);
            } else {
                i.blob_refs.insert(*id, refs);
                i.unreferenced.remove(id);
            }
        });
        Ok(())
    }

    fn unreferenced_blobs(&self) -> Result<Vec<(BlobId, u64)>, StoreError> {
        Ok(self.with(|i| {
            i.unreferenced
                .iter()
                .map(|(k, v)| (*k, *v))
                .take(1000)
                .collect()
        }))
    }

    fn forget_blob(&self, id: &BlobId) -> Result<(), StoreError> {
        self.with(|i| {
            i.unreferenced.remove(id);
        });
        Ok(())
    }

    fn files_used(&self, owner: u128) -> Result<u64, StoreError> {
        Ok(self.with(|i| i.files_used.get(&owner).copied().unwrap_or(0)))
    }

    fn set_files_used(&self, owner: u128, bytes: u64) -> Result<(), StoreError> {
        self.with(|i| {
            i.files_used.insert(owner, bytes);
        });
        Ok(())
    }

    fn add_report(&self, report: &Report) -> Result<(), StoreError> {
        self.with(|i| {
            i.reports.insert(report.id, report.clone());
        });
        Ok(())
    }

    fn reports(&self, limit: usize) -> Result<Vec<Report>, StoreError> {
        Ok(self.with(|i| {
            let mut all: Vec<Report> = i.reports.values().cloned().collect();
            all.sort_by(|a, b| b.at_ms.cmp(&a.at_ms).then(b.id.cmp(&a.id)));
            all.truncate(limit);
            all
        }))
    }

    fn remove_report(&self, id: u128) -> Result<bool, StoreError> {
        Ok(self.with(|i| i.reports.remove(&id).is_some()))
    }

    fn delete_messages(&self, id: &ConvId, from: u64, to: u64) -> Result<(), StoreError> {
        self.with(|i| {
            if let Some(m) = i.messages.get_mut(id) {
                m.retain(|n, _| *n < from || *n > to);
                if m.is_empty() {
                    i.messages.remove(id);
                }
            }
            // A thread goes with its parent, and the old text with it.
            i.threads
                .retain(|(c, p), _| c != id || *p < from || *p > to);
            i.edits.retain(|(c, n), _| c != id || *n < from || *n > to);
        });
        Ok(())
    }

    fn add_edit(
        &self,
        id: &ConvId,
        number: u64,
        at_ms: u64,
        body: &[Span],
    ) -> Result<(), StoreError> {
        self.with(|i| {
            let kept = i.edits.entry((*id, number)).or_default();
            kept.push((at_ms, body.to_vec()));
            if kept.len() > EDITS_KEPT {
                kept.drain(..kept.len() - EDITS_KEPT);
            }
        });
        Ok(())
    }

    fn edits(&self, id: &ConvId, number: u64) -> Result<Vec<Version>, StoreError> {
        Ok(self.with(|i| i.edits.get(&(*id, number)).cloned().unwrap_or_default()))
    }

    fn forget_edits(&self, id: &ConvId, number: u64) -> Result<(), StoreError> {
        self.with(|i| i.edits.remove(&(*id, number)));
        Ok(())
    }
}

/// `body` as the JSON a store keeps it in.
#[must_use]
pub fn body_json(body: &[Span]) -> String {
    super::spans_json(body)
}
