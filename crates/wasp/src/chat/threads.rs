//! Reply threads (G-114). A reply is a message in the same conversation,
//! numbered with the rest, that names the message it answers.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"send","conversation":..,"thread":n,"body":[spans],"nonce":".."}` | `{"op":"sent",..}`, as any send |
//! | `{"op":"thread","conversation":..,"parent":n}` (and `"before":k`, `"limit":l` for older replies) | `{"op":"thread","conversation":..,"parent":n,"message":{..} or null,"replies":[..],"more":k or null,"following":bool}` |
//! | `{"op":"follow","conversation":..,"parent":n,"on":bool}` | `{"op":"follow","conversation":..,"parent":n,"on":bool}` |
//! | `{"op":"thread_read","conversation":..,"parent":n}` | `{"op":"thread_read","conversation":..,"parent":n}` |
//!
//! A reply goes wherever a message there goes, as `{"op":"message",
//! "message":{..,"thread":n},"replies":c}`, where `replies` is how many the
//! thread holds now. History shows a reply with its `thread`, and a message
//! with replies with `replies` and `reply_at` (the last one's time). A reply
//! to a reply goes in the same thread.
//!
//! Whoever follows a thread (the parent's author, whoever replied, and
//! whoever opened it, at most [`FOLLOWERS_MAX`]) and did not write the
//! reply gets `{"op":"thread_unread","conversation":..,"parent":n,"count":c,
//! "last":k}`, and the count is kept until they open the thread or send
//! `thread_read`. On connect, after the mentions, `{"op":"threads","items":
//! [{"conversation":..,"parent":n,"count":c,"last":k}]}` says where. Those
//! pushes come out of the writer's delivery budget, as mentions do: when it
//! is spent the counts are still kept.
//!
//! A reply is a send: the same budgets, quotas, blocks, mutes, room words
//! and moderation. A deleted parent stays as its tombstone, and its thread
//! stays readable under it. An ephemeral room keeps no threads. A thread
//! holds at most [`THREAD_MAX`] replies.

use std::collections::HashMap;

use super::store::Thread;
use super::{
    Access, Chat, ChatConn, ConvId, Message, Obj, Value, conv_of, error, list, message_json,
    message_json_for, number_of, unavailable,
};

/// The most replies one thread holds.
pub const THREAD_MAX: usize = 2000;

/// The most people who follow one thread.
pub const FOLLOWERS_MAX: usize = 100;

/// The most threads the summary on connect names.
const SUMMARY_MAX: usize = 200;

fn no_thread() -> String {
    error("chat.no_thread", "There is no such thread.", None)
}

fn full() -> String {
    error(
        "chat.thread_full",
        "This thread is full. Start a new message to go on.",
        None,
    )
}

/// A new message as pushed; a reply's says how many replies its thread
/// holds now.
pub(super) fn message_push(m: &Message, replies: Option<u64>) -> String {
    let o = Obj::new()
        .str("op", "message")
        .raw("message", &message_json(m));
    match replies {
        Some(n) => o.num("replies", n).end(),
        None => o.end(),
    }
}

/// The conversation and parent a frame names.
fn parent_of(v: &Value) -> Result<(ConvId, u64), String> {
    match (conv_of(v), number_of(v, "parent")) {
        (Some(id), Some(p)) if p > 0 => Ok((id, p)),
        _ => Err(error(
            "chat.bad_thread",
            "A thread is named by its conversation and `parent`, the number of the message it answers.",
            None,
        )),
    }
}

fn yes(on: bool) -> &'static str {
    if on { "true" } else { "false" }
}

impl ChatConn {
    /// The thread a send replies in; `None` without `thread`. The message
    /// it names must be one here this caller can read; a reply's number
    /// names its own thread.
    pub(super) fn reply_to(
        &self,
        access: &Access,
        id: &ConvId,
        v: &Value,
    ) -> Result<Option<u64>, String> {
        if v.get("thread").is_none() {
            return Ok(None);
        }
        let Some(n) = number_of(v, "thread").filter(|n| *n > 0) else {
            return Err(error(
                "chat.bad_thread",
                "`thread` is the number of the message replied to.",
                None,
            ));
        };
        if let Some(r) = access.room()
            && !r.persistent
        {
            return Err(error("chat.not_kept", "This room keeps no threads.", None));
        }
        let Some(floor) = self.floor(access) else {
            return Err(no_thread());
        };
        if n < floor || n > access.conversation().last {
            return Err(no_thread());
        }
        let m = self
            .chat
            .store
            .message(id, n)
            .map_err(|_| unavailable())?
            .ok_or_else(no_thread)?;
        let parent = m.thread.unwrap_or(n);
        if parent < floor {
            return Err(no_thread());
        }
        Ok(Some(parent))
    }

    /// Whether this reader does not see what `author` wrote: someone they
    /// blocked, in a group or a room. `seen` keeps the answers.
    fn hides(
        &self,
        seen: &mut HashMap<u128, bool>,
        shared: bool,
        author: u128,
    ) -> Result<bool, String> {
        if !shared || author == self.account {
            return Ok(false);
        }
        if let Some(s) = seen.get(&author) {
            return Ok(*s);
        }
        let s = self
            .chat
            .store
            .blocked(self.account, author)
            .map_err(|_| unavailable())?;
        seen.insert(author, s);
        Ok(s)
    }

    /// A page of a thread: its parent and the replies before `before` (the
    /// newest without). Opening it (no `before`) follows it and reads it.
    pub(super) fn thread(&self, v: &Value) -> Result<String, String> {
        let (id, parent) = parent_of(v)?;
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let Some(floor) = self.floor(&access) else {
            return Err(no_thread());
        };
        if parent < floor || parent > access.conversation().last {
            return Err(no_thread());
        }
        let head = chat.store.message(&id, parent).map_err(|_| unavailable())?;
        if head.as_ref().is_some_and(|m| m.thread.is_some()) {
            return Err(no_thread());
        }
        let before = number_of(v, "before");
        let thread = match before {
            None => self.open_thread(&id, parent, head.as_ref().map(|m| m.author))?,
            Some(_) => chat
                .store
                .thread(&id, parent)
                .map_err(|_| unavailable())?
                .unwrap_or_default(),
        };
        if head.is_none() && thread.replies.is_empty() {
            return Err(no_thread());
        }
        let limit = number_of(v, "limit")
            .map_or(self.limits.page, |n| {
                usize::try_from(n).unwrap_or(usize::MAX)
            })
            .clamp(1, self.limits.page);
        let readable: Vec<u64> = thread
            .replies
            .iter()
            .copied()
            .filter(|n| *n >= floor && before.is_none_or(|b| *n < b))
            .collect();
        let start = readable.len().saturating_sub(limit);
        let shared = matches!(access, Access::Group(..) | Access::Room(..));
        let mut seen = HashMap::new();
        let mut replies = Vec::new();
        for n in &readable[start..] {
            let Some(m) = chat.store.message(&id, *n).map_err(|_| unavailable())? else {
                continue;
            };
            if self.hides(&mut seen, shared, m.author)? {
                continue;
            }
            replies.push(message_json_for(&m, Some(self.account)));
        }
        let mut shown = None;
        if let Some(m) = &head
            && !self.hides(&mut seen, shared, m.author)?
        {
            shown = Some(message_json_for(m, Some(self.account)));
        }
        let o = Obj::new()
            .str("op", "thread")
            .str("conversation", &id.to_string())
            .num("parent", parent);
        let o = match &shown {
            Some(m) => o.raw("message", m),
            None => o.null("message"),
        };
        let o = o
            .raw("replies", &list(replies))
            .raw("following", yes(thread.followers.contains(&self.account)));
        Ok(if start > 0 {
            o.num("more", readable[start]).end()
        } else {
            o.null("more").end()
        })
    }

    /// The thread under `parent`, now followed by this caller and read.
    /// A message with no thread yet gets one, its author first, when it is
    /// there (`author`).
    fn open_thread(
        &self,
        id: &ConvId,
        parent: u64,
        author: Option<u128>,
    ) -> Result<Thread, String> {
        let chat = &self.chat;
        let _ = chat.store.clear_thread_unread(self.account, id, parent);
        let _numbering = chat.conversation_lock(id);
        let found = chat.store.thread(id, parent).map_err(|_| unavailable())?;
        let mut t = match (found, author) {
            (Some(t), _) => t,
            (None, Some(a)) => Thread {
                replies: Vec::new(),
                followers: vec![a],
            },
            (None, None) => return Ok(Thread::default()),
        };
        if !t.followers.contains(&self.account) && t.followers.len() < FOLLOWERS_MAX {
            t.followers.push(self.account);
            chat.store
                .set_thread(id, parent, &t)
                .map_err(|_| unavailable())?;
        }
        Ok(t)
    }

    /// Follows a thread, or stops (which reads it too).
    pub(super) fn follow(&self, v: &Value) -> Result<String, String> {
        let (id, parent) = parent_of(v)?;
        let Some(on) = v.get("on").and_then(Value::as_bool) else {
            return Err(error("chat.bad_thread", "`follow` needs `on`.", None));
        };
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let Some(floor) = self.floor(&access) else {
            return Err(no_thread());
        };
        if parent < floor {
            return Err(no_thread());
        }
        {
            let _numbering = chat.conversation_lock(&id);
            let Some(mut t) = chat.store.thread(&id, parent).map_err(|_| unavailable())? else {
                return Err(no_thread());
            };
            let has = t.followers.contains(&self.account);
            if on && !has {
                if t.followers.len() >= FOLLOWERS_MAX {
                    return Err(error(
                        "chat.thread_full",
                        "This thread has as many followers as it may.",
                        None,
                    ));
                }
                t.followers.push(self.account);
            } else if !on && has {
                t.followers.retain(|a| *a != self.account);
            }
            if on != has {
                chat.store
                    .set_thread(&id, parent, &t)
                    .map_err(|_| unavailable())?;
            }
        }
        if !on {
            let _ = chat.store.clear_thread_unread(self.account, &id, parent);
        }
        Ok(Obj::new()
            .str("op", "follow")
            .str("conversation", &id.to_string())
            .num("parent", parent)
            .raw("on", yes(on))
            .end())
    }

    /// Everything in a thread is read.
    pub(super) fn thread_read(&self, v: &Value) -> Result<String, String> {
        let (id, parent) = parent_of(v)?;
        self.chat
            .store
            .clear_thread_unread(self.account, &id, parent)
            .map_err(|_| unavailable())?;
        Ok(Obj::new()
            .str("op", "thread_read")
            .str("conversation", &id.to_string())
            .num("parent", parent)
            .end())
    }

    /// The threads with replies this account has not read, where it may
    /// still read; `None` when there are none.
    pub(super) fn threads_summary(&self) -> Option<String> {
        let chat = &self.chat;
        let mut may: HashMap<ConvId, bool> = HashMap::new();
        let items: Vec<String> = chat
            .store
            .thread_unread_of(self.account)
            .ok()?
            .into_iter()
            .filter(|(id, ..)| {
                *may.entry(*id)
                    .or_insert_with(|| chat.access(id, self.account, self.rank).is_ok())
            })
            .take(SUMMARY_MAX)
            .map(|(id, parent, count, last)| {
                Obj::new()
                    .str("conversation", &id.to_string())
                    .num("parent", parent)
                    .num("count", count)
                    .num("last", last)
                    .end()
            })
            .collect();
        if items.is_empty() {
            return None;
        }
        Some(
            Obj::new()
                .str("op", "threads")
                .raw("items", &list(items))
                .end(),
        )
    }
}

impl Chat {
    /// The thread a reply to `parent` goes in, checked that it has room:
    /// called under the conversation's lock, before the reply is kept.
    pub(super) fn thread_for_reply(
        &self,
        id: &ConvId,
        parent: Option<u64>,
    ) -> Result<Option<(u64, Option<Thread>)>, String> {
        let Some(p) = parent else {
            return Ok(None);
        };
        let t = self.store.thread(id, p).map_err(|_| unavailable())?;
        if t.as_ref().is_some_and(|t| t.replies.len() >= THREAD_MAX) {
            return Err(full());
        }
        Ok(Some((p, t)))
    }

    /// Adds reply `m`, kept, to the thread under `parent` (`t`, `None` for
    /// its first reply), under the conversation's lock: the thread's record,
    /// then the parent's count and time. How many replies, and who follows.
    pub(super) fn add_reply(
        &self,
        m: &Message,
        parent: u64,
        t: Option<Thread>,
    ) -> Result<(u64, Vec<u128>), String> {
        let head = self.store.message(&m.conversation, parent).ok().flatten();
        let mut t = t.unwrap_or_else(|| Thread {
            replies: Vec::new(),
            followers: head.iter().map(|h| h.author).collect(),
        });
        t.replies.push(m.number);
        if !t.followers.contains(&m.author) && t.followers.len() < FOLLOWERS_MAX {
            t.followers.push(m.author);
        }
        self.store
            .set_thread(&m.conversation, parent, &t)
            .map_err(|_| unavailable())?;
        let count = t.replies.len() as u64;
        if let Some(mut h) = head {
            h.replies = count;
            h.reply_ms = m.at_ms;
            let _ = self.store.replace(&h);
        }
        Ok((count, t.followers))
    }

    /// Tells whoever follows the thread under `parent` of reply `m` and
    /// keeps the count for them: never its author, nor anyone who may no
    /// longer read there (`may_read`), muted the conversation or blocked
    /// the author.
    pub(super) fn tell_followers(
        &self,
        id: &ConvId,
        parent: u64,
        m: &Message,
        followers: Vec<u128>,
        may_read: impl Fn(u128) -> bool,
    ) {
        let mut told = Vec::new();
        for a in followers {
            if a == m.author
                || !may_read(a)
                || self.store.muted(id, a).unwrap_or(false)
                || self.blocks_of(a).contains(&m.author)
            {
                continue;
            }
            if let Ok(count) = self.store.add_thread_unread(a, id, parent, m.number) {
                told.push((a, count));
            }
        }
        if told.is_empty() {
            return;
        }
        let accounts: Vec<u128> = told.iter().map(|(a, _)| *a).collect();
        if !self.take_deliveries(m.author, self.connections(&accounts)) {
            return;
        }
        for (a, count) in told {
            let push = Obj::new()
                .str("op", "thread_unread")
                .str("conversation", &id.to_string())
                .num("parent", parent)
                .num("count", count)
                .num("last", m.number)
                .end();
            self.push(a, &push);
        }
    }
}
