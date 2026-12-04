//! Polls: a message that asks a question with a few answers to choose
//! from. The message's body is the question, so a poll is sent, read,
//! searched, pinned, mentioned and mailed about like any message, under
//! every rule a send has.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"send",..,"body":[question],"poll":{"options":["..",".."],"multi":false,"minutes":60}}` | `{"op":"sent",..}` as for any message |
//! | `{"op":"vote","conversation":..,"number":n,"choices":[0,2]}` | `{"op":"voted","conversation":..,"number":n,"choices":[..]}` |
//! | `{"op":"close_poll","conversation":..,"number":n}` | `{"op":"poll_closed","conversation":..,"number":n}` |
//!
//! A message carries `"poll":{"options":[{"text":..,"count":n,"mine":true}],
//! "multi":false,"voters":n,"ends":ms,"closed":true}` (`mine` in history,
//! for the reader's own choices; `ends` only when it has an end; `closed`
//! only once it is). After a vote or a close, everyone who would hear a new
//! message there gets `{"op":"poll","conversation":..,"number":n,
//! "poll":{..}}`.
//!
//! Votes are anonymous: the counts are shown, never who chose what. Each
//! account has one vote, on a poll it can read now, which it may change or
//! take back (no `choices`) until the poll ends; a single-choice poll takes
//! one choice. A vote costs a send from the budgets, and one that changes
//! nothing costs nothing and tells no one. The counts go out in batches,
//! at most once every [`ChatSettings::poll_push_ms`](super::ChatSettings)
//! for a poll however many votes come in between, so votes never flood a
//! room. The vote of an account that was removed no longer counts. Its
//! author, or whoever moderates the place, closes a poll early. A poll is
//! never a reply in a thread, never in a room that keeps no messages, never
//! edited and never forwarded; deleting the message deletes its votes.

use std::sync::Arc;
use std::time::Duration;

use super::{
    Access, Chat, ChatConn, ConvId, ConvKind, Message, Obj, Span, Value, cannot_write, error, hex,
    lock, now_ms, room, unavailable,
};
use crate::api::list;

/// The fewest and most answers a poll offers.
pub const OPTIONS_MIN: usize = 2;
/// The most answers a poll offers.
pub const OPTIONS_MAX: usize = 10;
/// The longest answer, in characters.
pub const OPTION_MAX: usize = 80;
/// The longest question, in characters.
pub const QUESTION_MAX: usize = 300;
/// The most accounts that vote in one poll.
pub const VOTERS_MAX: usize = 1000;
/// The longest a poll may run: 30 days, in minutes.
pub const MINUTES_MAX: u64 = 30 * 24 * 60;

/// A poll on a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Poll {
    /// The answers, in order.
    pub options: Vec<String>,
    /// Whether a voter may choose more than one.
    pub multi: bool,
    /// When it ends, in Unix milliseconds; 0 for when it is closed.
    pub ends_ms: u64,
    /// When it was closed early, in Unix milliseconds; 0 for never.
    pub closed_ms: u64,
    /// Each voter (in order) with their choices, a bit per answer.
    pub votes: Vec<(u128, u16)>,
}

impl Poll {
    /// Whether it takes votes no more at `now`.
    #[must_use]
    pub fn closed(&self, now: u64) -> bool {
        self.closed_ms > 0 || (self.ends_ms > 0 && now >= self.ends_ms)
    }

    /// How many chose each answer.
    fn counts(&self) -> Vec<u64> {
        (0..self.options.len())
            .map(|i| {
                self.votes
                    .iter()
                    .filter(|(_, bits)| bits & (1 << i) != 0)
                    .count() as u64
            })
            .collect()
    }

    /// The poll as JSON, with `mine` on the choices of `reader`.
    pub(super) fn json(&self, reader: Option<u128>, now: u64) -> String {
        let mine = reader
            .and_then(|r| self.votes.binary_search_by_key(&r, |(a, _)| *a).ok())
            .map_or(0, |at| self.votes[at].1);
        let options = list(self.options.iter().zip(self.counts()).enumerate().map(
            |(i, (text, count))| {
                let o = Obj::new().str("text", text).num("count", count);
                if mine & (1 << i) != 0 {
                    o.raw("mine", "true").end()
                } else {
                    o.end()
                }
            },
        ));
        let mut o = Obj::new()
            .raw("options", &options)
            .raw("multi", if self.multi { "true" } else { "false" })
            .num("voters", self.votes.len() as u64);
        if self.ends_ms > 0 {
            o = o.num("ends", self.ends_ms);
        }
        if self.closed(now) {
            o = o.raw("closed", "true");
        }
        o.end()
    }

    /// The poll as a store keeps it: JSON with short names.
    #[must_use]
    pub fn text(&self) -> String {
        let votes: Vec<String> = self
            .votes
            .iter()
            .map(|(a, bits)| format!("{}:{bits:x}", hex(*a)))
            .collect();
        Obj::new()
            .strs("o", self.options.iter().map(String::as_str))
            .raw("m", if self.multi { "true" } else { "false" })
            .num("e", self.ends_ms)
            .num("c", self.closed_ms)
            .str("v", &votes.join(","))
            .end()
    }

    /// A poll as [`Poll::text`] wrote it; anything else is `None`.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Poll> {
        let v = crate::json::parse(text).ok()?;
        let options: Vec<String> = v
            .get("o")?
            .as_arr()?
            .iter()
            .map(|o| o.as_str().map(str::to_owned))
            .collect::<Option<_>>()?;
        if !(OPTIONS_MIN..=OPTIONS_MAX).contains(&options.len()) {
            return None;
        }
        let all: u16 = (1u16 << options.len()) - 1;
        let mut votes: Vec<(u128, u16)> = v
            .get("v")?
            .as_str()?
            .split(',')
            .filter_map(|p| {
                let (a, bits) = p.split_once(':')?;
                let a = u128::from_str_radix(a, 16).ok()?;
                let bits = u16::from_str_radix(bits, 16).ok()? & all;
                (bits != 0).then_some((a, bits))
            })
            .take(VOTERS_MAX)
            .collect();
        votes.sort_unstable_by_key(|(a, _)| *a);
        votes.dedup_by_key(|(a, _)| *a);
        let num = |k: &str| {
            v.get(k)
                .and_then(Value::as_int)
                .and_then(|n| u64::try_from(n).ok())
        };
        Some(Poll {
            options,
            multi: v.get("m")?.as_bool()?,
            ends_ms: num("e")?,
            closed_ms: num("c")?,
            votes,
        })
    }
}

fn bad_poll(why: &str) -> String {
    error("chat.bad_poll", why, None)
}

fn poll_closed() -> String {
    error("chat.poll_closed", "That poll has ended.", None)
}

/// The poll a send asks for in `poll`, when there is one, ending
/// `minutes` after `now`.
pub(super) fn asked(v: &Value, now: u64) -> Result<Option<Poll>, String> {
    let Some(p) = v.get("poll") else {
        return Ok(None);
    };
    let options = p
        .get("options")
        .and_then(Value::as_arr)
        .ok_or_else(|| bad_poll("`poll.options` is a list of answers."))?;
    if !(OPTIONS_MIN..=OPTIONS_MAX).contains(&options.len()) {
        return Err(bad_poll(&format!(
            "A poll has {OPTIONS_MIN} to {OPTIONS_MAX} answers."
        )));
    }
    let mut texts: Vec<String> = Vec::with_capacity(options.len());
    for o in options {
        let text = o
            .as_str()
            .map(str::trim)
            .filter(|t| !t.is_empty() && t.chars().count() <= OPTION_MAX)
            .filter(|t| !t.chars().any(char::is_control))
            .ok_or_else(|| {
                bad_poll(&format!(
                    "Each answer is plain text of 1 to {OPTION_MAX} characters."
                ))
            })?;
        if texts
            .iter()
            .any(|t| t.to_lowercase() == text.to_lowercase())
        {
            return Err(bad_poll("Each answer is different."));
        }
        texts.push(text.to_owned());
    }
    let multi = match p.get("multi") {
        None => false,
        Some(m) => m
            .as_bool()
            .ok_or_else(|| bad_poll("`poll.multi` is true or false."))?,
    };
    let minutes = match p.get("minutes") {
        None => 0,
        Some(m) => m
            .as_int()
            .and_then(|n| u64::try_from(n).ok())
            .filter(|n| *n <= MINUTES_MAX)
            .ok_or_else(|| {
                bad_poll(&format!(
                    "`poll.minutes` is 0 (until it is closed) to {MINUTES_MAX}."
                ))
            })?,
    };
    Ok(Some(Poll {
        options: texts,
        multi,
        ends_ms: if minutes == 0 {
            0
        } else {
            now + minutes * 60_000
        },
        closed_ms: 0,
        votes: Vec::new(),
    }))
}

/// What the room's word filter reads of a poll: its answers.
pub(super) fn words(poll: Option<&Poll>) -> String {
    poll.map(|p| p.options.join(" ")).unwrap_or_default()
}

fn push(id: &str, m: &Message, poll: &Poll, now: u64) -> String {
    Obj::new()
        .str("op", "poll")
        .str("conversation", id)
        .num("number", m.number)
        .raw("poll", &poll.json(None, now))
        .end()
}

impl ChatConn {
    /// The poll a send asks for: none for a body the server made (a
    /// forward), and never in a thread.
    pub(super) fn poll_asked(
        &self,
        v: &Value,
        given: bool,
        thread: Option<u64>,
        question: &[Span],
    ) -> Result<Option<Poll>, String> {
        if given {
            return Ok(None);
        }
        let poll = asked(v, now_ms())?;
        if poll.is_some() {
            if thread.is_some() {
                return Err(bad_poll("A poll is not a reply in a thread."));
            }
            let long: usize = question.iter().map(|s| s.text.chars().count()).sum();
            if long > QUESTION_MAX {
                return Err(bad_poll(&format!(
                    "A poll's question is at most {QUESTION_MAX} characters."
                )));
            }
        }
        Ok(poll)
    }

    /// Whoever writes there may vote there: a direct conversation's other
    /// member not blocked either way, anyone not muted in a room.
    fn may_vote(&self, access: &Access) -> Result<(), String> {
        match access {
            Access::Direct(c) => {
                for other in c.members.iter().filter(|m| **m != self.account) {
                    if !self.chat.may_write(self.account, *other)? {
                        return Err(cannot_write());
                    }
                }
            }
            Access::Room(_, r) => {
                if let Some(until) = r.muted(self.account, now_ms()) {
                    return Err(Obj::new()
                        .str("op", "error")
                        .str("code", "chat.muted")
                        .str("message", "You may not write in this room now.")
                        .num("until", until)
                        .end());
                }
            }
            Access::Group(..) => {}
        }
        Ok(())
    }

    pub(super) fn vote(&self, v: &Value) -> Result<String, String> {
        let (id, number) = Self::target(v, "vote")?;
        let bad = || bad_poll("`choices` is a list of answer numbers, from 0.");
        let choices: Vec<u64> = match v.get("choices") {
            None | Some(Value::Null) => Vec::new(),
            Some(c) => c
                .as_arr()
                .ok_or_else(bad)?
                .iter()
                .map(|n| n.as_int().and_then(|n| u64::try_from(n).ok()))
                .collect::<Option<_>>()
                .ok_or_else(bad)?,
        };
        let chat = &self.chat;
        // Only a poll the caller can read now: not past their history, not
        // by someone they blocked.
        let Some((_, access)) = self.readable_message(&id, number)? else {
            return Err(super::edit::no_message());
        };
        self.may_vote(&access)?;
        let bits = {
            let _numbering = chat.conversation_lock(&id);
            // The time under the lock: a vote that waited for it past the
            // end is refused.
            let now = now_ms();
            let mut m = self.kept(&access, &id, number)?;
            if m.deleted_by.is_some() {
                return Err(super::edit::no_message());
            }
            let mut poll = m
                .poll
                .as_deref()
                .cloned()
                .ok_or_else(|| bad_poll("That message is not a poll."))?;
            let mut bits: u16 = 0;
            for c in &choices {
                let i = usize::try_from(*c)
                    .ok()
                    .filter(|i| *i < poll.options.len())
                    .ok_or_else(bad)?;
                bits |= 1 << i;
            }
            if !poll.multi && bits.count_ones() > 1 {
                return Err(bad_poll("This poll takes one answer."));
            }
            let at = poll.votes.binary_search_by_key(&self.account, |(a, _)| *a);
            let had = at.map_or(0, |a| poll.votes[a].1);
            // Nothing to change: nothing written, no one told.
            if had == bits {
                return Ok(voted(&id.to_string(), number, bits));
            }
            if poll.closed(now) {
                return Err(poll_closed());
            }
            if at.is_err() && poll.votes.len() >= VOTERS_MAX {
                return Err(error(
                    "chat.poll_full",
                    "That poll has as many votes as it can hold.",
                    None,
                ));
            }
            chat.charge(self.account, self.change_cost(&access, &id))
                .map_err(room::slow_down)?;
            chat.prune_gone(&mut poll);
            let at = poll.votes.binary_search_by_key(&self.account, |(a, _)| *a);
            match (at, bits) {
                (Ok(a), 0) => {
                    poll.votes.remove(a);
                }
                (Ok(a), b) => poll.votes[a].1 = b,
                (Err(_), 0) => {}
                (Err(p), b) => poll.votes.insert(p, (self.account, b)),
            }
            m.poll = Some(Box::new(poll));
            if !chat.store.replace(&m).map_err(|_| unavailable())? {
                return Err(super::edit::no_message());
            }
            bits
        };
        chat.poll_changed(id, number);
        Ok(voted(&id.to_string(), number, bits))
    }

    pub(super) fn close_poll(&self, v: &Value) -> Result<String, String> {
        let (id, number) = Self::target(v, "close_poll")?;
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let id_text = id.to_string();
        let answer = Obj::new()
            .str("op", "poll_closed")
            .str("conversation", &id_text)
            .num("number", number)
            .end();
        let now;
        let (m, poll) = {
            let _numbering = chat.conversation_lock(&id);
            now = now_ms();
            let mut m = self.kept(&access, &id, number)?;
            if m.deleted_by.is_some() {
                return Err(super::edit::no_message());
            }
            let mut poll = m
                .poll
                .as_deref()
                .cloned()
                .ok_or_else(|| bad_poll("That message is not a poll."))?;
            if m.author != self.account && !self.moderates_conversation(&access) {
                return Err(error(
                    "chat.not_yours",
                    "Only its author or a moderator may close a poll.",
                    None,
                ));
            }
            if poll.closed(now) {
                return Ok(answer);
            }
            chat.charge(self.account, self.change_cost(&access, &id))
                .map_err(room::slow_down)?;
            poll.closed_ms = now;
            chat.prune_gone(&mut poll);
            m.poll = Some(Box::new(poll.clone()));
            if !chat.store.replace(&m).map_err(|_| unavailable())? {
                return Err(super::edit::no_message());
            }
            (m, poll)
        };
        self.push_change(&access, &id, m.author, &push(&id_text, &m, &poll, now));
        Ok(answer)
    }
}

impl Chat {
    /// Takes out the votes of accounts that were removed: whether there
    /// were any.
    pub(super) fn prune_gone(&self, poll: &mut Poll) -> bool {
        let before = poll.votes.len();
        poll.votes.retain(|(a, _)| !self.directory.gone(*a));
        poll.votes.len() != before
    }

    /// Message `m` as `reader` sees it, its poll and its reactions counting
    /// no removed account's.
    pub(super) fn reader_json(&self, m: &Message, reader: u128) -> String {
        let gone_voted = m
            .poll
            .as_ref()
            .is_some_and(|p| p.votes.iter().any(|(a, _)| self.directory.gone(*a)));
        let gone_reacted = m
            .reactions
            .iter()
            .any(|(_, who)| who.iter().any(|a| self.directory.gone(*a)));
        if gone_voted || gone_reacted {
            let mut shown = m.clone();
            if let Some(p) = shown.poll.as_mut() {
                self.prune_gone(p);
            }
            super::reactions::prune_gone(self, &mut shown.reactions);
            return super::message_json_for(&shown, Some(reader));
        }
        super::message_json_for(m, Some(reader))
    }

    /// Notes that the counts of poll `number` in `id` changed. They go out
    /// with the next batch, once however many votes came in between.
    pub(super) fn poll_changed(self: &Arc<Chat>, id: ConvId, number: u64) {
        lock(&self.polls_due).insert((id, number));
        self.start_counts();
    }

    /// Starts the thread that sends the batches of poll and reaction
    /// counts, once.
    pub(super) fn start_counts(self: &Arc<Chat>) {
        self.counts_sender.get_or_init(|| {
            let chat = Arc::downgrade(self);
            let every = Duration::from_millis(self.settings.poll_push_ms.max(10));
            let spawned = std::thread::Builder::new()
                .name("wasp-chat-counts".to_owned())
                .spawn(move || {
                    loop {
                        std::thread::sleep(every);
                        let Some(chat) = chat.upgrade() else {
                            return;
                        };
                        chat.push_polls();
                        chat.push_reactions();
                    }
                });
            if let Err(e) = spawned {
                crate::events::warn(format!("chat: no thread for the counts: {e}"));
            }
        });
    }

    /// Sends the counts of each poll that changed since the last batch to
    /// whoever would hear a change to it: how many polls went out.
    pub(super) fn push_polls(&self) -> usize {
        let due: Vec<(ConvId, u64)> = std::mem::take(&mut *lock(&self.polls_due))
            .into_iter()
            .collect();
        let now = now_ms();
        let mut sent = 0;
        for (id, number) in due {
            let Ok(Some(m)) = self.store.message(&id, number) else {
                continue;
            };
            let Some(mut poll) = m.poll.as_deref().cloned() else {
                continue;
            };
            if m.deleted_by.is_some() {
                continue;
            }
            self.prune_gone(&mut poll);
            let text = push(&id.to_string(), &m, &poll, now);
            if self.push_about(&id, m.author, &text) {
                sent += 1;
            }
        }
        sent
    }

    /// Sends `text`, about a message by `author` in `id`, to whoever would
    /// hear a change to it: whether the conversation is still there.
    pub(super) fn push_about(&self, id: &ConvId, author: u128, text: &str) -> bool {
        let Ok(Some(c)) = self.store.conversation(id) else {
            return false;
        };
        match c.kind {
            ConvKind::Direct => {
                for member in self.online(c.members.iter().copied()) {
                    if self.store.muted(id, member).unwrap_or(false)
                        || (member != author
                            && self.blocked_between(author, member).unwrap_or(true))
                    {
                        continue;
                    }
                    self.push(member, text);
                }
            }
            ConvKind::Group => {
                let Ok(Some(g)) = self.group(id) else {
                    return false;
                };
                for member in self.online(g.members.iter().map(|x| x.account)) {
                    if self.store.muted(id, member).unwrap_or(false)
                        || self.blocks_of(member).contains(&author)
                    {
                        continue;
                    }
                    self.push(member, text);
                }
            }
            ConvKind::Room => {
                self.push_room(id, text, Some(author), None, false);
            }
        }
        true
    }

    /// How many polls wait for the next batch.
    #[cfg(test)]
    pub(super) fn polls_due(&self) -> usize {
        lock(&self.polls_due).len()
    }
}

fn voted(id: &str, number: u64, bits: u16) -> String {
    let choices = list(
        (0..16)
            .filter(|i| bits & (1 << i) != 0)
            .map(|i: u16| i.to_string()),
    );
    Obj::new()
        .str("op", "voted")
        .str("conversation", id)
        .num("number", number)
        .raw("choices", &choices)
        .end()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(text: &str) -> Value {
        crate::json::parse(text).expect("json")
    }

    #[test]
    fn a_poll_keeps_its_form_in_a_store() {
        let p = Poll {
            options: vec!["Tea".into(), "Coffee \"black\"".into(), "Both".into()],
            multi: true,
            ends_ms: 1_000,
            closed_ms: 0,
            votes: vec![(1, 0b011), (u128::MAX, 0b100)],
        };
        assert_eq!(Poll::from_text(&p.text()), Some(p.clone()));
        // Votes for answers it does not have are dropped; nonsense is None.
        let mut odd = p.clone();
        odd.votes = vec![(5, 0b1000)];
        assert_eq!(Poll::from_text(&odd.text()).map(|q| q.votes), Some(vec![]));
        assert_eq!(Poll::from_text("{}"), None);
        assert_eq!(Poll::from_text("not json"), None);
        let shown = p.json(Some(1), 0);
        assert!(
            shown.contains("{\"text\":\"Tea\",\"count\":1,\"mine\":true}"),
            "{shown}"
        );
        assert!(shown.contains("{\"text\":\"Both\",\"count\":1}"), "{shown}");
        assert!(shown.contains("\"voters\":2"), "{shown}");
        assert!(!shown.contains("closed"));
        assert!(p.json(None, 1_000).contains("\"closed\":true"));
        assert!(!p.json(None, 0).contains("mine"));
    }

    #[test]
    fn a_poll_is_asked_within_its_limits() {
        let ok = asked(
            &frame(r#"{"poll":{"options":[" Tea ","Coffee"],"minutes":60}}"#),
            1_000,
        )
        .expect("ok")
        .expect("poll");
        assert_eq!(ok.options, vec!["Tea", "Coffee"]);
        assert!(!ok.multi);
        assert_eq!(ok.ends_ms, 1_000 + 3_600_000);
        assert_eq!(asked(&frame("{}"), 0), Ok(None));
        let refused = |text: &str| {
            let e = asked(&frame(text), 0).expect_err(text);
            assert!(e.contains("chat.bad_poll"), "{e}");
        };
        refused(r#"{"poll":{"options":["one"]}}"#);
        refused(r#"{"poll":{"options":["1","2","3","4","5","6","7","8","9","10","11"]}}"#);
        refused(r#"{"poll":{"options":["Tea","tea"]}}"#);
        refused(r#"{"poll":{"options":["Tea","   "]}}"#);
        refused(r#"{"poll":{"options":["Tea","a\u0007b"]}}"#);
        refused(&format!(
            r#"{{"poll":{{"options":["Tea","{}"]}}}}"#,
            "x".repeat(OPTION_MAX + 1)
        ));
        refused(r#"{"poll":{"options":["Tea",2]}}"#);
        refused(r#"{"poll":{"options":["Tea","Coffee"],"minutes":-1}}"#);
        refused(&format!(
            r#"{{"poll":{{"options":["Tea","Coffee"],"minutes":{}}}}}"#,
            MINUTES_MAX + 1
        ));
        refused(r#"{"poll":{"options":["Tea","Coffee"],"multi":"yes"}}"#);
        refused(r#"{"poll":"tea"}"#);
    }
}
