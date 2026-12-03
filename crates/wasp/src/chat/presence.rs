//! Typing and away (G-117): what the people you talk with are doing now.
//! Neither is ever stored, and neither has an answer.
//!
//! | The client sends | Who hears it |
//! |---|---|
//! | `{"op":"typing","conversation":..}` | the others in it now: `{"op":"typing","conversation":..,"account":..}` |
//! | `{"op":"away","on":true}` | everyone in a room with you: `{"op":"away","account":..,"on":true}` |
//!
//! A typing notice goes at most once every [`TYPING_EVERY_MS`] for one
//! conversation; more often is dropped without a word. Both go only while
//! the realm's presence budget lasts, and are dropped, never queued, past
//! it. Never across a block, and never from someone muted in the room.
//! Away ends when the account's last connection closes; `who` lists who is
//! away.

use super::{Access, Chat, ChatConn, ConvId, bad_conversation, conv_of, error, hex, lock, now_ms};
use crate::api::Obj;
use crate::json::Value;

/// The least time between two typing notices from one account in one
/// conversation.
pub const TYPING_EVERY_MS: u64 = 3_000;

/// How many (account, conversation) times are kept before the old ones go.
const TYPING_NOTES: usize = 10_000;

impl ChatConn {
    pub(super) fn typing(&self, v: &Value) -> Result<String, String> {
        let id = conv_of(v).ok_or_else(bad_conversation)?;
        let chat = &self.chat;
        // Only a conversation you can read is noted.
        let access = chat.access(&id, self.account, self.rank)?;
        let now = now_ms();
        {
            let mut notes = lock(&chat.typing);
            if notes.len() >= TYPING_NOTES {
                notes.retain(|_, at| now.saturating_sub(*at) < TYPING_EVERY_MS);
            }
            match notes.get(&(self.account, id)) {
                Some(at) if now.saturating_sub(*at) < TYPING_EVERY_MS => return Ok(String::new()),
                // Still full of fresh notes: dropped, never queued.
                None if notes.len() >= TYPING_NOTES => return Ok(String::new()),
                _ => {
                    notes.insert((self.account, id), now);
                }
            }
        }
        let event = Obj::new()
            .str("op", "typing")
            .str("conversation", &id.to_string())
            .str("account", &hex(self.account))
            .end();
        match &access {
            Access::Room(_, r) => {
                if self.present(&id) && r.muted(self.account, now).is_none() {
                    chat.push_room(&id, &event, Some(self.account), Some(self.account), true);
                }
            }
            Access::Direct(c) => {
                let others: Vec<u128> = c
                    .members
                    .iter()
                    .copied()
                    .filter(|m| *m != self.account)
                    .collect();
                chat.tell_typing(self.account, others, &event);
            }
            Access::Group(_, g, _) => {
                let others: Vec<u128> = g
                    .members
                    .iter()
                    .map(|m| m.account)
                    .filter(|m| *m != self.account)
                    .collect();
                chat.tell_typing(self.account, others, &event);
            }
        }
        Ok(String::new())
    }

    pub(super) fn away(&self, v: &Value) -> Result<String, String> {
        let on = v
            .get("on")
            .and_then(Value::as_bool)
            .ok_or_else(|| error("chat.bad_away", "`away` needs `on`, true or false.", None))?;
        let changed = {
            let mut away = lock(&self.chat.away);
            if on {
                away.insert(self.account)
            } else {
                away.remove(&self.account)
            }
        };
        if changed {
            self.chat.tell_away(self.account, on);
        }
        Ok(String::new())
    }
}

impl Chat {
    /// Tells `others` with a connection open that `from` is typing: never
    /// someone who blocked `from`, nor someone `from` blocked.
    fn tell_typing(&self, from: u128, others: Vec<u128>, event: &str) {
        let mine = self.blocks_of(from);
        let to: Vec<u128> = self
            .online(others)
            .into_iter()
            .filter(|a| !mine.contains(a) && !self.blocks_of(*a).contains(&from))
            .collect();
        let n = self.connections(&to);
        if !self.presence_take(n) {
            return;
        }
        for a in to {
            self.push(a, event);
        }
    }

    /// Tells every room `account` is in that it is away, or back.
    pub(super) fn tell_away(&self, account: u128, on: bool) {
        let rooms: Vec<ConvId> = lock(&self.presence)
            .iter()
            .filter(|(_, p)| p.contains_key(&account))
            .map(|(id, _)| *id)
            .collect();
        let event = Obj::new()
            .str("op", "away")
            .str("account", &hex(account))
            .raw("on", if on { "true" } else { "false" })
            .end();
        for id in rooms {
            self.push_room(&id, &event, Some(account), Some(account), true);
        }
    }

    /// Whether `account` said it is away.
    pub(super) fn is_away(&self, account: u128) -> bool {
        lock(&self.away).contains(&account)
    }
}
