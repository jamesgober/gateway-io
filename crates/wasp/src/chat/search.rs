//! Search in your own history: the messages of this site's conversations
//! you can read, newest first.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"search","q":"..","conversation":..}` | `{"op":"found","q":..,"items":[{"conversation":..,"kind":..,"name":..,"message":..}],"complete":true}` |
//!
//! `q` is 2 to 100 characters, matched without regard to case against a
//! message's text; `conversation` is optional and narrows the search to
//! one. The search covers your private conversations, your groups, and
//! the rooms that keep their messages and that you may enter, only as far
//! back as you could scroll there, never a deleted message and never one by
//! someone you blocked. It reads at most [`SCAN_MAX`] messages, the most
//! recent first, at most [`PER_CONVERSATION`] in one conversation:
//! `complete` is `false` when there was more it did not read. A search
//! costs a send from the budgets.

use super::{
    Access, ChatConn, ConvId, Message, Obj, Value, conv_of, error, list, message_json_for, room,
    unavailable,
};

/// The most messages one search reads.
pub const SCAN_MAX: u64 = 5000;
/// The most messages one search reads in one conversation.
pub const PER_CONVERSATION: u64 = 1000;
/// The most conversations of yours one search looks at, the most recent.
pub const CONVERSATIONS_MAX: usize = 200;
/// The most matches one search answers with.
pub const FOUND_MAX: usize = 50;

/// Whether `m`'s text has `needle` (already lowercase) in it.
fn has(m: &Message, needle: &str) -> bool {
    let text: String = m.body.iter().map(|s| s.text.as_str()).collect();
    text.to_lowercase().contains(needle)
}

fn bad_search() -> String {
    error(
        "chat.bad_search",
        "`search` needs `q`, 2 to 100 characters.",
        None,
    )
}

impl ChatConn {
    pub(super) fn search(&self, v: &Value) -> Result<String, String> {
        let q = v
            .get("q")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(bad_search)?;
        let chars = q.chars().count();
        if !(2..=100).contains(&chars) || q.chars().any(char::is_control) {
            return Err(bad_search());
        }
        let needle = q.to_lowercase();
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(room::slow_down)?;

        // Where to look: one conversation, or every one of yours.
        let ids: Vec<ConvId> = if v.get("conversation").is_some() {
            vec![conv_of(v).ok_or_else(super::bad_conversation)?]
        } else {
            let (mut ids, _) = chat
                .store
                .conversations_of(self.account, None, CONVERSATIONS_MAX)
                .map_err(|_| unavailable())?;
            ids.extend(chat.kept_rooms()?);
            ids
        };
        let one = ids.len() == 1;
        let mut places: Vec<(Access, u64)> = Vec::new();
        for id in &ids {
            match chat.access(id, self.account, self.rank) {
                Ok(a) => {
                    if let Some(floor) = self.floor(&a) {
                        places.push((a, floor));
                    }
                }
                // Asked about one: say it isn't yours, as history would.
                Err(e) if one => return Err(e),
                Err(_) => {}
            }
        }
        // The most recently active first, so the budget goes to them.
        places.sort_by_key(|a| std::cmp::Reverse(a.0.conversation().at_ms));

        let blocked = chat.blocks_of(self.account);
        let mut found: Vec<(u64, String)> = Vec::new();
        let mut left = SCAN_MAX;
        let mut complete = true;
        for (access, floor) in &places {
            let c = access.conversation();
            if c.last == 0 || c.last < *floor {
                continue;
            }
            if left == 0 {
                complete = false;
                break;
            }
            let take = (c.last - floor + 1).min(PER_CONVERSATION).min(left);
            if take < c.last - floor + 1 {
                complete = false;
            }
            left -= take;
            let name = match access {
                Access::Room(_, r) => Some(r.name.clone()),
                Access::Group(_, g, _) => Some(g.name.clone()),
                Access::Direct(_) => None,
            };
            let mut n = c.last;
            for _ in 0..take {
                if let Some(m) = chat.store.message(&c.id, n).map_err(|_| unavailable())?
                    && m.deleted_by.is_none()
                    && !(m.author != self.account && blocked.contains(&m.author))
                    && has(&m, &needle)
                {
                    let o = Obj::new()
                        .str("conversation", &c.id.to_string())
                        .str("kind", c.kind.as_str());
                    let o = match &name {
                        Some(name) => o.str("name", name),
                        None => o,
                    };
                    found.push((
                        m.at_ms,
                        o.raw("message", &message_json_for(&m, Some(self.account)))
                            .end(),
                    ));
                }
                n -= 1;
            }
        }
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
        if found.len() > FOUND_MAX {
            found.truncate(FOUND_MAX);
            complete = false;
        }
        Ok(Obj::new()
            .str("op", "found")
            .str("q", q)
            .raw("items", &list(found.into_iter().map(|(_, o)| o)))
            .raw("complete", if complete { "true" } else { "false" })
            .end())
    }
}
