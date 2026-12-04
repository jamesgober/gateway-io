//! Mentions: a span with the `mention` mark (`{"text":"@Ann","marks":
//! ["mention"],"account":".."}`) names an account. In a room, whoever a
//! message mentions hears it wherever they are, in the room or not:
//! `{"op":"mentioned","conversation":..,"name":..,"message":..}` on every
//! connection, and a persistent room keeps the count for them until they
//! read the room (`{"op":"read","conversation":<room>,..}`). On connect,
//! after the conversations, `{"op":"mentions","items":[{"conversation":..,
//! "name":..,"count":n,"last":n}]}` says where they were mentioned while
//! away.
//!
//! Only someone who may enter the room is told, never across a block they
//! made, and at most [`MENTIONS_MAX`] people per message. The pushes come
//! out of the writer's delivery budget: when it is spent the count is still
//! kept, and the pushes are skipped.

use super::{Chat, ConvId, MENTIONS_MAX, Message, Obj, Room, list, lock, message_json, now_ms};

/// The least time between two `@room` or `@here` in one room.
pub const EVERYONE_EVERY_MS: u64 = 60_000;

/// How many rooms' last `@room` are kept before the old ones go.
const EVERYONE_NOTES: usize = 10_000;

/// The marks a span may have and still be read for `@room` and `@here`:
/// never a link, code, a mention or a file.
const NOT_WORDS: u16 = 4 | 8 | 16 | 128 | 256;

/// Whether `word` (lower case) is in `text` as a whole word, case ignored.
fn whole(text: &str, word: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        before.is_none_or(|c| !c.is_alphanumeric() && c != '_' && c != '@')
            && after.is_none_or(|c| !c.is_alphanumeric() && c != '_')
    })
}

/// Whom message `m` calls on: `"room"` for `@room`, `"here"` for `@here`
/// (`@room` when it has both), read in its plain text.
pub(super) fn everyone(m: &Message) -> Option<&'static str> {
    let mut found = None;
    for s in m.body.iter().filter(|s| s.marks & NOT_WORDS == 0) {
        if whole(&s.text, "@room") {
            return Some("room");
        }
        if whole(&s.text, "@here") {
            found = Some("here");
        }
    }
    found
}

/// The accounts `body` mentions, each once, never `author`, at most
/// [`MENTIONS_MAX`].
pub(super) fn mentioned(m: &Message) -> Vec<u128> {
    let mut out: Vec<u128> = Vec::new();
    for a in m.body.iter().filter_map(|s| s.mention) {
        if a != m.author && !out.contains(&a) {
            out.push(a);
            if out.len() == MENTIONS_MAX {
                break;
            }
        }
    }
    out
}

impl Chat {
    /// Tells the people message `m` in room `id` mentions, and keeps the
    /// count for them when the room keeps its messages.
    pub(super) fn mention_in_room(&self, id: &ConvId, r: &Room, m: &Message) {
        let named = mentioned(m);
        if named.is_empty() {
            return;
        }
        let now = now_ms();
        let present: Vec<u128> = lock(&self.presence)
            .get(id)
            .map(|p| {
                named
                    .iter()
                    .copied()
                    .filter(|a| p.contains_key(a))
                    .collect()
            })
            .unwrap_or_default();
        let told: Vec<u128> = named
            .into_iter()
            .filter(|a| {
                let rank = if self.directory.is_admin(*a) { 2 } else { 0 };
                (present.contains(a) || r.may_enter(*a, rank, now)) && !self.shuts_out(*a, m.author)
            })
            .collect();
        if told.is_empty() {
            return;
        }
        if r.persistent {
            for a in &told {
                let _ = self.store.add_mention(*a, id, m.number);
                self.missed(*a, id, super::missed::Kind::Mention, m.number, m.author);
            }
        }
        if !self.take_deliveries(m.author, self.connections(&told)) {
            return;
        }
        let push = Obj::new()
            .str("op", "mentioned")
            .str("conversation", &id.to_string())
            .str("name", &r.name)
            .raw("message", &message_json(m))
            .end();
        for a in told {
            self.push(a, &push);
        }
    }

    /// `@here` tells everyone in room `id` now; `@room` also everyone on
    /// a private room's list and whoever keeps it, and a room that keeps
    /// its messages keeps the count for them. Only from whoever keeps the
    /// room (the caller checks), at most once a minute a room, never
    /// across a block, never twice to someone the message also names.
    pub(super) fn mention_everyone(&self, id: &ConvId, r: &Room, m: &Message, which: &str) {
        let now = now_ms();
        {
            let mut last = lock(&self.everyone_at);
            if last.len() >= EVERYONE_NOTES {
                last.retain(|_, at| now.saturating_sub(*at) < EVERYONE_EVERY_MS);
            }
            match last.get(id) {
                Some(at) if now.saturating_sub(*at) < EVERYONE_EVERY_MS => return,
                // Still full of recent ones: none now, never queued.
                None if last.len() >= EVERYONE_NOTES => return,
                _ => {
                    last.insert(*id, now);
                }
            }
        }
        let present: Vec<u128> = lock(&self.presence)
            .get(id)
            .map(|p| p.keys().copied().collect())
            .unwrap_or_default();
        let mut told = present.clone();
        if which == "room" {
            for a in r
                .list
                .iter()
                .chain(r.moderators.iter())
                .chain(std::iter::once(&r.owner))
            {
                if *a != 0 && !told.contains(a) {
                    told.push(*a);
                }
            }
        }
        let named = mentioned(m);
        told.retain(|a| {
            let rank = if self.directory.is_admin(*a) { 2 } else { 0 };
            *a != m.author
                && !named.contains(a)
                && (present.contains(a) || r.may_enter(*a, rank, now))
                && !self.shuts_out(*a, m.author)
        });
        if told.is_empty() {
            return;
        }
        if r.persistent {
            for a in &told {
                let _ = self.store.add_mention(*a, id, m.number);
            }
        }
        if !self.take_deliveries(m.author, self.connections(&told)) {
            return;
        }
        let push = Obj::new()
            .str("op", "mentioned")
            .str("conversation", &id.to_string())
            .str("name", &r.name)
            .str("everyone", which)
            .raw("message", &message_json(m))
            .end();
        for a in told {
            self.push(a, &push);
        }
    }

    /// Where `account` was mentioned and has not read since, for a
    /// connection that just opened; `None` when nowhere.
    pub(super) fn mentions_summary(&self, account: u128) -> Option<String> {
        // A room that is gone since is left out.
        let items: Vec<(ConvId, u64, u64, String)> = self
            .store
            .mentions_of(account)
            .ok()?
            .into_iter()
            .filter_map(|(id, count, last)| {
                let r = self.room(&id).ok()??;
                Some((id, count, last, r.name.clone()))
            })
            .collect();
        if items.is_empty() {
            return None;
        }
        Some(
            Obj::new()
                .str("op", "mentions")
                .raw(
                    "items",
                    &list(items.iter().map(|(id, count, last, name)| {
                        Obj::new()
                            .str("conversation", &id.to_string())
                            .str("name", name)
                            .num("count", *count)
                            .num("last", *last)
                            .end()
                    })),
                )
                .end(),
        )
    }
}
