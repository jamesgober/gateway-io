//! Reactions: a small fixed set of emoji anyone who can read a message may
//! put on it, one of each per account, and take off again.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"react","conversation":..,"number":n,"emoji":"👍","on":true}` | `{"op":"reacted","conversation":..,"number":n,"emoji":..,"on":true}` |
//!
//! Everyone who would hear a new message there gets `{"op":"reaction",
//! "conversation":..,"number":n,"emoji":..,"account":..,"on":true,
//! "count":n}`. A message carries `"reactions":[{"emoji":..,"count":n,
//! "mine":true}]` (`mine` in history, for the reader's own). A reaction costs
//! a send from the budgets; one that changes nothing costs nothing and
//! tells no one.

use super::{
    Access, ChatConn, Obj, Value, cannot_write, error, hex, list, now_ms, room, unavailable,
};

/// The reactions there are, in the order they show.
pub const REACTIONS: &[&str] = &[
    "\u{1F44D}",
    "\u{2764}\u{FE0F}",
    "\u{1F602}",
    "\u{1F62E}",
    "\u{1F622}",
    "\u{1F389}",
];

/// The most accounts one reaction on one message holds.
pub const REACTION_MAX: usize = 1000;

/// Reactions as a store keeps them: `<index>:<hex>,<hex>;...`.
#[must_use]
pub fn reactions_text(reactions: &[(u8, Vec<u128>)]) -> String {
    reactions
        .iter()
        .map(|(i, who)| {
            let who: Vec<String> = who.iter().map(|a| hex(*a)).collect();
            format!("{i}:{}", who.join(","))
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Reactions as [`reactions_text`] wrote them; anything else is left out.
#[must_use]
pub fn reactions_from_text(text: &str) -> Vec<(u8, Vec<u128>)> {
    let mut out: Vec<(u8, Vec<u128>)> = text
        .split(';')
        .filter_map(|part| {
            let (i, who) = part.split_once(':')?;
            let i: u8 = i.parse().ok()?;
            if usize::from(i) >= REACTIONS.len() {
                return None;
            }
            let mut who: Vec<u128> = who
                .split(',')
                .filter_map(|h| u128::from_str_radix(h, 16).ok())
                .take(REACTION_MAX)
                .collect();
            who.sort_unstable();
            who.dedup();
            (!who.is_empty()).then_some((i, who))
        })
        .collect();
    out.sort_by_key(|(i, _)| *i);
    out.dedup_by_key(|(i, _)| *i);
    out
}

/// Reactions as JSON: each emoji with its count, and `mine` when `reader`
/// gave it.
pub(super) fn json(reactions: &[(u8, Vec<u128>)], reader: Option<u128>) -> String {
    list(reactions.iter().filter_map(|(i, who)| {
        let emoji = REACTIONS.get(usize::from(*i))?;
        let o = Obj::new()
            .str("emoji", emoji)
            .num("count", who.len() as u64);
        Some(match reader {
            Some(r) if who.binary_search(&r).is_ok() => o.raw("mine", "true").end(),
            _ => o.end(),
        })
    }))
}

impl ChatConn {
    pub(super) fn react(&self, v: &Value) -> Result<String, String> {
        let (id, number) = Self::target(v, "react")?;
        let bad = || {
            error(
                "chat.bad_reaction",
                "`emoji` is one of the reactions, and `on` true or false.",
                None,
            )
        };
        let emoji = v.get("emoji").and_then(Value::as_str).ok_or_else(bad)?;
        let index = REACTIONS.iter().position(|e| *e == emoji).ok_or_else(bad)?;
        let index = u8::try_from(index).map_err(|_| bad())?;
        let on = v.get("on").and_then(Value::as_bool).ok_or_else(bad)?;
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        match &access {
            Access::Direct(c) => {
                for other in c.members.iter().filter(|m| **m != self.account) {
                    if !chat.may_write(self.account, *other)? {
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
        let answer = Obj::new()
            .str("op", "reacted")
            .str("conversation", &id.to_string())
            .num("number", number)
            .str("emoji", emoji)
            .raw("on", if on { "true" } else { "false" })
            .end();
        let count = {
            let _numbering = chat.conversation_lock(&id);
            let mut m = self.kept(&access, &id, number)?;
            if m.deleted_by.is_some() {
                return Err(super::edit::no_message());
            }
            let at = m.reactions.iter().position(|(i, _)| *i == index);
            let has = at.is_some_and(|a| m.reactions[a].1.binary_search(&self.account).is_ok());
            // Nothing to change: nothing written, no one told.
            if has == on {
                return Ok(answer);
            }
            chat.charge(self.account, self.change_cost(&access, &id))
                .map_err(room::slow_down)?;
            let count = match (at, on) {
                (Some(a), true) => {
                    let who = &mut m.reactions[a].1;
                    if who.len() >= REACTION_MAX {
                        return Err(error(
                            "chat.reactions_full",
                            "That message has as many of those as it can hold.",
                            None,
                        ));
                    }
                    if let Err(p) = who.binary_search(&self.account) {
                        who.insert(p, self.account);
                    }
                    who.len()
                }
                (None, true) => {
                    let p = m
                        .reactions
                        .binary_search_by_key(&index, |(i, _)| *i)
                        .unwrap_or_else(|p| p);
                    m.reactions.insert(p, (index, vec![self.account]));
                    1
                }
                (Some(a), false) => {
                    let who = &mut m.reactions[a].1;
                    who.retain(|x| *x != self.account);
                    let n = who.len();
                    if n == 0 {
                        m.reactions.remove(a);
                    }
                    n
                }
                (None, false) => 0,
            };
            if !chat.store.replace(&m).map_err(|_| unavailable())? {
                return Err(super::edit::no_message());
            }
            count
        };
        let push = Obj::new()
            .str("op", "reaction")
            .str("conversation", &id.to_string())
            .num("number", number)
            .str("emoji", emoji)
            .str("account", &hex(self.account))
            .raw("on", if on { "true" } else { "false" })
            .num("count", count as u64)
            .end();
        self.push_change(&access, &id, self.account, &push);
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reactions_keep_their_form_in_a_store() {
        let r = vec![(0u8, vec![1u128, 2]), (5, vec![3])];
        assert_eq!(reactions_from_text(&reactions_text(&r)), r);
        assert_eq!(reactions_from_text(""), Vec::new());
        // Anything not written by us is left out.
        assert_eq!(
            reactions_from_text("9:01;x:02;1:zz;2:"),
            Vec::<(u8, Vec<u128>)>::new()
        );
        let shown = json(&r, Some(2));
        assert!(shown.contains("\"count\":2,\"mine\":true"), "{shown}");
        assert!(!json(&r, Some(9)).contains("mine"));
    }
}
