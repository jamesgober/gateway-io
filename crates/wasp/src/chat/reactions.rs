//! Reactions: any emoji anyone who can read a message may put on it, one
//! of each per account, and take off again. A message holds at most
//! [`KINDS_MAX`] different ones, and one account gives one message at most
//! [`MINE_MAX`].
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"react","conversation":..,"number":n,"emoji":"👍","on":true}` | `{"op":"reacted","conversation":..,"number":n,"emoji":..,"on":true,"count":n}` |
//!
//! The answer also goes to the other connections of the account that
//! reacted, so its other devices know which are theirs. The counts go to everyone who would
//! hear a new message there in batches, as a poll's do: `{"op":"reactions",
//! "conversation":..,"number":n,"reactions":[{"emoji":..,"count":n}]}`, once
//! however many reactions came in between. A message carries
//! `"reactions":[{"emoji":..,"count":n,"mine":true}]` (`mine` in history,
//! for the reader's own), in the order they were first given. The same
//! emoji with or without its variation selector is one reaction, kept in
//! the form it was first given (one of [`REACTIONS`] always in the page's
//! form). A reaction costs a send from the budgets; one that changes
//! nothing costs nothing and tells no one. The reactions of an account that
//! was removed no longer count.

use std::sync::Arc;

use super::{
    Access, Chat, ChatConn, ConvId, Obj, Value, cannot_write, error, hex, list, lock, now_ms, room,
    unavailable,
};

/// The reactions the page offers first, in the order it shows them.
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

/// The most different reactions one message holds.
pub const KINDS_MAX: usize = 20;

/// The most different reactions one account gives one message, so no one
/// fills a message on their own.
pub const MINE_MAX: usize = 5;

/// The longest reaction, in bytes: a family, or a flag with its tags.
const EMOJI_BYTES: usize = 40;

/// The most pictures one emoji joins: a family of four.
const PICTURES_MAX: usize = 4;

/// Whether `u` is a picture an emoji starts from (Unicode's pictographic
/// blocks and the older symbols that show as emoji).
fn pictographic(u: u32) -> bool {
    matches!(
        u,
        0x00A9
            | 0x00AE
            | 0x203C
            | 0x2049
            | 0x2122
            | 0x2139
            | 0x2194..=0x2199
            | 0x21A9..=0x21AA
            | 0x231A..=0x231B
            | 0x2328
            | 0x23CF
            | 0x23E9..=0x23F3
            | 0x23F8..=0x23FA
            | 0x24C2
            | 0x25AA..=0x25AB
            | 0x25B6
            | 0x25C0
            | 0x25FB..=0x25FE
            | 0x2600..=0x27BF
            | 0x2934..=0x2935
            | 0x2B05..=0x2B07
            | 0x2B1B..=0x2B1C
            | 0x2B50
            | 0x2B55
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0x1F000..=0x1F3FA
            | 0x1F400..=0x1FAFF
    )
}

/// Whether `s` is one emoji: pictures joined by zero-width joiners, with
/// the variation selector, skin tones and flag tags they take, a flag's
/// two letters, or a keycap (`#`, `*` or a digit, then U+20E3). Never
/// text, and never two emoji side by side.
#[must_use]
pub fn is_emoji(s: &str) -> bool {
    if s.is_empty() || s.len() > EMOJI_BYTES {
        return false;
    }
    let chars: Vec<char> = s.chars().collect();
    // A keycap: its base, maybe the variation selector, then U+20E3.
    if matches!(chars[0], '#' | '*' | '0'..='9') {
        return matches!(chars[1..], ['\u{20E3}'] | ['\u{FE0F}', '\u{20E3}']);
    }
    let regional = |c: char| ('\u{1F1E6}'..='\u{1F1FF}').contains(&c);
    let mut pictures = 0;
    let mut after_picture = false;
    for (i, &c) in chars.iter().enumerate() {
        let u = u32::from(c);
        match u {
            0x200D => {
                if !after_picture || i + 1 == chars.len() {
                    return false;
                }
                after_picture = false;
            }
            // Selectors, skin tones and tags follow a picture.
            0xFE0F | 0x1F3FB..=0x1F3FF | 0xE0020..=0xE007F => {
                if i == 0 {
                    return false;
                }
            }
            _ if pictographic(u) => {
                // One picture after another only across a joiner, or as a
                // flag's pair of letters.
                let pair = pictures == 1 && regional(c) && regional(chars[i - 1]);
                if (after_picture && !pair) || pictures == PICTURES_MAX {
                    return false;
                }
                pictures += 1;
                after_picture = true;
            }
            _ => return false,
        }
    }
    pictures > 0
}

/// Whether `a` and `b` are the same emoji, with or without the variation
/// selector (U+FE0F) that asks for its picture.
#[must_use]
pub fn same_emoji(a: &str, b: &str) -> bool {
    let bare = |s: &str| {
        s.chars()
            .filter(|c| u32::from(*c) != 0xFE0F)
            .collect::<Vec<_>>()
    };
    a == b || bare(a) == bare(b)
}

/// The form `emoji` is kept in: one of [`REACTIONS`] as the page has it,
/// any other as given.
fn kept_form(emoji: &str) -> String {
    REACTIONS
        .iter()
        .find(|r| same_emoji(r, emoji))
        .map_or_else(|| emoji.to_owned(), |r| (*r).to_owned())
}

/// Takes out the reactions of accounts that were removed, and any emoji
/// no one is left on: whether there were any.
pub(super) fn prune_gone(chat: &Chat, reactions: &mut Vec<(String, Vec<u128>)>) -> bool {
    let before: usize = reactions.iter().map(|(_, who)| who.len()).sum();
    if before == 0 {
        return false;
    }
    for (_, who) in reactions.iter_mut() {
        who.retain(|a| !chat.directory.gone(*a));
    }
    reactions.retain(|(_, who)| !who.is_empty());
    reactions.iter().map(|(_, who)| who.len()).sum::<usize>() != before
}

/// Reactions as a store keeps them, `;` between them: one of [`REACTIONS`]
/// as its place (`0:<hex>,<hex>`), which earlier builds read too, and any
/// other as `e<its UTF-8 in hex>:<hex>,...`.
#[must_use]
pub fn reactions_text(reactions: &[(String, Vec<u128>)]) -> String {
    reactions
        .iter()
        .map(|(emoji, who)| {
            let who: Vec<String> = who.iter().map(|a| hex(*a)).collect();
            let key = match REACTIONS.iter().position(|r| r == emoji) {
                Some(i) => i.to_string(),
                None => {
                    let mut k = String::from("e");
                    for b in emoji.bytes() {
                        k.push_str(&format!("{b:02x}"));
                    }
                    k
                }
            };
            format!("{key}:{}", who.join(","))
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// One reaction's key as [`reactions_text`] wrote it.
fn key_emoji(key: &str) -> Option<String> {
    if let Some(h) = key.strip_prefix('e') {
        if h.len() % 2 != 0 || h.len() > 2 * EMOJI_BYTES {
            return None;
        }
        let bytes: Option<Vec<u8>> = (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
            .collect();
        let emoji = String::from_utf8(bytes?).ok()?;
        return is_emoji(&emoji).then_some(emoji);
    }
    let i: usize = key.parse().ok()?;
    REACTIONS.get(i).map(|e| (*e).to_owned())
}

/// Reactions as [`reactions_text`] wrote them, in their order; anything
/// else is left out.
#[must_use]
pub fn reactions_from_text(text: &str) -> Vec<(String, Vec<u128>)> {
    let mut out: Vec<(String, Vec<u128>)> = Vec::new();
    for part in text.split(';') {
        if out.len() >= KINDS_MAX {
            break;
        }
        let Some((key, who)) = part.split_once(':') else {
            continue;
        };
        let Some(emoji) = key_emoji(key) else {
            continue;
        };
        if out.iter().any(|(e, _)| same_emoji(e, &emoji)) {
            continue;
        }
        let mut who: Vec<u128> = who
            .split(',')
            .filter_map(|h| u128::from_str_radix(h, 16).ok())
            .take(REACTION_MAX)
            .collect();
        who.sort_unstable();
        who.dedup();
        if !who.is_empty() {
            out.push((emoji, who));
        }
    }
    out
}

/// Reactions as JSON: each emoji with its count, and `mine` when `reader`
/// gave it.
pub(super) fn json(reactions: &[(String, Vec<u128>)], reader: Option<u128>) -> String {
    list(reactions.iter().map(|(emoji, who)| {
        let o = Obj::new()
            .str("emoji", emoji)
            .num("count", who.len() as u64);
        match reader {
            Some(r) if who.binary_search(&r).is_ok() => o.raw("mine", "true").end(),
            _ => o.end(),
        }
    }))
}

impl ChatConn {
    pub(super) fn react(&self, v: &Value) -> Result<String, String> {
        let (id, number) = Self::target(v, "react")?;
        let bad = || {
            error(
                "chat.bad_reaction",
                "`emoji` is one emoji, and `on` true or false.",
                None,
            )
        };
        let given = v
            .get("emoji")
            .and_then(Value::as_str)
            .filter(|e| is_emoji(e))
            .ok_or_else(bad)?;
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
        let answer = |emoji: &str, count: usize| {
            Obj::new()
                .str("op", "reacted")
                .str("conversation", &id.to_string())
                .num("number", number)
                .str("emoji", emoji)
                .raw("on", if on { "true" } else { "false" })
                .num("count", count as u64)
                .end()
        };
        let (emoji, count) = {
            let _numbering = chat.conversation_lock(&id);
            let mut m = self.kept(&access, &id, number)?;
            if m.deleted_by.is_some() {
                return Err(super::edit::no_message());
            }
            let pruned = prune_gone(chat, &mut m.reactions);
            let at = m.reactions.iter().position(|(e, _)| same_emoji(e, given));
            // The form it is kept in, so every client matches it.
            let emoji = at.map_or_else(|| kept_form(given), |a| m.reactions[a].0.clone());
            let has = at.is_some_and(|a| m.reactions[a].1.binary_search(&self.account).is_ok());
            // Nothing to change: nothing written, no one told.
            if has == on {
                if pruned {
                    // Write out the removed accounts' while here; a failure
                    // leaves them for the next change.
                    let _ = chat.store.replace(&m);
                }
                let count = at.map_or(0, |a| m.reactions[a].1.len());
                return Ok(answer(&emoji, count));
            }
            if on && at.is_none() && m.reactions.len() >= KINDS_MAX {
                return Err(error(
                    "chat.reactions_full",
                    "That message has as many different reactions as it can hold.",
                    None,
                ));
            }
            if on
                && m.reactions
                    .iter()
                    .filter(|(_, who)| who.binary_search(&self.account).is_ok())
                    .count()
                    >= MINE_MAX
            {
                return Err(error(
                    "chat.reactions_mine_full",
                    "You have given that message as many reactions as one person may.",
                    None,
                ));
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
                    m.reactions.push((emoji.clone(), vec![self.account]));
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
            (emoji, count)
        };
        let answer = answer(&emoji, count);
        // Its other devices learn it is theirs now; everyone else gets the
        // counts with the next batch.
        chat.push_others(self.account, self.id, &answer);
        chat.reactions_changed(id, number);
        Ok(answer)
    }
}

impl Chat {
    /// Notes that the reactions on message `number` in `id` changed. Their
    /// counts go out with the next batch, once however many came in
    /// between.
    pub(super) fn reactions_changed(self: &Arc<Chat>, id: ConvId, number: u64) {
        lock(&self.reactions_due).insert((id, number));
        self.start_counts();
    }

    /// Sends the reaction counts of each message whose reactions changed
    /// since the last batch to whoever would hear a change to it: how many
    /// messages went out.
    pub(super) fn push_reactions(&self) -> usize {
        let due: Vec<(ConvId, u64)> = std::mem::take(&mut *lock(&self.reactions_due))
            .into_iter()
            .collect();
        let mut sent = 0;
        for (id, number) in due {
            let Ok(Some(mut m)) = self.store.message(&id, number) else {
                continue;
            };
            if m.deleted_by.is_some() {
                continue;
            }
            prune_gone(self, &mut m.reactions);
            let text = Obj::new()
                .str("op", "reactions")
                .str("conversation", &id.to_string())
                .num("number", number)
                .raw("reactions", &json(&m.reactions, None))
                .end();
            if self.push_about(&id, m.author, &text) {
                sent += 1;
            }
        }
        sent
    }

    /// How many messages wait for the next batch of reaction counts.
    #[cfg(test)]
    pub(super) fn reactions_due(&self) -> usize {
        lock(&self.reactions_due).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(emoji: &str, who: &[u128]) -> (String, Vec<u128>) {
        (emoji.to_owned(), who.to_vec())
    }

    fn hex_of(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn reactions_keep_their_form_and_order_in_a_store() {
        let fire = "\u{1F525}";
        let given = vec![
            r(fire, &[3]),
            r(REACTIONS[0], &[1, 2]),
            r(REACTIONS[5], &[3]),
        ];
        let text = reactions_text(&given);
        // The first six as their place, which earlier builds read; any
        // other as its bytes.
        let keys: Vec<&str> = text
            .split(';')
            .filter_map(|p| p.split_once(':'))
            .map(|(k, _)| k)
            .collect();
        assert_eq!(keys, ["ef09f94a5", "0", "5"]);
        assert_eq!(reactions_from_text(&text), given);
        assert_eq!(reactions_from_text(""), Vec::new());
        // Anything not written by us is left out.
        assert_eq!(
            reactions_from_text("9:01;x:02;1:zz;2:;e41:01;ef09f94a:01;e:01"),
            Vec::<(String, Vec<u128>)>::new()
        );
        // The same thumb both ways is one reaction.
        assert_eq!(reactions_from_text("0:01;ef09f918d:02").len(), 1);
        let many: Vec<String> = (0..30u32)
            .map(|i| {
                let e = char::from_u32(0x1F600 + i).expect("emoji").to_string();
                format!("e{}:01", hex_of(&e))
            })
            .collect();
        assert_eq!(reactions_from_text(&many.join(";")).len(), KINDS_MAX);
        let shown = json(&given, Some(2));
        assert!(shown.contains(r#""count":2,"mine":true"#), "{shown}");
        assert!(
            shown.starts_with(&format!(r#"[{{"emoji":"{fire}""#)),
            "in the order given: {shown}"
        );
        assert!(!json(&given, Some(9)).contains("mine"));
    }

    #[test]
    fn one_emoji_and_nothing_else() {
        for ok in [
            "\u{1F44D}",
            "\u{1F44D}\u{1F3FD}",
            "\u{2764}\u{FE0F}",
            "\u{2764}",
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}",
            "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}",
            "\u{1F1EF}\u{1F1F5}",
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
            "#\u{FE0F}\u{20E3}",
            "7\u{20E3}",
            "\u{00A9}\u{FE0F}",
        ] {
            assert!(is_emoji(ok), "{ok:?}");
        }
        for bad in [
            "",
            "a",
            "ok",
            "7",
            "77\u{20E3}",
            "\u{1F44D}\u{1F44D}",
            "\u{1F44D} ",
            "\u{200D}\u{1F44D}",
            "\u{1F44D}\u{200D}",
            "\u{1F3FD}",
            "\u{FE0F}",
            "\u{1F1EF}\u{1F1F5}\u{1F1EF}",
            "<b>",
            "\u{1F44D}<",
            "\u{202E}\u{1F44D}",
        ] {
            assert!(!is_emoji(bad), "{bad:?}");
        }
        // Too long to be one.
        let long = "\u{1F468}\u{200D}".repeat(10) + "\u{1F468}";
        assert!(!is_emoji(&long));
    }

    #[test]
    fn every_emoji_the_picker_offers_is_taken() {
        let picker = include_str!("../../../../themes/wchat/static/emoji.js");
        let mut seen = 0;
        for line in picker.lines().filter(|l| l.trim_start().starts_with('[')) {
            for (at, _) in line.match_indices("', '") {
                let rest = &line[at + 4..];
                let emoji = &rest[..rest.find('\'').expect("end")];
                assert!(is_emoji(emoji), "{emoji:?} in emoji.js");
                seen += 1;
            }
        }
        assert!(seen > 200, "read {seen}");
        for e in REACTIONS {
            assert!(is_emoji(e), "{e:?}");
        }
    }
}
