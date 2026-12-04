//! A status (G-146): a line someone shows the people they chat with for a
//! while, like "In a meeting" or "On holiday", with an emoji.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"status"}` | `{"op":"status","account":..}` with `text`, `emoji` and `until` when one is set |
//! | `{"op":"status","text":..,"emoji":..,"minutes":m}` | the same, for the new status |
//! | `{"op":"status","clear":true}` | `{"op":"status","account":..}` |
//!
//! `minutes` is how long it holds, at most [`STATUS_MINUTES_MAX`]; 0 or
//! none keeps it until it is cleared. `until` is when it ends (ms since
//! the epoch), 0 for never. The text is plain, one line, at most
//! [`STATUS_TEXT_MAX`] characters, and may not hold a word the site's
//! filter refuses; the emoji is one emoji, or none. One of the two is
//! needed.
//!
//! The rooms you are in hear a change as the same `status` frame for your
//! account. Others find a status in `who` (`statuses`), `seen` and
//! `profile`. Nobody who blocked you, or whom you blocked, sees yours,
//! and an ended status is never shown.

use super::{Chat, ChatConn, Obj, Status, Value, error, hex, lock, now_ms, room, unavailable};

/// The most characters a status's text holds.
pub const STATUS_TEXT_MAX: usize = 100;
/// The longest a status may be set for: 30 days.
pub const STATUS_MINUTES_MAX: u64 = 30 * 24 * 60;
/// The most characters one emoji takes (a family or a flag with its
/// joiners and selectors).
const EMOJI_MAX: usize = 12;

fn bad_status(message: &str) -> String {
    error("chat.bad_status", message, None)
}

/// Characters that turn text around or hide in it: a status shows its
/// text as written, never reordered.
fn hidden(c: char) -> bool {
    let n = c as u32;
    c.is_control()
        || (0x202A..=0x202E).contains(&n)
        || (0x2066..=0x2069).contains(&n)
        || n == 0x200E
        || n == 0x200F
        || n == 0x061C
}

/// The text, trimmed, when it is one acceptable line.
fn status_text(v: &Value) -> Result<String, String> {
    let text = match v.get("text") {
        None => return Ok(String::new()),
        Some(t) => t
            .as_str()
            .ok_or_else(|| bad_status("`text` is a string."))?,
    };
    let text = text.trim();
    if text.chars().count() > STATUS_TEXT_MAX {
        return Err(bad_status("A status is at most 100 characters."));
    }
    if text.chars().any(hidden) {
        return Err(bad_status("A status is one line of plain text."));
    }
    Ok(text.to_owned())
}

/// The emoji, when it is one: no letters, digits, spaces or controls.
fn status_emoji(v: &Value) -> Result<String, String> {
    let emoji = match v.get("emoji") {
        None => return Ok(String::new()),
        Some(e) => e
            .as_str()
            .ok_or_else(|| bad_status("`emoji` is a string."))?,
    };
    let emoji = emoji.trim();
    let n = emoji.chars().count();
    if n > EMOJI_MAX
        || emoji
            .chars()
            .any(|c| c.is_ascii() || c.is_whitespace() || c.is_alphanumeric() || hidden(c))
    {
        return Err(bad_status("Use one emoji, or none."));
    }
    Ok(emoji.to_owned())
}

/// `o` with the fields of `status`, when there is one.
fn with_status(o: Obj, status: Option<&Status>) -> Obj {
    match status {
        Some(s) => o
            .str("text", &s.text)
            .str("emoji", &s.emoji)
            .num("until", s.until_ms),
        None => o,
    }
}

/// A status as the object `who` and `seen` carry.
pub(super) fn status_json(account: u128, s: &Status) -> String {
    with_status(Obj::new().str("account", &hex(account)), Some(s)).end()
}

impl ChatConn {
    pub(super) fn status(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(room::slow_down)?;
        let clear = match v.get("clear") {
            None => false,
            Some(c) => c
                .as_bool()
                .ok_or_else(|| bad_status("`clear` is true or false."))?,
        };
        let asks = !clear && v.get("text").is_none() && v.get("emoji").is_none();
        if asks {
            let now = chat.status_of(self.account, self.account, now_ms())?;
            return Ok(with_status(
                Obj::new()
                    .str("op", "status")
                    .str("account", &hex(self.account)),
                now.as_ref(),
            )
            .end());
        }
        let status = if clear {
            None
        } else {
            let text = status_text(v)?;
            let emoji = status_emoji(v)?;
            if text.is_empty() && emoji.is_empty() {
                return Err(bad_status("A status needs a few words or an emoji."));
            }
            if room::filtered(&text, &chat.site_words, &[]) {
                return Err(error(
                    "chat.filtered",
                    "The status holds a word this site does not allow.",
                    None,
                ));
            }
            let minutes = match v.get("minutes") {
                None => 0,
                Some(_) => super::number_of(v, "minutes")
                    .filter(|m| *m <= STATUS_MINUTES_MAX)
                    .ok_or_else(|| {
                        bad_status("`minutes` is from 0 (until cleared) to 43200 (30 days).")
                    })?,
            };
            let until_ms = if minutes == 0 {
                0
            } else {
                now_ms().saturating_add(minutes * 60_000)
            };
            Some(Status {
                text,
                emoji,
                until_ms,
            })
        };
        chat.store
            .set_status(self.account, status.as_ref())
            .map_err(|_| unavailable())?;
        {
            let mut cache = lock(&chat.statuses);
            if cache.len() >= super::BUDGETS {
                cache.clear();
            }
            cache.insert(self.account, status.clone());
        }
        let frame = with_status(
            Obj::new()
                .str("op", "status")
                .str("account", &hex(self.account)),
            status.as_ref(),
        )
        .end();
        chat.tell_status(self.account, &frame);
        Ok(frame)
    }
}

impl Chat {
    /// `account`'s status as `viewer` may see it at `now`: none when it
    /// ended, or when either blocked the other.
    pub(super) fn status_of(
        &self,
        account: u128,
        viewer: u128,
        now: u64,
    ) -> Result<Option<Status>, String> {
        if account != viewer
            && (self.blocks_of(account).contains(&viewer)
                || self.blocks_of(viewer).contains(&account))
        {
            return Ok(None);
        }
        let cached = lock(&self.statuses).get(&account).cloned();
        let status = match cached {
            Some(s) => s,
            None => {
                let read = self.store.status(account).map_err(|_| unavailable())?;
                let mut cache = lock(&self.statuses);
                if cache.len() >= super::BUDGETS {
                    cache.clear();
                }
                cache.insert(account, read.clone());
                read
            }
        };
        Ok(status.filter(|s| s.holds(now)))
    }

    /// Tells the rooms `account` is in of its new status: never someone
    /// who blocked it or whom it blocked, and only while the realm's
    /// presence budget lasts.
    fn tell_status(&self, account: u128, frame: &str) {
        let mine = self.blocks_of(account);
        let mut targets: std::collections::HashMap<u128, Vec<u64>> =
            std::collections::HashMap::new();
        for room in lock(&self.presence).values() {
            if !room.contains_key(&account) {
                continue;
            }
            for (a, seat) in room {
                if *a != account {
                    targets
                        .entry(*a)
                        .or_default()
                        .extend(seat.conns.iter().copied());
                }
            }
        }
        targets.retain(|a, _| !mine.contains(a) && !self.blocks_of(*a).contains(&account));
        for conns in targets.values_mut() {
            conns.sort_unstable();
            conns.dedup();
        }
        let n: u64 = targets.values().map(|c| c.len() as u64).sum();
        if n == 0 || !self.presence_take(n) {
            return;
        }
        for (a, conns) in &targets {
            self.push_to(*a, conns, frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_are_refused() {
        assert!(hidden('\n'));
        assert!(hidden(char::from_u32(0x202E).unwrap()));
        assert!(hidden(char::from_u32(0x2067).unwrap()));
        assert!(!hidden('a'));
        assert!(!hidden(char::from_u32(0x1F334).unwrap()));
    }
}
