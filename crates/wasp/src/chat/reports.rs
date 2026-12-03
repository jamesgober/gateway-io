//! Reports (G-116): anyone may report an account, or a message of someone
//! else's that they can read, to the site's admins. The admin page lists
//! what is waiting; an admin dismisses a report or bans the account.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"report","account":..,"reason":".."}` | `{"op":"reported","account":..}` |
//! | `{"op":"report","conversation":..,"number":n,"reason":".."}` | `{"op":"reported","account":..}`, the message's author |
//!
//! What waits is bounded: [`REPORTS_MAX`] in all and [`REPORTS_EACH`] from
//! one account. Past either, a report is refused in words, never queued.

use super::store::{ConvKind, Report};
use super::{
    Chat, ChatConn, ConvId, Message, account_of, conv_of, error, hex, lock, now_ms, number_of,
    room, unavailable,
};
use crate::api::Obj;
use crate::content::StoreError;
use crate::json::Value;

/// The most reports waiting for an admin at once.
pub const REPORTS_MAX: usize = 1000;

/// The most reports one account has waiting at once.
pub const REPORTS_EACH: usize = 10;

/// The most characters in a reason.
pub const REASON_MAX: usize = 500;

/// The most characters of a message kept with its report.
pub const EXCERPT_MAX: usize = 500;

/// The most messages [`Chat::recent_by`] reads.
pub const RECENT_SCAN: u64 = 20_000;

/// The most messages [`Chat::recent_by`] reads in one room.
pub const RECENT_PER_ROOM: u64 = 5000;

/// The most messages [`Chat::recent_by`] answers with.
pub const RECENT_MAX: usize = 100;

fn bad() -> String {
    error(
        "chat.bad_report",
        "`report` needs an account, or a conversation and a message number, and a `reason` of at most 500 characters.",
        None,
    )
}

/// `text` cut to at most `max` characters.
fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}...", &text[..at]),
        None => text.to_owned(),
    }
}

impl ChatConn {
    pub(super) fn report(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(room::slow_down)?;
        let reason = match v.get("reason") {
            None => String::new(),
            Some(r) => {
                let s = r.as_str().ok_or_else(bad)?.trim();
                if s.chars().count() > REASON_MAX || s.chars().any(|c| c.is_control() && c != '\n')
                {
                    return Err(bad());
                }
                s.to_owned()
            }
        };
        let named = v.get("account").map(|_| account_of(v, "account"));
        let (account, conversation, number, excerpt) = match (conv_of(v), number_of(v, "number")) {
            (Some(id), Some(n)) => {
                let access = chat.access(&id, self.account, self.rank)?;
                let m = self.kept(&access, &id, n)?;
                if named.is_some_and(|a| a != Some(m.author)) {
                    return Err(bad());
                }
                let text: String = m.body.iter().map(|s| s.text.as_str()).collect();
                (m.author, Some(id), n, cut(&text, EXCERPT_MAX))
            }
            (None, None) => match named {
                Some(Some(a)) => {
                    if a != self.account && !chat.directory.reachable(a) {
                        return Err(error(
                            "chat.no_account",
                            "There is no such account here.",
                            None,
                        ));
                    }
                    (a, None, 0, String::new())
                }
                _ => return Err(bad()),
            },
            _ => return Err(bad()),
        };
        if account == self.account {
            return Err(error("chat.self", "You cannot report yourself.", None));
        }
        let answer = Obj::new()
            .str("op", "reported")
            .str("account", &hex(account))
            .end();
        let _one_at_a_time = lock(&chat.reporting);
        let waiting = chat.store.reports(REPORTS_MAX).map_err(|_| unavailable())?;
        // The same report again is already there.
        if waiting.iter().any(|r| {
            r.by == self.account
                && r.account == account
                && r.conversation == conversation
                && r.number == number
        }) {
            return Ok(answer);
        }
        if waiting.iter().filter(|r| r.by == self.account).count() >= REPORTS_EACH {
            return Err(error(
                "chat.reports_waiting",
                "You have 10 reports waiting for an admin. They will look at those first.",
                None,
            ));
        }
        if waiting.len() >= REPORTS_MAX {
            return Err(error(
                "chat.reports_full",
                "The admins have too many reports to go through right now. Try again later.",
                None,
            ));
        }
        let id = ConvId::random().ok_or_else(unavailable)?;
        let report = Report {
            id: u128::from_be_bytes(id.0),
            at_ms: now_ms(),
            by: self.account,
            account,
            conversation,
            number,
            reason,
            excerpt,
        };
        chat.store.add_report(&report).map_err(|_| unavailable())?;
        chat.audit(
            self.account,
            "chat.report",
            account,
            &conversation.unwrap_or(ConvId([0; 16])),
        );
        Ok(answer)
    }
}

/// What an admin's ban from a report did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Banned {
    /// The account is banned, and every report on it closed.
    Done,
    /// There is no such report (another admin closed it).
    NoReport,
    /// The account is an admin, never banned from here.
    Admin,
    /// The account could not be banned now.
    Failed,
}

impl Chat {
    /// The reports waiting for an admin, the newest first.
    ///
    /// # Errors
    ///
    /// When the store cannot be read.
    pub fn reports(&self) -> Result<Vec<Report>, StoreError> {
        self.store.reports(REPORTS_MAX)
    }

    /// Closes report `id` with nothing done, an audit line by `admin`:
    /// `false` when it was not there.
    ///
    /// # Errors
    ///
    /// When the store cannot be written.
    pub fn dismiss_report(&self, admin: u128, id: u128) -> Result<bool, StoreError> {
        let _one_at_a_time = lock(&self.reporting);
        let Some(r) = self
            .store
            .reports(REPORTS_MAX)?
            .into_iter()
            .find(|r| r.id == id)
        else {
            return Ok(false);
        };
        self.store.remove_report(id)?;
        self.audit(
            admin,
            "chat.report_dismissed",
            r.account,
            &r.conversation.unwrap_or(ConvId([0; 16])),
        );
        Ok(true)
    }

    /// Closes report `id` with no audit line: for a report on an account
    /// that is no longer there, which leaves nothing to decide.
    ///
    /// # Errors
    ///
    /// When the store cannot be written.
    pub fn drop_report(&self, id: u128) -> Result<bool, StoreError> {
        let _one_at_a_time = lock(&self.reporting);
        self.store.remove_report(id)
    }

    /// Bans the account report `id` is about from the whole site, and
    /// closes every report on it, an audit line by `admin`.
    ///
    /// # Errors
    ///
    /// When the store cannot be read or written.
    pub fn ban_reported(&self, admin: u128, id: u128) -> Result<Banned, StoreError> {
        let _one_at_a_time = lock(&self.reporting);
        let waiting = self.store.reports(REPORTS_MAX)?;
        let Some(r) = waiting.iter().find(|r| r.id == id) else {
            return Ok(Banned::NoReport);
        };
        let account = r.account;
        if self.directory.is_admin(account) {
            return Ok(Banned::Admin);
        }
        if account == admin || !self.directory.ban(account) {
            return Ok(Banned::Failed);
        }
        for other in waiting.iter().filter(|o| o.account == account) {
            self.store.remove_report(other.id)?;
        }
        self.audit(
            admin,
            "chat.report_ban",
            account,
            &r.conversation.unwrap_or(ConvId([0; 16])),
        );
        Ok(Banned::Done)
    }

    /// The name `account` shows others, when it has one.
    #[must_use]
    pub fn name_of(&self, account: u128) -> Option<String> {
        self.directory.name_of(account)
    }

    /// Whether `account` is one of the site's admins.
    #[must_use]
    pub fn is_admin(&self, account: u128) -> bool {
        self.directory.is_admin(account)
    }

    /// `account`'s latest messages in the rooms that keep theirs, the
    /// newest first, for an admin deciding about it: (room name, message).
    /// Never private messages or groups. Reads at most [`RECENT_SCAN`]
    /// messages, [`RECENT_PER_ROOM`] in one room, the most recently active
    /// rooms first; `false` when there was more it did not read.
    ///
    /// # Errors
    ///
    /// The store failing.
    pub fn recent_by(&self, account: u128) -> Result<(Vec<(String, Message)>, bool), StoreError> {
        let ids = self.kept_rooms().map_err(StoreError::unavailable)?;
        let mut rooms = Vec::new();
        for id in ids {
            if let (Some(c), Some(r)) = (self.store.conversation(&id)?, self.store.room(&id)?) {
                rooms.push((c, r.name));
            }
        }
        rooms.sort_by_key(|(c, _)| std::cmp::Reverse(c.at_ms));
        let mut found: Vec<(String, Message)> = Vec::new();
        let mut left = RECENT_SCAN;
        let mut complete = true;
        for (c, name) in &rooms {
            if c.last == 0 {
                continue;
            }
            if left == 0 {
                complete = false;
                break;
            }
            let take = c.last.min(RECENT_PER_ROOM).min(left);
            if take < c.last {
                complete = false;
            }
            left -= take;
            for n in (c.last + 1 - take..=c.last).rev() {
                if let Some(m) = self.store.message(&c.id, n)?
                    && m.author == account
                    && m.deleted_by.is_none()
                {
                    found.push((name.clone(), m));
                }
            }
        }
        found.sort_by_key(|(_, m)| std::cmp::Reverse(m.at_ms));
        if found.len() > RECENT_MAX {
            found.truncate(RECENT_MAX);
            complete = false;
        }
        Ok((found, complete))
    }

    /// What message `m` said before its edits, the oldest first: when each
    /// version was written and its text. Rooms only; nothing for a message
    /// never edited.
    pub fn earlier(&self, m: &Message) -> Result<Vec<(u64, String)>, StoreError> {
        if m.edited_ms == 0 {
            return Ok(Vec::new());
        }
        Ok(self
            .store
            .edits(&m.conversation, m.number)?
            .into_iter()
            .map(|(at, body)| (at, body.iter().map(|s| s.text.as_str()).collect()))
            .collect())
    }

    /// Where conversation `id` is, in words for the admin page: a room's
    /// name, a group's, or a private message.
    #[must_use]
    pub fn place(&self, id: &ConvId) -> String {
        match self.store.conversation(id) {
            Ok(Some(c)) => match c.kind {
                ConvKind::Room => self
                    .store
                    .room(id)
                    .ok()
                    .flatten()
                    .map_or_else(|| "a room".to_owned(), |r| format!("#{}", r.name)),
                ConvKind::Group => self
                    .store
                    .group(id)
                    .ok()
                    .flatten()
                    .map_or_else(|| "a group".to_owned(), |g| format!("the group {}", g.name)),
                ConvKind::Direct => "a private message".to_owned(),
            },
            _ => "a conversation no longer there".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::cut;

    #[test]
    fn an_excerpt_is_cut_on_a_character() {
        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("abcd", 3), "abc...");
        assert_eq!(cut("ééé", 2), "éé...");
    }
}
