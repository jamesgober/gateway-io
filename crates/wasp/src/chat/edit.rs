//! Editing and deleting messages.
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"edit","conversation":..,"number":n,"body":[spans],"nonce":".."}` | `{"op":"saved","conversation":..,"number":n,"nonce":..}` |
//! | `{"op":"delete","conversation":..,"number":n}` | `{"op":"removed","conversation":..,"number":n}` |
//!
//! Everyone who would hear a new message there gets `{"op":"edited",
//! "message":..}` (with its `edited` time) or `{"op":"deleted",
//! "conversation":..,"number":n,"by":"author" or "moderator"}`. A deleted
//! message keeps its number and place with no text: history shows it with
//! `"deleted":"author"` or `"moderator"` and an empty body, and its old
//! text is kept nowhere.
//!
//! In a room, what an edit replaces is kept for the site's admins (the
//! newest ten versions), so a message changed after the harm
//! is done still shows what it said. Private messages and groups keep no
//! earlier versions, and a delete forgets them.
//!
//! Only its author edits a message, within `chat.edit_minutes`, under the
//! same rules as a send (marks, length, a room's mutes and words, blocks in
//! a direct conversation). Its author deletes it within
//! `chat.delete_minutes` (any time by default); a room's moderators and a
//! group's owner and moderators delete any message there, any time, and
//! each of those deletes is an audit line. An ephemeral room keeps no
//! messages to change. Both cost a send from the budgets.

use super::{
    Access, ChatConn, ConvId, GroupRole, Message, Obj, Value, cannot_write, conv_of, error, hex,
    message_json, now_ms, number_of, read_spans, room, unavailable,
};

impl ChatConn {
    /// The conversation and message number a frame names.
    pub(super) fn target(v: &Value, op: &str) -> Result<(ConvId, u64), String> {
        match (conv_of(v), number_of(v, "number")) {
            (Some(id), Some(n)) => Ok((id, n)),
            _ => Err(error(
                "chat.bad_change",
                &format!("`{op}` needs a conversation and a message number."),
                None,
            )),
        }
    }

    /// The message to change, when it is there (deleted or not).
    pub(super) fn kept(
        &self,
        access: &Access,
        id: &ConvId,
        number: u64,
    ) -> Result<Message, String> {
        if let Some(r) = access.room()
            && !r.persistent
        {
            return Err(error(
                "chat.not_kept",
                "This room keeps no messages to change.",
                None,
            ));
        }
        match self.chat.store.message(id, number) {
            Ok(Some(m)) => Ok(m),
            Ok(None) => Err(no_message()),
            Err(_) => Err(unavailable()),
        }
    }

    /// Whether this caller moderates the conversation: a room's owner and
    /// moderators (and a site admin outside private rooms), a group's owner
    /// and moderators. No one moderates a direct conversation.
    pub(super) fn moderates_conversation(&self, access: &Access) -> bool {
        match access {
            Access::Room(_, r) => self.moderates(r),
            Access::Group(_, _, m) => m.role != GroupRole::Member,
            Access::Direct(_) => false,
        }
    }

    /// The other people a change there reaches: their connections, what it
    /// costs from the budget.
    pub(super) fn change_cost(&self, access: &Access, id: &ConvId) -> u64 {
        let chat = &self.chat;
        match access {
            Access::Direct(c) => {
                let others: Vec<u128> = c
                    .members
                    .iter()
                    .copied()
                    .filter(|m| *m != self.account)
                    .collect();
                chat.connections(&others)
            }
            Access::Group(_, g, _) => {
                let others: Vec<u128> = g
                    .members
                    .iter()
                    .map(|m| m.account)
                    .filter(|a| *a != self.account)
                    .collect();
                chat.connections(&others)
            }
            Access::Room(..) => chat.audience(id, self.account),
        }
    }

    /// Sends `text` where a message by `author` there would go: its
    /// members online who did not mute it and are not cut off by a block,
    /// or the people in the room.
    pub(super) fn push_change(&self, access: &Access, id: &ConvId, author: u128, text: &str) {
        let chat = &self.chat;
        match access {
            Access::Direct(c) => {
                chat.push(self.account, text);
                for member in chat.online(c.members.iter().copied()) {
                    if member == self.account
                        || chat.store.muted(id, member).unwrap_or(false)
                        || chat.blocked_between(author, member).unwrap_or(true)
                    {
                        continue;
                    }
                    chat.push(member, text);
                }
            }
            Access::Group(_, g, _) => {
                chat.push(self.account, text);
                for member in chat.online(g.members.iter().map(|m| m.account)) {
                    if member == self.account
                        || chat.store.muted(id, member).unwrap_or(false)
                        || chat.blocks_of(member).contains(&author)
                    {
                        continue;
                    }
                    chat.push(member, text);
                }
            }
            Access::Room(..) => {
                // Whoever changed it hears it on every connection, in the
                // room or not.
                chat.push(self.account, text);
                chat.push_room(id, text, Some(author), Some(self.account), false);
            }
        }
    }

    pub(super) fn edit(&self, v: &Value, nonce: Option<&str>) -> Result<String, String> {
        let (id, number) = Self::target(v, "edit")?;
        let chat = &self.chat;
        let settings = &chat.settings;
        if settings.edit_minutes == 0 {
            return Err(error(
                "chat.no_edits",
                "Messages cannot be edited here.",
                None,
            ));
        }
        let access = chat.access(&id, self.account, self.rank)?;
        let now = now_ms();
        let advanced = match &access {
            Access::Direct(c) => {
                for other in c.members.iter().filter(|m| **m != self.account) {
                    if !chat.may_write(self.account, *other)? {
                        return Err(cannot_write());
                    }
                }
                self.advanced
            }
            Access::Group(_, g, _) => self.advanced && g.settings.advanced,
            Access::Room(_, r) => {
                if let Some(until) = r.muted(self.account, now) {
                    return Err(Obj::new()
                        .str("op", "error")
                        .str("code", "chat.muted")
                        .str("message", "You may not write in this room now.")
                        .num("until", until)
                        .end());
                }
                self.advanced && r.advanced
            }
        };
        let body = v
            .get("body")
            .ok_or_else(|| error("chat.bad_body", "`body` is a list of spans.", None))?;
        let body = read_spans(body, advanced, settings.max_length)
            .map_err(|why| error("chat.bad_body", why, None))?;
        chat.check_files(self.account, &id, &body)?;
        let dropped;
        let message = {
            let _numbering = chat.conversation_lock(&id);
            let mut m = self.kept(&access, &id, number)?;
            if m.deleted_by.is_some() {
                return Err(no_message());
            }
            if m.author != self.account {
                return Err(error(
                    "chat.not_yours",
                    "Only its author may edit a message.",
                    None,
                ));
            }
            if m.poll.is_some() {
                return Err(error(
                    "chat.bad_poll",
                    "A poll is not edited once it is asked.",
                    None,
                ));
            }
            if now.saturating_sub(m.at_ms) > settings.edit_minutes.saturating_mul(60_000) {
                return Err(error(
                    "chat.too_late",
                    "It is too late to edit that message.",
                    None,
                ));
            }
            chat.charge(self.account, self.change_cost(&access, &id))
                .map_err(room::slow_down)?;
            if let Some(r) = access.room() {
                let text: String = body.iter().map(|s| s.text.as_str()).collect();
                if room::filtered(&text, &chat.site_words, &r.words) {
                    if chat.log_filtered(self.account, now) {
                        chat.audit(self.account, "chat.filtered", self.account, &id);
                    }
                    return Err(error(
                        "chat.filtered",
                        "The message holds a word this room does not allow.",
                        None,
                    ));
                }
            }
            // A file the edit takes out is deleted with it.
            let mut before = m.clone();
            before.body.retain(|s| {
                s.file
                    .is_some_and(|f| !body.iter().any(|n| n.file == Some(f)))
            });
            if access.room().is_some() {
                let since = if m.edited_ms > 0 {
                    m.edited_ms
                } else {
                    m.at_ms
                };
                chat.store
                    .add_edit(&id, number, since, &m.body)
                    .map_err(|_| unavailable())?;
            }
            // A forwarded message stays one: its forward line is kept.
            let line = m
                .body
                .iter()
                .find(|s| s.marks & super::FORWARD != 0)
                .cloned();
            m.body = line.into_iter().chain(body).collect();
            m.edited_ms = now.max(m.at_ms + 1);
            // The files it takes out can't be fetched once it is saved.
            let files = chat.files_of(&before)?;
            let ids: Vec<u128> = files.iter().map(|f| f.id).collect();
            if !chat
                .store
                .replace_dropping(&m, &ids)
                .map_err(|_| unavailable())?
            {
                return Err(no_message());
            }
            dropped = files;
            m
        };
        chat.drop_files(&dropped);
        let push = Obj::new()
            .str("op", "edited")
            .raw("message", &message_json(&message))
            .end();
        self.push_change(&access, &id, message.author, &push);
        let o = Obj::new()
            .str("op", "saved")
            .str("conversation", &id.to_string())
            .num("number", number);
        Ok(match nonce {
            Some(n) => o.str("nonce", n).end(),
            None => o.end(),
        })
    }

    pub(super) fn delete(&self, v: &Value) -> Result<String, String> {
        let (id, number) = Self::target(v, "delete")?;
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let now = now_ms();
        let answer = Obj::new()
            .str("op", "removed")
            .str("conversation", &id.to_string())
            .num("number", number)
            .end();
        let moderator = self.moderates_conversation(&access);
        let gone;
        let message = {
            let _numbering = chat.conversation_lock(&id);
            let mut m = self.kept(&access, &id, number)?;
            let mine = m.author == self.account;
            // Deleted already: done, whoever asks again may.
            if m.deleted_by.is_some() && (mine || moderator) {
                return Ok(answer);
            }
            if !mine && !moderator {
                return Err(error(
                    "chat.not_yours",
                    "Only its author or a moderator may delete a message.",
                    None,
                ));
            }
            let window = chat.settings.delete_minutes;
            if mine
                && !moderator
                && window > 0
                && now.saturating_sub(m.at_ms) > window.saturating_mul(60_000)
            {
                return Err(error(
                    "chat.too_late",
                    "It is too late to delete that message.",
                    None,
                ));
            }
            chat.charge(self.account, self.change_cost(&access, &id))
                .map_err(room::slow_down)?;
            let before = m.clone();
            m.body.clear();
            m.reactions.clear();
            m.poll = None;
            m.deleted_by = Some(self.account);
            if access.room().is_some() {
                chat.store
                    .forget_edits(&id, number)
                    .map_err(|_| unavailable())?;
            }
            // Its files can't be fetched once it is gone.
            let files = chat.files_of(&before)?;
            let ids: Vec<u128> = files.iter().map(|f| f.id).collect();
            if !chat
                .store
                .replace_dropping(&m, &ids)
                .map_err(|_| unavailable())?
            {
                return Err(no_message());
            }
            gone = files;
            m
        };
        // Its files go with it, once the conversation is let go.
        chat.drop_files(&gone);
        let by_moderator = message.author != self.account;
        if by_moderator {
            crate::events::audit_with(
                &chat.realm,
                &hex(self.account),
                "chat.message_deleted",
                &hex(message.author),
                &format!("conversation={id} number={number}"),
            );
        }
        let push = Obj::new()
            .str("op", "deleted")
            .str("conversation", &id.to_string())
            .num("number", number)
            .str("by", if by_moderator { "moderator" } else { "author" })
            .end();
        self.push_change(&access, &id, message.author, &push);
        Ok(answer)
    }
}

pub(super) fn no_message() -> String {
    error("chat.no_message", "There is no such message.", None)
}
