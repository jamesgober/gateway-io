//! Saved messages and links to one message (G-143).
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"save","conversation":..,"number":n,"on":true}` | `{"op":"save","conversation":..,"number":n,"on":true}` (the edit answer is `saved`) |
//! | `{"op":"saves"}` | `{"op":"saves","items":[{"conversation":..,"kind":..,"name":..,"message":..,"at":ms}]}`, the latest saved first |
//! | `{"op":"locate","conversation":..,"number":n}` | `{"op":"located","conversation":..,"kind":..,"name":..,"message":..}` |
//!
//! A saved list is the caller's alone, at most [`SAVES_MAX`] messages.
//! Only a message the caller can read now is saved, and taking one off
//! always works. `saves` leaves out what the caller can no longer read: a
//! deleted message, one gone from the history, one by someone they
//! blocked, and anything in a conversation they left; those stay on the
//! list until taken off, so a message comes back when it can be read again.
//!
//! `locate` is how a link to a message opens: it answers only when the
//! caller can read that message, with the same words as `history` when
//! the conversation isn't theirs.

use super::edit::no_message;
use super::{
    Access, ChatConn, ConvId, Message, Obj, Value, conv_of, error, list, message_json_for, now_ms,
    number_of, room, unavailable,
};

/// The most messages one account keeps saved.
pub const SAVES_MAX: usize = 200;

fn bad_save(op: &str) -> String {
    error(
        "chat.bad_save",
        &format!("`{op}` needs a conversation and a message number."),
        None,
    )
}

/// A message the caller can read now, and where it is.
struct Found {
    kind: &'static str,
    /// A room's or a group's name.
    name: Option<String>,
    message: String,
}

impl Found {
    /// Its fields in `o`, after whatever `o` holds.
    fn into(self, o: Obj, id: &ConvId) -> Obj {
        let o = o
            .str("conversation", &id.to_string())
            .str("kind", self.kind);
        let o = match &self.name {
            Some(n) => o.str("name", n),
            None => o,
        };
        o.raw("message", &self.message)
    }
}

impl ChatConn {
    /// Message `number` of conversation `id`, when the caller can read it
    /// now. `Ok(None)` when it can't, `Err` only when the store can't be
    /// read or the conversation isn't the caller's.
    fn readable(&self, id: &ConvId, number: u64) -> Result<Option<Found>, String> {
        let Some((m, access)) = self.readable_message(id, number)? else {
            return Ok(None);
        };
        let c = access.conversation();
        let name = match &access {
            Access::Room(_, r) => Some(r.name.clone()),
            Access::Group(_, g, _) => Some(g.name.clone()),
            Access::Direct(_) => None,
        };
        Ok(Some(Found {
            kind: c.kind.as_str(),
            name,
            message: message_json_for(&m, Some(self.account)),
        }))
    }

    /// Message `number` of conversation `id` and the caller's access to it,
    /// when the caller can read it now: [`Self::readable`]'s rules.
    pub(super) fn readable_message(
        &self,
        id: &ConvId,
        number: u64,
    ) -> Result<Option<(Message, Access)>, String> {
        let chat = &self.chat;
        let access = chat.access(id, self.account, self.rank)?;
        let Some(floor) = self.floor(&access) else {
            return Ok(None);
        };
        let c = access.conversation();
        if number == 0 || number < floor || number > c.last {
            return Ok(None);
        }
        let m = match chat.store.message(id, number) {
            Ok(Some(m)) => m,
            Ok(None) => return Ok(None),
            Err(_) => return Err(unavailable()),
        };
        if m.deleted_by.is_some()
            || (m.author != self.account && chat.blocks_of(self.account).contains(&m.author))
        {
            return Ok(None);
        }
        Ok(Some((m, access)))
    }

    pub(super) fn save(&self, v: &Value) -> Result<String, String> {
        let (Some(id), Some(number)) = (conv_of(v), number_of(v, "number")) else {
            return Err(bad_save("save"));
        };
        let on = match v.get("on") {
            None => true,
            Some(x) => x
                .as_bool()
                .ok_or_else(|| error("chat.bad_save", "`on` is true or false.", None))?,
        };
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(room::slow_down)?;
        if on {
            self.readable(&id, number)?.ok_or_else(no_message)?;
            let saved = chat
                .store
                .saved_of(self.account)
                .map_err(|_| unavailable())?;
            if !saved.iter().any(|(i, n, _)| *i == id && *n == number) && saved.len() >= SAVES_MAX {
                return Err(error(
                    "chat.full",
                    "You can keep 200 saved messages. Take one off first.",
                    None,
                ));
            }
        }
        chat.store
            .set_saved(self.account, &id, number, now_ms(), on)
            .map_err(|_| unavailable())?;
        Ok(Obj::new()
            .str("op", "save")
            .str("conversation", &id.to_string())
            .num("number", number)
            .raw("on", if on { "true" } else { "false" })
            .end())
    }

    pub(super) fn saves(&self) -> Result<String, String> {
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(room::slow_down)?;
        let mut saved = chat
            .store
            .saved_of(self.account)
            .map_err(|_| unavailable())?;
        saved.sort_by_key(|(id, n, at)| (std::cmp::Reverse(*at), *id, std::cmp::Reverse(*n)));
        let mut items = Vec::new();
        for (id, number, at) in saved.into_iter().take(SAVES_MAX) {
            match self.readable(&id, number) {
                Ok(Some(f)) => items.push(f.into(Obj::new(), &id).num("at", at).end()),
                // Left, or no longer readable: kept, not shown.
                Ok(None) => {}
                Err(e) if e.contains("\"chat.unavailable\"") => return Err(e),
                Err(_) => {}
            }
        }
        Ok(Obj::new()
            .str("op", "saves")
            .raw("items", &list(items))
            .end())
    }

    pub(super) fn locate(&self, v: &Value) -> Result<String, String> {
        let (Some(id), Some(number)) = (conv_of(v), number_of(v, "number")) else {
            return Err(bad_save("locate"));
        };
        self.chat.charge(self.account, 0).map_err(room::slow_down)?;
        let found = self.readable(&id, number)?.ok_or_else(no_message)?;
        Ok(found.into(Obj::new().str("op", "located"), &id).end())
    }
}
