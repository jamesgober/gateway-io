//! Pinned messages (G-119): whoever keeps a room pins what everyone should
//! see, at most [`PINS_MAX`] at once, in a room that keeps its messages.
//!
//! | Frame | Who | Answer |
//! |---|---|---|
//! | `{"op":"pin","room":..,"number":n,"on":true}` | the room's owner, moderators, a site admin outside private rooms | `{"op":"pinned","room":..,"number":n,"on":true,"by":..}`, also pushed to everyone in the room |
//! | `{"op":"pins","room":..}` | who may enter | `{"op":"pins","room":..,"items":[messages]}`, the latest pinned first |
//!
//! A deleted message is never pinned. One deleted or gone since is left
//! out of `pins` and gives up its place at the next pin; one by someone the
//! reader blocked is left out for that reader. Every pin and unpin is an
//! audit line.

use super::room::{PINS_MAX, bad_room, not_allowed, room_of, slow_down};
use super::{ChatConn, Obj, error, hex, message_json_for, number_of};
use crate::api::list;
use crate::json::Value;

impl ChatConn {
    pub(super) fn pin(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let number = number_of(v, "number").ok_or_else(|| {
            error(
                "chat.bad_change",
                "`pin` needs a room and a message number.",
                None,
            )
        })?;
        let on = match v.get("on") {
            None => true,
            Some(x) => x
                .as_bool()
                .ok_or_else(|| error("chat.bad_change", "`on` is true or false.", None))?,
        };
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(slow_down)?;
        let (_, seen) = self.visible_room(v)?;
        if !self.moderates(&seen) {
            return Err(not_allowed());
        }
        if !seen.persistent {
            return Err(error(
                "chat.not_kept",
                "This room keeps no messages to pin.",
                None,
            ));
        }
        let author = if on {
            match chat.store.message(&id, number) {
                Ok(Some(m)) if m.deleted_by.is_none() => m.author,
                Ok(_) => return Err(super::edit::no_message()),
                Err(_) => return Err(super::unavailable()),
            }
        } else {
            0
        };
        // Pins whose message was deleted or is gone since hold no place.
        let gone: Vec<u64> = seen
            .pins
            .iter()
            .copied()
            .filter(|n| match chat.store.message(&id, *n) {
                Ok(Some(m)) => m.deleted_by.is_some(),
                Ok(None) => true,
                Err(_) => false,
            })
            .collect();
        let (changed, r) = self.change_room(&id, |r| {
            if !self.moderates(r) {
                return Err(not_allowed());
            }
            r.pins.retain(|n| !gone.contains(n));
            if on {
                if r.pins.contains(&number) {
                    return Ok(false);
                }
                if r.pins.len() >= PINS_MAX {
                    return Err(error(
                        "chat.full",
                        "A room holds at most 25 pinned messages. Unpin one first.",
                        None,
                    ));
                }
                r.pins.push(number);
                Ok(true)
            } else {
                let before = r.pins.len();
                r.pins.retain(|n| *n != number);
                Ok(r.pins.len() != before)
            }
        })?;
        let event = Obj::new()
            .str("op", "pinned")
            .str("room", &id.to_string())
            .num("number", number)
            .raw("on", if on { "true" } else { "false" })
            .str("by", &hex(self.account))
            .end();
        if changed {
            chat.audit(
                self.account,
                if on { "chat.pin" } else { "chat.unpin" },
                if on { author } else { r.owner },
                &id,
            );
            chat.push_room(&id, &event, None, Some(self.account), true);
        }
        Ok(event)
    }

    pub(super) fn pins(&self, v: &Value) -> Result<String, String> {
        let (id, r) = self.visible_room(v)?;
        let chat = &self.chat;
        chat.charge(self.account, 0).map_err(slow_down)?;
        let blocked = chat.blocks_of(self.account);
        let mut items = Vec::new();
        for n in r.pins.iter().rev() {
            if let Ok(Some(m)) = chat.store.message(&id, *n)
                && m.deleted_by.is_none()
                && !blocked.contains(&m.author)
            {
                items.push(message_json_for(&m, Some(self.account)));
            }
        }
        Ok(Obj::new()
            .str("op", "pins")
            .str("room", &id.to_string())
            .raw("items", &list(items))
            .end())
    }
}
