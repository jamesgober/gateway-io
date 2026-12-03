//! Invite links for private rooms. Whoever keeps a room (its owner or a
//! moderator) makes a link that runs out after a time and, if they like,
//! after a number of uses, and can take it back. Someone signed in who opens
//! the link goes on the room's list, the same as an invite by name. The room
//! keeps only a SHA-256 hash of each token: the token is shown once, to its
//! maker.
//!
//! | op            | asks                                  | answers        |
//! |---------------|---------------------------------------|----------------|
//! | `room_link`   | `room`, `hours` (1 to 720), `uses`    | `room_link`    |
//! | `room_links`  | `room`                                | `room_links`   |
//! | `room_unlink` | `room`, `link`                        | `room_unlink`  |
//! | `join_link`   | `room`, `token`                       | `link_joined`  |

use crate::api::{Obj, list};
use crate::json::Value;

use super::room::{
    InviteLink, Room, RoomAccess, bad_room, bytes_hex, not_allowed, room_of, slow_down,
};
use super::{ChatConn, error, hex, now_ms, number_of, unavailable};

/// The most links one room holds at once.
pub const LINKS_MAX: usize = 20;
/// The longest a link lasts, in hours: thirty days.
pub const LINK_HOURS_MAX: u64 = 720;
/// The most uses a link may allow.
pub const LINK_USES_MAX: u64 = 1000;

const HOUR_MS: u64 = 3_600_000;

fn bad_link() -> String {
    error(
        "chat.bad_link",
        "This invite link has run out or was taken back. Ask for a new one.",
        None,
    )
}

/// A token as sent: 32 hex digits.
fn token_of(v: &Value) -> Option<[u8; 16]> {
    let s = v.get("token")?.as_str()?;
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn link_json(l: &InviteLink) -> String {
    Obj::new()
        .str("id", &format!("{:016x}", l.id))
        .str("by", &hex(l.by))
        .num("made", l.made_ms)
        .num("until", l.until_ms)
        .num("uses", l.uses)
        .num("used", l.used)
        .end()
}

fn links_json(r: &Room) -> String {
    list(r.links.iter().map(link_json))
}

impl ChatConn {
    /// The link ops, or `None` for an op that is not one.
    pub(super) fn link_op(&self, op: &str, v: &Value) -> Option<Result<String, String>> {
        Some(match op {
            "room_link" => self.make_link(v),
            "room_links" => self.list_links(v),
            "room_unlink" => self.take_back_link(v),
            "join_link" => self.join_link(v),
            _ => return None,
        })
    }

    /// Checks that this caller keeps private room `r`.
    fn keeps_private(&self, r: &Room) -> Result<(), String> {
        if !(r.owner == self.account || r.moderators.contains(&self.account)) {
            return Err(not_allowed());
        }
        if r.access != RoomAccess::Private {
            return Err(error(
                "chat.bad_room",
                "Only a private room has invite links: anyone may come in to this one.",
                None,
            ));
        }
        Ok(())
    }

    fn make_link(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let hours = number_of(v, "hours").unwrap_or(24);
        let uses = number_of(v, "uses").unwrap_or(0);
        if !(1..=LINK_HOURS_MAX).contains(&hours) || uses > LINK_USES_MAX {
            return Err(error(
                "chat.bad_link",
                "`hours` is 1 to 720 and `uses` 0 (any number) to 1000.",
                None,
            ));
        }
        let key = crypt_io::generate_key().map_err(|_| unavailable())?;
        let mut token = [0u8; 16];
        token.copy_from_slice(&key[..16]);
        let mut link_id = [0u8; 8];
        link_id.copy_from_slice(&key[16..24]);
        let now = now_ms();
        let link = InviteLink {
            id: u64::from_le_bytes(link_id),
            hash: crypt_io::hash::sha256(&token),
            by: self.account,
            made_ms: now,
            until_ms: now.saturating_add(hours * HOUR_MS),
            uses,
            used: 0,
        };
        let made = link_json(&link);
        let (all, _) = self.change_room(&id, |r| {
            self.keeps_private(r)?;
            if r.links.len() >= LINKS_MAX {
                return Err(error(
                    "chat.full",
                    "The room has as many invite links as it may: take one back first.",
                    None,
                ));
            }
            r.links.push(link);
            Ok(links_json(r))
        })?;
        Ok(Obj::new()
            .str("op", "room_link")
            .str("room", &id.to_string())
            .raw("link", &made)
            .str("token", &bytes_hex(&token))
            .raw("links", &all)
            .end())
    }

    fn list_links(&self, v: &Value) -> Result<String, String> {
        let (id, r) = self.visible_room(v)?;
        self.keeps_private(&r)?;
        let mut r = (*r).clone();
        r.drop_lapsed(now_ms());
        Ok(Obj::new()
            .str("op", "room_links")
            .str("room", &id.to_string())
            .raw("links", &links_json(&r))
            .end())
    }

    fn take_back_link(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let link = v
            .get("link")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 16)
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| error("chat.bad_link", "`link` is a link id.", None))?;
        let (all, _) = self.change_room(&id, |r| {
            self.keeps_private(r)?;
            r.links.retain(|l| l.id != link);
            Ok(links_json(r))
        })?;
        Ok(Obj::new()
            .str("op", "room_unlink")
            .str("room", &id.to_string())
            .str("link", &format!("{link:016x}"))
            .raw("links", &all)
            .end())
    }

    /// Puts this caller on the room's list through a link. A wrong, spent or
    /// taken-back token and a room that is not there all answer the same.
    fn join_link(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        let (Some(id), Some(token)) = (room_of(v), token_of(v)) else {
            return Err(bad_link());
        };
        chat.charge(self.account, 1).map_err(slow_down)?;
        let hash = crypt_io::hash::sha256(&token);
        let now = now_ms();
        let cap = chat.settings.rooms.max_present;
        let name = {
            let _order = chat.conversation_lock(&id);
            let Some(r) = chat.room(&id)? else {
                return Err(bad_link());
            };
            let banned = r
                .bans
                .iter()
                .any(|b| b.account == self.account && (b.until_ms == 0 || b.until_ms > now));
            if banned {
                return Err(error("chat.banned", "You are banned from this room.", None));
            }
            // Already in (a second click, say): no use is spent.
            if r.may_enter(self.account, self.rank, now) {
                r.name.clone()
            } else {
                let mut r = (*r).clone();
                r.drop_lapsed(now);
                let Some(at) = r.links.iter().position(|l| l.hash == hash) else {
                    return Err(bad_link());
                };
                if r.access != RoomAccess::Private {
                    return Err(bad_link());
                }
                if r.list.len() as u64 >= cap {
                    return Err(error("chat.full", "The room's list is full.", None));
                }
                r.links[at].used += 1;
                r.list.push(self.account);
                r.drop_lapsed(now);
                chat.keep_room(&id, r)?.name.clone()
            }
        };
        Ok(Obj::new()
            .str("op", "link_joined")
            .str("room", &id.to_string())
            .str("name", &name)
            .end())
    }
}
