//! The messenger (G-83): one-to-one direct messages, groups (G-84, in
//! [`group`]) and rooms (G-85, in [`room`]) over a WebSocket route, JSON
//! frames, kept through a [`ChatStore`].
//!
//! The protocol, one JSON object per text frame, each with an `op`:
//!
//! | The client sends | The server answers |
//! |---|---|
//! | `{"op":"conversations","after":".."}` | `{"op":"conversations","items":[..],"more":".." or null}`, a page, the most recent first (the first page is also sent on connect) |
//! | `{"op":"open","with":"<account>"}` | `{"op":"conversation","id":..,"members":[..]}` |
//! | `{"op":"history","conversation":..,"before":n,"limit":n}` | `{"op":"history","conversation":..,"messages":[..],"more":n or null}` |
//! | `{"op":"send","conversation":..,"body":[spans],"nonce":".."}` | `{"op":"sent","nonce":..,"conversation":..,"number":n}` |
//! | `{"op":"read","conversation":..,"number":n}` | `{"op":"read",..}`, pushed to the other member when the marker moves |
//! | `{"op":"mute","conversation":..,"on":true}` | `{"op":"muted","conversation":..,"on":true}` |
//! | `{"op":"block","account":..,"on":true}` | `{"op":"blocked","account":..,"on":true}` |
//! | `{"op":"hush","account":..,"on":true}` | `{"op":"hushed","account":..,"on":true}`: muted for the caller alone |
//! | `{"op":"report",..}` | `{"op":"reported","account":..}` (see [`reports`]) |
//! | `{"op":"vote",..}`, `{"op":"close_poll",..}` | `{"op":"voted",..}`, `{"op":"poll_closed",..}` (see [`polls`]; a poll is asked with `send`) |
//! | `{"op":"typing",..}`, `{"op":"away",..}` | nothing (see [`presence`]) |
//! | `{"op":"seen","accounts":[..]}` | `{"op":"seen","items":[{"account":..,"online":true}, {"account":..,"at":ms}]}` |
//! | `{"op":"pin",..}`, `{"op":"pins",..}` | see [`pins`] |
//! | `{"op":"save",..}`, `{"op":"saves"}`, `{"op":"locate",..}` | see [`saved`] |
//! | `{"op":"push_key"}`, `{"op":"push_on",..}`, `{"op":"push_off",..}`, `{"op":"push_list"}` | see [`push`] |
//!
//! The first page of conversations also says who the caller blocked
//! (`blocked`) and muted (`hushed`), and whether the caller is one of the site's admins
//! (`admin`), so a page can show the right buttons.
//!
//! Every open connection of each member gets `{"op":"message","message":..}`
//! for a new message (not a member who muted the conversation), and
//! `{"op":"read",..}` when the other member reads (never across a block).
//! An error is
//! `{"op":"error","code":..,"message":..}`, with the `nonce` when there was
//! one.

mod edit;
pub mod files;
mod forward;
pub mod group;
mod links;
mod mentions;
pub mod missed;
pub mod pins;
pub mod polls;
pub mod presence;
pub mod push;
pub mod push_send;
mod reactions;
pub mod reports;
pub mod room;
pub mod saved;
mod search;
pub mod status;
pub mod store;
mod threads;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gateway_io::ws::{WebSocketConn, WebSocketService, WsMessage, WsSender};
use serve_net::Envelope;
use wasp_core::PermSet;
use wasp_core::suite::config::Config;

pub use group::{Group, GroupMember, GroupRole, GroupSettings, Invite};
pub use polls::Poll;
pub use reactions::{
    KINDS_MAX, MINE_MAX, REACTIONS, is_emoji, reactions_from_text, reactions_text, same_emoji,
};
pub use reports::Banned;
pub use room::{Hold, Room, RoomAccess};
pub use store::{ChatStore, ConvKind, Conversation, MemoryChat, Report, Status, Usage};

use crate::api::{Obj, list};
use crate::json::{self, Value};
use crate::read_through::ReadThrough;

/// A conversation's id: 16 bytes, written as 32 hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConvId(pub [u8; 16]);

impl std::fmt::Display for ConvId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for ConvId {
    type Err = ();
    fn from_str(s: &str) -> Result<ConvId, ()> {
        if s.len() != 32 {
            return Err(());
        }
        let n = u128::from_str_radix(s, 16).map_err(|_| ())?;
        Ok(ConvId(n.to_be_bytes()))
    }
}

impl ConvId {
    /// A new random id, for a group; `None` when the system has no
    /// randomness to give.
    #[must_use]
    pub fn random() -> Option<ConvId> {
        let key = crypt_io::generate_key().ok()?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&key[..16]);
        Some(ConvId(id))
    }

    /// The one direct conversation of `a` and `b` in `realm`.
    #[must_use]
    pub fn direct(realm: &str, a: u128, b: u128) -> ConvId {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let digest = crypt_io::hash::blake3(
            format!("wasp chat direct {realm} {lo:032x} {hi:032x}").as_bytes(),
        );
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        ConvId(id)
    }
}

/// A mark on a span of text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    name: &'static str,
    bit: u16,
    /// Editors and admins only.
    advanced: bool,
}

const MARKS: &[Mark] = &[
    Mark {
        name: "bold",
        bit: 1,
        advanced: false,
    },
    Mark {
        name: "italic",
        bit: 2,
        advanced: false,
    },
    Mark {
        name: "link",
        bit: 4,
        advanced: false,
    },
    Mark {
        name: "code",
        bit: 8,
        advanced: true,
    },
    Mark {
        name: "pre",
        bit: 16,
        advanced: true,
    },
    Mark {
        name: "quote",
        bit: 32,
        advanced: true,
    },
    Mark {
        name: "strike",
        bit: 64,
        advanced: true,
    },
    Mark {
        name: "mention",
        bit: 128,
        advanced: false,
    },
    Mark {
        name: "file",
        bit: 256,
        advanced: false,
    },
    Mark {
        name: "forward",
        bit: 512,
        advanced: false,
    },
];

const LINK: u16 = 4;

/// The `mention` mark: the span is `@` and a name, and `account` says whose.
const MENTION: u16 = 128;

/// The `file` mark: the span is a file's name, and `file` its id.
const FILE: u16 = 256;

/// The `forward` mark: a message forwarded from elsewhere starts with an
/// empty span with it, and `account` says who wrote the original. Only the
/// server makes one (G-147).
const FORWARD: u16 = 512;

/// The most characters in a mention, `@` included.
const MENTION_MAX: usize = 64;

/// The most people one message mentions; past it the rest are plain text.
pub const MENTIONS_MAX: usize = 20;

/// The most spans in one message.
pub const MAX_SPANS: usize = 64;

/// Text with marks: never markup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Span {
    /// The text, as typed.
    pub text: String,
    /// Its marks, as bits.
    pub marks: u16,
    /// The address, with the `link` mark.
    pub href: Option<String>,
    /// Whom it mentions, with the `mention` mark.
    pub mention: Option<u128>,
    /// The file it is, with the `file` mark.
    pub file: Option<u128>,
    /// Who wrote the original, with the `forward` mark.
    pub from: Option<u128>,
}

/// One message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Its conversation.
    pub conversation: ConvId,
    /// Its number there, from 1.
    pub number: u64,
    /// Who wrote it.
    pub author: u128,
    /// When, in Unix milliseconds.
    pub at_ms: u64,
    /// What it says; nothing once deleted.
    pub body: Vec<Span>,
    /// When it was last edited, in Unix milliseconds; 0 for never.
    pub edited_ms: u64,
    /// Who deleted it, when it was: its author or a moderator. A deleted
    /// message keeps its place (and number) with no text.
    pub deleted_by: Option<u128>,
    /// Its reactions: each emoji with who gave it (in order), in the order
    /// they were first given. Only reactions someone gave are there.
    pub reactions: Vec<(String, Vec<u128>)>,
    /// The message it replies to, in a thread: that one's number.
    pub thread: Option<u64>,
    /// How many replies its thread holds; 0 for none.
    pub replies: u64,
    /// When the last reply came, in Unix milliseconds; 0 for none.
    pub reply_ms: u64,
    /// The poll it asks, when it is one: its body is the question.
    pub poll: Option<Box<Poll>>,
}

/// `body` as JSON spans.
#[must_use]
pub fn spans_json(body: &[Span]) -> String {
    list(body.iter().map(|s| {
        let marks: Vec<&str> = MARKS
            .iter()
            .filter(|m| s.marks & m.bit != 0)
            .map(|m| m.name)
            .collect();
        let o = Obj::new().str("text", &s.text).strs("marks", marks);
        if let Some(a) = s.from {
            return o.str("account", &hex(a)).end();
        }
        match (&s.href, s.mention, s.file) {
            (Some(h), _, _) => o.str("href", h).end(),
            (None, Some(a), _) => o.str("account", &hex(a)).end(),
            (None, None, Some(f)) => o.str("file", &hex(f)).end(),
            (None, None, None) => o.end(),
        }
    }))
}

/// Spans as a store keeps them (written by [`spans_json`], so trusted to
/// be checked already).
#[must_use]
pub fn spans_from_json(text: &str) -> Option<Vec<Span>> {
    let v = json::parse(text).ok()?;
    spans_checked(&v, true, usize::MAX, true).ok()
}

/// The spans in `v`, checked: at most [`MAX_SPANS`], at most `max_len`
/// characters in all, only the marks `advanced` allows, a link with a safe
/// address.
fn read_spans(v: &Value, advanced: bool, max_len: usize) -> Result<Vec<Span>, &'static str> {
    spans_checked(v, advanced, max_len, false)
}

/// [`read_spans`], and with `stored` a `forward` span too, which only the
/// server writes.
fn spans_checked(
    v: &Value,
    advanced: bool,
    max_len: usize,
    stored: bool,
) -> Result<Vec<Span>, &'static str> {
    let items = v.as_arr().ok_or("the body must be a list of spans")?;
    if items.is_empty() {
        return Err("a message needs some text");
    }
    if items.len() > MAX_SPANS {
        return Err("too many spans");
    }
    let mut total = 0usize;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let text = item
            .get("text")
            .and_then(Value::as_str)
            .ok_or("a span needs its text")?;
        if text.chars().any(|c| c.is_control() && c != '\n') {
            return Err("text may not hold control characters");
        }
        total += text.chars().count();
        if total > max_len {
            return Err("the message is too long");
        }
        let mut marks = 0u16;
        if let Some(names) = item.get("marks") {
            for name in names.as_arr().ok_or("marks must be a list")? {
                let name = name.as_str().ok_or("a mark is a name")?;
                let mark = MARKS
                    .iter()
                    .find(|m| m.name == name)
                    .ok_or("no such mark")?;
                if mark.advanced && !advanced {
                    return Err("that mark is not yours to use");
                }
                marks |= mark.bit;
            }
        }
        if marks & FORWARD != 0 {
            if !stored {
                return Err("only the server marks a message forwarded");
            }
            let from = item
                .get("account")
                .and_then(Value::as_str)
                .filter(|a| a.len() == 32 && marks == FORWARD && text.is_empty())
                .and_then(|a| u128::from_str_radix(a, 16).ok())
                .ok_or("a forward mark is an empty span with its account")?;
            out.push(Span {
                marks,
                from: Some(from),
                ..Span::default()
            });
            continue;
        }
        let href = match (marks & LINK != 0, item.get("href").and_then(Value::as_str)) {
            (true, Some(h)) if crate::content::address_ok(h) => Some(h.to_owned()),
            (true, _) => return Err("a link needs an http(s) or site address"),
            (false, Some(_)) => return Err("an address belongs to a link"),
            (false, None) => None,
        };
        let mention = match (
            marks & MENTION != 0,
            item.get("account").and_then(Value::as_str),
        ) {
            (true, _) if marks & LINK != 0 => return Err("a mention is not a link"),
            (true, Some(a))
                if a.len() == 32
                    && text.starts_with('@')
                    && text.chars().count() <= MENTION_MAX =>
            {
                Some(u128::from_str_radix(a, 16).map_err(|_| "a mention names an account")?)
            }
            (true, _) => return Err("a mention is @ and a name, with its account"),
            (false, Some(_)) => return Err("an account belongs to a mention"),
            (false, None) => None,
        };
        let file = match (marks & FILE != 0, item.get("file").and_then(Value::as_str)) {
            (true, _) if marks != FILE => return Err("a file has no other marks"),
            (true, Some(f)) if f.len() == 32 && text.chars().count() <= files::NAME_MAX => {
                Some(u128::from_str_radix(f, 16).map_err(|_| "a file is named by its id")?)
            }
            (true, _) => return Err("a file is its name, with its id"),
            (false, Some(_)) => return Err("an id belongs to a file"),
            (false, None) => None,
        };
        out.push(Span {
            text: text.to_owned(),
            marks,
            href,
            mention,
            file,
            from: None,
        });
    }
    if total == 0 {
        return Err("a message needs some text");
    }
    Ok(out)
}

/// What a role may do in the messenger: how many messages a page holds, how
/// far back it may page, and whether it may start groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Messages in one page, at most.
    pub page: usize,
    /// Messages back from the last one; 0 for all.
    pub history: u64,
    /// Whether it may start a group.
    pub groups: bool,
    /// Which rooms it may make.
    pub rooms: RoomRight,
}

/// Which rooms a role may make (`[chat.role.<role>] rooms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoomRight {
    /// None.
    None,
    /// Private and unlisted rooms.
    Private,
    /// Public ones too.
    Public,
}

impl Limits {
    /// The more generous of two.
    fn most(self, other: Limits) -> Limits {
        let history = if self.history == 0 || other.history == 0 {
            0
        } else {
            self.history.max(other.history)
        };
        Limits {
            page: self.page.max(other.page),
            history,
            groups: self.groups || other.groups,
            rooms: self.rooms.max(other.rooms),
        }
    }
}

/// The messenger's settings (`[chat]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatSettings {
    /// Whether the site has the messenger (`chat.enabled`, default off).
    pub enabled: bool,
    /// The socket's path (`chat.path`, default `/ws/chat`).
    pub path: String,
    /// The most characters in one message (`chat.max_length`, 4,000).
    pub max_length: usize,
    /// Members' limits (`[chat.role.member]`).
    pub member: Limits,
    /// Editors' limits (`[chat.role.editor]`).
    pub editor: Limits,
    /// Admins' limits (`[chat.role.admin]`).
    pub admin: Limits,
    /// The most conversations one account may start, groups too
    /// (`chat.max_conversations`, 500).
    pub max_conversations: u64,
    /// The most messages one account may keep sent
    /// (`chat.max_messages`, 100,000; 0 for no cap).
    pub max_messages: u64,
    /// Sends a second for one account, across its connections
    /// (`chat.rate`, 5; 0 for no budget).
    pub rate: u32,
    /// The most sends at once after a quiet spell (`chat.burst`, 20).
    pub burst: u32,
    /// Deliveries a second for one account: a message costs one per other
    /// member (`chat.fanout`, 2,000; 0 for no budget). Bursts of twice it.
    pub fanout: u32,
    /// The most members and open invites in a group
    /// (`chat.group.max_members`, 200, at most 1,000).
    pub group_max_members: u64,
    /// How many days an invite lasts (`chat.group.invite_days`, 14).
    pub invite_days: u64,
    /// Rooms (`[chat.rooms]`).
    pub rooms: RoomSettings,
    /// How long after sending its author may edit a message, in minutes
    /// (`chat.edit_minutes`, 15; 0 for never, at most 10,080: a week).
    pub edit_minutes: u64,
    /// How long after sending its author may delete a message, in minutes
    /// (`chat.delete_minutes`, 0 for any time, at most 525,600: a year).
    /// Moderators may delete any time.
    pub delete_minutes: u64,
    /// Files (`[chat.files]`).
    pub files: files::FileSettings,
    /// How long a message to someone away waits before they are mailed
    /// about it, in minutes (`chat.mail_after_minutes`, 15; 0 for never, at
    /// most 1,440: a day). Needs `[mail]`.
    pub mail_after_minutes: u64,
    /// Whether browsers are notified in a closed tab (`chat.push`, on):
    /// needs a build with `push` and a site on https (G-156).
    pub push: bool,
    /// How often the counts of polls and reactions that changed go out, in
    /// milliseconds (500). Not read from `wasp.conf`.
    pub poll_push_ms: u64,
}

/// The rooms' settings (`[chat.rooms]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomSettings {
    /// The categories a room may be in (`categories`, `["general"]`).
    pub categories: Vec<String>,
    /// Words no message in any room may hold (`filter`), lower case.
    pub filter: Vec<String>,
    /// The most rooms the site may hold (`max`, 10,000).
    pub max: u64,
    /// The most people in one room at once, and on a private room's list
    /// (`max_present`, 1,000, at most 10,000).
    pub max_present: u64,
    /// The most messages a persistent room may keep (`max_keep`, 100,000).
    pub max_keep: u64,
    /// Room deliveries a second across the realm (`fanout`, 200,000).
    pub fanout: u32,
    /// Entered and exited notices a second across the realm (`presence`,
    /// 50,000): a budget of their own, so presence never starves messages.
    pub presence: u32,
    /// The most rooms one account may own (`max_per_account`, 20).
    pub max_per_account: u64,
}

impl Default for RoomSettings {
    fn default() -> RoomSettings {
        RoomSettings {
            categories: vec!["general".to_owned()],
            filter: Vec::new(),
            max: 10_000,
            max_present: 1000,
            max_keep: 100_000,
            fanout: 200_000,
            presence: 50_000,
            max_per_account: 20,
        }
    }
}

impl Default for ChatSettings {
    fn default() -> ChatSettings {
        ChatSettings {
            enabled: false,
            path: "/ws/chat".to_owned(),
            max_length: 4000,
            max_conversations: 500,
            max_messages: 100_000,
            rate: 5,
            burst: 20,
            fanout: 2000,
            group_max_members: 200,
            invite_days: 14,
            rooms: RoomSettings::default(),
            edit_minutes: 15,
            delete_minutes: 0,
            files: files::FileSettings::default(),
            mail_after_minutes: 15,
            push: true,
            poll_push_ms: 500,
            member: Limits {
                page: 50,
                history: 1000,
                groups: true,
                rooms: RoomRight::Private,
            },
            editor: Limits {
                page: 100,
                history: 0,
                groups: true,
                rooms: RoomRight::Public,
            },
            admin: Limits {
                page: 100,
                history: 0,
                groups: true,
                rooms: RoomRight::Public,
            },
        }
    }
}

/// The keys of `[chat]`.
pub const KEYS: &[&str] = &[
    "burst",
    "delete_minutes",
    "edit_minutes",
    "enabled",
    "fanout",
    "files",
    "group",
    "mail_after_minutes",
    "max_conversations",
    "max_length",
    "max_messages",
    "path",
    "push",
    "rate",
    "role",
    "rooms",
];

/// The keys of `[chat.rooms]`.
const ROOM_KEYS: &[&str] = &[
    "categories",
    "fanout",
    "filter",
    "max",
    "max_keep",
    "max_per_account",
    "max_present",
    "presence",
];

/// The keys of `[chat.group]`.
const GROUP_KEYS: &[&str] = &["invite_days", "max_members"];

/// The keys of `[chat.role.<role>]`.
const ROLE_KEYS: &[&str] = &["groups", "history", "page", "rooms"];

impl ChatSettings {
    /// Reads `[chat]`; with `nex` false (no nex-db accounts) turning it on is
    /// refused.
    pub fn from_config(config: &Config, nex: bool) -> Result<ChatSettings, String> {
        let d = ChatSettings::default();
        let e = |e: wasp_core::suite::Error| e.to_string();
        let enabled: bool = config.get_or("chat.enabled", d.enabled).map_err(e)?;
        if enabled && !nex {
            return Err(
                "chat.enabled needs nex-db accounts (auth.store = \"nex\"): conversations are kept with them"
                    .to_owned(),
            );
        }
        let path: String = config.get_or("chat.path", d.path.clone()).map_err(e)?;
        let path = crate::api::checked_path(&path, "chat.path")?;
        let ranged = |key: &str, default: u64, lo: u64, hi: u64| -> Result<u64, String> {
            let n: u64 = config.get_or(key, default).map_err(e)?;
            if (lo..=hi).contains(&n) {
                Ok(n)
            } else {
                Err(format!("{key} must be {lo} to {hi}, not {n}"))
            }
        };
        let max_length = ranged("chat.max_length", d.max_length as u64, 1, 100_000)?;
        let max_conversations =
            ranged("chat.max_conversations", d.max_conversations, 1, 1_000_000)?;
        let max_messages = ranged("chat.max_messages", d.max_messages, 0, u64::MAX)?;
        let rate = ranged("chat.rate", u64::from(d.rate), 0, 10_000)?;
        let burst = ranged("chat.burst", (rate * 4).max(1), rate.max(1), 100_000)?;
        let fanout = ranged("chat.fanout", u64::from(d.fanout), 0, 1_000_000)?;
        let edit_minutes = ranged("chat.edit_minutes", d.edit_minutes, 0, 10_080)?;
        let delete_minutes = ranged("chat.delete_minutes", d.delete_minutes, 0, 525_600)?;
        let mail_after_minutes = ranged("chat.mail_after_minutes", d.mail_after_minutes, 0, 1440)?;
        let push: bool = config.get_or("chat.push", d.push).map_err(e)?;
        if let Some(k) = config
            .keys("chat.group")
            .into_iter()
            .find(|k| !GROUP_KEYS.contains(k))
        {
            return Err(format!(
                "unknown key `chat.group.{k}`: the keys are {}",
                GROUP_KEYS.join(", ")
            ));
        }
        let group_max_members = ranged("chat.group.max_members", d.group_max_members, 2, 1000)?;
        let invite_days = ranged("chat.group.invite_days", d.invite_days, 1, 365)?;
        let rooms = RoomSettings::from_config(config)?;
        for role in config.keys("chat.role") {
            if !matches!(role, "member" | "editor" | "admin") {
                return Err(format!(
                    "unknown role `chat.role.{role}`: the roles are member, editor, admin"
                ));
            }
            let at = format!("chat.role.{role}");
            if let Some(k) = config
                .keys(&at)
                .into_iter()
                .find(|k| !ROLE_KEYS.contains(k))
            {
                return Err(format!(
                    "unknown key `{at}.{k}`: the keys are {}",
                    ROLE_KEYS.join(", ")
                ));
            }
        }
        let limits = |role: &str, d: Limits| -> Result<Limits, String> {
            let page = ranged(&format!("chat.role.{role}.page"), d.page as u64, 1, 500)?;
            let history: u64 = config
                .get_or(&format!("chat.role.{role}.history"), d.history)
                .map_err(e)?;
            let groups: bool = config
                .get_or(&format!("chat.role.{role}.groups"), d.groups)
                .map_err(e)?;
            let key = format!("chat.role.{role}.rooms");
            let right: Option<String> = config.get(&key).map_err(e)?;
            let rooms = match right.as_deref() {
                None => d.rooms,
                Some("none") => RoomRight::None,
                Some("private") => RoomRight::Private,
                Some("public") => RoomRight::Public,
                Some(other) => {
                    return Err(format!(
                        "{key} is `none`, `private` or `public`, not `{other}`"
                    ));
                }
            };
            Ok(Limits {
                page: page as usize,
                history,
                groups,
                rooms,
            })
        };
        let small = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        Ok(ChatSettings {
            enabled,
            path,
            max_length: max_length as usize,
            max_conversations,
            max_messages,
            rate: small(rate),
            burst: small(burst),
            fanout: small(fanout),
            group_max_members,
            invite_days,
            rooms,
            edit_minutes,
            delete_minutes,
            files: files::FileSettings::from_config(config)?,
            mail_after_minutes,
            push,
            poll_push_ms: d.poll_push_ms,
            member: limits("member", d.member)?,
            editor: limits("editor", d.editor)?,
            admin: limits("admin", d.admin)?,
        })
    }

    /// The limits of an account with these permissions: the most its roles
    /// allow.
    #[must_use]
    pub fn limits_for(&self, perms: PermSet) -> Limits {
        let mut l = self.member;
        if perms.contains(crate::site_nex::EDITOR) {
            l = l.most(self.editor);
        }
        if perms.contains(crate::site_nex::ADMIN) {
            l = l.most(self.admin);
        }
        l
    }
}

/// The realm's accounts, as the messenger needs them.
pub trait Directory: Send + Sync + 'static {
    /// Whether `account` may be written to: it exists, may sign in, and is
    /// a member.
    fn reachable(&self, account: u128) -> bool;
    /// Whether `account` holds the site's admin role.
    fn is_admin(&self, _account: u128) -> bool {
        false
    }
    /// Bans `account` from the whole site: `false` when it could not.
    fn ban(&self, _account: u128) -> bool {
        false
    }
    /// The name `account` shows others, when it has one.
    fn name_of(&self, _account: u128) -> Option<String> {
        None
    }
    /// Whether `account` was removed: its messages stay, shown as from a
    /// deleted user.
    fn gone(&self, _account: u128) -> bool {
        false
    }
    /// A number that changes each time an account is removed here: the
    /// messenger reads its groups again when it does.
    fn removed(&self) -> u64 {
        0
    }
    /// Whether `account` may post: not held after sign-up, waiting for its
    /// email or an administrator.
    fn may_post(&self, _account: u128) -> bool {
        true
    }
    /// `account`'s profile card: its name and the fields with a value that
    /// `viewer` may see there, as (name, label, type, value). `None` when
    /// the directory does not know it.
    fn profile_of(&self, _account: u128, _viewer: u128) -> Option<(String, Vec<[String; 4]>)> {
        None
    }
}

impl Directory for crate::nex::NexAuth {
    fn reachable(&self, account: u128) -> bool {
        let user = wasp_core::UserId(account);
        self.may_sign_in(user).unwrap_or(false)
            && self
                .role_names(user)
                .is_ok_and(|r| r.iter().any(|n| n == crate::nex::MEMBER_ROLE))
    }

    fn is_admin(&self, account: u128) -> bool {
        self.role_names(wasp_core::UserId(account))
            .is_ok_and(|r| r.iter().any(|n| n == crate::nex::ADMIN_ROLE))
    }

    fn ban(&self, account: u128) -> bool {
        crate::nex::NexAuth::ban(self, wasp_core::UserId(account)).is_ok()
    }

    fn name_of(&self, account: u128) -> Option<String> {
        self.display_name(wasp_core::UserId(account)).ok().flatten()
    }

    fn gone(&self, account: u128) -> bool {
        self.exists(wasp_core::UserId(account))
            .is_ok_and(|here| !here)
    }

    fn removed(&self) -> u64 {
        self.removals()
    }

    fn may_post(&self, account: u128) -> bool {
        self.is_held(wasp_core::UserId(account))
            .is_ok_and(|held| !held)
    }

    fn profile_of(&self, account: u128, viewer: u128) -> Option<(String, Vec<[String; 4]>)> {
        let (name, values) = crate::nex::NexAuth::profile_of(self, wasp_core::UserId(account))
            .ok()
            .flatten()?;
        let own = account == viewer;
        let fields = self
            .profile_fields()
            .all()
            .iter()
            .zip(values)
            .filter(|(f, v)| !v.is_empty() && (own || f.others_see()))
            .map(|(f, v)| {
                [
                    f.decl.name.clone(),
                    f.decl.label.clone(),
                    f.decl.kind.as_str().to_owned(),
                    v,
                ]
            })
            .collect();
        Some((name, fields))
    }
}

/// Conversations in one page of the list.
pub const LIST_PAGE: usize = 50;

/// The most accounts one `names` asks for.
pub const NAMES_PAGE: usize = 100;

/// How many taken numbers a send steps over before it gives up (another
/// writer, or a send cut short before it moved the conversation's last
/// number).
const NUMBER_TRIES: u64 = 64;

/// Groups whose records are kept in memory at once; past it the cache
/// starts again.
const GROUP_CACHE: usize = 10_000;

/// Messages deleted in one write when a conversation is trimmed or goes.
const PURGE_BATCH: u64 = 256;

/// Accounts whose budgets are kept at once; past it the full ones go.
const BUDGETS: usize = 100_000;

/// One open connection, as pushes reach it.
struct Live {
    id: u64,
    sender: Sink,
}

/// Where a connection's pushes go.
enum Sink {
    /// Its WebSocket.
    Ws(WsSender),
    /// Kept, to be looked at (tests).
    #[cfg(test)]
    Kept(Arc<Mutex<Vec<String>>>),
}

/// What a connection whose client stopped reading is closed with: it
/// missed pushes, and catches up when it connects again.
const BEHIND: (u16, &str) = (1013, "missed messages: connect again to catch up");

/// Sends `text` to `c`: `false` when the connection is gone, or its client
/// stopped reading (then it is closed, with the close handshake).
fn deliver(c: &Live, text: &str) -> bool {
    match &c.sender {
        Sink::Ws(sender) => match sender.send_text(text) {
            Ok(()) => true,
            Err(_) => {
                let _ = sender.close(BEHIND.0, BEHIND.1);
                false
            }
        },
        #[cfg(test)]
        Sink::Kept(kept) => {
            lock(kept).push(text.to_owned());
            true
        }
    }
}

/// A token bucket: `rate` a second, at most `burst`.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: std::time::Instant,
}

impl Bucket {
    fn full(burst: u32) -> Bucket {
        Bucket {
            tokens: f64::from(burst),
            at: std::time::Instant::now(),
        }
    }

    fn refill(&mut self, rate: u32, burst: u32) {
        let now = std::time::Instant::now();
        let gained = now.duration_since(self.at).as_secs_f64() * f64::from(rate);
        self.tokens = (self.tokens + gained).min(f64::from(burst));
        self.at = now;
    }

    /// Milliseconds until `n` tokens are there; 0 when they are now.
    fn wait_for(&self, n: f64, rate: u32) -> u64 {
        if self.tokens >= n || rate == 0 {
            0
        } else {
            ((n - self.tokens) * 1000.0 / f64::from(rate)).ceil() as u64
        }
    }
}

/// One account's two budgets.
#[derive(Debug)]
struct Budget {
    sends: Bucket,
    deliveries: Bucket,
}

/// The messenger for one realm: its store, and every open connection by
/// account.
pub struct Chat {
    store: Arc<dyn ChatStore>,
    directory: Arc<dyn Directory>,
    realm: String,
    settings: ChatSettings,
    live: Mutex<HashMap<u128, Vec<Live>>>,
    next: AtomicU64,
    /// Numbering and group changes, by conversation.
    conversation_locks: Box<[Mutex<()>]>,
    /// Quotas, by account. Taken before a conversation's lock, never after.
    account_locks: Box<[Mutex<()>]>,
    /// Blob reference counts, by blob. Taken after an account's lock.
    blob_locks: Box<[Mutex<()>]>,
    /// Where files' bytes go (G-113); without one they stay in the store.
    blobs: std::sync::OnceLock<Arc<dyn crate::blob::BlobStore>>,
    /// The site's push identity, when it sends notifications to closed
    /// tabs (G-156).
    push_key: std::sync::OnceLock<Arc<dyn push::PushKey>>,
    /// Who to push to, for the push thread (G-156).
    push_queue: std::sync::OnceLock<std::sync::mpsc::SyncSender<(u128, push_send::Urgency)>>,
    /// When unreferenced blobs were last swept (ms since 1970).
    last_sweep: AtomicU64,
    /// Group records read or written in this process.
    groups: ReadThrough<ConvId, Arc<Group>>,
    /// The directory's count of removals when the groups were last read.
    removed_seen: AtomicU64,
    budgets: Mutex<HashMap<u128, Budget>>,
    /// Who is in each room now (G-85): never stored.
    presence: Mutex<room::Presence>,
    /// Every room's record, read at first use.
    rooms: Mutex<room::RoomCache>,
    /// Ephemeral rooms' numbers, in memory.
    room_numbers: Mutex<HashMap<ConvId, u64>>,
    /// Polls whose counts changed since the last batch went out.
    polls_due: Mutex<std::collections::HashSet<(ConvId, u64)>>,
    /// Messages whose reactions changed since the last batch went out.
    reactions_due: Mutex<std::collections::HashSet<(ConvId, u64)>>,
    /// The thread that sends the poll and reaction counts, once started.
    counts_sender: std::sync::OnceLock<()>,
    /// When each person last wrote in each room, for slow mode.
    slow: Mutex<HashMap<(ConvId, u128), u64>>,
    /// The realm's room message deliveries.
    realm_fanout: Mutex<Bucket>,
    /// The realm's room entered and exited notices, a budget of their own
    /// so presence never starves messages.
    realm_presence: Mutex<Bucket>,
    /// The site's filter words, for a lookup per word.
    site_words: std::collections::HashSet<String>,
    /// Who each account blocked, read from the store once and kept until
    /// its blocks change.
    blocks: ReadThrough<u128, Arc<std::collections::HashSet<u128>>>,
    /// Who each account muted, kept the same way.
    hushes: ReadThrough<u128, Arc<std::collections::HashSet<u128>>>,
    /// When each account's last filtered message went to the log.
    filter_logged: Mutex<HashMap<u128, u64>>,
    /// Reports are counted and changed one at a time, so the bounds hold.
    reporting: Mutex<()>,
    /// When each account last said it was typing, in each conversation.
    typing: Mutex<HashMap<(u128, ConvId), u64>>,
    /// Who said they are away, until they are back or gone.
    away: Mutex<std::collections::HashSet<u128>>,
    /// Each account's status as read from the store (`None` for none),
    /// kept until it changes.
    statuses: ReadThrough<u128, Option<Status>>,
    /// When each room last had an `@room` or `@here`.
    everyone_at: Mutex<HashMap<ConvId, u64>>,
    /// Accounts seen to be confirmed: once confirmed, always.
    posting: Mutex<std::collections::HashSet<u128>>,
    /// Who mails people about what they missed, when the site has mail.
    mailer: std::sync::OnceLock<Arc<dyn missed::Mailer>>,
    /// What waits to be mailed.
    waiting: Mutex<missed::Waiting>,
}

impl std::fmt::Debug for Chat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chat")
            .field("realm", &self.realm)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn hex(account: u128) -> String {
    format!("{account:032x}")
}

/// An error answer.
fn error(code: &str, message: &str, nonce: Option<&str>) -> String {
    let o = Obj::new()
        .str("op", "error")
        .str("code", code)
        .str("message", message);
    match nonce {
        Some(n) => o.str("nonce", n).end(),
        None => o.end(),
    }
}

fn message_json(m: &Message) -> String {
    message_json_for(m, None)
}

/// A message as `reader` sees it: its reactions say which are theirs.
fn message_json_for(m: &Message, reader: Option<u128>) -> String {
    let mut o = Obj::new()
        .str("conversation", &m.conversation.to_string())
        .num("number", m.number)
        .str("author", &hex(m.author))
        .num("at", m.at_ms)
        .raw("body", &spans_json(&m.body));
    if !m.reactions.is_empty() {
        o = o.raw("reactions", &reactions::json(&m.reactions, reader));
    }
    if m.edited_ms > 0 {
        o = o.num("edited", m.edited_ms);
    }
    if let Some(parent) = m.thread {
        o = o.num("thread", parent);
    }
    if m.replies > 0 {
        o = o.num("replies", m.replies).num("reply_at", m.reply_ms);
    }
    if let Some(p) = &m.poll {
        o = o.raw("poll", &p.json(reader, now_ms()));
    }
    // Who deleted it says only which: its author, or a moderator.
    match m.deleted_by {
        Some(by) if by == m.author => o.str("deleted", "author").end(),
        Some(_) => o.str("deleted", "moderator").end(),
        None => o.end(),
    }
}

fn stripe(locks: &[Mutex<()>], key: u64) -> &Mutex<()> {
    &locks[usize::try_from(key % locks.len() as u64).unwrap_or(0)]
}

/// What a caller holds in a conversation.
enum Access {
    /// A member of a direct conversation.
    Direct(Conversation),
    /// A member of a group, as the group's record says.
    Group(Conversation, Arc<Group>, GroupMember),
    /// Someone who may enter a room.
    Room(Conversation, Arc<Room>),
}

impl Access {
    fn conversation(&self) -> &Conversation {
        match self {
            Access::Direct(c) | Access::Group(c, _, _) | Access::Room(c, _) => c,
        }
    }
}

impl Chat {
    /// The messenger for `realm` over `store`.
    #[must_use]
    pub fn new(
        store: Arc<dyn ChatStore>,
        directory: Arc<dyn Directory>,
        realm: &str,
        settings: ChatSettings,
    ) -> Arc<Chat> {
        Arc::new(Chat {
            removed_seen: AtomicU64::new(directory.removed()),
            store,
            directory,
            realm: realm.to_owned(),
            live: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            conversation_locks: (0..64).map(|_| Mutex::new(())).collect(),
            account_locks: (0..64).map(|_| Mutex::new(())).collect(),
            blob_locks: (0..64).map(|_| Mutex::new(())).collect(),
            blobs: std::sync::OnceLock::new(),
            push_key: std::sync::OnceLock::new(),
            push_queue: std::sync::OnceLock::new(),
            last_sweep: AtomicU64::new(0),
            groups: ReadThrough::new(GROUP_CACHE),
            budgets: Mutex::new(HashMap::new()),
            presence: Mutex::new(HashMap::new()),
            rooms: Mutex::new(None),
            room_numbers: Mutex::new(HashMap::new()),
            polls_due: Mutex::new(std::collections::HashSet::new()),
            reactions_due: Mutex::new(std::collections::HashSet::new()),
            counts_sender: std::sync::OnceLock::new(),
            slow: Mutex::new(HashMap::new()),
            realm_fanout: Mutex::new(Bucket::full(settings.rooms.fanout.saturating_mul(2))),
            realm_presence: Mutex::new(Bucket::full(settings.rooms.presence.saturating_mul(2))),
            site_words: settings.rooms.filter.iter().cloned().collect(),
            blocks: ReadThrough::new(BUDGETS),
            hushes: ReadThrough::new(BUDGETS),
            filter_logged: Mutex::new(HashMap::new()),
            reporting: Mutex::new(()),
            typing: Mutex::new(HashMap::new()),
            away: Mutex::new(std::collections::HashSet::new()),
            statuses: ReadThrough::new(BUDGETS),
            everyone_at: Mutex::new(HashMap::new()),
            posting: Mutex::new(std::collections::HashSet::new()),
            mailer: std::sync::OnceLock::new(),
            waiting: Mutex::new(missed::Waiting::default()),
            settings,
        })
    }

    /// Whether `account` may post (see [`Directory::may_post`]).
    pub(crate) fn may_post(&self, account: u128) -> bool {
        if lock(&self.posting).contains(&account) {
            return true;
        }
        let ok = self.directory.may_post(account);
        if ok {
            let mut known = lock(&self.posting);
            if known.len() >= POSTING_KNOWN {
                known.clear();
            }
            known.insert(account);
        }
        ok
    }

    /// The settings.
    #[must_use]
    pub fn settings(&self) -> &ChatSettings {
        &self.settings
    }

    /// One connection of `account`, which holds `perms`. The gateway ends
    /// the connection when the account's permissions change, so what they
    /// allow is read once, here.
    #[must_use]
    pub fn connection(self: &Arc<Chat>, account: u128, perms: PermSet) -> ChatConn {
        ChatConn {
            chat: Arc::clone(self),
            account,
            advanced: perms.contains(crate::site_nex::EDITOR)
                || perms.contains(crate::site_nex::ADMIN),
            limits: self.settings.limits_for(perms),
            id: self.next.fetch_add(1, Ordering::Relaxed),
            rank: if perms.contains(crate::site_nex::ADMIN) {
                2
            } else {
                u8::from(perms.contains(crate::site_nex::EDITOR))
            },
        }
    }

    /// Sends `text` to connections `conns` of `account` only.
    fn push_to(&self, account: u128, conns: &[u64], text: &str) {
        let mut live = lock(&self.live);
        if let Some(open) = live.get_mut(&account) {
            open.retain(|c| !conns.contains(&c.id) || deliver(c, text));
            if open.is_empty() {
                live.remove(&account);
            }
        }
    }

    /// Sends `text` to every open connection of `account`. A connection
    /// whose client stopped reading is dropped from the pushes and closed:
    /// it catches up when it comes back.
    fn push(&self, account: u128, text: &str) {
        let mut live = lock(&self.live);
        if let Some(conns) = live.get_mut(&account) {
            conns.retain(|c| deliver(c, text));
            if conns.is_empty() {
                live.remove(&account);
            }
        }
    }

    /// Sends `text` to every open connection of `account` but `except`,
    /// the one that asked and has its answer already.
    fn push_others(&self, account: u128, except: u64, text: &str) {
        let mut live = lock(&self.live);
        if let Some(conns) = live.get_mut(&account) {
            conns.retain(|c| c.id == except || deliver(c, text));
            if conns.is_empty() {
                live.remove(&account);
            }
        }
    }

    /// How many accounts have a connection open now, and how many
    /// connections they have.
    #[must_use]
    pub fn online_now(&self) -> (usize, usize) {
        let live = lock(&self.live);
        (live.len(), live.values().map(Vec::len).sum())
    }

    /// Of `accounts`, the ones with a connection open now.
    fn online(&self, accounts: impl IntoIterator<Item = u128>) -> Vec<u128> {
        let live = lock(&self.live);
        accounts
            .into_iter()
            .filter(|a| live.contains_key(a))
            .collect()
    }

    /// How many connections `accounts` have open now: what a push to them
    /// costs.
    fn connections(&self, accounts: &[u128]) -> u64 {
        let live = lock(&self.live);
        accounts
            .iter()
            .map(|a| live.get(a).map_or(0, Vec::len) as u64)
            .sum()
    }

    /// Who `account` blocked, for a delivery or a list sent without being
    /// asked: [`Shut::Unread`] when the store can't answer.
    fn blocks_of(&self, account: u128) -> Shut {
        Shut::from(self.blocks_read(account))
    }

    /// Who `account` muted, as [`blocks_of`](Self::blocks_of).
    fn hushes_of(&self, account: u128) -> Shut {
        Shut::from(self.hushes_read(account))
    }

    /// Who `account` blocked, for an answer: `chat.unavailable` when the
    /// store can't say.
    fn blocks_read(&self, account: u128) -> Result<Arc<std::collections::HashSet<u128>>, String> {
        Self::read_set(&self.blocks, account, || self.store.blocks_of(account))
    }

    /// Who `account` muted, as [`blocks_read`](Self::blocks_read).
    fn hushes_read(&self, account: u128) -> Result<Arc<std::collections::HashSet<u128>>, String> {
        Self::read_set(&self.hushes, account, || self.store.hushed_of(account))
    }

    /// Whether `account` hears nothing from `author`: blocked or muted.
    fn shuts_out(&self, account: u128, author: u128) -> bool {
        self.blocks_of(account).contains(&author) || self.hushes_of(account).contains(&author)
    }

    /// `account`'s set in `cache`, read with `read` when it isn't kept. A
    /// read that fails is `chat.unavailable` and keeps nothing, so the next
    /// call reads again.
    fn read_set(
        cache: &ReadThrough<u128, Arc<std::collections::HashSet<u128>>>,
        account: u128,
        read: impl FnOnce() -> Result<Vec<u128>, crate::content::StoreError>,
    ) -> Result<Arc<std::collections::HashSet<u128>>, String> {
        cache
            .get_or_load_spaced(&account, LIST_RETRY, || {
                read().map(|v| Arc::new(v.into_iter().collect()))
            })
            .map_err(|failed| {
                if failed.is_some() {
                    list_read_failed();
                }
                unavailable()
            })
    }

    /// Deletes messages `from` to `to` of conversation `id`, with the files
    /// they sent (their bytes left for the sweep), and forgets what
    /// `members` kept there, on a thread of its own: no lock is held and the
    /// frame that asked is answered at once.
    fn purge(self: &Arc<Self>, id: ConvId, from: u64, to: u64, members: Vec<u128>) {
        if from > to && members.is_empty() {
            return;
        }
        let chat = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("wasp-chat-purge".into())
            .spawn(move || {
                let store = &chat.store;
                // In batches, so one large conversation is never one long
                // write.
                let mut at = from;
                while at <= to {
                    let end = to.min(at.saturating_add(PURGE_BATCH - 1));
                    for n in at..=end {
                        if let Ok(Some(m)) = store.message(&id, n) {
                            chat.let_go_files(&m);
                        }
                    }
                    if store.delete_messages(&id, at, end).is_err() {
                        return;
                    }
                    at = end.saturating_add(1);
                }
                for m in members {
                    let _ = store.forget_member(&id, m);
                }
                chat.sweep_blobs();
            });
    }

    /// Takes `n` deliveries from `account`'s budget if they are there:
    /// `false` when they are not (nothing is taken then). No send is
    /// counted.
    fn take_deliveries(&self, account: u128, n: u64) -> bool {
        let s = &self.settings;
        if s.fanout == 0 {
            return true;
        }
        let burst = s.fanout.saturating_mul(2);
        let mut budgets = lock(&self.budgets);
        let b = budgets.entry(account).or_insert_with(|| Budget {
            sends: Bucket::full(s.burst),
            deliveries: Bucket::full(burst),
        });
        b.deliveries.refill(s.fanout, burst);
        if b.deliveries.tokens >= n as f64 {
            b.deliveries.tokens -= n as f64;
            true
        } else {
            false
        }
    }

    /// Takes one send and `deliveries` deliveries from `account`'s budgets,
    /// or tells how many milliseconds until it could.
    fn charge(&self, account: u128, deliveries: u64) -> Result<(), u64> {
        let s = &self.settings;
        let (fanout_burst, n) = (s.fanout.saturating_mul(2), deliveries as f64);
        let mut budgets = lock(&self.budgets);
        if budgets.len() >= BUDGETS && !budgets.contains_key(&account) {
            budgets.retain(|_, b| {
                b.sends.refill(s.rate, s.burst);
                b.deliveries.refill(s.fanout, fanout_burst);
                b.sends.tokens < f64::from(s.burst) || b.deliveries.tokens < f64::from(fanout_burst)
            });
        }
        let b = budgets.entry(account).or_insert_with(|| Budget {
            sends: Bucket::full(s.burst),
            deliveries: Bucket::full(fanout_burst),
        });
        b.sends.refill(s.rate, s.burst);
        b.deliveries.refill(s.fanout, fanout_burst);
        let wait_send = if s.rate == 0 {
            0
        } else {
            b.sends.wait_for(1.0, s.rate)
        };
        let wait_fanout = if s.fanout == 0 {
            0
        } else {
            b.deliveries.wait_for(n, s.fanout)
        };
        let wait = wait_send.max(wait_fanout);
        if wait > 0 {
            return Err(wait);
        }
        if s.rate > 0 {
            b.sends.tokens -= 1.0;
        }
        if s.fanout > 0 {
            b.deliveries.tokens -= n;
        }
        Ok(())
    }

    /// The record of group `id`, when there is one, without removed
    /// accounts.
    fn group(&self, id: &ConvId) -> Result<Option<Arc<Group>>, String> {
        // An account removed since the groups were read: read them again.
        let removed = self.directory.removed();
        if self.removed_seen.load(Ordering::Relaxed) != removed {
            self.removed_seen.store(removed, Ordering::Relaxed);
            self.groups.clear();
        }
        let mark = match self.groups.get(id) {
            Ok(g) => return Ok(Some(g)),
            Err(mark) => mark,
        };
        let Some(g) = self.store.group(id).map_err(|_| unavailable())? else {
            return Ok(None);
        };
        let g = Arc::new(self.present(g));
        // Not kept when an account was removed meanwhile (it may be in it),
        // or when the group changed meanwhile (the mark).
        if self.directory.removed() == removed {
            self.groups.keep(mark, *id, Arc::clone(&g));
        }
        Ok(Some(g))
    }

    /// `g` as every reader sees it: a member or invitee whose account was
    /// removed is not there, as if it had left. A removed owner's place
    /// goes on by the rule for an owner who leaves (the longest-standing
    /// moderator, else member). A group left with no members is reached by
    /// no one; its record and messages stay, as a removed account's
    /// messages do. The record is written without them at the group's next
    /// change.
    fn present(&self, mut g: Group) -> Group {
        let gone: Vec<u128> = g
            .members
            .iter()
            .map(|m| m.account)
            .filter(|a| self.directory.gone(*a))
            .collect();
        for account in gone {
            let _ = g.drop_member(account);
        }
        g.invited.retain(|i| !self.directory.gone(i.account));
        g
    }

    /// Keeps group `id`'s record; nothing is written when it did not
    /// change.
    fn keep_group(&self, id: &ConvId, g: Group) -> Result<Arc<Group>, String> {
        if let Some(old) = self.groups.peek(id)
            && *old == g
        {
            return Ok(old);
        }
        // Group changes run one at a time per group (its conversation
        // lock), so what is written here is the newest.
        self.store.put_group(id, &g).map_err(|_| unavailable())?;
        let g = Arc::new(g);
        self.groups.put(*id, Arc::clone(&g));
        Ok(g)
    }

    /// The lock that orders writes to conversation `id`.
    fn conversation_lock(&self, id: &ConvId) -> std::sync::MutexGuard<'_, ()> {
        let key = u64::from_le_bytes(id.0[..8].try_into().unwrap_or([0; 8]));
        lock(stripe(&self.conversation_locks, key))
    }

    /// What `me` holds in conversation `id`: nothing is `chat.not_a_member`.
    fn access(&self, id: &ConvId, me: u128, rank: u8) -> Result<Access, String> {
        let not = || {
            error(
                "chat.not_a_member",
                "There is no such conversation of yours.",
                None,
            )
        };
        let c = match self.store.conversation(id) {
            Ok(Some(c)) => c,
            Ok(None) => return Err(not()),
            Err(_) => return Err(unavailable()),
        };
        match c.kind {
            ConvKind::Direct => {
                return if c.members.contains(&me) {
                    Ok(Access::Direct(c))
                } else {
                    Err(not())
                };
            }
            ConvKind::Room => {
                return match self.room(id)? {
                    Some(r) if r.may_enter(me, rank, now_ms()) => Ok(Access::Room(c, r)),
                    _ => Err(not()),
                };
            }
            ConvKind::Group => {}
        }
        let Some(g) = self.group(id)? else {
            return Err(not());
        };
        match g.member(me) {
            Some(m) => {
                let m = m.clone();
                Ok(Access::Group(c, g, m))
            }
            None => Err(not()),
        }
    }

    /// Whether a block stands between `a` and `b`, either way.
    fn blocked_between(&self, a: u128, b: u128) -> Result<bool, String> {
        let one = self.store.blocked(a, b).map_err(|_| unavailable())?;
        let two = self.store.blocked(b, a).map_err(|_| unavailable())?;
        Ok(one || two)
    }

    /// Whether `me` may write to `other` now: `other` is reachable and no
    /// block stands between them. Which of the two failed is never told.
    fn may_write(&self, me: u128, other: u128) -> Result<bool, String> {
        Ok(self.directory.reachable(other) && !self.blocked_between(me, other)?)
    }

    /// Counts a conversation `me` starts against its quota: `chat.quota`
    /// past it. Call under `me`'s account lock.
    fn start_one(&self, me: u128) -> Result<store::Usage, String> {
        let usage = self.store.usage(me).map_err(|_| unavailable())?;
        if usage.started >= self.settings.max_conversations {
            return Err(error(
                "chat.quota",
                "You have started as many conversations as you may.",
                None,
            ));
        }
        Ok(usage)
    }
}

fn unavailable() -> String {
    error(
        "chat.unavailable",
        "Messages cannot be read or kept now. Try again shortly.",
        None,
    )
}

/// How long a block or mute list that failed to read waits before it is
/// read again: while the store fails, each list is asked at most once in
/// this time, whatever the deliveries.
const LIST_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

/// Block and mute lists that failed to read since the start
/// (`chat_list_read_failures` in the status).
static LIST_READ_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// When the last line about them went to the log, in seconds since 1970.
static LIST_READ_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Block and mute lists that failed to read since the start.
#[must_use]
pub fn list_read_failures() -> u64 {
    LIST_READ_FAILURES.load(Ordering::Relaxed)
}

/// Counts a list that failed to read, and says so in the log at most once a
/// minute, with the count and no account.
fn list_read_failed() {
    let n = LIST_READ_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LIST_READ_LOGGED.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 60
        && LIST_READ_LOGGED
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        crate::events::warn_always(format!(
            "chat: block or mute lists could not be read ({n} since the start); what they would stop waits until they can"
        ));
    }
}

/// An account's block or mute list as a delivery reads it. A list the
/// store could not read holds everyone: what a block would stop does not
/// go out, and the conversation's history has it once the store answers.
#[derive(Debug)]
enum Shut {
    /// The list as read.
    Read(Arc<std::collections::HashSet<u128>>),
    /// The store did not answer.
    Unread,
}

impl Shut {
    /// Whether `account` is on the list (always, when it wasn't read).
    fn contains(&self, account: &u128) -> bool {
        match self {
            Shut::Read(set) => set.contains(account),
            Shut::Unread => true,
        }
    }
}

impl From<Result<Arc<std::collections::HashSet<u128>>, String>> for Shut {
    fn from(read: Result<Arc<std::collections::HashSet<u128>>, String>) -> Shut {
        read.map_or(Shut::Unread, Shut::Read)
    }
}

/// The one answer when an account cannot be written to, for any reason.
fn cannot_write() -> String {
    error(
        "chat.cannot_write",
        "You cannot write to that account.",
        None,
    )
}

/// One open connection's side of the messenger.
pub struct ChatConn {
    chat: Arc<Chat>,
    account: u128,
    advanced: bool,
    limits: Limits,
    id: u64,
    /// The caller's site role as a rank: 0 member, 1 editor, 2 admin.
    rank: u8,
}

impl std::fmt::Debug for ChatConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatConn")
            .field("account", &hex(self.account))
            .field("advanced", &self.advanced)
            .finish_non_exhaustive()
    }
}

fn conv_of(v: &Value) -> Option<ConvId> {
    v.get("conversation")?.as_str()?.parse().ok()
}

fn account_of(v: &Value, key: &str) -> Option<u128> {
    let s = v.get(key)?.as_str()?;
    if s.len() != 32 {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

fn number_of(v: &Value, key: &str) -> Option<u64> {
    v.get(key)?.as_int().and_then(|n| u64::try_from(n).ok())
}

fn bad_conversation() -> String {
    error("chat.bad_conversation", "`conversation` is an id.", None)
}

/// What an account held after sign-up may not do until it is confirmed:
/// everything that writes something others see.
const POSTING: &[&str] = &[
    "open",
    "send",
    "edit",
    "react",
    "vote",
    "create",
    "invite",
    "create_room",
    "room_invite",
    "room_link",
    "pin",
];

/// Confirmed accounts remembered; past it the list starts again.
const POSTING_KNOWN: usize = 100_000;

/// The words for an account that may not post yet.
pub(crate) const UNCONFIRMED: &str = "Your account waits to be confirmed. You can read now, and post once it is: your account page says how.";

fn unconfirmed() -> String {
    error("chat.unconfirmed", UNCONFIRMED, None)
}

impl ChatConn {
    /// What one frame from the client asks: the answers for this
    /// connection (pushes to others go out on the way).
    pub fn handle(&self, frame: &str) -> String {
        let v = match json::parse(frame) {
            Ok(v) => v,
            Err(_) => return error("chat.bad_frame", "A frame is one JSON object.", None),
        };
        let nonce = v.get("nonce").and_then(Value::as_str).map(str::to_owned);
        let op = v.get("op").and_then(Value::as_str);
        let answer = match op {
            Some(o) if POSTING.contains(&o) && !self.chat.may_post(self.account) => {
                Err(unconfirmed())
            }
            Some("conversations") => self.conversations(&v),
            Some("open") => self.open(&v),
            Some("history") => self.history(&v),
            Some("send") => self.send(&v, nonce.as_deref()),
            Some("forward") => self.forward(&v, nonce.as_deref()),
            Some("edit") => self.edit(&v, nonce.as_deref()),
            Some("delete") => self.delete(&v),
            Some("react") => self.react(&v),
            Some("vote") => self.vote(&v),
            Some("close_poll") => self.close_poll(&v),
            Some("thread") => self.thread(&v),
            Some("follow") => self.follow(&v),
            Some("thread_read") => self.thread_read(&v),
            Some("search") => self.search(&v),
            Some("save") => self.save(&v),
            Some("saves") => self.saves(),
            Some("locate") => self.locate(&v),
            Some("push_key") => self.push_key(),
            Some("push_on") => self.push_on(&v),
            Some("push_off") => self.push_off(&v),
            Some("push_list") => self.push_list(),
            Some("read") => self.read(&v),
            Some("mute") => self.mute(&v),
            Some("block") => self.block(&v),
            Some("hush") => self.hush(&v),
            Some("report") => self.report(&v),
            Some("typing") => self.typing(&v),
            Some("away") => self.away(&v),
            Some("status") => self.status(&v),
            Some("names") => self.names(&v),
            Some("seen") => self.seen(&v),
            Some("profile") => self.profile(&v),
            Some(op) => self.group_op(op, &v),
            None => Err(error("chat.bad_op", "There is no such op.", None)),
        };
        match answer {
            Ok(a) => a,
            // An error answer gets the request's nonce, when it had one.
            Err(e) => match (&nonce, json::parse(&e)) {
                (Some(n), Ok(Value::Obj(members))) => {
                    let o = members.iter().fold(Obj::new(), |o, (k, v)| match v {
                        Value::Str(s) => o.str(k, s),
                        Value::Int(i) => o.num(k, u64::try_from(*i).unwrap_or(0)),
                        _ => o,
                    });
                    o.str("nonce", n).end()
                }
                _ => e,
            },
        }
    }

    /// When some accounts were last here: `{"op":"seen","accounts":[..]}`
    /// answers `{"op":"seen","items":[{"account":..,"online":true}` or
    /// `{"account":..,"at":ms}]}`, at most 100 asked at once. An account
    /// never here, gone, or that blocked the asker is left out.
    fn seen(&self, v: &Value) -> Result<String, String> {
        let asked = v
            .get("accounts")
            .and_then(Value::as_arr)
            .filter(|a| a.len() <= NAMES_PAGE)
            .ok_or_else(|| {
                error(
                    "chat.bad_seen",
                    "`accounts` is a list of at most 100 account ids.",
                    None,
                )
            })?;
        self.chat.charge(self.account, 0).map_err(room::slow_down)?;
        let ids: Vec<u128> = asked
            .iter()
            .filter_map(|a| {
                a.as_str()
                    .filter(|h| h.len() == 32)
                    .and_then(|h| u128::from_str_radix(h, 16).ok())
            })
            .collect();
        let online: std::collections::HashSet<u128> =
            self.chat.online(ids.iter().copied()).into_iter().collect();
        let now = now_ms();
        let mut items = Vec::with_capacity(ids.len());
        for account in ids {
            if self.chat.directory.name_of(account).is_none()
                || self.chat.blocks_of(account).contains(&self.account)
            {
                continue;
            }
            let o = Obj::new().str("account", &hex(account));
            // A status that can't be read now is left out.
            let o = match self.chat.status_of(account, self.account, now) {
                Ok(Some(s)) => o.raw("status", &status::status_json(account, &s)),
                _ => o,
            };
            if online.contains(&account) {
                items.push(o.raw("online", "true").end());
                continue;
            }
            let at = self
                .chat
                .store
                .usage(account)
                .map_err(|_| unavailable())?
                .seen_ms;
            if at > 0 {
                items.push(o.num("at", at).end());
            }
        }
        Ok(Obj::new()
            .str("op", "seen")
            .raw("items", &list(items))
            .end())
    }

    /// The names some accounts show others: `{"op":"names","accounts":[..]}`,
    /// at most [`NAMES_PAGE`] at once. A removed account comes back as
    /// `{"account":..,"gone":true}`; one with no name is left out.
    fn names(&self, v: &Value) -> Result<String, String> {
        let asked = v
            .get("accounts")
            .and_then(Value::as_arr)
            .filter(|a| a.len() <= NAMES_PAGE)
            .ok_or_else(|| {
                error(
                    "chat.bad_names",
                    "`accounts` is a list of at most 100 account ids.",
                    None,
                )
            })?;
        self.chat.charge(self.account, 0).map_err(room::slow_down)?;
        let mut items = Vec::with_capacity(asked.len());
        for a in asked {
            let Some(account) = a.as_str().and_then(|h| {
                (h.len() == 32)
                    .then(|| u128::from_str_radix(h, 16).ok())
                    .flatten()
            }) else {
                continue;
            };
            if let Some(name) = self.chat.directory.name_of(account) {
                items.push(
                    Obj::new()
                        .str("account", &hex(account))
                        .str("name", &name)
                        .end(),
                );
            } else if self.chat.directory.gone(account) {
                items.push(
                    Obj::new()
                        .str("account", &hex(account))
                        .raw("gone", "true")
                        .end(),
                );
            }
        }
        Ok(Obj::new()
            .str("op", "names")
            .raw("items", &list(items))
            .end())
    }

    /// One account's profile card: `{"op":"profile","account":".."}`. Only
    /// a member others can write to has one, and only the fields with a
    /// value others may see (the caller's own card has them all).
    fn profile(&self, v: &Value) -> Result<String, String> {
        let no_such = || error("chat.no_account", "There is no such member.", None);
        let account = account_of(v, "account").ok_or_else(no_such)?;
        self.chat.charge(self.account, 0).map_err(room::slow_down)?;
        let directory = &self.chat.directory;
        if account != self.account && !directory.reachable(account) {
            return Err(no_such());
        }
        let (name, fields) = directory
            .profile_of(account, self.account)
            .ok_or_else(no_such)?;
        let items = fields
            .into_iter()
            .map(|[n, label, kind, value]| {
                Obj::new()
                    .str("name", &n)
                    .str("label", &label)
                    .str("type", &kind)
                    .str("value", &value)
                    .end()
            })
            .collect::<Vec<_>>();
        let o = Obj::new()
            .str("op", "profile")
            .str("account", &hex(account))
            .str("name", &name)
            .raw("fields", &list(items));
        Ok(
            // A status that can't be read now is left out.
            match self.chat.status_of(account, self.account, now_ms()) {
                Ok(Some(s)) => o.raw("status", &status::status_json(account, &s)),
                _ => o,
            }
            .end(),
        )
    }

    /// One page of the caller's conversations, the most recent first.
    fn conversations(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        let after = v.get("after").and_then(Value::as_str);
        let (ids, more) = chat
            .store
            .conversations_of(self.account, after, LIST_PAGE)
            .map_err(|e| match e.kind() {
                crate::content::StoreErrorKind::Invalid => error(
                    "chat.bad_after",
                    "`after` is the `more` of the page before.",
                    None,
                ),
                _ => unavailable(),
            })?;
        let mut items = Vec::with_capacity(ids.len());
        for id in ids {
            let Ok(access) = chat.access(&id, self.account, self.rank) else {
                continue;
            };
            let c = access.conversation();
            let read = chat
                .store
                .read_marker(&id, self.account)
                .map_err(|_| unavailable())?;
            let muted = chat
                .store
                .muted(&id, self.account)
                .map_err(|_| unavailable())?;
            // What this member can see starts after it joined, in a group
            // that keeps the earlier messages from new members.
            let seen = match &access {
                Access::Group(_, g, m) if !g.settings.before_join => read.max(m.joined),
                _ => read,
            };
            let o = Obj::new().str("id", &id.to_string());
            let o = match &access {
                Access::Direct(c) => {
                    let members: Vec<String> = c.members.iter().map(|m| hex(*m)).collect();
                    o.str("kind", "direct")
                        .strs("members", members.iter().map(String::as_str))
                }
                Access::Group(_, g, _) => o
                    .str("kind", "group")
                    .str("name", &g.name)
                    .num("count", g.members.len() as u64),
                Access::Room(_, r) => o.str("kind", "room").str("name", &r.name),
            };
            items.push(
                o.num("last", c.last)
                    .num("at", c.at_ms)
                    .num("read", seen.min(c.last))
                    .num("unread", c.last.saturating_sub(seen))
                    .raw("muted", if muted { "true" } else { "false" })
                    .end(),
            );
        }
        let o = Obj::new()
            .str("op", "conversations")
            .str("me", &hex(self.account));
        let o = match after {
            Some(a) => o.str("after", a),
            None => {
                let mut blocked: Vec<String> = chat
                    .blocks_read(self.account)?
                    .iter()
                    .map(|a| hex(*a))
                    .collect();
                blocked.sort();
                let mut hushed: Vec<String> = chat
                    .hushes_read(self.account)?
                    .iter()
                    .map(|a| hex(*a))
                    .collect();
                hushed.sort();
                let o = o
                    .null("after")
                    .strs("blocked", blocked.iter().map(String::as_str))
                    .strs("hushed", hushed.iter().map(String::as_str))
                    .raw("admin", if self.rank >= 2 { "true" } else { "false" })
                    .num("edit_minutes", chat.settings.edit_minutes);
                if chat.may_post(self.account) {
                    o
                } else {
                    o.str("unconfirmed", UNCONFIRMED)
                }
            }
        };
        let o = o.raw("items", &list(items));
        Ok(match more {
            Some(m) => o.str("more", &m).end(),
            None => o.null("more").end(),
        })
    }

    fn open(&self, v: &Value) -> Result<String, String> {
        let Some(other) = account_of(v, "with") else {
            return Err(error(
                "chat.bad_account",
                "`with` is an account id (32 hex digits).",
                None,
            ));
        };
        if other == self.account {
            return Err(error(
                "chat.self",
                "A conversation needs someone else.",
                None,
            ));
        }
        let chat = &self.chat;
        if !chat.may_write(self.account, other)? {
            return Err(cannot_write());
        }
        let id = ConvId::direct(&chat.realm, self.account, other);
        let (lo, hi) = if self.account < other {
            (self.account, other)
        } else {
            (other, self.account)
        };
        {
            let _quota = lock(stripe(&chat.account_locks, self.account as u64));
            if chat
                .store
                .conversation(&id)
                .map_err(|_| unavailable())?
                .is_none()
            {
                let mut usage = chat.start_one(self.account)?;
                let c = Conversation {
                    id,
                    kind: ConvKind::Direct,
                    members: vec![lo, hi],
                    last: 0,
                    at_ms: 0,
                };
                if chat.store.create(&c).map_err(|_| unavailable())? {
                    usage.started += 1;
                    chat.store
                        .set_usage(self.account, usage)
                        .map_err(|_| unavailable())?;
                }
            }
        }
        // In the opener's list now; in the other's with the first message.
        chat.store
            .index(self.account, &id)
            .map_err(|_| unavailable())?;
        Ok(Obj::new()
            .str("op", "conversation")
            .str("id", &id.to_string())
            .strs("members", [hex(lo), hex(hi)].iter().map(String::as_str))
            .end())
    }

    /// The first message number this caller may read in a conversation:
    /// its role's depth, the group's, and in a group that keeps them from
    /// new members, nothing from before it joined. `None` for an ephemeral
    /// room, which keeps nothing.
    fn floor(&self, access: &Access) -> Option<u64> {
        let last = access.conversation().last;
        let depth = |h: u64| match h {
            0 => 1,
            h => last.saturating_sub(h).saturating_add(1).max(1),
        };
        let mut floor = depth(self.limits.history);
        if let Some(r) = access.room() {
            floor = floor.max(room::floor(r, last)?);
        }
        if let Access::Group(_, g, m) = access {
            floor = floor.max(depth(g.settings.history));
            if !g.settings.before_join {
                floor = floor.max(m.joined + 1);
            }
        }
        Some(floor)
    }

    fn history(&self, v: &Value) -> Result<String, String> {
        let Some(id) = conv_of(v) else {
            return Err(bad_conversation());
        };
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let last = access.conversation().last;
        let Some(floor) = self.floor(&access) else {
            // An ephemeral room keeps nothing to page through.
            return Ok(Obj::new()
                .str("op", "history")
                .str("conversation", &id.to_string())
                .raw("messages", "[]")
                .null("more")
                .end());
        };
        let before = number_of(v, "before").unwrap_or(last + 1).min(last + 1);
        let limit = number_of(v, "limit")
            .map_or(self.limits.page, |n| {
                usize::try_from(n).unwrap_or(usize::MAX)
            })
            .clamp(1, self.limits.page) as u64;
        let from = before.saturating_sub(limit).max(floor);
        let mut messages = Vec::new();
        let mut hidden: HashMap<u128, bool> = HashMap::new();
        for n in from..before {
            let Some(m) = chat.store.message(&id, n).map_err(|_| unavailable())? else {
                continue;
            };
            // In a group, an author this reader blocked is not shown.
            if matches!(access, Access::Group(..) | Access::Room(..)) && m.author != self.account {
                let skip = match hidden.get(&m.author) {
                    Some(s) => *s,
                    None => {
                        let s = chat
                            .store
                            .blocked(self.account, m.author)
                            .map_err(|_| unavailable())?;
                        hidden.insert(m.author, s);
                        s
                    }
                };
                if skip {
                    continue;
                }
            }
            messages.push(self.chat.reader_json(&m, self.account));
        }
        let o = Obj::new()
            .str("op", "history")
            .str("conversation", &id.to_string())
            .raw("messages", &list(messages));
        Ok(if from > floor {
            o.num("more", from).end()
        } else {
            o.null("more").end()
        })
    }

    fn send(&self, v: &Value, nonce: Option<&str>) -> Result<String, String> {
        let Some(id) = conv_of(v) else {
            return Err(bad_conversation());
        };
        self.send_to(&id, v, nonce, None)
    }

    /// Sends to conversation `id`: the body in `v`, or `given` (a body the
    /// server made, such as a forward), with the marks the place allows.
    pub(super) fn send_to(
        &self,
        id: &ConvId,
        v: &Value,
        nonce: Option<&str>,
        given: Option<Vec<Span>>,
    ) -> Result<String, String> {
        let id = *id;
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let (recipients, advanced): (Vec<u128>, bool) = match &access {
            Access::Direct(c) => {
                let others: Vec<u128> = c
                    .members
                    .iter()
                    .copied()
                    .filter(|m| *m != self.account)
                    .collect();
                for other in &others {
                    if !chat.may_write(self.account, *other)? {
                        return Err(cannot_write());
                    }
                }
                (others, self.advanced)
            }
            Access::Group(_, g, _) => (
                g.members
                    .iter()
                    .map(|m| m.account)
                    .filter(|a| *a != self.account)
                    .collect(),
                self.advanced && g.settings.advanced,
            ),
            Access::Room(_, r) => return self.room_send(&id, r, &access, v, nonce, given),
        };
        let given_poll = given.is_some();
        let body = match given {
            Some(body) => forward::allowed(body, advanced),
            None => {
                let body = v
                    .get("body")
                    .ok_or_else(|| error("chat.bad_body", "`body` is a list of spans.", None))?;
                read_spans(body, advanced, chat.settings.max_length)
                    .map_err(|why| error("chat.bad_body", why, None))?
            }
        };
        chat.check_files(self.account, &id, &body)?;
        let thread = self.reply_to(&access, &id, v)?;
        let poll = self.poll_asked(v, given_poll, thread, &body)?;
        if let Err(ms) = chat.charge(self.account, chat.connections(&recipients)) {
            return Err(Obj::new()
                .str("op", "error")
                .str("code", "chat.slow_down")
                .str(
                    "message",
                    "You are sending faster than you may. Wait a moment.",
                )
                .num("retry_ms", ms)
                .end());
        }
        let (message, replied) = {
            let _quota = lock(stripe(&chat.account_locks, self.account as u64));
            let mut usage = chat.store.usage(self.account).map_err(|_| unavailable())?;
            if chat.settings.max_messages > 0 && usage.messages >= chat.settings.max_messages {
                return Err(error(
                    "chat.quota",
                    "You have sent as many messages as you may keep.",
                    None,
                ));
            }
            let (message, replied) = {
                let _numbering = chat.conversation_lock(&id);
                let held = chat.thread_for_reply(&id, thread)?;
                let last = chat
                    .store
                    .conversation(&id)
                    .map_err(|_| unavailable())?
                    .map_or(access.conversation().last, |c| c.last);
                let mut m = Message {
                    conversation: id,
                    number: last + 1,
                    author: self.account,
                    at_ms: now_ms(),
                    body,
                    edited_ms: 0,
                    deleted_by: None,
                    reactions: Vec::new(),
                    thread,
                    replies: 0,
                    reply_ms: 0,
                    poll: poll.map(Box::new),
                };
                // Write once: a number already taken (another process, or a
                // send cut short before it moved `last`) is stepped over.
                let mut kept = false;
                for _ in 0..NUMBER_TRIES {
                    if chat.store.append(&m).map_err(|_| unavailable())? {
                        kept = true;
                        break;
                    }
                    m.number += 1;
                }
                if !kept {
                    return Err(unavailable());
                }
                chat.store
                    .set_last(&id, m.number, m.at_ms)
                    .map_err(|_| unavailable())?;
                let replied = match held {
                    Some((p, t)) => Some((p, chat.add_reply(&m, p, t)?)),
                    None => None,
                };
                (m, replied)
            };
            usage.messages += 1;
            let _ = chat.store.set_usage(self.account, usage);
            (message, replied)
        };
        // A direct conversation goes to the front of both lists (into the
        // other's with its first message); a group, of the writer's.
        let _ = chat.store.index(self.account, &id);
        if let Access::Direct(_) = access {
            for other in &recipients {
                let _ = chat.store.index(*other, &id);
            }
        }
        let _ = chat.store.set_read(&id, self.account, message.number);
        let push = threads::message_push(&message, replied.as_ref().map(|(_, (n, _))| *n));
        // The writer's own connections, then each member online who did not
        // mute it (nor, in a group, block the writer).
        chat.push(self.account, &push);
        let group = matches!(access, Access::Group(..));
        // Whoever is away may be mailed about it later.
        let kind = if group {
            missed::Kind::Group
        } else {
            missed::Kind::Direct
        };
        for member in &recipients {
            chat.missed(*member, &id, kind, message.number, self.account);
        }
        for member in chat.online(recipients) {
            if chat.store.muted(&id, member).unwrap_or(false)
                || (group && chat.blocks_of(member).contains(&self.account))
            {
                continue;
            }
            chat.push(member, &push);
        }
        if let Some((parent, (_, followers))) = replied {
            let members: Vec<u128> = match &access {
                Access::Direct(c) => c.members.clone(),
                Access::Group(_, g, _) => g.members.iter().map(|m| m.account).collect(),
                Access::Room(..) => Vec::new(),
            };
            chat.tell_followers(&id, parent, &message, followers, |a| members.contains(&a));
        }
        let o = Obj::new()
            .str("op", "sent")
            .str("conversation", &id.to_string())
            .num("number", message.number);
        Ok(match nonce {
            Some(n) => o.str("nonce", n).end(),
            None => o.end(),
        })
    }

    fn read(&self, v: &Value) -> Result<String, String> {
        let (Some(id), Some(number)) = (conv_of(v), number_of(v, "number")) else {
            return Err(error(
                "chat.bad_read",
                "`read` needs a conversation and a number.",
                None,
            ));
        };
        let chat = &self.chat;
        let access = chat.access(&id, self.account, self.rank)?;
        let c = access.conversation();
        if let Access::Room(..) = access {
            // A room keeps no read markers; reading it clears its mentions.
            let _ = chat.store.clear_mentions(self.account, &id);
            return Ok(Obj::new()
                .str("op", "read")
                .str("conversation", &id.to_string())
                .str("member", &hex(self.account))
                .num("number", number.min(c.last))
                .end());
        }
        let was = chat
            .store
            .read_marker(&id, self.account)
            .map_err(|_| unavailable())?;
        let now = number.min(c.last).max(was);
        let answer = Obj::new()
            .str("op", "read")
            .str("conversation", &id.to_string())
            .str("member", &hex(self.account))
            .num("number", now)
            .end();
        // Nothing moved: nothing is written, and no one is told.
        if now == was {
            return Ok(answer);
        }
        chat.store
            .set_read(&id, self.account, now)
            .map_err(|_| unavailable())?;
        // The other member hears it; never across a block, nor one who muted
        // the conversation. A group sends no read receipts.
        if let Access::Direct(c) = &access {
            for other in c.members.iter().filter(|m| **m != self.account) {
                if chat.blocked_between(self.account, *other)?
                    || chat.store.muted(&id, *other).unwrap_or(false)
                {
                    continue;
                }
                chat.push(*other, &answer);
            }
        }
        Ok(answer)
    }

    fn mute(&self, v: &Value) -> Result<String, String> {
        let (Some(id), Some(on)) = (conv_of(v), v.get("on").and_then(Value::as_bool)) else {
            return Err(error(
                "chat.bad_mute",
                "`mute` needs a conversation and `on`.",
                None,
            ));
        };
        let chat = &self.chat;
        if let Access::Room(..) = chat.access(&id, self.account, self.rank)? {
            return Err(error(
                "chat.not_for_rooms",
                "To stop hearing a room, exit it.",
                None,
            ));
        }
        chat.store
            .set_muted(&id, self.account, on)
            .map_err(|_| unavailable())?;
        Ok(Obj::new()
            .str("op", "muted")
            .str("conversation", &id.to_string())
            .raw("on", if on { "true" } else { "false" })
            .end())
    }

    fn block(&self, v: &Value) -> Result<String, String> {
        let (Some(whom), Some(on)) = (
            account_of(v, "account"),
            v.get("on").and_then(Value::as_bool),
        ) else {
            return Err(error(
                "chat.bad_block",
                "`block` needs an account and `on`.",
                None,
            ));
        };
        if whom == self.account {
            return Err(error("chat.self", "You cannot block yourself.", None));
        }
        self.chat
            .store
            .set_blocked(self.account, whom, on)
            .map_err(|_| unavailable())?;
        self.chat.blocks.forget(&self.account);
        Ok(Obj::new()
            .str("op", "blocked")
            .str("account", &hex(whom))
            .raw("on", if on { "true" } else { "false" })
            .end())
    }

    /// Mutes or unmutes someone for this account alone: their room
    /// messages fold away on the page, and they raise no mention or alert.
    /// Nothing tells them, and private messages still come.
    fn hush(&self, v: &Value) -> Result<String, String> {
        let (Some(whom), Some(on)) = (
            account_of(v, "account"),
            v.get("on").and_then(Value::as_bool),
        ) else {
            return Err(error(
                "chat.bad_hush",
                "`hush` needs an account and `on`.",
                None,
            ));
        };
        if whom == self.account {
            return Err(error("chat.self", "You cannot mute yourself.", None));
        }
        let muted = self.chat.hushes_read(self.account)?;
        if on && !muted.contains(&whom) && muted.len() >= 10_000 {
            return Err(error(
                "chat.hush_full",
                "You have muted as many people as you can.",
                None,
            ));
        }
        self.chat
            .store
            .set_hushed(self.account, whom, on)
            .map_err(|_| unavailable())?;
        self.chat.hushes.forget(&self.account);
        Ok(Obj::new()
            .str("op", "hushed")
            .str("account", &hex(whom))
            .raw("on", if on { "true" } else { "false" })
            .end())
    }
}

impl WebSocketService for ChatConn {
    fn opened(&self, _env: &Envelope, conn: &mut WebSocketConn<'_>) {
        lock(&self.chat.live)
            .entry(self.account)
            .or_default()
            .push(Live {
                id: self.id,
                sender: Sink::Ws(conn.sender()),
            });
        self.chat.back(self.account);
        // Catching up: the first page of conversations, with what is unread,
        // then the rooms that mention this account.
        let summary = self
            .conversations(&Value::Obj(Vec::new()))
            .unwrap_or_else(|e| e);
        let _ = conn.send_text(&summary);
        if let Some(m) = self.chat.mentions_summary(self.account) {
            let _ = conn.send_text(&m);
        }
        if let Some(t) = self.threads_summary() {
            let _ = conn.send_text(&t);
        }
    }

    fn message(&self, _env: &Envelope, message: WsMessage<'_>, conn: &mut WebSocketConn<'_>) {
        let answer = match message {
            WsMessage::Text(t) => self.handle(t),
            _ => error("chat.bad_frame", "Frames are JSON text.", None),
        };
        // Typing and away have no answer.
        if !answer.is_empty() {
            let _ = conn.send_text(&answer);
        }
    }

    fn closed(&self, _env: &Envelope, _code: Option<u16>) {
        let mut last = false;
        {
            let mut live = lock(&self.chat.live);
            if let Some(conns) = live.get_mut(&self.account) {
                conns.retain(|c| c.id != self.id);
                if conns.is_empty() {
                    live.remove(&self.account);
                }
            }
            // Away ends with the account's last connection.
            if !live.contains_key(&self.account) {
                lock(&self.chat.away).remove(&self.account);
                last = true;
            }
        }
        self.chat.leave_rooms(self.account, self.id);
        // When it was last here, for `seen`.
        if last && let Ok(mut usage) = self.chat.store.usage(self.account) {
            usage.seen_ms = now_ms();
            let _ = self.chat.store.set_usage(self.account, usage);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Everyone;
    impl Directory for Everyone {
        fn reachable(&self, account: u128) -> bool {
            account != 404
        }
    }

    fn chat(settings: ChatSettings) -> Arc<Chat> {
        Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Everyone),
            "users",
            settings,
        )
    }

    fn field(json: &str, key: &str) -> Option<Value> {
        crate::json::parse(json).ok()?.get(key).cloned()
    }

    #[test]
    fn spans_are_text_with_marks_and_editors_get_more() {
        let v = |t: &str| crate::json::parse(t).expect("json");
        let ok = read_spans(
            &v(r#"[{"text":"hi "},{"text":"there","marks":["bold","link"],"href":"https://example.com/a"}]"#),
            false,
            100,
        )
        .expect("a member's spans");
        assert_eq!(ok.len(), 2);
        assert_eq!(spans_from_json(&spans_json(&ok)), Some(ok));
        for (bad, why) in [
            (r#"[]"#, "needs some text"),
            (r#"[{"text":""}]"#, "needs some text"),
            (r#"[{"text":"x","marks":["code"]}]"#, "not yours"),
            (r#"[{"text":"x","marks":["blink"]}]"#, "no such mark"),
            (
                r#"[{"text":"x","marks":["link"],"href":"javascript:alert(1)"}]"#,
                "address",
            ),
            (
                r#"[{"text":"x","href":"https://a.example"}]"#,
                "belongs to a link",
            ),
            (r#"[{"text":"<b>x</b>\u0007"}]"#, "control"),
            (r#"[{"text":"0123456789x"}]"#, "too long"),
            (
                r#"[{"text":"x","marks":["link"],"href":"/\\evil.example"}]"#,
                "address",
            ),
        ] {
            let e = read_spans(&v(bad), false, 10).expect_err(bad);
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(read_spans(&v(r#"[{"text":"x","marks":["code","pre"]}]"#), true, 10).is_ok());
        // Markup is only text: it is kept as typed, and written escaped.
        let s = read_spans(&v(r#"[{"text":"<script>"}]"#), false, 100).expect("text");
        assert!(spans_json(&s).contains("\\u003cscript>"));
    }

    #[test]
    fn members_talk_page_back_and_read() {
        let chat = chat(ChatSettings {
            member: Limits {
                page: 2,
                history: 3,
                groups: true,
                rooms: RoomRight::Private,
            },
            ..ChatSettings::default()
        });
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let eve = chat.connection(3, crate::site_nex::MEMBER);
        let opened = ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#);
        let id = field(&opened, "id")
            .and_then(|v| v.as_str().map(str::to_owned))
            .expect("id");
        // Bob opening it gets the same conversation.
        let again = bob.handle(r#"{"op":"open","with":"00000000000000000000000000000001"}"#);
        assert_eq!(
            field(&again, "id").and_then(|v| v.as_str().map(str::to_owned)),
            Some(id.clone())
        );
        for n in 1..=5 {
            let sent = ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","nonce":"n{n}","body":[{{"text":"m{n}"}}]}}"#
            ));
            assert_eq!(
                field(&sent, "number").and_then(|v| v.as_int()),
                Some(n),
                "{sent}"
            );
            assert_eq!(
                field(&sent, "nonce").and_then(|v| v.as_str().map(str::to_owned)),
                Some(format!("n{n}"))
            );
        }
        // Pages of 2, newest first, at most 3 back.
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(
            page.contains("\"m4\"") && page.contains("\"m5\"") && !page.contains("\"m3\""),
            "{page}"
        );
        assert_eq!(field(&page, "more").and_then(|v| v.as_int()), Some(4));
        let older = bob.handle(&format!(
            r#"{{"op":"history","conversation":"{id}","before":4}}"#
        ));
        assert!(
            older.contains("\"m3\"") && !older.contains("\"m2\""),
            "{older}"
        );
        assert_eq!(
            field(&older, "more"),
            Some(Value::Null),
            "the history ends there"
        );
        // Unread, then read.
        let list = bob.handle(r#"{"op":"conversations"}"#);
        assert!(list.contains("\"unread\":5"), "{list}");
        bob.handle(&format!(
            r#"{{"op":"read","conversation":"{id}","number":5}}"#
        ));
        assert!(
            bob.handle(r#"{"op":"conversations"}"#)
                .contains("\"unread\":0")
        );
        // Someone else's conversation is no one's business but theirs.
        for op in ["history", "send", "read", "mute"] {
            let e = eve.handle(&format!(
                r#"{{"op":"{op}","conversation":"{id}","number":1,"on":true,"body":[{{"text":"x"}}]}}"#
            ));
            assert!(e.contains("chat.not_a_member"), "{op}: {e}");
        }
        assert!(
            ann.handle(r#"{"op":"open","with":"00000000000000000000000000000001"}"#)
                .contains("chat.self")
        );
        assert!(
            ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 404))
                .contains("chat.cannot_write")
        );
        assert!(ann.handle("not json").contains("chat.bad_frame"));
        assert!(ann.handle(r#"{"op":"dance"}"#).contains("chat.bad_op"));
    }

    #[test]
    fn a_block_stops_both_ways() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let opened = ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#);
        let id = field(&opened, "id")
            .and_then(|v| v.as_str().map(str::to_owned))
            .expect("id");
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        let send = |c: &ChatConn| {
            c.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
            ))
        };
        // The same answer as for an account that is not there: a block is
        // never told.
        assert!(send(&ann).contains("chat.cannot_write"));
        assert!(send(&bob).contains("chat.cannot_write"));
        assert!(
            ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#)
                .contains("chat.cannot_write")
        );
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":false}"#);
        assert!(send(&ann).contains("\"op\":\"sent\""));
    }

    /// Arms a step that runs right after the next read of blocks, mutes or
    /// a group has taken its data.
    fn after_next_read(f: impl FnOnce() + 'static) {
        super::store::AFTER_READ.with(|a| *a.borrow_mut() = Some(Box::new(f)));
    }

    #[test]
    fn a_block_takes_effect_at_once() {
        let chat = chat(ChatSettings::default());
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        after_next_read(move || {
            let on = bob
                .handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
            assert!(on.contains("\"op\":\"blocked\""), "{on}");
        });
        assert!(
            !chat.blocks_of(2).contains(&1),
            "the read made before the block"
        );
        assert!(chat.blocks_of(2).contains(&1), "every read after it");
    }

    #[test]
    fn a_mute_takes_effect_at_once() {
        let chat = chat(ChatSettings::default());
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        after_next_read(move || {
            let on = bob
                .handle(r#"{"op":"hush","account":"00000000000000000000000000000001","on":true}"#);
            assert!(on.contains("\"op\":\"hushed\""), "{on}");
        });
        // The handler reads the mutes first (its limit): that is the read.
        let _ = chat.hushes_of(2);
        assert!(chat.hushes_of(2).contains(&1));
    }

    /// What `conn` is sent from now on, kept to be looked at.
    fn listen(chat: &Arc<Chat>, conn: &ChatConn) -> Arc<Mutex<Vec<String>>> {
        let kept = Arc::new(Mutex::new(Vec::new()));
        lock(&chat.live)
            .entry(conn.account)
            .or_default()
            .push(super::Live {
                id: conn.id,
                sender: super::Sink::Kept(Arc::clone(&kept)),
            });
        kept
    }

    /// Sets whether reads of blocks and mutes fail, and forgets what was
    /// kept so the next look reads.
    fn lists_fail(chat: &Chat, on: bool) {
        super::store::LISTS_FAIL.with(|f| f.set(on));
        chat.blocks.clear();
        chat.hushes.clear();
    }

    #[test]
    fn what_a_block_would_stop_waits_while_the_lists_cannot_be_read() {
        use files::{FileKind, FileSettings};
        let Group3 {
            chat,
            id,
            ann,
            bob,
            cara,
        } = team(ChatSettings {
            files: FileSettings {
                max_bytes: 1024,
                quota_bytes: 2048,
                types: vec![FileKind::Text],
            },
            ..room_settings()
        });
        let heard = listen(&chat, &bob);
        let got = |what: &str| lock(&heard).iter().any(|f| f.contains(what));
        let send = |text: &str| {
            ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{text}"}}]}}"#
            ))
        };
        let ed = editor(&chat, 4);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        assert_eq!(
            op(&bob.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#))),
            "room"
        );
        // Each reaches bob while the lists read.
        assert_eq!(op(&send("first")), "sent");
        assert!(got("first"), "groups");
        ann.handle(&format!(r#"{{"op":"typing","conversation":"{id}"}}"#));
        assert!(got("typing"), "presence");
        ann.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        assert!(got("entered"), "rooms");
        ann.handle(r#"{"op":"status","text":"Out sailing"}"#);
        assert!(got("Out sailing"), "status");
        let m = crate::site_nex::MEMBER;
        let file = chat.upload(1, m, &id, "a.txt", b"hello").expect("kept");
        assert!(chat.download(2, m, file.id).expect("store").is_some());
        lock(&heard).clear();
        // While they can't be read, none of it goes as if no one were
        // blocked.
        let failures = super::list_read_failures();
        lists_fail(&chat, true);
        let _ = send("second");
        assert!(!got("second"), "groups");
        ann.handle(&format!(r#"{{"op":"typing","conversation":"{lobby}"}}"#));
        assert!(!got("typing"), "presence");
        cara.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        assert!(!got("entered"), "rooms");
        ann.handle(r#"{"op":"status","text":"Back soon"}"#);
        assert!(!got("Back soon"), "status");
        assert_eq!(
            chat.status_of(1, 2, now_ms()).map(|_| ()),
            Err(super::unavailable()),
            "a status asked for"
        );
        assert_eq!(
            chat.download(2, m, file.id).map(|_| ()),
            Err(files::Refused::Unavailable),
            "files"
        );
        assert_eq!(
            code(&bob.handle(r#"{"op":"conversations"}"#)),
            "chat.unavailable"
        );
        assert!(
            super::list_read_failures() > failures,
            "counted for the status"
        );
        // Once they read again, the message is in the history: nothing was
        // lost, and nothing failed was kept.
        lists_fail(&chat, false);
        let history = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(history.contains("second"), "{history}");
        assert!(chat.status_of(1, 2, now_ms()).expect("read").is_some());
        assert!(chat.download(2, m, file.id).expect("store").is_some());
    }

    #[test]
    fn a_status_takes_effect_at_once() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        after_next_read(move || {
            let set = ann.handle(r#"{"op":"status","text":"Out sailing"}"#);
            assert!(set.contains("Out sailing"), "{set}");
        });
        // Ann's own view: no block check reads first.
        let now = now_ms();
        assert!(chat.status_of(1, 1, now).expect("read").is_none());
        let after = chat.status_of(1, 1, now).expect("read");
        assert_eq!(after.map(|s| s.text), Some("Out sailing".to_owned()));
    }

    #[test]
    fn a_group_change_takes_effect_at_once() {
        let Group3 {
            chat,
            id,
            ann,
            bob,
            cara,
        } = team(ChatSettings::default());
        let history =
            |c: &ChatConn| c.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        chat.groups.clear();
        let kick = format!(
            r#"{{"op":"kick","conversation":"{id}","account":"{:032x}"}}"#,
            2
        );
        after_next_read(move || {
            let k = ann.handle(&kick);
            assert_eq!(op(&k), "kicked", "{k}");
        });
        // Cara's history reads the group; Bob is kicked while she holds it.
        assert!(!history(&cara).contains("chat.not_a_member"));
        assert_eq!(code(&history(&bob)), "chat.not_a_member");
    }

    #[test]
    fn settings_have_safe_defaults_and_role_limits() {
        let c = |t: &str| Config::from_text(t).expect("toml");
        let d = ChatSettings::from_config(&c(""), true).expect("defaults");
        assert!(!d.enabled);
        assert_eq!(
            d.limits_for(crate::site_nex::MEMBER),
            Limits {
                page: 50,
                history: 1000,
                groups: true,
                rooms: RoomRight::Private,
            }
        );
        assert_eq!(
            d.limits_for(PermSet(
                crate::site_nex::MEMBER.0 | crate::site_nex::EDITOR.0
            )),
            Limits {
                page: 100,
                history: 0,
                groups: true,
                rooms: RoomRight::Public,
            }
        );
        assert!(ChatSettings::from_config(&c("[chat]\nenabled = true\n"), false).is_err());
        assert!(ChatSettings::from_config(&c("[chat.role.guest]\npage = 1\n"), true).is_err());
        assert!(ChatSettings::from_config(&c("[chat.role.member]\npage = 0\n"), true).is_err());
        assert!(ChatSettings::from_config(&c("[chat]\npath = \"/admin/chat\"\n"), true).is_err());
    }

    fn id_of(answer: &str) -> String {
        field(answer, "id")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("no id: {answer}"))
    }

    fn items(answer: &str) -> usize {
        field(answer, "items")
            .and_then(|v| v.as_arr().map(<[Value]>::len))
            .unwrap_or_else(|| panic!("no items: {answer}"))
    }

    #[test]
    fn the_list_is_paged_and_shows_a_conversation_once_it_has_a_message() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let mut first = String::new();
        for other in 100..160u128 {
            let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{other:032x}"}}"#)));
            if other == 100 {
                first = id;
            }
        }
        let page = ann.handle(r#"{"op":"conversations"}"#);
        assert_eq!(items(&page), LIST_PAGE);
        let more = field(&page, "more")
            .and_then(|v| v.as_str().map(str::to_owned))
            .expect("more");
        let rest = ann.handle(&format!(r#"{{"op":"conversations","after":"{more}"}}"#));
        assert_eq!(items(&rest), 10);
        assert_eq!(field(&rest, "more"), Some(Value::Null));
        assert!(
            ann.handle(r#"{"op":"conversations","after":"nonsense"}"#)
                .contains("chat.bad_after")
        );
        // Opening one plants nothing in the other's list; the first message
        // puts it there.
        let other = chat.connection(100, crate::site_nex::MEMBER);
        assert_eq!(items(&other.handle(r#"{"op":"conversations"}"#)), 0);
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{first}","body":[{{"text":"hi"}}]}}"#
        ));
        let list = other.handle(r#"{"op":"conversations"}"#);
        assert_eq!(items(&list), 1);
        assert!(list.contains(&first), "{list}");
        // And it moves to the front of the sender's.
        assert!(
            ann.handle(r#"{"op":"conversations"}"#)
                .find(&first)
                .is_some_and(|at| at < 200),
            "the newest first"
        );
    }

    #[test]
    fn an_account_has_quotas() {
        let chat = chat(ChatSettings {
            max_conversations: 2,
            max_messages: 2,
            ..ChatSettings::default()
        });
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let open = |n: u128| ann.handle(&format!(r#"{{"op":"open","with":"{n:032x}"}}"#));
        let id = id_of(&open(2));
        id_of(&open(3));
        assert!(open(4).contains("chat.quota"));
        // Opening one it has is not starting one.
        assert_eq!(id_of(&open(2)), id);
        // Nor is one someone else started.
        let five = chat.connection(5, crate::site_nex::MEMBER);
        id_of(&five.handle(r#"{"op":"open","with":"00000000000000000000000000000001"}"#));
        id_of(&open(5));
        let send = || {
            ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
            ))
        };
        assert!(send().contains("\"sent\""));
        assert!(send().contains("\"sent\""));
        assert!(send().contains("chat.quota"));
    }

    #[test]
    fn a_number_is_never_written_twice() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(
            store.clone(),
            Arc::new(Everyone),
            "users",
            ChatSettings::default(),
        );
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        let conv: ConvId = id.parse().expect("id");
        // Message 1 kept, but the send stopped before it moved `last` (a
        // crash, or another process).
        let kept = Message {
            conversation: conv,
            number: 1,
            author: 2,
            at_ms: 1,
            body: vec![Span {
                text: "first".to_owned(),
                marks: 0,
                href: None,
                mention: None,
                file: None,
                from: None,
            }],
            edited_ms: 0,
            deleted_by: None,
            reactions: Vec::new(),
            thread: None,
            replies: 0,
            reply_ms: 0,
            poll: None,
        };
        assert!(store.append(&kept).expect("append"));
        assert!(!store.append(&kept).expect("append"), "taken");
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"second"}}]}}"#
        ));
        assert_eq!(
            field(&sent, "number").and_then(|v| v.as_int()),
            Some(2),
            "{sent}"
        );
        assert_eq!(store.message(&conv, 1).expect("read"), Some(kept));
        assert_eq!(
            store.conversation(&conv).expect("read").map(|c| c.last),
            Some(2)
        );
    }

    #[test]
    fn a_read_that_moves_nothing_writes_nothing() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
        ));
        let read = |n: u64| {
            bob.handle(&format!(
                r#"{{"op":"read","conversation":"{id}","number":{n}}}"#
            ))
        };
        assert_eq!(field(&read(1), "number").and_then(|v| v.as_int()), Some(1));
        // Past the last message, or back: the marker stays.
        assert_eq!(field(&read(9), "number").and_then(|v| v.as_int()), Some(1));
        assert_eq!(field(&read(0), "number").and_then(|v| v.as_int()), Some(1));
    }

    fn code(answer: &str) -> String {
        field(answer, "code")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    fn op(answer: &str) -> String {
        field(answer, "op")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    fn texts(answer: &str) -> Vec<String> {
        field(answer, "messages")
            .and_then(|v| v.as_arr().map(<[Value]>::to_vec))
            .unwrap_or_default()
            .iter()
            .filter_map(|m| {
                m.get("body")?
                    .as_arr()?
                    .first()?
                    .get("text")?
                    .as_str()
                    .map(str::to_owned)
            })
            .collect()
    }

    struct Group3 {
        chat: Arc<Chat>,
        id: String,
        ann: ChatConn,
        bob: ChatConn,
        cara: ChatConn,
    }

    /// Ann's group "Team", with Bob and Cara in it.
    fn team(settings: ChatSettings) -> Group3 {
        let chat = chat(settings);
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let cara = chat.connection(3, crate::site_nex::MEMBER);
        let made = ann.handle(r#"{"op":"create","name":"  Team  "}"#);
        assert_eq!(op(&made), "group", "{made}");
        let id = id_of(&made);
        for (n, who) in [(2u128, &bob), (3, &cara)] {
            let inv = ann.handle(&format!(
                r#"{{"op":"invite","conversation":"{id}","account":"{n:032x}"}}"#
            ));
            assert_eq!(op(&inv), "invite", "{inv}");
            assert!(who.handle(r#"{"op":"invites"}"#).contains(&id));
            assert_eq!(
                op(&who.handle(&format!(r#"{{"op":"join","conversation":"{id}"}}"#))),
                "group"
            );
        }
        Group3 {
            chat,
            id,
            ann,
            bob,
            cara,
        }
    }

    #[test]
    fn a_group_is_joined_by_invite_and_run_by_its_owner() {
        let Group3 {
            chat,
            id,
            ann,
            bob,
            cara,
        } = team(ChatSettings::default());
        let dan = chat.connection(4, crate::site_nex::MEMBER);
        let ask = |c: &ChatConn, f: String| c.handle(&f);
        let g = ask(&ann, format!(r#"{{"op":"group","conversation":"{id}"}}"#));
        assert!(
            g.contains("\"name\":\"Team\"") && g.contains("\"count\":3"),
            "{g}"
        );
        // No invite, no way in; a member may not invite unless the group
        // allows it.
        assert_eq!(
            code(&ask(
                &dan,
                format!(r#"{{"op":"join","conversation":"{id}"}}"#)
            )),
            "chat.not_invited"
        );
        let invite_dan = |c: &ChatConn| {
            c.handle(&format!(
                r#"{{"op":"invite","conversation":"{id}","account":"{:032x}"}}"#,
                4
            ))
        };
        assert_eq!(code(&invite_dan(&bob)), "chat.not_allowed");
        assert_eq!(
            code(&ask(
                &dan,
                format!(r#"{{"op":"history","conversation":"{id}"}}"#)
            )),
            "chat.not_a_member"
        );
        // The owner makes Bob a moderator: he invites, and kicks members.
        assert_eq!(
            code(&ask(
                &bob,
                format!(
                    r#"{{"op":"role","conversation":"{id}","account":"{:032x}","role":"moderator"}}"#,
                    3
                )
            )),
            "chat.not_allowed"
        );
        assert_eq!(
            op(&ask(
                &ann,
                format!(
                    r#"{{"op":"role","conversation":"{id}","account":"{:032x}","role":"moderator"}}"#,
                    2
                )
            )),
            "role"
        );
        assert_eq!(op(&invite_dan(&bob)), "invite");
        assert_eq!(
            op(&ask(
                &dan,
                format!(r#"{{"op":"join","conversation":"{id}"}}"#)
            )),
            "group"
        );
        assert_eq!(
            code(&ask(
                &dan,
                format!(
                    r#"{{"op":"kick","conversation":"{id}","account":"{:032x}"}}"#,
                    2
                )
            )),
            "chat.not_allowed"
        );
        assert_eq!(
            code(&ask(
                &bob,
                format!(
                    r#"{{"op":"kick","conversation":"{id}","account":"{:032x}"}}"#,
                    1
                )
            )),
            "chat.not_allowed",
            "not the owner"
        );
        assert_eq!(
            op(&ask(
                &bob,
                format!(
                    r#"{{"op":"kick","conversation":"{id}","account":"{:032x}","ban":true}}"#,
                    4
                )
            )),
            "kicked"
        );
        assert_eq!(
            code(&ask(
                &dan,
                format!(r#"{{"op":"history","conversation":"{id}"}}"#)
            )),
            "chat.not_a_member"
        );
        // Banned: the same answer as for anyone who cannot be written to.
        assert_eq!(code(&invite_dan(&bob)), "chat.cannot_write");
        assert_eq!(
            op(&ask(
                &ann,
                format!(
                    r#"{{"op":"unban","conversation":"{id}","account":"{:032x}"}}"#,
                    4
                )
            )),
            "unbanned"
        );
        assert_eq!(op(&invite_dan(&bob)), "invite");
        assert_eq!(
            op(&ask(
                &dan,
                format!(r#"{{"op":"decline","conversation":"{id}"}}"#)
            )),
            "declined"
        );
        assert_eq!(
            code(&ask(
                &dan,
                format!(r#"{{"op":"join","conversation":"{id}"}}"#)
            )),
            "chat.not_invited"
        );
        // Settings are the owner's; the cap holds.
        assert_eq!(
            code(&ask(
                &bob,
                format!(r#"{{"op":"settings","conversation":"{id}","cap":10}}"#)
            )),
            "chat.not_allowed"
        );
        assert_eq!(
            code(&ask(
                &ann,
                format!(r#"{{"op":"settings","conversation":"{id}","cap":2}}"#)
            )),
            "chat.bad_settings"
        );
        assert_eq!(
            op(&ask(
                &ann,
                format!(r#"{{"op":"settings","conversation":"{id}","cap":3,"name":"Crew"}}"#)
            )),
            "group"
        );
        assert_eq!(code(&invite_dan(&ann)), "chat.full");
        // Members page, roles shown.
        let members = ask(
            &cara,
            format!(r#"{{"op":"members","conversation":"{id}"}}"#),
        );
        assert!(
            members.contains("\"role\":\"owner\"") && members.contains("\"role\":\"moderator\""),
            "{members}"
        );
        // Hand on, then leave: the group goes on without its first owner.
        assert_eq!(
            op(&ask(
                &ann,
                format!(
                    r#"{{"op":"transfer","conversation":"{id}","account":"{:032x}"}}"#,
                    3
                )
            )),
            "group"
        );
        assert_eq!(
            code(&ask(
                &ann,
                format!(r#"{{"op":"settings","conversation":"{id}","cap":5}}"#)
            )),
            "chat.not_allowed"
        );
        assert_eq!(
            op(&ask(
                &cara,
                format!(r#"{{"op":"leave","conversation":"{id}"}}"#)
            )),
            "left"
        );
        // Cara was owner: the longest-standing moderator takes it (Ann,
        // made one by the transfer, before Bob).
        let g = ask(&bob, format!(r#"{{"op":"group","conversation":"{id}"}}"#));
        assert!(
            g.contains(&format!("\"owner\":\"{:032x}\"", 1))
                || g.contains(&format!("\"owner\":\"{:032x}\"", 2)),
            "{g}"
        );
        // The last ones out: the group is gone.
        ask(&ann, format!(r#"{{"op":"leave","conversation":"{id}"}}"#));
        ask(&bob, format!(r#"{{"op":"leave","conversation":"{id}"}}"#));
        let conv: ConvId = id.parse().expect("id");
        assert_eq!(chat.store.conversation(&conv).expect("read"), None);
        assert_eq!(chat.store.group(&conv).expect("read"), None);
    }

    #[test]
    fn a_group_holds_its_marks_history_and_blocks() {
        let Group3 {
            chat,
            id,
            ann,
            bob,
            cara,
        } = team(ChatSettings::default());
        let send = |c: &ChatConn, body: &str| {
            c.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":{body}}}"#
            ))
        };
        for t in ["one", "two", "three"] {
            assert_eq!(op(&send(&ann, &format!(r#"[{{"text":"{t}"}}]"#))), "sent");
        }
        // An editor joins: a basic group still refuses code from them.
        let ed = chat.connection(
            5,
            PermSet(crate::site_nex::MEMBER.0 | crate::site_nex::EDITOR.0),
        );
        ann.handle(&format!(
            r#"{{"op":"invite","conversation":"{id}","account":"{:032x}"}}"#,
            5
        ));
        ed.handle(&format!(r#"{{"op":"join","conversation":"{id}"}}"#));
        let code_span = r#"[{"text":"x","marks":["code"]}]"#;
        assert_eq!(code(&send(&ed, code_span)), "chat.bad_body");
        ann.handle(&format!(
            r#"{{"op":"settings","conversation":"{id}","marks":"advanced"}}"#
        ));
        assert_eq!(op(&send(&ed, code_span)), "sent");
        assert_eq!(
            code(&send(&bob, code_span)),
            "chat.bad_body",
            "a member's role still decides"
        );
        // A new member starts at its join: nothing from before.
        let history =
            |c: &ChatConn| c.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert_eq!(texts(&history(&ed)), ["x"]);
        assert_eq!(texts(&history(&bob)), ["one", "two", "three", "x"]);
        ann.handle(&format!(
            r#"{{"op":"settings","conversation":"{id}","before_join":true,"history":2}}"#
        ));
        assert_eq!(texts(&history(&ed)), ["three", "x"]);
        // A block hides the blocked author from the blocker, and stops
        // no one writing.
        bob.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":true}}"#,
            1
        ));
        assert_eq!(op(&send(&ann, r#"[{"text":"four"}]"#)), "sent");
        let bob_sees = texts(&bob.handle(&format!(
            r#"{{"op":"history","conversation":"{id}","limit":10}}"#
        )));
        assert!(!bob_sees.iter().any(|t| t == "four"), "{bob_sees:?}");
        assert!(texts(&history(&cara)).contains(&"four".to_owned()));
        // Listed as a group, with its name.
        let list = cara.handle(r#"{"op":"conversations"}"#);
        assert!(
            list.contains("\"kind\":\"group\"") && list.contains("\"name\":\"Team\""),
            "{list}"
        );
        // Group ops on a direct conversation are refused.
        let direct = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 3)));
        assert_eq!(
            code(&ann.handle(&format!(r#"{{"op":"members","conversation":"{direct}"}}"#))),
            "chat.not_a_group"
        );
    }

    #[test]
    fn sends_are_charged_to_the_account() {
        // Deliveries count the connections reached (none here: the socket
        // tests count them); every send costs one of the account's sends.
        let Group3 { id, ann, .. } = team(ChatSettings {
            rate: 1,
            burst: 4,
            ..ChatSettings::default()
        });
        // Two invites made by the team already spent two of four.
        let send = |nonce: &str| {
            ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","nonce":"{nonce}","body":[{{"text":"hi"}}]}}"#
            ))
        };
        assert_eq!(op(&send("a")), "sent");
        assert_eq!(op(&send("b")), "sent");
        let slow = send("c");
        assert_eq!(code(&slow), "chat.slow_down", "{slow}");
        assert!(
            field(&slow, "retry_ms")
                .and_then(|v| v.as_int())
                .is_some_and(|ms| ms > 0),
            "{slow}"
        );
        assert_eq!(
            field(&slow, "nonce").and_then(|v| v.as_str().map(str::to_owned)),
            Some("c".to_owned())
        );
        // Nothing was kept for it.
        assert_eq!(
            texts(&ann.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#))).len(),
            2
        );
    }

    #[test]
    fn who_may_start_a_group() {
        let chat = chat(ChatSettings {
            member: Limits {
                groups: false,
                ..ChatSettings::default().member
            },
            ..ChatSettings::default()
        });
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        assert_eq!(
            code(&ann.handle(r#"{"op":"create","name":"x"}"#)),
            "chat.not_allowed"
        );
        let ed = chat.connection(
            2,
            PermSet(crate::site_nex::MEMBER.0 | crate::site_nex::EDITOR.0),
        );
        assert_eq!(op(&ed.handle(r#"{"op":"create","name":"x"}"#)), "group");
        for bad in [
            r#""""#,
            r#""   ""#,
            "\"a\\u0007\"",
            &format!("\"{}\"", "x".repeat(101)),
        ] {
            assert_eq!(
                code(&ed.handle(&format!(r#"{{"op":"create","name":{bad}}}"#))),
                "chat.bad_name",
                "{bad}"
            );
        }
    }

    fn member(chat: &Arc<Chat>, n: u128) -> ChatConn {
        chat.connection(n, crate::site_nex::MEMBER)
    }

    fn editor(chat: &Arc<Chat>, n: u128) -> ChatConn {
        chat.connection(
            n,
            PermSet(crate::site_nex::MEMBER.0 | crate::site_nex::EDITOR.0),
        )
    }

    fn admin(chat: &Arc<Chat>, n: u128) -> ChatConn {
        chat.connection(
            n,
            PermSet(crate::site_nex::MEMBER.0 | crate::site_nex::ADMIN.0),
        )
    }

    fn room_settings() -> ChatSettings {
        ChatSettings {
            rooms: RoomSettings {
                categories: vec!["general".to_owned(), "help".to_owned()],
                filter: vec!["darn".to_owned()],
                ..RoomSettings::default()
            },
            ..ChatSettings::default()
        }
    }

    #[test]
    fn rooms_are_made_by_role_and_found_in_the_directory() {
        let chat = chat(room_settings());
        let ann = member(&chat, 1);
        let ed = editor(&chat, 2);
        assert_eq!(
            code(&ann.handle(r#"{"op":"create_room","name":"Lobby"}"#)),
            "chat.not_allowed",
            "members make private and unlisted rooms only"
        );
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby","topic":"Say hi"}"#));
        let help =
            id_of(&ed.handle(r#"{"op":"create_room","name":"Help desk","category":"help"}"#));
        let staff = id_of(&ed.handle(r#"{"op":"create_room","name":"Staff","role":"editor"}"#));
        let hidden =
            id_of(&ann.handle(r#"{"op":"create_room","name":"Hidden","access":"unlisted"}"#));
        let secret =
            id_of(&ann.handle(r#"{"op":"create_room","name":"Secret","access":"private"}"#));
        assert_eq!(
            code(&ed.handle(r#"{"op":"create_room","name":"x","category":"nope"}"#)),
            "chat.bad_room"
        );
        assert_eq!(
            code(
                &ann.handle(r#"{"op":"create_room","name":"x","access":"private","role":"admin"}"#)
            ),
            "chat.bad_room",
            "never above your own role"
        );
        // A member sees the public rooms open to members, busiest first.
        let bob = member(&chat, 3);
        bob.handle(&format!(r#"{{"op":"enter","room":"{help}"}}"#));
        let found = ann.handle(r#"{"op":"rooms"}"#);
        assert!(found.contains(&lobby) && found.contains(&help), "{found}");
        assert!(
            !found.contains(&staff) && !found.contains(&hidden) && !found.contains(&secret),
            "{found}"
        );
        assert!(
            found.find(&help) < found.find(&lobby),
            "the busiest first: {found}"
        );
        assert!(ed.handle(r#"{"op":"rooms"}"#).contains(&staff));
        let in_help = ann.handle(r#"{"op":"rooms","category":"help"}"#);
        assert!(in_help.contains(&help) && !in_help.contains(&lobby));
        let searched = ann.handle(r#"{"op":"rooms","q":"SAY"}"#);
        assert!(
            searched.contains(&lobby) && !searched.contains(&help),
            "the topic matches"
        );
        let cats = ann.handle(r#"{"op":"categories"}"#);
        assert!(cats.contains(r#"{"name":"general","rooms":1}"#), "{cats}");
        // An unlisted room is entered by id; a private one only from its
        // list; a room above your role not at all.
        assert_eq!(
            op(&bob.handle(&format!(r#"{{"op":"enter","room":"{hidden}"}}"#))),
            "room"
        );
        assert_eq!(
            code(&bob.handle(&format!(r#"{{"op":"enter","room":"{secret}"}}"#))),
            "chat.not_a_member"
        );
        assert_eq!(
            code(&bob.handle(&format!(r#"{{"op":"enter","room":"{staff}"}}"#))),
            "chat.not_a_member"
        );
        assert_eq!(
            op(&ann.handle(&format!(
                r#"{{"op":"room_invite","room":"{secret}","account":"{:032x}"}}"#,
                3
            ))),
            "room_invite"
        );
        // The invited see the room in their own list; the owner sees who is
        // on it, and nobody else does.
        let asked = bob.handle(r#"{"op":"rooms","invited":true}"#);
        assert!(
            asked.contains(&secret) && asked.contains(r#""invited":true"#),
            "{asked}"
        );
        assert!(!asked.contains(&help), "{asked}");
        assert!(
            !ann.handle(r#"{"op":"rooms","invited":true}"#)
                .contains(&secret)
        );
        let bob_id = format!("{:032x}", 3);
        let info = ann.handle(&format!(r#"{{"op":"room","room":"{secret}"}}"#));
        assert!(info.contains(&format!(r#""list":["{bob_id}"]"#)), "{info}");
        assert_eq!(
            op(&bob.handle(&format!(r#"{{"op":"enter","room":"{secret}"}}"#))),
            "room"
        );
        let theirs = bob.handle(&format!(r#"{{"op":"room","room":"{secret}"}}"#));
        assert!(!theirs.contains(r#""list""#), "{theirs}");
        // Anyone may take themselves off a list, and no one else.
        let ed_off = ed.handle(&format!(
            r#"{{"op":"room_uninvite","room":"{secret}","account":"{bob_id}"}}"#
        ));
        assert_eq!(code(&ed_off), "chat.not_a_member", "{ed_off}");
        assert_eq!(
            op(&bob.handle(&format!(
                r#"{{"op":"room_uninvite","room":"{secret}","account":"{bob_id}"}}"#
            ))),
            "room_uninvite"
        );
        assert!(
            !bob.handle(r#"{"op":"rooms","invited":true}"#)
                .contains(&secret)
        );
        assert_eq!(
            code(&bob.handle(&format!(r#"{{"op":"enter","room":"{secret}"}}"#))),
            "chat.not_a_member"
        );
        // Rooms are not in the conversation list.
        assert_eq!(items(&ann.handle(r#"{"op":"conversations"}"#)), 0);
    }

    #[test]
    fn people_enter_talk_and_leave() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(store.clone(), Arc::new(Everyone), "users", room_settings());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let send = |c: &ChatConn, t: &str| {
            c.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
            ))
        };
        assert_eq!(code(&send(&ann, "hi")), "chat.not_in_room");
        assert_eq!(
            code(&ann.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#))),
            "chat.not_in_room"
        );
        for c in [&ann, &bob] {
            assert_eq!(
                op(&c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
                "room"
            );
        }
        let who = ann.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(
            who.contains(&format!("{:032x}", 2)) && who.contains(&format!("{:032x}", 3)),
            "{who}"
        );
        assert!(who.contains(r#""admins":[]"#), "no admin here yet: {who}");
        // A site admin who comes in is named as one, for the list's badge.
        let boss = admin(&chat, 4);
        boss.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        let who = ann.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(
            who.contains(&format!(r#""admins":["{:032x}"]"#, 4)),
            "{who}"
        );
        boss.handle(&format!(r#"{{"op":"exit","room":"{id}"}}"#));
        assert_eq!(op(&send(&ann, "hello")), "sent");
        // The filters: the site's and the room's, whole words only.
        assert_eq!(code(&send(&ann, "well DARN")), "chat.filtered");
        assert_eq!(op(&send(&ann, "darning")), "sent");
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","words":["heck"]}}"#
        ));
        assert_eq!(code(&send(&ann, "heck no")), "chat.filtered");
        // Persistent: history pages back through what it keeps.
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","keep":2}}"#
        ));
        assert_eq!(op(&send(&bob, "three")), "sent");
        assert_eq!(op(&send(&bob, "four")), "sent");
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert_eq!(texts(&page), ["three", "four"]);
        let conv: ConvId = id.parse().expect("id");
        assert_eq!(
            store.message(&conv, 1).expect("read"),
            None,
            "the oldest went"
        );
        // Ephemeral: nothing kept.
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","persistent":false}}"#
        ));
        assert_eq!(op(&send(&bob, "gone")), "sent");
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(texts(&page).is_empty(), "{page}");
        assert_eq!(
            store.conversation(&conv).expect("read").map(|c| c.last),
            Some(4)
        );
        // Out, and out of the people list.
        assert_eq!(
            op(&bob.handle(&format!(r#"{{"op":"exit","room":"{id}"}}"#))),
            "exited"
        );
        let who = ann.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(!who.contains(&format!("{:032x}", 3)), "{who}");
        // Rooms take no mutes or read markers.
        assert_eq!(
            code(&ann.handle(&format!(
                r#"{{"op":"mute","conversation":"{id}","on":true}}"#
            ))),
            "chat.not_for_rooms"
        );
    }

    #[test]
    fn moderators_mute_kick_ban_and_slow_a_room() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let mo = member(&chat, 2);
        let ann = member(&chat, 3);
        let site = admin(&chat, 4);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        for c in [&mo, &ann] {
            c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        }
        let send = |c: &ChatConn| {
            c.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
            ))
        };
        let act = |c: &ChatConn, op: &str, who: u128, extra: &str| {
            c.handle(&format!(
                r#"{{"op":"{op}","room":"{id}","account":"{who:032x}"{extra}}}"#
            ))
        };
        assert_eq!(code(&act(&ann, "room_mute", 2, "")), "chat.not_allowed");
        assert_eq!(
            op(&act(&ed, "room_role", 2, r#","role":"moderator""#)),
            "room"
        );
        assert_eq!(
            code(&act(&mo, "room_ban", 1, "")),
            "chat.not_allowed",
            "never the owner"
        );
        // Muted: still in the room, but quiet.
        let muted = act(&mo, "room_mute", 3, r#","minutes":10"#);
        assert_eq!(op(&muted), "muted", "{muted}");
        assert_eq!(code(&send(&ann)), "chat.muted");
        assert_eq!(op(&act(&mo, "room_unmute", 3, "")), "unmuted");
        assert_eq!(op(&send(&ann)), "sent");
        // Kicked: out now, and back only after the time.
        assert_eq!(op(&act(&mo, "room_kick", 3, "")), "kicked");
        assert_eq!(code(&send(&ann)), "chat.not_a_member");
        assert_eq!(
            code(&ann.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "chat.not_a_member"
        );
        assert_eq!(op(&act(&mo, "room_unban", 3, "")), "unbanned");
        assert_eq!(
            op(&ann.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "room"
        );
        // Slow mode holds everyone but the moderators.
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","slow":60}}"#
        ));
        // Ann wrote a moment ago: the wait counts from her last message.
        let slow = send(&ann);
        assert_eq!(code(&slow), "chat.slow_mode", "{slow}");
        assert!(slow.contains("retry_ms"));
        assert_eq!(op(&send(&mo)), "sent");
        assert_eq!(op(&send(&mo)), "sent");
        // A moderator may set the topic and slow mode, not the rest.
        assert_eq!(
            code(&mo.handle(&format!(
                r#"{{"op":"room_settings","room":"{id}","name":"Mine"}}"#
            ))),
            "chat.not_allowed"
        );
        assert_eq!(
            op(&mo.handle(&format!(
                r#"{{"op":"room_settings","room":"{id}","topic":"Be kind"}}"#
            ))),
            "room"
        );
        // A site admin moderates a public room, never a private one.
        assert_eq!(op(&act(&site, "room_ban", 3, "")), "banned");
        assert_eq!(
            code(&ann.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "chat.not_a_member"
        );
        let private =
            id_of(&ann.handle(r#"{"op":"create_room","name":"Ours","access":"private"}"#));
        assert_eq!(
            code(&site.handle(&format!(
                r#"{{"op":"room_ban","room":"{private}","account":"{:032x}"}}"#,
                2
            ))),
            "chat.not_a_member"
        );
        // It cannot read a private room, but it can close one.
        assert_eq!(
            code(&site.handle(&format!(r#"{{"op":"history","conversation":"{private}"}}"#))),
            "chat.not_a_member"
        );
        assert_eq!(
            code(&mo.handle(&format!(r#"{{"op":"delete_room","room":"{private}"}}"#))),
            "chat.not_a_member"
        );
        assert_eq!(
            op(&site.handle(&format!(r#"{{"op":"delete_room","room":"{private}"}}"#))),
            "room_closed"
        );
        assert_eq!(
            op(&site.handle(&format!(r#"{{"op":"delete_room","room":"{id}"}}"#))),
            "room_closed"
        );
        assert_eq!(
            code(&mo.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "chat.not_a_member"
        );
    }

    #[test]
    fn a_room_has_a_size_and_a_budget() {
        let chat = chat(ChatSettings {
            rooms: RoomSettings {
                max_present: 2,
                fanout: 1,
                ..RoomSettings::default()
            },
            ..ChatSettings::default()
        });
        let ed = editor(&chat, 1);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Small"}"#));
        let a = member(&chat, 2);
        let b = member(&chat, 3);
        let c = member(&chat, 4);
        assert_eq!(
            op(&a.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "room"
        );
        assert_eq!(
            op(&b.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "room"
        );
        assert_eq!(
            code(&c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "chat.full"
        );
        // The realm's budget: two at once, one a second.
        let send = || {
            a.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
            ))
        };
        let mut codes = Vec::new();
        for _ in 0..4 {
            codes.push(code(&send()));
        }
        assert!(codes.contains(&"chat.slow_down".to_owned()), "{codes:?}");
    }

    /// A directory that knows one admin (9) and keeps who it banned.
    #[derive(Default)]
    struct Staffed {
        banned: Mutex<Vec<u128>>,
    }
    impl Directory for Staffed {
        fn reachable(&self, account: u128) -> bool {
            !lock(&self.banned).contains(&account)
        }
        fn is_admin(&self, account: u128) -> bool {
            account == 9
        }
        fn ban(&self, account: u128) -> bool {
            lock(&self.banned).push(account);
            true
        }
    }

    /// A directory where account 1 is Ann and account 9 was removed.
    struct Leaving;
    impl Directory for Leaving {
        fn reachable(&self, account: u128) -> bool {
            account != 9
        }
        fn name_of(&self, account: u128) -> Option<String> {
            (account == 1).then(|| "Ann".to_owned())
        }
        fn gone(&self, account: u128) -> bool {
            account == 9
        }
    }

    #[test]
    fn a_removed_account_is_named_as_gone() {
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Leaving),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let names = ann.handle(
            r#"{"op":"names","accounts":["00000000000000000000000000000001","00000000000000000000000000000009","00000000000000000000000000000005"]}"#,
        );
        assert!(
            names.contains(r#"{"account":"00000000000000000000000000000001","name":"Ann"}"#),
            "{names}"
        );
        assert!(
            names.contains(r#"{"account":"00000000000000000000000000000009","gone":true}"#),
            "{names}"
        );
        assert!(
            !names.contains("00000000000000000000000000000005"),
            "{names}"
        );
    }

    /// A directory where accounts are removed as the test goes.
    #[derive(Default)]
    struct Removing {
        gone: Mutex<std::collections::HashSet<u128>>,
        removed: AtomicU64,
    }
    impl Removing {
        fn remove(&self, account: u128) {
            lock(&self.gone).insert(account);
            self.removed.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Directory for Removing {
        fn reachable(&self, account: u128) -> bool {
            !self.gone(account)
        }
        fn gone(&self, account: u128) -> bool {
            lock(&self.gone).contains(&account)
        }
        fn removed(&self) -> u64 {
            self.removed.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn a_removed_member_is_no_longer_in_its_groups() {
        let directory = Arc::new(Removing::default());
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            directory.clone(),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let cara = member(&chat, 3);
        let made = ann.handle(r#"{"op":"create","name":"Team"}"#);
        let id = id_of(&made);
        for (n, who) in [(2u128, &bob), (3, &cara)] {
            ann.handle(&format!(
                r#"{{"op":"invite","conversation":"{id}","account":"{n:032x}"}}"#
            ));
            assert_eq!(
                op(&who.handle(&format!(r#"{{"op":"join","conversation":"{id}"}}"#))),
                "group"
            );
        }
        // Cara is a moderator, so the owner's place is hers by the rule.
        ann.handle(&format!(
            r#"{{"op":"role","conversation":"{id}","account":"{:032x}","role":"moderator"}}"#,
            3
        ));
        // Dan holds an open invite.
        ann.handle(&format!(
            r#"{{"op":"invite","conversation":"{id}","account":"{:032x}"}}"#,
            4
        ));
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hello"}}]}}"#
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        let g = bob.handle(&format!(r#"{{"op":"group","conversation":"{id}"}}"#));
        assert!(g.contains("\"count\":3"), "{g}");

        // Ann, the owner, and Dan are removed.
        directory.remove(1);
        directory.remove(4);
        let g = bob.handle(&format!(r#"{{"op":"group","conversation":"{id}"}}"#));
        assert!(g.contains("\"count\":2"), "{g}");
        assert!(g.contains(&format!("\"owner\":\"{:032x}\"", 3)), "{g}");
        let members = bob.handle(&format!(r#"{{"op":"members","conversation":"{id}"}}"#));
        assert!(!members.contains(&format!("{:032x}", 1)), "{members}");
        let conv: ConvId = id.parse().expect("id");
        let read = chat.group(&conv).expect("read").expect("there");
        assert!(read.invited.is_empty(), "{read:?}");
        // What Ann wrote stays.
        assert_eq!(
            texts(&bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#))),
            ["hello"]
        );
        // The new owner runs it, and the record is written without them.
        assert_eq!(
            op(&cara.handle(&format!(
                r#"{{"op":"settings","conversation":"{id}","name":"Crew"}}"#
            ))),
            "group"
        );
        let kept = chat.store.group(&conv).expect("read").expect("there");
        assert_eq!(
            kept.members.iter().map(|m| m.account).collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(kept.owner(), Some(3));
        assert!(kept.invited.is_empty());
    }

    #[test]
    fn a_group_whose_only_member_is_removed_is_left_to_no_one() {
        let directory = Arc::new(Removing::default());
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            directory.clone(),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let id = id_of(&ann.handle(r#"{"op":"create","name":"Mine"}"#));
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"note"}}]}}"#
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        directory.remove(1);
        let conv: ConvId = id.parse().expect("id");
        let g = chat.group(&conv).expect("read").expect("there");
        assert!(g.members.is_empty() && g.owner().is_none(), "{g:?}");
        // No one reaches it; its record and messages stay.
        let bob = member(&chat, 2);
        assert_eq!(
            code(&bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#))),
            "chat.not_a_member"
        );
        assert!(chat.store.conversation(&conv).expect("read").is_some());
        assert!(chat.store.message(&conv, 1).expect("read").is_some());
    }

    /// A directory that holds account 2 until `confirmed`.
    #[derive(Default)]
    struct Holding {
        confirmed: std::sync::atomic::AtomicBool,
    }
    impl Directory for Holding {
        fn reachable(&self, _account: u128) -> bool {
            true
        }
        fn may_post(&self, account: u128) -> bool {
            account != 2 || self.confirmed.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn a_held_account_reads_and_posts_only_once_confirmed() {
        let directory = Arc::new(Holding::default());
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            directory.clone(),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let new = member(&chat, 2);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        assert_eq!(
            op(&ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"welcome"}}]}}"#
            ))),
            "sent"
        );
        let first = new.handle(r#"{"op":"conversations"}"#);
        assert!(first.contains(r#""unconfirmed":""#), "{first}");
        assert_eq!(
            texts(&new.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#))),
            ["welcome"]
        );
        let sent = new.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}],"nonce":"m1"}}"#
        ));
        assert_eq!(
            (
                code(&sent),
                field(&sent, "nonce").and_then(|v| v.as_str().map(str::to_owned))
            ),
            ("chat.unconfirmed".to_owned(), Some("m1".to_owned()))
        );
        for frame in [
            r#"{"op":"open","with":"00000000000000000000000000000001"}"#.to_owned(),
            r#"{"op":"create_room","name":"Mine","access":"unlisted"}"#.to_owned(),
            format!(r#"{{"op":"react","conversation":"{id}","number":1,"emoji":"👍","on":true}}"#),
        ] {
            assert_eq!(code(&new.handle(&frame)), "chat.unconfirmed", "{frame}");
        }
        assert_eq!(
            chat.upload(2, crate::site_nex::MEMBER, &id, "a.txt", b"hi")
                .map(|_| ()),
            Err(files::Refused::Unconfirmed)
        );
        directory.confirmed.store(true, Ordering::Relaxed);
        assert_eq!(
            op(&new.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
            ))),
            "sent"
        );
        assert!(
            !new.handle(r#"{"op":"conversations"}"#)
                .contains("unconfirmed")
        );
    }

    #[test]
    fn a_site_admin_may_ban_an_account_site_wide() {
        let directory = Arc::new(Staffed::default());
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            directory.clone(),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let site = admin(&chat, 8);
        let ban = |c: &ChatConn, who: u128| {
            c.handle(&format!(r#"{{"op":"ban_account","account":"{who:032x}"}}"#))
        };
        assert_eq!(code(&ban(&ann, 2)), "chat.not_allowed");
        assert_eq!(code(&ban(&site, 9)), "chat.not_allowed", "never an admin");
        assert_eq!(code(&ban(&site, 8)), "chat.not_allowed", "never oneself");
        assert_eq!(op(&ban(&site, 2)), "account_banned");
        assert_eq!(*lock(&directory.banned), vec![2]);
    }

    #[test]
    fn reports_wait_for_an_admin_bounded_and_a_ban_closes_them() {
        let directory = Arc::new(Staffed::default());
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            directory.clone(),
            "users",
            ChatSettings {
                rate: 0,
                ..ChatSettings::default()
            },
        );
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"buy my thing"}}]}}"#
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        // A message: its author is the one reported, its text kept.
        let r = bob.handle(&format!(
            r#"{{"op":"report","conversation":"{id}","number":1,"reason":"spam"}}"#
        ));
        assert_eq!(op(&r), "reported", "{r}");
        assert_eq!(
            field(&r, "account").and_then(|v| v.as_str().map(str::to_owned)),
            Some(format!("{:032x}", 1))
        );
        // Again is the same report, not a second one.
        bob.handle(&format!(
            r#"{{"op":"report","conversation":"{id}","number":1,"reason":"spam"}}"#
        ));
        let waiting = chat.reports().expect("reports");
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].excerpt, "buy my thing");
        assert_eq!(waiting[0].reason, "spam");
        assert_eq!((waiting[0].by, waiting[0].account), (2, 1));
        // Not oneself, not a message one cannot read, not a bad reason.
        assert_eq!(
            code(&ann.handle(&format!(
                r#"{{"op":"report","conversation":"{id}","number":1}}"#
            ))),
            "chat.self"
        );
        let cara = member(&chat, 3);
        assert_eq!(
            code(&cara.handle(&format!(
                r#"{{"op":"report","conversation":"{id}","number":1}}"#
            ))),
            "chat.not_a_member"
        );
        let long = "x".repeat(501);
        assert_eq!(
            code(&cara.handle(&format!(
                r#"{{"op":"report","account":"{:032x}","reason":"{long}"}}"#,
                1
            ))),
            "chat.bad_report"
        );
        // Ten waiting from one account, then a refusal in words.
        for n in 10..19_u128 {
            let r = cara.handle(&format!(r#"{{"op":"report","account":"{n:032x}"}}"#));
            assert_eq!(op(&r), "reported", "{r}");
        }
        let r = cara.handle(&format!(r#"{{"op":"report","account":"{:032x}"}}"#, 1));
        assert_eq!(op(&r), "reported", "the tenth: {r}");
        let r = cara.handle(&format!(r#"{{"op":"report","account":"{:032x}"}}"#, 20));
        assert_eq!(code(&r), "chat.reports_waiting", "{r}");
        assert_eq!(chat.reports().expect("reports").len(), 11);
        // An admin is never banned from a report; a dismissal closes one.
        let admin_report = cara.handle(&format!(r#"{{"op":"report","account":"{:032x}"}}"#, 9));
        assert_eq!(code(&admin_report), "chat.reports_waiting");
        let one = chat
            .reports()
            .expect("reports")
            .into_iter()
            .find(|r| r.account == 10)
            .expect("one on 10");
        assert!(chat.dismiss_report(9, one.id).expect("dismiss"));
        assert!(!chat.dismiss_report(9, one.id).expect("dismiss"));
        let r = cara.handle(&format!(r#"{{"op":"report","account":"{:032x}"}}"#, 9));
        assert_eq!(op(&r), "reported", "{r}");
        let on_admin = chat
            .reports()
            .expect("reports")
            .into_iter()
            .find(|r| r.account == 9)
            .expect("one on 9");
        assert_eq!(
            chat.ban_reported(8, on_admin.id).expect("ban"),
            Banned::Admin
        );
        // A ban closes every report on the account.
        let on_ann = chat
            .reports()
            .expect("reports")
            .into_iter()
            .find(|r| r.account == 1)
            .expect("one on 1");
        assert_eq!(chat.ban_reported(9, on_ann.id).expect("ban"), Banned::Done);
        assert_eq!(*lock(&directory.banned), vec![1]);
        assert!(
            chat.reports()
                .expect("reports")
                .iter()
                .all(|r| r.account != 1)
        );
        assert_eq!(
            chat.ban_reported(9, on_ann.id).expect("ban"),
            Banned::NoReport
        );
    }

    #[test]
    fn the_first_page_says_who_is_blocked_and_whether_an_admin() {
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Staffed::default()),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        ann.handle(r#"{"op":"block","account":"00000000000000000000000000000002","on":true}"#);
        let first = ann.handle(r#"{"op":"conversations"}"#);
        assert!(
            first.contains(r#""blocked":["00000000000000000000000000000002"]"#),
            "{first}"
        );
        assert!(first.contains(r#""admin":false"#), "{first}");
        let site = admin(&chat, 9);
        assert!(
            site.handle(r#"{"op":"conversations"}"#)
                .contains(r#""admin":true"#)
        );
    }

    #[test]
    fn typing_and_away_have_no_answer_and_who_lists_the_away() {
        let chat = chat(ChatSettings::default());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        for c in [&ann, &bob] {
            c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        }
        let typing = format!(r#"{{"op":"typing","conversation":"{id}"}}"#);
        assert_eq!(ann.handle(&typing), "");
        assert_eq!(ann.handle(&typing), "", "a second one is dropped");
        assert_eq!(lock(&chat.typing).len(), 1);
        // Never for a conversation you can't read, and nothing is noted.
        let dm = id_of(&bob.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 1)));
        assert_eq!(
            code(&ann.handle(&format!(r#"{{"op":"typing","conversation":"{dm}"}}"#))),
            "chat.not_a_member"
        );
        assert_eq!(lock(&chat.typing).len(), 1);
        assert_eq!(code(&ann.handle(r#"{"op":"away"}"#)), "chat.bad_away");
        assert_eq!(ann.handle(r#"{"op":"away","on":true}"#), "");
        let who = bob.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(who.contains(&format!(r#""away":["{:032x}"]"#, 2)), "{who}");
        assert_eq!(ann.handle(r#"{"op":"away","on":false}"#), "");
        let who = bob.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(who.contains(r#""away":[]"#), "{who}");
    }

    #[test]
    fn a_status_is_kept_shown_in_who_and_hidden_across_a_block() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(store.clone(), Arc::new(Everyone), "users", room_settings());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        for c in [&ed, &ann, &bob] {
            c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        }
        assert_eq!(
            ann.handle(r#"{"op":"status"}"#),
            format!(r#"{{"op":"status","account":"{:032x}"}}"#, 2)
        );
        let turned = char::from_u32(0x202E).expect("a char");
        for bad in [
            r#"{"op":"status","text":""}"#.to_owned(),
            r#"{"op":"status","text":"  "}"#.to_owned(),
            r#"{"op":"status","text":"one\ntwo"}"#.to_owned(),
            format!(r#"{{"op":"status","text":"x{turned}y"}}"#),
            format!(r#"{{"op":"status","text":"{}"}}"#, "x".repeat(101)),
            r#"{"op":"status","emoji":"ab"}"#.to_owned(),
            r#"{"op":"status","text":"Away","minutes":43201}"#.to_owned(),
            r#"{"op":"status","text":"Away","minutes":-1}"#.to_owned(),
            r#"{"op":"status","clear":"yes"}"#.to_owned(),
        ] {
            assert_eq!(code(&ann.handle(&bad)), "chat.bad_status", "{bad}");
        }
        assert_eq!(
            code(&ann.handle(r#"{"op":"status","text":"darn meetings"}"#)),
            "chat.filtered"
        );
        assert!(store.status(2).expect("read").is_none(), "nothing kept");
        let set = ann.handle(r#"{"op":"status","text":" On holiday ","emoji":"🌴","minutes":60}"#);
        assert!(
            set.contains(r#""text":"On holiday","emoji":"🌴","until":"#),
            "{set}"
        );
        let kept = store.status(2).expect("read").expect("kept");
        assert!(kept.until_ms > now_ms() + 59 * 60_000, "{kept:?}");
        // An emoji alone, held until it is cleared, is fine too.
        let alone = bob.handle(r#"{"op":"status","emoji":"🎧"}"#);
        assert!(
            alone.contains(r#""text":"","emoji":"🎧","until":0"#),
            "{alone}"
        );
        let who = bob.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(who.contains("On holiday"), "{who}");
        // A block either way hides it.
        bob.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":true}}"#,
            2
        ));
        let who = bob.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(!who.contains("On holiday"), "{who}");
        let who = ann.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(!who.contains("🎧"), "{who}");
        let who = ed.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#));
        assert!(who.contains("On holiday") && who.contains("🎧"), "{who}");
        // One that ended is never shown, even read fresh from the store.
        store
            .set_status(
                2,
                Some(&Status {
                    text: "Gone".to_owned(),
                    emoji: String::new(),
                    until_ms: 1,
                }),
            )
            .expect("set");
        chat.statuses.clear();
        assert!(!ann.handle(r#"{"op":"status"}"#).contains("Gone"));
        assert!(
            !ed.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#))
                .contains("Gone")
        );
        assert_eq!(
            ann.handle(r#"{"op":"status","clear":true}"#),
            format!(r#"{{"op":"status","account":"{:032x}"}}"#, 2)
        );
        assert!(store.status(2).expect("read").is_none());
    }

    #[test]
    fn a_forward_copies_what_was_written_to_where_the_caller_may_write() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(store.clone(), Arc::new(Everyone), "users", room_settings());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let other = id_of(&ed.handle(r#"{"op":"create_room","name":"Other"}"#));
        for c in [&ed, &ann, &bob] {
            c.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        }
        let number = |answer: &str| {
            field(answer, "number")
                .and_then(|v| v.as_int())
                .and_then(|i| u64::try_from(i).ok())
                .unwrap_or_else(|| panic!("no number: {answer}"))
        };
        let said = ed.handle(&format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"ask "}},{{"text":"@bob","marks":["mention"],"account":"{:032x}"}}]}}"#,
            3
        ));
        let n = number(&said);
        let dm = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 3)));
        let forward = |c: &ChatConn, from: &str, n: u64, to: &str| {
            c.handle(&format!(
                r#"{{"op":"forward","conversation":"{from}","number":{n},"to":"{to}","nonce":"f1"}}"#
            ))
        };

        // ann forwards ed's line to bob: it names ed, and calls nobody.
        let done = forward(&ann, &lobby, n, &dm);
        assert_eq!(op(&done), "forwarded", "{done}");
        assert!(done.contains(r#""nonce":"f1""#), "{done}");
        let k = number(&done);
        let copy = store
            .message(&dm.parse().expect("id"), k)
            .expect("read")
            .expect("kept");
        assert_eq!(copy.author, 2);
        assert_eq!(copy.body[0].marks, FORWARD);
        assert_eq!(copy.body[0].from, Some(1));
        assert_eq!(copy.body[2].text, "@bob");
        assert_eq!(copy.body[2].mention, None, "a forward calls nobody");
        let seen = bob.handle(&format!(
            r#"{{"op":"history","conversation":"{dm}","limit":5}}"#
        ));
        assert!(
            seen.contains(&format!(
                r#"{{"text":"","marks":["forward"],"account":"{:032x}"}}"#,
                1
            )),
            "{seen}"
        );
        // Where it came from is never said: no room id, no room name.
        assert!(!seen.contains(&lobby) && !seen.contains("Lobby"), "{seen}");

        // A forward of the forward still names ed, once.
        let again = forward(&bob, &dm, k, &lobby);
        let twice = store
            .message(&lobby.parse().expect("id"), number(&again))
            .expect("read")
            .expect("kept");
        assert_eq!(twice.body[0].from, Some(1));
        assert_eq!(
            twice.body.iter().filter(|s| s.marks & FORWARD != 0).count(),
            1
        );

        // An edit keeps the forward line.
        let edited = ann.handle(&format!(
            r#"{{"op":"edit","conversation":"{dm}","number":{k},"body":[{{"text":"fixed"}}]}}"#
        ));
        assert!(!edited.contains(r#""op":"error""#), "{edited}");
        let copy = store
            .message(&dm.parse().expect("id"), k)
            .expect("read")
            .expect("kept");
        assert_eq!(copy.body[0].from, Some(1));
        assert_eq!(copy.body[1].text, "fixed");

        // Nobody marks a message forwarded by hand.
        let forged = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{dm}","body":[{{"text":"","marks":["forward"],"account":"{:032x}"}},{{"text":"hi"}}]}}"#,
            1
        ));
        assert_eq!(code(&forged), "chat.bad_body", "{forged}");
        // Not to the same place, not what isn't there, not into a room
        // ann isn't in, and not a message by someone she blocked.
        assert_eq!(code(&forward(&ann, &lobby, n, &lobby)), "chat.bad_forward");
        assert_eq!(code(&forward(&ann, &lobby, 999, &dm)), "chat.no_message");
        assert_eq!(code(&forward(&ann, &lobby, n, &other)), "chat.not_in_room");
        ann.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":true}}"#,
            1
        ));
        assert_eq!(code(&forward(&ann, &lobby, n, &dm)), "chat.no_message");
        assert_eq!(
            code(&ann.handle(r#"{"op":"forward","conversation":"x","number":1}"#)),
            "chat.bad_forward"
        );
    }

    #[test]
    fn a_forward_keeps_blocks_both_ways_and_never_follows_the_original() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(store.clone(), Arc::new(Everyone), "users", room_settings());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        for c in [&ed, &ann] {
            c.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        }
        let said = ed.handle(&format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"as first said"}}]}}"#
        ));
        let n = field(&said, "number")
            .and_then(|v| v.as_int())
            .expect("number");
        let dm = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 3)));
        let forward = || {
            ann.handle(&format!(
                r#"{{"op":"forward","conversation":"{lobby}","number":{n},"to":"{dm}"}}"#
            ))
        };
        let block = |c: &ChatConn, who: u128, on: bool| {
            c.handle(&format!(
                r#"{{"op":"block","account":"{who:032x}","on":{on}}}"#
            ));
        };
        // ann blocked bob: she can't forward to him.
        block(&ann, 3, true);
        assert_eq!(code(&forward()), "chat.cannot_write");
        block(&ann, 3, false);
        // bob blocked ann: nor then.
        block(&bob, 2, true);
        assert_eq!(code(&forward()), "chat.cannot_write");
        block(&bob, 2, false);
        let done = forward();
        assert_eq!(op(&done), "forwarded", "{done}");
        let k = field(&done, "number")
            .and_then(|v| v.as_int())
            .and_then(|i| u64::try_from(i).ok())
            .expect("number");
        let copy = || {
            store
                .message(&dm.parse().expect("id"), k)
                .expect("read")
                .expect("kept")
                .body
        };
        let before = copy();
        // ed edits his line, then deletes it: the copy stays as it was.
        let edited = ed.handle(&format!(
            r#"{{"op":"edit","conversation":"{lobby}","number":{n},"body":[{{"text":"changed later"}}]}}"#
        ));
        assert_eq!(op(&edited), "saved", "{edited}");
        assert_eq!(copy(), before);
        let gone = ed.handle(&format!(
            r#"{{"op":"delete","conversation":"{lobby}","number":{n}}}"#
        ));
        assert_eq!(op(&gone), "removed", "{gone}");
        assert_eq!(copy(), before);
        assert!(before.iter().any(|s| s.text == "as first said"));
        // And a deleted message is not forwarded again.
        assert_eq!(code(&forward()), "chat.no_message");
    }

    #[test]
    fn forwarding_spends_the_send_budget() {
        let chat = chat(ChatSettings {
            rate: 1,
            burst: 3,
            ..room_settings()
        });
        let ann = member(&chat, 2);
        let _bob = member(&chat, 3);
        let _cat = member(&chat, 4);
        let to_bob = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 3)));
        let to_cat = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 4)));
        let said = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{to_bob}","body":[{{"text":"once"}}]}}"#
        ));
        assert_eq!(op(&said), "sent", "{said}");
        let mut answers = Vec::new();
        for _ in 0..6 {
            answers.push(ann.handle(&format!(
                r#"{{"op":"forward","conversation":"{to_bob}","number":1,"to":"{to_cat}"}}"#
            )));
        }
        assert!(
            answers.iter().any(|a| code(a) == "chat.slow_down"),
            "{answers:?}"
        );
        assert!(
            answers.iter().filter(|a| op(a) == "forwarded").count() < 3,
            "the send used part of the budget: {answers:?}"
        );
    }

    #[test]
    fn a_forwarded_file_is_shared_and_read_by_the_new_place() {
        use crate::blob::{BlobStore, PlainBlobs};
        let m = crate::site_nex::MEMBER;
        for blobs in [false, true] {
            let chat = chat(room_settings());
            let dir =
                std::env::temp_dir().join(format!("wasp-chat-fwd-{}-{blobs}", std::process::id()));
            if blobs {
                let _ = std::fs::remove_dir_all(&dir);
                let store: Arc<dyn BlobStore> = Arc::new(PlainBlobs::open(&dir).expect("blobs"));
                chat.use_blobs(store);
            }
            let ann = member(&chat, 2);
            let bob = member(&chat, 3);
            let _cat = member(&chat, 4);
            let ann_bob = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 3)));
            let bob_cat = id_of(&bob.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 4)));
            let f = chat
                .upload(2, m, &ann_bob, "notes.txt", b"shared, not copied")
                .expect("upload");
            let sent = ann.handle(&format!(
                r#"{{"op":"send","conversation":"{ann_bob}","body":[{{"text":"notes.txt","marks":["file"],"file":"{:032x}"}}]}}"#,
                f.id
            ));
            assert_eq!(op(&sent), "sent", "{sent}");
            // cat can't read where it was sent.
            assert!(chat.download(4, m, f.id).expect("store").is_none());
            let done = bob.handle(&format!(
                r#"{{"op":"forward","conversation":"{ann_bob}","number":1,"to":"{bob_cat}"}}"#
            ));
            assert_eq!(op(&done), "forwarded", "{done}");
            let k = field(&done, "number")
                .and_then(|v| v.as_int())
                .and_then(|i| u64::try_from(i).ok())
                .expect("number");
            let copy = chat
                .store
                .message(&bob_cat.parse().expect("id"), k)
                .expect("read")
                .expect("kept");
            let shared = files::files_in(&copy.body);
            assert_eq!(shared.len(), 1);
            assert_ne!(shared[0], f.id, "a record of its own");
            let record = chat.store.file(shared[0]).expect("store").expect("there");
            assert_eq!(record.owner, 3);
            assert_eq!(record.conversation.to_string(), bob_cat);
            assert_eq!(chat.store.files_used(3).expect("store"), f.size);
            if blobs {
                assert_eq!(record.blob, f.blob, "the same bytes");
                let blob = f.blob.expect("a blob");
                assert_eq!(chat.store.blob_refs(&blob).expect("refs"), 2);
            }
            let read = |who: u128, id: u128| {
                chat.download(who, m, id).expect("store").map(|d| {
                    let mut out = Vec::new();
                    let mut body = d.body;
                    std::io::Read::read_to_end(&mut body, &mut out).expect("read");
                    out
                })
            };
            // cat reads the copy by the rules of where it now is.
            assert_eq!(
                read(4, shared[0]).as_deref(),
                Some(&b"shared, not copied"[..])
            );
            // ann deletes hers: the copy stays.
            let gone = ann.handle(&format!(
                r#"{{"op":"delete","conversation":"{ann_bob}","number":1}}"#
            ));
            assert_eq!(op(&gone), "removed", "{gone}");
            assert!(read(3, f.id).is_none());
            assert_eq!(
                read(4, shared[0]).as_deref(),
                Some(&b"shared, not copied"[..])
            );
            // bob deletes the copy: his room comes back.
            let gone = bob.handle(&format!(
                r#"{{"op":"delete","conversation":"{bob_cat}","number":{k}}}"#
            ));
            assert_eq!(op(&gone), "removed", "{gone}");
            assert_eq!(chat.store.files_used(3).expect("store"), 0);
            assert!(read(4, shared[0]).is_none());
            if blobs {
                assert_eq!(
                    chat.store.blob_refs(&f.blob.expect("blob")).expect("refs"),
                    0
                );
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    // The security read of groups and rooms: one test per finding.

    fn who_has(c: &ChatConn, id: &str, n: u128) -> bool {
        c.handle(&format!(r#"{{"op":"who","room":"{id}"}}"#))
            .contains(&format!("{n:032x}"))
    }

    #[test]
    fn made_up_ids_never_fill_a_record_and_lists_are_capped() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(
            store.clone(),
            Arc::new(Everyone),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let id = id_of(&ann.handle(r#"{"op":"create","name":"Team"}"#));
        // 404 is no one (the test directory): banning it is refused.
        let ban = |n: u128| {
            ann.handle(&format!(
                r#"{{"op":"kick","conversation":"{id}","account":"{n:032x}","ban":true}}"#
            ))
        };
        assert_eq!(code(&ban(404)), "chat.cannot_write");
        for n in 1000..1000 + group::MAX_BANS as u128 {
            assert_eq!(op(&ban(n)), "kicked");
        }
        assert_eq!(code(&ban(5000)), "chat.full", "the ban list is capped");
        // Inviting again does not write the record again.
        let invite = || {
            ann.handle(&format!(
                r#"{{"op":"invite","conversation":"{id}","account":"{:032x}"}}"#,
                2
            ))
        };
        assert_eq!(op(&invite()), "invite");
        let conv: ConvId = id.parse().expect("id");
        let first = store.group(&conv).expect("read").expect("there");
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(op(&invite()), "invite");
        assert_eq!(store.group(&conv).expect("read").expect("there"), first);
        // In a room too.
        let ed = editor(&chat, 9);
        let room = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let mute = ed.handle(&format!(
            r#"{{"op":"room_mute","room":"{room}","account":"{:032x}"}}"#,
            404
        ));
        assert_eq!(code(&mute), "chat.cannot_write");
    }

    #[test]
    fn presence_is_paid_for_by_whoever_moves() {
        let chat = chat(ChatSettings {
            rate: 1,
            burst: 3,
            rooms: RoomSettings {
                presence: 1,
                ..RoomSettings::default()
            },
            ..ChatSettings::default()
        });
        let ed = editor(&chat, 1);
        let rooms: Vec<String> = (0..4)
            .map(|n| id_of(&ed.handle(&format!(r#"{{"op":"create_room","name":"R{n}"}}"#))))
            .collect();
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        bob.handle(&format!(r#"{{"op":"enter","room":"{}"}}"#, rooms[0]));
        // Entering costs a send: three, then the account must wait.
        for r in &rooms[..3] {
            assert_eq!(
                op(&ann.handle(&format!(r#"{{"op":"enter","room":"{r}"}}"#))),
                "room"
            );
        }
        let slow = ann.handle(&format!(r#"{{"op":"enter","room":"{}"}}"#, rooms[3]));
        assert_eq!(code(&slow), "chat.slow_down", "{slow}");
        // The presence budget is spent; messages have their own.
        let sent = bob.handle(&format!(
            r#"{{"op":"send","conversation":"{}","body":[{{"text":"hi"}}]}}"#,
            rooms[0]
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
    }

    #[test]
    fn whoever_may_no_longer_enter_is_put_out() {
        let chat = chat(ChatSettings::default());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let mo = member(&chat, 3);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        ann.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        assert!(who_has(ed_in(&ed, &id), &id, 2));
        // The room is raised to editors: Ann is put out.
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","role":"editor"}}"#
        ));
        assert!(!who_has(&ed, &id, 2), "a member is out of an editors' room");
        // A private room: a moderator not on its list is out once demoted.
        let secret = id_of(&ed.handle(r#"{"op":"create_room","name":"S","access":"private"}"#));
        ed.handle(&format!(
            r#"{{"op":"room_role","room":"{secret}","account":"{:032x}","role":"moderator"}}"#,
            3
        ));
        assert_eq!(
            op(&mo.handle(&format!(r#"{{"op":"enter","room":"{secret}"}}"#))),
            "room"
        );
        ed.handle(&format!(r#"{{"op":"enter","room":"{secret}"}}"#));
        ed.handle(&format!(
            r#"{{"op":"room_role","room":"{secret}","account":"{:032x}","role":"member"}}"#,
            3
        ));
        assert!(!who_has(&ed, &secret, 3), "the demoted moderator is out");
    }

    /// `ed`, entered in room `id` (to read its people).
    fn ed_in<'a>(ed: &'a ChatConn, id: &str) -> &'a ChatConn {
        ed.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        ed
    }

    #[test]
    fn room_settings_keep_to_each_ones_rights() {
        let chat = chat(ChatSettings::default());
        let ann = member(&chat, 1);
        let ed = editor(&chat, 2);
        let site = admin(&chat, 3);
        // A member's unlisted room may not be made public.
        let hidden = id_of(&ann.handle(r#"{"op":"create_room","name":"H","access":"unlisted"}"#));
        assert_eq!(
            code(&ann.handle(&format!(
                r#"{{"op":"room_settings","room":"{hidden}","access":"public"}}"#
            ))),
            "chat.not_allowed"
        );
        // Site staff set the topic, slow mode and words, nothing else.
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby","persistent":false}"#));
        for frame in [
            r#""persistent":true"#,
            r#""access":"unlisted""#,
            r#""role":"admin""#,
            r#""name":"Mine""#,
        ] {
            let e = site.handle(&format!(
                r#"{{"op":"room_settings","room":"{lobby}",{frame}}}"#
            ));
            assert_eq!(code(&e), "chat.not_allowed", "{frame}: {e}");
        }
        assert_eq!(
            op(&site.handle(&format!(
                r#"{{"op":"room_settings","room":"{lobby}","topic":"Be kind","slow":5}}"#
            ))),
            "room"
        );
    }

    #[test]
    fn a_banned_moderator_stays_out() {
        let chat = chat(ChatSettings::default());
        let ed = editor(&chat, 1);
        let mo = member(&chat, 2);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        ed.handle(&format!(
            r#"{{"op":"room_role","room":"{id}","account":"{:032x}","role":"moderator"}}"#,
            2
        ));
        assert_eq!(
            op(&ed.handle(&format!(
                r#"{{"op":"room_ban","room":"{id}","account":"{:032x}"}}"#,
                2
            ))),
            "banned"
        );
        assert_eq!(
            code(&mo.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
            "chat.not_a_member"
        );
        let record = ed.handle(&format!(r#"{{"op":"room","room":"{id}"}}"#));
        assert!(
            !record.contains(&format!("{:032x}", 2)),
            "no longer a moderator: {record}"
        );
    }

    #[test]
    fn rooms_are_capped_per_account_and_the_site_cap_is_for_public_ones() {
        let chat = chat(ChatSettings {
            rooms: RoomSettings {
                max: 1,
                max_per_account: 2,
                ..RoomSettings::default()
            },
            ..ChatSettings::default()
        });
        let ed = editor(&chat, 1);
        let other = editor(&chat, 2);
        assert_eq!(op(&ed.handle(r#"{"op":"create_room","name":"A"}"#)), "room");
        assert_eq!(
            code(&other.handle(r#"{"op":"create_room","name":"B"}"#)),
            "chat.full"
        );
        assert_eq!(
            op(&other.handle(r#"{"op":"create_room","name":"B","access":"private"}"#)),
            "room"
        );
        assert_eq!(
            op(&ed.handle(r#"{"op":"create_room","name":"C","access":"unlisted"}"#)),
            "room"
        );
        assert_eq!(
            code(&ed.handle(r#"{"op":"create_room","name":"D","access":"private"}"#)),
            "chat.quota"
        );
    }

    #[test]
    fn blocks_hold_in_rooms_and_one_connection_is_in_few_rooms() {
        let chat = chat(ChatSettings {
            rooms: RoomSettings {
                max_per_account: 50,
                ..RoomSettings::default()
            },
            ..ChatSettings::default()
        });
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let bob = member(&chat, 3);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        for c in [&ann, &bob] {
            c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        }
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"from ann"}}]}}"#
        ));
        bob.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":true}}"#,
            2
        ));
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(
            texts(&page).is_empty(),
            "the blocked author is not shown: {page}"
        );
        // At most ten rooms on one connection.
        let many: Vec<String> = (0..room::ROOMS_PER_CONNECTION + 1)
            .map(|n| id_of(&ed.handle(&format!(r#"{{"op":"create_room","name":"R{n}"}}"#))))
            .collect();
        let walker = member(&chat, 4);
        let mut answers = Vec::new();
        for r in &many {
            answers.push(code(
                &walker.handle(&format!(r#"{{"op":"enter","room":"{r}"}}"#)),
            ));
        }
        assert_eq!(
            answers.last().map(String::as_str),
            Some("chat.quota"),
            "{answers:?}"
        );
    }

    #[test]
    fn one_answer_for_what_one_may_not_see() {
        let chat = chat(ChatSettings::default());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let secret = id_of(&ed.handle(r#"{"op":"create_room","name":"S","access":"private"}"#));
        let made_up = format!("{:032x}", 12345);
        let answers: Vec<String> = [
            format!(r#"{{"op":"enter","room":"{secret}"}}"#),
            format!(r#"{{"op":"enter","room":"{made_up}"}}"#),
            format!(r#"{{"op":"history","conversation":"{secret}"}}"#),
            format!(r#"{{"op":"history","conversation":"{made_up}"}}"#),
        ]
        .iter()
        .map(|f| ann.handle(f))
        .collect();
        assert!(answers.iter().all(|a| a == &answers[0]), "{answers:?}");
        assert_eq!(code(&answers[0]), "chat.not_a_member");
    }

    #[test]
    fn the_filter_sees_words_across_spans_and_costs_a_send() {
        let chat = chat(ChatSettings {
            rate: 1,
            burst: 3,
            rooms: RoomSettings {
                filter: vec!["darn".to_owned()],
                ..RoomSettings::default()
            },
            ..ChatSettings::default()
        });
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        ann.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        let split = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"da"}},{{"text":"rn"}}]}}"#
        ));
        assert_eq!(code(&split), "chat.filtered");
        // Refused, it still cost a send: one left, then wait.
        let clean = |t: &str| {
            ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
            ))
        };
        assert_eq!(op(&clean("hi")), "sent");
        assert_eq!(code(&clean("hi")), "chat.slow_down");
    }

    /// Waits up to two seconds for `cond`.
    fn soon(mut cond: impl FnMut() -> bool) -> bool {
        let t = std::time::Instant::now();
        while t.elapsed() < std::time::Duration::from_secs(2) {
            if cond() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        cond()
    }

    #[test]
    fn retention_follows_a_change_at_once() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(
            store.clone(),
            Arc::new(Everyone),
            "users",
            ChatSettings::default(),
        );
        let ed = editor(&chat, 1);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let conv: ConvId = id.parse().expect("id");
        ed.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        for n in 0..6 {
            ed.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"m{n}"}}]}}"#
            ));
        }
        // Keep two: the first four go now, not one per message to come.
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","keep":2}}"#
        ));
        assert!(soon(|| (1..=4).all(|n| store
            .message(&conv, n)
            .ok()
            .flatten()
            .is_none())));
        assert!(store.message(&conv, 6).expect("read").is_some());
        // Ephemeral: what was kept goes, and never comes back.
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","persistent":false}}"#
        ));
        assert!(soon(|| store.message(&conv, 6).ok().flatten().is_none()));
        ed.handle(&format!(
            r#"{{"op":"room_settings","room":"{id}","persistent":true}}"#
        ));
        let page = ed.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(texts(&page).is_empty(), "{page}");
        // A group's last member out: its messages and marks go.
        let ann = member(&chat, 2);
        let group = id_of(&ann.handle(r#"{"op":"create","name":"G"}"#));
        let gid: ConvId = group.parse().expect("id");
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{group}","body":[{{"text":"hi"}}]}}"#
        ));
        assert_eq!(store.read_marker(&gid, 2).expect("read"), 1);
        ann.handle(&format!(r#"{{"op":"leave","conversation":"{group}"}}"#));
        assert!(soon(|| store.message(&gid, 1).ok().flatten().is_none()
            && store.read_marker(&gid, 2).ok() == Some(0)));
    }

    #[test]
    fn an_invite_lapses_with_whoever_made_it() {
        let Group3 {
            id, ann, bob, chat, ..
        } = team(ChatSettings::default());
        ann.handle(&format!(
            r#"{{"op":"role","conversation":"{id}","account":"{:032x}","role":"moderator"}}"#,
            2
        ));
        let dan = member(&chat, 4);
        assert_eq!(
            op(&bob.handle(&format!(
                r#"{{"op":"invite","conversation":"{id}","account":"{:032x}"}}"#,
                4
            ))),
            "invite"
        );
        // Bob is demoted: his invite no longer opens the door.
        ann.handle(&format!(
            r#"{{"op":"role","conversation":"{id}","account":"{:032x}","role":"member"}}"#,
            2
        ));
        assert!(!dan.handle(r#"{"op":"invites"}"#).contains(&id));
        assert_eq!(
            code(&dan.handle(&format!(r#"{{"op":"join","conversation":"{id}"}}"#))),
            "chat.not_invited"
        );
    }

    fn edit_frame(id: &str, n: u64, text: &str) -> String {
        format!(
            r#"{{"op":"edit","conversation":"{id}","number":{n},"nonce":"e","body":[{{"text":"{text}"}}]}}"#
        )
    }

    fn delete_frame(id: &str, n: u64) -> String {
        format!(r#"{{"op":"delete","conversation":"{id}","number":{n}}}"#)
    }

    #[test]
    fn an_author_edits_within_the_window_and_deletes_to_a_tombstone() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        for t in ["one", "two"] {
            ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
            ));
        }
        let saved = ann.handle(&edit_frame(&id, 1, "one, fixed"));
        assert_eq!(op(&saved), "saved", "{saved}");
        assert_eq!(
            code(&bob.handle(&edit_frame(&id, 1, "mine now"))),
            "chat.not_yours"
        );
        assert_eq!(
            code(&ann.handle(&edit_frame(&id, 9, "x"))),
            "chat.no_message"
        );
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert_eq!(texts(&page), ["one, fixed", "two"]);
        assert!(page.contains("\"edited\":"), "the edited mark: {page}");
        // Bob may not delete Ann's message; Ann may, and it stays a
        // tombstone in its place.
        assert_eq!(code(&bob.handle(&delete_frame(&id, 2))), "chat.not_yours");
        assert_eq!(op(&ann.handle(&delete_frame(&id, 2))), "removed");
        assert_eq!(
            op(&ann.handle(&delete_frame(&id, 2))),
            "removed",
            "twice is fine"
        );
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(page.contains("\"deleted\":\"author\""), "{page}");
        assert!(!page.contains("\"two\""), "the text is gone: {page}");
        assert_eq!(
            code(&ann.handle(&edit_frame(&id, 2, "back"))),
            "chat.no_message"
        );
        // An old message is past the window; with edits off, none is.
        let old = Message {
            conversation: id.parse().expect("id"),
            number: 1,
            author: 1,
            at_ms: 1,
            body: vec![Span {
                text: "old".to_owned(),
                marks: 0,
                href: None,
                mention: None,
                file: None,
                from: None,
            }],
            edited_ms: 0,
            deleted_by: None,
            reactions: Vec::new(),
            thread: None,
            replies: 0,
            reply_ms: 0,
            poll: None,
        };
        assert!(chat.store.replace(&old).expect("replace"));
        assert_eq!(code(&ann.handle(&edit_frame(&id, 1, "x"))), "chat.too_late");
        let strict = super::tests::chat(ChatSettings {
            edit_minutes: 0,
            delete_minutes: 1,
            ..ChatSettings::default()
        });
        let ann2 = strict.connection(1, crate::site_nex::MEMBER);
        let id2 = id_of(&ann2.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann2.handle(&format!(
            r#"{{"op":"send","conversation":"{id2}","body":[{{"text":"x"}}]}}"#
        ));
        assert_eq!(
            code(&ann2.handle(&edit_frame(&id2, 1, "y"))),
            "chat.no_edits"
        );
        assert!(
            strict
                .store
                .replace(&Message {
                    conversation: id2.parse().expect("id"),
                    ..old
                })
                .expect("replace")
        );
        assert_eq!(code(&ann2.handle(&delete_frame(&id2, 1))), "chat.too_late");
    }

    #[test]
    fn a_blocked_author_cannot_edit_into_the_conversation() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
        ));
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        assert_eq!(
            code(&ann.handle(&edit_frame(&id, 1, "x"))),
            "chat.cannot_write"
        );
        assert_eq!(
            op(&ann.handle(&delete_frame(&id, 1))),
            "removed",
            "a delete still is"
        );
    }

    #[test]
    fn group_moderators_delete_any_message() {
        let g = team(ChatSettings::default());
        let id = g.id.clone();
        g.cara.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"spam"}}]}}"#
        ));
        assert_eq!(code(&g.bob.handle(&delete_frame(&id, 1))), "chat.not_yours");
        assert_eq!(
            code(&g.ann.handle(&edit_frame(&id, 1, "x"))),
            "chat.not_yours",
            "never edits"
        );
        assert_eq!(
            op(&g.ann.handle(&delete_frame(&id, 1))),
            "removed",
            "the owner may"
        );
        let page = g
            .bob
            .handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(page.contains("\"deleted\":\"moderator\""), "{page}");
    }

    #[test]
    fn room_moderators_delete_and_an_ephemeral_room_keeps_nothing_to_change() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let fleeting = id_of(&ed.handle(r#"{"op":"create_room","name":"Now","persistent":false}"#));
        for room in [&lobby, &fleeting] {
            bob.handle(&format!(r#"{{"op":"enter","room":"{room}"}}"#));
            let sent = bob.handle(&format!(
                r#"{{"op":"send","conversation":"{room}","body":[{{"text":"hello"}}]}}"#
            ));
            assert_eq!(op(&sent), "sent", "{sent}");
        }
        assert_eq!(
            op(&bob.handle(&edit_frame(&lobby, 1, "hello all"))),
            "saved"
        );
        assert_eq!(
            code(&bob.handle(&edit_frame(&fleeting, 1, "x"))),
            "chat.not_kept"
        );
        assert_eq!(
            code(&ed.handle(&delete_frame(&fleeting, 1))),
            "chat.not_kept"
        );
        assert_eq!(
            op(&ed.handle(&delete_frame(&lobby, 1))),
            "removed",
            "the owner moderates"
        );
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{lobby}"}}"#));
        assert!(page.contains("\"deleted\":\"moderator\""), "{page}");
    }

    fn react_frame(id: &str, n: u64, emoji: &str, on: bool) -> String {
        format!(
            r#"{{"op":"react","conversation":"{id}","number":{n},"emoji":"{emoji}","on":{on}}}"#
        )
    }

    #[test]
    fn reactions_toggle_per_account_and_show_whose_they_are() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
        ));
        let up = REACTIONS[0];
        let party = REACTIONS[5];
        assert_eq!(op(&ann.handle(&react_frame(&id, 1, up, true))), "reacted");
        assert_eq!(op(&bob.handle(&react_frame(&id, 1, up, true))), "reacted");
        assert_eq!(
            op(&bob.handle(&react_frame(&id, 1, up, true))),
            "reacted",
            "again is fine"
        );
        assert_eq!(
            op(&bob.handle(&react_frame(&id, 1, party, true))),
            "reacted"
        );
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        let r = field(&page, "messages")
            .and_then(|m| m.as_arr().and_then(|a| a.first().cloned()))
            .and_then(|m| m.get("reactions").cloned())
            .expect("reactions");
        let r = r.as_arr().expect("list");
        assert_eq!(r.len(), 2, "{page}");
        assert_eq!(r[0].get("count").and_then(Value::as_int), Some(2));
        assert_eq!(r[0].get("mine"), Some(&Value::Bool(true)));
        // Taking one off: Ann's thumb goes, Bob's stays.
        ann.handle(&react_frame(&id, 1, up, false));
        let page = ann.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(page.contains("\"count\":1}"), "not Ann's any more: {page}");
        for bad in [
            react_frame(&id, 1, "x", true),
            format!(r#"{{"op":"react","conversation":"{id}","number":1,"emoji":"{up}"}}"#),
        ] {
            assert_eq!(code(&ann.handle(&bad)), "chat.bad_reaction", "{bad}");
        }
        assert_eq!(
            code(&ann.handle(&react_frame(&id, 7, up, true))),
            "chat.no_message"
        );
        ann.handle(&delete_frame(&id, 1));
        let page = bob.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(
            !page.contains("reactions"),
            "a deleted message has none: {page}"
        );
        assert_eq!(
            code(&bob.handle(&react_frame(&id, 1, up, true))),
            "chat.no_message"
        );
        let eve = chat.connection(3, crate::site_nex::MEMBER);
        assert_eq!(
            code(&eve.handle(&react_frame(&id, 1, up, true))),
            "chat.not_a_member"
        );
    }

    /// The text of `points`, for emoji the tests build.
    fn chars(points: &[u32]) -> String {
        points.iter().copied().filter_map(char::from_u32).collect()
    }

    /// The first message's reactions in `conn`'s history of `id`.
    fn reactions_of(conn: &ChatConn, id: &str) -> Vec<Value> {
        let page = conn.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        field(&page, "messages")
            .and_then(|m| m.as_arr().and_then(|a| a.first().cloned()))
            .and_then(|m| m.get("reactions").cloned())
            .and_then(|r| r.as_arr().map(<[Value]>::to_vec))
            .unwrap_or_default()
    }

    /// Joins `who` (accounts 4 and up) to the team's group.
    fn join_team(t: &Group3, who: &[(u128, &ChatConn)]) {
        for (n, conn) in who {
            let inv = t.ann.handle(&format!(
                r#"{{"op":"invite","conversation":"{}","account":"{n:032x}"}}"#,
                t.id
            ));
            assert_eq!(op(&inv), "invite", "{inv}");
            assert_eq!(
                op(&conn.handle(&format!(r#"{{"op":"join","conversation":"{}"}}"#, t.id))),
                "group"
            );
        }
    }

    #[test]
    fn any_emoji_reacts_up_to_the_most_kinds_a_message_holds() {
        let t = team(ChatSettings {
            burst: 100,
            ..ChatSettings::default()
        });
        let dan = t.chat.connection(4, crate::site_nex::MEMBER);
        let eve = t.chat.connection(5, crate::site_nex::MEMBER);
        join_team(&t, &[(4, &dan), (5, &eve)]);
        let id = t.id.clone();
        t.ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
        ));
        let emoji = |i: u32| chars(&[0x1F600 + i]);
        // A family, joined: one emoji.
        let family = chars(&[0x1F468, 0x200D, 0x1F469, 0x200D, 0x1F467]);
        assert_eq!(
            op(&t.bob.handle(&react_frame(&id, 1, &family, true))),
            "reacted"
        );
        // Four people, five kinds each, fill the message.
        let mut i = 1;
        for (who, n) in [(&t.bob, 4), (&t.ann, 5), (&t.cara, 5), (&dan, 5)] {
            for _ in 0..n {
                assert_eq!(
                    op(&who.handle(&react_frame(&id, 1, &emoji(i), true))),
                    "reacted"
                );
                i += 1;
            }
        }
        // One more kind is refused; one more of a kind already there is not.
        assert_eq!(
            code(&eve.handle(&react_frame(&id, 1, &emoji(40), true))),
            "chat.reactions_full"
        );
        assert_eq!(
            op(&eve.handle(&react_frame(&id, 1, &family, true))),
            "reacted"
        );
        let r = reactions_of(&t.bob, &id);
        assert_eq!(r.len(), KINDS_MAX);
        assert_eq!(
            r[0].get("emoji").and_then(Value::as_str),
            Some(family.as_str()),
            "first given, first shown"
        );
        assert_eq!(r[0].get("count").and_then(Value::as_int), Some(2));
        // Taking one off makes room again.
        t.ann.handle(&react_frame(&id, 1, &emoji(5), false));
        assert_eq!(
            op(&eve.handle(&react_frame(&id, 1, &emoji(40), true))),
            "reacted"
        );
        // Text, two emoji, an emoji with text, or five people joined: refused.
        let two = format!("{}{}", emoji(2), emoji(3));
        let five = chars(&[
            0x1F468, 0x200D, 0x1F469, 0x200D, 0x1F467, 0x200D, 0x1F466, 0x200D, 0x1F466,
        ]);
        for bad in ["ok", "a", two.as_str(), "<b>", five.as_str()] {
            assert_eq!(
                code(&eve.handle(&react_frame(&id, 1, bad, true))),
                "chat.bad_reaction",
                "{bad}"
            );
        }
    }

    #[test]
    fn one_person_gives_a_message_a_few_reactions_at_most() {
        let chat = chat(ChatSettings {
            burst: 100,
            ..ChatSettings::default()
        });
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
        ));
        let emoji = |i: u32| chars(&[0x1F600 + i]);
        assert_eq!(
            op(&bob.handle(&react_frame(&id, 1, &emoji(9), true))),
            "reacted"
        );
        for i in 0..u32::try_from(MINE_MAX).expect("small") {
            assert_eq!(
                op(&ann.handle(&react_frame(&id, 1, &emoji(i), true))),
                "reacted"
            );
        }
        // Neither a new kind nor one someone else gave.
        for e in [emoji(20), emoji(9)] {
            assert_eq!(
                code(&ann.handle(&react_frame(&id, 1, &e, true))),
                "chat.reactions_mine_full",
                "{e}"
            );
        }
        // Again one already given changes nothing and is fine.
        assert_eq!(
            op(&ann.handle(&react_frame(&id, 1, &emoji(0), true))),
            "reacted"
        );
        // Someone else still can, and taking one off makes room.
        assert_eq!(
            op(&bob.handle(&react_frame(&id, 1, &emoji(20), true))),
            "reacted"
        );
        ann.handle(&react_frame(&id, 1, &emoji(0), false));
        assert_eq!(
            op(&ann.handle(&react_frame(&id, 1, &emoji(9), true))),
            "reacted"
        );
        assert_eq!(reactions_of(&ann, &id).len(), MINE_MAX + 1);
    }

    #[test]
    fn an_emoji_with_or_without_its_selector_is_one_reaction() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
        ));
        // The heart without its selector is the page's heart.
        let bare_heart = chars(&[0x2764]);
        let given = ann.handle(&react_frame(&id, 1, &bare_heart, true));
        assert_eq!(
            field(&given, "emoji").and_then(|v| v.as_str().map(str::to_owned)),
            Some(REACTIONS[1].to_owned()),
            "{given}"
        );
        assert_eq!(
            op(&bob.handle(&react_frame(&id, 1, REACTIONS[1], true))),
            "reacted"
        );
        // Another one keeps the form it was first given in.
        let smile = chars(&[0x263A, 0xFE0F]);
        let bare_smile = chars(&[0x263A]);
        assert_eq!(
            op(&ann.handle(&react_frame(&id, 1, &smile, true))),
            "reacted"
        );
        let again = bob.handle(&react_frame(&id, 1, &bare_smile, true));
        assert_eq!(
            field(&again, "emoji").and_then(|v| v.as_str().map(str::to_owned)),
            Some(smile.clone()),
            "{again}"
        );
        assert_eq!(field(&again, "count").and_then(|v| v.as_int()), Some(2));
        let r = reactions_of(&ann, &id);
        let shown: Vec<(Option<&str>, Option<i64>)> = r
            .iter()
            .map(|x| {
                (
                    x.get("emoji").and_then(Value::as_str),
                    x.get("count").and_then(Value::as_int),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                (Some(REACTIONS[1]), Some(2)),
                (Some(smile.as_str()), Some(2))
            ]
        );
        // Taken off in either form.
        ann.handle(&react_frame(&id, 1, &bare_smile, false));
        assert_eq!(
            reactions_of(&ann, &id)[1]
                .get("count")
                .and_then(Value::as_int),
            Some(1)
        );
    }

    #[test]
    fn a_reaction_keeps_a_sends_rules() {
        let chat = chat(ChatSettings {
            burst: 3,
            ..ChatSettings::default()
        });
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
        ));
        // A block, either way: none.
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        for who in [&ann, &bob] {
            assert_eq!(
                code(&who.handle(&react_frame(&id, 1, REACTIONS[0], true))),
                "chat.cannot_write"
            );
        }
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":false}"#);
        // Each costs a send, so the budget runs out; one that changes
        // nothing costs nothing, even then.
        let slowed = REACTIONS
            .iter()
            .position(|e| code(&bob.handle(&react_frame(&id, 1, e, true))) == "chat.slow_down")
            .expect("the budget runs out");
        assert!((1..=3).contains(&slowed), "after the burst of 3: {slowed}");
        assert_eq!(
            op(&bob.handle(&react_frame(&id, 1, REACTIONS[0], true))),
            "reacted"
        );
    }

    #[test]
    fn reaction_counts_go_out_in_batches() {
        // A batch an hour long: only the test sends it.
        let t = team(ChatSettings {
            poll_push_ms: 3_600_000,
            burst: 100,
            ..ChatSettings::default()
        });
        let id = t.id.clone();
        for text in ["one", "two"] {
            t.ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{text}"}}]}}"#
            ));
        }
        for who in [&t.ann, &t.bob, &t.cara] {
            for e in &REACTIONS[..3] {
                assert_eq!(op(&who.handle(&react_frame(&id, 1, e, true))), "reacted");
            }
        }
        assert_eq!(
            t.chat.reactions_due(),
            1,
            "many reactions, one message to tell about"
        );
        t.bob.handle(&react_frame(&id, 2, REACTIONS[0], true));
        assert_eq!(t.chat.reactions_due(), 2);
        assert_eq!(t.chat.push_reactions(), 2, "one push for each message");
        assert_eq!(t.chat.reactions_due(), 0);
        // One that changes nothing tells no one.
        t.bob.handle(&react_frame(&id, 2, REACTIONS[0], true));
        assert_eq!(t.chat.reactions_due(), 0);
        assert_eq!(t.chat.push_reactions(), 0, "nothing changed since");
    }

    #[test]
    fn a_removed_accounts_reactions_no_longer_count() {
        let directory = Arc::new(Vanishing(std::sync::atomic::AtomicBool::new(false)));
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::clone(&directory) as Arc<dyn Directory>,
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 2)));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"news"}}]}}"#
        ));
        ann.handle(&react_frame(&id, 1, REACTIONS[0], true));
        bob.handle(&react_frame(&id, 1, REACTIONS[0], true));
        bob.handle(&react_frame(&id, 1, REACTIONS[5], true));
        assert_eq!(reactions_of(&ann, &id).len(), 2);
        directory.0.store(true, Ordering::Relaxed);
        let r = reactions_of(&ann, &id);
        assert_eq!(r.len(), 1, "Bob's are gone with him");
        assert_eq!(r[0].get("count").and_then(Value::as_int), Some(1));
        // The next change writes them out for good.
        assert_eq!(
            op(&ann.handle(&react_frame(&id, 1, REACTIONS[2], true))),
            "reacted"
        );
        let conv: ConvId = id.parse().expect("id");
        let kept = chat.store.message(&conv, 1).expect("read").expect("kept");
        assert_eq!(
            kept.reactions,
            vec![
                (REACTIONS[0].to_owned(), vec![1]),
                (REACTIONS[2].to_owned(), vec![1])
            ]
        );
    }

    #[test]
    fn a_mention_is_at_and_a_name_with_its_account() {
        let v = |t: &str| crate::json::parse(t).expect("json");
        let ok = read_spans(
            &v(r#"[{"text":"hi "},{"text":"@Bob","marks":["mention"],"account":"00000000000000000000000000000002"}]"#),
            false,
            100,
        )
        .expect("a mention");
        assert_eq!(ok[1].mention, Some(2));
        assert_eq!(spans_from_json(&spans_json(&ok)), Some(ok));
        for (bad, why) in [
            (
                r#"[{"text":"@Bob","marks":["mention"]}]"#,
                "with its account",
            ),
            (
                r#"[{"text":"Bob","marks":["mention"],"account":"00000000000000000000000000000002"}]"#,
                "with its account",
            ),
            (
                r#"[{"text":"@Bob","marks":["mention"],"account":"zz000000000000000000000000000002"}]"#,
                "names an account",
            ),
            (
                r#"[{"text":"@Bob","account":"00000000000000000000000000000002"}]"#,
                "belongs to a mention",
            ),
            (
                r#"[{"text":"@Bob","marks":["mention","link"],"href":"https://a.example","account":"00000000000000000000000000000002"}]"#,
                "not a link",
            ),
        ] {
            let e = read_spans(&v(bad), false, 100).expect_err(bad);
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn a_room_mention_is_kept_until_the_room_is_read() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        ed.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        let sent = ed.handle(&format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"@Bob","marks":["mention"],"account":"{:032x}"}},{{"text":" look"}}]}}"#,
            2
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        // Bob was not in the room: the count waits for him.
        let summary = chat.mentions_summary(2).expect("mentioned");
        assert!(
            summary.contains(&lobby)
                && summary.contains("\"count\":1")
                && summary.contains("\"name\":\""),
            "{summary}"
        );
        assert!(chat.mentions_summary(1).is_none(), "never the writer");
        bob.handle(&format!(
            r#"{{"op":"read","conversation":"{lobby}","number":1}}"#
        ));
        assert!(chat.mentions_summary(2).is_none(), "read, so cleared");
        // Someone who blocked the writer is not told.
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        ed.handle(&format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"@Bob","marks":["mention"],"account":"{:032x}"}}]}}"#,
            2
        ));
        assert!(chat.mentions_summary(2).is_none(), "blocked");
    }

    #[test]
    fn an_invite_link_lets_people_in_until_it_runs_out_or_is_taken_back() {
        let chat = chat(room_settings());
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let cat = member(&chat, 3);
        let dan = member(&chat, 4);
        let secret =
            id_of(&ann.handle(r#"{"op":"create_room","name":"Secret","access":"private"}"#));
        let make = |c: &ChatConn, extra: &str| {
            c.handle(&format!(r#"{{"op":"room_link","room":"{secret}"{extra}}}"#))
        };
        let token = |made: &str| {
            field(made, "token")
                .and_then(|v| v.as_str().map(str::to_owned))
                .expect("a token")
        };
        let join = |c: &ChatConn, t: &str| {
            c.handle(&format!(
                r#"{{"op":"join_link","room":"{secret}","token":"{t}"}}"#
            ))
        };
        let enter = format!(r#"{{"op":"enter","room":"{secret}"}}"#);
        assert_eq!(code(&make(&bob, "")), "chat.not_a_member", "not his");
        assert_eq!(code(&make(&ann, r#","hours":0"#)), "chat.bad_link");
        assert_eq!(code(&make(&ann, r#","hours":721"#)), "chat.bad_link");
        assert_eq!(code(&make(&ann, r#","uses":1001"#)), "chat.bad_link");
        // One use: Bob gets in, Cat does not.
        let once = make(&ann, r#","hours":1,"uses":1"#);
        assert_eq!(op(&once), "room_link", "{once}");
        let once = token(&once);
        assert_eq!(code(&bob.handle(&enter)), "chat.not_a_member");
        let joined = join(&bob, &once);
        assert_eq!(op(&joined), "link_joined", "{joined}");
        assert!(joined.contains(r#""name":"Secret""#), "{joined}");
        assert_eq!(op(&bob.handle(&enter)), "room");
        assert_eq!(op(&join(&bob, &once)), "link_joined", "already in");
        assert_eq!(code(&join(&cat, &once)), "chat.bad_link", "used up");
        // The room keeps only the hash.
        let kept = chat
            .room(&secret.parse().expect("id"))
            .expect("room")
            .expect("kept");
        assert!(kept.links.is_empty(), "a spent link goes");
        // Any number of uses until taken back; a wrong token is refused.
        let many = make(&ann, "");
        let many_token = token(&many);
        assert!(!kept.to_json().contains(&many_token));
        let link_id = crate::json::parse(&many)
            .ok()
            .and_then(|v| v.get("link")?.get("id")?.as_str().map(str::to_owned))
            .expect("link id");
        assert_eq!(code(&join(&cat, &"0".repeat(32))), "chat.bad_link");
        assert_eq!(code(&join(&cat, "short")), "chat.bad_link");
        assert_eq!(op(&join(&cat, &many_token)), "link_joined");
        let listed = ann.handle(&format!(r#"{{"op":"room_links","room":"{secret}"}}"#));
        assert!(
            listed.contains(&link_id) && listed.contains(r#""used":1"#),
            "{listed}"
        );
        assert_eq!(
            code(&cat.handle(&format!(r#"{{"op":"room_links","room":"{secret}"}}"#))),
            "chat.not_allowed",
            "only who keeps the room"
        );
        let back = ann.handle(&format!(
            r#"{{"op":"room_unlink","room":"{secret}","link":"{link_id}"}}"#
        ));
        assert_eq!(op(&back), "room_unlink", "{back}");
        assert_eq!(
            code(&join(&dan, &many_token)),
            "chat.bad_link",
            "taken back"
        );
        // A banned person is refused even with a good link.
        let fresh = token(&make(&ann, ""));
        ann.handle(&format!(
            r#"{{"op":"room_ban","room":"{secret}","account":"{:032x}"}}"#,
            4
        ));
        assert_eq!(code(&join(&dan, &fresh)), "chat.banned");
        // A room anyone may enter has no links.
        let open = id_of(&ann.handle(r#"{"op":"create_room","name":"Open","access":"unlisted"}"#));
        assert_eq!(
            code(&ann.handle(&format!(r#"{{"op":"room_link","room":"{open}"}}"#))),
            "chat.bad_room"
        );
        // At most twenty at once.
        for _ in 1..links::LINKS_MAX {
            assert_eq!(op(&make(&ann, "")), "room_link");
        }
        assert_eq!(code(&make(&ann, "")), "chat.full");
    }

    #[test]
    fn push_subscriptions_are_kept_per_account_on_known_services_only() {
        struct Key;
        impl push::PushKey for Key {
            fn public_key(&self) -> String {
                "BKey".to_owned()
            }
            fn sign(&self, _: &[u8]) -> Option<[u8; 64]> {
                Some([7; 64])
            }
        }
        let chat = chat(room_settings());
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let on =
            |c: &ChatConn, e: &str| c.handle(&format!(r#"{{"op":"push_on","endpoint":"{e}"}}"#));
        let fcm = "https://fcm.googleapis.com/fcm/send/ann-1";
        // Off until the site has a key.
        assert!(ann.handle(r#"{"op":"push_key"}"#).contains("chat.no_push"));
        assert!(on(&ann, fcm).contains("chat.no_push"));
        chat.use_push(Arc::new(Key));
        assert!(
            ann.handle(r#"{"op":"push_key"}"#)
                .contains(r#""key":"BKey""#)
        );
        for bad in [
            "https://evil.test/x",
            "http://fcm.googleapis.com/x",
            "https://fcm.googleapis.com:444/x",
        ] {
            assert!(on(&ann, bad).contains("chat.bad_endpoint"), "{bad}");
        }
        assert_eq!(op(&on(&ann, fcm)), "push_on");
        assert_eq!(op(&on(&ann, fcm)), "push_on", "twice is once");
        assert_eq!(chat.push_subs(1).expect("subs").len(), 1);
        assert!(
            chat.push_subs(2).expect("subs").is_empty(),
            "bob's are his own"
        );
        assert!(!bob.handle(r#"{"op":"push_list"}"#).contains("ann-1"));
        // Past the most, the oldest goes.
        for n in 2..=(push::PUSH_MAX + 1) {
            assert_eq!(
                op(&on(
                    &ann,
                    &format!("https://fcm.googleapis.com/fcm/send/ann-{n}")
                )),
                "push_on"
            );
        }
        let subs = chat.push_subs(1).expect("subs");
        assert_eq!(subs.len(), push::PUSH_MAX);
        assert!(!subs.iter().any(|p| p.endpoint == fcm), "the oldest went");
        let listed = ann.handle(r#"{"op":"push_list"}"#);
        assert!(
            listed.contains("ann-11") && !listed.contains("ann-1\""),
            "{listed}"
        );
        let off = ann
            .handle(r#"{"op":"push_off","endpoint":"https://fcm.googleapis.com/fcm/send/ann-11"}"#);
        assert_eq!(op(&off), "push_off", "{off}");
        assert_eq!(chat.push_subs(1).expect("subs").len(), push::PUSH_MAX - 1);
        chat.push_gone(1, "https://fcm.googleapis.com/fcm/send/ann-2")
            .expect("gone");
        assert_eq!(chat.push_subs(1).expect("subs").len(), push::PUSH_MAX - 2);
    }

    #[test]
    fn saved_messages_are_yours_alone_and_a_link_opens_only_for_who_can_read() {
        let chat = chat(room_settings());
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let cat = member(&chat, 3);
        let secret = id_of(&ann.handle(
            r#"{"op":"create_room","name":"Secret","access":"private","persistent":true}"#,
        ));
        ann.handle(&format!(r#"{{"op":"enter","room":"{secret}"}}"#));
        let say = |c: &ChatConn, conv: &str, t: &str| {
            let sent = c.handle(&format!(
                r#"{{"op":"send","conversation":"{conv}","body":[{{"text":"{t}"}}]}}"#
            ));
            field(&sent, "number")
                .and_then(|v| v.as_int())
                .unwrap_or_else(|| panic!("{sent}"))
        };
        let one = say(&ann, &secret, "first");
        let two = say(&ann, &secret, "second");
        let dm = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        let three = say(&bob, &dm, "from bob");
        let save = |c: &ChatConn, conv: &str, n: i64, on: bool| {
            c.handle(&format!(
                r#"{{"op":"save","conversation":"{conv}","number":{n},"on":{on}}}"#
            ))
        };
        let saved = save(&ann, &secret, one, true);
        assert!(
            saved.contains(r#""op":"save""#) && saved.contains(r#""on":true"#),
            "{saved}"
        );
        assert_eq!(op(&save(&ann, &secret, one, true)), "save", "twice is once");
        assert_eq!(op(&save(&ann, &dm, three, true)), "save");
        assert_eq!(code(&save(&ann, &secret, 99, true)), "chat.no_message");
        assert_eq!(code(&save(&ann, &secret, 0, true)), "chat.no_message");
        assert_eq!(
            code(&save(&cat, &secret, one, true)),
            "chat.not_a_member",
            "not his to read"
        );
        assert_eq!(code(&ann.handle(r#"{"op":"save"}"#)), "chat.bad_save");
        let list = ann.handle(r#"{"op":"saves"}"#);
        assert_eq!(op(&list), "saves", "{list}");
        assert!(
            list.contains("first") && list.contains("from bob") && !list.contains("second"),
            "{list}"
        );
        assert!(list.contains(r#""name":"Secret""#) && list.contains(r#""kind":"direct""#));
        assert!(
            !bob.handle(r#"{"op":"saves"}"#).contains("first"),
            "Ann's alone"
        );
        // A deleted message drops out of the list.
        ann.handle(&format!(
            r#"{{"op":"delete","conversation":"{secret}","number":{one}}}"#
        ));
        assert!(!ann.handle(r#"{"op":"saves"}"#).contains("first"));
        assert_eq!(code(&save(&ann, &secret, one, true)), "chat.no_message");
        // Taking one off always works.
        assert_eq!(op(&save(&ann, &secret, one, false)), "save");
        assert_eq!(op(&save(&ann, &dm, three, false)), "save");
        assert!(!ann.handle(r#"{"op":"saves"}"#).contains("from bob"));
        // A link to a message: only for who can read it.
        let locate = |c: &ChatConn, conv: &str, n: i64| {
            c.handle(&format!(
                r#"{{"op":"locate","conversation":"{conv}","number":{n}}}"#
            ))
        };
        let found = locate(&ann, &secret, two);
        assert_eq!(op(&found), "located", "{found}");
        assert!(
            found.contains("second") && found.contains(r#""kind":"room""#),
            "{found}"
        );
        assert_eq!(code(&locate(&cat, &secret, two)), "chat.not_a_member");
        assert_eq!(
            code(&locate(&ann, &secret, one)),
            "chat.no_message",
            "deleted"
        );
        assert_eq!(op(&locate(&bob, &dm, three)), "located");
        assert_eq!(code(&locate(&cat, &dm, three)), "chat.not_a_member");
        // The cap counts what is kept, readable or not.
        let dm_id: ConvId = dm.parse().expect("id");
        for k in 0..super::saved::SAVES_MAX as u64 {
            chat.store
                .set_saved(1, &dm_id, 1000 + k, 0, true)
                .expect("kept");
        }
        assert_eq!(code(&save(&ann, &secret, two, true)), "chat.full");
        chat.store
            .set_saved(1, &dm_id, 1000, 0, false)
            .expect("off");
        assert_eq!(op(&save(&ann, &secret, two, true)), "save");
        assert_eq!(op(&save(&ann, &secret, two, true)), "save", "already saved");
    }

    #[test]
    fn a_muted_person_still_talks_but_their_mentions_stay_quiet() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        for c in [&ed, &bob] {
            c.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        }
        let mute = |on: bool| {
            bob.handle(&format!(
                r#"{{"op":"hush","account":"{:032x}","on":{on}}}"#,
                1
            ))
        };
        let on = mute(true);
        assert!(
            on.contains(r#""op":"hushed""#) && on.contains(r#""on":true"#),
            "{on}"
        );
        assert_eq!(op(&mute(true)), "hushed", "twice is once");
        let first = bob.handle(r#"{"op":"conversations"}"#);
        assert!(
            first.contains(&format!(r#""hushed":["{:032x}"]"#, 1)),
            "{first}"
        );
        let mention = format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"@Bob","marks":["mention"],"account":"{:032x}"}}]}}"#,
            2
        );
        assert_eq!(op(&ed.handle(&mention)), "sent", "muting is not blocking");
        assert!(chat.mentions_summary(2).is_none(), "muted, so not told");
        // A DM still opens both ways: mute only quiets.
        let dm = bob.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 1));
        assert_eq!(op(&dm), "conversation", "{dm}");
        assert_eq!(op(&mute(false)), "hushed");
        assert_eq!(op(&ed.handle(&mention)), "sent");
        assert!(chat.mentions_summary(2).is_some(), "unmuted, so told");
        // Bad asks.
        assert_eq!(
            code(&bob.handle(&format!(
                r#"{{"op":"hush","account":"{:032x}","on":true}}"#,
                2
            ))),
            "chat.self"
        );
        assert_eq!(
            code(&bob.handle(r#"{"op":"hush","account":"nope","on":true}"#)),
            "chat.bad_hush"
        );
        assert_eq!(
            code(&bob.handle(r#"{"op":"hush","account":"00000000000000000000000000000001"}"#)),
            "chat.bad_hush"
        );
    }

    #[test]
    fn whoever_keeps_a_room_pins_and_everyone_reads_the_pins() {
        let chat = chat(ChatSettings {
            burst: 100,
            ..room_settings()
        });
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let carol = member(&chat, 3);
        let id = id_of(
            &ed.handle(r#"{"op":"create_room","name":"Pins","about":"What we \"pin\" here"}"#),
        );
        let enter = format!(r#"{{"op":"enter","room":"{id}"}}"#);
        for c in [&ed, &bob, &carol] {
            assert_eq!(op(&c.handle(&enter)), "room");
        }
        let say = |c: &ChatConn, t: &str| {
            c.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
            ))
        };
        for t in ["one", "two", "three"] {
            assert_eq!(op(&say(&ed, t)), "sent");
        }
        assert_eq!(op(&say(&bob, "four")), "sent");
        let pin = |c: &ChatConn, n: u64, on: bool| {
            c.handle(&format!(
                r#"{{"op":"pin","room":"{id}","number":{n},"on":{on}}}"#
            ))
        };
        assert_eq!(code(&pin(&bob, 1, true)), "chat.not_allowed", "a member");
        let pinned = pin(&ed, 1, true);
        assert_eq!(op(&pinned), "pinned", "{pinned}");
        assert_eq!(op(&pin(&ed, 4, true)), "pinned");
        assert_eq!(op(&pin(&ed, 4, true)), "pinned", "twice is once");
        assert_eq!(code(&pin(&ed, 99, true)), "chat.no_message");
        // Anyone in the room reads them, the latest pinned first, and the
        // room says which they are and what it is about.
        let pins = format!(r#"{{"op":"pins","room":"{id}"}}"#);
        let read = bob.handle(&pins);
        assert_eq!(items(&read), 2, "{read}");
        assert!(read.find("four") < read.find("one"), "{read}");
        let room = bob.handle(&enter);
        assert!(
            room.contains(r#""pins":[1,4]"#) && room.contains(r#""about":"What we \"pin\" here""#),
            "{room}"
        );
        // Someone who blocked the author doesn't see the message.
        carol.handle(r#"{"op":"block","account":"00000000000000000000000000000002","on":true}"#);
        assert_eq!(items(&carol.handle(&pins)), 1);
        // A deleted message is left out and can't be pinned.
        assert_eq!(op(&ed.handle(&delete_frame(&id, 1))), "removed");
        assert_eq!(items(&bob.handle(&pins)), 1);
        assert_eq!(code(&pin(&ed, 1, true)), "chat.no_message");
        assert_eq!(op(&pin(&ed, 4, false)), "pinned");
        assert_eq!(items(&bob.handle(&pins)), 0);
        // At most 25 at once.
        for n in 0..26 {
            assert_eq!(op(&say(&ed, &format!("m{n}"))), "sent");
        }
        for n in 5..30 {
            assert_eq!(op(&pin(&ed, n, true)), "pinned", "{n}");
        }
        assert_eq!(code(&pin(&ed, 30, true)), "chat.full");
        // A room that keeps nothing has nothing to pin.
        let passing =
            id_of(&ed.handle(r#"{"op":"create_room","name":"Passing","persistent":false}"#));
        assert_eq!(
            code(&ed.handle(&format!(r#"{{"op":"pin","room":"{passing}","number":1}}"#))),
            "chat.not_kept"
        );
    }

    #[test]
    fn a_rooms_description_is_set_by_whoever_keeps_it() {
        let chat = chat(room_settings());
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(r#"{"op":"create_room","name":"Mine","access":"unlisted"}"#));
        let set = |c: &ChatConn, about: &str| {
            c.handle(&format!(
                r#"{{"op":"room_settings","room":"{id}","about":"{about}"}}"#
            ))
        };
        assert!(!code(&set(&bob, "not mine")).is_empty(), "a member");
        let done = set(&ann, "Rules: be kind.");
        assert!(code(&done).is_empty(), "{done}");
        let room = bob.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
        assert!(room.contains(r#""about":"Rules: be kind.""#), "{room}");
        assert!(!code(&set(&ann, &"x".repeat(1001))).is_empty(), "too long");
    }

    #[test]
    fn at_room_and_at_here_call_on_everyone_only_from_whoever_keeps_the_room() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let _carol = member(&chat, 3);
        let dan = member(&chat, 4);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Team","access":"private"}"#));
        for n in 2..=4u128 {
            let invited = ed.handle(&format!(
                r#"{{"op":"room_invite","room":"{id}","account":"{n:032x}"}}"#
            ));
            assert_eq!(op(&invited), "room_invite", "{invited}");
        }
        let enter = format!(r#"{{"op":"enter","room":"{id}"}}"#);
        for c in [&ed, &bob, &dan] {
            assert_eq!(op(&c.handle(&enter)), "room");
        }
        // Carol stays away; Dan blocked the keeper.
        dan.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        let say = |c: &ChatConn, t: &str| {
            let sent = c.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{t}"}}]}}"#
            ));
            assert_eq!(op(&sent), "sent", "{sent}");
        };
        let count = |n: u128| {
            chat.mentions_summary(n)
                .and_then(|s| {
                    field(&s, "items")?
                        .as_arr()?
                        .first()?
                        .get("count")?
                        .as_int()
                })
                .unwrap_or(0)
        };
        // From someone who doesn't keep the room, it's only words.
        say(&bob, "@room look");
        assert_eq!((count(1), count(3), count(4)), (0, 0, 0));
        // Not a word of its own: nobody is called.
        say(&ed, "mail x@here.test or ask @roomy");
        assert_eq!(count(2), 0);
        // `@here` calls whoever is in the room, never across a block.
        say(&ed, "@HERE: standup");
        assert_eq!((count(2), count(3), count(4)), (1, 0, 0));
        // At most once a minute a room.
        say(&ed, "@room again");
        assert_eq!((count(2), count(3)), (1, 0), "too soon");
        lock(&chat.everyone_at).clear();
        // `@room` also calls the list, whoever is away.
        say(&ed, "@room, release day");
        assert_eq!((count(1), count(2), count(3), count(4)), (0, 2, 1, 0));
    }

    #[test]
    fn a_photo_sent_in_chat_goes_without_where_it_was_taken() {
        use files::{FileKind, FileSettings};
        let chat = chat(ChatSettings {
            files: FileSettings {
                max_bytes: 1024,
                quota_bytes: 2048,
                types: vec![FileKind::Image, FileKind::Text],
            },
            ..ChatSettings::default()
        });
        let m = crate::site_nex::MEMBER;
        let ann = member(&chat, 1);
        let _bob = member(&chat, 2);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        let up = |who: u128, name: &str, bytes: &[u8]| chat.upload(who, m, &id, name, bytes);
        // A photo is kept without its EXIF (where it was taken); text is
        // kept as it was sent.
        let mut photo = vec![0xFF, 0xD8, 0xFF, 0xE1, 0, 26];
        photo.extend_from_slice(b"Exif\0\0GPS 51.5N 0.1W ...");
        photo.extend_from_slice(&[0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x12, 0x34, 0xFF, 0xD9]);
        let pic = up(1, "me.jpg", &photo).expect("taken");
        let mut kept = Vec::new();
        std::io::Read::read_to_end(
            &mut chat
                .download(1, m, pic.id)
                .expect("store")
                .expect("there")
                .body,
            &mut kept,
        )
        .expect("read");
        assert_eq!(
            kept,
            [
                0xFF, 0xD8, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x12, 0x34, 0xFF, 0xD9
            ]
        );
        assert_eq!(pic.size, 16);
        let note = up(1, "a.txt", b"Exif GPS as text").expect("taken");
        assert_eq!(note.size, 16, "anything else is kept as it was sent");
    }

    #[test]
    fn files_go_only_where_they_were_sent_and_go_with_their_message() {
        use files::{FileKind, FileSettings, Refused};
        let chat = chat(ChatSettings {
            files: FileSettings {
                max_bytes: 1024,
                quota_bytes: 2048,
                types: vec![FileKind::Image, FileKind::Text],
            },
            ..ChatSettings::default()
        });
        let m = crate::site_nex::MEMBER;
        let ann = member(&chat, 1);
        let _bob = member(&chat, 2);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        let up = |who: u128, name: &str, bytes: &[u8]| chat.upload(who, m, &id, name, bytes);
        let f = up(1, "../notes.txt", b"hi there").expect("taken");
        assert_eq!((f.name.as_str(), f.size), ("notes.txt", 8));
        assert_eq!(
            up(3, "x.txt", b"hi"),
            Err(Refused::Conversation),
            "not hers"
        );
        assert_eq!(up(1, "a.exe", b"MZ\x90\x00"), Err(Refused::Type));
        assert_eq!(
            up(1, "a.pdf", b"%PDF-1.7"),
            Err(Refused::Type),
            "not allowed here"
        );
        assert_eq!(up(1, "big.txt", &[b'a'; 1025]), Err(Refused::Size));
        assert_eq!(up(1, "empty.txt", b""), Err(Refused::Size));
        // Sent as a span; only by who uploaded it, only where.
        let span = format!(
            r#"[{{"text":"notes.txt","marks":["file"],"file":"{:032x}"}}]"#,
            f.id
        );
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":{span}}}"#
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        let bob = member(&chat, 2);
        let stolen = bob.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":{span}}}"#
        ));
        assert_eq!(code(&stolen), "chat.bad_file", "{stolen}");
        let bad = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"x","marks":["file","bold"],"file":"{:032x}"}}]}}"#,
            f.id
        ));
        assert_eq!(code(&bad), "chat.bad_body", "{bad}");
        // Read by whoever may read the conversation, never across a block.
        assert!(chat.download(2, m, f.id).expect("store").is_some());
        assert!(chat.download(3, m, f.id).expect("store").is_none());
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        assert!(
            chat.download(2, m, f.id).expect("store").is_none(),
            "blocked"
        );
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":false}"#);
        // The quota counts what is kept.
        assert!(up(1, "one.txt", &[b'a'; 1000]).is_ok());
        assert!(up(1, "two.txt", &[b'b'; 1000]).is_ok());
        assert_eq!(up(1, "three.txt", &[b'c'; 100]), Err(Refused::Quota));
        // Deleting the message deletes its file and gives its room back.
        let gone = ann.handle(&format!(
            r#"{{"op":"delete","conversation":"{id}","number":1}}"#
        ));
        assert_eq!(op(&gone), "removed", "{gone}");
        assert!(chat.download(1, m, f.id).expect("store").is_none());
        assert_eq!(chat.store.files_used(1).expect("store"), 2000);
    }

    #[test]
    fn file_bytes_live_in_the_blob_store_counted_and_swept() {
        use crate::blob::{BlobId, BlobStore, PlainBlobs};
        use files::{FileKind, FileSettings};
        let dir = std::env::temp_dir().join(format!("wasp-chat-blobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blobs: Arc<dyn BlobStore> = Arc::new(PlainBlobs::open(&dir).expect("blobs"));
        let chat = chat(ChatSettings {
            files: FileSettings {
                max_bytes: 4096,
                quota_bytes: 1 << 20,
                types: vec![FileKind::Text],
            },
            ..ChatSettings::default()
        });
        let m = crate::site_nex::MEMBER;
        let ann = member(&chat, 1);
        let _bob = member(&chat, 2);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));

        // A file from before the blob store, its bytes beside its record.
        let old = chat
            .upload(1, m, &id, "old.txt", b"kept the old way")
            .expect("old");
        assert_eq!(old.blob, None);
        chat.use_blobs(blobs.clone());
        // Read once: it moves, and reads the same after.
        let read = |d: files::Download| {
            let mut out = Vec::new();
            let mut body = d.body;
            std::io::Read::read_to_end(&mut body, &mut out).expect("read");
            out
        };
        let bytes = read(chat.download(2, m, old.id).expect("store").expect("there"));
        assert_eq!(bytes, b"kept the old way");
        let moved = chat.store.file(old.id).expect("store").expect("record");
        let old_blob = moved.blob.expect("moved to the blob store");
        assert_eq!(
            chat.store.file_bytes(old.id).expect("store"),
            Some(Vec::new())
        );
        assert_eq!(chat.store.blob_refs(&old_blob).expect("refs"), 1);
        let again = read(chat.download(2, m, old.id).expect("store").expect("there"));
        assert_eq!(again, b"kept the old way");

        // The same bytes twice: one blob, counted twice.
        let one = chat.upload(1, m, &id, "a.txt", b"same bytes").expect("one");
        let two = chat.upload(1, m, &id, "b.txt", b"same bytes").expect("two");
        let blob = one.blob.expect("a blob");
        assert_eq!(two.blob, Some(blob));
        assert_eq!(blob, BlobId::of(b"same bytes"));
        assert_eq!(chat.store.blob_refs(&blob).expect("refs"), 2);
        assert_eq!(blobs.list().expect("list").len(), 2);

        // Each message deleted gives one back; at none the blob waits for
        // the sweep, which takes it only after the hour.
        let send = |name: &str, f: u128| {
            let sent = ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{name}","marks":["file"],"file":"{f:032x}"}}]}}"#
            ));
            assert_eq!(op(&sent), "sent", "{sent}");
            field(&sent, "number")
                .and_then(|n| n.as_int())
                .expect("number")
        };
        let n1 = send("a.txt", one.id);
        let n2 = send("b.txt", two.id);
        let delete = |n: i64| {
            let gone = ann.handle(&format!(
                r#"{{"op":"delete","conversation":"{id}","number":{n}}}"#
            ));
            assert_eq!(op(&gone), "removed", "{gone}");
        };
        delete(n1);
        assert_eq!(chat.store.blob_refs(&blob).expect("refs"), 1);
        assert!(chat.download(2, m, two.id).expect("store").is_some());
        delete(n2);
        assert_eq!(chat.store.blob_refs(&blob).expect("refs"), 0);
        chat.last_sweep.store(0, Ordering::Relaxed);
        chat.sweep_blobs();
        assert!(blobs.exists(&blob).expect("exists"), "kept for the hour");
        // An hour on (the mark set back), the sweep takes it.
        chat.store.set_blob_refs(&blob, 0, 1).expect("refs");
        chat.last_sweep.store(0, Ordering::Relaxed);
        chat.sweep_blobs();
        assert!(!blobs.exists(&blob).expect("exists"), "swept");
        assert!(chat.store.unreferenced_blobs().expect("list").is_empty());
        assert!(blobs.exists(&old_blob).expect("exists"), "still sent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_in_purged_messages_are_let_go_for_the_sweep() {
        use crate::blob::{BlobStore, MemoryObjects, PlainBlobs};
        use files::{FileKind, FileSettings};
        let blobs: Arc<dyn BlobStore> =
            Arc::new(PlainBlobs::new(Arc::new(MemoryObjects::default())));
        let chat = chat(ChatSettings {
            files: FileSettings {
                max_bytes: 4096,
                quota_bytes: 1 << 20,
                types: vec![FileKind::Text],
            },
            ..ChatSettings::default()
        });
        chat.use_blobs(blobs.clone());
        let m = crate::site_nex::MEMBER;
        let ann = member(&chat, 1);
        let made = ann.handle(r#"{"op":"create","name":"Alone"}"#);
        assert_eq!(op(&made), "group", "{made}");
        let id = id_of(&made);
        let file = chat
            .upload(1, m, &id, "notes.txt", b"only mine")
            .expect("kept");
        let blob = file.blob.expect("a blob");
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"notes.txt","marks":["file"],"file":"{:032x}"}}]}}"#,
            file.id
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        assert_eq!(chat.store.files_used(1).expect("used"), 9);

        // The last one out: the group and its messages go, and the file
        // with them, its bytes left for the sweep.
        assert_eq!(
            op(&ann.handle(&format!(r#"{{"op":"leave","conversation":"{id}"}}"#))),
            "left"
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while chat.store.file(file.id).expect("store").is_some()
            && std::time::Instant::now() < until
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(chat.store.file(file.id).expect("store"), None);
        assert_eq!(chat.store.blob_refs(&blob).expect("refs"), 0);
        assert_eq!(chat.store.files_used(1).expect("used"), 0);
        chat.store.set_blob_refs(&blob, 0, 1).expect("refs");
        chat.last_sweep.store(0, Ordering::Relaxed);
        chat.sweep_blobs();
        assert!(!blobs.exists(&blob).expect("exists"), "swept");
    }

    #[test]
    fn search_finds_only_what_you_can_read_and_not_from_who_you_blocked() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let carol = member(&chat, 3);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        ed.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        ed.handle(&format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"Apple pie at noon"}}]}}"#
        ));
        let with_ed =
            id_of(&bob.handle(r#"{"op":"open","with":"00000000000000000000000000000001"}"#));
        bob.handle(&format!(
            r#"{{"op":"send","conversation":"{with_ed}","body":[{{"text":"apple juice?"}}]}}"#
        ));
        let carol_ed =
            id_of(&carol.handle(r#"{"op":"open","with":"00000000000000000000000000000001"}"#));
        carol.handle(&format!(
            r#"{{"op":"send","conversation":"{carol_ed}","body":[{{"text":"apple secret"}}]}}"#
        ));
        let found = |q: &str| bob.handle(&format!(r#"{{"op":"search","q":"{q}"}}"#));
        let f = found("APPLE");
        assert_eq!(op(&f), "found", "{f}");
        assert_eq!(f.matches("\"message\":").count(), 2, "{f}");
        assert!(
            f.contains("\"name\":\"Lobby\"") && f.contains("juice"),
            "{f}"
        );
        assert!(!f.contains("secret"), "never someone else's: {f}");
        assert!(f.contains("\"complete\":true"), "{f}");
        // The newest first.
        assert!(f.find("juice") < f.find("pie"), "{f}");
        // Someone you blocked is left out, in rooms and private alike.
        bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        let f = found("apple");
        assert_eq!(f.matches("\"message\":").count(), 1, "{f}");
        assert!(f.contains("juice"), "your own stays: {f}");
        // A deleted message is not found.
        bob.handle(&format!(
            r#"{{"op":"delete","conversation":"{with_ed}","number":1}}"#
        ));
        assert_eq!(found("apple").matches("\"message\":").count(), 0);
        // One conversation, and only one of yours.
        let f = bob.handle(&format!(
            r#"{{"op":"search","q":"apple","conversation":"{carol_ed}"}}"#
        ));
        assert_eq!(code(&f), "chat.not_a_member", "{f}");
        assert_eq!(code(&found("a")), "chat.bad_search");
    }

    fn reply_frame(id: &str, parent: u64, text: &str) -> String {
        format!(
            r#"{{"op":"send","conversation":"{id}","thread":{parent},"body":[{{"text":"{text}"}}]}}"#
        )
    }

    fn thread_frame(id: &str, parent: u64, rest: &str) -> String {
        format!(r#"{{"op":"thread","conversation":"{id}","parent":{parent}{rest}}}"#)
    }

    #[test]
    fn a_thread_pages_follows_and_counts_what_is_unread() {
        let chat = chat(ChatSettings::default());
        let ann = chat.connection(1, crate::site_nex::MEMBER);
        let bob = chat.connection(2, crate::site_nex::MEMBER);
        let id = id_of(&ann.handle(r#"{"op":"open","with":"00000000000000000000000000000002"}"#));
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"m1"}}]}}"#
        ));
        let sent = bob.handle(&reply_frame(&id, 1, "r1"));
        assert_eq!(op(&sent), "sent", "{sent}");
        let page = ann.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(
            page.contains(r#""number":1,"#)
                && page.contains(r#""replies":1,"reply_at":"#)
                && page.contains(r#""thread":1"#),
            "{page}"
        );
        // The parent's author follows; the writer has nothing unread.
        let summary = ann.threads_summary().expect("unread");
        assert!(
            summary.contains(&id) && summary.contains(r#""parent":1,"count":1,"last":2"#),
            "{summary}"
        );
        assert!(bob.threads_summary().is_none());
        // Opening it reads it.
        let open = ann.handle(&thread_frame(&id, 1, ""));
        assert!(
            open.contains("\"r1\"")
                && open.contains("\"m1\"")
                && open.contains(r#""following":true"#),
            "{open}"
        );
        assert!(ann.threads_summary().is_none());
        // A reply to a reply goes in the same thread.
        bob.handle(&reply_frame(&id, 2, "r2"));
        bob.handle(&reply_frame(&id, 1, "r3"));
        let page = ann.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(page.contains(r#""replies":3,"#), "{page}");
        assert!(
            ann.threads_summary()
                .expect("unread")
                .contains(r#""count":2,"last":4"#)
        );
        // Pages, newest first.
        let newest = ann.handle(&thread_frame(&id, 1, r#","limit":2"#));
        assert!(
            newest.contains("\"r2\"") && newest.contains("\"r3\"") && !newest.contains("\"r1\""),
            "{newest}"
        );
        assert_eq!(field(&newest, "more").and_then(|v| v.as_int()), Some(3));
        let rest = ann.handle(&thread_frame(&id, 1, r#","before":3,"limit":2"#));
        assert!(
            rest.contains("\"r1\"") && !rest.contains("\"r2\""),
            "{rest}"
        );
        assert!(rest.contains(r#""more":null"#), "{rest}");
        // Opening a reply, or nothing, is no thread.
        assert_eq!(
            code(&ann.handle(&thread_frame(&id, 2, ""))),
            "chat.no_thread"
        );
        assert_eq!(
            code(&ann.handle(&thread_frame(&id, 99, ""))),
            "chat.no_thread"
        );
        assert_eq!(
            code(&bob.handle(&reply_frame(&id, 99, "x"))),
            "chat.no_thread"
        );
        // A deleted parent keeps its thread.
        let gone = ann.handle(&delete_frame(&id, 1));
        assert_eq!(op(&gone), "removed", "{gone}");
        let open = bob.handle(&thread_frame(&id, 1, ""));
        assert!(
            open.contains(r#""deleted":"author""#)
                && open.contains("\"r1\"")
                && !open.contains("\"m1\""),
            "{open}"
        );
        assert_eq!(op(&bob.handle(&reply_frame(&id, 1, "r4"))), "sent");
        // Who stops following hears no more.
        ann.handle(&thread_frame(&id, 1, ""));
        let off = ann.handle(&format!(
            r#"{{"op":"follow","conversation":"{id}","parent":1,"on":false}}"#
        ));
        assert!(off.contains(r#""on":false"#), "{off}");
        bob.handle(&reply_frame(&id, 1, "r5"));
        assert!(ann.threads_summary().is_none());
        // Someone else's conversation has no threads for you.
        let eve = chat.connection(3, crate::site_nex::MEMBER);
        assert_eq!(
            code(&eve.handle(&thread_frame(&id, 1, ""))),
            "chat.not_a_member"
        );
        assert_eq!(
            code(&eve.handle(&reply_frame(&id, 1, "x"))),
            "chat.not_a_member"
        );
    }

    #[test]
    fn threads_hold_in_groups_and_rooms_with_their_blocks() {
        let Group3 {
            chat: group_chat,
            id,
            ann,
            bob,
            cara,
        } = team(ChatSettings::default());
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"plan"}}]}}"#
        ));
        assert_eq!(op(&bob.handle(&reply_frame(&id, 1, "bob-says"))), "sent");
        // Cara opens it and follows; she blocked Bob, so his replies are not
        // there for her and she is not told of them.
        cara.handle(r#"{"op":"block","account":"00000000000000000000000000000002","on":true}"#);
        let open = cara.handle(&thread_frame(&id, 1, ""));
        assert!(
            open.contains("\"plan\"")
                && !open.contains("bob-says")
                && open.contains(r#""following":true"#),
            "{open}"
        );
        bob.handle(&reply_frame(&id, 1, "again"));
        assert!(cara.threads_summary().is_none());
        ann.handle(&reply_frame(&id, 1, "ann-says"));
        assert!(
            cara.threads_summary()
                .expect("unread")
                .contains(r#""count":1"#)
        );
        drop(group_chat);

        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let bob = member(&chat, 2);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        ed.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        bob.handle(&format!(r#"{{"op":"enter","room":"{lobby}"}}"#));
        ed.handle(&format!(
            r#"{{"op":"send","conversation":"{lobby}","body":[{{"text":"hello"}}]}}"#
        ));
        assert_eq!(op(&bob.handle(&reply_frame(&lobby, 1, "hi"))), "sent");
        assert!(ed.threads_summary().expect("unread").contains(&lobby));
        let open = ed.handle(&thread_frame(&lobby, 1, ""));
        assert!(open.contains("\"hi\""), "{open}");
        // An ephemeral room keeps no threads.
        let now = id_of(&ed.handle(r#"{"op":"create_room","name":"Now","persistent":false}"#));
        ed.handle(&format!(r#"{{"op":"enter","room":"{now}"}}"#));
        ed.handle(&format!(
            r#"{{"op":"send","conversation":"{now}","body":[{{"text":"x"}}]}}"#
        ));
        assert_eq!(
            code(&ed.handle(&reply_frame(&now, 1, "y"))),
            "chat.not_kept"
        );
        assert_eq!(
            code(&ed.handle(&thread_frame(&now, 1, ""))),
            "chat.no_thread"
        );
    }

    fn poll_frame(id: &str, options: &str, more: &str) -> String {
        format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"Lunch?"}}],"poll":{{"options":[{options}]{more}}}}}"#
        )
    }

    fn vote_frame(id: &str, number: u64, choices: &str) -> String {
        format!(r#"{{"op":"vote","conversation":"{id}","number":{number},"choices":[{choices}]}}"#)
    }

    /// The poll on message `number` as `c` reads it in history.
    fn poll_of(c: &ChatConn, id: &str, number: u64) -> Option<Value> {
        let page = c.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        field(&page, "messages")?
            .as_arr()?
            .iter()
            .find(|m| m.get("number").and_then(Value::as_int) == i64::try_from(number).ok())?
            .get("poll")
            .cloned()
    }

    fn counts(poll: &Value) -> Vec<i64> {
        poll.get("options")
            .and_then(Value::as_arr)
            .map(|o| {
                o.iter()
                    .map(|x| x.get("count").and_then(Value::as_int).unwrap_or(-1))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_poll_takes_one_vote_per_account_and_never_says_whose() {
        let chat = chat(ChatSettings::default());
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 2)));
        let asked = ann.handle(&poll_frame(
            &id,
            r#""Pizza","Soup","Salad""#,
            r#","minutes":60"#,
        ));
        assert_eq!(op(&asked), "sent", "{asked}");
        let poll = poll_of(&bob, &id, 1).expect("a poll");
        assert_eq!(counts(&poll), vec![0, 0, 0]);
        assert!(poll.get("ends").is_some() && poll.get("closed").is_none());
        // One vote each, changed or taken back, never two answers.
        assert_eq!(op(&bob.handle(&vote_frame(&id, 1, "1"))), "voted");
        assert_eq!(op(&ann.handle(&vote_frame(&id, 1, "1"))), "voted");
        assert_eq!(op(&bob.handle(&vote_frame(&id, 1, "1"))), "voted", "again");
        let poll = poll_of(&bob, &id, 1).expect("poll");
        assert_eq!(counts(&poll), vec![0, 2, 0]);
        assert_eq!(poll.get("voters").and_then(Value::as_int), Some(2));
        assert_eq!(op(&ann.handle(&vote_frame(&id, 1, "0"))), "voted");
        assert_eq!(counts(&poll_of(&ann, &id, 1).expect("poll")), vec![1, 1, 0]);
        let mine = poll_of(&ann, &id, 1).expect("poll");
        let mine = mine
            .get("options")
            .and_then(Value::as_arr)
            .expect("options");
        assert_eq!(mine[0].get("mine"), Some(&Value::Bool(true)));
        assert_eq!(mine[1].get("mine"), None, "Bob's, not Ann's");
        // Nobody is told who chose what: Bob's id is nowhere in Ann's page.
        let page = ann.handle(&format!(r#"{{"op":"history","conversation":"{id}"}}"#));
        assert!(!page.contains(&format!("{:032x}", 2)), "{page}");
        for bad in ["0,1", "3", "-1", r#""1""#] {
            assert_eq!(
                code(&bob.handle(&vote_frame(&id, 1, bad))),
                "chat.bad_poll",
                "{bad}"
            );
        }
        assert_eq!(op(&bob.handle(&vote_frame(&id, 1, ""))), "voted");
        assert_eq!(counts(&poll_of(&ann, &id, 1).expect("poll")), vec![1, 0, 0]);
        // A plain message is no poll, and a poll is never edited, forwarded
        // or a reply.
        ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"plain"}}]}}"#
        ));
        assert_eq!(code(&bob.handle(&vote_frame(&id, 2, "0"))), "chat.bad_poll");
        assert_eq!(
            code(&ann.handle(&format!(
                r#"{{"op":"edit","conversation":"{id}","number":1,"body":[{{"text":"Dinner?"}}]}}"#
            ))),
            "chat.bad_poll"
        );
        let eve = member(&chat, 3);
        let to_eve = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 3)));
        assert_eq!(
            code(&ann.handle(&format!(
                r#"{{"op":"forward","conversation":"{id}","number":1,"to":"{to_eve}"}}"#
            ))),
            "chat.bad_forward"
        );
        assert_eq!(
            code(&ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","thread":1,"body":[{{"text":"Q"}}],"poll":{{"options":["a","b"]}}}}"#
            ))),
            "chat.bad_poll"
        );
        assert_eq!(
            code(&eve.handle(&vote_frame(&id, 1, "0"))),
            "chat.not_a_member"
        );
        // A block stops votes both ways.
        bob.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":true}}"#,
            1
        ));
        // Blocked, her poll is not his to read; she may not vote past it.
        assert_eq!(
            code(&bob.handle(&vote_frame(&id, 1, "2"))),
            "chat.no_message"
        );
        assert_eq!(
            code(&ann.handle(&vote_frame(&id, 1, "2"))),
            "chat.cannot_write"
        );
        bob.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":false}}"#,
            1
        ));
        // Only its author closes it here; then it takes no votes.
        let close = format!(r#"{{"op":"close_poll","conversation":"{id}","number":1}}"#);
        assert_eq!(code(&bob.handle(&close)), "chat.not_yours");
        assert_eq!(op(&ann.handle(&close)), "poll_closed");
        assert_eq!(op(&ann.handle(&close)), "poll_closed", "again");
        assert_eq!(
            code(&bob.handle(&vote_frame(&id, 1, "2"))),
            "chat.poll_closed"
        );
        let poll = poll_of(&bob, &id, 1).expect("poll");
        assert_eq!(poll.get("closed"), Some(&Value::Bool(true)));
        assert_eq!(counts(&poll), vec![1, 0, 0], "the result stays");
        // Deleting it deletes its votes.
        ann.handle(&delete_frame(&id, 1));
        assert!(poll_of(&bob, &id, 1).is_none());
        assert_eq!(
            code(&bob.handle(&vote_frame(&id, 1, "0"))),
            "chat.no_message"
        );
    }

    #[test]
    fn a_poll_ends_on_its_own_and_is_held_to_the_budgets() {
        let chat = chat(ChatSettings {
            rate: 1,
            burst: 3,
            ..ChatSettings::default()
        });
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 2)));
        assert_eq!(op(&ann.handle(&poll_frame(&id, r#""a","b""#, ""))), "sent");
        // Switching back and forth spends the send budget.
        let answers: Vec<String> = (0..8)
            .map(|i| bob.handle(&vote_frame(&id, 1, if i % 2 == 0 { "0" } else { "1" })))
            .collect();
        assert!(
            answers.iter().any(|a| code(a) == "chat.slow_down"),
            "{answers:?}"
        );
        // Past its end it takes no votes, and says it is closed.
        let conv: ConvId = id.parse().expect("id");
        let mut m = chat.store.message(&conv, 1).expect("read").expect("kept");
        if let Some(p) = m.poll.as_mut() {
            p.ends_ms = 1;
        }
        assert!(chat.store.replace(&m).expect("replace"));
        let poll = poll_of(&ann, &id, 1).expect("poll");
        assert_eq!(poll.get("closed"), Some(&Value::Bool(true)));
        let late = ann.handle(&vote_frame(&id, 1, "0"));
        assert!(
            code(&late) == "chat.poll_closed" || code(&late) == "chat.slow_down",
            "{late}"
        );
    }

    #[test]
    fn polls_in_groups_and_rooms_follow_their_rules() {
        // A group: a moderator closes a member's poll; several answers.
        let t = team(ChatSettings::default());
        let asked = t.bob.handle(&poll_frame(
            &t.id,
            r#""Mon","Tue","Wed""#,
            r#","multi":true"#,
        ));
        assert_eq!(op(&asked), "sent", "{asked}");
        assert_eq!(op(&t.cara.handle(&vote_frame(&t.id, 1, "0,2"))), "voted");
        assert_eq!(
            counts(&poll_of(&t.ann, &t.id, 1).expect("poll")),
            vec![1, 0, 1]
        );
        let close = format!(
            r#"{{"op":"close_poll","conversation":"{}","number":1}}"#,
            t.id
        );
        assert_eq!(code(&t.cara.handle(&close)), "chat.not_yours");
        assert_eq!(op(&t.ann.handle(&close)), "poll_closed", "the owner may");
        // A room: its words reach the answers; a room that keeps nothing
        // takes no polls.
        let chat = chat(room_settings());
        let ed = editor(&chat, 1);
        let ann = member(&chat, 2);
        let lobby = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let now = id_of(&ed.handle(r#"{"op":"create_room","name":"Now","persistent":false}"#));
        for room in [&lobby, &now] {
            ann.handle(&format!(r#"{{"op":"enter","room":"{room}"}}"#));
        }
        assert_eq!(
            code(&ann.handle(&poll_frame(&lobby, r#""fine","well DARN""#, ""))),
            "chat.filtered"
        );
        assert_eq!(
            code(&ann.handle(&poll_frame(&now, r#""a","b""#, ""))),
            "chat.not_kept"
        );
        assert_eq!(
            op(&ann.handle(&poll_frame(&lobby, r#""a","b""#, ""))),
            "sent"
        );
        assert_eq!(op(&ed.handle(&vote_frame(&lobby, 1, "1"))), "voted");
        assert_eq!(
            op(&ed.handle(&format!(
                r#"{{"op":"close_poll","conversation":"{lobby}","number":1}}"#
            ))),
            "poll_closed",
            "the room's owner may"
        );
    }

    #[test]
    fn a_poll_question_and_answers_are_capped() {
        let chat = chat(ChatSettings::default());
        let ann = member(&chat, 1);
        let _bob = member(&chat, 2);
        let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 2)));
        let ask = |q: &str, options: &str| {
            ann.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"{q}"}}],"poll":{{"options":[{options}]}}}}"#
            ))
        };
        let q = "q".repeat(polls::QUESTION_MAX);
        assert_eq!(op(&ask(&q, r#""a","b""#)), "sent");
        assert_eq!(code(&ask(&format!("{q}?"), r#""a","b""#)), "chat.bad_poll");
        let many: Vec<String> = (0..=polls::OPTIONS_MAX)
            .map(|i| format!("\"{i}\""))
            .collect();
        assert_eq!(code(&ask("Q", &many.join(","))), "chat.bad_poll");
        assert_eq!(code(&ask("Q", r#""only""#)), "chat.bad_poll");
        let long = format!("\"{}\"", "x".repeat(polls::OPTION_MAX + 1));
        assert_eq!(code(&ask("Q", &format!(r#""a",{long}"#))), "chat.bad_poll");
        let most: Vec<String> = (0..polls::OPTIONS_MAX)
            .map(|i| format!("\"{i}\""))
            .collect();
        assert_eq!(op(&ask("Q", &most.join(","))), "sent");
    }

    #[test]
    fn only_who_can_read_a_poll_now_votes_on_it() {
        let t = team(ChatSettings::default());
        assert_eq!(
            op(&t.ann.handle(&poll_frame(&t.id, r#""a","b""#, ""))),
            "sent"
        );
        // Dave joins after it, and the group keeps what came before from
        // newcomers: he cannot read it, so he cannot vote.
        let dave = t.chat.connection(4, crate::site_nex::MEMBER);
        t.ann.handle(&format!(
            r#"{{"op":"invite","conversation":"{}","account":"{:032x}"}}"#,
            t.id, 4
        ));
        assert_eq!(
            op(&dave.handle(&format!(r#"{{"op":"join","conversation":"{}"}}"#, t.id))),
            "group"
        );
        assert_eq!(
            code(&dave.handle(&vote_frame(&t.id, 1, "0"))),
            "chat.no_message"
        );
        // Cara blocked Bob: his poll is not hers to read, nor to vote on.
        t.cara.handle(&format!(
            r#"{{"op":"block","account":"{:032x}","on":true}}"#,
            2
        ));
        assert_eq!(
            op(&t.bob.handle(&poll_frame(&t.id, r#""x","y""#, ""))),
            "sent"
        );
        assert_eq!(
            code(&t.cara.handle(&vote_frame(&t.id, 2, "0"))),
            "chat.no_message"
        );
        assert_eq!(op(&t.ann.handle(&vote_frame(&t.id, 2, "0"))), "voted");
    }

    #[test]
    fn a_vote_at_the_moment_a_poll_ends_is_refused() {
        let chat = chat(ChatSettings::default());
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 2)));
        assert_eq!(
            op(&ann.handle(&poll_frame(&id, r#""a","b""#, r#","minutes":1"#))),
            "sent"
        );
        let conv: ConvId = id.parse().expect("id");
        let mut m = chat.store.message(&conv, 1).expect("read").expect("kept");
        if let Some(p) = m.poll.as_mut() {
            p.ends_ms = now_ms();
        }
        assert!(chat.store.replace(&m).expect("replace"));
        assert_eq!(
            code(&bob.handle(&vote_frame(&id, 1, "0"))),
            "chat.poll_closed"
        );
        assert_eq!(counts(&poll_of(&ann, &id, 1).expect("poll")), vec![0, 0]);
    }

    #[test]
    fn counts_go_out_in_batches_not_once_a_vote() {
        // A batch an hour long: only the test sends it.
        let t = team(ChatSettings {
            poll_push_ms: 3_600_000,
            ..ChatSettings::default()
        });
        assert_eq!(
            op(&t.ann.handle(&poll_frame(&t.id, r#""a","b","c""#, ""))),
            "sent"
        );
        let other = t.ann.handle(&poll_frame(&t.id, r#""x","y""#, ""));
        assert_eq!(op(&other), "sent");
        for i in 0..6 {
            for who in [&t.bob, &t.cara] {
                let v = who.handle(&vote_frame(&t.id, 1, &(i % 3).to_string()));
                assert_eq!(op(&v), "voted", "{v}");
            }
        }
        assert_eq!(
            t.chat.polls_due(),
            1,
            "twelve votes, one poll to tell about"
        );
        assert_eq!(op(&t.bob.handle(&vote_frame(&t.id, 2, "1"))), "voted");
        assert_eq!(t.chat.polls_due(), 2);
        assert_eq!(t.chat.push_polls(), 2, "one push for each poll");
        assert_eq!(t.chat.polls_due(), 0);
        assert_eq!(t.chat.push_polls(), 0, "nothing changed since");
        assert_eq!(
            counts(&poll_of(&t.ann, &t.id, 1).expect("poll")),
            vec![0, 0, 2]
        );
    }

    /// A directory where account 2 may be removed.
    struct Vanishing(std::sync::atomic::AtomicBool);
    impl Directory for Vanishing {
        fn reachable(&self, _account: u128) -> bool {
            true
        }
        fn gone(&self, account: u128) -> bool {
            account == 2 && self.0.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn a_removed_accounts_vote_no_longer_counts() {
        let directory = Arc::new(Vanishing(std::sync::atomic::AtomicBool::new(false)));
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::clone(&directory) as Arc<dyn Directory>,
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let bob = member(&chat, 2);
        let id = id_of(&ann.handle(&format!(r#"{{"op":"open","with":"{:032x}"}}"#, 2)));
        assert_eq!(op(&ann.handle(&poll_frame(&id, r#""a","b""#, ""))), "sent");
        assert_eq!(op(&bob.handle(&vote_frame(&id, 1, "0"))), "voted");
        assert_eq!(op(&ann.handle(&vote_frame(&id, 1, "1"))), "voted");
        assert_eq!(counts(&poll_of(&ann, &id, 1).expect("poll")), vec![1, 1]);
        directory.0.store(true, Ordering::Relaxed);
        let poll = poll_of(&ann, &id, 1).expect("poll");
        assert_eq!(counts(&poll), vec![0, 1], "Bob's vote is gone with him");
        assert_eq!(poll.get("voters").and_then(Value::as_int), Some(1));
        // The next change writes it out of the poll for good.
        assert_eq!(op(&ann.handle(&vote_frame(&id, 1, "0"))), "voted");
        let conv: ConvId = id.parse().expect("id");
        let kept = chat.store.message(&conv, 1).expect("read").expect("kept");
        assert_eq!(kept.poll.map(|p| p.votes), Some(vec![(1, 0b01)]));
    }

    #[test]
    fn a_block_list_that_failed_to_read_is_read_again() {
        let cache = ReadThrough::new(10);
        let first = Chat::read_set(&cache, 1, || Err(crate::content::StoreError::other("busy")));
        assert!(first.is_err(), "never an empty list");
        // A second later (a change ends the wait too).
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let now = Chat::read_set(&cache, 1, || Ok(vec![2])).expect("read");
        assert!(
            now.contains(&2),
            "the store reads again: account 2 is blocked"
        );
    }

    #[test]
    fn a_status_changed_while_it_is_read_is_not_lost() {
        let store = Arc::new(MemoryChat::new());
        let chat = Chat::new(
            store.clone(),
            Arc::new(Staffed::default()),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let _ = ann.handle(r#"{"op":"status","text":"Out"}"#);
        chat.statuses.clear();
        after_next_read(move || {
            let _ = ann.handle(r#"{"op":"status","clear":true}"#);
        });
        let _ = chat.status_of(1, 1, now_ms());
        assert!(store.status(1).expect("read").is_none(), "cleared");
        assert!(chat.status_of(1, 2, now_ms()).expect("status").is_none());
    }

    /// Makes `account`'s block list unreadable for the next second.
    fn blocks_unread(chat: &Chat, account: u128) {
        chat.blocks.forget(&account);
        let _ = chat
            .blocks
            .get_or_load_spaced(
                &account,
                std::time::Duration::ZERO,
                || Err::<Arc<_>, ()>(()),
            );
        assert!(chat.blocks_read(account).is_err());
    }

    /// One person's unreadable list leaves that person's status out: it
    /// doesn't take the room's list of people from everyone in it.
    #[test]
    fn one_unreadable_list_does_not_stop_who_for_the_room() {
        let chat = chat(room_settings());
        let ed = editor(&chat, 4);
        let id = id_of(&ed.handle(r#"{"op":"create_room","name":"Lobby"}"#));
        let (ann, bob) = (member(&chat, 1), member(&chat, 2));
        for c in [&ann, &bob] {
            assert_eq!(
                op(&c.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#))),
                "room"
            );
        }
        let who = format!(r#"{{"op":"who","room":"{id}"}}"#);
        assert_eq!(op(&ann.handle(&who)), "who");
        blocks_unread(&chat, 2);
        let got = ann.handle(&who);
        assert_eq!(op(&got), "who", "{got}");
    }

    /// The answer while a list can't be read never tells who blocked whom.
    #[test]
    fn unavailable_never_tells_who_blocked_the_reader() {
        let chat = chat(ChatSettings::default());
        let bob = member(&chat, 2);
        let on =
            bob.handle(r#"{"op":"block","account":"00000000000000000000000000000001","on":true}"#);
        assert_eq!(op(&on), "blocked");
        let (now, mut said) = (now_ms(), Vec::new());
        for other in [2, 3] {
            chat.blocks.clear();
            blocks_unread(&chat, 1);
            said.push(chat.status_of(other, 1, now).map(|s| s.is_some()));
        }
        assert_eq!(said[0], said[1], "2 blocked the reader, 3 did not");
    }

    /// One recipient's unreadable list holds only that recipient's
    /// delivery, and a direct message still asks the store.
    #[test]
    fn an_unreadable_list_holds_only_its_own_account() {
        let Group3 {
            chat,
            id,
            ann,
            bob,
            cara,
        } = team(ChatSettings::default());
        let (b, c) = (listen(&chat, &bob), listen(&chat, &cara));
        blocks_unread(&chat, 2);
        blocks_unread(&chat, 1);
        let sent = ann.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hello"}}]}}"#
        ));
        assert_eq!(op(&sent), "sent", "{sent}");
        let has = |k: &Arc<Mutex<Vec<String>>>| lock(k).iter().any(|f| f.contains("hello"));
        assert!(!has(&b) && has(&c), "bob waits, cara has it");
    }
}
