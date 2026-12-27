//! Chat rooms (G-85): places people walk into. A room is about who is in it
//! now: a connection enters and exits, everyone there hears it, and a
//! message reaches the connections in the room at that moment. Public rooms
//! are listed in a directory; unlisted ones are entered by id; private ones
//! only by the accounts on their list.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::api::{Obj, list};
use crate::json::Value;
use wasp_core::suite::config::Config;

use super::{
    Access, ChatConn, ConvId, ConvKind, Conversation, Message, RoomRight, Span, cannot_write,
    error, hex, lock, now_ms, number_of, read_spans, stripe, unavailable,
};

/// The longest room name, in characters.
pub const NAME_MAX: usize = 60;
/// The longest topic, in characters.
pub const TOPIC_MAX: usize = 200;

/// The longest description, in characters.
pub const ABOUT_MAX: usize = 1000;

/// The most pinned messages in one room.
pub const PINS_MAX: usize = 25;
/// The most words a room's own filter holds.
pub const ROOM_WORDS: usize = 100;
/// The most bans, and the most mutes, one room holds at once.
pub const MAX_HOLDS: usize = 200;
/// The most rooms one connection is in at once.
pub const ROOMS_PER_CONNECTION: usize = 10;
/// The most rooms one account is in at once, over all its connections.
pub const ROOMS_PER_ACCOUNT: usize = 20;
/// Slow-mode notes kept before the old ones go.
const SLOW_NOTES: usize = 100_000;
/// The longest slow mode, in seconds.
const SLOW_MAX_SECS: u64 = 3600;
/// Rooms in one page of the directory.
const DIRECTORY_PAGE: usize = 50;
/// People in one page of `who`.
const WHO_PAGE: usize = 200;
/// How long a kick keeps someone out by default, in minutes.
const KICK_MINUTES: u64 = 5;

const MINUTE_MS: u64 = 60_000;

/// Who may find and enter a room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomAccess {
    /// Listed; anyone whose site role reaches the room's.
    Public,
    /// The same, but never listed: entered by id.
    Unlisted,
    /// The owner, the moderators and the accounts on the room's list.
    Private,
}

impl RoomAccess {
    fn as_str(self) -> &'static str {
        match self {
            RoomAccess::Public => "public",
            RoomAccess::Unlisted => "unlisted",
            RoomAccess::Private => "private",
        }
    }

    fn from_name(s: &str) -> Option<RoomAccess> {
        match s {
            "public" => Some(RoomAccess::Public),
            "unlisted" => Some(RoomAccess::Unlisted),
            "private" => Some(RoomAccess::Private),
            _ => None,
        }
    }
}

/// The site roles as ranks: a room is open from one up.
fn rank_name(rank: u8) -> &'static str {
    match rank {
        0 => "member",
        1 => "editor",
        _ => "admin",
    }
}

fn rank_of(name: &str) -> Option<u8> {
    match name {
        "member" => Some(0),
        "editor" => Some(1),
        "admin" => Some(2),
        _ => None,
    }
}

/// A mute or a ban: whom, and until when (0: until lifted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hold {
    /// The account.
    pub account: u128,
    /// When it ends, ms since 1970; 0 for never.
    pub until_ms: u64,
}

impl Hold {
    fn on(&self, now: u64) -> bool {
        self.until_ms == 0 || self.until_ms > now
    }
}

/// A link that lets whoever holds it onto a private room's list. The room
/// keeps only a hash of its token; a link always runs out, by time and,
/// when it has a limit, by uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteLink {
    /// Its id, for the list and for taking it back.
    pub id: u64,
    /// SHA-256 of its token.
    pub hash: [u8; 32],
    /// Who made it.
    pub by: u128,
    /// When it was made, ms since 1970.
    pub made_ms: u64,
    /// When it runs out, ms since 1970.
    pub until_ms: u64,
    /// How many times it may be used; 0 for any number.
    pub uses: u64,
    /// How many times it was used.
    pub used: u64,
}

impl InviteLink {
    pub(super) fn open(&self, now: u64) -> bool {
        self.until_ms > now && (self.uses == 0 || self.used < self.uses)
    }
}

/// A room's record: its rules, its moderators, and who it holds out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Room {
    /// Its name, plain text.
    pub name: String,
    /// What it is about, plain text.
    pub topic: String,
    /// One of the site's categories.
    pub category: String,
    /// Who may find and enter it.
    pub access: RoomAccess,
    /// The site role it is open from (0 member, 1 editor, 2 admin).
    pub rank: u8,
    /// Its owner.
    pub owner: u128,
    /// Its moderators.
    pub moderators: Vec<u128>,
    /// Who may enter a private room.
    pub list: Vec<u128>,
    /// Whether it keeps its messages.
    pub persistent: bool,
    /// How many messages back people may page; 0 for all it keeps.
    pub scroll: u64,
    /// How many messages it keeps.
    pub keep: u64,
    /// Whether authors may use the advanced marks.
    pub advanced: bool,
    /// Seconds between one person's messages; 0 for none.
    pub slow_secs: u64,
    /// Its own filter, lower case.
    pub words: Vec<String>,
    /// Who may not enter, and until when.
    pub bans: Vec<Hold>,
    /// Who may not send, and until when.
    pub mutes: Vec<Hold>,
    /// What it is for, at more length than the topic: plain text.
    pub about: String,
    /// Its pinned messages, by number, the latest pinned last.
    pub pins: Vec<u64>,
    /// Its invite links that still work, the newest last.
    pub links: Vec<InviteLink>,
}

impl Room {
    /// Whether `account`, of site `rank`, may enter at `now`.
    #[must_use]
    pub fn may_enter(&self, account: u128, rank: u8, now: u64) -> bool {
        if account == self.owner {
            return true;
        }
        if self.bans.iter().any(|b| b.account == account && b.on(now)) {
            return false;
        }
        if self.moderators.contains(&account) {
            return true;
        }
        match self.access {
            RoomAccess::Private => self.list.contains(&account),
            RoomAccess::Public | RoomAccess::Unlisted => rank >= self.rank,
        }
    }

    pub(super) fn muted(&self, account: u128, now: u64) -> Option<u64> {
        self.mutes
            .iter()
            .find(|m| m.account == account && m.on(now))
            .map(|m| m.until_ms)
    }

    pub(super) fn drop_lapsed(&mut self, now: u64) {
        self.bans.retain(|b| b.on(now));
        self.mutes.retain(|m| m.on(now));
        self.links.retain(|l| l.open(now));
    }

    /// The record as the stores keep it.
    #[must_use]
    pub fn to_json(&self) -> String {
        let ids = |v: &[u128]| list(v.iter().map(|a| format!("\"{}\"", hex(*a))));
        let holds = |v: &[Hold]| {
            list(
                v.iter()
                    .map(|h| format!("[\"{}\",{}]", hex(h.account), h.until_ms)),
            )
        };
        Obj::new()
            .str("name", &self.name)
            .str("topic", &self.topic)
            .str("category", &self.category)
            .str("access", self.access.as_str())
            .str("role", rank_name(self.rank))
            .str("owner", &hex(self.owner))
            .raw("moderators", &ids(&self.moderators))
            .raw("list", &ids(&self.list))
            .raw("persistent", if self.persistent { "true" } else { "false" })
            .num("scroll", self.scroll)
            .num("keep", self.keep)
            .str("marks", if self.advanced { "advanced" } else { "basic" })
            .num("slow", self.slow_secs)
            .strs("words", self.words.iter().map(String::as_str))
            .raw("bans", &holds(&self.bans))
            .raw("mutes", &holds(&self.mutes))
            .str("about", &self.about)
            .raw("pins", &list(self.pins.iter().map(u64::to_string)))
            .raw(
                "links",
                &list(self.links.iter().map(|l| {
                    format!(
                        "[\"{:016x}\",\"{}\",\"{}\",{},{},{},{}]",
                        l.id,
                        bytes_hex(&l.hash),
                        hex(l.by),
                        l.made_ms,
                        l.until_ms,
                        l.uses,
                        l.used
                    )
                })),
            )
            .end()
    }

    /// A record from what [`Room::to_json`] wrote.
    #[must_use]
    pub fn from_json(text: &str) -> Option<Room> {
        let v = crate::json::parse(text).ok()?;
        let id = |v: &Value| -> Option<u128> {
            let s = v.as_str()?;
            (s.len() == 32).then_some(())?;
            u128::from_str_radix(s, 16).ok()
        };
        let num = |v: &Value| v.as_int().and_then(|n| u64::try_from(n).ok());
        let ids =
            |key: &str| -> Option<Vec<u128>> { v.get(key)?.as_arr()?.iter().map(id).collect() };
        let holds = |key: &str| -> Option<Vec<Hold>> {
            v.get(key)?
                .as_arr()?
                .iter()
                .map(|h| {
                    let h = h.as_arr()?;
                    Some(Hold {
                        account: id(h.first()?)?,
                        until_ms: num(h.get(1)?)?,
                    })
                })
                .collect()
        };
        let text = |key: &str| v.get(key).and_then(Value::as_str).map(str::to_owned);
        Some(Room {
            name: text("name")?,
            topic: text("topic")?,
            category: text("category")?,
            access: RoomAccess::from_name(v.get("access")?.as_str()?)?,
            rank: rank_of(v.get("role")?.as_str()?)?,
            owner: id(v.get("owner")?)?,
            moderators: ids("moderators")?,
            list: ids("list")?,
            persistent: v.get("persistent")?.as_bool()?,
            scroll: num(v.get("scroll")?)?,
            keep: num(v.get("keep")?)?,
            advanced: v.get("marks")?.as_str()? == "advanced",
            slow_secs: num(v.get("slow")?)?,
            words: v
                .get("words")?
                .as_arr()?
                .iter()
                .map(|w| w.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
            bans: holds("bans")?,
            mutes: holds("mutes")?,
            // These came later: a record from before has none.
            about: text("about").unwrap_or_default(),
            pins: v
                .get("pins")
                .and_then(Value::as_arr)
                .map(|p| p.iter().filter_map(num).collect())
                .unwrap_or_default(),
            links: match v.get("links") {
                None => Vec::new(),
                Some(l) => l
                    .as_arr()?
                    .iter()
                    .map(|l| {
                        let l = l.as_arr()?;
                        Some(InviteLink {
                            id: u64::from_str_radix(l.first()?.as_str()?, 16).ok()?,
                            hash: hash_of(l.get(1)?.as_str()?)?,
                            by: id(l.get(2)?)?,
                            made_ms: num(l.get(3)?)?,
                            until_ms: num(l.get(4)?)?,
                            uses: num(l.get(5)?)?,
                            used: num(l.get(6)?)?,
                        })
                    })
                    .collect::<Option<_>>()?,
            },
        })
    }
}

/// Bytes as lower-case hex.
pub(super) fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// A SHA-256 hash from its 64 hex digits.
fn hash_of(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// A word for a filter: one word, 1 to 64 characters, no spaces, lower
/// case.
fn filter_word(w: &str) -> Option<String> {
    let w = w.trim();
    (!w.is_empty() && w.chars().count() <= 64 && w.chars().all(char::is_alphanumeric))
        .then(|| w.to_lowercase())
}

impl super::RoomSettings {
    /// Reads `[chat.rooms]`.
    pub(super) fn from_config(config: &Config) -> Result<super::RoomSettings, String> {
        let d = super::RoomSettings::default();
        let e = |e: wasp_core::suite::Error| e.to_string();
        if let Some(k) = config
            .keys("chat.rooms")
            .into_iter()
            .find(|k| !super::ROOM_KEYS.contains(k))
        {
            return Err(format!(
                "unknown key `chat.rooms.{k}`: the keys are {}",
                super::ROOM_KEYS.join(", ")
            ));
        }
        let categories: Vec<String> = config
            .get_or("chat.rooms.categories", d.categories.clone())
            .map_err(e)?;
        if categories.is_empty()
            || categories.len() > 100
            || categories.iter().any(|c| {
                c.is_empty()
                    || c.len() > 32
                    || !c
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(
                "chat.rooms.categories is 1 to 100 names of lower case letters, digits and `-`"
                    .to_owned(),
            );
        }
        let words: Vec<String> = config.get_or("chat.rooms.filter", Vec::new()).map_err(e)?;
        if words.len() > 10_000 {
            return Err("chat.rooms.filter holds at most 10000 words".to_owned());
        }
        let filter = words
            .iter()
            .map(|w| {
                filter_word(w).ok_or_else(|| format!("chat.rooms.filter: `{w}` is not one word"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ranged = |key: &str, default: u64, lo: u64, hi: u64| -> Result<u64, String> {
            let n: u64 = config.get_or(key, default).map_err(e)?;
            if (lo..=hi).contains(&n) {
                Ok(n)
            } else {
                Err(format!("{key} must be {lo} to {hi}, not {n}"))
            }
        };
        Ok(super::RoomSettings {
            categories,
            filter,
            max: ranged("chat.rooms.max", d.max, 1, 1_000_000)?,
            max_present: ranged("chat.rooms.max_present", d.max_present, 2, 10_000)?,
            max_keep: ranged("chat.rooms.max_keep", d.max_keep, 1, 10_000_000)?,
            fanout: u32::try_from(ranged(
                "chat.rooms.fanout",
                u64::from(d.fanout),
                0,
                100_000_000,
            )?)
            .unwrap_or(u32::MAX),
            presence: u32::try_from(ranged(
                "chat.rooms.presence",
                u64::from(d.presence),
                0,
                100_000_000,
            )?)
            .unwrap_or(u32::MAX),
            max_per_account: ranged("chat.rooms.max_per_account", d.max_per_account, 1, 1000)?,
        })
    }
}

/// Every room's record, once read.
pub(super) type RoomCache = Option<HashMap<ConvId, Arc<Room>>>;

/// One account in a room: its site rank (0 member, 1 editor, 2 admin)
/// and its connections there.
#[derive(Clone, Debug, Default)]
pub(super) struct Seat {
    pub(super) rank: u8,
    pub(super) conns: Vec<u64>,
}

/// Who is in each room now: each account's seat.
pub(super) type Presence = HashMap<ConvId, HashMap<u128, Seat>>;

/// The room's record as people see it; a moderator sees its words too.
pub(super) fn room_json(id: &ConvId, r: &Room, people: usize, moderator: bool) -> String {
    let moderators: Vec<String> = r.moderators.iter().map(|m| hex(*m)).collect();
    let o = Obj::new()
        .str("op", "room")
        .str("id", &id.to_string())
        .str("name", &r.name)
        .str("topic", &r.topic)
        .str("category", &r.category)
        .str("access", r.access.as_str())
        .str("role", rank_name(r.rank))
        .str("owner", &hex(r.owner))
        .strs("moderators", moderators.iter().map(String::as_str))
        .raw("persistent", if r.persistent { "true" } else { "false" })
        .num("scroll", r.scroll)
        .num("keep", r.keep)
        .str("marks", if r.advanced { "advanced" } else { "basic" })
        .num("slow", r.slow_secs)
        .num("people", people as u64)
        .str("about", &r.about)
        .raw("pins", &list(r.pins.iter().map(u64::to_string)));
    if !moderator {
        return o.end();
    }
    let o = o.strs("words", r.words.iter().map(String::as_str));
    // Who may come in: for the people who keep the list.
    if r.access == RoomAccess::Private {
        let on: Vec<String> = r.list.iter().map(|a| hex(*a)).collect();
        o.strs("list", on.iter().map(String::as_str)).end()
    } else {
        o.end()
    }
}

fn plain(v: &Value, key: &str, max: usize, empty_ok: bool) -> Result<Option<String>, String> {
    let Some(raw) = v.get(key) else {
        return Ok(None);
    };
    let bad = || {
        error(
            "chat.bad_room",
            &format!("`{key}` is plain text of at most {max} characters."),
            None,
        )
    };
    let s = raw.as_str().ok_or_else(bad)?.trim();
    if (!empty_ok && s.is_empty()) || s.chars().count() > max || s.chars().any(char::is_control) {
        return Err(bad());
    }
    Ok(Some(s.to_owned()))
}

pub(super) fn room_of(v: &Value) -> Option<ConvId> {
    v.get("room")
        .or_else(|| v.get("conversation"))?
        .as_str()?
        .parse()
        .ok()
}

pub(super) fn bad_room() -> String {
    error("chat.bad_room", "`room` is a room id.", None)
}

pub(super) fn not_here() -> String {
    error(
        "chat.not_a_member",
        "There is no such conversation of yours.",
        None,
    )
}

/// Over a budget: try again in `ms`.
pub(super) fn slow_down(ms: u64) -> String {
    Obj::new()
        .str("op", "error")
        .str("code", "chat.slow_down")
        .str(
            "message",
            "You are sending faster than you may. Wait a moment.",
        )
        .num("retry_ms", ms)
        .end()
}

pub(super) fn not_allowed() -> String {
    error(
        "chat.not_allowed",
        "Your place in the room does not allow that.",
        None,
    )
}

/// Whether `text` holds one of the words as a whole word, ignoring case.
pub(super) fn filtered(text: &str, site: &HashSet<String>, room: &[String]) -> bool {
    if site.is_empty() && room.is_empty() {
        return false;
    }
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .any(|w| site.contains(&w) || room.contains(&w))
}

impl super::Chat {
    /// Every room record, read from the store at first use.
    fn room_cache(&self) -> Result<std::sync::MutexGuard<'_, RoomCache>, String> {
        let mut cache = lock(&self.rooms);
        if cache.is_none() {
            let all = self.store.rooms().map_err(|_| unavailable())?;
            *cache = Some(all.into_iter().map(|(id, r)| (id, Arc::new(r))).collect());
        }
        Ok(cache)
    }

    /// Every room that keeps its messages.
    pub(super) fn kept_rooms(&self) -> Result<Vec<ConvId>, String> {
        Ok(self.room_cache()?.as_ref().map_or_else(Vec::new, |c| {
            c.iter()
                .filter(|(_, r)| r.persistent)
                .map(|(id, _)| *id)
                .collect()
        }))
    }

    /// The record of room `id`, when there is one.
    pub(super) fn room(&self, id: &ConvId) -> Result<Option<Arc<Room>>, String> {
        Ok(self.room_cache()?.as_ref().and_then(|c| c.get(id).cloned()))
    }

    /// Keeps room `id`'s record; nothing is written when it did not change.
    pub(super) fn keep_room(&self, id: &ConvId, r: Room) -> Result<Arc<Room>, String> {
        if let Some(old) = self.room(id)?
            && *old == r
        {
            return Ok(old);
        }
        self.store.put_room(id, &r).map_err(|_| unavailable())?;
        let r = Arc::new(r);
        if let Some(c) = self.room_cache()?.as_mut() {
            c.insert(*id, Arc::clone(&r));
        }
        Ok(r)
    }

    /// Keeps a public room named `name` that the site itself owns (owner
    /// `0`), whose messages are kept: made when there is none yet, so a site
    /// always has somewhere to talk (`[host.<name>.chat] lobby`). Its id.
    ///
    /// # Errors
    ///
    /// An error frame's text when the store cannot be read or written.
    pub fn keep_lobby(&self, name: &str) -> Result<ConvId, String> {
        if let Some(id) = self.room_cache()?.as_ref().and_then(|c| {
            c.iter()
                .filter(|(_, r)| r.owner == 0 && r.access == RoomAccess::Public && r.name == name)
                .map(|(id, _)| *id)
                .min()
        }) {
            return Ok(id);
        }
        let s = &self.settings.rooms;
        let id = ConvId::random().ok_or_else(unavailable)?;
        let c = Conversation {
            id,
            kind: ConvKind::Room,
            members: Vec::new(),
            last: 0,
            at_ms: 0,
        };
        if !self.store.create(&c).map_err(|_| unavailable())? {
            return Err(unavailable());
        }
        self.keep_room(
            &id,
            Room {
                name: name.to_owned(),
                topic: String::new(),
                category: s.categories[0].clone(),
                access: RoomAccess::Public,
                rank: 0,
                owner: 0,
                moderators: Vec::new(),
                list: Vec::new(),
                persistent: true,
                scroll: 0,
                keep: s.max_keep.min(10_000),
                advanced: false,
                slow_secs: 0,
                words: Vec::new(),
                bans: Vec::new(),
                mutes: Vec::new(),
                about: String::new(),
                pins: Vec::new(),
                links: Vec::new(),
            },
        )?;
        Ok(id)
    }

    /// How many people are in room `id` now.
    fn people(&self, id: &ConvId) -> usize {
        lock(&self.presence).get(id).map_or(0, HashMap::len)
    }

    /// The connections in room `id` other than `account`'s: what a push
    /// from it costs.
    pub(super) fn audience(&self, id: &ConvId, account: u128) -> u64 {
        lock(&self.presence).get(id).map_or(0, |p| {
            p.iter()
                .filter(|(a, _)| **a != account)
                .map(|(_, s)| s.conns.len() as u64)
                .sum()
        })
    }

    /// Takes `n` from a realm budget: `false` when it is spent.
    fn take_realm(bucket: &Mutex<super::Bucket>, rate: u32, n: u64) -> bool {
        if rate == 0 {
            return true;
        }
        let burst = rate.saturating_mul(2);
        let mut b = lock(bucket);
        b.refill(rate, burst);
        if b.tokens >= n as f64 {
            b.tokens -= n as f64;
            true
        } else {
            false
        }
    }

    /// Takes `n` message deliveries from the realm's room budget.
    pub(super) fn realm_take(&self, n: u64) -> bool {
        Self::take_realm(&self.realm_fanout, self.settings.rooms.fanout, n)
    }

    /// Takes `n` notice deliveries from the realm's presence budget.
    pub(super) fn presence_take(&self, n: u64) -> bool {
        Self::take_realm(&self.realm_presence, self.settings.rooms.presence, n)
    }

    /// Sends `text` to the connections in room `id`: never to `except`, nor
    /// to anyone who blocked `from`. A `notice` goes only while the realm's
    /// presence budget lasts, and is dropped, never queued, past it; a
    /// message was charged before. The connections reached.
    pub(super) fn push_room(
        &self,
        id: &ConvId,
        text: &str,
        from: Option<u128>,
        except: Option<u128>,
        notice: bool,
    ) -> u64 {
        let targets: Vec<(u128, Vec<u64>)> = lock(&self.presence)
            .get(id)
            .map(|p| {
                p.iter()
                    .filter(|(a, _)| Some(**a) != except)
                    .map(|(a, s)| (*a, s.conns.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let targets: Vec<(u128, Vec<u64>)> = match from {
            Some(f) => targets
                .into_iter()
                .filter(|(a, _)| !self.blocks_of(*a).contains(&f))
                .collect(),
            None => targets,
        };
        let n: u64 = targets.iter().map(|(_, c)| c.len() as u64).sum();
        if notice && !self.presence_take(n) {
            return 0;
        }
        for (account, conns) in &targets {
            self.push_to(*account, conns, text);
        }
        n
    }

    /// Tells room `id` that `account` left, when its budget and the realm's
    /// allow; leaving itself is never refused.
    fn tell_left(&self, id: &ConvId, account: u128) {
        let n = self.audience(id, account);
        if self.take_deliveries(account, n) {
            self.push_room(
                id,
                &presence_event("exited", id, account),
                Some(account),
                Some(account),
                true,
            );
        }
    }

    /// Takes `account`'s connections out of room `id`, telling the room.
    fn put_out(&self, id: &ConvId, account: u128) -> Vec<u64> {
        let gone = {
            let mut presence = lock(&self.presence);
            let Some(room) = presence.get_mut(id) else {
                return Vec::new();
            };
            let gone = room.remove(&account).map(|s| s.conns).unwrap_or_default();
            if room.is_empty() {
                presence.remove(id);
            }
            gone
        };
        if !gone.is_empty() {
            self.tell_left(id, account);
        }
        gone
    }

    /// Puts out of room `id` everyone in it who may no longer enter (its
    /// access, role, list, moderators or bans changed), telling them.
    fn recheck_room(&self, id: &ConvId, r: &Room) {
        let now = now_ms();
        let out: Vec<(u128, Vec<u64>)> = lock(&self.presence)
            .get(id)
            .map(|p| {
                p.iter()
                    .filter(|(a, s)| {
                        !(r.may_enter(**a, s.rank, now)
                            || (s.rank >= 2 && r.access != RoomAccess::Private))
                    })
                    .map(|(a, s)| (*a, s.conns.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (account, conns) in out {
            self.push_to(
                account,
                &conns,
                &Obj::new()
                    .str("op", "room_left")
                    .str("room", &id.to_string())
                    .end(),
            );
            self.put_out(id, account);
        }
    }

    /// Connection `conn` of `account` closed: out of every room it was in.
    pub(super) fn leave_rooms(&self, account: u128, conn: u64) {
        let mut emptied = Vec::new();
        {
            let mut presence = lock(&self.presence);
            presence.retain(|id, room| {
                if let Some(seat) = room.get_mut(&account) {
                    seat.conns.retain(|c| *c != conn);
                    if seat.conns.is_empty() {
                        room.remove(&account);
                        emptied.push(*id);
                    }
                }
                !room.is_empty()
            });
        }
        for id in emptied {
            self.tell_left(&id, account);
        }
    }

    /// Notes that `account` wrote in room `id` now, for slow mode; the
    /// notes older than any slow mode go when there are many.
    fn wrote(&self, id: &ConvId, account: u128, now: u64) {
        let mut slow = lock(&self.slow);
        if slow.len() >= SLOW_NOTES {
            slow.retain(|_, at| now.saturating_sub(*at) < SLOW_MAX_SECS * 1000);
        }
        slow.insert((*id, account), now);
    }

    /// Whether a filtered message of `account` goes to the log: one a
    /// minute at most.
    pub(super) fn log_filtered(&self, account: u128, now: u64) -> bool {
        let mut logged = lock(&self.filter_logged);
        if logged.len() >= SLOW_NOTES {
            logged.retain(|_, at| now.saturating_sub(*at) < MINUTE_MS);
        }
        match logged.get(&account) {
            Some(at) if now.saturating_sub(*at) < MINUTE_MS => false,
            _ => {
                logged.insert(account, now);
                true
            }
        }
    }

    /// How many rooms `account` owns.
    fn owned_by(&self, account: u128) -> Result<u64, String> {
        Ok(self.room_cache()?.as_ref().map_or(0, |c| {
            c.values().filter(|r| r.owner == account).count() as u64
        }))
    }

    /// How many public rooms the site holds.
    fn public_rooms(&self) -> Result<u64, String> {
        Ok(self.room_cache()?.as_ref().map_or(0, |c| {
            c.values()
                .filter(|r| r.access == RoomAccess::Public)
                .count() as u64
        }))
    }
}

fn presence_event(op: &str, id: &ConvId, account: u128) -> String {
    Obj::new()
        .str("op", op)
        .str("room", &id.to_string())
        .str("account", &hex(account))
        .end()
}

fn hold_event(op: &str, id: &ConvId, until: u64, by: u128) -> String {
    Obj::new()
        .str("op", op)
        .str("room", &id.to_string())
        .num("until", until)
        .str("by", &hex(by))
        .end()
}

impl ChatConn {
    /// The room ops; any other name is `chat.bad_op`.
    pub(super) fn room_op(&self, op: &str, v: &Value) -> Result<String, String> {
        match op {
            "rooms" => self.directory(v),
            "categories" => self.categories(),
            "create_room" => self.create_room(v),
            "room" => {
                let (id, r) = self.visible_room(v)?;
                Ok(room_json(
                    &id,
                    &r,
                    self.chat.people(&id),
                    self.moderates(&r),
                ))
            }
            "enter" => self.enter(v),
            "exit" => self.exit(v),
            "who" => self.who(v),
            "room_settings" => self.room_settings(v),
            "pin" => self.pin(v),
            "pins" => self.pins(v),
            "room_mute" => self.hold(v, HoldKind::Mute),
            "room_kick" => self.hold(v, HoldKind::Kick),
            "room_ban" => self.hold(v, HoldKind::Ban),
            "room_unmute" => self.lift(v, false),
            "room_unban" => self.lift(v, true),
            "room_role" => self.room_role(v),
            "room_invite" => self.room_list(v, true),
            "room_uninvite" => self.room_list(v, false),
            "delete_room" => self.delete_room(v),
            "ban_account" => self.ban_account(v),
            _ => self
                .link_op(op, v)
                .unwrap_or_else(|| Err(error("chat.bad_op", "There is no such op.", None))),
        }
    }

    /// Whether this caller moderates `r`: its owner, one of its moderators,
    /// or a site admin in a room that is not private.
    pub(super) fn moderates(&self, r: &Room) -> bool {
        r.owner == self.account
            || r.moderators.contains(&self.account)
            || (self.rank >= 2 && r.access != RoomAccess::Private)
    }

    /// The room the frame names, when this caller may enter it.
    pub(super) fn visible_room(&self, v: &Value) -> Result<(ConvId, Arc<Room>), String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        match self.chat.room(&id)? {
            Some(r) if r.may_enter(self.account, self.rank, now_ms()) || self.moderates(&r) => {
                Ok((id, r))
            }
            _ => Err(not_here()),
        }
    }

    /// Whether this connection is in room `id`.
    pub(super) fn present(&self, id: &ConvId) -> bool {
        lock(&self.chat.presence)
            .get(id)
            .and_then(|r| r.get(&self.account))
            .is_some_and(|s| s.conns.contains(&self.id))
    }

    /// Changes room `id` under its lock, from its record as kept.
    pub(super) fn change_room<T>(
        &self,
        id: &ConvId,
        f: impl FnOnce(&mut Room) -> Result<T, String>,
    ) -> Result<(T, Arc<Room>), String> {
        let chat = &self.chat;
        let _order = chat.conversation_lock(id);
        let Some(r) = chat.room(id)? else {
            return Err(not_here());
        };
        // A room this caller may neither enter nor moderate is not there.
        if !(r.may_enter(self.account, self.rank, now_ms()) || self.moderates(&r)) {
            return Err(not_here());
        }
        let mut r = (*r).clone();
        r.drop_lapsed(now_ms());
        let t = f(&mut r)?;
        let r = chat.keep_room(id, r)?;
        Ok((t, r))
    }

    fn directory(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        let category = v.get("category").and_then(Value::as_str);
        let q = v
            .get("q")
            .and_then(Value::as_str)
            .map(str::to_lowercase)
            .filter(|q| !q.trim().is_empty());
        let from = number_of(v, "after").unwrap_or(0) as usize;
        // `invited`: the private rooms whose list has the caller instead.
        let invited = v.get("invited").and_then(Value::as_bool) == Some(true);
        let me = self.account;
        let now = now_ms();
        let mut found: Vec<(usize, String, String)> = {
            let cache = chat.room_cache()?;
            let presence = lock(&chat.presence);
            cache
                .as_ref()
                .map(|c| {
                    c.iter()
                        .filter(|(_, r)| {
                            if invited {
                                r.access == RoomAccess::Private
                                    && r.owner != me
                                    && r.list.contains(&me)
                                    && !r.bans.iter().any(|b| b.account == me && b.on(now))
                            } else {
                                r.access == RoomAccess::Public && self.rank >= r.rank
                            }
                        })
                        .filter(|(_, r)| category.is_none_or(|k| r.category == k))
                        .filter(|(_, r)| {
                            q.as_deref().is_none_or(|q| {
                                r.name.to_lowercase().contains(q)
                                    || r.topic.to_lowercase().contains(q)
                            })
                        })
                        .map(|(id, r)| {
                            let people = presence.get(id).map_or(0, HashMap::len);
                            let item = Obj::new()
                                .str("id", &id.to_string())
                                .str("name", &r.name)
                                .str("topic", &r.topic)
                                .str("category", &r.category)
                                .str("owner", &hex(r.owner))
                                .raw("persistent", if r.persistent { "true" } else { "false" })
                                .num("people", people as u64)
                                .end();
                            (people, r.name.to_lowercase(), item)
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        // The busiest first, then by name.
        found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let total = found.len();
        let page: Vec<String> = found
            .into_iter()
            .skip(from)
            .take(DIRECTORY_PAGE)
            .map(|(_, _, item)| item)
            .collect();
        let next = from + page.len();
        let mut o = Obj::new().str("op", "rooms").raw("items", &list(page));
        if invited {
            o = o.raw("invited", "true");
        }
        Ok(if next < total {
            o.num("more", next as u64).end()
        } else {
            o.null("more").end()
        })
    }

    fn categories(&self) -> Result<String, String> {
        let chat = &self.chat;
        let cache = chat.room_cache()?;
        let items = chat.settings.rooms.categories.iter().map(|k| {
            let n = cache.as_ref().map_or(0, |c| {
                c.values()
                    .filter(|r| {
                        r.access == RoomAccess::Public && self.rank >= r.rank && &r.category == k
                    })
                    .count()
            });
            Obj::new().str("name", k).num("rooms", n as u64).end()
        });
        Ok(Obj::new()
            .str("op", "categories")
            .raw("items", &list(items))
            .end())
    }

    fn create_room(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        let s = &chat.settings.rooms;
        let access = match v.get("access").map(Value::as_str) {
            None => RoomAccess::Public,
            Some(Some(a)) => RoomAccess::from_name(a).ok_or_else(|| {
                error(
                    "chat.bad_room",
                    "`access` is `public`, `unlisted` or `private`.",
                    None,
                )
            })?,
            Some(None) => return Err(bad_room()),
        };
        let needs = if access == RoomAccess::Public {
            RoomRight::Public
        } else {
            RoomRight::Private
        };
        if self.limits.rooms < needs {
            return Err(error(
                "chat.not_allowed",
                "Your role may not make that kind of room.",
                None,
            ));
        }
        let name = plain(v, "name", NAME_MAX, false)?
            .ok_or_else(|| error("chat.bad_room", "A room needs a `name`.", None))?;
        let topic = plain(v, "topic", TOPIC_MAX, true)?.unwrap_or_default();
        let about = plain(v, "about", ABOUT_MAX, true)?.unwrap_or_default();
        let category = match v.get("category").and_then(Value::as_str) {
            None => s.categories[0].clone(),
            Some(k) if s.categories.iter().any(|c| c == k) => k.to_owned(),
            Some(_) => {
                return Err(error(
                    "chat.bad_room",
                    "`category` is one of the site's (`categories`).",
                    None,
                ));
            }
        };
        let rank = match v.get("role").and_then(Value::as_str) {
            None => 0,
            Some(n) => rank_of(n).filter(|r| *r <= self.rank).ok_or_else(|| {
                error(
                    "chat.bad_room",
                    "`role` is `member`, `editor` or `admin`, at most your own.",
                    None,
                )
            })?,
        };
        let persistent = v.get("persistent").and_then(Value::as_bool).unwrap_or(true);
        let _quota = lock(stripe(&chat.account_locks, self.account as u64));
        if chat.owned_by(self.account)? >= s.max_per_account {
            return Err(error(
                "chat.quota",
                "You own as many rooms as you may.",
                None,
            ));
        }
        if access == RoomAccess::Public && chat.public_rooms()? >= s.max {
            return Err(error(
                "chat.full",
                "The site holds as many public rooms as it may.",
                None,
            ));
        }
        let mut usage = chat.start_one(self.account)?;
        let id = ConvId::random().ok_or_else(unavailable)?;
        let c = Conversation {
            id,
            kind: ConvKind::Room,
            members: Vec::new(),
            last: 0,
            at_ms: 0,
        };
        if !chat.store.create(&c).map_err(|_| unavailable())? {
            return Err(unavailable());
        }
        let r = chat.keep_room(
            &id,
            Room {
                name,
                topic,
                category,
                access,
                rank,
                owner: self.account,
                moderators: Vec::new(),
                list: Vec::new(),
                persistent,
                scroll: 0,
                keep: s.max_keep.min(10_000),
                advanced: false,
                slow_secs: 0,
                words: Vec::new(),
                bans: Vec::new(),
                mutes: Vec::new(),
                about,
                pins: Vec::new(),
                links: Vec::new(),
            },
        )?;
        usage.started += 1;
        chat.store
            .set_usage(self.account, usage)
            .map_err(|_| unavailable())?;
        Ok(room_json(&id, &r, 0, true))
    }

    fn enter(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        let id = room_of(v).ok_or_else(bad_room)?;
        let Some(r) = chat.room(&id)? else {
            return Err(not_here());
        };
        if !(r.may_enter(self.account, self.rank, now_ms()) || self.moderates(&r)) {
            return Err(not_here());
        }
        if self.present(&id) {
            return Ok(room_json(&id, &r, chat.people(&id), self.moderates(&r)));
        }
        // Entering is a send: it costs the account's budget, and a delivery
        // for each connection that hears of it.
        chat.charge(self.account, chat.audience(&id, self.account))
            .map_err(slow_down)?;
        let first = {
            let mut presence = lock(&chat.presence);
            let (mine, this) =
                presence
                    .values()
                    .fold((0, 0), |(m, t), p| match p.get(&self.account) {
                        Some(s) => (m + 1, t + usize::from(s.conns.contains(&self.id))),
                        None => (m, t),
                    });
            if this >= ROOMS_PER_CONNECTION || mine >= ROOMS_PER_ACCOUNT {
                return Err(error(
                    "chat.quota",
                    "You are in as many rooms as you may be at once.",
                    None,
                ));
            }
            let room = presence.entry(id).or_default();
            if !room.contains_key(&self.account)
                && room.len() as u64 >= chat.settings.rooms.max_present
            {
                return Err(error("chat.full", "The room is full.", None));
            }
            let seat = room.entry(self.account).or_default();
            seat.rank = self.rank;
            let first = seat.conns.is_empty();
            seat.conns.push(self.id);
            first
        };
        if first {
            let o = Obj::new()
                .str("op", "entered")
                .str("room", &id.to_string())
                .str("account", &hex(self.account));
            // A site admin shows as one in the room's list.
            let entered = if self.rank >= 2 {
                o.raw("admin", "true").end()
            } else {
                o.end()
            };
            chat.push_room(&id, &entered, Some(self.account), Some(self.account), true);
        }
        Ok(room_json(&id, &r, chat.people(&id), self.moderates(&r)))
    }

    fn exit(&self, v: &Value) -> Result<String, String> {
        let chat = &self.chat;
        let id = room_of(v).ok_or_else(bad_room)?;
        let last = {
            let mut presence = lock(&chat.presence);
            let mut last = false;
            if let Some(room) = presence.get_mut(&id)
                && let Some(seat) = room.get_mut(&self.account)
            {
                seat.conns.retain(|c| *c != self.id);
                if seat.conns.is_empty() {
                    room.remove(&self.account);
                    last = true;
                }
                if room.is_empty() {
                    presence.remove(&id);
                }
            }
            last
        };
        if last {
            chat.tell_left(&id, self.account);
        }
        Ok(Obj::new()
            .str("op", "exited")
            .str("room", &id.to_string())
            .str("account", &hex(self.account))
            .end())
    }

    fn who(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        self.chat.charge(self.account, 0).map_err(slow_down)?;
        if !self.present(&id) {
            return Err(error(
                "chat.not_in_room",
                "Enter the room to see who is in it.",
                None,
            ));
        }
        let mut seated: Vec<(u128, u8)> = lock(&self.chat.presence)
            .get(&id)
            .map(|r| r.iter().map(|(a, s)| (*a, s.rank)).collect())
            .unwrap_or_default();
        seated.sort_unstable();
        let people: Vec<u128> = seated.iter().map(|(a, _)| *a).collect();
        let from = number_of(v, "after").unwrap_or(0) as usize;
        let page: Vec<String> = people
            .iter()
            .skip(from)
            .take(WHO_PAGE)
            .map(|a| hex(*a))
            .collect();
        let next = from + page.len();
        let away: Vec<String> = people
            .iter()
            .skip(from)
            .take(WHO_PAGE)
            .filter(|a| self.chat.is_away(**a))
            .map(|a| hex(*a))
            .collect();
        // Statuses of the people on this page the caller may see. One that
        // can't be read now is left out, not the whole list.
        let now = super::now_ms();
        let mut statuses = Vec::new();
        for a in people.iter().skip(from).take(WHO_PAGE) {
            if let Ok(Some(s)) = self.chat.status_of(*a, self.account, now) {
                statuses.push(super::status::status_json(*a, &s));
            }
        }
        // The site's admins there, for the list's badges.
        let admins: Vec<String> = seated
            .iter()
            .skip(from)
            .take(WHO_PAGE)
            .filter(|(_, rank)| *rank >= 2)
            .map(|(a, _)| hex(*a))
            .collect();
        let o = Obj::new()
            .str("op", "who")
            .str("room", &id.to_string())
            .strs("items", page.iter().map(String::as_str))
            .strs("away", away.iter().map(String::as_str))
            .strs("admins", admins.iter().map(String::as_str))
            .raw("statuses", &super::list(statuses));
        Ok(if next < people.len() {
            o.num("more", next as u64).end()
        } else {
            o.null("more").end()
        })
    }

    /// A message in a room: only from a connection in it, past the room's
    /// mutes, slow mode, filters and the budgets.
    pub(super) fn room_send(
        &self,
        id: &ConvId,
        r: &Room,
        access: &Access,
        v: &Value,
        nonce: Option<&str>,
        given: Option<Vec<Span>>,
    ) -> Result<String, String> {
        let chat = &self.chat;
        if !self.present(id) {
            return Err(error(
                "chat.not_in_room",
                "Enter the room to write in it.",
                None,
            ));
        }
        let now = now_ms();
        if let Some(until) = r.muted(self.account, now) {
            return Err(Obj::new()
                .str("op", "error")
                .str("code", "chat.muted")
                .str("message", "You may not write in this room now.")
                .num("until", until)
                .end());
        }
        let moderator = self.moderates(r);
        if r.slow_secs > 0 && !moderator {
            let wait = r.slow_secs * 1000;
            let last = lock(&chat.slow).get(&(*id, self.account)).copied();
            if let Some(at) = last
                && now < at + wait
            {
                return Err(Obj::new()
                    .str("op", "error")
                    .str("code", "chat.slow_mode")
                    .str("message", "The room is in slow mode.")
                    .num("retry_ms", at + wait - now)
                    .end());
            }
        }
        let advanced = self.advanced && r.advanced;
        let given_poll = given.is_some();
        let body = match given {
            Some(body) => super::forward::allowed(body, advanced),
            None => {
                let body = v
                    .get("body")
                    .ok_or_else(|| error("chat.bad_body", "`body` is a list of spans.", None))?;
                read_spans(body, advanced, chat.settings.max_length)
                    .map_err(|why| error("chat.bad_body", why, None))?
            }
        };
        chat.check_files(self.account, id, &body)?;
        let thread = self.reply_to(access, id, v)?;
        let poll = self.poll_asked(v, given_poll, thread, &body)?;
        if poll.is_some() && !r.persistent {
            return Err(error(
                "chat.not_kept",
                "This room keeps no messages, so it takes no polls.",
                None,
            ));
        }
        // The budgets first: a refused message costs a send like any other.
        let others = chat.audience(id, self.account);
        chat.charge(self.account, others).map_err(slow_down)?;
        // Spans are joined as they read, so a word split over two spans is
        // still one word.
        let mut text: String = body.iter().map(|s| s.text.as_str()).collect();
        if poll.is_some() {
            text.push(' ');
            text.push_str(&super::polls::words(poll.as_ref()));
        }
        if filtered(&text, &chat.site_words, &r.words) {
            if chat.log_filtered(self.account, now) {
                chat.audit(self.account, "chat.filtered", self.account, id);
            }
            return Err(error(
                "chat.filtered",
                "The message holds a word this room does not allow.",
                None,
            ));
        }
        if !chat.realm_take(others) {
            return Err(slow_down(1000));
        }
        let mut m = Message {
            conversation: *id,
            number: 0,
            author: self.account,
            at_ms: now,
            body,
            edited_ms: 0,
            deleted_by: None,
            reactions: Vec::new(),
            thread,
            replies: 0,
            reply_ms: 0,
            poll: poll.map(Box::new),
        };
        let mut replied = None;
        if r.persistent {
            let _quota = lock(stripe(&chat.account_locks, self.account as u64));
            let mut usage = chat.store.usage(self.account).map_err(|_| unavailable())?;
            if chat.settings.max_messages > 0 && usage.messages >= chat.settings.max_messages {
                return Err(error(
                    "chat.quota",
                    "You have sent as many messages as you may keep.",
                    None,
                ));
            }
            {
                let _numbering = chat.conversation_lock(id);
                let held = chat.thread_for_reply(id, thread)?;
                let last = chat
                    .store
                    .conversation(id)
                    .map_err(|_| unavailable())?
                    .map_or(0, |c| c.last);
                m.number = last + 1;
                let mut kept = false;
                for _ in 0..super::NUMBER_TRIES {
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
                    .set_last(id, m.number, m.at_ms)
                    .map_err(|_| unavailable())?;
                if let Some((p, t)) = held {
                    replied = Some((p, chat.add_reply(&m, p, t)?));
                }
                // The room keeps its last `keep`: the one before them goes.
                if m.number > r.keep {
                    let n = m.number - r.keep;
                    let _ = chat.store.delete_messages(id, n, n);
                }
            }
            usage.messages += 1;
            let _ = chat.store.set_usage(self.account, usage);
        } else {
            let mut numbers = lock(&chat.room_numbers);
            let n = numbers.entry(*id).or_insert(0);
            *n += 1;
            m.number = *n;
        }
        chat.wrote(id, self.account, now);
        chat.mention_in_room(id, r, &m);
        if self.moderates(r)
            && let Some(which) = super::mentions::everyone(&m)
        {
            chat.mention_everyone(id, r, &m, which);
        }
        let push = super::threads::message_push(&m, replied.as_ref().map(|(_, (n, _))| *n));
        chat.push_room(id, &push, Some(self.account), None, false);
        if let Some((parent, (_, followers))) = replied {
            chat.tell_followers(id, parent, &m, followers, |a| {
                let rank = if chat.directory.is_admin(a) { 2 } else { 0 };
                r.may_enter(a, rank, now)
            });
        }
        let o = Obj::new()
            .str("op", "sent")
            .str("conversation", &id.to_string())
            .num("number", m.number);
        Ok(match nonce {
            Some(n) => o.str("nonce", n).end(),
            None => o.end(),
        })
    }

    fn room_settings(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let me = self.account;
        let rank = self.rank;
        let s = self.chat.settings.rooms.clone();
        let name = plain(v, "name", NAME_MAX, false)?;
        let topic = plain(v, "topic", TOPIC_MAX, true)?;
        let about = plain(v, "about", ABOUT_MAX, true)?;
        let bad = |what: &str| error("chat.bad_room", what, None);
        let category = match v.get("category").map(Value::as_str) {
            None => None,
            Some(Some(k)) if s.categories.iter().any(|c| c == k) => Some(k.to_owned()),
            Some(_) => return Err(bad("`category` is one of the site's.")),
        };
        let access = match v.get("access").map(Value::as_str) {
            None => None,
            Some(Some(a)) => Some(
                RoomAccess::from_name(a)
                    .ok_or_else(|| bad("`access` is `public`, `unlisted` or `private`."))?,
            ),
            Some(None) => return Err(bad("`access` is a word.")),
        };
        let role =
            match v.get("role").map(Value::as_str) {
                None => None,
                Some(Some(n)) => Some(rank_of(n).filter(|r| *r <= rank).ok_or_else(|| {
                    bad("`role` is `member`, `editor` or `admin`, at most yours.")
                })?),
                Some(None) => return Err(bad("`role` is a word.")),
            };
        let num = |key: &str, hi: u64| -> Result<Option<u64>, String> {
            match v.get(key) {
                None => Ok(None),
                Some(_) => number_of(v, key)
                    .filter(|n| *n <= hi)
                    .map(Some)
                    .ok_or_else(|| bad(&format!("`{key}` is a number up to {hi}."))),
            }
        };
        let scroll = num("scroll", s.max_keep)?;
        let keep = num("keep", s.max_keep)?.map(|k| k.max(1));
        let slow = num("slow", 3600)?;
        let persistent = match v.get("persistent") {
            None => None,
            Some(p) => Some(
                p.as_bool()
                    .ok_or_else(|| bad("`persistent` is true or false."))?,
            ),
        };
        let advanced = match v.get("marks").map(Value::as_str) {
            None => None,
            Some(Some("basic")) => Some(false),
            Some(Some("advanced")) => Some(true),
            Some(_) => return Err(bad("`marks` is `basic` or `advanced`.")),
        };
        let words = match v.get("words") {
            None => None,
            Some(w) => {
                let w = w
                    .as_arr()
                    .ok_or_else(|| bad("`words` is a list of words."))?;
                if w.len() > ROOM_WORDS {
                    return Err(bad("A room's filter holds at most 100 words."));
                }
                Some(
                    w.iter()
                        .map(|x| x.as_str().and_then(filter_word))
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(|| bad("Each of `words` is one word."))?,
                )
            }
        };
        let owners_only = name.is_some()
            || category.is_some()
            || access.is_some()
            || role.is_some()
            || scroll.is_some()
            || keep.is_some()
            || persistent.is_some()
            || advanced.is_some();
        // Making a room public takes the right to make public rooms.
        if access == Some(RoomAccess::Public) && self.limits.rooms < RoomRight::Public {
            return Err(error(
                "chat.not_allowed",
                "Your role may not make that kind of room.",
                None,
            ));
        }
        let chat = &self.chat;
        let public_now = chat.public_rooms()?;
        let max_public = s.max;
        let mut before: Option<(bool, u64)> = None;
        let (staff, r) = self.change_room(&id, |r| {
            let owner = r.owner == me;
            let moderator = r.moderators.contains(&me);
            let staff = !owner && !moderator && rank >= 2 && r.access != RoomAccess::Private;
            // Moderators and site staff may change the topic, description,
            // slow mode and words only; the rest is the owner's.
            let may = owner || ((moderator || staff) && !owners_only);
            if !may {
                return Err(not_allowed());
            }
            if access == Some(RoomAccess::Public)
                && r.access != RoomAccess::Public
                && public_now >= max_public
            {
                return Err(error(
                    "chat.full",
                    "The site holds as many public rooms as it may.",
                    None,
                ));
            }
            before = Some((r.persistent, r.keep));
            if let Some(x) = name {
                r.name = x;
            }
            if let Some(x) = topic {
                r.topic = x;
            }
            if let Some(x) = about {
                r.about = x;
            }
            if let Some(x) = category {
                r.category = x;
            }
            if let Some(x) = access {
                r.access = x;
            }
            if let Some(x) = role {
                r.rank = x;
            }
            if let Some(x) = scroll {
                r.scroll = x;
            }
            if let Some(x) = keep {
                r.keep = x;
            }
            if let Some(x) = slow {
                r.slow_secs = x;
            }
            if let Some(x) = persistent {
                r.persistent = x;
            }
            if let Some(x) = advanced {
                r.advanced = x;
            }
            if let Some(x) = words {
                r.words = x;
            }
            Ok(staff)
        })?;
        chat.audit(
            me,
            if staff {
                "chat.staff_room_settings"
            } else {
                "chat.room_settings"
            },
            r.owner,
            &id,
        );
        // What it keeps follows the change now, not one message at a time.
        let last = chat
            .store
            .conversation(&id)
            .map_err(|_| unavailable())?
            .map_or(0, |c| c.last);
        if let Some((was_persistent, was_keep)) = before {
            if was_persistent && !r.persistent {
                // Nothing kept from now on: what was kept goes, and the
                // numbers go on from the last one.
                lock(&chat.room_numbers).insert(id, last);
                chat.purge(id, 1, last, Vec::new());
            } else if !was_persistent && r.persistent {
                let n = lock(&chat.room_numbers).remove(&id).unwrap_or(0);
                if n > last {
                    let _ = chat.store.set_last(&id, n, now_ms());
                }
            } else if r.persistent && r.keep < was_keep && last > r.keep {
                let from = last.saturating_sub(was_keep).saturating_add(1).max(1);
                chat.purge(id, from, last - r.keep, Vec::new());
            }
        }
        let people = chat.people(&id);
        chat.push_room(
            &id,
            &room_json(&id, &r, people, false),
            None,
            Some(me),
            true,
        );
        // Anyone who may no longer enter is put out.
        chat.recheck_room(&id, &r);
        Ok(room_json(&id, &r, chat.people(&id), true))
    }

    fn hold(&self, v: &Value, kind: HoldKind) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let target = super::account_of(v, "account").ok_or_else(|| {
            error(
                "chat.bad_account",
                "`account` is an account id (32 hex digits).",
                None,
            )
        })?;
        let me = self.account;
        if target == me {
            return Err(error("chat.self", "Not on yourself.", None));
        }
        let minutes = number_of(v, "minutes").unwrap_or(match kind {
            HoldKind::Kick => KICK_MINUTES,
            _ => 0,
        });
        let now = now_ms();
        let until = if minutes == 0 {
            0
        } else {
            now.saturating_add(minutes.saturating_mul(MINUTE_MS))
        };
        let rank = self.rank;
        let chat = &self.chat;
        // Only someone: in the room, on its list, or an account that is
        // there to write to. Made-up ids would only fill the record.
        let here = lock(&chat.presence)
            .get(&id)
            .is_some_and(|p| p.contains_key(&target));
        let (staff, r) = self.change_room(&id, |r| {
            let owner = r.owner == me;
            let moderator = r.moderators.contains(&me);
            let staff = !owner && !moderator && rank >= 2 && r.access != RoomAccess::Private;
            if !(owner || moderator || staff) {
                return Err(not_allowed());
            }
            // Never the owner; a moderator never another moderator.
            if target == r.owner || (!owner && r.moderators.contains(&target)) {
                return Err(not_allowed());
            }
            if !(here || r.list.contains(&target) || chat.directory.reachable(target)) {
                return Err(cannot_write());
            }
            if kind != HoldKind::Mute {
                r.moderators.retain(|m| *m != target);
            }
            let holds = match kind {
                HoldKind::Mute => &mut r.mutes,
                HoldKind::Kick | HoldKind::Ban => &mut r.bans,
            };
            holds.retain(|h| h.account != target);
            if holds.len() >= MAX_HOLDS {
                return Err(error(
                    "chat.full",
                    "The room holds as many as it may.",
                    None,
                ));
            }
            holds.push(Hold {
                account: target,
                until_ms: until,
            });
            Ok(staff)
        })?;
        let (op, action) = match (kind, staff) {
            (HoldKind::Mute, false) => ("muted", "chat.room_mute"),
            (HoldKind::Mute, true) => ("muted", "chat.staff_room_mute"),
            (HoldKind::Kick, false) => ("kicked", "chat.room_kick"),
            (HoldKind::Kick, true) => ("kicked", "chat.staff_room_kick"),
            (HoldKind::Ban, false) => ("banned", "chat.room_ban"),
            (HoldKind::Ban, true) => ("banned", "chat.staff_room_ban"),
        };
        chat.audit(me, action, target, &id);
        // The target hears it on its connections in the room, then is put
        // out of it when kicked or banned.
        let conns: Vec<u64> = lock(&chat.presence)
            .get(&id)
            .and_then(|p| p.get(&target).map(|s| s.conns.clone()))
            .unwrap_or_default();
        chat.push_to(target, &conns, &hold_event(op, &id, until, me));
        if kind != HoldKind::Mute {
            chat.put_out(&id, target);
        }
        chat.recheck_room(&id, &r);
        Ok(Obj::new()
            .str("op", op)
            .str("room", &id.to_string())
            .str("account", &hex(target))
            .num("until", until)
            .end())
    }

    fn lift(&self, v: &Value, ban: bool) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let target = super::account_of(v, "account").ok_or_else(|| {
            error(
                "chat.bad_account",
                "`account` is an account id (32 hex digits).",
                None,
            )
        })?;
        let me = self.account;
        let rank = self.rank;
        self.change_room(&id, |r| {
            let staff = rank >= 2 && r.access != RoomAccess::Private;
            if !(r.owner == me || r.moderators.contains(&me) || staff) {
                return Err(not_allowed());
            }
            if ban {
                r.bans.retain(|h| h.account != target);
            } else {
                r.mutes.retain(|h| h.account != target);
            }
            Ok(())
        })?;
        self.chat.audit(
            me,
            if ban {
                "chat.room_unban"
            } else {
                "chat.room_unmute"
            },
            target,
            &id,
        );
        Ok(Obj::new()
            .str("op", if ban { "unbanned" } else { "unmuted" })
            .str("room", &id.to_string())
            .str("account", &hex(target))
            .end())
    }

    fn room_role(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let target = super::account_of(v, "account").ok_or_else(|| {
            error(
                "chat.bad_account",
                "`account` is an account id (32 hex digits).",
                None,
            )
        })?;
        let moderator = match v.get("role").and_then(Value::as_str) {
            Some("moderator") => true,
            Some("member") => false,
            _ => {
                return Err(error(
                    "chat.bad_role",
                    "`role` is `moderator` or `member`.",
                    None,
                ));
            }
        };
        let me = self.account;
        let ((), r) = self.change_room(&id, |r| {
            if r.owner != me || target == me {
                return Err(not_allowed());
            }
            r.moderators.retain(|m| *m != target);
            if moderator {
                if r.moderators.len() >= 100 {
                    return Err(error(
                        "chat.full",
                        "A room has at most 100 moderators.",
                        None,
                    ));
                }
                r.moderators.push(target);
            }
            Ok(())
        })?;
        self.chat.audit(me, "chat.room_role", target, &id);
        let people = self.chat.people(&id);
        self.chat.push_room(
            &id,
            &room_json(&id, &r, people, false),
            None,
            Some(me),
            true,
        );
        self.chat.recheck_room(&id, &r);
        Ok(room_json(&id, &r, self.chat.people(&id), true))
    }

    /// Puts `account` on a private room's list, or takes it off (its
    /// owner or a moderator; anyone may take themselves off).
    fn room_list(&self, v: &Value, on: bool) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let target = super::account_of(v, "account").ok_or_else(|| {
            error(
                "chat.bad_account",
                "`account` is an account id (32 hex digits).",
                None,
            )
        })?;
        let me = self.account;
        let chat = &self.chat;
        if on {
            chat.charge(me, chat.connections(&[target]))
                .map_err(slow_down)?;
        }
        let cap = chat.settings.rooms.max_present;
        let (name, r) = self.change_room(&id, |r| {
            // Anyone may take themselves off a list (turning an invite down).
            let own = !on && target == me;
            if !(own || r.owner == me || r.moderators.contains(&me)) {
                return Err(not_allowed());
            }
            if r.access != RoomAccess::Private {
                return Err(error(
                    "chat.bad_room",
                    "Only a private room has a list.",
                    None,
                ));
            }
            if on {
                let now = now_ms();
                let banned = r.bans.iter().any(|b| b.account == target && b.on(now));
                if banned || !chat.may_write(me, target)? {
                    return Err(cannot_write());
                }
                if !r.list.contains(&target) {
                    if r.list.len() as u64 >= cap {
                        return Err(error("chat.full", "The room's list is full.", None));
                    }
                    r.list.push(target);
                }
            } else {
                r.list.retain(|a| *a != target);
            }
            Ok(r.name.clone())
        })?;
        if on {
            chat.push(
                target,
                &Obj::new()
                    .str("op", "room_invited")
                    .str("room", &id.to_string())
                    .str("name", &name)
                    .str("by", &hex(me))
                    .end(),
            );
        } else {
            chat.recheck_room(&id, &r);
        }
        Ok(Obj::new()
            .str("op", if on { "room_invite" } else { "room_uninvite" })
            .str("room", &id.to_string())
            .str("account", &hex(target))
            .end())
    }

    fn delete_room(&self, v: &Value) -> Result<String, String> {
        let id = room_of(v).ok_or_else(bad_room)?;
        let chat = &self.chat;
        let staff;
        let owner;
        let last;
        {
            let _order = chat.conversation_lock(&id);
            let Some(r) = chat.room(&id)? else {
                return Err(not_here());
            };
            // A site admin may close any room, a private one too (without
            // reading it), so abuse there is never out of reach.
            staff = r.owner != self.account;
            owner = r.owner;
            if staff && self.rank < 2 {
                return Err(if r.may_enter(self.account, self.rank, now_ms()) {
                    not_allowed()
                } else {
                    not_here()
                });
            }
            last = chat
                .store
                .conversation(&id)
                .map_err(|_| unavailable())?
                .map_or(0, |c| c.last);
            chat.store
                .delete_conversation(&id)
                .map_err(|_| unavailable())?;
            if let Some(c) = chat.room_cache()?.as_mut() {
                c.remove(&id);
            }
        }
        chat.purge(id, 1, last, Vec::new());
        lock(&chat.slow).retain(|(room, _), _| *room != id);
        chat.audit(
            self.account,
            if staff {
                "chat.staff_delete_room"
            } else {
                "chat.delete_room"
            },
            owner,
            &id,
        );
        let closed = Obj::new()
            .str("op", "room_closed")
            .str("room", &id.to_string())
            .end();
        chat.push_room(&id, &closed, None, None, false);
        lock(&chat.presence).remove(&id);
        lock(&chat.room_numbers).remove(&id);
        Ok(closed)
    }
}

impl ChatConn {
    /// A site admin bans an account from the whole site: its sessions,
    /// keys and connections end. Never another admin, never oneself.
    fn ban_account(&self, v: &Value) -> Result<String, String> {
        let target = super::account_of(v, "account").ok_or_else(|| {
            error(
                "chat.bad_account",
                "`account` is an account id (32 hex digits).",
                None,
            )
        })?;
        let chat = &self.chat;
        if self.rank < 2 || target == self.account || chat.directory.is_admin(target) {
            return Err(error(
                "chat.not_allowed",
                "Only a site admin may ban an account, and never an admin.",
                None,
            ));
        }
        if !chat.directory.ban(target) {
            return Err(unavailable());
        }
        // The room it came from, when one is named, goes in the line.
        let at = room_of(v).unwrap_or(ConvId([0; 16]));
        chat.audit(self.account, "chat.staff_ban_account", target, &at);
        Ok(Obj::new()
            .str("op", "account_banned")
            .str("account", &hex(target))
            .end())
    }
}

/// What a moderator holds someone to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HoldKind {
    Mute,
    Kick,
    Ban,
}

/// What `history` gives in a room: nothing from an ephemeral one, and no
/// further back than the room's scroll and what it keeps.
pub(super) fn floor(r: &Room, last: u64) -> Option<u64> {
    if !r.persistent {
        return None;
    }
    let kept = last.saturating_sub(r.keep).saturating_add(1).max(1);
    let scroll = match r.scroll {
        0 => 1,
        s => last.saturating_sub(s).saturating_add(1).max(1),
    };
    Some(kept.max(scroll))
}

impl Access {
    /// The room, for a room's access.
    pub(super) fn room(&self) -> Option<&Arc<Room>> {
        match self {
            Access::Room(_, r) => Some(r),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_room_record_reads_back_and_filters_match_whole_words() {
        let r = Room {
            name: "Lobby".to_owned(),
            topic: "Say \"hi\"".to_owned(),
            category: "general".to_owned(),
            access: RoomAccess::Unlisted,
            rank: 1,
            owner: 1,
            moderators: vec![2],
            list: vec![3],
            persistent: false,
            scroll: 10,
            keep: 20,
            advanced: true,
            slow_secs: 5,
            words: vec!["darn".to_owned()],
            bans: vec![Hold {
                account: 4,
                until_ms: 0,
            }],
            mutes: vec![Hold {
                account: 5,
                until_ms: 9,
            }],
            about: "All about \"hi\"".to_owned(),
            pins: vec![3, 7],
            links: vec![InviteLink {
                id: 0xab,
                hash: [7; 32],
                by: 2,
                made_ms: 10,
                until_ms: 99,
                uses: 1,
                used: 0,
            }],
        };
        assert_eq!(Room::from_json(&r.to_json()), Some(r.clone()));
        // A record from before links reads with none.
        let old = r.to_json();
        let cut = old.find(",\"links\"").expect("links");
        let old = format!("{}}}", &old[..cut]);
        let read = Room::from_json(&old).expect("old record");
        assert!(read.links.is_empty() && read.pins == r.pins, "{old}");
        let words = vec!["darn".to_owned()];
        assert!(filtered("well, DARN it", &HashSet::new(), &words));
        assert!(!filtered("darning socks", &HashSet::new(), &words));
        assert!(!filtered("anything", &HashSet::new(), &[]));
        assert_eq!(filter_word("Darn"), Some("darn".to_owned()));
        assert_eq!(filter_word("two words"), None);
    }
}
