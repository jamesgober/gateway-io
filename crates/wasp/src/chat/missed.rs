//! Mail about what someone missed (G-145). A message to them in a direct
//! conversation or a group, or their name in a room that keeps its
//! messages, while they have no connection open, waits
//! `chat.mail_after_minutes` (15). If it is still unread then and they are
//! still away, one short mail says who wrote and where, never what. After
//! that no more mail until they come back, and never two within an hour.
//!
//! Nothing is mailed from a muted conversation, from someone they blocked
//! or muted, or to an account that turned it off on its account page (the
//! site's [`Mailer`] checks that). Nothing is mailed or pushed to an
//! account that no longer exists: a removed account's browsers are
//! forgotten at the first push that would have gone to them. What waits is
//! kept in memory: a restart
//! forgets it, and they still see it all in the chat. Connections are this
//! process's own, as for presence.

use super::push::PushKey;
use super::push_send::{Pusher, Sent, Urgency};
use super::{Chat, ConvId, lock, now_ms};
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Sends the mail: the site's side, which knows the address and whether
/// the account wants it.
pub trait Mailer: Send + Sync + 'static {
    /// Mails `account` the places in `missed`; whether it went.
    fn mail(&self, account: u128, missed: &[Missed]) -> bool;
}

/// One place an account was written to while away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Missed {
    /// A direct message from this person.
    Direct(String),
    /// Messages in this group.
    Group(String),
    /// Their name in this room.
    Mention(String),
}

/// Never two mails to one account within this.
pub const MAIL_EVERY_MS: u64 = 3_600_000;

/// How long an account mailed and not back since is remembered.
const MAILED_KEEP_MS: u64 = 30 * 24 * 3_600_000;

/// The most accounts waiting at once: past it, new ones are not kept.
const WAITING_MAX: usize = 50_000;

/// The most places kept for one account.
const PLACES_MAX: usize = 10;

/// How often the watcher looks for mail that is due.
const LOOK_EVERY: Duration = Duration::from_secs(30);

/// Never two pushes to one account within this: the notification a push
/// shows says everything missed so far, so the next one only updates it.
pub const PUSH_EVERY_MS: u64 = 60_000;

/// The most accounts waiting for the push thread: past it, a push is
/// dropped (what was missed still shows with the next one, or in the chat).
const PUSH_QUEUE: usize = 1024;

/// What a place is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Direct,
    Group,
    Mention,
}

#[derive(Clone, Copy, Debug)]
struct Place {
    id: ConvId,
    kind: Kind,
    /// The newest message there that was missed.
    number: u64,
    /// Who wrote it.
    from: u128,
}

#[derive(Debug)]
struct Pending {
    /// When the first missed message came.
    since: u64,
    places: Vec<Place>,
}

/// What waits to be mailed, and who was mailed.
#[derive(Debug, Default)]
pub(super) struct Waiting {
    pending: HashMap<u128, Pending>,
    /// When each account was last mailed, and whether it came back since.
    mailed: HashMap<u128, (u64, bool)>,
    /// What each account missed since it was last here, for the
    /// notification a push wakes its browser to show (G-156).
    push: HashMap<u128, Vec<Place>>,
    /// When each account was last pushed to.
    pushed: HashMap<u128, u64>,
}

/// Notes message `number` from `from` in `id` among `places`: the place's
/// newest, or a new place while there are fewer than [`PLACES_MAX`].
fn note(places: &mut Vec<Place>, id: &ConvId, kind: Kind, number: u64, from: u128) {
    if let Some(place) = places.iter_mut().find(|x| x.id == *id) {
        place.number = place.number.max(number);
        place.from = from;
    } else if places.len() < PLACES_MAX {
        places.push(Place {
            id: *id,
            kind,
            number,
            from,
        });
    }
}

/// What a notification says about `missed`: who wrote and where, never
/// what, the first three places and how many more.
#[must_use]
pub fn push_words(missed: &[Missed]) -> String {
    let mut lines: Vec<String> = missed
        .iter()
        .take(3)
        .map(|m| match m {
            Missed::Direct(who) => format!("{who} sent you a message"),
            Missed::Group(group) => format!("New messages in the group {group}"),
            Missed::Mention(room) => format!("You were mentioned in the room {room}"),
        })
        .collect();
    match missed.len() {
        0..=3 => {}
        4 => lines.push("and 1 more place".to_owned()),
        n => lines.push(format!("and {} more places", n - 3)),
    }
    lines.join("\n")
}

impl Chat {
    /// Mails what people miss through `mailer`, when `chat.mail_after_minutes`
    /// is not 0. The first mailer set is the one used; a watcher thread
    /// looks for due mail until the messenger is dropped.
    pub fn mail_missed(self: &Arc<Chat>, mailer: Arc<dyn Mailer>) {
        if self.settings.mail_after_minutes == 0 || self.mailer.set(mailer).is_err() {
            return;
        }
        let chat: Weak<Chat> = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("wasp-chat-mail".to_owned())
            .spawn(move || {
                loop {
                    std::thread::sleep(LOOK_EVERY);
                    let Some(chat) = chat.upgrade() else {
                        return;
                    };
                    chat.mail_due(now_ms());
                }
            });
        if let Err(e) = spawned {
            crate::events::warn(format!("chat mail: no watcher thread: {e}"));
        }
    }

    /// Notes that `account`, if away, missed message `number` from `from`
    /// in conversation `id`.
    pub(super) fn missed(&self, account: u128, id: &ConvId, kind: Kind, number: u64, from: u128) {
        let push = self.push_key.get().is_some();
        if (self.mailer.get().is_none() && !push) || lock(&self.live).contains_key(&account) {
            return;
        }
        let now = now_ms();
        let mut w = lock(&self.waiting);
        if push && (w.push.contains_key(&account) || w.push.len() < WAITING_MAX) {
            note(w.push.entry(account).or_default(), id, kind, number, from);
            if let Some(queue) = self.push_queue.get() {
                let due = |at: &u64| now.saturating_sub(*at) >= PUSH_EVERY_MS;
                if w.pushed.len() >= WAITING_MAX {
                    w.pushed.retain(|_, at| !due(at));
                }
                let room = w.pushed.len() < WAITING_MAX || w.pushed.contains_key(&account);
                if room && w.pushed.get(&account).is_none_or(due) {
                    w.pushed.insert(account, now);
                    let urgency = match kind {
                        Kind::Direct => Urgency::High,
                        Kind::Group | Kind::Mention => Urgency::Normal,
                    };
                    let _ = queue.try_send((account, urgency));
                }
            }
        }
        if self.mailer.get().is_none() {
            return;
        }
        // Told already and not back since: the mail said to come and look.
        if w.mailed.get(&account).is_some_and(|(_, back)| !back) {
            return;
        }
        if !w.pending.contains_key(&account) && w.pending.len() >= WAITING_MAX {
            return;
        }
        let p = w.pending.entry(account).or_insert_with(|| Pending {
            since: now,
            places: Vec::new(),
        });
        note(&mut p.places, id, kind, number, from);
    }

    /// `account` opened a connection: what it missed is in front of it.
    pub(super) fn back(&self, account: u128) {
        let mut w = lock(&self.waiting);
        w.pending.remove(&account);
        w.push.remove(&account);
        if let Some((_, back)) = w.mailed.get_mut(&account) {
            *back = true;
        }
    }

    /// Mails everyone whose wait is over at `now`; how many mails went.
    pub(crate) fn mail_due(&self, now: u64) -> usize {
        let Some(mailer) = self.mailer.get() else {
            return 0;
        };
        let after = self.settings.mail_after_minutes.saturating_mul(60_000);
        let due: Vec<(u128, Vec<Place>)> = {
            let mut w = lock(&self.waiting);
            let Waiting {
                pending, mailed, ..
            } = &mut *w;
            mailed.retain(|_, (at, back)| {
                let age = now.saturating_sub(*at);
                age < MAIL_EVERY_MS || (!*back && age < MAILED_KEEP_MS)
            });
            let ready: Vec<u128> = pending
                .iter()
                .filter(|(a, p)| {
                    now.saturating_sub(p.since) >= after
                        // Back within the hour after a mail: it waits more.
                        && mailed
                            .get(a)
                            .is_none_or(|(at, _)| now.saturating_sub(*at) >= MAIL_EVERY_MS)
                })
                .map(|(a, _)| *a)
                .collect();
            ready
                .into_iter()
                .filter_map(|a| pending.remove(&a).map(|p| (a, p.places)))
                .collect()
        };
        let mut sent = 0;
        for (account, places) in due {
            if lock(&self.live).contains_key(&account) || !self.directory.reachable(account) {
                continue;
            }
            let missed = self.still_missed(account, &places);
            if missed.is_empty() || lock(&self.live).contains_key(&account) {
                continue;
            }
            if mailer.mail(account, &missed) {
                lock(&self.waiting).mailed.insert(account, (now, false));
                sent += 1;
            }
        }
        sent
    }

    /// Pushes to the browsers of people who miss something, through
    /// `pusher`, once the site has a push key ([`Chat::use_push`]). The
    /// first pusher set is the one used; a thread sends until the messenger
    /// is dropped.
    pub fn push_missed(self: &Arc<Chat>, pusher: Arc<dyn Pusher>) {
        let Some(key) = self.push_key.get().cloned() else {
            return;
        };
        let (queue, waiting) = std::sync::mpsc::sync_channel(PUSH_QUEUE);
        if self.push_queue.set(queue).is_err() {
            return;
        }
        let chat: Weak<Chat> = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("wasp-chat-push".to_owned())
            .spawn(move || {
                // Ends when the messenger, which holds the other end, goes.
                for (account, urgency) in waiting {
                    let Some(chat) = chat.upgrade() else {
                        return;
                    };
                    chat.push_now(&*pusher, &*key, account, urgency);
                }
            });
        if let Err(e) = spawned {
            crate::events::warn(format!("chat push: no push thread: {e}"));
        }
    }

    /// Pushes to every browser of `account`, if it is still away and still
    /// has something unread to be told about; how many pushes went. A
    /// browser the push service says is gone is forgotten, and so is every
    /// browser of an account that was removed: nothing is pushed to it.
    pub(crate) fn push_now(
        &self,
        pusher: &dyn Pusher,
        key: &dyn PushKey,
        account: u128,
        urgency: Urgency,
    ) -> usize {
        if lock(&self.live).contains_key(&account) || self.push_summary(account).is_empty() {
            return 0;
        }
        let Ok(subs) = self.store.push_subs(account) else {
            return 0;
        };
        if !subs.is_empty() && self.directory.gone(account) {
            let _ = self.store.set_push_subs(account, &[]);
            return 0;
        }
        let current = key.public_key();
        let mut sent = 0;
        for sub in subs {
            if sub.key != current {
                // Made under a key the site no longer has: the push service
                // would refuse it. The browser subscribes again when it is
                // next on the chat page.
                let _ = self.push_gone(account, &sub.endpoint);
                continue;
            }
            match pusher.push(key, &sub.endpoint, urgency) {
                Sent::Done => sent += 1,
                Sent::Gone => {
                    let _ = self.push_gone(account, &sub.endpoint);
                }
                Sent::Later => {}
                Sent::Refused => {
                    // The host only: the rest of an endpoint is the
                    // browser's address and stays private.
                    let host = sub.endpoint.split('/').nth(2).unwrap_or("");
                    crate::events::warn(format!("chat push: {host} refused a push"));
                }
            }
        }
        sent
    }

    /// What `account` missed since it was last here and has still not
    /// read, by name: what a push's notification says.
    pub fn push_summary(&self, account: u128) -> Vec<Missed> {
        let places = lock(&self.waiting)
            .push
            .get(&account)
            .cloned()
            .unwrap_or_default();
        self.still_missed(account, &places)
    }

    /// Of `places`, the ones `account` has still not read, by name.
    fn still_missed(&self, account: u128, places: &[Place]) -> Vec<Missed> {
        let mentions: Vec<ConvId> = if places.iter().any(|p| p.kind == Kind::Mention) {
            self.store
                .mentions_of(account)
                .map(|m| m.into_iter().map(|(id, _, _)| id).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut out = Vec::new();
        for p in places {
            if self.shuts_out(account, p.from) {
                continue;
            }
            let unread = match p.kind {
                Kind::Mention => mentions.contains(&p.id),
                Kind::Direct | Kind::Group => {
                    !self.store.muted(&p.id, account).unwrap_or(true)
                        && self
                            .store
                            .read_marker(&p.id, account)
                            .is_ok_and(|read| read < p.number)
                }
            };
            if !unread {
                continue;
            }
            let named = match p.kind {
                Kind::Direct => Some(Missed::Direct(
                    self.directory
                        .name_of(p.from)
                        .unwrap_or_else(|| "Someone".to_owned()),
                )),
                Kind::Group => match self.group(&p.id) {
                    Ok(Some(g)) if g.member(account).is_some() => {
                        Some(Missed::Group(g.name.clone()))
                    }
                    _ => None,
                },
                Kind::Mention => match self.room(&p.id) {
                    Ok(Some(r)) => Some(Missed::Mention(r.name.clone())),
                    _ => None,
                },
            };
            if let Some(m) = named.filter(|m| !out.contains(m)) {
                out.push(m);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::store::MemoryChat;
    use super::super::{ChatConn, ChatSettings, Directory};
    use super::*;
    use crate::json::Value;
    use std::sync::Mutex;

    struct Names;
    impl Directory for Names {
        fn reachable(&self, account: u128) -> bool {
            account != 404
        }
        fn name_of(&self, account: u128) -> Option<String> {
            Some(format!("P{account}"))
        }
    }

    /// Keeps what it was asked to mail; account 7 turned the mail off.
    #[derive(Default)]
    struct Outbox(Mutex<Vec<(u128, Vec<Missed>)>>);
    impl Mailer for Outbox {
        fn mail(&self, account: u128, missed: &[Missed]) -> bool {
            if account == 7 {
                return false;
            }
            lock(&self.0).push((account, missed.to_vec()));
            true
        }
    }

    impl Outbox {
        fn take(&self) -> Vec<(u128, Vec<Missed>)> {
            std::mem::take(&mut *lock(&self.0))
        }
    }

    const MIN: u64 = 60_000;

    fn member(chat: &Arc<Chat>, n: u128) -> ChatConn {
        chat.connection(n, crate::site_nex::MEMBER)
    }

    fn str_of(answer: &str, key: &str) -> String {
        crate::json::parse(answer)
            .ok()
            .and_then(|v| v.get(key).and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| panic!("no {key}: {answer}"))
    }

    fn dm(from: &ChatConn, to: u128) -> String {
        str_of(
            &from.handle(&format!(r#"{{"op":"open","with":"{to:032x}"}}"#)),
            "id",
        )
    }

    fn say(from: &ChatConn, id: &str) {
        let a = from.handle(&format!(
            r#"{{"op":"send","conversation":"{id}","body":[{{"text":"hi"}}]}}"#
        ));
        assert_eq!(str_of(&a, "op"), "sent", "{a}");
    }

    fn mailed(settings: ChatSettings) -> (Arc<Chat>, Arc<Outbox>) {
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Names),
            "users",
            settings,
        );
        let out = Arc::new(Outbox::default());
        chat.mail_missed(out.clone());
        (chat, out)
    }

    #[test]
    fn a_push_summary_says_who_and_where_until_they_come_back() {
        struct Key;
        impl crate::chat::push::PushKey for Key {
            fn public_key(&self) -> String {
                String::new()
            }
            fn sign(&self, _: &[u8]) -> Option<[u8; 64]> {
                Some([7; 64])
            }
        }
        // No mailer: pushes alone keep what was missed.
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Names),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let to_bob = dm(&ann, 2);
        say(&ann, &to_bob);
        assert!(
            chat.push_summary(2).is_empty(),
            "nothing kept before push is on"
        );
        chat.use_push(Arc::new(Key));
        say(&ann, &to_bob);
        say(&ann, &to_bob);
        let missed = chat.push_summary(2);
        assert_eq!(missed, vec![Missed::Direct("P1".to_owned())]);
        assert_eq!(push_words(&missed), "P1 sent you a message");
        // Muted: not said.
        let bob = member(&chat, 2);
        bob.handle(&format!(
            r#"{{"op":"mute","conversation":"{to_bob}","on":true}}"#
        ));
        assert!(chat.push_summary(2).is_empty(), "muted");
        bob.handle(&format!(
            r#"{{"op":"mute","conversation":"{to_bob}","on":false}}"#
        ));
        // Back: forgotten.
        chat.back(2);
        assert!(chat.push_summary(2).is_empty(), "back");
    }

    #[test]
    fn someone_away_is_pushed_once_a_minute_and_gone_browsers_are_forgotten() {
        struct Key;
        impl PushKey for Key {
            fn public_key(&self) -> String {
                String::new()
            }
            fn sign(&self, _: &[u8]) -> Option<[u8; 64]> {
                Some([7; 64])
            }
        }
        /// Keeps what it was asked to push; an endpoint ending in `gone`
        /// is one the push service no longer has.
        #[derive(Default)]
        struct Seen(Mutex<Vec<(String, Urgency)>>);
        impl Pusher for Seen {
            fn push(&self, _: &dyn PushKey, endpoint: &str, urgency: Urgency) -> Sent {
                lock(&self.0).push((endpoint.to_owned(), urgency));
                if endpoint.ends_with("gone") {
                    Sent::Gone
                } else {
                    Sent::Done
                }
            }
        }
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Names),
            "users",
            ChatSettings::default(),
        );
        let key: Arc<dyn PushKey> = Arc::new(Key);
        chat.use_push(key.clone());
        // The test reads the queue the push thread would.
        let (queue, waiting) = std::sync::mpsc::sync_channel(8);
        assert!(chat.push_queue.set(queue).is_ok());
        let bob = member(&chat, 2);
        for e in [
            "https://fcm.googleapis.com/fcm/send/kept",
            "https://fcm.googleapis.com/fcm/send/gone",
        ] {
            let a = bob.handle(&format!(r#"{{"op":"push_on","endpoint":"{e}"}}"#));
            assert_eq!(str_of(&a, "op"), "push_on", "{a}");
        }
        let ann = member(&chat, 1);
        let to_bob = dm(&ann, 2);
        say(&ann, &to_bob);
        say(&ann, &to_bob);
        let queued: Vec<_> = waiting.try_iter().collect();
        assert_eq!(queued, vec![(2, Urgency::High)], "once a minute");

        let seen = Seen::default();
        assert_eq!(chat.push_now(&seen, &*key, 2, Urgency::High), 1);
        assert_eq!(lock(&seen.0).len(), 2, "every browser");
        let left = chat.push_subs(2).unwrap_or_default();
        assert_eq!(left.len(), 1);
        assert!(
            left[0].endpoint.ends_with("/kept"),
            "the gone one is forgotten"
        );

        // A minute on, the next message pushes again.
        lock(&chat.waiting)
            .pushed
            .insert(2, now_ms().saturating_sub(PUSH_EVERY_MS));
        say(&ann, &to_bob);
        assert_eq!(waiting.try_iter().count(), 1);

        // Back: nothing left to tell, so nothing is pushed.
        chat.back(2);
        assert_eq!(chat.push_now(&seen, &*key, 2, Urgency::High), 0);
        assert_eq!(lock(&seen.0).len(), 2);
    }

    #[test]
    fn a_browser_subscribed_under_an_old_key_is_dropped_until_it_subscribes_again() {
        struct Key(&'static str);
        impl PushKey for Key {
            fn public_key(&self) -> String {
                self.0.to_owned()
            }
            fn sign(&self, _: &[u8]) -> Option<[u8; 64]> {
                Some([7; 64])
            }
        }
        #[derive(Default)]
        struct Seen(Mutex<Vec<String>>);
        impl Pusher for Seen {
            fn push(&self, _: &dyn PushKey, endpoint: &str, _: Urgency) -> Sent {
                lock(&self.0).push(endpoint.to_owned());
                Sent::Done
            }
        }
        let one = "https://fcm.googleapis.com/fcm/send/one";
        let two = "https://fcm.googleapis.com/fcm/send/two";
        let on = |e: &str| format!(r#"{{"op":"push_on","endpoint":"{e}"}}"#);
        let store = Arc::new(MemoryChat::new());
        let chat_on = |key: &'static str| {
            let chat = Chat::new(
                store.clone(),
                Arc::new(Names),
                "users",
                ChatSettings::default(),
            );
            chat.use_push(Arc::new(Key(key)));
            chat
        };

        // Two browsers, made under the old key.
        let before = chat_on("BOld");
        let bob = member(&before, 2);
        for e in [one, two] {
            let a = bob.handle(&on(e));
            assert_eq!(str_of(&a, "op"), "push_on", "{a}");
        }
        let subs = before.push_subs(2).unwrap_or_default();
        assert_eq!(subs.len(), 2);
        assert!(subs.iter().all(|s| s.key == "BOld"));

        // The master secret was replaced, so the site's key is new. The
        // first browser is back on the page, sees the new key and
        // subscribes again; the second is not.
        let chat = chat_on("BNew");
        let key = Key("BNew");
        member(&chat, 2).handle(&on(one));
        let subs = chat.push_subs(2).unwrap_or_default();
        assert_eq!(subs.len(), 2, "the same browser again, not a third");
        let first = subs.iter().find(|s| s.endpoint == one).expect("one");
        assert_eq!(first.key, "BNew");

        let ann = member(&chat, 1);
        let to_bob = dm(&ann, 2);
        say(&ann, &to_bob);
        let seen = Seen::default();
        assert_eq!(chat.push_now(&seen, &key, 2, Urgency::High), 1);
        assert_eq!(
            *lock(&seen.0),
            vec![one.to_owned()],
            "nothing goes out under a key a browser was not made with"
        );
        let left = chat.push_subs(2).unwrap_or_default();
        assert_eq!(left.len(), 1, "the stale browser is dropped");
        assert_eq!(left[0].endpoint, one);
    }

    #[test]
    fn nothing_is_pushed_or_mailed_to_a_removed_account() {
        struct Key;
        impl PushKey for Key {
            fn public_key(&self) -> String {
                String::new()
            }
            fn sign(&self, _: &[u8]) -> Option<[u8; 64]> {
                Some([7; 64])
            }
        }
        #[derive(Default)]
        struct Seen(Mutex<Vec<String>>);
        impl Pusher for Seen {
            fn push(&self, _: &dyn PushKey, endpoint: &str, _: Urgency) -> Sent {
                lock(&self.0).push(endpoint.to_owned());
                Sent::Done
            }
        }
        /// Account 2 is removed once `gone` is set: as the site's directory
        /// says of an account that no longer exists.
        #[derive(Default)]
        struct Removing(std::sync::atomic::AtomicBool);
        impl Directory for Removing {
            fn reachable(&self, account: u128) -> bool {
                !self.gone(account)
            }
            fn gone(&self, account: u128) -> bool {
                account == 2 && self.0.load(std::sync::atomic::Ordering::Relaxed)
            }
        }
        let directory = Arc::new(Removing::default());
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            directory.clone(),
            "users",
            ChatSettings::default(),
        );
        let out = Arc::new(Outbox::default());
        chat.mail_missed(out.clone());
        let key = Key;
        chat.use_push(Arc::new(Key));
        let bob = member(&chat, 2);
        let a =
            bob.handle(r#"{"op":"push_on","endpoint":"https://fcm.googleapis.com/fcm/send/b"}"#);
        assert_eq!(str_of(&a, "op"), "push_on", "{a}");
        // Ann writes to Bob while he is away; then Bob's account is removed.
        let ann = member(&chat, 1);
        let to_bob = dm(&ann, 2);
        let t = now_ms();
        say(&ann, &to_bob);
        directory
            .0
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let seen = Seen::default();
        assert_eq!(chat.push_now(&seen, &key, 2, Urgency::High), 0);
        assert!(lock(&seen.0).is_empty(), "nothing pushed");
        assert!(
            chat.push_subs(2).unwrap_or_default().is_empty(),
            "its browsers are forgotten"
        );
        assert_eq!(chat.mail_due(t + 20 * MIN), 0);
        assert!(out.take().is_empty(), "nothing mailed");
    }

    #[test]
    fn push_words_name_three_places_and_count_the_rest() {
        let m =
            |n: usize| -> Vec<Missed> { (0..n).map(|i| Missed::Group(format!("G{i}"))).collect() };
        assert_eq!(push_words(&m(0)), "");
        assert_eq!(
            push_words(&[
                Missed::Direct("Bob".into()),
                Missed::Mention("Lobby".into())
            ]),
            "Bob sent you a message\nYou were mentioned in the room Lobby"
        );
        assert!(push_words(&m(4)).ends_with("\nand 1 more place"));
        assert!(push_words(&m(6)).ends_with("\nand 3 more places"));
        assert_eq!(push_words(&m(6)).lines().count(), 4);
    }

    #[test]
    fn someone_away_is_mailed_once_after_the_wait_until_they_come_back() {
        let (chat, out) = mailed(ChatSettings::default());
        let ann = member(&chat, 1);
        let to_bob = dm(&ann, 2);
        let t = now_ms();
        say(&ann, &to_bob);
        say(&ann, &to_bob);
        assert_eq!(chat.mail_due(t + 14 * MIN), 0, "too soon");
        assert_eq!(chat.mail_due(t + 16 * MIN), 1);
        assert_eq!(
            out.take(),
            vec![(2, vec![Missed::Direct("P1".to_owned())])],
            "one mail, one line, the writer never"
        );
        // Not back yet: the mail already said to come and look.
        say(&ann, &to_bob);
        assert_eq!(chat.mail_due(t + 300 * MIN), 0);
        // Back, then away again within the hour of the mail: it waits for
        // the hour.
        chat.back(2);
        say(&ann, &to_bob);
        let mail_at = t + 16 * MIN;
        assert_eq!(chat.mail_due(mail_at + 30 * MIN), 0, "the hour is not up");
        assert_eq!(chat.mail_due(mail_at + 61 * MIN), 1);
        assert_eq!(out.take().len(), 1);
    }

    #[test]
    fn nothing_is_mailed_once_read_muted_back_or_turned_off() {
        let (chat, out) = mailed(ChatSettings::default());
        let ann = member(&chat, 1);
        let t = now_ms();
        // Read before the wait is over.
        let to_carl = dm(&ann, 3);
        say(&ann, &to_carl);
        let carl = member(&chat, 3);
        carl.handle(&format!(
            r#"{{"op":"read","conversation":"{to_carl}","number":1}}"#
        ));
        // Muted.
        let to_dan = dm(&ann, 4);
        member(&chat, 4).handle(&format!(
            r#"{{"op":"mute","conversation":"{to_dan}","on":true}}"#
        ));
        say(&ann, &to_dan);
        // Back in the chat before the wait is over.
        let to_eve = dm(&ann, 5);
        say(&ann, &to_eve);
        chat.back(5);
        // Blocked the writer since.
        let to_fay = dm(&ann, 6);
        say(&ann, &to_fay);
        member(&chat, 6).handle(&format!(
            r#"{{"op":"hush","account":"{:032x}","on":true}}"#,
            1
        ));
        // Mail turned off on the account page: the site's mailer says no.
        let to_gus = dm(&ann, 7);
        say(&ann, &to_gus);
        // And one left alone, which is mailed.
        let to_hal = dm(&ann, 8);
        say(&ann, &to_hal);
        assert_eq!(chat.mail_due(t + 20 * MIN), 1);
        assert_eq!(out.take(), vec![(8, vec![Missed::Direct("P1".to_owned())])]);
    }

    #[test]
    fn a_name_in_a_room_that_keeps_its_messages_is_mailed_by_room() {
        let (chat, out) = mailed(ChatSettings::default());
        let ed = chat.connection(
            1,
            wasp_core::PermSet(crate::site_nex::MEMBER.0 | crate::site_nex::EDITOR.0),
        );
        let room = |body: &str| {
            let id = str_of(&ed.handle(body), "id");
            ed.handle(&format!(r#"{{"op":"enter","room":"{id}"}}"#));
            id
        };
        let lobby = room(r#"{"op":"create_room","name":"Lobby"}"#);
        let passing = room(r#"{"op":"create_room","name":"Passing","persistent":false}"#);
        let t = now_ms();
        for id in [&lobby, &passing] {
            let a = ed.handle(&format!(
                r#"{{"op":"send","conversation":"{id}","body":[{{"text":"@P2","marks":["mention"],"account":"{:032x}"}}]}}"#,
                2
            ));
            assert_eq!(str_of(&a, "op"), "sent", "{a}");
        }
        // A plain message names no one.
        say(&ed, &lobby);
        assert_eq!(chat.mail_due(t + 16 * MIN), 1);
        assert_eq!(
            out.take(),
            vec![(2, vec![Missed::Mention("Lobby".to_owned())])],
            "a room that keeps nothing mails nothing"
        );
    }

    #[test]
    fn no_mailer_or_no_wait_means_no_mail() {
        let chat = Chat::new(
            Arc::new(MemoryChat::new()),
            Arc::new(Names),
            "users",
            ChatSettings::default(),
        );
        let ann = member(&chat, 1);
        let id = dm(&ann, 2);
        say(&ann, &id);
        assert_eq!(chat.mail_due(now_ms() + 60 * MIN), 0, "no mailer");
        let (chat, out) = mailed(ChatSettings {
            mail_after_minutes: 0,
            ..ChatSettings::default()
        });
        let ann = member(&chat, 1);
        let id = dm(&ann, 2);
        say(&ann, &id);
        assert_eq!(chat.mail_due(now_ms() + 60 * MIN), 0, "turned off");
        assert!(out.take().is_empty());
    }
}
