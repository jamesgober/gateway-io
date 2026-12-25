//! The "has signed in here" cookie: which accounts this browser has signed
//! in to since their password last changed, at most four, newest first.
//!
//! It only chooses which count a wrong password goes to (see
//! `auth.lockout.attempts`): the browsers that have signed in to an
//! account before share a count apart from other browsers'. It never skips a password, a code or any
//! other check. An entry holds the account and its secrets mark when it was
//! written, so a password change, a reset or signing out everywhere voids
//! it, and a removed or disabled account's entry counts for nothing. A
//! cookie that can't be read counts as none, and is replaced by the next
//! one written.

use std::time::Duration;

use wasp_core::UserId;

use crate::nex::{Class, NexAuth, cookie};
use crate::site_account::{Accounts, open, seal};
use crate::site_nex::NexCx;

/// The cookie's name.
pub const SEEN_COOKIE: &str = "__Host-nexseen";
const SEEN_AAD: &[u8] = b"wasp signed in here v1";
/// The most accounts one browser keeps.
pub(crate) const MAX_ENTRIES: usize = 4;
/// How long a browser keeps it: the most browsers allow.
const LIFE: Duration = Duration::from_secs(400 * 86_400);
const ENTRY: usize = 24;

/// The entries this browser shows: none when it has no cookie, or one this
/// site can't open.
pub(crate) fn entries(cx: &NexCx<'_>, key: &[u8; 32]) -> Vec<(UserId, u64)> {
    let Some(value) = cx.header("cookie").and_then(|h| cookie(h, SEEN_COOKIE)) else {
        return Vec::new();
    };
    open(key, SEEN_AAD, value).map_or_else(Vec::new, |plain| decode(&plain))
}

fn decode(plain: &[u8]) -> Vec<(UserId, u64)> {
    if plain.is_empty() || !plain.len().is_multiple_of(ENTRY) || plain.len() > ENTRY * MAX_ENTRIES {
        return Vec::new();
    }
    plain
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .filter_map(|c| {
            let user = u128::from_be_bytes(c.get(..16)?.try_into().ok()?);
            let at = u64::from_be_bytes(c.get(16..24)?.try_into().ok()?);
            Some((UserId(user), at))
        })
        .collect()
}

fn encode(list: &[(UserId, u64)]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(list.len() * ENTRY);
    for (user, at) in list.iter().take(MAX_ENTRIES) {
        plain.extend_from_slice(&user.0.to_be_bytes());
        plain.extend_from_slice(&at.to_be_bytes());
    }
    plain
}

/// The cookie holding `list`.
pub(crate) fn cookie_of(key: &[u8; 32], list: &[(UserId, u64)]) -> Option<String> {
    let value = seal(key, SEEN_AAD, &encode(list))?;
    Some(format!(
        "{SEEN_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        LIFE.as_secs()
    ))
}

/// Which count a check of a password for `email` from this browser goes
/// to: [`Class::Known`] only when the browser holds an entry for that
/// email's account, written since its secrets last changed, and the account
/// may sign in.
pub(crate) fn class_for(acc: &Accounts, cx: &NexCx<'_>, email: &str) -> Class {
    let want = email.trim().to_lowercase();
    for (user, at) in entries(cx, acc.keys.seen_key()) {
        let Ok(Some(id)) = acc.auth.identifier_of(user) else {
            continue;
        };
        if id.trim().to_lowercase() == want
            && acc.auth.secrets_changed_ms(user).is_ok_and(|ms| ms == at)
            && acc.auth.may_sign_in(user).unwrap_or(false)
        {
            return Class::Known;
        }
    }
    Class::Unknown
}

/// Writes this browser's entry for `user`, with its secrets mark as it is
/// now, first in the list; the oldest beyond four goes. Called after a
/// sign-in, and after anything this browser did that moved the mark (a
/// password change or reset, signing out everywhere, forgetting devices,
/// two-step on or off), so the owner's own browser never stops counting as
/// one that has signed in.
pub(crate) fn remember(acc: &Accounts, cx: &mut NexCx<'_>, user: UserId) {
    write(&acc.auth, acc.keys.seen_key(), cx, user);
}

/// On a signed-in account page loaded by a browser with its session cookie
/// (never by an API key): writes the browser's entry for `user` when it has
/// no valid one, since the session shows the same as a sign-in. The answer
/// is then never cached.
pub(crate) fn catch_up(auth: &NexAuth, key: &[u8; 32], cx: &mut NexCx<'_>, user: UserId) {
    if cx.identity().via() != crate::nex::Via::Browser {
        return;
    }
    let Ok(at) = auth.secrets_changed_ms(user) else {
        return;
    };
    if entries(cx, key).contains(&(user, at)) || !auth.may_sign_in(user).unwrap_or(false) {
        return;
    }
    write(auth, key, cx, user);
    cx.set_header("cache-control", "no-store");
}

fn write(auth: &NexAuth, key: &[u8; 32], cx: &mut NexCx<'_>, user: UserId) {
    let Ok(at) = auth.secrets_changed_ms(user) else {
        return;
    };
    let mut list = entries(cx, key);
    list.retain(|(u, _)| *u != user);
    list.insert(0, (user, at));
    list.truncate(MAX_ENTRIES);
    if let Some(c) = cookie_of(key, &list) {
        cx.set_header("set-cookie", c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip_and_keep_four() {
        let list: Vec<(UserId, u64)> = (1..=6)
            .map(|n| (UserId(n), u64::from(n as u8) * 10))
            .collect();
        let plain = encode(&list);
        assert_eq!(plain.len(), ENTRY * MAX_ENTRIES);
        assert_eq!(decode(&plain), list[..4].to_vec());
    }

    #[test]
    fn a_damaged_or_foreign_cookie_is_none() {
        let key = [3u8; 32];
        let other = [4u8; 32];
        let c = cookie_of(&key, &[(UserId(9), 1)]).expect("cookie");
        let value = c
            .split_once('=')
            .and_then(|(_, v)| v.split_once(';'))
            .map(|(v, _)| v)
            .expect("value");
        assert!(open(&other, SEEN_AAD, value).is_none(), "another key");
        assert!(open(&key, b"another use", value).is_none(), "another use");
        assert_eq!(decode(&[1, 2, 3]), Vec::new());
        assert_eq!(decode(&[0; ENTRY * 5]), Vec::new());
        let opened = open(&key, SEEN_AAD, value).expect("opens");
        assert_eq!(decode(&opened), vec![(UserId(9), 1)]);
    }
}
