//! Devices bound to an account (feature `devices`, through nex-db's
//! `device`): a public key the device holds the private half of, for
//! sessions that hold only while the device proves it has the key.
//!
//! The first device bound on a database is a one-way change to its files:
//! no build from before can open it after. So a device is bound only once
//! the database was made ready for it ([`format::DEVICE_BINDING`], by
//! `wasp db devices`), which put the backups from before aside and marked
//! the build in `previous/`.

use wasp_core::UserId;

use super::{NexAuth, SignInFrom, StoreError, StoreErrorKind, account_of, nex};
use crate::format;

/// What `bind_device` says when the database was not made ready.
pub const NOT_READY: &str = "this database was not made ready for devices: run `wasp db devices --stop` first, which puts the backups from before aside";

impl NexAuth {
    /// Whether a device may be bound here: the database was made ready.
    #[must_use]
    pub fn devices_ready(&self) -> bool {
        format::devices_ready(self.db.path())
    }

    /// Binds the public key `key` to `user`: a P-256 key as 65 bytes of
    /// uncompressed SEC1 (what WebCrypto exports raw), or an Ed25519 key as
    /// 32 bytes. The device's id, 32 hex digits.
    ///
    /// # Errors
    ///
    /// Refused (nothing written) until the database was made ready for
    /// devices; when the key is neither, or the account has no room left;
    /// storage errors.
    pub fn bind_device(&self, user: UserId, key: &[u8]) -> Result<String, StoreError> {
        if !self.devices_ready() {
            return Err(StoreError::new(StoreErrorKind::Invalid, NOT_READY));
        }
        let key = match key.len() {
            65 => nex_db::DeviceKey::p256(key),
            32 => {
                let mut k = [0; 32];
                k.copy_from_slice(key);
                nex_db::DeviceKey::ed25519(&k)
            }
            n => {
                return Err(StoreError::new(
                    StoreErrorKind::Invalid,
                    format!(
                        "a device key is 65 bytes (P-256, uncompressed) or 32 bytes (Ed25519), not {n}"
                    ),
                ));
            }
        }
        .map_err(nex)?;
        let id = self
            .auth()?
            .bind_device(account_of(user), &key)
            .map_err(nex)?;
        Ok(id.to_string())
    }

    /// The ids of `user`'s devices, oldest first.
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub fn devices(&self, user: UserId) -> Result<Vec<String>, StoreError> {
        Ok(self
            .auth()?
            .devices(account_of(user))
            .map_err(nex)?
            .iter()
            .map(|d| d.id().to_string())
            .collect())
    }

    /// Removes `user`'s device `id` (32 hex digits), and ends the sessions
    /// bound to it: `false` when it has no such device.
    ///
    /// # Errors
    ///
    /// When `id` is not a device id; storage errors.
    pub fn remove_device(&self, user: UserId, id: &str) -> Result<bool, StoreError> {
        let id: nex_db::DeviceId = id.trim().parse().map_err(nex)?;
        let removed = self
            .auth()?
            .remove_device(account_of(user), id)
            .map_err(nex)?;
        if removed {
            self.revoker.account_sockets(user.0);
        }
        Ok(removed)
    }

    /// The device a browser's sign-in is bound to, from what its page's
    /// script sent (`key` in hex, then `.` and the id it was bound under
    /// before, when it was): that device when it is still `user`'s, else
    /// the key bound now. `None` until the database was made ready, and for
    /// a key that isn't one (the sign-in goes on, unbound).
    ///
    /// An account holds 32 devices at most: past that, its oldest device
    /// goes, and with it the sessions bound to it.
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub fn device_for_sign_in(
        &self,
        user: UserId,
        sent: &str,
    ) -> Result<Option<(nex_db::DeviceId, bool)>, StoreError> {
        if !self.devices_ready() {
            return Ok(None);
        }
        let (key, id) = sent.split_once('.').unwrap_or((sent, ""));
        let Some(key) = unhex(key).and_then(|k| nex_db::DeviceKey::p256(&k).ok()) else {
            return Ok(None);
        };
        let auth = self.auth()?;
        let account = account_of(user);
        let mut have = auth.devices(account).map_err(nex)?;
        if let Ok(id) = id.parse::<nex_db::DeviceId>()
            && have.iter().any(|d| d.id() == id)
        {
            return Ok(Some((id, false)));
        }
        if have.len() >= MAX_DEVICES {
            have.sort_by_key(nex_db::DeviceInfo::created_at);
            if let Some(oldest) = have.first() {
                let _ = auth.remove_device(account, oldest.id()).map_err(nex)?;
                self.revoker.account_sockets(user.0);
            }
        }
        auth.bind_device(account, &key)
            .map(|id| Some((id, true)))
            .map_err(nex)
    }

    /// A challenge for the device the session `token` is bound to, in hex:
    /// `None` when the token names no live session bound to a device.
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub fn device_challenge(&self, token: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .auth()?
            .device_challenge(token)
            .map_err(nex)?
            .map(|c| hex(c.as_bytes())))
    }

    /// Checks the device's signature (`signature`, hex) of `challenge`
    /// (hex, from [`device_challenge`](Self::device_challenge)) for the
    /// session `token`, sent `from` a device and address. The first proof
    /// of a session keeps where it signed in from, for the account page.
    ///
    /// A proof that holds replaces the session's token with a new one
    /// (nex-db refuses the old one from then on, and the proof carries
    /// over), so a copy of the cookie taken somewhere else stops working at
    /// the browser's next proof, a few minutes at most, even while the
    /// browser stays open. Forms already open keep working: they are bound
    /// to the session's lasting id, not to its token.
    ///
    /// A proof that fails while another proof of the same session still
    /// holds (a second tab's, with an older challenge) changes nothing. One
    /// that fails with none holding ends the session: whoever sent it does
    /// not have the device's key.
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub fn prove_device(
        &self,
        token: &str,
        challenge: &str,
        signature: &str,
        from: &SignInFrom,
    ) -> Result<Proof, StoreError> {
        let auth = self.auth()?;
        let challenge = unhex(challenge)
            .and_then(|c| <[u8; 32]>::try_from(c).ok())
            .unwrap_or([0; 32]);
        let signature = unhex(signature).unwrap_or_default();
        match auth
            .prove_device(token, &challenge, &signature)
            .map_err(nex)?
        {
            nex_db::Validation::Valid(s) => {
                let user = super::user_of(s.account());
                let id = super::identity_id(&s, token);
                self.record_session(user, s.id(), id, from)?;
                // Only a session with a lasting id is replaced: one from
                // before it would lose its open forms. A rotation nex-db
                // refuses as busy (the session table full, or the session
                // rotated 64 times within the hour; the browser proves every
                // four minutes, so about 15) leaves the token working: the
                // proof still holds, and the token is replaced at a later one.
                let rotated = if super::lasting_id(&s).is_some() {
                    match auth.rotate(token) {
                        Ok(new) => Some(new),
                        Err(nex_db::Error::Busy { .. }) => None,
                        Err(e) => return Err(nex(e)),
                    }
                } else {
                    None
                };
                let renewed = if let Some(new) = rotated {
                    self.owners.forget(super::session_id(token));
                    self.owners.put(super::session_id(new.as_str()), user);
                    if let nex_db::Validation::Valid(n) =
                        auth.validate(new.as_str()).map_err(nex)?
                    {
                        self.move_session_record(user, s.id(), n.id())?;
                    }
                    let left = s
                        .expires_at()
                        .duration_since(std::time::SystemTime::now())
                        .unwrap_or_default();
                    Some(super::session_cookie(new.as_str(), left))
                } else {
                    None
                };
                Ok(Proof::Proved {
                    user,
                    session: s.id(),
                    renewed,
                })
            }
            nex_db::Validation::ProofNeeded => {
                if matches!(
                    auth.validate(token).map_err(nex)?,
                    nex_db::Validation::Valid(_)
                ) {
                    return Ok(Proof::Holds);
                }
                let _ = auth.revoke(token).map_err(nex)?;
                Ok(Proof::Ended {
                    user: self.owners.forget(super::session_id(token)),
                })
            }
            _ => Ok(Proof::NoSession),
        }
    }
}

/// Whose bound sessions are open, by their token's digest.
#[derive(Debug, Default)]
pub struct Owners(std::sync::Mutex<std::collections::HashMap<wasp_core::SessionId, UserId>>);

/// Bound sessions whose owner is kept at once; past it the map starts over
/// (a failed proof then names no account).
const OWNERS: usize = 100_000;

impl Owners {
    pub(super) fn put(&self, token: wasp_core::SessionId, user: UserId) {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= OWNERS {
            map.clear();
        }
        map.insert(token, user);
    }

    pub(super) fn forget(&self, token: wasp_core::SessionId) -> Option<UserId> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&token)
    }
}

/// The most devices nex-db keeps for one account.
const MAX_DEVICES: usize = 32;

/// What a device's proof did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    /// It held: the session is good for the next interval.
    Proved {
        /// The session's account.
        user: UserId,
        /// The session, as nex-db knew it before the proof.
        session: nex_db::SessionId,
        /// The cookie with the session's new token, when it was replaced.
        renewed: Option<String>,
    },
    /// It failed, while another proof of the session still holds: nothing
    /// changed.
    Holds,
    /// It failed with no proof holding: the session is ended.
    Ended {
        /// Whose it was, when this process saw it opened or proved.
        user: Option<UserId>,
    },
    /// The token names no live session.
    NoSession,
}

/// `bytes` in lowercase hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The bytes of `text` in hex, when it is.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() > 512 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}
