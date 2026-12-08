//! Devices bound to an account (feature `devices`, through nex-db's
//! `device`): a public key the device holds the private half of, for
//! sessions that hold only while the device proves it has the key.
//!
//! The first device bound on a database is a one-way change to its files:
//! no build from before can open it after. So a device is bound only once
//! the database was made ready for it ([`format::DEVICE_BINDING`], on a
//! site with `auth.devices.enabled`), which put the backups from before
//! aside and marked the build in `previous/`.

use wasp_core::UserId;

use super::{NexAuth, StoreError, StoreErrorKind, account_of, nex};
use crate::format;

/// What `bind_device` says when the database was not made ready.
pub const NOT_READY: &str = "this database was not made ready for devices: set auth.devices.enabled = true and restart (or run `wasp db upgrade`), which puts the backups from before aside first";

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
}
