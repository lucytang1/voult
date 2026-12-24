//! On-disk storage. One SQLite file per computer, holding encrypted frames and
//! this computer's sealed keys. See `crates/voultd/DESIGN.md` sections 1 to 3.
//!
//! Every method that writes returns only after the data is durable.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use serde::{Serialize, de::DeserializeOwned};
use voult_core::crypto::{DeviceKeys, DevicePubs, Key, PasswordRecord, RecoveryKeys, RecoveryPubs};
use voult_core::frame::Frame;
use voult_core::{FrameHash, VaultId};
use zeroize::Zeroizing;

pub const MAX_PENDING_PER_PEER: usize = 10_000;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The password or recovery file does not open this computer's keys.
    #[error("wrong password or recovery file")]
    WrongKey,
    #[error("the vault file is damaged: {0}")]
    Damaged(&'static str),
    #[error("storage failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("storage failed: {0}")]
    Io(#[from] std::io::Error),
}

/// The local root and what it opens. Exists only while unlocked.
pub struct LocalKeys {
    pub root: Key,
    pub device: DeviceKeys,
}

/// Everything needed to write a new vault file in one go.
pub struct NewVault<'a> {
    pub vault_id: VaultId,
    pub keys: &'a LocalKeys,
    pub password: &'a PasswordRecord,
    pub recovery: &'a RecoveryPubs,
    /// Genesis first.
    pub frames: &'a [Frame],
}

pub struct ApprovedBrowser {
    pub id: String,
    pub secret_hash: [u8; 32],
    pub name: String,
    pub approved_ms: u64,
}

pub struct Store {
    db: rusqlite::Connection,
    path: PathBuf,
}

impl Store {
    /// `Ok(None)` when there is no vault. Deletes a leftover temporary file.
    pub fn open(dir: &Path) -> Result<Option<Self>, StoreError> {
        let _ = dir;
        todo!()
    }

    /// Writes a complete vault under a temporary name, then renames it into place.
    /// Fails if a vault exists.
    pub fn create(dir: &Path, new: &NewVault<'_>) -> Result<Self, StoreError> {
        let _ = (dir, new);
        todo!()
    }

    pub fn vault_id(&self) -> Result<VaultId, StoreError> {
        todo!()
    }
    pub fn device_pubs(&self) -> Result<DevicePubs, StoreError> {
        todo!()
    }

    // -- frames

    /// Genesis, then the rest in stored order.
    pub fn frames(&self) -> Result<(Frame, Vec<Frame>), StoreError> {
        todo!()
    }
    /// Ignores frames already stored, and removes them from `pending`.
    pub fn append(&mut self, frames: &[Frame]) -> Result<(), StoreError> {
        let _ = frames;
        todo!()
    }
    pub fn put_pending(&mut self, peer: &str, frames: &[Frame]) -> Result<(), StoreError> {
        let _ = (peer, frames);
        todo!()
    }
    pub fn pending(&self) -> Result<Vec<Frame>, StoreError> {
        todo!()
    }
    pub fn drop_pending(&mut self, hashes: &[FrameHash]) -> Result<(), StoreError> {
        let _ = hashes;
        todo!()
    }

    // -- unlocking and sealed keys

    pub fn unlock(&self, password: &str) -> Result<LocalKeys, StoreError> {
        let _ = password;
        todo!()
    }
    pub fn unlock_with_recovery(&self, recovery: &RecoveryKeys) -> Result<LocalKeys, StoreError> {
        let _ = recovery;
        todo!()
    }
    /// A password change made here: new root, everything resealed, and the frames
    /// that announce it, in one transaction.
    pub fn change_password(
        &mut self,
        keys: &LocalKeys,
        password: &PasswordRecord,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<LocalKeys, StoreError> {
        let _ = (keys, password, recovery, frames);
        todo!()
    }
    /// A password change made elsewhere: same root, new password slot.
    pub fn adopt_password(&mut self, keys: &LocalKeys, password: &PasswordRecord) -> Result<(), StoreError> {
        let _ = (keys, password);
        todo!()
    }
    /// Whether the password slot already belongs to this record.
    pub fn password_is(&self, password: &PasswordRecord) -> Result<bool, StoreError> {
        let _ = password;
        todo!()
    }
    /// Seals the root to a new recovery key, together with the frames that
    /// announce it when there are any.
    pub fn set_recovery(&mut self, keys: &LocalKeys, recovery: &RecoveryPubs, frames: &[Frame]) -> Result<(), StoreError> {
        let _ = (keys, recovery, frames);
        todo!()
    }
    /// This computer starts again with a new identity ("Take back control").
    pub fn replace_device(
        &mut self,
        keys: &LocalKeys,
        password: &PasswordRecord,
        recovery: &RecoveryPubs,
        frames: &[Frame],
    ) -> Result<(), StoreError> {
        let _ = (keys, password, recovery, frames);
        todo!()
    }

    /// Small secrets such as cloud tokens, sealed under the local root.
    pub fn put_secret(&mut self, keys: &LocalKeys, name: &str, value: Option<&[u8]>) -> Result<(), StoreError> {
        let _ = (keys, name, value);
        todo!()
    }
    pub fn secret(&self, keys: &LocalKeys, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let _ = (keys, name);
        todo!()
    }

    // -- plain local state: settings, sync bookkeeping. Never vault content.

    pub fn put_state<T: Serialize>(&mut self, name: &str, value: &T) -> Result<(), StoreError> {
        let _ = (name, value);
        todo!()
    }
    pub fn state<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, StoreError> {
        let _ = name;
        todo!()
    }

    // -- approved browsers

    pub fn browsers(&self) -> Result<Vec<ApprovedBrowser>, StoreError> {
        todo!()
    }
    pub fn approve_browser(&mut self, browser: &ApprovedBrowser) -> Result<(), StoreError> {
        let _ = browser;
        todo!()
    }
    pub fn remove_browser(&mut self, id: &str) -> Result<(), StoreError> {
        let _ = id;
        todo!()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
