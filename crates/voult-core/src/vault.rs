//! The unlocked vault: everything that needs keys, still without I/O.
//!
//! Methods that write return the new frames. The caller must store them before
//! telling anyone the change succeeded, and reload from storage if that fails.

use std::collections::BTreeMap;

use crate::crypto::{CryptoError, DeviceKeys, DevicePubs, EpochKey, PasswordRecord, RecoverySecret};
use crate::fold::{Opened, State};
use crate::frame::Frame;
use crate::graph::{Graph, Insert, Reject};
use crate::ids::{EpochId, FrameHash, PrincipalId, VaultId};
use crate::ops::Op;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("this computer is not a member of the vault")]
    NotMember,
    #[error("that recovery file belongs to another vault")]
    WrongVault,
    #[error("that recovery file has been replaced by a newer one")]
    RecoveryReplaced,
    #[error("no key for the current data is available on this computer")]
    NoEpochKey,
    #[error("one change is too large to save")]
    TooLarge,
    #[error("that computer is not in the vault")]
    UnknownDevice,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

pub struct Vault {
    graph: Graph,
    device: DeviceKeys,
    epochs: BTreeMap<EpochId, EpochKey>,
    opened: Opened,
    state: State,
}

/// What `receive` did with a batch of frames.
#[derive(Default, Debug)]
pub struct Received {
    pub added: Vec<FrameHash>,
    /// Frames to keep as pending, with the parents they wait for.
    pub waiting: Vec<(Frame, Vec<FrameHash>)>,
    pub rejected: Vec<(FrameHash, Reject)>,
}

/// Inserts frames into a graph in any order. Also used while locked, with no keys.
/// Retries frames whose parents arrive later in the same batch.
pub fn receive_into(graph: &mut Graph, frames: Vec<Frame>) -> Received {
    let _ = (graph, frames, Insert::Added);
    todo!()
}

impl Vault {
    /// A new vault: genesis, then one data frame with `PasswordSet`, the vault
    /// name, this computer's name and the default folder.
    pub fn create(
        name: &str,
        device_name: &str,
        password: PasswordRecord,
        recovery: &RecoverySecret,
        device: DeviceKeys,
        now_ms: u64,
    ) -> Result<(Self, Vec<Frame>), VaultError> {
        let _ = (name, device_name, password, recovery, device, now_ms);
        todo!()
    }

    /// Opens every epoch key sealed to this computer, decrypts and folds.
    pub fn open(graph: Graph, device: DeviceKeys) -> Self {
        let _ = (graph, device);
        todo!()
    }

    /// Drops all keys and plaintext, keeping the graph for sync while locked.
    pub fn lock(self) -> Graph {
        self.graph
    }

    pub fn id(&self) -> VaultId {
        self.graph.vault_id()
    }
    pub fn graph(&self) -> &Graph {
        &self.graph
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn device(&self) -> &DeviceKeys {
        &self.device
    }
    /// Data frames that count but cannot be read yet (waiting for a `Share`).
    pub fn unreadable(&self) -> usize {
        self.opened.unreadable.len()
    }

    /// Writes one or more data frames holding `ops` in order. Operations that must
    /// stay together (one folder deletion) are passed in one call and stay in one
    /// frame when they fit. Creates a clean epoch first when none is usable.
    pub fn apply(&mut self, ops: Vec<Op>, now_ms: u64) -> Result<Vec<Frame>, VaultError> {
        let _ = (ops, now_ms);
        todo!()
    }

    /// Adds received frames, picks up new epoch keys and refolds.
    pub fn receive(&mut self, frames: Vec<Frame>) -> Received {
        let _ = frames;
        todo!()
    }

    /// Hands out epoch keys that current computers or the recovery file lack.
    /// Empty when there is nothing to do.
    pub fn share_missing(&mut self, now_ms: u64) -> Result<Vec<Frame>, VaultError> {
        let _ = now_ms;
        todo!()
    }

    /// `Add` for a new computer, then a data frame with its name.
    pub fn add_device(&mut self, pubs: DevicePubs, name: &str, now_ms: u64) -> Result<Vec<Frame>, VaultError> {
        let _ = (pubs, name, now_ms);
        todo!()
    }

    pub fn remove_device(&mut self, id: PrincipalId, now_ms: u64) -> Result<Vec<Frame>, VaultError> {
        let _ = (id, now_ms);
        todo!()
    }

    /// Replaces the recovery file. With `old`, the old file is retired fully.
    pub fn rotate_recovery(
        &mut self,
        new: &RecoverySecret,
        old: Option<&RecoverySecret>,
        now_ms: u64,
    ) -> Result<Vec<Frame>, VaultError> {
        let _ = (new, old, now_ms);
        todo!()
    }

    /// Lost every computer: the recovery file signs `Add` for this new computer.
    /// Fails with `RecoveryReplaced` when the file is no longer current.
    pub fn recover(
        graph: Graph,
        recovery: &RecoverySecret,
        device: DeviceKeys,
        device_name: &str,
        now_ms: u64,
    ) -> Result<(Self, Vec<Frame>), VaultError> {
        let _ = (graph, recovery, device, device_name, now_ms);
        todo!()
    }

    /// "Take back control": the recovery file signs `Reset` with this computer and
    /// `keep` as the only members. `known` are epoch keys this computer already
    /// has, needed when the file is an older one. `device` must be a new identity
    /// if this computer was removed.
    pub fn take_back_control(
        graph: Graph,
        recovery: &RecoverySecret,
        known: BTreeMap<EpochId, EpochKey>,
        device: DeviceKeys,
        device_name: &str,
        keep: &[PrincipalId],
        now_ms: u64,
    ) -> Result<(Self, Vec<Frame>), VaultError> {
        let _ = (graph, recovery, known, device, device_name, keep, now_ms);
        todo!()
    }

    /// The epoch keys this computer holds, for `take_back_control`.
    pub fn epoch_keys(&self) -> &BTreeMap<EpochId, EpochKey> {
        &self.epochs
    }
}
