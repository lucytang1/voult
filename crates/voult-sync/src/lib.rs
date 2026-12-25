//! Moves frames between computers. See `DESIGN.md`.

#![forbid(unsafe_code)]

pub mod exchange;
pub mod join;
pub mod lan;
pub mod mailbox;
pub mod signin;
mod unpack;

#[doc(hidden)]
pub use unpack::unpack;

use std::collections::{BTreeSet, HashSet};
use std::future::Future;

use sha2::{Digest, Sha256};
use voult_core::{FrameHash, PrincipalId, VaultId};
use zeroize::Zeroizing;

/// The engine, as far as moving frames goes (DESIGN section 1).
pub trait Log: Clone + Send + Sync + 'static {
    /// Heads first, then a sample of older frames (section 2).
    fn have(&self) -> impl Future<Output = Vec<FrameHash>> + Send;
    /// Raw frames that are neither in `known` nor below it, parents first.
    fn missing(&self, known: Vec<FrameHash>) -> impl Future<Output = Vec<Vec<u8>>> + Send;
    /// Every hash held, admitted or pending.
    fn all(&self) -> impl Future<Output = HashSet<FrameHash>> + Send;
    fn get(&self, hashes: Vec<FrameHash>) -> impl Future<Output = Vec<Vec<u8>>> + Send;
    /// Answers after the frames are stored. `from` names the source, for the
    /// pending limit.
    fn receive(&self, from: String, frames: Vec<Vec<u8>>) -> impl Future<Output = Received> + Send;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub added: usize,
    /// Kept, but their parents are not here yet.
    pub waiting: usize,
    /// Not all of them could be stored: the source must hand them over again.
    pub failed: bool,
}

/// What the runtime may know of the vault, also while it is locked. Changes are
/// sent through a `tokio::sync::watch`.
#[derive(Clone, Default)]
pub struct Peers {
    /// `None` before the first unlock and without a vault.
    pub own: Option<Own>,
    /// `net` ids of the other members.
    pub members: BTreeSet<[u8; 32]>,
    /// Goes up whenever the log grows.
    pub grown: u64,
}

#[derive(Clone)]
pub struct Own {
    pub vault_tag: String,
    pub device_tag: String,
    /// Secret half of this computer's `net` key.
    pub net: Zeroizing<[u8; 32]>,
}

pub fn vault_tag(vault: &VaultId) -> String {
    tag(&[&vault.0])
}

pub fn device_tag(vault: &VaultId, device: &PrincipalId) -> String {
    tag(&[&vault.0, &device.0])
}

fn tag(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new_with_prefix("voult/1/tag");
    parts.iter().for_each(|part| hasher.update(part));
    let digest: [u8; 32] = hasher.finalize().into();
    hex::encode(&digest[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known answers from voult-core's `tests/vectors.py`. These name files in
    /// the mailbox, so a change would orphan what is already there.
    #[test]
    fn tags_match_the_vectors() {
        let vault = VaultId([6; 32]);
        let device = voult_core::crypto::DeviceKeys::from_bytes([1; 32], [2; 32], [3; 32]);
        let id = voult_core::crypto::Principal::id(&device);
        assert_eq!(vault_tag(&vault), "e2eac91505d1019d");
        assert_eq!(device_tag(&vault, &id), "f095163b5bb1f593");
    }
}
