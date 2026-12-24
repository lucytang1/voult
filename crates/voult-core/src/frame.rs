//! Encoding, signing and structural checks of frames. `DESIGN.md` section 2.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, EpochKey, Principal};
use crate::ids::{EpochId, FrameHash, PrincipalId, VaultId};

pub const VERSION: u8 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_PARENTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameKind {
    Member,
    Data,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub version: u8,
    pub vault_id: VaultId,
    pub kind: FrameKind,
    pub author: PrincipalId,
    pub parents: Vec<FrameHash>,
    pub depth: u64,
    pub epoch: Option<EpochId>,
    pub created_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame is larger than 1 MiB")]
    TooLarge,
    #[error("frame is malformed: {0}")]
    Malformed(&'static str),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// A parsed frame that still owns the exact bytes it arrived as.
/// Parsing checks structure only; `Graph` checks the signature and the author.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    hash: FrameHash,
    bytes: Vec<u8>,
    header: Header,
    header_len: usize,
    body: std::ops::Range<usize>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Frame({}, {:?}, depth {})", self.hash.short(), self.header.kind, self.header.depth)
    }
}

impl Frame {
    pub fn parse(bytes: Vec<u8>) -> Result<Self, FrameError> {
        let _ = bytes;
        todo!()
    }
    /// Signs a member frame. `body` is an encoded `MemberOp`.
    pub fn sign_member(header: Header, body: &[u8], signer: &impl Principal) -> Result<Self, FrameError> {
        let _ = (header, body, signer);
        todo!()
    }
    /// Pads and encrypts `plain` under the epoch key, with the header as associated data.
    pub fn sign_data(header: Header, plain: &[u8], epoch: &EpochKey, signer: &impl Principal) -> Result<Self, FrameError> {
        let _ = (header, plain, epoch, signer);
        todo!()
    }
    pub fn verify_signature(&self, sign_pub: &[u8; 32]) -> Result<(), CryptoError> {
        let _ = sign_pub;
        todo!()
    }
    /// Decrypts a data frame and strips the padding.
    pub fn open(&self, epoch: &EpochKey) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        let _ = epoch;
        todo!()
    }
    pub fn hash(&self) -> FrameHash {
        self.hash
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn body(&self) -> &[u8] {
        &self.bytes[self.body.clone()]
    }
}
