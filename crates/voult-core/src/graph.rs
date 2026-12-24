//! The set of admitted frames. `DESIGN.md` section 3.

use std::collections::{BTreeSet, HashMap};

use crate::frame::Frame;
use crate::ids::{FrameHash, VaultId};
use crate::member::Membership;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Insert {
    Added,
    Duplicate,
    /// These parents are not here yet. The caller keeps the bytes as pending.
    Missing(Vec<FrameHash>),
}

/// Why a frame can never be admitted, whatever arrives later.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    #[error("belongs to another vault")]
    WrongVault,
    #[error("depth does not match its parents")]
    WrongDepth,
    #[error("author was not allowed to sign this at that point")]
    NotAuthorised,
    #[error("signature does not verify")]
    BadSignature,
    #[error("member operation is malformed: {0}")]
    BadMemberOp(&'static str),
}

/// Append-only. Every admitted frame's ancestors are admitted too.
pub struct Graph {
    vault_id: VaultId,
    // The implementer chooses the remaining fields.
    #[allow(dead_code)]
    frames: HashMap<FrameHash, Frame>,
}

impl Graph {
    /// Starts from a genesis frame and checks its self-signature.
    pub fn new(genesis: Frame) -> Result<Self, Reject> {
        let _ = genesis;
        todo!()
    }

    /// Bulk load of frames this computer stored earlier, in any order.
    /// Same result as inserting one by one, with signatures checked in parallel.
    /// Returns frames that could not be added, for the caller to log and keep.
    pub fn load(genesis: Frame, rest: Vec<Frame>) -> Result<(Self, Vec<(FrameHash, Reject)>), Reject> {
        let _ = (genesis, rest);
        todo!()
    }

    pub fn insert(&mut self, frame: Frame) -> Result<Insert, Reject> {
        let _ = frame;
        todo!()
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }
    pub fn len(&self) -> usize {
        self.frames.len()
    }
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
    pub fn get(&self, hash: &FrameHash) -> Option<&Frame> {
        self.frames.get(hash)
    }
    pub fn contains(&self, hash: &FrameHash) -> bool {
        self.frames.contains_key(hash)
    }
    /// Frames no other frame has as a parent, sorted.
    pub fn heads(&self) -> &BTreeSet<FrameHash> {
        todo!()
    }
    /// All frames in canonical order: (depth, hash). Parents come before children.
    pub fn ordered(&self) -> &[FrameHash] {
        todo!()
    }
    /// True when `a` is a strict ancestor of `b`.
    pub fn is_ancestor(&self, a: &FrameHash, b: &FrameHash) -> bool {
        let _ = (a, b);
        todo!()
    }
    /// Everything that is neither in `known` nor an ancestor of it, parents first.
    /// Unknown hashes in `known` are ignored.
    pub fn missing_from(&self, known: &[FrameHash]) -> Vec<FrameHash> {
        let _ = known;
        todo!()
    }
    /// Membership as of all admitted frames.
    pub fn membership(&self) -> &Membership {
        todo!()
    }
    /// Whether a data frame's content counts (plan 7.2 rule 3, DESIGN 4.6).
    pub fn counts(&self, hash: &FrameHash) -> bool {
        let _ = hash;
        todo!()
    }
}
