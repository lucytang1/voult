//! Operations carried inside encrypted data frames. `DESIGN.md` section 5.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::PasswordRecord;
use crate::ids::{FolderId, ItemId};
use crate::items::SsoSignIn;

/// Text that is wiped on drop and never printed by `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// One field value. Kinds this version does not know are kept byte for byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// The field was cleared.
    Empty,
    Text(String),
    Secret(Secret),
    UrlList(Vec<String>),
    Note(Secret),
    SsoList(Vec<SsoSignIn>),
    Unknown { kind: u16, bytes: Vec<u8> },
}

#[derive(Clone)]
pub enum Op {
    Set { item: ItemId, field: String, value: Value },
    Trash { item: ItemId },
    Restore { item: ItemId },
    Purge { item: ItemId },
    FolderSet { folder: FolderId, name: String },
    FolderTrash { folder: FolderId },
    VaultSet { key: String, value: Value },
    PasswordSet(PasswordRecord),
    /// Kept and re-emitted untouched, so an older app never destroys newer data.
    Unknown { kind: u16, bytes: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed operation list")]
pub struct OpError;

/// Encodes one frame's operations (before padding).
pub fn encode(ops: &[Op]) -> Zeroizing<Vec<u8>> {
    let _ = ops;
    todo!()
}

/// An operation of a known type whose payload does not parse becomes `Unknown`;
/// only broken framing is an error.
pub fn decode(bytes: &[u8]) -> Result<Vec<Op>, OpError> {
    let _ = bytes;
    todo!()
}
