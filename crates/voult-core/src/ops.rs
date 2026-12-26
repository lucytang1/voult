//! Operations carried inside encrypted data frames. `DESIGN.md` section 5.

use serde::{Deserialize, Serialize};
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
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    /// The field was cleared.
    Empty,
    Text(String),
    Secret(Secret),
    UrlList(Vec<String>),
    Note(Secret),
    SsoList(Vec<SsoSignIn>),
    Unknown {
        kind: u16,
        bytes: Vec<u8>,
    },
}

/// Unknown bytes may be a secret kind from a newer version, so only their size
/// is printed.
impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("Empty"),
            Self::Text(text) => f.debug_tuple("Text").field(text).finish(),
            Self::Secret(secret) => f.debug_tuple("Secret").field(secret).finish(),
            Self::UrlList(urls) => f.debug_tuple("UrlList").field(urls).finish(),
            Self::Note(note) => f.debug_tuple("Note").field(note).finish(),
            Self::SsoList(list) => f.debug_tuple("SsoList").field(list).finish(),
            Self::Unknown { kind, bytes } => {
                write!(f, "Unknown {{ kind: {kind}, {} bytes }}", bytes.len())
            }
        }
    }
}

#[derive(Clone)]
pub enum Op {
    Set {
        item: ItemId,
        field: String,
        value: Value,
    },
    Trash {
        item: ItemId,
    },
    Restore {
        item: ItemId,
    },
    Purge {
        item: ItemId,
    },
    FolderSet {
        folder: FolderId,
        name: String,
    },
    FolderTrash {
        folder: FolderId,
    },
    VaultSet {
        key: String,
        value: Value,
    },
    PasswordSet(PasswordRecord),
    /// Kept and re-emitted untouched, so an older app never destroys newer data.
    Unknown {
        kind: u16,
        bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed operation list")]
pub struct OpError;

// Operation type numbers. Part of the format: never reuse one.
const SET: u16 = 1;
const TRASH: u16 = 2;
const RESTORE: u16 = 3;
const PURGE: u16 = 4;
const FOLDER_SET: u16 = 5;
const FOLDER_TRASH: u16 = 6;
const VAULT_SET: u16 = 7;
const PASSWORD_SET: u16 = 8;

// Value kinds.
const EMPTY: u16 = 0;
const TEXT: u16 = 1;
const SECRET: u16 = 2;
const URL_LIST: u16 = 3;
const NOTE: u16 = 4;
const SSO_LIST: u16 = 5;

// Payloads, postcard encoded. `value` is `u16 LE kind || bytes`, where the bytes
// are raw UTF-8 for Text, Secret and Note, postcard for UrlList and SsoList and
// nothing for Empty. They borrow from the input, so decoding makes no extra copy
// of a secret.

#[derive(Serialize, Deserialize)]
struct SetPayload<'a> {
    item: ItemId,
    field: &'a str,
    value: &'a [u8],
}

#[derive(Serialize, Deserialize)]
struct FolderSetPayload<'a> {
    folder: FolderId,
    name: &'a str,
}

#[derive(Serialize, Deserialize)]
struct VaultSetPayload<'a> {
    key: &'a str,
    value: &'a [u8],
}

/// Encodes one frame's operations (before padding).
pub fn encode(ops: &[Op]) -> Zeroizing<Vec<u8>> {
    let encoded: Vec<(u16, Zeroizing<Vec<u8>>)> = ops.iter().map(encode_op).collect();
    // The exact size up front: growing a buffer would leave secrets in freed memory.
    let size = varint_len(encoded.len())
        + encoded
            .iter()
            .map(|(_, p)| 2 + varint_len(p.len()) + p.len())
            .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    push_varint(&mut out, encoded.len());
    for (kind, payload) in &encoded {
        out.extend_from_slice(&kind.to_le_bytes());
        push_varint(&mut out, payload.len());
        out.extend_from_slice(payload);
    }
    out
}

/// An operation of a known type whose payload does not parse becomes `Unknown`;
/// only broken framing is an error.
pub fn decode(bytes: &[u8]) -> Result<Vec<Op>, OpError> {
    let (count, mut rest) = take_varint(bytes)?;
    // Each operation takes at least three bytes, so a larger count is a lie and
    // must not size an allocation.
    if count > rest.len() / 3 {
        return Err(OpError);
    }
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        let (kind, tail) = rest.split_first_chunk::<2>().ok_or(OpError)?;
        let kind = u16::from_le_bytes(*kind);
        let (len, tail) = take_varint(tail)?;
        let (payload, tail) = tail.split_at_checked(len).ok_or(OpError)?;
        rest = tail;
        ops.push(decode_op(kind, payload).unwrap_or_else(|| Op::Unknown {
            kind,
            bytes: payload.to_vec(),
        }));
    }
    if !rest.is_empty() {
        return Err(OpError);
    }
    Ok(ops)
}

fn encode_op(op: &Op) -> (u16, Zeroizing<Vec<u8>>) {
    match op {
        Op::Set { item, field, value } => {
            let value = encode_value(value);
            (
                SET,
                to_bytes(&SetPayload {
                    item: *item,
                    field,
                    value: &value,
                }),
            )
        }
        Op::Trash { item } => (TRASH, to_bytes(item)),
        Op::Restore { item } => (RESTORE, to_bytes(item)),
        Op::Purge { item } => (PURGE, to_bytes(item)),
        Op::FolderSet { folder, name } => (
            FOLDER_SET,
            to_bytes(&FolderSetPayload {
                folder: *folder,
                name,
            }),
        ),
        Op::FolderTrash { folder } => (FOLDER_TRASH, to_bytes(folder)),
        Op::VaultSet { key, value } => {
            let value = encode_value(value);
            (VAULT_SET, to_bytes(&VaultSetPayload { key, value: &value }))
        }
        Op::PasswordSet(record) => (PASSWORD_SET, to_bytes(record)),
        Op::Unknown { kind, bytes } => (*kind, Zeroizing::new(bytes.clone())),
    }
}

/// `None` keeps the operation as `Unknown`.
fn decode_op(kind: u16, payload: &[u8]) -> Option<Op> {
    Some(match kind {
        SET => {
            let p: SetPayload = from_bytes(payload)?;
            Op::Set {
                item: p.item,
                field: p.field.to_owned(),
                value: decode_value(p.value)?,
            }
        }
        TRASH => Op::Trash {
            item: from_bytes(payload)?,
        },
        RESTORE => Op::Restore {
            item: from_bytes(payload)?,
        },
        PURGE => Op::Purge {
            item: from_bytes(payload)?,
        },
        FOLDER_SET => {
            let p: FolderSetPayload = from_bytes(payload)?;
            Op::FolderSet {
                folder: p.folder,
                name: p.name.to_owned(),
            }
        }
        FOLDER_TRASH => Op::FolderTrash {
            folder: from_bytes(payload)?,
        },
        VAULT_SET => {
            let p: VaultSetPayload = from_bytes(payload)?;
            Op::VaultSet {
                key: p.key.to_owned(),
                value: decode_value(p.value)?,
            }
        }
        PASSWORD_SET => Op::PasswordSet(from_bytes(payload)?),
        _ => return None,
    })
}

fn encode_value(value: &Value) -> Zeroizing<Vec<u8>> {
    let tagged = |kind: u16, bytes: &[u8]| {
        let mut out = Zeroizing::new(Vec::with_capacity(2 + bytes.len()));
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(bytes);
        out
    };
    match value {
        Value::Empty => tagged(EMPTY, &[]),
        Value::Text(text) => tagged(TEXT, text.as_bytes()),
        Value::Secret(secret) => tagged(SECRET, secret.expose().as_bytes()),
        Value::UrlList(urls) => tagged(URL_LIST, &to_bytes(urls)),
        Value::Note(note) => tagged(NOTE, note.expose().as_bytes()),
        Value::SsoList(list) => tagged(SSO_LIST, &to_bytes(list)),
        Value::Unknown { kind, bytes } => tagged(*kind, bytes),
    }
}

/// An unknown kind, or a known one whose bytes do not parse, is kept as it is.
/// `None` only when there is not even a kind, which leaves the whole operation
/// `Unknown`.
fn decode_value(value: &[u8]) -> Option<Value> {
    let (kind, bytes) = value.split_first_chunk::<2>()?;
    let kind = u16::from_le_bytes(*kind);
    let text = || std::str::from_utf8(bytes).ok().map(str::to_owned);
    let known = match kind {
        EMPTY => bytes.is_empty().then_some(Value::Empty),
        TEXT => text().map(Value::Text),
        SECRET => text().map(|s| Value::Secret(Secret::new(s))),
        URL_LIST => from_bytes(bytes).map(Value::UrlList),
        NOTE => text().map(|s| Value::Note(Secret::new(s))),
        SSO_LIST => from_bytes(bytes).map(Value::SsoList),
        _ => None,
    };
    Some(known.unwrap_or_else(|| Value::Unknown {
        kind,
        bytes: bytes.to_vec(),
    }))
}

fn to_bytes<T: Serialize + ?Sized>(value: &T) -> Zeroizing<Vec<u8>> {
    // Measured first so the buffer never moves.
    let size = postcard::experimental::serialized_size(value).expect("operations serialise");
    let buffer = Vec::with_capacity(size);
    Zeroizing::new(postcard::to_extend(value, buffer).expect("operations serialise"))
}

/// Strict: left-over bytes mean a newer format, which must be kept, not cut off.
fn from_bytes<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Option<T> {
    match postcard::take_from_bytes(bytes) {
        Ok((value, [])) => Some(value),
        _ => None,
    }
}

/// LEB128, the same as postcard's varint.
fn push_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn varint_len(value: usize) -> usize {
    (usize::BITS - value.leading_zeros()).max(1).div_ceil(7) as usize
}

fn take_varint(bytes: &[u8]) -> Result<(usize, &[u8]), OpError> {
    let (value, rest) = postcard::take_from_bytes::<u64>(bytes).map_err(|_| OpError)?;
    Ok((usize::try_from(value).map_err(|_| OpError)?, rest))
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
