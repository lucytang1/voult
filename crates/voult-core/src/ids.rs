//! Fixed-size identifiers. Binary in frames, lowercase hex in JSON.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

macro_rules! id {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub fn from_hex(s: &str) -> Option<Self> {
                let mut out = [0; $len];
                hex::decode_to_slice(s, &mut out).ok()?;
                Some(Self(out))
            }

            /// First four bytes in hex. Safe to log, except for item and folder ids.
            pub fn short(&self) -> String {
                hex::encode(&self.0[..4])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.short())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.serialize_str(&hex::encode(self.0))
                } else {
                    self.0.serialize(s)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                if d.is_human_readable() {
                    let s = String::deserialize(d)?;
                    Self::from_hex(&s).ok_or_else(|| D::Error::custom("bad id"))
                } else {
                    <[u8; $len]>::deserialize(d).map(Self)
                }
            }
        }
    };
}

id!(
    /// SHA-256 of a frame's exact bytes.
    FrameHash,
    32
);
id!(
    /// Hash of the genesis frame. All zeros inside genesis itself.
    VaultId,
    32
);
id!(
    /// A signer: a computer, or a recovery key. Hash of its public keys.
    PrincipalId,
    32
);
id!(
    /// Commitment to an epoch key: anyone who opens a sealed key can check it.
    EpochId,
    32
);
id!(ItemId, 16);
id!(FolderId, 16);

impl VaultId {
    pub const ZERO: Self = Self([0; 32]);
}

impl From<FrameHash> for VaultId {
    fn from(h: FrameHash) -> Self {
        Self(h.0)
    }
}

macro_rules! random_id {
    ($($name:ident),*) => {$(
        impl $name {
            pub fn random() -> Self {
                Self(crate::crypto::random())
            }
        }
    )*};
}
random_id!(ItemId, FolderId);
