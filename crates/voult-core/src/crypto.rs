//! Every cryptographic operation Voult uses. Formats: `DESIGN.md` section 1.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ids::{EpochId, PrincipalId, VaultId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Wrong key or changed data. Deliberately says no more than that.
    #[error("could not be opened with this key")]
    Open,
    #[error("key derivation settings are outside the accepted range")]
    WeakKdf,
    #[error("invalid public key or signature")]
    Signature,
}

pub fn random<const N: usize>() -> [u8; N] {
    todo!()
}

/// 32 secret bytes, wiped on drop. Has no `Debug` that shows them.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct Key(pub(crate) [u8; 32]);

impl Key {
    pub fn random() -> Self {
        todo!()
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    /// HKDF-SHA256 with info `voult/1/<label>`.
    pub fn derive(&self, label: &str) -> Key {
        let _ = label;
        todo!()
    }
}

/// XChaCha20-Poly1305. Output is `nonce(24) || ciphertext || tag(16)`.
pub fn seal(key: &Key, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let _ = (key, aad, plain);
    todo!()
}

pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let _ = (key, aad, sealed);
    todo!()
}

// -- password ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl KdfParams {
    pub const DEFAULT: Self = Self { memory_kib: 256 * 1024, passes: 3, lanes: 4 };
    /// The weakest settings a reader accepts, so a tampered file cannot weaken them.
    pub const MIN: Self = Self { memory_kib: 64 * 1024, passes: 3, lanes: 1 };
    /// The strongest, so a tampered file cannot exhaust memory.
    pub const MAX: Self = Self { memory_kib: 2 * 1024 * 1024, passes: 16, lanes: 16 };
}

/// Shared by all of a user's computers and carried in the log as `PasswordSet`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PasswordRecord {
    pub salt: [u8; 16],
    pub params: KdfParams,
    pub password_key: Key,
}

impl PasswordRecord {
    pub fn create(password: &str) -> Result<Self, CryptoError> {
        let _ = password;
        todo!()
    }
    /// Constant-time comparison of the derived key.
    pub fn matches(&self, password: &str) -> Result<bool, CryptoError> {
        let _ = password;
        todo!()
    }
}

/// NFKD, then Argon2id, then HKDF. Rejects parameters outside MIN..=MAX.
pub fn password_key(password: &str, salt: &[u8; 16], params: KdfParams) -> Result<Key, CryptoError> {
    let _ = (password, salt, params);
    todo!()
}

// -- sealing to a public key ------------------------------------------------

/// HPKE base mode, X25519 / HKDF-SHA256 / ChaCha20-Poly1305. Output is `enc(32) || ct`.
pub fn hpke_seal(to_kem: &[u8; 32], info: &str, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let _ = (to_kem, info, aad, plain);
    todo!()
}

// -- identities -------------------------------------------------------------

/// Public half of a computer's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DevicePubs {
    pub sign: [u8; 32],
    pub kem: [u8; 32],
    pub net: [u8; 32],
}

/// Public half of a recovery file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecoveryPubs {
    pub sign: [u8; 32],
    pub kem: [u8; 32],
}

impl DevicePubs {
    pub fn id(&self) -> PrincipalId {
        todo!()
    }
}

impl RecoveryPubs {
    pub fn id(&self) -> PrincipalId {
        todo!()
    }
}

/// Something that can sign frames and open keys sealed to it.
pub trait Principal {
    fn id(&self) -> PrincipalId;
    fn kem_pub(&self) -> [u8; 32];
    /// Ed25519 over `context || message`.
    fn sign(&self, context: &str, message: &[u8]) -> [u8; 64];
    fn hpke_open(&self, info: &str, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

/// Rejects small-order keys and non-canonical signatures (`verify_strict`).
pub fn verify(sign_pub: &[u8; 32], context: &str, message: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
    let _ = (sign_pub, context, message, sig);
    todo!()
}

/// Three independent random keys. `net` is separable: it stays in memory while locked.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct DeviceKeys {
    pub(crate) sign: [u8; 32],
    pub(crate) kem: [u8; 32],
    pub(crate) net: [u8; 32],
}

impl DeviceKeys {
    pub fn generate() -> Self {
        todo!()
    }
    pub fn pubs(&self) -> DevicePubs {
        todo!()
    }
    pub fn net_secret(&self) -> Key {
        Key(self.net)
    }
}

/// The 160 random bits in the recovery file.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoverySecret(pub(crate) [u8; 20]);

/// Keypairs derived from the recovery secret.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKeys {
    pub(crate) sign: [u8; 32],
    pub(crate) kem: [u8; 32],
}

impl RecoverySecret {
    pub fn generate() -> Self {
        todo!()
    }
    pub fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }
    pub fn expose(&self) -> &[u8; 20] {
        &self.0
    }
    pub fn keys(&self) -> RecoveryKeys {
        todo!()
    }
}

impl RecoveryKeys {
    pub fn pubs(&self) -> RecoveryPubs {
        todo!()
    }
}

// Principal is implemented for DeviceKeys and RecoveryKeys.

// -- epoch keys -------------------------------------------------------------

/// The key that encrypts vault data between two removals.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct EpochKey(pub(crate) Key);

impl EpochKey {
    pub fn random() -> Self {
        todo!()
    }
    pub fn id(&self) -> EpochId {
        todo!()
    }
    /// The key data frames are encrypted with.
    pub fn data_key(&self) -> Key {
        self.0.derive("data")
    }
}

/// An epoch key sealed to one computer or recovery key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEpochKey {
    pub epoch: EpochId,
    pub recipient: PrincipalId,
    pub sealed: Vec<u8>,
}

impl SealedEpochKey {
    pub fn seal(key: &EpochKey, recipient: PrincipalId, kem_pub: &[u8; 32]) -> Result<Self, CryptoError> {
        let _ = (key, recipient, kem_pub);
        todo!()
    }
    /// Also checks that the opened key hashes to `epoch`.
    pub fn open(&self, who: &impl Principal) -> Result<EpochKey, CryptoError> {
        let _ = who;
        todo!()
    }
}

/// Short public tag used in mailbox file names: `hex(SHA-256(label || id)[..8])`.
pub fn vault_tag(vault: VaultId) -> String {
    let _ = vault;
    todo!()
}

pub fn device_tag(device: PrincipalId) -> String {
    let _ = device;
    todo!()
}
