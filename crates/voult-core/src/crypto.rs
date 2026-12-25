//! Every cryptographic operation Voult uses. Formats: `DESIGN.md` section 1.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce, aead::Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde::de::{SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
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

/// Bytes from the operating system's generator. There is nothing safe to do
/// without it, so its failure is a panic rather than an error.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    fill_random(&mut out);
    out
}

fn fill_random(out: &mut [u8]) {
    // A test that wants to replay a failure seeds its own thread.
    #[cfg(any(test, feature = "testkit"))]
    if crate::testkit::fill_seeded(out) {
        return;
    }
    getrandom::fill(out).expect("the operating system random generator failed");
}

/// [`fill_random`] as HPKE wants it, so that sealing replays in tests too.
struct Random;

impl hpke::rand_core::TryRng for Random {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes(random()))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes(random()))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        fill_random(out);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for Random {}

// -- secret bytes -----------------------------------------------------------

/// Secret bytes in their own heap allocation: filled there, never passed by
/// value, wiped on drop. Moving a key type built from this moves a pointer, so
/// no copy stays behind in a stack frame or a half-used structure.
pub(crate) struct Bytes<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Bytes<N> {
    fn filled(fill: impl FnOnce(&mut [u8; N])) -> Self {
        let mut bytes = Self(Box::new([0; N]));
        fill(&mut bytes.0);
        bytes
    }
    fn copy_of(source: &[u8; N]) -> Self {
        Self::filled(|out| out.copy_from_slice(source))
    }
    fn random() -> Self {
        Self::filled(|out| fill_random(out))
    }
}

impl<const N: usize> std::ops::Deref for Bytes<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Clone for Bytes<N> {
    fn clone(&self) -> Self {
        Self::copy_of(self)
    }
}

impl<const N: usize> Zeroize for Bytes<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> Drop for Bytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for Bytes<N> {}

/// Written as `[u8; N]` is, and read straight into the allocation.
impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(N)?;
        for byte in self.0.iter() {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fill<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for Fill<N> {
            type Value = Bytes<N>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{N} bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Bytes<N>, A::Error> {
                let mut bytes = Bytes::filled(|_| {});
                for (at, byte) in bytes.0.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(at, &self))?;
                }
                Ok(bytes)
            }
        }
        deserializer.deserialize_tuple(N, Fill)
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// HKDF-SHA256 without salt, 32 bytes out.
fn hkdf32(ikm: &[u8], info: &str) -> Bytes<32> {
    Bytes::filled(|out| {
        Hkdf::<Sha256>::new(None, ikm)
            .expand(info.as_bytes(), out)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
    })
}

/// 32 secret bytes, wiped on drop. Has no `Debug` that shows them.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct Key(pub(crate) Bytes<32>);

impl Key {
    pub fn random() -> Self {
        Self(Bytes::random())
    }
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let key = Self(Bytes::copy_of(&bytes));
        bytes.zeroize();
        key
    }
    /// A copy of 32 bytes held elsewhere, made without a stop on the stack.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(|b| Self(Bytes::copy_of(b)))
    }
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    /// HKDF-SHA256 with info `voult/1/<label>`.
    pub fn derive(&self, label: &str) -> Key {
        Key(hkdf32(&*self.0, &format!("voult/1/{label}")))
    }
}

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// How much `seal` adds to a plaintext.
pub(crate) const SEAL_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// XChaCha20-Poly1305. Output is `nonce(24) || ciphertext || tag(16)`.
pub fn seal(key: &Key, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    seal_with_nonce(key, &random(), aad, plain)
}

/// The nonce is a parameter only so that known-answer tests can fix it. It must
/// never repeat under one key.
pub(crate) fn seal_with_nonce(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Vec<u8> {
    // One exact allocation: the plaintext is copied here and encrypted in place,
    // so no reallocation can leave a readable copy behind.
    let mut out = Vec::with_capacity(plain.len() + SEAL_OVERHEAD);
    out.extend_from_slice(nonce);
    out.extend_from_slice(plain);
    let tag = XChaCha20Poly1305::new((&*key.0).into())
        .encrypt_inout_detached(&XNonce::from(*nonce), aad, (&mut out[NONCE_LEN..]).into())
        .expect("plaintext is far below the XChaCha20 length limit");
    out.extend_from_slice(&tag);
    out
}

pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce, rest) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::Open)?;
    let (cipher, tag) = rest
        .split_last_chunk::<TAG_LEN>()
        .ok_or(CryptoError::Open)?;
    let mut plain = Zeroizing::new(cipher.to_vec());
    XChaCha20Poly1305::new((&*key.0).into())
        .decrypt_inout_detached(
            &XNonce::from(*nonce),
            aad,
            plain.as_mut_slice().into(),
            &Tag::<XChaCha20Poly1305>::from(*tag),
        )
        .map_err(|_| CryptoError::Open)?;
    Ok(plain)
}

// -- password ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl KdfParams {
    pub const DEFAULT: Self = Self {
        memory_kib: 256 * 1024,
        passes: 3,
        lanes: 4,
    };
    /// The weakest settings a reader accepts, so a tampered file cannot weaken them.
    pub const MIN: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };
    /// The strongest, so a tampered file cannot exhaust memory.
    pub const MAX: Self = Self {
        memory_kib: 2 * 1024 * 1024,
        passes: 16,
        lanes: 16,
    };
    /// Cheap settings for simulated computers. Only test builds accept them, and
    /// only this exact value; release builds reject them like any weak setting.
    #[cfg(any(test, feature = "testkit"))]
    pub const TEST: Self = Self {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };

    /// Whether a reader may use these settings.
    pub fn accepted(self) -> bool {
        #[cfg(any(test, feature = "testkit"))]
        if self == Self::TEST {
            return true;
        }
        (Self::MIN.memory_kib..=Self::MAX.memory_kib).contains(&self.memory_kib)
            && (Self::MIN.passes..=Self::MAX.passes).contains(&self.passes)
            && (Self::MIN.lanes..=Self::MAX.lanes).contains(&self.lanes)
    }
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
        Self::with_params(password, KdfParams::DEFAULT)
    }
    /// A record that takes no noticeable time to check, for tests.
    #[cfg(any(test, feature = "testkit"))]
    pub fn cheap(password: &str) -> Self {
        Self::with_params(password, KdfParams::TEST)
            .expect("test settings are accepted in test builds")
    }
    fn with_params(password: &str, params: KdfParams) -> Result<Self, CryptoError> {
        let salt = random();
        let password_key = password_key(password, &salt, params)?;
        Ok(Self {
            salt,
            params,
            password_key,
        })
    }
    /// Constant-time comparison of the derived key.
    pub fn matches(&self, password: &str) -> Result<bool, CryptoError> {
        let key = password_key(password, &self.salt, self.params)?;
        Ok(key.0.ct_eq(&*self.password_key.0).into())
    }
}

/// NFKD, then Argon2id, then HKDF. Rejects parameters outside MIN..=MAX.
pub fn password_key(
    password: &str,
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<Key, CryptoError> {
    if !params.accepted() {
        return Err(CryptoError::WeakKdf);
    }
    let argon_params = Params::new(params.memory_kib, params.passes, params.lanes, Some(32))
        .map_err(|_| CryptoError::WeakKdf)?;

    // Sized before it is filled, so growing never leaves a copy of the password.
    let len = password.nfkd().map(char::len_utf8).sum();
    let mut normalized = Zeroizing::new(String::with_capacity(len));
    normalized.extend(password.nfkd());

    // Our own block memory, for two reasons: a machine that cannot provide it
    // gets an error instead of an abort, and it is wiped afterwards.
    let count = argon_params.block_count();
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(count)
        .map_err(|_| CryptoError::WeakKdf)?;
    blocks.resize(count, Block::default());

    let mut out = Bytes::filled(|_| {});
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into_with_memory(
            normalized.as_bytes(),
            salt,
            out.0.as_mut_slice(),
            blocks.as_mut_slice(),
        );
    blocks.iter_mut().for_each(Zeroize::zeroize);
    result.map_err(|_| CryptoError::WeakKdf)?;
    Ok(Key(out).derive("password-slot"))
}

// -- sealing to a public key ------------------------------------------------

type HpkeKem = hpke::kem::X25519HkdfSha256;
type HpkeKdf = hpke::kdf::HkdfSha256;
type HpkeAead = hpke::aead::ChaCha20Poly1305;

/// HPKE base mode, X25519 / HKDF-SHA256 / ChaCha20-Poly1305. Output is `enc(32) || ct`.
/// A small-order public key gives an all-zero shared secret, which `hpke` refuses.
pub fn hpke_seal(
    to_kem: &[u8; 32],
    info: &str,
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let public =
        <HpkeKem as Kem>::PublicKey::from_bytes(to_kem).map_err(|_| CryptoError::Signature)?;
    let (enc, cipher) = hpke::single_shot_seal_with_rng::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeS::Base,
        &public,
        info.as_bytes(),
        plain,
        aad,
        &mut Random,
    )
    .map_err(|_| CryptoError::Signature)?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&cipher);
    Ok(out)
}

fn hpke_open_with(
    private: &[u8; 32],
    info: &str,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (enc, cipher) = sealed.split_first_chunk::<32>().ok_or(CryptoError::Open)?;
    let private =
        <HpkeKem as Kem>::PrivateKey::from_bytes(private).map_err(|_| CryptoError::Open)?;
    let enc = <HpkeKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| CryptoError::Open)?;
    hpke::single_shot_open::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeR::Base,
        &private,
        &enc,
        info.as_bytes(),
        cipher,
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| CryptoError::Open)
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    let private =
        <HpkeKem as Kem>::PrivateKey::from_bytes(private).expect("any 32 bytes are an X25519 key");
    HpkeKem::sk_to_pk(&private).to_bytes().into()
}

fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn ed25519_sign(seed: &[u8; 32], context: &str, message: &[u8]) -> [u8; 64] {
    let signed = [context.as_bytes(), message].concat();
    SigningKey::from_bytes(seed).sign(&signed).to_bytes()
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
        PrincipalId(sha256(&[
            b"voult/1/device",
            &self.sign,
            &self.kem,
            &self.net,
        ]))
    }
}

impl RecoveryPubs {
    pub fn id(&self) -> PrincipalId {
        PrincipalId(sha256(&[b"voult/1/recovery-id", &self.sign, &self.kem]))
    }
}

/// Something that can sign frames and open keys sealed to it.
pub trait Principal {
    fn id(&self) -> PrincipalId;
    fn kem_pub(&self) -> [u8; 32];
    /// Ed25519 over `context || message`.
    fn sign(&self, context: &str, message: &[u8]) -> [u8; 64];
    fn hpke_open(
        &self,
        info: &str,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

/// Rejects small-order keys and non-canonical signatures (`verify_strict`).
pub fn verify(
    sign_pub: &[u8; 32],
    context: &str,
    message: &[u8],
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    let key = VerifyingKey::from_bytes(sign_pub).map_err(|_| CryptoError::Signature)?;
    let signed = [context.as_bytes(), message].concat();
    key.verify_strict(&signed, &Signature::from_bytes(sig))
        .map_err(|_| CryptoError::Signature)
}

/// Three independent random keys. `net` is separable: it stays in memory while locked.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct DeviceKeys {
    pub(crate) sign: Bytes<32>,
    pub(crate) kem: Bytes<32>,
    pub(crate) net: Bytes<32>,
}

impl DeviceKeys {
    pub fn generate() -> Self {
        Self {
            sign: Bytes::random(),
            kem: Bytes::random(),
            net: Bytes::random(),
        }
    }
    /// Fixed keys for simulated computers.
    #[cfg(any(test, feature = "testkit"))]
    pub fn from_bytes(sign: [u8; 32], kem: [u8; 32], net: [u8; 32]) -> Self {
        Self {
            sign: Bytes::copy_of(&sign),
            kem: Bytes::copy_of(&kem),
            net: Bytes::copy_of(&net),
        }
    }
    /// Where the private keys lie, so that their pages can be locked.
    pub fn expose(&self) -> [&[u8; 32]; 3] {
        [&self.sign, &self.kem, &self.net]
    }
    pub fn pubs(&self) -> DevicePubs {
        DevicePubs {
            sign: ed25519_public(&self.sign),
            kem: x25519_public(&self.kem),
            net: ed25519_public(&self.net),
        }
    }
    pub fn net_secret(&self) -> Key {
        Key(self.net.clone())
    }
}

/// The 160 random bits in the recovery file.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoverySecret(pub(crate) Bytes<20>);

/// Keypairs derived from the recovery secret.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKeys {
    pub(crate) sign: Bytes<32>,
    pub(crate) kem: Bytes<32>,
}

impl RecoverySecret {
    pub fn generate() -> Self {
        Self(Bytes::random())
    }
    pub fn from_bytes(mut bytes: [u8; 20]) -> Self {
        let secret = Self(Bytes::copy_of(&bytes));
        bytes.zeroize();
        secret
    }
    pub fn expose(&self) -> &[u8; 20] {
        &self.0
    }
    pub fn keys(&self) -> RecoveryKeys {
        RecoveryKeys {
            sign: hkdf32(&*self.0, "voult/1/recovery-sign"),
            kem: hkdf32(&*self.0, "voult/1/recovery-kem"),
        }
    }
}

impl RecoveryKeys {
    pub fn pubs(&self) -> RecoveryPubs {
        RecoveryPubs {
            sign: ed25519_public(&self.sign),
            kem: x25519_public(&self.kem),
        }
    }
}

impl Principal for DeviceKeys {
    fn id(&self) -> PrincipalId {
        self.pubs().id()
    }
    fn kem_pub(&self) -> [u8; 32] {
        x25519_public(&self.kem)
    }
    fn sign(&self, context: &str, message: &[u8]) -> [u8; 64] {
        ed25519_sign(&self.sign, context, message)
    }
    fn hpke_open(
        &self,
        info: &str,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        hpke_open_with(&self.kem, info, aad, sealed)
    }
}

impl Principal for RecoveryKeys {
    fn id(&self) -> PrincipalId {
        self.pubs().id()
    }
    fn kem_pub(&self) -> [u8; 32] {
        x25519_public(&self.kem)
    }
    fn sign(&self, context: &str, message: &[u8]) -> [u8; 64] {
        ed25519_sign(&self.sign, context, message)
    }
    fn hpke_open(
        &self,
        info: &str,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        hpke_open_with(&self.kem, info, aad, sealed)
    }
}

// -- epoch keys -------------------------------------------------------------

/// The key that encrypts vault data between two removals.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct EpochKey(pub(crate) Key);

impl EpochKey {
    pub fn random() -> Self {
        Self(Key::random())
    }
    pub fn id(&self) -> EpochId {
        EpochId(sha256(&[b"voult/1/epoch", self.0.expose()]))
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

const EPOCH_SEAL_INFO: &str = "voult/1/epoch-seal";

impl SealedEpochKey {
    /// The associated data ties the sealed bytes to the epoch and the recipient.
    fn aad(epoch: EpochId, recipient: PrincipalId) -> [u8; 64] {
        let mut aad = [0; 64];
        let (first, second) = aad.split_at_mut(32);
        first.copy_from_slice(&epoch.0);
        second.copy_from_slice(&recipient.0);
        aad
    }
    pub fn seal(
        key: &EpochKey,
        recipient: PrincipalId,
        kem_pub: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let epoch = key.id();
        let sealed = hpke_seal(
            kem_pub,
            EPOCH_SEAL_INFO,
            &Self::aad(epoch, recipient),
            &*key.0.0,
        )?;
        Ok(Self {
            epoch,
            recipient,
            sealed,
        })
    }
    /// Also checks that the opened key hashes to `epoch`.
    pub fn open(&self, who: &impl Principal) -> Result<EpochKey, CryptoError> {
        let plain = who.hpke_open(
            EPOCH_SEAL_INFO,
            &Self::aad(self.epoch, self.recipient),
            &self.sealed,
        )?;
        let key = EpochKey(Key::from_slice(&plain).ok_or(CryptoError::Open)?);
        // Without this a signer could hand different keys to different computers
        // under one epoch id.
        if key.id() != self.epoch {
            return Err(CryptoError::Open);
        }
        Ok(key)
    }
}

/// Short public tag used in mailbox file names: `hex(SHA-256(label || id)[..8])`.
pub fn vault_tag(vault: VaultId) -> String {
    tag(b"voult/1/vault-tag", &vault.0)
}

pub fn device_tag(device: PrincipalId) -> String {
    tag(b"voult/1/device-tag", &device.0)
}

fn tag(label: &[u8], id: &[u8; 32]) -> String {
    hex::encode(&sha256(&[label, id])[..8])
}

#[cfg(test)]
mod tests;
