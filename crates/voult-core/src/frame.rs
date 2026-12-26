//! Encoding, signing and structural checks of frames. `DESIGN.md` section 2.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, EpochKey, Principal, SEAL_OVERHEAD};
use crate::ids::{EpochId, FrameHash, PrincipalId, VaultId};

pub const VERSION: u8 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_PARENTS: usize = 64;

const CONTEXT: &str = "voult/1/frame";
const SIGNATURE_LEN: usize = 64;
/// Smallest padding bucket of a data body.
const MIN_BUCKET: usize = 256;
/// The little-endian length in front of the padded plaintext.
const LEN_PREFIX: usize = 4;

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
        write!(
            f,
            "Frame({}, {:?}, depth {})",
            self.hash.short(),
            self.header.kind,
            self.header.depth
        )
    }
}

impl Frame {
    /// Checks structure only. Nothing here allocates from a length in the input
    /// beyond what the input itself can hold.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, FrameError> {
        use FrameError::Malformed;

        if bytes.len() > MAX_FRAME {
            return Err(FrameError::TooLarge);
        }
        // Checked first: a later version may lay out the header differently.
        if bytes.first() != Some(&VERSION) {
            return Err(Malformed("unknown version"));
        }
        let (header, rest) =
            postcard::take_from_bytes::<Header>(&bytes).map_err(|_| Malformed("header"))?;
        let header_len = bytes.len() - rest.len();
        check_header(&header)?;

        let (body_len, rest) =
            postcard::take_from_bytes::<u64>(rest).map_err(|_| Malformed("body length"))?;
        let body_len = usize::try_from(body_len).map_err(|_| Malformed("body length"))?;
        if body_len.checked_add(SIGNATURE_LEN) != Some(rest.len()) {
            return Err(Malformed("body length does not match"));
        }
        let body_start = bytes.len() - rest.len();
        let body = body_start..body_start + body_len;

        let hash = FrameHash(Sha256::digest(&bytes).into());
        Ok(Self {
            hash,
            bytes,
            header,
            header_len,
            body,
        })
    }

    /// Signs a member frame. `body` is an encoded `MemberOp`.
    pub fn sign_member(
        header: Header,
        body: &[u8],
        signer: &impl Principal,
    ) -> Result<Self, FrameError> {
        if header.kind != FrameKind::Member {
            return Err(FrameError::Malformed("not a member header"));
        }
        let encoded = encode_header(&header)?;
        Self::finish(encoded, body, signer)
    }

    /// Pads and encrypts `plain` under the epoch key, with the header as associated data.
    pub fn sign_data(
        header: Header,
        plain: &[u8],
        epoch: &EpochKey,
        signer: &impl Principal,
    ) -> Result<Self, FrameError> {
        Self::sign_data_with_nonce(header, plain, epoch, signer, &crypto::random())
    }

    fn sign_data_with_nonce(
        header: Header,
        plain: &[u8],
        epoch: &EpochKey,
        signer: &impl Principal,
        nonce: &[u8; 24],
    ) -> Result<Self, FrameError> {
        if header.kind != FrameKind::Data || header.epoch != Some(epoch.id()) {
            return Err(FrameError::Malformed("header does not name this epoch key"));
        }
        let encoded = encode_header(&header)?;
        let padded = pad(plain, max_padded(encoded.len()))?;
        let body = crypto::seal_with_nonce(&epoch.data_key(), nonce, &encoded, &padded);
        Self::finish(encoded, &body, signer)
    }

    /// Appends the body and signature to an encoded header, then runs the result
    /// through `parse` so a writer can never produce a frame readers reject.
    fn finish(
        mut bytes: Vec<u8>,
        body: &[u8],
        signer: &impl Principal,
    ) -> Result<Self, FrameError> {
        if body.len() > MAX_FRAME {
            return Err(FrameError::TooLarge);
        }
        let length = postcard::to_allocvec(&(body.len() as u64))
            .map_err(|_| FrameError::Malformed("body length"))?;
        bytes.reserve_exact(length.len() + body.len() + SIGNATURE_LEN);
        bytes.extend_from_slice(&length);
        bytes.extend_from_slice(body);
        let signature = signer.sign(CONTEXT, &bytes);
        bytes.extend_from_slice(&signature);
        Self::parse(bytes)
    }

    /// The longest plaintext `sign_data` accepts with this header.
    pub fn max_plain_len(header: &Header) -> Result<usize, FrameError> {
        Ok(max_padded(encode_header(header)?.len()) - LEN_PREFIX)
    }

    pub fn verify_signature(&self, sign_pub: &[u8; 32]) -> Result<(), CryptoError> {
        // `parse` guarantees the last 64 bytes are the signature.
        let (signed, signature) = self
            .bytes
            .split_last_chunk::<SIGNATURE_LEN>()
            .ok_or(CryptoError::Signature)?;
        crypto::verify(sign_pub, CONTEXT, signed, signature)
    }

    /// Decrypts a data frame and strips the padding.
    pub fn open(&self, epoch: &EpochKey) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        if self.header.kind != FrameKind::Data {
            return Err(FrameError::Malformed("not a data frame"));
        }
        if self.header.epoch != Some(epoch.id()) {
            return Err(CryptoError::Open.into());
        }
        let aad = &self.bytes[..self.header_len];
        unpad(crypto::open(&epoch.data_key(), aad, self.body())?)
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

/// The header rules of `DESIGN.md` section 2.
fn check_header(header: &Header) -> Result<(), FrameError> {
    let fail = |what| Err(FrameError::Malformed(what));
    if header.version != VERSION {
        return fail("unknown version");
    }
    if header.parents.len() > MAX_PARENTS {
        return fail("too many parents");
    }
    if !header.parents.is_sorted_by(|a, b| a < b) {
        return fail("parents are not strictly ascending");
    }
    match (header.kind, header.epoch) {
        (FrameKind::Member, Some(_)) => return fail("member frame with an epoch"),
        (FrameKind::Data, None) => return fail("data frame without an epoch"),
        _ => {}
    }
    if header.vault_id == VaultId::ZERO {
        if !header.parents.is_empty() || header.depth != 0 || header.kind != FrameKind::Member {
            return fail("not a genesis frame");
        }
    } else if header.parents.is_empty() {
        return fail("no parents");
    }
    Ok(())
}

fn encode_header(header: &Header) -> Result<Vec<u8>, FrameError> {
    check_header(header)?;
    postcard::to_allocvec(header).map_err(|_| FrameError::Malformed("header"))
}

/// The largest padded length that still fits a whole frame into `MAX_FRAME`.
/// A body this close to 1 MiB has a three byte length varint.
fn max_padded(header_len: usize) -> usize {
    MAX_FRAME - header_len - 3 - SEAL_OVERHEAD - SIGNATURE_LEN
}

/// `u32 LE length || plain || zeros`, sized to 256 or the next power of two,
/// capped at `max`.
fn pad(plain: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let used = plain
        .len()
        .checked_add(LEN_PREFIX)
        .filter(|&n| n <= max)
        .ok_or(FrameError::TooLarge)?;
    let bucket = used.next_power_of_two().max(MIN_BUCKET).min(max);
    let length = u32::try_from(plain.len()).map_err(|_| FrameError::TooLarge)?;
    // Sized once, so no reallocation leaves plaintext behind.
    let mut padded = Zeroizing::new(Vec::with_capacity(bucket));
    padded.extend_from_slice(&length.to_le_bytes());
    padded.extend_from_slice(plain);
    padded.resize(bucket, 0);
    Ok(padded)
}

fn unpad(mut padded: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    const BAD: FrameError = FrameError::Malformed("padding");
    let (length, rest) = padded.split_first_chunk::<LEN_PREFIX>().ok_or(BAD)?;
    let length = usize::try_from(u32::from_le_bytes(*length)).map_err(|_| BAD)?;
    let (_, zeros) = rest.split_at_checked(length).ok_or(BAD)?;
    if zeros.iter().any(|&b| b != 0) {
        return Err(BAD);
    }
    // In place: `Zeroizing` wipes the whole allocation, the tail included.
    padded.copy_within(LEN_PREFIX..LEN_PREFIX + length, 0);
    padded.truncate(length);
    Ok(padded)
}

#[cfg(test)]
#[path = "frame_tests.rs"]
mod tests;
