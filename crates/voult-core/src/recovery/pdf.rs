//! Our own PDF writer and reader for the recovery file. No PDF library.

use zeroize::Zeroizing;

use crate::crypto::RecoverySecret;
use crate::ids::VaultId;

pub const MAX_FILE: usize = 2 * 1024 * 1024;

pub struct RecoveryFile {
    pub vault_id: VaultId,
    pub secret: RecoverySecret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryFileError {
    #[error("That file is empty.")]
    Empty,
    #[error("That file is too large to be a recovery file.")]
    TooLarge,
    #[error("That is not a PDF. Choose the recovery file you saved, not a photo or a text file.")]
    NotPdf,
    #[error("No recovery key was found in that PDF. It needs to be the original file you saved.")]
    NoPayload,
    #[error("That PDF contains more than one recovery key.")]
    Ambiguous,
    #[error("That file contains a recovery key that is not valid.")]
    Invalid,
}

/// Marker `VOULT-RECOVERY-V2`. Deterministic for equal inputs. `created_ms` is UTC.
pub fn build(file: &RecoveryFile, vault_name: Option<&str>, created_ms: u64) -> Zeroizing<Vec<u8>> {
    let _ = (file, vault_name, created_ms);
    todo!()
}

pub fn parse(bytes: &[u8]) -> Result<RecoveryFile, RecoveryFileError> {
    let _ = bytes;
    todo!()
}
