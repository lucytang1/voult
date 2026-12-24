//! `XXXX-XXXX-…` Crockford base32 for the 160-bit secret. No checksum: opening
//! the vault with it is the check.

use zeroize::Zeroizing;

use crate::crypto::RecoverySecret;

pub fn format_code(secret: &RecoverySecret) -> Zeroizing<String> {
    let _ = secret;
    todo!()
}

/// Accepts lowercase, spaces, misplaced dashes, and Crockford's O/I/L aliases.
pub fn parse_code(text: &str) -> Option<RecoverySecret> {
    let _ = text;
    todo!()
}
