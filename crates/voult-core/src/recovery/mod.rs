//! The recovery file: a one-page PDF holding the recovery secret and vault id.
//! Ported from `packages/vault-core/src/{recovery-pdf,crypto}.ts`.

mod code;
mod pdf;

use std::io::Read;

use zeroize::Zeroizing;

pub use code::{format_code, parse_code};
pub use pdf::{MAX_FILE, RecoveryFile, RecoveryFileError, build, parse};

/// Constant, so no part of the vault id leaks into backups and search indexes.
pub const FILE_NAME: &str = "voult-recovery-kit.pdf";

/// How a capped read ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadEnd {
    Complete,
    TooLarge,
    Failed,
}

/// Reads at most `cap` bytes into a buffer that is wiped on drop. Used for
/// every inflated stream (here and by the importers), where the plaintext may
/// hold secrets and the input may be a zip bomb.
pub(crate) fn read_wiped(mut reader: impl Read, cap: usize) -> (Zeroizing<Vec<u8>>, ReadEnd) {
    let mut out = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = match reader.read(&mut chunk[..]) {
            Ok(0) => return (out, ReadEnd::Complete),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return (out, ReadEnd::Failed),
        };
        let needed = out.len().saturating_add(n);
        let Some(read) = chunk.get(..n) else {
            return (out, ReadEnd::Failed);
        };
        if needed > cap {
            return (out, ReadEnd::TooLarge);
        }
        if needed > out.capacity() {
            // Grow by hand: `Vec` reallocation would leave an unwiped copy.
            let size = needed.max(out.capacity().saturating_mul(2)).min(cap);
            let mut bigger = Zeroizing::new(Vec::with_capacity(size));
            bigger.extend_from_slice(&out);
            out = bigger;
        }
        out.extend_from_slice(read);
    }
}
