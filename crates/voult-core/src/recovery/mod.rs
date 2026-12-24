//! The recovery file: a one-page PDF holding the recovery secret and vault id.
//! Ported from `packages/vault-core/src/{recovery-pdf,crypto}.ts`.

mod code;
mod pdf;

pub use code::{format_code, parse_code};
pub use pdf::{MAX_FILE, RecoveryFile, RecoveryFileError, build, parse};

/// Constant, so no part of the vault id leaks into backups and search indexes.
pub const FILE_NAME: &str = "voult-recovery-kit.pdf";
