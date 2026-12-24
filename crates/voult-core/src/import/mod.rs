//! Reads other password managers' exports into drafts. Nothing is written here:
//! the caller shows a preview first (plan 11.6).

mod bitwarden;
mod csv;
mod onepassword;

use crate::items::ItemType;
use crate::ops::Secret;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    ChromeCsv,
    BitwardenJson,
    OnePasswordCsv,
    OnePasswordPux,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    pub kind: ItemType,
    pub title: String,
    pub username: String,
    pub password: Secret,
    /// Canonical origins where possible; anything else goes to the notes.
    pub urls: Vec<String>,
    pub notes: Secret,
    pub folder: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub drafts: Vec<Draft>,
    /// Rows left out, with a reason that never contains their content.
    pub skipped: Vec<(usize, SkipReason)>,
    /// Data on imported rows that Voult cannot hold yet, by kind and count.
    pub unsupported: std::collections::BTreeMap<Unsupported, usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    Empty,
    Malformed,
    /// Cards, identities, documents and other types Voult does not have.
    UnsupportedType,
    /// In the other app's trash or archive.
    Deleted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unsupported {
    Totp,
    Passkey,
    Attachment,
    CustomField,
    PasswordHistory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("That file is too large to import.")]
    TooLarge,
    #[error("Voult does not recognise that file.")]
    Unrecognised,
    #[error("That export is encrypted. Export it again without a password.")]
    Encrypted,
    #[error("That file is damaged.")]
    Damaged,
}

pub const MAX_FILE: usize = 64 * 1024 * 1024;

/// Works out the source from the content, never the file name.
pub fn detect(bytes: &[u8]) -> Result<Source, ImportError> {
    let _ = bytes;
    todo!()
}

pub fn parse(source: Source, bytes: &[u8]) -> Result<Parsed, ImportError> {
    let _ = (source, bytes);
    todo!()
}
