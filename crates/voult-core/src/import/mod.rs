//! Reads other password managers' exports into drafts. Nothing is written here:
//! the caller shows a preview first (plan 11.6).

mod bitwarden;
mod csv;
mod draft;
mod onepassword;
mod voult;

#[cfg(test)]
mod tests;

use zeroize::{Zeroize, Zeroizing};

use crate::items::{ItemType, SsoSignIn};
use crate::ops::Secret;

pub use voult::{Exported, ExportedItem, open_export, parse_export, seal_export};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    ChromeCsv,
    BitwardenJson,
    OnePasswordCsv,
    OnePasswordPux,
    /// Voult's own plain CSV: Chrome's columns, then `type` and `folder`.
    VoultCsv,
    /// Voult's encrypted export. Read with [`parse_export`], which needs the
    /// recovery file.
    Voult,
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
    /// Only Voult's own export carries these two.
    pub sso: Vec<SsoSignIn>,
    pub favicon: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub drafts: Vec<Draft>,
    /// Rows left out, with a reason that never contains their content.
    /// The number is the 1-based position among the data rows or items.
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
    /// A field is longer than an item may hold: it would not fit in one frame.
    TooLarge,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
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
    #[error("That is not a recovery file.")]
    NotRecoveryFile,
    #[error(
        "That recovery file does not open this export. Choose the one that was current when \
         the export was made."
    )]
    WrongRecoveryFile,
}

pub const MAX_FILE: usize = 64 * 1024 * 1024;

/// Ceiling on values in one file (JSON elements, CSV fields and rows). Each
/// costs far more memory than the two bytes it can take in the file, and a
/// small zip inflates to millions of them. 10,000 items need about a quarter.
const MAX_VALUES: usize = 4_000_000;

/// Works out the source from the content, never the file name.
pub fn detect(bytes: &[u8]) -> Result<Source, ImportError> {
    check_size(bytes)?;
    if bytes.starts_with(voult::MAGIC) {
        return Ok(Source::Voult);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return onepassword::detect_pux(bytes);
    }
    let text = strip_bom(bytes);
    match text.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'{') => bitwarden::detect(text),
        Some(_) => csv::detect(text),
        None => Err(ImportError::Unrecognised),
    }
}

pub fn parse(source: Source, bytes: &[u8]) -> Result<Parsed, ImportError> {
    check_size(bytes)?;
    match source {
        Source::ChromeCsv => csv::parse_chrome(strip_bom(bytes)),
        Source::OnePasswordCsv => csv::parse_onepassword(strip_bom(bytes)),
        Source::BitwardenJson => bitwarden::parse(strip_bom(bytes)),
        Source::OnePasswordPux => onepassword::parse_pux(bytes),
        Source::VoultCsv => csv::parse_voult(strip_bom(bytes)),
        Source::Voult => Err(ImportError::Unrecognised),
    }
}

fn check_size(bytes: &[u8]) -> Result<(), ImportError> {
    if bytes.len() > MAX_FILE {
        Err(ImportError::TooLarge)
    } else {
        Ok(())
    }
}

fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

/// Counts the bytes that start a value, before any parser allocates for them.
/// Those inside strings count too, which no real export comes near.
fn check_density(bytes: &[u8]) -> Result<(), ImportError> {
    let values = bytes
        .iter()
        .filter(|b| matches!(b, b',' | b'\n' | b'\r' | b'[' | b'{'))
        .count();
    if values > MAX_VALUES {
        Err(ImportError::TooLarge)
    } else {
        Ok(())
    }
}

/// Parsed JSON whose strings are wiped on drop. `serde_json`'s own scratch
/// buffer is out of reach; everything it hands us is not.
struct Json(serde_json::Value);

impl Json {
    fn read(bytes: &[u8]) -> Result<Self, ImportError> {
        check_density(bytes)?;
        // The error is dropped: it can quote the file.
        serde_json::from_slice(bytes)
            .map(Self)
            .map_err(|_| ImportError::Damaged)
    }
}

impl Drop for Json {
    fn drop(&mut self) {
        // The parser's depth limit bounds this recursion.
        fn wipe(value: &mut serde_json::Value) {
            use serde_json::Value;
            match value {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => o.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

/// Joins `parts` with `separator` without leaving reallocated copies behind.
fn join_wiped(parts: &[&str], separator: &str) -> Zeroizing<String> {
    let size = parts
        .iter()
        .map(|p| p.len() + separator.len())
        .sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(size));
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push_str(separator);
        }
        out.push_str(part);
    }
    out
}
