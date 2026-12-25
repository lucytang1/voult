//! Voult's own encrypted export, `.voult` (`voultd/DESIGN.md` section 9): the
//! one format kept here in both directions, so that they cannot drift apart.

use std::collections::HashMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use super::draft::Entry;
use super::{ImportError, MAX_VALUES, Parsed, SkipReason, check_size};
use crate::crypto::{self, Key, Principal, RecoveryPubs};
use crate::ids::{FolderId, VaultId};
use crate::items::{ItemType, SsoSignIn};
use crate::ops::Secret;
use crate::recovery;

pub(super) const MAGIC: &[u8] = b"VOULTEXP\x01";
const HEADER: usize = MAGIC.len() + 32;
const KEY_INFO: &str = "voult/1/export-key";

#[derive(Serialize, Deserialize)]
pub struct Exported {
    pub items: Vec<ExportedItem>,
    pub folders: Vec<(FolderId, String)>,
}

#[derive(Serialize, Deserialize)]
pub struct ExportedItem {
    pub kind: ItemType,
    pub title: String,
    pub username: String,
    #[serde(serialize_with = "expose", deserialize_with = "hide")]
    pub password: Secret,
    pub urls: Vec<String>,
    pub sso: Vec<SsoSignIn>,
    #[serde(serialize_with = "expose", deserialize_with = "hide")]
    pub notes: Secret,
    pub folder: Option<FolderId>,
    pub favicon: String,
    pub created_ms: u64,
    pub modified_ms: u64,
}

fn expose<S: Serializer>(secret: &Secret, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(secret.expose())
}

fn hide<'de, D: Deserializer<'de>>(from: D) -> Result<Secret, D::Error> {
    String::deserialize(from).map(Secret::new)
}

/// The file for `exported`, openable only with the recovery file behind `to`.
pub fn seal_export(exported: &Exported, vault: VaultId, to: &RecoveryPubs) -> Option<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *plain, exported).ok()?;
    let mut out = [MAGIC, &vault.0].concat();
    let key = Key::random();
    let sealed = crypto::hpke_seal(&to.kem, KEY_INFO, &out, key.expose()).ok()?;
    out.extend_from_slice(&u16::try_from(sealed.len()).ok()?.to_le_bytes());
    out.extend_from_slice(&sealed);
    let body = crypto::seal(&key, &out, &plain);
    out.extend_from_slice(&body);
    Some(out)
}

/// Opens an export with the recovery file it was made for. The file may come
/// from any vault: its ids name nothing here and are dropped.
pub fn open_export(file: &[u8], recovery_file: &[u8]) -> Result<Exported, ImportError> {
    check_size(file)?;
    if !file.starts_with(MAGIC) {
        return Err(ImportError::Unrecognised);
    }
    // The derived keys keep their bytes boxed and wipe them on drop.
    let keys = recovery::parse(recovery_file)
        .map_err(|_| ImportError::NotRecoveryFile)?
        .secret
        .keys();
    let damaged = || ImportError::Damaged;
    let header = file.get(..HEADER).ok_or_else(damaged)?;
    let (len, rest) = file[HEADER..]
        .split_first_chunk::<2>()
        .ok_or_else(damaged)?;
    let (sealed, body) = rest
        .split_at_checked(usize::from(u16::from_le_bytes(*len)))
        .ok_or_else(damaged)?;
    let key = keys
        .hpke_open(KEY_INFO, header, sealed)
        .map_err(|_| ImportError::WrongRecoveryFile)?;
    let key = Key::from_slice(&key).ok_or_else(damaged)?;
    let plain =
        crypto::open(&key, &file[..file.len() - body.len()], body).map_err(|_| damaged())?;
    check_structure(&plain)?;
    // The error is dropped: it can quote the file.
    serde_json::from_slice(&plain).map_err(|_| damaged())
}

/// The other importers' ceiling on values, but not counting what is inside
/// strings: a vault's own notes may hold any number of commas.
fn check_structure(json: &[u8]) -> Result<(), ImportError> {
    let (mut quoted, mut escaped, mut values) = (false, false, 0usize);
    for &b in json {
        if quoted {
            quoted = escaped || b != b'"';
            escaped = !escaped && b == b'\\';
        } else if b == b'"' {
            quoted = true;
        } else if matches!(b, b',' | b'[' | b'{') {
            values += 1;
        }
    }
    match values > MAX_VALUES {
        true => Err(ImportError::TooLarge),
        false => Ok(()),
    }
}

/// Sign-in methods one item may hold, as when saving.
const MAX_SSO: usize = 50;

/// Reads an export into drafts, under the same rules as every other source.
pub fn parse_export(file: &[u8], recovery_file: &[u8]) -> Result<Parsed, ImportError> {
    let exported = open_export(file, recovery_file)?;
    let folders: HashMap<FolderId, &str> = exported
        .folders
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    let mut parsed = Parsed::default();
    for (row, item) in exported.items.iter().enumerate() {
        if item.sso.len() > MAX_SSO {
            parsed.skip(row + 1, SkipReason::TooLarge);
            continue;
        }
        let entry = Entry {
            kind: item.kind,
            title: &item.title,
            username: &item.username,
            password: item.password.expose(),
            urls: item.urls.iter().map(String::as_str).collect(),
            notes: item.notes.expose(),
            sso: &item.sso,
            favicon: &item.favicon,
            folder: item.folder.and_then(|id| folders.get(&id).copied()),
            own: true,
            ..Entry::default()
        };
        parsed.add(row + 1, entry);
    }
    Ok(parsed)
}
