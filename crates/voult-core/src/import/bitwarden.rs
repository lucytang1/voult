//! Bitwarden's unencrypted JSON export, personal and organisation.

use std::collections::BTreeMap;

use serde_json::Value;

use super::draft::Entry;
use super::{ImportError, Json, Parsed, SkipReason, Source, Unsupported};
use crate::items::ItemType;

fn check(root: &Value) -> Result<(), ImportError> {
    if root.get("encrypted").and_then(Value::as_bool) == Some(true) {
        Err(ImportError::Encrypted)
    } else if root.get("items").is_some_and(Value::is_array) {
        Ok(())
    } else {
        Err(ImportError::Unrecognised)
    }
}

pub(super) fn detect(bytes: &[u8]) -> Result<Source, ImportError> {
    check(&Json::read(bytes)?.0).map(|()| Source::BitwardenJson)
}

/// The string at `key`, or empty when it is absent or null.
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Personal exports have `folders`, organisation exports `collections`.
fn names<'a>(root: &'a Value, key: &str) -> BTreeMap<&'a str, &'a str> {
    list(root, key)
        .iter()
        .map(|f| (text(f, "id"), text(f, "name")))
        .filter(|(id, _)| !id.is_empty())
        .collect()
}

pub(super) fn parse(bytes: &[u8]) -> Result<Parsed, ImportError> {
    let json = Json::read(bytes)?;
    let root = &json.0;
    check(root)?;
    let folders = names(root, "folders");
    let collections = names(root, "collections");

    let mut parsed = Parsed::default();
    for (row, item) in (1..).zip(list(root, "items")) {
        let Some(kind) = item.get("type").and_then(Value::as_u64) else {
            parsed.skip(row, SkipReason::Malformed);
            continue;
        };
        let set = |key| item.get(key).is_some_and(|v| !v.is_null());
        if set("deletedDate") || set("archivedDate") {
            parsed.skip(row, SkipReason::Deleted);
            continue;
        }
        let kind = match kind {
            1 => ItemType::Login,
            2 => ItemType::Note,
            // Cards, identities, SSH keys and anything newer.
            _ => {
                parsed.skip(row, SkipReason::UnsupportedType);
                continue;
            }
        };
        let login = item.get("login").unwrap_or(&Value::Null);
        let folder = folders.get(text(item, "folderId")).or_else(|| {
            list(item, "collectionIds")
                .iter()
                .filter_map(Value::as_str)
                .find_map(|id| collections.get(id))
        });
        let mut entry = Entry {
            kind,
            title: text(item, "name"),
            username: text(login, "username"),
            password: text(login, "password"),
            urls: list(login, "uris").iter().map(|u| text(u, "uri")).collect(),
            notes: text(item, "notes"),
            folder: folder.copied(),
            ..Entry::default()
        };
        entry.count(
            Unsupported::Totp,
            usize::from(!text(login, "totp").is_empty()),
        );
        entry.count(Unsupported::Passkey, list(login, "fido2Credentials").len());
        entry.count(Unsupported::Attachment, list(item, "attachments").len());
        entry.count(Unsupported::CustomField, list(item, "fields").len());
        entry.count(
            Unsupported::PasswordHistory,
            list(item, "passwordHistory").len(),
        );
        parsed.add(row, entry);
    }
    Ok(parsed)
}
