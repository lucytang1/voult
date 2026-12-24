//! 1Password's `.1pux`: a zip whose `export.data` is JSON
//! (accounts, then vaults, then items). Only that entry is read, into memory;
//! no path from the archive is ever used.

use std::io::Cursor;

use serde_json::Value;
use zeroize::Zeroizing;
use zip::ZipArchive;
use zip::result::ZipError;

use super::draft::Entry;
use super::{ImportError, Json, MAX_FILE, Parsed, SkipReason, Source, Unsupported};
use crate::items::ItemType;
use crate::recovery::{ReadEnd, read_wiped};

const DATA: &str = "export.data";

const LOGIN: &str = "001";
const SECURE_NOTE: &str = "003";
const PASSWORD: &str = "005";

fn open(bytes: &[u8]) -> Result<ZipArchive<Cursor<&[u8]>>, ImportError> {
    ZipArchive::new(Cursor::new(bytes)).map_err(|_| ImportError::Damaged)
}

pub(super) fn detect_pux(bytes: &[u8]) -> Result<Source, ImportError> {
    if open(bytes)?.index_for_name(DATA).is_some() {
        Ok(Source::OnePasswordPux)
    } else {
        Err(ImportError::Unrecognised)
    }
}

/// Inflates `export.data`, trusting the bytes that come out and not the size
/// the archive declares.
fn export_data(bytes: &[u8], cap: usize) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut archive = open(bytes)?;
    let file = archive.by_name(DATA).map_err(|e| match e {
        ZipError::FileNotFound => ImportError::Unrecognised,
        ZipError::UnsupportedArchive(m) if m == ZipError::PASSWORD_REQUIRED => {
            ImportError::Encrypted
        }
        _ => ImportError::Damaged,
    })?;
    match read_wiped(file, cap) {
        (data, ReadEnd::Complete) => Ok(data),
        (_, ReadEnd::TooLarge) => Err(ImportError::TooLarge),
        (_, ReadEnd::Failed) => Err(ImportError::Damaged),
    }
}

/// The string at a path of keys, or empty.
fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(value, |v, key| v.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn list<'a>(value: &'a Value, path: &[&str]) -> &'a [Value] {
    path.iter()
        .try_fold(value, |v, key| v.get(key))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub(super) fn parse_pux(bytes: &[u8]) -> Result<Parsed, ImportError> {
    let data = export_data(bytes, MAX_FILE)?;
    let json = Json::read(&data)?;
    let accounts = json
        .0
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or(ImportError::Unrecognised)?;

    let mut parsed = Parsed::default();
    let mut row = 0;
    for vault in accounts.iter().flat_map(|a| list(a, &["vaults"])) {
        let folder = text(vault, &["attrs", "name"]);
        for item in list(vault, &["items"]) {
            row += 1;
            // Some exports wrap each entry as `{"item": …}` or `{"file": …}`.
            if item.get("file").is_some() {
                parsed.skip(row, SkipReason::UnsupportedType);
                continue;
            }
            add(&mut parsed, row, item.get("item").unwrap_or(item), folder);
        }
    }
    Ok(parsed)
}

fn add(parsed: &mut Parsed, row: usize, item: &Value, folder: &str) {
    let category = text(item, &["categoryUuid"]);
    if category.is_empty() {
        return parsed.skip(row, SkipReason::Malformed);
    }
    let state = text(item, &["state"]);
    if item.get("trashed").and_then(Value::as_bool) == Some(true)
        || matches!(state, "archived" | "deleted" | "trashed")
    {
        return parsed.skip(row, SkipReason::Deleted);
    }
    let kind = match category {
        LOGIN | PASSWORD => ItemType::Login,
        SECURE_NOTE => ItemType::Note,
        _ => return parsed.skip(row, SkipReason::UnsupportedType),
    };

    let details = item.get("details").unwrap_or(&Value::Null);
    let overview = item.get("overview").unwrap_or(&Value::Null);
    let login_field = |designation: &str| {
        list(details, &["loginFields"])
            .iter()
            .find(|f| text(f, &["designation"]) == designation)
            .map_or("", |f| text(f, &["value"]))
    };
    let mut password = login_field("password");
    if password.is_empty() {
        // The "Password" category keeps it here.
        password = text(details, &["password"]);
    }
    let mut urls = vec![text(overview, &["url"])];
    urls.extend(list(overview, &["urls"]).iter().map(|u| text(u, &["url"])));

    let mut entry = Entry {
        kind,
        title: text(overview, &["title"]),
        username: login_field("username"),
        password,
        urls,
        notes: text(details, &["notesPlain"]),
        tags: list(overview, &["tags"])
            .iter()
            .filter_map(Value::as_str)
            .collect(),
        folder: Some(folder),
        ..Entry::default()
    };

    for field in list(details, &["sections"])
        .iter()
        .flat_map(|s| list(s, &["fields"]))
    {
        if let Some(kind) = field.get("value").and_then(classify) {
            entry.count(kind, 1);
        }
    }
    // Other filled inputs of a saved form (a PIN, a tenant name). Checkboxes
    // and buttons are not data.
    let others = list(details, &["loginFields"]).iter().filter(|f| {
        !matches!(text(f, &["designation"]), "username" | "password")
            && matches!(text(f, &["fieldType"]), "T" | "E" | "P" | "N" | "U")
            && !text(f, &["value"]).is_empty()
    });
    entry.count(Unsupported::CustomField, others.count());
    let document = details.get("documentAttributes");
    entry.count(
        Unsupported::Attachment,
        usize::from(document.is_some_and(|d| !d.is_null())),
    );
    entry.count(
        Unsupported::Passkey,
        usize::from(details.get("passkey").is_some_and(|p| !p.is_null())),
    );
    entry.count(
        Unsupported::PasswordHistory,
        list(details, &["passwordHistory"]).len(),
    );
    parsed.add(row, entry);
}

/// A section field's value is an object with one key naming its type, such as
/// `{"totp": "…"}`. Unfilled template fields are not data.
fn classify(value: &Value) -> Option<Unsupported> {
    fn filled(v: &Value) -> bool {
        match v {
            Value::Null => false,
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => a.iter().any(filled),
            Value::Object(o) => o.values().any(filled),
            Value::Bool(_) | Value::Number(_) => true,
        }
    }
    let (name, inner) = value.as_object()?.iter().next()?;
    filled(inner).then_some(match name.as_str() {
        "totp" => Unsupported::Totp,
        "passkey" => Unsupported::Passkey,
        "file" => Unsupported::Attachment,
        _ => Unsupported::CustomField,
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::pux;
    use super::*;

    #[test]
    fn the_inflated_size_is_capped() {
        let file = pux(&" ".repeat(10_000));
        assert!(file.len() < 1_000);
        assert_eq!(export_data(&file, 9_999).err(), Some(ImportError::TooLarge));
        assert_eq!(export_data(&file, 10_000).unwrap().len(), 10_000);
    }
}
