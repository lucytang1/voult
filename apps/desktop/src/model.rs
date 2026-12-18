//! Vault document model, schema helpers, and pure view logic shared by the
//! screens. Mirrors `packages/vault-core/src/{schema,origin}.ts` and the
//! web client's `lib/vault/*` helpers.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const DEFAULT_VAULT_NAME: &str = "My Vault";
pub const MAX_VAULT_NAME_LENGTH: usize = 48;
pub const MAX_FOLDER_NAME_LENGTH: usize = 48;
pub const DEFAULT_FOLDER_NAME: &str = "Personal";
/// Fixed v4-shaped id for the folder every vault is born with.
pub const DEFAULT_FOLDER_ID: &str = "5b0e6a1c-0000-4000-8000-000000000001";
pub const UNFILED_LABEL: &str = "Unfiled";
pub const SSO_PROVIDERS: [&str; 5] = ["google", "github", "apple", "microsoft", "custom"];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SsoSignIn {
    pub provider: String,
    #[serde(default)]
    pub account: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultItem {
    pub id: String,
    #[serde(default)]
    pub site: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub sso: Vec<SsoSignIn>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    #[serde(rename = "faviconUrl", skip_serializing_if = "Option::is_none")]
    pub favicon_url: Option<String>,
    #[serde(rename = "folderId", skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Folder {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDocument {
    pub name: String,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub items: Vec<VaultItem>,
}

/// A decrypted vault plus the identity it was unlocked under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedVault {
    pub vault_id: String,
    pub name: String,
    pub folders: Vec<Folder>,
    pub items: Vec<VaultItem>,
}

impl DecryptedVault {
    pub fn document(&self) -> VaultDocument {
        VaultDocument {
            name: self.name.clone(),
            folders: self.folders.clone(),
            items: self.items.clone(),
        }
    }

    pub fn from_document(vault_id: &str, doc: VaultDocument) -> Self {
        Self {
            vault_id: vault_id.to_string(),
            name: doc.name,
            folders: doc.folders,
            items: doc.items,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateItemFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sso: Option<Vec<SsoSignIn>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    #[serde(rename = "faviconUrl", skip_serializing_if = "Option::is_none")]
    pub favicon_url: Option<String>,
    #[serde(rename = "folderId", skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateItemPayload {
    pub id: String,
    pub fields: UpdateItemFields,
}

/// Strips control characters, collapses whitespace, trims, and enforces the
/// 1..48 length bound. Returns `None` when unusable.
pub fn normalize_name(input: &str, max_len: usize) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_control()).collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() || collapsed.chars().count() > max_len {
        return None;
    }
    Some(collapsed)
}

pub fn normalize_vault_name(input: &str) -> Option<String> {
    normalize_name(input, MAX_VAULT_NAME_LENGTH)
}

pub fn normalize_folder_name(input: &str) -> Option<String> {
    normalize_name(input, MAX_FOLDER_NAME_LENGTH)
}

pub fn normalize_account(account: &str) -> String {
    account.trim().to_lowercase()
}

/// Hyphenated 36-char UUID shape, matching `isValidVaultId` in vault-core.
pub fn is_valid_uuid(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

pub fn sso_label(provider: &str) -> &'static str {
    match provider {
        "google" => "Google",
        "github" => "GitHub",
        "apple" => "Apple",
        "microsoft" => "Microsoft",
        "custom" => "Custom",
        _ => "SSO",
    }
}

/// "Google · alice@gmail.com", or just "Google" for a provider-only method.
pub fn sso_method_label(sign_in: &SsoSignIn) -> String {
    let account = sign_in.account.trim();
    if account.is_empty() {
        sso_label(&sign_in.provider).to_string()
    } else {
        format!("{} · {}", sso_label(&sign_in.provider), account)
    }
}

pub fn sso_account_placeholder(provider: &str) -> &'static str {
    if provider == "github" || provider == "custom" {
        "username or handle"
    } else {
        "you@example.com"
    }
}

/// One item = one account. Returns the username to save, or an error when the
/// typed site account contradicts the first SSO account.
pub fn resolve_identity(username: &str, methods: &[SsoSignIn]) -> Result<Option<String>, String> {
    let typed = username.trim();
    let first = methods
        .first()
        .map(|m| m.account.trim().to_string())
        .unwrap_or_default();
    if methods.is_empty() || first.is_empty() {
        return Ok(if typed.is_empty() {
            None
        } else {
            Some(typed.to_string())
        });
    }
    if typed.is_empty() {
        return Ok(Some(first));
    }
    if normalize_account(typed) != normalize_account(&first) {
        return Err(format!(
            "{typed} and {first} are different accounts — save them as two items."
        ));
    }
    Ok(Some(first))
}

/// Parses a plaintext vault document exactly like `parseVaultDocument` in
/// vault-core: legacy documents without a `folders` key get the default
/// Personal folder and their items are moved into it.
pub fn parse_vault_document(plain: &str) -> VaultDocument {
    let parsed: Value = serde_json::from_str(plain).unwrap_or(Value::Null);
    let obj = parsed.as_object();
    let name = obj
        .and_then(|o| o.get("name"))
        .and_then(|v| v.as_str())
        .and_then(normalize_vault_name)
        .unwrap_or_else(|| DEFAULT_VAULT_NAME.to_string());

    let mut items: Vec<VaultItem> = Vec::new();
    if let Some(arr) = obj.and_then(|o| o.get("items")).and_then(|v| v.as_array()) {
        for raw in arr {
            if let Ok(item) = serde_json::from_value::<VaultItem>(raw.clone()) {
                if !item.id.is_empty() {
                    items.push(item);
                }
            }
        }
    }

    let has_folders_key = obj.map(|o| o.contains_key("folders")).unwrap_or(false);
    if !has_folders_key {
        let folders = vec![Folder {
            id: DEFAULT_FOLDER_ID.to_string(),
            name: DEFAULT_FOLDER_NAME.to_string(),
        }];
        for item in items.iter_mut() {
            if item.folder_id.is_none() {
                item.folder_id = Some(DEFAULT_FOLDER_ID.to_string());
            }
        }
        return VaultDocument {
            name,
            folders,
            items,
        };
    }

    let mut folders: Vec<Folder> = Vec::new();
    if let Some(arr) = obj
        .and_then(|o| o.get("folders"))
        .and_then(|v| v.as_array())
    {
        for raw in arr {
            let Ok(f) = serde_json::from_value::<Folder>(raw.clone()) else {
                continue;
            };
            let trimmed = f.name.trim().to_string();
            if is_valid_uuid(&f.id)
                && !trimmed.is_empty()
                && trimmed.chars().count() <= MAX_FOLDER_NAME_LENGTH
            {
                folders.push(Folder {
                    id: f.id,
                    name: trimmed,
                });
            }
        }
    }
    VaultDocument {
        name,
        folders,
        items,
    }
}

pub fn parse_vault_json(plain: &str, vault_id: &str) -> DecryptedVault {
    DecryptedVault::from_document(vault_id, parse_vault_document(plain))
}

pub fn serialize_vault_document(doc: &VaultDocument) -> Result<String, String> {
    if normalize_vault_name(&doc.name).is_none() {
        return Err("Vault document has an invalid name".to_string());
    }
    serde_json::to_string(doc).map_err(|e| format!("Failed to serialize vault document: {e}"))
}

pub fn serialize_document(
    name: &str,
    folders: &[Folder],
    items: &[VaultItem],
) -> Result<String, String> {
    serialize_vault_document(&VaultDocument {
        name: name.to_string(),
        folders: folders.to_vec(),
        items: items.to_vec(),
    })
}

pub fn folder_name_for(folders: &[Folder], item: &VaultItem) -> String {
    folders
        .iter()
        .find(|f| Some(&f.id) == item.folder_id.as_ref())
        .map(|f| f.name.clone())
        .unwrap_or_else(|| UNFILED_LABEL.to_string())
}

/// `folder_id == None` means the Unfiled bucket (missing or dangling folder).
pub fn items_in_folder<'a>(
    items: &'a [VaultItem],
    folders: &[Folder],
    folder_id: Option<&str>,
) -> Vec<&'a VaultItem> {
    match folder_id {
        Some(id) => items
            .iter()
            .filter(|it| it.folder_id.as_deref() == Some(id))
            .collect(),
        None => {
            let known: HashSet<&str> = folders.iter().map(|f| f.id.as_str()).collect();
            items
                .iter()
                .filter(|it| match it.folder_id.as_deref() {
                    None => true,
                    Some(fid) => !known.contains(fid),
                })
                .collect()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderCounts {
    pub all: usize,
    pub unfiled: usize,
    pub by_id: HashMap<String, usize>,
}

pub fn count_by_folder(items: &[VaultItem], folders: &[Folder]) -> FolderCounts {
    let known: HashSet<&str> = folders.iter().map(|f| f.id.as_str()).collect();
    let mut counts = FolderCounts {
        all: items.len(),
        unfiled: 0,
        by_id: HashMap::new(),
    };
    for it in items {
        match it.folder_id.as_deref() {
            Some(fid) if known.contains(fid) => {
                *counts.by_id.entry(fid.to_string()).or_insert(0) += 1;
            }
            _ => counts.unfiled += 1,
        }
    }
    counts
}

// --- Origin & favicon helpers ----------------------------------------------

fn has_scheme(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b':' {
            return trimmed[i..].starts_with("://");
        }
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'.' || c == b'-') {
            return false;
        }
        i += 1;
    }
    false
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".test")
        || h == "127.0.0.1"
        || h == "::1"
}

/// Canonicalizes a URL/origin string to `scheme://host[:port]`.
pub fn canonicalize_origin(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let with_scheme = if has_scheme(trimmed) {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = url::Url::parse(&with_scheme).map_err(|e| format!("Invalid URL: {e}"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("Unsupported scheme for origin: {scheme}"));
    }
    let host_raw = url
        .host_str()
        .ok_or_else(|| "Origin has empty host".to_string())?;
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!("Origin has empty host: {input}"));
    }
    if scheme == "http" && !is_loopback_host(&host) {
        return Err(format!("Refusing non-loopback http origin: {input}"));
    }
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{scheme}://{host}{port}"))
}

pub fn sanitize_favicon_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 2048 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    let url = url::Url::parse(trimmed).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    url.host_str()?;
    Some(trimmed.to_string())
}

pub fn fallback_favicon_url(origin: &str) -> Option<String> {
    let url = url::Url::parse(origin).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    Some(format!(
        "{}/favicon.ico",
        url.origin().ascii_serialization()
    ))
}

pub fn favicon_for_item(item: &VaultItem) -> Option<String> {
    item.favicon_url
        .as_deref()
        .and_then(sanitize_favicon_url)
        .or_else(|| item.origin.as_deref().and_then(fallback_favicon_url))
}

/// Display identity of the item in the list ("username · Google, GitHub").
pub fn item_subtitle(item: &VaultItem) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(username) = item.username.as_deref() {
        if !username.is_empty() {
            parts.push(username.to_string());
        }
    }
    let providers: Vec<&str> = item.sso.iter().map(|s| sso_label(&s.provider)).collect();
    if !providers.is_empty() {
        parts.push(providers.join(", "));
    }
    if parts.is_empty() {
        "No sign-in method".to_string()
    } else {
        parts.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_documents_get_default_folder() {
        let doc = parse_vault_document(r#"{"name":"Old","items":[{"id":"a","site":"x"}]}"#);
        assert_eq!(doc.name, "Old");
        assert_eq!(doc.folders.len(), 1);
        assert_eq!(doc.folders[0].id, DEFAULT_FOLDER_ID);
        assert_eq!(doc.items[0].folder_id.as_deref(), Some(DEFAULT_FOLDER_ID));
    }

    #[test]
    fn explicit_empty_folders_stays_empty() {
        let doc = parse_vault_document(r#"{"name":"X","folders":[],"items":[]}"#);
        assert!(doc.folders.is_empty());
    }

    #[test]
    fn origin_canonicalization() {
        assert_eq!(
            canonicalize_origin("Example.COM").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            canonicalize_origin("https://Example.com:443/path").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            canonicalize_origin("http://localhost:3000/x").unwrap(),
            "http://localhost:3000"
        );
        assert!(canonicalize_origin("http://example.com").is_err());
        assert!(canonicalize_origin("").is_err());
    }

    #[test]
    fn resolve_identity_enforces_one_account() {
        let methods = vec![SsoSignIn {
            provider: "google".into(),
            account: "me@gmail.com".into(),
        }];
        assert_eq!(
            resolve_identity("", &methods).unwrap().as_deref(),
            Some("me@gmail.com")
        );
        assert_eq!(
            resolve_identity("ME@gmail.com", &methods)
                .unwrap()
                .as_deref(),
            Some("me@gmail.com")
        );
        assert!(resolve_identity("other@gmail.com", &methods).is_err());
    }

    #[test]
    fn folder_buckets() {
        let folders = vec![Folder {
            id: DEFAULT_FOLDER_ID.into(),
            name: "Personal".into(),
        }];
        let items = vec![
            VaultItem {
                id: "1".into(),
                site: "a".into(),
                folder_id: Some(DEFAULT_FOLDER_ID.into()),
                ..Default::default()
            },
            VaultItem {
                id: "2".into(),
                site: "b".into(),
                folder_id: None,
                ..Default::default()
            },
        ];
        let counts = count_by_folder(&items, &folders);
        assert_eq!(counts.all, 2);
        assert_eq!(counts.unfiled, 1);
        assert_eq!(counts.by_id.get(DEFAULT_FOLDER_ID), Some(&1));
        assert_eq!(items_in_folder(&items, &folders, None).len(), 1);
        assert_eq!(
            items_in_folder(&items, &folders, Some(DEFAULT_FOLDER_ID)).len(),
            1
        );
    }
}
