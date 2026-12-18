//! Deterministic vault merge — replay pending intents onto a server snapshot.
//! Ported from `packages/vault-core/src/merge.ts` (same order and policies:
//! idempotent create, per-field LWW update, sticky delete, document-level LWW
//! rename, folder create/rename/delete with item cascade, and quarantine for
//! undecryptable or invalid intents).

use crate::crypto::decrypt_string;
use crate::model::{
    Folder, MAX_FOLDER_NAME_LENGTH, MAX_VAULT_NAME_LENGTH, SSO_PROVIDERS, SsoSignIn,
    UpdateItemPayload, VaultDocument, VaultItem, is_valid_uuid,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Debug, Deserialize)]
pub struct PendingIntent {
    pub id: String,
    pub operation: String,
    pub payload: String,
    pub payload_iv: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub base_version: Option<i64>,
    pub created_at: String,
    #[serde(default)]
    pub synced: i64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct MergeVaultResult {
    pub name: String,
    pub folders: Vec<Folder>,
    pub items: Vec<VaultItem>,
    pub resolved_ids: Vec<String>,
    pub quarantined_ids: Vec<String>,
    pub deleted_folder_item_count: usize,
    pub changed: bool,
}

fn parse_sso_array(value: &Value) -> Option<Vec<SsoSignIn>> {
    let arr = value.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for raw in arr {
        let obj = raw.as_object()?;
        let provider = obj.get("provider")?.as_str()?;
        if !SSO_PROVIDERS.contains(&provider) {
            return None;
        }
        let account = obj.get("account")?.as_str()?.trim().to_string();
        if account.chars().count() > 320 {
            return None;
        }
        out.push(SsoSignIn {
            provider: provider.to_string(),
            account,
        });
    }
    Some(out)
}

fn parse_create_item(value: &Value) -> Option<VaultItem> {
    let obj = value.as_object()?;
    let id = obj.get("id")?.as_str()?.to_string();
    if !is_valid_uuid(&id) {
        return None;
    }
    let site = obj.get("site")?.as_str()?.to_string();
    let username = match obj.get("username") {
        None => None,
        Some(v) => Some(v.as_str()?.to_string()),
    };
    let password = match obj.get("password") {
        None => None,
        Some(v) => Some(v.as_str()?.to_string()),
    };
    let sso = match obj.get("sso") {
        None => Vec::new(),
        Some(v) => parse_sso_array(v)?,
    };
    let origin = match obj.get("origin") {
        None => None,
        Some(v) => Some(v.as_str()?.to_string()),
    };
    let urls = match obj.get("urls") {
        None => None,
        Some(v) => {
            let arr = v.as_array()?;
            let mut out = Vec::with_capacity(arr.len());
            for u in arr {
                out.push(u.as_str()?.to_string());
            }
            Some(out)
        }
    };
    let favicon_url = match obj.get("faviconUrl") {
        None => None,
        Some(v) => {
            let trimmed = v.as_str()?.trim().to_string();
            if trimmed.chars().count() > 2048 {
                return None;
            }
            Some(trimmed)
        }
    };
    let folder_id = match obj.get("folderId") {
        None => None,
        Some(v) => {
            let s = v.as_str()?.to_string();
            if !is_valid_uuid(&s) {
                return None;
            }
            Some(s)
        }
    };
    Some(VaultItem {
        id,
        site,
        username,
        password,
        sso,
        origin,
        urls,
        favicon_url,
        folder_id,
    })
}

fn parse_update_payload(value: &Value) -> Option<UpdateItemPayload> {
    let obj = value.as_object()?;
    let id = obj.get("id")?.as_str()?.to_string();
    if !is_valid_uuid(&id) {
        return None;
    }
    let fields = obj.get("fields")?.as_object()?;
    let get_str = |key: &str| -> Option<Option<String>> {
        match fields.get(key) {
            None => Some(None),
            Some(v) => Some(Some(v.as_str()?.to_string())),
        }
    };
    let site = get_str("site")?;
    let username = get_str("username")?;
    let password = get_str("password")?;
    let origin = get_str("origin")?;
    let urls = match fields.get("urls") {
        None => None,
        Some(v) => {
            let arr = v.as_array()?;
            let mut out = Vec::with_capacity(arr.len());
            for u in arr {
                out.push(u.as_str()?.to_string());
            }
            Some(out)
        }
    };
    let favicon_url = match fields.get("faviconUrl") {
        None => None,
        Some(v) => {
            let trimmed = v.as_str()?.trim().to_string();
            if trimmed.chars().count() > 2048 {
                return None;
            }
            Some(trimmed)
        }
    };
    let folder_id = match fields.get("folderId") {
        None => None,
        Some(v) => {
            let s = v.as_str()?.to_string();
            if !is_valid_uuid(&s) {
                return None;
            }
            Some(s)
        }
    };
    let sso = match fields.get("sso") {
        None => None,
        Some(v) => Some(parse_sso_array(v)?),
    };
    Some(UpdateItemPayload {
        id,
        fields: crate::model::UpdateItemFields {
            site,
            username,
            password,
            sso,
            origin,
            urls,
            favicon_url,
            folder_id,
        },
    })
}

enum Outcome {
    Applied,
    Noop,
    Dropped,
}

fn apply_update(item: &mut VaultItem, payload: UpdateItemPayload) {
    let f = payload.fields;
    if let Some(v) = f.site {
        item.site = v;
    }
    if let Some(v) = f.username {
        item.username = Some(v);
    }
    if let Some(v) = f.password {
        item.password = Some(v);
    }
    if let Some(v) = f.sso {
        item.sso = v;
    }
    if let Some(v) = f.origin {
        item.origin = Some(v);
    }
    if let Some(v) = f.urls {
        item.urls = Some(v);
    }
    if let Some(v) = f.favicon_url {
        item.favicon_url = Some(v);
    }
    if let Some(v) = f.folder_id {
        item.folder_id = Some(v);
    }
}

pub fn merge_vault(
    server_doc: &VaultDocument,
    pending_intents: &[PendingIntent],
    enc_key: &[u8; 32],
) -> MergeVaultResult {
    let mut name = server_doc.name.clone();
    let mut folders: Vec<Folder> = server_doc.folders.clone();
    let mut items: Vec<VaultItem> = server_doc.items.clone();
    let mut resolved_ids: Vec<String> = Vec::new();
    let mut quarantined_ids: Vec<String> = Vec::new();
    let mut deleted_folder_item_count = 0usize;
    let mut changed = false;

    let mut ordered: Vec<&PendingIntent> = pending_intents.iter().collect();
    ordered.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    for intent in ordered {
        let plaintext = match decrypt_string(&intent.payload, &intent.payload_iv, enc_key) {
            Ok(p) => p,
            Err(_) => {
                quarantined_ids.push(intent.id.clone());
                continue;
            }
        };
        let parsed_json: Value = match serde_json::from_str(&plaintext) {
            Ok(v) => v,
            Err(_) => {
                quarantined_ids.push(intent.id.clone());
                continue;
            }
        };

        let outcome = match intent.operation.as_str() {
            "create" => {
                let Some(item) = parse_create_item(&parsed_json) else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                if items.iter().any(|it| it.id == item.id) {
                    Outcome::Noop
                } else {
                    items.push(item);
                    Outcome::Applied
                }
            }
            "update" => {
                let Some(payload) = parse_update_payload(&parsed_json) else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                match items.iter_mut().find(|it| it.id == payload.id) {
                    Some(existing) => {
                        apply_update(existing, payload);
                        Outcome::Applied
                    }
                    None => Outcome::Dropped,
                }
            }
            "delete" => {
                let Some(id) = parsed_json
                    .as_object()
                    .and_then(|o| o.get("id"))
                    .and_then(|v| v.as_str())
                    .filter(|s| is_valid_uuid(s))
                    .map(|s| s.to_string())
                else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                if let Some(pos) = items.iter().position(|it| it.id == id) {
                    items.remove(pos);
                    Outcome::Applied
                } else {
                    Outcome::Noop
                }
            }
            "rename" => {
                let Some(new_name) = parsed_json
                    .as_object()
                    .and_then(|o| o.get("name"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s.chars().count() <= MAX_VAULT_NAME_LENGTH)
                else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                if new_name == name {
                    Outcome::Noop
                } else {
                    name = new_name;
                    Outcome::Applied
                }
            }
            "createFolder" => {
                let Some((id, folder_name)) = parsed_json.as_object().and_then(|o| {
                    let id = o.get("id")?.as_str()?;
                    if !is_valid_uuid(id) {
                        return None;
                    }
                    let name = o.get("name")?.as_str()?.trim().to_string();
                    if name.is_empty() || name.chars().count() > MAX_FOLDER_NAME_LENGTH {
                        return None;
                    }
                    Some((id.to_string(), name))
                }) else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                if folders.iter().any(|f| f.id == id) {
                    Outcome::Noop
                } else {
                    folders.push(Folder {
                        id,
                        name: folder_name,
                    });
                    Outcome::Applied
                }
            }
            "renameFolder" => {
                let Some((id, folder_name)) = parsed_json.as_object().and_then(|o| {
                    let id = o.get("id")?.as_str()?;
                    if !is_valid_uuid(id) {
                        return None;
                    }
                    let name = o.get("name")?.as_str()?.trim().to_string();
                    if name.is_empty() || name.chars().count() > MAX_FOLDER_NAME_LENGTH {
                        return None;
                    }
                    Some((id.to_string(), name))
                }) else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                match folders.iter_mut().find(|f| f.id == id) {
                    None => Outcome::Dropped,
                    Some(existing) => {
                        if existing.name == folder_name {
                            Outcome::Noop
                        } else {
                            existing.name = folder_name;
                            Outcome::Applied
                        }
                    }
                }
            }
            "deleteFolder" => {
                let Some(id) = parsed_json
                    .as_object()
                    .and_then(|o| o.get("id"))
                    .and_then(|v| v.as_str())
                    .filter(|s| is_valid_uuid(s))
                    .map(|s| s.to_string())
                else {
                    quarantined_ids.push(intent.id.clone());
                    continue;
                };
                match folders.iter().position(|f| f.id == id) {
                    None => Outcome::Noop,
                    Some(pos) => {
                        folders.remove(pos);
                        let before = items.len();
                        items.retain(|it| it.folder_id.as_deref() != Some(id.as_str()));
                        deleted_folder_item_count += before - items.len();
                        Outcome::Applied
                    }
                }
            }
            _ => {
                quarantined_ids.push(intent.id.clone());
                continue;
            }
        };

        if matches!(outcome, Outcome::Applied) {
            changed = true;
        }
        resolved_ids.push(intent.id.clone());
    }

    MergeVaultResult {
        name,
        folders,
        items,
        resolved_ids,
        quarantined_ids,
        deleted_folder_item_count,
        changed,
    }
}
