//! Business flows: vault creation, unlock, recovery, sync, cloud import.
//!
//! These functions are pure with respect to UI state: they take `Services`
//! (HTTP client + local store) and return results. The GPUI layer captures a
//! selection epoch before spawning one of these on the background executor and
//! only commits the result if the selection has not changed in between — the
//! same guard the web client uses.

use crate::api::{
    ApiClient, ApiError, CloudBinding, RecoveryRegenerateRequest, RecoveryRewrapRequest,
    RegisterRequest, RotateCredentialRequest, VaultSummary,
};
use crate::crypto::{
    CRYPTO_VERSION, DerivedPasswordKeys, KdfParams, RECOVERY_WRAP_INFO, b64,
    compute_recovery_proof, compute_recovery_verifier, decrypt_string, derive_password_keys,
    derive_recovery_wrap_key, encrypt_string, format_recovery_key, generate_recovery_secret,
    generate_vault_key_raw, is_known_kdf, kdf_equals, kdf_rank, new_salt_b64, parse_recovery_key,
    recovery_aad, unwrap_key_bytes, uuid_v4, wrap_key_bytes,
};
use crate::merge::{PendingIntent, merge_vault};
use crate::model::{
    DEFAULT_FOLDER_ID, DEFAULT_FOLDER_NAME, DecryptedVault, Folder, VaultDocument, VaultItem,
    is_valid_uuid, normalize_vault_name, parse_vault_document, parse_vault_json,
    serialize_document,
};
use crate::store::{
    self, DeviceEnvelopeRecord, LocalStore, delete_device_key, fetch_pending_intents,
    get_device_envelope, get_device_key, get_local_vault_version, get_or_create_device_key,
    mark_intent_error, mark_intents_synced, save_device_envelope, upsert_vault_version,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

const MAX_SYNC_RETRIES: usize = 3;

#[derive(Clone)]
pub struct Services {
    pub api: ApiClient,
    pub local: Arc<LocalStore>,
}

impl Services {
    pub fn new(local: Arc<LocalStore>) -> Self {
        let api = ApiClient::new(local.clone());
        Self { api, local }
    }
}

#[derive(Clone, Debug)]
pub struct FlowError {
    pub message: String,
    pub status: Option<u16>,
    pub code: Option<String>,
    pub network: bool,
}

impl FlowError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
            code: None,
            network: false,
        }
    }

    pub fn with_code(message: impl Into<String>, code: &str) -> Self {
        Self {
            message: message.into(),
            status: None,
            code: Some(code.to_string()),
            network: false,
        }
    }
}

impl From<ApiError> for FlowError {
    fn from(e: ApiError) -> Self {
        Self {
            network: e.is_network(),
            status: e.status,
            code: e.code,
            message: e.message,
        }
    }
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub vault_id: String,
    pub crypto_version: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockMetadata {
    pub salt: String,
    pub kdf: KdfParams,
    pub vault_key_wrap: String,
    pub vault_key_wrap_iv: String,
}

#[derive(Clone, Debug)]
pub struct UnlockedSession {
    pub session: SessionInfo,
    pub vault_key: [u8; 32],
    pub decrypted_vault: DecryptedVault,
    pub version: i64,
    pub lock_epoch: i64,
}

#[derive(Clone, Debug)]
pub struct PasswordUnlock {
    pub session: SessionInfo,
    pub vault_key: [u8; 32],
    pub decrypted_vault: Option<DecryptedVault>,
    pub version: Option<i64>,
    pub lock_epoch: Option<i64>,
    pub lock_metadata: LockMetadata,
    pub upgrade: Option<KdfUpgradeContext>,
}

#[derive(Clone, Debug)]
pub struct KdfUpgradeContext {
    pub current_kdf: KdfParams,
    pub current_verifier: String,
    pub vault_key_raw: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PendingVaultRegistration {
    pub vault_id: String,
    pub crypto_version: i32,
    pub version: i64,
    pub request: RegisterRequest,
    pub vault_key: [u8; 32],
    pub vault_key_raw: [u8; 32],
    pub decrypted_vault: DecryptedVault,
    pub recovery_key: String,
}

#[derive(Clone, Debug)]
pub struct CommittedVault {
    pub session: SessionInfo,
    pub vault_key: [u8; 32],
    pub vault_key_raw: [u8; 32],
    pub decrypted_vault: DecryptedVault,
    pub version: i64,
    pub lock_epoch: i64,
    pub recovery_key: String,
}

#[derive(Clone, Debug)]
pub struct PendingRecovery {
    pub vault_id: String,
    pub verifier: [u8; 32],
    pub vault_key_raw: Vec<u8>,
    pub credential_version: i64,
    pub stored_kdf: KdfParams,
}

#[derive(Clone, Debug)]
pub struct RecoveredVault {
    pub session: SessionInfo,
    pub vault_key: [u8; 32],
    pub decrypted_vault: DecryptedVault,
    pub version: i64,
    pub lock_epoch: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SyncOutcome {
    pub decrypted_vault: Option<DecryptedVault>,
    pub version: Option<i64>,
}

// --- Recovery material / device secrets -------------------------------------

pub struct RecoveryMaterial {
    pub recovery_verifier: [u8; 32],
    pub recovery_salt: String,
    pub recovery_wrap: String,
    pub recovery_wrap_iv: String,
    pub recovery_key: String,
}

pub fn generate_recovery_material(
    vault_key_raw: &[u8; 32],
    vault_id: &str,
) -> Result<RecoveryMaterial, FlowError> {
    let secret = generate_recovery_secret();
    let salt = new_salt_b64();
    let k_rec =
        derive_recovery_wrap_key(&secret, &salt, RECOVERY_WRAP_INFO).map_err(FlowError::msg)?;
    let verifier =
        compute_recovery_verifier(&secret, &salt, RECOVERY_WRAP_INFO).map_err(FlowError::msg)?;
    let aad = recovery_aad(vault_id);
    let (iv, cipher) = wrap_key_bytes(vault_key_raw, &k_rec, Some(&aad)).map_err(FlowError::msg)?;
    let recovery_key = format_recovery_key(&secret).map_err(FlowError::msg)?;
    Ok(RecoveryMaterial {
        recovery_verifier: verifier,
        recovery_salt: salt,
        recovery_wrap: b64(&cipher),
        recovery_wrap_iv: b64(&iv),
        recovery_key,
    })
}

/// Persists this device's wrapped copy of the vault key. Best-effort callers
/// treat a failure as a warning (the vault is already open).
pub fn persist_device_secrets(vault_id: &str, vault_key_raw: &[u8; 32]) -> Result<(), FlowError> {
    let device = get_or_create_device_key(vault_id).map_err(FlowError::msg)?;
    let key_bytes = crate::crypto::from_b64(&device.key_b64).map_err(FlowError::msg)?;
    if key_bytes.len() != 32 {
        return Err(FlowError::msg("Stored device key is malformed."));
    }
    let mut device_key = [0u8; 32];
    device_key.copy_from_slice(&key_bytes);
    let (iv, cipher) = wrap_key_bytes(vault_key_raw, &device_key, None).map_err(FlowError::msg)?;
    save_device_envelope(
        vault_id,
        DeviceEnvelopeRecord {
            device_id: device.device_id,
            wrapped_vault_key: b64(&cipher),
            wrapped_vault_key_iv: b64(&iv),
            crypto_version: CRYPTO_VERSION,
            updated_at: String::new(),
        },
    )
    .map_err(FlowError::msg)
}

// --- Creation ---------------------------------------------------------------

pub fn prepare_signup_flow(
    services: &Services,
    password: &str,
    requested_name: &str,
) -> Result<PendingVaultRegistration, FlowError> {
    let name = normalize_vault_name(requested_name)
        .ok_or_else(|| FlowError::msg("Vault names must be between 1 and 48 characters."))?;
    let doc = VaultDocument {
        name: name.clone(),
        folders: vec![Folder {
            id: DEFAULT_FOLDER_ID.to_string(),
            name: DEFAULT_FOLDER_NAME.to_string(),
        }],
        items: Vec::new(),
    };
    let vault_json = serde_json::to_string(&doc).map_err(|e| FlowError::msg(e.to_string()))?;
    let vault_id = uuid_v4();
    let salt = new_salt_b64();
    let kdf = services.local.ensure_kdf_target();
    let keys = derive_password_keys(password, &salt, &kdf).map_err(FlowError::msg)?;
    let vault_key_raw = generate_vault_key_raw();
    let (vault_iv, vault_cipher) =
        encrypt_string(&vault_json, &vault_key_raw).map_err(FlowError::msg)?;
    let (wrap_iv, wrap_cipher) =
        wrap_key_bytes(&vault_key_raw, &keys.wrapping_key, None).map_err(FlowError::msg)?;
    let recovery = generate_recovery_material(&vault_key_raw, &vault_id)?;
    let decrypted_vault = parse_vault_json(&vault_json, &vault_id);
    eprintln!("[voult] Vault prepared locally; nothing has been sent to the server yet");
    Ok(PendingVaultRegistration {
        request: RegisterRequest {
            vault_id: vault_id.clone(),
            vault_verifier: keys.vault_verifier,
            salt,
            kdf,
            vaultiv: b64(&vault_iv),
            vault: b64(&vault_cipher),
            crypto_version: CRYPTO_VERSION,
            vault_key_wrap: b64(&wrap_cipher),
            vault_key_wrap_iv: b64(&wrap_iv),
            recovery_verifier: b64(&recovery.recovery_verifier),
            recovery_salt: recovery.recovery_salt,
            recovery_wrap: recovery.recovery_wrap,
            recovery_wrap_iv: recovery.recovery_wrap_iv,
        },
        vault_key: vault_key_raw,
        vault_key_raw,
        decrypted_vault,
        recovery_key: recovery.recovery_key,
        vault_id,
        crypto_version: CRYPTO_VERSION,
        version: 1,
    })
}

pub fn prepare_vault_flow(
    services: &Services,
    password: &str,
    name: &str,
) -> Result<PendingVaultRegistration, FlowError> {
    let prepared = prepare_signup_flow(services, password, name)?;
    services
        .local
        .cache_vault_name(&prepared.vault_id, &prepared.decrypted_vault.name);
    Ok(prepared)
}

pub fn commit_vault_registration(
    services: &Services,
    pending: &PendingVaultRegistration,
) -> Result<CommittedVault, FlowError> {
    let response = services.api.register(&pending.request)?;
    let lock_epoch = services
        .api
        .fetch_session()
        .map(|s| s.lock_epoch)
        .unwrap_or(0);
    eprintln!("[voult] Vault registered after the recovery file was saved");
    Ok(CommittedVault {
        session: SessionInfo {
            vault_id: response.vault_id,
            crypto_version: pending.crypto_version,
        },
        vault_key: pending.vault_key,
        vault_key_raw: pending.vault_key_raw,
        decrypted_vault: pending.decrypted_vault.clone(),
        version: pending.version,
        lock_epoch,
        recovery_key: pending.recovery_key.clone(),
    })
}

pub fn describe_commit_error(e: &FlowError, already_registered: bool) -> String {
    if already_registered {
        return "Your vault is created and your recovery file is saved, but this device could not finish setting itself up. Press Continue to try again.".to_string();
    }
    if e.code.as_deref() == Some("VAULT_EXISTS") {
        return "A vault with this id already exists on the server. This attempt was not saved — nothing has been changed.".to_string();
    }
    if e.network {
        return "Could not reach the server. Your recovery file is safe — press Continue again to retry.".to_string();
    }
    if !e.message.is_empty() {
        e.message.clone()
    } else {
        "Could not create the vault. Your recovery file is safe — press Continue again to retry."
            .to_string()
    }
}

pub fn save_pending_recovery_pdf(pending: &PendingVaultRegistration) -> Result<String, String> {
    let bytes = crate::recovery_pdf::build_recovery_pdf(
        &crate::recovery_pdf::RecoveryPdfPayload {
            vault_id: pending.vault_id.clone(),
            recovery_key: pending.recovery_key.clone(),
            name: Some(pending.decrypted_vault.name.clone()),
        },
        Utc::now(),
    )
    .map_err(|e| e.message)?;
    store::save_recovery_pdf(&bytes)
}

pub fn save_recovery_pdf_for(
    vault_id: &str,
    recovery_key: &str,
    name: Option<&str>,
) -> Result<String, String> {
    let bytes = crate::recovery_pdf::build_recovery_pdf(
        &crate::recovery_pdf::RecoveryPdfPayload {
            vault_id: vault_id.to_string(),
            recovery_key: recovery_key.to_string(),
            name: name.map(|s| s.to_string()),
        },
        Utc::now(),
    )
    .map_err(|e| e.message)?;
    store::save_recovery_pdf(&bytes)
}

// --- Unlock -----------------------------------------------------------------

fn decrypt_vault_document(
    cipher_b64: &str,
    iv_b64: &str,
    vault_key: &[u8; 32],
    vault_id: &str,
) -> Result<DecryptedVault, FlowError> {
    let plain = decrypt_string(cipher_b64, iv_b64, vault_key).map_err(FlowError::msg)?;
    Ok(parse_vault_json(&plain, vault_id))
}

pub fn unlock_with_device(services: &Services) -> Result<Option<UnlockedSession>, FlowError> {
    let session = services.api.fetch_session()?;
    let vault_id = session.vault_id;
    let Some(device) = get_device_key(&vault_id) else {
        return Ok(None);
    };
    let Some(envelope) = get_device_envelope(&vault_id) else {
        return Ok(None);
    };
    if envelope.device_id != device.device_id {
        return Ok(None);
    }
    let key_bytes = crate::crypto::from_b64(&device.key_b64).map_err(FlowError::msg)?;
    if key_bytes.len() != 32 {
        return Err(FlowError::msg("Stored device key is malformed."));
    }
    let mut device_key = [0u8; 32];
    device_key.copy_from_slice(&key_bytes);
    let raw = unwrap_key_bytes(
        &envelope.wrapped_vault_key,
        &envelope.wrapped_vault_key_iv,
        &device_key,
        None,
    )
    .map_err(FlowError::msg)?;
    if raw.len() != 32 {
        return Err(FlowError::msg("Device-unwrapped vault key is malformed."));
    }
    let mut vault_key = [0u8; 32];
    vault_key.copy_from_slice(&raw);
    let vault_data = services.api.fetch_vault()?;
    let vault = vault_data.vault;
    let decrypted_vault =
        decrypt_vault_document(&vault.vault, &vault.vaultiv, &vault_key, &vault_id)?;
    Ok(Some(UnlockedSession {
        session: SessionInfo {
            vault_id,
            crypto_version: vault.crypto_version,
        },
        vault_key,
        decrypted_vault,
        version: vault.version,
        lock_epoch: session.lock_epoch,
    }))
}

struct PasswordEnvelope {
    salt: String,
    kdf: KdfParams,
    vault_key_wrap: String,
    vault_key_wrap_iv: String,
}

fn fetch_envelope_via_session(
    services: &Services,
    vault_id: &str,
) -> Result<PasswordEnvelope, FlowError> {
    let params = services.api.fetch_crypto_params(vault_id)?;
    let vault_data = services.api.fetch_vault()?;
    let vault = vault_data.vault;
    let (Some(wrap), Some(iv)) = (vault.vault_key_wrap, vault.vault_key_wrap_iv) else {
        return Err(FlowError::msg("Vault key material unavailable for unlock."));
    };
    Ok(PasswordEnvelope {
        salt: params.salt,
        kdf: params.kdf,
        vault_key_wrap: wrap,
        vault_key_wrap_iv: iv,
    })
}

struct UnwrappedPassword {
    vault_key: [u8; 32],
    metadata: LockMetadata,
    upgrade: KdfUpgradeContext,
}

fn unwrap_from_envelope(
    password: &str,
    envelope: &PasswordEnvelope,
    vault_id: &str,
    prepared: Option<&DerivedPasswordKeys>,
) -> Result<UnwrappedPassword, FlowError> {
    let owned;
    let credential = match prepared {
        Some(c) => c,
        None => {
            owned = derive_password_keys(password, &envelope.salt, &envelope.kdf)
                .map_err(FlowError::msg)?;
            &owned
        }
    };
    let raw = unwrap_key_bytes(
        &envelope.vault_key_wrap,
        &envelope.vault_key_wrap_iv,
        &credential.wrapping_key,
        None,
    )
    .map_err(|_| FlowError::msg("Incorrect password."))?;
    if raw.len() != 32 {
        return Err(FlowError::msg("Incorrect password."));
    }
    let mut vault_key = [0u8; 32];
    vault_key.copy_from_slice(&raw);
    if let Err(e) = persist_device_secrets(vault_id, &vault_key) {
        eprintln!("[voult] Unlocked, but could not store the device envelope: {e}");
    }
    let upgrade = KdfUpgradeContext {
        current_kdf: envelope.kdf.clone(),
        current_verifier: credential.vault_verifier.clone(),
        vault_key_raw: raw.clone(),
    };
    Ok(UnwrappedPassword {
        vault_key,
        metadata: LockMetadata {
            salt: envelope.salt.clone(),
            kdf: envelope.kdf.clone(),
            vault_key_wrap: envelope.vault_key_wrap.clone(),
            vault_key_wrap_iv: envelope.vault_key_wrap_iv.clone(),
        },
        upgrade,
    })
}

/// Builds a `PasswordUnlock` from a freshly unwrapped key: tries to fetch and
/// decrypt the current vault document (best-effort — unlock itself is local).
fn build_password_unlock(
    services: &Services,
    vault_id: &str,
    unwrapped: UnwrappedPassword,
    crypto_version: i32,
    fallback_lock_epoch: Option<i64>,
) -> PasswordUnlock {
    let mut decrypted_vault = None;
    let mut version = None;
    if let Ok(vault_data) = services.api.fetch_vault() {
        let vault = vault_data.vault;
        if let Ok(doc) =
            decrypt_vault_document(&vault.vault, &vault.vaultiv, &unwrapped.vault_key, vault_id)
        {
            decrypted_vault = Some(doc);
            version = Some(vault.version);
        }
    }
    let lock_epoch = services
        .api
        .fetch_session()
        .ok()
        .map(|s| s.lock_epoch)
        .or(fallback_lock_epoch);
    PasswordUnlock {
        session: SessionInfo {
            vault_id: vault_id.to_string(),
            crypto_version,
        },
        vault_key: unwrapped.vault_key,
        decrypted_vault,
        version,
        lock_epoch,
        lock_metadata: unwrapped.metadata,
        upgrade: Some(unwrapped.upgrade),
    }
}

/// Unlock after a lock while the server session is alive (local unwrap only).
pub fn unlock_with_password(
    services: &Services,
    vault_id: &str,
    password: &str,
    lock_metadata: Option<&LockMetadata>,
) -> Result<PasswordUnlock, FlowError> {
    let envelope = match lock_metadata {
        Some(meta) => PasswordEnvelope {
            salt: meta.salt.clone(),
            kdf: meta.kdf.clone(),
            vault_key_wrap: meta.vault_key_wrap.clone(),
            vault_key_wrap_iv: meta.vault_key_wrap_iv.clone(),
        },
        None => fetch_envelope_via_session(services, vault_id)?,
    };
    match unwrap_from_envelope(password, &envelope, vault_id, None) {
        Ok(unwrapped) => Ok(build_password_unlock(
            services,
            vault_id,
            unwrapped,
            CRYPTO_VERSION,
            None,
        )),
        Err(e) if e.message == "Incorrect password." => {
            let fresh = fetch_envelope_via_session(services, vault_id)?;
            let unchanged = fresh.salt == envelope.salt
                && kdf_equals(&fresh.kdf, &envelope.kdf)
                && fresh.vault_key_wrap == envelope.vault_key_wrap;
            if unchanged {
                return Err(e);
            }
            let unwrapped = unwrap_from_envelope(password, &fresh, vault_id, None)?;
            Ok(build_password_unlock(
                services,
                vault_id,
                unwrapped,
                CRYPTO_VERSION,
                None,
            ))
        }
        Err(e) => Err(e),
    }
}

pub fn to_unlock_error(e: ApiError) -> FlowError {
    if e.status == Some(401)
        || e.status == Some(403)
        || e.message.to_lowercase().contains("invalid")
    {
        return FlowError::msg("Incorrect password.");
    }
    if e.status == Some(404) {
        return FlowError::msg(
            "This vault is no longer available on the server. Switch to another vault or create a new one.",
        );
    }
    if e.status.is_none() {
        return FlowError::msg("Cannot reach the server. Check your connection and try again.");
    }
    FlowError::msg(if e.message.is_empty() {
        "Unlock failed. Please try again.".to_string()
    } else {
        e.message
    })
}

/// Re-establishes a missing session with the verifier flow, then unwraps
/// locally using the same derived credential.
pub fn reauthenticate_and_unlock(
    services: &Services,
    vault_id: &str,
    password: &str,
) -> Result<PasswordUnlock, FlowError> {
    let mut params = services.api.fetch_crypto_params(vault_id)?;
    let mut credential =
        derive_password_keys(password, &params.salt, &params.kdf).map_err(FlowError::msg)?;
    let auth = match services.api.login(vault_id, &credential.vault_verifier) {
        Ok(a) => a,
        Err(first_error) => {
            let fresh = services
                .api
                .fetch_crypto_params(vault_id)
                .map_err(to_unlock_error)?;
            if fresh.salt == params.salt && kdf_equals(&fresh.kdf, &params.kdf) {
                return Err(to_unlock_error(first_error));
            }
            params = fresh;
            credential = derive_password_keys(password, &params.salt, &params.kdf)
                .map_err(FlowError::msg)?;
            services
                .api
                .login(vault_id, &credential.vault_verifier)
                .map_err(to_unlock_error)?
        }
    };
    if auth.vault_id != vault_id {
        return Err(FlowError::msg(
            "Unexpected vault returned while re-authenticating.",
        ));
    }
    let (Some(wrap), Some(iv)) = (auth.vault_key_wrap.clone(), auth.vault_key_wrap_iv.clone())
    else {
        return Err(FlowError::msg("Vault key material unavailable for unlock."));
    };
    if auth.salt != params.salt || !kdf_equals(&auth.kdf, &params.kdf) {
        return Err(FlowError::msg(
            "Vault credential changed during unlock. Try again.",
        ));
    }
    let envelope = PasswordEnvelope {
        salt: auth.salt.clone(),
        kdf: auth.kdf.clone(),
        vault_key_wrap: wrap,
        vault_key_wrap_iv: iv,
    };
    let unwrapped = unwrap_from_envelope(password, &envelope, vault_id, Some(&credential))?;
    let crypto_version = auth.crypto_version;
    Ok(build_password_unlock(
        services,
        vault_id,
        unwrapped,
        crypto_version,
        None,
    ))
}

/// Password login flow for opening a vault by id (chooser / cloud import).
pub fn password_login_flow(
    services: &Services,
    vault_id: &str,
    password: &str,
) -> Result<UnlockedSession, FlowError> {
    let mut params = services.api.fetch_crypto_params(vault_id)?;
    let mut credential =
        derive_password_keys(password, &params.salt, &params.kdf).map_err(FlowError::msg)?;
    let auth = match services.api.login(vault_id, &credential.vault_verifier) {
        Ok(a) => a,
        Err(first_error) => {
            let fresh = services.api.fetch_crypto_params(vault_id)?;
            if fresh.salt == params.salt && kdf_equals(&fresh.kdf, &params.kdf) {
                return Err(FlowError::from(first_error));
            }
            params = fresh;
            credential = derive_password_keys(password, &params.salt, &params.kdf)
                .map_err(FlowError::msg)?;
            services.api.login(vault_id, &credential.vault_verifier)?
        }
    };
    if auth.vault_id != vault_id {
        return Err(FlowError::msg(
            "Unexpected vault returned while logging in.",
        ));
    }
    let (Some(wrap), Some(iv)) = (auth.vault_key_wrap, auth.vault_key_wrap_iv) else {
        return Err(FlowError::msg(
            "vault is missing the password-wrapped vault key envelope",
        ));
    };
    if auth.salt != params.salt || !kdf_equals(&auth.kdf, &params.kdf) {
        return Err(FlowError::msg(
            "Vault credential changed during unlock. Try again.",
        ));
    }
    let vault_data = services.api.fetch_vault()?;
    let vault = vault_data.vault;
    let raw = unwrap_key_bytes(&wrap, &iv, &credential.wrapping_key, None)
        .map_err(|_| FlowError::msg("Incorrect password."))?;
    if raw.len() != 32 {
        return Err(FlowError::msg("Incorrect password."));
    }
    let mut vault_key = [0u8; 32];
    vault_key.copy_from_slice(&raw);
    if let Err(e) = persist_device_secrets(vault_id, &vault_key) {
        eprintln!("[voult] Could not persist device secrets: {e}");
    }
    let decrypted_vault =
        decrypt_vault_document(&vault.vault, &vault.vaultiv, &vault_key, vault_id)?;
    let lock_epoch = services
        .api
        .fetch_session()
        .map(|s| s.lock_epoch)
        .unwrap_or(0);
    let _ = credential;
    Ok(UnlockedSession {
        session: SessionInfo {
            vault_id: vault_id.to_string(),
            crypto_version: vault.crypto_version,
        },
        vault_key,
        decrypted_vault,
        version: vault.version,
        lock_epoch,
    })
}

// --- KDF upgrade ------------------------------------------------------------

fn bytes_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn converged_on_target(
    services: &Services,
    vault_id: &str,
    target: &KdfParams,
    error: &FlowError,
) -> bool {
    if error.status != Some(401) && error.status != Some(409) {
        return false;
    }
    match services.api.fetch_crypto_params(vault_id) {
        Ok(params) => kdf_rank(&params.kdf) >= kdf_rank(target),
        Err(_) => false,
    }
}

fn rotate_credential(services: &Services, args: RotateArgs) -> Result<&'static str, FlowError> {
    let new_salt = new_salt_b64();
    let next = derive_password_keys(&args.password, &new_salt, &args.target_kdf)
        .map_err(FlowError::msg)?;
    let (iv, cipher) =
        wrap_key_bytes(&args.vault_key_raw, &next.wrapping_key, None).map_err(FlowError::msg)?;
    let round_trip = unwrap_key_bytes(&b64(&cipher), &b64(&iv), &next.wrapping_key, None)
        .map_err(|_| FlowError::msg("KDF_UPGRADE_VERIFY_FAILED"))?;
    if !bytes_equal(&round_trip, &args.vault_key_raw) {
        return Err(FlowError::msg("KDF_UPGRADE_VERIFY_FAILED"));
    }
    let request = RotateCredentialRequest {
        current_vault_verifier: args.current_verifier,
        credential_version: args.credential_version,
        new_salt,
        new_kdf: args.target_kdf.clone(),
        new_vault_verifier: next.vault_verifier,
        new_vault_key_wrap: b64(&cipher),
        new_vault_key_wrap_iv: b64(&iv),
    };
    match services.api.rotate_vault_credential(&request) {
        Ok(_) => Ok("rotated"),
        Err(api_err) => {
            let flow_err = FlowError::from(api_err);
            if converged_on_target(services, &args.vault_id, &args.target_kdf, &flow_err) {
                eprintln!("[voult] Vault protection was already upgraded by another surface");
                Ok("already")
            } else {
                Err(flow_err)
            }
        }
    }
}

struct RotateArgs {
    vault_id: String,
    password: String,
    current_verifier: String,
    vault_key_raw: Vec<u8>,
    credential_version: i64,
    target_kdf: KdfParams,
}

/// Best-effort opportunistic upgrade after a password unlock.
pub fn maybe_upgrade_kdf(
    services: &Services,
    vault_id: &str,
    password: &str,
    context: KdfUpgradeContext,
) {
    let target = services.local.ensure_kdf_target();
    if kdf_rank(&target) <= kdf_rank(&context.current_kdf) {
        return;
    }
    let vault = match services.api.fetch_vault() {
        Ok(v) => v.vault,
        Err(_) => return,
    };
    let result = rotate_credential(
        services,
        RotateArgs {
            vault_id: vault_id.to_string(),
            password: password.to_string(),
            current_verifier: context.current_verifier,
            vault_key_raw: context.vault_key_raw,
            credential_version: vault.credential_version,
            target_kdf: target,
        },
    );
    match result {
        Ok("rotated") => eprintln!("[voult] Vault protection upgraded"),
        Ok(_) => {}
        Err(e) => eprintln!(
            "[voult] Vault protection upgrade did not finish; it will retry on the next unlock: {}",
            e.message
        ),
    }
}

/// Settings path: verify the master password by unwrapping, then rotate to the
/// device's calibrated target (never downgrade).
pub fn upgrade_vault_kdf_with_password(
    services: &Services,
    vault_id: &str,
    password: &str,
) -> Result<&'static str, FlowError> {
    let params = services.api.fetch_crypto_params(vault_id)?;
    let vault_data = services.api.fetch_vault()?;
    let vault = vault_data.vault;
    let (Some(wrap), Some(iv)) = (vault.vault_key_wrap, vault.vault_key_wrap_iv) else {
        return Err(FlowError::msg(
            "Vault key material unavailable for upgrade.",
        ));
    };
    let current =
        derive_password_keys(password, &params.salt, &params.kdf).map_err(FlowError::msg)?;
    let raw = unwrap_key_bytes(&wrap, &iv, &current.wrapping_key, None)
        .map_err(|_| FlowError::msg("Incorrect password."))?;
    let target = services.local.ensure_kdf_target();
    if kdf_rank(&target) <= kdf_rank(&params.kdf) {
        return Ok("skipped");
    }
    rotate_credential(
        services,
        RotateArgs {
            vault_id: vault_id.to_string(),
            password: password.to_string(),
            current_verifier: current.vault_verifier,
            vault_key_raw: raw,
            credential_version: vault.credential_version,
            target_kdf: target,
        },
    )
}

// --- Recovery flows ---------------------------------------------------------

pub fn verify_recovery_key(
    services: &Services,
    vault_id: &str,
    recovery_key: &str,
) -> Result<PendingRecovery, FlowError> {
    let params = services.api.fetch_crypto_params(vault_id)?;
    let Some(recovery_salt) = params.recovery_salt.clone().filter(|s| !s.is_empty()) else {
        return Err(FlowError::with_code(
            "RECOVERY_NOT_ENABLED",
            "RECOVERY_NOT_ENABLED",
        ));
    };
    if !params.has_recovery {
        return Err(FlowError::with_code(
            "RECOVERY_NOT_ENABLED",
            "RECOVERY_NOT_ENABLED",
        ));
    }
    let secret = parse_recovery_key(recovery_key)
        .map_err(|_| FlowError::with_code("INVALID_RECOVERY_KEY", "INVALID_RECOVERY_KEY"))?;
    let k = derive_recovery_wrap_key(&secret, &recovery_salt, RECOVERY_WRAP_INFO)
        .map_err(|_| FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"))?;
    let challenge = services.api.recovery_challenge(vault_id)?;
    let verifier = compute_recovery_verifier(&secret, &recovery_salt, RECOVERY_WRAP_INFO)
        .map_err(|_| FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"))?;
    let proof = compute_recovery_proof(&verifier, vault_id, &challenge.challenge);
    let released = services
        .api
        .recovery_unlock(vault_id, &challenge.selector, &b64(&proof))?;
    let aad = recovery_aad(vault_id);
    let vault_key_raw = unwrap_key_bytes(
        &released.recovery_wrap,
        &released.recovery_wrap_iv,
        &k,
        Some(&aad),
    )
    .map_err(|_| FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"))?;
    Ok(PendingRecovery {
        vault_id: vault_id.to_string(),
        verifier,
        vault_key_raw,
        credential_version: released.credential_version,
        stored_kdf: params.kdf,
    })
}

pub fn complete_recovery(
    services: &Services,
    pending: &PendingRecovery,
    new_password: &str,
) -> Result<RecoveredVault, FlowError> {
    let vault_id = pending.vault_id.as_str();
    let calibrated = services.local.ensure_kdf_target();
    let target_kdf = if kdf_rank(&calibrated) >= kdf_rank(&pending.stored_kdf) {
        calibrated
    } else {
        pending.stored_kdf.clone()
    };
    let new_salt = new_salt_b64();
    let next =
        derive_password_keys(new_password, &new_salt, &target_kdf).map_err(FlowError::msg)?;
    let (iv, cipher) = wrap_key_bytes(&pending.vault_key_raw, &next.wrapping_key, None)
        .map_err(|_| FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"))?;
    let round_trip = unwrap_key_bytes(&b64(&cipher), &b64(&iv), &next.wrapping_key, None)
        .map_err(|_| FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"))?;
    if !bytes_equal(&round_trip, &pending.vault_key_raw) {
        return Err(FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"));
    }
    let challenge = services.api.recovery_challenge(vault_id)?;
    let proof = compute_recovery_proof(&pending.verifier, vault_id, &challenge.challenge);
    let rewrapped = services.api.recovery_rewrap(&RecoveryRewrapRequest {
        vault_id: vault_id.to_string(),
        selector: challenge.selector,
        proof: b64(&proof),
        credential_version: pending.credential_version,
        new_salt,
        new_kdf: target_kdf,
        new_vault_verifier: next.vault_verifier,
        new_vault_key_wrap: b64(&cipher),
        new_vault_key_wrap_iv: b64(&iv),
    })?;
    let vault_data = services.api.fetch_vault()?;
    let vault = vault_data.vault;
    let mut vault_key = [0u8; 32];
    if pending.vault_key_raw.len() != 32 {
        return Err(FlowError::msg("Recovered vault key is malformed."));
    }
    vault_key.copy_from_slice(&pending.vault_key_raw);
    let decrypted_vault =
        decrypt_vault_document(&vault.vault, &vault.vaultiv, &vault_key, vault_id)?;
    if let Err(e) = persist_device_secrets(vault_id, &vault_key) {
        eprintln!("[voult] Could not persist device secrets after recovery: {e}");
    }
    eprintln!("[voult] Vault recovered; device key enrolled");
    let crypto_version = if vault.crypto_version != 0 {
        vault.crypto_version
    } else if rewrapped.crypto_version != 0 {
        rewrapped.crypto_version
    } else {
        CRYPTO_VERSION
    };
    Ok(RecoveredVault {
        session: SessionInfo {
            vault_id: vault_id.to_string(),
            crypto_version,
        },
        vault_key,
        decrypted_vault,
        version: vault.version,
        lock_epoch: rewrapped.lock_epoch,
    })
}

pub fn describe_recovery_error(e: &FlowError) -> String {
    if e.code.as_deref() == Some("RECOVERY_PDF") {
        return e.message.clone();
    }
    match e.message.as_str() {
        "INVALID_RECOVERY_KEY" => return "That recovery key is not well-formed.".to_string(),
        "RECOVERY_NOT_ENABLED" => {
            return "This vault has no recovery key, or it is not on this server. Restore from a backup file instead.".to_string();
        }
        "RECOVERY_FILE_OTHER_VAULT" => {
            return "That recovery file is for a different vault. Each vault has its own file, with its vault id printed on it.".to_string();
        }
        "RECOVERY_EXPIRED" => {
            return "This recovery attempt is no longer active. Open your recovery file again."
                .to_string();
        }
        "RECOVERY_FAILED" => return "Recovery failed. Check the recovery file.".to_string(),
        _ => {}
    }
    match e.code.as_deref() {
        Some("CREDENTIAL_STALE") => {
            return "This vault was already recovered in another tab. Unlock it normally."
                .to_string();
        }
        Some("RECOVERY_STALE") => {
            return "The recovery key was already rotated. Reload and try again.".to_string();
        }
        _ => {}
    }
    if e.status == Some(404) {
        return "This vault is not on this server. Restore from a backup file instead.".to_string();
    }
    if e.network {
        return "Cannot reach the server. Check your connection and try again.".to_string();
    }
    if !e.message.is_empty() {
        e.message.clone()
    } else {
        "Recovery failed. Check the recovery key.".to_string()
    }
}

/// Settings → Security → rotate recovery file. Proves possession of the
/// current file, then issues a new key and envelope.
pub fn rotate_recovery(
    services: &Services,
    vault_id: &str,
    recovery_salt: &str,
    file_vault_id: &str,
    file_recovery_key: &str,
) -> Result<String, FlowError> {
    if !file_vault_id.eq_ignore_ascii_case(vault_id) {
        return Err(FlowError::with_code(
            "RECOVERY_FILE_OTHER_VAULT",
            "RECOVERY_FILE_OTHER_VAULT",
        ));
    }
    let current_secret = parse_recovery_key(file_recovery_key)
        .map_err(|_| FlowError::with_code("INVALID_RECOVERY_KEY", "INVALID_RECOVERY_KEY"))?;
    let current_k = derive_recovery_wrap_key(&current_secret, recovery_salt, RECOVERY_WRAP_INFO)
        .map_err(FlowError::msg)?;
    let challenge = services.api.recovery_challenge(vault_id)?;
    let current_verifier =
        compute_recovery_verifier(&current_secret, recovery_salt, RECOVERY_WRAP_INFO)
            .map_err(FlowError::msg)?;
    let proof = compute_recovery_proof(&current_verifier, vault_id, &challenge.challenge);
    let released = services
        .api
        .recovery_unlock(vault_id, &challenge.selector, &b64(&proof))?;
    let aad = recovery_aad(vault_id);
    let vault_key_raw = unwrap_key_bytes(
        &released.recovery_wrap,
        &released.recovery_wrap_iv,
        &current_k,
        Some(&aad),
    )
    .map_err(|_| FlowError::with_code("RECOVERY_FAILED", "RECOVERY_FAILED"))?;

    let new_secret = generate_recovery_secret();
    let new_salt = new_salt_b64();
    let new_k = derive_recovery_wrap_key(&new_secret, &new_salt, RECOVERY_WRAP_INFO)
        .map_err(FlowError::msg)?;
    let new_verifier = compute_recovery_verifier(&new_secret, &new_salt, RECOVERY_WRAP_INFO)
        .map_err(FlowError::msg)?;
    let (iv, cipher) =
        wrap_key_bytes(&vault_key_raw, &new_k, Some(&aad)).map_err(FlowError::msg)?;
    services
        .api
        .recovery_regenerate(&RecoveryRegenerateRequest {
            vault_id: vault_id.to_string(),
            selector: challenge.selector,
            proof: b64(&proof),
            new_recovery_verifier: b64(&new_verifier),
            new_recovery_salt: new_salt,
            new_recovery_wrap: b64(&cipher),
            new_recovery_wrap_iv: b64(&iv),
        })?;
    let new_key_text = format_recovery_key(&new_secret).map_err(FlowError::msg)?;
    Ok(new_key_text)
}

// --- Sync -------------------------------------------------------------------

fn adopt_server_snapshot(
    services: &Services,
    vault_id: &str,
    doc: &VaultDocument,
    version: i64,
) -> Result<SyncOutcome, FlowError> {
    let pending = services.local.read_pending_vault_name(vault_id);
    if pending.as_deref() == Some(doc.name.as_str()) {
        services.local.clear_pending_vault_name(vault_id);
    }
    services.local.cache_vault_name(vault_id, &doc.name);
    upsert_vault_version(vault_id, version).map_err(FlowError::msg)?;
    Ok(SyncOutcome {
        decrypted_vault: Some(DecryptedVault::from_document(vault_id, doc.clone())),
        version: Some(version),
    })
}

fn load_vault_from_server(
    services: &Services,
    vault_key: &[u8; 32],
    vault_id: &str,
) -> Result<(VaultDocument, i64), FlowError> {
    let response = services.api.fetch_vault()?;
    let vault = response.vault;
    let decrypted = decrypt_vault_document(&vault.vault, &vault.vaultiv, vault_key, vault_id)?;
    Ok((decrypted.document(), vault.version))
}

/// Replays pending intents onto the server snapshot and pushes one encrypted
/// document update. Mirrors `apps/client/src/lib/sync/index.ts`.
pub fn sync_vault(
    services: &Services,
    vault_id: &str,
    vault_key: &[u8; 32],
) -> Result<SyncOutcome, FlowError> {
    let mut outcome = SyncOutcome::default();
    for attempt in 1..=MAX_SYNC_RETRIES {
        let server_snapshot = match load_vault_from_server(services, vault_key, vault_id) {
            Ok(s) => s,
            Err(e) if e.network => {
                eprintln!(
                    "[voult] [Sync] Server unreachable; intents remain queued for next online sync"
                );
                return Ok(outcome);
            }
            Err(e) => return Err(e),
        };
        let (server_doc, server_version) = server_snapshot;
        let local_version = get_local_vault_version(vault_id);
        let pending: Vec<PendingIntent> =
            fetch_pending_intents(vault_id).map_err(FlowError::msg)?;

        if pending.is_empty() {
            if local_version != Some(server_version) {
                outcome = adopt_server_snapshot(services, vault_id, &server_doc, server_version)?;
            }
            return Ok(outcome);
        }

        let merged = merge_vault(&server_doc, &pending, vault_key);
        for id in &merged.quarantined_ids {
            let _ = mark_intent_error(
                vault_id,
                id,
                "intent could not be applied and was quarantined",
            );
        }
        if !merged.changed {
            outcome = adopt_server_snapshot(services, vault_id, &server_doc, server_version)?;
            for id in &merged.resolved_ids {
                let _ = mark_intents_synced(vault_id, std::slice::from_ref(id));
            }
            return Ok(outcome);
        }

        if !is_valid_uuid(vault_id) {
            return Err(FlowError::msg("Invalid vault id"));
        }
        let plaintext = serialize_document(&merged.name, &merged.folders, &merged.items)
            .map_err(FlowError::msg)?;
        let (iv, cipher) = encrypt_string(&plaintext, vault_key).map_err(FlowError::msg)?;
        let response = match services
            .api
            .update_vault(&b64(&cipher), &b64(&iv), server_version)
        {
            Ok(r) => r,
            Err(e) if e.is_network() => {
                eprintln!(
                    "[voult] [Sync] Server unreachable; intents remain queued for next online sync"
                );
                return Ok(outcome);
            }
            Err(e) if e.status == Some(409) => {
                eprintln!("[voult] [Sync] Sync version conflict, retrying (attempt {attempt})");
                continue;
            }
            Err(e) => {
                eprintln!("[voult] Failed to update vault on server: {}", e.message);
                return Ok(outcome);
            }
        };
        let synced_doc =
            decrypt_vault_document(&response.vault, &response.vaultiv, vault_key, vault_id)?;
        outcome =
            adopt_server_snapshot(services, vault_id, &synced_doc.document(), response.version)?;
        mark_intents_synced(vault_id, &merged.resolved_ids).map_err(FlowError::msg)?;
        return Ok(outcome);
    }
    eprintln!(
        "[voult] [Sync] Sync exceeded max retries; intents remain pending for the next trigger"
    );
    Ok(outcome)
}

// --- Vault mutations (durable-first intents) --------------------------------

fn resolve_device_id(vault_id: &str) -> Result<String, FlowError> {
    let device = get_or_create_device_key(vault_id).map_err(FlowError::msg)?;
    Ok(device.device_id)
}

fn write_encrypted_intent(
    vault_id: &str,
    operation: &str,
    payload_json: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
) -> Result<(), FlowError> {
    let device_id = resolve_device_id(vault_id)?;
    let (iv, cipher) = encrypt_string(payload_json, vault_key).map_err(FlowError::msg)?;
    store::create_intent(
        vault_id,
        operation,
        &b64(&cipher),
        &b64(&iv),
        &device_id,
        base_version,
    )
    .map_err(FlowError::msg)
}

pub fn create_item_intent(
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    item: &VaultItem,
) -> Result<(), FlowError> {
    let payload = serde_json::to_string(item).map_err(|e| FlowError::msg(e.to_string()))?;
    write_encrypted_intent(vault_id, "create", &payload, vault_key, base_version)
}

pub fn update_item_intent(
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    item_id: &str,
    fields: crate::model::UpdateItemFields,
) -> Result<(), FlowError> {
    let payload = serde_json::to_string(&crate::model::UpdateItemPayload {
        id: item_id.to_string(),
        fields,
    })
    .map_err(|e| FlowError::msg(e.to_string()))?;
    write_encrypted_intent(vault_id, "update", &payload, vault_key, base_version)
}

pub fn delete_item_intent(
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    item_id: &str,
) -> Result<(), FlowError> {
    let payload = serde_json::json!({ "id": item_id }).to_string();
    write_encrypted_intent(vault_id, "delete", &payload, vault_key, base_version)
}

pub fn rename_vault_intent(
    services: &Services,
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    name: &str,
) -> Result<String, FlowError> {
    let normalized = normalize_vault_name(name)
        .ok_or_else(|| FlowError::msg("Vault names must be between 1 and 48 characters."))?;
    let payload = serde_json::json!({ "name": normalized }).to_string();
    write_encrypted_intent(vault_id, "rename", &payload, vault_key, base_version)?;
    services.local.set_pending_vault_name(vault_id, &normalized);
    services.local.cache_vault_name(vault_id, &normalized);
    eprintln!("[voult] Vault rename queued");
    Ok(normalized)
}

pub fn create_folder_intent(
    _services: &Services,
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    name: &str,
) -> Result<Folder, FlowError> {
    let normalized = crate::model::normalize_folder_name(name)
        .ok_or_else(|| FlowError::msg("Folder names must be between 1 and 48 characters."))?;
    let folder = Folder {
        id: uuid_v4(),
        name: normalized,
    };
    let payload = serde_json::json!({ "id": folder.id, "name": folder.name }).to_string();
    write_encrypted_intent(vault_id, "createFolder", &payload, vault_key, base_version)?;
    eprintln!("[voult] Folder creation queued");
    Ok(folder)
}

pub fn rename_folder_intent(
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    folder_id: &str,
    name: &str,
) -> Result<String, FlowError> {
    let normalized = crate::model::normalize_folder_name(name)
        .ok_or_else(|| FlowError::msg("Folder names must be between 1 and 48 characters."))?;
    let payload = serde_json::json!({ "id": folder_id, "name": normalized }).to_string();
    write_encrypted_intent(vault_id, "renameFolder", &payload, vault_key, base_version)?;
    eprintln!("[voult] Folder rename queued");
    Ok(normalized)
}

pub fn delete_folder_intent(
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    folder_id: &str,
) -> Result<(), FlowError> {
    let payload = serde_json::json!({ "id": folder_id }).to_string();
    write_encrypted_intent(vault_id, "deleteFolder", &payload, vault_key, base_version)
}

pub fn move_item_to_folder_intent(
    vault_id: &str,
    vault_key: &[u8; 32],
    base_version: Option<i64>,
    item_id: &str,
    folder_id: &str,
) -> Result<(), FlowError> {
    let payload =
        serde_json::json!({ "id": item_id, "fields": { "folderId": folder_id } }).to_string();
    write_encrypted_intent(vault_id, "update", &payload, vault_key, base_version)
}

// --- Vault chooser / cloud import -------------------------------------------

pub fn list_vaults(services: &Services) -> Result<Vec<VaultSummary>, FlowError> {
    Ok(services.api.list_vaults()?)
}

#[derive(Clone, Debug, Deserialize)]
struct VoultPackage {
    #[serde(rename = "packageFormatVersion")]
    package_format_version: i64,
    #[serde(rename = "vaultId")]
    vault_id: String,
    #[serde(rename = "cryptoVersion", default)]
    crypto_version: Option<i32>,
    #[serde(rename = "cryptoParameters")]
    crypto_parameters: PackageCryptoParameters,
    snapshot: PackageSnapshot,
    #[serde(rename = "passwordKeyEnvelope")]
    password_key_envelope: PackageEnvelope,
    #[serde(rename = "recoveryEnvelope")]
    recovery_envelope: PackageRecoveryEnvelope,
}

#[derive(Clone, Debug, Deserialize)]
struct PackageCryptoParameters {
    salt: String,
    kdf: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
struct PackageSnapshot {
    ciphertext: String,
    iv: String,
}

#[derive(Clone, Debug, Deserialize)]
struct PackageEnvelope {
    #[serde(rename = "wrappedVaultKey")]
    wrapped_vault_key: String,
    iv: String,
}

#[derive(Clone, Debug, Deserialize)]
struct PackageRecoveryEnvelope {
    salt: String,
    verifier: String,
    #[serde(rename = "wrappedVaultKey")]
    wrapped_vault_key: String,
    iv: String,
}

pub fn import_vault_from_cloud(
    services: &Services,
    vault_id: &str,
    file_id: Option<&str>,
    master_password: &str,
    pending_state: Option<&str>,
) -> Result<UnlockedSession, FlowError> {
    if pending_state.is_none() {
        match password_login_flow(services, vault_id, master_password) {
            Ok(session) => return Ok(session),
            Err(e) if e.code.as_deref() == Some("VAULT_NOT_FOUND") => {}
            Err(e) => return Err(e),
        }
    }
    let Some(file_id) = file_id else {
        return Err(FlowError::msg(
            "Drive file id required to import vault not on server",
        ));
    };
    let read = match pending_state {
        Some(state) => services.api.read_cloud_vault_pending(state, file_id)?,
        None => services.api.read_cloud_vault(file_id)?,
    };
    let pkg_b64 = read.package;

    let parse_package = |raw: &str| -> Result<VoultPackage, String> {
        serde_json::from_str::<VoultPackage>(raw).map_err(|e| e.to_string())
    };
    let pkg = if let Ok(decoded_bytes) = B64.decode(pkg_b64.trim()) {
        match String::from_utf8(decoded_bytes.clone()) {
            Ok(text) => match parse_package(&text) {
                Ok(p) => p,
                Err(_) => {
                    // Some servers return base64 of raw bytes that themselves are JSON.
                    match parse_package(&String::from_utf8_lossy(&decoded_bytes)) {
                        Ok(p) => p,
                        Err(e) => {
                            return Err(FlowError::msg(format!(
                                "Downloaded Google package is invalid JSON: {e}"
                            )));
                        }
                    }
                }
            },
            Err(_) => {
                return Err(FlowError::msg(
                    "Downloaded Google package is invalid JSON: invalid UTF-8",
                ));
            }
        }
    } else {
        match parse_package(&pkg_b64) {
            Ok(p) => p,
            Err(e) => {
                return Err(FlowError::msg(format!(
                    "Downloaded Google package is invalid JSON: {e}"
                )));
            }
        }
    };

    if pkg.vault_id != vault_id {
        return Err(FlowError::msg(format!(
            "Package vaultId mismatch: expected {vault_id}, got {}",
            pkg.vault_id
        )));
    }
    if pkg.package_format_version != 3 {
        return Err(FlowError::msg(format!(
            "That backup was made by an unsupported version (format {}).",
            pkg.package_format_version
        )));
    }
    let salt = pkg.crypto_parameters.salt.clone();
    let kdf: KdfParams = serde_json::from_value(pkg.crypto_parameters.kdf.clone())
        .map_err(|_| FlowError::msg("Package missing crypto parameters"))?;
    if salt.is_empty() {
        return Err(FlowError::msg("Package missing crypto parameters"));
    }
    if !is_known_kdf(&kdf) {
        return Err(FlowError::msg(
            "That backup uses a password protection profile this version of Voult does not know.",
        ));
    }
    if pkg.snapshot.ciphertext.is_empty() || pkg.snapshot.iv.is_empty() {
        return Err(FlowError::msg("Package missing snapshot"));
    }
    if pkg.password_key_envelope.wrapped_vault_key.is_empty()
        || pkg.password_key_envelope.iv.is_empty()
    {
        return Err(FlowError::msg("Package missing password envelope"));
    }
    let recovery = &pkg.recovery_envelope;
    if recovery.salt.is_empty()
        || recovery.verifier.is_empty()
        || recovery.wrapped_vault_key.is_empty()
        || recovery.iv.is_empty()
    {
        return Err(FlowError::msg(
            "That backup has no recovery material, so it cannot be restored without changing the vault's recovery key.",
        ));
    }

    let credential = derive_password_keys(master_password, &salt, &kdf).map_err(FlowError::msg)?;
    let raw = unwrap_key_bytes(
        &pkg.password_key_envelope.wrapped_vault_key,
        &pkg.password_key_envelope.iv,
        &credential.wrapping_key,
        None,
    )
    .map_err(|_| FlowError::msg("Incorrect password."))?;
    if raw.len() != 32 {
        return Err(FlowError::msg("Incorrect password."));
    }
    let mut vault_key = [0u8; 32];
    vault_key.copy_from_slice(&raw);
    let plain = decrypt_string(&pkg.snapshot.ciphertext, &pkg.snapshot.iv, &vault_key)
        .map_err(|_| FlowError::msg("Incorrect password."))?;
    let doc = parse_vault_document(&plain);
    let parsed_doc = doc.clone();
    let request = RegisterRequest {
        vault_id: pkg.vault_id.clone(),
        vault_verifier: credential.vault_verifier,
        salt,
        kdf: kdf.clone(),
        vault: pkg.snapshot.ciphertext.clone(),
        vaultiv: pkg.snapshot.iv.clone(),
        crypto_version: pkg.crypto_version.unwrap_or(2),
        vault_key_wrap: pkg.password_key_envelope.wrapped_vault_key.clone(),
        vault_key_wrap_iv: pkg.password_key_envelope.iv.clone(),
        recovery_verifier: recovery.verifier.clone(),
        recovery_salt: recovery.salt.clone(),
        recovery_wrap: recovery.wrapped_vault_key.clone(),
        recovery_wrap_iv: recovery.iv.clone(),
    };
    eprintln!("[voult] Vault package verified locally; registering it on this server");
    let register_result = services.api.register(&request).map_err(FlowError::from);
    match register_result {
        Ok(_) => {
            if let Err(e) = persist_device_secrets(&pkg.vault_id, &vault_key) {
                eprintln!("[voult] Could not persist device secrets after import: {e}");
            }
            let lock_epoch = services
                .api
                .fetch_session()
                .map(|s| s.lock_epoch)
                .unwrap_or(0);
            Ok(UnlockedSession {
                session: SessionInfo {
                    vault_id: pkg.vault_id.clone(),
                    crypto_version: pkg.crypto_version.unwrap_or(2),
                },
                vault_key,
                decrypted_vault: DecryptedVault::from_document(&pkg.vault_id, parsed_doc),
                version: 1,
                lock_epoch,
            })
        }
        Err(e) if e.code.as_deref() == Some("VAULT_EXISTS") => {
            password_login_flow(services, &pkg.vault_id, master_password)
        }
        Err(e) => Err(e),
    }
}

// --- Sign-out ---------------------------------------------------------------

pub fn sign_out_of_vault(services: &Services, vault_id: Option<&str>) {
    if let Some(vault_id) = vault_id {
        if let Err(e) = delete_device_key(vault_id) {
            eprintln!("[voult] Failed to delete device secrets during sign-out: {e}");
        }
        store::delete_vault_favicons(vault_id);
    }
    services.local.clear_lock_record();
    services.local.clear_selected_vault_id();
    if let Some(vault_id) = vault_id {
        services.local.clear_last_activity(vault_id);
    }
    eprintln!("[voult] Signed out; device unlock material removed for this vault");
}

pub fn format_date(iso: &str) -> String {
    DateTime::parse_from_rfc3339(iso)
        .map(|d| d.with_timezone(&Utc).format("%-m/%-d/%Y").to_string())
        .unwrap_or_default()
}

pub fn provider_label_for_kind(kind: &str) -> String {
    match kind {
        "google_drive" => "Google Drive".to_string(),
        "dropbox" => "Dropbox".to_string(),
        _ => "cloud provider".to_string(),
    }
}

pub fn cloud_binding_summary(binding: &CloudBinding) -> String {
    format!(
        "{} · {} · {} behind",
        binding.provider_kind, binding.sync_status, binding.versions_behind
    )
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

// --- Cloud enrollment (browser OAuth) ---------------------------------------

fn start_cloud_auth_and_wait(services: &Services, provider_kind: &str) -> Result<(), FlowError> {
    let auth = services.api.start_cloud_auth(provider_kind)?;
    open::that(&auth.auth_url)
        .map_err(|e| FlowError::msg(format!("Could not open your browser: {e}")))?;
    let started = std::time::Instant::now();
    loop {
        if started.elapsed() > Duration::from_secs(300) {
            return Err(FlowError::msg(
                "Cloud authorization was not completed. Try again.",
            ));
        }
        std::thread::sleep(Duration::from_millis(1500));
        match services.api.list_cloud_credentials() {
            Ok(creds) if creds.iter().any(|c| c.kind == provider_kind) => return Ok(()),
            Ok(_) => {}
            Err(e) if e.is_session_required() => return Err(FlowError::from(e)),
            Err(_) => {}
        }
    }
}

fn ensure_cloud_connected(services: &Services, provider_kind: &str) -> Result<(), FlowError> {
    let credentials = services.api.list_cloud_credentials()?;
    if credentials.iter().any(|c| c.kind == provider_kind) {
        return Ok(());
    }
    let providers = services.api.list_cloud_providers()?;
    if !providers.iter().any(|p| p.kind == provider_kind) {
        return Err(FlowError::msg(
            "Cloud backup is not configured on this server.",
        ));
    }
    start_cloud_auth_and_wait(services, provider_kind)
}

/// Enables (or switches to) cloud backup for a vault. Mirrors
/// `apps/client/src/lib/cloud/enableSync.ts`: connect if needed, flush pending
/// intents, then persist the binding. The browser waits for OAuth by polling
/// `/cloud/credentials` so the desktop client needs no redirect deep link.
pub fn enable_cloud_for_vault(
    services: &Services,
    vault_id: &str,
    provider_kind: &str,
    vault_key: &[u8; 32],
) -> Result<(), FlowError> {
    ensure_cloud_connected(services, provider_kind)?;
    if fetch_pending_intents(vault_id)
        .map(|p| !p.is_empty())
        .unwrap_or(false)
    {
        if let Err(e) = sync_vault(services, vault_id, vault_key) {
            eprintln!(
                "[voult] Pre-enrollment sync failed, proceeding with current snapshot: {}",
                e.message
            );
        }
    }
    match services
        .api
        .persist_cloud_binding(vault_id, provider_kind, None)
    {
        Ok(_) => Ok(()),
        Err(e) if e.code.as_deref() == Some("PROVIDER_AUTH_REQUIRED") => {
            start_cloud_auth_and_wait(services, provider_kind)?;
            services
                .api
                .persist_cloud_binding(vault_id, provider_kind, None)
                .map(|_| ())
                .map_err(FlowError::from)
        }
        Err(e) => Err(e.into()),
    }
}
