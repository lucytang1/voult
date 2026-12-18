//! Blocking HTTP client for the Voult API, mirroring the web client's query
//! layer (`apps/client/src/lib/queries/*` and `lib/cloud/api.ts`).
//!
//! The cookie is a single `voult_session` value persisted in the local state
//! file; `HttpOnly` has no meaning outside a browser, so the desktop client
//! manages the cookie explicitly. A `401 SESSION_REQUIRED` response sets an
//! in-memory flag consumed by the UI (the equivalent of axios's response
//! interceptor calling `teardownVaultSession`).

use crate::crypto::KdfParams;
use crate::store::LocalStore;
use reqwest::Method;
use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, SET_COOKIE};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const COOKIE_NAME: &str = "voult_session";

#[derive(Clone, Debug)]
pub struct ApiError {
    pub status: Option<u16>,
    pub code: Option<String>,
    pub message: String,
}

impl ApiError {
    pub fn network(message: impl Into<String>) -> Self {
        Self {
            status: None,
            code: None,
            message: message.into(),
        }
    }

    pub fn is_network(&self) -> bool {
        self.status.is_none()
    }

    pub fn is_session_required(&self) -> bool {
        self.status == Some(401) && self.code.as_deref() == Some("SESSION_REQUIRED")
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

pub fn api_base_url() -> String {
    std::env::var("VOULT_API_URL")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "http://localhost:8080/api".to_string())
}

#[derive(Clone)]
pub struct ApiClient {
    base_url: String,
    client: Client,
    store: Arc<LocalStore>,
    session_expired: Arc<AtomicBool>,
}

struct RawResponse {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl ApiClient {
    pub fn new(store: Arc<LocalStore>) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(25))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest blocking client");
        Self {
            base_url: api_base_url(),
            client,
            store,
            session_expired: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// True if any request since the last check returned 401 SESSION_REQUIRED.
    pub fn take_session_expired(&self) -> bool {
        self.session_expired.swap(false, Ordering::SeqCst)
    }

    fn cookie_header(&self) -> Option<String> {
        self.store
            .session_cookie()
            .map(|value| format!("{COOKIE_NAME}={value}"))
    }

    fn absorb_cookies(&self, headers: &HeaderMap) {
        for header in headers.get_all(SET_COOKIE) {
            let Ok(raw) = header.to_str() else {
                continue;
            };
            let mut parts = raw.split(';');
            let Some(pair) = parts.next() else {
                continue;
            };
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            if name.trim() != COOKIE_NAME {
                continue;
            }
            let mut cleared = value.trim().is_empty();
            for attr in parts {
                let attr = attr.trim().to_ascii_lowercase();
                if attr == "max-age=0" || attr.starts_with("max-age=-") {
                    cleared = true;
                }
            }
            if cleared {
                self.store.set_session_cookie(None);
            } else {
                self.store
                    .set_session_cookie(Some(value.trim().to_string()));
            }
        }
    }

    fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        track_session: bool,
    ) -> Result<RawResponse, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .client
            .request(method, &url)
            .header(ACCEPT, "application/json");
        if let Some(cookie) = self.cookie_header() {
            req = req.header("Cookie", cookie);
        }
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(body) = body {
            req = req
                .header(CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(body).map_err(|e| ApiError::network(e.to_string()))?);
        }
        let resp = req
            .send()
            .map_err(|e| ApiError::network(format!("Cannot reach the server: {e}")))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        self.absorb_cookies(&headers);
        let body = resp
            .bytes()
            .map(|b| b.to_vec())
            .map_err(|e| ApiError::network(format!("Cannot reach the server: {e}")))?;
        if track_session && status == 401 {
            if let Ok(value) = serde_json::from_slice::<Value>(&body) {
                if value.get("code").and_then(|v| v.as_str()) == Some("SESSION_REQUIRED") {
                    self.session_expired.store(true, Ordering::SeqCst);
                }
            }
        }
        Ok(RawResponse {
            status,
            headers,
            body,
        })
    }

    fn error_from(status: u16, body: &[u8]) -> ApiError {
        let parsed: Option<Value> = serde_json::from_slice(body).ok();
        let code = parsed
            .as_ref()
            .and_then(|v| v.get("code"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let error_msg = parsed
            .as_ref()
            .and_then(|v| v.get("error_msg"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let message = error_msg
            .or_else(|| code.clone())
            .unwrap_or_else(|| format!("Request failed (HTTP {status})"));
        ApiError {
            status: Some(status),
            code,
            message,
        }
    }

    fn parse_json<T: DeserializeOwned>(res: RawResponse) -> Result<T, ApiError> {
        if !(200..300).contains(&res.status) {
            return Err(Self::error_from(res.status, &res.body));
        }
        serde_json::from_slice::<T>(&res.body)
            .map_err(|e| ApiError::network(format!("Invalid server response: {e}")))
    }

    fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, ApiError> {
        let res = self.send(Method::GET, path, query, None, true)?;
        Self::parse_json(res)
    }

    fn post_json<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        query: &[(&str, String)],
        body: &B,
    ) -> Result<T, ApiError> {
        let value = serde_json::to_value(body).map_err(|e| ApiError::network(e.to_string()))?;
        let res = self.send(Method::POST, path, query, Some(&value), true)?;
        Self::parse_json(res)
    }

    // --- Session / auth ---------------------------------------------------

    pub fn fetch_session(&self) -> Result<SessionResponse, ApiError> {
        self.get_json("/session", &[])
    }

    pub fn post_lock(&self) -> Result<LockResponse, ApiError> {
        let res = self.send(Method::POST, "/lock", &[], None, true)?;
        Self::parse_json(res)
    }

    pub fn post_logout(&self) -> Result<Value, ApiError> {
        let res = self.send(Method::POST, "/logout", &[], None, true)?;
        Self::parse_json(res)
    }

    pub fn fetch_crypto_params(&self, vault_id: &str) -> Result<SaltResponse, ApiError> {
        self.get_json("/get_crypto_params", &[("vault_id", vault_id.to_string())])
    }

    pub fn login(&self, vault_id: &str, vault_verifier: &str) -> Result<LoginResponse, ApiError> {
        self.post_json(
            "/auth",
            &[],
            &LoginRequest {
                vault_id: vault_id.to_string(),
                vault_verifier: vault_verifier.to_string(),
            },
        )
    }

    pub fn register(&self, request: &RegisterRequest) -> Result<RegisterResponse, ApiError> {
        self.post_json("/register", &[], request)
    }

    pub fn fetch_vault(&self) -> Result<VaultResponse, ApiError> {
        self.get_json("/get_vault", &[])
    }

    pub fn update_vault(
        &self,
        vault: &str,
        vaultiv: &str,
        version: i64,
    ) -> Result<UpdateVaultResponse, ApiError> {
        self.post_json(
            "/update_vault",
            &[],
            &UpdateVaultRequest {
                vault: vault.to_string(),
                vaultiv: vaultiv.to_string(),
                version,
            },
        )
    }

    pub fn rotate_vault_credential(
        &self,
        request: &RotateCredentialRequest,
    ) -> Result<RotateCredentialResponse, ApiError> {
        self.post_json("/vault/credential", &[], request)
    }

    pub fn list_vaults(&self) -> Result<Vec<VaultSummary>, ApiError> {
        let res: VaultListResponse = self.get_json("/vaults", &[])?;
        Ok(res.vaults)
    }

    pub fn start_extension_pairing(&self) -> Result<PairStartResponse, ApiError> {
        let res = self.send(Method::POST, "/pair/start", &[], None, true)?;
        Self::parse_json(res)
    }

    // --- Recovery ---------------------------------------------------------

    pub fn recovery_challenge(
        &self,
        vault_id: &str,
    ) -> Result<RecoveryChallengeResponse, ApiError> {
        self.post_json(
            "/recovery/challenge",
            &[],
            &RecoveryChallengeRequest {
                vault_id: vault_id.to_string(),
            },
        )
    }

    pub fn recovery_unlock(
        &self,
        vault_id: &str,
        selector: &str,
        proof: &str,
    ) -> Result<RecoveryUnlockResponse, ApiError> {
        self.post_json(
            "/recovery/unlock",
            &[],
            &RecoveryUnlockRequest {
                vault_id: vault_id.to_string(),
                selector: selector.to_string(),
                proof: proof.to_string(),
            },
        )
    }

    pub fn recovery_rewrap(
        &self,
        request: &RecoveryRewrapRequest,
    ) -> Result<RecoveryRewrapResponse, ApiError> {
        self.post_json("/recovery/rewrap", &[], request)
    }

    pub fn recovery_regenerate(
        &self,
        request: &RecoveryRegenerateRequest,
    ) -> Result<RecoveryRegenerateResponse, ApiError> {
        self.post_json("/recovery/regenerate", &[], request)
    }

    // --- Cloud ------------------------------------------------------------

    pub fn list_cloud_providers(&self) -> Result<Vec<CloudProviderInfo>, ApiError> {
        let res: CloudProvidersResponse = self.get_json("/cloud/providers", &[])?;
        Ok(res.providers)
    }

    pub fn list_cloud_credentials(&self) -> Result<Vec<CloudCredential>, ApiError> {
        let res: CloudCredentialsResponse = self.get_json("/cloud/credentials", &[])?;
        Ok(res.credentials)
    }

    pub fn get_cloud_status(&self) -> Result<CloudStatusResponse, ApiError> {
        self.get_json("/cloud/status", &[])
    }

    pub fn start_cloud_auth(&self, provider: &str) -> Result<AuthStartResponse, ApiError> {
        self.get_json("/cloud/auth/start", &[("provider", provider.to_string())])
    }

    pub fn list_cloud_vaults(&self) -> Result<Vec<VaultDescriptor>, ApiError> {
        let res: CloudVaultsResponse = self.get_json("/cloud/vaults", &[])?;
        Ok(res.vaults)
    }

    pub fn list_cloud_vaults_pending(&self, state: &str) -> Result<Vec<VaultDescriptor>, ApiError> {
        let res: CloudVaultsResponse =
            self.get_json("/cloud/vaults/pending", &[("state", state.to_string())])?;
        Ok(res.vaults)
    }

    pub fn read_cloud_vault_pending(
        &self,
        state: &str,
        file_id: &str,
    ) -> Result<CloudReadResponse, ApiError> {
        self.get_json(
            "/cloud/vaults/pending/read",
            &[
                ("state", state.to_string()),
                ("file_id", file_id.to_string()),
            ],
        )
    }

    pub fn read_cloud_vault(&self, file_id: &str) -> Result<CloudReadResponse, ApiError> {
        self.get_json("/cloud/vaults/read", &[("file_id", file_id.to_string())])
    }

    pub fn link_pending_cloud_token(&self, state: &str) -> Result<Value, ApiError> {
        self.post_json(
            "/cloud/link-pending",
            &[],
            &serde_json::json!({ "state": state }),
        )
    }

    pub fn persist_cloud_binding(
        &self,
        vault_id: &str,
        provider: &str,
        remote_file_id: Option<&str>,
    ) -> Result<Value, ApiError> {
        let mut body = serde_json::json!({ "vault_id": vault_id });
        if let Some(file_id) = remote_file_id {
            body["remote_file_id"] = Value::String(file_id.to_string());
        }
        self.post_json(
            "/cloud/binding",
            &[("provider", provider.to_string())],
            &body,
        )
    }

    pub fn get_cloud_binding(&self, vault_id: &str) -> Result<Option<CloudBinding>, ApiError> {
        let res = self.send(
            Method::GET,
            "/cloud/binding",
            &[("vault_id", vault_id.to_string())],
            None,
            true,
        )?;
        if res.status == 404 {
            return Ok(None);
        }
        Self::parse_json(res).map(Some)
    }

    pub fn mirror_cloud_vault(&self) -> Result<MirrorResponse, ApiError> {
        let res = self.send(Method::POST, "/cloud/vaults/mirror", &[], None, true)?;
        Self::parse_json(res)
    }

    pub fn disconnect_cloud(&self) -> Result<Value, ApiError> {
        let res = self.send(Method::POST, "/cloud/disconnect", &[], None, true)?;
        Self::parse_json(res)
    }

    // --- Favicon proxy ----------------------------------------------------

    /// Fetches an icon via `/api/favicon?u=…`. Deliberately does not trigger
    /// session teardown on 401 (mirrors the web's dedicated `iconHttp`).
    pub fn fetch_favicon(&self, icon_url: &str) -> Result<(String, Vec<u8>), ApiError> {
        let res = self.send(
            Method::GET,
            "/favicon",
            &[("u", icon_url.to_string())],
            None,
            false,
        )?;
        if !(200..300).contains(&res.status) {
            return Err(Self::error_from(res.status, &res.body));
        }
        let content_type = res
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
            .filter(|s| s.starts_with("image/"))
            .unwrap_or_else(|| "image/png".to_string());
        if res.body.is_empty() || res.body.len() > 256 * 1024 {
            return Err(ApiError::network("Icon too large or empty"));
        }
        Ok((content_type, res.body))
    }
}

// --- Wire types -------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct RegisterRequest {
    pub vault_id: String,
    pub vault_verifier: String,
    pub salt: String,
    pub kdf: KdfParams,
    pub vaultiv: String,
    pub vault: String,
    pub crypto_version: i32,
    pub vault_key_wrap: String,
    pub vault_key_wrap_iv: String,
    pub recovery_verifier: String,
    pub recovery_salt: String,
    pub recovery_wrap: String,
    pub recovery_wrap_iv: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RegisterResponse {
    pub vault_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LoginRequest {
    pub vault_id: String,
    pub vault_verifier: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LoginResponse {
    pub vault_id: String,
    pub salt: String,
    pub kdf: KdfParams,
    pub crypto_version: i32,
    #[serde(default)]
    pub credential_version: i64,
    pub vault_key_wrap: Option<String>,
    pub vault_key_wrap_iv: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SessionResponse {
    #[serde(default)]
    pub authenticated: bool,
    pub vault_id: String,
    pub crypto_version: i32,
    #[serde(default)]
    pub lock_epoch: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LockResponse {
    #[serde(default)]
    pub lock_epoch: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SaltResponse {
    pub salt: String,
    pub kdf: KdfParams,
    #[serde(default)]
    pub recovery_salt: Option<String>,
    #[serde(default)]
    pub has_recovery: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VaultResponse {
    pub vault: VaultInner,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VaultInner {
    pub vault: String,
    pub vaultiv: String,
    pub kdf: KdfParams,
    pub version: i64,
    pub crypto_version: i32,
    #[serde(default)]
    pub credential_version: i64,
    pub vault_key_wrap: Option<String>,
    pub vault_key_wrap_iv: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateVaultRequest {
    pub vault: String,
    pub vaultiv: String,
    pub version: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateVaultResponse {
    pub vault: String,
    pub vaultiv: String,
    pub kdf: KdfParams,
    pub version: i64,
    pub crypto_version: i32,
    pub vault_key_wrap: Option<String>,
    pub vault_key_wrap_iv: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VaultSummary {
    pub vault_id: String,
    pub version: i64,
    pub crypto_version: i32,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
struct VaultListResponse {
    vaults: Vec<VaultSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RotateCredentialRequest {
    pub current_vault_verifier: String,
    pub credential_version: i64,
    pub new_salt: String,
    pub new_kdf: KdfParams,
    pub new_vault_verifier: String,
    pub new_vault_key_wrap: String,
    pub new_vault_key_wrap_iv: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RotateCredentialResponse {
    #[serde(default)]
    pub vault_id: String,
    #[serde(default)]
    pub credential_version: i64,
    #[serde(default)]
    pub lock_epoch: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PairStartResponse {
    pub code: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveryChallengeRequest {
    pub vault_id: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RecoveryChallengeResponse {
    pub selector: String,
    pub challenge: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveryUnlockRequest {
    pub vault_id: String,
    pub selector: String,
    pub proof: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RecoveryUnlockResponse {
    pub recovery_wrap: String,
    pub recovery_wrap_iv: String,
    pub credential_version: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveryRewrapRequest {
    pub vault_id: String,
    pub selector: String,
    pub proof: String,
    pub credential_version: i64,
    pub new_salt: String,
    pub new_kdf: KdfParams,
    pub new_vault_verifier: String,
    pub new_vault_key_wrap: String,
    pub new_vault_key_wrap_iv: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RecoveryRewrapResponse {
    #[serde(default)]
    pub vault_id: String,
    #[serde(default)]
    pub crypto_version: i32,
    #[serde(default)]
    pub lock_epoch: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveryRegenerateRequest {
    pub vault_id: String,
    pub selector: String,
    pub proof: String,
    pub new_recovery_verifier: String,
    pub new_recovery_salt: String,
    pub new_recovery_wrap: String,
    pub new_recovery_wrap_iv: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RecoveryRegenerateResponse {
    #[serde(default)]
    pub rotated: bool,
}

// --- Cloud wire types -------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
pub struct CloudProviderInfo {
    pub kind: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Clone, Debug, Deserialize)]
struct CloudProvidersResponse {
    providers: Vec<CloudProviderInfo>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CloudCredential {
    pub kind: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct CloudCredentialsResponse {
    credentials: Vec<CloudCredential>,
}

#[derive(Clone, Debug, Deserialize, Default)]
pub struct CloudStatusResponse {
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub provider_account_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AuthStartResponse {
    pub auth_url: String,
    pub state: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VaultDescriptor {
    pub vault_id: String,
    pub file_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub modified_time: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub head_revision_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct CloudVaultsResponse {
    vaults: Vec<VaultDescriptor>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CloudReadResponse {
    pub package: String,
    #[serde(default)]
    pub remote_revision: String,
    #[serde(default)]
    pub file_id: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CloudBinding {
    #[serde(default)]
    pub vault_id: String,
    #[serde(default)]
    pub provider_kind: String,
    #[serde(default)]
    pub provider_account_id: Option<String>,
    #[serde(default)]
    pub remote_file_id: Option<String>,
    #[serde(default)]
    pub remote_revision: Option<String>,
    #[serde(default)]
    pub sync_status: String,
    #[serde(default)]
    pub vault_version: i64,
    #[serde(default)]
    pub mirrored_vault_version: Option<i64>,
    #[serde(default)]
    pub versions_behind: i64,
    #[serde(default)]
    pub binding_generation: i64,
    #[serde(default)]
    pub last_mirrored_at: Option<String>,
    #[serde(default)]
    pub last_mirror_error: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Clone, Debug, Deserialize, Default)]
pub struct MirrorResult {
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub vault_version: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MirrorResponse {
    pub mirror: MirrorResult,
    #[serde(default)]
    pub binding: Option<CloudBinding>,
}
