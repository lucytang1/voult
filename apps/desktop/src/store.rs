//! Desktop-local persistence.
//!
//! Mirrors the web client's storage layout with native equivalents:
//!  - `localStorage` metadata (selection, lock record, activity, names, autolock
//!    settings, KDF target, session cookie) → `state.json` (0600)
//!  - IndexedDB device key + envelope, per vault → `vaults/<id>/device.json`
//!  - OPFS SQLite intent log + client_state, per vault → `vaults/<id>/intents.sqlite`
//!  - IndexedDB favicon cache, per vault → `vaults/<id>/favicons.json`

use crate::crypto::{
    KDF_LADDER_VERSION, KdfParams, b64, calibrate_kdf, default_kdf, is_known_kdf, random_bytes,
    uuid_v4,
};
use crate::merge::PendingIntent;
use crate::model::is_valid_uuid;
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const AUTOLOCK_NEVER: u32 = 0;
pub const DEFAULT_WEB_AUTOLOCK_MINUTES: u32 = 15;
pub const DEFAULT_EXTENSION_AUTOLOCK_MINUTES: u32 = 5;
pub const MAX_AUTOLOCK_MINUTES: u32 = 240;
pub const AUTOLOCK_CHOICES: [(&str, u32); 7] = [
    ("Never", 0),
    ("1 min", 1),
    ("5 min", 5),
    ("10 min", 10),
    ("15 min", 15),
    ("30 min", 30),
    ("1 hour", 60),
];

pub fn describe_autolock(minutes: u32) -> String {
    if minutes == 0 {
        "Never".to_string()
    } else if minutes == 60 {
        "1 hour".to_string()
    } else if minutes == 1 {
        "1 minute".to_string()
    } else {
        format!("{minutes} minutes")
    }
}

/// Base data directory. `VOULT_DESKTOP_DATA_DIR` overrides for tests/CI.
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VOULT_DESKTOP_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let base = dirs::data_dir().unwrap_or_else(|| std::env::temp_dir());
    base.join("Voult").join("desktop")
}

pub fn downloads_dir() -> PathBuf {
    dirs::download_dir().unwrap_or_else(data_dir)
}

#[cfg(unix)]
fn set_private_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if fs::metadata(path).is_ok() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("Could not create {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockRecord {
    pub vault_id: String,
    /// manual | autolock | peer
    pub reason: String,
    pub locked_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedKdfTarget {
    pub ladder_version: u32,
    pub kdf: KdfParams,
    pub measured_ms: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(default)]
    pub selected_vault: Option<String>,
    #[serde(default)]
    pub lock_record: Option<LockRecord>,
    #[serde(default)]
    pub autolock_web_minutes: Option<u32>,
    #[serde(default)]
    pub extension_autolock_minutes: Option<u32>,
    #[serde(default)]
    pub kdf_target: Option<CachedKdfTarget>,
    #[serde(default)]
    pub vault_names: HashMap<String, String>,
    #[serde(default)]
    pub pending_vault_names: HashMap<String, String>,
    #[serde(default)]
    pub last_activity: HashMap<String, u64>,
    #[serde(default)]
    pub session_cookie: Option<String>,
    #[serde(default)]
    pub lock_policy_version: Option<u32>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct LocalStore {
    root: PathBuf,
    state: Mutex<PersistedState>,
}

impl LocalStore {
    pub fn open() -> Arc<Self> {
        Self::open_at(data_dir())
    }

    pub fn open_at(root: PathBuf) -> Arc<Self> {
        let _ = ensure_dir(&root);
        let state_path = root.join("state.json");
        let state = fs::read_to_string(&state_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<PersistedState>(&raw).ok())
            .unwrap_or_default();
        Arc::new(Self {
            root,
            state: Mutex::new(state),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    fn save_locked(&self, state: &PersistedState) {
        let path = self.state_path();
        if let Ok(json) = serde_json::to_string_pretty(state) {
            let tmp = self.root.join("state.json.tmp");
            if fs::write(&tmp, json).is_ok() {
                #[cfg(unix)]
                set_private_perms(&tmp);
                let _ = fs::rename(&tmp, &path);
                #[cfg(unix)]
                set_private_perms(&path);
            }
        }
    }

    pub fn read<R>(&self, f: impl FnOnce(&PersistedState) -> R) -> R {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&guard)
    }

    pub fn update<R>(&self, f: impl FnOnce(&mut PersistedState) -> R) -> R {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let out = f(&mut guard);
        let snapshot = guard.clone();
        drop(guard);
        self.save_locked(&snapshot);
        out
    }

    // --- Selection / lock record ------------------------------------------

    pub fn read_selected_vault_id(&self) -> Option<String> {
        self.read(|s| s.selected_vault.clone().filter(|v| !v.is_empty()))
    }

    pub fn persist_selected_vault_id(&self, vault_id: &str) {
        self.update(|s| s.selected_vault = Some(vault_id.to_string()));
    }

    pub fn clear_selected_vault_id(&self) {
        self.update(|s| s.selected_vault = None);
    }

    pub fn read_lock_record(&self) -> Option<LockRecord> {
        self.read(|s| s.lock_record.clone())
    }

    /// Returns the lock record only when it names the expected vault; a stale
    /// record for another vault is discarded.
    pub fn read_lock_record_for(&self, expected_vault_id: Option<&str>) -> Option<LockRecord> {
        let record = self.read_lock_record()?;
        if let Some(expected) = expected_vault_id {
            if record.vault_id != expected {
                self.clear_lock_record();
                return None;
            }
        }
        Some(record)
    }

    pub fn persist_lock_record(&self, record: LockRecord) {
        self.update(|s| s.lock_record = Some(record));
    }

    pub fn clear_lock_record(&self) {
        self.update(|s| s.lock_record = None);
    }

    /// One-time migration dropping legacy `peer` records (matches web policy v2).
    pub fn migrate_lock_policy(&self) {
        let needs = self.read(|s| s.lock_policy_version != Some(2));
        if !needs {
            return;
        }
        if self
            .read_lock_record()
            .map(|r| r.reason == "peer")
            .unwrap_or(false)
        {
            self.clear_lock_record();
        }
        self.update(|s| s.lock_policy_version = Some(2));
    }

    // --- Idle activity ----------------------------------------------------

    pub fn read_last_activity(&self, vault_id: &str) -> Option<u64> {
        let raw = self.read(|s| s.last_activity.get(vault_id).copied())?;
        // Reject corrupt/far-future timestamps (mirrors web validation).
        if raw == 0 || raw > now_ms() + 60_000 {
            None
        } else {
            Some(raw)
        }
    }

    pub fn persist_last_activity(&self, vault_id: &str, at: u64) {
        self.update(|s| {
            s.last_activity.insert(vault_id.to_string(), at);
        });
    }

    pub fn clear_last_activity(&self, vault_id: &str) {
        self.update(|s| {
            s.last_activity.remove(vault_id);
        });
    }

    // --- Autolock settings ------------------------------------------------

    pub fn web_autolock_minutes(&self) -> u32 {
        self.read(|s| s.autolock_web_minutes)
            .unwrap_or(DEFAULT_WEB_AUTOLOCK_MINUTES)
            .min(MAX_AUTOLOCK_MINUTES)
    }

    pub fn set_web_autolock_minutes(&self, minutes: u32) {
        let clamped = minutes.min(MAX_AUTOLOCK_MINUTES);
        self.update(|s| s.autolock_web_minutes = Some(clamped));
    }

    pub fn extension_autolock_minutes(&self) -> u32 {
        self.read(|s| s.extension_autolock_minutes)
            .unwrap_or(DEFAULT_EXTENSION_AUTOLOCK_MINUTES)
            .min(MAX_AUTOLOCK_MINUTES)
    }

    // --- Vault display names ---------------------------------------------

    pub fn read_cached_vault_name(&self, vault_id: &str) -> Option<String> {
        let raw = self.read(|s| s.vault_names.get(vault_id).cloned())?;
        normalize_vault_name_opt(&raw)
    }

    pub fn cache_vault_name(&self, vault_id: &str, name: &str) {
        if let Some(normalized) = normalize_vault_name_opt(name) {
            self.update(|s| {
                s.vault_names.insert(vault_id.to_string(), normalized);
            });
        }
    }

    pub fn set_pending_vault_name(&self, vault_id: &str, name: &str) {
        if let Some(normalized) = normalize_vault_name_opt(name) {
            self.update(|s| {
                s.pending_vault_names
                    .insert(vault_id.to_string(), normalized);
            });
        }
    }

    pub fn read_pending_vault_name(&self, vault_id: &str) -> Option<String> {
        let raw = self.read(|s| s.pending_vault_names.get(vault_id).cloned())?;
        normalize_vault_name_opt(&raw)
    }

    pub fn clear_pending_vault_name(&self, vault_id: &str) {
        self.update(|s| {
            s.pending_vault_names.remove(vault_id);
        });
    }

    pub fn display_vault_name(&self, vault_id: Option<&str>, doc_name: Option<&str>) -> String {
        let Some(vault_id) = vault_id else {
            return "Vault".to_string();
        };
        if let Some(pending) = self.read_pending_vault_name(vault_id) {
            return pending;
        }
        if let Some(name) = doc_name.map(str::trim).filter(|n| !n.is_empty()) {
            return name.to_string();
        }
        if let Some(cached) = self.read_cached_vault_name(vault_id) {
            return cached;
        }
        let short: String = vault_id.chars().take(8).collect();
        format!("Vault {short}…")
    }

    pub fn has_known_vault_name(&self, vault_id: &str) -> bool {
        self.read_pending_vault_name(vault_id).is_some()
            || self.read_cached_vault_name(vault_id).is_some()
    }

    // --- Session cookie ---------------------------------------------------

    pub fn session_cookie(&self) -> Option<String> {
        self.read(|s| s.session_cookie.clone())
            .filter(|v| !v.is_empty())
    }

    pub fn set_session_cookie(&self, cookie: Option<String>) {
        self.update(|s| s.session_cookie = cookie);
    }

    // --- KDF calibration target ------------------------------------------

    pub fn cached_kdf_target(&self) -> Option<KdfParams> {
        self.read(|s| s.kdf_target.clone()).and_then(|cached| {
            if cached.ladder_version != KDF_LADDER_VERSION || !is_known_kdf(&cached.kdf) {
                None
            } else {
                Some(cached.kdf)
            }
        })
    }

    pub fn set_kdf_target(&self, kdf: KdfParams, measured_ms: f64) {
        self.update(|s| {
            s.kdf_target = Some(CachedKdfTarget {
                ladder_version: KDF_LADDER_VERSION,
                kdf,
                measured_ms,
            });
        });
    }

    pub fn ensure_kdf_target(&self) -> KdfParams {
        if let Some(cached) = self.cached_kdf_target() {
            return cached;
        }
        match std::panic::catch_unwind(|| calibrate_kdf(700)) {
            Ok((kdf, measured_ms)) => {
                self.set_kdf_target(kdf.clone(), measured_ms);
                kdf
            }
            Err(_) => default_kdf(),
        }
    }
}

fn normalize_vault_name_opt(input: &str) -> Option<String> {
    crate::model::normalize_vault_name(input)
}

// --- Device key + envelope (per vault) --------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceKeyRecord {
    pub device_id: String,
    /// Base64 raw 256-bit device key. Unlike the browser's non-extractable
    /// CryptoKey, the desktop file is the key's home; device.json is 0600.
    pub key_b64: String,
    pub key_version: u32,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceEnvelopeRecord {
    pub device_id: String,
    pub wrapped_vault_key: String,
    pub wrapped_vault_key_iv: String,
    pub crypto_version: i32,
    pub updated_at: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DeviceFile {
    #[serde(default)]
    key: Option<DeviceKeyRecord>,
    #[serde(default)]
    envelope: Option<DeviceEnvelopeRecord>,
}

pub fn vault_dir(vault_id: &str) -> Result<PathBuf, String> {
    if !is_valid_uuid(vault_id) {
        return Err("Refusing to use an invalid vault id".to_string());
    }
    let dir = data_dir().join("vaults").join(vault_id);
    ensure_dir(&dir)?;
    Ok(dir)
}

fn read_device_file(vault_id: &str) -> DeviceFile {
    vault_dir(vault_id)
        .ok()
        .and_then(|dir| fs::read_to_string(dir.join("device.json")).ok())
        .and_then(|raw| serde_json::from_str::<DeviceFile>(&raw).ok())
        .unwrap_or_default()
}

fn write_device_file(vault_id: &str, file: &DeviceFile) -> Result<(), String> {
    let dir = vault_dir(vault_id)?;
    let path = dir.join("device.json");
    let tmp = dir.join("device.json.tmp");
    let json = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
    fs::write(&tmp, json).map_err(|e| format!("Could not save device secrets: {e}"))?;
    #[cfg(unix)]
    set_private_perms(&tmp);
    fs::rename(&tmp, &path).map_err(|e| format!("Could not save device secrets: {e}"))?;
    #[cfg(unix)]
    set_private_perms(&path);
    Ok(())
}

pub fn get_device_key(vault_id: &str) -> Option<DeviceKeyRecord> {
    read_device_file(vault_id).key
}

pub fn get_or_create_device_key(vault_id: &str) -> Result<DeviceKeyRecord, String> {
    let mut file = read_device_file(vault_id);
    if let Some(key) = &file.key {
        if !key.device_id.is_empty()
            && crate::crypto::from_b64(&key.key_b64)
                .map(|b| b.len() == 32)
                .unwrap_or(false)
        {
            return Ok(key.clone());
        }
    }
    let record = DeviceKeyRecord {
        device_id: uuid_v4(),
        key_b64: b64(&random_bytes::<32>()),
        key_version: 1,
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    file.key = Some(record.clone());
    write_device_file(vault_id, &file)?;
    Ok(record)
}

pub fn get_device_envelope(vault_id: &str) -> Option<DeviceEnvelopeRecord> {
    read_device_file(vault_id).envelope
}

pub fn save_device_envelope(vault_id: &str, record: DeviceEnvelopeRecord) -> Result<(), String> {
    let mut file = read_device_file(vault_id);
    let mut record = record;
    record.updated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    file.envelope = Some(record);
    write_device_file(vault_id, &file)
}

/// Deletes this vault's local device key and envelope (Forget this device).
pub fn delete_device_key(vault_id: &str) -> Result<(), String> {
    if !is_valid_uuid(vault_id) {
        return Ok(());
    }
    let dir = data_dir().join("vaults").join(vault_id);
    match fs::remove_file(dir.join("device.json")) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to delete device secrets: {e}")),
    }
}

pub fn has_device_material(vault_id: &str) -> bool {
    let Some(key) = get_device_key(vault_id) else {
        return false;
    };
    let Some(envelope) = get_device_envelope(vault_id) else {
        return false;
    };
    envelope.device_id == key.device_id
}

// --- Per-vault SQLite intent log + client_state -----------------------------

fn open_vault_db(vault_id: &str) -> Result<Connection, String> {
    if !is_valid_uuid(vault_id) {
        return Err("Refusing to open SQLite without a valid vault id".to_string());
    }
    let dir = vault_dir(vault_id)?;
    let conn = Connection::open(dir.join("intents.sqlite"))
        .map_err(|e| format!("Could not open vault database: {e}"))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS intent (
             id TEXT PRIMARY KEY,
             operation TEXT NOT NULL,
             payload TEXT NOT NULL,
             payload_iv TEXT NOT NULL,
             device_id TEXT NOT NULL,
             base_version INTEGER,
             created_at INTEGER NOT NULL,
             synced INTEGER DEFAULT 0,
             error TEXT
         );
         CREATE TABLE IF NOT EXISTS client_state (
             key TEXT PRIMARY KEY,
             value TEXT
         );",
    )
    .map_err(|e| format!("Could not migrate vault database: {e}"))?;
    Ok(conn)
}

#[cfg(unix)]
fn set_db_perms(vault_id: &str) {
    if let Ok(dir) = vault_dir(vault_id) {
        for name in ["intents.sqlite", "intents.sqlite-wal", "intents.sqlite-shm"] {
            set_private_perms(&dir.join(name));
        }
    }
}

/// Ensures the per-vault database exists and has its schema.
pub fn init_vault_db(vault_id: &str) -> Result<(), String> {
    let _ = open_vault_db(vault_id)?;
    #[cfg(unix)]
    set_db_perms(vault_id);
    Ok(())
}

pub fn create_intent(
    vault_id: &str,
    operation: &str,
    payload_b64: &str,
    payload_iv_b64: &str,
    device_id: &str,
    base_version: Option<i64>,
) -> Result<(), String> {
    let conn = open_vault_db(vault_id)?;
    let id = uuid_v4();
    let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    conn.execute(
        "INSERT INTO intent (id, operation, payload, payload_iv, device_id, base_version, created_at, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
        params![
            id,
            operation,
            payload_b64,
            payload_iv_b64,
            device_id,
            base_version,
            created_at
        ],
    )
    .map_err(|e| format!("Could not write intent: {e}"))?;
    #[cfg(unix)]
    set_db_perms(vault_id);
    Ok(())
}

pub fn fetch_pending_intents(vault_id: &str) -> Result<Vec<PendingIntent>, String> {
    let conn = open_vault_db(vault_id)?;
    let mut stmt = conn
        .prepare(
            "SELECT id, operation, payload, payload_iv, device_id, base_version, created_at, synced, error
             FROM intent WHERE synced = 0 AND error IS NULL ORDER BY created_at ASC",
        )
        .map_err(|e| format!("Could not read intents: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(PendingIntent {
                id: row.get(0)?,
                operation: row.get(1)?,
                payload: row.get(2)?,
                payload_iv: row.get(3)?,
                device_id: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                base_version: row.get::<_, Option<i64>>(5)?,
                created_at: row.get::<_, String>(6)?,
                synced: row.get::<_, Option<i64>>(7)?.unwrap_or(0),
                error: row.get(8)?,
            })
        })
        .map_err(|e| format!("Could not read intents: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        if let Ok(intent) = row {
            out.push(intent);
        }
    }
    Ok(out)
}

pub fn mark_intents_synced(vault_id: &str, ids: &[String]) -> Result<(), String> {
    if ids.is_empty() {
        return Ok(());
    }
    let conn = open_vault_db(vault_id)?;
    for id in ids {
        conn.execute("UPDATE intent SET synced = 1 WHERE id = ?1", params![id])
            .map_err(|e| format!("Could not mark intent synced: {e}"))?;
    }
    Ok(())
}

pub fn mark_intent_error(vault_id: &str, id: &str, error: &str) -> Result<(), String> {
    let conn = open_vault_db(vault_id)?;
    conn.execute(
        "UPDATE intent SET error = ?1 WHERE id = ?2",
        params![error, id],
    )
    .map_err(|e| format!("Could not quarantine intent: {e}"))?;
    Ok(())
}

pub fn upsert_vault_version(vault_id: &str, version: i64) -> Result<(), String> {
    let conn = open_vault_db(vault_id)?;
    conn.execute(
        "INSERT OR REPLACE INTO client_state (key, value) VALUES ('vault_version', ?1)",
        params![version.to_string()],
    )
    .map_err(|e| format!("Could not persist vault version: {e}"))?;
    Ok(())
}

pub fn get_local_vault_version(vault_id: &str) -> Option<i64> {
    let conn = open_vault_db(vault_id).ok()?;
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM client_state WHERE key = 'vault_version'",
            [],
            |row| row.get(0),
        )
        .ok();
    raw?.parse::<i64>().ok()
}

pub fn upsert_vault_id_state(vault_id: &str) -> Result<(), String> {
    let conn = open_vault_db(vault_id)?;
    conn.execute(
        "INSERT OR REPLACE INTO client_state (key, value) VALUES ('vault_id', ?1)",
        params![vault_id],
    )
    .map_err(|e| format!("Could not persist vault id: {e}"))?;
    Ok(())
}

// --- Favicon cache (per vault) ---------------------------------------------

const FAVICON_TTL_HIT_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const FAVICON_TTL_MISS_MS: u64 = 6 * 60 * 60 * 1000;
const FAVICON_MAX_ENTRIES: usize = 1000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaviconRecord {
    pub content_type: String,
    pub data_b64: String,
    pub fetched_at: u64,
    pub failed: bool,
}

pub fn favicon_is_fresh(record: &FaviconRecord) -> bool {
    let ttl = if record.failed {
        FAVICON_TTL_MISS_MS
    } else {
        FAVICON_TTL_HIT_MS
    };
    now_ms().saturating_sub(record.fetched_at) < ttl
}

pub fn load_favicons(vault_id: &str) -> HashMap<String, FaviconRecord> {
    let Ok(dir) = vault_dir(vault_id) else {
        return HashMap::new();
    };
    let mut map: HashMap<String, FaviconRecord> = fs::read_to_string(dir.join("favicons.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let before = map.len();
    map.retain(|_, record| favicon_is_fresh(record));
    if map.len() > FAVICON_MAX_ENTRIES {
        let mut entries: Vec<(String, u64)> = map
            .iter()
            .map(|(url, rec)| (url.clone(), rec.fetched_at))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1));
        let keep: std::collections::HashSet<String> = entries
            .into_iter()
            .take(FAVICON_MAX_ENTRIES)
            .map(|(u, _)| u)
            .collect();
        map.retain(|url, _| keep.contains(url));
    }
    if map.len() != before {
        let _ = save_favicons(vault_id, &map);
    }
    map
}

pub fn save_favicons(vault_id: &str, map: &HashMap<String, FaviconRecord>) -> Result<(), String> {
    let dir = vault_dir(vault_id)?;
    let json = serde_json::to_string(map).map_err(|e| e.to_string())?;
    let tmp = dir.join("favicons.json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Could not save favicons: {e}"))?;
    fs::rename(&tmp, dir.join("favicons.json"))
        .map_err(|e| format!("Could not save favicons: {e}"))?;
    Ok(())
}

pub fn delete_vault_favicons(vault_id: &str) {
    if let Ok(dir) = vault_dir(vault_id) {
        let _ = fs::remove_file(dir.join("favicons.json"));
    }
}

pub fn forget_vault_favicons(vault_id: &str) {
    // Memory cache lives in the app; disk records stay namespaced.
    let _ = vault_id;
}

// --- Recovery file output ---------------------------------------------------

/// Writes a recovery PDF into Downloads without ever overwriting a previous
/// kit. Returns the saved file's final name for the "Saved as …" line.
pub fn save_recovery_pdf(bytes: &[u8]) -> Result<String, String> {
    let dir = downloads_dir();
    ensure_dir(&dir)?;
    let base = crate::recovery_pdf::recovery_pdf_file_name("");
    let mut candidate = dir.join(&base);
    if candidate.exists() {
        let stem = "voult-recovery-kit";
        let mut n = 2;
        loop {
            candidate = dir.join(format!("{stem}-{n}.pdf"));
            if !candidate.exists() {
                break;
            }
            n += 1;
        }
    }
    fs::write(&candidate, bytes).map_err(|e| format!("Could not save recovery file: {e}"))?;
    #[cfg(unix)]
    set_private_perms(&candidate);
    Ok(candidate
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or(base))
}

pub fn read_file_bytes(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("Could not read file: {e}"))
}
