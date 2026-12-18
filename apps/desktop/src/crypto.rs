//! Zero-knowledge crypto primitives, ported one-for-one from
//! `packages/vault-core/src/{crypto,kdf}.ts`.
//!
//! Wire compatibility is load-bearing: values produced here must unwrap in the
//! web app and extension, and vice versa. Every derivation keeps the exact
//! labels, HKDF info strings, byte lengths, and AES-GCM AAD conventions used by
//! `@voult/vault-core`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::Instant;

/// Version 2: Argon2id → HKDF (auth / vault-wrap-v2) → random vault key.
pub const CRYPTO_VERSION: i32 = 2;
pub const KDF_LADDER_VERSION: u32 = 1;
pub const KDF_SALT_BYTES: usize = 16;
pub const KDF_DK_LEN: usize = 32;
pub const DEFAULT_KDF_BUDGET_MS: u64 = 700;

const HKDF_INFO_AUTH: &str = "auth";
const HKDF_INFO_VAULT_WRAP: &str = "vault-wrap-v2";

pub const RECOVERY_SECRET_BYTES: usize = 20;
pub const RECOVERY_KEY_CHARS: usize = 32;
pub const RECOVERY_WRAP_INFO: &str = "recovery-wrap-v2";
pub const RECOVERY_VERIFY_LABEL: &str = "recovery-verify-v1";
pub const RECOVERY_PROOF_LABEL: &str = "recovery-proof-v1";

/// The self-describing Argon2id profile stored as canonical JSON in
/// `vault.kdf` and served by `GET /get_crypto_params`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub algorithm: String,
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub fn argon2id(memory_kib: u32, time_cost: u32, parallelism: u32) -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            memory_kib,
            time_cost,
            parallelism,
        }
    }
}

/// Append-only ladder, cheapest first. Must stay in lockstep with vault-core.
pub fn kdf_ladder() -> Vec<KdfParams> {
    vec![
        KdfParams::argon2id(19_456, 2, 1),
        KdfParams::argon2id(32_768, 3, 1),
        KdfParams::argon2id(65_536, 3, 1),
    ]
}

/// OWASP minimum; never go below it.
pub fn kdf_floor() -> KdfParams {
    kdf_ladder().remove(0)
}

/// Used only when calibration has not run yet.
pub fn default_kdf() -> KdfParams {
    kdf_ladder().remove(1)
}

/// Structural check only; see [`is_known_kdf`] for the ladder gate.
pub fn is_kdf_params_value(value: &serde_json::Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    let Some(algorithm) = obj.get("algorithm").and_then(|v| v.as_str()) else {
        return false;
    };
    if algorithm != "argon2id" {
        return false;
    }
    let int_positive = |key: &str| {
        obj.get(key)
            .and_then(|v| v.as_u64())
            .map(|n| n > 0 && n <= u32::MAX as u64)
            .unwrap_or(false)
    };
    int_positive("memory_kib") && int_positive("time_cost") && int_positive("parallelism")
}

pub fn same_kdf(a: &KdfParams, b: &KdfParams) -> bool {
    a.algorithm == b.algorithm
        && a.memory_kib == b.memory_kib
        && a.time_cost == b.time_cost
        && a.parallelism == b.parallelism
}

/// True only for the exact published tuples.
pub fn is_known_kdf(kdf: &KdfParams) -> bool {
    if kdf.algorithm != "argon2id"
        || kdf.memory_kib == 0
        || kdf.time_cost == 0
        || kdf.parallelism == 0
    {
        return false;
    }
    kdf_ladder().iter().any(|rung| same_kdf(rung, kdf))
}

pub fn kdf_equals(a: &KdfParams, b: &KdfParams) -> bool {
    same_kdf(a, b)
}

/// 1-based position on the ladder, or 0 for anything unknown.
pub fn kdf_rank(kdf: &KdfParams) -> usize {
    if !is_known_kdf(kdf) {
        return 0;
    }
    kdf_ladder()
        .iter()
        .position(|rung| same_kdf(rung, kdf))
        .map(|idx| idx + 1)
        .unwrap_or(0)
}

/// Human-readable label for UI and logs. Contains no secret material.
pub fn describe_kdf(kdf: &KdfParams) -> String {
    if kdf.algorithm != "argon2id" {
        return "Unknown protection".to_string();
    }
    let memory_mb = (kdf.memory_kib as f64 / 1024.0).round() as u32;
    format!(
        "Argon2id · {} MB · {} pass{}",
        memory_mb,
        kdf.time_cost,
        if kdf.time_cost == 1 { "" } else { "es" }
    )
}

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn from_b64(input: &str) -> Result<Vec<u8>, String> {
    B64.decode(input)
        .map_err(|_| "Invalid base64 input".to_string())
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

pub fn new_salt_b64() -> String {
    b64(&random_bytes::<KDF_SALT_BYTES>())
}

pub fn uuid_v4() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Generates a random 256-bit vault key.
pub fn generate_vault_key_raw() -> [u8; 32] {
    random_bytes::<32>()
}

fn hkdf_expand(ikm: &[u8], info: &str, len: usize, salt: &[u8]) -> Result<Vec<u8>, String> {
    let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let mut out = vec![0u8; len];
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| "HKDF expand failed".to_string())?;
    Ok(out)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Derives the 256-bit Argon2id password root. Rejects off-ladder profiles
/// before allocating memory, so a hostile server cannot request gigabytes.
pub fn derive_password_root(
    password: &str,
    salt_b64: &str,
    kdf: &KdfParams,
) -> Result<[u8; 32], String> {
    if !is_known_kdf(kdf) {
        return Err(format!("Unknown KDF profile: {kdf:?}"));
    }
    let salt = from_b64(salt_b64)?;
    if salt.len() != KDF_SALT_BYTES {
        return Err(format!(
            "KDF salt must be {} bytes, got {}.",
            KDF_SALT_BYTES,
            salt.len()
        ));
    }
    let params = Params::new(
        kdf.memory_kib,
        kdf.time_cost,
        kdf.parallelism,
        Some(KDF_DK_LEN),
    )
    .map_err(|e| format!("Invalid KDF parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KDF_DK_LEN];
    // UTF-8 password bytes, no normalization — matching the JS implementation.
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|e| format!("Argon2id derivation failed: {e}"))?;
    Ok(out)
}

/// One Argon2 run yields both the auth verifier and the password wrapping key.
#[derive(Clone)]
pub struct DerivedPasswordKeys {
    pub vault_verifier: String,
    pub wrapping_key: [u8; 32],
}

pub fn derive_password_keys(
    password: &str,
    salt_b64: &str,
    kdf: &KdfParams,
) -> Result<DerivedPasswordKeys, String> {
    let root = derive_password_root(password, salt_b64, kdf)?;
    let auth_raw = hkdf_expand(&root, HKDF_INFO_AUTH, 32, &[])?;
    let wrap_raw = hkdf_expand(&root, HKDF_INFO_VAULT_WRAP, 32, &[])?;
    let verifier = hmac_sha256(&auth_raw, b"auth-v1||static");
    let mut wrapping_key = [0u8; 32];
    wrapping_key.copy_from_slice(&wrap_raw);
    Ok(DerivedPasswordKeys {
        vault_verifier: b64(&verifier),
        wrapping_key,
    })
}

pub fn encrypt_bytes(plain: &[u8], key: &[u8; 32]) -> Result<([u8; 12], Vec<u8>), String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid AES key".to_string())?;
    let iv = random_bytes::<12>();
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(nonce, plain)
        .map_err(|_| "Encryption failed".to_string())?;
    Ok((iv, ciphertext))
}

pub fn encrypt_string(plain: &str, key: &[u8; 32]) -> Result<([u8; 12], Vec<u8>), String> {
    encrypt_bytes(plain.as_bytes(), key)
}

pub fn decrypt_bytes(
    cipher_b64: &str,
    iv_b64: &str,
    key: &[u8; 32],
    aad: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let ciphertext = from_b64(cipher_b64)?;
    let iv = from_b64(iv_b64)?;
    if iv.len() != 12 {
        return Err("Invalid IV length".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "Invalid AES key".to_string())?;
    let nonce = Nonce::from_slice(&iv);
    let plain = match aad {
        Some(aad) if !aad.is_empty() => cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| "Decryption failed".to_string())?,
        _ => cipher
            .decrypt(nonce, ciphertext.as_slice())
            .map_err(|_| "Decryption failed".to_string())?,
    };
    Ok(plain)
}

pub fn decrypt_string(cipher_b64: &str, iv_b64: &str, key: &[u8; 32]) -> Result<String, String> {
    let plain = decrypt_bytes(cipher_b64, iv_b64, key, None)?;
    String::from_utf8(plain).map_err(|_| "Decrypted plaintext is not UTF-8".to_string())
}

pub fn wrap_key_bytes(
    raw: &[u8],
    wrapping_key: &[u8; 32],
    aad: Option<&[u8]>,
) -> Result<([u8; 12], Vec<u8>), String> {
    let cipher =
        Aes256Gcm::new_from_slice(wrapping_key).map_err(|_| "Invalid AES key".to_string())?;
    let iv = random_bytes::<12>();
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = match aad {
        Some(aad) if !aad.is_empty() => cipher
            .encrypt(nonce, Payload { msg: raw, aad })
            .map_err(|_| "Key wrap failed".to_string())?,
        _ => cipher
            .encrypt(nonce, raw)
            .map_err(|_| "Key wrap failed".to_string())?,
    };
    Ok((iv, ciphertext))
}

pub fn unwrap_key_bytes(
    cipher_b64: &str,
    iv_b64: &str,
    wrapping_key: &[u8; 32],
    aad: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    decrypt_bytes(cipher_b64, iv_b64, wrapping_key, aad)
}

// --- Recovery ---------------------------------------------------------------

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn generate_recovery_secret() -> [u8; RECOVERY_SECRET_BYTES] {
    random_bytes::<RECOVERY_SECRET_BYTES>()
}

/// Renders 20 secret bytes as `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
pub fn format_recovery_key(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() != RECOVERY_SECRET_BYTES {
        return Err(format!(
            "Recovery key must be {} bytes, got {}.",
            RECOVERY_SECRET_BYTES,
            bytes.len()
        ));
    }
    let mut out = String::with_capacity(39);
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut chars = 0usize;
    for &byte in bytes {
        bits = (bits << 8) | byte as u32;
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = ((bits >> bit_count) & 31) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
            chars += 1;
            if chars % 4 == 0 && chars < RECOVERY_KEY_CHARS {
                out.push('-');
            }
        }
        if bit_count == 0 {
            bits = 0;
        } else {
            bits &= (1 << bit_count) - 1;
        }
    }
    Ok(out)
}

fn crockford_decode(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some((ch as u8) - b'0'),
        'A'..='Z' => {
            if ch == 'I' || ch == 'L' {
                return Some(1);
            }
            if ch == 'O' {
                return Some(0);
            }
            CROCKFORD_ALPHABET
                .iter()
                .position(|&b| b as char == ch)
                .map(|idx| idx as u8)
        }
        _ => None,
    }
}

pub fn parse_recovery_key(input: &str) -> Result<[u8; RECOVERY_SECRET_BYTES], String> {
    let normalized: String = input
        .trim()
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() != RECOVERY_KEY_CHARS {
        return Err(format!(
            "Recovery key must be {} characters, got {}.",
            RECOVERY_KEY_CHARS,
            chars.len()
        ));
    }
    let mut out = [0u8; RECOVERY_SECRET_BYTES];
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut byte_index = 0usize;
    for ch in chars {
        let value = crockford_decode(ch)
            .ok_or_else(|| format!("Invalid recovery key character \"{ch}\"."))?;
        bits = (bits << 5) | value as u32;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out[byte_index] = ((bits >> bit_count) & 0xff) as u8;
            byte_index += 1;
        }
        if bit_count == 0 {
            bits = 0;
        } else {
            bits &= (1 << bit_count) - 1;
        }
    }
    if byte_index != RECOVERY_SECRET_BYTES {
        return Err("Recovery key did not decode to the expected length.".to_string());
    }
    Ok(out)
}

/// K_rec = HKDF-SHA256(ikm=secret, salt=recoverySalt, info=RECOVERY_WRAP_INFO).
pub fn derive_recovery_wrap_key(
    secret: &[u8],
    salt_b64: &str,
    info: &str,
) -> Result<[u8; 32], String> {
    let salt = from_b64(salt_b64)?;
    let raw = hkdf_expand(secret, info, 32, &salt)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(key)
}

/// recovery_verifier = HMAC-SHA256(K_rec, "recovery-verify-v1").
pub fn compute_recovery_verifier(
    secret: &[u8],
    salt_b64: &str,
    info: &str,
) -> Result<[u8; 32], String> {
    let salt = from_b64(salt_b64)?;
    let raw_k_rec = hkdf_expand(secret, info, 32, &salt)?;
    Ok(hmac_sha256(&raw_k_rec, RECOVERY_VERIFY_LABEL.as_bytes()))
}

/// proof = HMAC-SHA256(recovery_verifier, "recovery-proof-v1|" + vaultId + "|" + challenge).
pub fn compute_recovery_proof(verifier: &[u8], vault_id: &str, challenge: &str) -> [u8; 32] {
    let message = format!("{RECOVERY_PROOF_LABEL}|{vault_id}|{challenge}");
    hmac_sha256(verifier, message.as_bytes())
}

/// Associated data binding a recovery envelope to its vault.
pub fn recovery_aad(vault_id: &str) -> Vec<u8> {
    format!("voult-env|v2|{vault_id}|recovery").into_bytes()
}

/// Picks the highest ladder rung that derives within the device budget.
pub fn calibrate_kdf(budget_ms: u64) -> (KdfParams, f64) {
    let salt_b64 = b64(&[0u8; KDF_SALT_BYTES]);
    let password = "voult-kdf-calibration-v1";
    // Warm-up is deliberately tiny and not on the ladder.
    let warm_params = Params::new(1024, 1, 1, Some(KDF_DK_LEN)).expect("valid warmup params");
    let warm_argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, warm_params);
    let mut warm = [0u8; KDF_DK_LEN];
    let _ = warm_argon.hash_password_into(password.as_bytes(), &[0u8; KDF_SALT_BYTES], &mut warm);

    let ladder = kdf_ladder();
    let floor = ladder[0].clone();
    let mut chosen = floor.clone();
    let mut measured_ms = f64::INFINITY;

    for rung in &ladder {
        let started = Instant::now();
        let _ = derive_password_root(password, &salt_b64, rung);
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        if elapsed > budget_ms as f64 {
            if same_kdf(rung, &floor) {
                chosen = rung.clone();
                measured_ms = elapsed;
            }
            break;
        }
        chosen = rung.clone();
        measured_ms = elapsed;
    }
    (chosen, measured_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_ladder_ranks_and_describes() {
        let ladder = kdf_ladder();
        assert_eq!(kdf_rank(&ladder[0]), 1);
        assert_eq!(kdf_rank(&ladder[1]), 2);
        assert_eq!(kdf_rank(&ladder[2]), 3);
        assert_eq!(describe_kdf(&ladder[0]), "Argon2id · 19 MB · 2 passes");
        assert_eq!(describe_kdf(&ladder[1]), "Argon2id · 32 MB · 3 passes");
        assert_eq!(describe_kdf(&ladder[2]), "Argon2id · 64 MB · 3 passes");
        assert!(!is_known_kdf(&KdfParams::argon2id(1, 1, 1)));
    }

    #[test]
    fn recovery_key_roundtrip_and_tolerance() {
        let secret = generate_recovery_secret();
        let formatted = format_recovery_key(&secret).unwrap();
        assert_eq!(formatted.len(), 39);
        assert_eq!(parse_recovery_key(&formatted).unwrap(), secret);
        // Lowercase, spaces, and I/L/O transcription aliases are tolerated.
        let messy = formatted.to_lowercase().replace('-', " ");
        assert_eq!(parse_recovery_key(&messy).unwrap(), secret);
        assert!(parse_recovery_key("abc").is_err());
        assert!(parse_recovery_key(&formatted.replace('-', "")).is_ok());
    }

    #[test]
    fn aes_gcm_wrap_unwrap_with_aad() {
        let key = random_bytes::<32>();
        let raw = random_bytes::<32>();
        let aad = recovery_aad("3f2504e0-4f89-41d3-9a0c-0305e82c3301");
        let (iv, cipher) = wrap_key_bytes(&raw, &key, Some(&aad)).unwrap();
        let unwrapped = unwrap_key_bytes(&b64(&cipher), &b64(&iv), &key, Some(&aad)).unwrap();
        assert_eq!(unwrapped, raw);
        let wrong_aad = recovery_aad("11111111-1111-4111-8111-111111111111");
        assert!(unwrap_key_bytes(&b64(&cipher), &b64(&iv), &key, Some(&wrong_aad)).is_err());
    }

    #[test]
    fn recovery_verifier_and_proof_are_deterministic() {
        let secret = [7u8; 20];
        let salt = b64(&[3u8; 16]);
        let verifier = compute_recovery_verifier(&secret, &salt, RECOVERY_WRAP_INFO).unwrap();
        let proof = compute_recovery_proof(&verifier, "vault-1", "challenge");
        assert_eq!(
            proof,
            compute_recovery_proof(&verifier, "vault-1", "challenge")
        );
        assert_ne!(
            proof,
            compute_recovery_proof(&verifier, "vault-2", "challenge")
        );
    }

    #[test]
    fn checked_against_vault_core_js_vectors() {
        // Known answers produced by packages/vault-core with @noble/hashes.
        // Regression here means a web-created vault cannot be unlocked here
        // (or a desktop-created vault cannot be opened by the web client).
        let salt = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16 zero bytes
        let keys = derive_password_keys(
            "correct horse battery staple",
            salt,
            &KdfParams::argon2id(19_456, 2, 1),
        )
        .unwrap();
        assert_eq!(
            keys.vault_verifier,
            "iKuXS1QUAYRwb0EgArfgFfTi66R7aTLOVSLW+61DEyA="
        );

        let secret: [u8; 20] = [
            3, 10, 17, 24, 31, 38, 45, 52, 59, 66, 73, 80, 87, 94, 101, 108, 115, 122, 129, 136,
        ];
        assert_eq!(
            format_recovery_key(&secret).unwrap(),
            "0C51-260Z-4RPK-8ET2-9585-EQK5-DHSQ-N0C8"
        );
        let recovery_salt_bytes: Vec<u8> = (1u8..=16).collect();
        let recovery_salt = b64(&recovery_salt_bytes);
        let verifier =
            compute_recovery_verifier(&secret, &recovery_salt, RECOVERY_WRAP_INFO).unwrap();
        assert_eq!(
            b64(&verifier),
            "+9JLVL2XVGJqgP5nEtw+GjhooSAHAZj9R+vcMK9FZ20="
        );
        let proof =
            compute_recovery_proof(&verifier, "3f2504e0-4f89-41d3-9a0c-0305e82c3301", "chal");
        assert_eq!(b64(&proof), "b7I/7BiNNIuRvyd7VVo3zAkdXHjznHy+L14KSXbSKXY=");
    }
}
