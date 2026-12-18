//! The recovery artifact: a one-page PDF that carries a vault's recovery key.
//!
//! Direct port of `packages/vault-core/src/recovery-pdf.ts`: the exact same
//! page layout, payload duplication (visible line + Info `/Subject`), and
//! tolerant stream-inflating reader so files written by the web app, extension
//! or another PDF reader all parse identically.

use crate::crypto::{format_recovery_key, parse_recovery_key};
use crate::model::is_valid_uuid;
use chrono::{DateTime, Datelike, Timelike, Utc};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::io::Read;

pub const RECOVERY_PDF_MAGIC: &str = "VOULT-RECOVERY-V1";
pub const RECOVERY_PDF_MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_INFLATED_BYTES: usize = 8 * 1024 * 1024;
const PAGE_WIDTH: f64 = 612.0;
const PAGE_HEIGHT: f64 = 792.0;
const MONOSPACE_EM: f64 = 0.6;
const MARGIN: f64 = 48.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPdfPayload {
    pub vault_id: String,
    pub recovery_key: String,
    pub name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryPdfErrorCode {
    Empty,
    TooLarge,
    NotPdf,
    NoPayload,
    Ambiguous,
    Invalid,
}

#[derive(Clone, Debug)]
pub struct RecoveryPdfError {
    pub code: RecoveryPdfErrorCode,
    pub message: String,
}

impl RecoveryPdfError {
    fn new(code: RecoveryPdfErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RecoveryPdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RecoveryPdfError {}

pub fn recovery_pdf_file_name(_vault_id: &str) -> String {
    // Constant by design: no part of the vault id may appear in a filename
    // that ends up in backup and search indexes.
    "voult-recovery-kit.pdf".to_string()
}

pub fn serialize_payload(payload: &RecoveryPdfPayload) -> String {
    format!(
        "{} vault={} key={}",
        RECOVERY_PDF_MAGIC, payload.vault_id, payload.recovery_key
    )
}

fn printable_name(raw: Option<&str>) -> Option<String> {
    let cleaned: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let chars: Vec<char> = collapsed.chars().collect();
    if chars.len() > 44 {
        Some(format!("{}...", chars[..41].iter().collect::<String>()))
    } else {
        Some(collapsed)
    }
}

fn split_key_groups(key: &str) -> (String, String) {
    let groups: Vec<&str> = key.split('-').collect();
    let first = groups.iter().take(4).copied().collect::<Vec<_>>().join("-");
    let second = groups.iter().skip(4).copied().collect::<Vec<_>>().join("-");
    (first, second)
}

fn pdf_string(text: &str) -> String {
    let mut out = String::from("(");
    for ch in text.chars() {
        let code = ch as u32;
        if code < 0x20 || code > 0x7e {
            out.push('?');
        } else if ch == '(' || ch == ')' || ch == '\\' {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.push(')');
    out
}

fn pdf_date(date: DateTime<Utc>) -> String {
    format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        date.year(),
        date.month(),
        date.day(),
        date.hour(),
        date.minute(),
        date.second()
    )
}

struct Line {
    bold: bool,
    size: f64,
    y: f64,
    text: String,
    gray: Option<f64>,
}

fn centered_x(text: &str, size: f64) -> String {
    let width = text.chars().count() as f64 * size * MONOSPACE_EM;
    let available = PAGE_WIDTH - MARGIN * 2.0;
    let x = if width >= available {
        MARGIN
    } else {
        MARGIN + (available - width) / 2.0
    };
    format!("{x:.2}")
}

fn normalize_payload(input: &RecoveryPdfPayload) -> Result<RecoveryPdfPayload, RecoveryPdfError> {
    let vault_id = input.vault_id.trim().to_lowercase();
    if !is_valid_uuid(&vault_id) {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::Invalid,
            format!(
                "Refusing to build a recovery file for a non-UUID vault id: \"{}\"",
                input.vault_id
            ),
        ));
    }
    let recovery_key = parse_recovery_key(&input.recovery_key)
        .and_then(|bytes| format_recovery_key(&bytes))
        .map_err(|_| {
            RecoveryPdfError::new(
                RecoveryPdfErrorCode::Invalid,
                "Refusing to build a recovery file from a malformed recovery key.",
            )
        })?;
    Ok(RecoveryPdfPayload {
        vault_id,
        recovery_key,
        name: printable_name(input.name.as_deref()),
    })
}

/// Builds the one-page recovery PDF. Deterministic for a given payload/time.
pub fn build_recovery_pdf(
    input: &RecoveryPdfPayload,
    created_at: DateTime<Utc>,
) -> Result<Vec<u8>, RecoveryPdfError> {
    let payload = normalize_payload(input)?;
    let display_name = printable_name(payload.name.as_deref());
    let (first, second) = split_key_groups(&payload.recovery_key);

    let mut lines = vec![
        Line {
            bold: true,
            size: 16.0,
            y: 700.0,
            text: "VOULT VAULT RECOVERY".to_string(),
            gray: None,
        },
        Line {
            bold: false,
            size: 10.0,
            y: 672.0,
            text: format!("Vault: {}", payload.vault_id),
            gray: None,
        },
    ];
    if let Some(name) = display_name.as_deref() {
        lines.push(Line {
            bold: false,
            size: 11.0,
            y: 650.0,
            text: format!("Name: {name}"),
            gray: None,
        });
    }
    lines.push(Line {
        bold: true,
        size: 24.0,
        y: 618.0,
        text: first,
        gray: None,
    });
    lines.push(Line {
        bold: true,
        size: 24.0,
        y: 584.0,
        text: second,
        gray: None,
    });
    lines.push(Line {
        bold: false,
        size: 6.0,
        y: 96.0,
        text: serialize_payload(&payload),
        gray: Some(0.45),
    });

    let content = format!(
        "BT\n{}\nET",
        lines
            .iter()
            .map(|line| {
                let gray = line.gray.unwrap_or(0.0);
                let color = if gray == 0.0 {
                    String::new()
                } else {
                    format!("{gray} {gray} {gray} rg\n")
                };
                format!(
                    "{color}/F{} {} Tf\n1 0 0 1 {} {} Tm\n{} Tj",
                    if line.bold { 2 } else { 1 },
                    line.size,
                    centered_x(&line.text, line.size),
                    line.y,
                    pdf_string(&line.text)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    );

    let objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH:.0} {PAGE_HEIGHT:.0}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>"
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
            .to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>"
            .to_string(),
        format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        ),
        format!(
            "<< /Title {} /Subject {} /Creator {} /Producer {} /CreationDate {} >>",
            pdf_string(
                &display_name
                    .map(|n| format!("Voult vault recovery: {n}"))
                    .unwrap_or_else(|| "Voult vault recovery".to_string())
            ),
            pdf_string(&serialize_payload(&payload)),
            pdf_string("Voult"),
            pdf_string("Voult recovery file"),
            pdf_string(&pdf_date(created_at))
        ),
    ];

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    // High-byte comment line marks the file as binary for transfer agents.
    out.extend_from_slice(&[0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]);

    let mut xref: Vec<usize> = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        xref.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", i + 1, body).as_bytes());
    }
    let startxref = out.len();
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for at in &xref {
        table.push_str(&format!("{at:010} 00000 n \n"));
    }
    table.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info {} 0 R >>\nstartxref\n{}\n%%EOF\n",
        objects.len() + 1,
        objects.len(),
        startxref
    ));
    out.extend_from_slice(table.as_bytes());
    Ok(out)
}

// --- Reader ----------------------------------------------------------------

fn to_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn extract_from(text: &str) -> Vec<RecoveryPdfPayload> {
    let mut found: Vec<RecoveryPdfPayload> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |vault_id: &str, recovery_key: &str, found: &mut Vec<RecoveryPdfPayload>| {
        let id = vault_id.trim().to_lowercase();
        let key = recovery_key.trim().to_uppercase();
        let fingerprint = format!("{id}|{key}");
        if seen.insert(fingerprint) {
            found.push(RecoveryPdfPayload {
                vault_id: id,
                recovery_key: key,
                name: None,
            });
        }
    };

    let bytes = text.as_bytes();
    let magic = RECOVERY_PDF_MAGIC.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find(RECOVERY_PDF_MAGIC) {
        let start = cursor + rel + magic.len();
        cursor = start;
        let mut i = start;
        // \s+ then "vault="
        let ws_start = i;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i == ws_start || !text[i..].starts_with("vault=") {
            continue;
        }
        i += "vault=".len();
        if i + 36 > text.len() {
            continue;
        }
        let vault_id = &text[i..i + 36];
        if !is_valid_uuid(vault_id) {
            continue;
        }
        i += 36;
        let ws_start = i;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i == ws_start || !text[i..].starts_with("key=") {
            continue;
        }
        i += "key=".len();
        if i + 39 > text.len() {
            continue;
        }
        let key = &text[i..i + 39];
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            continue;
        }
        push(vault_id, key, &mut found);
    }
    found
}

fn strip_trailing_eol(data: &str) -> &str {
    if let Some(stripped) = data.strip_suffix("\r\n") {
        stripped
    } else if let Some(stripped) = data.strip_suffix('\n') {
        stripped
    } else if let Some(stripped) = data.strip_suffix('\r') {
        stripped
    } else {
        data
    }
}

fn inflate_bytes(data: &[u8], raw_deflate: bool) -> Option<String> {
    let mut out: Vec<u8> = Vec::new();
    let limit = MAX_INFLATED_BYTES as u64 + 1;
    if raw_deflate {
        let decoder = DeflateDecoder::new(data);
        let _ = decoder.take(limit).read_to_end(&mut out);
        // DeflateDecoder returns Err on bad data after some bytes; only accept
        // if something was produced and decoding consumed all input cleanly.
        if out.is_empty() {
            return None;
        }
        // Re-run strict check without limit for trailing-garbage rejection.
        let mut check: Vec<u8> = Vec::new();
        let mut d = DeflateDecoder::new(data);
        match d.read_to_end(&mut check) {
            Ok(_) if check.len() <= MAX_INFLATED_BYTES => {}
            _ => return None,
        }
        out = check;
    } else {
        let mut decoder = ZlibDecoder::new(data);
        match decoder.read_to_end(&mut out) {
            Ok(_) if !out.is_empty() && out.len() <= MAX_INFLATED_BYTES => {}
            _ => return None,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(to_latin1(&out))
    }
}

fn inflate_streams(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < text.len() {
        let Some(rel) = text[cursor..].find("stream") else {
            break;
        };
        let start = cursor + rel;
        let mut data_start = start + "stream".len();
        let tb = text.as_bytes();
        if data_start < tb.len() && tb[data_start] == b'\r' {
            data_start += 1;
        }
        if data_start < tb.len() && tb[data_start] == b'\n' {
            data_start += 1;
        }
        let Some(end_rel) = text[data_start..].find("endstream") else {
            break;
        };
        let end = data_start + end_rel;
        cursor = end + "endstream".len();
        let slice = &text[data_start..end];
        for candidate in [slice, strip_trailing_eol(slice)] {
            let bytes: Vec<u8> = candidate.chars().map(|c| c as u8).collect();
            for raw in [false, true] {
                if let Some(inflated) = inflate_bytes(&bytes, raw) {
                    out.push(inflated);
                    break;
                }
            }
        }
    }
    out
}

/// Reads a recovery key back out of a PDF, including re-saved/compressed ones.
pub fn parse_recovery_pdf(bytes: &[u8]) -> Result<RecoveryPdfPayload, RecoveryPdfError> {
    if bytes.is_empty() {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::Empty,
            "That file is empty.",
        ));
    }
    if bytes.len() > RECOVERY_PDF_MAX_BYTES {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::TooLarge,
            format!(
                "That file is too large to be a recovery file (limit {} KB).",
                RECOVERY_PDF_MAX_BYTES / 1024
            ),
        ));
    }
    let raw = to_latin1(bytes);
    if !raw.contains("%PDF-") {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::NotPdf,
            "That is not a PDF. Choose the recovery file you saved, not a photo or a text file.",
        ));
    }

    let mut sources = vec![raw.clone()];
    sources.extend(inflate_streams(&raw));
    let mut candidates: Vec<RecoveryPdfPayload> = Vec::new();
    for source in &sources {
        candidates.extend(extract_from(source));
    }
    let mut unique: std::collections::HashMap<String, RecoveryPdfPayload> =
        std::collections::HashMap::new();
    for c in candidates {
        unique
            .entry(format!("{}|{}", c.vault_id, c.recovery_key))
            .or_insert(c);
    }
    if unique.is_empty() {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::NoPayload,
            "No recovery key found in that PDF. It needs to be the original file you saved — a print-out, a re-scanned page, or a copy re-saved from another PDF reader may not carry it.",
        ));
    }
    if unique.len() > 1 {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::Ambiguous,
            "That PDF appears to contain more than one recovery key.",
        ));
    }
    let mut payload = unique.into_values().next().unwrap();
    if !is_valid_uuid(&payload.vault_id) {
        return Err(RecoveryPdfError::new(
            RecoveryPdfErrorCode::Invalid,
            "That file has no valid vault id.",
        ));
    }
    payload.recovery_key = parse_recovery_key(&payload.recovery_key)
        .and_then(|b| format_recovery_key(&b))
        .map_err(|_| {
            RecoveryPdfError::new(
                RecoveryPdfErrorCode::Invalid,
                "That file contains a recovery key that is not well-formed.",
            )
        })?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_recovery_secret;

    #[test]
    fn output_matches_vault_core_golden_pdf() {
        // Byte-for-byte parity with buildRecoveryPdf in packages/vault-core
        // for a pinned payload and timestamp (SHA-256 of the TS output).
        let payload = RecoveryPdfPayload {
            vault_id: "3f2504e0-4f89-41d3-9a0c-0305e82c3301".into(),
            recovery_key: "0C51-260Z-4RPK-8ET2-9585-EQK5-DHSQ-N0C8".into(),
            name: Some("Household".into()),
        };
        let created = DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
            .unwrap()
            .with_timezone(&Utc);
        let bytes = build_recovery_pdf(&payload, created).unwrap();
        assert_eq!(bytes.len(), 1469);
        use sha2::{Digest, Sha256};
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            "18a6d3f4e2d2f04ed684d33ba65fca54f05f1f5124c53425bb12a23f9e0dff6a"
        );
    }

    #[test]
    fn build_and_parse_roundtrip() {
        let secret = generate_recovery_secret();
        let key = format_recovery_key(&secret).unwrap();
        let vault_id = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
        let payload = RecoveryPdfPayload {
            vault_id: vault_id.into(),
            recovery_key: key.clone(),
            name: Some("Household".into()),
        };
        let bytes = build_recovery_pdf(
            &payload,
            DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
                .unwrap()
                .with_timezone(&Utc),
        )
        .unwrap();
        let parsed = parse_recovery_pdf(&bytes).unwrap();
        assert_eq!(parsed.vault_id, vault_id);
        assert_eq!(parsed.recovery_key, key);
        assert!(parsed.name.is_none());
        // Not a PDF
        let err = parse_recovery_pdf(b"hello").unwrap_err();
        assert_eq!(err.code, RecoveryPdfErrorCode::NotPdf);
    }
}
