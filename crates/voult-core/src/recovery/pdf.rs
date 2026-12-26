//! Our own PDF writer and reader for the recovery file. No PDF library.
//!
//! We write the bytes, so output is a fixed template and byte-deterministic.
//! We read the bytes: the payload is written twice (visible page text and Info
//! `/Subject`), and every stream is also inflated, so a copy re-saved by
//! another PDF writer still reads. The secret is plaintext by construction; a
//! file that needed another secret to be read would not be recovery.

use std::io::Write;

use flate2::read::{DeflateDecoder, ZlibDecoder};
use zeroize::Zeroizing;

use super::{ReadEnd, format_code, parse_code, read_wiped};
use crate::crypto::RecoverySecret;
use crate::ids::VaultId;

pub const MAX_FILE: usize = 2 * 1024 * 1024;

/// Ceiling on one inflated stream, so a crafted file cannot zip-bomb.
const MAX_INFLATED: usize = 8 * 1024 * 1024;
/// Ceiling on all inflation for one file, failed attempts included.
const MAX_INFLATED_TOTAL: usize = 32 * 1024 * 1024;

const MAGIC: &str = "VOULT-RECOVERY-V2";
const KEEP_APART: &str = "Keep this file somewhere other than your Drive or Dropbox.";
/// US Letter, in points.
const PAGE_WIDTH: f64 = 612.0;
const PAGE_HEIGHT: u32 = 792;
const MARGIN: f64 = 48.0;
/// Courier advances exactly 0.6 em per glyph, so centring needs no metrics.
const EM: f64 = 0.6;
const MAX_NAME_CHARS: usize = 44;
/// Far more than the largest file we write; buffers holding the secret must
/// never reallocate, which would leave an unwiped copy behind.
const CAPACITY: usize = 4096;

pub struct RecoveryFile {
    pub vault_id: VaultId,
    pub secret: RecoverySecret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryFileError {
    #[error("That file is empty.")]
    Empty,
    #[error("That file is too large to be a recovery file.")]
    TooLarge,
    #[error("That is not a PDF. Choose the recovery file you saved, not a photo or a text file.")]
    NotPdf,
    #[error("No recovery key was found in that PDF. It needs to be the original file you saved.")]
    NoPayload,
    #[error("That PDF contains more than one recovery key.")]
    Ambiguous,
    #[error("That file contains a recovery key that is not valid.")]
    Invalid,
}

/// Marker `VOULT-RECOVERY-V2`. Deterministic for equal inputs. `created_ms` is UTC.
pub fn build(file: &RecoveryFile, vault_name: Option<&str>, created_ms: u64) -> Zeroizing<Vec<u8>> {
    let code = format_code(&file.secret);
    let vault = file.vault_id.to_string();
    let name = vault_name.and_then(printable_name);

    let payload = Zeroizing::new({
        let mut p = String::with_capacity(160);
        for part in [MAGIC, " vault=", &vault, " key=", &code] {
            p.push_str(part);
        }
        p
    });

    let content = page_content(&vault, name.as_deref(), &code, &payload);

    let mut out = Zeroizing::new(Vec::with_capacity(CAPACITY));
    // Writing to a Vec cannot fail, so the results below are ignored.
    out.extend_from_slice(b"%PDF-1.4\n");
    // High-byte comment: tells transfer agents the file is binary.
    out.extend_from_slice(&[b'%', 0xe2, 0xe3, 0xcf, 0xd3, b'\n']);

    let mut offsets = [0usize; 7];
    for (number, offset) in (1..).zip(offsets.iter_mut()) {
        *offset = out.len();
        let _ = writeln!(out, "{number} 0 obj");
        match number {
            1 => out.extend_from_slice(b"<< /Type /Catalog /Pages 2 0 R >>"),
            2 => out.extend_from_slice(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
            3 => {
                let _ = write!(
                    out,
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] \
                     /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>"
                );
            }
            4 => out.extend_from_slice(
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
            ),
            5 => out.extend_from_slice(
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>",
            ),
            // Uncompressed on purpose: the payload stays visible in raw bytes.
            6 => {
                let _ = writeln!(out, "<< /Length {} >>\nstream", content.len());
                out.extend_from_slice(&content);
                out.extend_from_slice(b"\nendstream");
            }
            _ => {
                out.extend_from_slice(b"<< /Title ");
                let title = match &name {
                    Some(n) => format!("Voult vault recovery: {n}"),
                    None => "Voult vault recovery".to_owned(),
                };
                pdf_string(&mut out, &title);
                out.extend_from_slice(b" /Subject ");
                pdf_string(&mut out, &payload);
                out.extend_from_slice(b" /Creator (Voult) /Producer (Voult recovery file)");
                out.extend_from_slice(b" /CreationDate ");
                pdf_string(&mut out, &pdf_date(created_ms));
                out.extend_from_slice(b" >>");
            }
        }
        out.extend_from_slice(b"\nendobj\n");
    }

    let startxref = out.len();
    let size = offsets.len() + 1;
    let _ = write!(out, "xref\n0 {size}\n0000000000 65535 f \n");
    for at in offsets {
        let _ = writeln!(out, "{at:010} 00000 n ");
    }
    let _ = write!(
        out,
        "trailer\n<< /Size {size} /Root 1 0 R /Info {} 0 R >>\nstartxref\n{startxref}\n%%EOF\n",
        offsets.len()
    );
    out
}

/// What the file is, which vault it opens, and the key in two large lines a
/// person can read aloud; then the machine copy of the payload in small grey.
fn page_content(vault: &str, name: Option<&str>, code: &str, payload: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(CAPACITY));
    out.extend_from_slice(b"BT\n");
    let vault_line = format!("Vault: {vault}");
    text_line(&mut out, "F2", 16, 700, "VOULT VAULT RECOVERY");
    text_line(&mut out, "F1", 10, 672, &vault_line);
    if let Some(name) = name {
        text_line(&mut out, "F1", 11, 650, &format!("Name: {name}"));
    }
    // Four groups per line: 19 characters and the dash between the halves.
    let (first, rest) = code.split_at_checked(19).unwrap_or((code, ""));
    text_line(&mut out, "F2", 24, 618, first);
    text_line(&mut out, "F2", 24, 584, rest.trim_start_matches('-'));
    text_line(&mut out, "F1", 11, 540, KEEP_APART);
    out.extend_from_slice(b"0.45 0.45 0.45 rg\n");
    text_line(&mut out, "F1", 6, 96, payload);
    out.extend_from_slice(b"ET");
    out
}

/// One absolutely positioned, centred line.
fn text_line(out: &mut Vec<u8>, font: &str, size: u32, y: u32, text: &str) {
    // Every character prints as one glyph, non-ASCII ones as `?`.
    let width = text.chars().count() as f64 * f64::from(size) * EM;
    let available = PAGE_WIDTH - MARGIN * 2.0;
    let x = MARGIN + ((available - width) / 2.0).max(0.0);
    let _ = write!(out, "/{font} {size} Tf\n1 0 0 1 {x:.2} {y} Tm\n");
    pdf_string(out, text);
    out.extend_from_slice(b" Tj\n");
}

/// A PDF literal string. Only printable ASCII survives.
fn pdf_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'(');
    for c in text.chars() {
        match u8::try_from(c) {
            Ok(b @ (b'(' | b')' | b'\\')) => out.extend_from_slice(&[b'\\', b]),
            Ok(b @ 0x20..=0x7e) => out.push(b),
            _ => out.push(b'?'),
        }
    }
    out.push(b')');
}

/// Collapsed, trimmed and bounded so a long label cannot run off the page.
fn printable_name(raw: &str) -> Option<String> {
    let visible: String = raw
        .chars()
        .filter(|c| c.is_whitespace() || !c.is_control())
        .collect();
    let words: Vec<&str> = visible.split_whitespace().collect();
    let joined = words.join(" ");
    if joined.is_empty() {
        None
    } else if joined.chars().count() > MAX_NAME_CHARS {
        let cut: String = joined.chars().take(MAX_NAME_CHARS - 3).collect();
        Some(format!("{cut}..."))
    } else {
        Some(joined)
    }
}

/// `D:YYYYMMDDHHmmSSZ`, using the usual days-to-civil-date arithmetic.
fn pdf_date(ms: u64) -> String {
    // The last second of year 9999, the largest year the format can hold.
    let secs = (ms / 1000).min(253_402_300_799);
    let (days, time) = (secs / 86_400, secs % 86_400);
    // Count from 0000-03-01 so the leap day is the last day of a year.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "D:{year:04}{month:02}{day:02}{:02}{:02}{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

// -- reader -----------------------------------------------------------------

/// A payload as spelled in the file, before the key is decoded.
struct Candidate {
    vault_id: VaultId,
    key: Zeroizing<String>,
}

pub fn parse(bytes: &[u8]) -> Result<RecoveryFile, RecoveryFileError> {
    if bytes.is_empty() {
        return Err(RecoveryFileError::Empty);
    }
    if bytes.len() > MAX_FILE {
        return Err(RecoveryFileError::TooLarge);
    }
    if find(bytes, b"%PDF-", 0).is_none() {
        return Err(RecoveryFileError::NotPdf);
    }

    let mut found = Vec::new();
    scan(bytes, &mut found);
    scan_streams(bytes, &mut found);

    let mut found = found.into_iter();
    let first = found.next().ok_or(RecoveryFileError::NoPayload)?;
    if found.next().is_some() {
        return Err(RecoveryFileError::Ambiguous);
    }
    let secret = parse_code(&first.key).ok_or(RecoveryFileError::Invalid)?;
    Ok(RecoveryFile {
        vault_id: first.vault_id,
        secret,
    })
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let tail = haystack.get(from..)?;
    tail.windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// Adds each distinct tagged payload in `text`. Two distinct ones already mean
/// the file is ambiguous, so no more are kept.
fn scan(text: &[u8], found: &mut Vec<Candidate>) {
    let mut from = 0;
    while found.len() < 2 {
        let Some(at) = find(text, MAGIC.as_bytes(), from) else {
            return;
        };
        from = at + MAGIC.len();
        let Some(candidate) = text.get(from..).and_then(read_payload) else {
            continue;
        };
        if !found
            .iter()
            .any(|c| c.vault_id == candidate.vault_id && *c.key == *candidate.key)
        {
            found.push(candidate);
        }
    }
}

/// ` vault=<64 hex> key=<39 characters>`, as it follows the marker.
fn read_payload(text: &[u8]) -> Option<Candidate> {
    let (vault, rest) = field(text, b"vault=", 64)?;
    let (key, _) = field(rest, b"key=", 39)?;
    let vault_id = VaultId::from_hex(std::str::from_utf8(vault).ok()?)?;
    if !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
        return None;
    }
    let mut upper = Zeroizing::new(String::with_capacity(key.len()));
    upper.extend(key.iter().map(|&b| char::from(b.to_ascii_uppercase())));
    Some(Candidate {
        vault_id,
        key: upper,
    })
}

/// Whitespace, `tag`, then `len` bytes of value; also returns what follows.
fn field<'a>(text: &'a [u8], tag: &[u8], len: usize) -> Option<(&'a [u8], &'a [u8])> {
    let spaces = text.iter().take_while(|b| b.is_ascii_whitespace()).count();
    if spaces == 0 {
        return None;
    }
    text.get(spaces..)?.strip_prefix(tag)?.split_at_checked(len)
}

/// Inflates every stream and scans the result. Stream dictionaries are not
/// parsed: guessing a re-saved file's filters wrong would lose the payload,
/// while just trying is bounded by the input cap and the inflation budget.
fn scan_streams(bytes: &[u8], found: &mut Vec<Candidate>) {
    let mut budget = MAX_INFLATED_TOTAL;
    let mut cursor = 0;
    while let Some(keyword) = find(bytes, b"stream", cursor) {
        let mut start = keyword + b"stream".len();
        // The keyword is always followed by an end of line; without one this
        // is the word inside some string, such as a title, and treating it as
        // a stream would swallow the real one after it.
        if !matches!(bytes.get(start), Some(b'\r' | b'\n')) {
            cursor = start;
            continue;
        }
        if bytes.get(start) == Some(&b'\r') {
            start += 1;
        }
        if bytes.get(start) == Some(&b'\n') {
            start += 1;
        }
        let Some(end) = find(bytes, b"endstream", start) else {
            return;
        };
        cursor = end + b"endstream".len();
        let Some(data) = bytes.get(start..end) else {
            return;
        };
        // The EOL before `endstream` is framing, but producers differ, so both
        // readings are tried.
        let stripped = strip_eol(data);
        let framings = [Some(data), (stripped != data).then_some(stripped)];
        for data in framings.into_iter().flatten() {
            // Once one reading decodes, the other would only charge the same
            // bytes to the budget again.
            if inflate(ZlibDecoder::new(data), &mut budget, found)
                || inflate(DeflateDecoder::new(data), &mut budget, found)
            {
                break;
            }
        }
        if budget == 0 {
            return;
        }
    }
}

/// Scans one inflated stream; false when `reader` could not decode it.
fn inflate(reader: impl std::io::Read, budget: &mut usize, found: &mut Vec<Candidate>) -> bool {
    let cap = (*budget).min(MAX_INFLATED);
    let (out, end) = read_wiped(reader, cap);
    let spent = if end == ReadEnd::TooLarge {
        cap
    } else {
        out.len()
    };
    *budget = budget.saturating_sub(spent);
    let ok = end == ReadEnd::Complete && !out.is_empty();
    if ok {
        scan(&out, found);
    }
    ok
}

fn strip_eol(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .or_else(|| data.strip_suffix(b"\r"))
        .unwrap_or(data)
}

#[cfg(test)]
#[path = "pdf_tests.rs"]
mod tests;
