//! Ported from `packages/vault-core/test/recovery-pdf.test.ts`.

use std::path::PathBuf;
use std::process::Command;

use flate2::Compression;
use flate2::write::{DeflateEncoder, ZlibEncoder};

use super::*;
use crate::recovery::FILE_NAME;

const KEY: &str = "000G-40R4-0M30-E209-185G-R38E-1W81-24GK";
const OTHER_KEY: &str = "1111-2222-3333-4444-5555-6666-7777-8888";
/// 2026-10-14T08:41:00Z.
const CREATED: u64 = 1_791_967_260_000;

fn vault_hex() -> String {
    "3f2c9d8e1a2b4c5d".repeat(4)
}

fn file() -> RecoveryFile {
    RecoveryFile {
        vault_id: VaultId::from_hex(&vault_hex()).unwrap(),
        secret: parse_code(KEY).unwrap(),
    }
}

fn payload() -> String {
    format!("{MAGIC} vault={} key={KEY}", vault_hex())
}

fn built() -> Vec<u8> {
    build(&file(), None, CREATED).to_vec()
}

fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn assert_reads(bytes: &[u8]) {
    let got = parse(bytes).map(|f| (f.vault_id, *f.secret.expose()));
    assert_eq!(got, Ok((file().vault_id, *file().secret.expose())));
}

fn error(bytes: &[u8]) -> Option<RecoveryFileError> {
    parse(bytes).err()
}

// -- document structure -----------------------------------------------------

#[test]
fn golden_bytes() {
    // Regenerate with `VOULT_BLESS=1` only for a deliberate format change.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/recovery-v2.pdf");
    if std::env::var_os("VOULT_BLESS").is_some() {
        std::fs::write(path, built()).unwrap();
    }
    let golden = std::fs::read(path).unwrap();
    assert!(built() == golden, "writer output changed");
    assert_reads(&golden);
}

#[test]
fn has_a_header_and_a_complete_trailer() {
    let t = text(&built());
    assert!(t.starts_with("%PDF-1.4"));
    assert!(t.trim_end().ends_with("%%EOF"));
    assert!(t.contains("trailer\n<< /Size 8 /Root 1 0 R /Info 7 0 R >>"));
}

#[test]
fn records_byte_accurate_xref_offsets() {
    let bytes = built();
    let t = text(&bytes);
    let start: usize = t
        .split("startxref\n")
        .nth(1)
        .and_then(|s| s.lines().next())
        .unwrap()
        .parse()
        .unwrap();
    assert!(bytes[start..].starts_with(b"xref"));
    let entries: Vec<usize> = t
        .lines()
        .filter_map(|l| l.strip_suffix(" 00000 n "))
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(entries.len(), 7);
    for (i, at) in entries.iter().enumerate() {
        assert!(bytes[*at..].starts_with(format!("{} 0 obj", i + 1).as_bytes()));
    }
}

#[test]
fn declares_a_matching_content_length() {
    let t = text(&built());
    let (before, body) = t.split_once(" >>\nstream\n").unwrap();
    let declared: usize = before.rsplit("/Length ").next().unwrap().parse().unwrap();
    assert_eq!(declared, body.split_once("\nendstream").unwrap().0.len());
}

#[test]
fn is_deterministic() {
    assert_eq!(built(), built());
}

#[test]
fn writes_the_utc_creation_date() {
    assert!(text(&built()).contains("/CreationDate (D:20261014084100Z)"));
    assert_eq!(pdf_date(0), "D:19700101000000Z");
    assert_eq!(pdf_date(951_782_400_000), "D:20000229000000Z");
    assert_eq!(pdf_date(u64::MAX), "D:99991231235959Z");
}

#[test]
fn tells_the_user_to_keep_it_apart_from_the_mailbox() {
    assert!(
        text(&built()).contains("(Keep this file somewhere other than your Drive or Dropbox.)")
    );
}

#[test]
fn centres_every_line_inside_the_margins() {
    let worst = "W".repeat(100);
    let bytes = build(&file(), Some(&worst), CREATED);
    let t = text(&bytes);
    let lines: Vec<&str> = t.split(" Tf\n1 0 0 1 ").collect();
    assert_eq!(lines.len(), 8, "seven positioned lines");
    for pair in lines.windows(2) {
        let size: f64 = pair[0].rsplit(' ').next().unwrap().parse().unwrap();
        let start: f64 = pair[1].split(' ').next().unwrap().parse().unwrap();
        let value = pair[1].split_once("Tm\n(").unwrap().1;
        let value = value.split_once(") Tj").unwrap().0;
        let end = start + value.len() as f64 * size * 0.6;
        assert!(start >= 47.9 && end <= 564.1, "{value}: {start}..{end}");
    }
}

#[test]
fn prints_an_optional_vault_name_without_changing_what_parses_back() {
    let bytes = build(&file(), Some("  Family\n (vault) \\ é\u{7} "), CREATED);
    let t = text(&bytes);
    assert!(t.contains(r"(Name: Family \(vault\) \\ ?)"));
    assert!(t.contains(r"/Title (Voult vault recovery: Family \(vault\) \\ ?)"));
    assert_reads(&bytes);
    assert_eq!(printable_name(" \t "), None);
    assert_eq!(printable_name(&"a".repeat(60)).unwrap().len(), 44);
}

#[test]
fn a_hostile_name_cannot_add_a_second_payload() {
    let name = format!("{MAGIC} vault={} key={OTHER_KEY}", "0".repeat(64));
    assert_reads(&build(&file(), Some(&name), CREATED));
}

#[test]
fn file_name_is_constant() {
    assert_eq!(FILE_NAME, "voult-recovery-kit.pdf");
}

// -- round trip -------------------------------------------------------------

#[test]
fn reads_back_what_it_wrote() {
    assert_reads(&built());
}

#[test]
fn round_trips_random_secrets_and_ids() {
    for _ in 0..25 {
        let original = RecoveryFile {
            vault_id: VaultId(crate::crypto::random()),
            secret: RecoverySecret::from_bytes(crate::crypto::random()),
        };
        let got = parse(&build(&original, Some("x"), CREATED)).ok().unwrap();
        assert_eq!(got.vault_id, original.vault_id);
        assert_eq!(got.secret.expose(), original.secret.expose());
    }
}

#[test]
fn writes_the_payload_twice() {
    assert_eq!(text(&built()).matches(&payload()).count(), 2);
}

#[test]
fn either_copy_alone_is_enough() {
    let t = built();
    let at = find(&t, MAGIC.as_bytes(), 0).unwrap();
    let mut without_page = t.clone();
    without_page[at] = b'X';
    assert_reads(&without_page);
    let second = find(&t, MAGIC.as_bytes(), at + 1).unwrap();
    let mut without_info = t;
    without_info[second] = b'X';
    assert_reads(&without_info);
}

// -- hostile or wrong input -------------------------------------------------

#[test]
fn rejects_empty_oversized_and_non_pdf_files() {
    assert_eq!(error(b""), Some(RecoveryFileError::Empty));
    let big = vec![0; MAX_FILE + 1];
    assert_eq!(error(&big), Some(RecoveryFileError::TooLarge));
    assert_eq!(
        error(b"just some text, no pdf here"),
        Some(RecoveryFileError::NotPdf)
    );
    assert_eq!(error(&[1, 2, 3]), Some(RecoveryFileError::NotPdf));
}

#[test]
fn rejects_a_pdf_with_no_key() {
    let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n";
    assert_eq!(error(pdf), Some(RecoveryFileError::NoPayload));
}

#[test]
fn rejects_a_version_1_file() {
    let v1 = format!(
        "%PDF-1.4\nVOULT-RECOVERY-V1 vault={} key={KEY}\n",
        vault_hex()
    );
    assert_eq!(error(v1.as_bytes()), Some(RecoveryFileError::NoPayload));
}

#[test]
fn rejects_two_different_keys_or_vaults() {
    for second in [
        payload().replace(KEY, OTHER_KEY),
        payload().replace("3f2c", "4f2c"),
    ] {
        let pdf = format!("%PDF-1.4\n{}\n{second}\n", payload());
        assert_eq!(error(pdf.as_bytes()), Some(RecoveryFileError::Ambiguous));
    }
}

#[test]
fn rejects_a_key_that_will_not_decode() {
    let pdf = format!(
        "%PDF-1.4\n{}\n",
        payload().replace(KEY, &KEY.replace('0', "U"))
    );
    assert_eq!(error(pdf.as_bytes()), Some(RecoveryFileError::Invalid));
}

#[test]
fn refuses_to_guess_a_split_payload() {
    let pdf = format!(
        "%PDF-1.4\n{MAGIC} vault={}\nstream\n%%EOF\n",
        &vault_hex()[..13]
    );
    assert_eq!(error(pdf.as_bytes()), Some(RecoveryFileError::NoPayload));
}

#[test]
fn never_panics_on_truncated_or_damaged_input() {
    let good = built();
    for len in 0..good.len() {
        let _ = parse(&good[..len]);
    }
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x55;
        let _ = parse(&bad);
    }
    for junk in [
        "%PDF-stream",
        "%PDF-streamendstream",
        "%PDF-stream\r\n\r\nendstream",
    ] {
        assert_eq!(error(junk.as_bytes()), Some(RecoveryFileError::NoPayload));
    }
    let _ = parse(format!("%PDF-{MAGIC}").as_bytes());
    let _ = parse(format!("%PDF-{MAGIC} vault=").as_bytes());
}

// -- survives a re-save -----------------------------------------------------

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn with_stream(data: &[u8], filter: &str, eol: &str) -> Vec<u8> {
    let mut pdf = format!(
        "%PDF-1.4\n1 0 obj\n<< /Length {}{filter} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    pdf.extend_from_slice(data);
    pdf.extend_from_slice(format!("{eol}endstream\nendobj\ntrailer\n%%EOF\n").as_bytes());
    pdf
}

#[test]
fn reads_the_payload_out_of_a_flate_stream() {
    let data = zlib(payload().as_bytes());
    for filter in [" /Filter /FlateDecode", ""] {
        for eol in ["\n", "\r\n", "\r", ""] {
            let pdf = with_stream(&data, filter, eol);
            assert!(!text(&pdf).contains(KEY), "raw bytes must hide the key");
            assert_reads(&pdf);
        }
    }
}

#[test]
fn reads_the_payload_out_of_a_raw_deflate_stream() {
    let mut e = DeflateEncoder::new(Vec::new(), Compression::best());
    e.write_all(payload().as_bytes()).unwrap();
    let data = e.finish().unwrap();
    assert_reads(&with_stream(&data, "", "\n"));
}

#[test]
fn a_zip_bomb_is_abandoned() {
    // One stream over the per-stream cap, with the payload at its start.
    let mut plain = payload().into_bytes();
    plain.resize(MAX_INFLATED + 1, b' ');
    let pdf = with_stream(&zlib(&plain), "", "\n");
    assert!(pdf.len() < MAX_FILE);
    assert_eq!(error(&pdf), Some(RecoveryFileError::NoPayload));
}

#[test]
fn inflation_stops_at_the_total_budget() {
    let filler = with_stream(&zlib(&vec![b' '; MAX_INFLATED]), "", "\n");
    let mut pdf = Vec::new();
    for _ in 0..=MAX_INFLATED_TOTAL / MAX_INFLATED {
        pdf.extend_from_slice(&filler);
    }
    pdf.extend(with_stream(&zlib(payload().as_bytes()), "", "\n"));
    assert_eq!(error(&pdf), Some(RecoveryFileError::NoPayload));
}

// -- independent readers ----------------------------------------------------

fn installed(tool: &str) -> bool {
    let found = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()));
    if !found {
        eprintln!("SKIPPED: {tool} is not installed");
    }
    found
}

/// A private scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let tag = hex::encode(crate::crypto::random::<8>());
        let dir = std::env::temp_dir().join(format!("voult-pdf-{label}-{tag}"));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(command: &mut Command) -> String {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?} failed");
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn poppler_accepts_a_one_page_pdf() {
    if !installed("pdfinfo") {
        return;
    }
    let dir = Scratch::new("info");
    let path = dir.write("kit.pdf", &built());
    let out = run(Command::new("pdfinfo").arg(&path));
    let value = |key: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(str::trim)
            .unwrap_or_default()
    };
    assert_eq!(value("Pages:"), "1");
    assert_eq!(value("Producer:"), "Voult recovery file");
    assert!(value("CreationDate:").contains("2026"));
}

#[test]
fn poppler_extracts_the_text() {
    if !installed("pdftotext") {
        return;
    }
    let dir = Scratch::new("text");
    let path = dir.write("kit.pdf", &built());
    let out = run(Command::new("pdftotext").arg(&path).arg("-"));
    for expected in [
        "VOULT VAULT RECOVERY",
        &vault_hex(),
        "000G-40R4-0M30-E209",
        "185G-R38E-1W81-24GK",
        "other than your Drive or Dropbox",
    ] {
        assert!(out.contains(expected), "missing {expected}");
    }
}

#[test]
fn readable_after_another_writer_produces_it() {
    if !installed("gs") {
        return;
    }
    let dir = Scratch::new("ps");
    let source = format!(
        "%!PS-Adobe-3.0\n/Courier findfont 6 scalefont setfont\n20 720 moveto ({}) show\nshowpage\n",
        payload()
    );
    let src = dir.write("source.ps", source.as_bytes());
    let out = dir.0.join("produced.pdf");
    run(Command::new("gs")
        .args(["-q", "-sDEVICE=pdfwrite", "-o"])
        .arg(&out)
        .arg(&src));
    let bytes = std::fs::read(out).unwrap();
    assert!(!text(&bytes).contains(KEY), "the file really does hide it");
    assert_reads(&bytes);
}

#[test]
fn survives_being_rewritten_by_ghostscript() {
    if !installed("gs") {
        return;
    }
    let dir = Scratch::new("resave");
    let original = dir.write("kit.pdf", &built());
    let out = dir.0.join("rewritten.pdf");
    run(Command::new("gs")
        .args(["-q", "-sDEVICE=pdfwrite", "-dCompatibilityLevel=1.7", "-o"])
        .arg(&out)
        .arg(&original));
    assert_reads(&std::fs::read(out).unwrap());
}

#[test]
fn the_word_stream_in_a_title_does_not_hide_the_next_stream() {
    let flate = with_stream(&zlib(payload().as_bytes()), " /Filter /FlateDecode", "\n");
    let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Title (Livestream accounts) >>\nendobj\n".to_vec();
    pdf.extend_from_slice(&flate);
    assert_reads(&pdf);
}

#[test]
fn large_streams_before_the_payload_are_charged_to_the_budget_once() {
    // 20 MiB of other streams is within the 32 MiB budget.
    let filler = with_stream(&zlib(&vec![b' '; 4 * 1024 * 1024]), "", "\r\n");
    let mut pdf = Vec::new();
    for _ in 0..5 {
        pdf.extend_from_slice(&filler);
    }
    pdf.extend(with_stream(&zlib(payload().as_bytes()), "", "\n"));
    assert_reads(&pdf);
}

#[test]
fn a_name_is_centred_by_its_printed_glyphs() {
    let start = |name: &str| {
        let t = text(&build(&file(), Some(name), CREATED));
        let line = t.split("(Name: ").next().unwrap();
        line.rsplit("1 0 0 1 ").next().unwrap().to_owned()
    };
    assert_eq!(start(&"é".repeat(30)), start(&"e".repeat(30)));
}

#[test]
fn building_never_reallocates_the_buffer_that_holds_the_key() {
    let name = "\\".repeat(100);
    let bytes = build(&file(), Some(&name), u64::MAX);
    assert_eq!(bytes.capacity(), CAPACITY);
}

#[test]
fn the_payload_fields_must_be_separated() {
    for joined in [
        payload().replace(" vault=", "vault="),
        payload().replace(" key=", "key="),
    ] {
        let pdf = format!("%PDF-1.4\n{joined}\n");
        assert_eq!(error(pdf.as_bytes()), Some(RecoveryFileError::NoPayload));
    }
}
