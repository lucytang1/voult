//! Chrome, 1Password and Voult CSV. Columns are found by header name, so their order
//! does not matter. Neither product documents translated headers, so only the
//! English ones are recognised. Other managers use nearly the same names; their
//! files are refused rather than read with data dropped or misfiled.

use super::draft::Entry;
use super::{ImportError, Parsed, SkipReason, Source, Unsupported, check_density};
use crate::items::ItemType;

/// Chrome (and Edge, Brave): `name,url,username,password[,note]`.
/// 1Password 8: `Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes`;
/// version 7 used `Website`, `Login URL`, `Type` and friends.
struct Columns {
    title: Option<usize>,
    urls: Vec<usize>,
    username: Option<usize>,
    password: Option<usize>,
    notes: Option<usize>,
    otp: Option<usize>,
    archived: Option<usize>,
    tags: Option<usize>,
    kind: Option<usize>,
    vault: Option<usize>,
    /// The file is Voult's export.
    own: bool,
    /// Voult's own; elsewhere such a column is a custom field.
    folder: Option<usize>,
    /// Columns we do not know; data in them is counted as custom fields.
    other: Vec<usize>,
    count: usize,
}

impl Columns {
    fn new(header: &::csv::ByteRecord, source: Source) -> Self {
        let mut c = Self {
            title: None,
            urls: Vec::new(),
            username: None,
            password: None,
            notes: None,
            otp: None,
            archived: None,
            tags: None,
            kind: None,
            vault: None,
            own: source == Source::VoultCsv,
            folder: None,
            other: Vec::new(),
            count: header.len(),
        };
        for (i, name) in header.iter().enumerate() {
            let name = String::from_utf8_lossy(name).trim().to_ascii_lowercase();
            let slot = match name.as_str() {
                "name" | "title" => &mut c.title,
                "url" | "urls" | "website" | "login url" | "login_uri" => {
                    c.urls.push(i);
                    continue;
                }
                "username" => &mut c.username,
                "password" => &mut c.password,
                "note" | "notes" => &mut c.notes,
                "otpauth" | "one-time password" => &mut c.otp,
                "archived" => &mut c.archived,
                "tags" => &mut c.tags,
                "type" => &mut c.kind,
                "vault" => &mut c.vault,
                "folder" if source == Source::VoultCsv => &mut c.folder,
                "favorite" => continue,
                _ => {
                    c.other.push(i);
                    continue;
                }
            };
            if slot.is_none() {
                *slot = Some(i);
            } else {
                c.other.push(i);
            }
        }
        c
    }
}

fn reader(bytes: &[u8]) -> ::csv::Reader<&[u8]> {
    ::csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(bytes)
}

/// The `csv` crate accepts a quoted field that never closes, which puts every
/// later row inside it: entries would vanish without being reported. This
/// follows its quoting rules to find that case.
fn ends_inside_quotes(bytes: &[u8]) -> bool {
    let (mut quoted, mut field_start) = (false, true);
    let mut bytes = bytes.iter().peekable();
    while let Some(&b) = bytes.next() {
        if quoted {
            // A doubled quote is a literal one; a single quote closes.
            if b == b'"' && bytes.next_if_eq(&&b'"').is_none() {
                quoted = false;
            }
        } else if b == b'"' && field_start {
            (quoted, field_start) = (true, false);
        } else {
            field_start = matches!(b, b',' | b'\r' | b'\n');
        }
    }
    quoted
}

/// Columns Chrome never writes: LastPass (`grouping`, `fav`), Proton Pass
/// (`type`) and NordPass (`cardnumber`) otherwise look like its export.
const NOT_CHROME: [&str; 4] = ["grouping", "fav", "type", "cardnumber"];

/// Columns of which every 1Password export has at least one. Safari, KeePassXC
/// and Dashlane also write a title, address, username and password, but none
/// of these.
const ONEPASSWORD_ONLY: [&str; 9] = [
    "favorite",
    "archived",
    "tags",
    "type",
    "vault",
    "website",
    "urls",
    "login url",
    "one-time password",
];

/// What Voult's export writes: Chrome's columns, which Chrome reads by name and
/// so ignores the last two, then what Chrome has no place for.
const VOULT: [&str; 7] = [
    "name", "url", "username", "password", "note", "type", "folder",
];

/// Which product wrote a file with this header row.
fn source_of(header: &::csv::ByteRecord) -> Option<Source> {
    let has = |name: &str| {
        header
            .iter()
            .any(|h| h.trim_ascii().eq_ignore_ascii_case(name.as_bytes()))
    };
    let any = |names: &[&str]| names.iter().any(|name| has(name));
    if !(has("username") && has("password")) {
        None
    } else if header.len() == VOULT.len() && VOULT.iter().all(|name| has(name)) {
        Some(Source::VoultCsv)
    } else if has("name") && has("url") {
        (!any(&NOT_CHROME)).then_some(Source::ChromeCsv)
    } else if has("title")
        && any(&["url", "urls", "website", "login url"])
        && any(&ONEPASSWORD_ONLY)
    {
        Some(Source::OnePasswordCsv)
    } else {
        None
    }
}

pub(super) fn detect(bytes: &[u8]) -> Result<Source, ImportError> {
    check_density(bytes)?;
    let mut header = ::csv::ByteRecord::new();
    if !matches!(reader(bytes).read_byte_record(&mut header), Ok(true)) {
        return Err(ImportError::Unrecognised);
    }
    source_of(&header).ok_or(ImportError::Unrecognised)
}

pub(super) fn parse_chrome(bytes: &[u8]) -> Result<Parsed, ImportError> {
    parse(bytes, Source::ChromeCsv)
}

pub(super) fn parse_voult(bytes: &[u8]) -> Result<Parsed, ImportError> {
    parse(bytes, Source::VoultCsv)
}

pub(super) fn parse_onepassword(bytes: &[u8]) -> Result<Parsed, ImportError> {
    parse(bytes, Source::OnePasswordCsv)
}

fn parse(bytes: &[u8], source: Source) -> Result<Parsed, ImportError> {
    check_density(bytes)?;
    if ends_inside_quotes(bytes) {
        return Err(ImportError::Damaged);
    }
    let mut reader = reader(bytes);
    let mut record = ::csv::ByteRecord::new();
    let mut next = |record: &mut ::csv::ByteRecord| {
        reader
            .read_byte_record(record)
            .map_err(|_| ImportError::Damaged)
    };
    // The caller names the source, so the header is checked again here.
    if !next(&mut record)? || source_of(&record) != Some(source) {
        return Err(ImportError::Unrecognised);
    }
    let columns = Columns::new(&record, source);
    let onepassword = source == Source::OnePasswordCsv;

    let mut parsed = Parsed::default();
    let mut row = 0;
    while next(&mut record)? {
        row += 1;
        // A different field count means a broken quote or a stray comma, and
        // guessing would put a secret in the wrong field.
        let fields: Result<Vec<&str>, _> = record.iter().map(std::str::from_utf8).collect();
        match fields {
            Ok(fields) if fields.iter().all(|f| f.trim().is_empty()) => {
                parsed.skip(row, SkipReason::Empty);
            }
            Ok(fields) if fields.len() == columns.count => {
                add(&mut parsed, row, &columns, &fields, onepassword);
            }
            _ => parsed.skip(row, SkipReason::Malformed),
        }
    }
    Ok(parsed)
}

fn add(parsed: &mut Parsed, row: usize, c: &Columns, fields: &[&str], onepassword: bool) {
    let at = |i: Option<usize>| i.and_then(|i| fields.get(i)).copied().unwrap_or("");
    let archived = at(c.archived).trim();
    if ["true", "1", "yes"]
        .iter()
        .any(|v| archived.eq_ignore_ascii_case(v))
    {
        return parsed.skip(row, SkipReason::Deleted);
    }

    let mut entry = Entry {
        title: at(c.title),
        username: at(c.username),
        password: at(c.password),
        urls: c.urls.iter().flat_map(|&i| at(Some(i)).lines()).collect(),
        notes: at(c.notes),
        own: c.own,
        tags: at(c.tags)
            .split([',', ';'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect(),
        folder: c.vault.or(c.folder).map(|i| at(Some(i))),
        ..Entry::default()
    };

    let kind = at(c.kind).trim().to_ascii_lowercase();
    match kind.as_str() {
        "" => {
            // 1Password 8 has no type column: a row with only notes is a note.
            if onepassword
                && entry.username.is_empty()
                && entry.password.is_empty()
                && entry.urls.is_empty()
                && at(c.otp).is_empty()
                && !entry.notes.is_empty()
            {
                entry.kind = ItemType::Note;
            }
        }
        "login" | "password" => {}
        "secure note" | "note" => entry.kind = ItemType::Note,
        _ => return parsed.skip(row, SkipReason::UnsupportedType),
    }

    entry.count(Unsupported::Totp, usize::from(!at(c.otp).trim().is_empty()));
    let other = c.other.iter().filter(|&&i| !at(Some(i)).trim().is_empty());
    entry.count(Unsupported::CustomField, other.count());
    parsed.add(row, entry);
}
