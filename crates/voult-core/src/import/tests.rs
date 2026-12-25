use std::io::{Cursor, Write};

use serde_json::json;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use super::*;
use crate::crypto::RecoverySecret;
use crate::ids::{FolderId, VaultId};
use crate::items::{SsoProvider, SsoSignIn};
use crate::recovery::{self, RecoveryFile};

const CHROME: &[u8] = include_bytes!("../../testdata/chrome.csv");
const BITWARDEN: &[u8] = include_bytes!("../../testdata/bitwarden.json");
const ONEPASSWORD_CSV: &[u8] = include_bytes!("../../testdata/1password.csv");
const ONEPASSWORD_PUX: &[u8] = include_bytes!("../../testdata/1password.1pux");

fn zip_of(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, content) in entries {
        zip.start_file(*name, options).unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

pub(super) fn pux(data: &str) -> Vec<u8> {
    zip_of(&[("export.data", data)])
}

fn auto(bytes: &[u8]) -> Parsed {
    parse(detect(bytes).unwrap(), bytes).unwrap()
}

fn titles(p: &Parsed) -> Vec<&str> {
    p.drafts.iter().map(|d| d.title.as_str()).collect()
}

fn counts(pairs: &[(Unsupported, usize)]) -> std::collections::BTreeMap<Unsupported, usize> {
    pairs.iter().copied().collect()
}

#[test]
fn detects_each_source_from_its_content() {
    assert_eq!(detect(CHROME), Ok(Source::ChromeCsv));
    assert_eq!(detect(BITWARDEN), Ok(Source::BitwardenJson));
    assert_eq!(detect(ONEPASSWORD_CSV), Ok(Source::OnePasswordCsv));
    assert_eq!(detect(ONEPASSWORD_PUX), Ok(Source::OnePasswordPux));
}

#[test]
fn refuses_what_it_does_not_recognise() {
    for bytes in [
        &b""[..],
        b"   \n",
        b"hello",
        b"a,b,c\n1,2,3\n",
        // Bitwarden's CSV, Firefox's CSV.
        b"folder,type,name,login_uri,login_username,login_password\n",
        b"url,username,password,httpRealm\n",
        br#"{"a":1}"#,
        &[0xff, 0xfe, 0x00],
    ] {
        assert_eq!(detect(bytes), Err(ImportError::Unrecognised), "{bytes:?}");
    }
    let other = zip_of(&[("data.json", "{}")]);
    assert_eq!(detect(&other), Err(ImportError::Unrecognised));
    assert_eq!(
        parse(Source::OnePasswordPux, &other),
        Err(ImportError::Unrecognised)
    );
}

#[test]
fn an_encrypted_export_is_named_as_such() {
    let bytes = br#"{"encrypted":true,"passwordProtected":true,"data":"2.x"}"#;
    assert_eq!(detect(bytes), Err(ImportError::Encrypted));
    assert_eq!(
        parse(Source::BitwardenJson, bytes),
        Err(ImportError::Encrypted)
    );
}

#[test]
fn damaged_and_oversized_files_fail_cleanly() {
    assert_eq!(detect(b"{\"items\": ["), Err(ImportError::Damaged));
    assert_eq!(detect(b"PK\x03\x04 nonsense"), Err(ImportError::Damaged));
    assert_eq!(
        parse(Source::OnePasswordPux, &pux("{not json")),
        Err(ImportError::Damaged)
    );
    let big = vec![b'a'; MAX_FILE + 1];
    assert_eq!(detect(&big), Err(ImportError::TooLarge));
    assert_eq!(parse(Source::ChromeCsv, &big), Err(ImportError::TooLarge));
}

#[test]
fn never_panics_on_truncated_or_damaged_input() {
    let sources = [
        Source::ChromeCsv,
        Source::BitwardenJson,
        Source::OnePasswordCsv,
        Source::OnePasswordPux,
    ];
    for good in [CHROME, BITWARDEN, ONEPASSWORD_CSV, ONEPASSWORD_PUX] {
        for i in 0..good.len() {
            let mut bad = good.to_vec();
            bad[i] ^= 0x55;
            for input in [&bad[..], &good[..i]] {
                let _ = detect(input);
                for source in sources {
                    let _ = parse(source, input);
                }
            }
        }
    }
}

#[test]
fn reads_the_chrome_sample() {
    let p = auto(CHROME);
    assert_eq!(
        titles(&p),
        ["example.com", "Intranet", "Phone app", "example.org"]
    );
    assert_eq!(p.drafts[0].urls, ["https://www.example.com"]);
    assert_eq!(p.drafts[0].password.expose(), "correct horse battery");
    assert_eq!(p.drafts[1].urls, ["http://localhost:8080"]);
    assert_eq!(p.drafts[1].password.expose(), "pa,ss\"word");
    assert_eq!(
        p.drafts[3].notes.expose(),
        "Security question\nanswer: blue"
    );
    assert!(p.skipped.is_empty() && p.unsupported.is_empty());
}

#[test]
fn android_and_unparsable_addresses_go_to_the_notes() {
    let p = auto(CHROME);
    assert!(p.drafts[2].urls.is_empty());
    assert_eq!(
        p.drafts[2].notes.expose(),
        "Address: android://3f9a2c@com.example.app/"
    );
    let p =
        auto(b"name,url,username,password\nA,not an address,u,p\nB,http://plain.example.com,u,p\n");
    assert_eq!(p.drafts[0].notes.expose(), "Address: not an address");
    assert_eq!(
        p.drafts[1].notes.expose(),
        "Address: http://plain.example.com"
    );
}

#[test]
fn handles_bom_crlf_reordered_and_extra_columns() {
    let csv = b"\xef\xbb\xbfPASSWORD,Extra,username,url,name\r\npw,more,u,example.com,Site\r\n";
    assert_eq!(detect(csv), Ok(Source::ChromeCsv));
    let p = auto(csv);
    let d = &p.drafts[0];
    assert_eq!(
        (d.title.as_str(), d.username.as_str(), d.password.expose()),
        ("Site", "u", "pw")
    );
    assert_eq!(d.urls, ["https://example.com"]);
    assert_eq!(p.unsupported, counts(&[(Unsupported::CustomField, 1)]));
}

#[test]
fn bad_rows_are_skipped_with_their_number_and_no_content() {
    let csv = b"name,url,username,password\n,,,\nshort,row\ntoo,many,a,b,c\n\xff,u,n,p\nOk,,u,p\n";
    let p = auto(csv);
    assert_eq!(titles(&p), ["Ok"]);
    assert_eq!(
        p.skipped,
        [
            (1, SkipReason::Empty),
            (2, SkipReason::Malformed),
            (3, SkipReason::Malformed),
            (4, SkipReason::Malformed),
        ]
    );
}

#[test]
fn an_untitled_row_is_named_after_its_site() {
    let p = auto(b"name,url,username,password\n,https://a.example.com/x,u,p\n,,u,p\n");
    assert_eq!(titles(&p), ["a.example.com", "Untitled"]);
}

#[test]
fn reads_the_onepassword_csv_sample() {
    let p = auto(ONEPASSWORD_CSV);
    assert_eq!(titles(&p), ["Example Mail", "Wifi", "Bank"]);
    assert_eq!(p.skipped, [(3, SkipReason::Deleted)]);
    assert_eq!(p.unsupported, counts(&[(Unsupported::Totp, 1)]));
    assert_eq!(p.drafts[0].notes.expose(), "Tags: personal, mail");
    assert_eq!(p.drafts[1].kind, ItemType::Note);
    assert_eq!(p.drafts[2].kind, ItemType::Login);
    assert_eq!(p.drafts[2].urls, ["https://bank.example.co.uk"]);
}

#[test]
fn reads_older_onepassword_csv_headers_and_vault_names() {
    let p = auto(
        b"\"Notes\",\"Password\",\"Title\",\"Type\",\"Website\",\"Username\",\"Vault\"\n\
          n,p,T,Login,example.com,u,Family\n,4111,C,Credit Card,,,Family\n",
    );
    assert_eq!(p.drafts[0].folder.as_deref(), Some("Family"));
    assert_eq!(p.drafts[0].urls, ["https://example.com"]);
    assert_eq!(p.skipped, [(2, SkipReason::UnsupportedType)]);
}

#[test]
fn reads_the_bitwarden_sample() {
    let p = auto(BITWARDEN);
    assert_eq!(titles(&p), ["Git host", "Door code"]);
    let git = &p.drafts[0];
    assert_eq!(git.urls, ["https://git.example.com"]);
    assert_eq!(git.password.expose(), "git-pass");
    assert_eq!(git.folder.as_deref(), Some("Work"));
    assert_eq!(git.notes.expose(), "Address: androidapp://com.example.git");
    assert_eq!(p.drafts[1].kind, ItemType::Note);
    assert_eq!(p.drafts[1].folder, None);
    assert_eq!(
        p.skipped,
        [(3, SkipReason::UnsupportedType), (4, SkipReason::Deleted)]
    );
    assert_eq!(
        p.unsupported,
        counts(&[
            (Unsupported::Totp, 1),
            (Unsupported::Passkey, 1),
            (Unsupported::CustomField, 1),
            (Unsupported::PasswordHistory, 1),
        ])
    );
}

#[test]
fn reads_bitwarden_collections_archives_and_odd_items() {
    let file = json!({
        "encrypted": false,
        "collections": [{"id": "c", "name": "Team"}],
        "items": [
            {"type": 1, "name": "A", "collectionIds": ["c"], "login": null,
             "attachments": [{}, {}]},
            {"type": 1, "name": "B", "archivedDate": "2026-01-01T00:00:00Z"},
            "junk",
            {"type": 1, "name": null},
        ]
    })
    .to_string();
    let p = auto(file.as_bytes());
    assert_eq!(p.drafts[0].folder.as_deref(), Some("Team"));
    assert_eq!(
        p.skipped,
        [
            (2, SkipReason::Deleted),
            (3, SkipReason::Malformed),
            (4, SkipReason::Empty)
        ]
    );
    assert_eq!(p.unsupported, counts(&[(Unsupported::Attachment, 2)]));
}

#[test]
fn reads_the_1pux_sample() {
    let p = auto(ONEPASSWORD_PUX);
    assert_eq!(titles(&p), ["Shop", "Alarm", "Router"]);
    let shop = &p.drafts[0];
    assert_eq!(shop.username, "ada@example.com");
    assert_eq!(shop.password.expose(), "shop-pass");
    assert_eq!(
        shop.urls,
        ["https://shop.example.com", "https://account.example.com"]
    );
    assert_eq!(shop.notes.expose(), "Tags: home");
    assert_eq!(shop.folder.as_deref(), Some("Personal"));
    assert_eq!(p.drafts[1].kind, ItemType::Note);
    assert_eq!(p.drafts[1].notes.expose(), "Code 0000");
    assert_eq!(p.drafts[2].password.expose(), "router-pass");
    assert_eq!(
        p.skipped,
        [(4, SkipReason::Deleted), (5, SkipReason::UnsupportedType)]
    );
    assert_eq!(
        p.unsupported,
        counts(&[
            (Unsupported::Totp, 1),
            (Unsupported::Attachment, 1),
            (Unsupported::CustomField, 1),
            (Unsupported::PasswordHistory, 1),
        ])
    );
}

#[test]
fn reads_wrapped_and_trashed_1pux_items() {
    let data = json!({"accounts": [{"vaults": [{"attrs": {"name": "V"}, "items": [
        {"item": {"categoryUuid": "001", "overview": {"title": "Wrapped"}}},
        {"categoryUuid": "001", "trashed": true},
        {"file": {"attrs": {}}},
        {"overview": {"title": "no category"}},
    ]}]}]})
    .to_string();
    let p = parse(Source::OnePasswordPux, &pux(&data)).unwrap();
    assert_eq!(titles(&p), ["Wrapped"]);
    assert_eq!(
        p.skipped,
        [
            (2, SkipReason::Deleted),
            (3, SkipReason::UnsupportedType),
            (4, SkipReason::Malformed)
        ]
    );
}

#[test]
fn only_export_data_is_read_from_the_archive() {
    let file = zip_of(&[
        ("../../etc/passwd", "root"),
        ("export.data", r#"{"accounts":[]}"#),
    ]);
    assert_eq!(auto(&file), Parsed::default());
}

#[test]
fn debug_output_hides_secrets() {
    let p = format!("{:?}", auto(CHROME));
    assert!(!p.contains("correct horse") && !p.contains("Security question"));
}

// -- 500 items from each source ----------------------------------------------

const N: usize = 500;

/// Every tenth entry is one that is left out.
fn kept() -> usize {
    N - N / 10
}

fn check_500(bytes: &[u8], source: Source, left_out: SkipReason, totp: usize) {
    assert_eq!(detect(bytes), Ok(source));
    let p = parse(source, bytes).unwrap();
    assert_eq!(p.drafts.len(), kept(), "{source:?}");
    assert_eq!(p.skipped.len(), N / 10);
    assert!(
        p.skipped
            .iter()
            .all(|(row, r)| row % 10 == 0 && *r == left_out)
    );
    assert_eq!(
        p.unsupported.get(&Unsupported::Totp).copied().unwrap_or(0),
        totp
    );
    let last = &p.drafts[p.drafts.len() - 1];
    assert_eq!(last.username, "user499");
    assert_eq!(last.password.expose(), "pw-499");
    assert_eq!(last.urls, ["https://site499.example.com"]);
}

fn url(i: usize) -> String {
    format!("https://site{i}.example.com/login")
}

#[test]
fn imports_500_chrome_rows() {
    let mut csv = String::from("name,url,username,password,note\r\n");
    for i in 1..=N {
        if i % 10 == 0 {
            csv.push_str("broken,row\r\n");
        } else {
            csv.push_str(&format!("Site {i},{},user{i},pw-{i},\r\n", url(i)));
        }
    }
    check_500(csv.as_bytes(), Source::ChromeCsv, SkipReason::Malformed, 0);
}

#[test]
fn imports_500_onepassword_rows() {
    let mut csv =
        String::from("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n");
    for i in 1..=N {
        let archived = i % 10 == 0;
        let otp = if i % 5 == 1 { "otpauth://totp/x" } else { "" };
        csv.push_str(&format!(
            "Site {i},{},user{i},pw-{i},{otp},false,{archived},,\n",
            url(i)
        ));
    }
    check_500(
        csv.as_bytes(),
        Source::OnePasswordCsv,
        SkipReason::Deleted,
        100,
    );
}

#[test]
fn imports_500_bitwarden_items() {
    let items: Vec<_> = (1..=N)
        .map(|i| {
            json!({
                "type": if i % 10 == 0 { 3 } else { 1 },
                "name": format!("Site {i}"),
                "login": {
                    "uris": [{"uri": url(i)}],
                    "username": format!("user{i}"),
                    "password": format!("pw-{i}"),
                    "totp": (i % 5 == 1).then_some("JBSWY3DPEHPK3PXP"),
                },
            })
        })
        .collect();
    let file = json!({"encrypted": false, "folders": [], "items": items}).to_string();
    check_500(
        file.as_bytes(),
        Source::BitwardenJson,
        SkipReason::UnsupportedType,
        100,
    );
}

#[test]
fn imports_500_1pux_items() {
    let items: Vec<_> = (1..=N)
        .map(|i| {
            let totp = if i % 5 == 1 { "otpauth://totp/x" } else { "" };
            json!({
                "categoryUuid": "001",
                "state": if i % 10 == 0 { "archived" } else { "active" },
                "details": {
                    "loginFields": [
                        {"designation": "username", "value": format!("user{i}")},
                        {"designation": "password", "value": format!("pw-{i}")},
                    ],
                    "sections": [{"fields": [{"value": {"totp": totp}}]}],
                },
                "overview": {"title": format!("Site {i}"), "url": url(i)},
            })
        })
        .collect();
    let data = json!({"accounts": [{"vaults": [{"attrs": {"name": "Personal"}, "items": items}]}]});
    check_500(
        &pux(&data.to_string()),
        Source::OnePasswordPux,
        SkipReason::Deleted,
        100,
    );
}

// -- review findings ---------------------------------------------------------

#[test]
fn an_unterminated_quote_is_damage_not_a_silently_swallowed_tail() {
    let csv = b"name,url,username,password,note\nA,a.example.com,u,p,\"oops\n\
                B,b.example.com,u2,p2,\nC,c.example.com,u3,p3,\n";
    assert_eq!(parse(Source::ChromeCsv, csv), Err(ImportError::Damaged));
    // Quotes that the reader takes literally are not damage.
    let p = auto(b"name,url,username,password\nA,a.example.com,5\" pipe,\"p\"\"q\"\n");
    assert_eq!(p.drafts[0].username, "5\" pipe");
    assert_eq!(p.drafts[0].password.expose(), "p\"q");
    // A closing quote followed by more text, then another field.
    let p = auto(b"name,url,username,password\nA,a.example.com,\"a\"b\"c,pw\n");
    assert_eq!(p.drafts[0].password.expose(), "pw");
}

#[test]
fn an_email_or_mailto_address_never_becomes_a_site() {
    let p = auto(
        b"name,url,username,password\nA,mailto:ada@example.com,u,p\n\
          B,ada@example.com,u,p\nC,https://ada@example.org/x,u,p\nD,example.net/@ada,u,p\n",
    );
    assert!(p.drafts[0].urls.is_empty() && p.drafts[1].urls.is_empty());
    assert_eq!(
        p.drafts[0].notes.expose(),
        "Address: mailto:ada@example.com"
    );
    assert_eq!(p.drafts[2].urls, ["https://example.org"]);
    assert_eq!(p.drafts[3].urls, ["https://example.net"]);
}

#[test]
fn a_file_of_millions_of_tiny_values_is_refused_before_it_is_built() {
    let json = format!("{{\"accounts\":[],\"x\":[{}1]}}", "1,".repeat(5_000_000));
    assert_eq!(
        parse(Source::OnePasswordPux, &pux(&json)),
        Err(ImportError::TooLarge)
    );
    let bitwarden = format!("{{\"items\":[{}1]}}", "1,".repeat(5_000_000));
    assert_eq!(detect(bitwarden.as_bytes()), Err(ImportError::TooLarge));
    let rows = format!("name,url,username,password\n{}", "a\n".repeat(5_000_000));
    assert_eq!(
        parse(Source::ChromeCsv, rows.as_bytes()),
        Err(ImportError::TooLarge)
    );
}

#[test]
fn undesignated_1pux_login_fields_are_counted_not_dropped() {
    let data = json!({"accounts": [{"vaults": [{"items": [{
        "categoryUuid": "001",
        "overview": {"title": "T"},
        "details": {"loginFields": [
            {"designation": "username", "value": "u", "fieldType": "T"},
            {"designation": "password", "value": "p", "fieldType": "P"},
            {"designation": "", "value": "4321", "fieldType": "P", "name": "pin"},
            {"designation": "", "value": "acme", "fieldType": "T", "name": "tenant"},
            {"designation": "", "value": "", "fieldType": "T"},
            {"designation": "", "value": "✓", "fieldType": "C", "name": "remember"},
            {"designation": "", "value": "Sign in", "fieldType": "B"},
        ]},
    }]}]}]})
    .to_string();
    let p = parse(Source::OnePasswordPux, &pux(&data)).unwrap();
    assert_eq!(p.unsupported, counts(&[(Unsupported::CustomField, 2)]));
}

#[test]
fn a_row_with_a_secret_or_an_address_is_never_taken_for_empty_or_a_note() {
    let p = auto(b"name,url,username,password\n,a.example.com,,\n");
    assert_eq!(titles(&p), ["a.example.com"]);
    let p = auto(
        b"Title,Url,Username,Password,OTPAuth,Archived,Notes\n\
          A,,,pw,,,n\nB,,,,otpauth://totp/x,,n\nC,,u,,,,n\nD,a.example.com,,,,,n\n",
    );
    assert!(p.drafts.iter().all(|d| d.kind == ItemType::Login));
    assert_eq!(p.drafts.len(), 4);
}

#[test]
fn a_repeated_column_keeps_the_first_and_counts_the_second() {
    let p = auto(b"name,url,username,password,password\nA,,u,first,second\n");
    assert_eq!(p.drafts[0].password.expose(), "first");
    assert_eq!(p.unsupported, counts(&[(Unsupported::CustomField, 1)]));
}

#[test]
fn every_1pux_deleted_state_is_left_out_and_a_document_is_counted() {
    let data = json!({"accounts": [{"vaults": [{"items": [
        {"categoryUuid": "001", "state": "deleted", "overview": {"title": "a"}},
        {"categoryUuid": "001", "state": "trashed", "overview": {"title": "b"}},
        {"categoryUuid": "001", "overview": {"title": "c"},
         "details": {"documentAttributes": {"fileName": "f"}}},
    ]}]}]})
    .to_string();
    let p = parse(Source::OnePasswordPux, &pux(&data)).unwrap();
    assert_eq!(
        p.skipped,
        [(1, SkipReason::Deleted), (2, SkipReason::Deleted)]
    );
    assert_eq!(p.unsupported, counts(&[(Unsupported::Attachment, 1)]));
}

// -- headers close to the ones we read ----------------------------------------

#[test]
fn chrome_edge_and_brave_headers_are_read() {
    // Edge and Brave write Chrome's columns; older versions have no note.
    for header in [
        "name,url,username,password,note",
        "name,url,username,password",
    ] {
        let note = if header.ends_with("note") { ",n" } else { "" };
        let csv = format!("{header}\nSite,https://a.example.com/,u,p{note}\n");
        let p = auto(csv.as_bytes());
        assert_eq!(titles(&p), ["Site"], "{header}");
        assert!(p.unsupported.is_empty());
    }
}

#[test]
fn other_managers_headers_are_unrecognised() {
    for header in [
        // LastPass, current and older.
        "url,username,password,totp,extra,name,grouping,fav",
        "url,username,password,extra,name,grouping,fav",
        // Firefox.
        r#""url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged""#,
        // Safari and Apple Passwords.
        "Title,URL,Username,Password,Notes,OTPAuth",
        // KeePassXC.
        r#""Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created""#,
        // Proton Pass, NordPass, Dashlane, Bitwarden's CSV.
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault",
        "name,url,username,password,note,cardholdername,cardnumber,cvc,expirydate",
        "username,username2,username3,title,password,note,url,category,otpSecret",
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
    ] {
        let csv = format!("{header}\n");
        assert_eq!(
            detect(csv.as_bytes()),
            Err(ImportError::Unrecognised),
            "{header}"
        );
        // Naming the source does not get it read either.
        for source in [Source::ChromeCsv, Source::OnePasswordCsv] {
            assert_eq!(
                parse(source, csv.as_bytes()),
                Err(ImportError::Unrecognised),
                "{header}"
            );
        }
    }
}

// -- size limits --------------------------------------------------------------

fn one_row(title: &str, user: &str, password: &str, notes: &str) -> Parsed {
    let csv = format!("name,url,username,password,note\n{title},,{user},{password},{notes}\n");
    parse(Source::ChromeCsv, csv.as_bytes()).unwrap()
}

#[test]
fn a_row_too_big_for_one_frame_is_skipped_as_too_large() {
    // Characters, not bytes.
    let n = |len| "é".repeat(len);
    let p = one_row(&n(1_000), &n(1_000), &n(10_000), &n(100_000));
    assert_eq!((p.drafts.len(), p.skipped.len()), (1, 0));
    for p in [
        one_row(&n(1_001), "u", "p", ""),
        one_row("t", &n(1_001), "p", ""),
        one_row("t", "u", &n(10_001), ""),
        one_row("t", "u", "p", &n(100_001)),
    ] {
        assert!(p.drafts.is_empty());
        assert_eq!(p.skipped, [(1, SkipReason::TooLarge)]);
    }
}

#[test]
fn what_is_added_to_the_notes_counts_towards_their_limit() {
    let data = json!({"accounts": [{"vaults": [{"items": [{
        "categoryUuid": "001",
        "overview": {"title": "T", "tags": ["home"]},
        "details": {
            "notesPlain": "n".repeat(100_000),
            "sections": [{"fields": [{"value": {"totp": "x"}}]}],
        },
    }]}]}]})
    .to_string();
    let p = parse(Source::OnePasswordPux, &pux(&data)).unwrap();
    assert_eq!(p.skipped, [(1, SkipReason::TooLarge)]);
    // Nothing is counted for a row that is not imported.
    assert!(p.unsupported.is_empty());
}

#[test]
fn addresses_past_the_fiftieth_go_to_the_notes() {
    let uris: Vec<_> = (1..=52)
        .map(|i| json!({"uri": format!("https://s{i}.example.com/")}))
        .collect();
    let file = json!({"items": [{"type": 1, "name": "A", "login": {"uris": uris}}]}).to_string();
    let p = auto(file.as_bytes());
    assert_eq!(p.drafts[0].urls.len(), 50);
    assert_eq!(p.drafts[0].urls[49], "https://s50.example.com");
    assert_eq!(
        p.drafts[0].notes.expose(),
        "Address: https://s51.example.com/\nAddress: https://s52.example.com/"
    );
}

#[test]
fn an_impossibly_long_host_is_not_an_address() {
    let host = "é".repeat(2_000);
    for url in [host.clone(), format!("https:////{host}/x")] {
        let p = one_row_with_url(&url);
        assert!(p.drafts[0].urls.is_empty());
        assert_eq!(p.drafts[0].notes.expose(), format!("Address: {url}"));
    }
    // A long path is an ordinary address.
    let p = one_row_with_url(&format!("https://a.example.com/{host}"));
    assert_eq!(p.drafts[0].urls, ["https://a.example.com"]);
}

fn one_row_with_url(url: &str) -> Parsed {
    let csv = format!("name,url,username,password\nA,{url},u,p\n");
    auto(csv.as_bytes())
}

// -- Voult's own -------------------------------------------------------------

fn recovery_file(vault: VaultId) -> (Vec<u8>, crate::crypto::RecoveryPubs) {
    let secret = RecoverySecret::generate();
    let pubs = secret.keys().pubs();
    let file = RecoveryFile {
        vault_id: vault,
        secret,
    };
    (recovery::build(&file, None, 0).to_vec(), pubs)
}

fn exported(sso: usize) -> Exported {
    let folder = FolderId::random();
    let item = ExportedItem {
        kind: ItemType::Login,
        title: String::new(),
        username: String::new(),
        password: Secret::default(),
        urls: vec![
            "https://example.com/path".into(),
            "javascript:alert(1)".into(),
        ],
        sso: (0..sso)
            .map(|i| SsoSignIn {
                provider: SsoProvider::Github,
                account: format!("a{i}"),
            })
            .collect(),
        notes: Secret::new(",".repeat(MAX_VALUES + 1)),
        folder: Some(folder),
        favicon: "data:image/png;base64,AA".into(),
        created_ms: 1,
        modified_ms: 2,
    };
    Exported {
        items: vec![item],
        folders: vec![(folder, "Work".into())],
    }
}

#[test]
fn an_export_says_what_is_wrong_with_it() {
    let vault = VaultId([7; 32]);
    let (file, pubs) = recovery_file(vault);
    let mut plain = exported(1);
    plain.items[0].notes = Secret::new("n");
    let sealed = seal_export(&plain, vault, &pubs).unwrap();
    assert_eq!(detect(&sealed), Ok(Source::Voult));
    assert_eq!(parse_export(&sealed, &file).unwrap().skipped.len(), 0);

    let other = recovery_file(vault).0;
    let wrong = |file: &[u8], key: &[u8]| parse_export(file, key).unwrap_err();
    assert_eq!(wrong(&sealed, &other), ImportError::WrongRecoveryFile);
    assert_eq!(wrong(&sealed, b"%PDF-1.4"), ImportError::NotRecoveryFile);
    assert_eq!(wrong(&sealed, &sealed), ImportError::NotRecoveryFile);
    assert_eq!(wrong(&file, &file), ImportError::Unrecognised);
    let mut bad = sealed.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(wrong(&bad, &file), ImportError::Damaged);
    // Cut anywhere, or one bit changed anywhere: refused, never a panic.
    for end in [0, 1, 9, 40, 41, 43, 60, 140, sealed.len() - 1] {
        assert!(parse_export(&sealed[..end], &file).is_err(), "{end}");
    }
    for at in (0..200).step_by(3) {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        // The vault id is bound too.
        assert!(parse_export(&bad, &file).is_err(), "{at}");
    }
}

#[test]
fn an_export_is_held_to_the_same_rules_as_other_files() {
    let vault = VaultId([7; 32]);
    let (file, pubs) = recovery_file(vault);
    let parse = |e: &Exported| parse_export(&seal_export(e, vault, &pubs).unwrap(), &file).unwrap();
    // Commas in notes are not structure; the notes are still too long.
    assert_eq!(parse(&exported(0)).skipped, [(1, SkipReason::TooLarge)]);
    let mut good = exported(2);
    good.items[0].notes = Secret::new("a\r\nb");
    let draft = parse(&good).drafts.remove(0);
    assert_eq!(draft.urls, ["https://example.com"]);
    assert_eq!(draft.notes.expose(), "a\nb\n\nAddress: javascript:alert(1)");
    assert_eq!(
        (draft.title.as_str(), draft.favicon.as_str()),
        ("example.com", "")
    );
    assert_eq!(
        (draft.sso.len(), draft.folder.as_deref()),
        (2, Some("Work"))
    );
    good.items[0].sso = exported(51).items.remove(0).sso;
    assert_eq!(parse(&good).skipped, [(1, SkipReason::TooLarge)]);
}

#[test]
fn voult_csv_is_told_from_chrome_and_a_folder_column_elsewhere_is_still_custom() {
    let ours = b"name,url,username,password,note,type,folder\n\
        N,,,,\"a\nb\",note,Work\nL,\"https://a.example\nhttps://b.example\",u,p,,login,\n";
    assert_eq!(detect(ours), Ok(Source::VoultCsv));
    let parsed = auto(ours);
    let [note, login] = &parsed.drafts[..] else {
        panic!("{parsed:?}")
    };
    assert_eq!(
        (note.kind, note.folder.as_deref()),
        (ItemType::Note, Some("Work"))
    );
    assert_eq!((login.urls.len(), login.folder.as_deref()), (2, None));
    assert!(parsed.unsupported.is_empty());
    let other = b"name,url,username,password,folder\nL,https://a.example,u,p,Work\n";
    assert_eq!(detect(other), Ok(Source::ChromeCsv));
    let parsed = auto(other);
    assert_eq!(parsed.drafts[0].folder, None);
    assert_eq!(parsed.unsupported, counts(&[(Unsupported::CustomField, 1)]));
}

#[test]
fn voults_own_files_keep_every_address_that_can_be_saved() {
    let kept = [
        "https://a.example",
        "androidapp://com.example",
        "ssh://git@host:22",
        "me@example.com",
        "the router",
    ];
    let row = format!(
        "A,\"{}\njavascript:alert(1)\",u,p,,login,\n",
        kept.join("\n")
    );
    let csv = format!("name,url,username,password,note,type,folder\n{row}");
    let draft = auto(csv.as_bytes()).drafts.remove(0);
    assert_eq!(draft.urls, kept);
    assert_eq!(draft.notes.expose(), "Address: javascript:alert(1)");

    let vault = VaultId([7; 32]);
    let (file, pubs) = recovery_file(vault);
    let mut mine = exported(0);
    mine.items[0].notes = Secret::default();
    mine.items[0].urls = kept.map(String::from).to_vec();
    let sealed = seal_export(&mine, vault, &pubs).unwrap();
    assert_eq!(parse_export(&sealed, &file).unwrap().drafts[0].urls, kept);
}

/// `testdata/export-v1.voult` was built by `tests/vectors.py`, without this
/// crate, for the secret in `testdata/recovery-v2.pdf`.
#[test]
fn opens_an_export_that_was_built_without_this_code() {
    let file = include_bytes!("../../testdata/export-v1.voult");
    assert_eq!(
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(file)),
        "420e0b80071aed38f9a71ccaf2ec37b8de052f58c04351318ee73f6d1f4296b1"
    );
    let got = open_export(file, include_bytes!("../../testdata/recovery-v2.pdf")).unwrap();
    let folder = FolderId([7; 16]);
    assert_eq!(got.folders, [(folder, "Work".to_owned())]);
    assert_eq!(got.items.len(), 1);
    let item = &got.items[0];
    assert_eq!(item.kind, ItemType::Login);
    assert_eq!(
        (item.title.as_str(), item.username.as_str()),
        ("Example", "ada")
    );
    assert_eq!(item.password.expose(), "correct horse");
    assert_eq!(item.urls, ["https://example.com"]);
    let sso = SsoSignIn {
        provider: SsoProvider::Github,
        account: "ada".into(),
    };
    assert_eq!(item.sso, [sso]);
    assert_eq!(item.notes.expose(), "a note, [with] {marks}");
    assert_eq!((item.folder, item.favicon.as_str()), (Some(folder), ""));
    assert_eq!(
        (item.created_ms, item.modified_ms),
        (1_700_000_000_000, 1_700_000_000_001)
    );
}
