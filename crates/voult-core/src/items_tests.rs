use std::collections::BTreeMap;

use super::*;
use crate::fold::{Field, State, Write};
use crate::ids::{FolderId, FrameHash, PrincipalId};
use crate::ops::Secret;

fn item(fields: Vec<(&str, Value)>) -> Item {
    let write = |value| Write {
        value,
        frame: FrameHash([0; 32]),
        author: PrincipalId([0; 32]),
        created_ms: 0,
    };
    Item {
        fields: fields
            .into_iter()
            .map(|(name, value)| {
                let field = Field {
                    writes: vec![write(value)],
                    rivals: vec![],
                };
                (name.to_owned(), field)
            })
            .collect::<BTreeMap<_, _>>(),
        trashed: false,
        created_ms: 0,
        modified_ms: 0,
        two_versions: false,
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}
fn urls(list: &[&str]) -> Value {
    Value::UrlList(list.iter().map(|u| u.to_string()).collect())
}
fn sso(provider: SsoProvider, account: &str) -> SsoSignIn {
    SsoSignIn {
        provider,
        account: account.into(),
    }
}
fn methods(list: &[(SsoProvider, &str)]) -> Value {
    Value::SsoList(list.iter().map(|&(p, a)| sso(p, a)).collect())
}
fn login(username: &str, url: &str) -> Item {
    item(vec![(USERNAME, text(username)), (URLS, urls(&[url]))])
}

use SsoProvider::{Apple, Github, Google, Microsoft};

#[test]
fn normalize_name_keeps_capitals() {
    for name in ["Test", "WORK", "Personal"] {
        assert_eq!(normalize_name(name).as_deref(), Some(name));
    }
}

#[test]
fn normalize_name_strips_characters_that_reorder_text() {
    let hidden = "a\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}b";
    assert_eq!(normalize_name(hidden).as_deref(), Some("ab"));
}

#[test]
fn normalize_name_collapses_whitespace_and_strips_controls() {
    assert_eq!(
        normalize_name("  My   Folder  ").as_deref(),
        Some("My Folder")
    );
    assert_eq!(
        normalize_name("A\u{0}B\u{1f}C\u{7f}D\u{9b}").as_deref(),
        Some("ABCD")
    );
    assert_eq!(
        normalize_name("\u{feff}a\u{a0}\u{3000}b").as_deref(),
        Some("a b")
    );
}

#[test]
fn normalize_name_enforces_1_to_48_characters() {
    for blank in ["", "   ", "\n\t"] {
        assert_eq!(normalize_name(blank), None);
    }
    assert!(normalize_name(&"é".repeat(48)).is_some());
    assert_eq!(normalize_name(&"x".repeat(49)), None);
}

#[test]
fn accounts_compare_without_case_or_surrounding_space() {
    assert_eq!(normalize_account("  Me@Gmail.com "), "me@gmail.com");
}

#[test]
fn accounts_are_trimmed_like_javascript_does() {
    assert_eq!(
        normalize_account("\u{feff}Me@Gmail.com\u{a0}"),
        "me@gmail.com"
    );
    let blank = upsert_sso(&[], sso(Github, "\u{feff}"));
    assert_eq!(blank, [sso(Github, "")]);
    assert!(sso(Github, " \u{feff} ").is_provider_only());
}

#[test]
fn upsert_sso_appends_once() {
    let first = upsert_sso(&[], sso(Google, "me@gmail.com"));
    assert_eq!(first, [sso(Google, "me@gmail.com")]);
    assert_eq!(upsert_sso(&first, sso(Google, "ME@GMAIL.COM")), first);
    assert_eq!(upsert_sso(&first, sso(Google, "me@acme.com")).len(), 2);
    assert_eq!(upsert_sso(&first, sso(Github, "me@gmail.com")).len(), 2);
}

#[test]
fn upsert_sso_treats_provider_only_as_one_method() {
    let first = upsert_sso(&[], sso(Github, "   "));
    assert_eq!(first, [sso(Github, "")]);
    assert!(first[0].is_provider_only());
    assert_eq!(upsert_sso(&first, sso(Github, "")), first);
    assert_eq!(upsert_sso(&first, sso(Google, "")).len(), 2);
}

#[test]
fn upsert_sso_trims_and_bounds_the_account() {
    assert_eq!(
        upsert_sso(&[], sso(Google, "  me@gmail.com  "))[0].account,
        "me@gmail.com"
    );
    assert_eq!(upsert_sso(&[], sso(Google, &"x".repeat(320))).len(), 1);
    assert_eq!(upsert_sso(&[], sso(Google, &"x".repeat(321))), []);
    // Characters, not bytes.
    assert_eq!(upsert_sso(&[], sso(Google, &"é".repeat(320))).len(), 1);
}

#[test]
fn unknown_providers_are_rejected() {
    let parse = |json| serde_json::from_str::<SsoSignIn>(json);
    assert_eq!(
        parse(r#"{"provider":"github","account":""}"#).unwrap(),
        sso(Github, "")
    );
    assert!(parse(r#"{"provider":"yahoo","account":"me@yahoo.com"}"#).is_err());
    assert!(parse(r#"{"provider":"google"}"#).is_err());
}

#[test]
fn provider_of_origin_knows_account_domains_and_subdomains() {
    for (origin, provider) in [
        ("https://github.com", Github),
        ("https://gist.github.com:8443/x", Github),
        ("https://mail.google.com", Google),
        ("gmail.com", Google),
        ("https://outlook.com", Microsoft),
        ("https://www.icloud.com.", Apple),
    ] {
        assert_eq!(provider_of_origin(origin), Some(provider), "{origin}");
    }
    for origin in [
        "https://github.com.evil.test",
        "https://notgithub.com",
        "https://github.com@evil.com",
        "https://google.com",
        "https://us.posthog.com",
        "http://github.com",
        "GitHub (work)",
        "",
    ] {
        assert_eq!(provider_of_origin(origin), None, "{origin}");
    }
}

#[test]
fn sso_accounts_offers_known_accounts_once_in_first_seen_order() {
    let items = [
        item(vec![(SSO, methods(&[(Google, "me@gmail.com")]))]),
        item(vec![(SSO, methods(&[(Google, "ME@GMAIL.COM")]))]),
        item(vec![(SSO, methods(&[(Google, "work@acme.com")]))]),
        item(vec![(SSO, methods(&[(Github, "octocat")]))]),
        item(vec![(SSO, methods(&[(Github, "")]))]),
    ];
    assert_eq!(
        sso_accounts(items.iter(), Google),
        ["me@gmail.com", "work@acme.com"]
    );
    assert_eq!(sso_accounts(items.iter(), Github), ["octocat"]);
    assert!(sso_accounts(items.iter(), Apple).is_empty());
}

#[test]
fn sso_accounts_counts_logins_on_the_providers_domain() {
    let items = [
        login("lucytang1", "https://github.com"),
        login("sarang@example.com", "https://us.posthog.com"),
    ];
    assert_eq!(sso_accounts(items.iter(), Github), ["lucytang1"]);
    assert!(sso_accounts(items.iter(), Apple).is_empty());
}

#[test]
fn sso_accounts_uses_the_identity_of_a_method_that_names_none() {
    let mut both = login("me@gmail.com", "https://mail.google.com");
    both.fields
        .extend(item(vec![(SSO, methods(&[(Google, "me@gmail.com")]))]).fields);
    let mut unnamed = login("gmail", "https://example.com");
    unnamed
        .fields
        .extend(item(vec![(SSO, methods(&[(Google, "")]))]).fields);
    assert_eq!(
        sso_accounts([both, unnamed].iter(), Google),
        ["me@gmail.com", "gmail"]
    );
}

#[test]
fn sso_accounts_trims_like_javascript_does() {
    let items = [
        login("\u{feff}", "https://github.com"),
        login("\u{feff}octocat\u{a0}", "https://github.com"),
    ];
    assert_eq!(sso_accounts(items.iter(), Github), ["octocat"]);
}

#[test]
fn sso_accounts_skips_the_trash() {
    let mut gone = login("old", "https://github.com");
    gone.trashed = true;
    assert!(sso_accounts([gone].iter(), Github).is_empty());
}

#[test]
fn find_for_account_needs_the_same_origin_and_account() {
    let items = BTreeMap::from([
        (ItemId([1; 16]), login("me@gmail.com", "https://notion.so")),
        (ItemId([2; 16]), login("me@acme.com", "notion.so/login")),
        (ItemId([3; 16]), login("me@gmail.com", "https://figma.com")),
        (ItemId([4; 16]), login("", "https://notion.so")),
    ]);
    let find = |origin, account| find_for_account(items.iter(), origin, account);
    assert_eq!(
        find("https://notion.so", "ME@ACME.com"),
        Some(ItemId([2; 16]))
    );
    assert_eq!(
        find("https://figma.com", "me@gmail.com"),
        Some(ItemId([3; 16]))
    );
    assert_eq!(find("https://notion.so", "nobody@new.com"), None);
    assert_eq!(find("https://notion.so", ""), None);
    // Related is not enough to merge a capture into an item.
    assert_eq!(find("https://www.notion.so", "me@gmail.com"), None);
}

#[test]
fn find_for_account_skips_trash_and_notes() {
    let mut trashed = login("me", "https://a.com");
    trashed.trashed = true;
    let mut note = login("me", "https://a.com");
    note.fields.extend(item(vec![(TYPE, text("note"))]).fields);
    let items = [(ItemId([1; 16]), trashed), (ItemId([2; 16]), note)];
    let found = find_for_account(items.iter().map(|(i, v)| (i, v)), "https://a.com", "me");
    assert_eq!(found, None);
}

#[test]
fn sanitize_favicon_keeps_only_remote_http_urls() {
    for ok in [
        "https://a.com/favicon.ico",
        " HTTP://a.com ",
        "https://a.com:8/i?v=1",
    ] {
        assert_eq!(sanitize_favicon(ok).as_deref(), Some(ok.trim()));
    }
    let long = format!("https://a.com/{}", "x".repeat(2048));
    for bad in [
        "",
        "javascript:alert(1)",
        "data:image/png;base64,AA",
        "chrome://favicon/x",
        "/favicon.ico",
        "//a.com/i",
        "https:///i",
        "https://",
        "https://a.com/i con",
        "https://a.com/\u{1}",
        &long,
    ] {
        assert_eq!(sanitize_favicon(bad), None, "{bad}");
    }
}

#[test]
fn typed_reads_default_when_a_field_is_absent_or_of_another_kind() {
    let empty = item(vec![]);
    assert_eq!(empty.text(TITLE), "");
    assert_eq!(empty.item_type(), ItemType::Login);
    assert!(empty.urls().is_empty() && empty.sso().is_empty() && !empty.has_password());
    let odd = item(vec![
        (URLS, text("https://a.com")),
        (PASSWORD, Value::Empty),
    ]);
    assert!(odd.urls().is_empty() && !odd.has_password());

    let full = item(vec![
        (TYPE, text("note")),
        (PASSWORD, Value::Secret(Secret::new("pw"))),
        (NOTES, Value::Note(Secret::new("remember"))),
    ]);
    assert_eq!(full.item_type(), ItemType::Note);
    assert!(full.has_password());
    assert_eq!(full.text(NOTES), "remember");
}

#[test]
fn identity_names_the_method_when_no_account_is_known() {
    let identity = |fields| item(fields).identity();
    assert_eq!(
        identity(vec![(SSO, methods(&[(Github, ""), (Github, "")]))]),
        "Sign in with GitHub"
    );
    assert_eq!(
        identity(vec![(
            SSO,
            methods(&[(Google, "me@gmail.com"), (Github, "")])
        )]),
        "me@gmail.com"
    );
    assert_eq!(
        identity(vec![
            (USERNAME, text("site-user")),
            (SSO, methods(&[(Google, "")]))
        ]),
        "site-user"
    );
    assert_eq!(identity(vec![]), "");
}

#[test]
fn folder_of_treats_missing_and_deleted_folders_as_unfiled() {
    let (live, deleted) = (FolderId([1; 16]), FolderId([2; 16]));
    let state = State {
        folders: BTreeMap::from([(live, "Work".to_owned())]),
        ..State::default()
    };
    let in_folder = |id: FolderId| item(vec![(FOLDER, text(&id.to_string()))]);
    assert_eq!(state.folder_of(&in_folder(live)), Some(live));
    assert_eq!(state.folder_of(&in_folder(deleted)), None);
    assert_eq!(state.folder_of(&item(vec![])), None);
}
