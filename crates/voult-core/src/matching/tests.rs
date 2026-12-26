use super::*;

mod node_origins;

fn ranked(saved: &str, page: &str) -> Option<Rank> {
    rank(&[saved.to_owned()], page)
}

/// The one deliberate difference: the `url` crate refuses labels that claim to
/// be punycode and are not, where Node lets them through. Stricter, so kept.
const STRICTER_THAN_NODE: [&str; 2] = ["https://xn--.com", "https://xn--a.com"];

fn node_cases() -> impl Iterator<Item = &'static (&'static str, Option<&'static str>)> {
    node_origins::CASES
        .iter()
        .filter(|(input, _)| !STRICTER_THAN_NODE.contains(input))
}

#[test]
fn invalid_punycode_has_no_origin() {
    for input in STRICTER_THAN_NODE {
        assert_eq!(canonical_origin(input), None, "{input}");
    }
}

#[track_caller]
fn all(expected: Option<Rank>, pairs: &[(&str, &str)]) {
    for (saved, page) in pairs {
        assert_eq!(ranked(saved, page), expected, "{saved} on {page}");
        assert_eq!(ranked(page, saved), expected, "{page} on {saved}");
    }
}

#[test]
fn canonical_origin_agrees_with_node() {
    let wrong: Vec<_> = node_cases()
        .map(|(input, node)| (input, *node, canonical_origin(input)))
        .filter(|(_, node, ours)| *node != ours.as_deref())
        .collect();
    assert!(wrong.is_empty(), "(input, node, ours): {wrong:#?}");
}

#[test]
fn canonical_origin_of_its_own_result_is_unchanged() {
    for (_, origin) in node_cases() {
        if let Some(origin) = origin {
            assert_eq!(canonical_origin(origin).as_deref(), Some(*origin));
        }
    }
}

proptest::proptest! {
    #[test]
    fn canonical_origin_and_rank_never_panic(a in ".{0,200}", b in "(https?://)?.{0,60}") {
        canonical_origin(&a);
        ranked(&a, &b);
        ranked(&b, &a);
    }
}

#[test]
fn exact_ignores_path_query_default_port_userinfo_and_root_dot() {
    all(
        Some(Rank::Exact),
        &[
            ("https://a.example.com", "https://a.example.com/login?x=1"),
            ("https://example.com", "https://example.com:443/x?y=1"),
            ("https://example.com", "https://user:pw@example.com/x"),
            ("https://example.com.", "https://example.com/"),
            ("https://bücher.de", "https://bücher.de/login"),
            ("https://xn--bcher-kva.de", "https://bücher。de./x"),
            ("https://example.com:8443", "https://example.com:8443/x"),
            ("http://localhost:8080", "http://localhost:8080/x"),
            ("https://127.0.0.1", "https://127.1/x"),
        ],
    );
}

#[test]
fn any_saved_address_can_match_and_exact_beats_related() {
    let saved: Vec<String> = [
        "junk url",
        "https://www.example.com",
        "https://b.example.org",
    ]
    .map(String::from)
    .into();
    assert_eq!(rank(&saved, "https://b.example.org/x"), Some(Rank::Exact));
    assert_eq!(rank(&saved, "https://example.com"), Some(Rank::Related));
    assert_eq!(rank(&saved, "https://other.net"), None);
    assert_eq!(rank(&[], "https://example.com"), None);
}

#[test]
fn related_means_same_registrable_domain() {
    all(
        Some(Rank::Related),
        &[
            ("https://login.example.com", "https://app.example.com"),
            ("https://example.com", "https://www.example.com"),
            ("https://bank.co.uk", "https://www.bank.co.uk"),
            ("https://alice.github.io", "https://x.alice.github.io"),
            ("https://bücher.de", "https://shop.xn--bcher-kva.de"),
            // Another port is never exact, but it is the same owner.
            ("https://example.com:8443", "https://example.com:9000"),
            ("https://example.com:8443", "https://example.com"),
            // `wordpress.com` and `tumblr.com` are NOT on the Public Suffix
            // List, so their tenants count as one owner: offered behind "Use
            // here?" with both addresses shown, never filled by itself.
            ("https://wordpress.com", "https://evil.wordpress.com"),
            ("https://a.wordpress.com", "https://b.wordpress.com"),
            ("https://tumblr.com", "https://evil.tumblr.com"),
        ],
    );
}

#[test]
fn public_suffixes_separate_owners() {
    all(
        None,
        &[
            ("https://bank.co.uk", "https://other.co.uk"),
            ("https://a.github.io", "https://b.github.io"),
            // A saved bare suffix is not a wildcard for its tenants.
            ("https://github.io", "https://mallory.github.io"),
            ("https://co.uk", "https://bank.co.uk"),
            ("https://com", "https://example.com"),
            ("https://a.blogspot.com", "https://b.blogspot.com"),
            ("https://a.公司.cn", "https://b.公司.cn"),
            ("https://a.xn--p1ai", "https://b.xn--p1ai"),
            // A wildcard rule: every `*.kobe.jp` is a suffix.
            ("https://a.b.kobe.jp", "https://c.b.kobe.jp"),
        ],
    );
}

#[test]
fn lookalikes_and_url_tricks_get_nothing() {
    all(
        None,
        &[
            ("https://example.com", "https://examp1e.com"),
            ("https://example.com", "https://notexample.com"),
            ("https://example.com", "https://example.com.evil.com"),
            ("https://example.com", "https://example-com.evil.com"),
            // Cyrillic "a", in Unicode and in punycode.
            ("https://apple.com", "https://аpple.com"),
            ("https://apple.com", "https://xn--pple-43d.com"),
            ("https://example.com", "https://example.com@evil.com"),
            ("https://bank.co.uk", "https://bank.co.uk@evil.co.uk/"),
            ("https://good.com", "https://evil.com\\@good.com"),
            ("https://good.com", "https://evil.com#@good.com"),
            ("https://bank.com.", "https://evil.com."),
            ("https://github.com", "https://github.io"),
        ],
    );
}

#[test]
fn ips_loopback_and_unlisted_names_are_never_related() {
    all(
        None,
        &[
            ("https://127.0.0.1", "https://10.0.0.1"),
            ("https://1.2.3.4", "https://5.2.3.4"),
            // The dots make these names to the URL parser, not addresses.
            ("https://1.2.3.4..", "https://5.2.3.4.."),
            ("https://[::1]", "https://[::2]"),
            ("https://localhost", "https://app.localhost"),
            ("http://localhost:8080", "http://localhost:3000"),
            ("http://a.app.test", "http://b.app.test"),
            ("https://a.localhost", "https://b.localhost"),
            ("https://intranet", "https://other"),
            ("https://nas.home.lan", "https://router.home.lan"),
            ("https://a.corp", "https://b.a.corp"),
            ("https://a..example.com", "https://example.com"),
        ],
    );
}

#[test]
fn a_different_scheme_gets_nothing() {
    all(
        None,
        &[
            ("http://localhost:8080", "https://localhost:8080"),
            // Refused outright: http off loopback has no origin.
            ("https://example.com", "http://example.com"),
            ("https://example.com", "http://www.example.com"),
            ("https://example.com", "ftp://example.com"),
            ("https://example.com", "chrome-extension://example.com/"),
            ("https://example.com", "not a url at all@@"),
        ],
    );
}

#[test]
fn decide_fill_picks_only_a_single_exact_match() {
    use Rank::{Exact, Related};
    let none: &[(Rank, u8)] = &[];
    assert_eq!(decide_fill(none), FillDecision::None);
    assert_eq!(decide_fill(&[(Exact, 'a')]), FillDecision::Fill(&'a'));
    assert_eq!(
        decide_fill(&[(Related, 'b'), (Exact, 'a')]),
        FillDecision::Fill(&'a')
    );
    assert_eq!(decide_fill(&[(Related, 'b')]), FillDecision::Choose);
    assert_eq!(
        decide_fill(&[(Exact, 'a'), (Exact, 'b')]),
        FillDecision::Choose
    );
}

#[test]
fn a_page_without_a_scheme_gets_nothing() {
    // Read as a bare host these become `https://bank.com` or `https://null`,
    // the latter being how a browser names a sandboxed or `data:` page.
    for page in ["bank.com", "data:x@bank.com/,<form>", "mailto:x@bank.com"] {
        assert_eq!(ranked("https://bank.com", page), None, "{page}");
    }
    assert_eq!(ranked("null", "null"), None);
    // Saved addresses may still be bare.
    assert_eq!(ranked("bank.com", "https://bank.com/"), Some(Rank::Exact));
}
