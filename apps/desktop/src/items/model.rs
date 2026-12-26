//! Pure list logic: order, search and the words shown for a row.

use voult_core::ItemId;
use voult_core::items::{ItemType, SsoProvider, SsoSignIn};
use voult_proto::app::ItemRow;

/// Rows of one list (live or trash), prepared once so that each keystroke only
/// has to look for a substring.
#[derive(Default)]
pub struct Index {
    /// Positions in the list, sorted by title.
    order: Vec<usize>,
    /// Lower-cased title, username, addresses, sign-in providers and their
    /// accounts, by position.
    haystack: Vec<String>,
}

impl Index {
    pub fn new(rows: &[ItemRow]) -> Self {
        let titles: Vec<String> = rows.iter().map(|r| r.title.to_lowercase()).collect();
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| titles[a].cmp(&titles[b]).then(rows[a].id.cmp(&rows[b].id)));
        let haystack = rows
            .iter()
            .zip(titles)
            .map(|(row, mut text)| {
                let sso = row
                    .sso
                    .iter()
                    .flat_map(|s| [provider(s.provider), s.account.as_str()]);
                let parts = [row.username.as_str()]
                    .into_iter()
                    .chain(row.urls.iter().map(String::as_str))
                    .chain(sso);
                for part in parts {
                    // A query can hold no newline, so it never spans two parts.
                    text.push('\n');
                    text.push_str(&part.to_lowercase());
                }
                text
            })
            .collect();
        Self { order, haystack }
    }

    /// Positions of the rows that match, in title order.
    pub fn search(&self, query: &str, keep: impl Fn(usize) -> bool) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        let hit = |i: &usize| keep(*i) && self.haystack[*i].contains(&query);
        self.order.iter().copied().filter(hit).collect()
    }
}

/// The ids from `a` to `b` in the order shown, both included.
pub fn range(shown: &[ItemId], a: ItemId, b: ItemId) -> Vec<ItemId> {
    let at = |id| shown.iter().position(|&s| s == id);
    match (at(a), at(b)) {
        (Some(a), Some(b)) => shown[a.min(b)..=a.max(b)].to_vec(),
        _ => vec![b],
    }
}

/// Imported text can hold line breaks, which would spill out of a one-line row,
/// and characters that reorder it. For showing only.
pub fn one_line(text: &str) -> String {
    voult_proto::shown(text).replace(char::is_control, " ")
}

pub fn provider(sso: SsoProvider) -> &'static str {
    match sso {
        SsoProvider::Custom => "single sign-on",
        other => other.label(),
    }
}

pub fn sso_line(sso: &SsoSignIn) -> String {
    format!("Sign in with {}", provider(sso.provider))
}

/// The second line of a list row. Never empty.
pub fn subtitle(row: &ItemRow) -> String {
    if row.kind == ItemType::Note {
        return "Note".into();
    }
    if !row.username.is_empty() {
        return row.username.clone();
    }
    match row.sso.first() {
        Some(s) if !s.account.trim().is_empty() => s.account.clone(),
        Some(s) => sso_line(s),
        None => row.urls.first().map_or("No username", |u| host(u)).into(),
    }
}

/// An address without its scheme and path, for reading.
pub fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

/// What "Open" hands to the browser: web addresses only, so that a stored
/// `file:` or other scheme never starts a program.
pub fn web_address(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() || url.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return None;
    }
    match url.split_once("://") {
        Some((scheme, _)) => ["http", "https"]
            .contains(&scheme.to_ascii_lowercase().as_str())
            .then(|| url.to_string()),
        // "host:port" is an address; "mailto:someone" is not.
        None => match url
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(url)
            .split_once(':')
        {
            Some((_, port)) if port.parse::<u16>().is_err() => None,
            _ => Some(format!("https://{url}")),
        },
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*` alone: see docs/notes/gpui.md on the `test` macro.
    use super::{Index, host, range, subtitle, web_address};
    use voult_core::ItemId;
    use voult_core::items::{ItemType, SsoProvider, SsoSignIn};
    use voult_proto::app::ItemRow;

    fn row(n: u8, title: &str, username: &str, url: &str) -> ItemRow {
        ItemRow {
            id: ItemId([n; 16]),
            kind: ItemType::Login,
            title: title.into(),
            username: username.into(),
            urls: vec![url.into()],
            folder: None,
            sso: Vec::new(),
            has_password: true,
            two_versions: false,
            modified_ms: 0,
        }
    }

    #[test]
    fn sorted_by_title_and_searched_everywhere() {
        let rows = [
            row(1, "zoo", "a@x.example", "https://zoo.example"),
            row(2, "Bank", "Sam", "https://money.example"),
            row(3, "apple", "b", "https://fruit.example"),
        ];
        let index = Index::new(&rows);
        assert_eq!(index.search("", |_| true), [2, 1, 0]);
        assert_eq!(index.search("SAM", |_| true), [1]);
        assert_eq!(index.search(" money ", |_| true), [1]);
        assert_eq!(index.search("example", |i| i != 1), [2, 0]);
        assert!(index.search("zoo a@", |_| true).is_empty());
    }

    #[test]
    fn sso_providers_and_accounts_are_searched() {
        let mut rows = [
            row(1, "News", "", "https://news.example"),
            row(2, "Code", "", "https://code.example"),
        ];
        rows[0].sso.push(SsoSignIn {
            provider: SsoProvider::Google,
            account: "sam@mail.example".into(),
        });
        rows[1].sso.push(SsoSignIn {
            provider: SsoProvider::Custom,
            account: String::new(),
        });
        let index = Index::new(&rows);
        assert_eq!(index.search("google", |_| true), [0]);
        assert_eq!(index.search("sam@mail", |_| true), [0]);
        assert_eq!(index.search("sign-on", |_| true), [1]);
    }

    #[test]
    fn two_thousand_rows_filter_well_under_a_frame() {
        let rows: Vec<ItemRow> = (0..2000)
            .map(|i| {
                row(
                    1,
                    &format!("Login {i}"),
                    "user@example.com",
                    "https://a.example",
                )
            })
            .collect();
        let index = Index::new(&rows);
        let start = std::time::Instant::now();
        for query in ["l", "lo", "login 19", "zzz"] {
            index.search(query, |_| true);
        }
        assert!(start.elapsed() < std::time::Duration::from_millis(64));
    }

    #[test]
    fn ranges_and_words() {
        let ids: Vec<ItemId> = (0..5).map(|n| ItemId([n; 16])).collect();
        assert_eq!(range(&ids, ids[3], ids[1]), ids[1..=3]);
        assert_eq!(range(&ids[..2], ids[4], ids[1]), [ids[1]]);

        let mut r = row(1, "News", "", "https://news.example/in?x");
        assert_eq!(subtitle(&r), "news.example");
        r.sso.push(SsoSignIn {
            provider: SsoProvider::Google,
            account: String::new(),
        });
        assert_eq!(subtitle(&r), "Sign in with Google");
        assert_eq!(host("192.168.1.1"), "192.168.1.1");
    }

    #[test]
    fn only_web_addresses_are_opened() {
        assert_eq!(
            web_address("github.com/x").as_deref(),
            Some("https://github.com/x")
        );
        assert_eq!(
            web_address("router:8080").as_deref(),
            Some("https://router:8080")
        );
        assert!(web_address("HTTP://a.example").is_some());
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "mailto:a@b",
            "a b",
            "",
        ] {
            assert_eq!(web_address(bad), None, "{bad}");
        }
    }
}
