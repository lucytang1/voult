//! Decides which logins a page may see. Ported from `packages/vault-core/src/origin.ts`,
//! plus the `related` rank of plan section 10.4.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rank {
    /// Same scheme, host and port as a saved address.
    Exact,
    /// Same registrable domain (Public Suffix List, private section included).
    /// Shown only behind "Use here?".
    Related,
}

/// `scheme://host[:port]`, lowercase, punycode, no default port, no trailing dot.
/// Bare hosts are treated as https. `http` is refused except on loopback hosts.
pub fn canonical_origin(input: &str) -> Option<String> {
    let origin = Origin::parse(input)?;
    let port = origin.port.map(|p| format!(":{p}")).unwrap_or_default();
    Some(format!("{}://{}{port}", origin.scheme, origin.host))
}

/// Ranks a page against an item's saved addresses. Never `Related` for IP
/// addresses, loopback hosts, bare public suffixes, or a different scheme.
pub fn rank(saved: &[String], page: &str) -> Option<Rank> {
    // A browser always names a page's scheme. Without one, `data:x@bank.com`
    // or the opaque origin `null` would be read as a bare host.
    if !has_scheme(trim(page)) {
        return None;
    }
    let page = Origin::parse(page)?;
    let domain = registrable_domain(&page.host);
    let mut best = None;
    for saved in saved.iter().filter_map(|s| Origin::parse(s)) {
        if saved == page {
            return Some(Rank::Exact);
        }
        if saved.scheme == page.scheme
            && domain.is_some()
            && registrable_domain(&saved.host) == domain
        {
            best = Some(Rank::Related);
        }
    }
    best
}

/// What may be filled without asking which login.
#[derive(Debug, PartialEq, Eq)]
pub enum FillDecision<'a, T> {
    Fill(&'a T),
    Choose,
    None,
}

/// The only place that picks a login by itself: exactly one `Exact` match.
/// Anything weaker is only ever offered, never chosen.
pub fn decide_fill<T>(matches: &[(Rank, T)]) -> FillDecision<'_, T> {
    let mut exact = matches.iter().filter(|(rank, _)| *rank == Rank::Exact);
    match (exact.next(), exact.next()) {
        (Some((_, only)), None) => FillDecision::Fill(only),
        _ if matches.is_empty() => FillDecision::None,
        _ => FillDecision::Choose,
    }
}

#[derive(PartialEq, Eq)]
struct Origin {
    scheme: &'static str,
    host: String,
    port: Option<u16>,
}

impl Origin {
    fn parse(input: &str) -> Option<Self> {
        let trimmed = trim(input);
        let url = if has_scheme(trimmed) {
            url::Url::parse(trimmed)
        } else {
            url::Url::parse(&format!("https://{trimmed}"))
        }
        .ok()?;
        let scheme = match url.scheme() {
            "https" => "https",
            "http" => "http",
            _ => return None,
        };
        // The DNS root dot names the same host; an all-dot host is no host.
        let host = url.host_str()?.trim_end_matches('.');
        if host.is_empty() || (scheme == "http" && !is_loopback(host)) {
            return None;
        }
        Some(Self {
            scheme,
            host: host.to_owned(),
            port: url.port(),
        })
    }
}

/// Removes the characters JavaScript's `trim` removes, so both sides agree.
pub(crate) fn trim(input: &str) -> &str {
    input.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

/// `^[a-zA-Z][a-zA-Z0-9+.-]*://`. Without this, `example.com:8080` would read
/// as the scheme `example.com`.
fn has_scheme(input: &str) -> bool {
    input.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    })
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        || host.ends_with(".localhost")
        || host.ends_with(".test")
}

/// The part of a host that one owner registers, or `None` when that cannot be
/// known: bare suffixes, and endings not on the list, where nothing says who
/// owns what. IP addresses and loopback names end that way too (`4`, `test`,
/// `localhost`, `[::1]`), since the list holds none of those endings.
fn registrable_domain(host: &str) -> Option<&[u8]> {
    if host.split('.').any(str::is_empty) {
        return None;
    }
    let domain = psl::domain(host.as_bytes())?;
    domain.suffix().is_known().then(|| domain.as_bytes())
}

#[cfg(test)]
mod tests;
