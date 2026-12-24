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
    let _ = input;
    todo!()
}

/// Ranks a page against an item's saved addresses. Never `Related` for IP
/// addresses, loopback hosts, bare public suffixes, or a different scheme.
pub fn rank(saved: &[String], page: &str) -> Option<Rank> {
    let _ = (saved, page);
    todo!()
}
