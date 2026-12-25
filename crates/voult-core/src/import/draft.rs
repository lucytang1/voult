//! Turns what a source said about one entry into a [`Draft`], so every format
//! follows the same rules.

use std::collections::BTreeSet;

use super::{Draft, Parsed, SkipReason, Unsupported, join_wiped};
use crate::items::{
    ItemType, MAX_ADDRESS, SsoSignIn, address_runs_code, sanitize_favicon, upsert_sso,
};
use crate::matching::canonical_origin;
use crate::ops::Secret;

/// Longest fields taken, in characters. Together they keep one item well inside
/// the 1 MiB frame limit, even at four bytes a character.
const MAX_NOTES: usize = 100_000;
/// Title and username.
const MAX_LINE: usize = 1_000;
const MAX_PASSWORD: usize = 10_000;
/// Addresses past this many are kept in the notes.
const MAX_URLS: usize = 50;
/// Longest host part of an address, in bytes. A DNS name is at most 253, and
/// encoding a huge one as punycode costs time quadratic in its length.
const MAX_AUTHORITY: usize = 1_024;

/// One entry, borrowing from the parsed file.
pub(super) struct Entry<'a> {
    pub kind: ItemType,
    pub title: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub urls: Vec<&'a str>,
    pub notes: &'a str,
    pub tags: Vec<&'a str>,
    pub folder: Option<&'a str>,
    pub sso: &'a [SsoSignIn],
    pub favicon: &'a str,
    /// From Voult's own export, whose addresses are kept as they were saved.
    pub own: bool,
    /// Data Voult cannot hold, counted only if the entry is imported.
    pub unsupported: Vec<(Unsupported, usize)>,
}

impl Default for Entry<'_> {
    fn default() -> Self {
        Self {
            kind: ItemType::Login,
            title: "",
            username: "",
            password: "",
            urls: Vec::new(),
            notes: "",
            tags: Vec::new(),
            folder: None,
            sso: &[],
            favicon: "",
            own: false,
            unsupported: Vec::new(),
        }
    }
}

impl<'a> Entry<'a> {
    pub fn count(&mut self, kind: Unsupported, n: usize) {
        if n > 0 {
            self.unsupported.push((kind, n));
        }
    }
}

impl Parsed {
    pub(super) fn skip(&mut self, row: usize, reason: SkipReason) {
        self.skipped.push((row, reason));
    }

    pub(super) fn add(&mut self, row: usize, entry: Entry<'_>) {
        let empty = [entry.title, entry.username, entry.password, entry.notes]
            .iter()
            .all(|s| s.trim().is_empty())
            && entry.urls.iter().all(|u| u.trim().is_empty())
            && entry.sso.is_empty();
        if empty {
            return self.skip(row, SkipReason::Empty);
        }

        let mut urls: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut rejected = Vec::new();
        for raw in entry
            .urls
            .iter()
            .map(|u| u.trim())
            .filter(|u| !u.is_empty())
        {
            let saved = || {
                let fits = raw.chars().nth(MAX_ADDRESS).is_none();
                (entry.own && fits && !address_runs_code(raw)).then(|| raw.to_owned())
            };
            match web_origin(raw).or_else(saved) {
                Some(origin) => {
                    if seen.insert(origin.clone()) {
                        if urls.len() < MAX_URLS {
                            urls.push(origin);
                        } else {
                            rejected.push(raw);
                        }
                    }
                }
                None => rejected.push(raw),
            }
        }

        let title = match entry.title.trim() {
            "" => urls
                .first()
                .and_then(|u| u.split_once("://"))
                .map_or("Untitled", |(_, host)| host),
            title => title,
        }
        .to_owned();

        // The notes are measured with what was added to them.
        let notes = notes(entry.notes, &rejected, &entry.tags);
        let longer = |text: &str, max| text.chars().nth(max).is_some();
        if longer(&title, MAX_LINE)
            || longer(entry.username, MAX_LINE)
            || longer(entry.password, MAX_PASSWORD)
            || longer(notes.expose(), MAX_NOTES)
        {
            return self.skip(row, SkipReason::TooLarge);
        }

        for (kind, n) in entry.unsupported {
            let total = self.unsupported.entry(kind).or_default();
            *total = total.saturating_add(n);
        }
        self.drafts.push(Draft {
            kind: entry.kind,
            title,
            username: entry.username.to_owned(),
            password: Secret::new(entry.password),
            urls,
            notes,
            folder: entry
                .folder
                .map(str::trim)
                .filter(|f| !f.is_empty())
                .map(str::to_owned),
            sso: entry
                .sso
                .iter()
                .fold(Vec::new(), |all, method| upsert_sso(&all, method.clone())),
            favicon: sanitize_favicon(entry.favicon).unwrap_or_default(),
        });
    }
}

/// The canonical origin of a web address. Anything with another scheme (such as
/// an Android app) is not one, whatever the matcher would make of it.
fn web_origin(raw: &str) -> Option<String> {
    match raw.split_once("://") {
        Some((scheme, _)) => {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return None;
            }
        }
        // Without a scheme, an `@` before the path means an email address or
        // `mailto:`. Read as `user@host` it would save the mail provider.
        None => {
            if raw.split(['/', '?', '#']).next()?.contains('@') {
                return None;
            }
        }
    }
    let rest = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    let authority = rest
        .trim_start_matches(['/', '\\'])
        .split(['/', '\\', '?', '#'])
        .next()?;
    if authority.len() > MAX_AUTHORITY {
        return None;
    }
    canonical_origin(raw)
}

/// The source's notes, then whatever has no field of its own.
fn notes(notes: &str, addresses: &[&str], tags: &[&str]) -> Secret {
    let mut extra = Vec::new();
    for address in addresses {
        extra.push(["Address: ", address].concat());
    }
    if !tags.is_empty() {
        extra.push(format!("Tags: {}", tags.join(", ")));
    }
    let extra = extra.join("\n");
    let normalized = lf(notes);
    let parts: Vec<&str> = [normalized.as_str(), extra.as_str()]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    Secret::new(join_wiped(&parts, "\n\n").as_str())
}

/// CRLF and lone CR to LF.
fn lf(text: &str) -> zeroize::Zeroizing<String> {
    let mut out = zeroize::Zeroizing::new(String::with_capacity(text.len()));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\r' {
            out.push(c);
        } else if chars.peek() != Some(&'\n') {
            out.push('\n');
        }
    }
    out
}
