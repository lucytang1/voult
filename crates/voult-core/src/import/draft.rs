//! Turns what a source said about one entry into a [`Draft`], so every format
//! follows the same rules.

use std::collections::BTreeSet;

use super::{Draft, Parsed, SkipReason, Unsupported, join_wiped};
use crate::items::ItemType;
use crate::matching::canonical_origin;
use crate::ops::Secret;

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
            && entry.urls.iter().all(|u| u.trim().is_empty());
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
            match web_origin(raw) {
                Some(origin) => {
                    if seen.insert(origin.clone()) {
                        urls.push(origin);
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
            notes: notes(entry.notes, &rejected, &entry.tags),
            folder: entry
                .folder
                .map(str::trim)
                .filter(|f| !f.is_empty())
                .map(str::to_owned),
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
