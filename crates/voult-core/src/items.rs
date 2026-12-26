//! Item, folder and sign-in rules, ported from `packages/vault-core/src/schema.ts`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::fold::Item;
use crate::ids::ItemId;
use crate::matching::{Rank, canonical_origin, rank, trim};
use crate::ops::Value;

pub const TITLE: &str = "title";
pub const TYPE: &str = "type";
pub const USERNAME: &str = "username";
pub const PASSWORD: &str = "password";
pub const URLS: &str = "urls";
pub const SSO: &str = "sso";
pub const NOTES: &str = "notes";
pub const FOLDER: &str = "folder";
pub const FAVICON: &str = "favicon";

pub const MAX_NAME: usize = 48;
pub const DEFAULT_VAULT_NAME: &str = "My Vault";
pub const DEFAULT_FOLDER_NAME: &str = "Personal";
pub const UNFILED: &str = "Unfiled";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemType {
    Login,
    Note,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsoProvider {
    Google,
    Github,
    Apple,
    Microsoft,
    Custom,
}

/// "Continue with X". `account` is empty when it is not known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoSignIn {
    pub provider: SsoProvider,
    pub account: String,
}

/// Longest address kept, in characters.
pub const MAX_ADDRESS: usize = 2_048;

/// Whether opening this address would run code or read a file: never saved.
pub fn address_runs_code(raw: &str) -> bool {
    // Browsers ignore tabs and newlines inside a scheme.
    let squashed: String = raw
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    [
        "javascript:",
        "data:",
        "vbscript:",
        "file:",
        "blob:",
        "about:",
    ]
    .iter()
    .any(|scheme| squashed.starts_with(scheme))
}

/// Longest account kept, in characters.
pub const MAX_ACCOUNT: usize = 320;

/// Marks that reorder text: a name must not be able to disguise itself in a
/// question such as "… wants to join".
fn reorders(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Strips control and direction characters, collapses whitespace, enforces 1..=48 characters.
/// Used for vault, folder and computer names.
pub fn normalize_name(input: &str) -> Option<String> {
    // Controls go first, so a tab or newline joins its neighbours.
    let visible: String = input
        .chars()
        .filter(|c| !c.is_control() && !reorders(*c))
        .collect();
    let words: Vec<&str> = visible
        .split(|c: char| c.is_whitespace() || c == '\u{feff}')
        .filter(|word| !word.is_empty())
        .collect();
    let name = words.join(" ");
    (1..=MAX_NAME)
        .contains(&name.chars().count())
        .then_some(name)
}

/// Case-insensitive comparison key for an account.
pub fn normalize_account(account: &str) -> String {
    trim(account).to_lowercase()
}

/// Adds a sign-in method unless it is already there (ignoring case). The account
/// is trimmed; one longer than [`MAX_ACCOUNT`] is not added.
pub fn upsert_sso(existing: &[SsoSignIn], new: SsoSignIn) -> Vec<SsoSignIn> {
    let mut all = existing.to_vec();
    let account = trim(&new.account);
    let key = normalize_account(account);
    let known = all
        .iter()
        .any(|s| s.provider == new.provider && normalize_account(&s.account) == key);
    if !known && account.chars().count() <= MAX_ACCOUNT {
        all.push(SsoSignIn {
            provider: new.provider,
            account: account.to_owned(),
        });
    }
    all
}

/// Domains where a provider's accounts live, subdomains included. Narrow on
/// purpose: `google.com` would claim every Google property.
const ACCOUNT_DOMAINS: [(&str, SsoProvider); 8] = [
    ("github.com", SsoProvider::Github),
    ("gmail.com", SsoProvider::Google),
    ("googlemail.com", SsoProvider::Google),
    ("mail.google.com", SsoProvider::Google),
    ("outlook.com", SsoProvider::Microsoft),
    ("hotmail.com", SsoProvider::Microsoft),
    ("live.com", SsoProvider::Microsoft),
    ("icloud.com", SsoProvider::Apple),
];

/// The provider whose accounts live on this origin (`github.com` → GitHub).
pub fn provider_of_origin(origin: &str) -> Option<SsoProvider> {
    let origin = canonical_origin(origin)?;
    let authority = origin.split_once("://")?.1;
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    ACCOUNT_DOMAINS.into_iter().find_map(|(domain, provider)| {
        let rest = host.strip_suffix(domain)?;
        (rest.is_empty() || rest.ends_with('.')).then_some(provider)
    })
}

/// Every account the vault knows for one provider, in first-seen order. Items in
/// the trash are not offered.
pub fn sso_accounts<'a>(
    items: impl Iterator<Item = &'a Item>,
    provider: SsoProvider,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut accounts = Vec::new();
    for item in items.filter(|item| !item.trashed) {
        let username = item.text(USERNAME);
        // A method that names no account still belongs to the item's identity.
        let by_method = item.sso().iter().filter(|s| s.provider == provider);
        let by_method = by_method.map(|s| {
            if s.is_provider_only() {
                username
            } else {
                &s.account
            }
        });
        // A plain `github.com` login holding a handle *is* that GitHub account.
        let by_address = item
            .urls()
            .iter()
            .any(|url| provider_of_origin(url) == Some(provider))
            .then_some(username);
        for account in by_method.chain(by_address).map(trim) {
            if !account.is_empty() && seen.insert(normalize_account(account)) {
                accounts.push(account.to_owned());
            }
        }
    }
    accounts
}

/// The login a newly captured sign-in belongs to: same exact origin and account.
/// Items in the trash never take a capture.
pub fn find_for_account<'a>(
    items: impl Iterator<Item = (&'a ItemId, &'a Item)>,
    origin: &str,
    account: &str,
) -> Option<ItemId> {
    let origin = canonical_origin(origin)?;
    let account = normalize_account(account);
    // An unknown account is nobody's: it must not join another unnamed item.
    if account.is_empty() {
        return None;
    }
    items
        .filter(|(_, item)| !item.trashed && item.item_type() == ItemType::Login)
        .find(|(_, item)| {
            normalize_account(item.text(USERNAME)) == account
                && rank(item.urls(), &origin) == Some(Rank::Exact)
        })
        .map(|(id, _)| *id)
}

/// An `http(s)` icon URL that is safe to store, or `None`.
pub fn sanitize_favicon(raw: &str) -> Option<String> {
    let url = raw.trim();
    // Only remote icons: no `javascript:`, `data:`, or relative addresses.
    let (scheme, rest) = url.split_once("://")?;
    let remote = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
    let safe = remote
        && url.len() <= 2048
        && !rest.is_empty()
        && !rest.starts_with('/')
        && !url.contains(|c: char| c.is_whitespace() || c.is_control());
    safe.then(|| url.to_owned())
}

impl SsoProvider {
    pub fn label(self) -> &'static str {
        match self {
            Self::Google => "Google",
            Self::Github => "GitHub",
            Self::Apple => "Apple",
            Self::Microsoft => "Microsoft",
            Self::Custom => "SSO",
        }
    }
}

impl SsoSignIn {
    /// "Sign in with GitHub", account unknown. Show the provider, never a blank.
    pub fn is_provider_only(&self) -> bool {
        trim(&self.account).is_empty()
    }
}

/// Typed reads of an item's current fields.
impl Item {
    /// A text, secret or note field; empty when absent or of another kind.
    pub fn text(&self, field: &str) -> &str {
        match self.value(field) {
            Some(Value::Text(text)) => text,
            Some(Value::Secret(secret) | Value::Note(secret)) => secret.expose(),
            _ => "",
        }
    }
    /// Anything but `note` is a login.
    pub fn item_type(&self) -> ItemType {
        match self.text(TYPE) {
            "note" => ItemType::Note,
            _ => ItemType::Login,
        }
    }
    pub fn urls(&self) -> &[String] {
        match self.value(URLS) {
            Some(Value::UrlList(urls)) => urls,
            _ => &[],
        }
    }
    pub fn sso(&self) -> &[SsoSignIn] {
        match self.value(SSO) {
            Some(Value::SsoList(sso)) => sso,
            _ => &[],
        }
    }
    pub fn has_password(&self) -> bool {
        !self.text(PASSWORD).is_empty()
    }
    /// The account line of a list row: the username, else the accounts of the
    /// sign-in methods, else "Sign in with ..". Empty when there is none.
    pub fn identity(&self) -> String {
        let username = self.text(USERNAME);
        if !username.is_empty() {
            return username.to_owned();
        }
        let named: Vec<&str> = self
            .sso()
            .iter()
            .filter(|s| !s.is_provider_only())
            .map(|s| s.account.as_str())
            .collect();
        if !named.is_empty() {
            return named.join(" · ");
        }
        let mut providers: Vec<&str> = Vec::new();
        for sign_in in self.sso() {
            if !providers.contains(&sign_in.provider.label()) {
                providers.push(sign_in.provider.label());
            }
        }
        if providers.is_empty() {
            return String::new();
        }
        format!("Sign in with {}", providers.join(", "))
    }
    fn value(&self, field: &str) -> Option<&Value> {
        // `first`, not `Field::value`: an empty history must not panic.
        Some(&self.fields.get(field)?.writes.first()?.value)
    }
}

#[cfg(test)]
#[path = "items_tests.rs"]
mod tests;
