//! Item, folder and sign-in rules, ported from `packages/vault-core/src/schema.ts`.

use serde::{Deserialize, Serialize};

use crate::fold::Item;
use crate::ids::ItemId;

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

/// Strips control characters, collapses whitespace, enforces 1..=48 characters.
/// Used for vault, folder and computer names.
pub fn normalize_name(input: &str) -> Option<String> {
    let _ = input;
    todo!()
}

/// Case-insensitive comparison key for an account.
pub fn normalize_account(account: &str) -> String {
    let _ = account;
    todo!()
}

/// Adds a sign-in method unless it is already there (ignoring case).
pub fn upsert_sso(existing: &[SsoSignIn], new: SsoSignIn) -> Vec<SsoSignIn> {
    let _ = (existing, new);
    todo!()
}

/// The provider whose accounts live on this origin (`github.com` → GitHub).
pub fn provider_of_origin(origin: &str) -> Option<SsoProvider> {
    let _ = origin;
    todo!()
}

/// Every account the vault knows for one provider, in first-seen order.
pub fn sso_accounts<'a>(items: impl Iterator<Item = &'a Item>, provider: SsoProvider) -> Vec<String> {
    let _ = (items.count(), provider);
    todo!()
}

/// The login a newly captured sign-in belongs to: same exact origin and account.
pub fn find_for_account<'a>(
    items: impl Iterator<Item = (&'a ItemId, &'a Item)>,
    origin: &str,
    account: &str,
) -> Option<ItemId> {
    let _ = (items.count(), origin, account);
    todo!()
}

/// An `http(s)` icon URL that is safe to store, or `None`.
pub fn sanitize_favicon(raw: &str) -> Option<String> {
    let _ = raw;
    todo!()
}

/// Typed reads of an item's current fields.
impl Item {
    pub fn text(&self, field: &str) -> &str {
        let _ = field;
        todo!()
    }
    pub fn item_type(&self) -> ItemType {
        todo!()
    }
    pub fn urls(&self) -> &[String] {
        todo!()
    }
    pub fn sso(&self) -> &[SsoSignIn] {
        todo!()
    }
    pub fn has_password(&self) -> bool {
        todo!()
    }
}
