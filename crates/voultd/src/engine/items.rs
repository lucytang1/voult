//! Lists, one item, and every change to items and folders.

use std::collections::{BTreeMap, BTreeSet};

use voult_core::fold::{Item, State};
use voult_core::items::{
    DEFAULT_VAULT_NAME, FAVICON, FOLDER, ItemType, MAX_ADDRESS, NOTES, PASSWORD, SSO, SsoSignIn,
    TITLE, TYPE, URLS, USERNAME, address_runs_code, normalize_account, normalize_name,
    sanitize_favicon, upsert_sso,
};
use voult_core::matching::canonical_origin;
use voult_core::ops::{Op, Secret, Value};
use voult_core::{FolderId, ItemId, PrincipalId};
use voult_proto::app::{FolderRow, Input, ItemRow, ItemView, List, Version};
use voult_proto::{Error, Text};

use super::sync::device_name;
use super::{Engine, invalid, not_found};

/// Longest values taken, in characters. The same limits as imports.
pub(super) const MAX_LINE: usize = 1_000;
pub(super) const MAX_PASSWORD: usize = 10_000;
const MAX_NOTES: usize = 100_000;
pub(super) const MAX_URLS: usize = 50;
const MAX_SSO: usize = 50;

pub(super) fn vault_name(state: &State) -> String {
    match state.settings.get("name") {
        Some(Value::Text(name)) => name.clone(),
        _ => DEFAULT_VAULT_NAME.to_owned(),
    }
}

/// Folders by name.
pub(super) fn folders(state: &State) -> Vec<FolderRow> {
    let mut rows: Vec<FolderRow> = state
        .folders
        .iter()
        .map(|(id, name)| FolderRow {
            id: *id,
            name: name.clone(),
            count: 0,
        })
        .collect();
    for item in state.items.values().filter(|i| !i.trashed) {
        if let Some(folder) = state.folder_of(item)
            && let Some(row) = rows.iter_mut().find(|r| r.id == folder)
        {
            row.count += 1;
        }
    }
    rows.sort_by_cached_key(|r| (r.name.to_lowercase(), r.id));
    rows
}

fn row(state: &State, id: ItemId, item: &Item) -> ItemRow {
    ItemRow {
        id,
        kind: item.item_type(),
        title: item.text(TITLE).to_owned(),
        username: item.text(USERNAME).to_owned(),
        urls: item.urls().to_vec(),
        folder: state.folder_of(item),
        sso: item.sso().to_vec(),
        has_password: item.has_password(),
        two_versions: item.two_versions,
        modified_ms: item.modified_ms,
    }
}

pub(super) fn origins(urls: &[String]) -> impl Iterator<Item = String> + '_ {
    urls.iter().filter_map(|u| canonical_origin(u))
}

/// Another live item for the same account on the same site.
fn duplicate_of(state: &State, id: ItemId, item: &Item) -> Option<ItemId> {
    let account = normalize_account(item.text(USERNAME));
    let ours: BTreeSet<String> = origins(item.urls()).collect();
    if account.is_empty() || item.trashed {
        return None;
    }
    state
        .items
        .iter()
        .find(|(other, b)| {
            **other != id
                && !b.trashed
                && normalize_account(b.text(USERNAME)) == account
                && origins(b.urls()).any(|o| ours.contains(&o))
        })
        .map(|(other, _)| *other)
}

fn value_text(value: &Value) -> Result<&str, Error> {
    match value {
        Value::Empty => Ok(""),
        Value::Text(text) => Ok(text),
        Value::Secret(secret) | Value::Note(secret) => Ok(secret.expose()),
        _ => Err(invalid("That field cannot be shown.")),
    }
}

fn line(text: &str, max: usize, what: &str) -> Result<(), Error> {
    if text.chars().nth(max).is_some() {
        return Err(invalid(format!("That {what} is too long.")));
    }
    Ok(())
}

/// The canonical origin of each address that has one; the rest as typed.
/// Addresses that would run code or read files are refused.
pub(super) fn clean_urls(urls: &[String]) -> Result<Vec<String>, Error> {
    let mut clean: Vec<String> = Vec::new();
    for raw in urls.iter().map(|u| u.trim()).filter(|u| !u.is_empty()) {
        line(raw, MAX_ADDRESS, "address")?;
        if address_runs_code(raw) {
            return Err(invalid("That kind of address cannot be saved."));
        }
        let url = canonical_origin(raw).unwrap_or_else(|| raw.to_owned());
        if !clean.contains(&url) {
            clean.push(url);
        }
    }
    if clean.len() > MAX_URLS {
        return Err(invalid("An item can have at most 50 addresses."));
    }
    Ok(clean)
}

fn list_value<T>(list: Vec<T>, value: impl FnOnce(Vec<T>) -> Value) -> Value {
    if list.is_empty() {
        Value::Empty
    } else {
        value(list)
    }
}

fn text_value(text: &str, value: impl FnOnce(&str) -> Value) -> Value {
    if text.is_empty() {
        Value::Empty
    } else {
        value(text)
    }
}

/// Checks one field the user typed and turns it into what is stored.
fn field_value(state: &State, field: &str, input: Input) -> Result<Value, Error> {
    let plain = |t: &str| Value::Text(t.to_owned());
    let secret = |t: &str| Value::Secret(Secret::new(t));
    let note = |t: &str| Value::Note(Secret::new(t));
    let value = match (field, input) {
        (TYPE, Input::Text(t)) if matches!(t.expose(), "login" | "note") => plain(t.expose()),
        (TITLE | USERNAME | PASSWORD | URLS | SSO | NOTES | FOLDER | FAVICON, Input::Clear) => {
            Value::Empty
        }
        (TITLE | USERNAME, Input::Text(t)) => {
            line(t.expose(), MAX_LINE, field)?;
            text_value(t.expose(), plain)
        }
        (PASSWORD, Input::Text(t)) => {
            line(t.expose(), MAX_PASSWORD, field)?;
            text_value(t.expose(), secret)
        }
        (NOTES, Input::Text(t)) => {
            line(t.expose(), MAX_NOTES, "note")?;
            text_value(t.expose(), note)
        }
        (URLS, Input::Urls(urls)) => list_value(clean_urls(&urls)?, Value::UrlList),
        (SSO, Input::Sso(sso)) => {
            if sso.len() > MAX_SSO {
                return Err(invalid("Too many sign-in methods."));
            }
            let mut all: Vec<SsoSignIn> = Vec::new();
            for method in sso {
                line(&method.account, voult_core::items::MAX_ACCOUNT, "account")?;
                all = upsert_sso(&all, method);
            }
            list_value(all, Value::SsoList)
        }
        (FOLDER, Input::Folder(None)) => Value::Empty,
        (FOLDER, Input::Folder(Some(folder))) => {
            if !state.folders.contains_key(&folder) {
                return Err(not_found());
            }
            Value::Text(folder.to_string())
        }
        (FAVICON, Input::Text(t)) => match t.expose() {
            "" => Value::Empty,
            url => Value::Text(
                sanitize_favicon(url).ok_or_else(|| invalid("That icon address is not usable."))?,
            ),
        },
        _ => return Err(invalid("That field is not understood.")),
    };
    Ok(value)
}

/// The writes that make a new item with these fields, leaving out empty ones.
pub(super) fn new_item(
    fields: impl IntoIterator<Item = (&'static str, Value)>,
) -> (ItemId, Vec<Op>) {
    let item = ItemId::random();
    let ops = fields
        .into_iter()
        .filter(|(_, value)| *value != Value::Empty)
        .map(|(field, value)| Op::Set {
            item,
            field: field.to_owned(),
            value,
        })
        .collect();
    (item, ops)
}

impl Engine {
    pub(super) fn state(&mut self) -> Result<&State, Error> {
        Ok(self.open()?.1.vault.state())
    }

    pub(super) fn live_item(&mut self, id: ItemId) -> Result<&Item, Error> {
        let item = self.state()?.items.get(&id);
        item.filter(|i| !i.trashed).ok_or_else(not_found)
    }

    /// What a browser may use: notes are not for web pages.
    pub(super) fn live_login(&mut self, id: ItemId) -> Result<&Item, Error> {
        let item = self.live_item(id)?;
        Some(item).filter(|i| is_login(i)).ok_or_else(not_found)
    }

    pub(super) fn list(&mut self) -> Result<List, Error> {
        let state = self.state()?;
        let mut list = List {
            folders: folders(state),
            ..List::default()
        };
        for (id, item) in &state.items {
            let rows = if item.trashed {
                &mut list.trash
            } else {
                &mut list.items
            };
            rows.push(row(state, *id, item));
        }
        for rows in [&mut list.items, &mut list.trash] {
            rows.sort_by_cached_key(|r| (r.title.to_lowercase(), r.id));
        }
        Ok(list)
    }

    pub(super) fn item(&mut self, id: ItemId) -> Result<ItemView, Error> {
        let state = self.state()?;
        let item = state.items.get(&id).ok_or_else(not_found)?;
        let mut names: BTreeMap<PrincipalId, String> = BTreeMap::new();
        let history = item
            .fields
            .iter()
            .map(|(field, f)| {
                let versions = f
                    .writes
                    .iter()
                    .map(|w| Version {
                        created_ms: w.created_ms,
                        device_name: names
                            .entry(w.author)
                            .or_insert_with(|| device_name(state, w.author))
                            .clone(),
                    })
                    .collect();
                (field.clone(), versions)
            })
            .collect();
        let rivals = item.fields.get(PASSWORD).map(|f| &f.rivals);
        Ok(ItemView {
            row: row(state, id, item),
            trashed: item.trashed,
            created_ms: item.created_ms,
            has_notes: !item.text(NOTES).is_empty(),
            history,
            password_rivals: rivals
                .into_iter()
                .flatten()
                .filter_map(|&i| u32::try_from(i).ok())
                .collect(),
            duplicate_of: duplicate_of(state, id, item),
        })
    }

    pub(super) fn reveal(&mut self, id: ItemId, field: &str, version: u32) -> Result<Text, Error> {
        let item = self.state()?.items.get(&id).ok_or_else(not_found)?;
        match item.fields.get(field) {
            Some(f) => {
                let write = f.writes.get(version as usize).ok_or_else(not_found)?;
                Ok(Text::new(value_text(&write.value)?))
            }
            None if version == 0 => Ok(Text::default()),
            None => Err(not_found()),
        }
    }

    pub(super) fn save(
        &mut self,
        id: Option<ItemId>,
        fields: BTreeMap<String, Input>,
    ) -> Result<ItemId, Error> {
        let existing = match id {
            Some(id) => Some(self.live_item(id)?.clone()),
            None => None,
        };
        let state = self.state()?;
        let item = id.unwrap_or_else(ItemId::random);
        let mut ops = Vec::new();
        if existing.is_none() && !fields.contains_key(TYPE) {
            ops.push(Op::Set {
                item,
                field: TYPE.to_owned(),
                value: Value::Text("login".to_owned()),
            });
        }
        for (field, input) in fields {
            let value = field_value(state, &field, input)?;
            let current = existing.as_ref().and_then(|i| i.fields.get(&field));
            let unchanged = match current {
                Some(current) => *current.value() == value,
                None => value == Value::Empty,
            };
            if !unchanged {
                ops.push(Op::Set { item, field, value });
            }
        }
        self.apply(ops)?;
        Ok(item)
    }

    /// Trash, restore or purge.
    pub(super) fn bin(&mut self, items: &[ItemId], op: fn(ItemId) -> Op) -> Result<(), Error> {
        let state = self.state()?;
        if items.iter().any(|id| !state.items.contains_key(id)) {
            return Err(not_found());
        }
        let ops = items.iter().map(|&id| op(id)).collect();
        self.apply(ops)
    }

    /// Into a folder, or out of every folder, as one change.
    pub(super) fn move_items(
        &mut self,
        items: &[ItemId],
        folder: Option<FolderId>,
    ) -> Result<(), Error> {
        let value = field_value(self.state()?, FOLDER, Input::Folder(folder))?;
        let mut ops = Vec::new();
        for &item in items {
            let current = self.live_item(item)?.fields.get(FOLDER);
            if current.map_or(value != Value::Empty, |f| *f.value() != value) {
                ops.push(Op::Set {
                    item,
                    field: FOLDER.to_owned(),
                    value: value.clone(),
                });
            }
        }
        self.apply(ops)
    }

    pub(super) fn use_version(
        &mut self,
        item: ItemId,
        field: String,
        version: u32,
    ) -> Result<(), Error> {
        let found = self.live_item(item)?.fields.get(&field);
        let write = found.and_then(|f| f.writes.get(version as usize));
        let value = write.ok_or_else(not_found)?.value.clone();
        // Written even when equal to the current value: that settles the rivals.
        self.apply(vec![Op::Set { item, field, value }])
    }

    pub(super) fn merge(&mut self, into: ItemId, from: ItemId) -> Result<(), Error> {
        if into == from {
            return Err(invalid("Choose two different items."));
        }
        let a = self.live_item(into)?.clone();
        let b = self.live_item(from)?.clone();
        let mut changes: Vec<(&str, Value)> = Vec::new();

        let mut urls = a.urls().to_vec();
        for url in b.urls() {
            if !urls.contains(url) && urls.len() < MAX_URLS {
                urls.push(url.clone());
            }
        }
        if urls != a.urls() {
            changes.push((URLS, Value::UrlList(urls)));
        }
        let sso = b
            .sso()
            .iter()
            .fold(a.sso().to_vec(), |all, s| upsert_sso(&all, s.clone()));
        if sso != a.sso() {
            changes.push((SSO, Value::SsoList(sso)));
        }
        // What `into` lacks is taken over.
        for field in [TITLE, USERNAME, PASSWORD, FAVICON, FOLDER] {
            if a.text(field).is_empty()
                && !b.text(field).is_empty()
                && let Some(value) = b.fields.get(field)
            {
                changes.push((field, value.value().clone()));
            }
        }
        let (kept, other) = (a.text(NOTES), b.text(NOTES));
        if !other.is_empty() && other != kept {
            let joined = if kept.is_empty() {
                zeroize::Zeroizing::new(other.to_owned())
            } else {
                zeroize::Zeroizing::new([kept, "\n\n", other].concat())
            };
            line(&joined, MAX_NOTES, "note")?;
            changes.push((NOTES, Value::Note(Secret::new(joined.as_str()))));
        }
        let mut ops: Vec<Op> = changes
            .into_iter()
            .map(|(field, value)| Op::Set {
                item: into,
                field: field.to_owned(),
                value,
            })
            .collect();
        ops.push(Op::Trash { item: from });
        self.apply(ops)
    }

    pub(super) fn save_folder(
        &mut self,
        folder: Option<FolderId>,
        name: &str,
    ) -> Result<FolderId, Error> {
        let state = self.state()?;
        if folder.is_some_and(|f| !state.folders.contains_key(&f)) {
            return Err(not_found());
        }
        let name =
            normalize_name(name).ok_or_else(|| invalid("A folder name has 1 to 48 characters."))?;
        let folder = folder.unwrap_or_else(FolderId::random);
        self.apply(vec![Op::FolderSet { folder, name }])?;
        Ok(folder)
    }

    pub(super) fn trash_folder(&mut self, folder: FolderId) -> Result<(), Error> {
        let state = self.state()?;
        if !state.folders.contains_key(&folder) {
            return Err(not_found());
        }
        let mut ops: Vec<Op> = state
            .items
            .iter()
            .filter(|(_, i)| !i.trashed && state.folder_of(i) == Some(folder))
            .map(|(id, _)| Op::Trash { item: *id })
            .collect();
        ops.push(Op::FolderTrash { folder });
        self.apply(ops)
    }
}

pub(super) fn is_login(item: &Item) -> bool {
    !item.trashed && item.item_type() == ItemType::Login
}
