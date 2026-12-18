//! Home: the three-pane vault view, item/folder modals, and favicon cache.

use crate::app::{FieldId, FolderView, Route, ServerSession, VaultApp};
use crate::crypto::{b64, uuid_v4};
use crate::flows::{self, FlowError};
use crate::model::{
    self, Folder, SSO_PROVIDERS, SsoSignIn, UpdateItemFields, VaultItem, canonicalize_origin,
    count_by_folder, favicon_for_item, folder_name_for, item_subtitle, items_in_folder,
    normalize_folder_name, resolve_identity, sso_label, sso_method_label,
};
use crate::store::{self, FaviconRecord, now_ms, save_favicons};
use crate::widgets::{
    self, ACCENT, ACCENT_HOVER, ACCENT_LINE, ACCENT_TEXT, BORDER, GREEN_300, GREEN_500, GREEN_900,
    GROUND, HAIRLINE, HAIRLINE_ACCENT, ICON_MUTED, ICON_TILE, ICON_TILE_INK, MUTED_TEXT, PANEL,
    PRIMARY_TEXT, RED_400, RED_600, SURFACE, SURFACE1, SURFACE2, YELLOW_400, YELLOW_500,
};
use gpui::prelude::*;
use gpui::{
    AnyElement, App, Context, FontWeight, IntoElement, SharedString, Window, div, img, px, rgb,
};
use std::collections::HashMap;
use std::path::PathBuf;

impl VaultApp {
    pub(crate) fn enter_home(&mut self, cx: &mut Context<Self>) {
        self.home = crate::app::HomeState::default();
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            self.navigate(Route::Landing, cx);
            return;
        };
        // Load the per-vault favicon cache into synchronous memory and ensure
        // each cached icon has a file GPUI can render directly.
        let records = store::load_favicons(&vault_id);
        for (url, record) in &records {
            if !record.failed {
                if let Some(path) = write_favicon_file(&vault_id, url, record) {
                    self.home.favicon_paths.insert(url.clone(), path);
                }
            }
        }
        self.home.favicons = records;
        self.home.icons_hydrated = true;
        self.focus_later(FieldId::Search);

        self.refresh_vault_from_server(cx);
        self.warm_favicons(cx);
        cx.notify();
    }

    pub(crate) fn refresh_vault_from_server(&mut self, cx: &mut Context<Self>) {
        if !self.vault.is_unlocked() || self.server_session != ServerSession::Active {
            return;
        }
        if self.home_refresh_in_flight {
            return;
        }
        let (Some(vault_id), Some(vault_key)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.vault.key(),
        ) else {
            return;
        };
        let epoch = self.capture_epoch();
        self.home_refresh_in_flight = true;
        let services = self.services.clone();
        let vid = vault_id.clone();
        self.spawn_job(
            cx,
            move || -> Result<(crate::model::DecryptedVault, i64), FlowError> {
                let vault_data = services.api.fetch_vault()?;
                let vault = vault_data.vault;
                let plain = crate::crypto::decrypt_string(&vault.vault, &vault.vaultiv, &vault_key)
                    .map_err(FlowError::msg)?;
                let doc = crate::model::parse_vault_json(&plain, &vid);
                Ok((doc, vault.version))
            },
            move |app, cx, result| {
                app.home_refresh_in_flight = false;
                if !app.epoch_still_current(epoch) {
                    return;
                }
                if app.vault.vault_id() != Some(vault_id.as_str()) {
                    return;
                }
                match result {
                    Ok((doc, version)) => {
                        app.services.local.cache_vault_name(&vault_id, &doc.name);
                        app.decrypted_vault = Some(doc);
                        app.vault_version = Some(version);
                    }
                    Err(e) => {
                        eprintln!("[voult] Failed to refresh vault: {}", e.message);
                    }
                }
                cx.notify();
            },
        );
    }

    pub(crate) fn warm_favicons(&mut self, cx: &mut Context<Self>) {
        if self.home.favicon_in_flight {
            return;
        }
        let (Some(vault_id), Some(doc)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.decrypted_vault.clone(),
        ) else {
            return;
        };
        let mut urls: Vec<String> = Vec::new();
        for item in &doc.items {
            if let Some(url) = favicon_for_item(item) {
                if !urls.contains(&url) && !self.home.favicons.contains_key(&url) {
                    urls.push(url);
                }
            }
        }
        urls.truncate(80);
        if urls.is_empty() {
            return;
        }
        self.home.favicon_in_flight = true;
        let services = self.services.clone();
        let vid = vault_id.clone();
        self.spawn_job(
            cx,
            move || {
                let mut fetched: Vec<(String, Result<(String, Vec<u8>), crate::api::ApiError>)> =
                    Vec::new();
                for url in urls {
                    let result = services.api.fetch_favicon(&url);
                    fetched.push((url, result));
                }
                fetched
            },
            move |app, cx, fetched| {
                app.home.favicon_in_flight = false;
                if app.vault.vault_id() != Some(vid.as_str()) {
                    return;
                }
                let mut map: HashMap<String, FaviconRecord> =
                    std::mem::take(&mut app.home.favicons);
                for (url, result) in fetched {
                    match result {
                        Ok((content_type, bytes)) => {
                            let record = FaviconRecord {
                                content_type,
                                data_b64: b64(&bytes),
                                fetched_at: now_ms(),
                                failed: false,
                            };
                            if let Some(path) = write_favicon_file(&vid, &url, &record) {
                                app.home.favicon_paths.insert(url.clone(), path);
                            }
                            map.insert(url, record);
                        }
                        Err(e) => {
                            // No status or 401 says nothing about the icon; cache
                            // nothing and retry on a later visit.
                            if e.status.is_some() && e.status != Some(401) {
                                map.insert(
                                    url,
                                    FaviconRecord {
                                        content_type: String::new(),
                                        data_b64: String::new(),
                                        fetched_at: now_ms(),
                                        failed: true,
                                    },
                                );
                            }
                        }
                    }
                }
                let _ = save_favicons(&vid, &map);
                app.home.favicons = map;
                cx.notify();
            },
        );
    }

    fn site_icon(&self, item: &VaultItem, size: f32) -> gpui::Div {
        let radius = (size * 0.32).round();
        let inner = (size * 0.645).round();
        let icon_path = favicon_for_item(item).and_then(|url| {
            let rec = self.home.favicons.get(&url)?;
            if rec.failed {
                return None;
            }
            self.home.favicon_paths.get(&url).cloned()
        });
        let tile = div()
            .w(px(size))
            .h(px(size))
            .flex()
            .items_center()
            .justify_center()
            .flex_shrink_0()
            .mr(px(12.))
            .rounded(px(radius))
            .bg(rgb(ICON_TILE))
            .overflow_hidden();
        if let Some(path) = icon_path {
            tile.child(
                img(path)
                    .w(px(inner))
                    .h(px(inner))
                    .object_fit(gpui::ObjectFit::Contain),
            )
        } else {
            tile.child(widgets::icon("earth", (size * 0.48).round(), ICON_TILE_INK))
        }
    }

    fn document(&self) -> Option<&crate::model::DecryptedVault> {
        self.decrypted_vault.as_ref()
    }

    fn mutate_document(&mut self, f: impl FnOnce(&mut crate::model::DecryptedVault)) {
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let doc = self
            .decrypted_vault
            .get_or_insert_with(|| crate::model::DecryptedVault {
                vault_id,
                name: model::DEFAULT_VAULT_NAME.to_string(),
                folders: Vec::new(),
                items: Vec::new(),
            });
        f(doc);
    }

    fn collect_sso_methods(&self, cx: &App, add: bool) -> Vec<SsoSignIn> {
        let flags = if add {
            self.home.new_sso
        } else {
            self.home.edit_sso
        };
        let mut out = Vec::new();
        for (idx, provider) in SSO_PROVIDERS.iter().enumerate() {
            if flags[idx] {
                let account = self.text_of(cx, FieldId::sso(add, idx)).trim().to_string();
                out.push(SsoSignIn {
                    provider: provider.to_string(),
                    account,
                });
            }
        }
        out
    }

    pub(crate) fn open_add_modal(&mut self, cx: &mut Context<Self>) {
        let folders = self
            .document()
            .map(|d| d.folders.clone())
            .unwrap_or_default();
        let folder_id = match &self.home.folder_view {
            FolderView::Folder(id) => Some(id.clone()),
            _ => folders.first().map(|f| f.id.clone()),
        };
        self.home.new_folder_id = folder_id;
        self.home.show_add_modal = true;
        self.home.add_error = None;
        self.focus_later(FieldId::AddSite);
        cx.notify();
    }

    pub(crate) fn toggle_sso(&mut self, add: bool, idx: usize, cx: &mut Context<Self>) {
        let flags = if add {
            &mut self.home.new_sso
        } else {
            &mut self.home.edit_sso
        };
        let next = !flags[idx];
        flags[idx] = next;
        if !next {
            self.clear_input(cx, FieldId::sso(add, idx));
        }
        if add {
            self.home.new_sso_error = None;
        } else {
            self.home.edit_sso_error = None;
        }
        cx.notify();
    }

    fn open_edit_modal(&mut self, item: VaultItem, cx: &mut Context<Self>) {
        let folders = self
            .document()
            .map(|d| d.folders.clone())
            .unwrap_or_default();
        self.set_input(cx, FieldId::EditSite, item.site.clone(), false);
        self.set_input(
            cx,
            FieldId::EditUsername,
            item.username.clone().unwrap_or_default(),
            false,
        );
        self.set_input(
            cx,
            FieldId::EditPassword,
            item.password.clone().unwrap_or_default(),
            false,
        );
        self.home.edit_folder_id = item
            .folder_id
            .clone()
            .or_else(|| folders.first().map(|f| f.id.clone()));
        self.home.edit_sso = [false; 5];
        for idx in 0..5 {
            self.clear_input(cx, FieldId::sso(false, idx));
        }
        for sign_in in &item.sso {
            if let Some(pos) = SSO_PROVIDERS
                .iter()
                .position(|p| *p == sign_in.provider.as_str())
            {
                self.home.edit_sso[pos] = true;
                self.set_input(cx, FieldId::sso(false, pos), sign_in.account.clone(), false);
            }
        }
        self.home.edit_sso_error = None;
        self.home.edit_error = None;
        self.home.show_edit_modal = true;
        self.focus_later(FieldId::EditSite);
        cx.notify();
    }

    pub(crate) fn submit_add_item(&mut self, cx: &mut Context<Self>) {
        let site = self.text_of(cx, FieldId::AddSite);
        let username = self.text_of(cx, FieldId::AddUsername);
        let password = self.text_of(cx, FieldId::AddPassword);
        let methods = self.collect_sso_methods(cx, true);
        if site.is_empty() || (password.is_empty() && methods.is_empty()) {
            return;
        }
        let identity = match resolve_identity(&username, &methods) {
            Ok(identity) => identity,
            Err(msg) => {
                self.home.new_sso_error = Some(msg);
                cx.notify();
                return;
            }
        };
        let origin = canonicalize_origin(&site).ok();
        let item = VaultItem {
            id: uuid_v4(),
            site,
            username: identity,
            password: if password.is_empty() {
                None
            } else {
                Some(password)
            },
            sso: methods,
            origin,
            urls: None,
            favicon_url: None,
            folder_id: self.home.new_folder_id.clone(),
        };
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let Some(vault_key) = self.vault.key() else {
            return;
        };
        let base_version = self.vault_version;
        if let Err(e) = flows::create_item_intent(&vault_id, &vault_key, base_version, &item) {
            self.home.add_error = Some(e.message);
            cx.notify();
            return;
        }
        self.mutate_document(|doc| doc.items.push(item));
        self.home.show_add_modal = false;
        self.warm_favicons(cx);
        self.home.add_error = None;
        self.home.new_sso_error = None;
        self.home.new_sso = [false; 5];
        self.home.new_folder_id = None;
        self.clear_input(cx, FieldId::AddSite);
        self.clear_input(cx, FieldId::AddUsername);
        self.clear_input(cx, FieldId::AddPassword);
        for idx in 0..5 {
            self.clear_input(cx, FieldId::sso(true, idx));
        }
        self.request_sync(cx);
        cx.notify();
    }

    pub(crate) fn submit_edit_item(&mut self, cx: &mut Context<Self>) {
        let Some(item_id) = self.home.selected_item_id.clone() else {
            return;
        };
        let Some(item) = self
            .document()
            .and_then(|d| d.items.iter().find(|it| it.id == item_id).cloned())
        else {
            return;
        };
        let methods = self.collect_sso_methods(cx, false);
        let edit_username = self.text_of(cx, FieldId::EditUsername);
        let identity = match resolve_identity(&edit_username, &methods) {
            Ok(identity) => identity,
            Err(msg) => {
                self.home.edit_sso_error = Some(msg);
                cx.notify();
                return;
            }
        };
        let edit_site = self.text_of(cx, FieldId::EditSite);
        let edit_password = self.text_of(cx, FieldId::EditPassword);
        let fields = UpdateItemFields {
            site: Some(if edit_site.is_empty() {
                item.site.clone()
            } else {
                edit_site
            }),
            username: identity.or_else(|| item.username.clone()),
            password: if edit_password.is_empty() {
                item.password.clone()
            } else {
                Some(edit_password)
            },
            sso: Some(methods),
            origin: None,
            urls: None,
            favicon_url: None,
            folder_id: self
                .home
                .edit_folder_id
                .clone()
                .or_else(|| item.folder_id.clone()),
        };
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let Some(vault_key) = self.vault.key() else {
            return;
        };
        if let Err(e) = flows::update_item_intent(
            &vault_id,
            &vault_key,
            self.vault_version,
            &item_id,
            fields.clone(),
        ) {
            self.home.edit_error = Some(e.message);
            cx.notify();
            return;
        }
        self.mutate_document(|doc| {
            if let Some(existing) = doc.items.iter_mut().find(|it| it.id == item_id) {
                apply_fields(existing, fields);
            }
        });
        self.home.show_edit_modal = false;
        self.home.edit_error = None;
        self.request_sync(cx);
        cx.notify();
    }

    pub(crate) fn submit_delete_item(&mut self, cx: &mut Context<Self>) {
        let Some(item_id) = self.home.selected_item_id.clone() else {
            self.home.show_delete_confirm = false;
            return;
        };
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let Some(vault_key) = self.vault.key() else {
            return;
        };
        if flows::delete_item_intent(&vault_id, &vault_key, self.vault_version, &item_id).is_ok() {
            self.mutate_document(|doc| doc.items.retain(|it| it.id != item_id));
            self.home.selected_item_id = None;
            self.request_sync(cx);
        }
        self.home.show_delete_confirm = false;
        cx.notify();
    }

    pub(crate) fn open_folder_create(&mut self, cx: &mut Context<Self>) {
        self.home.folder_create_open = true;
        self.home.folder_create_error = None;
        self.clear_input(cx, FieldId::FolderName);
        self.focus_later(FieldId::FolderName);
        cx.notify();
    }

    pub(crate) fn submit_create_folder(&mut self, cx: &mut Context<Self>) {
        let raw = self.text_of(cx, FieldId::FolderName);
        let Some(normalized) = normalize_folder_name(&raw) else {
            self.home.folder_create_error =
                Some("Enter a name between 1 and 48 characters.".to_string());
            cx.notify();
            return;
        };
        let folders = self
            .document()
            .map(|d| d.folders.clone())
            .unwrap_or_default();
        if folders
            .iter()
            .any(|f| f.name.to_lowercase() == normalized.to_lowercase())
        {
            self.home.folder_create_error =
                Some("A folder with that name already exists.".to_string());
            cx.notify();
            return;
        }
        let (Some(vault_id), Some(vault_key)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.vault.key(),
        ) else {
            return;
        };
        match flows::create_folder_intent(
            &self.services,
            &vault_id,
            &vault_key,
            self.vault_version,
            &normalized,
        ) {
            Ok(folder) => {
                self.mutate_document(|doc| doc.folders.push(folder));
                self.home.folder_create_open = false;
                self.home.folder_create_error = None;
                self.clear_input(cx, FieldId::FolderName);
                self.request_sync(cx);
            }
            Err(e) => self.home.folder_create_error = Some(e.message),
        }
        cx.notify();
    }

    pub(crate) fn submit_rename_folder(&mut self, cx: &mut Context<Self>) {
        let Some(folder) = self.home.folder_rename_target.clone() else {
            return;
        };
        let raw = self.text_of(cx, FieldId::FolderRename);
        let Some(normalized) = normalize_folder_name(&raw) else {
            self.home.folder_rename_error =
                Some("Enter a name between 1 and 48 characters.".to_string());
            cx.notify();
            return;
        };
        let folders = self
            .document()
            .map(|d| d.folders.clone())
            .unwrap_or_default();
        if folders
            .iter()
            .any(|f| f.id != folder.id && f.name.to_lowercase() == normalized.to_lowercase())
        {
            self.home.folder_rename_error =
                Some("A folder with that name already exists.".to_string());
            cx.notify();
            return;
        }
        let (Some(vault_id), Some(vault_key)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.vault.key(),
        ) else {
            return;
        };
        match flows::rename_folder_intent(
            &vault_id,
            &vault_key,
            self.vault_version,
            &folder.id,
            &normalized,
        ) {
            Ok(name) => {
                let folder_id = folder.id.clone();
                self.mutate_document(|doc| {
                    if let Some(f) = doc.folders.iter_mut().find(|f| f.id == folder_id) {
                        f.name = name;
                    }
                });
                self.home.folder_rename_target = None;
                self.home.folder_rename_error = None;
                self.request_sync(cx);
            }
            Err(e) => self.home.folder_rename_error = Some(e.message),
        }
        cx.notify();
    }

    pub(crate) fn submit_delete_folder(&mut self, cx: &mut Context<Self>) {
        let Some(folder) = self.home.folder_delete_target.clone() else {
            return;
        };
        let (Some(vault_id), Some(vault_key)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.vault.key(),
        ) else {
            return;
        };
        match flows::delete_folder_intent(&vault_id, &vault_key, self.vault_version, &folder.id) {
            Ok(()) => {
                let folder_id = folder.id.clone();
                self.mutate_document(|doc| {
                    doc.folders.retain(|f| f.id != folder_id);
                    doc.items
                        .retain(|it| it.folder_id.as_deref() != Some(folder_id.as_str()));
                });
                if self.home.folder_view == FolderView::Folder(folder_id.clone()) {
                    self.home.folder_view = FolderView::All;
                }
                self.home.folder_delete_target = None;
                self.home.folder_delete_error = None;
                self.request_sync(cx);
            }
            Err(e) => self.home.folder_delete_error = Some(e.message),
        }
        cx.notify();
    }

    fn open_folder_rename(&mut self, folder: Folder, cx: &mut Context<Self>) {
        self.home.folder_rename_target = Some(folder.clone());
        self.home.folder_rename_error = None;
        self.home.folder_menu_target = None;
        self.set_input(cx, FieldId::FolderRename, folder.name, true);
        self.focus_later(FieldId::FolderRename);
        cx.notify();
    }

    fn open_folder_delete(&mut self, folder: Folder, cx: &mut Context<Self>) {
        self.home.folder_delete_target = Some(folder);
        self.home.folder_delete_error = None;
        self.home.folder_menu_target = None;
        cx.notify();
    }

    pub(crate) fn render_home(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let vault_id = self
            .vault
            .vault_id()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let doc = self.decrypted_vault.clone();
        let folders = doc.as_ref().map(|d| d.folders.clone()).unwrap_or_default();
        let counts = doc
            .as_ref()
            .map(|d| count_by_folder(&d.items, &d.folders))
            .unwrap_or_default();

        // Drop a folder filter that no longer points at a live folder.
        if let FolderView::Folder(id) = &self.home.folder_view {
            if !folders.iter().any(|f| &f.id == id) {
                self.home.folder_view = FolderView::All;
            }
        }
        let search_query = self.text_of(cx, FieldId::Search);
        let search_focused = self
            .inputs
            .get(&FieldId::Search)
            .map(|e| e.read(cx).focus_handle_of().is_focused(_window))
            .unwrap_or(false);

        let filtered: Vec<VaultItem> = match &doc {
            None => Vec::new(),
            Some(d) => {
                let base: Vec<VaultItem> = match &self.home.folder_view {
                    FolderView::All => d.items.clone(),
                    FolderView::Unfiled => items_in_folder(&d.items, &d.folders, None)
                        .into_iter()
                        .cloned()
                        .collect(),
                    FolderView::Folder(id) => items_in_folder(&d.items, &d.folders, Some(id))
                        .into_iter()
                        .cloned()
                        .collect(),
                };
                if search_query.is_empty() {
                    base
                } else {
                    let q = search_query.to_lowercase();
                    base.into_iter()
                        .filter(|item| {
                            if item.site.to_lowercase().contains(&q) {
                                return true;
                            }
                            if item
                                .username
                                .as_deref()
                                .unwrap_or("")
                                .to_lowercase()
                                .contains(&q)
                            {
                                return true;
                            }
                            let sso_text = item
                                .sso
                                .iter()
                                .map(|s| {
                                    format!("{} {}", sso_label(&s.provider), s.account)
                                        .trim()
                                        .to_string()
                                })
                                .collect::<Vec<_>>()
                                .join(" ");
                            sso_text.to_lowercase().contains(&q)
                        })
                        .collect()
                }
            }
        };

        let selected_item: Option<VaultItem> = self.home.selected_item_id.as_ref().and_then(|id| {
            doc.as_ref()
                .and_then(|d| d.items.iter().find(|it| &it.id == id).cloned())
        });
        let vault_key_display = self
            .session
            .as_ref()
            .map(|s| s.vault_id.clone())
            .unwrap_or_else(|| vault_id.clone());

        // --- Sidebar ---
        let mut sidebar = div()
            .flex()
            .flex_col()
            .w(px(224.))
            .h_full()
            .bg(rgb(GROUND))
            .border_r_1()
            .border_color(rgb(HAIRLINE_ACCENT))
            .child(
                div()
                    .px(px(16.))
                    .py(px(16.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .child(widgets::wordmark(35.)),
            );

        // Folder list
        let mut folder_rows: Vec<AnyElement> = Vec::new();
        let all_selected = self.home.folder_view == FolderView::All;
        folder_rows.push(
            div()
                .id("home-all-items")
                .flex()
                .flex_row()
                .items_center()
                .px(px(12.))
                .py(px(8.))
                .mb(px(4.))
                .rounded(px(8.))
                .when(all_selected, |s| s.bg(rgb(SURFACE)))
                .hover(|s| s.bg(rgb(SURFACE2)))
                .cursor_pointer()
                .child(widgets::icon("folder", 16., 0xFFFFFF))
                .child(
                    div()
                        .ml(px(12.))
                        .flex_1()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::MEDIUM)
                                .line_height(px(20.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("All items"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .line_height(px(16.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(format!("{} items", counts.all)),
                        ),
                )
                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                    this.home.folder_view = FolderView::All;
                    cx.notify();
                }))
                .into_any_element(),
        );
        folder_rows.push(
            div()
                .px(px(16.))
                .py(px(12.))
                .flex()
                .flex_row()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(MUTED_TEXT))
                        .child("FOLDERS"),
                )
                .child(
                    div()
                        .id("home-new-folder")
                        .cursor_pointer()
                        .text_size(px(18.))
                        .line_height(px(18.))
                        .text_color(rgb(MUTED_TEXT))
                        .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                        .child("+")
                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                            this.open_folder_create(cx);
                        })),
                )
                .into_any_element(),
        );
        for (_folder_index, folder) in folders.iter().enumerate() {
            let selected = self.home.folder_view == FolderView::Folder(folder.id.clone());
            let count = counts.by_id.get(&folder.id).copied().unwrap_or(0);
            let folder_for_menu = folder.clone();
            let folder_for_rename = folder.clone();
            folder_rows.push(
                div()
                    .id(SharedString::from(format!("home-folder-{}", folder.id)))
                    .group("folder-row")
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(12.))
                    .py(px(8.))
                    .mb(px(4.))
                    .rounded(px(8.))
                    .when(selected, |s| s.bg(rgb(SURFACE)))
                    .hover(|s| s.bg(rgb(SURFACE2)))
                    .cursor_pointer()
                    .child(widgets::icon("folder", 16., ICON_MUTED))
                    .child(
                        div()
                            .ml(px(12.))
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .line_height(px(20.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .truncate()
                                    .child(folder.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .line_height(px(16.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(format!("{count} items")),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!(
                                "home-folder-kebab-{}",
                                folder.id
                            )))
                            .cursor_pointer()
                            .child(widgets::icon("more-horizontal", 15., ICON_MUTED))
                            .on_click(cx.listener(
                                move |this, _: &gpui::ClickEvent, _window, cx| {
                                    this.home.folder_menu_target = Some(folder_for_menu.clone());
                                    cx.notify();
                                },
                            )),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        this.home.folder_view = FolderView::Folder(folder_for_rename.id.clone());
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }
        if counts.unfiled > 0 {
            let selected = self.home.folder_view == FolderView::Unfiled;
            folder_rows.push(
                div()
                    .id("home-unfiled")
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(12.))
                    .py(px(8.))
                    .mb(px(4.))
                    .rounded(px(8.))
                    .when(selected, |s| s.bg(rgb(SURFACE)))
                    .hover(|s| s.bg(rgb(SURFACE2)))
                    .cursor_pointer()
                    .child(widgets::icon("folder", 16., ICON_MUTED))
                    .child(
                        div()
                            .ml(px(12.))
                            .flex_1()
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .line_height(px(20.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("Unfiled"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .line_height(px(16.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(format!("{} items", counts.unfiled)),
                            ),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.home.folder_view = FolderView::Unfiled;
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }
        sidebar = sidebar.child(div().px(px(8.)).children(folder_rows));

        // Bottom actions
        let is_syncing = self.is_syncing;
        let server_active = self.server_session == ServerSession::Active;
        let sync_label = if is_syncing {
            "Syncing..."
        } else if server_active {
            "Sync"
        } else {
            "Sync unavailable"
        };
        sidebar = sidebar
            .child(
                div()
                    .mt_auto()
                    .border_t_1()
                    .border_color(rgb(HAIRLINE))
                    .px(px(8.))
                    .py(px(12.))
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .id("home-lock")
                            .flex()
                            .flex_row()
                            .items_center()
                            .px(px(12.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .text_color(rgb(MUTED_TEXT))
                            .hover(|s| s.bg(rgb(SURFACE2)).text_color(rgb(PRIMARY_TEXT)))
                            .child(
                                div()
                                    .mr(px(12.))
                                    .child(widgets::icon("lock", 16., ICON_MUTED)),
                            )
                            .child(div().text_size(px(14.)).child("Lock Voult"))
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.lock_now("manual", cx);
                            })),
                    )
                    .child(
                        div()
                            .id("home-sync")
                            .flex()
                            .flex_row()
                            .items_center()
                            .px(px(12.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .text_color(rgb(MUTED_TEXT))
                            .hover(|s| s.bg(rgb(SURFACE2)).text_color(rgb(PRIMARY_TEXT)))
                            .child(div().mr(px(12.)).child(widgets::icon(
                                "refresh-cw",
                                16.,
                                ICON_MUTED,
                            )))
                            .child(div().text_size(px(14.)).child(sync_label))
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                if this.is_syncing || this.server_session != ServerSession::Active {
                                    return;
                                }
                                this.request_sync(cx);
                            })),
                    ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(rgb(HAIRLINE))
                    .px(px(16.))
                    .py(px(12.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_size(px(14.))
                            .line_height(px(20.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child(self.services.local.display_vault_name(
                                Some(&vault_key_display),
                                doc.as_ref().map(|d| d.name.as_str()),
                            )),
                    )
                    .child(
                        div()
                            .id("home-settings")
                            .ml(px(8.))
                            .p(px(8.))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(SURFACE2)))
                            .child(widgets::icon("settings", 17., ICON_MUTED))
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.navigate(Route::Settings, cx);
                            })),
                    ),
            );

        // --- Middle panel ---
        let mut middle = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .bg(rgb(GROUND))
            .child(
                div()
                    .px(px(16.))
                    .py(px(12.))
                    .border_b_1()
                    .border_color(rgb(HAIRLINE_ACCENT))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(if search_focused {
                                HAIRLINE_ACCENT
                            } else {
                                HAIRLINE
                            }))
                            .bg(rgb(SURFACE2))
                            .px(px(12.))
                            .py(px(8.))
                            .child(
                                div()
                                    .mr(px(8.))
                                    .child(widgets::icon("search", 16., ICON_MUTED)),
                            )
                            .child(self.input_view(cx, FieldId::Search))
                            .child(
                                div()
                                    .id("home-add")
                                    .ml(px(8.))
                                    .px(px(12.))
                                    .py(px(6.))
                                    .rounded(px(8.))
                                    .bg(rgb(ACCENT))
                                    .border_1()
                                    .border_color(rgb(HAIRLINE_ACCENT))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                    .text_size(px(14.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("+ Add")
                                    .on_click(cx.listener(
                                        |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.open_add_modal(cx);
                                        },
                                    )),
                            ),
                    ),
            )
            .child(
                div()
                    .px(px(16.))
                    .py(px(8.))
                    .flex()
                    .flex_row()
                    .border_b_1()
                    .border_color(rgb(HAIRLINE_ACCENT))
                    .child(
                        div()
                            .mr(px(8.))
                            .px(px(16.))
                            .py(px(4.))
                            .rounded(px(999.))
                            .bg(rgb(ACCENT))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .text_size(px(14.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child(format!("All ({})", filtered.len())),
                    )
                    .child(
                        div()
                            .px(px(16.))
                            .py(px(4.))
                            .rounded(px(999.))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Recent"),
                    ),
            );

        let mut list_children: Vec<AnyElement> = Vec::new();
        if doc.is_none() || !self.home.icons_hydrated {
            list_children.push(
                div()
                    .py(px(48.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .text_center()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Loading your vault…"),
                    )
                    .into_any_element(),
            );
        } else if doc.as_ref().map(|d| d.items.is_empty()).unwrap_or(true) {
            list_children.push(
                div()
                    .py(px(48.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .text_center()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("No items in your vault yet."),
                    )
                    .child(
                        div()
                            .id("home-add-first")
                            .mt(px(16.))
                            .px(px(16.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .bg(rgb(ACCENT))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .text_size(px(14.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Add your first item")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.open_add_modal(cx);
                            })),
                    )
                    .into_any_element(),
            );
        } else {
            let groups = ["Today", "Last week", "More than a month"];
            for (group_idx, group) in groups.iter().enumerate() {
                let items: Vec<(usize, VaultItem)> = filtered
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| match group_idx {
                        0 => *idx < 4,
                        1 => (4..8).contains(idx),
                        _ => *idx >= 8,
                    })
                    .map(|(idx, item)| (idx, item.clone()))
                    .collect();
                if items.is_empty() {
                    continue;
                }
                let mut group_children: Vec<AnyElement> = vec![
                    div()
                        .px(px(8.))
                        .mb(px(8.))
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(MUTED_TEXT))
                        .child(group.to_uppercase())
                        .into_any_element(),
                ];
                for (idx, item) in items {
                    let item_id = item.id.clone();
                    let selected = self.home.selected_item_id.as_deref() == Some(item_id.as_str());
                    let subtitle = item_subtitle(&item);
                    let icon = self.site_icon(&item, 40.);
                    group_children.push(
                        div()
                            .id(SharedString::from(format!("home-item-{}-{}", item_id, idx)))
                            .flex()
                            .flex_row()
                            .items_center()
                            .px(px(12.))
                            .py(px(12.))
                            .mb(px(4.))
                            .rounded(px(8.))
                            .when(selected, |s| {
                                s.bg(widgets::alpha(ACCENT_LINE, 0x26))
                                    .border_1()
                                    .border_color(widgets::alpha(ACCENT_LINE, 0x66))
                            })
                            .when(!selected, |s| s.hover(|h| h.bg(rgb(SURFACE2))))
                            .cursor_pointer()
                            .child(icon)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .line_height(px(20.))
                                            .text_color(rgb(PRIMARY_TEXT))
                                            .truncate()
                                            .child(item.site.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .line_height(px(16.))
                                            .text_color(rgb(MUTED_TEXT))
                                            .truncate()
                                            .child(subtitle),
                                    ),
                            )
                            .on_click(cx.listener(
                                move |this, _: &gpui::ClickEvent, _window, cx| {
                                    this.home.selected_item_id = Some(item_id.clone());
                                    cx.notify();
                                },
                            ))
                            .into_any_element(),
                    );
                }
                list_children.push(
                    div()
                        .mb(px(16.))
                        .w_full()
                        .children(group_children)
                        .into_any_element(),
                );
            }
        }
        middle = middle.child(
            div()
                .id("home-item-list")
                .flex()
                .flex_col()
                .flex_1()
                .min_h(px(0.))
                .overflow_y_scroll()
                .px(px(8.))
                .py(px(8.))
                .children(list_children),
        );

        // --- Right detail panel ---
        let mut detail = div()
            .flex()
            .flex_col()
            .w(px(384.))
            .h_full()
            .bg(rgb(PANEL))
            .border_l_1()
            .border_color(rgb(HAIRLINE_ACCENT));

        if let Some(item) = selected_item.clone() {
            let folder_label = folder_name_for(&folders, &item);
            let mut details_children: Vec<AnyElement> = Vec::new();
            if item.password.is_some() {
                details_children.push(
                    div()
                        .mb(px(16.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .mb(px(4.))
                                .child(
                                    div()
                                        .mr(px(4.))
                                        .child(widgets::icon("mail", 12., ICON_MUTED)),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Site account"),
                                ),
                        )
                        .child(
                            div()
                                .rounded(px(8.))
                                .bg(rgb(SURFACE))
                                .px(px(16.))
                                .py(px(12.))
                                .text_size(px(14.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(item.username.clone().unwrap_or_else(|| "—".to_string())),
                        )
                        .into_any_element(),
                );
            }
            if !item.sso.is_empty() {
                let methods: Vec<String> = item.sso.iter().map(sso_method_label).collect();
                let mut method_divs: Vec<AnyElement> = Vec::new();
                for m in methods {
                    method_divs.push(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::MEDIUM)
                            .line_height(px(20.))
                            .text_color(rgb(GREEN_300))
                            .child(m)
                            .into_any_element(),
                    );
                }
                if item.password.is_none() {
                    method_divs.push(
                        div()
                            .mt(px(4.))
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("No password stored — use the site's sign-in button.")
                            .into_any_element(),
                    );
                }
                details_children.push(
                    div()
                        .mb(px(16.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .mb(px(4.))
                                .child(div().mr(px(4.)).child(widgets::icon(
                                    "key-round",
                                    12.,
                                    ICON_MUTED,
                                )))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Sign-in methods"),
                                ),
                        )
                        .child(
                            div()
                                .rounded(px(8.))
                                .border_1()
                                .border_color(widgets::alpha(GREEN_500, 0x33))
                                .bg(widgets::alpha(GREEN_900, 0x4D))
                                .px(px(16.))
                                .py(px(12.))
                                .children(method_divs),
                        )
                        .into_any_element(),
                );
            }
            if item.password.is_some() {
                details_children.push(
                    div()
                        .mb(px(16.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .mb(px(4.))
                                .child(div().mr(px(4.)).child(widgets::icon(
                                    "key-round",
                                    12.,
                                    ICON_MUTED,
                                )))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Password"),
                                ),
                        )
                        .child(
                            div()
                                .rounded(px(8.))
                                .bg(rgb(SURFACE))
                                .px(px(16.))
                                .py(px(12.))
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child("••••••••••••"),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .child(
                                            div()
                                                .mr(px(8.))
                                                .px(px(8.))
                                                .py(px(2.))
                                                .rounded(px(4.))
                                                .bg(widgets::alpha(YELLOW_500, 0x33))
                                                .text_size(px(12.))
                                                .text_color(rgb(YELLOW_400))
                                                .child("Weak"),
                                        )
                                        .child(widgets::icon("eye", 16., ICON_MUTED)),
                                ),
                        )
                        .into_any_element(),
                );
            } else if item.sso.is_empty() {
                details_children.push(
                    div()
                        .mb(px(16.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .mb(px(4.))
                                .child(div().mr(px(4.)).child(widgets::icon(
                                    "key-round",
                                    12.,
                                    ICON_MUTED,
                                )))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Password"),
                                ),
                        )
                        .child(
                            div()
                                .rounded(px(8.))
                                .bg(rgb(SURFACE))
                                .px(px(16.))
                                .py(px(12.))
                                .text_size(px(14.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("No password stored"),
                        )
                        .into_any_element(),
                );
            }
            details_children.push(
                div()
                    .mb(px(16.))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .mb(px(4.))
                            .child(
                                div()
                                    .mr(px(4.))
                                    .child(widgets::icon("globe", 12., ICON_MUTED)),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child("Websites"),
                            ),
                    )
                    .child(
                        div()
                            .rounded(px(8.))
                            .bg(rgb(SURFACE))
                            .px(px(16.))
                            .py(px(12.))
                            .text_size(px(14.))
                            .text_color(rgb(ACCENT_TEXT))
                            .child(format!("https://{}", item.site)),
                    )
                    .into_any_element(),
            );
            let now = chrono::Local::now();
            let autofill_time = format!("Today at {}:{:02}", now.format("%-H"), now.format("%M"));
            details_children.push(
                div()
                    .border_t_1()
                    .border_color(rgb(HAIRLINE_ACCENT))
                    .pt(px(16.))
                    .mt(px(16.))
                    .child(meta_row("zap", "Last autofill", autofill_time))
                    .child(meta_row("pencil", "Last modified", "Just now".to_string()))
                    .child(meta_row("calendar-plus", "Created", "Just now".to_string()))
                    .into_any_element(),
            );

            let item_for_edit = item.clone();
            detail = detail
                .child(
                    div()
                        .px(px(24.))
                        .py(px(16.))
                        .border_b_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .flex_row()
                                .items_center()
                                .child(self.site_icon(&item, 44.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .child(
                                            div()
                                                .text_size(px(20.))
                                                .font_weight(FontWeight::BOLD)
                                                .line_height(px(28.))
                                                .text_color(rgb(PRIMARY_TEXT))
                                                .truncate()
                                                .child(item.site.clone()),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(14.))
                                                .line_height(px(20.))
                                                .text_color(rgb(MUTED_TEXT))
                                                .truncate()
                                                .child(folder_label),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .id("home-edit")
                                        .px(px(12.))
                                        .py(px(6.))
                                        .rounded(px(8.))
                                        .bg(rgb(ACCENT))
                                        .border_1()
                                        .border_color(rgb(HAIRLINE_ACCENT))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .child(widgets::icon("pencil", 14., 0xFFFFFF))
                                        .child(
                                            div()
                                                .ml(px(4.))
                                                .text_size(px(14.))
                                                .text_color(rgb(PRIMARY_TEXT))
                                                .child("Edit"),
                                        )
                                        .on_click(cx.listener(
                                            move |this, _: &gpui::ClickEvent, _window, cx| {
                                                this.open_edit_modal(item_for_edit.clone(), cx);
                                            },
                                        )),
                                )
                                .child(
                                    div()
                                        .id("home-delete")
                                        .px(px(12.))
                                        .py(px(6.))
                                        .rounded(px(8.))
                                        .bg(widgets::alpha(RED_600, 0x33))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(widgets::alpha(RED_600, 0x55)))
                                        .child(widgets::icon("trash", 16., 0xF87171))
                                        .on_click(cx.listener(
                                            |this, _: &gpui::ClickEvent, _window, cx| {
                                                this.home.show_delete_confirm = true;
                                                cx.notify();
                                            },
                                        )),
                                ),
                        ),
                )
                .child(
                    div()
                        .id("home-detail-scroll")
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h(px(0.))
                        .overflow_y_scroll()
                        .px(px(24.))
                        .py(px(16.))
                        .children(details_children),
                );
        } else {
            detail = detail.child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .px(px(32.))
                    .child(
                        div()
                            .mb(px(8.))
                            .text_center()
                            .text_size(px(18.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Select an item"),
                    )
                    .child(
                        div()
                            .text_center()
                            .text_size(px(14.))
                            .line_height(px(20.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Choose a password from the list to view its details"),
                    ),
            );
        }

        let mut root = div()
            .relative()
            .flex()
            .flex_row()
            .size_full()
            .bg(rgb(GROUND))
            .child(sidebar)
            .child(middle)
            .child(detail);

        // --- Overlays ---
        if let Some(folder) = self.home.folder_menu_target.clone() {
            let index = folders.iter().position(|f| f.id == folder.id).unwrap_or(0) as f32;
            let top = 67.0 + 52.0 + 44.0 + index * 56.0 + 40.0;
            let folder_rename = folder.clone();
            let folder_delete = folder.clone();
            root = root.child(
                div()
                    .absolute()
                    .inset_0()
                    .child(
                        div()
                            .id("folder-menu-backdrop")
                            .absolute()
                            .inset_0()
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.home.folder_menu_target = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .absolute()
                            .left(px(232.))
                            .top(px(top))
                            .w(px(176.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .bg(rgb(SURFACE1))
                            .py(px(4.))
                            .child(
                                div()
                                    .id("folder-menu-rename")
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .px(px(12.))
                                    .py(px(8.))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(SURFACE2)))
                                    .child(widgets::icon("pencil", 13., ICON_MUTED))
                                    .child(
                                        div()
                                            .ml(px(10.))
                                            .text_size(px(14.))
                                            .text_color(rgb(PRIMARY_TEXT))
                                            .child("Edit"),
                                    )
                                    .on_click(cx.listener(
                                        move |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.open_folder_rename(folder_rename.clone(), cx);
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .id("folder-menu-delete")
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .px(px(12.))
                                    .py(px(8.))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(SURFACE2)))
                                    .child(widgets::icon("trash", 13., 0xF87171))
                                    .child(
                                        div()
                                            .ml(px(10.))
                                            .text_size(px(14.))
                                            .text_color(rgb(RED_400))
                                            .child("Delete"),
                                    )
                                    .on_click(cx.listener(
                                        move |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.open_folder_delete(folder_delete.clone(), cx);
                                        },
                                    )),
                            ),
                    ),
            );
        }

        // Folder dialogs
        if self.home.folder_create_open {
            let raw = self.text_of(cx, FieldId::FolderName);
            let normalized = normalize_folder_name(&raw);
            let too_long = raw
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .count()
                > model::MAX_FOLDER_NAME_LENGTH;
            let dup = normalized
                .as_ref()
                .map(|n| {
                    folders
                        .iter()
                        .any(|f| f.name.to_lowercase() == n.to_lowercase())
                })
                .unwrap_or(false);
            let can_create = normalized.is_some() && !dup;
            let counter = if too_long {
                format!(
                    "Names can be up to {} characters.",
                    model::MAX_FOLDER_NAME_LENGTH
                )
            } else {
                format!(
                    "{}/{}",
                    normalized.as_ref().map(|s| s.chars().count()).unwrap_or(0),
                    model::MAX_FOLDER_NAME_LENGTH
                )
            };
            let error = self.home.folder_create_error.clone();
            root = root.child(
                widgets::modal_backdrop().child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(320.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(SURFACE1))
                        .p(px(24.))
                        .child(
                            div()
                                .mb(px(16.))
                                .text_size(px(20.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("New folder"),
                        )
                        .child(
                            div()
                                .mb(px(8.))
                                .child(self.input_view(cx, FieldId::FolderName)),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(if too_long { RED_400 } else { MUTED_TEXT }))
                                .child(counter),
                        )
                        .child(if let Some(err) = error {
                            div()
                                .mt(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(RED_400))
                                .child(err)
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .child(
                            div()
                                .mt(px(16.))
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .id("folder-create-cancel")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .hover(|s| s.bg(rgb(SURFACE2)))
                                        .child("Cancel")
                                        .on_click(cx.listener(
                                            |this, _: &gpui::ClickEvent, _window, cx| {
                                                this.home.folder_create_open = false;
                                                this.home.folder_create_error = None;
                                                cx.notify();
                                            },
                                        )),
                                )
                                .child(
                                    div()
                                        .id("folder-create-submit")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(if can_create {
                                            HAIRLINE_ACCENT
                                        } else {
                                            BORDER
                                        }))
                                        .bg(rgb(if can_create { ACCENT } else { SURFACE }))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(if can_create {
                                            PRIMARY_TEXT
                                        } else {
                                            MUTED_TEXT
                                        }))
                                        .child("Create")
                                        .on_click(cx.listener(
                                            move |this, _: &gpui::ClickEvent, _window, cx| {
                                                if can_create {
                                                    this.submit_create_folder(cx);
                                                }
                                            },
                                        )),
                                ),
                        ),
                ),
            );
        }
        if let Some(folder) = self.home.folder_rename_target.clone() {
            let raw = self.text_of(cx, FieldId::FolderRename);
            let normalized = normalize_folder_name(&raw);
            let dup = normalized
                .as_ref()
                .map(|n| {
                    folders
                        .iter()
                        .any(|f| f.id != folder.id && f.name.to_lowercase() == n.to_lowercase())
                })
                .unwrap_or(false);
            let can_save = normalized.is_some() && !dup;
            let error = self.home.folder_rename_error.clone();
            root = root.child(
                widgets::modal_backdrop().child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(320.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(SURFACE1))
                        .p(px(24.))
                        .child(
                            div()
                                .mb(px(16.))
                                .text_size(px(20.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Rename folder"),
                        )
                        .child(
                            div()
                                .mb(px(8.))
                                .child(self.input_view(cx, FieldId::FolderRename)),
                        )
                        .child(if let Some(err) = error {
                            div()
                                .mt(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(RED_400))
                                .child(err)
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .child(
                            div()
                                .mt(px(16.))
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .id("folder-rename-cancel")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .hover(|s| s.bg(rgb(SURFACE2)))
                                        .child("Cancel")
                                        .on_click(cx.listener(
                                            |this, _: &gpui::ClickEvent, _window, cx| {
                                                this.home.folder_rename_target = None;
                                                this.home.folder_rename_error = None;
                                                cx.notify();
                                            },
                                        )),
                                )
                                .child(
                                    div()
                                        .id("folder-rename-submit")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(if can_save {
                                            HAIRLINE_ACCENT
                                        } else {
                                            BORDER
                                        }))
                                        .bg(rgb(if can_save { ACCENT } else { SURFACE }))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(if can_save {
                                            PRIMARY_TEXT
                                        } else {
                                            MUTED_TEXT
                                        }))
                                        .child("Save")
                                        .on_click(cx.listener(
                                            move |this, _: &gpui::ClickEvent, _window, cx| {
                                                if can_save {
                                                    this.submit_rename_folder(cx);
                                                }
                                            },
                                        )),
                                ),
                        ),
                ),
            );
        }
        if let Some(folder) = self.home.folder_delete_target.clone() {
            let item_count = counts.by_id.get(&folder.id).copied().unwrap_or(0);
            let plural = if item_count == 1 { "" } else { "s" };
            let error = self.home.folder_delete_error.clone();
            root = root.child(
                widgets::modal_backdrop().child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(320.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(SURFACE1))
                        .p(px(24.))
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(20.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Delete folder"),
                        )
                        .child(
                            div()
                                .mb(px(24.))
                                .text_size(px(14.))
                                .line_height(px(20.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(format!(
                                    "Delete “{}”? This also deletes {} password{} in it. This cannot be undone.",
                                    folder.name, item_count, plural
                                )),
                        )
                        .child(if let Some(err) = error {
                            div()
                                .mb(px(12.))
                                .text_size(px(12.))
                                .text_color(rgb(RED_400))
                                .child(err)
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .id("folder-delete-cancel")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .hover(|s| s.bg(rgb(SURFACE2)))
                                        .child("Cancel")
                                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                            this.home.folder_delete_target = None;
                                            this.home.folder_delete_error = None;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    div()
                                        .id("folder-delete-submit")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .bg(rgb(RED_600))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child("Delete")
                                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                            this.submit_delete_folder(cx);
                                        })),
                                ),
                        ),
                ),
            );
        }

        // Add modal
        if self.home.show_add_modal {
            let error = self.home.add_error.clone();
            let sso_error = self.home.new_sso_error.clone();
            let new_folder_id = self.home.new_folder_id.clone();
            let selected_flags = self.home.new_sso;
            let mut modal = div()
                .flex()
                .flex_col()
                .w(px(384.))
                .rounded(px(12.))
                .border_1()
                .border_color(rgb(HAIRLINE_ACCENT))
                .bg(rgb(SURFACE1))
                .p(px(24.))
                .child(
                    div()
                        .mb(px(16.))
                        .text_size(px(20.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(PRIMARY_TEXT))
                        .child("Add New Item"),
                )
                .child(
                    div()
                        .mb(px(12.))
                        .text_size(px(12.))
                        .line_height(px(16.))
                        .text_color(rgb(MUTED_TEXT))
                        .child("One item holds every way to sign in — set a password, link SSO, or both."),
                )
                .child(div().mb(px(12.)).child(self.input_view(cx, FieldId::AddSite)))
                .child(div().mb(px(12.)).child(self.input_view(cx, FieldId::AddUsername)))
                .child(div().mb(px(12.)).child(self.input_view(cx, FieldId::AddPassword)))
                .child(
                    div()
                        .mb(px(12.))
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Folder"),
                        )
                        .child(self.render_folder_picker(cx, &folders, new_folder_id.as_deref(), true)),
                )
                .child(self.render_sso_editor(cx, true, selected_flags, sso_error.as_deref()));
            if let Some(err) = error {
                modal = modal.child(
                    div()
                        .mb(px(12.))
                        .text_size(px(12.))
                        .text_color(rgb(RED_400))
                        .child(err),
                );
            }
            modal = modal.child(
                div()
                    .flex()
                    .flex_row()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        div()
                            .id("add-cancel")
                            .px(px(16.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .hover(|s| s.bg(rgb(SURFACE2)))
                            .child("Cancel")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.home.show_add_modal = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("add-submit")
                            .px(px(16.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .bg(rgb(ACCENT))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .text_size(px(14.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Add")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.submit_add_item(cx);
                            })),
                    ),
            );
            root = root.child(widgets::modal_backdrop().child(modal));
        }

        // Edit modal
        if self.home.show_edit_modal {
            let sso_error = self.home.edit_sso_error.clone();
            let error = self.home.edit_error.clone();
            let edit_folder_id = self.home.edit_folder_id.clone();
            let selected_flags = self.home.edit_sso;
            let mut modal = div()
                .flex()
                .flex_col()
                .w(px(384.))
                .rounded(px(12.))
                .border_1()
                .border_color(rgb(HAIRLINE_ACCENT))
                .bg(rgb(SURFACE1))
                .p(px(24.))
                .child(
                    div()
                        .mb(px(16.))
                        .text_size(px(20.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(PRIMARY_TEXT))
                        .child("Edit Item"),
                )
                .child(
                    div()
                        .mb(px(12.))
                        .child(self.input_view(cx, FieldId::EditSite)),
                )
                .child(
                    div()
                        .mb(px(12.))
                        .child(self.input_view(cx, FieldId::EditUsername)),
                )
                .child(
                    div()
                        .mb(px(12.))
                        .child(self.input_view(cx, FieldId::EditPassword)),
                )
                .child(
                    div()
                        .mb(px(12.))
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Folder"),
                        )
                        .child(self.render_folder_picker(
                            cx,
                            &folders,
                            edit_folder_id.as_deref(),
                            false,
                        )),
                )
                .child(self.render_sso_editor(cx, false, selected_flags, sso_error.as_deref()));
            if let Some(err) = error {
                modal = modal.child(
                    div()
                        .mb(px(12.))
                        .text_size(px(12.))
                        .text_color(rgb(RED_400))
                        .child(err),
                );
            }
            modal = modal.child(
                div()
                    .flex()
                    .flex_row()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        div()
                            .id("edit-cancel")
                            .px(px(16.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .hover(|s| s.bg(rgb(SURFACE2)))
                            .child("Cancel")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.home.show_edit_modal = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("edit-save")
                            .px(px(16.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .bg(rgb(ACCENT))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .text_size(px(14.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Save")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.submit_edit_item(cx);
                            })),
                    ),
            );
            root = root.child(widgets::modal_backdrop().child(modal));
        }

        // Delete item confirm
        if self.home.show_delete_confirm {
            root = root.child(
                widgets::modal_backdrop().child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(320.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(SURFACE1))
                        .p(px(24.))
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(20.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Delete Item"),
                        )
                        .child(
                            div()
                                .mb(px(24.))
                                .text_size(px(14.))
                                .line_height(px(20.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Are you sure you want to delete this item? This action cannot be undone."),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_end()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .id("delete-item-cancel")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .hover(|s| s.bg(rgb(SURFACE2)))
                                        .child("Cancel")
                                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                            this.home.show_delete_confirm = false;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    div()
                                        .id("delete-item-confirm")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .bg(rgb(RED_600))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child("Delete")
                                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                            this.submit_delete_item(cx);
                                        })),
                                ),
                        ),
                ),
            );
        }

        root
    }

    fn render_folder_picker(
        &mut self,
        cx: &mut Context<Self>,
        folders: &[Folder],
        value: Option<&str>,
        add: bool,
    ) -> gpui::Div {
        if folders.is_empty() {
            return div()
                .text_size(px(12.))
                .text_color(rgb(MUTED_TEXT))
                .child("No folders yet. Create one from the sidebar.");
        }
        let mut rows: Vec<AnyElement> = Vec::new();
        for folder in folders {
            let active = value == Some(folder.id.as_str());
            let folder_id = folder.id.clone();
            rows.push(
                div()
                    .id(SharedString::from(format!(
                        "fp-pick-{}-{}",
                        if add { "add" } else { "edit" },
                        folder.id
                    )))
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(12.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(if active {
                        widgets::alpha(ACCENT_LINE, 0x66)
                    } else {
                        widgets::alpha(SURFACE, 0x00)
                    })
                    .bg(if active {
                        widgets::alpha(ACCENT_LINE, 0x33)
                    } else {
                        rgb(SURFACE)
                    })
                    .hover(|s| s.bg(rgb(SURFACE2)))
                    .cursor_pointer()
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(if active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(rgb(if active { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(folder.name.clone()),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if add {
                            this.home.new_folder_id = Some(folder_id.clone());
                        } else {
                            this.home.edit_folder_id = Some(folder_id.clone());
                        }
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }
        div().flex().flex_col().gap(px(4.)).children(rows)
    }

    fn render_sso_editor(
        &mut self,
        cx: &mut Context<Self>,
        add: bool,
        selected_flags: [bool; 5],
        error: Option<&str>,
    ) -> gpui::Div {
        let mut editor = div().mb(px(16.)).child(
            div()
                .mb(px(8.))
                .text_size(px(12.))
                .text_color(rgb(MUTED_TEXT))
                .child("Continue with (optional)"),
        );
        let mut buttons: Vec<AnyElement> = Vec::new();
        for (idx, provider) in SSO_PROVIDERS.iter().enumerate() {
            let active = selected_flags[idx];
            buttons.push(
                div()
                    .id(SharedString::from(format!(
                        "sso-{}--{}",
                        if add { "add" } else { "edit" },
                        provider
                    )))
                    .px(px(12.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .bg(rgb(if active { ACCENT_LINE } else { SURFACE }))
                    .cursor_pointer()
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(if active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(rgb(if active { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(sso_label(provider)),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        this.toggle_sso(add, idx, cx);
                    }))
                    .into_any_element(),
            );
        }
        editor = editor.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(8.))
                .children(buttons),
        );
        for (idx, provider) in SSO_PROVIDERS.iter().enumerate() {
            if selected_flags[idx] {
                let label = format!("{} account", sso_label(provider));
                editor = editor.child(
                    div()
                        .mt(px(12.))
                        .child(
                            div()
                                .mb(px(4.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(label),
                        )
                        .child(
                            div()
                                .mb(px(4.))
                                .child(self.input_view(cx, FieldId::sso(add, idx))),
                        ),
                );
            }
        }
        if selected_flags.iter().any(|b| *b) {
            editor = editor.child(
                div()
                    .mt(px(8.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("The account you sign in with there — that's what tells this login apart. Leave it blank to remember just the sign-in method."),
            );
        }
        if let Some(err) = error {
            editor = editor.child(
                div()
                    .mt(px(8.))
                    .text_size(px(12.))
                    .text_color(rgb(RED_400))
                    .child(err.to_string()),
            );
        }
        editor
    }
}

fn meta_row(icon_name: &str, label: &str, value: String) -> gpui::Div {
    div()
        .mb(px(12.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .child(
                    div()
                        .mr(px(4.))
                        .child(widgets::icon(icon_name, 12., ICON_MUTED)),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(MUTED_TEXT))
                        .child(label.to_string()),
                ),
        )
        .child(
            div()
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(rgb(MUTED_TEXT))
                .child(value),
        )
}

pub fn apply_fields(item: &mut VaultItem, fields: UpdateItemFields) {
    if let Some(v) = fields.site {
        item.site = v;
    }
    if let Some(v) = fields.username {
        item.username = Some(v);
    }
    if let Some(v) = fields.password {
        item.password = Some(v);
    }
    if let Some(v) = fields.sso {
        item.sso = v;
    }
    if let Some(v) = fields.origin {
        item.origin = Some(v);
    }
    if let Some(v) = fields.urls {
        item.urls = Some(v);
    }
    if let Some(v) = fields.favicon_url {
        item.favicon_url = Some(v);
    }
    if let Some(v) = fields.folder_id {
        item.folder_id = Some(v);
    }
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn write_favicon_file(vault_id: &str, url: &str, record: &FaviconRecord) -> Option<PathBuf> {
    let dir = store::vault_dir(vault_id).ok()?.join("favicons");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!("{}.img", fnv1a_hex(url)));
    let bytes = crate::crypto::from_b64(&record.data_b64).ok()?;
    if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
        std::fs::write(&path, bytes).ok()?;
    }
    Some(path)
}

use gpui::Styled;
