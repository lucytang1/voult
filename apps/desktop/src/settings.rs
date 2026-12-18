//! Settings: Vault, Extension, Backup, Security — mirrors
//! `apps/client/src/app/settings/index.tsx` and `lib/settings/*`.

use crate::api::{CloudBinding, CloudProviderInfo, MirrorResult};
use crate::app::{
    BackupTone, BackupView, FieldId, FilePickerMode, RecoveryStage, Route, ServerSession,
    SettingsSection, VaultApp, VaultState,
};
use crate::crypto::describe_kdf;
use crate::flows::{self, FlowError};
use crate::recovery_pdf;
use crate::store::{AUTOLOCK_CHOICES, describe_autolock, now_ms};
use crate::widgets::{
    self, ACCENT, ACCENT_HOVER, ACCENT_LINE, ACCENT_TEXT, AlignSelfExt, BORDER, GREEN_400, GROUND,
    HAIRLINE, HAIRLINE_ACCENT, ICON_FAINT, ICON_MUTED, MUTED_TEXT, PRIMARY_TEXT, RED_400, SURFACE,
    SURFACE_HOVER, SURFACE1, SURFACE2, YELLOW_400,
};
use gpui::prelude::*;
use gpui::{ClipboardItem, Context, FontWeight, IntoElement, SharedString, Window, div, px, rgb};

const STALL_AFTER_MS: u64 = 90_000;

impl VaultApp {
    pub(crate) fn enter_settings(&mut self, cx: &mut Context<Self>) {
        let autolock = self.services.local.web_autolock_minutes();
        self.settings = crate::app::SettingsState {
            autolock_minutes: autolock,
            ..Default::default()
        };
        let name = self
            .decrypted_vault
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| crate::model::DEFAULT_VAULT_NAME.to_string());
        self.clear_input(cx, FieldId::KdfPassword);
        self.clear_input(cx, FieldId::SettingsVaultName);
        self.set_input(cx, FieldId::SettingsVaultName, name, false);
        self.settings.section = SettingsSection::Vault;
        cx.notify();
    }

    pub(crate) fn switch_settings_section(
        &mut self,
        section: SettingsSection,
        cx: &mut Context<Self>,
    ) {
        self.settings.section = section;
        match section {
            SettingsSection::Vault => {
                self.settings.vault_name_error = None;
                self.settings.vault_name_saved_until = None;
                let name = self
                    .decrypted_vault
                    .as_ref()
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| crate::model::DEFAULT_VAULT_NAME.to_string());
                self.set_input(cx, FieldId::SettingsVaultName, name, false);
            }
            SettingsSection::Extension => {
                self.settings.pair_code = None;
                self.settings.pair_expires_at_ms = None;
                self.settings.pair_error = None;
                self.settings.pair_generating = false;
            }
            SettingsSection::Backup => {
                self.enter_backup_section(cx);
            }
            SettingsSection::Security => {
                self.settings.kdf_open = false;
                self.settings.kdf_busy = false;
                self.settings.kdf_result = None;
                self.settings.kdf_error = None;
                self.settings.recovery_stage = RecoveryStage::Idle;
                self.settings.recovery_confirmed = false;
                self.settings.recovery_file_name = None;
                self.settings.recovery_saved_name = None;
                self.settings.recovery_error = None;
                self.settings.recovery_busy = false;
                self.settings.device_confirm = false;
                self.settings.device_busy = false;
                self.settings.params = None;
                self.clear_input(cx, FieldId::KdfPassword);
                self.load_settings_params(cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn load_settings_params(&mut self, cx: &mut Context<Self>) {
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.fetch_crypto_params(&vault_id),
            |app, cx, result| {
                app.settings.params = Some(result.map_err(|e| e.message));
                cx.notify();
            },
        );
    }

    // --- Vault section -----------------------------------------------------

    pub(crate) fn submit_vault_rename(&mut self, cx: &mut Context<Self>) {
        if self.settings.vault_name_busy {
            return;
        }
        let raw = self.text_of(cx, FieldId::SettingsVaultName);
        let Some(normalized) = crate::model::normalize_vault_name(&raw) else {
            self.settings.vault_name_error =
                Some("Enter a name between 1 and 48 characters.".to_string());
            cx.notify();
            return;
        };
        let current = self
            .decrypted_vault
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_default();
        if normalized == current {
            return;
        }
        let (Some(vault_id), Some(vault_key)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.vault.key(),
        ) else {
            return;
        };
        self.settings.vault_name_busy = true;
        self.settings.vault_name_error = None;
        match flows::rename_vault_intent(
            &self.services,
            &vault_id,
            &vault_key,
            self.vault_version,
            &normalized,
        ) {
            Ok(name) => {
                if let Some(doc) = self.decrypted_vault.as_mut() {
                    doc.name = name.clone();
                }
                self.services.local.cache_vault_name(&vault_id, &name);
                self.settings.vault_name_error = None;
                self.settings.vault_name_saved_until = Some(now_ms() + 2000);
                self.request_sync(cx);
            }
            Err(e) => {
                self.settings.vault_name_error = Some(e.message);
            }
        }
        self.settings.vault_name_busy = false;
        cx.notify();
    }

    pub(crate) fn copy_vault_id(&mut self, cx: &mut Context<Self>) {
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(vault_id));
        self.settings.copied_until = Some(now_ms() + 2000);
        cx.notify();
    }

    // --- Extension section -------------------------------------------------

    pub(crate) fn generate_pair_code(&mut self, cx: &mut Context<Self>) {
        if self.settings.pair_generating {
            return;
        }
        self.settings.pair_generating = true;
        self.settings.pair_error = None;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.start_extension_pairing(),
            |app, cx, result| {
                app.settings.pair_generating = false;
                match result {
                    Ok(res) => {
                        app.settings.pair_code = Some(res.code);
                        let expires_ms = chrono::DateTime::parse_from_rfc3339(&res.expires_at)
                            .map(|d| d.timestamp_millis() as u64)
                            .unwrap_or_else(|_| now_ms() + 300_000);
                        app.settings.pair_expires_at_ms = Some(expires_ms);
                        app.settings.pair_error = None;
                    }
                    Err(e) => {
                        app.settings.pair_error = Some(e.message);
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    // --- Backup section ----------------------------------------------------

    fn enter_backup_section(&mut self, cx: &mut Context<Self>) {
        self.settings.providers = None;
        self.settings.credentials = None;
        self.settings.binding = None;
        self.settings.binding_loading = true;
        self.settings.binding_error = false;
        self.settings.backup_error = None;
        self.settings.mirror_feedback = None;
        self.settings.busy_kind = None;
        self.settings.disconnecting = false;
        self.settings.confirm_disconnect = false;
        self.settings.confirm_replace = false;
        self.settings.switched_from = None;
        self.settings.details_open = false;
        self.settings.local_action_in_flight = false;
        self.settings.backup_poll_in_flight = false;
        self.settings.last_backup_poll_ms = 0;
        self.refresh_backup_data(cx);
    }

    pub(crate) fn refresh_backup_data(&mut self, cx: &mut Context<Self>) {
        if self.settings.backup_poll_in_flight {
            return;
        }
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        if !self.vault.is_unlocked() {
            return;
        }
        self.settings.backup_poll_in_flight = true;
        self.settings.last_backup_poll_ms = now_ms();
        let services = self.services.clone();
        let vid = vault_id.clone();
        self.spawn_job(
            cx,
            move || {
                let providers = services.api.list_cloud_providers().map_err(|e| e.message);
                let credentials = services.api.list_cloud_credentials().ok();
                let binding = services.api.get_cloud_binding(&vid);
                (providers, credentials, binding)
            },
            |app, cx, (providers, credentials, binding)| {
                app.settings.backup_poll_in_flight = false;
                if app.route != Route::Settings || app.settings.section != SettingsSection::Backup {
                    return;
                }
                app.settings.providers = Some(providers);
                if let Some(creds) = credentials {
                    app.settings.credentials = Some(creds);
                } else if app.settings.credentials.is_none() {
                    app.settings.credentials = Some(Vec::new());
                }
                match binding {
                    Ok(b) => {
                        app.settings.binding = b;
                        app.settings.binding_error = false;
                    }
                    Err(_) => {
                        app.settings.binding_error = true;
                    }
                }
                app.settings.binding_loading = false;
                cx.notify();
            },
        );
    }

    pub(crate) fn switch_backup_provider(&mut self, kind: String, cx: &mut Context<Self>) {
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let Some(vault_key) = self.vault.key() else {
            return;
        };
        if self.settings.busy_kind.is_some() || self.settings.local_action_in_flight {
            return;
        }
        let previous = self
            .settings
            .binding
            .as_ref()
            .map(|b| b.provider_kind.clone());
        self.settings.busy_kind = Some(kind.clone());
        self.settings.local_action_in_flight = true;
        self.settings.backup_error = None;
        self.settings.mirror_feedback = None;
        self.settings.confirm_replace = false;
        let services = self.services.clone();
        let vid = vault_id.clone();
        let requested_kind = kind.clone();
        let label = flows::provider_label_for_kind(&kind);
        self.spawn_job(
            cx,
            move || flows::enable_cloud_for_vault(&services, &vid, &requested_kind, &vault_key),
            move |app, cx, result| {
                app.settings.busy_kind = None;
                app.settings.local_action_in_flight = false;
                match result {
                    Ok(()) => {
                        if let Some(prev) = previous.clone() {
                            if prev != kind {
                                app.settings.switched_from = Some(prev);
                            }
                        }
                    }
                    Err(e) => {
                        if e.code.as_deref() == Some("BACKUP_IN_PROGRESS") {
                            app.settings.backup_error = Some(
                                "A backup is still finishing. Try again in a moment.".to_string(),
                            );
                        } else if e.message.contains("Redirecting") {
                            // Authorization flow treats the redirect as normal.
                        } else {
                            app.settings.backup_error = Some(if e.message.is_empty() {
                                format!("Failed to connect {label}")
                            } else {
                                e.message
                            });
                        }
                    }
                }
                app.settings.last_backup_poll_ms = 0;
                app.refresh_backup_data(cx);
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn backup_now(&mut self, cx: &mut Context<Self>) {
        if self.settings.local_action_in_flight {
            return;
        }
        self.settings.backup_error = None;
        self.settings.local_action_in_flight = true;
        let provider_kind = self
            .settings
            .binding
            .as_ref()
            .map(|b| b.provider_kind.clone());
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.mirror_cloud_vault(),
            move |app, cx, result| {
                app.settings.local_action_in_flight = false;
                match result {
                    Ok(resp) => {
                        app.settings.mirror_feedback = Some(describe_mirror_result(
                            &resp.mirror,
                            provider_kind.as_deref(),
                        ));
                        if let Some(binding) = resp.binding {
                            app.settings.binding = Some(binding);
                        }
                    }
                    Err(_) => {
                        app.settings.mirror_feedback = Some((
                            "Backup didn't finish. Check your connection and try again."
                                .to_string(),
                            BackupTone::Error,
                        ));
                    }
                }
                app.settings.last_backup_poll_ms = 0;
                app.refresh_backup_data(cx);
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn disconnect_cloud(&mut self, cx: &mut Context<Self>) {
        if self.settings.disconnecting {
            return;
        }
        self.settings.backup_error = None;
        self.settings.disconnecting = true;
        self.settings.confirm_replace = false;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.disconnect_cloud(),
            |app, cx, result| {
                app.settings.disconnecting = false;
                match result {
                    Ok(_) => {
                        app.settings.confirm_disconnect = false;
                        app.settings.mirror_feedback = None;
                        app.settings.switched_from = None;
                        app.settings.last_backup_poll_ms = 0;
                        app.refresh_backup_data(cx);
                    }
                    Err(e) => {
                        app.settings.backup_error = Some(if e.message.is_empty() {
                            "Failed to disconnect".to_string()
                        } else {
                            e.message
                        });
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    // --- Security section --------------------------------------------------

    pub(crate) fn select_autolock(&mut self, minutes: u32, cx: &mut Context<Self>) {
        self.services.local.set_web_autolock_minutes(minutes);
        self.settings.autolock_minutes = minutes;
        cx.notify();
    }

    pub(crate) fn start_recovery_rotation(&mut self, cx: &mut Context<Self>) {
        self.settings.recovery_stage = RecoveryStage::Proving;
        self.settings.recovery_error = None;
        self.settings.recovery_file_name = None;
        self.settings.recovery_saved_name = None;
        self.settings.recovery_confirmed = false;
        cx.notify();
    }

    pub(crate) fn open_rotation_picker(&mut self, cx: &mut Context<Self>) {
        if self.settings.recovery_busy {
            return;
        }
        self.open_file_picker(FilePickerMode::RotateRecovery, cx);
    }

    pub(crate) fn cancel_recovery_rotation(&mut self, cx: &mut Context<Self>) {
        self.settings.recovery_stage = RecoveryStage::Idle;
        self.settings.recovery_error = None;
        self.settings.recovery_file_name = None;
        self.settings.recovery_saved_name = None;
        self.settings.recovery_confirmed = false;
        cx.notify();
    }

    pub(crate) fn handle_rotate_recovery_file(
        &mut self,
        file_name: String,
        bytes: Vec<u8>,
        cx: &mut Context<Self>,
    ) {
        self.settings.recovery_error = None;
        let parsed = match recovery_pdf::parse_recovery_pdf(&bytes) {
            Ok(p) => p,
            Err(e) => {
                self.settings.recovery_error = Some(e.message);
                cx.notify();
                return;
            }
        };
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        if parsed.vault_id.to_lowercase() != vault_id.to_lowercase() {
            self.settings.recovery_error = Some(flows::describe_recovery_error(
                &FlowError::with_code("RECOVERY_FILE_OTHER_VAULT", "RECOVERY_FILE_OTHER_VAULT"),
            ));
            cx.notify();
            return;
        }
        let recovery_salt = match &self.settings.params {
            Some(Ok(params)) => params.recovery_salt.clone(),
            _ => None,
        };
        let Some(recovery_salt) = recovery_salt else {
            self.settings.recovery_error = Some(flows::describe_recovery_error(
                &FlowError::with_code("RECOVERY_NOT_ENABLED", "RECOVERY_NOT_ENABLED"),
            ));
            cx.notify();
            return;
        };
        self.settings.recovery_file_name = Some(file_name);
        self.settings.recovery_busy = true;
        let services = self.services.clone();
        let vid = vault_id.clone();
        let file_vault_id = parsed.vault_id.clone();
        let file_key = parsed.recovery_key.clone();
        self.spawn_job(
            cx,
            move || {
                flows::rotate_recovery(&services, &vid, &recovery_salt, &file_vault_id, &file_key)
            },
            |app, cx, result| {
                app.settings.recovery_busy = false;
                match result {
                    Ok(new_key) => {
                        app.settings.recovery_stage = RecoveryStage::Showing(new_key);
                        app.settings.recovery_confirmed = false;
                        app.settings.recovery_saved_name = None;
                        app.settings.recovery_error = None;
                        app.load_settings_params(cx);
                    }
                    Err(e) => {
                        app.settings.recovery_error = Some(flows::describe_recovery_error(&e));
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn download_rotated_recovery(&mut self, cx: &mut Context<Self>) {
        let RecoveryStage::Showing(key) = self.settings.recovery_stage.clone() else {
            return;
        };
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let name = self.decrypted_vault.as_ref().map(|d| d.name.clone());
        match flows::save_recovery_pdf_for(&vault_id, &key, name.as_deref()) {
            Ok(saved) => {
                self.settings.recovery_saved_name = Some(saved);
                self.settings.recovery_error = None;
            }
            Err(e) => self.settings.recovery_error = Some(e),
        }
        cx.notify();
    }

    pub(crate) fn done_recovery_rotation(&mut self, cx: &mut Context<Self>) {
        if !self.settings.recovery_confirmed {
            return;
        }
        self.settings.recovery_stage = RecoveryStage::Idle;
        self.settings.recovery_confirmed = false;
        self.settings.recovery_saved_name = None;
        self.settings.recovery_file_name = None;
        self.settings.recovery_error = None;
        cx.notify();
    }

    pub(crate) fn start_kdf_upgrade(&mut self, cx: &mut Context<Self>) {
        self.settings.kdf_result = None;
        self.settings.kdf_error = None;
        self.settings.kdf_open = true;
        self.focus_later(FieldId::KdfPassword);
        cx.notify();
    }

    pub(crate) fn cancel_kdf_upgrade(&mut self, cx: &mut Context<Self>) {
        self.clear_input(cx, FieldId::KdfPassword);
        self.settings.kdf_open = false;
        self.settings.kdf_busy = false;
        cx.notify();
    }

    pub(crate) fn submit_kdf_upgrade(&mut self, cx: &mut Context<Self>) {
        if self.settings.kdf_busy {
            return;
        }
        let password = self.text_of(cx, FieldId::KdfPassword);
        if password.is_empty() {
            return;
        }
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        self.settings.kdf_busy = true;
        self.settings.kdf_error = None;
        self.settings.kdf_result = None;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || flows::upgrade_vault_kdf_with_password(&services, &vault_id, &password),
            |app, cx, result| {
                app.settings.kdf_busy = false;
                match result {
                    Ok(outcome) => {
                        app.settings.kdf_result = Some(
                            match outcome {
                                "rotated" => "Protection upgraded. Your master password is unchanged.",
                                "already" => "This vault was already upgraded by another tab or device.",
                                _ => "This vault is already at (or above) the strongest profile this device can run.",
                            }
                            .to_string(),
                        );
                        app.clear_input(cx, FieldId::KdfPassword);
                        app.settings.kdf_open = false;
                        app.load_settings_params(cx);
                    }
                    Err(e) => {
                        app.settings.kdf_error = Some(match e.message.as_str() {
                            "Incorrect password." => "That is not this vault's master password — or its protection changed in another tab. Reload and try again.".to_string(),
                            "KDF_UPGRADE_VERIFY_FAILED" => "The new protection could not be verified locally, so nothing was changed.".to_string(),
                            _ => "The upgrade did not finish. Nothing was changed — try again.".to_string(),
                        });
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn revoke_device_key(&mut self, cx: &mut Context<Self>) {
        if self.settings.device_busy {
            return;
        }
        self.settings.device_busy = true;
        let vault_id = self.vault.vault_id().map(|s| s.to_string());
        flows::sign_out_of_vault(&self.services, vault_id.as_deref());
        self.vault = VaultState::NoVault;
        self.session = None;
        self.decrypted_vault = None;
        self.vault_version = None;
        self.lock_epoch = None;
        self.lock_metadata = None;
        self.vault_meta = None;
        self.server_session = ServerSession::Unknown;
        self.availability = crate::app::Availability::Unknown;
        self.selection_epoch += 1;
        self.home = Default::default();
        self.settings.device_busy = false;
        self.settings.device_confirm = false;
        self.navigate(Route::Landing, cx);
        cx.notify();
    }

    // --- Render ------------------------------------------------------------

    pub(crate) fn render_settings(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let section = self.settings.section;
        let (title, description) = match section {
            SettingsSection::Vault => (
                "Vault",
                "Name this vault and find its permanent identifier.",
            ),
            SettingsSection::Extension => ("Extension", "Connect Voult to your browser extension."),
            SettingsSection::Backup => (
                "Backup",
                "Keep an encrypted copy of this vault in your cloud provider.",
            ),
            SettingsSection::Security => (
                "Security",
                "Control lock behavior, vault protection, and recovery.",
            ),
        };

        let mut rail = div()
            .flex()
            .flex_col()
            .w(px(224.))
            .h_full()
            .border_r(px(0.5))
            .border_color(rgb(HAIRLINE_ACCENT))
            .bg(rgb(GROUND))
            .px(px(12.))
            .pt(px(12.))
            .pb(px(16.))
            .child(
                div()
                    .id("settings-back")
                    .self_start()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .rounded(px(6.))
                    .border_1()
                    .border_color(widgets::alpha(HAIRLINE, 0x00))
                    .px(px(8.))
                    .py(px(6.))
                    .cursor_pointer()
                    .text_color(rgb(MUTED_TEXT))
                    .hover(|s| {
                        s.bg(widgets::alpha(SURFACE2, 0x99))
                            .text_color(rgb(PRIMARY_TEXT))
                    })
                    .child(widgets::icon("arrow-left", 16., ICON_MUTED))
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .child("Back"),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.navigate(Route::Home, cx);
                    })),
            );
        let mut sections: Vec<gpui::AnyElement> = Vec::new();
        for (id, label, icon_name) in [
            (SettingsSection::Vault, "Vault", "vault"),
            (SettingsSection::Extension, "Extension", "blocks"),
            (SettingsSection::Backup, "Backup", "cloud-backup"),
            (SettingsSection::Security, "Security", "folder-lock"),
        ] {
            let active = section == id;
            sections.push(
                div()
                    .id(SharedString::from(format!("settings-section-{:?}", id)))
                    .relative()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .rounded(px(6.))
                    .border_1()
                    .border_color(widgets::alpha(HAIRLINE, 0x00))
                    .px(px(8.))
                    .h(px(32.))
                    .cursor_pointer()
                    .when(active, |s| s.bg(rgb(SURFACE2)))
                    .when(!active, |s| {
                        s.hover(|h| h.bg(widgets::alpha(SURFACE2, 0x99)))
                    })
                    .child(if active {
                        div()
                            .absolute()
                            .right(px(4.))
                            .top(px(6.))
                            .bottom(px(6.))
                            .w(px(2.))
                            .rounded(px(1.))
                            .bg(rgb(PRIMARY_TEXT))
                            .into_any_element()
                    } else {
                        div().into_any_element()
                    })
                    .child(widgets::icon(
                        icon_name,
                        16.,
                        if active { PRIMARY_TEXT } else { MUTED_TEXT },
                    ))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(if active { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(label),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        this.switch_settings_section(id, cx);
                    }))
                    .into_any_element(),
            );
        }
        rail = rail.child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .justify_center()
                .gap(px(2.))
                .children(sections),
        );

        let content = match section {
            SettingsSection::Vault => self.render_vault_section(cx),
            SettingsSection::Extension => self.render_extension_section(cx),
            SettingsSection::Backup => self.render_backup_section(cx),
            SettingsSection::Security => self.render_security_section(cx),
        };

        div()
            .flex()
            .flex_row()
            .size_full()
            .bg(rgb(GROUND))
            .child(rail)
            .child(
                div()
                    .id("settings-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w(px(0.))
                    .h_full()
                    .overflow_y_scroll()
                    .child(
                        div()
                            .w_full()
                            .max_w(px(896.))
                            .mx_auto()
                            .px(px(32.))
                            .py(px(40.))
                            .child(
                                div()
                                    .mb(px(32.))
                                    .child(
                                        div()
                                            .mb(px(8.))
                                            .text_size(px(24.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(PRIMARY_TEXT))
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .text_color(rgb(MUTED_TEXT))
                                            .child(description),
                                    ),
                            )
                            .child(content),
                    ),
            )
    }

    fn settings_card() -> gpui::Div {
        div()
            .rounded(px(16.))
            .bg(rgb(SURFACE1))
            .p(px(20.))
            .flex()
            .flex_col()
    }

    fn render_section_header(icon_name: &str, label: &str) -> gpui::Div {
        div()
            .flex()
            .flex_row()
            .items_center()
            .mb(px(8.))
            .child(widgets::icon(icon_name, 16., ICON_FAINT))
            .child(
                div()
                    .ml(px(8.))
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(PRIMARY_TEXT))
                    .child(label.to_string()),
            )
    }

    fn render_vault_section(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let current_name = self
            .decrypted_vault
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let raw = self.text_of(cx, FieldId::SettingsVaultName);
        let normalized = crate::model::normalize_vault_name(&raw);
        let too_long = raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .count()
            > crate::model::MAX_VAULT_NAME_LENGTH;
        let dirty = normalized
            .as_ref()
            .map(|n| n != &current_name)
            .unwrap_or(false);
        let busy = self.settings.vault_name_busy;
        let now = now_ms();
        let saved = self
            .settings
            .vault_name_saved_until
            .map(|t| now < t)
            .unwrap_or(false);
        let copied = self.settings.copied_until.map(|t| now < t).unwrap_or(false);
        let error = self.settings.vault_name_error.clone();
        let vault_id = self
            .vault
            .vault_id()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let can_save = dirty && !busy;

        let mut card = Self::settings_card()
            .child(
                div()
                    .mb(px(4.))
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Vault name"),
            )
            .child(
                div()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Shown on the lock screen, in the sidebar and in the vault chooser. It is stored inside your encrypted vault, so this server never sees it."),
            )
            .child(
                div()
                    .mt(px(16.))
                    .w_full()
                    .flex()
                    .flex_col()
                    .items_start()
                    .child(div().w_full().child(self.input_view(cx, FieldId::SettingsVaultName)))
                    .child(
                        div()
                            .mt(px(4.))
                            .flex()
                            .flex_row()
                            .items_center()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(if too_long { RED_400 } else { MUTED_TEXT }))
                                    .child(if too_long {
                                        format!(
                                            "Names can be up to {} characters.",
                                            crate::model::MAX_VAULT_NAME_LENGTH
                                        )
                                    } else {
                                        format!(
                                            "{}/{}",
                                            normalized.as_ref().map(|n| n.chars().count()).unwrap_or(0),
                                            crate::model::MAX_VAULT_NAME_LENGTH
                                        )
                                    }),
                            )
                            .child(if saved {
                                div()
                                    .ml(px(12.))
                                    .text_size(px(12.))
                                    .text_color(rgb(ACCENT_TEXT))
                                    .child("Saved")
                                    .into_any_element()
                            } else {
                                div().into_any_element()
                            }),
                    )
                    .child(
                        div()
                            .id("settings-save-name")
                            .mt(px(12.))
                            .self_start()
                            .px(px(16.))
                            .py(px(8.))
                            .rounded(px(8.))
                            .when(can_save, |s| s.bg(rgb(ACCENT_LINE)))
                            .when(!can_save, |s| {
                                s.bg(rgb(SURFACE)).border_1().border_color(rgb(BORDER))
                            })
                            .cursor_pointer()
                            .text_size(px(14.))
                            .font_weight(if can_save { FontWeight::MEDIUM } else { FontWeight::NORMAL })
                            .text_color(rgb(if can_save { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(if busy { "Saving…" } else { "Save name" })
                            .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                if can_save {
                                    this.submit_vault_rename(cx);
                                }
                            })),
                    ),
            );
        if let Some(err) = error {
            card = card.child(
                div()
                    .mt(px(12.))
                    .text_size(px(12.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        card.child(
            div()
                .mt(px(24.))
                .border_t_1()
                .border_color(rgb(HAIRLINE))
                .pt(px(20.))
                .child(
                    div()
                        .mb(px(4.))
                        .text_size(px(14.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(PRIMARY_TEXT))
                        .child("Vault ID"),
                )
                .child(
                    div()
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .text_color(rgb(MUTED_TEXT))
                        .child("The permanent identifier for this vault. It is what a recovery file and the server use; it cannot be changed."),
                )
                .child(
                    div()
                        .mt(px(12.))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex_1()
                                .font_family("DejaVu Sans Mono")
                                .text_size(px(12.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(if vault_id.is_empty() {
                                    "—".to_string()
                                } else {
                                    vault_id
                                }),
                        )
                        .child(
                            div()
                                .id("settings-copy-id")
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(BORDER))
                                .bg(rgb(SURFACE))
                                .px(px(12.))
                                .py(px(6.))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(if copied { "Copied" } else { "Copy" })
                                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                    this.copy_vault_id(cx);
                                })),
                        ),
                ),
        )
    }

    fn render_extension_section(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let now = now_ms();
        let code = self.settings.pair_code.clone();
        let expires_at = self.settings.pair_expires_at_ms;
        let expired = code.is_some() && expires_at.map(|t| now >= t).unwrap_or(false);
        let generating = self.settings.pair_generating;
        let error = self.settings.pair_error.clone();

        let mut card = Self::settings_card()
            .child(
                div()
                    .mb(px(4.))
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Browser extension"),
            )
            .child(
                div()
                    .mb(px(16.))
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Pair your browser extension with this vault using a one-time code."),
            );
        if code.is_none() || expired {
            card = card
                .child(
                    div()
                        .mb(px(12.))
                        .text_size(px(14.))
                        .text_color(rgb(MUTED_TEXT))
                        .child(if expired {
                            "Code expired — generate a fresh one."
                        } else {
                            "Pair without typing a vault ID."
                        }),
                )
                .child(
                    div()
                        .id("settings-pair-generate")
                        .self_start()
                        .rounded(px(8.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(ACCENT))
                        .px(px(16.))
                        .py(px(10.))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                        .text_size(px(14.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(PRIMARY_TEXT))
                        .child(if generating {
                            "Generating…"
                        } else {
                            "Connect browser extension"
                        })
                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                            this.generate_pair_code(cx);
                        })),
                );
        } else {
            let remaining = expires_at
                .map(|t| t.saturating_sub(now) / 1000)
                .unwrap_or(0);
            card = card
                .child(
                    div()
                        .min_w(px(160.))
                        .self_start()
                        .mb(px(8.))
                        .items_center()
                        .rounded(px(8.))
                        .bg(rgb(SURFACE))
                        .p(px(12.))
                        .child(
                            div()
                                .text_size(px(24.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(code.unwrap_or_default()),
                        ),
                )
                .child(
                    div()
                        .mb(px(8.))
                        .text_size(px(14.))
                        .text_color(rgb(MUTED_TEXT))
                        .child(format!(
                            "Expires in {}:{:02} — single use",
                            remaining / 60,
                            remaining % 60
                        )),
                )
                .child(
                    div()
                        .mb(px(12.))
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .text_color(rgb(MUTED_TEXT))
                        .child("In the extension, enter this code. Your master password is still required there."),
                )
                .child(
                    div()
                        .id("settings-pair-regenerate")
                        .self_start()
                        .rounded(px(8.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(ACCENT))
                        .px(px(16.))
                        .py(px(10.))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                        .text_size(px(14.))
                        .text_color(rgb(PRIMARY_TEXT))
                        .child(if generating {
                            "Generating…"
                        } else {
                            "Generate a new code"
                        })
                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                            this.generate_pair_code(cx);
                        })),
                );
        }
        if let Some(err) = error {
            card = card.child(
                div()
                    .mt(px(8.))
                    .text_size(px(12.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        card
    }

    fn render_backup_section(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let now = now_ms();
        let providers = self.settings.providers.clone();
        let credentials = self.settings.credentials.clone().unwrap_or_default();
        let binding = self.settings.binding.clone();
        let binding_loading = self.settings.binding_loading;
        let binding_error = self.settings.binding_error;
        let active_kind = binding.as_ref().map(|b| b.provider_kind.clone());
        let loading = binding_loading && self.settings.credentials.is_none();
        let has_credential = binding
            .as_ref()
            .map(|b| credentials.iter().any(|c| c.kind == b.provider_kind))
            .unwrap_or(false);
        let in_flight = binding.as_ref().map(is_backup_in_flight).unwrap_or(false);
        let local_saving = self.settings.local_action_in_flight;
        let view = describe_backup(
            if binding_loading {
                None
            } else {
                binding.as_ref()
            },
            binding_loading,
            has_credential,
            active_kind.as_deref(),
            loading,
            local_saving,
            now,
        );
        let switching = self.settings.busy_kind.is_some();
        let pending =
            switching || self.settings.disconnecting || self.settings.local_action_in_flight;
        let switch_blocked = in_flight || pending;
        let can_switch = self.vault.vault_id().is_some() && !switch_blocked;
        let list: Vec<CloudProviderInfo> = providers
            .as_ref()
            .and_then(|r| r.clone().ok())
            .unwrap_or_default();
        let providers_loaded = providers.is_some();
        let providers_configured = providers
            .as_ref()
            .map(|r| r.as_ref().map(|p| !p.is_empty()).unwrap_or(false))
            .unwrap_or(false);
        let backup_error = self.settings.backup_error.clone();
        let mirror_feedback = self.settings.mirror_feedback.clone();
        let switched_from = self.settings.switched_from.clone();
        let confirm_disconnect = self.settings.confirm_disconnect;
        let confirm_replace = self.settings.confirm_replace;
        let disconnecting = self.settings.disconnecting;
        let busy_kind = self.settings.busy_kind.clone();
        let details_open = self.settings.details_open;

        let mut card = div().rounded(px(16.)).bg(rgb(SURFACE1)).flex().flex_col();

        if !providers_loaded {
            card = card.child(
                div()
                    .p(px(20.))
                    .text_size(px(14.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Loading providers…"),
            );
        } else if !providers_configured {
            card = card.child(
                div()
                    .p(px(20.))
                    .text_size(px(14.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Cloud backup is not configured on this server."),
            );
        } else {
            for (idx, provider) in list.iter().enumerate() {
                let kind = provider.kind.clone();
                let is_active = active_kind.as_deref() == Some(kind.as_str());
                let credential = credentials.iter().find(|c| c.kind == kind).cloned();
                let is_busy = busy_kind.as_deref() == Some(kind.as_str());
                let label = widgets::provider_label(&kind, &provider.display_name);
                let subtitle = if is_active {
                    credential
                        .as_ref()
                        .and_then(|c| c.email.clone())
                        .map(|email| format!("Active · {email}"))
                        .unwrap_or_else(|| "Active".to_string())
                } else if let Some(email) = credential.as_ref().and_then(|c| c.email.clone()) {
                    format!("Connected · {email}")
                } else {
                    "Not connected".to_string()
                };
                let provider_label = label.clone();
                let mut row = div()
                    .border_t_1()
                    .border_color(rgb(HAIRLINE))
                    .px(px(20.))
                    .py(px(20.))
                    .flex()
                    .flex_col();
                if idx == 0 {
                    row = div()
                        .border_t_1()
                        .border_color(widgets::alpha(HAIRLINE, 0x00))
                        .px(px(20.))
                        .pt(px(20.))
                        .pb(px(20.))
                        .flex()
                        .flex_col();
                }
                let icon = if kind == "google_drive" {
                    widgets::google_drive_icon(28., 28.).into_any_element()
                } else {
                    widgets::icon("cloud", 28., ICON_FAINT).into_any_element()
                };
                let trailing = if is_busy {
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .child(
                            div()
                                .ml(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Switching…"),
                        )
                        .into_any_element()
                } else if is_active {
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .child(
                            div()
                                .mr(px(8.))
                                .w(px(8.))
                                .h(px(8.))
                                .rounded(px(4.))
                                .bg(rgb(ACCENT_LINE)),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Active"),
                        )
                        .into_any_element()
                } else {
                    let kind_for_click = kind.clone();
                    let can = can_switch;
                    div()
                        .id(SharedString::from(format!("backup-use-{}", kind)))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(SURFACE))
                        .px(px(12.))
                        .py(px(6.))
                        .when(!can, |s| s.opacity(0.4))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                        .text_size(px(12.))
                        .text_color(rgb(PRIMARY_TEXT))
                        .child(if credential.is_some() {
                            "Use for backup"
                        } else {
                            "Connect"
                        })
                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                            if can {
                                this.switch_backup_provider(kind_for_click.clone(), cx);
                            }
                        }))
                        .into_any_element()
                };
                row = row.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex_1()
                                .pr(px(12.))
                                .flex()
                                .flex_row()
                                .items_center()
                                .child(icon)
                                .child(
                                    div()
                                        .ml(px(12.))
                                        .flex_1()
                                        .child(
                                            div()
                                                .text_size(px(14.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(PRIMARY_TEXT))
                                                .child(label),
                                        )
                                        .child(
                                            div()
                                                .mt(px(2.))
                                                .text_size(px(12.))
                                                .text_color(rgb(MUTED_TEXT))
                                                .child(subtitle),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.))
                                .child(trailing),
                        ),
                );

                let show_status = is_active && view.phase != "none";
                if show_status {
                    let tone_color = backup_tone_color(view.tone);
                    let dot_color = backup_dot_color(view.tone);
                    let mut status = div().mt(px(16.)).child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .child(
                                div()
                                    .mr(px(8.))
                                    .w(px(8.))
                                    .h(px(8.))
                                    .rounded(px(4.))
                                    .bg(rgb(dot_color)),
                            )
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(tone_color))
                                    .child(view.headline.clone()),
                            )
                            .child(if view.phase == "saving" {
                                div()
                                    .ml(px(8.))
                                    .text_size(px(12.))
                                    .text_color(rgb(ICON_FAINT))
                                    .child("…")
                                    .into_any_element()
                            } else {
                                div().into_any_element()
                            }),
                    );
                    if !view.detail.is_empty() {
                        status = status.child(
                            div()
                                .mt(px(4.))
                                .text_size(px(14.))
                                .line_height(px(20.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(view.detail.clone()),
                        );
                    }
                    if let Some(from) = switched_from.clone() {
                        if from != kind {
                            status = status.child(
                                div()
                                    .mt(px(8.))
                                    .text_size(px(12.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(format!(
                                        "The copy in {} is no longer updated.",
                                        flows::provider_label_for_kind(&from)
                                    )),
                            );
                        }
                    }
                    if let Some((text, tone)) = mirror_feedback.clone() {
                        status = status.child(
                            div()
                                .mt(px(12.))
                                .text_size(px(14.))
                                .text_color(rgb(backup_tone_color(tone)))
                                .child(text),
                        );
                    }
                    let mut actions = div()
                        .mt(px(16.))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.));
                    if let Some(action) = view.action {
                        let action_label = action_label(action);
                        let busy = local_saving && matches!(action, "backup-now" | "retry");
                        let active_kind_for_replace = active_kind.clone();
                        actions = actions.child(
                            div()
                                .id(SharedString::from(format!("backup-action-{}", action)))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(HAIRLINE_ACCENT))
                                .bg(rgb(ACCENT))
                                .px(px(16.))
                                .py(px(8.))
                                .when(busy, |s| s.opacity(0.5))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                .text_size(px(14.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(if busy && matches!(action, "backup-now" | "retry") {
                                    "Backing up…"
                                } else {
                                    action_label
                                })
                                .on_click(cx.listener(
                                    move |this, _: &gpui::ClickEvent, _window, cx| {
                                        if action == "replace" {
                                            this.settings.confirm_replace = true;
                                            cx.notify();
                                        } else if action == "backup-now" || action == "retry" {
                                            this.backup_now(cx);
                                        } else if let Some(kind) = active_kind_for_replace.clone() {
                                            this.switch_backup_provider(kind, cx);
                                        }
                                    },
                                )),
                        );
                    }
                    if view.phase != "paused" {
                        if confirm_disconnect {
                            actions = actions
                                .child(
                                    div()
                                        .id("backup-disconnect-cancel")
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(HAIRLINE_ACCENT))
                                        .px(px(16.))
                                        .py(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child("Cancel")
                                        .on_click(cx.listener(
                                            |this, _: &gpui::ClickEvent, _window, cx| {
                                                if !this.settings.disconnecting {
                                                    this.settings.confirm_disconnect = false;
                                                    cx.notify();
                                                }
                                            },
                                        )),
                                )
                                .child(
                                    div()
                                        .id("backup-stop")
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(HAIRLINE_ACCENT))
                                        .px(px(16.))
                                        .py(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(RED_400))
                                        .child(if disconnecting {
                                            "Disconnecting…"
                                        } else {
                                            "Stop backups"
                                        })
                                        .on_click(cx.listener(
                                            |this, _: &gpui::ClickEvent, _window, cx| {
                                                this.disconnect_cloud(cx);
                                            },
                                        )),
                                );
                        } else {
                            actions = actions.child(
                                div()
                                    .id("backup-disconnect")
                                    .rounded(px(8.))
                                    .px(px(12.))
                                    .py(px(8.))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(SURFACE2)))
                                    .text_size(px(14.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child("Disconnect")
                                    .on_click(cx.listener(
                                        move |this, _: &gpui::ClickEvent, _window, cx| {
                                            if !this.settings.busy_kind.is_some()
                                                && !this.settings.local_action_in_flight
                                                && !this.settings.disconnecting
                                            {
                                                this.settings.confirm_disconnect = true;
                                                cx.notify();
                                            }
                                        },
                                    )),
                            );
                        }
                    }
                    status = status.child(actions);
                    if confirm_replace {
                        let kind_for_replace = kind.clone();
                        status = status.child(
                            div()
                                .mt(px(8.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .line_height(px(16.))
                                        .text_color(rgb(RED_400))
                                        .child(format!(
                                            "The copy in {provider_label} will be overwritten by this vault's copy. The copy currently there cannot be recovered."
                                        )),
                                )
                                .child(
                                    div()
                                        .mt(px(8.))
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .id("backup-replace-cancel")
                                                .rounded(px(8.))
                                                .border_1()
                                                .border_color(rgb(HAIRLINE_ACCENT))
                                                .px(px(12.))
                                                .py(px(6.))
                                                .cursor_pointer()
                                                .text_size(px(12.))
                                                .text_color(rgb(PRIMARY_TEXT))
                                                .child("Cancel")
                                                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                                    this.settings.confirm_replace = false;
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            div()
                                                .id("backup-replace-confirm")
                                                .rounded(px(8.))
                                                .border_1()
                                                .border_color(rgb(HAIRLINE_ACCENT))
                                                .px(px(12.))
                                                .py(px(6.))
                                                .cursor_pointer()
                                                .text_size(px(12.))
                                                .text_color(rgb(RED_400))
                                                .child("Replace it")
                                                .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                                    this.settings.confirm_replace = false;
                                                    this.switch_backup_provider(kind_for_replace.clone(), cx);
                                                })),
                                        ),
                                ),
                        );
                    }
                    if confirm_disconnect {
                        status = status.child(
                            div()
                                .mt(px(8.))
                                .text_size(px(12.))
                                .line_height(px(16.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(format!(
                                    "Voult forgets this provider's access. The copy already in {provider_label} is left as it is."
                                )),
                        );
                    }
                    let detail_rows = technical_details(binding.as_ref());
                    if !detail_rows.is_empty() {
                        let mut details = div().mt(px(16.)).child(
                            div()
                                .id("backup-details-toggle")
                                .self_start()
                                .flex()
                                .flex_row()
                                .items_center()
                                .py(px(6.))
                                .cursor_pointer()
                                .child(widgets::icon(
                                    if details_open {
                                        "chevron-down"
                                    } else {
                                        "chevron-right"
                                    },
                                    14.,
                                    MUTED_TEXT,
                                ))
                                .child(
                                    div()
                                        .ml(px(4.))
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Additional details"),
                                )
                                .on_click(cx.listener(
                                    |this, _: &gpui::ClickEvent, _window, cx| {
                                        this.settings.details_open = !this.settings.details_open;
                                        cx.notify();
                                    },
                                )),
                        );
                        if details_open {
                            let mut rows: Vec<gpui::AnyElement> = Vec::new();
                            for (label, value) in detail_rows {
                                rows.push(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .justify_between()
                                        .py(px(4.))
                                        .child(
                                            div()
                                                .pr(px(16.))
                                                .text_size(px(12.))
                                                .text_color(rgb(MUTED_TEXT))
                                                .child(label),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .text_right()
                                                .truncate()
                                                .text_size(px(12.))
                                                .text_color(rgb(MUTED_TEXT))
                                                .child(value),
                                        )
                                        .into_any_element(),
                                );
                            }
                            details = details.child(
                                div()
                                    .mt(px(8.))
                                    .rounded(px(8.))
                                    .bg(rgb(SURFACE2))
                                    .px(px(12.))
                                    .py(px(8.))
                                    .children(rows),
                            );
                        }
                        status = status.child(details);
                    }
                    row = row.child(status);
                }
                card = card.child(row);
            }
        }
        if let Some(err) = backup_error {
            card = card.child(
                div()
                    .mt(px(12.))
                    .px(px(20.))
                    .pb(px(20.))
                    .text_size(px(14.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        } else if binding_error {
            card = card.child(
                div()
                    .mt(px(12.))
                    .px(px(20.))
                    .pb(px(20.))
                    .text_size(px(14.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Could not read the backup status from the server."),
            );
        }

        let mut root = div().flex().flex_col().child(card);
        if switch_blocked && !pending && list.len() > 1 {
            root = root.child(
                div()
                    .mt(px(12.))
                    .px(px(4.))
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child(
                        "Waiting for the current backup to finish before you can switch providers.",
                    ),
            );
        }
        root
    }

    fn render_security_section(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let autolock = self.settings.autolock_minutes;
        let mut arr: Vec<gpui::AnyElement> = Vec::new();

        // Autolock
        let mut autolock_card = Self::settings_card()
            .mb(px(24.))
            .child(Self::render_section_header("lock", "Autolock"))
            .child(
                div()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Voult locks itself after you stop using it, so an unattended browser is never left with your vault open."),
            )
            .child(
                div()
                    .mt(px(20.))
                    .child(
                        div()
                            .mb(px(4.))
                            .flex()
                            .flex_row()
                            .items_center()
                            .child(widgets::icon("monitor", 16., ICON_FAINT))
                            .child(
                                div()
                                    .ml(px(8.))
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("Web app"),
                            )
                            .child(
                                div()
                                    .ml_auto()
                                    .text_size(px(12.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(format!(
                                        "Currently {}",
                                        describe_autolock(autolock)
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .mb(px(12.))
                            .text_size(px(14.))
                            .line_height(px(20.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Locks this browser after a period without activity, and unloads your vault keys."),
                    )
                    .child({
                        let mut pills: Vec<gpui::AnyElement> = Vec::new();
                        for (label, minutes) in AUTOLOCK_CHOICES {
                            let active = minutes == autolock;
                            pills.push(
                                div()
                                    .id(SharedString::from(format!("autolock-{}", minutes)))
                                    .rounded(px(8.))
                                    .border_1()
                                    .border_color(rgb(if active {
                                        ACCENT_LINE
                                    } else {
                                        HAIRLINE_ACCENT
                                    }))
                                    .when(active, |s| s.bg(widgets::alpha(ACCENT_LINE, 0x33)))
                                    .when(!active, |s| s.bg(rgb(SURFACE)))
                                    .px(px(12.))
                                    .py(px(6.))
                                    .cursor_pointer()
                                    .hover(|s| s.border_color(rgb(ACCENT_LINE)))
                                    .text_size(px(12.))
                                    .font_weight(if active {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(rgb(if active { PRIMARY_TEXT } else { MUTED_TEXT }))
                                    .child(label)
                                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                        this.select_autolock(minutes, cx);
                                    }))
                                    .into_any_element(),
                            );
                        }
                        div().flex().flex_row().flex_wrap().gap(px(8.)).children(pills)
                    }),
            );
        if autolock == 0 {
            autolock_card = autolock_card.child(
                div()
                    .mt(px(12.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(YELLOW_400))
                    .child("Web app will not lock on inactivity. It can reopen on this device after a restart, while the server is reachable. A manual lock still requires an explicit unlock."),
            );
        }
        autolock_card = autolock_card.child(
            div()
                .mt(px(16.))
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(rgb(MUTED_TEXT))
                .child("The browser extension keeps its own independent timeout; set it from the extension's settings screen. Timers are local to each surface — only pressing Lock in one place locks the other."),
        );
        arr.push(autolock_card.into_any_element());

        // Recovery file
        let recovery_card = self.render_recovery_card(cx);
        arr.push(recovery_card.into_any_element());

        // Vault protection (KDF)
        arr.push(self.render_kdf_card(cx).into_any_element());

        // Device unlock
        arr.push(self.render_device_card(cx).into_any_element());

        div().flex().flex_col().children(arr)
    }

    fn render_recovery_card(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let stage = self.settings.recovery_stage.clone();
        let has_recovery = match &self.settings.params {
            Some(Ok(params)) => params.has_recovery,
            _ => false,
        };
        let busy = self.settings.recovery_busy;
        let error = self.settings.recovery_error.clone();
        let file_name = self.settings.recovery_file_name.clone();
        let saved_name = self.settings.recovery_saved_name.clone();
        let confirmed = self.settings.recovery_confirmed;
        let vault_name = self.decrypted_vault.as_ref().map(|d| d.name.clone());

        let mut card = Self::settings_card().mt(px(24.)).mb(px(16.));
        match stage {
            RecoveryStage::Idle => {
                card = card
                    .child(Self::render_section_header("key-round", "Recovery file"))
                    .child(
                        div()
                            .mb(px(12.))
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(rgb(MUTED_TEXT))
                            .child(if has_recovery {
                                "Recovery is active — this vault can be opened with your recovery file if you forget your master password. The file itself is never generated again; rotate it if your copy is lost or exposed."
                            } else {
                                "Checking recovery status…"
                            }),
                    )
                    .child(
                        div()
                            .id("recovery-rotate")
                            .self_start()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(HAIRLINE_ACCENT))
                            .bg(rgb(ACCENT))
                            .px(px(16.))
                            .py(px(10.))
                            .when(!has_recovery, |s| s.opacity(0.5))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .text_size(px(14.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Rotate recovery file")
                            .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                if has_recovery {
                                    this.start_recovery_rotation(cx);
                                }
                            })),
                    );
                if let Some(err) = error {
                    card = card.child(
                        div()
                            .mt(px(12.))
                            .text_size(px(12.))
                            .text_color(rgb(RED_400))
                            .child(err),
                    );
                }
            }
            RecoveryStage::Proving => {
                card = card
                    .child(
                        div()
                            .mb(px(8.))
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Rotate recovery file"),
                    )
                    .child(
                        div()
                            .mb(px(16.))
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Open the recovery file you saved for this vault to confirm it is yours. The previous file stops working the moment the new one is saved."),
                    );
                if let Some(name) = file_name.clone() {
                    if error.is_none() {
                        card = card.child(
                            div()
                                .mb(px(12.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(format!("Using {name}")),
                        );
                    }
                }
                card = card.child(
                    div()
                        .id("recovery-pick-current")
                        .w_full()
                        .max_w(px(448.))
                        .rounded(px(12.))
                        .border_2()
                        .border_color(rgb(BORDER))
                        .bg(rgb(SURFACE))
                        .px(px(24.))
                        .py(px(40.))
                        .flex()
                        .flex_col()
                        .items_center()
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                        .child(widgets::icon("file-up", 26., MUTED_TEXT))
                        .child(
                            div()
                                .mt(px(12.))
                                .mb(px(4.))
                                .text_size(px(14.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(if busy {
                                    "Checking file…"
                                } else {
                                    "Choose your current recovery file"
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .line_height(px(16.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("the voult-recovery-….pdf that opens THIS vault"),
                        )
                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                            this.open_rotation_picker(cx);
                        })),
                );
                if let Some(err) = error {
                    card = card.child(
                        div()
                            .mt(px(12.))
                            .text_size(px(12.))
                            .text_color(rgb(RED_400))
                            .child(err),
                    );
                }
                card = card.child(
                    div()
                        .id("recovery-cancel-rotate")
                        .mt(px(16.))
                        .w_full()
                        .rounded(px(8.))
                        .border_1()
                        .border_color(rgb(HAIRLINE_ACCENT))
                        .bg(rgb(SURFACE))
                        .px(px(16.))
                        .py(px(10.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .text_size(px(14.))
                        .text_color(rgb(PRIMARY_TEXT))
                        .child("Cancel")
                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                            this.cancel_recovery_rotation(cx);
                        })),
                );
            }
            RecoveryStage::Showing(_new_key) => {
                card = card
                    .child(
                        div()
                            .mb(px(8.))
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Your new recovery file"),
                    )
                    .child(
                        div()
                            .mb(px(16.))
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("The previous file no longer works. This one is offered once and cannot be generated again."),
                    )
                    .child(
                        div()
                            .id("recovery-download")
                            .w_full()
                            .rounded(px(8.))
                            .bg(rgb(ACCENT_LINE))
                            .py(px(12.))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                            .child(widgets::icon("file-down", 16., 0x0b0d10))
                            .child(
                                div()
                                    .ml(px(8.))
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("Download recovery file"),
                            )
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.download_rotated_recovery(cx);
                            })),
                    );
                if let Some(saved) = saved_name {
                    card = card.child(
                        div()
                            .mt(px(12.))
                            .text_size(px(12.))
                            .text_color(rgb(MUTED_TEXT))
                            .child(format!("Saved as {saved}.")),
                    );
                }
                if let Some(err) = error {
                    card = card.child(
                        div()
                            .mt(px(12.))
                            .text_size(px(12.))
                            .text_color(rgb(RED_400))
                            .child(err),
                    );
                }
                card = card
                    .child(
                        div()
                            .id("recovery-confirm")
                            .mt(px(20.))
                            .flex()
                            .flex_row()
                            .items_center()
                            .cursor_pointer()
                            .child(
                                div()
                                    .mr(px(12.))
                                    .w(px(20.))
                                    .h(px(20.))
                                    .rounded(px(4.))
                                    .border_1()
                                    .border_color(rgb(if confirmed {
                                        ACCENT_LINE
                                    } else {
                                        HAIRLINE_ACCENT
                                    }))
                                    .bg(rgb(if confirmed { ACCENT } else { GROUND }))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(if confirmed {
                                        widgets::icon("check", 12., PRIMARY_TEXT).into_any_element()
                                    } else {
                                        div().into_any_element()
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("I have saved my new recovery file"),
                            )
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.settings.recovery_confirmed =
                                    !this.settings.recovery_confirmed;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("recovery-done")
                            .mt(px(12.))
                            .w_full()
                            .rounded(px(8.))
                            .bg(rgb(if confirmed { ACCENT_LINE } else { SURFACE }))
                            .py(px(12.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .text_size(px(14.))
                            .font_weight(if confirmed {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(rgb(if confirmed { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child("Done")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.done_recovery_rotation(cx);
                            })),
                    );
                let _ = vault_name;
            }
        }
        card
    }

    fn render_kdf_card(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let has_params = match &self.settings.params {
            Some(Ok(params)) => Some(describe_kdf(&params.kdf)),
            _ => None,
        };
        let open = self.settings.kdf_open;
        let busy = self.settings.kdf_busy;
        let result = self.settings.kdf_result.clone();
        let error = self.settings.kdf_error.clone();
        let password = self.text_of(cx, FieldId::KdfPassword);
        let mut card = Self::settings_card()
            .mt(px(24.))
            .mb(px(16.))
            .child(
                div()
                    .mb(px(8.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(widgets::icon("shield-check", 16., MUTED_TEXT))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Vault protection"),
                    ),
            )
            .child(
                div()
                    .mb(px(4.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Your master password is stretched with Argon2id before it becomes a key. A stronger profile makes offline guessing more expensive."),
            )
            .child(
                div()
                    .mb(px(12.))
                    .text_size(px(12.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child(has_params.unwrap_or_else(|| "Reading profile…".to_string())),
            );
        if let Some(res) = result {
            card = card.child(
                div()
                    .mb(px(12.))
                    .text_size(px(12.))
                    .text_color(rgb(GREEN_400))
                    .child(res),
            );
        }
        if let Some(err) = error {
            card = card.child(
                div()
                    .mb(px(12.))
                    .text_size(px(12.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        if open {
            card = card
                .child(
                    div()
                        .mb(px(8.))
                        .text_size(px(12.))
                        .line_height(px(16.))
                        .text_color(rgb(MUTED_TEXT))
                        .child("Enter your master password to rewrap this vault's key at the strongest profile this device can run. It is used on this device only."),
                )
                .child(div().mb(px(12.)).child(self.input_view(cx, FieldId::KdfPassword)))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(8.))
                        .child(
                            div()
                                .id("kdf-cancel")
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(HAIRLINE_ACCENT))
                                .bg(rgb(SURFACE))
                                .px(px(16.))
                                .py(px(10.))
                                .cursor_pointer()
                                .text_size(px(14.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Cancel")
                                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                    this.cancel_kdf_upgrade(cx);
                                })),
                        )
                        .child(
                            div()
                                .id("kdf-upgrade")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(HAIRLINE_ACCENT))
                                .bg(rgb(ACCENT))
                                .px(px(16.))
                                .py(px(10.))
                                .when(busy || password.is_empty(), |s| s.opacity(0.5))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                .text_size(px(14.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(if busy {
                                    "Upgrading…"
                                } else {
                                    "Upgrade protection"
                                })
                                .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                    if !busy && !password.is_empty() {
                                        this.submit_kdf_upgrade(cx);
                                    }
                                })),
                        ),
                );
        } else {
            card = card.child(
                div()
                    .id("kdf-open")
                    .self_start()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(HAIRLINE_ACCENT))
                    .bg(rgb(ACCENT))
                    .px(px(16.))
                    .py(px(10.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                    .text_size(px(14.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Upgrade protection")
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.start_kdf_upgrade(cx);
                    })),
            );
        }
        card
    }

    fn render_device_card(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let confirming = self.settings.device_confirm;
        let busy = self.settings.device_busy;
        let mut card = Self::settings_card()
            .mt(px(24.))
            .mb(px(16.))
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Unlock this device automatically"),
            )
            .child(
                div()
                    .mb(px(12.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Voult keeps a device key on this browser so you can unlock without retyping your master password — including after a server session expires. Revoking it removes that key from this device only. Your vault and any other device are unaffected."),
            );
        if confirming {
            card = card
                .child(
                    div()
                        .mb(px(12.))
                        .text_size(px(12.))
                        .line_height(px(16.))
                        .text_color(rgb(RED_400))
                        .child("You will need your master password to unlock this vault on this device again."),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(8.))
                        .child(
                            div()
                                .id("device-cancel")
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(HAIRLINE_ACCENT))
                                .bg(rgb(SURFACE))
                                .px(px(16.))
                                .py(px(10.))
                                .cursor_pointer()
                                .text_size(px(14.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Cancel")
                                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                    if !this.settings.device_busy {
                                        this.settings.device_confirm = false;
                                        cx.notify();
                                    }
                                })),
                        )
                        .child(
                            div()
                                .id("device-revoke")
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(HAIRLINE_ACCENT))
                                .px(px(16.))
                                .py(px(10.))
                                .cursor_pointer()
                                .text_size(px(14.))
                                .text_color(rgb(RED_400))
                                .child(if busy { "Revoking…" } else { "Revoke device key" })
                                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                    this.revoke_device_key(cx);
                                })),
                        ),
                );
        } else {
            card = card.child(
                div()
                    .id("device-forget")
                    .self_start()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(HAIRLINE_ACCENT))
                    .bg(rgb(ACCENT))
                    .px(px(16.))
                    .py(px(10.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                    .text_size(px(14.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Forget this device")
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.settings.device_confirm = true;
                        cx.notify();
                    })),
            );
        }
        card
    }
}

fn backup_tone_color(tone: BackupTone) -> u32 {
    match tone {
        BackupTone::Ok => 0x4ADE80,
        BackupTone::Warn => 0xFBBF24,
        BackupTone::Error => 0xF87171,
        BackupTone::Neutral => 0xA1A1AA,
    }
}

fn backup_dot_color(tone: BackupTone) -> u32 {
    match tone {
        BackupTone::Ok => crate::widgets::GREEN_500,
        BackupTone::Warn => crate::widgets::YELLOW_500,
        BackupTone::Error => 0xFB2C36,
        BackupTone::Neutral => crate::widgets::ZINC_500,
    }
}

fn action_label(action: &str) -> &'static str {
    match action {
        "backup-now" => "Back up now",
        "retry" => "Try again",
        "reconnect" => "Reconnect",
        "recreate" => "Start a new backup",
        "replace" => "Replace the cloud copy",
        _ => "",
    }
}

fn is_backup_in_flight(binding: &CloudBinding) -> bool {
    if binding.sync_status == "pending" || binding.sync_status == "mirroring" {
        return true;
    }
    if binding.sync_status == "idle" && binding.versions_behind > 0 {
        return true;
    }
    false
}

fn is_stale(binding: &CloudBinding, now: u64) -> bool {
    match chrono::DateTime::parse_from_rfc3339(&binding.updated_at) {
        Ok(dt) => {
            let updated = dt.timestamp_millis() as u64;
            now.saturating_sub(updated) > STALL_AFTER_MS
        }
        Err(_) => false,
    }
}

fn describe_backup(
    binding: Option<&CloudBinding>,
    binding_loading: bool,
    has_credential: bool,
    provider_kind: Option<&str>,
    loading: bool,
    local_saving: bool,
    now: u64,
) -> BackupView {
    if binding_loading || loading {
        return BackupView {
            phase: "loading",
            tone: BackupTone::Neutral,
            headline: "Checking backup…".to_string(),
            detail: String::new(),
            action: None,
        };
    }
    let Some(binding) = binding else {
        return BackupView {
            phase: "none",
            tone: BackupTone::Neutral,
            headline: String::new(),
            detail: String::new(),
            action: None,
        };
    };
    if binding.remote_file_id.is_none() {
        return BackupView {
            phase: "none",
            tone: BackupTone::Neutral,
            headline: String::new(),
            detail: String::new(),
            action: None,
        };
    }
    let provider = provider_kind
        .map(flows::provider_label_for_kind)
        .unwrap_or_else(|| "your provider".to_string());
    let status = binding.sync_status.as_str();
    if !has_credential || status == "auth_required" {
        return BackupView {
            phase: "paused",
            tone: BackupTone::Warn,
            headline: "Backup paused".to_string(),
            detail: format!(
                "Voult no longer has access to {provider}. Reconnect to resume backups."
            ),
            action: Some("reconnect"),
        };
    }
    if status == "conflict" {
        return BackupView {
            phase: "conflict",
            tone: BackupTone::Error,
            headline: "Backup not overwritten".to_string(),
            detail: format!(
                "{provider} has a copy Voult did not write. Your vault on this device is unaffected."
            ),
            action: Some("replace"),
        };
    }
    if status == "unlinked" {
        let removed = matches!(
            binding.last_mirror_error.as_deref(),
            Some("REMOTE_DELETED") | Some("VAULT_NOT_FOUND")
        );
        return BackupView {
            phase: "missing",
            tone: BackupTone::Warn,
            headline: "Backup file missing".to_string(),
            detail: if removed {
                format!(
                    "The backup file was removed from {provider}. Your vault on this device is unaffected."
                )
            } else {
                format!("This vault is no longer linked to a file in {provider}.")
            },
            action: Some("recreate"),
        };
    }
    if status == "error" {
        return BackupView {
            phase: "failed",
            tone: BackupTone::Error,
            headline: "Last backup didn't finish".to_string(),
            detail: "Voult retries on the next change to this vault.".to_string(),
            action: Some("retry"),
        };
    }
    let transient = is_backup_in_flight(binding);
    if transient && !local_saving && is_stale(binding, now) {
        return BackupView {
            phase: "stalled",
            tone: BackupTone::Warn,
            headline: "Still backing up…".to_string(),
            detail: "This is taking longer than usual. Voult keeps retrying.".to_string(),
            action: Some("retry"),
        };
    }
    if local_saving || transient {
        return BackupView {
            phase: "saving",
            tone: BackupTone::Warn,
            headline: "Saving changes…".to_string(),
            detail: "Your vault is safe here. The cloud copy catches up in a moment.".to_string(),
            action: None,
        };
    }
    BackupView {
        phase: "current",
        tone: BackupTone::Ok,
        headline: "Backed up".to_string(),
        detail: binding
            .last_mirrored_at
            .as_deref()
            .map(|iso| format!("Last backup {}.", format_relative_time(iso, now)))
            .unwrap_or_else(|| "Your vault and its cloud copy match.".to_string()),
        action: Some("backup-now"),
    }
}

fn describe_mirror_result(
    result: &MirrorResult,
    provider_kind: Option<&str>,
) -> (String, BackupTone) {
    let provider = provider_kind
        .map(flows::provider_label_for_kind)
        .unwrap_or_else(|| "your provider".to_string());
    match result.result.as_str() {
        "mirrored" => ("Backed up just now.".to_string(), BackupTone::Ok),
        "up_to_date" => ("Already up to date.".to_string(), BackupTone::Ok),
        "conflict" => (
            format!(
                "The copy in {provider} changed, so Voult left it alone rather than replace it."
            ),
            BackupTone::Error,
        ),
        "auth_required" => (
            format!("Access to {provider} expired. Reconnect to resume backups."),
            BackupTone::Error,
        ),
        "unlinked" => (
            format!("The backup file is missing from {provider}."),
            BackupTone::Error,
        ),
        "unsupported" => (
            "This vault can't be backed up yet.".to_string(),
            BackupTone::Error,
        ),
        _ => {
            if result.code.as_deref() == Some("MIRROR_BUSY") {
                (
                    "A backup is still finishing. Try again in a moment.".to_string(),
                    BackupTone::Warn,
                )
            } else {
                (
                    "Backup didn't finish. Voult will retry.".to_string(),
                    BackupTone::Error,
                )
            }
        }
    }
}

fn technical_details(binding: Option<&CloudBinding>) -> Vec<(String, String)> {
    let Some(binding) = binding else {
        return Vec::new();
    };
    let rows: Vec<(&str, Option<String>)> = vec![
        ("Provider file", binding.remote_file_id.clone()),
        (
            "Provider revision",
            binding
                .remote_revision
                .as_deref()
                .map(|r| r.chars().take(8).collect()),
        ),
        ("Vault version", Some(binding.vault_version.to_string())),
        (
            "Backup version",
            Some(
                binding
                    .mirrored_vault_version
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "never backed up".to_string()),
            ),
        ),
        ("Changes behind", Some(binding.versions_behind.to_string())),
        (
            "Last backup",
            Some(
                binding
                    .last_mirrored_at
                    .as_deref()
                    .map(format_exact_time)
                    .unwrap_or_else(|| "never".to_string()),
            ),
        ),
        (
            "Last error",
            Some(
                binding
                    .last_mirror_error
                    .clone()
                    .unwrap_or_else(|| "none".to_string()),
            ),
        ),
        (
            "Binding generation",
            Some(binding.binding_generation.to_string()),
        ),
    ];
    rows.into_iter()
        .filter_map(|(label, value)| {
            let value = value?;
            if value.is_empty() {
                None
            } else {
                Some((label.to_string(), value))
            }
        })
        .collect()
}

fn format_relative_time(iso: &str, now: u64) -> String {
    let Ok(dt) = chrono::DateTime::parse_from_rfc3339(iso) else {
        return "recently".to_string();
    };
    let then = dt.timestamp_millis() as i64;
    let diff_seconds = ((then - now as i64) as f64 / 1000.0).round() as i64;
    let abs = diff_seconds.abs();
    if abs < 45 {
        return "just now".to_string();
    }
    let fmt = |n: i64, unit: &str| {
        if n.abs() == 1 && unit == "day" {
            if n < 0 {
                "yesterday".to_string()
            } else {
                "tomorrow".to_string()
            }
        } else if n < 0 {
            format!("{} {unit}s ago", n.abs())
        } else {
            format!("in {} {unit}s", n)
        }
    };
    if abs < 3600 {
        return fmt((diff_seconds as f64 / 60.0).round() as i64, "minute");
    }
    if abs < 86_400 {
        return fmt((diff_seconds as f64 / 3600.0).round() as i64, "hour");
    }
    fmt((diff_seconds as f64 / 86_400.0).round() as i64, "day")
}

fn format_exact_time(iso: &str) -> String {
    match chrono::DateTime::parse_from_rfc3339(iso) {
        Ok(dt) => dt
            .with_timezone(&chrono::Local)
            .format("%-m/%-d/%Y, %-I:%M:%S %p")
            .to_string(),
        Err(_) => iso.to_string(),
    }
}
