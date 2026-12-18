//! Non-vault routes: landing, vault creation + recovery interstitial, lock
//! screen, recovery flow, and the vault chooser.

use crate::app::{
    Availability, CreateMode, CreatePhase, FieldId, FilePickerMode, Route, ServerSession,
    SignupStep, VaultApp,
};
use crate::flows::{self, UnlockedSession, describe_commit_error, describe_recovery_error};
use crate::recovery_pdf;
use crate::store::{self, now_ms};
use crate::widgets::{
    self, ACCENT, ACCENT_HOVER, ACCENT_LINE, ACCENT_TEXT, AlignSelfExt, BORDER, BORDER_STRONG,
    CARD, GROUND, MUTED_TEXT, PANEL, PRIMARY_TEXT, RED_400, SURFACE, SURFACE_HOVER, SURFACE2,
};
use gpui::prelude::*;
use gpui::{App, Context, FontWeight, IntoElement, SharedString, Window, div, px, rgb};

impl VaultApp {
    // ================= Landing =================

    pub(crate) fn enter_landing(&mut self, cx: &mut Context<Self>) {
        self.landing = Default::default();
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.list_cloud_providers().map_err(|e| e.message),
            |app, cx, result| {
                app.landing.providers = Some(result);
                cx.notify();
            },
        );
        cx.notify();
    }

    fn start_cloud_provider(&mut self, kind: String, cx: &mut Context<Self>) {
        self.landing.cloud_error = None;
        self.landing.cloud_loading = true;
        self.landing.provider_picker_open = true;
        let services = self.services.clone();
        let label = flows::provider_label_for_kind(&kind);
        let kind_owned = kind.clone();
        self.spawn_job(
            cx,
            move || services.api.start_cloud_auth(&kind_owned),
            move |app, cx, result| {
                match result {
                    Ok(auth) => {
                        if let Err(e) = open::that(&auth.auth_url) {
                            eprintln!("[voult] Could not open system browser: {e}");
                            app.landing.cloud_error = Some(format!(
                                "Could not open your browser. Open this URL manually: {}",
                                auth.auth_url
                            ));
                            app.landing.cloud_loading = false;
                        } else {
                            app.landing.provider_picker_open = false;
                            app.landing.pending_auth = Some(crate::app::LandingPendingAuth {
                                kind: kind.clone(),
                                state: auth.state,
                                attempts: 0,
                            });
                            app.landing.last_poll_ms = now_ms();
                        }
                    }
                    Err(e) => {
                        app.landing.cloud_error = Some(if e.message.is_empty() {
                            format!("Failed to start {label}")
                        } else {
                            e.message
                        });
                        app.landing.cloud_loading = false;
                    }
                }
                cx.notify();
            },
        );
    }

    pub(crate) fn poll_landing_auth(&mut self, cx: &mut Context<Self>) {
        let Some(pending) = self.landing.pending_auth.as_ref() else {
            return;
        };
        if self.landing.poll_in_flight {
            return;
        }
        let state = pending.state.clone();
        let state_for_job = state.clone();
        self.landing.poll_in_flight = true;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.list_cloud_vaults_pending(&state_for_job),
            move |app, cx, result| {
                app.landing.poll_in_flight = false;
                match result {
                    Ok(_vaults) => {
                        app.landing.pending_auth = None;
                        app.landing.cloud_loading = false;
                        app.open_chooser(Some(state), cx);
                    }
                    Err(e) => {
                        if let Some(p) = app.landing.pending_auth.as_mut() {
                            p.attempts += 1;
                            if p.attempts > 90 {
                                app.landing.pending_auth = None;
                                app.landing.cloud_loading = false;
                                app.landing.cloud_error = Some(if e.is_network() {
                                    "Cannot reach the server. Check your connection and try again."
                                        .to_string()
                                } else {
                                    "Cloud authorization was not completed. Try again.".to_string()
                                });
                            }
                        }
                    }
                }
                cx.notify();
            },
        );
    }

    pub(crate) fn render_landing(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let providers = self.landing.providers.clone();
        let picker_open = self.landing.provider_picker_open;
        let cloud_loading = self.landing.cloud_loading;
        let cloud_error = self.landing.cloud_error.clone();
        let waiting = self.landing.pending_auth.is_some();

        let mut card = widgets::auth_card()
            .child(
                div()
                    .w_full()
                    .text_center()
                    .text_size(px(26.))
                    .line_height(px(32.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Let's get started!"),
            )
            .child(
                div().w_full().pt(px(8.)).flex().justify_center().child(
                    div()
                        .max_w(px(270.))
                        .text_center()
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .text_color(rgb(MUTED_TEXT))
                        .child(
                            "Create a new vault or import an encrypted cloud backup to continue",
                        ),
                ),
            )
            .child(
                div()
                    .id("landing-create")
                    .mt(px(28.))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(rgb(BORDER_STRONG))
                    .bg(rgb(SURFACE))
                    .px(px(20.))
                    .py(px(10.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(px(20.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Create local vault"),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.navigate(Route::SignUp, cx);
                    })),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.))
                    .py(px(16.))
                    .child(div().h(px(1.)).flex_1().bg(rgb(BORDER)))
                    .child(
                        div()
                            .text_size(px(13.))
                            .line_height(px(16.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("or"),
                    )
                    .child(div().h(px(1.)).flex_1().bg(rgb(BORDER))),
            )
            .child(
                div()
                    .id("landing-cloud")
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .gap(px(10.))
                    .rounded(px(10.))
                    .bg(rgb(ACCENT))
                    .px(px(20.))
                    .py(px(12.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(px(24.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child(if cloud_loading {
                                "Waiting for authorization…"
                            } else {
                                "Continue with cloud backup"
                            }),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.landing.cloud_error = None;
                        this.landing.provider_picker_open = true;
                        cx.notify();
                    })),
            );

        if waiting {
            card = card.child(
                div()
                    .mt(px(16.))
                    .w_full()
                    .rounded(px(12.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(SURFACE))
                    .p(px(16.))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Finish signing in with your cloud provider"),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .line_height(px(18.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Complete the authorization in the browser window we opened. This screen continues automatically."),
                    )
                    .child(
                        div()
                            .id("landing-wait-cancel")
                            .self_start()
                            .px(px(12.))
                            .py(px(6.))
                            .rounded(px(8.))
                            .cursor_pointer()
                            .text_size(px(12.))
                            .text_color(rgb(MUTED_TEXT))
                            .hover(|s| s.bg(rgb(SURFACE2)))
                            .child("Cancel")
                            .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                this.landing.pending_auth = None;
                                this.landing.cloud_loading = false;
                                cx.notify();
                            })),
                    ),
            );
        }

        if picker_open && !waiting {
            let mut box_children: Vec<gpui::AnyElement> = Vec::new();
            box_children.push(
                div()
                    .mb(px(12.))
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Choose a cloud provider")
                    .into_any_element(),
            );
            match providers {
                None => {
                    box_children.push(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Loading providers…")
                            .into_any_element(),
                    );
                }
                Some(Err(_)) => {
                    box_children.push(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Cloud backup is not configured on this server.")
                            .into_any_element(),
                    );
                }
                Some(Ok(list)) if list.is_empty() => {
                    box_children.push(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Cloud backup is not configured on this server.")
                            .into_any_element(),
                    );
                }
                Some(Ok(list)) => {
                    for provider in list {
                        let kind = provider.kind.clone();
                        let label = widgets::provider_label(&provider.kind, &provider.display_name);
                        let icon = if provider.kind == "google_drive" {
                            widgets::google_drive_icon(22., 22.).into_any_element()
                        } else if provider.kind == "dropbox" {
                            widgets::icon("cloud", 22., widgets::ICON_MUTED).into_any_element()
                        } else {
                            widgets::icon("cloud", 22., widgets::ICON_MUTED).into_any_element()
                        };
                        box_children.push(
                            div()
                                .id(SharedString::from(format!(
                                    "landing-provider-{}",
                                    provider.kind
                                )))
                                .mb(px(8.))
                                .w_full()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(12.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(BORDER))
                                .px(px(16.))
                                .py(px(12.))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(SURFACE2)))
                                .child(icon)
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child(label),
                                )
                                .on_click(cx.listener(
                                    move |this, _: &gpui::ClickEvent, _window, cx| {
                                        if !this.landing.cloud_loading {
                                            this.start_cloud_provider(kind.clone(), cx);
                                        }
                                    },
                                ))
                                .into_any_element(),
                        );
                    }
                }
            }
            box_children.push(
                div()
                    .id("landing-provider-cancel")
                    .mt(px(4.))
                    .self_center()
                    .px(px(12.))
                    .py(px(8.))
                    .cursor_pointer()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .hover(|s| s.bg(rgb(SURFACE2)))
                    .child("Cancel")
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.landing.provider_picker_open = false;
                        cx.notify();
                    }))
                    .into_any_element(),
            );
            card = card.child(
                div()
                    .mt(px(16.))
                    .w_full()
                    .rounded(px(12.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(SURFACE))
                    .p(px(16.))
                    .children(box_children),
            );
        }

        if let Some(err) = cloud_error {
            card = card.child(
                div()
                    .mt(px(16.))
                    .w_full()
                    .text_center()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }

        div()
            .flex()
            .flex_row()
            .size_full()
            .bg(rgb(GROUND))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .justify_center()
                    .bg(rgb(GROUND))
                    .px(px(72.))
                    .py(px(80.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(80.))
                                    .line_height(px(68.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("Voult"),
                            )
                            .child(
                                div().pt(px(16.)).child(
                                    div()
                                        .text_size(px(34.))
                                        .line_height(px(40.))
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child("Setup Voult to start")
                                        .child(div().child("saving logins.")),
                                ),
                            )
                            .child(
                                div().max_w(px(480.)).pt(px(16.)).child(
                                    div()
                                        .text_size(px(17.))
                                        .line_height(px(26.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Only you hold the key. No account, no plaintext ever leaves this device."),
                                ),
                            ),
                    ),
            )
            .child(widgets::two_panel_right().child(card))
    }

    // ================= Create vault (SignUp / CreateVault) =================

    pub(crate) fn enter_create(&mut self, mode: CreateMode, cx: &mut Context<Self>) {
        self.create = crate::app::CreateState {
            mode,
            ..Default::default()
        };
        self.clear_input(cx, FieldId::SignupPassword);
        self.clear_input(cx, FieldId::SignupConfirm);
        self.clear_input(cx, FieldId::CreatePassword);
        self.clear_input(cx, FieldId::CreateConfirm);
        self.clear_input(cx, FieldId::VaultName);
        self.focus_later(match mode {
            CreateMode::Signup => FieldId::SignupPassword,
            CreateMode::AddVault => FieldId::CreatePassword,
        });
        if mode == CreateMode::AddVault {
            let services = self.services.clone();
            self.spawn_job(
                cx,
                move || {
                    (
                        services.api.list_cloud_providers().map_err(|e| e.message),
                        services.api.get_cloud_status().ok().map(|s| s.connected),
                    )
                },
                |app, cx, (providers, connected)| {
                    app.create.providers = Some(providers);
                    app.create.cloud_connected = connected.unwrap_or(false);
                    cx.notify();
                },
            );
        }
        cx.notify();
    }

    fn create_mode_password(&self, cx: &App, mode: CreateMode) -> (String, String) {
        match mode {
            CreateMode::Signup => (
                self.text_of(cx, FieldId::SignupPassword),
                self.text_of(cx, FieldId::SignupConfirm),
            ),
            CreateMode::AddVault => (
                self.text_of(cx, FieldId::CreatePassword),
                self.text_of(cx, FieldId::CreateConfirm),
            ),
        }
    }

    pub(crate) fn submit_create_password(&mut self, cx: &mut Context<Self>) {
        let mode = self.create.mode;
        let (password, confirm) = self.create_mode_password(cx, mode);
        if password != confirm {
            self.create.error = Some("Passwords do not match.".to_string());
            cx.notify();
            return;
        }
        if password.chars().count() < 8 {
            self.create.error = Some("Master password must be at least 8 characters.".to_string());
            cx.notify();
            return;
        }
        self.create.error = None;
        self.create.step = SignupStep::Name;
        self.set_input(cx, FieldId::VaultName, "My Vault", true);
        self.focus_later(FieldId::VaultName);
        cx.notify();
    }

    pub(crate) fn submit_vault_name(&mut self, cx: &mut Context<Self>) {
        if self.create.submitting {
            return;
        }
        let raw = self.text_of(cx, FieldId::VaultName);
        let Some(normalized) = crate::model::normalize_vault_name(&raw) else {
            self.create.error =
                Some("Vault names must be between 1 and 48 characters.".to_string());
            cx.notify();
            return;
        };
        let mode = self.create.mode;
        let (password, _) = self.create_mode_password(cx, mode);
        self.create.error = None;
        self.create.submitting = true;
        self.create.phase = CreatePhase::CreatingLocal;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || flows::prepare_vault_flow(&services, &password, &normalized),
            |app, cx, result| {
                app.create.submitting = false;
                match result {
                    Ok(prepared) => {
                        app.create.prepared = Some(prepared);
                        app.create.phase = CreatePhase::ShowingRecoveryKey;
                        app.create.recovery_confirmed = false;
                        app.create.saved_file_name = None;
                        app.create.error = None;
                    }
                    Err(e) => {
                        app.create.phase = CreatePhase::Idle;
                        app.create.error = Some(if e.message.is_empty() {
                            "Sign up failed.".to_string()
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

    pub(crate) fn interstitial_download(&mut self, cx: &mut Context<Self>) {
        let Some(prepared) = self.create.prepared.as_ref() else {
            return;
        };
        match flows::save_pending_recovery_pdf(prepared) {
            Ok(name) => {
                self.create.saved_file_name = Some(name);
                self.create.error = None;
            }
            Err(e) => self.create.error = Some(e),
        }
        cx.notify();
    }

    pub(crate) fn toggle_recovery_confirmed(&mut self, cx: &mut Context<Self>) {
        if self.create.submitting {
            return;
        }
        if self.create.recovery_confirmed {
            self.create.recovery_confirmed = false;
        } else {
            if self.create.saved_file_name.is_none() {
                let Some(prepared) = self.create.prepared.as_ref() else {
                    return;
                };
                match flows::save_pending_recovery_pdf(prepared) {
                    Ok(name) => {
                        self.create.saved_file_name = Some(name);
                        self.create.error = None;
                    }
                    Err(e) => {
                        self.create.error = Some(e);
                        cx.notify();
                        return;
                    }
                }
            }
            self.create.recovery_confirmed = true;
        }
        cx.notify();
    }

    pub(crate) fn submit_interstitial_continue(&mut self, cx: &mut Context<Self>) {
        if self.create.submitting || !self.create.recovery_confirmed {
            return;
        }
        if let Some(committed) = self.create.committed.clone() {
            self.finish_created(committed, cx);
            return;
        }
        let Some(prepared) = self.create.prepared.clone() else {
            return;
        };
        self.create.submitting = true;
        self.create.error = None;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || flows::commit_vault_registration(&services, &prepared),
            |app, cx, result| {
                app.create.submitting = false;
                match result {
                    Ok(committed) => {
                        app.create.committed = Some(committed.clone());
                        app.finish_created(committed, cx);
                    }
                    Err(e) => {
                        let already = app.create.committed.is_some();
                        app.create.error = Some(describe_commit_error(&e, already));
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    fn finish_created(&mut self, result: crate::flows::CommittedVault, cx: &mut Context<Self>) {
        let meta = self.create.prepared.as_ref().map(|p| flows::LockMetadata {
            salt: p.request.salt.clone(),
            kdf: p.request.kdf.clone(),
            vault_key_wrap: p.request.vault_key_wrap.clone(),
            vault_key_wrap_iv: p.request.vault_key_wrap_iv.clone(),
        });
        let vault_id = result.session.vault_id.clone();
        if let Err(e) = flows::persist_device_secrets(&vault_id, &result.vault_key_raw) {
            self.create.submitting = false;
            self.create.error = Some(e.message);
            cx.notify();
            return;
        }
        let mode = self.create.mode;
        let connect_drive = self.create.connect_drive;
        let provider =
            self.create
                .chosen_provider
                .clone()
                .or_else(|| match &self.create.providers {
                    Some(Ok(list)) => list.first().map(|p| p.kind.clone()),
                    _ => None,
                });
        let cloud_configured = matches!(&self.create.providers, Some(Ok(list)) if !list.is_empty());

        self.services
            .local
            .cache_vault_name(&vault_id, &result.decrypted_vault.name);
        self.select_vault_session(result.session.clone(), ServerSession::Active);
        self.commit_unlock(result.vault_key);
        self.lock_epoch = Some(result.lock_epoch);
        self.decrypted_vault = Some(result.decrypted_vault.clone());
        self.vault_version = Some(result.version);
        self.vault_meta = meta;
        let _ = store::init_vault_db(&vault_id);
        let _ = store::upsert_vault_version(&vault_id, result.version);
        let _ = store::upsert_vault_id_state(&vault_id);
        self.create = crate::app::CreateState {
            mode,
            ..Default::default()
        };

        if mode == CreateMode::AddVault && connect_drive && cloud_configured {
            if let Some(kind) = provider {
                let key = result.vault_key;
                let services = self.services.clone();
                let vid = vault_id.clone();
                self.spawn_job(
                    cx,
                    move || flows::enable_cloud_for_vault(&services, &vid, &kind, &key),
                    move |_app, _cx, result| {
                        if let Err(e) = result {
                            eprintln!(
                                "[voult] cloud provider connect failed, keeping local vault: {}",
                                e.message
                            );
                        }
                    },
                );
            }
        }
        self.navigate(Route::Home, cx);
        cx.notify();
    }

    pub(crate) fn cancel_create(&mut self, cx: &mut Context<Self>) {
        match self.create.mode {
            CreateMode::Signup => self.navigate(Route::Landing, cx),
            CreateMode::AddVault => {
                if self.vault.is_locked() {
                    self.navigate(Route::Lock, cx);
                } else {
                    self.navigate(Route::Landing, cx);
                }
            }
        }
    }

    pub(crate) fn render_create(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        // Interstitial replaces the form entirely once prepared.
        if self.create.prepared.is_some() {
            return self.render_interstitial(cx);
        }
        if self.create.step == SignupStep::Name {
            return self.render_name_step(cx);
        }
        match self.create.mode {
            CreateMode::Signup => self.render_signup_password(cx),
            CreateMode::AddVault => self.render_create_password(cx),
        }
    }

    fn render_signup_password(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let error = self.create.error.clone();
        let submitting = self.create.submitting;
        let password = self.text_of(cx, FieldId::SignupPassword);
        let confirm = self.text_of(cx, FieldId::SignupConfirm);
        let can_submit = !submitting && !password.is_empty() && !confirm.is_empty();

        let mut root = div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .bg(rgb(GROUND))
            .px(px(24.))
            .child(
                div()
                    .mb(px(16.))
                    .text_size(px(20.))
                    .line_height(px(28.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Create new vault"),
            )
            .child(
                div()
                    .mb(px(24.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Your vault id is generated on this device. No email is required."),
            )
            .child(
                div()
                    .w_full()
                    .mb(px(12.))
                    .child(self.input_view(cx, FieldId::SignupPassword)),
            )
            .child(
                div()
                    .w_full()
                    .mb(px(16.))
                    .child(self.input_view(cx, FieldId::SignupConfirm)),
            )
            .child(
                div()
                    .id("signup-continue")
                    .w_full()
                    .rounded(px(6.))
                    .bg(rgb(SURFACE))
                    .border_1()
                    .border_color(rgb(BORDER_STRONG))
                    .py(px(8.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                    .child(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Continue"),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if can_submit {
                            this.submit_create_password(cx);
                        }
                    })),
            );
        if let Some(err) = error {
            root = root.child(
                div()
                    .mt(px(12.))
                    .text_size(px(14.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        root.child(
            div()
                .id("signup-back")
                .mt(px(16.))
                .cursor_pointer()
                .text_size(px(14.))
                .text_color(rgb(ACCENT_TEXT))
                .hover(|s| s.opacity(0.8))
                .child("Back")
                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                    this.navigate(Route::Landing, cx);
                })),
        )
        .child(
            div()
                .mt(px(16.))
                .max_w(px(480.))
                .text_center()
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(rgb(MUTED_TEXT))
                .child("Already have a Drive backup? Go back and use \"Continue with Google Drive\" to restore it — no vault id needed."),
        )
    }

    fn render_create_password(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let error = self.create.error.clone();
        let phase = self.create.phase;
        let submitting = self.create.submitting;
        let connect_drive = self.create.connect_drive;
        let providers = self.create.providers.clone();
        let chosen_provider = self.create.chosen_provider.clone();
        let cloud_connected = self.create.cloud_connected;
        let (password, confirm) = self.create_mode_password(cx, CreateMode::AddVault);
        let can_submit = password.chars().count() >= 8 && password == confirm && !submitting;

        let mut root = div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .bg(rgb(GROUND))
            .px(px(24.))
            .py(px(32.))
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(24.))
                    .font_weight(FontWeight::BOLD)
                    .line_height(px(32.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Create new vault"),
            )
            .child(
                div()
                    .mb(px(4.))
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("This vault exists only on this device."),
            )
            .child(
                div()
                    .mb(px(24.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Until you enable cloud backup, it will not be available on other devices. You can enable sync later from Settings."),
            )
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(14.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Master password"),
            )
            .child(div().mb(px(12.)).child(self.input_view(cx, FieldId::CreatePassword)))
            .child(div().mb(px(16.)).child(self.input_view(cx, FieldId::CreateConfirm)));

        match providers {
            Some(Ok(list)) if !list.is_empty() => {
                let mut cloud_card = div()
                    .mb(px(16.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(CARD))
                    .p(px(12.))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex_1()
                                    .pr(px(12.))
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(rgb(PRIMARY_TEXT))
                                            .child("Back up to a cloud provider"),
                                    )
                                    .child(
                                        div()
                                            .mt(px(4.))
                                            .text_size(px(12.))
                                            .line_height(px(16.))
                                            .text_color(rgb(MUTED_TEXT))
                                            .child(if cloud_connected {
                                                "Use the connected account or authorize another provider."
                                            } else {
                                                "Sign in to the selected provider after creating the local vault."
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .id("create-cloud-switch")
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .w(px(44.))
                                    .h(px(26.))
                                    .rounded(px(13.))
                                    .bg(gpui::rgb(if connect_drive { ACCENT_LINE } else { 0x4A2E4E }))
                                    .px(px(3.))
                                    .cursor_pointer()
                                    .child(
                                        div()
                                            .size(px(20.))
                                            .rounded(px(10.))
                                            .bg(gpui::rgb(if connect_drive { PRIMARY_TEXT } else { MUTED_TEXT }))
                                            .ml(if connect_drive { px(18.) } else { px(0.) }),
                                    )
                                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                                        this.create.connect_drive = !this.create.connect_drive;
                                        cx.notify();
                                    })),
                            ),
                    );
                if connect_drive {
                    let active = chosen_provider
                        .clone()
                        .or_else(|| list.first().map(|p| p.kind.clone()));
                    let mut rows: Vec<gpui::AnyElement> = Vec::new();
                    for provider in list {
                        let kind = provider.kind.clone();
                        let is_active = active.as_deref() == Some(kind.as_str());
                        let label = widgets::provider_label(&provider.kind, &provider.display_name);
                        rows.push(
                            div()
                                .id(SharedString::from(format!(
                                    "create-provider-{}",
                                    provider.kind
                                )))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(if is_active { ACCENT_LINE } else { BORDER }))
                                .bg(rgb(if is_active { SURFACE } else { CARD }))
                                .px(px(12.))
                                .py(px(8.))
                                .cursor_pointer()
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child(label),
                                )
                                .on_click(cx.listener(
                                    move |this, _: &gpui::ClickEvent, _window, cx| {
                                        this.create.chosen_provider = Some(kind.clone());
                                        cx.notify();
                                    },
                                ))
                                .into_any_element(),
                        );
                    }
                    cloud_card = cloud_card.child(
                        div()
                            .mt(px(12.))
                            .flex()
                            .flex_col()
                            .gap(px(8.))
                            .children(rows),
                    );
                }
                root = root.child(cloud_card);
            }
            Some(Err(_)) | Some(Ok(_)) => {
                root = root.child(
                    div()
                        .mb(px(16.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .bg(rgb(CARD))
                        .opacity(0.6)
                        .p(px(12.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .line_height(px(16.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Cloud backup is not configured on this server. See .env.example."),
                        ),
                );
            }
            None => {}
        }

        let button_label = match phase {
            CreatePhase::CreatingLocal => "Creating vault…",
            CreatePhase::Authorizing => "Authorizing…",
            CreatePhase::CreatingRemote => "Creating provider file…",
            CreatePhase::Verifying => "Verifying…",
            _ => "Continue",
        };
        root = root.child(
            div()
                .id("create-continue")
                .w_full()
                .rounded(px(8.))
                .bg(rgb(if can_submit { ACCENT_LINE } else { SURFACE }))
                .py(px(12.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .child(
                    div()
                        .text_size(px(14.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(if can_submit { PRIMARY_TEXT } else { MUTED_TEXT }))
                        .child(button_label),
                )
                .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                    if can_submit {
                        this.submit_create_password(cx);
                    }
                })),
        );

        if submitting && phase != CreatePhase::Idle {
            let status = match phase {
                CreatePhase::CreatingLocal => {
                    "Local vault is being created first – it will be usable even if cloud provider fails."
                }
                CreatePhase::CreatingRemote => {
                    "Uploading encrypted package to provider app folder as voult-vault-<vault_id>.json"
                }
                CreatePhase::Verifying => {
                    "Reading back file to verify vault_id and package integrity before marking cloud-backed."
                }
                _ => "",
            };
            if !status.is_empty() {
                root = root.child(
                    div()
                        .mt(px(8.))
                        .w_full()
                        .text_center()
                        .text_size(px(12.))
                        .text_color(rgb(ACCENT_TEXT))
                        .child(status),
                );
            }
        }
        if let Some(err) = error {
            root = root.child(
                div()
                    .mt(px(12.))
                    .text_size(px(14.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        root.child(
            div()
                .id("create-cancel")
                .mt(px(16.))
                .self_center()
                .cursor_pointer()
                .text_size(px(14.))
                .text_color(rgb(MUTED_TEXT))
                .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                .child("Cancel")
                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                    this.cancel_create(cx);
                })),
        )
        .child(
            div()
                .mt(px(32.))
                .rounded(px(8.))
                .border_1()
                .border_color(rgb(BORDER))
                .bg(rgb(CARD))
                .p(px(16.))
                .text_size(px(12.))
                .line_height(px(16.))
                .text_color(rgb(MUTED_TEXT))
                .child("Vault ID will be generated securely on this device and never derived from your email or password. Each vault is independent – same email with different master passwords creates different vaults."),
        )
    }

    fn render_name_step(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let mode = self.create.mode;
        let busy = self.create.submitting;
        let error = self.create.error.clone();
        let connect_drive = self.create.connect_drive;
        let raw = self.text_of(cx, FieldId::VaultName);
        let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        let too_long = collapsed.chars().count() > crate::model::MAX_VAULT_NAME_LENGTH;
        let normalized_len = crate::model::normalize_vault_name(&raw)
            .map(|s| s.chars().count())
            .unwrap_or(0);
        let can_continue = !too_long && crate::model::normalize_vault_name(&raw).is_some() && !busy;
        let submit_label = match mode {
            CreateMode::Signup => "Continue",
            CreateMode::AddVault => {
                if connect_drive {
                    "Create & connect"
                } else {
                    "Create vault"
                }
            }
        };
        let counter = if too_long {
            format!(
                "Names can be up to {} characters.",
                crate::model::MAX_VAULT_NAME_LENGTH
            )
        } else {
            format!("{normalized_len}/{}", crate::model::MAX_VAULT_NAME_LENGTH)
        };

        let mut root = div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .justify_center()
            .bg(rgb(GROUND))
            .px(px(24.))
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(20.))
                    .line_height(px(28.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Name your vault"),
            )
            .child(
                div()
                    .mb(px(24.))
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("This is what you will see in the app — on the lock screen, in the sidebar, and in your list of vaults. You can change it later in Settings."),
            )
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Vault name"),
            )
            .child(div().mb(px(4.)).child(self.input_view(cx, FieldId::VaultName)))
            .child(
                div()
                    .mb(px(16.))
                    .text_size(px(12.))
                    .text_color(rgb(if too_long { RED_400 } else { MUTED_TEXT }))
                    .child(counter),
            )
            .child(
                div()
                    .id("name-continue")
                    .w_full()
                    .rounded(px(6.))
                    .py(px(8.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .map(|el| {
                        if can_continue {
                            el.bg(rgb(ACCENT_LINE))
                        } else {
                            el.bg(rgb(SURFACE)).border_1().border_color(rgb(BORDER))
                        }
                    })
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(if can_continue { FontWeight::MEDIUM } else { FontWeight::NORMAL })
                            .text_color(rgb(if can_continue { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(if busy { "Please wait…" } else { submit_label }),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if can_continue {
                            this.submit_vault_name(cx);
                        }
                    })),
            );
        if let Some(err) = error {
            root = root.child(
                div()
                    .mt(px(12.))
                    .text_size(px(14.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        root.child(
            div()
                .id("name-back")
                .mt(px(16.))
                .flex()
                .items_center()
                .justify_center()
                .py(px(8.))
                .cursor_pointer()
                .text_size(px(12.))
                .text_color(rgb(MUTED_TEXT))
                .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                .child("Back")
                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                    if this.create.submitting {
                        return;
                    }
                    this.create.error = None;
                    this.create.step = SignupStep::Password;
                    this.focus_later(match this.create.mode {
                        CreateMode::Signup => FieldId::SignupPassword,
                        CreateMode::AddVault => FieldId::CreatePassword,
                    });
                    cx.notify();
                })),
        )
    }

    fn render_interstitial(&mut self, cx: &mut Context<Self>) -> gpui::Div {
        let Some(prepared) = self.create.prepared.as_ref() else {
            return div();
        };
        let vault_id = prepared.vault_id.clone();
        let name = prepared.decrypted_vault.name.clone();
        let confirmed = self.create.recovery_confirmed;
        let busy = self.create.submitting;
        let error = self.create.error.clone();
        let saved_file_name = self.create.saved_file_name.clone();
        let can_continue = confirmed && !busy;

        let mut root = div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .bg(rgb(GROUND))
            .px(px(24.))
            .py(px(40.))
            .child(
                div()
                    .w(px(48.))
                    .h(px(48.))
                    .rounded(px(24.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(CARD))
                    .flex()
                    .items_center()
                    .justify_center()
                    .mb(px(16.))
                    .child(widgets::icon("shield-check", 22., 0x7FD1A6)),
            )
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(20.))
                    .font_weight(FontWeight::BOLD)
                    .line_height(px(28.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Save your recovery file"),
            )
            .child(
                div()
                    .mb(px(24.))
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("This is the only way back into this vault if you forget your master password or lose this device. It is a single PDF — keep it with your important documents, or print it from there. Nobody, including this server, can recover it for you."),
            )
            .child(
                div()
                    .id("interstitial-download")
                    .w_full()
                    .max_w(px(400.))
                    .rounded(px(12.))
                    .bg(rgb(ACCENT_LINE))
                    .py(px(16.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                    .child(widgets::icon("file-down", 18., 0x0b0d10))
                    .child(
                        div()
                            .ml(px(8.))
                            .text_size(px(14.))
                            .font_weight(FontWeight::MEDIUM)
                            .line_height(px(20.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Download recovery file"),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.interstitial_download(cx);
                    })),
            );
        if let Some(file) = saved_file_name {
            root = root.child(
                div()
                    .mt(px(16.))
                    .mb(px(4.))
                    .w_full()
                    .text_center()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child(format!("Saved as {file}.")),
            );
        }
        root = root
            .child(
                div()
                    .mt(px(16.))
                    .mb(px(24.))
                    .max_w(px(460.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Or just tick the box below and the file downloads itself. Move it out of your Downloads folder — on most systems that folder is backed up and scanned automatically, and this file opens your vault on its own. It is offered once; if you lose it, you cannot have it back."),
            );
        if let Some(err) = error {
            root = root.child(
                div()
                    .mb(px(16.))
                    .max_w(px(460.))
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        root = root
            .child(
                div()
                    .id("interstitial-check")
                    .flex()
                    .flex_row()
                    .items_center()
                    .mb(px(24.))
                    .cursor_pointer()
                    .child(
                        div()
                            .w(px(20.))
                            .h(px(20.))
                            .rounded(px(4.))
                            .border_1()
                            .border_color(rgb(if confirmed { ACCENT_LINE } else { BORDER_STRONG }))
                            .bg(rgb(if confirmed { ACCENT } else { GROUND }))
                            .flex()
                            .items_center()
                            .justify_center()
                            .mr(px(12.))
                            .child(if confirmed {
                                widgets::icon("check", 12., PRIMARY_TEXT).into_any_element()
                            } else {
                                div().into_any_element()
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(14.))
                            .line_height(px(20.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Save my recovery file"),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.toggle_recovery_confirmed(cx);
                    })),
            )
            .child(
                div()
                    .id("interstitial-continue")
                    .w_full()
                    .rounded(px(8.))
                    .bg(rgb(if can_continue { ACCENT_LINE } else { SURFACE }))
                    .py(px(12.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(if can_continue { FontWeight::MEDIUM } else { FontWeight::NORMAL })
                            .text_color(rgb(if can_continue { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(if busy { "Creating your vault…" } else { "Create my vault" }),
                    )
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.submit_interstitial_continue(cx);
                    })),
            )
            .child(
                div()
                    .mt(px(16.))
                    .w_full()
                    .text_center()
                    .text_size(px(12.))
                    .line_height(px(16.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Nothing has been uploaded yet. Your vault is created when you continue — if you close this tab now, there is nothing to undo."),
            )
            .child(
                div()
                    .mt(px(24.))
                    .w_full()
                    .text_center()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child(format!("{name} · Vault {}…", &vault_id[..vault_id.len().min(8)])),
            );
        root
    }

    // ================= Lock =================

    pub(crate) fn enter_lock(&mut self, cx: &mut Context<Self>) {
        let vault_id = self.vault.vault_id().map(|s| s.to_string());
        let device_material = vault_id
            .as_deref()
            .map(store::has_device_material)
            .unwrap_or(false);
        let lock_reason = vault_id
            .as_deref()
            .and_then(|id| self.services.local.read_lock_record_for(Some(id)))
            .map(|r| r.reason);
        self.lock = crate::app::LockState {
            error: None,
            submitting: false,
            device_material,
            lock_reason,
        };
        self.clear_input(cx, FieldId::LockPassword);
        self.focus_later(FieldId::LockPassword);
        cx.notify();
    }

    pub(crate) fn submit_lock_password(&mut self, cx: &mut Context<Self>) {
        if self.lock.submitting {
            return;
        }
        let password = self.text_of(cx, FieldId::LockPassword);
        if password.is_empty() {
            return;
        }
        let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        let epoch = self.capture_epoch();
        self.lock.error = None;
        self.lock.submitting = true;
        let needs_reauth = self.server_session != ServerSession::Active;
        let metadata = self.lock_metadata.clone();
        let services = self.services.clone();
        let vid = vault_id.clone();
        let password_for_job = password.clone();
        let password_for_upgrade = password.clone();
        self.spawn_job(
            cx,
            move || {
                if needs_reauth {
                    flows::reauthenticate_and_unlock(&services, &vid, &password_for_job)
                } else {
                    flows::unlock_with_password(
                        &services,
                        &vid,
                        &password_for_job,
                        metadata.as_ref(),
                    )
                }
            },
            move |app, cx, result| {
                app.lock.submitting = false;
                match result {
                    Ok(unlocked) => {
                        let upgrade = unlocked.upgrade.clone();
                        app.commit_password_unlock(unlocked, epoch);
                        app.clear_input(cx, FieldId::LockPassword);
                        app.navigate(Route::Home, cx);
                        if let Some(context) = upgrade {
                            if app.vault.is_unlocked() {
                                let services = app.services.clone();
                                let vid = vault_id.clone();
                                let pw = password_for_upgrade.clone();
                                app.spawn_job(
                                    cx,
                                    move || {
                                        flows::maybe_upgrade_kdf(&services, &vid, &pw, context);
                                    },
                                    |_app, _cx, _| {},
                                );
                            }
                        }
                    }
                    Err(e) => {
                        app.lock.error = Some(e.message);
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn submit_device_unlock(&mut self, cx: &mut Context<Self>) {
        if self.lock.submitting {
            return;
        }
        let epoch = self.capture_epoch();
        self.lock.error = None;
        self.lock.submitting = true;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || flows::unlock_with_device(&services),
            move |app, cx, result| {
                app.lock.submitting = false;
                match result {
                    Ok(Some(unlocked)) => {
                        if app.epoch_still_current(epoch) {
                            app.commit_unlocked_session(unlocked);
                            app.navigate(Route::Home, cx);
                        }
                    }
                    Ok(None) => {
                        app.lock.error = Some(
                            "Device unlock is unavailable — enter your master password."
                                .to_string(),
                        );
                    }
                    Err(e) => {
                        app.lock.error = Some(e.message);
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn render_lock(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let vault_id = self.vault.vault_id().map(|s| s.to_string());
        if self.availability == Availability::Unavailable {
            let vault_name = self
                .services
                .local
                .display_vault_name(vault_id.as_deref(), None);
            let message = format!(
                "{vault_name} is no longer available on this server. Switch to another vault or create a new one to continue."
            );
            return div()
                .flex()
                .flex_row()
                .size_full()
                .bg(rgb(GROUND))
                .child(
                    widgets::two_panel_left().child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(34.))
                                    .line_height(px(40.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("Vault unavailable"),
                            )
                            .child(
                                div().max_w(px(480.)).pt(px(16.)).child(
                                    div()
                                        .text_size(px(17.))
                                        .line_height(px(26.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child("Your selection has been kept."),
                                ),
                            ),
                    ),
                )
                .child(
                    widgets::two_panel_right().child(
                        widgets::auth_card()
                            .child(
                                div()
                                    .w_full()
                                    .text_center()
                                    .text_size(px(14.))
                                    .line_height(px(20.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(message),
                            )
                            .child(
                                div()
                                    .id("lock-unavailable-switch")
                                    .mt(px(28.))
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(10.))
                                    .border_1()
                                    .border_color(rgb(BORDER_STRONG))
                                    .bg(rgb(SURFACE))
                                    .px(px(20.))
                                    .py(px(10.))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .line_height(px(20.))
                                            .text_color(rgb(PRIMARY_TEXT))
                                            .child("Switch vault"),
                                    )
                                    .on_click(cx.listener(
                                        |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.open_chooser(None, cx);
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .id("lock-unavailable-create")
                                    .mt(px(12.))
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(10.))
                                    .border_1()
                                    .border_color(rgb(BORDER))
                                    .bg(rgb(SURFACE))
                                    .px(px(20.))
                                    .py(px(10.))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .line_height(px(20.))
                                            .text_color(rgb(PRIMARY_TEXT))
                                            .child("Create a new vault"),
                                    )
                                    .on_click(cx.listener(
                                        |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.navigate(Route::CreateVault, cx);
                                        },
                                    )),
                            ),
                    ),
                );
        }

        let needs_reauth = self.server_session != ServerSession::Active;
        let session_missing = self.server_session == ServerSession::Missing;
        let server_unreachable = self.server_session == ServerSession::Unknown;
        let lock_reason = self.lock.lock_reason.clone();
        let subtitle = if needs_reauth {
            if session_missing {
                "Your server session expired. Enter your master password to restore access to this vault.".to_string()
            } else if server_unreachable {
                "The server is unreachable. Check that it is running, then enter your master password.".to_string()
            } else {
                "Enter your master password to restore access to this vault.".to_string()
            }
        } else {
            match lock_reason.as_deref() {
                Some("autolock") => "Locked automatically after inactivity.".to_string(),
                Some("manual") => "Locked manually.".to_string(),
                Some("peer") => "Locked from another Voult surface.".to_string(),
                _ => "Enter your master password to unlock this vault.".to_string(),
            }
        };
        let can_device_unlock = self.lock.device_material
            && self.server_session == ServerSession::Active
            && (lock_reason.as_deref() == Some("autolock") || lock_reason.is_none());
        let vault_name = self
            .services
            .local
            .display_vault_name(vault_id.as_deref(), None);
        let error = self.lock.error.clone();
        let submitting = self.lock.submitting;
        let has_password = !self.text_of(cx, FieldId::LockPassword).is_empty();

        let mut card = widgets::auth_card()
            .child(
                div().w_full().pt(px(8.)).flex().justify_center().child(
                    div()
                        .max_w(px(270.))
                        .text_center()
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .text_color(rgb(MUTED_TEXT))
                        .child(vault_name),
                ),
            )
            .child(
                div()
                    .mt(px(20.))
                    .child(self.input_view(cx, FieldId::LockPassword)),
            )
            .child(
                div()
                    .id("lock-unlock")
                    .mt(px(16.))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(rgb(BORDER_STRONG))
                    .bg(rgb(SURFACE))
                    .px(px(20.))
                    .py(px(10.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(px(20.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child(if submitting { "Unlocking..." } else { "Unlock" }),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if has_password && !submitting {
                            this.submit_lock_password(cx);
                        }
                    })),
            );
        if can_device_unlock {
            card = card.child(
                div()
                    .id("lock-device-unlock")
                    .mt(px(12.))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(SURFACE))
                    .px(px(20.))
                    .py(px(10.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(px(20.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Unlock with this device"),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if !submitting {
                            this.submit_device_unlock(cx);
                        }
                    })),
            );
        }
        if let Some(err) = error {
            card = card.child(
                div()
                    .mt(px(16.))
                    .w_full()
                    .text_center()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        card = card
            .child(
                div()
                    .id("lock-other-vault")
                    .mt(px(24.))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py(px(8.))
                    .cursor_pointer()
                    .text_size(px(14.))
                    .text_color(rgb(MUTED_TEXT))
                    .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                    .child("Use a different vault")
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.open_chooser(None, cx);
                    })),
            )
            .child(
                div()
                    .id("lock-forgot")
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py(px(8.))
                    .cursor_pointer()
                    .text_size(px(14.))
                    .text_color(rgb(MUTED_TEXT))
                    .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                    .child("Forgot your master password?")
                    .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                        this.recover = crate::app::RecoverState {
                            back_route: Some(Route::Lock),
                            ..Default::default()
                        };
                        this.navigate(Route::Recover, cx);
                    })),
            );

        div()
            .flex()
            .flex_row()
            .size_full()
            .bg(rgb(GROUND))
            .child(
                widgets::two_panel_left().child(
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(34.))
                                .line_height(px(40.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Voult is locked"),
                        )
                        .child(
                            div().max_w(px(480.)).pt(px(16.)).child(
                                div()
                                    .text_size(px(17.))
                                    .line_height(px(26.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(subtitle),
                            ),
                        ),
                ),
            )
            .child(widgets::two_panel_right().child(card))
    }

    // ================= Recovery =================

    pub(crate) fn enter_recover(&mut self, cx: &mut Context<Self>) {
        let back_route = self.recover.back_route.or_else(|| {
            if self.vault.is_locked() {
                Some(Route::Lock)
            } else {
                None
            }
        });
        self.recover = crate::app::RecoverState {
            back_route,
            ..Default::default()
        };
        cx.notify();
    }

    pub(crate) fn handle_recover_file(
        &mut self,
        file_name: String,
        bytes: Vec<u8>,
        cx: &mut Context<Self>,
    ) {
        self.recover.error = None;
        let parsed = match recovery_pdf::parse_recovery_pdf(&bytes) {
            Ok(p) => p,
            Err(e) => {
                self.recover.error = Some(e.message);
                cx.notify();
                return;
            }
        };
        let services = self.services.clone();
        let name = file_name.clone();
        self.recover.chosen_file = Some(file_name);
        self.recover.busy = true;
        self.spawn_job(
            cx,
            move || {
                // Verification doesn't know which vault a link may have named;
                // the file itself is authoritative.
                flows::verify_recovery_key(&services, &parsed.vault_id, &parsed.recovery_key)
            },
            move |app, cx, result| {
                app.recover.busy = false;
                match result {
                    Ok(pending) => {
                        app.recover.pending = Some(pending);
                        app.recover.ready = true;
                        app.recover.error = None;
                        app.clear_input(cx, FieldId::RecoverNewPassword);
                        app.clear_input(cx, FieldId::RecoverConfirmPassword);
                        app.navigate(Route::RecoverPassword, cx);
                        app.focus_later(FieldId::RecoverNewPassword);
                    }
                    Err(e) => {
                        app.recover.error = Some(describe_recovery_error(&e));
                    }
                }
                let _ = name;
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn render_recover(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let busy = self.recover.busy;
        let error = self.recover.error.clone();
        let chosen = self.recover.chosen_file.clone();
        let back_route = self.recover.back_route;
        let has_file_picker = self.file_picker.is_some();

        let mut root = div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .bg(rgb(GROUND))
            .px(px(24.))
            .py(px(40.))
            .child(
                div()
                    .w(px(48.))
                    .h(px(48.))
                    .rounded(px(24.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(CARD))
                    .flex()
                    .items_center()
                    .justify_center()
                    .mb(px(16.))
                    .child(widgets::icon("key-round", 22., ACCENT_TEXT)),
            )
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(20.))
                    .font_weight(FontWeight::BOLD)
                    .line_height(px(28.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Recover a vault"),
            )
            .child(
                div()
                    .mb(px(24.))
                    .max_w(px(448.))
                    .text_center()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Step 1 of 2 — open the recovery file you saved when this vault was created. It carries the key and the vault it belongs to. You will choose a new master password next."),
            )
            .child(
                div()
                    .id("recover-pick")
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
                                "Reading file…"
                            } else {
                                "Choose recovery file"
                            }),
                    )
                    .child(
                        div()
                            .max_w(px(380.))
                            .text_center()
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("or drop the PDF here — the one you saved when this vault was created"),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if !busy && !has_file_picker {
                            this.open_file_picker(FilePickerMode::Recover, cx);
                        }
                    })),
            );
        if let Some(file) = chosen {
            if error.is_none() {
                root = root.child(
                    div()
                        .mt(px(16.))
                        .text_size(px(12.))
                        .text_color(rgb(MUTED_TEXT))
                        .child(format!("Using {file}")),
                );
            }
        }
        if let Some(err) = error {
            root = root.child(
                div()
                    .mt(px(16.))
                    .max_w(px(448.))
                    .text_center()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        root.child(
            div()
                .id("recover-back")
                .mt(px(24.))
                .w_full()
                .max_w(px(448.))
                .py(px(8.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .text_size(px(12.))
                .text_color(rgb(MUTED_TEXT))
                .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                .child("Back")
                .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                    match back_route {
                        Some(route) => this.navigate(route, cx),
                        None => this.navigate(Route::Landing, cx),
                    }
                })),
        )
    }

    pub(crate) fn submit_recover_password(&mut self, cx: &mut Context<Self>) {
        if self.recover.busy {
            return;
        }
        let new_password = self.text_of(cx, FieldId::RecoverNewPassword);
        let confirm = self.text_of(cx, FieldId::RecoverConfirmPassword);
        if new_password != confirm {
            self.recover.error = Some("Passwords do not match.".to_string());
            cx.notify();
            return;
        }
        if new_password.chars().count() < 8 {
            self.recover.error =
                Some("New master password must be at least 8 characters.".to_string());
            cx.notify();
            return;
        }
        let Some(pending) = self.recover.pending.clone() else {
            self.recover.error = Some(flows::describe_recovery_error(
                &crate::flows::FlowError::with_code("RECOVERY_EXPIRED", "RECOVERY_EXPIRED"),
            ));
            cx.notify();
            return;
        };
        self.recover.error = None;
        self.recover.busy = true;
        let epoch = self.capture_epoch();
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || flows::complete_recovery(&services, &pending, &new_password),
            move |app, cx, result| {
                app.recover.busy = false;
                // completeRecovery clears pending state on every terminal path.
                app.recover.pending = None;
                match result {
                    Ok(recovered) => {
                        if app.epoch_still_current(epoch) {
                            let unlocked = UnlockedSession {
                                session: recovered.session.clone(),
                                vault_key: recovered.vault_key,
                                decrypted_vault: recovered.decrypted_vault.clone(),
                                version: recovered.version,
                                lock_epoch: recovered.lock_epoch,
                            };
                            app.commit_unlocked_session(unlocked);
                            let _ = store::upsert_vault_version(
                                &recovered.session.vault_id,
                                recovered.version,
                            );
                            app.navigate(Route::Home, cx);
                        }
                    }
                    Err(e) => {
                        app.recover.error = Some(describe_recovery_error(&e));
                        app.clear_input(cx, FieldId::RecoverNewPassword);
                        app.clear_input(cx, FieldId::RecoverConfirmPassword);
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn render_recover_password(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let ready = self.recover.ready;
        let vault_id = self
            .recover
            .pending
            .as_ref()
            .map(|p| p.vault_id.clone())
            .or_else(|| self.vault.vault_id().map(|s| s.to_string()));
        if !ready {
            return div()
                .flex()
                .flex_col()
                .flex_1()
                .size_full()
                .items_center()
                .justify_center()
                .bg(rgb(GROUND))
                .px(px(24.))
                .child(
                    div()
                        .mb(px(8.))
                        .text_size(px(20.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(PRIMARY_TEXT))
                        .child("Start over"),
                )
                .child(
                    div()
                        .mb(px(24.))
                        .max_w(px(448.))
                        .text_center()
                        .text_size(px(14.))
                        .line_height(px(20.))
                        .text_color(rgb(MUTED_TEXT))
                        .child("This recovery attempt is no longer active. Open your recovery file again to continue."),
                )
                .child(
                    div()
                        .id("recover-open-file")
                        .w_full()
                        .max_w(px(448.))
                        .rounded(px(8.))
                        .bg(rgb(ACCENT_LINE))
                        .py(px(12.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .text_size(px(14.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(PRIMARY_TEXT))
                        .child("Open recovery file")
                        .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                            this.start_over_recovery(cx);
                        })),
                );
        }
        let busy = self.recover.busy;
        let error = self.recover.error.clone();
        let new_password = self.text_of(cx, FieldId::RecoverNewPassword);
        let confirm = self.text_of(cx, FieldId::RecoverConfirmPassword);
        let can_submit = new_password.chars().count() >= 8 && new_password == confirm && !busy;
        let vault_name = self
            .services
            .local
            .display_vault_name(vault_id.as_deref(), None);

        let mut root = div()
            .flex()
            .flex_col()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .bg(rgb(GROUND))
            .px(px(24.))
            .py(px(40.))
            .child(
                div()
                    .w(px(48.))
                    .h(px(48.))
                    .rounded(px(24.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(CARD))
                    .flex()
                    .items_center()
                    .justify_center()
                    .mb(px(16.))
                    .child(widgets::icon("key-round", 22., 0x7FD1A6)),
            )
            .child(
                div()
                    .mb(px(8.))
                    .text_size(px(20.))
                    .font_weight(FontWeight::BOLD)
                    .line_height(px(28.))
                    .text_color(rgb(PRIMARY_TEXT))
                    .child("Choose a new master password"),
            )
            .child(
                div()
                    .mb(px(24.))
                    .max_w(px(448.))
                    .text_center()
                    .text_size(px(14.))
                    .line_height(px(20.))
                    .text_color(rgb(MUTED_TEXT))
                    .child(format!(
                        "Step 2 of 2 — your recovery file is verified. {vault_name}"
                    )),
            )
            .child(
                div()
                    .w_full()
                    .max_w(px(448.))
                    .mb(px(12.))
                    .child(self.input_view(cx, FieldId::RecoverNewPassword)),
            )
            .child(
                div()
                    .w_full()
                    .max_w(px(448.))
                    .mb(px(16.))
                    .child(self.input_view(cx, FieldId::RecoverConfirmPassword)),
            )
            .child(
                div()
                    .id("recover-submit")
                    .w_full()
                    .max_w(px(448.))
                    .rounded(px(8.))
                    .bg(rgb(if can_submit { ACCENT_LINE } else { SURFACE }))
                    .py(px(12.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(if can_submit {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(rgb(if can_submit { PRIMARY_TEXT } else { MUTED_TEXT }))
                            .child(if busy {
                                "Recovering…"
                            } else {
                                "Recover this vault"
                            }),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        if can_submit {
                            this.submit_recover_password(cx);
                        }
                    })),
            );
        if let Some(err) = error {
            root = root.child(
                div()
                    .mt(px(12.))
                    .max_w(px(448.))
                    .text_center()
                    .text_size(px(14.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        root.child(
            div()
                .id("recover-start-over")
                .mt(px(24.))
                .w_full()
                .max_w(px(448.))
                .py(px(8.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .text_size(px(12.))
                .text_color(rgb(MUTED_TEXT))
                .hover(|s| s.text_color(rgb(PRIMARY_TEXT)))
                .child("Start over")
                .on_click(cx.listener(|this, _: &gpui::ClickEvent, _window, cx| {
                    this.start_over_recovery(cx);
                })),
        )
    }

    pub(crate) fn start_over_recovery(&mut self, cx: &mut Context<Self>) {
        self.recover.pending = None;
        self.recover.ready = false;
        self.recover.error = None;
        self.recover.chosen_file = None;
        self.clear_input(cx, FieldId::RecoverNewPassword);
        self.clear_input(cx, FieldId::RecoverConfirmPassword);
        self.navigate(Route::Recover, cx);
    }

    // ================= Vault chooser =================

    pub(crate) fn open_chooser(&mut self, pending_state: Option<String>, cx: &mut Context<Self>) {
        self.chooser = crate::app::ChooserState {
            pending_state,
            ..Default::default()
        };
        self.navigate(Route::VaultChooser, cx);
    }

    pub(crate) fn enter_chooser(&mut self, cx: &mut Context<Self>) {
        let pending_state = self.chooser.pending_state.clone();
        let has_session = self.session.is_some();
        if !has_session && pending_state.is_none() {
            self.navigate(Route::Landing, cx);
            return;
        }
        self.clear_input(cx, FieldId::ChooserSwitchPassword);
        self.clear_input(cx, FieldId::ChooserImportPassword);
        self.chooser.loaded = true;
        self.chooser.vaults = None;
        self.chooser.cloud_providers = None;
        self.chooser.cloud_vaults = None;
        self.chooser.cloud_vaults_loading = true;
        self.chooser.cloud_connected = false;
        let services = self.services.clone();
        let session_present = has_session;
        let pending_clone = pending_state.clone();
        self.spawn_job(
            cx,
            move || {
                let vaults = if session_present {
                    Some(services.api.list_vaults().map_err(|e| e.message))
                } else {
                    None
                };
                let providers = services
                    .api
                    .list_cloud_providers()
                    .map_err(|e| e.message)
                    .unwrap_or_default();
                let (cloud_connected, cloud_vaults) = match &pending_clone {
                    Some(state) => (
                        false,
                        Some(
                            services
                                .api
                                .list_cloud_vaults_pending(state)
                                .map_err(|e| e.message),
                        ),
                    ),
                    None => {
                        if session_present {
                            match services.api.get_cloud_status() {
                                Ok(status) if status.connected => (
                                    true,
                                    Some(services.api.list_cloud_vaults().map_err(|e| e.message)),
                                ),
                                Ok(_) => (false, Some(Ok(Vec::new()))),
                                Err(e) => (false, Some(Err(e.message))),
                            }
                        } else {
                            (false, Some(Ok(Vec::new())))
                        }
                    }
                };
                (vaults, providers, cloud_connected, cloud_vaults)
            },
            move |app, cx, (vaults, providers, cloud_connected, cloud_vaults)| {
                if app.route != Route::VaultChooser {
                    return;
                }
                app.chooser.vaults = vaults;
                app.chooser.cloud_providers = Some(providers);
                app.chooser.cloud_connected = cloud_connected;
                app.chooser.cloud_vaults_loading = false;
                app.chooser.cloud_vaults = cloud_vaults;
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn render_chooser(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let providers = self.chooser.cloud_providers.clone();
        let cloud_configured = providers.as_ref().map(|p| !p.is_empty()).unwrap_or(true);
        let cloud_vaults = self.chooser.cloud_vaults.clone();
        let cloud_loading = self.chooser.cloud_vaults_loading;
        let cloud_error = self.chooser.cloud_error.clone();
        let vaults = self.chooser.vaults.clone();
        let session = self.session.clone();
        let switch_error = self.chooser.switch_error.clone();
        let switching = self.chooser.switching;
        let import_error = self.chooser.import_error.clone();
        let importing = self.chooser.importing;
        let import_target = self.chooser.import_target.clone();
        let switch_target = self.chooser.switch_target.clone();

        let drive_vaults: Vec<crate::api::VaultDescriptor> = cloud_vaults
            .as_ref()
            .and_then(|r| r.clone().ok())
            .unwrap_or_default();
        let drive_count = drive_vaults.len();
        let local_list: Vec<crate::api::VaultSummary> = vaults
            .as_ref()
            .and_then(|r| r.clone().ok())
            .unwrap_or_default();
        let local_count = local_list.len();
        let loading = session.is_some() && vaults.is_none();
        let list_error = vaults.as_ref().and_then(|r| r.clone().err());

        let local_labels: std::collections::HashMap<String, String> = local_list
            .iter()
            .map(|v| {
                (
                    v.vault_id.clone(),
                    self.services
                        .local
                        .display_vault_name(Some(&v.vault_id), None),
                )
            })
            .collect();
        let mut name_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for label in local_labels.values() {
            *name_counts.entry(label.clone()).or_insert(0) += 1;
        }

        // Header
        let mut root = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(GROUND))
            .px(px(24.))
            .py(px(32.))
            .items_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(880.))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(12.))
                            .child(
                                div()
                                    .id("chooser-back")
                                    .w(px(32.))
                                    .h(px(32.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(SURFACE2)))
                                    .child(widgets::icon("arrow-left", 24., 0xE5E7EB))
                                    .on_click(cx.listener(
                                        |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.navigate(Route::Landing, cx);
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(24.))
                                    .font_weight(FontWeight::BOLD)
                                    .line_height(px(32.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .child("Choose a vault"),
                            ),
                    )
                    .child(
                        div()
                            .mb(px(24.))
                            .ml(px(44.))
                            .mt(px(8.))
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child(format!(
                                "{drive_count} from Drive · {local_count} on this device"
                            )),
                    ),
            );

        // Google Drive panel
        let mut drive_panel = div()
            .w_full()
            .max_w(px(880.))
            .mb(px(24.))
            .rounded(px(12.))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(PANEL))
            .p(px(20.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .child(widgets::google_drive_icon(20., 19.))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(PRIMARY_TEXT))
                            .child("Google Drive vaults"),
                    ),
            );
        if !cloud_configured {
            drive_panel = drive_panel.child(
                div()
                    .mt(px(8.))
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Not configured – see .env.example"),
            );
        }
        if let Some(err) = cloud_error {
            drive_panel = drive_panel.child(
                div()
                    .mt(px(12.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(widgets::RED_800))
                    .bg(widgets::alpha(widgets::RED_900, 0x33))
                    .p(px(12.))
                    .text_size(px(12.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        if let Some(Err(err)) = cloud_vaults.clone() {
            drive_panel = drive_panel.child(
                div()
                    .mt(px(12.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(widgets::RED_800))
                    .bg(widgets::alpha(widgets::RED_900, 0x33))
                    .p(px(12.))
                    .text_size(px(12.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        }
        let mut drive_children: Vec<gpui::AnyElement> = Vec::new();
        if cloud_loading {
            drive_children.push(
                div()
                    .text_size(px(13.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("Loading…")
                    .into_any_element(),
            );
        } else if !drive_vaults.is_empty() {
            for gv in drive_vaults.clone() {
                let vault_id = gv.vault_id.clone();
                let label = self
                    .services
                    .local
                    .display_vault_name(Some(&vault_id), None);
                let meta = format!(
                    "{} • {} • Rev {}",
                    gv.modified_time
                        .as_deref()
                        .map(flows::format_date)
                        .unwrap_or_default(),
                    gv.size
                        .as_deref()
                        .map(|s| format!("{s} bytes"))
                        .unwrap_or_default(),
                    gv.head_revision_id
                        .as_deref()
                        .or(gv.version.as_deref())
                        .unwrap_or("")
                        .chars()
                        .take(8)
                        .collect::<String>()
                );
                let target = gv.clone();
                drive_children.push(
                    div()
                        .id(SharedString::from(format!("chooser-drive-{}", gv.file_id)))
                        .mb(px(8.))
                        .w_full()
                        .rounded(px(10.))
                        .border_1()
                        .border_color(rgb(BORDER_STRONG))
                        .bg(rgb(CARD))
                        .p(px(16.))
                        .cursor_pointer()
                        .hover(|s| s.border_color(rgb(ACCENT_LINE)))
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(label),
                        )
                        .child(
                            div()
                                .mt(px(4.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child(meta),
                        )
                        .child(
                            div()
                                .mt(px(6.))
                                .text_size(px(12.))
                                .text_color(rgb(ACCENT_TEXT))
                                .child("Tap to download & enter master password to import"),
                        )
                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                            this.chooser.import_target = Some(target.clone());
                            this.chooser.import_error = None;
                            this.clear_input(cx, FieldId::ChooserImportPassword);
                            cx.notify();
                        }))
                        .into_any_element(),
                );
            }
        } else {
            drive_children.push(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("No Voult vaults found in this Google account.")
                    .into_any_element(),
            );
        }
        drive_panel = drive_panel.child(div().mt(px(14.)).children(drive_children));
        root = root.child(drive_panel);

        // Local vaults
        if loading {
            root = root.child(
                div()
                    .w_full()
                    .max_w(px(880.))
                    .py(px(48.))
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .mt(px(8.))
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Loading vaults…"),
                    ),
            );
        } else if let Some(err) = list_error {
            root = root.child(
                div()
                    .w_full()
                    .max_w(px(880.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(widgets::RED_800))
                    .bg(widgets::alpha(widgets::RED_900, 0x33))
                    .p(px(16.))
                    .text_size(px(14.))
                    .text_color(rgb(RED_400))
                    .child(err),
            );
        } else if session.is_some() && !local_list.is_empty() {
            let mut list_children: Vec<gpui::AnyElement> = Vec::new();
            list_children.push(
                div()
                    .mb(px(8.))
                    .text_size(px(12.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("EXISTING LOCAL VAULTS")
                    .into_any_element(),
            );
            let current_id = session.as_ref().map(|s| s.vault_id.clone());
            for v in local_list.clone() {
                let is_current = current_id.as_deref() == Some(v.vault_id.as_str());
                let label = local_labels.get(&v.vault_id).cloned().unwrap_or_else(|| {
                    self.services
                        .local
                        .display_vault_name(Some(&v.vault_id), None)
                });
                let show_id = !self.services.local.has_known_vault_name(&v.vault_id)
                    || name_counts.get(&label).copied().unwrap_or(0) > 1;
                let date = flows::format_date(&v.created_at);
                let target = v.clone();
                list_children.push(
                    div()
                        .id(SharedString::from(format!("chooser-local-{}", v.vault_id)))
                        .mb(px(12.))
                        .w_full()
                        .rounded(px(8.))
                        .border_1()
                        .border_color(rgb(if is_current { ACCENT_LINE } else { BORDER }))
                        .bg(rgb(CARD))
                        .p(px(16.))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(SURFACE2)))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_start()
                                .justify_between()
                                .child(
                                    div()
                                        .flex_1()
                                        .child(
                                            div()
                                                .text_size(px(14.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(PRIMARY_TEXT))
                                                .child(label),
                                        )
                                        .child(if show_id {
                                            div()
                                                .mt(px(4.))
                                                .text_size(px(12.))
                                                .text_color(rgb(MUTED_TEXT))
                                                .child(format!(
                                                    "ID: {}…",
                                                    v.vault_id.chars().take(12).collect::<String>()
                                                ))
                                                .into_any_element()
                                        } else {
                                            div().into_any_element()
                                        })
                                        .child(
                                            div()
                                                .mt(px(4.))
                                                .text_size(px(12.))
                                                .text_color(rgb(MUTED_TEXT))
                                                .child(format!("Version {} • {}", v.version, date)),
                                        ),
                                )
                                .child(
                                    div()
                                        .px(px(8.))
                                        .py(px(4.))
                                        .rounded(px(4.))
                                        .bg(rgb(if is_current { ACCENT_LINE } else { SURFACE }))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .text_color(rgb(if is_current {
                                                    PRIMARY_TEXT
                                                } else {
                                                    MUTED_TEXT
                                                }))
                                                .child(if is_current { "Active" } else { "Open" }),
                                        ),
                                ),
                        )
                        .child(if is_current {
                            div()
                                .mt(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(ACCENT_TEXT))
                                .child("Currently unlocked")
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                            this.chooser_click_vault(target.clone(), cx);
                        }))
                        .into_any_element(),
                );
            }
            root = root.child(
                div()
                    .id("chooser-local-list")
                    .w_full()
                    .max_w(px(880.))
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scroll()
                    .children(list_children),
            );
        } else if session.is_some() {
            root = root.child(
                div()
                    .w_full()
                    .max_w(px(880.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(CARD))
                    .p(px(24.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .text_center()
                            .text_size(px(14.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("No vaults on this device yet."),
                    )
                    .child(
                        div()
                            .mt(px(8.))
                            .text_center()
                            .text_size(px(12.))
                            .text_color(rgb(MUTED_TEXT))
                            .child("Create your first vault to start saving logins."),
                    ),
            );
        }

        // Switch warning modal
        if let Some(target) = switch_target {
            let label = self
                .services
                .local
                .display_vault_name(Some(&target.vault_id), None);
            let has_password = !self.text_of(cx, FieldId::ChooserSwitchPassword).is_empty();
            root = root.child(
                widgets::modal_backdrop().child(
                    div()
                        .flex()
                        .flex_col()
                        .w_full()
                        .max_w(px(448.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .bg(rgb(CARD))
                        .p(px(24.))
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(18.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Switch vault?"),
                        )
                        .child(
                            div()
                                .mb(px(4.))
                                .text_size(px(14.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Vault B will be opened separately from your current vault."),
                        )
                        .child(
                            div()
                                .mb(px(16.))
                                .text_size(px(14.))
                                .line_height(px(20.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Current vault's data remains on its own database. Pending intents stay durable on the previous vault's file."),
                        )
                        .child(
                            div()
                                .mb(px(16.))
                                .rounded(px(8.))
                                .bg(rgb(SURFACE))
                                .p(px(12.))
                                .text_size(px(14.))
                                .text_color(rgb(PRIMARY_TEXT))
                                .child(format!("Target: {label}")),
                        )
                        .child(
                            div()
                                .mb(px(12.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("If the vault is password-protected and device unlock fails, enter its master password."),
                        )
                        .child(
                            div()
                                .mb(px(12.))
                                .child(self.input_view(cx, FieldId::ChooserSwitchPassword)),
                        )
                        .child(if let Some(err) = switch_error.clone() {
                            div()
                                .mb(px(12.))
                                .text_size(px(14.))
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
                                .gap(px(12.))
                                .child(
                                    div()
                                        .id("chooser-switch-cancel")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .hover(|s| s.bg(rgb(SURFACE2)))
                                        .child("Cancel")
                                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                            if !this.chooser.switching {
                                                this.chooser.switch_target = None;
                                                this.chooser.switch_error = None;
                                                cx.notify();
                                            }
                                        })),
                                )
                                .child(
                                    div()
                                        .id("chooser-switch-confirm")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(BORDER_STRONG))
                                        .bg(rgb(SURFACE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child(if switching { "Switching…" } else { "Switch vault" })
                                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                            if !this.chooser.switching && has_password {
                                                this.submit_switch_vault(cx);
                                            }
                                        })),
                                ),
                        ),
                ),
            );
        }

        // Google import modal
        if let Some(target) = import_target {
            let label = self
                .services
                .local
                .display_vault_name(Some(&target.vault_id), None);
            let has_password = !self.text_of(cx, FieldId::ChooserImportPassword).is_empty();
            root = root.child(
                widgets::modal_backdrop().child(
                    div()
                        .flex()
                        .flex_col()
                        .w_full()
                        .max_w(px(448.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .bg(rgb(CARD))
                        .p(px(24.))
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(18.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(PRIMARY_TEXT))
                                .child("Import from Google Drive?"),
                        )
                        .child(
                            div()
                                .mb(px(4.))
                                .text_size(px(14.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("This will download the encrypted vault and create a local copy."),
                        )
                        .child(
                            div()
                                .mb(px(12.))
                                .rounded(px(8.))
                                .bg(rgb(SURFACE))
                                .p(px(12.))
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child(label),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .child(format!(
                                            "File {}… • {}",
                                            target.file_id.chars().take(12).collect::<String>(),
                                            target.name
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .mb(px(8.))
                                .text_size(px(12.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Master password for this vault"),
                        )
                        .child(
                            div()
                                .mb(px(12.))
                                .child(self.input_view(cx, FieldId::ChooserImportPassword)),
                        )
                        .child(
                            div()
                                .mb(px(12.))
                                .text_size(px(12.))
                                .line_height(px(16.))
                                .text_color(rgb(MUTED_TEXT))
                                .child("Password is never sent to server or Google – unwrapping happens locally. Wrong password fails closed, existing vault untouched."),
                        )
                        .child(if let Some(err) = import_error.clone() {
                            div()
                                .mb(px(12.))
                                .text_size(px(14.))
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
                                .gap(px(12.))
                                .child(
                                    div()
                                        .id("chooser-import-cancel")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_size(px(14.))
                                        .text_color(rgb(MUTED_TEXT))
                                        .hover(|s| s.bg(rgb(SURFACE2)))
                                        .child("Cancel")
                                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                            if !this.chooser.importing {
                                                this.chooser.import_target = None;
                                                this.chooser.import_error = None;
                                                cx.notify();
                                            }
                                        })),
                                )
                                .child(
                                    div()
                                        .id("chooser-import-confirm")
                                        .px(px(16.))
                                        .py(px(8.))
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(BORDER_STRONG))
                                        .bg(rgb(SURFACE))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgb(PRIMARY_TEXT))
                                        .child(if importing { "Importing…" } else { "Import & open" })
                                        .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                                            if !this.chooser.importing && has_password {
                                                this.submit_import_vault(cx);
                                            }
                                        })),
                                ),
                        ),
                ),
            );
        }

        root
    }

    fn chooser_click_vault(&mut self, target: crate::api::VaultSummary, cx: &mut Context<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        if session.vault_id == target.vault_id {
            if self.vault.is_unlocked() {
                self.navigate(Route::Home, cx);
            } else {
                self.navigate(Route::Lock, cx);
            }
            return;
        }
        self.chooser.switch_target = Some(target);
        self.chooser.switch_error = None;
        self.clear_input(cx, FieldId::ChooserSwitchPassword);
        self.focus_later(FieldId::ChooserSwitchPassword);
        cx.notify();
    }

    fn submit_switch_vault(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.chooser.switch_target.clone() else {
            return;
        };
        let password = self.text_of(cx, FieldId::ChooserSwitchPassword);
        if password.is_empty() {
            return;
        }
        self.chooser.switching = true;
        self.chooser.switch_error = None;
        let epoch = self.capture_epoch();
        let previous_vault_id = self.vault.vault_id().map(|s| s.to_string());
        let services = self.services.clone();
        let vault_id = target.vault_id.clone();
        self.spawn_job(
            cx,
            move || flows::password_login_flow(&services, &vault_id, &password),
            move |app, cx, result| {
                app.chooser.switching = false;
                match result {
                    Ok(opened) => {
                        if !app.epoch_still_current(epoch) {
                            return;
                        }
                        let unlocked = UnlockedSession {
                            session: opened.session.clone(),
                            vault_key: opened.vault_key,
                            decrypted_vault: opened.decrypted_vault.clone(),
                            version: opened.version,
                            lock_epoch: opened.lock_epoch,
                        };
                        app.commit_unlocked_session(unlocked);
                        let _ =
                            store::upsert_vault_version(&opened.session.vault_id, opened.version);
                        app.chooser.switch_target = None;
                        let _ = previous_vault_id;
                        app.navigate(Route::Home, cx);
                    }
                    Err(e) => {
                        app.chooser.switch_error = Some(e.message);
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    fn submit_import_vault(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.chooser.import_target.clone() else {
            return;
        };
        let password = self.text_of(cx, FieldId::ChooserImportPassword);
        if password.is_empty() {
            self.chooser.import_error = Some("Master password required".to_string());
            cx.notify();
            return;
        }
        let pending_state = self.chooser.pending_state.clone();
        let pending_state_for_job = pending_state.clone();
        let epoch = self.capture_epoch();
        let services = self.services.clone();
        let vault_id = target.vault_id.clone();
        let file_id = target.file_id.clone();
        self.chooser.importing = true;
        self.chooser.import_error = None;
        self.spawn_job(
            cx,
            move || {
                let opened = flows::import_vault_from_cloud(
                    &services,
                    &vault_id,
                    Some(&file_id),
                    &password,
                    pending_state_for_job.as_deref(),
                )?;
                let mut link_error = None;
                let mut binding_error = None;
                if let Some(state) = pending_state_for_job.as_deref() {
                    if let Err(e) = services.api.link_pending_cloud_token(state) {
                        link_error = Some(e.message);
                    }
                    if let Err(e) =
                        services
                            .api
                            .persist_cloud_binding(&vault_id, "google_drive", Some(&file_id))
                    {
                        binding_error = Some(e.message);
                    }
                }
                Ok::<_, flows::FlowError>((opened, link_error, binding_error))
            },
            move |app, cx, result| {
                app.chooser.importing = false;
                match result {
                    Ok((opened, link_error, binding_error)) => {
                        if !app.epoch_still_current(epoch) {
                            return;
                        }
                        if let Some(e) = link_error {
                            eprintln!("[voult] Failed to link pending cloud token: {e}");
                        }
                        if let Some(e) = binding_error {
                            eprintln!("[voult] Failed to persist cloud binding after import: {e}");
                        }
                        let unlocked = UnlockedSession {
                            session: opened.session.clone(),
                            vault_key: opened.vault_key,
                            decrypted_vault: opened.decrypted_vault.clone(),
                            version: opened.version,
                            lock_epoch: opened.lock_epoch,
                        };
                        app.commit_unlocked_session(unlocked);
                        let _ = store::upsert_vault_version(&opened.session.vault_id, opened.version);
                        app.chooser.import_target = None;
                        app.navigate(Route::Home, cx);
                    }
                    Err(e) => {
                        let msg = if e.message.contains("Incorrect") {
                            if pending_state.is_some() {
                                "Incorrect master password or vault not found – existing vault untouched.".to_string()
                            } else {
                                "Incorrect master password – existing vault untouched. No vault found hint not revealed.".to_string()
                            }
                        } else {
                            e.message
                        };
                        app.chooser.import_error = Some(msg);
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }
}
