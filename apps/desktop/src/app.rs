//! Root GPUI application state, lifecycle, bootstrap, lock/session rules and
//! background job plumbing.

use crate::api::{
    CloudBinding, CloudCredential, CloudProviderInfo, SaltResponse, VaultDescriptor, VaultSummary,
};
use crate::assets::Assets;
use crate::flows::{
    self, CommittedVault, LockMetadata, PendingRecovery, PendingVaultRegistration, Services,
    SessionInfo, UnlockedSession,
};
use crate::model::{DecryptedVault, Folder};
use crate::store::{self, LocalStore, LockRecord, now_ms};
use crate::widgets::{
    self, ACCENT, FONT_FAMILY, GROUND, HAIRLINE, HAIRLINE_ACCENT, InputEvent, MUTED_TEXT,
    PRIMARY_TEXT, RED_400, SURFACE, SURFACE_HOVER, SURFACE1, SURFACE2, TextInput,
};
use gpui::prelude::*;
use gpui::{
    App, Application, Bounds, Context, Entity, FontWeight, IntoElement, MouseButton, Render,
    SharedString, Subscription, Window, WindowBounds, WindowOptions, div, px, rgb, size,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServerSession {
    Unknown,
    Active,
    Missing,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Availability {
    Unknown,
    Available,
    Unavailable,
}

#[derive(Clone, Debug)]
pub enum VaultState {
    NoVault,
    Locked {
        vault_id: String,
    },
    Unlocked {
        vault_id: String,
        vault_key: [u8; 32],
    },
}

impl VaultState {
    pub fn vault_id(&self) -> Option<&str> {
        match self {
            VaultState::NoVault => None,
            VaultState::Locked { vault_id } => Some(vault_id),
            VaultState::Unlocked { vault_id, .. } => Some(vault_id),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self, VaultState::Unlocked { .. })
    }

    pub fn is_locked(&self) -> bool {
        matches!(self, VaultState::Locked { .. })
    }

    pub fn key(&self) -> Option<[u8; 32]> {
        match self {
            VaultState::Unlocked { vault_key, .. } => Some(*vault_key),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    Boot,
    Landing,
    SignUp,
    CreateVault,
    Lock,
    Recover,
    RecoverPassword,
    VaultChooser,
    Home,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsSection {
    Vault,
    Extension,
    Backup,
    Security,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FieldId {
    SignupPassword,
    SignupConfirm,
    VaultName,
    CreatePassword,
    CreateConfirm,
    LockPassword,
    RecoverNewPassword,
    RecoverConfirmPassword,
    ChooserSwitchPassword,
    ChooserImportPassword,
    Search,
    AddSite,
    AddUsername,
    AddPassword,
    EditSite,
    EditUsername,
    EditPassword,
    AddSsoGoogle,
    AddSsoGithub,
    AddSsoApple,
    AddSsoMicrosoft,
    AddSsoCustom,
    EditSsoGoogle,
    EditSsoGithub,
    EditSsoApple,
    EditSsoMicrosoft,
    EditSsoCustom,
    FolderName,
    FolderRename,
    SettingsVaultName,
    KdfPassword,
    FilePickerPath,
}

impl FieldId {
    pub fn sso(add: bool, idx: usize) -> FieldId {
        match (add, idx) {
            (true, 0) => FieldId::AddSsoGoogle,
            (true, 1) => FieldId::AddSsoGithub,
            (true, 2) => FieldId::AddSsoApple,
            (true, 3) => FieldId::AddSsoMicrosoft,
            (true, _) => FieldId::AddSsoCustom,
            (false, 0) => FieldId::EditSsoGoogle,
            (false, 1) => FieldId::EditSsoGithub,
            (false, 2) => FieldId::EditSsoApple,
            (false, 3) => FieldId::EditSsoMicrosoft,
            (false, _) => FieldId::EditSsoCustom,
        }
    }

    fn config(self) -> (&'static str, bool, bool) {
        // placeholder, masked, plain
        match self {
            FieldId::SignupPassword => ("Master password (≥8 chars)", true, false),
            FieldId::SignupConfirm => ("Confirm password", true, false),
            FieldId::VaultName => ("My Vault", false, false),
            FieldId::CreatePassword => ("Enter master password (≥8 chars)", true, false),
            FieldId::CreateConfirm => ("Confirm master password", true, false),
            FieldId::LockPassword => ("Master password", true, false),
            FieldId::RecoverNewPassword => ("New master password (≥8 chars)", true, false),
            FieldId::RecoverConfirmPassword => ("Confirm new password", true, false),
            FieldId::ChooserSwitchPassword => ("Master password", true, false),
            FieldId::ChooserImportPassword => ("Enter vault master password", true, false),
            FieldId::Search => ("Search in all items...", false, true),
            FieldId::AddSite => ("Site name", false, false),
            FieldId::AddUsername => ("Account at this site (optional if SSO only)", false, false),
            FieldId::AddPassword => ("Password (optional if SSO linked)", true, false),
            FieldId::EditSite => ("Site name", false, false),
            FieldId::EditUsername => ("Account at this site", false, false),
            FieldId::EditPassword => ("Password (empty keeps stored value)", true, false),
            FieldId::AddSsoGoogle | FieldId::EditSsoGoogle => ("you@example.com", false, false),
            FieldId::AddSsoGithub | FieldId::EditSsoGithub => ("username or handle", false, false),
            FieldId::AddSsoApple | FieldId::EditSsoApple => ("you@example.com", false, false),
            FieldId::AddSsoMicrosoft | FieldId::EditSsoMicrosoft => {
                ("you@example.com", false, false)
            }
            FieldId::AddSsoCustom | FieldId::EditSsoCustom => ("username or handle", false, false),
            FieldId::FolderName => ("Folder name", false, false),
            FieldId::FolderRename => ("Folder name", false, false),
            FieldId::SettingsVaultName => ("Vault name", false, false),
            FieldId::KdfPassword => ("Master password", true, false),
            FieldId::FilePickerPath => ("Absolute path to a PDF", false, false),
        }
    }
}

#[derive(Default)]
pub struct LandingState {
    pub providers: Option<Result<Vec<CloudProviderInfo>, String>>,
    pub provider_picker_open: bool,
    pub cloud_loading: bool,
    pub cloud_error: Option<String>,
    pub pending_auth: Option<LandingPendingAuth>,
    pub last_poll_ms: u64,
    pub poll_in_flight: bool,
}

pub struct LandingPendingAuth {
    pub kind: String,
    pub state: String,
    pub attempts: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignupStep {
    Password,
    Name,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CreateMode {
    Signup,
    AddVault,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CreatePhase {
    Idle,
    CreatingLocal,
    ShowingRecoveryKey,
    Authorizing,
    CreatingRemote,
    Verifying,
}

pub struct CreateState {
    pub mode: CreateMode,
    pub step: SignupStep,
    pub error: Option<String>,
    pub submitting: bool,
    pub prepared: Option<PendingVaultRegistration>,
    pub committed: Option<CommittedVault>,
    pub recovery_confirmed: bool,
    pub saved_file_name: Option<String>,
    pub connect_drive: bool,
    pub chosen_provider: Option<String>,
    pub providers: Option<Result<Vec<CloudProviderInfo>, String>>,
    pub cloud_connected: bool,
    pub phase: CreatePhase,
}

impl Default for CreateState {
    fn default() -> Self {
        Self {
            mode: CreateMode::Signup,
            step: SignupStep::Password,
            error: None,
            submitting: false,
            prepared: None,
            committed: None,
            recovery_confirmed: false,
            saved_file_name: None,
            connect_drive: false,
            chosen_provider: None,
            providers: None,
            cloud_connected: false,
            phase: CreatePhase::Idle,
        }
    }
}

#[derive(Default)]
pub struct LockState {
    pub error: Option<String>,
    pub submitting: bool,
    pub device_material: bool,
    pub lock_reason: Option<String>,
}

#[derive(Default)]
pub struct RecoverState {
    pub busy: bool,
    pub error: Option<String>,
    pub chosen_file: Option<String>,
    pub pending: Option<PendingRecovery>,
    pub ready: bool,
    pub back_route: Option<Route>,
}

#[derive(Default)]
pub struct ChooserState {
    pub pending_state: Option<String>,
    pub vaults: Option<Result<Vec<VaultSummary>, String>>,
    pub cloud_providers: Option<Vec<CloudProviderInfo>>,
    pub cloud_connected: bool,
    pub cloud_vaults: Option<Result<Vec<VaultDescriptor>, String>>,
    pub cloud_vaults_loading: bool,
    pub cloud_error: Option<String>,
    pub switch_target: Option<VaultSummary>,
    pub switching: bool,
    pub switch_error: Option<String>,
    pub import_target: Option<VaultDescriptor>,
    pub importing: bool,
    pub import_error: Option<String>,
    pub loaded: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FolderView {
    All,
    Unfiled,
    Folder(String),
}

impl Default for FolderView {
    fn default() -> Self {
        FolderView::All
    }
}

pub struct HomeState {
    pub selected_item_id: Option<String>,
    pub folder_view: FolderView,
    pub icons_hydrated: bool,
    pub favicons: HashMap<String, store::FaviconRecord>,
    pub favicon_paths: HashMap<String, PathBuf>,
    pub show_add_modal: bool,
    pub show_edit_modal: bool,
    pub show_delete_confirm: bool,
    pub new_folder_id: Option<String>,
    pub edit_folder_id: Option<String>,
    pub new_sso: [bool; 5],
    pub new_sso_error: Option<String>,
    pub edit_sso: [bool; 5],
    pub edit_sso_error: Option<String>,
    pub folder_create_open: bool,
    pub folder_create_error: Option<String>,
    pub folder_rename_target: Option<Folder>,
    pub folder_rename_error: Option<String>,
    pub folder_delete_target: Option<Folder>,
    pub folder_delete_error: Option<String>,
    pub folder_menu_target: Option<Folder>,
    pub add_error: Option<String>,
    pub edit_error: Option<String>,
    pub favicon_in_flight: bool,
}

impl Default for HomeState {
    fn default() -> Self {
        Self {
            selected_item_id: None,
            folder_view: FolderView::All,
            icons_hydrated: false,
            favicons: HashMap::new(),
            favicon_paths: HashMap::new(),
            show_add_modal: false,
            show_edit_modal: false,
            show_delete_confirm: false,
            new_folder_id: None,
            edit_folder_id: None,
            new_sso: [false; 5],
            new_sso_error: None,
            edit_sso: [false; 5],
            edit_sso_error: None,
            folder_create_open: false,
            folder_create_error: None,
            folder_rename_target: None,
            folder_rename_error: None,
            folder_delete_target: None,
            folder_delete_error: None,
            folder_menu_target: None,
            add_error: None,
            edit_error: None,
            favicon_in_flight: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryStage {
    Idle,
    Proving,
    Showing(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackupTone {
    Ok,
    Warn,
    Error,
    Neutral,
}

pub struct BackupView {
    pub phase: &'static str,
    pub tone: BackupTone,
    pub headline: String,
    pub detail: String,
    pub action: Option<&'static str>,
}

pub struct SettingsState {
    pub section: SettingsSection,
    pub vault_name_saved_until: Option<u64>,
    pub vault_name_error: Option<String>,
    pub vault_name_busy: bool,
    pub copied_until: Option<u64>,
    pub pair_code: Option<String>,
    pub pair_expires_at_ms: Option<u64>,
    pub pair_error: Option<String>,
    pub pair_generating: bool,
    pub providers: Option<Result<Vec<CloudProviderInfo>, String>>,
    pub credentials: Option<Vec<CloudCredential>>,
    pub binding: Option<CloudBinding>,
    pub binding_loading: bool,
    pub binding_error: bool,
    pub backup_error: Option<String>,
    pub mirror_feedback: Option<(String, BackupTone)>,
    pub busy_kind: Option<String>,
    pub disconnecting: bool,
    pub confirm_disconnect: bool,
    pub confirm_replace: bool,
    pub switched_from: Option<String>,
    pub details_open: bool,
    pub backup_poll_in_flight: bool,
    pub last_backup_poll_ms: u64,
    pub credentials_poll_ms: u64,
    pub local_action_in_flight: bool,
    pub autolock_minutes: u32,
    pub params: Option<Result<SaltResponse, String>>,
    pub recovery_stage: RecoveryStage,
    pub recovery_confirmed: bool,
    pub recovery_file_name: Option<String>,
    pub recovery_saved_name: Option<String>,
    pub recovery_error: Option<String>,
    pub recovery_busy: bool,
    pub kdf_open: bool,
    pub kdf_busy: bool,
    pub kdf_result: Option<String>,
    pub kdf_error: Option<String>,
    pub device_confirm: bool,
    pub device_busy: bool,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            section: SettingsSection::Vault,
            vault_name_saved_until: None,
            vault_name_error: None,
            vault_name_busy: false,
            copied_until: None,
            pair_code: None,
            pair_expires_at_ms: None,
            pair_error: None,
            pair_generating: false,
            providers: None,
            credentials: None,
            binding: None,
            binding_loading: false,
            binding_error: false,
            backup_error: None,
            mirror_feedback: None,
            busy_kind: None,
            disconnecting: false,
            confirm_disconnect: false,
            confirm_replace: false,
            switched_from: None,
            details_open: false,
            backup_poll_in_flight: false,
            last_backup_poll_ms: 0,
            credentials_poll_ms: 0,
            local_action_in_flight: false,
            autolock_minutes: 15,
            params: None,
            recovery_stage: RecoveryStage::Idle,
            recovery_confirmed: false,
            recovery_file_name: None,
            recovery_saved_name: None,
            recovery_error: None,
            recovery_busy: false,
            kdf_open: false,
            kdf_busy: false,
            kdf_result: None,
            kdf_error: None,
            device_confirm: false,
            device_busy: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FilePickerMode {
    Recover,
    RotateRecovery,
}

pub struct FilePickerState {
    pub mode: FilePickerMode,
    pub dir: PathBuf,
    pub entries: Vec<(String, bool)>,
    pub error: Option<String>,
}

pub struct VaultApp {
    pub(crate) services: Services,
    pub(crate) inputs: HashMap<FieldId, Entity<TextInput>>,
    pub(crate) _subscriptions: Vec<Subscription>,
    pub(crate) boot_ready: bool,
    pub(crate) route: Route,
    pub(crate) vault: VaultState,
    pub(crate) server_session: ServerSession,
    pub(crate) availability: Availability,
    pub(crate) selection_epoch: u64,
    pub(crate) session: Option<SessionInfo>,
    pub(crate) decrypted_vault: Option<DecryptedVault>,
    pub(crate) vault_version: Option<i64>,
    pub(crate) lock_epoch: Option<i64>,
    pub(crate) is_syncing: bool,
    pub(crate) sync_in_flight: bool,
    pub(crate) sync_pending: bool,
    pub(crate) lock_metadata: Option<LockMetadata>,
    pub(crate) vault_meta: Option<LockMetadata>,
    pub(crate) last_activity_ms: u64,
    pub(crate) last_activity_persist_ms: u64,
    pub(crate) last_session_check_ms: u64,
    pub(crate) session_check_in_flight: bool,
    pub(crate) landing: LandingState,
    pub(crate) create: CreateState,
    pub(crate) lock: LockState,
    pub(crate) recover: RecoverState,
    pub(crate) chooser: ChooserState,
    pub(crate) home: HomeState,
    pub(crate) settings: SettingsState,
    pub(crate) file_picker: Option<FilePickerState>,
    pub(crate) home_refresh_in_flight: bool,
    pub(crate) pending_focus: Option<FieldId>,
}

pub fn run() {
    // Load `.env` (VOULT_ENV / VOULT_LOG_LEVEL) and install the shared logger
    // before anything logs or the menu-bar server supervisor reads VOULT_ENV.
    crate::env_config::init_logging();

    Application::new().with_assets(Assets).run(|cx: &mut App| {
        // The menu-bar item and server supervisor live for the whole app.
        // Quit from the tray, window close, or Cmd-Q must stop the spawned
        // server, so the shutdown hook is registered at the App level (an
        // entity-scoped `on_app_quit` is dropped when the window is removed).
        let menu_bar = Arc::new(crate::menu_bar::MenuBar::start());
        let menu_bar_on_quit = Arc::clone(&menu_bar);
        cx.on_app_quit(move |_cx| {
            menu_bar_on_quit.shutdown();
            async {}
        })
        .detach();

        // Main-thread watcher: refreshes the tray on macOS, notices a Quit
        // selected on the Linux GTK thread, and quits GPUI when asked. Spawned
        // on the App so it keeps running even if the window is closed first.
        let menu_bar_poll = Arc::clone(&menu_bar);
        let poll_task = cx.spawn(async move |cx| {
            loop {
                cx.background_executor()
                    .timer(crate::menu_bar::POLL_INTERVAL)
                    .await;
                if menu_bar_poll.poll() {
                    menu_bar_poll.shutdown();
                    let _ = cx.update(|cx| cx.quit());
                    break;
                }
            }
        });
        poll_task.detach();

        // Register the bundled Inter font(s).
        let _ = cx.text_system().add_fonts(vec![
            std::borrow::Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Regular.ttf")),
            std::borrow::Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Medium.ttf")),
            std::borrow::Cow::Borrowed(include_bytes!("../assets/fonts/Inter-SemiBold.ttf")),
            std::borrow::Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Bold.ttf")),
        ]);
        cx.bind_keys(widgets::text_input_bindings());

        let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
        let window = cx
            .open_window(
                WindowOptions {
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some("Voult".into()),
                        ..Default::default()
                    }),
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                |window, cx| cx.new(|cx| VaultApp::new(window, cx)),
            )
            .expect("open Voult window");
        let _ = window.update(cx, |app, window, cx| {
            app.start(window, cx);
        });
        cx.activate(true);
    });
}

impl VaultApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let local = LocalStore::open();
        let services = Services::new(local.clone());
        let mut inputs: HashMap<FieldId, Entity<TextInput>> = HashMap::new();
        let mut subscriptions: Vec<Subscription> = Vec::new();

        let all_fields = [
            FieldId::SignupPassword,
            FieldId::SignupConfirm,
            FieldId::VaultName,
            FieldId::CreatePassword,
            FieldId::CreateConfirm,
            FieldId::LockPassword,
            FieldId::RecoverNewPassword,
            FieldId::RecoverConfirmPassword,
            FieldId::ChooserSwitchPassword,
            FieldId::ChooserImportPassword,
            FieldId::Search,
            FieldId::AddSite,
            FieldId::AddUsername,
            FieldId::AddPassword,
            FieldId::EditSite,
            FieldId::EditUsername,
            FieldId::EditPassword,
            FieldId::AddSsoGoogle,
            FieldId::AddSsoGithub,
            FieldId::AddSsoApple,
            FieldId::AddSsoMicrosoft,
            FieldId::AddSsoCustom,
            FieldId::EditSsoGoogle,
            FieldId::EditSsoGithub,
            FieldId::EditSsoApple,
            FieldId::EditSsoMicrosoft,
            FieldId::EditSsoCustom,
            FieldId::FolderName,
            FieldId::FolderRename,
            FieldId::SettingsVaultName,
            FieldId::KdfPassword,
            FieldId::FilePickerPath,
        ];
        for id in all_fields {
            let (placeholder, masked, plain) = id.config();
            let entity = cx.new(|cx| {
                if plain {
                    TextInput::new_plain(cx, placeholder)
                } else {
                    TextInput::new(cx, placeholder, masked)
                }
            });
            let handle = entity.read(cx).focus_handle_of();
            {
                let entity_clone = entity.clone();
                subscriptions.push(cx.subscribe(
                    &entity,
                    move |this, _entity, event: &InputEvent, cx| {
                        this.on_input_event(id, event, cx);
                        entity_clone.update(cx, |_, cx| cx.notify());
                    },
                ));
            }
            {
                let entity_clone = entity.clone();
                subscriptions.push(cx.on_focus(&handle, window, move |this, _window, cx| {
                    this.record_activity();
                    entity_clone.update(cx, |_, cx| cx.notify());
                    cx.notify();
                }));
            }
            {
                let entity_clone = entity.clone();
                subscriptions.push(cx.on_blur(&handle, window, move |_this, _window, cx| {
                    entity_clone.update(cx, |_, cx| cx.notify());
                    cx.notify();
                }));
            }
            inputs.insert(id, entity);
        }

        let autolock = local.web_autolock_minutes();
        let mut settings = SettingsState::default();
        settings.autolock_minutes = autolock;

        Self {
            services,
            inputs,
            _subscriptions: subscriptions,
            boot_ready: false,
            route: Route::Boot,
            vault: VaultState::NoVault,
            server_session: ServerSession::Unknown,
            availability: Availability::Unknown,
            selection_epoch: 0,
            session: None,
            decrypted_vault: None,
            vault_version: None,
            lock_epoch: None,
            is_syncing: false,
            sync_in_flight: false,
            sync_pending: false,
            lock_metadata: None,
            vault_meta: None,
            last_activity_ms: 0,
            last_activity_persist_ms: 0,
            last_session_check_ms: 0,
            session_check_in_flight: false,
            landing: LandingState::default(),
            create: CreateState::default(),
            lock: LockState::default(),
            recover: RecoverState::default(),
            chooser: ChooserState::default(),
            home: HomeState::default(),
            settings,
            file_picker: None,
            home_refresh_in_flight: false,
            pending_focus: None,
        }
    }

    pub(crate) fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Focus/activation events drive check-on-use session sync and activity.
        let activation_sub = cx.observe_window_activation(window, |this, window, cx| {
            if window.is_window_active() {
                this.record_activity();
                this.last_session_check_ms = now_ms();
                this.check_session_async(cx);
            }
        });
        self._subscriptions.push(activation_sub);

        // Bootstrap decides the first painted screen before any route renders.
        let services = self.services.clone();
        let task = cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move { bootstrap_job(services) })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.apply_bootstrap(outcome, cx);
                cx.notify();
            });
        });
        task.detach();

        // One-second ticker: autolock checks, pairing countdown, relay polls.
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let alive = this
                    .update(cx, |app, cx| {
                        app.on_tick(cx);
                        cx.notify();
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        });
        task.detach();
    }

    pub(crate) fn focus_later(&mut self, id: FieldId) {
        self.pending_focus = Some(id);
    }

    // --- Input helpers ----------------------------------------------------

    pub(crate) fn text_of(&self, cx: &App, id: FieldId) -> String {
        self.inputs
            .get(&id)
            .map(|e| e.read(cx).content().to_string())
            .unwrap_or_default()
    }

    pub(crate) fn set_input(
        &mut self,
        cx: &mut Context<Self>,
        id: FieldId,
        text: impl Into<SharedString>,
        select_all: bool,
    ) {
        if let Some(entity) = self.inputs.get(&id).cloned() {
            entity.update(cx, |input, cx| input.set_text(text, select_all, cx));
        }
    }

    pub(crate) fn clear_input(&mut self, cx: &mut Context<Self>, id: FieldId) {
        if let Some(entity) = self.inputs.get(&id).cloned() {
            entity.update(cx, |input, cx| input.clear(cx));
        }
    }

    pub(crate) fn input_view(&self, _cx: &App, id: FieldId) -> Entity<TextInput> {
        self.inputs.get(&id).expect("field exists").clone()
    }

    pub(crate) fn on_input_event(
        &mut self,
        id: FieldId,
        event: &InputEvent,
        cx: &mut Context<Self>,
    ) {
        self.record_activity();
        match event {
            InputEvent::Changed => {
                match id {
                    FieldId::SignupPassword
                    | FieldId::SignupConfirm
                    | FieldId::CreatePassword
                    | FieldId::CreateConfirm => {
                        self.create.error = None;
                    }
                    FieldId::FolderName => self.home.folder_create_error = None,
                    FieldId::FolderRename => self.home.folder_rename_error = None,
                    FieldId::SettingsVaultName => {
                        self.settings.vault_name_error = None;
                        self.settings.vault_name_saved_until = None;
                    }
                    FieldId::KdfPassword => self.settings.kdf_error = None,
                    _ => {}
                }
                cx.notify();
            }
            InputEvent::Submitted => {
                self.on_input_submit(id, cx);
                cx.notify();
            }
        }
    }

    fn on_input_submit(&mut self, id: FieldId, cx: &mut Context<Self>) {
        match id {
            FieldId::LockPassword => self.submit_lock_password(cx),
            FieldId::RecoverConfirmPassword => self.submit_recover_password(cx),
            FieldId::VaultName => self.submit_vault_name(cx),
            FieldId::FolderName => self.submit_create_folder(cx),
            FieldId::FolderRename => self.submit_rename_folder(cx),
            FieldId::SettingsVaultName => self.submit_vault_rename(cx),
            FieldId::KdfPassword => self.submit_kdf_upgrade(cx),
            FieldId::FilePickerPath => self.submit_file_picker_path(cx),
            _ => {}
        }
    }

    // --- Background job plumbing -----------------------------------------

    pub(crate) fn spawn_job<T: Send + 'static>(
        &self,
        cx: &mut Context<Self>,
        job: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut Self, &mut Context<Self>, T) + 'static,
    ) {
        let services = self.services.clone();
        let task = cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { job() }).await;
            let expired = services.api.take_session_expired();
            let _ = this.update(cx, |app, cx| {
                if expired {
                    app.apply_session_lost(cx);
                }
                done(app, cx, result);
                cx.notify();
            });
        });
        task.detach();
    }

    // --- Activity + autolock ---------------------------------------------

    pub(crate) fn record_activity(&mut self) {
        if !self.vault.is_unlocked() {
            return;
        }
        let now = now_ms();
        if now.saturating_sub(self.last_activity_ms) < 1000 {
            return;
        }
        self.last_activity_ms = now;
        if let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) {
            if now.saturating_sub(self.last_activity_persist_ms) >= 10_000 {
                self.last_activity_persist_ms = now;
                self.services.local.persist_last_activity(&vault_id, now);
            }
        }
    }

    pub(crate) fn on_tick(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        // Autolock is evaluated every tick and re-reads the setting, so changes
        // in Settings apply immediately.
        if self.vault.is_unlocked() {
            if let Some(vault_id) = self.vault.vault_id().map(|s| s.to_string()) {
                let minutes = self.services.local.web_autolock_minutes();
                if minutes > 0 {
                    let shared = self
                        .services
                        .local
                        .read_last_activity(&vault_id)
                        .unwrap_or(0);
                    if shared > self.last_activity_ms {
                        self.last_activity_ms = shared;
                    }
                    if self.last_activity_ms == 0 {
                        self.last_activity_ms = now;
                    }
                    if now.saturating_sub(self.last_activity_ms) >= minutes as u64 * 60_000 {
                        self.lock_now("autolock", cx);
                    }
                }
            }
        }

        // Check-on-use session sync, plus a slow background convergence tick so
        // a peer lock observed while the window was focused still lands.
        if self.session.is_some() && now.saturating_sub(self.last_session_check_ms) >= 15_000 {
            self.last_session_check_ms = now;
            self.check_session_async(cx);
        }

        // Landing: poll pending cloud vaults while waiting for browser OAuth.
        if self.route == Route::Landing && self.landing.pending_auth.is_some() {
            let due = now.saturating_sub(self.landing.last_poll_ms) >= 2000;
            if due && !self.landing.poll_in_flight {
                self.landing.last_poll_ms = now;
                self.poll_landing_auth(cx);
            }
        }

        // Settings → Backup adaptive polling.
        if self.route == Route::Settings && self.settings.section == SettingsSection::Backup {
            let interval =
                if self.settings.local_action_in_flight || self.settings.busy_kind.is_some() {
                    750
                } else if self
                    .settings
                    .binding
                    .as_ref()
                    .map(is_backup_in_flight)
                    .unwrap_or(false)
                {
                    1000
                } else {
                    15_000
                };
            if now.saturating_sub(self.settings.last_backup_poll_ms) >= interval
                && !self.settings.backup_poll_in_flight
            {
                self.settings.last_backup_poll_ms = now;
                self.refresh_backup_data(cx);
            }
        }
    }

    // --- Core state transitions ------------------------------------------

    pub(crate) fn capture_epoch(&self) -> u64 {
        self.selection_epoch
    }

    pub(crate) fn epoch_still_current(&self, epoch: u64) -> bool {
        self.selection_epoch == epoch
    }

    pub(crate) fn select_vault_session(
        &mut self,
        session: SessionInfo,
        server_session: ServerSession,
    ) {
        self.services
            .local
            .persist_selected_vault_id(&session.vault_id);
        let same = self
            .vault
            .vault_id()
            .map(|id| id == session.vault_id)
            .unwrap_or(false);
        if !same {
            self.selection_epoch += 1;
        }
        self.vault = VaultState::Locked {
            vault_id: session.vault_id.clone(),
        };
        self.session = Some(session);
        self.server_session = server_session;
        self.availability = Availability::Available;
        self.vault_meta = None;
    }

    /// Installs a vault key against the current selection (caller already
    /// selected the session). Clears the durable lock record and starts the
    /// idle window from now.
    pub(crate) fn commit_unlock(&mut self, vault_key: [u8; 32]) {
        let Some(session) = self.session.clone() else {
            return;
        };
        self.services.local.clear_lock_record();
        let now = now_ms();
        self.services
            .local
            .persist_last_activity(&session.vault_id, now);
        self.last_activity_ms = now;
        self.last_activity_persist_ms = now;
        self.vault = VaultState::Unlocked {
            vault_id: session.vault_id,
            vault_key,
        };
        self.lock_metadata = None;
    }

    pub(crate) fn commit_unlocked_session(&mut self, unlocked: UnlockedSession) {
        // Same atomic shape as web's switchVaultOpen/commitVaultUnlock path.
        let requested_id = unlocked.session.vault_id.clone();
        let prev = self.vault.vault_id().map(|s| s.to_string());
        self.services.local.persist_selected_vault_id(&requested_id);
        if prev.as_deref() != Some(requested_id.as_str()) {
            self.selection_epoch += 1;
        }
        self.services
            .local
            .cache_vault_name(&requested_id, &unlocked.decrypted_vault.name);
        let now = now_ms();
        self.services
            .local
            .persist_last_activity(&requested_id, now);
        self.last_activity_ms = now;
        self.last_activity_persist_ms = now;
        self.services.local.clear_lock_record();
        self.vault = VaultState::Unlocked {
            vault_id: requested_id.clone(),
            vault_key: unlocked.vault_key,
        };
        self.session = Some(unlocked.session);
        self.decrypted_vault = Some(unlocked.decrypted_vault);
        self.vault_version = Some(unlocked.version);
        self.lock_epoch = Some(unlocked.lock_epoch);
        self.server_session = ServerSession::Active;
        self.availability = Availability::Available;
        self.lock_metadata = None;
        self.vault_meta = None;
        let _ = store::init_vault_db(&requested_id);
        let _ = store::upsert_vault_id_state(&requested_id);
    }

    pub(crate) fn commit_password_unlock(&mut self, unlocked: flows::PasswordUnlock, epoch: u64) {
        if !self.epoch_still_current(epoch) {
            return;
        }
        let Some(current_id) = self.vault.vault_id().map(|s| s.to_string()) else {
            return;
        };
        if unlocked.session.vault_id != current_id {
            return;
        }
        let requested = unlocked.session.vault_id.clone();
        self.services.local.persist_selected_vault_id(&requested);
        if self.vault.vault_id() != Some(requested.as_str()) {
            self.selection_epoch += 1;
        }
        self.services.local.cache_vault_name(
            &requested,
            unlocked
                .decrypted_vault
                .as_ref()
                .map(|d| d.name.as_str())
                .unwrap_or(""),
        );
        self.services.local.clear_lock_record();
        let now = now_ms();
        self.services.local.persist_last_activity(&requested, now);
        self.last_activity_ms = now;
        self.last_activity_persist_ms = now;
        self.vault = VaultState::Unlocked {
            vault_id: requested.clone(),
            vault_key: unlocked.vault_key,
        };
        self.session = Some(unlocked.session);
        self.server_session = ServerSession::Active;
        self.availability = Availability::Available;
        if let Some(doc) = unlocked.decrypted_vault {
            self.services.local.cache_vault_name(&requested, &doc.name);
            self.decrypted_vault = Some(doc);
        }
        if let Some(version) = unlocked.version {
            self.vault_version = Some(version);
        }
        if let Some(epoch) = unlocked.lock_epoch {
            self.lock_epoch = Some(epoch);
        }
        self.vault_meta = Some(unlocked.lock_metadata.clone());
        self.lock_metadata = None;
        let _ = store::init_vault_db(&requested);
        let _ = store::upsert_vault_id_state(&requested);
    }

    pub(crate) fn apply_session_lost(&mut self, cx: &mut Context<Self>) {
        match &self.vault {
            VaultState::NoVault => return,
            VaultState::Unlocked { .. } => {
                // Local secrets are not server state: keep key + plaintext, only
                // mark the cookie missing so sync/cloud pause.
                self.server_session = ServerSession::Missing;
                let unlocked = self.vault.is_unlocked();
                if !unlocked {
                    self.session = None;
                    self.decrypted_vault = None;
                    self.vault_version = None;
                    self.lock_metadata = None;
                }
            }
            VaultState::Locked { .. } => {
                self.session = None;
                self.decrypted_vault = None;
                self.vault_version = None;
                self.lock_metadata = None;
                self.server_session = ServerSession::Missing;
                if self.route != Route::Lock
                    && self.route != Route::Recover
                    && self.route != Route::RecoverPassword
                {
                    self.navigate(Route::Lock, cx);
                }
            }
        }
        eprintln!(
            "[voult] Server session expired; {}",
            if self.vault.is_unlocked() {
                "vault stays unlocked, server features paused"
            } else {
                "vault stays selected and locked"
            }
        );
    }

    pub(crate) fn abandon_vault_selection(&mut self, cx: &mut Context<Self>) {
        let abandoned = self.vault.vault_id().map(|s| s.to_string());
        if let Some(id) = &abandoned {
            self.services.local.clear_last_activity(id);
        }
        self.services.local.clear_lock_record();
        self.services.local.clear_selected_vault_id();
        self.selection_epoch += 1;
        self.vault = VaultState::NoVault;
        self.session = None;
        self.decrypted_vault = None;
        self.vault_version = None;
        self.lock_epoch = None;
        self.server_session = ServerSession::Unknown;
        self.availability = Availability::Unknown;
        self.lock_metadata = None;
        self.vault_meta = None;
        self.home = HomeState::default();
        if let Some(id) = abandoned {
            store::forget_vault_favicons(&id);
        }
        eprintln!("[voult] Selected vault abandoned after a server-side vault switch");
        self.navigate(Route::Landing, cx);
    }

    pub(crate) fn mark_server_session_active(&mut self) {
        self.server_session = ServerSession::Active;
        self.availability = Availability::Available;
    }

    pub(crate) fn lock_now(&mut self, reason: &str, cx: &mut Context<Self>) {
        let Some(session) = self.session.clone() else {
            return;
        };
        if !self.vault.is_unlocked() {
            return;
        }
        let vault_id = session.vault_id.clone();
        let metadata = self.vault_meta.clone();
        // Durable lock record + local wipe before any network.
        let _ = reason;
        self.services.local.persist_lock_record(LockRecord {
            vault_id: vault_id.clone(),
            reason: match reason {
                "autolock" => "autolock".to_string(),
                "peer" => "peer".to_string(),
                _ => "manual".to_string(),
            },
            locked_at: now_ms(),
        });
        self.decrypted_vault = None;
        self.vault = VaultState::Locked {
            vault_id: vault_id.clone(),
        };
        self.lock_metadata = metadata.clone();
        self.vault_meta = None;
        self.is_syncing = false;
        self.sync_in_flight = false;
        self.sync_pending = false;
        self.navigate(Route::Lock, cx);

        if metadata.is_none() && self.server_session == ServerSession::Active {
            // Capture the password-wrapped envelope via the still-live session
            // so the next password unlock is a purely local unwrap.
            let services = self.services.clone();
            let vid = vault_id.clone();
            let vid_for_done = vault_id.clone();
            self.spawn_job(
                cx,
                move || capture_lock_metadata_job(services, vid),
                move |app, _cx, meta| {
                    if let Some(meta) = meta {
                        if app.vault.is_locked()
                            && app.vault.vault_id() == Some(vid_for_done.as_str())
                        {
                            app.lock_metadata = Some(meta);
                        }
                    }
                },
            );
        }

        if reason == "manual" {
            let services = self.services.clone();
            let vid = vault_id.clone();
            self.spawn_job(
                cx,
                move || services.api.post_lock().map(|r| r.lock_epoch),
                move |app, _cx, result| match result {
                    Ok(epoch) => {
                        if app.session.as_ref().map(|s| s.vault_id.as_str()) == Some(vid.as_str()) {
                            app.lock_epoch = Some(epoch);
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "[voult] Failed to publish lock, locked locally only: {}",
                            e.message
                        );
                    }
                },
            );
        }
        eprintln!(
            "[voult] {}",
            if reason == "autolock" {
                "Vault auto-locked after inactivity"
            } else {
                "Vault locked manually"
            }
        );
    }

    pub(crate) fn check_session_async(&mut self, cx: &mut Context<Self>) {
        if self.session.is_none() || self.session_check_in_flight {
            return;
        }
        self.session_check_in_flight = true;
        let services = self.services.clone();
        self.spawn_job(
            cx,
            move || services.api.fetch_session(),
            |app, cx, result| {
                app.session_check_in_flight = false;
                let Some(current_session) = app.session.clone() else {
                    return;
                };
                match result {
                    Ok(remote) => {
                        app.mark_server_session_active();
                        if remote.vault_id != current_session.vault_id {
                            let left_id = current_session.vault_id.clone();
                            app.abandon_vault_selection(cx);
                            eprintln!("[voult] Session switched away from vault {left_id}");
                            return;
                        }
                        let epoch = remote.lock_epoch;
                        match app.lock_epoch {
                            None => app.lock_epoch = Some(epoch),
                            Some(local_epoch) if epoch > local_epoch => {
                                app.lock_epoch = Some(epoch);
                                if app.vault.is_unlocked() {
                                    app.lock_now("peer", cx);
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(e) if e.is_session_required() => {
                        app.apply_session_lost(cx);
                    }
                    Err(e) if e.is_network() => {
                        // A transport error is not evidence about the cookie.
                    }
                    Err(_) => {}
                }
            },
        );
    }

    // --- Sync -------------------------------------------------------------

    pub(crate) fn request_sync(&mut self, cx: &mut Context<Self>) {
        if !self.vault.is_unlocked() {
            eprintln!("[voult] [SyncScheduler] skipping sync: vault is locked");
            return;
        }
        if self.server_session != ServerSession::Active {
            eprintln!("[voult] [SyncScheduler] skipping sync: server session not active");
            return;
        }
        if self.sync_in_flight {
            self.sync_pending = true;
            return;
        }
        let (Some(vault_id), Some(vault_key)) = (
            self.vault.vault_id().map(|s| s.to_string()),
            self.vault.key(),
        ) else {
            return;
        };
        let epoch = self.capture_epoch();
        self.sync_in_flight = true;
        self.is_syncing = true;
        let services = self.services.clone();
        let vault_id_for_job = vault_id.clone();
        self.spawn_job(
            cx,
            move || flows::sync_vault(&services, &vault_id_for_job, &vault_key),
            move |app, cx, result| {
                app.sync_in_flight = false;
                app.is_syncing = false;
                let still_current = app.epoch_still_current(epoch)
                    && app.vault.vault_id().map(|s| s.to_string()).as_deref()
                        == Some(vault_id.as_str());
                if still_current {
                    match result {
                        Ok(outcome) => {
                            if let Some(doc) = outcome.decrypted_vault {
                                app.services.local.cache_vault_name(&vault_id, &doc.name);
                                app.decrypted_vault = Some(doc);
                                app.warm_favicons(cx);
                            }
                            if let Some(version) = outcome.version {
                                app.vault_version = Some(version);
                            }
                        }
                        Err(e) => eprintln!("[voult] [SyncScheduler] sync failed: {}", e.message),
                    }
                }
                if app.sync_pending {
                    app.sync_pending = false;
                    if app.vault.is_unlocked() && app.server_session == ServerSession::Active {
                        app.request_sync(cx);
                    }
                }
            },
        );
    }

    // --- Bootstrap --------------------------------------------------------

    fn apply_bootstrap(&mut self, outcome: BootstrapOutcome, cx: &mut Context<Self>) {
        self.boot_ready = true;
        match outcome {
            BootstrapOutcome::Landing => {
                self.vault = VaultState::NoVault;
                self.session = None;
                self.decrypted_vault = None;
                self.server_session = ServerSession::Unknown;
                self.availability = Availability::Unknown;
                self.navigate(Route::Landing, cx);
            }
            BootstrapOutcome::Lock {
                vault_id,
                crypto_version,
                server_session,
                lock_epoch,
            } => {
                let session = SessionInfo {
                    vault_id,
                    crypto_version,
                };
                self.select_vault_session(session, server_session);
                if let Some(epoch) = lock_epoch {
                    self.lock_epoch = Some(epoch);
                }
                self.navigate(Route::Lock, cx);
            }
            BootstrapOutcome::DeviceUnlocked(unlocked) => {
                self.commit_unlocked_session(unlocked);
                self.navigate(Route::Home, cx);
            }
        }
    }

    pub(crate) fn navigate(&mut self, route: Route, cx: &mut Context<Self>) {
        self.route = route;
        match route {
            Route::Boot => {}
            Route::Landing => self.enter_landing(cx),
            Route::SignUp => self.enter_create(CreateMode::Signup, cx),
            Route::CreateVault => self.enter_create(CreateMode::AddVault, cx),
            Route::Lock => self.enter_lock(cx),
            Route::Recover => self.enter_recover(cx),
            Route::RecoverPassword => {}
            Route::VaultChooser => self.enter_chooser(cx),
            Route::Home => self.enter_home(cx),
            Route::Settings => self.enter_settings(cx),
        }
        cx.notify();
    }

    // --- Render -----------------------------------------------------------

    fn render_boot(&self) -> gpui::Div {
        div()
            .flex()
            .size_full()
            .items_center()
            .justify_center()
            .bg(rgb(GROUND))
            .font_family(FONT_FAMILY)
            .text_size(px(44.))
            .line_height(px(48.))
            .text_color(rgb(PRIMARY_TEXT))
            .child("Voult")
    }

    fn render_file_picker(&mut self, cx: &mut Context<Self>) -> Option<gpui::Div> {
        let picker = self.file_picker.as_ref()?;
        let entries: Vec<(String, bool)> = picker.entries.clone();
        let dir_label = picker.dir.display().to_string();
        let error = picker.error.clone();
        let title = "Choose recovery file";
        let hint = "the PDF you saved when this vault was created";

        let mut rows: Vec<gpui::AnyElement> = Vec::new();
        for (idx, (name, is_dir)) in entries.into_iter().enumerate() {
            let display = name.clone();
            let is_dir_copy = is_dir;
            rows.push(
                div()
                    .id(SharedString::from(format!("fp-entry-{idx}")))
                    .flex()
                    .flex_row()
                    .items_center()
                    .w_full()
                    .px(px(12.))
                    .py(px(8.))
                    .rounded(px(6.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(SURFACE2)))
                    .child(if is_dir {
                        widgets::icon("folder", 15., widgets::ICON_MUTED).into_any_element()
                    } else {
                        widgets::icon("file-down", 15., widgets::ICON_MUTED).into_any_element()
                    })
                    .child(
                        div()
                            .ml(px(10.))
                            .text_size(px(13.))
                            .text_color(rgb(PRIMARY_TEXT))
                            .child(display),
                    )
                    .on_click(cx.listener(move |this, _: &gpui::ClickEvent, _window, cx| {
                        this.file_picker_click_entry(name.clone(), is_dir_copy, cx);
                    }))
                    .into_any_element(),
            );
        }
        if rows.is_empty() {
            rows.push(
                div()
                    .py(px(16.))
                    .text_size(px(13.))
                    .text_color(rgb(MUTED_TEXT))
                    .child("No PDF files in this folder.")
                    .into_any_element(),
            );
        }

        Some(
            widgets::modal_backdrop().child(
                div()
                    .flex()
                    .flex_col()
                    .w(px(540.))
                    .max_h(px(560.))
                    .rounded(px(12.))
                    .border_1()
                    .border_color(rgb(HAIRLINE_ACCENT))
                    .bg(rgb(SURFACE1))
                    .p(px(24.))
                    .child(widgets::text(title, 20., FontWeight::BOLD, PRIMARY_TEXT))
                    .child(
                        div()
                            .mt(px(4.))
                            .mb(px(12.))
                            .text_size(px(13.))
                            .text_color(rgb(MUTED_TEXT))
                            .child(hint),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .mb(px(8.))
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .text_size(px(12.))
                                    .text_color(rgb(MUTED_TEXT))
                                    .child(dir_label),
                            )
                            .child(
                                div()
                                    .id("fp-up")
                                    .px(px(10.))
                                    .py(px(5.))
                                    .rounded(px(6.))
                                    .border_1()
                                    .border_color(rgb(HAIRLINE_ACCENT))
                                    .bg(rgb(SURFACE))
                                    .cursor_pointer()
                                    .text_size(px(12.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .hover(|s| s.bg(rgb(SURFACE_HOVER)))
                                    .child("Up")
                                    .on_click(cx.listener(
                                        |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.file_picker_up(cx);
                                        },
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("fp-list")
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_h(px(180.))
                            .max_h(px(280.))
                            .overflow_y_scroll()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(HAIRLINE))
                            .bg(rgb(SURFACE2))
                            .p(px(6.))
                            .children(rows),
                    )
                    .child(
                        div()
                            .mt(px(12.))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.))
                            .child(self.input_view(cx, FieldId::FilePickerPath))
                            .child(
                                div()
                                    .id("fp-open-path")
                                    .px(px(12.))
                                    .py(px(10.))
                                    .rounded(px(8.))
                                    .bg(rgb(ACCENT))
                                    .border_1()
                                    .border_color(rgb(HAIRLINE_ACCENT))
                                    .cursor_pointer()
                                    .text_size(px(13.))
                                    .text_color(rgb(PRIMARY_TEXT))
                                    .hover(|s| s.bg(rgb(widgets::ACCENT_HOVER)))
                                    .child("Open")
                                    .on_click(cx.listener(
                                        |this, _: &gpui::ClickEvent, _window, cx| {
                                            this.submit_file_picker_path(cx);
                                        },
                                    )),
                            ),
                    )
                    .child(if let Some(err) = error {
                        div()
                            .mt(px(10.))
                            .text_size(px(12.))
                            .text_color(rgb(RED_400))
                            .child(err)
                    } else {
                        div()
                    })
                    .child(
                        div().mt(px(14.)).flex().flex_row().justify_end().child(
                            div()
                                .id("fp-cancel")
                                .px(px(14.))
                                .py(px(8.))
                                .rounded(px(8.))
                                .cursor_pointer()
                                .text_size(px(14.))
                                .text_color(rgb(MUTED_TEXT))
                                .hover(|s| s.bg(rgb(SURFACE2)))
                                .child("Cancel")
                                .on_click(cx.listener(
                                    |this, _: &gpui::ClickEvent, _window, cx| {
                                        this.file_picker = None;
                                        cx.notify();
                                    },
                                )),
                        ),
                    ),
            ),
        )
    }

    // --- File picker ------------------------------------------------------

    pub(crate) fn open_file_picker(&mut self, mode: FilePickerMode, cx: &mut Context<Self>) {
        let dir = dirs::download_dir()
            .filter(|d| d.exists())
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        self.clear_input(cx, FieldId::FilePickerPath);
        self.file_picker = Some(FilePickerState {
            mode,
            entries: list_picker_entries(&dir),
            dir,
            error: None,
        });
        cx.notify();
    }

    fn file_picker_click_entry(&mut self, name: String, is_dir: bool, cx: &mut Context<Self>) {
        let Some(picker) = self.file_picker.as_mut() else {
            return;
        };
        let path = picker.dir.join(&name);
        if is_dir {
            picker.dir = path;
            picker.entries = list_picker_entries(&picker.dir);
            picker.error = None;
        } else {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let mode = picker.mode;
                    self.file_picker = None;
                    let display_name = name.clone();
                    match mode {
                        FilePickerMode::Recover => {
                            self.handle_recover_file(display_name, bytes, cx)
                        }
                        FilePickerMode::RotateRecovery => {
                            self.handle_rotate_recovery_file(display_name, bytes, cx)
                        }
                    }
                }
                Err(e) => {
                    picker.error = Some(format!("Could not read file: {e}"));
                }
            }
        }
        cx.notify();
    }

    fn file_picker_up(&mut self, cx: &mut Context<Self>) {
        if let Some(picker) = self.file_picker.as_mut() {
            if let Some(parent) = picker.dir.parent() {
                picker.dir = parent.to_path_buf();
                picker.entries = list_picker_entries(&picker.dir);
                picker.error = None;
            }
        }
        cx.notify();
    }

    fn submit_file_picker_path(&mut self, cx: &mut Context<Self>) {
        let path_text = self.text_of(cx, FieldId::FilePickerPath);
        let path_text = path_text.trim().to_string();
        if path_text.is_empty() {
            return;
        }
        let path = PathBuf::from(&path_text);
        let Some(picker) = self.file_picker.as_mut() else {
            return;
        };
        if path.is_dir() {
            picker.dir = path;
            picker.entries = list_picker_entries(&picker.dir);
            picker.error = None;
            cx.notify();
            return;
        }
        match std::fs::read(&path) {
            Ok(bytes) => {
                let mode = picker.mode;
                let display_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path_text.clone());
                self.file_picker = None;
                match mode {
                    FilePickerMode::Recover => self.handle_recover_file(display_name, bytes, cx),
                    FilePickerMode::RotateRecovery => {
                        self.handle_rotate_recovery_file(display_name, bytes, cx)
                    }
                }
            }
            Err(e) => {
                if let Some(picker) = self.file_picker.as_mut() {
                    picker.error = Some(format!("Could not read file: {e}"));
                }
            }
        }
        cx.notify();
    }
}

fn list_picker_entries(dir: &std::path::Path) -> Vec<(String, bool)> {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    if let Ok(read_dir) = std::fs::read_dir(dir) {
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                dirs.push(name);
            } else if name.to_ascii_lowercase().ends_with(".pdf") {
                files.push(name);
            }
        }
    }
    dirs.sort_by_key(|a| a.to_lowercase());
    files.sort_by_key(|a| a.to_lowercase());
    dirs.into_iter()
        .map(|n| (n, true))
        .chain(files.into_iter().map(|n| (n, false)))
        .collect()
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

// --- Bootstrap job ----------------------------------------------------------

pub enum BootstrapOutcome {
    Landing,
    Lock {
        vault_id: String,
        crypto_version: i32,
        server_session: ServerSession,
        lock_epoch: Option<i64>,
    },
    DeviceUnlocked(UnlockedSession),
}

pub enum RestoreDecision {
    NoSelection,
    StayLocked(String),
    DeviceUnlock(String),
}

pub fn decide_restore(
    selected_vault_id: Option<&str>,
    record: Option<&LockRecord>,
    autolock_minutes: u32,
    has_device_material: bool,
    last_activity_at: Option<u64>,
    now: u64,
) -> RestoreDecision {
    let Some(selected) = selected_vault_id else {
        return RestoreDecision::NoSelection;
    };
    let expired_by_activity = autolock_minutes > 0
        && match last_activity_at {
            None => true,
            Some(at) => now.saturating_sub(at) >= autolock_minutes as u64 * 60_000,
        };
    let valid_record = record.filter(|r| r.vault_id == selected);
    let Some(record) = valid_record else {
        if !has_device_material {
            return RestoreDecision::StayLocked("no_device_material".to_string());
        }
        if autolock_minutes == 0 {
            return RestoreDecision::DeviceUnlock("never_locked".to_string());
        }
        return if expired_by_activity {
            RestoreDecision::StayLocked("autolock".to_string())
        } else {
            RestoreDecision::DeviceUnlock("never_locked".to_string())
        };
    };
    if !has_device_material {
        return RestoreDecision::StayLocked("no_device_material".to_string());
    }
    if record.reason == "manual" || record.reason == "peer" {
        return RestoreDecision::StayLocked(record.reason.clone());
    }
    if autolock_minutes == 0 {
        return RestoreDecision::DeviceUnlock("autolock_window_lapsed".to_string());
    }
    if now.saturating_sub(record.locked_at) < autolock_minutes as u64 * 60_000 {
        return RestoreDecision::StayLocked("autolock".to_string());
    }
    RestoreDecision::DeviceUnlock("autolock_window_lapsed".to_string())
}

fn bootstrap_job(services: Services) -> BootstrapOutcome {
    services.local.migrate_lock_policy();
    let persisted = services.local.read_selected_vault_id();
    if persisted.is_none() {
        match services.api.fetch_session() {
            Ok(session_data) => {
                return BootstrapOutcome::Lock {
                    vault_id: session_data.vault_id,
                    crypto_version: session_data.crypto_version,
                    server_session: ServerSession::Active,
                    lock_epoch: Some(session_data.lock_epoch),
                };
            }
            Err(_) => {
                eprintln!("[voult] No persisted selection and no session — showing landing");
                return BootstrapOutcome::Landing;
            }
        }
    }
    let persisted = persisted.unwrap();
    let mut session_data = None;
    let mut session_missing = false;
    let mut transport_failed = false;
    match services.api.fetch_session() {
        Ok(s) => session_data = Some(s),
        Err(e) => {
            if e.is_session_required() {
                session_missing = true;
            } else {
                transport_failed = true;
            }
        }
    }
    if let Some(session) = &session_data {
        if session.vault_id != persisted {
            eprintln!(
                "[voult] Session names vault {}, not the selected {}; adopting session vault",
                session.vault_id, persisted
            );
            return BootstrapOutcome::Lock {
                vault_id: session.vault_id.clone(),
                crypto_version: session.crypto_version,
                server_session: ServerSession::Active,
                lock_epoch: Some(session.lock_epoch),
            };
        }
    }
    let autolock = services.local.web_autolock_minutes();
    let record = services.local.read_lock_record_for(Some(&persisted));
    let last_activity = services.local.read_last_activity(&persisted);
    let has_device = store::has_device_material(&persisted);
    let decision = decide_restore(
        Some(&persisted),
        record.as_ref(),
        autolock,
        has_device,
        last_activity,
        now_ms(),
    );
    match &decision {
        RestoreDecision::DeviceUnlock(because) => {
            eprintln!("[voult] Restore decision: device_unlock ({because})")
        }
        RestoreDecision::StayLocked(reason) => {
            eprintln!("[voult] Restart stays locked ({reason})")
        }
        RestoreDecision::NoSelection => {}
    }
    if matches!(decision, RestoreDecision::DeviceUnlock(_)) {
        if session_data.is_some() {
            match flows::unlock_with_device(&services) {
                Ok(Some(unlocked)) => return BootstrapOutcome::DeviceUnlocked(unlocked),
                Ok(None) => {}
                Err(e) => eprintln!(
                    "[voult] Device unlock failed, falling back to password: {}",
                    e.message
                ),
            }
        } else {
            eprintln!(
                "[voult] Vault may restore but server session is missing/unreachable; password required"
            );
        }
    }
    let server_session = if session_data.is_some() {
        ServerSession::Active
    } else if session_missing {
        ServerSession::Missing
    } else {
        ServerSession::Unknown
    };
    if transport_failed {
        eprintln!("[voult] Bootstrap session probe failed at transport level");
    }
    BootstrapOutcome::Lock {
        vault_id: persisted,
        crypto_version: session_data.as_ref().map(|s| s.crypto_version).unwrap_or(0),
        server_session,
        lock_epoch: session_data.as_ref().map(|s| s.lock_epoch),
    }
}

pub fn capture_lock_metadata_job(services: Services, vault_id: String) -> Option<LockMetadata> {
    let params = services.api.fetch_crypto_params(&vault_id).ok()?;
    let vault = services.api.fetch_vault().ok()?.vault;
    let wrap = vault.vault_key_wrap?;
    let iv = vault.vault_key_wrap_iv?;
    Some(LockMetadata {
        salt: params.salt,
        kdf: params.kdf,
        vault_key_wrap: wrap,
        vault_key_wrap_iv: iv,
    })
}

impl Render for VaultApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(id) = self.pending_focus.take() {
            if let Some(entity) = self.inputs.get(&id) {
                let handle = entity.read(cx).focus_handle_of();
                window.focus(&handle);
            }
        }
        let content: gpui::Div = match self.route {
            Route::Boot => self.render_boot(),
            Route::Landing => self.render_landing(window, cx),
            Route::SignUp | Route::CreateVault => self.render_create(window, cx),
            Route::Lock => self.render_lock(window, cx),
            Route::Recover => self.render_recover(window, cx),
            Route::RecoverPassword => self.render_recover_password(window, cx),
            Route::VaultChooser => self.render_chooser(window, cx),
            Route::Home => self.render_home(window, cx),
            Route::Settings => self.render_settings(window, cx),
        };
        let picker = self.render_file_picker(cx);
        let mut root = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(GROUND))
            .font_family(FONT_FAMILY)
            .text_size(px(14.))
            .text_color(rgb(PRIMARY_TEXT))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &gpui::MouseDownEvent, _window, _cx| {
                    this.record_activity();
                }),
            )
            .on_mouse_move(cx.listener(|this, _: &gpui::MouseMoveEvent, _window, _cx| {
                this.record_activity();
            }))
            .child(content);
        if let Some(picker) = picker {
            root = root.child(picker);
        }
        root
    }
}
