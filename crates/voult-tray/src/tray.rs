//! What the icon shows and what its menu does.

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use ksni::menu::{MenuItem, StandardItem};
use logger::{Logger, Metadata, VoultContext, VoultLogger};
use voult_proto::app::{Provider, Request, SyncState, SyncStatus, VaultState};
use voult_proto::{Envelope, write};

use crate::icon;

pub const LOG: VoultLogger = Logger::create(VoultContext::Tray);

/// All the tray keeps of the daemon's status: nothing from inside the vault.
pub type View = (VaultState, SyncStatus);

/// Set apart so a refused status is not taken for a refused menu action.
pub const STATUS_ID: u64 = 0;

#[derive(Default)]
pub struct VoultTray {
    /// `None` while the daemon is not answering.
    pub view: Option<View>,
    pub daemon: Option<UnixStream>,
    pub quitting: bool,
    requests: u64,
    /// Running `voult-app` processes; `true` marks an unlock window.
    apps: Vec<(bool, Child)>,
}

impl VoultTray {
    pub fn new(view: Option<View>, daemon: Option<UnixStream>) -> Self {
        Self {
            view,
            daemon,
            ..Default::default()
        }
    }

    pub fn quit(&mut self) {
        self.quitting = true;
        self.send(Request::Quit);
    }

    pub fn ask_status(&mut self) {
        self.write(STATUS_ID, Request::Status);
    }

    fn send(&mut self, request: Request) {
        self.requests += 1;
        self.write(self.requests, request);
    }

    fn write(&mut self, id: u64, body: Request) {
        let Some(daemon) = &mut self.daemon else {
            return;
        };
        if let Err(error) = write(daemon, &Envelope { id, body }) {
            LOG.warn(
                format!("could not reach the daemon: {error}"),
                Metadata::new(),
            );
        }
    }

    /// Collects windows that have closed.
    pub fn reap(&mut self) {
        self.apps
            .retain_mut(|(_, child)| matches!(child.try_wait(), Ok(None)));
    }

    fn open_app(&mut self, unlock: bool) {
        self.reap();
        // An unlock window is always a new one: GNOME focuses new windows, but
        // will not raise one that got lost behind others.
        if unlock {
            for (_, child) in self.apps.iter_mut().filter(|(unlock, _)| *unlock) {
                let _ = child.kill();
                let _ = child.wait();
            }
            self.reap();
        }
        let mut command = Command::new(app_path());
        if unlock {
            command.arg("--unlock");
        }
        // Only the token of this click counts; one we inherited is long spent.
        command
            .env_remove("XDG_ACTIVATION_TOKEN")
            .env_remove("DESKTOP_STARTUP_ID");
        if let Some(token) = ksni::current_xdg_activation_token() {
            // The second name is what X11 reads.
            command
                .env("XDG_ACTIVATION_TOKEN", &token)
                .env("DESKTOP_STARTUP_ID", token);
        }
        match command.stdin(Stdio::null()).stdout(Stdio::null()).spawn() {
            Ok(child) => self.apps.push((unlock, child)),
            Err(error) => LOG.error(
                format!("could not start voult-app: {error}"),
                Metadata::new(),
            ),
        }
    }

    fn state(&self) -> Option<VaultState> {
        self.view.as_ref().map(|(state, _)| *state)
    }

    fn needs_attention(&self) -> bool {
        matches!(&self.view, Some((state, sync)) if *state == VaultState::Removed || sync.state == SyncState::SignInNeeded)
    }

    fn sync_text(&self) -> Option<String> {
        match &self.view {
            Some((VaultState::Removed, _)) => Some("This computer was removed".into()),
            Some((VaultState::Locked | VaultState::Unlocked, sync)) => {
                Some(sync_line(sync, now_ms()))
            }
            _ => None,
        }
    }

    fn icon(&self) -> Vec<ksni::Icon> {
        icon::draw(
            self.state() == Some(VaultState::Unlocked),
            self.needs_attention(),
        )
    }
}

impl ksni::Tray for VoultTray {
    fn id(&self) -> String {
        "voult".into()
    }

    fn title(&self) -> String {
        "Voult".into()
    }

    fn status(&self) -> ksni::Status {
        if self.needs_attention() {
            ksni::Status::NeedsAttention
        } else {
            ksni::Status::Active
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon()
    }

    fn attention_icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let state = match self.state() {
            Some(VaultState::Locked) => Some("Locked"),
            Some(VaultState::Unlocked) => Some("Unlocked"),
            Some(VaultState::None) => Some("Not set up"),
            _ => None,
        };
        let parts: Vec<String> = state
            .map(str::to_owned)
            .into_iter()
            .chain(self.sync_text())
            .collect();
        ksni::ToolTip {
            title: "Voult".into(),
            description: parts.join(" · "),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.open_app(false);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        fn item(
            label: &str,
            activate: impl Fn(&mut VoultTray) + Send + 'static,
        ) -> MenuItem<VoultTray> {
            StandardItem {
                label: label.into(),
                activate: Box::new(activate),
                ..Default::default()
            }
            .into()
        }
        let mut menu = vec![item("Open Voult", |tray| tray.open_app(false))];
        match self.state() {
            Some(VaultState::Unlocked) => menu.push(item("Lock", |tray| tray.send(Request::Lock))),
            Some(VaultState::Locked) => menu.push(item("Unlock…", |tray| tray.open_app(true))),
            _ => {}
        }
        if let Some(label) = self.sync_text() {
            menu.push(MenuItem::Separator);
            menu.push(
                StandardItem {
                    label,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        menu.push(MenuItem::Separator);
        menu.push(item("Quit Voult", VoultTray::quit));
        menu
    }

    /// No watcher, as on GNOME without the extension: wait quietly for one.
    fn watcher_offline(&self, reason: ksni::OfflineReason) -> bool {
        LOG.debug(
            format!("no place to show the tray icon yet: {reason:?}"),
            Metadata::new(),
        );
        true
    }
}

/// `VOULT_APP`, else the binary next to this one.
fn app_path() -> PathBuf {
    std::env::var_os("VOULT_APP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .map(|exe| exe.with_file_name("voult-app"))
                .unwrap_or_else(|_| "voult-app".into())
        })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The one line of plan 8.3.
fn sync_line(sync: &SyncStatus, now_ms: u64) -> String {
    match sync.state {
        SyncState::NotBackedUp => "Not backed up".into(),
        SyncState::Syncing => "Syncing…".into(),
        SyncState::SignInNeeded => match sync.mailbox {
            Some(Provider::Dropbox) => "Sign in to Dropbox again".into(),
            _ => "Sign in to Drive again".into(),
        },
        SyncState::Waiting => match sync.mailbox {
            Some(Provider::Drive) => "Waiting for Drive".into(),
            Some(Provider::Dropbox) => "Waiting for Dropbox".into(),
            Some(Provider::Folder) => "Waiting for the sync folder".into(),
            None => "Waiting to sync".into(),
        },
        SyncState::Synced => {
            let Some(last) = sync.last_ms else {
                return "Synced".into();
            };
            match now_ms.saturating_sub(last) / 60_000 {
                0 => "Synced just now".into(),
                m @ 1..60 => format!("Synced {m} min ago"),
                m @ 60..1440 => format!("Synced {} h ago", m / 60),
                m @ 1440..2880 => format!("Synced {} day ago", m / 1440),
                m => format!("Synced {} days ago", m / 1440),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_lines() {
        let line = |state, mailbox, ago_min: u64| {
            sync_line(
                &SyncStatus {
                    mailbox,
                    state,
                    last_ms: Some(1_000_000_000 - ago_min * 60_000),
                    nearby: 0,
                    ..Default::default()
                },
                1_000_000_000,
            )
        };
        assert_eq!(line(SyncState::Synced, None, 0), "Synced just now");
        assert_eq!(line(SyncState::Synced, None, 2), "Synced 2 min ago");
        assert_eq!(line(SyncState::Synced, None, 185), "Synced 3 h ago");
        assert_eq!(line(SyncState::Synced, None, 1500), "Synced 1 day ago");
        assert_eq!(line(SyncState::Synced, None, 4500), "Synced 3 days ago");
        assert_eq!(
            line(SyncState::Waiting, Some(Provider::Drive), 0),
            "Waiting for Drive"
        );
        assert_eq!(line(SyncState::NotBackedUp, None, 0), "Not backed up");
    }
}
