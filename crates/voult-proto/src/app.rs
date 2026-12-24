//! Messages for the app, the tray and the developer tool.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use voult_core::generator::{Options, Strength};
use voult_core::import::{SkipReason, Source, Unsupported};
use voult_core::items::{ItemType, SsoSignIn};
use voult_core::{FolderId, ItemId, PrincipalId, VaultId};

use crate::{Bytes, Text};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Request {
    Subscribe,
    Status,
    /// Tells the daemon the user is active; feeds the fallback idle timer.
    Activity,
    Quit,
    DismissNotice {
        notice: Notice,
    },

    // -- first run and recovery. Nothing is written before `CommitSetup`.
    /// Prepares a vault in memory and returns the recovery file.
    PrepareVault {
        name: String,
        device_name: String,
        password: Text,
    },
    /// Opens a vault with only its recovery file and the connected mailbox.
    PrepareRestore {
        file: Bytes,
        device_name: String,
        password: Text,
    },
    /// The user has saved the file (or confirmed the restore).
    CommitSetup,
    CancelSetup,

    // -- lock
    Unlock {
        password: Text,
    },
    Lock,
    ChangePassword {
        current: Text,
        new: Text,
    },
    /// Forgot the password: the recovery file opens this computer's slot.
    ResetPassword {
        file: Bytes,
        new: Text,
    },

    // -- items
    List,
    Item {
        item: ItemId,
    },
    /// One secret. `version` 0 is the current value, higher ones are history.
    Reveal {
        item: ItemId,
        field: String,
        version: u32,
    },
    Save {
        item: Option<ItemId>,
        fields: BTreeMap<String, Input>,
    },
    Trash {
        items: Vec<ItemId>,
    },
    Restore {
        items: Vec<ItemId>,
    },
    Purge {
        items: Vec<ItemId>,
    },
    /// Settles "Two versions" or restores an older value.
    UseVersion {
        item: ItemId,
        field: String,
        version: u32,
    },
    /// Joins two logins for the same account; `from` goes to the trash.
    Merge {
        into: ItemId,
        from: ItemId,
    },
    SaveFolder {
        folder: Option<FolderId>,
        name: String,
    },
    /// Also moves the folder's items to the trash.
    TrashFolder {
        folder: FolderId,
    },
    RenameVault {
        name: String,
    },
    /// The app put this secret on the clipboard. The daemon clears it after the
    /// configured time, and on lock, if the clipboard still holds it.
    Copied {
        text: Text,
    },
    Generate {
        options: Options,
    },
    Strength {
        password: Text,
        context: Vec<String>,
    },

    // -- computers
    Devices,
    RenameDevice {
        device: PrincipalId,
        name: String,
    },
    RemoveDevice {
        device: PrincipalId,
    },
    /// Makes this computer discoverable for joining for 10 minutes.
    AllowNearby {
        on: bool,
    },
    AnswerJoin {
        session: String,
        allow: bool,
    },

    // -- joining, on a computer without a vault
    /// Starts looking. `mailbox` uses the connected account, else the local network.
    StartJoin {
        device_name: String,
        mailbox: bool,
    },
    CancelJoin,
    /// After Allow: checks the master password, then writes the vault.
    FinishJoin {
        password: Text,
    },

    // -- recovery file
    PrepareRecoveryFile {
        old: Option<Bytes>,
    },
    CommitRecoveryFile,
    CancelRecoveryFile,
    TakeBackControl {
        file: Bytes,
        keep: Vec<PrincipalId>,
        password: Text,
    },

    // -- mailbox
    ConnectMailbox {
        provider: Provider,
    },
    /// The code Dropbox shows when no registered port is free.
    MailboxCode {
        code: Text,
    },
    DisconnectMailbox,
    SyncNow,

    // -- settings, browsers
    Settings,
    SetSettings {
        settings: Settings,
    },
    Browsers,
    AnswerBrowser {
        browser: String,
        allow: bool,
    },
    RemoveBrowser {
        browser: String,
    },

    // -- import and export. The daemon reads and writes the file itself.
    PreviewImport {
        path: String,
    },
    CommitImport {
        include_duplicates: bool,
    },
    CancelImport,
    Export {
        path: String,
        kind: ExportKind,
        password: Text,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "is", content = "with", rename_all = "snake_case")]
// A few replies a second at most; boxing would only add noise.
#[allow(clippy::large_enum_variant)]
pub enum Reply {
    Done,
    Status(Status),
    /// PDF bytes to save, and the suggested name.
    RecoveryFile {
        file: Bytes,
        name: String,
    },
    List(List),
    Item(Box<ItemView>),
    Secret(Text),
    Id(ItemId),
    Folder(FolderId),
    Password(Text),
    Strength(Strength),
    Devices(Vec<Device>),
    Settings(Settings),
    Browsers(Vec<Browser>),
    ImportPreview(ImportPreview),
    /// Address to open in the system browser.
    OpenUrl(String),
}

/// What the user typed for a field.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Input {
    Clear,
    Text(Text),
    Urls(Vec<String>),
    Sso(Vec<SsoSignIn>),
    Folder(Option<FolderId>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: VaultState,
    pub vault_id: Option<VaultId>,
    /// Only while unlocked: the name is encrypted data.
    pub vault_name: Option<String>,
    pub this_device: Option<PrincipalId>,
    pub sync: SyncStatus,
    pub join: Option<JoinPrompt>,
    pub joining: Option<Joining>,
    pub browser: Option<BrowserPrompt>,
    /// Notices not dismissed yet.
    pub notices: Vec<Notice>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    None,
    Locked,
    Unlocked,
    /// Another computer removed this one.
    Removed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub mailbox: Option<Provider>,
    pub state: SyncState,
    pub last_ms: Option<u64>,
    /// Computers connected right now over the local network.
    pub nearby: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    /// No mailbox and no other computer.
    #[default]
    NotBackedUp,
    Synced,
    Syncing,
    /// Trying again by itself; nothing for the user to do.
    Waiting,
    /// The sign-in expired.
    SignInNeeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Drive,
    Dropbox,
    /// A plain folder. Tests and development only.
    Folder,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPrompt {
    pub session: String,
    pub device_name: String,
    /// Six digits.
    pub number: String,
    pub expires_ms: u64,
}

/// Progress on the computer that is joining.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Joining {
    Searching,
    Compare {
        number: String,
    },
    /// Allowed; waiting for the master password.
    Password,
    Failed {
        reason: JoinFailure,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinFailure {
    Refused,
    Expired,
    /// The other side's messages did not add up. Possibly tampering.
    Mismatch,
    NoVaultFound,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPrompt {
    pub browser: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "notice", rename_all = "snake_case")]
pub enum Notice {
    PasswordChangedElsewhere { device_name: String },
    RecoveryFileReplaced { device_name: String },
    DeviceAdded { device_name: String },
    RemovedHere,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct List {
    pub items: Vec<ItemRow>,
    pub trash: Vec<ItemRow>,
    pub folders: Vec<FolderRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRow {
    pub id: ItemId,
    pub kind: ItemType,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub folder: Option<FolderId>,
    pub sso: Vec<SsoSignIn>,
    pub has_password: bool,
    pub two_versions: bool,
    pub modified_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRow {
    pub id: FolderId,
    pub name: String,
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ItemView {
    pub row: ItemRow,
    pub trashed: bool,
    pub created_ms: u64,
    pub has_notes: bool,
    /// Per field, newest first; index 0 is current. No values, only when and where.
    pub history: BTreeMap<String, Vec<Version>>,
    /// Versions of the password that disagree with the current one.
    pub password_rivals: Vec<u32>,
    /// Another item with the same address and username.
    pub duplicate_of: Option<ItemId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub created_ms: u64,
    pub device_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: PrincipalId,
    pub name: String,
    pub this: bool,
    /// Newest frame seen from it. Shown as "Last synced 3 days ago".
    pub last_seen_ms: Option<u64>,
    pub nearby: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None` is "never". Otherwise 1 to 240.
    pub idle_minutes: Option<u32>,
    pub sync_nearby: bool,
    pub clear_clipboard_seconds: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle_minutes: Some(15),
            sync_nearby: true,
            clear_clipboard_seconds: 30,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Browser {
    pub id: String,
    pub name: String,
    pub approved_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportPreview {
    pub source: Source,
    pub logins: u32,
    pub notes: u32,
    pub duplicates: u32,
    pub skipped: Vec<(u32, SkipReason)>,
    pub unsupported: BTreeMap<Unsupported, u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    /// Encrypted `.voult`, opened with the recovery file.
    Voult,
    /// Plain text. The app warns first.
    Csv,
}
