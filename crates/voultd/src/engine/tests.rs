//! The engine, driven through [`Handle`] as the socket does.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use tempfile::TempDir;
use voult_core::crypto::{DeviceKeys, Key, PasswordRecord, RecoverySecret};
use voult_core::frame::Frame;
use voult_core::graph::Graph;
use voult_core::items::SsoProvider;
use voult_core::vault::Vault;
use voult_core::{FolderId, ItemId, recovery};
use voult_proto::app::{
    ExportKind, Input, ItemView, List, Notice, Reply, Request as R, Settings, Status, VaultState,
};
use voult_proto::{Bytes, Code, Event, Text, browser as b};
use voult_store::{LocalKeys, NewVault, Store};

use super::*;

mod asked;
mod net;
mod remove;
mod wire;

const PASSWORD: &str = "correct horse battery staple";
const APP: ConnId = ConnId(1);
const OTHER: ConnId = ConnId(2);
const CHROME: ConnId = ConnId(10);
const SECRET: &str = "browser-secret-0123456789-abcdefgh";

struct T {
    dir: PathBuf,
    handle: Handle,
    link: Option<NetLink>,
    peer: Peer,
    effects: mpsc::UnboundedReceiver<Effect>,
    events: broadcast::Receiver<Event>,
    _temp: Option<TempDir>,
}

fn start_on(dir: PathBuf, temp: Option<TempDir>, ttl: Duration) -> T {
    let (handle, link, effects) = start_with(dir.clone(), ttl).unwrap();
    let peer = link.peer.clone();
    let events = handle.events.subscribe();
    T {
        dir,
        handle,
        link: Some(link),
        peer,
        effects,
        events,
        _temp: temp,
    }
}

fn fresh() -> T {
    let temp = tempfile::tempdir().unwrap();
    start_on(temp.path().join("data"), Some(temp), PROMPT_TTL)
}

fn block<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn text(s: &str) -> Input {
    Input::Text(Text::new(s))
}

fn fields(list: &[(&str, Input)]) -> BTreeMap<String, Input> {
    list.iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

impl T {
    /// A vault, unlocked, and the bytes of its recovery file.
    fn created() -> (Self, Vec<u8>) {
        let t = fresh();
        let file = t.prepare(APP);
        t.done(R::CommitSetup);
        (t, file)
    }

    fn app_from(&self, conn: ConnId, request: R) -> Result<Reply, Error> {
        let (reply, answer) = oneshot::channel();
        self.handle
            .commands
            .send(Command::App {
                conn,
                request,
                reply,
            })
            .ok()
            .unwrap();
        answer.blocking_recv().unwrap()
    }

    fn app(&self, request: R) -> Result<Reply, Error> {
        self.app_from(APP, request)
    }

    fn done(&self, request: R) {
        match self.app(request) {
            Ok(Reply::Done) => {}
            other => panic!("{other:?}"),
        }
    }

    fn code(&self, request: R) -> Code {
        self.app(request).unwrap_err().code
    }

    fn prepare(&self, conn: ConnId) -> Vec<u8> {
        let request = R::PrepareVault {
            name: "Test".into(),
            device_name: "Laptop".into(),
            password: Text::new(PASSWORD),
        };
        match self.app_from(conn, request).unwrap() {
            Reply::RecoveryFile { file, .. } => file.expose().to_vec(),
            other => panic!("{other:?}"),
        }
    }

    fn status(&self) -> Status {
        match self.app(R::Status).unwrap() {
            Reply::Status(status) => status,
            other => panic!("{other:?}"),
        }
    }

    fn state(&self) -> VaultState {
        self.status().state
    }

    fn list(&self) -> List {
        match self.app(R::List).unwrap() {
            Reply::List(list) => list,
            other => panic!("{other:?}"),
        }
    }

    fn view(&self, item: ItemId) -> ItemView {
        match self.app(R::Item { item }).unwrap() {
            Reply::Item(view) => *view,
            other => panic!("{other:?}"),
        }
    }

    fn reveal(&self, item: ItemId, field: &str, version: u32) -> String {
        let request = R::Reveal {
            item,
            field: field.into(),
            version,
        };
        match self.app(request).unwrap() {
            Reply::Secret(secret) => secret.expose().to_owned(),
            other => panic!("{other:?}"),
        }
    }

    fn save(&self, item: Option<ItemId>, list: &[(&str, Input)]) -> Result<ItemId, Error> {
        let fields = fields(list);
        match self.app(R::Save { item, fields })? {
            Reply::Id(id) => Ok(id),
            other => panic!("{other:?}"),
        }
    }

    fn login(&self, title: &str, user: &str, password: &str, url: &str) -> ItemId {
        self.save(
            None,
            &[
                ("title", text(title)),
                ("username", text(user)),
                ("password", text(password)),
                ("urls", Input::Urls(vec![url.into()])),
            ],
        )
        .unwrap()
    }

    fn unlock(&self, password: &str) -> Result<(), Error> {
        self.app(R::Unlock {
            password: Text::new(password),
        })
        .map(drop)
    }

    fn lock(&self) {
        self.done(R::Lock);
    }

    fn browser_from(
        &self,
        conn: ConnId,
        request: b::Request,
    ) -> oneshot::Receiver<Result<b::Reply, Error>> {
        let (reply, answer) = oneshot::channel();
        self.handle
            .commands
            .send(Command::Browser {
                conn,
                request,
                reply,
            })
            .ok()
            .unwrap();
        answer
    }

    fn browser(&self, request: b::Request) -> Result<b::Reply, Error> {
        self.browser_from(CHROME, request).blocking_recv().unwrap()
    }

    fn connect(&self, conn: ConnId, secret: &str) -> Result<b::Reply, Error> {
        let request = b::Request::Connect {
            secret: Text::new(secret),
            browser: "Chrome".into(),
        };
        self.browser_from(conn, request).blocking_recv().unwrap()
    }

    fn approve(&self) {
        assert_eq!(
            self.connect(CHROME, SECRET).unwrap_err().code,
            Code::NeedsApproval
        );
        let prompt = self.status().browser.unwrap();
        self.done(R::AnswerBrowser {
            browser: prompt.browser,
            allow: true,
        });
    }

    fn command(&self, command: Command) {
        self.handle.commands.send(command).ok().unwrap();
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }

    fn effects(&mut self) -> Vec<Effect> {
        std::iter::from_fn(|| self.effects.try_recv().ok()).collect()
    }

    fn job(&self, job: impl FnOnce(&mut Engine) + Send + 'static) {
        block(self.peer.run(job)).unwrap();
    }

    fn frames(&self) -> Vec<Frame> {
        let (_, frames) = block(self.peer.frames(Vec::new())).unwrap().unwrap();
        frames
            .into_iter()
            .map(|f| Frame::parse(f).unwrap())
            .collect()
    }

    fn receive_from(&self, other: &T) {
        block(self.peer.take("peer".into(), other.frames()))
            .unwrap()
            .unwrap();
    }

    /// Stops this engine and starts another on the same directory.
    fn restart(self) -> Self {
        let Self {
            dir, handle, _temp, ..
        } = self;
        drop(handle);
        start_on(dir, _temp, PROMPT_TTL)
    }
}

fn secret_of(file: &[u8]) -> RecoverySecret {
    recovery::parse(file).unwrap().secret
}

/// A second computer, added with the recovery file, as joining will later do.
fn second(first: &T, file: &[u8]) -> T {
    let secret = secret_of(file);
    let mut frames = first.frames();
    let genesis = frames.remove(0);
    let (graph, _) = Graph::load(genesis.clone(), frames.clone()).unwrap();
    let device = DeviceKeys::generate();
    let (vault, added) = Vault::recover(graph, &secret, device.clone(), "Desk", now_ms()).unwrap();
    let record: PasswordRecord = vault.state().password.as_ref().unwrap().1.clone();
    frames.insert(0, genesis);
    frames.extend(added);
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("data");
    Store::create(
        &dir,
        &NewVault {
            vault_id: vault.id(),
            keys: &LocalKeys {
                root: Key::random(),
                device,
            },
            password: &record,
            recovery: &secret.keys().pubs(),
            frames: &frames,
        },
    )
    .unwrap();
    start_on(dir, Some(temp), PROMPT_TTL)
}

#[test]
fn first_run() {
    let mut t = fresh();
    assert_eq!(t.state(), VaultState::None);
    assert_eq!(t.code(R::List), Code::NoVault);
    assert_eq!(t.code(R::Settings), Code::NoVault);
    assert_eq!(t.unlock(PASSWORD).unwrap_err().code, Code::NoVault);
    assert_eq!(t.code(R::CommitSetup), Code::Invalid);
    t.done(R::SyncNow);
    assert_eq!(
        t.code(R::StartJoin {
            device_name: "x".into(),
            mailbox: true
        }),
        Code::SignIn
    );
    t.done(R::Lock);
    assert!(matches!(
        t.app(R::Strength {
            password: Text::new("abc"),
            context: vec![]
        }),
        Ok(Reply::Strength(_))
    ));

    // Setup belongs to its connection and leaves nothing behind.
    let file = t.prepare(APP);
    assert!(file.starts_with(b"%PDF"));
    assert_eq!(
        t.app_from(OTHER, R::CommitSetup).unwrap_err().code,
        Code::Invalid
    );
    t.command(Command::Closed(APP));
    assert_eq!(t.code(R::CommitSetup), Code::Invalid);
    t.prepare(APP);
    t.done(R::CancelSetup);
    assert_eq!(t.code(R::CommitSetup), Code::Invalid);
    t.prepare(APP);
    t.lock();
    assert_eq!(t.code(R::CommitSetup), Code::Invalid);
    assert!(!t.dir.join("vault.db").exists());

    t.prepare(APP);
    t.events();
    t.done(R::CommitSetup);
    assert_eq!(t.events(), [Event::Unlocked]);
    assert!(
        t.effects()
            .iter()
            .any(|e| matches!(e, Effect::IdleLimit(Some(15))))
    );
    let status = t.status();
    assert_eq!(status.state, VaultState::Unlocked);
    assert_eq!(status.vault_name.as_deref(), Some("Test"));
    assert!(status.vault_id.is_some() && status.this_device.is_some());
    assert!(status.notices.is_empty());
    assert_eq!(t.list().folders[0].name, "Personal");
    let again = R::PrepareVault {
        name: "x".into(),
        device_name: "y".into(),
        password: Text::new("z"),
    };
    assert_eq!(t.code(again), Code::VaultExists);

    let id = t.login("GitHub", "sam", "pw", "https://github.com/login");
    let t = t.restart();
    let status = t.status();
    assert_eq!(
        (status.state, status.vault_name),
        (VaultState::Locked, None)
    );
    assert_eq!(t.code(R::List), Code::Locked);
    assert_eq!(t.code(R::Devices), Code::Locked);
    assert_eq!(t.code(R::Browsers), Code::Locked);
    let refused = t.unlock("wrong").unwrap_err();
    assert_eq!(
        (refused.code, refused.message.as_str()),
        (Code::WrongPassword, "Wrong password.")
    );
    t.unlock(PASSWORD).unwrap();
    assert_eq!(t.unlock("wrong").unwrap_err().code, Code::WrongPassword);
    assert_eq!(t.reveal(id, "password", 0), "pw");
    assert_eq!(t.list().items[0].urls, ["https://github.com"]);
}

#[test]
fn items_and_folders() {
    let (t, _) = T::created();
    for bad in [
        &[("colour", text("red"))][..],
        &[("title", text(&"x".repeat(1001)))],
        &[("notes", text(&"x".repeat(100_001)))],
        &[("urls", Input::Urls(vec!["java\tScript:alert(1)".into()]))],
        &[("urls", Input::Urls(vec!["data:text/html,x".into()]))],
        &[(
            "urls",
            Input::Urls((0..51).map(|i| format!("https://a{i}.example")).collect()),
        )],
        &[("type", text("card"))],
        &[("title", Input::Folder(None))],
    ] {
        assert_eq!(t.save(None, bad).unwrap_err().code, Code::Invalid);
    }
    let nowhere = Input::Folder(Some(FolderId::random()));
    assert_eq!(
        t.save(None, &[("folder", nowhere)]).unwrap_err().code,
        Code::NotFound
    );
    assert_eq!(
        t.save(Some(ItemId::random()), &[]).unwrap_err().code,
        Code::NotFound
    );
    assert!(t.list().items.is_empty());

    let id = t.login("GitHub", "sam@example.com", "one", "github.com/x");
    t.save(Some(id), &[("password", text("two"))]).unwrap();
    // Unchanged values add no history.
    t.save(Some(id), &[("password", text("two"))]).unwrap();
    let view = t.view(id);
    assert_eq!(view.history["password"].len(), 2);
    assert_eq!(view.history["password"][0].device_name, "Laptop");
    assert_eq!(t.reveal(id, "password", 1), "one");
    assert_eq!(t.reveal(id, "notes", 0), "");
    let missing = R::Reveal {
        item: id,
        field: "password".into(),
        version: 9,
    };
    assert_eq!(t.code(missing), Code::NotFound);
    t.done(R::UseVersion {
        item: id,
        field: "password".into(),
        version: 1,
    });
    assert_eq!(t.reveal(id, "password", 0), "one");

    let folder = match t
        .app(R::SaveFolder {
            folder: None,
            name: "  Work ".into(),
        })
        .unwrap()
    {
        Reply::Folder(folder) => folder,
        other => panic!("{other:?}"),
    };
    let long = R::SaveFolder {
        folder: None,
        name: "x".repeat(49),
    };
    assert_eq!(t.code(long), Code::Invalid);

    let copy = t.login("GitHub 2", "SAM@example.com", "three", "https://github.com");
    assert_eq!(t.view(copy).duplicate_of, Some(id));
    t.save(
        Some(copy),
        &[
            ("notes", text("codes in the safe")),
            ("folder", Input::Folder(Some(folder))),
        ],
    )
    .unwrap();
    t.done(R::Merge {
        into: id,
        from: copy,
    });
    let merged = t.view(id);
    assert!(merged.has_notes && merged.duplicate_of.is_none());
    assert_eq!(merged.row.folder, Some(folder));
    assert_eq!(t.reveal(id, "password", 0), "one");
    assert_eq!(t.list().trash.len(), 1);
    let gone = R::Merge {
        into: id,
        from: copy,
    };
    assert_eq!(t.code(gone), Code::NotFound);

    t.done(R::TrashFolder { folder });
    let list = t.list();
    assert_eq!((list.items.len(), list.trash.len()), (0, 2));
    assert_eq!(list.folders.len(), 1);
    assert_eq!(t.save(Some(id), &[]).unwrap_err().code, Code::NotFound);
    t.done(R::Restore { items: vec![id] });
    assert_eq!(t.list().items[0].folder, None);
    t.done(R::Purge { items: vec![copy] });
    assert!(t.list().trash.is_empty());
    t.done(R::Trash { items: vec![id] });
    assert_eq!(t.list().trash.len(), 1);
    assert_eq!(t.code(R::Trash { items: vec![copy] }), Code::NotFound);

    t.done(R::RenameVault {
        name: "Home".into(),
    });
    assert_eq!(t.status().vault_name.as_deref(), Some("Home"));
    assert_eq!(t.code(R::RenameVault { name: " ".into() }), Code::Invalid);
}

#[test]
fn a_failed_write_is_not_acknowledged() {
    let (t, _) = T::created();
    let id = t.login("A", "u", "before", "https://a.example");
    t.job(|engine| engine.fail_writes = true);
    let refused = t.save(Some(id), &[("password", text("after"))]);
    assert_eq!(refused.unwrap_err().code, Code::Storage);
    assert_eq!(t.reveal(id, "password", 0), "before");
    assert_eq!(t.view(id).history["password"].len(), 1);
    t.job(|engine| engine.fail_writes = false);
    t.save(Some(id), &[("password", text("after"))]).unwrap();
    let t = t.restart();
    t.unlock(PASSWORD).unwrap();
    assert_eq!(t.reveal(id, "password", 0), "after");
}

#[test]
fn settings_lock_and_devices() {
    let (mut t, _) = T::created();
    let settings = Settings {
        idle_minutes: None,
        sync_nearby: false,
        clear_clipboard_seconds: 5,
    };
    t.effects();
    t.done(R::SetSettings { settings });
    assert!(matches!(t.effects()[..], [Effect::IdleLimit(None)]));
    for bad in [
        Settings {
            idle_minutes: Some(241),
            ..settings
        },
        Settings {
            clear_clipboard_seconds: 0,
            ..settings
        },
    ] {
        assert_eq!(t.code(R::SetSettings { settings: bad }), Code::Invalid);
    }
    t.done(R::Copied {
        text: Text::new("secret"),
    });
    assert!(matches!(
        t.effects()[..],
        [Effect::WatchClipboard { seconds: 5, .. }]
    ));

    let devices = match t.app(R::Devices).unwrap() {
        Reply::Devices(devices) => devices,
        other => panic!("{other:?}"),
    };
    assert!(devices.len() == 1 && devices[0].this && devices[0].last_seen_ms.is_some());
    let device = devices[0].id;
    t.done(R::RenameDevice {
        device,
        name: "Desk".into(),
    });
    assert_eq!(t.code(R::RemoveDevice { device }), Code::Invalid);

    t.events();
    t.lock();
    assert_eq!(t.events(), [Event::Locked]);
    assert!(matches!(t.effects()[..], [Effect::ClearClipboard]));
    // Locking again is harmless and still answers.
    let (done, locked) = oneshot::channel();
    t.command(Command::Lock {
        reason: LockReason::Sleep,
        done,
    });
    locked.blocking_recv().unwrap();
    assert!(t.events().is_empty());
    assert_eq!(
        t.code(R::Copied {
            text: Text::new("x")
        }),
        Code::Locked
    );
    assert_eq!(t.code(R::SetSettings { settings }), Code::Locked);
    t.unlock(PASSWORD).unwrap();
    assert!(matches!(t.app(R::Settings), Ok(Reply::Settings(s)) if s == settings));
    t.effects();
    t.done(R::Quit);
    assert!(t.effects().iter().any(|e| matches!(e, Effect::Quit)));
    assert_eq!(t.state(), VaultState::Locked);
}

#[test]
fn passwords_and_recovery_files() {
    let (t, file) = T::created();
    let id = t.login("A", "u", "pw", "https://a.example");
    let change = |current: &str, new: &str| R::ChangePassword {
        current: Text::new(current),
        new: Text::new(new),
    };
    assert_eq!(t.code(change("wrong", "the next one")), Code::WrongPassword);
    assert_eq!(t.code(change(PASSWORD, "")), Code::Invalid);
    t.done(change(PASSWORD, "second one"));
    t.lock();
    assert_eq!(t.code(change("second one", "long enough")), Code::Locked);
    assert_eq!(t.unlock(PASSWORD).unwrap_err().code, Code::WrongPassword);

    let reset = |file: &[u8], new: &str| R::ResetPassword {
        file: Bytes::new(file.to_vec()),
        new: Text::new(new),
    };
    assert_eq!(
        t.code(reset(b"nonsense", "long enough")),
        Code::RecoveryFile
    );
    let (_stranger, other) = T::created();
    assert_eq!(t.code(reset(&other, "long enough")), Code::RecoveryFile);
    // The same refusals before a new password is typed, changing nothing.
    let check = |file: &[u8]| R::CheckRecoveryFile {
        file: Bytes::new(file.to_vec()),
    };
    assert_eq!(t.code(check(b"nonsense")), Code::RecoveryFile);
    assert_eq!(t.code(check(&other)), Code::RecoveryFile);
    t.done(check(&file));
    assert_eq!(t.state(), VaultState::Locked);
    t.done(reset(&file, "third one"));
    assert_eq!(t.state(), VaultState::Unlocked);
    t.done(reset(&file, "fourth one"));
    t.lock();
    t.unlock("fourth one").unwrap();
    assert!(t.status().notices.is_empty());

    let rotate = |old: Option<&[u8]>| R::PrepareRecoveryFile {
        old: old.map(|f| Bytes::new(f.to_vec())),
    };
    assert_eq!(t.code(rotate(Some(&other))), Code::RecoveryFile);
    assert_eq!(t.code(R::CommitRecoveryFile), Code::Invalid);
    let new = match t.app(rotate(Some(&file))).unwrap() {
        Reply::RecoveryFile { file, .. } => file.expose().to_vec(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        t.app_from(OTHER, R::CommitRecoveryFile).unwrap_err().code,
        Code::Invalid
    );
    t.command(Command::Closed(APP));
    assert_eq!(t.code(R::CommitRecoveryFile), Code::Invalid);
    t.app(rotate(Some(&file))).unwrap();
    t.done(R::CancelRecoveryFile);
    assert_eq!(t.code(R::CommitRecoveryFile), Code::Invalid);

    let newer = match t.app(rotate(Some(&file))).unwrap() {
        Reply::RecoveryFile { file, .. } => file.expose().to_vec(),
        other => panic!("{other:?}"),
    };
    t.done(R::CommitRecoveryFile);
    assert_eq!(t.code(rotate(Some(&file))), Code::RecoveryFile);
    assert_eq!(t.code(rotate(Some(&new))), Code::RecoveryFile);
    t.lock();
    // Says what to do: the user may well have both files at hand.
    let refused = t.app(reset(&file, "long enough")).unwrap_err();
    assert_eq!(refused.code, Code::RecoveryFile);
    assert!(refused.message.contains("newer"), "{}", refused.message);
    t.done(reset(&newer, "fifth one"));
    assert_eq!(t.reveal(id, "password", 0), "pw");
}

#[test]
fn changes_from_another_computer() {
    let (mut a, file) = T::created();
    let mut b = second(&a, &file);
    b.unlock(PASSWORD).unwrap();
    a.events();
    a.receive_from(&b);
    let added = Notice::DeviceAdded {
        device_name: "Desk".into(),
    };
    assert!(a.events().contains(&Event::Notice(added.clone())));
    assert_eq!(a.status().notices, std::slice::from_ref(&added));
    a.lock();
    assert!(a.status().notices.is_empty());
    assert!(
        a.unlock("wrong")
            .unwrap_err()
            .message
            .contains("another computer")
    );
    a.unlock(PASSWORD).unwrap();
    assert_eq!(a.status().notices, std::slice::from_ref(&added));
    a.done(R::DismissNotice { notice: added });
    assert!(a.status().notices.is_empty());

    // An item and a password change reach an unlocked computer at once.
    let id = a.login("A", "u", "pw", "https://a.example");
    a.done(R::ChangePassword {
        current: Text::new(PASSWORD),
        new: Text::new("second one"),
    });
    b.receive_from(&a);
    assert_eq!(b.reveal(id, "password", 0), "pw");
    let changed = Notice::PasswordChangedElsewhere {
        device_name: "Laptop".into(),
    };
    assert!(b.status().notices.contains(&changed));
    b.lock();
    b.unlock("second one").unwrap();

    // A locked computer keeps the old password until it has been unlocked once.
    a.done(R::ChangePassword {
        current: Text::new("second one"),
        new: Text::new("third one"),
    });
    b.lock();
    b.receive_from(&a);
    assert_eq!(b.unlock("third one").unwrap_err().code, Code::WrongPassword);
    b.unlock("second one").unwrap();
    b.lock();
    b.unlock("third one").unwrap();

    // A rotated recovery file is announced, and opens the other computer.
    let new = match a.app(R::PrepareRecoveryFile { old: None }).unwrap() {
        Reply::RecoveryFile { file, .. } => file.expose().to_vec(),
        other => panic!("{other:?}"),
    };
    a.done(R::CommitRecoveryFile);
    b.events();
    b.receive_from(&a);
    assert!(b.events().iter().any(|event| matches!(
        event,
        Event::Notice(Notice::RecoveryFileReplaced { device_name, .. }) if device_name == "Laptop"
    )));
    b.lock();
    b.done(R::ResetPassword {
        file: Bytes::new(new),
        new: Text::new("third one"),
    });
}

#[test]
fn removal_and_taking_back_control() {
    let (a, file) = T::created();
    let id = a.login("A", "u", "pw", "https://a.example");
    let mut b = second(&a, &file);
    b.unlock(PASSWORD).unwrap();
    a.receive_from(&b);
    b.receive_from(&a);
    let device = b.status().this_device.unwrap();
    a.done(R::RemoveDevice { device });
    assert_eq!(a.code(R::RemoveDevice { device }), Code::NotFound);
    b.events();
    b.effects();
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Removed);
    assert!(b.events().contains(&Event::Notice(Notice::RemovedHere)));
    assert!(
        b.effects()
            .iter()
            .any(|e| matches!(e, Effect::ClearClipboard))
    );
    assert_eq!(b.status().notices, [Notice::RemovedHere]);
    assert_eq!(b.code(R::List), Code::NotMember);
    assert_eq!(b.unlock(PASSWORD).unwrap_err().code, Code::NotMember);
    let reset = R::ResetPassword {
        file: Bytes::new(file.clone()),
        new: Text::new("long enough"),
    };
    assert_eq!(b.code(reset), Code::NotMember);
    let b = b.restart();
    assert_eq!(b.state(), VaultState::Removed);

    // What it had can still be taken out.
    let out = b.dir.join("kept.csv");
    b.done(R::Export {
        path: out.to_str().unwrap().into(),
        kind: ExportKind::Csv,
        password: Text::new(PASSWORD),
        overwrite: false,
    });
    assert!(std::fs::read_to_string(out).unwrap().contains("\"pw\""));

    // The current recovery file is the one that may sign.
    let take = |password: &str, file: &[u8]| R::TakeBackControl {
        file: Bytes::new(file.to_vec()),
        keep: Vec::new(),
        history: Vec::new(),
        password: Text::new(password),
    };
    assert_eq!(b.code(take("wrong", &file)), Code::WrongPassword);
    assert_eq!(b.code(take(PASSWORD, b"x")), Code::RecoveryFile);
    b.done(take(PASSWORD, &file));
    let status = b.status();
    assert_eq!(status.state, VaultState::Unlocked);
    assert_ne!(status.this_device, Some(device));
    assert_eq!(b.reveal(id, "password", 0), "pw");
    a.receive_from(&b);
    assert_eq!(a.state(), VaultState::Removed);
    let b = b.restart();
    b.unlock(PASSWORD).unwrap();
    assert_eq!(b.reveal(id, "password", 0), "pw");
}

#[test]
fn browser_approval() {
    let temp = tempfile::tempdir().unwrap();
    let mut t = start_on(
        temp.path().join("data"),
        Some(temp),
        Duration::from_millis(300),
    );
    assert!(matches!(
        t.connect(CHROME, SECRET),
        Ok(b::Reply::State {
            state: b::State::NoVault,
            ..
        })
    ));
    assert_eq!(
        t.browser(b::Request::Folders).unwrap_err().code,
        Code::NoVault
    );
    // "Set up Voult first" has a button, which there is nothing to approve for.
    t.effects();
    t.browser(b::Request::OpenApp).unwrap();
    assert!(matches!(
        t.effects()[..],
        [Effect::OpenWindow(Window::Main)]
    ));
    t.prepare(APP);
    t.done(R::CommitSetup);
    assert_eq!(t.connect(CHROME, "short").unwrap_err().code, Code::Invalid);
    t.events();
    t.effects();

    let ask = |t: &T, conn, n: u32| {
        let secret = format!("{n:02}{SECRET}");
        assert_eq!(
            t.connect(conn, &secret).unwrap_err().code,
            Code::NeedsApproval
        );
    };
    let state = |t: &T, conn| match t.browser_from(conn, b::Request::State).blocking_recv() {
        Ok(Ok(b::Reply::State { state, .. })) => state,
        other => panic!("{other:?}"),
    };
    t.command(Command::Peer {
        conn: CHROME,
        program: "/opt/google/chrome/chrome".into(),
    });
    ask(&t, CHROME, 0);
    let prompt = t.status().browser.unwrap();
    assert_eq!(prompt.name, "Chrome");
    // What was seen, apart from what was claimed.
    assert_eq!(prompt.program.as_deref(), Some("/opt/google/chrome/chrome"));
    assert_eq!(t.events(), [Event::BrowserRequest(prompt.clone())]);
    assert!(matches!(
        t.effects()[..],
        [Effect::OpenWindow(Window::Prompt)]
    ));
    // One question at a time.
    ask(&t, OTHER, 1);
    assert_eq!(t.status().browser, Some(prompt.clone()));
    assert_eq!(state(&t, CHROME), b::State::NeedsApproval);
    assert_eq!(
        t.browser(b::Request::Folders).unwrap_err().code,
        Code::NeedsApproval
    );
    t.done(R::PromptSeen);
    assert!(matches!(t.effects()[..], [Effect::PromptSeen]));
    t.command(Command::Closed(CHROME));
    assert_eq!(t.status().browser, None);
    assert_eq!(t.events(), [Event::BrowserRequestGone]);
    assert!(matches!(t.effects()[..], [Effect::PromptGone]));

    // Expiry, window closed and lock all end the prompt.
    ask(&t, CHROME, 0);
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(t.status().browser, None);
    ask(&t, CHROME, 0);
    t.command(Command::WindowClosed(Window::Prompt));
    assert_eq!(t.status().browser, None);
    ask(&t, CHROME, 0);
    t.lock();
    assert_eq!(t.status().browser, None);

    // Allowing needs the vault open; refusing does not.
    ask(&t, CHROME, 0);
    let shown = t.status().browser.unwrap().browser;
    let answer = |allow| R::AnswerBrowser {
        browser: shown.clone(),
        allow,
    };
    assert_eq!(t.code(answer(true)), Code::Locked);
    t.done(answer(false));
    assert_eq!(t.code(answer(false)), Code::NotFound);
    t.unlock(PASSWORD).unwrap();
    for n in 1..3 {
        ask(&t, CHROME, n);
        let browser = t.status().browser.unwrap().browser;
        t.done(R::AnswerBrowser {
            browser,
            allow: false,
        });
    }
    // Three refusals: no more questions for a while.
    ask(&t, CHROME, 3);
    assert_eq!(t.status().browser, None);
}

#[test]
fn browser_requests() {
    let (mut t, _) = T::created();
    let id = t.login("Example", "sam", "pw", "https://www.example.com");
    t.approve();
    assert!(t.events().contains(&Event::BrowserApproved));
    let browsers = match t.app(R::Browsers).unwrap() {
        Reply::Browsers(browsers) => browsers,
        other => panic!("{other:?}"),
    };
    assert_eq!(browsers[0].name, "Chrome");
    assert!(matches!(
        t.connect(CHROME, SECRET),
        Ok(b::Reply::State {
            state: b::State::Unlocked,
            ..
        })
    ));

    // Waiting for the unlock window.
    t.lock();
    assert_eq!(
        t.browser(b::Request::Folders).unwrap_err().code,
        Code::Locked
    );
    let mut waiting = t.browser_from(CHROME, b::Request::RequestUnlock);
    t.status();
    t.effects();
    assert!(waiting.try_recv().is_err());
    t.command(Command::WindowClosed(Window::Unlock));
    assert_eq!(
        waiting.blocking_recv().unwrap().unwrap_err().code,
        Code::Locked
    );
    let waiting = t.browser_from(CHROME, b::Request::RequestUnlock);
    t.status();
    assert!(matches!(
        t.effects()[..],
        [Effect::OpenWindow(Window::Unlock)]
    ));
    t.unlock(PASSWORD).unwrap();
    assert!(matches!(waiting.blocking_recv(), Ok(Ok(b::Reply::Done))));
    assert!(matches!(
        t.browser(b::Request::RequestUnlock),
        Ok(b::Reply::Done)
    ));

    let logins = |origin: &str| match t.browser(b::Request::LoginsFor {
        origin: origin.into(),
    }) {
        Ok(b::Reply::Logins(logins)) => logins,
        other => panic!("{other:?}"),
    };
    let fill = |item, origin: &str| {
        t.browser(b::Request::Fill {
            item,
            origin: origin.into(),
        })
    };
    let exact = "https://www.example.com";
    let related = "https://login.example.com";
    assert_eq!(logins(exact).len(), 1);
    assert_eq!(logins(related)[0].address, exact);
    assert!(logins("https://example.org").is_empty() && logins("www.example.com").is_empty());
    assert!(matches!(
        fill(id, exact),
        Ok(b::Reply::Credentials { username, password }) if username == "sam" && password.expose() == "pw"
    ));
    assert_eq!(fill(id, related).unwrap_err().code, Code::Invalid);
    assert_eq!(
        fill(id, "https://evil.org").unwrap_err().code,
        Code::NotFound
    );
    let link = |origin: &str| {
        t.browser(b::Request::LinkOrigin {
            item: id,
            origin: origin.into(),
        })
    };
    assert_eq!(link("https://evil.org").unwrap_err().code, Code::NotFound);
    link(related).unwrap();
    fill(id, related).unwrap();

    let check = |origin: &str, user: &str, password: &str| match t.browser(b::Request::CheckLogin {
        origin: origin.into(),
        username: user.into(),
        password: Text::new(password),
    }) {
        Ok(b::Reply::SaveOffer(offer)) => offer,
        other => panic!("{other:?}"),
    };
    assert!(matches!(check(exact, "SAM", "pw"), b::SaveOffer::Nothing));
    assert!(matches!(
        check(exact, "sam", "new"),
        b::SaveOffer::Update { item, .. } if item == id
    ));
    assert!(matches!(check(exact, "kim", "pw"), b::SaveOffer::Save));
    assert!(matches!(check(exact, "", "pw"), b::SaveOffer::Nothing));

    t.browser(b::Request::Update {
        item: id,
        origin: exact.into(),
        password: Text::new("new"),
    })
    .unwrap();
    assert_eq!(t.reveal(id, "password", 0), "new");
    let save = || {
        t.browser(b::Request::Save {
            origin: "https://www.shop.example".into(),
            username: "kim".into(),
            password: Text::new("s"),
            title: None,
            folder: None,
            favicon: Some("javascript:x".into()),
        })
    };
    let saved = |reply| match reply {
        Ok(b::Reply::Id(id)) => id,
        other => panic!("{other:?}"),
    };
    let new = saved(save());
    assert_eq!(saved(save()), new);
    let row = t.view(new).row;
    let personal = t.list().folders[0].id;
    assert_eq!(
        (row.title.as_str(), row.folder),
        ("shop.example", Some(personal))
    );
    assert!(matches!(
        t.browser(b::Request::Folders),
        Ok(b::Reply::Folders { default: Some(d), .. }) if d == personal.to_string()
    ));

    let sso = |origin: &str| match t.browser(b::Request::CheckSso {
        origin: origin.into(),
        provider: SsoProvider::Google,
    }) {
        Ok(b::Reply::SsoOffer { offer, accounts }) => (offer, accounts),
        other => panic!("{other:?}"),
    };
    let app = "https://app.example.net";
    assert!(sso(app).0);
    let save_sso = || {
        t.browser(b::Request::SaveSso {
            origin: app.into(),
            provider: SsoProvider::Google,
            account: "kim@gmail.com".into(),
            folder: Some(String::new()),
            favicon: None,
        })
    };
    let method = saved(save_sso());
    assert_eq!(saved(save_sso()), method);
    assert_eq!(t.view(method).row.folder, None);
    assert!(!sso(app).0);
    assert_eq!(sso("https://other.example.net").1, ["kim@gmail.com"]);
    assert_eq!(fill(method, app).unwrap_err().code, Code::Invalid);

    t.browser(b::Request::Never {
        origin: exact.into(),
    })
    .unwrap();
    assert!(matches!(check(exact, "kim", "pw"), b::SaveOffer::Nothing));
    let found = |text: &str| -> Vec<ItemId> {
        let text = text.into();
        match t.browser(b::Request::Search { text, page: 0 }).unwrap() {
            b::Reply::Search { items, more: false } => items.iter().map(|l| l.item).collect(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(found("SHOP").len(), 1);
    // Every address counts, not only the first; a sign-in method comes last.
    let several = t.login("Zeta", "u", "pw", "https://first.example");
    let urls = ["https://first.example", "https://mygoogle.example"].map(String::from);
    let input = Input::Urls(urls.to_vec());
    t.app(R::Save {
        item: Some(several),
        fields: [("urls".to_owned(), input)].into(),
    })
    .unwrap();
    assert_eq!(found(" Google "), [several, method]);
    assert_eq!(found("kim@gmail"), [method]);
    assert!(matches!(
        t.browser(b::Request::Reveal {
            item: id,
            field: "password".into()
        }),
        Ok(b::Reply::Secret(s)) if s.expose() == "new"
    ));
    let hidden = b::Request::Reveal {
        item: id,
        field: "urls".into(),
    };
    assert_eq!(t.browser(hidden).unwrap_err().code, Code::Invalid);
    t.browser(b::Request::OpenApp).unwrap();

    // Removal takes effect at once.
    t.done(R::RemoveBrowser {
        browser: browsers[0].id.clone(),
    });
    assert_eq!(fill(id, exact).unwrap_err().code, Code::NeedsApproval);
}

#[test]
fn import_and_export() {
    let (t, file) = T::created();
    t.login("Old", "sam", "pw", "https://old.example");
    let input = t.dir.join("in.csv");
    let mut csv = String::from("name,url,username,password,note\n");
    csv.push_str("Old,https://old.example/login,SAM,pw,\n");
    csv.push_str("Quote,https://q.example,u,\"=a\"\"b,c\",\"two\nlines\"\n");
    csv.push_str(",,,,\n");
    for i in 0..450 {
        csv.push_str(&format!("N{i},https://n{i}.example,u,p,\n"));
    }
    std::fs::write(&input, csv).unwrap();
    let preview = R::PreviewImport {
        path: input.to_str().unwrap().into(),
        recovery: None,
    };
    let commit = R::CommitImport {
        include_duplicates: false,
    };
    assert_eq!(
        t.code(R::PreviewImport {
            path: "/nonexistent".into(),
            recovery: None,
        }),
        Code::Invalid
    );
    match t.app(preview.clone()).unwrap() {
        Reply::ImportPreview(p) => {
            assert_eq!((p.logins, p.duplicates, p.skipped.len()), (452, 1, 1))
        }
        other => panic!("{other:?}"),
    }
    t.command(Command::Closed(APP));
    assert_eq!(t.code(commit.clone()), Code::Invalid);
    t.app(preview.clone()).unwrap();
    t.done(R::CancelImport);
    assert_eq!(t.code(commit.clone()), Code::Invalid);
    t.app(preview).unwrap();
    t.done(commit);
    assert_eq!(t.list().items.len(), 452);

    let export = |path: &std::path::Path, kind, password: &str| R::Export {
        path: path.to_str().unwrap().into(),
        kind,
        password: Text::new(password),
        overwrite: false,
    };
    let out = t.dir.join("out.csv");
    for kind in [ExportKind::Csv, ExportKind::Voult] {
        assert_eq!(t.code(export(&out, kind, "wrong")), Code::WrongPassword);
    }
    t.done(export(&out, ExportKind::Csv, PASSWORD));
    assert_eq!(
        t.code(export(&out, ExportKind::Csv, PASSWORD)),
        Code::Exists
    );
    // Replaced only when asked to, after the password, and by a new file.
    let over = |password: &str| R::Export {
        path: out.to_str().unwrap().into(),
        kind: ExportKind::Csv,
        password: Text::new(password),
        overwrite: true,
    };
    std::fs::write(&out, "older").unwrap();
    assert_eq!(t.code(over("wrong")), Code::WrongPassword);
    let mut old = std::fs::File::open(&out).unwrap();
    t.done(over(PASSWORD));
    let mut kept = String::new();
    std::io::Read::read_to_string(&mut old, &mut kept).unwrap();
    assert_eq!(kept, "older");
    assert!(
        std::fs::read_dir(&t.dir)
            .unwrap()
            .all(|f| { !f.unwrap().path().extension().is_some_and(|e| e == "part") })
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let written = std::fs::read(&out).unwrap();
    let parsed = voult_core::import::parse(voult_core::import::Source::VoultCsv, &written).unwrap();
    assert_eq!(parsed.drafts.len(), 452);
    let quoted = parsed.drafts.iter().find(|d| d.title == "Quote").unwrap();
    assert_eq!(quoted.password.expose(), "=a\"b,c");
    assert_eq!(quoted.notes.expose(), "two\nlines");

    let sealed = t.dir.join("out.voult");
    t.done(export(&sealed, ExportKind::Voult, PASSWORD));
    let bytes = std::fs::read(&sealed).unwrap();
    assert!(!bytes.windows(5).any(|w| w == b"Quote"));
    let opened = voult_core::import::open_export(&bytes, &file).unwrap();
    assert_eq!((opened.items.len(), opened.folders.len()), (452, 1));
    let quoted = opened.items.iter().find(|i| i.title == "Quote").unwrap();
    assert_eq!(quoted.password.expose(), "=a\"b,c");
}

#[test]
fn a_secret_copied_as_the_vault_locks_is_still_cleared() {
    let (mut t, _) = T::created();
    t.approve();
    t.lock();
    t.effects();
    let copied = R::Copied {
        text: Text::new("secret"),
    };
    assert_eq!(t.code(copied), Code::Locked);
    assert!(matches!(
        t.effects()[..],
        [Effect::WatchClipboard { .. }, Effect::ClearClipboard]
    ));
    let copied = b::Request::Copied {
        text: Text::new("secret"),
    };
    assert_eq!(t.browser(copied).unwrap_err().code, Code::Locked);
    assert!(matches!(
        t.effects()[..],
        [Effect::WatchClipboard { .. }, Effect::ClearClipboard]
    ));
}

#[test]
fn a_browser_reaches_logins_only() {
    let (t, _) = T::created();
    let id = t.login("Example", "sam", "pw", "https://example.com");
    t.save(Some(id), &[("type", text("note"))]).unwrap();
    t.approve();
    let origin = "https://example.com".to_owned();
    for request in [
        b::Request::Fill {
            item: id,
            origin: origin.clone(),
        },
        b::Request::Reveal {
            item: id,
            field: "password".into(),
        },
        b::Request::Update {
            item: id,
            origin: origin.clone(),
            password: Text::new("new"),
        },
        b::Request::LinkOrigin {
            item: id,
            origin: origin.clone(),
        },
    ] {
        assert_eq!(t.browser(request).unwrap_err().code, Code::NotFound);
    }
}

/// Three computers, all in step, and the recovery file.
fn three() -> (T, T, T, Vec<u8>) {
    let (a, file) = T::created();
    let b = second(&a, &file);
    a.receive_from(&b);
    let c = second(&a, &file);
    a.receive_from(&c);
    b.receive_from(&a);
    c.receive_from(&a);
    (a, b, c, file)
}

#[test]
fn a_removal_overridden_elsewhere_lets_the_computer_back_in() {
    let (a, mut b, c, file) = three();
    b.unlock(PASSWORD).unwrap();
    c.unlock(PASSWORD).unwrap();
    b.approve();
    b.connect(OTHER, &format!("x{SECRET}")).unwrap_err();
    assert!(b.status().browser.is_some());
    let device = b.status().this_device.unwrap();
    c.done(R::RemoveDevice { device });
    // A takes back control without having seen that.
    a.done(R::TakeBackControl {
        file: Bytes::new(file),
        keep: vec![device],
        history: Vec::new(),
        password: Text::new(PASSWORD),
    });
    b.events();
    b.receive_from(&c);
    assert_eq!(b.state(), VaultState::Removed);
    // The waiting browser question cannot be answered any more.
    assert_eq!(b.status().browser, None);
    assert!(b.events().contains(&Event::BrowserRequestGone));
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Locked);
    b.unlock(PASSWORD).unwrap();
}

#[test]
fn a_removal_takes_effect_when_a_later_write_fails() {
    let (a, b, _c, _) = three();
    b.unlock(PASSWORD).unwrap();
    let device = b.status().this_device.unwrap();
    a.done(R::RemoveDevice { device });
    b.job(|engine| engine.fail_writes = true);
    let received = block(b.peer.take("peer".into(), a.frames())).unwrap();
    assert_eq!(received.unwrap_err().code, Code::Storage);
    assert_eq!(b.state(), VaultState::Removed);
}

#[test]
fn a_notice_that_cannot_be_dismissed_stays() {
    let (a, file) = T::created();
    let b = second(&a, &file);
    a.receive_from(&b);
    let notice = a.status().notices[0].clone();
    a.job(|engine| engine.fail_writes = true);
    let dismiss = R::DismissNotice { notice };
    assert_eq!(a.code(dismiss), Code::Storage);
    assert_eq!(a.status().notices.len(), 1);
}

#[test]
fn an_interrupted_import_does_not_repeat_what_got_in() {
    let (t, _) = T::created();
    let input = t.dir.join("in.csv");
    let mut csv = String::from("name,url,username,password,note\n");
    for i in 0..450 {
        csv.push_str(&format!("N{i},https://n{i}.example,u,p,\n"));
    }
    std::fs::write(&input, csv).unwrap();
    t.app(R::PreviewImport {
        path: input.to_str().unwrap().into(),
        recovery: None,
    })
    .unwrap();
    let commit = R::CommitImport {
        include_duplicates: true,
    };
    t.job(|engine| engine.writes_left = Some(1));
    assert_eq!(t.code(commit.clone()), Code::Storage);
    assert_eq!(t.list().items.len(), 200);
    t.job(|engine| (engine.writes_left, engine.fail_writes) = (None, false));
    t.done(commit);
    assert_eq!(t.list().items.len(), 450);
}

/// Whether the mapping that holds `at` is locked into memory.
fn locked_into_memory(at: *const u8) -> bool {
    let at = at as usize;
    let maps = std::fs::read_to_string("/proc/self/smaps").expect("smaps");
    let mut inside = false;
    for line in maps.lines() {
        let range = line.split_once(' ').and_then(|(r, _)| r.split_once('-'));
        if let Some((from, to)) = range
            && let (Ok(from), Ok(to)) = (
                usize::from_str_radix(from, 16),
                usize::from_str_radix(to, 16),
            )
        {
            inside = (from..to).contains(&at);
        } else if inside && line.starts_with("VmFlags:") {
            return line.split_whitespace().any(|flag| flag == "lo");
        }
    }
    false
}

/// Locks do not stack: releasing the old keys' pages after locking the new ones
/// unlocks whatever the two share, and small allocations do share.
#[test]
fn the_keys_of_a_new_password_stay_out_of_swap() {
    use voult_core::crypto::{DeviceKeys, Key, PasswordRecord, RecoverySecret};
    use voult_core::vault::Vault;
    use voult_store::LocalKeys;

    let device = DeviceKeys::generate();
    let (vault, _) = Vault::create(
        "v",
        "d",
        PasswordRecord::cheap(PASSWORD),
        &RecoverySecret::generate(),
        device.clone(),
        1,
    )
    .expect("vault");
    let keys = LocalKeys {
        root: Key::random(),
        device: device.clone(),
    };
    let mut open = super::Open::new(vault, keys);
    for _ in 0..8 {
        open.set_keys(LocalKeys {
            root: Key::random(),
            device: open.keys.device.clone(),
        });
        let [sign, kem, net] = open.keys.device.expose();
        for key in [open.keys.root.expose(), sign, kem, net] {
            assert!(locked_into_memory(key.as_ptr()));
        }
    }
}

/// Removed while locked, nothing can be opened, but the cloud sign-in still
/// has to go.
#[test]
fn a_computer_removed_while_locked_forgets_its_cloud_sign_in() {
    let (a, b, _c, _) = three();
    b.unlock(PASSWORD).unwrap();
    b.job(|engine| {
        let secret = voult_sync::signin::Secret::new("refresh-token".to_owned());
        engine.linked(voult_proto::app::Provider::Drive, secret);
    });
    b.done(R::Lock);
    let device = b.status().this_device.unwrap();
    a.done(R::RemoveDevice { device });
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Removed);
    let store = Store::open(&b.dir).unwrap().unwrap();
    let keys = store.unlock(PASSWORD).unwrap();
    assert!(store.secret(&keys, "mailbox").unwrap().is_none());
}

#[test]
fn a_lost_recovery_file_is_told_until_a_new_one_is_made() {
    let (mut a, b, _c, _) = three();
    b.unlock(PASSWORD).unwrap();
    let made = a.status().recovery_made_ms.unwrap();
    let device = b.status().this_device.unwrap();
    let added = |t: &T| match t.app(R::Devices).unwrap() {
        Reply::Devices(all) => all.iter().find(|d| d.id == device).unwrap().added_ms,
        other => panic!("{other:?}"),
    };
    assert!(added(&a) >= made);
    let rotate = |t: &T| {
        t.app(R::PrepareRecoveryFile { old: None }).unwrap();
        t.done(R::CommitRecoveryFile);
    };
    std::thread::sleep(Duration::from_millis(2));
    rotate(&b);
    a.receive_from(&b);
    assert!(a.status().recovery_made_ms.unwrap() > added(&a));
    assert!(!a.status().recovery_file_lost);

    // Made without the old file, it goes with the computer that made it.
    a.events();
    a.done(R::RemoveDevice { device });
    assert!(a.events().contains(&Event::RecoveryFileLost { lost: true }));
    let status = a.status();
    assert!(status.recovery_file_lost);
    assert_eq!(status.recovery_made_ms, None);
    a.lock();
    assert!(a.status().recovery_file_lost);
    a.unlock(PASSWORD).unwrap();
    rotate(&a);
    assert!(!a.status().recovery_file_lost);
}

#[test]
fn giving_up_signing_in_again_keeps_the_account() {
    let (t, _) = T::created();
    t.job(|engine| {
        let secret = voult_sync::signin::Secret::new("refresh-token".to_owned());
        engine.linked(voult_proto::app::Provider::Drive, secret);
        engine.report_signing_in(Some(voult_proto::app::SigningIn::Browser));
    });
    t.done(R::CancelSignIn);
    let sync = t.status().sync;
    assert_eq!(sync.signing_in, None);
    assert_eq!(sync.mailbox, Some(voult_proto::app::Provider::Drive));
}

/// What a user would compare between two vaults, items by title.
fn contents(t: &T) -> BTreeMap<String, Vec<String>> {
    let list = t.list();
    list.items
        .iter()
        .map(|row| {
            let view = t.view(row.id);
            let field = |name: &str| match view.history.contains_key(name) {
                true => t.reveal(row.id, name, 0),
                false => String::new(),
            };
            let folder = list.folders.iter().find(|f| Some(f.id) == view.row.folder);
            let all = vec![
                format!("{:?}", view.row.kind),
                view.row.username.clone(),
                field("password"),
                view.row.urls.join(" "),
                field("notes"),
                folder.map_or(String::new(), |f| f.name.clone()),
            ];
            (view.row.title.clone(), all)
        })
        .collect()
}

#[test]
fn an_export_fills_a_new_vault_with_what_was_in_the_old_one() {
    let (a, file) = T::created();
    let folder = |name: &str| match a
        .app(R::SaveFolder {
            folder: None,
            name: name.into(),
        })
        .unwrap()
    {
        Reply::Folder(id) => id,
        other => panic!("{other:?}"),
    };
    // "Personal" is there from the start.
    let folders = [a.list().folders[0].id, folder("Travail, \"été\" 東京")];
    for i in 0..500 {
        let title = format!("T{i} ü, \"q\" 鍵");
        let mut list = vec![("title", text(&title))];
        match i % 5 {
            // A note: nothing but text, over several lines.
            0 => {
                let note = format!("line {i}\nsecond, \"quoted\"\n\nlast");
                list.push(("type", text("note")));
                list.push(("notes", text(&note)));
                list.push(("folder", Input::Folder(Some(folders[1]))));
                a.save(None, &list).unwrap();
            }
            // Empty fields: a title alone.
            1 => {
                a.save(None, &list).unwrap();
            }
            _ => {
                let user = format!("usér,{i}");
                let password = format!("=p\"{i},\nx ");
                let urls = vec![
                    format!("https://a{i}.example"),
                    format!("https://b{i}.example:8443"),
                ];
                list.push(("username", text(&user)));
                list.push(("password", text(&password)));
                list.push(("urls", Input::Urls(urls)));
                list.push(("folder", Input::Folder(Some(folders[i % 2]))));
                a.save(None, &list).unwrap();
            }
        }
    }
    // One account kept twice: both are the user's, so both come back.
    for title in ["Home router", "Office router"] {
        let list = [
            ("title", text(title)),
            ("password", text("admin")),
            ("urls", Input::Urls(vec!["https://router.example".into()])),
        ];
        a.save(None, &list).unwrap();
    }
    let before = contents(&a);
    assert_eq!(before.len(), 502);
    for (kind, name) in [(ExportKind::Csv, "x.csv"), (ExportKind::Voult, "x.voult")] {
        let out = a.dir.join(name);
        a.done(R::Export {
            path: out.to_str().unwrap().into(),
            kind,
            password: Text::new(PASSWORD),
            overwrite: false,
        });
        let (b, _) = T::created();
        let preview = |recovery: Option<&[u8]>| R::PreviewImport {
            path: out.to_str().unwrap().into(),
            recovery: recovery.map(|file| Bytes::new(file.to_vec())),
        };
        let recovery = (kind == ExportKind::Voult).then_some(&file[..]);
        if recovery.is_some() {
            let asked = b.app(preview(None)).unwrap();
            assert!(matches!(asked, Reply::NeedsRecoveryFile), "{asked:?}");
        }
        match b.app(preview(recovery)).unwrap() {
            Reply::ImportPreview(p) => {
                let counts = (p.logins, p.notes, p.duplicates, p.skipped.len());
                assert_eq!(counts, (402, 100, 0, 0), "{kind:?}");
            }
            other => panic!("{other:?}"),
        }
        b.done(R::CommitImport {
            include_duplicates: false,
        });
        assert_eq!(contents(&b), before, "{kind:?}");
        // "Personal" was there already: matched by name, not made twice.
        assert_eq!(b.list().folders.len(), 2);
    }
}
