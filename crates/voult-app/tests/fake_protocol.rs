//! `scripts/test-desktop/fake_voultd.py` must speak the protocol exactly, or the
//! screens built against it are wrong. Every request is sent with the real types
//! and every reply decoded with them. No window is opened.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use voult_core::generator::Options;
use voult_proto::app::*;
use voult_proto::*;

struct Fake(Child, std::path::PathBuf);

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

struct Client(UnixStream, u64);

impl Client {
    fn ask(&mut self, body: Request) -> Result<Reply, Error> {
        self.1 += 1;
        write(&mut self.0, &Envelope { id: self.1, body }).unwrap();
        loop {
            match read::<ServerMessage<Reply>>(&mut self.0, MAX_APP).unwrap() {
                Some(ServerMessage::Reply { id, result }) if id == self.1 => return result,
                Some(_) => {}
                None => panic!("the fake daemon closed the connection"),
            }
        }
    }

    fn ok(&mut self, body: Request) -> Reply {
        let name = format!("{body:?}");
        self.ask(body).unwrap_or_else(|e| panic!("{name}: {e:?}"))
    }
}

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/test-desktop/fake_voultd.py"
);

/// Starts a fake in a directory of its own and greets it as the app does.
fn start(tag: &str, args: &[&str]) -> (Fake, Client) {
    let runtime = std::env::temp_dir().join(format!("voult-fake-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&runtime).unwrap();
    let mut child = Command::new("python3")
        .args(["-B", SCRIPT])
        .args(args)
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let fake = Fake(child, runtime.clone());

    let mut stream = UnixStream::connect(runtime.join("voult/daemon.sock")).unwrap();
    let hello = Hello {
        protocol: PROTOCOL,
        role: Role::App,
    };
    write(&mut stream, &hello).unwrap();
    read::<HelloReply>(&mut stream, MAX_APP).unwrap().unwrap();
    (fake, Client(stream, 0))
}

impl Fake {
    fn control(&self, command: &str) {
        let mut stream = UnixStream::connect(self.1.join("voult/fake.sock")).unwrap();
        writeln!(stream, "{command}").unwrap();
        BufReader::new(stream)
            .read_line(&mut String::new())
            .unwrap();
    }
}

fn password() -> Text {
    Text::new("correct horse battery")
}

fn status(c: &mut Client) -> Status {
    match c.ok(Request::Status) {
        Reply::Status(status) => status,
        other => panic!("{other:?}"),
    }
}

/// Waits for the fake to get there by itself.
fn until(c: &mut Client, reached: impl Fn(&Status) -> bool) {
    for _ in 0..100 {
        if reached(&status(c)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("never reached: {:?}", status(c));
}

#[test]
fn every_reply_decodes() {
    let (fake, mut c) = start(
        "main",
        &[
            "--state",
            "locked",
            "--join-prompt",
            "--browser-prompt",
            "--sync",
            "synced",
        ],
    );

    c.ok(Request::Subscribe);
    assert_eq!(c.ask(Request::List).unwrap_err().code, Code::Locked);
    c.ok(Request::Unlock {
        password: password(),
    });
    assert!(matches!(c.ok(Request::Status), Reply::Status(s) if s.join.is_some()));
    let Reply::List(list) = c.ok(Request::List) else {
        panic!("no list")
    };
    let item = list.items[0].id;
    let github = list.items.iter().find(|i| i.title == "GitHub").unwrap().id;
    assert!(matches!(c.ok(Request::Item { item: github }), Reply::Item(v) if v.row.two_versions));
    let reveal = |version| Request::Reveal {
        item: github,
        field: "password".into(),
        version,
    };
    assert!(matches!(c.ok(reveal(1)), Reply::Secret(_)));
    let fields = BTreeMap::from([
        ("title".into(), Input::Text(Text::new("New"))),
        ("urls".into(), Input::Urls(vec!["https://x.example".into()])),
        ("sso".into(), Input::Sso(Vec::new())),
        ("folder".into(), Input::Folder(None)),
        ("notes".into(), Input::Clear),
    ]);
    assert!(matches!(
        c.ok(Request::Save { item: None, fields }),
        Reply::Id(_)
    ));
    c.ok(Request::Trash { items: vec![item] });
    c.ok(Request::Restore { items: vec![item] });
    c.ok(Request::Purge { items: vec![item] });
    c.ok(Request::UseVersion {
        item: github,
        field: "password".into(),
        version: 1,
    });
    c.ok(Request::Merge {
        into: github,
        from: list.items[1].id,
    });
    let Reply::Folder(folder) = c.ok(Request::SaveFolder {
        folder: None,
        name: "F".into(),
    }) else {
        panic!("no folder")
    };
    c.ok(Request::TrashFolder { folder });
    c.ok(Request::RenameVault { name: "V".into() });
    c.ok(Request::Copied { text: password() });
    assert!(matches!(
        c.ok(Request::Generate {
            options: Options::default()
        }),
        Reply::Password(_)
    ));
    assert!(matches!(
        c.ok(Request::Strength {
            password: password(),
            context: Vec::new()
        }),
        Reply::Strength(_)
    ));
    let Reply::Devices(devices) = c.ok(Request::Devices) else {
        panic!("no devices")
    };
    let device = devices.iter().find(|d| !d.this).unwrap().id;
    c.ok(Request::RenameDevice {
        device,
        name: "Old".into(),
    });
    c.ok(Request::RemoveDevice { device });
    c.ok(Request::MoveItems {
        items: vec![github],
        folder: None,
    });
    c.ok(Request::AllowNearby { on: true });
    assert!(status(&mut c).sync.joinable_until_ms.is_some());
    c.ok(Request::AnswerJoin {
        session: "s1".into(),
        allow: true,
    });
    c.ok(Request::AnswerBrowser {
        browser: "b2".into(),
        allow: true,
    });
    assert!(matches!(c.ok(Request::Browsers), Reply::Browsers(b) if b.len() == 2));
    c.ok(Request::RemoveBrowser {
        browser: "b2".into(),
    });
    let Reply::Settings(settings) = c.ok(Request::Settings) else {
        panic!("no settings")
    };
    c.ok(Request::SetSettings { settings });
    assert!(matches!(
        c.ok(Request::ConnectMailbox {
            provider: Provider::Dropbox
        }),
        Reply::OpenUrl(_)
    ));
    assert_eq!(status(&mut c).sync.signing_in, Some(SigningIn::Browser));
    c.ok(Request::CancelSignIn);
    assert_eq!(status(&mut c).sync.signing_in, None);
    fake.control(r#"{"cmd": "sign_in", "mode": "code"}"#);
    c.ok(Request::ConnectMailbox {
        provider: Provider::Dropbox,
    });
    assert_eq!(status(&mut c).sync.signing_in, Some(SigningIn::Code));
    c.ok(Request::MailboxCode { code: password() });
    c.ok(Request::SyncNow);
    c.ok(Request::DisconnectMailbox);
    fake.control(r#"{"cmd": "recovery_lost"}"#);
    let lost = status(&mut c);
    assert!(lost.recovery_file_lost && lost.recovery_made_ms.is_none());
    let Reply::RecoveryFile { file, .. } = c.ok(Request::PrepareRecoveryFile { old: None }) else {
        panic!("no file")
    };
    c.ok(Request::CommitRecoveryFile);
    let made = status(&mut c);
    assert!(!made.recovery_file_lost && made.recovery_made_ms.is_some());
    c.ok(Request::CancelRecoveryFile);
    let Reply::TakeBackChoices { members, removed } =
        c.ok(Request::TakeBackChoices { password: None })
    else {
        panic!("no choices")
    };
    assert!(members.iter().chain(&removed).all(|d| !d.this));
    fake.control(r#"{"cmd": "take_back_undone"}"#);
    assert!(status(&mut c).take_back_undone);
    c.ok(Request::DismissTakeBackUndone);
    assert!(!status(&mut c).take_back_undone);
    c.ok(Request::TakeBackControl {
        file: file.clone(),
        keep: Vec::new(),
        history: Vec::new(),
        password: password(),
    });
    assert!(matches!(
        c.ok(Request::PreviewImport {
            path: SCRIPT.into(),
            recovery: None,
        }),
        Reply::ImportPreview(_)
    ));
    c.ok(Request::CommitImport {
        include_duplicates: true,
    });
    assert_eq!(
        c.ask(Request::CommitImport {
            include_duplicates: true
        })
        .unwrap_err()
        .code,
        Code::Invalid
    );
    c.ok(Request::CancelImport);
    let export = Request::Export {
        path: fake.1.join("export").display().to_string(),
        kind: ExportKind::Csv,
        password: password(),
        overwrite: false,
    };
    c.ok(export.clone());
    assert_eq!(c.ask(export.clone()).unwrap_err().code, Code::Exists);
    c.ok(Request::Export {
        path: fake.1.join("export").display().to_string(),
        kind: ExportKind::Csv,
        password: password(),
        overwrite: true,
    });
    c.ok(Request::ChangePassword {
        current: password(),
        new: password(),
    });
    c.ok(Request::ResetPassword {
        file: file.clone(),
        new: password(),
    });
    c.ok(Request::Activity);
    c.ok(Request::Lock);

    fake.control(r#"{"cmd": "remove"}"#);
    assert_eq!(status(&mut c).state, VaultState::Removed);
    assert_eq!(status(&mut c).notices, [Notice::RemovedHere]);
    assert_eq!(c.ask(Request::List).unwrap_err().code, Code::NotMember);
    c.ok(Request::StartOver);
    assert_eq!(status(&mut c).state, VaultState::None);
}

#[test]
fn a_new_computer_decodes() {
    let (_fake, mut c) = start("new", &["--state", "none"]);
    c.ok(Request::Subscribe);
    c.ok(Request::StartJoin {
        device_name: "D".into(),
        mailbox: false,
    });
    assert_eq!(status(&mut c).joining, Some(Joining::Searching));
    until(&mut c, |s| {
        matches!(
            s.joining,
            Some(Joining::Compare {
                confirmed: false,
                ..
            })
        )
    });
    c.ok(Request::ConfirmJoin);
    until(&mut c, |s| s.joining == Some(Joining::Password));
    c.ok(Request::CancelJoin);
    assert_eq!(
        c.ask(Request::FinishJoin {
            password: password()
        })
        .unwrap_err()
        .code,
        Code::Invalid
    );

    assert_eq!(c.ask(Request::CommitSetup).unwrap_err().code, Code::Invalid);
    let prepare = Request::PrepareVault {
        name: "N".into(),
        device_name: "D".into(),
        password: password(),
    };
    let Reply::RecoveryFile { file, .. } = c.ok(prepare.clone()) else {
        panic!("no file")
    };
    c.ok(Request::CancelSetup);
    c.ok(Request::ConnectMailbox {
        provider: Provider::Drive,
    });
    until(&mut c, |s| s.sync.mailbox == Some(Provider::Drive));
    c.ok(Request::PrepareRestore {
        file,
        device_name: "D".into(),
        password: password(),
        partial: false,
    });
    c.ok(Request::CommitSetup);
    assert_eq!(c.ask(prepare).unwrap_err().code, Code::VaultExists);
}
