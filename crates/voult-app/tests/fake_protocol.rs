//! `scripts/test-desktop/fake_voultd.py` must speak the protocol exactly, or the
//! screens built against it are wrong. Every request is sent with the real types
//! and every reply decoded with them. No window is opened.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};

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

#[test]
fn every_reply_decodes() {
    let runtime = std::env::temp_dir().join(format!("voult-fake-{}", std::process::id()));
    std::fs::create_dir_all(&runtime).unwrap();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/test-desktop/fake_voultd.py"
    );
    let mut child = Command::new("python3")
        .args(["-B", script, "--state", "locked", "--join-prompt"])
        .args(["--browser-prompt", "--sync", "synced"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let _fake = Fake(child, runtime.clone());

    let mut stream = UnixStream::connect(runtime.join("voult/daemon.sock")).unwrap();
    let hello = Hello {
        protocol: PROTOCOL,
        role: Role::App,
    };
    write(&mut stream, &hello).unwrap();
    read::<HelloReply>(&mut stream, MAX_APP).unwrap().unwrap();
    let mut c = Client(stream, 0);
    let password = || Text::new("correct horse battery");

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
    c.ok(Request::AllowNearby { on: true });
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
    c.ok(Request::MailboxCode { code: password() });
    c.ok(Request::SyncNow);
    c.ok(Request::DisconnectMailbox);
    let Reply::RecoveryFile { file, .. } = c.ok(Request::PrepareRecoveryFile { old: None }) else {
        panic!("no file")
    };
    c.ok(Request::CommitRecoveryFile);
    c.ok(Request::CancelRecoveryFile);
    c.ok(Request::TakeBackControl {
        file: file.clone(),
        keep: Vec::new(),
        password: password(),
    });
    assert!(matches!(
        c.ok(Request::PreviewImport {
            path: script.into()
        }),
        Reply::ImportPreview(_)
    ));
    c.ok(Request::CommitImport {
        include_duplicates: true,
    });
    c.ok(Request::CancelImport);
    let path = runtime.join("export").display().to_string();
    c.ok(Request::Export {
        path,
        kind: ExportKind::Csv,
        password: password(),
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

    c.ok(Request::StartJoin {
        device_name: "D".into(),
        mailbox: false,
    });
    assert!(
        matches!(c.ok(Request::Status), Reply::Status(s) if s.joining == Some(Joining::Searching))
    );
    c.ok(Request::FinishJoin {
        password: password(),
    });
    c.ok(Request::CancelJoin);
    c.ok(Request::PrepareVault {
        name: "N".into(),
        device_name: "D".into(),
        password: password(),
    });
    c.ok(Request::PrepareRestore {
        file,
        device_name: "D".into(),
        password: password(),
    });
    c.ok(Request::CommitSetup);
    c.ok(Request::CancelSetup);
}
