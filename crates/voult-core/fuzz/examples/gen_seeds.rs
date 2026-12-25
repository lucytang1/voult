//! Writes `seeds/<target>/` from the real encoders and `testdata/`.

use std::fs;
use std::io::Read;
use std::path::Path;

use voult_core::crypto::{PasswordRecord, SealedEpochKey};
use voult_core::member::{Cosign, MemberOp};
use voult_core::ops::{self, Op, Secret, Value};
use voult_core::recovery::{self, RecoveryFile};
use voult_core::testkit::{identity, password, recovery_secret};
use voult_core::vault::Vault;
use voult_core::{EpochId, FolderId, ItemId, VaultId, crypto::Principal, pack};
use voult_core_fuzz::{DATA, EPOCH, TWO_PARENTS, genesis, run_member_script, step};

fn put(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target);
    fs::create_dir_all(&dir).expect("seed dir");
    fs::write(dir.join(name), bytes).expect("seed");
}

fn testdata(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
    fs::read(dir.join(name)).expect("testdata")
}

fn sealed(epoch: EpochId, n: u32) -> SealedEpochKey {
    SealedEpochKey {
        epoch,
        recipient: identity(n).pubs().id(),
        sealed: vec![0; 80],
    }
}

fn main() {
    let secret = recovery_secret(0);
    let record: PasswordRecord = password(0);
    let (mut vault, mut frames) =
        Vault::create("Home", "Laptop", record.clone(), &secret, identity(2), 1).expect("vault");
    frames.extend(
        vault
            .add_device(identity(3).pubs(), "Desk", 2)
            .expect("add"),
    );
    for (i, f) in frames.iter().enumerate() {
        put("frame_parse", &format!("frame{i}"), f.bytes());
    }
    put("frame_parse", "genesis", genesis().bytes());
    for (i, p) in pack::encode(frames.iter().map(|f| f.bytes()))
        .iter()
        .enumerate()
    {
        put("pack_decode", &format!("vault{i}"), p);
    }

    let item = ItemId([1; 16]);
    let folder = FolderId([2; 16]);
    let set = |field: &str, value| Op::Set {
        item,
        field: field.to_owned(),
        value,
    };
    let all = vec![
        set("title", Value::Text("Mail".to_owned())),
        set("password", Value::Secret(Secret::new("hunter2"))),
        set("urls", Value::UrlList(vec!["https://a.example".to_owned()])),
        set("notes", Value::Note(Secret::new("note"))),
        set("sso", Value::SsoList(Vec::new())),
        set("x", Value::Empty),
        set(
            "y",
            Value::Unknown {
                kind: 99,
                bytes: vec![1, 2],
            },
        ),
        Op::Trash { item },
        Op::Restore { item },
        Op::Purge { item },
        Op::FolderSet {
            folder,
            name: "Work".to_owned(),
        },
        Op::FolderTrash { folder },
        Op::VaultSet {
            key: "name".to_owned(),
            value: Value::Text("Home".to_owned()),
        },
        Op::PasswordSet(record),
        Op::Unknown {
            kind: 500,
            bytes: vec![3],
        },
    ];
    put("ops_decode", "all", &ops::encode(&all));
    put("ops_decode", "one", &ops::encode(&all[..1]));

    let old = recovery_secret(0).keys();
    let new = recovery_secret(1).keys();
    let e = |n| EpochId([n; 32]);
    let add = |n| MemberOp::Add {
        device: identity(n).pubs(),
        sealed: vec![sealed(EPOCH, n)],
    };
    let remove = |n: u32| MemberOp::Remove {
        device: identity(n).pubs().id(),
        epoch: e(8),
        sealed: vec![sealed(e(8), 2)],
    };
    let epoch = MemberOp::Epoch {
        epoch: e(9),
        sealed: vec![sealed(e(9), 2)],
    };
    let share = MemberOp::Share {
        sealed: vec![sealed(EPOCH, 3)],
    };
    let reset = MemberOp::Reset {
        members: vec![identity(4).pubs()],
        keep: vec![identity(3).pubs().id()],
        epoch: e(10),
        sealed: vec![sealed(e(10), 4)],
    };
    let rotate = MemberOp::RotateRecovery {
        recovery: new.pubs(),
        epoch: e(11),
        sealed: vec![sealed(e(11), 2)],
        // Signed by the script runner, which knows where the frame goes.
        cosign: Some(Cosign {
            old: old.id(),
            signature: vec![0; 64],
        }),
    };
    // Signer bytes: 0 is the recovery key, 2 the first device (see `signer`).
    let linear = [
        step(0, 2, 0, 0, &add(3).encode()),
        step(DATA, 3, 0, 0, b"data"),
        step(0, 3, 0, 0, &share.encode()),
        step(0, 2, 0, 0, &epoch.encode()),
        step(0, 2, 0, 0, &remove(3).encode()),
    ];
    // Two devices remove each other concurrently, then a frame merges both.
    let fork = [
        step(0, 2, 0, 0, &add(3).encode()),
        step(0, 2, 0, 0, &remove(3).encode()),
        step(0, 3, 1, 0, &remove(2).encode()),
        step(DATA, 3, 0, 0, b"data"),
        step(TWO_PARENTS, 0, 1, 2, &epoch.encode()),
    ];
    let recovery = [
        step(0, 2, 0, 0, &add(3).encode()),
        step(0, 0, 0, 0, &reset.encode()),
        step(0, 4, 0, 0, &rotate.encode()),
        step(0, 1, 0, 0, &reset.encode()),
        step(0, 0, 2, 0, &reset.encode()),
    ];
    for (name, script) in [
        ("linear", &linear),
        ("fork", &fork),
        ("recovery", &recovery),
    ] {
        let script = script.concat();
        println!(
            "member {name}: {} of 5 steps admitted",
            run_member_script(&script)
        );
        put("member_insert", name, &script);
    }

    let vault_id: VaultId = genesis().hash().into();
    let kit = recovery::build(
        &RecoveryFile { vault_id, secret },
        Some("Home"),
        1_700_000_000_000,
    );
    put("recovery_pdf", "built", &kit);
    put("recovery_pdf", "testdata", &testdata("recovery-v2.pdf"));
    put(
        "recovery_pdf",
        "payload",
        format!("VOULT-RECOVERY-V2 vault={vault_id} key=0000-0000-0000-0000-0000-0000-0000-0000")
            .as_bytes(),
    );

    put("import_bitwarden", "testdata", &testdata("bitwarden.json"));
    put(
        "import_1password_csv",
        "testdata",
        &testdata("1password.csv"),
    );
    put("import_chrome_csv", "testdata", &testdata("chrome.csv"));
    let pux = testdata("1password.1pux");
    put("import_1pux", "testdata", &pux);
    let mut export = Vec::new();
    zip::ZipArchive::new(std::io::Cursor::new(&pux))
        .expect("1pux")
        .by_name("export.data")
        .expect("export.data")
        .read_to_end(&mut export)
        .expect("read");
    put("import_1pux", "export_data", &export);
}
