//! "Remove from this computer": `RemoveVaultHere`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::*;

impl T {
    fn remove(&self) -> R {
        R::RemoveVaultHere {
            vault: self.status().vault_id.unwrap(),
        }
    }

    fn files(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.dir).unwrap();
        let mut names: Vec<String> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn gone(t: &T) {
    let status = t.status();
    assert_eq!(status.state, VaultState::None);
    assert_eq!((status.vault_id, status.this_device), (None, None));
    assert_eq!(status.sync.mailbox, None);
    assert_eq!(status.browser, None);
}

#[test]
fn a_vault_is_removed_whether_locked_or_not() {
    for locked in [false, true] {
        let (mut t, _) = T::created();
        let old = t.status().vault_id.unwrap();
        t.login("A", "u", "pw", "https://a.example");
        t.job(|engine| {
            let secret = voult_sync::signin::Secret::new("refresh-token".to_owned());
            engine.linked(voult_proto::app::Provider::Drive, secret);
        });
        // Not Voult's: stays.
        fs::write(t.dir.join("mine.txt"), "x").unwrap();
        if locked {
            t.lock();
        }
        // A question that nobody has answered yet.
        assert_eq!(
            t.connect(CHROME, SECRET).unwrap_err().code,
            Code::NeedsApproval
        );
        let other = voult_core::VaultId([7; 32]);
        assert_eq!(t.code(R::RemoveVaultHere { vault: other }), Code::NotFound);
        assert_eq!(t.status().vault_id, Some(old));
        t.events();
        t.effects();

        t.done(t.remove());
        gone(&t);
        assert_eq!(t.files(), ["mine.txt"]);
        let events = t.events();
        assert!(events.contains(&Event::Locked), "{events:?}");
        assert!(events.contains(&Event::BrowserRequestGone), "{events:?}");
        let effects = t.effects();
        assert!(effects.iter().any(|e| matches!(e, Effect::ClearClipboard)));
        assert_eq!(t.code(R::RemoveVaultHere { vault: old }), Code::NoVault);

        // The computer is as new.
        let t = t.restart();
        gone(&t);
        t.prepare(APP);
        t.done(R::CommitSetup);
        assert_ne!(t.status().vault_id, Some(old));
        assert!(t.list().items.is_empty());
    }
}

#[test]
fn a_removed_computer_and_a_waiting_browser() {
    let (a, file) = T::created();
    let b = second(&a, &file);
    b.unlock(PASSWORD).unwrap();
    a.receive_from(&b);
    a.done(R::RemoveDevice {
        device: b.status().this_device.unwrap(),
    });
    b.receive_from(&a);
    assert_eq!(b.state(), VaultState::Removed);
    b.done(b.remove());
    gone(&b);

    // A browser that waits for the unlock window is told.
    a.approve();
    a.lock();
    let waiting = a.browser_from(CHROME, b::Request::RequestUnlock);
    a.done(a.remove());
    assert_eq!(
        waiting.blocking_recv().unwrap().unwrap_err().code,
        Code::NoVault
    );
}

#[test]
fn a_removal_that_fails_or_is_cut_short() {
    let (t, _) = T::created();
    let request = t.remove();
    let mode = |mode| fs::set_permissions(&t.dir, fs::Permissions::from_mode(mode)).unwrap();
    // Nothing can be deleted: the vault is as it was, though locked.
    mode(0o500);
    assert_eq!(t.code(request.clone()), Code::Storage);
    mode(0o700);
    assert_eq!(t.state(), VaultState::Locked);
    t.unlock(PASSWORD).unwrap();

    // A crash right after the vault file went leaves its side files.
    let T {
        dir, handle, _temp, ..
    } = t;
    drop(handle);
    std::thread::sleep(Duration::from_millis(100));
    fs::remove_file(dir.join("vault.db")).unwrap();
    for name in ["vault.db-wal", "vault.db-shm"] {
        fs::write(dir.join(name), "left over").unwrap();
    }
    let t = start_on(dir, _temp, PROMPT_TTL);
    gone(&t);
    assert!(t.files().is_empty(), "{:?}", t.files());
}
