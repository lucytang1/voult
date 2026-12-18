//! End-to-end flow test against a running Voult server.
//! Run with:
//!   VOULT_API_URL=http://localhost:8080/api VOULT_DESKTOP_DATA_DIR=/tmp/voult-flow-test \
//!     cargo test --test server_flow -- --ignored --nocapture --test-threads=1

use voult_desktop::crypto::*;
use voult_desktop::flows::{self, Services};
use voult_desktop::model::*;
use voult_desktop::store::{self, LocalStore};

#[test]
#[ignore]
fn full_vault_lifecycle_against_server() {
    let local = LocalStore::open();
    let services = Services::new(local.clone());

    // 1. Prepare + register a fresh vault.
    let prepared = flows::prepare_vault_flow(&services, "password123", "Flow Vault").unwrap();
    assert_eq!(prepared.decrypted_vault.name, "Flow Vault");
    assert_eq!(prepared.decrypted_vault.folders.len(), 1);
    let committed = flows::commit_vault_registration(&services, &prepared).unwrap();
    let vault_id = committed.session.vault_id.clone();
    assert_eq!(vault_id, prepared.vault_id);
    assert!(
        services.api.fetch_session().is_ok(),
        "session cookie established by /register"
    );
    assert_eq!(committed.version, 1);
    assert!(
        committed.recovery_key.starts_with(char::is_uppercase)
            || !committed.recovery_key.is_empty()
    );

    // 2. Local setup as the UI does.
    flows::persist_device_secrets(&vault_id, &committed.vault_key_raw).unwrap();
    let _ = store::init_vault_db(&vault_id);
    store::upsert_vault_version(&vault_id, committed.version).unwrap();
    store::upsert_vault_id_state(&vault_id).unwrap();
    local.persist_selected_vault_id(&vault_id);

    // 3. Device unlock.
    let device = flows::unlock_with_device(&services)
        .unwrap()
        .expect("device unlock");
    assert_eq!(device.session.vault_id, vault_id);
    assert_eq!(device.decrypted_vault.name, "Flow Vault");
    assert_eq!(device.vault_key, committed.vault_key);

    // 4. Wrong password fails locally; right password unlocks.
    let params = services.api.fetch_crypto_params(&vault_id).unwrap();
    let vault_raw = services.api.fetch_vault().unwrap().vault;
    let meta = flows::LockMetadata {
        salt: params.salt.clone(),
        kdf: params.kdf.clone(),
        vault_key_wrap: vault_raw.vault_key_wrap.clone().unwrap(),
        vault_key_wrap_iv: vault_raw.vault_key_wrap_iv.clone().unwrap(),
    };
    let err = flows::unlock_with_password(&services, &vault_id, "wrong-password", Some(&meta))
        .unwrap_err();
    assert_eq!(err.message, "Incorrect password.");
    let unlocked =
        flows::unlock_with_password(&services, &vault_id, "password123", Some(&meta)).unwrap();
    assert_eq!(unlocked.vault_key, committed.vault_key);
    assert_eq!(
        unlocked.decrypted_vault.as_ref().unwrap().name,
        "Flow Vault"
    );

    // 5. Create an item via durable intent + sync.
    let item = VaultItem {
        id: uuid_v4(),
        site: "example.com".into(),
        username: Some("alice".into()),
        password: Some("s3cret".into()),
        sso: vec![SsoSignIn {
            provider: "google".into(),
            account: "alice@example.com".into(),
        }],
        origin: canonicalize_origin("example.com").ok(),
        urls: None,
        favicon_url: None,
        folder_id: Some(DEFAULT_FOLDER_ID.into()),
    };
    flows::create_item_intent(&vault_id, &committed.vault_key_raw, Some(1), &item).unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(2));
    assert_eq!(outcome.decrypted_vault.as_ref().unwrap().items.len(), 1);
    assert_eq!(
        outcome.decrypted_vault.as_ref().unwrap().items[0].site,
        "example.com"
    );
    assert_eq!(store::get_local_vault_version(&vault_id), Some(2));
    assert!(store::fetch_pending_intents(&vault_id).unwrap().is_empty());
    assert_eq!(services.api.fetch_vault().unwrap().vault.version, 2);

    // 6. Folders: create, rename, move item, delete cascade.
    let folder = flows::create_folder_intent(
        &services,
        &vault_id,
        &committed.vault_key_raw,
        Some(2),
        "Work",
    )
    .unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(3));
    assert!(
        outcome
            .decrypted_vault
            .as_ref()
            .unwrap()
            .folders
            .iter()
            .any(|f| f.name == "Work")
    );
    let v = 3;
    flows::rename_folder_intent(
        &vault_id,
        &committed.vault_key_raw,
        Some(v),
        &folder.id,
        "Job",
    )
    .unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(4));
    assert!(
        outcome
            .decrypted_vault
            .as_ref()
            .unwrap()
            .folders
            .iter()
            .any(|f| f.id == folder.id && f.name == "Job")
    );
    flows::move_item_to_folder_intent(
        &vault_id,
        &committed.vault_key_raw,
        Some(4),
        &item.id,
        &folder.id,
    )
    .unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(5));
    assert_eq!(
        outcome.decrypted_vault.as_ref().unwrap().items[0]
            .folder_id
            .as_deref(),
        Some(folder.id.as_str())
    );
    flows::delete_folder_intent(&vault_id, &committed.vault_key_raw, Some(5), &folder.id).unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(6));
    {
        let doc = outcome.decrypted_vault.as_ref().unwrap();
        assert!(!doc.folders.iter().any(|f| f.id == folder.id));
        assert!(doc.items.is_empty(), "folder delete cascades to its items");
    }

    // 7. Add another item, update it, delete it; rename vault.
    let item2 = VaultItem {
        id: uuid_v4(),
        site: "second.example".into(),
        username: None,
        password: Some("pw".into()),
        sso: vec![],
        origin: None,
        urls: None,
        favicon_url: None,
        folder_id: Some(DEFAULT_FOLDER_ID.into()),
    };
    flows::create_item_intent(&vault_id, &committed.vault_key_raw, Some(6), &item2).unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(7));
    let fields = UpdateItemFields {
        site: Some("renamed.example".into()),
        username: Some("bob".into()),
        password: None,
        sso: Some(vec![]),
        origin: None,
        urls: None,
        favicon_url: None,
        folder_id: None,
    };
    flows::update_item_intent(
        &vault_id,
        &committed.vault_key_raw,
        Some(7),
        &item2.id,
        fields,
    )
    .unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(8));
    let updated = &outcome.decrypted_vault.as_ref().unwrap().items[0];
    assert_eq!(updated.site, "renamed.example");
    assert_eq!(updated.username.as_deref(), Some("bob"));
    assert_eq!(
        updated.password.as_deref(),
        Some("pw"),
        "omitted password preserves stored value"
    );
    let renamed = flows::rename_vault_intent(
        &services,
        &vault_id,
        &committed.vault_key_raw,
        Some(8),
        "Flow Renamed",
    )
    .unwrap();
    assert_eq!(renamed, "Flow Renamed");
    assert_eq!(
        local.read_pending_vault_name(&vault_id).as_deref(),
        Some("Flow Renamed")
    );
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(9));
    assert_eq!(
        outcome.decrypted_vault.as_ref().unwrap().name,
        "Flow Renamed"
    );
    assert!(local.read_pending_vault_name(&vault_id).is_none());
    flows::delete_item_intent(&vault_id, &committed.vault_key_raw, Some(9), &item2.id).unwrap();
    let outcome = flows::sync_vault(&services, &vault_id, &committed.vault_key_raw).unwrap();
    assert_eq!(outcome.version, Some(10));
    assert!(outcome.decrypted_vault.as_ref().unwrap().items.is_empty());

    // 8. Recovery: verify file key, set a new master password.
    let pending_recovery =
        flows::verify_recovery_key(&services, &vault_id, &committed.recovery_key).unwrap();
    let recovered =
        flows::complete_recovery(&services, &pending_recovery, "newpassword456").unwrap();
    assert_eq!(recovered.session.vault_id, vault_id);
    assert_eq!(recovered.decrypted_vault.name, "Flow Renamed");
    assert_eq!(recovered.vault_key, committed.vault_key);
    assert!(flows::password_login_flow(&services, &vault_id, "password123").is_err());
    let relogin = flows::password_login_flow(&services, &vault_id, "newpassword456").unwrap();
    assert_eq!(relogin.session.vault_id, vault_id);

    // Rule R1: the same recovery key still works after password rewrap.
    let again = flows::verify_recovery_key(&services, &vault_id, &committed.recovery_key).unwrap();
    assert_eq!(again.vault_id, vault_id);

    // 9. Rotate the recovery file.
    let params = services.api.fetch_crypto_params(&vault_id).unwrap();
    let salt = params.recovery_salt.clone().unwrap();
    let new_key = flows::rotate_recovery(
        &services,
        &vault_id,
        &salt,
        &vault_id,
        &committed.recovery_key,
    )
    .unwrap();
    assert_ne!(new_key, committed.recovery_key);
    let rotated = flows::verify_recovery_key(&services, &vault_id, &new_key).unwrap();
    assert_eq!(rotated.vault_id, vault_id);
    assert!(
        flows::verify_recovery_key(&services, &vault_id, &committed.recovery_key).is_err(),
        "old key is revoked"
    );

    // 10. KDF upgrade path (same device rung → skipped in the common case).
    let result = flows::upgrade_vault_kdf_with_password(&services, &vault_id, "newpassword456");
    assert!(result.is_ok(), "kdf upgrade call succeeds: {result:?}");

    // 11. Sign-out removes device material and selection.
    flows::sign_out_of_vault(&services, Some(&vault_id));
    assert!(store::get_device_key(&vault_id).is_none());
    assert!(local.read_selected_vault_id().is_none());

    println!("full lifecycle OK for vault {vault_id}");
    let _ = new_key;
}
