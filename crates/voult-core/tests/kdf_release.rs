//! Integration tests build the library without `cfg(test)`, so this sees what a
//! release build accepts. Skipped when another package turns `testkit` on.
#![cfg(not(feature = "testkit"))]

use voult_core::crypto::{CryptoError, KdfParams, password_key};

#[test]
fn the_cheap_test_settings_are_rejected_outside_test_builds() {
    let cheap = KdfParams {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    assert_eq!(
        password_key("pw", &[0; 16], cheap).err(),
        Some(CryptoError::WeakKdf)
    );
}
