//! Known-answer constants come from `tests/vectors.py`, which computes them
//! without this crate.

use super::*;

const SIGN: [u8; 32] = [1; 32];
const KEM: [u8; 32] = [2; 32];
const NET: [u8; 32] = [3; 32];
const EPOCH_KEY: [u8; 32] = [4; 32];
const NONCE: [u8; 24] = [5; 24];
const PASSWORD: &str = "Pässwörd \u{fb01} \u{2460} \u{ff21}";

fn salt() -> [u8; 16] {
    std::array::from_fn(|i| i as u8)
}

fn recovery() -> RecoverySecret {
    RecoverySecret::from_bytes(std::array::from_fn(|i| i as u8))
}

fn device() -> DeviceKeys {
    DeviceKeys::from_bytes(SIGN, KEM, NET)
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    hex::decode(text).unwrap().try_into().unwrap()
}

#[test]
fn derive_is_hkdf_sha256_with_the_voult_prefix() {
    let key = Key::from_bytes(EPOCH_KEY).derive("label");
    assert_eq!(
        hex::encode(key.expose()),
        "01c2b6f721c8002b04696739c57696f8e3a9d7adee5217d52175128e0d1eb256"
    );
}

#[test]
fn password_key_at_min_settings() {
    let key = password_key(PASSWORD, &salt(), KdfParams::MIN).unwrap();
    assert_eq!(
        hex::encode(key.expose()),
        "e3eb417392c1933f51ea1073c2f6975f091a3c3de1f52b4b14debc38dff654c3"
    );
}

#[test]
fn password_key_at_default_settings() {
    let key = password_key(PASSWORD, &salt(), KdfParams::DEFAULT).unwrap();
    assert_eq!(
        hex::encode(key.expose()),
        "f2806a31338f268bdc4106da0f5120e38385e7133135fb3b88992b32b742de59"
    );
}

#[test]
fn password_is_nfkd_normalised() {
    // Precomposed and decomposed spellings, typed on different computers.
    let a = password_key("\u{e9}\u{fb01}", &salt(), KdfParams::TEST).unwrap();
    let b = password_key("e\u{301}fi", &salt(), KdfParams::TEST).unwrap();
    assert_eq!(a.expose(), b.expose());
}

#[test]
fn settings_below_min_or_above_max_are_rejected() {
    let (min, max) = (KdfParams::MIN, KdfParams::MAX);
    let bad = [
        KdfParams {
            memory_kib: min.memory_kib - 1,
            ..min
        },
        KdfParams {
            passes: min.passes - 1,
            ..min
        },
        KdfParams {
            lanes: min.lanes - 1,
            ..min
        },
        KdfParams {
            memory_kib: max.memory_kib + 1,
            ..min
        },
        KdfParams {
            passes: max.passes + 1,
            ..min
        },
        KdfParams {
            lanes: max.lanes + 1,
            ..min
        },
        KdfParams {
            memory_kib: u32::MAX,
            passes: u32::MAX,
            lanes: u32::MAX,
        },
        // Only the exact test value is let through, not anything near it.
        KdfParams {
            memory_kib: KdfParams::TEST.memory_kib * 2,
            ..KdfParams::TEST
        },
    ];
    for params in bad {
        assert_eq!(
            password_key("pw", &salt(), params).err(),
            Some(CryptoError::WeakKdf),
            "{params:?}"
        );
        let record = PasswordRecord {
            salt: salt(),
            params,
            password_key: Key::from_bytes([0; 32]),
        };
        assert_eq!(record.matches("pw"), Err(CryptoError::WeakKdf));
    }
}

#[test]
fn a_record_matches_only_its_password() {
    let record = PasswordRecord::cheap("correct horse");
    assert_eq!(record.matches("correct horse"), Ok(true));
    assert_eq!(record.matches("correct horsf"), Ok(false));
    assert_ne!(PasswordRecord::cheap("correct horse").salt, record.salt);
}

#[test]
fn device_public_keys_and_principal_id() {
    let pubs = device().pubs();
    assert_eq!(
        hex::encode(pubs.sign),
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
    );
    assert_eq!(
        hex::encode(pubs.kem),
        "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59"
    );
    assert_eq!(
        hex::encode(pubs.net),
        "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1"
    );
    assert_eq!(
        pubs.id().to_string(),
        "85dbb7f0069918ecae06391aea021cb314a3d7dc29e3bcd3415906fc821cb144"
    );
    assert_eq!(device().id(), pubs.id());
    assert_eq!(device().kem_pub(), pubs.kem);
    assert_eq!(device().net_secret().expose(), &NET);
}

#[test]
fn recovery_keys_and_principal_id() {
    let keys = recovery().keys();
    let pubs = keys.pubs();
    assert_eq!(
        hex::encode(pubs.sign),
        "73aa1f0942399f90bfc07369e32d2b75b1c3d1242097acf81fa572da95485306"
    );
    assert_eq!(
        hex::encode(pubs.kem),
        "ec8e3aae58fb5506d0e1ad338e7e766aa188d5ebfa24b49ffe663569b3af0849"
    );
    assert_eq!(
        pubs.id().to_string(),
        "b7576cad9de4a2324a41c701f2d5efab6366dce8e7d2b58ccd5110bb6ee48b00"
    );
    assert_eq!(keys.id(), pubs.id());
    assert_eq!(keys.kem_pub(), pubs.kem);
}

#[test]
fn epoch_id_data_key_and_tags() {
    let key = EpochKey(Key::from_bytes(EPOCH_KEY));
    assert_eq!(
        key.id().to_string(),
        "3c9e67a80b05b82b02f914b929a32f15a1ab914554103f3a12a0dcdf2a0f260e"
    );
    assert_eq!(
        hex::encode(key.data_key().expose()),
        "589ae1009b5073e42dc9f2106f5cb1373e41e2fbd9a95052e8749c6a24864275"
    );
    assert_eq!(vault_tag(VaultId([6; 32])), "a8d9e35ac23f972d");
    assert_eq!(device_tag(device().id()), "01681ca6193021eb");
}

#[test]
fn signature_is_over_context_then_message() {
    // vault, old, new, author and two parents, as in tests/vectors.py.
    let message = crate::member::Cosign::message(
        crate::VaultId([6; 32]),
        crate::PrincipalId([7; 32]),
        crate::PrincipalId([8; 32]),
        crate::PrincipalId([9; 32]),
        &[crate::FrameHash([10; 32]), crate::FrameHash([11; 32])],
    );
    assert_eq!(
        hex::encode(message),
        "0606060606060606060606060606060606060606060606060606060606060606\
         0707070707070707070707070707070707070707070707070707070707070707\
         0808080808080808080808080808080808080808080808080808080808080808\
         0909090909090909090909090909090909090909090909090909090909090909\
         cfdfcbc7bddad79f64457059b7332192adfe709d296919f4b319b8665fad9056"
    );
    let keys = recovery().keys();
    let signature = keys.sign("voult/1/cosign", &message);
    assert_eq!(
        hex::encode(signature),
        "801c41f67dadb1a1f5e4f1aa0dd1b30ad1e611c031bbbbbf4e72b3bfcad325354305d445196459896b49f24b800917e4c47c588ce88f737dfcd16f60bb947001"
    );
    let public = keys.pubs().sign;
    assert_eq!(
        verify(&public, "voult/1/cosign", &message, &signature),
        Ok(())
    );
    assert_eq!(
        verify(&public, "voult/1/frame", &message, &signature),
        Err(CryptoError::Signature)
    );
}

// RFC 8032 section 7.1, tests 1 and 2.
#[test]
fn verify_accepts_the_rfc_8032_vectors() {
    let vectors: [(&str, &[u8], &str); 2] = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            b"\x72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];
    for (public, message, signature) in vectors {
        assert_eq!(
            verify(&unhex(public), "", message, &unhex(signature)),
            Ok(())
        );
    }
}

#[test]
fn verify_rejects_small_order_keys() {
    // R = identity, S = 0 satisfies the cofactorless equation for every message
    // under the identity key, so only the strict check refuses it.
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut signature = [0; 64];
    signature[0] = 1;
    let mut order_two = [0xff; 32];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    for public in [identity, [0; 32], order_two] {
        assert_eq!(
            verify(&public, "", b"anything", &signature),
            Err(CryptoError::Signature)
        );
    }
}

#[test]
fn verify_rejects_a_non_canonical_s() {
    // The group order L, little-endian.
    let order: [u8; 32] = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let keys = device();
    let mut signature = keys.sign("", b"message");
    let public = keys.pubs().sign;
    assert_eq!(verify(&public, "", b"message", &signature), Ok(()));
    let mut carry = 0;
    for (byte, add) in signature[32..].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(
        verify(&public, "", b"message", &signature),
        Err(CryptoError::Signature)
    );
}

// draft-irtf-cfrg-xchacha-03, appendix A.3.1.
#[test]
fn xchacha20_poly1305_published_vector() {
    let key = Key::from_bytes(std::array::from_fn(|i| 0x80 + i as u8));
    let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
    let aad = unhex::<12>("50515253c0c1c2c3c4c5c6c7");
    let plain: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one \
tip for the future, sunscreen would be it.";
    let sealed = seal_with_nonce(&key, &nonce, &aad, plain);
    assert_eq!(&sealed[..24], nonce);
    assert_eq!(
        hex::encode(&sealed[24..40]),
        "bd6d179d3e83d43b9576579493c0e939"
    );
    assert_eq!(
        hex::encode(&sealed[sealed.len() - 16..]),
        "c0875924c1c7987947deafd8780acf49"
    );
    assert_eq!(open(&key, &aad, &sealed).unwrap().as_slice(), plain);
}

#[test]
fn seal_is_nonce_ciphertext_tag() {
    let key = Key::from_bytes(EPOCH_KEY);
    let sealed = seal_with_nonce(&key, &NONCE, b"aad", b"plain");
    assert_eq!(
        hex::encode(&sealed),
        "050505050505050505050505050505050505050505050505e46f7e58aa00b5e5bdd8de04c8cdbb134485a13621"
    );
    assert_eq!(open(&key, b"aad", &sealed).unwrap().as_slice(), b"plain");
}

#[test]
fn open_fails_on_any_change() {
    let key = Key::random();
    let sealed = seal(&key, b"aad", b"plain");
    assert_ne!(sealed, seal(&key, b"aad", b"plain"), "nonces must differ");
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert_eq!(open(&key, b"aad", &bad).err(), Some(CryptoError::Open));
    }
    for len in 0..sealed.len() {
        assert_eq!(
            open(&key, b"aad", &sealed[..len]).err(),
            Some(CryptoError::Open)
        );
    }
    assert!(open(&key, b"aae", &sealed).is_err());
    assert!(open(&Key::random(), b"aad", &sealed).is_err());
}

// RFC 9180 appendix A.2.1: DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305, base.
#[test]
fn hpke_opens_the_rfc_9180_vector() {
    let private = unhex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
    let sealed = hex::decode(concat!(
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db",
        "21993c62ce81883d2dd1b51a28",
    ))
    .unwrap();
    let plain = hpke_open_with(&private, "Ode on a Grecian Urn", b"Count-0", &sealed).unwrap();
    assert_eq!(plain.as_slice(), b"Beauty is truth, truth beauty");
}

#[test]
fn hpke_rejects_small_order_public_keys() {
    let mut one = [0; 32];
    one[0] = 1;
    for public in [[0; 32], one] {
        assert!(hpke_seal(&public, "info", b"", b"plain").is_err());
    }
}

#[test]
fn hpke_open_rejects_truncated_and_changed_input() {
    let keys = device();
    let sealed = hpke_seal(&keys.kem_pub(), "info", b"aad", b"plain").unwrap();
    assert_eq!(
        keys.hpke_open("info", b"aad", &sealed).unwrap().as_slice(),
        b"plain"
    );
    for len in 0..sealed.len() {
        assert!(keys.hpke_open("info", b"aad", &sealed[..len]).is_err());
    }
    assert!(keys.hpke_open("other", b"aad", &sealed).is_err());
    assert!(keys.hpke_open("info", b"other", &sealed).is_err());
}

#[test]
fn sealed_epoch_key_matches_the_independent_implementation() {
    let entry = SealedEpochKey {
        epoch: EpochKey(Key::from_bytes(EPOCH_KEY)).id(),
        recipient: device().id(),
        sealed: hex::decode("57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d421421410c623e30d82309897369c085546fecf8b7da8517e2ecf56a2ea503620648f2e0f9396fe754485ed5b06b366fc66").unwrap(),
    };
    assert_eq!(entry.open(&device()).unwrap().0.expose(), &EPOCH_KEY);
}

#[test]
fn sealed_epoch_key_is_bound_to_epoch_and_recipient() {
    let key = EpochKey::random();
    let keys = recovery().keys();
    let entry = SealedEpochKey::seal(&key, keys.id(), &keys.kem_pub()).unwrap();
    assert_eq!(entry.epoch, key.id());
    assert_eq!(entry.open(&keys).unwrap().0.expose(), key.0.expose());
    assert!(entry.open(&device()).is_err());

    let mut other_epoch = entry.clone();
    other_epoch.epoch = EpochKey::random().id();
    assert!(other_epoch.open(&keys).is_err());
    let mut other_recipient = entry;
    other_recipient.recipient = device().id();
    assert!(other_recipient.open(&keys).is_err());
}

#[test]
fn an_opened_key_must_hash_to_the_epoch_id() {
    // A dishonest signer seals a different key under a real epoch's id.
    let keys = device();
    let epoch = EpochKey::random().id();
    let aad = SealedEpochKey::aad(epoch, keys.id());
    let sealed = hpke_seal(&keys.kem_pub(), EPOCH_SEAL_INFO, &aad, &[9; 32]).unwrap();
    let entry = SealedEpochKey {
        epoch,
        recipient: keys.id(),
        sealed,
    };
    assert_eq!(entry.open(&keys).err(), Some(CryptoError::Open));
}

#[test]
fn generated_secrets_are_random_and_independent() {
    let (a, b) = (DeviceKeys::generate(), DeviceKeys::generate());
    let mut all = vec![*a.sign, *a.kem, *a.net, *b.sign, *b.kem, *b.net];
    all.extend([*Key::random().0, *Key::random().0]);
    all.extend([*EpochKey::random().0.0, *EpochKey::random().0.0]);
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), count);
    assert_ne!(
        RecoverySecret::generate().expose(),
        RecoverySecret::generate().expose()
    );
}

/// The limits decide which stored records open, so changing one is a format
/// change. Checked without running Argon2 at the maximum.
#[test]
fn accepted_settings_are_min_to_max_inclusive() {
    let fields = |p: KdfParams| (p.memory_kib, p.passes, p.lanes);
    assert_eq!(fields(KdfParams::DEFAULT), (262_144, 3, 4));
    assert_eq!(fields(KdfParams::MIN), (65_536, 3, 1));
    assert_eq!(fields(KdfParams::MAX), (2_097_152, 16, 16));
    assert!(KdfParams::MIN.accepted());
    assert!(KdfParams::MAX.accepted());
}

#[test]
fn a_new_record_uses_the_default_settings() {
    let record = PasswordRecord::create("correct horse").unwrap();
    assert_eq!(record.params, KdfParams::DEFAULT);
    assert_eq!(record.matches("correct horse"), Ok(true));
}
