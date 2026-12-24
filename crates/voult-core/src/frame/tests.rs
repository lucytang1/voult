use proptest::prelude::*;

use super::*;
use crate::crypto::{DeviceKeys, Key};

fn signer() -> DeviceKeys {
    DeviceKeys {
        sign: [1; 32],
        kem: [2; 32],
        net: [3; 32],
    }
}

fn epoch() -> EpochKey {
    EpochKey(Key::from_bytes([4; 32]))
}

fn data_header() -> Header {
    Header {
        version: VERSION,
        vault_id: VaultId([6; 32]),
        kind: FrameKind::Data,
        author: signer().id(),
        parents: vec![FrameHash([7; 32])],
        depth: 1,
        epoch: Some(epoch().id()),
        created_ms: 1_700_000_000_000,
    }
}

fn member_header() -> Header {
    Header {
        kind: FrameKind::Member,
        epoch: None,
        ..data_header()
    }
}

fn genesis_header() -> Header {
    Header {
        vault_id: VaultId::ZERO,
        parents: vec![],
        depth: 0,
        created_ms: 0,
        ..member_header()
    }
}

fn data_frame(plain: &[u8]) -> Frame {
    Frame::sign_data(data_header(), plain, &epoch(), &signer()).unwrap()
}

/// Frame bytes put together by hand, so that no writer-side check applies.
fn raw(header: &Header, body: &[u8]) -> Vec<u8> {
    let mut bytes = postcard::to_allocvec(header).unwrap();
    bytes.extend(postcard::to_allocvec(&(body.len() as u64)).unwrap());
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(&[0; 64]);
    bytes
}

/// A correctly signed data frame whose padded plaintext is exactly `padded`.
fn with_padding(padded: &[u8]) -> Frame {
    let encoded = encode_header(&data_header()).unwrap();
    let body = crypto::seal(&epoch().data_key(), &encoded, padded);
    Frame::finish(encoded, &body, &signer()).unwrap()
}

fn rejected(header: &Header) -> bool {
    matches!(
        Frame::parse(raw(header, b"")),
        Err(FrameError::Malformed(_))
    )
}

#[test]
fn data_frame_has_the_expected_bytes_and_hash() {
    let frame = Frame::sign_data_with_nonce(data_header(), b"hello", &epoch(), &signer(), &[5; 24])
        .unwrap();
    assert_eq!(
        hex::encode(frame.bytes()),
        "0106060606060606060606060606060606060606060606060606060606060606060185dbb7f0069918ecae06391aea021cb314a3d7dc29e3bcd3415906fc821cb14401070707070707070707070707070707070707070707070707070707070707070701013c9e67a80b05b82b02f914b929a32f15a1ab914554103f3a12a0dcdf2a0f260e80d095ffbc31a80205050505050505050505050505050505050505050505050543e3109e60e6b8ce67f22f1fc405fd038b9fcbd899233e8f4102f6a02516677a05655b453b4ea7c0c517dbd30a66a8cab66c59bcb00c27f9ea658a339ee71961dac2daf5aa41232608096347dff75cc1c9418866aec6af54ce241fec2da884c57b3f1ed35e2ada163fa1062b1049d7109aa130aa2666605769f00be3fef492e9b211e72fd930a91fa43a64d128ce06ca324bee5c5f1f4ceb69cafc71227fcdeecfc7f5941edde3085964f66271b80c24bd7360728e98082e74731dff4b49476fae5ea993243a21dae71a09f25820267768a7e5fca71f5b13f752725819211955960bda98b3ce106361bb0843b91d90e8d51f0a1bb48a755ca0e7fcd0eafa7aa32e8d0e5c12744f94aa58d3e323b7473d7a829f36917934e7b9db2969630954b7ef90751b138fefd0d2b483519218e8e2d4f205a069d34164c7ce83339ac0e3ef80953709c5b3dad5219abd063bb3650d"
    );
    assert_eq!(
        frame.hash().to_string(),
        "96eaacd084b4832c4c064b7d5612b82487e366f9eb61ffc69ff338543de71a82"
    );
    assert_eq!(frame.open(&epoch()).unwrap().as_slice(), b"hello");
}

#[test]
fn genesis_frame_has_the_expected_bytes_and_hash() {
    let frame = Frame::sign_member(genesis_header(), b"abc", &signer()).unwrap();
    assert_eq!(
        hex::encode(frame.bytes()),
        "0100000000000000000000000000000000000000000000000000000000000000000085dbb7f0069918ecae06391aea021cb314a3d7dc29e3bcd3415906fc821cb14400000000036162630efad25b26b58ce4ce7d8b55c065d3fafe9d0a17f18733c752b5a4bdcfa826eafbfe8f1532b41e27706ba3f7236f15b03b6f8739ecf9ececb64c9587a6cae301"
    );
    assert_eq!(
        frame.hash().to_string(),
        "07c17f16ffb131bced17bdecda4ec124f292b5a78d220518fb812bdcf7d5abd7"
    );
    assert_eq!(frame.body(), b"abc");
}

#[test]
fn a_parsed_frame_keeps_the_received_bytes() {
    let frame = data_frame(b"x");
    let again = Frame::parse(frame.bytes().to_vec()).unwrap();
    assert_eq!(again, frame);
    assert_eq!(again.header(), &data_header());
    assert_eq!(again.into_bytes(), frame.bytes());
}

#[test]
fn signature_covers_every_byte_before_it() {
    let frame = data_frame(b"x");
    let public = signer().pubs().sign;
    assert_eq!(frame.verify_signature(&public), Ok(()));
    assert!(
        frame
            .verify_signature(&DeviceKeys::generate().pubs().sign)
            .is_err()
    );
}

#[test]
fn rejects_over_one_mib_before_anything_else() {
    assert_eq!(
        Frame::parse(vec![0xff; MAX_FRAME + 1]),
        Err(FrameError::TooLarge)
    );
}

#[test]
fn rejects_other_versions() {
    assert!(rejected(&Header {
        version: 0,
        ..member_header()
    }));
    assert!(rejected(&Header {
        version: 2,
        ..member_header()
    }));
}

#[test]
fn rejects_more_than_64_parents() {
    let parents = |n: u8| (0..n).map(|i| FrameHash([i; 32])).collect::<Vec<_>>();
    assert!(
        Frame::parse(raw(
            &Header {
                parents: parents(64),
                ..member_header()
            },
            b""
        ))
        .is_ok()
    );
    assert!(rejected(&Header {
        parents: parents(65),
        ..member_header()
    }));
}

#[test]
fn rejects_parents_not_strictly_ascending() {
    let (a, b) = (FrameHash([1; 32]), FrameHash([2; 32]));
    assert!(rejected(&Header {
        parents: vec![b, a],
        ..member_header()
    }));
    assert!(rejected(&Header {
        parents: vec![a, a],
        ..member_header()
    }));
}

#[test]
fn rejects_a_body_length_that_does_not_match() {
    let good = raw(&member_header(), b"body");
    assert!(Frame::parse(good.clone()).is_ok());
    let mut longer = good.clone();
    longer.push(0);
    assert!(Frame::parse(longer).is_err());
    assert!(Frame::parse(good[..good.len() - 1].to_vec()).is_err());
    // A length of u64::MAX must neither allocate nor overflow.
    let mut huge = postcard::to_allocvec(&member_header()).unwrap();
    huge.extend(postcard::to_allocvec(&u64::MAX).unwrap());
    huge.extend([0; 64]);
    assert!(Frame::parse(huge).is_err());
}

#[test]
fn rejects_member_with_an_epoch_and_data_without_one() {
    assert!(rejected(&Header {
        epoch: Some(epoch().id()),
        ..member_header()
    }));
    assert!(rejected(&Header {
        epoch: None,
        ..data_header()
    }));
}

#[test]
fn rejects_no_parents_unless_vault_id_is_zero() {
    assert!(rejected(&Header {
        parents: vec![],
        ..member_header()
    }));
}

#[test]
fn rejects_a_zero_vault_id_that_is_not_genesis() {
    assert!(Frame::parse(raw(&genesis_header(), b"")).is_ok());
    assert!(rejected(&Header {
        parents: vec![FrameHash([1; 32])],
        ..genesis_header()
    }));
    assert!(rejected(&Header {
        depth: 1,
        ..genesis_header()
    }));
    assert!(rejected(&Header {
        kind: FrameKind::Data,
        epoch: Some(epoch().id()),
        ..genesis_header()
    }));
}

#[test]
fn writers_cannot_make_what_readers_reject() {
    let me = signer();
    assert!(Frame::sign_member(data_header(), b"", &me).is_err());
    assert!(
        Frame::sign_member(
            Header {
                parents: vec![],
                ..member_header()
            },
            b"",
            &me
        )
        .is_err()
    );
    assert!(Frame::sign_data(member_header(), b"", &epoch(), &me).is_err());
    assert!(Frame::sign_data(data_header(), b"", &EpochKey::random(), &me).is_err());
    let oversized = vec![0; MAX_FRAME];
    assert_eq!(
        Frame::sign_member(member_header(), &oversized, &me),
        Err(FrameError::TooLarge)
    );
}

#[test]
fn padding_buckets_at_their_boundaries() {
    let header_len = encode_header(&data_header()).unwrap().len();
    let max = Frame::max_plain_len(&data_header()).unwrap();
    assert_eq!(max, max_padded(header_len) - 4);
    for (plain, bucket) in [
        (0, 256),
        (251, 256),
        (252, 256),
        (253, 512),
        (508, 512),
        (509, 1024),
        (524_284, 524_288),
        (524_285, max_padded(header_len)),
        (max, max_padded(header_len)),
    ] {
        let data: Vec<u8> = (0..plain).map(|i| i as u8 | 1).collect();
        let frame = data_frame(&data);
        assert_eq!(
            frame.body().len() - SEAL_OVERHEAD,
            bucket,
            "plain length {plain}"
        );
        assert_eq!(frame.open(&epoch()).unwrap().as_slice(), data);
    }
    // The last bucket fills the frame to the byte.
    assert_eq!(data_frame(&vec![1; max]).bytes().len(), MAX_FRAME);
    let too_big = vec![1; max + 1];
    assert_eq!(
        Frame::sign_data(data_header(), &too_big, &epoch(), &signer()),
        Err(FrameError::TooLarge)
    );
}

#[test]
fn opening_checks_the_padding() {
    let padded = |length: u32, tail: &[u8]| {
        let mut out = length.to_le_bytes().to_vec();
        out.extend_from_slice(tail);
        out.resize(256, 0);
        out
    };
    assert_eq!(
        with_padding(&padded(1, b"a"))
            .open(&epoch())
            .unwrap()
            .as_slice(),
        b"a"
    );
    let bad = Err(FrameError::Malformed("padding"));
    // Not zero after the plaintext.
    assert_eq!(with_padding(&padded(1, b"ab")).open(&epoch()), bad);
    // Length beyond the padded data.
    assert_eq!(with_padding(&padded(253, b"")).open(&epoch()), bad);
    assert_eq!(with_padding(&padded(u32::MAX, b"")).open(&epoch()), bad);
    // No room for the length itself.
    assert_eq!(with_padding(&[0, 0]).open(&epoch()), bad);
}

#[test]
fn open_needs_the_named_epoch_and_a_data_frame() {
    let frame = data_frame(b"x");
    assert_eq!(
        frame.open(&EpochKey::random()),
        Err(CryptoError::Open.into())
    );
    let member = Frame::sign_member(member_header(), b"x", &signer()).unwrap();
    assert!(member.open(&epoch()).is_err());
}

#[test]
fn flipping_any_byte_breaks_the_signature_or_the_body() {
    let frame = data_frame(b"secret");
    let public = signer().pubs().sign;
    let signature_start = frame.bytes().len() - 64;
    for i in 0..frame.bytes().len() {
        for mask in [0x01, 0x80] {
            let mut bytes = frame.bytes().to_vec();
            bytes[i] ^= mask;
            let Ok(changed) = Frame::parse(bytes) else {
                continue;
            };
            assert!(
                changed.verify_signature(&public).is_err(),
                "byte {i} is not signed"
            );
            // The header and body are authenticated by the encryption as well.
            if i < signature_start {
                assert!(
                    changed.open(&epoch()).is_err(),
                    "byte {i} is not authenticated"
                );
            }
        }
    }
}

proptest! {
    #[test]
    fn parse_never_panics_on_random_bytes(mut bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Frame::parse(bytes.clone());
        // Get past the version check.
        if let Some(first) = bytes.first_mut() {
            *first = VERSION;
        }
        let _ = Frame::parse(bytes);
    }

    #[test]
    fn parse_never_panics_on_mutated_frames(
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in any::<prop::sample::Index>(),
        data in any::<bool>(),
    ) {
        let mut bytes = if data {
            data_frame(b"x").into_bytes()
        } else {
            Frame::sign_member(member_header(), b"body", &signer()).unwrap().into_bytes()
        };
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        for candidate in [bytes.clone(), bytes[..cut.index(bytes.len())].to_vec()] {
            if let Ok(frame) = Frame::parse(candidate) {
                let _ = frame.verify_signature(&signer().pubs().sign);
                let _ = frame.open(&epoch());
            }
        }
    }
}

/// The data key is shared by every frame of an epoch, so a repeated nonce would
/// expose plaintext.
#[test]
fn every_data_frame_gets_a_fresh_nonce() {
    let (a, b) = (data_frame(b"same"), data_frame(b"same"));
    assert_ne!(a.body()[..24], b.body()[..24]);
}

/// A frame names the epoch its body was written under; a body under any other
/// key is not opened, even by the holder of that key.
#[test]
fn a_body_sealed_under_an_epoch_the_header_does_not_name_is_refused() {
    let named = EpochKey::random();
    let header = Header {
        epoch: Some(named.id()),
        ..data_header()
    };
    let encoded = encode_header(&header).unwrap();
    let body = crypto::seal(&epoch().data_key(), &encoded, &pad(b"x", 256).unwrap());
    let frame = Frame::finish(encoded, &body, &signer()).unwrap();
    assert_eq!(frame.open(&epoch()), Err(CryptoError::Open.into()));
    assert_eq!(frame.open(&named), Err(CryptoError::Open.into()));
}
