#![no_main]
use libfuzzer_sys::fuzz_target;
use voult_core::crypto::EpochKey;
use voult_core::frame::{Frame, FrameKind};
use voult_core::graph::Graph;

fuzz_target!(|data: &[u8]| {
    let Ok(frame) = Frame::parse(data.to_vec()) else {
        return;
    };
    assert_eq!(frame.bytes(), data);
    assert!(frame.body().len() < data.len());
    let _ = frame.verify_signature(&[9; 32]);
    let _ = frame.open(&EpochKey::random());
    if frame.header().kind == FrameKind::Data {
        let _ = Frame::max_plain_len(frame.header());
    }
    // A parsed frame is also a candidate genesis.
    let _ = Graph::new(frame);
});
