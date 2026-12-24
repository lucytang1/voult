#![no_main]
use libfuzzer_sys::fuzz_target;
use voult_core::frame::Frame;
use voult_core::pack;

fuzz_target!(|data: &[u8]| {
    let Ok(frames) = pack::decode(data) else {
        return;
    };
    // Whatever decodes must be what the encoder writes (below the pack limit).
    let again = pack::encode(frames.iter().map(Vec::as_slice));
    match again.as_slice() {
        [] => assert!(frames.is_empty()),
        [one] => assert_eq!(one, data),
        _ => panic!("one pack became several"),
    }
    for frame in frames {
        let _ = Frame::parse(frame);
    }
});
