#![no_main]
use libfuzzer_sys::fuzz_target;
use voult_core::ops;

fuzz_target!(|data: &[u8]| {
    let Ok(decoded) = ops::decode(data) else {
        return;
    };
    // The input may be spelled loosely; our own encoding must be a fixed point.
    let once = ops::encode(&decoded);
    let back = ops::decode(&once).expect("our own encoding decodes");
    assert_eq!(back.len(), decoded.len());
    assert_eq!(*ops::encode(&back), *once);
});
