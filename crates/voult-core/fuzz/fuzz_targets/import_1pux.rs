#![no_main]
use libfuzzer_sys::fuzz_target;
use voult_core::import::{Source, detect, parse};

fuzz_target!(|data: &[u8]| {
    let _ = detect(data);
    let _ = parse(Source::OnePasswordPux, data);
    let _ = parse(Source::OnePasswordPux, &voult_core_fuzz::zip_export(data));
});
