#![no_main]
use libfuzzer_sys::fuzz_target;
use voult_core::recovery::{build, parse};

fn check(bytes: &[u8]) {
    let Ok(file) = parse(bytes) else {
        return;
    };
    let back = parse(&build(&file, None, 0))
        .ok()
        .expect("a rebuilt file reads");
    assert!(back.vault_id == file.vault_id && back.secret.expose() == file.secret.expose());
}

fuzz_target!(|data: &[u8]| {
    check(data);
    check(&voult_core_fuzz::pdf_stream(data));
});
