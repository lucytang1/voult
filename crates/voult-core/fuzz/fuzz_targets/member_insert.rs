#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    voult_core_fuzz::run_member_script(data);
});
