//! Done before anything else runs (plan 9.1, 12): no core file, and other
//! programs of the same user cannot read this one's memory or environment.
//! `voultd` is started from here and keeps the core limit; it sets the rest
//! itself.

#[cfg(target_os = "linux")]
pub fn process() -> std::io::Result<()> {
    #[repr(C)]
    struct Limit {
        current: std::ffi::c_ulong,
        maximum: std::ffi::c_ulong,
    }
    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn setrlimit(resource: i32, limit: *const Limit) -> i32;
    }
    const PR_SET_DUMPABLE: i32 = 4;
    const RLIMIT_CORE: i32 = 4;
    let none = Limit {
        current: 0,
        maximum: 0,
    };
    let zero: std::ffi::c_ulong = 0;
    // SAFETY: both only change this process; `none` outlives the call.
    let failed = unsafe {
        prctl(PR_SET_DUMPABLE, zero, zero, zero, zero) != 0 || setrlimit(RLIMIT_CORE, &none) != 0
    };
    if failed {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn process() -> std::io::Result<()> {
    Ok(())
}
