//! The master password and revealed fields pass through this process, so a
//! crash must not write its memory to a file.

use rustix::process::{Resource, Rlimit, setrlimit};

/// No core dumps. One byte and not zero: the kernel ignores a limit of zero
/// when a crash handler such as apport receives the dump, but stops at one.
/// Unlike the daemon, this process stays "dumpable": the desktop's file chooser
/// and the daemon look at it through `/proc`.
pub fn no_core_dumps() -> std::io::Result<()> {
    let one = Some(1);
    Ok(setrlimit(
        Resource::Core,
        Rlimit {
            current: one,
            maximum: one,
        },
    )?)
}
