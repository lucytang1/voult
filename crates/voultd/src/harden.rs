//! Process hardening, done before anything else runs (plan 9.1).

use std::io;

use rustix::fs::Mode;
use rustix::process::{
    DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit, umask,
};

pub fn process() -> io::Result<()> {
    // Sockets and files are never readable by anyone else, even for the moment
    // between creating them and setting their mode.
    umask(Mode::from_raw_mode(0o077));
    // No core dumps, and no ptrace or /proc/pid/mem from the same user.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}
