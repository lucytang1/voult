//! `voult-browser-host`: the native messaging bridge between the extension and
//! `voultd` (plan 10.1). It stores nothing and never logs message contents.
//! The process cannot be dumped, and freed memory is zeroed.
//!
//! Chrome starts it with `chrome-extension://<id>/` as the first argument.
//! Frames on stdin and stdout are `u32 native-endian length || JSON`, at most
//! 1 MiB either way. Nothing but frames is written to stdout.
//!
//! # What the extension sends and receives
//!
//! Out: `Envelope<browser::Request>`, or `{"host":"start"}`.
//! In: `ServerMessage<browser::Reply>`, `{"host":"connected"}` or
//! `{"host":"daemon_down"}`.
//!
//! - The first message from the host is `connected` or `daemon_down`.
//! - Each `connected` is a new daemon connection, so the extension must send
//!   `Connect` again before anything else.
//! - `daemon_down` follows the last reply of a daemon that went away. Requests
//!   still without a reply are lost and get none. The host keeps running.
//! - While down, the host looks for the daemon every second and says `connected`
//!   when it is back, however it was started.
//! - `{"host":"start"}` starts `voultd` (`VOULT_DAEMON` if it is an absolute
//!   path, else beside this binary) and waits up to 5 s. It is always answered, with `connected` or
//!   `daemon_down`, also when already connected.
//! - A daemon of another protocol version counts as down (restart Voult).
//! - A request sent while down is answered with the error code `offline`.
//! - A message with an `id` that is not a valid browser request is answered with
//!   `forbidden` and never reaches the daemon. Without an `id` it is ignored.
//! - An oversized or truncated frame from Chrome ends the host: the stream cannot
//!   be trusted any more. So does the end of stdin.

mod bridge;
mod harden;
mod install;
mod wipe;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

/// The id of the development build, from the `key` in its manifest. The store id
/// joins it in [`ORIGINS`] once the listing exists.
const DEV_ID: &str = "bcbfnfgpmicbchfpnaidaefpncbpcjjj";

const ORIGINS: &[&str] = &[DEV_ID];

/// Diagnostics go to stderr, which Chrome adds to its own log. Never a message,
/// and a closed stderr must not panic.
fn log(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "voult-browser-host: {message}");
}

fn allowed(origin: &str) -> bool {
    ORIGINS
        .iter()
        .any(|id| origin == format!("chrome-extension://{id}/"))
}

#[global_allocator]
static MEMORY: wipe::Wiping = wipe::Wiping(std::alloc::System);

fn main() -> ExitCode {
    if let Err(error) = harden::process() {
        log(format_args!("cannot protect this process: {error}"));
        return ExitCode::FAILURE;
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|a| a.to_str()) {
        Some("--install" | "--uninstall" | "--status" | "--refresh") => install::run(&args),
        Some(origin) if allowed(origin) => bridge::run(),
        _ => {
            log(format_args!(
                "not started by the Voult extension; use --install, --uninstall, --status or --refresh"
            ));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "id_tests.rs"]
mod id_tests;
