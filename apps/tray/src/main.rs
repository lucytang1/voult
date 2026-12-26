//! The Voult tray icon: a protocol client with the app's role that shows the
//! daemon's state and passes on clicks. It runs while the daemon does.

#![forbid(unsafe_code)]

mod icon;
mod tray;

use std::fs::{File, TryLockError};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use ksni::blocking::{Handle, TrayMethods};
use logger::Metadata;
use voult_proto::app::{Reply, Request};
use voult_proto::{Envelope, FrameError, MAX_APP, Role, ServerMessage, client, read, write};

use crate::tray::{LOG, STATUS_ID, VoultTray};

/// How long a missing daemon is waited for, at start and after losing it.
const PATIENCE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(200);
/// Keeps "Synced 2 min ago" true.
const TICK: Duration = Duration::from_secs(30);

const USAGE: &str =
    "voult-tray [--help | --version]\n\nThe Voult tray icon. It takes no other arguments.";

fn main() -> ExitCode {
    // Before anything: a mistyped option must not put an icon on the screen.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.iter().map(|a| a.to_str()).collect::<Vec<_>>()[..] {
        [] => run(),
        [Some("--help" | "-h")] => println!("{USAGE}"),
        [Some("--version" | "-V")] => println!("voult-tray {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("voult-tray: unknown arguments\n{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn run() {
    logger::init();
    let Some(mut stream) = connect() else { return };
    // The daemon has made the directory by now. Held until exit.
    let Some(_only) = lock_single_instance() else {
        return;
    };

    let mut handle: Option<Handle<VoultTray>> = None;
    // Replies may arrive out of order, so only one status is asked for at a
    // time, and again if something changed while it was on its way.
    let (mut asking, mut stale) = (true, false);
    loop {
        match read::<ServerMessage<Reply>>(&mut stream, MAX_APP) {
            Ok(Some(ServerMessage::Reply {
                result: Ok(Reply::Status(status)),
                ..
            })) => {
                asking = false;
                let view = Some((status.state, status.sync));
                match &handle {
                    Some(handle) => drop(handle.update(|tray| tray.view = view)),
                    None => match start(view, &stream) {
                        Some(started) => handle = Some(started),
                        None => return,
                    },
                }
            }
            // Any event may have changed what is shown, so ask again.
            Ok(Some(ServerMessage::Event(_))) => stale = true,
            Ok(Some(ServerMessage::Reply {
                id,
                result: Err(error),
            })) => {
                LOG.warn(
                    format!("the daemon refused a request: {error}"),
                    Metadata::new(),
                );
                if id == STATUS_ID {
                    asking = false;
                } else if let Some(handle) = &handle {
                    handle.update(|tray| tray.quitting = false);
                }
            }
            Ok(Some(ServerMessage::Reply { .. })) => {}
            end => {
                if let Err(error) = end {
                    LOG.warn(format!("lost the daemon: {error}"), Metadata::new());
                }
                let quitting = handle.as_ref().is_some_and(|handle| {
                    handle.update(|tray| {
                        tray.daemon = None;
                        tray.view = None;
                        tray.quitting
                    }) == Some(true)
                });
                if quitting {
                    break;
                }
                // Not at once: a daemon that keeps failing must not spin us.
                thread::sleep(RETRY);
                let Some(again) = connect() else { break };
                stream = again;
                (asking, stale) = (true, false);
                if let Some(handle) = &handle {
                    let writer = stream.try_clone().ok();
                    handle.update(|tray| {
                        tray.daemon = writer;
                        // Quit was clicked while there was nobody to tell.
                        if tray.quitting {
                            tray.quit();
                        }
                    });
                }
            }
        }
        if stale
            && !asking
            && let Some(handle) = &handle
        {
            handle.update(VoultTray::ask_status);
            (asking, stale) = (true, false);
        }
    }
    LOG.log("the daemon is gone, closing the tray icon", Metadata::new());
    if let Some(handle) = handle {
        handle.shutdown().wait();
    }
}

/// Connects, subscribes and asks for the status, retrying for a while.
fn connect() -> Option<UnixStream> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let attempt = client::connect(Role::App).and_then(|mut stream| {
            write(
                &mut stream,
                &Envelope {
                    id: 0,
                    body: Request::Subscribe,
                },
            )?;
            write(
                &mut stream,
                &Envelope {
                    id: STATUS_ID,
                    body: Request::Status,
                },
            )?;
            Ok::<_, FrameError>(stream)
        });
        match attempt {
            Ok(stream) => return Some(stream),
            Err(error) if Instant::now() > deadline => {
                LOG.log(format!("no daemon to talk to: {error}"), Metadata::new());
                return None;
            }
            Err(_) => thread::sleep(RETRY),
        }
    }
}

/// Two icons would be a bug, so a second tray leaves at once.
fn lock_single_instance() -> Option<File> {
    let path = client::socket_path()?.with_file_name("tray.lock");
    let file = File::options().create(true).append(true).open(path).ok()?;
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(TryLockError::WouldBlock) => {
            LOG.debug("a tray icon is already running", Metadata::new());
            None
        }
        Err(TryLockError::Error(error)) => {
            LOG.warn(
                format!("could not take the tray lock: {error}"),
                Metadata::new(),
            );
            None
        }
    }
}

fn start(view: Option<tray::View>, stream: &UnixStream) -> Option<Handle<VoultTray>> {
    let tray = VoultTray::new(view, stream.try_clone().ok());
    // `assume_sni_available` makes a missing watcher something to wait for.
    match tray.assume_sni_available(true).spawn() {
        Ok(handle) => {
            let ticker = handle.clone();
            thread::spawn(move || {
                while ticker.update(VoultTray::reap).is_some() {
                    thread::sleep(TICK);
                }
            });
            Some(handle)
        }
        Err(error) => {
            LOG.error(
                format!("could not create the tray icon: {error}"),
                Metadata::new(),
            );
            None
        }
    }
}
