//! `voultd`: the only process that holds the vault (DESIGN.md).

mod alloc;
mod clipboard;
mod engine;
#[cfg(test)]
mod fake_engine;
mod harden;
mod manifests;
mod server;
mod signals;
mod sync;
mod windows;

use std::ffi::OsString;
use std::fs::File;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use logger::{Logger, Metadata, VoultContext, VoultLogger};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot, watch};

use engine::{Command, Effect, Handle, LockReason, Window};

const LOG: VoultLogger = Logger::create(VoultContext::Daemon);

/// Everything freed is wiped, so parsing buffers and temporary strings leave
/// nothing behind (DESIGN section 4).
#[global_allocator]
static ALLOCATOR: alloc::Wiping<std::alloc::System> = alloc::Wiping(std::alloc::System);

/// How long quitting waits for the engine to confirm the lock. It may be in the
/// middle of an Argon2 derivation.
const QUIT_LOCK_WAIT: Duration = Duration::from_secs(20);

/// How often it is checked that the runtime directory still exists.
const RUNTIME_CHECK: Duration = Duration::from_secs(30);

const USAGE: &str = "voultd [--help | --version]\n\nThe Voult daemon. It takes no other arguments.";

/// Anything on the command line is dealt with before the daemon does anything:
/// a mistyped option must never start one.
fn arguments(args: impl Iterator<Item = OsString>) -> Option<ExitCode> {
    let args: Vec<OsString> = args.collect();
    match args.iter().map(|a| a.to_str()).collect::<Vec<_>>()[..] {
        [] => return None,
        [Some("--help" | "-h")] => println!("{USAGE}"),
        [Some("--version" | "-V")] => println!("voultd {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("voultd: unknown arguments\n{USAGE}");
            return Some(ExitCode::from(2));
        }
    }
    Some(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    if let Some(code) = arguments(std::env::args_os().skip(1)) {
        return code;
    }
    // Before anything that could hold a secret or be crashed.
    let hardened = harden::process();
    logger::init();
    if let Err(error) = hardened {
        LOG.error(
            format!("cannot harden the process: {error}"),
            Metadata::new(),
        );
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            LOG.error(error, Metadata::new());
            ExitCode::FAILURE
        }
    }
}

fn data_dir(var: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let absolute = |name| {
        var(name)
            .map(PathBuf::from)
            .filter(|p: &PathBuf| p.is_absolute())
    };
    var("VOULT_DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| absolute("XDG_DATA_HOME").map(|p| p.join("voult")))
        .or_else(|| absolute("HOME").map(|p| p.join(".local/share/voult")))
}

fn run() -> Result<(), String> {
    let runtime_dir =
        server::runtime_dir().map_err(|e| format!("no usable runtime directory: {e}"))?;
    // Held until the process ends. It makes removing a leftover socket safe.
    let lock = server::lock(&runtime_dir)
        .map_err(|e| format!("another daemon is running, or the lock failed: {e}"))?;
    let data_dir =
        data_dir(|name| std::env::var_os(name)).ok_or("no data directory: HOME is not set")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    let result = runtime.block_on(async {
        let (handle, link, effects) =
            engine::start(data_dir).map_err(|e| format!("cannot open the vault store: {e}"))?;
        tokio::spawn(sync::run(link, sync::Options::from_env()));
        serve(runtime_dir, &lock, handle, effects).await
    });
    // Do not wait for blocking helpers: everything that had to finish has.
    runtime.shutdown_background();
    result
}

/// Everything around the engine, until a signal or `Quit`.
async fn serve(
    runtime_dir: PathBuf,
    lock: &File,
    handle: Handle,
    mut effects: mpsc::UnboundedReceiver<Effect>,
) -> Result<(), String> {
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let listener =
        server::bind(&runtime_dir).map_err(|e| format!("cannot open the socket: {e}"))?;

    let (activity, activity_seen) = watch::channel(Instant::now());
    let (idle_limit, idle_seen) =
        watch::channel(Some(voult_proto::app::Settings::default().idle_minutes).flatten());
    signals::start(handle.clone(), idle_seen, activity_seen);
    let windows = windows::Windows::start(handle.commands.clone());
    let clipboard = clipboard::Clipboard::start();
    let server = Arc::new(server::Server::new(handle.clone(), activity));
    let accepting = tokio::spawn(server.clone().serve(listener));
    LOG.log("voultd is ready", Metadata::new());
    windows::start_tray();
    manifests::refresh();

    let apply = |effect: Effect| match effect {
        Effect::OpenWindow(window) => {
            // An open app shows prompts itself (DESIGN section 6).
            if window == Window::Prompt && server.app_connected() {
                windows.ask_in_app();
            } else {
                windows.open(window);
            }
        }
        Effect::JoinWaiting => windows.join_waiting(),
        Effect::JoinGone => windows.join_gone(),
        Effect::PromptSeen => windows.prompt_seen(),
        Effect::PromptGone => windows.prompt_gone(),
        Effect::IdleLimit(minutes) => {
            idle_limit.send_replace(minutes);
        }
        Effect::WatchClipboard { sha256, seconds } => clipboard.watch(sha256, seconds),
        Effect::ClearClipboard => clipboard.clear(),
        Effect::Quit => {}
    };

    let mut still_there = tokio::time::interval(RUNTIME_CHECK);
    let result = loop {
        tokio::select! {
            // Without its directory no client can reach this daemon, and a new
            // one would open the same vault beside it.
            _ = still_there.tick() => if server::abandoned(&runtime_dir, lock) {
                LOG.warn("the runtime directory was removed, quitting", Metadata::new());
                break Ok(());
            },
            effect = effects.recv() => match effect {
                Some(Effect::Quit) => break Ok(()),
                Some(effect) => apply(effect),
                None => break Err("the engine stopped".to_owned()),
            },
            _ = term.recv() => break Ok(()),
            _ = int.recv() => break Ok(()),
            _ = handle.commands.closed() => break Err("the engine stopped".to_owned()),
        }
    };

    LOG.log("quitting", Metadata::new());
    accepting.abort();
    lock_for_quit(&handle.commands).await;
    drain(&mut effects, apply);
    clipboard.shutdown().await;
    // Lets the reply to `Quit` reach its client.
    tokio::time::sleep(Duration::from_millis(100)).await;
    server::remove_socket(&runtime_dir);
    result
}

async fn lock_for_quit(commands: &mpsc::UnboundedSender<Command>) {
    let (done, locked) = oneshot::channel();
    if commands
        .send(Command::Lock {
            reason: LockReason::Quit,
            done,
        })
        .is_ok()
        && !matches!(
            tokio::time::timeout(QUIT_LOCK_WAIT, locked).await,
            Ok(Ok(()))
        )
    {
        LOG.warn(
            "the engine did not confirm the lock before quitting",
            Metadata::new(),
        );
    }
}

/// Effects raised by the last lock, above all clearing the clipboard.
fn drain(effects: &mut mpsc::UnboundedReceiver<Effect>, apply: impl Fn(Effect)) {
    while let Ok(effect) = effects.try_recv() {
        if !matches!(effect, Effect::OpenWindow(_) | Effect::Quit) {
            apply(effect);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_help_and_version_are_arguments() {
        let parse = |args: &[&str]| arguments(args.iter().map(OsString::from));
        assert_eq!(parse(&[]), None);
        for known in ["--help", "-h", "--version", "-V"] {
            assert_eq!(parse(&[known]), Some(ExitCode::SUCCESS));
        }
        for unknown in [&["--verbose"][..], &["daemon"], &["--help", "--x"], &[""]] {
            assert_eq!(parse(unknown), Some(ExitCode::from(2)), "{unknown:?}");
        }
    }

    #[test]
    fn data_directory_order() {
        let env = |pairs: &'static [(&str, &str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let all = env(&[
            ("VOULT_DATA_DIR", "/v"),
            ("XDG_DATA_HOME", "/x"),
            ("HOME", "/h"),
        ]);
        assert_eq!(data_dir(all), Some("/v".into()));
        assert_eq!(
            data_dir(env(&[("XDG_DATA_HOME", "/x"), ("HOME", "/h")])),
            Some("/x/voult".into())
        );
        // A relative XDG directory is invalid and ignored.
        assert_eq!(
            data_dir(env(&[("XDG_DATA_HOME", "x"), ("HOME", "/h")])),
            Some("/h/.local/share/voult".into())
        );
        assert_eq!(data_dir(env(&[])), None);
    }
}
