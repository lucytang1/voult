//! A stand-in engine for `scripts/test-desktop/test_daemon.py --fake`: a lock
//! state and the effects the runtime acts on, without a vault. Everything else in
//! the daemon is the real code.

use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};
use voult_proto::app::{Reply, Request, Status, SyncStatus, VaultState};
use voult_proto::{Code, Error, Event, browser};

use crate::engine::{Command, Effect, Handle, LockReason, Window};

async fn engine(
    mut commands: mpsc::UnboundedReceiver<Command>,
    events: broadcast::Sender<Event>,
    effects: mpsc::UnboundedSender<Effect>,
) {
    let mut unlocked = false;
    let mut clear_after = 30;
    let mut waiting = Vec::new();
    while let Some(command) = commands.recv().await {
        match command {
            Command::App { request, reply, .. } => {
                let mut answer = Reply::Done;
                match request {
                    Request::Status => {
                        answer = Reply::Status(Status {
                            state: if unlocked {
                                VaultState::Unlocked
                            } else {
                                VaultState::Locked
                            },
                            vault_id: None,
                            vault_name: None,
                            this_device: None,
                            recovery_file_lost: false,
                            recovery_made_ms: None,
                            sync: SyncStatus::default(),
                            join: None,
                            joining: None,
                            browser: None,
                            notices: Vec::new(),
                            locked_by: None,
                            take_back_undone: false,
                        });
                    }
                    Request::Unlock { .. } => {
                        unlocked = true;
                        let _ = events.send(Event::Unlocked);
                        let _ = effects.send(Effect::IdleLimit(Some(15)));
                        for reply in waiting.drain(..) {
                            let _: Result<(), _> =
                                tokio::sync::oneshot::Sender::send(reply, Ok(browser::Reply::Done));
                        }
                    }
                    Request::Lock => {
                        unlocked = false;
                        let _ = events.send(Event::Locked);
                        let _ = effects.send(Effect::ClearClipboard);
                    }
                    Request::SetSettings { settings } => {
                        clear_after = settings.clear_clipboard_seconds
                    }
                    Request::Copied { text } => {
                        let sha256 = Sha256::digest(text.expose().as_bytes()).into();
                        let _ = effects.send(Effect::WatchClipboard {
                            sha256,
                            seconds: clear_after,
                        });
                    }
                    // Stands for another computer that asks and gives up.
                    Request::StartJoin { .. } => {
                        let _ = effects.send(Effect::JoinWaiting);
                    }
                    Request::CancelJoin => {
                        let _ = effects.send(Effect::JoinGone);
                    }
                    Request::Quit => {
                        let _ = effects.send(Effect::Quit);
                    }
                    _ => {}
                }
                let _ = reply.send(Ok(answer));
            }
            Command::Browser {
                request: browser::Request::RequestUnlock,
                reply,
                ..
            } if !unlocked => {
                waiting.push(reply);
                let _ = effects.send(Effect::OpenWindow(Window::Unlock));
            }
            // A browser of this name asks to be let in.
            Command::Browser {
                request: browser::Request::Connect { browser, .. },
                reply,
                ..
            } if browser == "Newcomer" => {
                let _ = effects.send(Effect::OpenWindow(Window::Prompt));
                let _ = reply.send(Ok(browser::Reply::Done));
            }
            Command::Browser { reply, .. } => {
                let _ = reply.send(Ok(browser::Reply::Done));
            }
            Command::WindowClosed(Window::Unlock) => {
                for reply in waiting.drain(..) {
                    let message = "Voult is locked.".to_owned();
                    let _ = reply.send(Err(Error {
                        code: Code::Locked,
                        message,
                    }));
                }
            }
            Command::Lock { reason, done } => {
                // Slow, so that the test sees a sleep that did not wait for us.
                if reason == LockReason::Sleep {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
                // The test reads this.
                eprintln!("fake engine: lock {reason:?}");
                if unlocked {
                    unlocked = false;
                    let _ = events.send(Event::Locked);
                    let _ = effects.send(Effect::ClearClipboard);
                }
                let _ = done.send(());
            }
            Command::Closed(_) | Command::WindowClosed(_) | Command::Peer { .. } => {}
        }
    }
}

#[test]
#[ignore = "a daemon, run by scripts/test-desktop/test_daemon.py"]
fn daemon() {
    crate::harden::process().unwrap();
    logger::init();
    let dir = crate::server::runtime_dir().unwrap();
    let lock = crate::server::lock(&dir).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (commands, queue) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(64);
        let (effects, effect_queue) = mpsc::unbounded_channel();
        tokio::spawn(engine(queue, events.clone(), effects));
        crate::serve(dir, &lock, Handle { commands, events }, effect_queue)
            .await
            .unwrap();
    });
}
