//! The runtime side of syncing and joining. It runs the local network carrier,
//! the mailbox loop, sign-ins and both join carriers as [`Wanted`] allows, and
//! never holds keys beyond the `net` key and cloud tokens (DESIGN section 4).
//! Every decision about the vault is the engine's.

mod join;
#[cfg(test)]
mod mitm;
mod signin;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use logger::{Logger, Metadata, VoultContext, VoultLogger, metadata};
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use voult_proto::app::{Provider, Reply};
use voult_proto::{Code, Error};
use voult_sync::Peers;
use voult_sync::lan::{self, Lan};
use voult_sync::mailbox::{self, AnyMailbox, Drive, Dropbox, Folder};

use crate::engine::{Link, NetCommand, NetLink, Peer, Wanted};

const LOG: VoultLogger = Logger::create(VoultContext::Sync);

/// How often a change of network is looked for while a mailbox is connected.
const NETWORK_POLL: Duration = Duration::from_secs(5);
/// The app is in front often; the mailbox is asked at most this often for it.
const FOCUS_EVERY: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct Options {
    /// Off in tests that run several daemons on one real network.
    pub lan: bool,
    /// Replaces the cloud providers' addresses with a local fake (debug builds).
    pub cloud: Option<String>,
}

impl Options {
    pub fn from_env() -> Self {
        let debug = cfg!(debug_assertions);
        let var = |name| debug.then(|| std::env::var(name).ok()).flatten();
        Self {
            lan: var("VOULT_LAN").as_deref() != Some("off"),
            cloud: var("VOULT_CLOUD_URL"),
        }
    }
}

/// Aborted when dropped.
struct Task(JoinHandle<()>);

impl Task {
    fn spawn(future: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(future))
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn error(code: Code, message: &str) -> Error {
    Error {
        code,
        message: message.to_owned(),
    }
}

/// The connected mailbox and everything that uses it.
struct Running {
    generation: u64,
    mailbox: Arc<AnyMailbox>,
    handle: Arc<mailbox::Handle>,
    /// Counts the reasons to look for a join request now.
    look: watch::Sender<u64>,
    _status: Task,
    _answer: Task,
}

struct Runtime {
    peer: Peer,
    peers: watch::Receiver<Peers>,
    options: Options,
    /// Join sessions already answered, for as long as the process lives.
    answered: Arc<Mutex<HashSet<mailbox::join::Session>>>,
    running: Option<Running>,
    sign_in: signin::SignIn,
    announcer: Option<Task>,
    /// This computer asking to join: the way to say the numbers match, and to
    /// give up by dropping.
    joining: Option<(watch::Sender<bool>, oneshot::Sender<()>)>,
    /// Computers on the network that are being answered.
    serving: join::Serving,
    restores: JoinSet<()>,
    nearby_enabled: watch::Sender<bool>,
    _lan: Option<(Lan, Task)>,
    focused: Option<tokio::time::Instant>,
}

/// Runs until the engine is gone.
pub(crate) async fn run(link: NetLink, options: Options) {
    let NetLink {
        peer,
        mut commands,
        peers,
        mut wanted,
    } = link;
    let nearby_enabled = watch::Sender::new(false);
    let lan = options.lan.then(|| {
        let lan = Lan::start(
            peer.clone(),
            peers.clone(),
            nearby_enabled.subscribe(),
            lan::interfaces,
        );
        let mut nearby = lan.nearby();
        let peer = peer.clone();
        let report = Task::spawn(async move {
            while nearby.changed().await {
                let ids = nearby.ids();
                peer.post(move |engine| engine.report_nearby(ids));
            }
        });
        (lan, report)
    });
    let mut runtime = Runtime {
        sign_in: signin::SignIn::new(peer.clone(), options.cloud.clone()),
        peer,
        peers,
        options,
        answered: Arc::default(),
        running: None,
        announcer: None,
        joining: None,
        serving: Arc::default(),
        restores: JoinSet::new(),
        nearby_enabled,
        _lan: lan,
        focused: None,
    };
    let mut poll = tokio::time::interval(NETWORK_POLL);
    let mut network = Vec::new();
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(command) => {
                    // What was published before the command was sent counts first.
                    if wanted.has_changed().unwrap_or(false) {
                        let wanted = wanted.borrow_and_update().clone();
                        runtime.apply(&wanted);
                    }
                    runtime.command(command).await;
                }
                None => return,
            },
            changed = wanted.changed() => {
                if changed.is_err() {
                    return;
                }
                let wanted = wanted.borrow_and_update().clone();
                runtime.apply(&wanted);
            }
            _ = poll.tick(), if runtime.running.is_some() => {
                let now = lan::interfaces().await;
                if now != network {
                    network = now;
                    runtime.sync_now();
                }
            }
            Some(_) = runtime.restores.join_next() => {}
        }
    }
}

impl Runtime {
    fn apply(&mut self, wanted: &Wanted) {
        self.nearby_enabled.send_if_modified(|on| {
            std::mem::replace(on, wanted.sync_nearby && !wanted.stopped) != *on
        });
        if wanted.stopped {
            self.running = None;
            self.announcer = None;
            self.joining = None;
            if let Ok(mut serving) = self.serving.lock() {
                serving.abort_all();
            }
            self.restores.abort_all();
            self.sign_in.cancel();
            return;
        }
        // Joining is only offered while the vault is open.
        if !wanted.unlocked && self.announcer.take().is_some() {
            self.peer.post(|engine| engine.report_joinable(None));
        }
        let generation = wanted.link.as_ref().map(|l| l.generation);
        if self.running.as_ref().map(|r| r.generation) != generation {
            self.running = wanted.link.as_ref().and_then(|link| self.start(link));
        }
        if let Some(running) = &self.running {
            running.handle.set_unlocked(wanted.unlocked);
        }
    }

    fn start(&self, link: &Link) -> Option<Running> {
        let mailbox = match self.open(link) {
            Ok(mailbox) => Arc::new(mailbox),
            Err(why) => {
                LOG.warn(
                    "cannot use the connected mailbox",
                    metadata! { "error" => why.message },
                );
                return None;
            }
        };
        let generation = link.generation;
        let saver = self.peer.clone();
        let handle = Arc::new(mailbox::spawn(
            mailbox.clone(),
            self.peer.clone(),
            self.peers.clone(),
            &link.saved,
            move |bytes| saver.post(move |engine| engine.save_mailbox_state(generation, bytes)),
        ));
        let mut status = handle.status();
        let peer = self.peer.clone();
        let report = Task::spawn(async move {
            while status.changed().await.is_ok() {
                let status = *status.borrow_and_update();
                peer.post(move |engine| engine.report_mailbox(status.state, status.synced));
            }
        });
        let look = watch::Sender::new(0);
        let answer = Task::spawn(join::answer_mailbox(
            self.peer.clone(),
            self.peers.clone(),
            mailbox.clone(),
            self.answered.clone(),
            look.subscribe(),
        ));
        LOG.log("mailbox sync started", Metadata::new());
        Some(Running {
            generation,
            mailbox,
            handle,
            look,
            _status: report,
            _answer: answer,
        })
    }

    fn open(&self, link: &Link) -> Result<AnyMailbox, Error> {
        let failed = |_| error(Code::Internal, "Voult could not open the mailbox.");
        Ok(match link.provider {
            Provider::Folder => AnyMailbox::Folder(Folder(link.secret.expose().into())),
            Provider::Drive => AnyMailbox::Drive(
                Drive::new(self.sign_in.app(link.provider)?, link.secret.clone())
                    .map_err(failed)?,
            ),
            Provider::Dropbox => AnyMailbox::Dropbox(
                Dropbox::new(self.sign_in.app(link.provider)?, link.secret.clone())
                    .map_err(failed)?,
            ),
        })
    }

    fn sync_now(&self) {
        if let Some(running) = &self.running {
            running.handle.now();
            running.look.send_modify(|n| *n += 1);
        }
    }

    async fn command(&mut self, command: NetCommand) {
        match command {
            NetCommand::Connect { provider, reply } => self.sign_in.connect(provider, reply).await,
            NetCommand::Code { code, reply } => self.sign_in.code(code, reply),
            NetCommand::CancelSignIn => self.sign_in.cancel(),
            NetCommand::SyncNow => self.sync_now(),
            NetCommand::Focus => {
                if self.focused.is_none_or(|at| at.elapsed() >= FOCUS_EVERY) {
                    self.focused = Some(tokio::time::Instant::now());
                    self.sync_now();
                }
            }
            NetCommand::Nearby { on, reply } => {
                let _ = reply.send(self.nearby(on).await);
            }
            NetCommand::Join {
                device,
                name,
                mailbox,
                attempt,
            } => {
                let source = match (mailbox, &self.running) {
                    (false, _) => Some(join::Source::Network(self.options.lan)),
                    (true, running) => running
                        .as_ref()
                        .map(|r| join::Source::Mailbox(r.mailbox.clone())),
                };
                let (yes, confirmed) = watch::channel(false);
                let (cancel, cancelled) = oneshot::channel();
                tokio::spawn(join::request(
                    self.peer.clone(),
                    attempt,
                    device,
                    name,
                    source,
                    confirmed,
                    cancelled,
                ));
                self.joining = Some((yes, cancel));
            }
            NetCommand::ConfirmJoin => {
                if let Some((yes, _)) = &self.joining {
                    let _ = yes.send(true);
                }
            }
            NetCommand::CancelJoin => self.joining = None,
            NetCommand::CheckRestore {
                vault_id,
                secret,
                reply,
            } => {
                let Some(mailbox) = self.running.as_ref().map(|r| r.mailbox.clone()) else {
                    let _ = reply.send(Err(error(Code::SignIn, "Connect Drive or Dropbox first.")));
                    return;
                };
                self.restores.spawn(async move {
                    let result = match signin::download(&mailbox, vault_id).await {
                        Ok(frames) => crate::engine::restorable_from(vault_id, &secret, frames),
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result.map(|()| Reply::Done));
                });
            }
            NetCommand::Restore {
                conn,
                vault_id,
                secret,
                device_name,
                password,
                reply,
            } => {
                let Some(mailbox) = self.running.as_ref().map(|r| r.mailbox.clone()) else {
                    let _ = reply.send(Err(error(Code::SignIn, "Connect Drive or Dropbox first.")));
                    return;
                };
                let peer = self.peer.clone();
                self.restores.spawn(async move {
                    let result = match signin::download(&mailbox, vault_id).await {
                        Ok(frames) => peer
                            .run(move |engine| {
                                engine.restore(
                                    conn,
                                    vault_id,
                                    &secret,
                                    &device_name,
                                    password.expose(),
                                    frames,
                                )
                            })
                            .await
                            .unwrap_or_else(|| Err(error(Code::Internal, "Voult is quitting."))),
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result.map(|()| Reply::Done));
                });
            }
        }
    }

    /// **Add on this network**, for ten minutes.
    async fn nearby(&mut self, on: bool) -> Result<Reply, Error> {
        self.announcer = None;
        if !on {
            self.peer.post(|engine| {
                engine.close_network_joining();
                engine.report_joinable(None);
            });
            return Ok(Reply::Done);
        }
        let interfaces = if self.options.lan {
            lan::interfaces().await
        } else {
            Vec::new()
        };
        let announcer = lan::join::announce(interfaces).await.map_err(|why| {
            LOG.warn(format!("cannot announce joining: {why}"), Metadata::new());
            error(Code::Offline, "This computer is not on a local network.")
        })?;
        let until = join::now_ms() + join::OPEN_FOR_MS;
        self.peer
            .post(move |engine| engine.report_joinable(Some(until)));
        self.announcer = Some(Task::spawn(join::answer_network(
            self.peer.clone(),
            announcer,
            self.serving.clone(),
        )));
        Ok(Reply::Done)
    }
}
