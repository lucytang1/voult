//! The engine: one thread that owns the store and the vault (DESIGN section 4).
//!
//! Everything else talks to it through [`Handle`]. It never touches sockets,
//! D-Bus, windows or timers; it asks the runtime for those with [`Effect`]s.

mod app;
mod browser;
mod items;
mod join;
mod ledger;
mod link;
mod recovery;
mod remove;
mod stack;
mod sync;
#[cfg(test)]
mod tests;
mod transfer;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use logger::{Logger, Metadata, VoultContext, VoultLogger, metadata};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time::Instant;
use voult_core::PrincipalId;
use voult_core::crypto::PasswordRecord;
use voult_core::frame::Frame;
use voult_core::graph::Graph;
use voult_core::ops::{Op, Value};
use voult_core::vault::{Vault, VaultError};
use voult_proto::app::{LockedBy, Notice, Settings, VaultState};
use voult_proto::{Code, Error, Event};
use voult_store::{LocalKeys, Store, StoreError};

pub(crate) use join::{Carrier, Outgoing};
pub(crate) use link::{Link, NetCommand, NetLink, Wanted};
pub(crate) use recovery::incomplete;
pub(crate) use sync::Peer;

const LOG: VoultLogger = Logger::create(VoultContext::Vault);

/// Unanswered "Allow this browser?" prompts end after this long.
const PROMPT_TTL: Duration = Duration::from_secs(120);

/// Jobs run ahead of a command that is waiting.
const MAX_REPORTS_FIRST: usize = 64;

/// Whether a downloaded vault opens with `secret`.
pub(crate) fn restorable_from(
    vault: voult_core::VaultId,
    secret: &voult_core::crypto::RecoverySecret,
    frames: Vec<Frame>,
) -> Result<(), Error> {
    recovery::opens(vault, secret, frames, false).map(drop)
}

/// Identifies a client connection, so browser approval and setup state can be
/// tied to it and cleaned up when it closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason {
    Manual,
    Idle,
    ScreenLock,
    Sleep,
    Quit,
}

/// Something the engine wants the runtime to do.
#[derive(Clone, Debug)]
pub enum Effect {
    /// Start a fresh window (DESIGN section 6).
    OpenWindow(Window),
    /// Somebody asks to join while the vault is locked: say so.
    JoinWaiting,
    /// That one has gone.
    JoinGone,
    /// The app shows the pending prompt, and its window has focus.
    PromptSeen,
    /// No question is pending any more.
    PromptGone,
    /// The idle limit in minutes changed; `None` is "never".
    IdleLimit(Option<u32>),
    /// Clear the clipboard after `seconds` if it still holds this hash.
    WatchClipboard {
        sha256: [u8; 32],
        seconds: u32,
    },
    /// Clear it now, if it still holds the watched hash.
    ClearClipboard,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Main,
    Unlock,
    Prompt,
}

pub(crate) type AppReply = oneshot::Sender<Result<voult_proto::app::Reply, Error>>;
pub(crate) type BrowserReply = oneshot::Sender<Result<voult_proto::browser::Reply, Error>>;

pub(crate) enum Command {
    App {
        conn: ConnId,
        request: voult_proto::app::Request,
        reply: AppReply,
    },
    /// The reply may be sent much later (`RequestUnlock` waits for the user).
    Browser {
        conn: ConnId,
        request: voult_proto::browser::Request,
        reply: BrowserReply,
    },
    /// Sent before a browser connection's first request: what the runtime could
    /// see of the program behind it.
    Peer {
        conn: ConnId,
        program: String,
    },
    Closed(ConnId),
    /// An unlock or prompt window's process ended.
    WindowClosed(Window),
    /// Answered after keys are gone, so a sleep inhibitor can be released.
    Lock {
        reason: LockReason,
        done: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct Handle {
    pub(crate) commands: mpsc::UnboundedSender<Command>,
    pub(crate) events: broadcast::Sender<Event>,
}

/// Starts the engine thread on the data directory. The [`NetLink`] is for the
/// sync runtime.
pub fn start(
    data_dir: PathBuf,
) -> Result<(Handle, NetLink, mpsc::UnboundedReceiver<Effect>), StoreError> {
    start_with(data_dir, PROMPT_TTL)
}

pub(crate) fn start_with(
    data_dir: PathBuf,
    prompt_ttl: Duration,
) -> Result<(Handle, NetLink, mpsc::UnboundedReceiver<Effect>), StoreError> {
    let disk = match Store::open(&data_dir)? {
        Some(store) => Some(Disk::load(store)?),
        None => {
            // A removal that a crash cut short.
            remove::clear_beside(&data_dir);
            None
        }
    };
    let (commands, mut queue) = mpsc::unbounded_channel();
    let (jobs, mut job_queue) = mpsc::unbounded_channel::<sync::Job>();
    let (events, _) = broadcast::channel(64);
    let (effects, effect_queue) = mpsc::unbounded_channel();
    let (net_commands, net_queue) = mpsc::unbounded_channel();
    let peers = watch::Sender::new(voult_sync::Peers::default());
    let wanted = watch::Sender::new(Wanted::default());
    let (peers_seen, wanted_seen) = (peers.subscribe(), wanted.subscribe());
    let mut engine = Engine {
        net: link::Net::new(net_commands, peers, wanted),
        inviting: join::Inviting::default(),
        joining: None,
        join_attempts: 0,
        dir: data_dir,
        disk,
        locked_by: None,
        events: events.clone(),
        effects,
        setup: None,
        told_lost: false,
        browsers: HashMap::new(),
        programs: HashMap::new(),
        prompt: None,
        refusals: Vec::new(),
        unlocking: Vec::new(),
        prompt_ttl,
        #[cfg(test)]
        fail_writes: false,
        #[cfg(test)]
        writes_left: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    std::thread::Builder::new()
        .name("engine".into())
        // Room for the handlers below the part that `wipe_below` writes.
        .stack_size(4 << 20)
        .spawn(move || {
            runtime.block_on(async move {
                let mut jobs_open = true;
                loop {
                    engine.publish();
                    // Whatever was just done, a command, a report or a lock,
                    // left nothing on this thread's stack.
                    stack::wipe_below();
                    let expires = engine.prompt.as_ref().map(|p| p.expires);
                    tokio::select! {
                        command = queue.recv() => match command {
                            Some(command) => {
                                // What the runtime reported before this was
                                // asked counts first. Bounded, so that a busy
                                // peer cannot hold back a `Lock`.
                                for _ in 0..MAX_REPORTS_FIRST {
                                    let Ok(job) = job_queue.try_recv() else { break };
                                    job(&mut engine);
                                    engine.publish();
                                }
                                engine.handle(command);
                            }
                            None => return,
                        },
                        job = job_queue.recv(), if jobs_open => match job {
                            Some(job) => job(&mut engine),
                            None => jobs_open = false,
                        },
                        () = tokio::time::sleep_until(expires.unwrap_or_else(Instant::now)),
                            if expires.is_some() => engine.end_prompt(),
                        () = tokio::time::sleep(Duration::from_millis(500)),
                            if engine.inviting.busy() => engine.join_tick(),
                    }
                }
            });
        })?;
    let handle = Handle { commands, events };
    let link = NetLink {
        peer: Peer { jobs },
        commands: net_queue,
        peers: peers_seen,
        wanted: wanted_seen,
    };
    Ok((handle, link, effect_queue))
}

/// The vault on this computer.
struct Disk {
    store: ledger::Ledger,
    phase: Phase,
}

/// The graph of a closed vault is `None` only after a failed reload; it is read
/// again when next needed.
enum Phase {
    Locked(Option<Box<Graph>>),
    /// Another computer removed this one.
    Removed(Option<Box<Graph>>),
    Unlocked(Box<Open>),
}

/// Everything that exists only while unlocked, dropped as one on lock.
struct Open {
    vault: Vault,
    /// Field order matters: the keys are wiped before their page is unlocked.
    keys: LocalKeys,
    _pins: Vec<region::LockGuard>,
    /// The recovery key the recovery slot was last sealed to.
    slot_recovery: Option<PrincipalId>,
    notices: Vec<Notice>,
    rotation: Option<recovery::Rotation>,
    import: Option<transfer::Import>,
}

impl Open {
    fn new(vault: Vault, keys: LocalKeys) -> Box<Self> {
        let pins = pin(&keys);
        Box::new(Self {
            vault,
            keys,
            _pins: pins,
            slot_recovery: None,
            notices: Vec::new(),
            rotation: None,
            import: None,
        })
    }

    /// After a password change: the root is new, the pages to hold are too.
    fn set_keys(&mut self, keys: LocalKeys) {
        // The old keys are wiped here, while their pages are still locked.
        self.keys = keys;
        self.repin();
    }

    /// Locks do not stack: unlocking any key's page unlocks it for every key on
    /// it. So the guards there are go first, and this also runs after another
    /// set of keys was dropped.
    fn repin(&mut self) {
        self._pins.clear();
        self._pins = pin(&self.keys);
    }
}

/// Keeps the pages that hold the private keys out of swap.
fn pin(keys: &LocalKeys) -> Vec<region::LockGuard> {
    let [sign, kem, net] = keys.device.expose();
    let pins: Vec<_> = [keys.root.expose(), sign, kem, net]
        .iter()
        .filter_map(|key| region::lock(key.as_ptr(), key.len()).ok())
        .collect();
    if pins.len() < 4 {
        LOG.debug("key memory could not be locked", Metadata::new());
    }
    pins
}

fn load_graph(store: &Store) -> Result<Graph, StoreError> {
    let (genesis, rest) = store.frames()?;
    let (graph, rejected) =
        Graph::load(genesis, rest).map_err(|_| StoreError::Damaged("the log cannot be read"))?;
    if !rejected.is_empty() {
        LOG.warn(
            "some stored changes were not accepted",
            metadata! { "count" => rejected.len() },
        );
    }
    Ok(graph)
}

impl Disk {
    fn load(store: Store) -> Result<Self, StoreError> {
        let graph = load_graph(&store)?;
        let device = store.device_pubs()?.id();
        let member = graph.membership().is_member(&device);
        let store = ledger::Ledger::new(store, &graph);
        let graph = Some(Box::new(graph));
        let phase = if member {
            Phase::Locked(graph)
        } else {
            Phase::Removed(graph)
        };
        Ok(Self { store, phase })
    }
}

pub(crate) struct Engine {
    net: link::Net,
    inviting: join::Inviting,
    /// This computer asking to join, while it has no vault.
    joining: Option<join::NewJoin>,
    join_attempts: u64,
    dir: PathBuf,
    /// `None` until a vault exists.
    disk: Option<Disk>,
    /// Why the vault was locked, while it is. Not kept across a restart.
    locked_by: Option<LockedBy>,
    events: broadcast::Sender<Event>,
    effects: mpsc::UnboundedSender<Effect>,
    setup: Option<recovery::Setup>,
    /// `recovery_file_lost` as last announced.
    told_lost: bool,
    /// Connections that said `Connect`, approved or not.
    browsers: HashMap<ConnId, browser::Client>,
    /// The program behind each browser connection.
    programs: HashMap<ConnId, String>,
    prompt: Option<browser::Prompt>,
    refusals: Vec<Instant>,
    /// `RequestUnlock`s waiting for the unlock window.
    unlocking: Vec<(ConnId, BrowserReply)>,
    prompt_ttl: Duration,
    #[cfg(test)]
    fail_writes: bool,
    /// Appends that still succeed before every later one is refused.
    #[cfg(test)]
    writes_left: Option<u32>,
}

impl Engine {
    // Handlers touch secrets: each runs in frames of its own, below the loop's,
    // where `stack::wipe_below` reaches. None may be inlined into the loop.
    #[inline(never)]
    fn handle(&mut self, command: Command) {
        match command {
            Command::App {
                conn,
                request,
                reply,
            } => self.request(conn, request, reply),
            Command::Browser {
                conn,
                request,
                reply,
            } => self.browser(conn, request, reply),
            Command::Peer { conn, program } => {
                self.programs.insert(conn, program);
            }
            Command::Closed(conn) => self.closed(conn),
            Command::WindowClosed(Window::Unlock) => {
                for (_, reply) in self.unlocking.drain(..) {
                    let _ = reply.send(Err(locked()));
                }
            }
            // A dismissed prompt window is not a refusal; the browser may ask again.
            Command::WindowClosed(Window::Prompt) => self.end_prompt(),
            Command::WindowClosed(Window::Main) => {}
            Command::Lock { reason, done } => {
                self.lock(reason);
                let _ = done.send(());
            }
        }
    }

    /// Requests that need the network are answered by the sync runtime, later.
    fn request(&mut self, conn: ConnId, request: voult_proto::app::Request, reply: AppReply) {
        use voult_proto::app::Request as R;
        match request {
            R::ConnectMailbox { provider } => self.connect_mailbox(provider, reply),
            R::MailboxCode { code } => self.mailbox_code(code, reply),
            R::AllowNearby { on } => match self.open().map(drop) {
                Ok(()) => self.net.send(NetCommand::Nearby { on, reply }),
                Err(error) => drop(reply.send(Err(error))),
            },
            R::CheckRecoveryFile { file } => self.check_recovery_file(file.expose(), reply),
            R::PrepareRestore {
                file,
                device_name,
                password,
                partial,
            } => match self.restore_wanted(file.expose(), device_name, password, partial) {
                Ok(wanted) => self.net.send(NetCommand::Restore {
                    conn,
                    wanted,
                    reply,
                }),
                Err(error) => drop(reply.send(Err(error))),
            },
            request => {
                let answer = self.app(conn, request);
                // Told before the reply, so a client never sees an older status.
                self.publish();
                let _ = reply.send(answer);
            }
        }
    }

    fn emit(&self, event: Event) {
        let gone = matches!(event, Event::BrowserRequestGone | Event::JoinRequestGone);
        if gone && self.prompt.is_none() && self.inviting.prompt.is_none() {
            self.effect(Effect::PromptGone);
        }
        // No subscriber is not an error.
        let _ = self.events.send(event);
    }

    fn effect(&self, effect: Effect) {
        let _ = self.effects.send(effect);
    }

    fn closed(&mut self, conn: ConnId) {
        if self.setup.as_ref().is_some_and(|s| s.conn == conn) {
            self.setup = None;
        }
        if let Some(Disk {
            phase: Phase::Unlocked(open),
            ..
        }) = &mut self.disk
        {
            open.rotation.take_if(|r| r.conn == conn);
            open.import.take_if(|i| i.conn == conn);
        }
        self.unlocking.retain(|(c, _)| *c != conn);
        self.browsers.remove(&conn);
        self.programs.remove(&conn);
        if let Some(prompt) = &mut self.prompt
            && prompt.conns.remove(&conn)
            && prompt.conns.is_empty()
        {
            self.end_prompt();
        }
    }

    /// Drops every key and all plaintext. Harmless when already locked.
    fn lock(&mut self, reason: LockReason) {
        if reason == LockReason::Quit {
            self.net.quitting = true;
            self.net.link = None;
            self.cancel_join();
            self.end_inviting();
        }
        self.setup = None;
        self.end_prompt();
        let Some(disk) = &mut self.disk else { return };
        if !matches!(disk.phase, Phase::Unlocked(_)) {
            return;
        }
        let Phase::Unlocked(open) = std::mem::replace(&mut disk.phase, Phase::Locked(None)) else {
            return;
        };
        disk.phase = Phase::Locked(Some(Box::new(open.vault.lock())));
        self.locked_by = match reason {
            LockReason::Manual => Some(LockedBy::User),
            LockReason::Idle => Some(LockedBy::Idle),
            LockReason::ScreenLock => Some(LockedBy::Screen),
            LockReason::Sleep => Some(LockedBy::Sleep),
            LockReason::Quit => None,
        };
        self.join_locked();
        LOG.log("locked", metadata! { "reason" => format!("{reason:?}") });
        self.emit(Event::Locked);
        self.effect(Effect::ClearClipboard);
    }

    fn vault_state(&self) -> VaultState {
        match &self.disk {
            None => VaultState::None,
            Some(disk) => match disk.phase {
                Phase::Locked(_) => VaultState::Locked,
                Phase::Removed(_) => VaultState::Removed,
                Phase::Unlocked(_) => VaultState::Unlocked,
            },
        }
    }

    fn disk(&mut self) -> Result<&mut Disk, Error> {
        self.disk.as_mut().ok_or_else(no_vault)
    }

    /// The store and the open vault, or why there is none.
    fn open(&mut self) -> Result<(&mut ledger::Ledger, &mut Open), Error> {
        let disk = self.disk.as_mut().ok_or_else(no_vault)?;
        match &mut disk.phase {
            Phase::Unlocked(open) => Ok((&mut disk.store, open)),
            Phase::Locked(_) => Err(locked()),
            Phase::Removed(_) => Err(removed()),
        }
    }

    fn settings(&self) -> Settings {
        let stored = self.disk.as_ref().map(|d| d.store.state("settings"));
        match stored {
            Some(Ok(Some(settings))) => settings,
            Some(Err(error)) => {
                LOG.warn(format!("cannot read settings: {error}"), Metadata::new());
                Settings::default()
            }
            _ => Settings::default(),
        }
    }

    /// Whether a test asked for store writes to fail.
    fn refuses_writes(&self) -> bool {
        #[cfg(test)]
        return self.fail_writes;
        #[cfg(not(test))]
        false
    }

    /// Stores frames the open vault just made. If that fails, memory is reloaded
    /// so it agrees with the disk, and nothing is acknowledged.
    fn append(&mut self, frames: &[Frame]) -> Result<(), Error> {
        #[cfg(test)]
        if let Some(left) = &mut self.writes_left {
            match left.checked_sub(1) {
                Some(rest) => *left = rest,
                None => self.fail_writes = true,
            }
        }
        let fail = self.refuses_writes();
        let (store, open) = self.open()?;
        let stored = if fail {
            Err(StoreError::Damaged("write refused by the test"))
        } else {
            store.append(open.vault.graph(), frames)
        };
        stored.map_err(|error| self.write_failed(&error))
    }

    /// Call after any failed store write made with the vault open.
    fn write_failed(&mut self, error: &StoreError) -> Error {
        self.reload();
        storage(error)
    }

    fn reload(&mut self) {
        let Ok((store, open)) = self.open() else {
            return;
        };
        match load_graph(store) {
            Ok(graph) => open.vault = Vault::open(graph, open.keys.device.clone()),
            Err(error) => {
                LOG.error(
                    format!("cannot reload the vault, locking: {error}"),
                    Metadata::new(),
                );
                // What is in memory is not on disk, so it must not be kept.
                if let Some(disk) = &mut self.disk {
                    disk.phase = Phase::Locked(None);
                }
                self.emit(Event::Locked);
                self.effect(Effect::ClearClipboard);
            }
        }
    }

    /// A change to the open vault: acknowledged only once the store has it.
    fn change(
        &mut self,
        write: impl FnOnce(&mut Vault, u64) -> Result<Vec<Frame>, VaultError>,
    ) -> Result<(), Error> {
        let (_, open) = self.open()?;
        let frames = write(&mut open.vault, now_ms()).map_err(vault_error)?;
        if frames.is_empty() {
            return Ok(());
        }
        self.append(&frames)?;
        self.emit(Event::VaultChanged);
        self.reconcile(false);
        Ok(())
    }

    fn apply(&mut self, ops: Vec<Op>) -> Result<(), Error> {
        self.change(|vault, now| vault.apply(ops, now))
    }

    fn set_value(&mut self, key: String, value: String) -> Result<(), Error> {
        self.apply(vec![Op::VaultSet {
            key,
            value: Value::Text(value),
        }])
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn password_record(password: &str) -> Result<PasswordRecord, Error> {
    #[cfg(test)]
    return Ok(PasswordRecord::cheap(password));
    #[cfg(not(test))]
    PasswordRecord::create(password).map_err(|error| {
        LOG.error(
            format!("cannot derive a password key: {error}"),
            Metadata::new(),
        );
        fail(
            Code::Internal,
            "This computer could not set up the password.",
        )
    })
}

fn fail(code: Code, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> Error {
    fail(Code::Invalid, message)
}

fn no_vault() -> Error {
    fail(Code::NoVault, "There is no vault on this computer yet.")
}

fn locked() -> Error {
    fail(Code::Locked, "Voult is locked.")
}

fn removed() -> Error {
    fail(Code::NotMember, "This computer was removed from the vault.")
}

fn not_found() -> Error {
    fail(Code::NotFound, "That no longer exists.")
}

fn storage(error: &StoreError) -> Error {
    LOG.error(error, Metadata::new());
    fail(Code::Storage, "Voult could not read or save your vault.")
}

fn vault_error(error: VaultError) -> Error {
    let code = match error {
        VaultError::NotMember | VaultError::DeviceRemoved => Code::NotMember,
        VaultError::WrongVault | VaultError::RecoveryReplaced | VaultError::CannotTakeBack => {
            Code::RecoveryFile
        }
        VaultError::TooLarge => Code::Invalid,
        VaultError::UnknownDevice => Code::NotFound,
        VaultError::NoEpochKey | VaultError::Crypto(_) => {
            LOG.error(&error, Metadata::new());
            Code::Internal
        }
    };
    fail(code, error.to_string())
}
