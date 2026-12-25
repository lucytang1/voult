//! The socket (DESIGN sections 1 and 4). Each connection has its own reader and
//! writer, so a slow or stuck client only delays itself.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use logger::{Logger, Metadata, VoultContext, VoultLogger, metadata};
use serde::Serialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use voult_proto::{
    Code, Envelope, Error, Event, Hello, HelloReply, MAX_APP, MAX_BROWSER, PROTOCOL, Role,
    ServerMessage, app, browser,
};
use zeroize::Zeroizing;

use crate::engine::{Command, ConnId, Handle};

const LOG: VoultLogger = Logger::create(VoultContext::Socket);

const MAX_CLIENTS: usize = 64;
/// A connection that has this many unanswered requests is not read further.
/// Requests that wait for the user are counted apart and refused beyond it, so
/// they can neither hold back a `Lock` nor hide that the client has gone.
const MAX_IN_FLIGHT: usize = 32;
const MAX_HELLO: usize = 4096;
const HELLO_WAIT: Duration = Duration::from_secs(5);
/// A client that does not take a message for this long is dropped.
const WRITE_WAIT: Duration = Duration::from_secs(30);
/// The browser helper's file name.
pub(crate) const HELPER: &str = "voult-browser-host";

fn socket(dir: &Path) -> PathBuf {
    dir.join("daemon.sock")
}

/// `$XDG_RUNTIME_DIR/voult`, created private.
pub fn runtime_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("XDG_RUNTIME_DIR is not set"))?;
    private_dir(&base.join("voult"))
}

fn private_dir(dir: &Path) -> io::Result<PathBuf> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    // Not followed: a link could point somewhere others can write.
    let found = fs::symlink_metadata(dir)?;
    if !found.is_dir() || found.uid() != rustix::process::getuid().as_raw() {
        return Err(io::Error::other("the voult runtime directory is not ours"));
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    Ok(dir.to_owned())
}

/// Takes `daemon.lock`. The lock lasts as long as the returned file is open.
pub fn lock(dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("daemon.lock"))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    Ok(file)
}

/// Whether `daemon.lock` in `dir` is no longer the file this daemon holds.
pub fn abandoned(dir: &Path, lock: &File) -> bool {
    match (fs::metadata(dir.join("daemon.lock")), lock.metadata()) {
        (Ok(there), Ok(held)) => (there.dev(), there.ino()) != (held.dev(), held.ino()),
        (Err(error), _) => error.kind() == io::ErrorKind::NotFound,
        _ => false,
    }
}

/// Binds the socket. Only call while holding [`lock`]: any socket already there
/// is then left over from a daemon that died.
pub fn bind(dir: &Path) -> io::Result<UnixListener> {
    let path = socket(dir);
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub fn remove_socket(dir: &Path) {
    let _ = fs::remove_file(socket(dir));
}

pub struct Server {
    handle: Handle,
    /// Last request that shows the user is there; the fallback idle timer.
    activity: watch::Sender<Instant>,
    next: AtomicU64,
    /// Subscribed app connections that can show a prompt.
    apps: Arc<AtomicUsize>,
    slots: Arc<Semaphore>,
}

impl Server {
    pub fn new(handle: Handle, activity: watch::Sender<Instant>) -> Self {
        Self {
            handle,
            activity,
            next: AtomicU64::new(1),
            apps: Arc::default(),
            slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
        }
    }

    pub fn app_connected(&self) -> bool {
        self.apps.load(Ordering::Relaxed) > 0
    }

    pub async fn serve(self: Arc<Self>, listener: UnixListener) {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    LOG.warn(format!("accept failed: {error}"), Metadata::new());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let peer = match stream.peer_cred() {
                Ok(peer) if peer.uid() == rustix::process::getuid().as_raw() => peer,
                _ => {
                    LOG.warn("refused a connection from another user", Metadata::new());
                    continue;
                }
            };
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                LOG.warn("too many clients; refused a connection", Metadata::new());
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                server.connection(stream, peer.pid()).await;
                drop(slot);
            });
        }
    }

    async fn connection(&self, stream: UnixStream, pid: Option<i32>) {
        let (mut read, mut write) = stream.into_split();
        let hello = tokio::time::timeout(HELLO_WAIT, read_frame(&mut read, MAX_HELLO)).await;
        let Ok(Ok(Some(body))) = hello else {
            LOG.debug("a client left without saying hello", Metadata::new());
            return;
        };
        let Ok(hello) = serde_json::from_slice::<Hello>(&body) else {
            LOG.warn("a client sent a malformed hello", Metadata::new());
            return;
        };
        let ours = HelloReply {
            protocol: PROTOCOL,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        let Some(frame) = encode(&ours, MAX_BROWSER) else {
            return;
        };
        if send(&mut write, &frame).await.is_err() {
            return;
        }
        if hello.protocol != PROTOCOL {
            LOG.warn(
                "a client speaks another protocol version",
                metadata! { "protocol" => hello.protocol },
            );
            return;
        }

        let conn = ConnId(self.next.fetch_add(1, Ordering::Relaxed));
        LOG.debug(
            "client connected",
            metadata! { "conn" => conn.0, "browser" => hello.role == Role::Browser },
        );
        // Before the first request, so a question raised by it can name the program.
        if hello.role == Role::Browser
            && let Some(program) = pid.and_then(asking_program)
        {
            let _ = self.handle.commands.send(Command::Peer { conn, program });
        }
        let (out, queue) = mpsc::channel(MAX_IN_FLIGHT);
        let writer = tokio::spawn(write_loop(write, queue, hello.role));
        self.read_loop(conn, hello.role, pid, &mut read, out).await;
        // The reader dropped every sender, so the writer ends once it has sent
        // what was queued. A stuck client is cut off by the write deadline.
        let _ = writer.await;
        let _ = self.handle.commands.send(Command::Closed(conn));
        LOG.debug("client disconnected", metadata! { "conn" => conn.0 });
    }

    async fn read_loop(
        &self,
        conn: ConnId,
        role: Role,
        pid: Option<i32>,
        read: &mut OwnedReadHalf,
        out: mpsc::Sender<Out>,
    ) {
        let max = if role == Role::App {
            MAX_APP
        } else {
            MAX_BROWSER
        };
        let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let unlocks = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        // Dropped on return, which cancels replies nobody will read.
        let mut waiting = JoinSet::new();
        let mut subscribed = false;
        // Held while the connection lives; dropping it uncounts the app.
        let mut _prompter = None;
        loop {
            while waiting.try_join_next().is_some() {}
            // Cancelling a half-read frame is fine: the connection ends.
            let frame = tokio::select! {
                frame = read_frame(read, max) => frame,
                () = out.closed() => return,
            };
            let body = match frame {
                Ok(Some(body)) => body,
                Ok(None) => return,
                Err(error) => {
                    LOG.warn(
                        format!("closing a connection: {error}"),
                        metadata! { "conn" => conn.0 },
                    );
                    return;
                }
            };
            match role {
                Role::App => {
                    let Some(Envelope { id, body }) =
                        decode::<app::Request>(&body, role, &out).await
                    else {
                        continue;
                    };
                    if is_user_activity(&body) {
                        self.activity.send_replace(Instant::now());
                    }
                    if matches!(body, app::Request::Subscribe) {
                        // Answered here: events are the socket's business.
                        if !subscribed {
                            subscribed = true;
                            _prompter = can_prompt(pid).then(|| Counted::new(self.apps.clone()));
                            // A window just opened: look at the mailbox now.
                            if _prompter.is_some() {
                                let (reply, _) = oneshot::channel();
                                let _ = self.handle.commands.send(Command::App {
                                    conn,
                                    request: app::Request::Activity,
                                    reply,
                                });
                            }
                            let _ = out
                                .send(Out::Subscribe(self.handle.events.subscribe()))
                                .await;
                        }
                        let done = ServerMessage::Reply {
                            id,
                            result: Ok(app::Reply::Done),
                        };
                        if let Some(frame) = encode(&done, MAX_APP) {
                            let _ = out.send(Out::Frame(frame)).await;
                        }
                        continue;
                    }
                    let Ok(slot) = slots.clone().acquire_owned().await else {
                        return;
                    };
                    let (reply, answer) = oneshot::channel();
                    if self
                        .handle
                        .commands
                        .send(Command::App {
                            conn,
                            request: body,
                            reply,
                        })
                        .is_err()
                    {
                        return;
                    }
                    let out = out.clone();
                    waiting.spawn(async move {
                        respond(id, answer, &out, MAX_APP).await;
                        drop(slot);
                    });
                }
                Role::Browser => {
                    let Some(Envelope { id, body }) =
                        decode::<browser::Request>(&body, role, &out).await
                    else {
                        continue;
                    };
                    if is_browser_activity(&body) {
                        self.activity.send_replace(Instant::now());
                    }
                    // Browsers have no `Subscribe`: they hear about the lock
                    // from their first `Connect` on.
                    if !subscribed && matches!(body, browser::Request::Connect { .. }) {
                        subscribed = true;
                        let _ = out
                            .send(Out::Subscribe(self.handle.events.subscribe()))
                            .await;
                    }
                    let slot = if matches!(body, browser::Request::RequestUnlock) {
                        let Ok(slot) = unlocks.clone().try_acquire_owned() else {
                            refuse(&out, id, Code::Busy, "Voult is already waiting.").await;
                            continue;
                        };
                        slot
                    } else {
                        let Ok(slot) = slots.clone().acquire_owned().await else {
                            return;
                        };
                        slot
                    };
                    let (reply, answer) = oneshot::channel();
                    if self
                        .handle
                        .commands
                        .send(Command::Browser {
                            conn,
                            request: body,
                            reply,
                        })
                        .is_err()
                    {
                        return;
                    }
                    let out = out.clone();
                    waiting.spawn(async move {
                        respond(id, answer, &out, MAX_BROWSER).await;
                        drop(slot);
                    });
                }
            }
        }
    }
}

/// Counts a connection while it lives.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The tray, the developer tool and the app's own unlock and prompt windows
/// subscribe too, but will not show a new prompt. `comm` and `cmdline` are used
/// because the app may hide its `exe` link by being undumpable.
fn can_prompt(pid: Option<i32>) -> bool {
    let Some(pid) = pid else { return true };
    let name = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    let arguments = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    !matches!(name.trim_end(), "voult-tray" | "voult-cli")
        && !arguments
            .split(|&b| b == 0)
            .any(|a| a == b"--unlock" || a == b"--prompt")
}

/// The program that is really behind a browser connection, as far as this
/// machine can tell: what started our browser helper, or, when the other end is
/// not our helper, that program itself. The path is what the kernel says in
/// `/proc`, so nothing the program says goes into it.
///
/// The helper cannot be dumped, so its `exe` link is closed to us and only the
/// name it goes by tells that it is one. Any program can take that name, but
/// gains nothing: it could as well run the real helper under a parent of its
/// choice. Either way the path shown is that of a real program.
fn asking_program(pid: i32) -> Option<String> {
    let exe = |pid: i32| fs::read_link(format!("/proc/{pid}/exe")).ok();
    let is_helper = match exe(pid) {
        Some(own) if own != std::env::current_exe().ok()?.with_file_name(HELPER) => {
            return Some(own.to_string_lossy().into_owned());
        }
        Some(_) => true,
        None => {
            // The kernel keeps 15 bytes of a name.
            let name = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
            name.trim_end().as_bytes() == &HELPER.as_bytes()[..15]
        }
    };
    if !is_helper {
        return None;
    }
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let parent = status.lines().find_map(|l| l.strip_prefix("PPid:"))?;
    let parent = exe(parent.trim().parse().ok()?)?;
    Some(parent.to_string_lossy().into_owned())
}

/// Requests that only happen because the user did something. Status polls and
/// refreshes after an event must not keep the vault open.
fn is_user_activity(request: &app::Request) -> bool {
    use app::Request as R;
    !matches!(
        request,
        R::Subscribe
            | R::PromptSeen
            | R::Status
            | R::Lock
            | R::Quit
            | R::List
            | R::Devices
            | R::Settings
            | R::Browsers
            | R::Strength { .. }
    )
}

fn is_browser_activity(request: &browser::Request) -> bool {
    use browser::Request as R;
    matches!(
        request,
        R::RequestUnlock
            | R::Fill { .. }
            | R::LinkOrigin { .. }
            | R::Search { .. }
            | R::Reveal { .. }
            | R::Save { .. }
            | R::Update { .. }
            | R::SaveSso { .. }
            | R::Never { .. }
            | R::Generate { .. }
            | R::Copied { .. }
    )
}

enum Out {
    Frame(Zeroizing<Vec<u8>>),
    Subscribe(broadcast::Receiver<Event>),
}

/// Decodes a request with the decoder of this role. Anything else that carries
/// an id is answered with an error; without one there is nothing to answer.
async fn decode<T: DeserializeOwned>(
    body: &[u8],
    role: Role,
    out: &mpsc::Sender<Out>,
) -> Option<Envelope<T>> {
    if let Ok(envelope) = serde_json::from_slice::<Envelope<T>>(body) {
        return Some(envelope);
    }
    // The parser's own error can quote input, so it is not logged.
    LOG.warn(
        "a client sent a request that was not understood",
        Metadata::new(),
    );
    let Ok(Envelope { id, .. }) = serde_json::from_slice::<Envelope<IgnoredAny>>(body) else {
        return None;
    };
    let code = if role == Role::Browser {
        Code::Forbidden
    } else {
        Code::Invalid
    };
    refuse(out, id, code, "Voult did not understand that request.").await;
    None
}

/// Answers a request that does not reach the engine.
async fn refuse(out: &mpsc::Sender<Out>, id: u64, code: Code, message: &str) {
    let message = message.to_owned();
    let refusal = ServerMessage::<()>::Reply {
        id,
        result: Err(Error { code, message }),
    };
    if let Some(frame) = encode(&refusal, MAX_BROWSER) {
        let _ = out.send(Out::Frame(frame)).await;
    }
}

async fn respond<T: Serialize>(
    id: u64,
    answer: oneshot::Receiver<Result<T, Error>>,
    out: &mpsc::Sender<Out>,
    max: usize,
) {
    let failed = |message: &str| {
        Err::<T, _>(Error {
            code: Code::Internal,
            message: message.to_owned(),
        })
    };
    let result = answer
        .await
        .unwrap_or_else(|_| failed("Voult could not finish that."));
    let frame = encode(&ServerMessage::Reply { id, result }, max).or_else(|| {
        LOG.error("a reply was too large to send", Metadata::new());
        encode(
            &ServerMessage::Reply {
                id,
                result: failed("The answer was too large."),
            },
            max,
        )
    });
    if let Some(frame) = frame {
        let _ = out.send(Out::Frame(frame)).await;
    }
}

fn encode<T: Serialize>(message: &T, max: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut frame = Zeroizing::new(Vec::new());
    voult_proto::write(&mut *frame, message).ok()?;
    (frame.len() - 4 <= max).then_some(frame)
}

async fn read_frame(
    from: &mut OwnedReadHalf,
    max: usize,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0; 4];
    match from.read_exact(&mut len).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    };
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message is too large",
        ));
    }
    let mut body = Zeroizing::new(vec![0; len]);
    from.read_exact(&mut body).await?;
    Ok(Some(body))
}

async fn send(to: &mut OwnedWriteHalf, frame: &[u8]) -> io::Result<()> {
    tokio::time::timeout(WRITE_WAIT, to.write_all(frame))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

async fn next_event(
    events: &mut Option<broadcast::Receiver<Event>>,
) -> Result<Event, broadcast::error::RecvError> {
    match events {
        Some(events) => events.recv().await,
        None => std::future::pending().await,
    }
}

async fn write_loop(mut to: OwnedWriteHalf, mut queue: mpsc::Receiver<Out>, role: Role) {
    let mut events = None;
    loop {
        let frame = tokio::select! {
            out = queue.recv() => match out {
                Some(Out::Frame(frame)) => frame,
                Some(Out::Subscribe(receiver)) => {
                    events = Some(receiver);
                    continue;
                }
                None => return,
            },
            event = next_event(&mut events) => match event {
                Ok(event) if role == Role::Browser && !matches!(
                    event,
                    Event::Locked | Event::Unlocked | Event::VaultChanged | Event::BrowserApproved
                ) => continue,
                Ok(event) => {
                    let max = if role == Role::App { MAX_APP } else { MAX_BROWSER };
                    let Some(frame) = encode(&ServerMessage::<()>::Event(event), max) else { continue };
                    frame
                }
                // Missing a `Locked` would leave the client showing secrets, so
                // it has to reconnect and ask again.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    LOG.warn("dropping a client that fell behind on events", Metadata::new());
                    return;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    events = None;
                    continue;
                }
            },
        };
        if let Err(error) = send(&mut to, &frame).await {
            LOG.debug(
                format!("could not write to a client: {error}"),
                Metadata::new(),
            );
            return;
        }
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
