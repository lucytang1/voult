//! The relay: stdin to the daemon on the main thread, the daemon to stdout on one
//! thread per connection, so neither direction can hold the other back.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use voult_proto::{
    Code, Envelope, Error, FrameError, Hello, HelloReply, MAX_BROWSER, PROTOCOL, Role,
    ServerMessage, browser, client,
};
use zeroize::Zeroizing;

use crate::install::absolute;
use crate::log;

const START_WAIT: Duration = Duration::from_secs(5);
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// A daemon of another version is asked less often: it logs every attempt.
const MISMATCH_WAIT: Duration = Duration::from_secs(30);
/// A daemon that takes nothing for this long is treated as gone.
const WRITE_WAIT: Duration = Duration::from_secs(30);

struct Host {
    /// Unbuffered, so no copy of a secret stays behind in a `Stdout` buffer.
    stdout: Mutex<File>,
    /// The sending half. Set by [`Host::connect`], cleared only by the reader
    /// thread of that connection. Lock order: `daemon`, then `stdout`.
    daemon: Mutex<Option<UnixStream>>,
}

/// `client::connect` calls a daemon that hangs up on `Hello` another protocol
/// version and always waits 5 s. Neither suits the host, so it says hello itself.
fn hello(wait: Duration) -> Result<UnixStream, FrameError> {
    // A relative one would be a socket in whatever directory we were started in.
    let path = client::socket_path()
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    let mut stream = UnixStream::connect(path)?;
    // Zero is not a timeout the socket accepts.
    stream.set_read_timeout(Some(wait.max(Duration::from_millis(50))))?;
    let ours = Hello {
        protocol: PROTOCOL,
        role: Role::Browser,
    };
    voult_proto::write(&mut stream, &ours)?;
    match voult_proto::read::<HelloReply>(&mut stream, MAX_BROWSER)? {
        Some(theirs) if theirs.protocol == PROTOCOL => {
            stream.set_read_timeout(None)?;
            Ok(stream)
        }
        Some(_) => Err(FrameError::Malformed),
        // Quitting, or turning clients away.
        None => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The message with its length in front (little-endian, as the daemon reads it);
/// `None` when it is over the limit in either direction.
/// `write` is `voult_proto::write` of the message.
fn frame(write: impl FnOnce(&mut Vec<u8>) -> Result<(), FrameError>) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    write(&mut out).ok()?;
    (out.len() - 4 <= MAX_BROWSER).then_some(out)
}

impl Host {
    /// Writes to Chrome. `false` when the message is too large to send.
    fn emit(&self, write: impl FnOnce(&mut Vec<u8>) -> Result<(), FrameError>) -> bool {
        let Some(mut out) = frame(write) else {
            return false;
        };
        let len = (out.len() - 4) as u32;
        out[..4].copy_from_slice(&len.to_ne_bytes());
        if locked(&self.stdout).write_all(&out).is_err() {
            // Chrome closed the port; there is nobody left to serve.
            std::process::exit(0);
        }
        true
    }

    fn state(&self, state: &str) {
        self.emit(|out| voult_proto::write(out, &json!({ "host": state })));
    }

    fn refuse(&self, id: u64, code: Code, message: &str) {
        let message = message.to_owned();
        let reply = ServerMessage::<()>::Reply {
            id,
            result: Err(Error { code, message }),
        };
        self.emit(|out| voult_proto::write(out, &reply));
    }

    /// Connects, says `connected` and starts the reader. Call with the `daemon`
    /// lock held and nothing in it.
    fn connect(
        self: &Arc<Self>,
        slot: &mut Option<UnixStream>,
        wait: Duration,
    ) -> Result<(), FrameError> {
        let stream = hello(wait)?;
        stream.set_write_timeout(Some(WRITE_WAIT))?;
        let reader = stream.try_clone()?;
        *slot = Some(stream);
        // Before the reader starts, so it comes before any reply.
        self.state("connected");
        log(format_args!("connected to voultd"));
        let host = self.clone();
        thread::spawn(move || host.read_daemon(reader));
        Ok(())
    }

    fn read_daemon(&self, mut from: UnixStream) {
        loop {
            match voult_proto::read::<ServerMessage<browser::Reply>>(&mut from, MAX_BROWSER) {
                Ok(Some(message)) => {
                    if !self.emit(|out| voult_proto::write(out, &message)) {
                        log(format_args!("dropped a reply that was too large"));
                        if let ServerMessage::Reply { id, .. } = message {
                            self.refuse(id, Code::Internal, "The answer was too large.");
                        }
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    // `FrameError` never quotes the message.
                    log(format_args!("reading from voultd failed: {error}"));
                    break;
                }
            }
        }
        let mut slot = locked(&self.daemon);
        if let Some(stream) = slot.take() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        log(format_args!("voultd went away"));
        self.state("daemon_down");
    }

    fn forward(&self, request: &Envelope<browser::Request>) {
        // Re-serialising can add bytes, and the daemon drops a client that sends
        // too much.
        let Some(out) = frame(|out| voult_proto::write(out, request)) else {
            self.refuse(request.id, Code::Invalid, "That request is too large.");
            return;
        };
        let mut slot = locked(&self.daemon);
        match slot.as_mut() {
            Some(stream) => {
                if let Err(error) = stream.write_all(&out) {
                    log(format_args!("writing to voultd failed: {error}"));
                    // Wakes the reader, which reports `daemon_down`.
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            }
            None => {
                drop(slot);
                self.refuse(request.id, Code::Offline, "Voult is not running.");
            }
        }
    }

    /// The extension asked for Voult to be started. Holding the lock keeps the
    /// background search from announcing the same connection a second time.
    fn start(self: &Arc<Self>) {
        // From the request, so waiting for the lock or a hung daemon counts too.
        let deadline = Instant::now() + START_WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        let mut slot = locked(&self.daemon);
        if slot.is_some() {
            self.state("connected");
            return;
        }
        // A daemon that is already running needs no second one.
        match self.connect(&mut slot, left()) {
            Ok(()) => return,
            // One of another version answered; asking again cannot change that.
            Err(FrameError::Malformed) => {
                log(format_args!("voultd speaks another protocol version"));
                self.state("daemon_down");
                return;
            }
            Err(_) => {}
        }
        if let Err(error) = spawn_daemon() {
            log(format_args!("cannot start voultd: {error}"));
            self.state("daemon_down");
            return;
        }
        loop {
            thread::sleep(Duration::from_millis(50));
            match self.connect(&mut slot, left()) {
                Ok(()) => return,
                Err(error) if Instant::now() >= deadline => {
                    log(format_args!("voultd did not answer: {error}"));
                    self.state("daemon_down");
                    return;
                }
                Err(_) => {}
            }
        }
    }

    /// Picks the daemon up again however it came back.
    fn look_for_daemon(self: &Arc<Self>) {
        let mut wait = LOOK_EVERY;
        loop {
            thread::sleep(wait);
            let mut slot = locked(&self.daemon);
            wait = LOOK_EVERY;
            if slot.is_none()
                && matches!(
                    self.connect(&mut slot, START_WAIT),
                    Err(FrameError::Malformed)
                )
            {
                wait = MISMATCH_WAIT;
            }
        }
    }
}

fn daemon_path() -> io::Result<PathBuf> {
    // A bare name would be searched for in `PATH`.
    match absolute("VOULT_DAEMON") {
        Some(path) => Ok(path),
        None => Ok(std::env::current_exe()?.with_file_name("voultd")),
    }
}

/// Detached in its own session, so it outlives the browser and this host.
fn spawn_daemon() -> io::Result<()> {
    unsafe extern "C" {
        fn setsid() -> i32;
    }
    let mut command = Command::new(daemon_path()?);
    command
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: `setsid` is async-signal-safe and touches no memory of ours; a
    // freshly forked child is never a group leader, so it cannot fail.
    unsafe {
        command.pre_exec(|| {
            setsid();
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    // Reaps it if it ends while we run, for instance because one already did.
    thread::spawn(move || child.wait());
    Ok(())
}

/// The next message from Chrome; `None` at the end of stdin.
fn next(from: &mut File) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0; 4];
    match from.read_exact(&mut len) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_BROWSER {
        return Err(io::Error::other("a message from the browser is too large"));
    }
    let mut body = Zeroizing::new(vec![0; len]);
    from.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn run() -> ExitCode {
    let pipes = || -> io::Result<(File, File)> {
        Ok((
            io::stdin().as_fd().try_clone_to_owned()?.into(),
            io::stdout().as_fd().try_clone_to_owned()?.into(),
        ))
    };
    let (mut stdin, stdout) = match pipes() {
        Ok(pipes) => pipes,
        Err(error) => {
            log(format_args!("no stdin and stdout: {error}"));
            return ExitCode::FAILURE;
        }
    };
    let host = Arc::new(Host {
        stdout: Mutex::new(stdout),
        daemon: Mutex::new(None),
    });
    {
        let mut slot = locked(&host.daemon);
        if let Err(error) = host.connect(&mut slot, START_WAIT) {
            log(format_args!("voultd is not reachable: {error}"));
            host.state("daemon_down");
        }
    }
    let looking = host.clone();
    thread::spawn(move || looking.look_for_daemon());

    loop {
        let body = match next(&mut stdin) {
            Ok(Some(body)) => body,
            Ok(None) => return ExitCode::SUCCESS,
            Err(error) => {
                log(format_args!("closing: {error}"));
                return ExitCode::FAILURE;
            }
        };
        // Only what parses as a browser request can reach the daemon.
        if let Ok(request) = serde_json::from_slice::<Envelope<browser::Request>>(&body) {
            host.forward(&request);
            continue;
        }
        let Ok(other) = serde_json::from_slice::<Value>(&body) else {
            log(format_args!("ignored a message that is not JSON"));
            continue;
        };
        if other == json!({ "host": "start" }) {
            host.start();
        } else {
            log(format_args!(
                "refused a message that is not a browser request"
            ));
            if let Some(id) = other.get("id").and_then(Value::as_u64) {
                host.refuse(
                    id,
                    Code::Forbidden,
                    "Voult did not understand that request.",
                );
            }
        }
    }
}
