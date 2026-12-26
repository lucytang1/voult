//! The host as a child process, and a small stand-in daemon on a socket in a
//! temporary runtime directory.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use voult_proto::{HelloReply, MAX_BROWSER, PROTOCOL};

pub const HOST: &str = env!("CARGO_BIN_EXE_voult-browser-host");
const WAIT: Duration = Duration::from_secs(10);

/// A directory removed on drop.
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        // Short: a socket path has about 100 bytes.
        let dir = std::env::temp_dir().join(format!("vbh-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("voult")).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn origin() -> String {
    let source = include_str!("../../src/main.rs");
    let id = source.split("const DEV_ID: &str = \"").nth(1).unwrap();
    format!("chrome-extension://{}/", id.split('"').next().unwrap())
}

pub struct Daemon(UnixListener);

impl Daemon {
    pub fn listen(runtime: &Temp) -> Self {
        let path = runtime.0.join("voult/daemon.sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self(listener)
    }

    /// Reads the next connection's `Hello` and closes it without an answer.
    pub fn hang_up(&self) {
        self.hello();
    }

    /// Whether nobody has tried to connect.
    pub fn untouched(&self) -> bool {
        self.0.accept().is_err()
    }

    fn hello(&self) -> Peer {
        let deadline = Instant::now() + WAIT;
        let stream = loop {
            match self.0.accept() {
                Ok((stream, _)) => break stream,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("no connection: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut peer = Peer(stream);
        assert_eq!(
            peer.read().unwrap(),
            json!({ "protocol": PROTOCOL, "role": "browser" })
        );
        peer
    }

    /// The next connection, after its `Hello`.
    pub fn accept(&self) -> Peer {
        let mut peer = self.hello();
        let hello = HelloReply {
            protocol: PROTOCOL,
            version: "test".into(),
        };
        voult_proto::write(&mut peer.0, &hello).unwrap();
        peer
    }
}

pub struct Peer(pub UnixStream);

impl Peer {
    pub fn read(&mut self) -> Option<Value> {
        voult_proto::read(&mut self.0, MAX_BROWSER).unwrap()
    }

    pub fn send(&mut self, message: Value) {
        voult_proto::write(&mut self.0, &message).unwrap();
    }
}

pub struct Host {
    pub child: Child,
    stdin: Option<ChildStdin>,
    messages: Receiver<Value>,
}

impl Host {
    pub fn start(runtime: &Temp, daemon: Option<&str>) -> Self {
        let runtime_dir = runtime.0.to_str().unwrap();
        Self::spawn(
            &[
                ("XDG_RUNTIME_DIR", runtime_dir),
                ("HOME", runtime_dir),
                ("VOULT_DAEMON", daemon.unwrap_or("/nonexistent/voultd")),
            ],
            &runtime.0,
        )
    }

    /// With exactly this environment and working directory.
    pub fn spawn(env: &[(&str, &str)], cwd: &std::path::Path) -> Self {
        let mut child = Command::new(HOST)
            .arg(origin())
            .env_clear()
            .envs(env.iter().copied())
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (send, messages) = channel();
        // Panics, and so closes the channel, on anything that is not a frame.
        std::thread::spawn(move || {
            let mut len = [0; 4];
            while stdout.read_exact(&mut len).is_ok() {
                let len = u32::from_ne_bytes(len) as usize;
                assert!(len <= MAX_BROWSER, "not a frame");
                let mut body = vec![0; len];
                stdout.read_exact(&mut body).unwrap();
                if send.send(serde_json::from_slice(&body).unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            child,
            messages,
        }
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        // The host may have ended on purpose before taking everything.
        let _ = stdin.write_all(bytes).and_then(|()| stdin.flush());
    }

    pub fn send(&mut self, message: &Value) {
        let body = serde_json::to_vec(message).unwrap();
        self.raw(&(body.len() as u32).to_ne_bytes());
        self.raw(&body);
    }

    pub fn next(&mut self) -> Value {
        self.messages.recv_timeout(WAIT).expect("a message")
    }

    pub fn expect_state(&mut self, state: &str) {
        assert_eq!(self.next(), json!({ "host": state }));
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Waits for the exit and returns whether it was clean, plus stderr.
    pub fn end(mut self) -> (bool, String) {
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the host did not exit");
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut log = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut log).unwrap();
        assert!(!log.contains("panicked"), "{log}");
        (status.success(), log)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
