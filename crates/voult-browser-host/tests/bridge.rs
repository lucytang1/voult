mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::{Daemon, HOST, Host, Temp, origin};
use serde_json::{Value, json};
use voult_proto::MAX_BROWSER;

fn request(id: u64, body: Value) -> Value {
    json!({ "id": id, "body": body })
}

fn done(id: u64) -> Value {
    json!({ "reply": { "id": id, "result": { "Ok": { "is": "done" } } } })
}

fn error_code(message: &Value) -> (u64, &str) {
    let reply = &message["reply"];
    (
        reply["id"].as_u64().unwrap(),
        reply["result"]["Err"]["code"].as_str().unwrap(),
    )
}

fn connected() -> (Temp, Daemon, Host, common::Peer) {
    let runtime = Temp::new();
    let daemon = Daemon::listen(&runtime);
    let mut host = Host::start(&runtime, None);
    let peer = daemon.accept();
    host.expect_state("connected");
    (runtime, daemon, host, peer)
}

#[test]
fn passes_requests_replies_and_events() {
    let (_runtime, _daemon, mut host, mut peer) = connected();
    let save = request(
        1,
        json!({ "do": "save", "origin": "https://a.test", "username": "u",
                "password": "hunter2", "title": null, "folder": null, "favicon": null }),
    );
    host.send(&save);
    assert_eq!(peer.read().unwrap(), save);
    peer.send(done(1));
    assert_eq!(host.next(), done(1));
    peer.send(json!({ "event": { "event": "locked" } }));
    assert_eq!(host.next(), json!({ "event": { "event": "locked" } }));
    host.close_stdin();
    let (clean, log) = host.end();
    assert!(clean && !log.contains("hunter2"), "{log}");
    assert_eq!(peer.read(), None);
}

#[test]
fn only_browser_requests_reach_the_daemon() {
    let (_runtime, _daemon, mut host, mut peer) = connected();
    let refused = [
        json!({ "do": "unlock", "password": "hunter2" }),
        json!({ "do": "export", "password": "hunter2" }),
        json!({ "do": "subscribe" }),
        json!({ "do": "nonsense" }),
        json!({ "do": "state", "do_": 1, "do": "unlock" }),
        json!({ "do": "fill", "item": 4 }),
        json!("state"),
    ];
    for (id, body) in refused.into_iter().enumerate() {
        host.send(&request(id as u64, body));
        assert_eq!(error_code(&host.next()), (id as u64, "forbidden"));
    }
    // Nothing to answer: no id, not JSON, a hello that tries to change role.
    host.send(&json!({ "protocol": 1, "role": "app" }));
    host.send(&json!({ "host": "stop" }));
    host.raw(&3u32.to_ne_bytes());
    host.raw(b"{{{");
    host.raw(&0u32.to_ne_bytes());
    // Unknown fields do not survive re-serialising.
    host.send(&json!({ "id": 9, "body": { "do": "state", "role": "app" }, "extra": 1 }));
    assert_eq!(peer.read().unwrap(), request(9, json!({ "do": "state" })));
    host.close_stdin();
    let (clean, log) = host.end();
    assert!(clean && !log.contains("hunter2"), "{log}");
}

#[test]
fn a_thousand_messages_stay_in_order() {
    let (_runtime, _daemon, mut host, mut peer) = connected();
    let daemon = std::thread::spawn(move || {
        for id in 0..1000 {
            assert_eq!(peer.read().unwrap()["id"], json!(id));
            peer.send(done(id));
        }
        peer
    });
    for id in 0..1000 {
        host.send(&request(id, json!({ "do": "state" })));
    }
    for id in 0..1000 {
        assert_eq!(host.next(), done(id));
    }
    daemon.join().unwrap();
}

#[test]
fn a_daemon_that_dies_is_reported_and_found_again() {
    let (runtime, daemon, mut host, mut peer) = connected();
    host.send(&request(1, json!({ "do": "state" })));
    peer.read().unwrap();
    // Half a reply, then gone, socket and all.
    peer.0.write_all(&100u32.to_le_bytes()).unwrap();
    peer.0.write_all(b"{\"reply\"").unwrap();
    drop(daemon);
    std::fs::remove_file(runtime.0.join("voult/daemon.sock")).unwrap();
    drop(peer);
    host.expect_state("daemon_down");
    host.send(&request(2, json!({ "do": "state" })));
    assert_eq!(error_code(&host.next()), (2, "offline"));
    // It comes back by itself, as after the user opens Voult.
    let daemon = Daemon::listen(&runtime);
    let mut peer = daemon.accept();
    host.expect_state("connected");
    host.send(&json!({ "host": "start" }));
    host.expect_state("connected");
    host.send(&request(3, json!({ "do": "state" })));
    assert_eq!(peer.read().unwrap()["id"], json!(3));
}

#[test]
fn oversized_and_nonsense_from_the_daemon_drop_the_connection() {
    for bad in [
        ((MAX_BROWSER + 1) as u32).to_le_bytes().to_vec(),
        [&2u32.to_le_bytes()[..], b"{}"].concat(),
    ] {
        let (_runtime, _daemon, mut host, mut peer) = connected();
        peer.0.write_all(&bad).unwrap();
        host.expect_state("daemon_down");
    }
}

#[test]
fn oversized_or_truncated_input_ends_the_host() {
    let (_runtime, _daemon, mut host, mut peer) = connected();
    host.raw(&((MAX_BROWSER + 1) as u32).to_ne_bytes());
    let (clean, log) = host.end();
    assert!(!clean && log.contains("too large"), "{log}");
    assert_eq!(peer.read(), None);

    for truncated in [&[8, 0][..], &[100, 0, 0, 0, b'{']] {
        let (_runtime, _daemon, mut host, mut peer) = connected();
        host.raw(truncated);
        host.close_stdin();
        host.end();
        assert_eq!(peer.read(), None, "nothing partial is passed on");
    }
}

// Reads the session from `/proc`.
#[cfg(target_os = "linux")]
#[test]
fn start_runs_the_daemon_named_by_the_environment() {
    let runtime = Temp::new();
    let marker = runtime.0.join("started");
    let script = runtime.0.join("fake-voultd");
    // Notes its session and stays long enough to be looked at.
    let text = format!(
        "#!/bin/sh\ncut -d' ' -f1,6 /proc/$$/stat > {0}.tmp\nmv {0}.tmp {0}\n",
        marker.display()
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let mut host = Host::start(&runtime, script.to_str());
    host.expect_state("daemon_down");
    host.send(&json!({ "host": "start" }));
    // The script stands for the process; the socket appears once it has run.
    while !marker.exists() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let daemon = Daemon::listen(&runtime);
    let _peer = daemon.accept();
    host.expect_state("connected");
    let stat = std::fs::read_to_string(&marker).unwrap();
    let mut ids = stat.split_whitespace();
    assert_eq!(ids.next(), ids.next(), "it leads its own session");
}

#[test]
fn start_that_cannot_work_says_so() {
    let runtime = Temp::new();
    let mut host = Host::start(&runtime, None);
    host.expect_state("daemon_down");
    host.send(&json!({ "host": "start" }));
    host.expect_state("daemon_down");
    host.close_stdin();
    assert!(host.end().0);
}

#[test]
fn a_daemon_of_another_version_counts_as_down() {
    let runtime = Temp::new();
    let listener =
        std::os::unix::net::UnixListener::bind(runtime.0.join("voult/daemon.sock")).unwrap();
    let daemon = std::thread::spawn(move || {
        // One attempt at startup, one for `start`.
        for _ in 0..2 {
            let mut stream = listener.accept().unwrap().0;
            let _: Option<Value> = voult_proto::read(&mut stream, MAX_BROWSER).unwrap();
            let hello = json!({ "protocol": voult_proto::PROTOCOL + 1, "version": "next" });
            voult_proto::write(&mut stream, &hello).unwrap();
        }
    });
    let mut host = Host::start(&runtime, None);
    host.expect_state("daemon_down");
    host.send(&json!({ "host": "start" }));
    host.expect_state("daemon_down");
    daemon.join().unwrap();
}

#[test]
fn other_origins_are_turned_away() {
    let near = origin().replace("//", "//a");
    let no_slash = origin().trim_end_matches('/').to_owned();
    for argument in [None, Some(near), Some(no_slash), Some("--help".into())] {
        let output = Command::new(HOST)
            .args(argument)
            .stdin(Stdio::null())
            .env_clear()
            .output()
            .unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
    }
}

/// As when it is quitting: that is not another protocol version, which is
/// looked for far less often and not worth starting.
#[test]
fn a_daemon_that_hangs_up_on_hello_is_looked_for_again_at_once() {
    let runtime = Temp::new();
    let daemon = Daemon::listen(&runtime);
    let mut host = Host::start(&runtime, None);
    daemon.hang_up();
    host.expect_state("daemon_down");
    // Also the first look in the background.
    daemon.hang_up();
    let _peer = daemon.accept();
    host.expect_state("connected");
}

#[test]
fn start_gives_up_on_a_hung_daemon_after_five_seconds() {
    let runtime = Temp::new();
    // Bound but never accepting, so no `Hello` is ever answered.
    let _daemon = Daemon::listen(&runtime);
    // Starts, and changes nothing: the one that hangs is still there.
    let mut host = Host::start(&runtime, Some("/bin/true"));
    host.expect_state("daemon_down");
    let asked = std::time::Instant::now();
    host.send(&json!({ "host": "start" }));
    host.expect_state("daemon_down");
    let took = asked.elapsed();
    assert!(took.as_secs() < 8, "{took:?}");
}

/// No core file, and no `/proc/pid/mem`, `environ` or `exe` for other programs
/// of the same user. (Root may read them anyway.)
#[cfg(target_os = "linux")]
#[test]
fn the_host_cannot_be_dumped_or_read() {
    let (_runtime, _daemon, host, _peer) = connected();
    let proc = format!("/proc/{}", host.child.id());
    let limits = std::fs::read_to_string(format!("{proc}/limits")).unwrap();
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    let values: Vec<&str> = core.split_whitespace().skip(4).take(2).collect();
    assert_eq!(values, ["0", "0"]);
    for file in ["environ", "mem"] {
        let error = std::fs::File::open(format!("{proc}/{file}")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{file}");
    }
}

#[test]
fn messages_split_into_single_bytes_arrive_whole() {
    let (_runtime, _daemon, mut host, mut peer) = connected();
    let body = serde_json::to_vec(&request(1, json!({ "do": "state" }))).unwrap();
    let whole = [&(body.len() as u32).to_ne_bytes()[..], &body].concat();
    for byte in whole {
        host.raw(&[byte]);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(peer.read().unwrap()["id"], json!(1));
    let body = serde_json::to_vec(&done(1)).unwrap();
    for byte in [&(body.len() as u32).to_le_bytes()[..], &body].concat() {
        peer.0.write_all(&[byte]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(host.next(), done(1));
}

/// An empty or relative `XDG_RUNTIME_DIR` would make the socket whatever lies in
/// the working directory.
#[test]
fn a_socket_is_never_looked_for_in_the_working_directory() {
    let cwd = Temp::new();
    let impostor = Daemon::listen(&cwd);
    for value in ["", "."] {
        let mut host = Host::spawn(&[("XDG_RUNTIME_DIR", value)], &cwd.0);
        host.expect_state("daemon_down");
        assert!(impostor.untouched(), "XDG_RUNTIME_DIR={value:?}");
    }
}

/// A bare name would be searched for in `PATH`.
#[test]
fn a_relative_daemon_path_is_not_run() {
    use std::os::unix::fs::PermissionsExt;
    let runtime = Temp::new();
    let marker = runtime.0.join("started");
    let script = runtime.0.join("planted");
    let text = format!("#!/bin/sh\n: > {}\n", marker.display());
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, PermissionsExt::from_mode(0o700)).unwrap();
    let path = format!("{}:/bin:/usr/bin", runtime.0.display());
    let socket = runtime.0.to_str().unwrap();
    let mut host = Host::spawn(
        &[
            ("XDG_RUNTIME_DIR", socket),
            ("VOULT_DAEMON", "planted"),
            ("PATH", &path),
        ],
        &runtime.0,
    );
    host.expect_state("daemon_down");
    host.send(&json!({ "host": "start" }));
    host.expect_state("daemon_down");
    assert!(!marker.exists());
}
