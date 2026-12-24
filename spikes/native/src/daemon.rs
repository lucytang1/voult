//! Spike daemon: on `request_unlock` starts a fresh `spike-unlock` process and
//! answers when it exits. If the window is not focused in time it offers the
//! notification fallback of plan section 11.2.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

/// Plan 11.2.
const FOCUS_DEADLINE: Duration = Duration::from_millis(500);

fn unlock_binary() -> Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("spike-unlock"))
}

/// Starts the window and streams the state lines it prints.
fn spawn_unlock(token: Option<&str>) -> Result<(Child, Receiver<String>)> {
    let mut command = Command::new(unlock_binary()?);
    command.stdout(Stdio::piped());
    // GPUI consumes this at startup and activates its first window with it.
    if let Some(token) = token {
        command.env("XDG_ACTIVATION_TOKEN", token);
    }
    let mut child = command.spawn().context("cannot start spike-unlock")?;
    let stdout = child.stdout.take().context("no stdout")?;
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            // Keep draining even if nobody listens: closing the pipe would
            // make the window panic on its next print.
            tx.send(line).ok();
        }
    });
    Ok((child, rx))
}

/// Posts the notification. The helper exits once it is clicked and prints the
/// activation token the server sent. D-Bus lives in a helper because the spike
/// has no D-Bus crate; the real daemon would use zbus.
fn spawn_notice() -> Result<Child> {
    let helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("notify.py");
    Command::new("python3")
        .arg("-I")
        .arg(helper)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot start the notification helper")
}

/// Closing its stdin makes the helper take the notification off the screen.
fn withdraw(mut notice: Child) {
    drop(notice.stdin.take());
    notice.wait().ok();
}

/// `force_notification` skips the first window so the fallback can be tested:
/// this compositor does not refuse focus to new windows by itself.
fn unlock(force_notification: bool) -> Result<Value> {
    let started = Instant::now();
    let mut window = if force_notification { None } else { Some(spawn_unlock(None)?) };
    let mut notice = if force_notification { Some(spawn_notice()?) } else { None };
    // Overridable so the "only slow" withdrawal can be exercised.
    let deadline = std::env::var("VOULT_SPIKE_DEADLINE_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
        .map_or(FOCUS_DEADLINE, Duration::from_millis);
    let (mut focused, mut offered) = (false, force_notification);
    let ok = loop {
        if let Some((child, lines)) = &mut window {
            if !focused && lines.try_iter().any(|line| line == "active") {
                focused = true;
                eprintln!("spike-daemon window focused after {} ms", started.elapsed().as_millis());
                // It was only slow: withdraw the offer.
                if let Some(notice) = notice.take() {
                    withdraw(notice);
                }
            }
            if let Some(status) = child.try_wait()? {
                break status.success();
            }
            if !focused && !offered && started.elapsed() >= deadline {
                eprintln!("spike-daemon not focused in {deadline:?}, notifying");
                offered = true;
                notice = Some(spawn_notice()?);
            }
        }
        if let Some(status) = notice.as_mut().map(Child::try_wait).transpose()?.flatten() {
            let mut reply = String::new();
            if let Some(out) = notice.take().and_then(|mut n| n.stdout.take()).as_mut() {
                out.read_to_string(&mut reply)?;
            }
            if status.success() {
                let token = serde_json::from_str::<Value>(&reply)?["token"].as_str().map(str::to_owned);
                eprintln!("spike-daemon notification clicked, token={}", token.is_some());
                // Always a fresh window: an existing one cannot raise itself.
                if let Some((mut old, _)) = window.take() {
                    // Both fail only if it has already exited.
                    old.kill().ok();
                    old.wait().ok();
                }
                // VOULT_SPIKE_DROP_TOKEN measures the same path without the token.
                let drop_token = std::env::var_os("VOULT_SPIKE_DROP_TOKEN").is_some();
                window = Some(spawn_unlock(token.as_deref().filter(|_| !drop_token))?);
                focused = false;
            } else if window.is_none() {
                break false;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if let Some(notice) = notice {
        withdraw(notice);
    }
    Ok(json!({ "type": "unlock_result", "ok": ok }))
}

fn serve(mut stream: UnixStream) -> Result<()> {
    loop {
        let mut len = [0; 4];
        if stream.read_exact(&mut len).is_err() {
            return Ok(());
        }
        let n = u32::from_ne_bytes(len) as usize;
        ensure!(n <= 64 * 1024, "oversized request");
        let mut body = vec![0; n];
        stream.read_exact(&mut body)?;
        let request: Value = serde_json::from_slice(&body)?;
        ensure!(request["type"] == "request_unlock", "unknown request");
        let mut reply = unlock(request["force_notification"] == true)?;
        reply["id"] = request["id"].clone();
        let out = serde_json::to_vec(&reply)?;
        stream.write_all(&(out.len() as u32).to_ne_bytes())?;
        stream.write_all(&out)?;
    }
}

fn main() -> Result<()> {
    let dir = std::env::var("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    let path = format!("{dir}/voult-spike.sock");
    // A stale socket from a killed daemon would make bind fail.
    std::fs::remove_file(&path).ok();
    let listener = UnixListener::bind(&path)?;
    eprintln!("spike-daemon listening on {path}");
    for stream in listener.incoming() {
        let stream = stream?;
        std::thread::spawn(move || {
            if let Err(error) = serve(stream) {
                eprintln!("spike-daemon connection failed: {error:#}");
            }
        });
    }
    Ok(())
}
