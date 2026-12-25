//! Test tool for the M2 acceptance checks in `scripts/test-daemon/`. Not part of
//! the product. It only needs what `voult-store` already depends on.
//!
//! ```text
//! m2_tool keys DATA_DIR PASSWORD        raw keys of a (copied) vault, as "name hex"
//! m2_tool seed DATA_DIR PASSWORD N      a new vault of N frames, 2,000 items, 3 computers
//! m2_tool kdf RUNS                      milliseconds per Argon2id at the default settings
//! m2_tool pipe app|browser              requests from stdin to the daemon's socket
//! m2_tool scan PID NEEDLES              search a process's readable memory and
//!                                       its threads' registers
//! ```

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

use voult_core::crypto::{
    DeviceKeys, KdfParams, Key, PasswordRecord, Principal, RecoverySecret, password_key,
};
use voult_core::frame::{Frame, FrameKind, Header, VERSION};
use voult_core::ops::{self, Op, Secret, Value};
use voult_core::vault::Vault;
use voult_core::{FrameHash, ItemId};
use voult_store::{LocalKeys, NewVault, Store};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn keys(dir: &Path, password: &str) {
    let store = Store::open(dir).expect("open").expect("a vault");
    let keys = store.unlock(password).expect("unlock");
    let line = |name: &str, bytes: &[u8]| println!("{name} {}", hex(bytes));
    line("local-root", keys.root.expose());
    for label in ["device-keys", "local-secret"] {
        line(&format!("root-{label}"), keys.root.derive(label).expose());
    }
    let device = postcard::to_allocvec(&keys.device).expect("device keys");
    assert_eq!(device.len(), 96, "DeviceKeys is sign, kem, net");
    for (name, key) in ["device-sign", "device-kem", "device-net"]
        .iter()
        .zip(device.chunks(32))
    {
        line(name, key);
    }
    let (genesis, rest) = store.frames().expect("frames");
    let (graph, _) = voult_core::graph::Graph::load(genesis, rest).expect("load");
    let vault = Vault::open(graph, keys.device.clone());
    for (n, epoch) in vault.epoch_keys().values().enumerate() {
        line(
            &format!("epoch-key-{n}"),
            &postcard::to_allocvec(epoch).expect("epoch key"),
        );
        line(&format!("epoch-data-key-{n}"), epoch.data_key().expose());
    }
    let (_, record) = vault.state().password.as_ref().expect("a password record");
    line("password-key", record.password_key.expose());
    // For the caller to compute Argon2id's raw output itself (default settings).
    assert_eq!(record.params, KdfParams::DEFAULT);
    line("password-salt", &record.salt);
}

fn item(n: usize) -> ItemId {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&(n as u64).to_le_bytes());
    ItemId(id)
}

/// The same shape as `voult-core`'s budget example.
fn operations(i: usize, items: usize) -> Vec<Op> {
    let set = |n: usize, field: &str, value: Value| Op::Set {
        item: item(n),
        field: field.to_owned(),
        value,
    };
    let secret = |s: String| Value::Secret(Secret::new(s));
    if i < items {
        return vec![
            set(i, "type", Value::Text("login".to_owned())),
            set(i, "title", Value::Text(format!("Item {i}"))),
            set(i, "username", Value::Text(format!("user{i}@example.com"))),
            set(i, "password", secret(format!("password-{i}-abcdefgh"))),
            set(
                i,
                "urls",
                Value::UrlList(vec![format!("https://site{i}.example.com")]),
            ),
        ];
    }
    let n = i.wrapping_mul(7919) % items;
    match i % 20 {
        0 => vec![Op::Trash { item: item(n) }],
        1 => vec![Op::Restore { item: item(n) }],
        2..8 => vec![set(n, "password", secret(format!("changed-{i}")))],
        _ => vec![set(n, "title", Value::Text(format!("Item {n} v{i}")))],
    }
}

fn seed(dir: &Path, password: &str, total: usize) {
    let device = DeviceKeys::generate();
    let others = [DeviceKeys::generate(), DeviceKeys::generate()];
    let record = PasswordRecord::create(password).expect("derive");
    let recovery = RecoverySecret::generate();
    let (mut vault, mut frames) = Vault::create(
        "Budget",
        "one",
        record.clone(),
        &recovery,
        device.clone(),
        1,
    )
    .expect("create");
    for other in &others {
        frames.extend(vault.add_device(other.pubs(), "more", 2).expect("add"));
    }
    let epoch = vault.epoch_keys().values().next().expect("epoch").clone();
    let writers = [&device, &others[0], &others[1]];
    let start: Vec<(FrameHash, u64)> = vault
        .graph()
        .heads()
        .iter()
        .map(|h| (*h, vault.graph().get(h).expect("head").header().depth))
        .collect();
    let mut heads = [start[0]; 3];
    for i in 0..total - frames.len() {
        let c = i % writers.len();
        let mut parents = vec![heads[c]];
        if i % 30 < writers.len() {
            parents = heads.to_vec();
        }
        parents.sort();
        parents.dedup();
        let depth = 1 + parents.iter().map(|p| p.1).max().expect("a parent");
        let header = Header {
            version: VERSION,
            vault_id: vault.id(),
            kind: FrameKind::Data,
            author: writers[c].id(),
            parents: parents.iter().map(|p| p.0).collect(),
            depth,
            epoch: Some(epoch.id()),
            created_ms: 3 + i as u64,
        };
        let plain = ops::encode(&operations(i, 2_000));
        let frame = Frame::sign_data(header, &plain, &epoch, writers[c]).expect("sign");
        heads[c] = (frame.hash(), depth);
        frames.push(frame);
    }
    let keys = LocalKeys {
        root: Key::random(),
        device,
    };
    Store::create(
        dir,
        &NewVault {
            vault_id: vault.id(),
            keys: &keys,
            password: &record,
            recovery: &recovery.keys().pubs(),
            frames: &frames,
        },
    )
    .expect("store");
    println!("{}", frames.len());
}

fn kdf(runs: usize) {
    for _ in 0..runs {
        let start = Instant::now();
        password_key("timing only", &[7; 16], KdfParams::DEFAULT).expect("derive");
        println!("{:.1}", start.elapsed().as_secs_f64() * 1000.0);
    }
}

fn send(stream: &mut UnixStream, body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(body);
    stream.write_all(&frame[..frame.len() - 1]).expect("send");
    frame.split_off(frame.len() - 1)
}

fn receive(stream: &mut UnixStream) -> String {
    let mut len = [0; 4];
    stream.read_exact(&mut len).expect("receive");
    let mut body = vec![0; u32::from_le_bytes(len) as usize];
    stream.read_exact(&mut body).expect("receive");
    String::from_utf8(body).expect("JSON")
}

/// One request per input line, one reply per output line. `!partial JSON` sends
/// all but the last byte, so the daemon holds it unparsed; `!finish` ends it.
fn pipe(role: &str) {
    let dir = std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let mut stream = UnixStream::connect(format!("{dir}/voult/daemon.sock")).expect("connect");
    let hello = format!(r#"{{"protocol":1,"role":"{role}"}}"#);
    let last = send(&mut stream, hello.as_bytes());
    stream.write_all(&last).expect("send");
    receive(&mut stream);
    let (mut id, mut held) = (0, Vec::new());
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        if let Some(path) = line.strip_prefix("!plant ") {
            // A message one byte longer than what is sent: the daemon keeps the
            // bytes in its read buffer, whatever they are. A control for `scan`.
            let bytes = unhex(fs::read_to_string(path).expect("plant").trim());
            let len = (bytes.len() as u32 + 1).to_le_bytes();
            stream
                .write_all(&len)
                .and_then(|()| stream.write_all(&bytes))
                .expect("send");
            println!("planted {}", bytes.len());
            std::io::stdout().flush().expect("stdout");
        } else if line == "!finish" {
            stream.write_all(&held).expect("send");
        } else {
            id += 1;
            let (partial, body) = match line.strip_prefix("!partial ") {
                Some(body) => (true, body),
                None => (false, line.as_str()),
            };
            held = send(
                &mut stream,
                format!(r#"{{"id":{id},"body":{body}}}"#).as_bytes(),
            );
            if partial {
                println!("partial {id}");
                std::io::stdout().flush().expect("stdout");
                continue;
            }
            stream.write_all(&held).expect("send");
        }
        if line.starts_with("!plant ") {
            continue;
        }
        let reply = loop {
            let reply = receive(&mut stream);
            if reply.starts_with(r#"{"reply""#) {
                break reply;
            }
        };
        println!("{reply}");
        std::io::stdout().flush().expect("stdout");
    }
}

/// A stopped thread's general and vector registers: a key copied through them
/// stays until something else uses them, and root reads them as it reads memory.
#[cfg(target_arch = "x86_64")]
fn registers(task: i32) -> Option<Vec<u8>> {
    use std::ffi::{c_int, c_long, c_void};
    #[repr(C)]
    struct IoVec {
        base: *mut c_void,
        len: usize,
    }
    unsafe extern "C" {
        fn ptrace(request: c_int, pid: c_int, addr: *mut c_void, data: *mut c_void) -> c_long;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    }
    const DETACH: c_int = 17;
    const GETREGSET: c_int = 0x4204;
    const SEIZE: c_int = 0x4206;
    const INTERRUPT: c_int = 0x4207;
    const WALL: c_int = 0x4000_0000;
    const PRSTATUS: usize = 1;
    const X86_XSTATE: usize = 0x202;
    let none = std::ptr::null_mut();
    // SAFETY: these requests take no memory of ours.
    if unsafe { ptrace(SEIZE, task, none, none) } != 0 {
        return None;
    }
    let mut status = 0;
    // SAFETY: as above; `status` outlives the call.
    let stopped = unsafe {
        ptrace(INTERRUPT, task, none, none) == 0 && waitpid(task, &mut status, WALL) == task
    };
    let mut all = Vec::new();
    for set in [PRSTATUS, X86_XSTATE] {
        let mut buffer = vec![0u8; 16 * 1024];
        let mut io = IoVec {
            base: buffer.as_mut_ptr().cast(),
            len: buffer.len(),
        };
        // SAFETY: the kernel writes at most `io.len` bytes into `buffer`, which
        // lives across the call, and sets `io.len` to what it wrote.
        let got = unsafe { ptrace(GETREGSET, task, set as *mut c_void, (&raw mut io).cast()) };
        if got == 0 {
            all.extend_from_slice(&buffer[..io.len]);
        }
    }
    // SAFETY: as for SEIZE.
    unsafe { ptrace(DETACH, task, none, none) };
    (stopped && !all.is_empty()).then_some(all)
}

#[cfg(not(target_arch = "x86_64"))]
fn registers(_task: i32) -> Option<Vec<u8>> {
    None
}

/// Searches every readable mapping. Needle lines are "name hex", 8 bytes or more.
fn scan(pid: &str, needles: &Path) {
    let needles: Vec<(String, Vec<u8>)> = fs::read_to_string(needles)
        .expect("needles")
        .lines()
        .map(|l| {
            let (name, bytes) = l.split_once(' ').expect("name and hex");
            (name.to_owned(), unhex(bytes))
        })
        .collect();
    let mut by_start: HashMap<[u8; 8], Vec<usize>> = HashMap::new();
    for (i, (_, bytes)) in needles.iter().enumerate() {
        let start = bytes[..8].try_into().expect("8 bytes or more");
        by_start.entry(start).or_default().push(i);
    }
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).expect("maps");
    let memory = File::open(format!("/proc/{pid}/mem")).expect("mem");
    // Where each thread's stack pointer is, to tell stacks from other memory.
    let threads: Vec<(String, u64)> = fs::read_dir(format!("/proc/{pid}/task"))
        .expect("threads")
        .filter_map(|task| {
            let path = task.ok()?.path();
            let name = fs::read_to_string(path.join("comm")).ok()?;
            let state = fs::read_to_string(path.join("syscall")).ok()?;
            let sp = state.split_whitespace().rev().nth(1)?.strip_prefix("0x")?;
            Some((name.trim().to_owned(), u64::from_str_radix(sp, 16).ok()?))
        })
        .collect();
    let (mut regions, mut scanned, mut skipped) = (0, 0u64, Vec::new());
    for map in maps.lines() {
        let fields: Vec<&str> = map.split_whitespace().collect();
        let (from, to) = fields[0].split_once('-').expect("range");
        let from = u64::from_str_radix(from, 16).expect("address");
        let to = u64::from_str_radix(to, 16).expect("address");
        let name = fields.get(5).copied().unwrap_or("[anon]");
        if !fields[1].starts_with('r') {
            continue;
        }
        // Page by page, so one unreadable page does not hide the rest.
        let mut data = vec![0; (to - from) as usize];
        let mut lost = 0;
        for (n, page) in data.chunks_mut(4096).enumerate() {
            if memory.read_exact_at(page, from + 4096 * n as u64).is_err() {
                lost += 1;
            }
        }
        if lost > 0 {
            skipped.push(format!("{name}:{lost}"));
        }
        regions += 1;
        scanned += data.len() as u64 - 4096 * lost;
        for (at, window) in data.windows(8).enumerate() {
            let Some(found) = by_start.get(window) else {
                continue;
            };
            for &i in found {
                let (needle_name, bytes) = &needles[i];
                if data[at..].starts_with(bytes) {
                    let before = &data[at.saturating_sub(32)..at];
                    let end = at + bytes.len();
                    let after = &data[end..(end + 32).min(data.len())];
                    let address = from + at as u64;
                    // Neighbouring stacks can share one mapping, so the thread is
                    // the nearest within a stack's size (2 MiB for Rust threads).
                    let stack = threads
                        .iter()
                        .filter(|(_, sp)| (from..to).contains(sp))
                        .map(|(thread, sp)| (thread, address as i64 - *sp as i64))
                        .filter(|(_, above)| above.unsigned_abs() < 2 << 20)
                        .min_by_key(|(_, above)| above.unsigned_abs())
                        .map(|(thread, above)| {
                            let side = if above < 0 {
                                "below its stack pointer, a finished call"
                            } else {
                                "above its stack pointer, a live frame"
                            };
                            format!(
                                "stack of thread {thread}, {} bytes {side}",
                                above.unsigned_abs()
                            )
                        })
                        .unwrap_or_else(|| "no thread's stack".to_owned());
                    println!(
                        "FOUND {needle_name} {name} {} {:#x}+{at:#x}/{:#x} ({stack}) before={} after={}",
                        fields[1],
                        from,
                        to - from,
                        hex(before),
                        hex(after)
                    );
                }
            }
        }
    }
    let tasks: Vec<i32> = fs::read_dir(format!("/proc/{pid}/task"))
        .expect("threads")
        .filter_map(|task| task.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    let mut registers_read = 0;
    for &task in &tasks {
        let Some(registers) = registers(task) else {
            continue;
        };
        registers_read += 1;
        for (needle_name, bytes) in &needles {
            if registers.windows(bytes.len()).any(|w| w == bytes) {
                println!("FOUND {needle_name} [registers] rw thread {task}");
            }
        }
    }
    let swaps = fs::read_to_string("/proc/swaps").unwrap_or_default();
    println!(
        "SCANNED needles={} regions={regions} bytes={scanned} registers={registers_read}/{} \
         unreadable_pages=[{}] swap_areas={}",
        needles.len(),
        tasks.len(),
        skipped.join(","),
        swaps.lines().count().saturating_sub(1)
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["keys", dir, password] => keys(Path::new(dir), password),
        ["seed", dir, password, frames] => {
            seed(Path::new(dir), password, frames.parse().expect("frames"));
        }
        ["kdf", runs] => kdf(runs.parse().expect("runs")),
        ["pipe", role] => pipe(role),
        ["scan", pid, needles] => scan(pid, Path::new(needles)),
        _ => {
            eprintln!("see the top of m2_tool.rs");
            std::process::exit(2);
        }
    }
}
