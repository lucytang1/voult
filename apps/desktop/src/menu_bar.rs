//! System menu-bar (tray) item and local server supervisor.
//!
//! Ported from the former standalone `launcher` crate so the desktop app owns
//! the menu bar itself. The menu is the same:
//!
//! - Start Server / Stop Server (toggles based on process/port state)
//! - Status: Not running / Starting… / Running · pid N · 127.0.0.1:8080 /
//!   Crashed (reason) / Running elsewhere [· pid N]
//! - Quit
//!
//! Platform event-loop rules (from tray-icon):
//! - **Linux**: libappindicator creates GTK widgets, which must be created and
//!   mutated on the thread running the GTK main loop. GPUI owns the main
//!   thread, so the tray runs on a dedicated GTK thread. Selecting Quit raises
//!   `quit_requested`; GPUI's main-thread watcher calls `cx.quit()` and stops
//!   any server child process on the way out.
//! - **macOS**: the tray must be created on the main thread while
//!   NSApplication's event loop is running (inside `Application::run` after
//!   launch), and menu events are drained on the main thread by the GPUI
//!   watcher. (No winit loop is needed because GPUI already runs NSApp.)
//! - **Other platforms**: menu bar is a no-op; server supervision still runs.

use std::{
    fs, io,
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem},
};

const START_ITEM_ID: &str = "start_item";
const STATUS_ITEM_ID: &str = "status_item";
const QUIT_ITEM_ID: &str = "quit_item";

const DESKTOP_LOG: logger::DesktopLogger = logger::Logger::create(logger::DesktopContext::Desktop);
const PROCESS_LOG: logger::DesktopLogger = logger::Logger::create(logger::DesktopContext::Process);
const TRAY_LOG: logger::DesktopLogger = logger::Logger::create(logger::DesktopContext::Tray);

/// Address the server is expected to listen on. A raw TCP connect is enough to
/// know "is something listening", decoupled from the API itself.
pub const SERVER_ADDR: &str = "127.0.0.1:8080";
/// How often the menu/process state is polled. Also used by the GPUI
/// main-thread watcher that notices a Quit request from the tray thread.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// How often the TCP health probe runs (throttled separately from the poll).
const HEALTH_PROBE_INTERVAL: Duration = Duration::from_millis(2000);
/// Connect timeout for the health probe; short so a dead port can't stall the
/// UI event loop.
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// Lifecycle of the server as shown in the menu bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerState {
    /// Nothing running and nothing listening on the port.
    Stopped,
    /// We spawned the process but it hasn't bound the port yet (cargo may
    /// still be compiling, or the server hasn't finished binding).
    Starting,
    /// Our child process is alive AND something is listening on the port.
    Running { pid: u32 },
    /// Our child exited with a non-zero code or a signal. Persists until the
    /// user starts the server again.
    Crashed { reason: String },
    /// Something is listening on the port that we did not spawn.
    RunningElsewhere { pid: Option<u32> },
}

/// The three dynamic strings shown in the menu bar. Kept separate from the
/// `MenuItem`s so it can be computed on any thread and applied on the thread
/// that owns the widgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuSnapshot {
    pub start_stop_text: String,
    pub start_stop_enabled: bool,
    pub status_text: String,
}

impl ServerState {
    pub fn snapshot(&self) -> MenuSnapshot {
        let (start_stop_text, start_stop_enabled, status_text) = match self {
            ServerState::Stopped => ("Start Server", true, "Status: Not running".to_string()),
            ServerState::Starting => ("Stop Server", true, "Status: Starting…".to_string()),
            ServerState::Running { pid } => (
                "Stop Server",
                true,
                format!("Status: Running · pid {pid} · {SERVER_ADDR}"),
            ),
            ServerState::Crashed { reason } => {
                ("Start Server", true, format!("Status: Crashed ({reason})"))
            }
            ServerState::RunningElsewhere { pid } => (
                "Server Already Running",
                false,
                match pid {
                    Some(pid) => format!("Status: Running elsewhere · pid {pid}"),
                    None => "Status: Running elsewhere".to_string(),
                },
            ),
        };
        MenuSnapshot {
            start_stop_text: start_stop_text.to_string(),
            start_stop_enabled,
            status_text,
        }
    }
}

/// Extract the first `pid=NNN` value from `ss -p` output.
#[cfg(target_os = "linux")]
fn parse_pid_field(text: &str) -> Option<u32> {
    let start = text.find("pid=")? + "pid=".len();
    let digits: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

pub struct ServerSupervisor {
    state: ServerState,
    /// Handle to the process we spawned (bundled `voult-server` or dev
    /// `cargo run`). Kept separate from `state` so Stop always works while we
    /// own the child.
    child: Option<Child>,
    last_health_probe: Instant,
}

impl ServerSupervisor {
    pub fn new() -> Self {
        Self {
            state: ServerState::Stopped,
            child: None,
            last_health_probe: Instant::now(),
        }
    }

    pub fn snapshot(&self) -> MenuSnapshot {
        self.state.snapshot()
    }

    fn is_port_open(&self) -> bool {
        TcpStream::connect_timeout(
            &SERVER_ADDR
                .parse()
                .expect("SERVER_ADDR is a valid socket addr"),
            HEALTH_PROBE_TIMEOUT,
        )
        .is_ok()
    }

    /// Best-effort lookup of whichever PID is holding the server port, used to
    /// label "Running elsewhere". Failure just means no pid is displayed.
    #[cfg(target_os = "macos")]
    fn foreign_pid() -> Option<u32> {
        let output = Command::new("lsof")
            .args(["-ti", "tcp:8080"])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        let first = String::from_utf8_lossy(&output.stdout);
        first.lines().next()?.trim().parse().ok()
    }

    #[cfg(target_os = "linux")]
    fn foreign_pid() -> Option<u32> {
        // `ss -ltnpH 'sport = :8080'` prints e.g.
        //   LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("voult-server",pid=1234,fd=8))
        if let Ok(output) = Command::new("ss")
            .args(["-ltnpH", "sport = :8080"])
            .stdin(Stdio::null())
            .output()
        {
            if let Some(pid) = parse_pid_field(&String::from_utf8_lossy(&output.stdout)) {
                return Some(pid);
            }
        }

        // Fallback for minimal images without iproute2.
        let output = Command::new("lsof")
            .args(["-ti", "tcp:8080", "-sTCP:LISTEN"])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()?
            .trim()
            .parse()
            .ok()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn foreign_pid() -> Option<u32> {
        None
    }

    fn describe_exit(status: ExitStatus) -> String {
        if let Some(code) = status.code() {
            format!("exit {code}")
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    return format!("killed by signal {signal}");
                }
            }
            format!("{status}")
        }
    }

    /// Apply the launch policy (auto-start in production; dev leaves the server
    /// to the developer). No browser is opened: the GPUI window is the client.
    pub fn initialize(&mut self) {
        if crate::env_config::Environment::from_env().is_dev() {
            DESKTOP_LOG.log(
                "Dev mode (VOULT_ENV=development): auto-start disabled — use \"Start Server\" in the menu bar or run the server directly",
                logger::Metadata::new(),
            );
            if self.is_port_open() {
                self.last_health_probe = Instant::now() - HEALTH_PROBE_INTERVAL;
                self.refresh_state();
            }
            return;
        }

        if self.child.is_none() && !self.is_port_open() {
            self.start_server();
        } else if self.is_port_open() {
            // Refresh immediately so "Running elsewhere" shows without the 2s
            // probe delay.
            self.last_health_probe = Instant::now() - HEALTH_PROBE_INTERVAL;
            self.refresh_state();
        }
    }

    /// Reconcile our view of the world with reality:
    /// 1. If we own a child, check whether it exited (crash detection).
    /// 2. Throttled health probe decides Starting vs Running, and detects a
    ///    foreign server when we own nothing.
    pub fn refresh_state(&mut self) {
        // --- process probe -------------------------------------------------
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    if status.success() {
                        self.state = ServerState::Stopped;
                    } else {
                        let reason = Self::describe_exit(status);
                        PROCESS_LOG.error(
                            format_args!("Server terminated unexpectedly ({reason})"),
                            logger::Metadata::new(),
                        );
                        self.state = ServerState::Crashed { reason };
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    PROCESS_LOG.error(
                        format_args!("Could not inspect server process: {error}"),
                        logger::Metadata::new(),
                    );
                    self.child = None;
                    self.state = ServerState::Stopped;
                }
            }
        }

        // --- health probe (throttled) --------------------------------------
        if self.last_health_probe.elapsed() < HEALTH_PROBE_INTERVAL {
            return;
        }
        self.last_health_probe = Instant::now();
        let port_open = self.is_port_open();

        match (&self.state, port_open) {
            // Process alive, port now bound → genuinely serving.
            (ServerState::Starting, true) => {
                let pid = self.child.as_ref().map(|c| c.id()).unwrap_or(0);
                self.state = ServerState::Running { pid };
            }
            // Port closed again after being open (server restarting?) — drop
            // back to Starting while our child is still alive.
            (ServerState::Running { .. }, false) => {
                if self.child.is_some() {
                    self.state = ServerState::Starting;
                } else {
                    self.state = ServerState::Stopped;
                }
            }
            // Nothing of ours, but the port is busy → someone else's server.
            (_, true) if self.child.is_none() => {
                let pid = Self::foreign_pid();
                PROCESS_LOG.log(
                    format_args!(
                        "Detected server on {SERVER_ADDR} not started by Voult{}",
                        pid.map(|p| format!(" (pid {p})")).unwrap_or_default()
                    ),
                    logger::Metadata::new(),
                );
                self.state = ServerState::RunningElsewhere { pid };
            }
            _ => {}
        }
    }

    /// Resolve the server binary path for bundled layouts and dev.
    fn resolve_server_binary() -> Option<PathBuf> {
        // 1. Bundled: sibling of the desktop binary (Contents/MacOS/voult-server
        //    on macOS, ~/.local/lib/voult/ or /opt/voult/bin on Linux).
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for candidate in [
                    dir.join("voult-server"),
                    dir.join("../Resources/voult-server"),
                    dir.join("pass-manager"),
                ] {
                    if candidate.exists() {
                        return Some(candidate);
                    }
                }
            }
        }
        // 2. Dev workspace: apps/desktop and apps/server have separate target
        //    directories, so look for the server build under ../server.
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(apps_dir) = manifest_dir.parent() {
            for profile in ["debug", "release"] {
                let candidate = apps_dir
                    .join("server/target")
                    .join(profile)
                    .join("pass-manager");
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn server_directory() -> io::Result<PathBuf> {
        // CARGO_MANIFEST_DIR is apps/desktop; its parent is apps/.
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let apps_dir = manifest_dir
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "repository root not found"))?;
        Ok(apps_dir.join("server"))
    }

    /// Where to append the spawned server's stdout/stderr.
    fn log_file_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;

        #[cfg(target_os = "macos")]
        let dir = home.join("Library/Logs/Voult");

        #[cfg(target_os = "linux")]
        let dir = {
            let state_home = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| home.join(".local/state"));
            state_home.join("voult")
        };

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let dir = home.join(".voult").join("logs");

        let _ = fs::create_dir_all(&dir);
        Some(dir.join("server.log"))
    }

    pub fn start_server(&mut self) {
        if matches!(self.state, ServerState::RunningElsewhere { .. }) || self.child.is_some() {
            return;
        }

        // Prefer direct binary if bundled/dev-built; fallback to `cargo run`.
        if let Some(bin) = Self::resolve_server_binary() {
            PROCESS_LOG.log(
                format_args!("Starting bundled server at {}", bin.display()),
                logger::Metadata::new(),
            );
            let log_path = Self::log_file_path();
            let (stdout, stderr) = if let Some(ref p) = log_path {
                match fs::OpenOptions::new().create(true).append(true).open(p) {
                    Ok(f) => {
                        let s1 = f.try_clone().ok();
                        let s2 = f.try_clone().ok();
                        let to_stdio = |opt: Option<fs::File>| {
                            opt.map(Stdio::from).unwrap_or_else(Stdio::null)
                        };
                        if s1.is_some() && s2.is_some() {
                            (to_stdio(s1), to_stdio(s2))
                        } else {
                            (Stdio::inherit(), Stdio::inherit())
                        }
                    }
                    Err(e) => {
                        DESKTOP_LOG.warn(
                            format_args!("Could not open log file {}: {e}", p.display()),
                            logger::metadata! { "path" => p.display().to_string() },
                        );
                        (Stdio::inherit(), Stdio::inherit())
                    }
                }
            } else {
                (Stdio::inherit(), Stdio::inherit())
            };

            let mut cmd = Command::new(&bin);
            cmd.stdin(Stdio::null()).stdout(stdout).stderr(stderr);
            // In dev, run the server with CWD = apps/server so a relative
            // DATABASE_URL resolves to apps/server/voult.db even when the app
            // CWD differs.
            if crate::env_config::Environment::from_env().is_dev() {
                if let Ok(dir) = Self::server_directory() {
                    if dir.exists() {
                        cmd.current_dir(dir);
                    }
                }
            }
            match cmd.spawn() {
                Ok(server) => {
                    PROCESS_LOG.log(
                        format_args!("Started server process (pid {})", server.id()),
                        logger::metadata! { "pid" => server.id() },
                    );
                    self.child = Some(server);
                    self.state = ServerState::Starting;
                    self.last_health_probe =
                        Instant::now() - HEALTH_PROBE_INTERVAL + Duration::from_millis(250);
                }
                Err(error) => {
                    PROCESS_LOG.error(
                        format_args!("Could not start server binary {}: {error}", bin.display()),
                        logger::metadata! { "path" => bin.display().to_string() },
                    );
                    self.state = ServerState::Crashed {
                        reason: format!("failed to spawn: {error}"),
                    };
                }
            }
            return;
        }

        // Dev fallback: cargo run
        let server_directory = match Self::server_directory() {
            Ok(directory) => directory,
            Err(error) => {
                PROCESS_LOG.error(
                    format_args!("Could not locate server directory: {error}"),
                    logger::Metadata::new(),
                );
                return;
            }
        };

        // Server output is inherited so it appears in the terminal the desktop
        // app was started from, same as before.
        let result = Command::new("cargo")
            .args(["run", "--bin", "pass-manager"])
            .current_dir(server_directory)
            .stdin(Stdio::null())
            .spawn();

        match result {
            Ok(server) => {
                PROCESS_LOG.log(
                    format_args!("Started server process (pid {})", server.id()),
                    logger::metadata! { "pid" => server.id() },
                );
                self.child = Some(server);
                self.state = ServerState::Starting;
                // Probe promptly rather than waiting a full interval so the
                // transition out of Starting feels responsive once compiled.
                self.last_health_probe =
                    Instant::now() - HEALTH_PROBE_INTERVAL + Duration::from_millis(250);
            }
            Err(error) => {
                PROCESS_LOG.error(
                    format_args!("Could not start server: {error}"),
                    logger::Metadata::new(),
                );
                self.state = ServerState::Crashed {
                    reason: format!("failed to spawn: {error}"),
                };
            }
        }
    }

    pub fn stop_server(&mut self) {
        if let Some(mut server) = self.child.take() {
            let pid = server.id();
            if let Err(error) = server.kill() {
                PROCESS_LOG.warn(
                    format_args!("Could not stop server: {error}"),
                    logger::metadata! { "pid" => pid },
                );
            }
            let _ = server.wait();
            PROCESS_LOG.log(
                format_args!("Stopped server process (pid {pid})"),
                logger::metadata! { "pid" => pid },
            );
        }
        self.state = ServerState::Stopped;
    }

    /// Handle a menu item activation. Returns `true` when the app should quit.
    pub fn handle_menu(&mut self, id: &str) -> bool {
        match id {
            QUIT_ITEM_ID => true,
            START_ITEM_ID => {
                match &self.state {
                    ServerState::Starting | ServerState::Running { .. } => self.stop_server(),
                    ServerState::Stopped | ServerState::Crashed { .. } => self.start_server(),
                    ServerState::RunningElsewhere { .. } => {}
                }
                false
            }
            _ => false,
        }
    }
}

impl Default for ServerSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

/// Owns the menu-bar item and the supervised local server process.
///
/// Must be created on the main thread after the application event loop has
/// started (inside GPUI's `Application::run` closure). The tray widgets live on
/// the GTK thread on Linux and on the main thread on macOS.
pub struct MenuBar {
    controller: Arc<Mutex<ServerSupervisor>>,
    quit_requested: Arc<AtomicBool>,
}

impl MenuBar {
    /// Apply the launch policy (auto-start the server in production) and
    /// install the tray/menu-bar item.
    pub fn start() -> Self {
        let controller = Arc::new(Mutex::new(ServerSupervisor::new()));
        controller
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .initialize();
        let quit_requested = Arc::new(AtomicBool::new(false));
        start_tray(Arc::clone(&controller), Arc::clone(&quit_requested));
        Self {
            controller,
            quit_requested,
        }
    }

    /// Poll the menu bar and server supervisor. Must be called from a repeating
    /// main-thread timer. Returns `true` when Quit was selected.
    pub fn poll(&self) -> bool {
        poll_tray(&self.controller, &self.quit_requested)
    }

    /// Stop the supervised server (if any) and mark the menu bar as closed.
    /// Idempotent; safe to call from quit hooks.
    pub fn shutdown(&self) {
        self.quit_requested.store(true, Ordering::SeqCst);
        self.controller
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .stop_server();
    }
}

impl Drop for MenuBar {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Drop for ServerSupervisor {
    fn drop(&mut self) {
        // Never leave an orphaned server process behind if the controller is
        // dropped without an explicit stop.
        if let Some(mut server) = self.child.take() {
            let _ = server.kill();
            let _ = server.wait();
        }
    }
}

// --- Tray UI ---------------------------------------------------------------

struct TrayUi {
    _tray_icon: TrayIcon,
    start_stop_item: MenuItem,
    status_item: MenuItem,
}

impl TrayUi {
    fn build() -> Result<Self, Box<dyn std::error::Error>> {
        let start_stop_item = MenuItem::with_id(START_ITEM_ID, "Start Server", true, None);
        let status_item = MenuItem::with_id(STATUS_ITEM_ID, "Status: Not running", false, None);
        let quit_item = MenuItem::with_id(QUIT_ITEM_ID, "Quit", true, None);
        let menu = Menu::with_items(&[&start_stop_item, &status_item, &quit_item])?;

        let mut builder = TrayIconBuilder::new()
            .with_tooltip("Voult server")
            .with_menu(Box::new(menu));
        match load_tray_icon() {
            Some(icon) => {
                builder = builder.with_icon(icon).with_icon_as_template(true);
            }
            None => {
                builder = builder.with_title("Voult");
            }
        }

        let tray_icon = builder.build()?;
        Ok(Self {
            _tray_icon: tray_icon,
            start_stop_item,
            status_item,
        })
    }

    fn apply(&self, snapshot: &MenuSnapshot) {
        set_text_if_changed(&self.start_stop_item, &snapshot.start_stop_text);
        set_enabled_if_changed(&self.start_stop_item, snapshot.start_stop_enabled);
        set_text_if_changed(&self.status_item, &snapshot.status_text);
    }
}

/// Avoid touching menu widgets when nothing changed: `apply` runs on every
/// poll tick, and on Linux every `set_text`/`set_enabled` is a GTK call.
fn set_text_if_changed(item: &MenuItem, text: &str) {
    if item.text() != text {
        item.set_text(text);
    }
}

fn set_enabled_if_changed(item: &MenuItem, enabled: bool) {
    if item.is_enabled() != enabled {
        item.set_enabled(enabled);
    }
}

/// Decode the bundled tray icon into a tray `Icon`.
fn load_tray_icon() -> Option<Icon> {
    const ICON_BYTES: &[u8] = include_bytes!("../assets/icons/tray.png");
    let image = match image::load_from_memory(ICON_BYTES) {
        Ok(image) => image.into_rgba8(),
        Err(error) => {
            TRAY_LOG.warn(
                format_args!("Could not decode tray icon: {error}"),
                logger::Metadata::new(),
            );
            return None;
        }
    };
    let (width, height) = image.dimensions();
    match Icon::from_rgba(image.into_raw(), width, height) {
        Ok(icon) => Some(icon),
        Err(error) => {
            TRAY_LOG.warn(
                format_args!("Could not create tray icon: {error}"),
                logger::Metadata::new(),
            );
            None
        }
    }
}

// --- Linux: GTK event loop on a dedicated thread ---------------------------

#[cfg(target_os = "linux")]
fn start_tray(controller: Arc<Mutex<ServerSupervisor>>, quit_requested: Arc<AtomicBool>) {
    let spawn = std::thread::Builder::new()
        .name("voult-menu-bar".to_string())
        .spawn(move || run_linux_tray(controller, quit_requested));
    if let Err(error) = spawn {
        TRAY_LOG.error(
            format_args!("Could not start menu bar thread: {error}"),
            logger::Metadata::new(),
        );
    }
}

#[cfg(target_os = "linux")]
fn run_linux_tray(controller: Arc<Mutex<ServerSupervisor>>, quit_requested: Arc<AtomicBool>) {
    use std::{cell::RefCell, rc::Rc};

    if let Err(error) = gtk::init() {
        TRAY_LOG.error(
            format_args!(
                "Could not initialize GTK for the menu bar: {error}. The desktop app will continue without it."
            ),
            logger::Metadata::new(),
        );
        return;
    }

    let tray = match TrayUi::build() {
        Ok(tray) => tray,
        Err(error) => {
            TRAY_LOG.error(
                format_args!("Could not create Voult menu bar item: {error}"),
                logger::Metadata::new(),
            );
            TRAY_LOG.error(
                "No system tray available. Install libayatana-appindicator3 and enable a \
                 StatusNotifier host (GNOME needs the AppIndicator extension); the desktop app \
                 still works, use Start Server only when a tray is available or run voult-server directly.",
                logger::Metadata::new(),
            );
            return;
        }
    };

    {
        let snapshot = controller
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot();
        tray.apply(&snapshot);
    }

    // tray-icon's Linux widgets are !Send, so keep the tray on this thread.
    let tray = Rc::new(RefCell::new(tray));
    let controller_tick = Arc::clone(&controller);
    let quit_tick = Arc::clone(&quit_requested);
    let tray_tick = Rc::clone(&tray);

    gtk::glib::timeout_add_local(POLL_INTERVAL, move || {
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            let quit = {
                let mut supervisor = controller_tick
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                supervisor.handle_menu(event.id().as_ref())
            };
            if quit {
                quit_tick.store(true, Ordering::SeqCst);
                gtk::main_quit();
                return gtk::glib::ControlFlow::Break;
            }
        }

        let snapshot = {
            let mut supervisor = controller_tick
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            supervisor.refresh_state();
            supervisor.snapshot()
        };
        tray_tick.borrow().apply(&snapshot);
        gtk::glib::ControlFlow::Continue
    });

    gtk::main();

    // Quit selected from the tray: never leave an orphaned server process.
    controller
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .stop_server();
}

#[cfg(target_os = "linux")]
fn poll_tray(_controller: &Arc<Mutex<ServerSupervisor>>, quit_requested: &Arc<AtomicBool>) -> bool {
    // The GTK thread owns the tray and menu events; the main thread only needs
    // to notice a Quit request from it.
    quit_requested.load(Ordering::SeqCst)
}

// --- macOS: tray on the main thread, polled by GPUI's main-thread watcher ---

#[cfg(target_os = "macos")]
thread_local! {
    static MAC_TRAY: std::cell::RefCell<Option<TrayUi>> = const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "macos")]
fn start_tray(controller: Arc<Mutex<ServerSupervisor>>, _quit_requested: Arc<AtomicBool>) {
    match TrayUi::build() {
        Ok(tray) => {
            let snapshot = controller
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .snapshot();
            tray.apply(&snapshot);
            MAC_TRAY.with(|slot| {
                *slot.borrow_mut() = Some(tray);
            });
        }
        Err(error) => {
            TRAY_LOG.error(
                format_args!("Could not create Voult menu bar item: {error}"),
                logger::Metadata::new(),
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn poll_tray(controller: &Arc<Mutex<ServerSupervisor>>, quit_requested: &Arc<AtomicBool>) -> bool {
    MAC_TRAY.with(|slot| {
        let borrow = slot.borrow();
        let Some(tray) = borrow.as_ref() else {
            return quit_requested.load(Ordering::SeqCst);
        };

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            let quit = controller
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .handle_menu(event.id().as_ref());
            if quit {
                quit_requested.store(true, Ordering::SeqCst);
                return true;
            }
        }

        let snapshot = {
            let mut supervisor = controller
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            supervisor.refresh_state();
            supervisor.snapshot()
        };
        tray.apply(&snapshot);
        quit_requested.load(Ordering::SeqCst)
    })
}

// --- Other platforms: server supervision still runs, no tray integration ----

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn start_tray(_controller: Arc<Mutex<ServerSupervisor>>, _quit_requested: Arc<AtomicBool>) {}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn poll_tray(_controller: &Arc<Mutex<ServerSupervisor>>, quit_requested: &Arc<AtomicBool>) -> bool {
    quit_requested.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_match_legacy_menu_text() {
        assert_eq!(
            ServerState::Stopped.snapshot(),
            MenuSnapshot {
                start_stop_text: "Start Server".into(),
                start_stop_enabled: true,
                status_text: "Status: Not running".into(),
            }
        );
        assert_eq!(
            ServerState::Starting.snapshot(),
            MenuSnapshot {
                start_stop_text: "Stop Server".into(),
                start_stop_enabled: true,
                status_text: "Status: Starting…".into(),
            }
        );
        assert_eq!(
            ServerState::Running { pid: 42 }.snapshot(),
            MenuSnapshot {
                start_stop_text: "Stop Server".into(),
                start_stop_enabled: true,
                status_text: format!("Status: Running · pid 42 · {SERVER_ADDR}"),
            }
        );
        assert_eq!(
            ServerState::Crashed {
                reason: "exit 1".into()
            }
            .snapshot(),
            MenuSnapshot {
                start_stop_text: "Start Server".into(),
                start_stop_enabled: true,
                status_text: "Status: Crashed (exit 1)".into(),
            }
        );
        assert_eq!(
            ServerState::RunningElsewhere { pid: Some(7) }.snapshot(),
            MenuSnapshot {
                start_stop_text: "Server Already Running".into(),
                start_stop_enabled: false,
                status_text: "Status: Running elsewhere · pid 7".into(),
            }
        );
        assert_eq!(
            ServerState::RunningElsewhere { pid: None }
                .snapshot()
                .status_text,
            "Status: Running elsewhere"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_pid_from_ss_output() {
        let sample =
            "LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:((\"voult-server\",pid=1234,fd=8))\n";
        assert_eq!(parse_pid_field(sample), Some(1234));
        assert_eq!(
            parse_pid_field("LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*"),
            None
        );
    }
}
