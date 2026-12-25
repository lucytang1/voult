//! App windows (DESIGN section 6 and plan 11.2): always a new process, so GNOME
//! focuses it. If it does not report focus within a second, a notification is
//! shown, and clicking it opens a fresh window with the activation token. The
//! same goes for a question an open app shows itself: it has to say within that
//! second that its window has focus.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use futures_util::StreamExt;
use logger::{Logger, Metadata, VoultContext, VoultLogger, metadata};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;
use tokio::sync::{mpsc, oneshot};
use zbus::message::Type;
use zbus::{Connection, MatchRule, Message, MessageStream, Variant};

use crate::engine::{Command, Window};

const LOG: VoultLogger = Logger::create(VoultContext::App);

const NOTIFY: &str = "org.freedesktop.Notifications";
const NOTIFY_PATH: &str = "/org/freedesktop/Notifications";
const FOCUS_WAIT: Duration = Duration::from_secs(1);

pub struct Windows {
    requests: mpsc::UnboundedSender<Request>,
}

#[derive(Clone, Copy)]
enum Request {
    Open(Window),
    /// An open app shows the pending question.
    AskInApp,
    /// A computer asks to join and the vault is locked.
    JoinWaiting,
    JoinGone,
    Seen,
    Gone,
}

impl Windows {
    /// Reports ended unlock and prompt windows to the engine.
    pub fn start(engine: mpsc::UnboundedSender<Command>) -> Self {
        let (requests, queue) = mpsc::unbounded_channel();
        tokio::spawn(manage(app_path(), engine, queue));
        Self { requests }
    }

    pub fn open(&self, window: Window) {
        let _ = self.requests.send(Request::Open(window));
    }

    /// A question that an open app shows by itself.
    pub fn ask_in_app(&self) {
        let _ = self.requests.send(Request::AskInApp);
    }

    /// Says that a computer wants to join. A click opens the unlock window.
    pub fn join_waiting(&self) {
        let _ = self.requests.send(Request::JoinWaiting);
    }

    /// It has given up.
    pub fn join_gone(&self) {
        let _ = self.requests.send(Request::JoinGone);
    }

    /// Its window has focus.
    pub fn prompt_seen(&self) {
        let _ = self.requests.send(Request::Seen);
    }

    /// Nothing is asked any more.
    pub fn prompt_gone(&self) {
        let _ = self.requests.send(Request::Gone);
    }
}

fn app_path() -> PathBuf {
    program("VOULT_APP", "voult-app")
}

/// The program `variable` names, else `name` next to this one.
fn program(variable: &str, name: &str) -> PathBuf {
    std::env::var_os(variable)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| Some(std::env::current_exe().ok()?.with_file_name(name)))
        .unwrap_or_else(|| name.into())
}

/// Starts the tray icon. It ends by itself when the daemon does, and only one
/// runs at a time. Voult works without it.
pub fn start_tray() {
    let path = program("VOULT_TRAY", "voult-tray");
    if !path.is_file() {
        LOG.debug("no tray program", Metadata::new());
        return;
    }
    let started = tokio::process::Command::new(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn();
    match started {
        // Waited for, so that it leaves no zombie behind.
        Ok(mut tray) => drop(tokio::spawn(async move { tray.wait().await })),
        Err(error) => LOG.warn(format!("cannot start the tray: {error}"), Metadata::new()),
    }
}

enum Report {
    Focused(u64),
    /// Not focused within [`FOCUS_WAIT`].
    Overdue(u64),
    Exited(u64),
    /// The app has not said that it shows question number `.0`.
    Unseen(u64),
}

/// A question an open app shows.
#[derive(Default)]
struct InApp {
    serial: u64,
    seen: bool,
    notification: Option<u32>,
}

struct Running {
    window: Window,
    focused: bool,
    overdue: bool,
    notification: Option<u32>,
    /// Ends this process without reporting it as closed.
    replace: Option<oneshot::Sender<()>>,
}

struct Manager {
    app: PathBuf,
    engine: mpsc::UnboundedSender<Command>,
    reports: mpsc::UnboundedSender<Report>,
    running: HashMap<u64, Running>,
    next: u64,
    bus: Option<Connection>,
    in_app: Option<InApp>,
    /// The notification about a computer that asks to join.
    joining: Option<u32>,
}

async fn manage(
    app: PathBuf,
    engine: mpsc::UnboundedSender<Command>,
    mut requests: mpsc::UnboundedReceiver<Request>,
) {
    let (reports, mut reported) = mpsc::unbounded_channel();
    // Only the connection that sent a notification hears its activation token,
    // so this one lives as long as the daemon.
    let bus = Connection::session().await.ok();
    let mut signals = None;
    if let Some(bus) = &bus {
        signals = notification_signals(bus).await.ok();
    }
    if signals.is_none() {
        LOG.warn(
            "no notification service; a window that is not focused stays quiet",
            Metadata::new(),
        );
    }
    let mut manager = Manager {
        app,
        engine,
        reports,
        running: HashMap::new(),
        next: 0,
        bus,
        in_app: None,
        joining: None,
    };
    let mut tokens: HashMap<u32, String> = HashMap::new();
    loop {
        tokio::select! {
            request = requests.recv() => match request {
                Some(request) => manager.request(request).await,
                None => return,
            },
            Some(report) = reported.recv() => manager.report(report).await,
            message = async {
                match &mut signals {
                    Some(signals) => signals.next().await,
                    None => std::future::pending().await,
                }
            } => match message {
                Some(Ok(message)) => manager.signal(&message, &mut tokens).await,
                Some(Err(_)) => {}
                None => signals = None,
            },
        }
    }
}

async fn notification_signals(bus: &Connection) -> zbus::Result<MessageStream> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(NOTIFY)
        .interface(NOTIFY)
        .build()?;
    MessageStream::for_match_rule(rule, bus, None).await
}

impl Manager {
    async fn request(&mut self, request: Request) {
        match request {
            Request::Open(window) => self.open(window).await,
            Request::AskInApp => {
                self.next += 1;
                let asked = self.in_app.get_or_insert_default();
                (asked.serial, asked.seen) = (self.next, false);
                let (reports, serial) = (self.reports.clone(), self.next);
                tokio::spawn(async move {
                    tokio::time::sleep(FOCUS_WAIT).await;
                    let _ = reports.send(Report::Unseen(serial));
                });
            }
            Request::JoinWaiting => {
                if let Some(old) = self.joining.take() {
                    self.withdraw(old).await;
                }
                let body = "A computer wants to join your vault. If that is you, click to unlock \
                            Voult. If not, ignore this.";
                self.joining = self.send_notification(body).await;
            }
            Request::JoinGone => {
                if let Some(notification) = self.joining.take() {
                    self.withdraw(notification).await;
                }
            }
            Request::Seen => {
                if let Some(asked) = &mut self.in_app {
                    asked.seen = true;
                    if let Some(notification) = asked.notification.take() {
                        self.withdraw(notification).await;
                    }
                }
            }
            Request::Gone => {
                if let Some(notification) = self.in_app.take().and_then(|a| a.notification) {
                    self.withdraw(notification).await;
                }
            }
        }
    }

    async fn open(&mut self, window: Window) {
        // Whatever opens here is about the join too, once unlocked.
        if window != Window::Main
            && let Some(notification) = self.joining.take()
        {
            self.withdraw(notification).await;
        }
        // One unlock or prompt window at a time; further requests wait for it.
        // The main window is left to the app to keep single.
        let existing = (window != Window::Main)
            .then(|| self.running.iter().find(|(_, r)| r.window == window))
            .flatten()
            .map(|(&id, r)| (id, !r.focused && r.overdue && r.notification.is_none()));
        match existing {
            // Its notification was dismissed and it is still hidden: remind.
            Some((id, true)) => self.notify(id).await,
            Some(_) => {}
            None => self.spawn(window, None),
        }
    }

    fn spawn(&mut self, window: Window, token: Option<OsString>) {
        let mut command = tokio::process::Command::new(&self.app);
        match window {
            Window::Unlock => command.arg("--unlock"),
            Window::Prompt => command.arg("--prompt"),
            Window::Main => &mut command,
        };
        command.stdin(Stdio::null()).stdout(Stdio::piped());
        command
            .env_remove("XDG_ACTIVATION_TOKEN")
            .env_remove("DESKTOP_STARTUP_ID");
        if let Some(token) = token {
            command
                .env("XDG_ACTIVATION_TOKEN", &token)
                .env("DESKTOP_STARTUP_ID", token);
        }
        match command.spawn() {
            Ok(child) => {
                self.next += 1;
                let (replace, replaced) = oneshot::channel();
                let running = Running {
                    window,
                    focused: false,
                    overdue: false,
                    notification: None,
                    replace: Some(replace),
                };
                self.running.insert(self.next, running);
                tokio::spawn(follow(child, self.next, self.reports.clone(), replaced));
                LOG.debug("window started", Metadata::new());
            }
            Err(error) => {
                LOG.error(
                    format!("cannot start the app: {error}"),
                    metadata! { "path" => self.app.display().to_string() },
                );
                // Otherwise the request waiting for this window never ends.
                self.closed(window);
            }
        }
    }

    fn closed(&self, window: Window) {
        if window != Window::Main {
            let _ = self.engine.send(Command::WindowClosed(window));
        }
    }

    async fn report(&mut self, report: Report) {
        match report {
            Report::Focused(id) => {
                let Some(running) = self.running.get_mut(&id) else {
                    return;
                };
                running.focused = true;
                if let Some(notification) = running.notification.take() {
                    self.withdraw(notification).await;
                }
            }
            Report::Overdue(id) => {
                let Some(running) = self.running.get_mut(&id) else {
                    return;
                };
                running.overdue = true;
                if !running.focused {
                    self.notify(id).await;
                }
            }
            Report::Exited(id) => {
                let Some(running) = self.running.remove(&id) else {
                    return;
                };
                if let Some(notification) = running.notification {
                    self.withdraw(notification).await;
                }
                self.closed(running.window);
            }
            Report::Unseen(serial) => {
                let due = |a: &InApp| a.serial == serial && !a.seen && a.notification.is_none();
                if self.in_app.as_ref().is_some_and(due) {
                    let sent = self.send_notification(body(Window::Prompt)).await;
                    if let Some(asked) = &mut self.in_app {
                        asked.notification = sent;
                    }
                }
            }
        }
    }

    async fn notify(&mut self, id: u64) {
        let Some(window) = self.running.get(&id).map(|r| r.window) else {
            return;
        };
        let sent = self.send_notification(body(window)).await;
        if let Some(running) = self.running.get_mut(&id) {
            running.notification = sent;
        }
    }

    async fn send_notification(&self, body: &str) -> Option<u32> {
        let bus = self.bus.as_ref()?;
        let hints: HashMap<&str, Variant<'_>> =
            HashMap::from([("desktop-entry", Variant::from("dev.voult.app"))]);
        bus.call_method(
            Some(NOTIFY),
            NOTIFY_PATH,
            Some(NOTIFY),
            "Notify",
            &(
                "Voult",
                0u32,
                "voult",
                "Voult is waiting",
                body,
                &["default", "Open"][..],
                hints,
                -1i32,
            ),
        )
        .await
        .and_then(|reply| reply.body().deserialize::<u32>())
        .inspect_err(|error| {
            LOG.warn(
                format!("cannot show a notification: {error}"),
                Metadata::new(),
            );
        })
        .ok()
    }

    async fn withdraw(&self, notification: u32) {
        if let Some(bus) = &self.bus {
            let _ = bus
                .call_method(
                    Some(NOTIFY),
                    NOTIFY_PATH,
                    Some(NOTIFY),
                    "CloseNotification",
                    &notification,
                )
                .await;
        }
    }

    async fn signal(&mut self, message: &Message, tokens: &mut HashMap<u32, String>) {
        let header = message.header();
        let Some(member) = header.member() else {
            return;
        };
        let body = message.body();
        match member.as_str() {
            "ActivationToken" => {
                if let Ok((notification, token)) = body.deserialize::<(u32, String)>()
                    && (self.of(notification).is_some()
                        || self.asked_by(notification)
                        || self.joining == Some(notification))
                {
                    tokens.insert(notification, token);
                }
            }
            "ActionInvoked" => {
                let Ok((notification, _)) = body.deserialize::<(u32, String)>() else {
                    return;
                };
                // An in-app question: a fresh window is the one GNOME will focus.
                if self.asked_by(notification) {
                    self.in_app = None;
                    self.withdraw(notification).await;
                    let token = tokens.remove(&notification).map(OsString::from);
                    self.spawn(Window::Prompt, token);
                    return;
                }
                if self.joining.take_if(|n| *n == notification).is_some() {
                    self.withdraw(notification).await;
                    let token = tokens.remove(&notification).map(OsString::from);
                    // If one is open already, the user has it.
                    if !self.running.values().any(|r| r.window == Window::Unlock) {
                        self.spawn(Window::Unlock, token);
                    }
                    return;
                }
                let Some(id) = self.of(notification) else {
                    return;
                };
                let Some(mut running) = self.running.remove(&id) else {
                    return;
                };
                if let Some(replace) = running.replace.take() {
                    let _ = replace.send(());
                }
                self.withdraw(notification).await;
                self.spawn(
                    running.window,
                    tokens.remove(&notification).map(OsString::from),
                );
            }
            "NotificationClosed" => {
                let Ok((notification, _)) = body.deserialize::<(u32, u32)>() else {
                    return;
                };
                self.joining.take_if(|n| *n == notification);
                if self.asked_by(notification)
                    && let Some(asked) = &mut self.in_app
                {
                    asked.notification = None;
                }
                if let Some(running) = self
                    .of(notification)
                    .and_then(|id| self.running.get_mut(&id))
                {
                    running.notification = None;
                }
                tokens.remove(&notification);
            }
            _ => {}
        }
    }

    fn asked_by(&self, notification: u32) -> bool {
        matches!(&self.in_app, Some(a) if a.notification == Some(notification))
    }

    fn of(&self, notification: u32) -> Option<u64> {
        self.running
            .iter()
            .find(|(_, r)| r.notification == Some(notification))
            .map(|(&id, _)| id)
    }
}

fn body(window: Window) -> &'static str {
    match window {
        Window::Unlock => "Click to unlock Voult.",
        Window::Prompt => "Voult has a question for you.",
        Window::Main => "Click to open Voult.",
    }
}

/// Watches one window process until it ends or is replaced.
async fn follow(
    mut child: Child,
    id: u64,
    reports: mpsc::UnboundedSender<Report>,
    mut replaced: oneshot::Receiver<()>,
) {
    // Read to the end: a closed pipe would make the app fail when it prints.
    if let Some(stdout) = child.stdout.take() {
        let reports = reports.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).split(b'\n');
            while let Ok(Some(line)) = lines.next_segment().await {
                if line == b"focused" {
                    let _ = reports.send(Report::Focused(id));
                }
            }
        });
    }
    let deadline = tokio::time::sleep(FOCUS_WAIT);
    tokio::pin!(deadline);
    let mut overdue = false;
    loop {
        tokio::select! {
            _ = child.wait() => {
                let _ = reports.send(Report::Exited(id));
                return;
            }
            Ok(()) = &mut replaced => {
                let _ = child.kill().await;
                return;
            }
            () = &mut deadline, if !overdue => {
                overdue = true;
                let _ = reports.send(Report::Overdue(id));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn script(dir: &std::path::Path, body: &str) -> PathBuf {
        let path = dir.join("app");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    async fn closed(commands: &mut mpsc::UnboundedReceiver<Command>) -> Window {
        match tokio::time::timeout(Duration::from_secs(10), commands.recv()).await {
            Ok(Some(Command::WindowClosed(window))) => window,
            _ => panic!("no window was reported closed"),
        }
    }

    /// Runs the manager without a session bus.
    fn run(
        app: PathBuf,
    ) -> (
        mpsc::UnboundedSender<Request>,
        mpsc::UnboundedReceiver<Command>,
    ) {
        let (engine, commands) = mpsc::unbounded_channel();
        let (requests, mut queue) = mpsc::unbounded_channel();
        let (reports, mut reported) = mpsc::unbounded_channel();
        let mut manager = Manager {
            app,
            engine,
            reports,
            running: HashMap::new(),
            next: 0,
            bus: None,
            in_app: None,
            joining: None,
        };
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(request) = queue.recv() => manager.request(request).await,
                    Some(report) = reported.recv() => manager.report(report).await,
                }
            }
        });
        (requests, commands)
    }

    #[tokio::test]
    async fn one_unlock_window_at_a_time_and_its_end_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let app = script(
            dir.path(),
            &format!("echo \"$@\" >>{}; echo focused; sleep 0.3", log.display()),
        );
        let (requests, mut commands) = run(app);
        requests.send(Request::Open(Window::Unlock)).unwrap();
        requests.send(Request::Open(Window::Unlock)).unwrap();
        assert_eq!(closed(&mut commands).await, Window::Unlock);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "--unlock\n");
        requests.send(Request::Open(Window::Prompt)).unwrap();
        assert_eq!(closed(&mut commands).await, Window::Prompt);
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "--unlock\n--prompt\n"
        );
    }

    #[tokio::test]
    async fn a_missing_app_does_not_leave_requests_waiting() {
        let (requests, mut commands) = run("/nonexistent/voult-app".into());
        requests.send(Request::Open(Window::Unlock)).unwrap();
        assert_eq!(closed(&mut commands).await, Window::Unlock);
    }
}
