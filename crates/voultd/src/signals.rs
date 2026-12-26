//! What locks the vault without being asked (DESIGN section 5): sleep, the
//! screen lock and idle time. Each source is independent; a missing one is
//! logged once and the others carry on. Bus addresses come from the usual
//! environment variables.

use std::time::{Duration, Instant};

use futures_util::StreamExt;
use logger::{Logger, Metadata, VoultContext, VoultLogger, metadata};
use tokio::sync::{mpsc, oneshot, watch};
use zbus::message::Type;
use zbus::{Connection, MatchRule, Message, MessageStream, OwnedFd, OwnedObjectPath, OwnedVariant};

use crate::engine::{Command, Handle, LockReason};

mod wayland;

const LOG: VoultLogger = Logger::create(VoultContext::Lock);

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const DBUS: &str = "org.freedesktop.DBus";
const MUTTER: &str = "org.gnome.Mutter.IdleMonitor";
const MUTTER_PATH: &str = "/org/gnome/Mutter/IdleMonitor/Core";

/// `limit` is the idle limit in minutes, `activity` the last request that shows
/// the user is there (used only without a system idle source).
pub fn start(
    handle: Handle,
    limit: watch::Receiver<Option<u32>>,
    activity: watch::Receiver<Instant>,
) {
    let logind_handle = handle.clone();
    tokio::spawn(async move {
        if let Err(error) = logind(&logind_handle).await {
            LOG.warn(
                format!("cannot watch for sleep and session lock: {error}"),
                Metadata::new(),
            );
        }
    });
    let saver_handle = handle.clone();
    tokio::spawn(async move {
        if let Err(error) = screen_saver(&saver_handle).await {
            LOG.warn(
                format!("cannot watch the screen saver: {error}"),
                Metadata::new(),
            );
        }
    });
    tokio::spawn(idle(Idle::new(handle, limit), activity));
}

/// Asks the engine to lock and waits until the keys are gone.
async fn lock(commands: &mpsc::UnboundedSender<Command>, reason: LockReason) {
    let (done, locked) = oneshot::channel();
    if commands.send(Command::Lock { reason, done }).is_err() || locked.await.is_err() {
        LOG.error("the engine did not confirm a lock", Metadata::new());
    }
}

async fn signals(
    conn: &Connection,
    sender: &str,
    interface: Option<&str>,
) -> zbus::Result<MessageStream> {
    let mut rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(sender.to_owned());
    if let Some(interface) = interface {
        rule = rule.interface(interface.to_owned());
    }
    MessageStream::for_match_rule(rule.build()?, conn, std::num::NonZeroUsize::new(256)).await
}

/// `(interface, member, path)` of a signal.
fn describe(message: &Message) -> (String, String, String) {
    let header = message.header();
    let text = |v: Option<String>| v.unwrap_or_default();
    (
        text(header.interface().map(ToString::to_string)),
        text(header.member().map(ToString::to_string)),
        text(header.path().map(ToString::to_string)),
    )
}

async fn sleep_inhibitor(conn: &Connection) -> Option<OwnedFd> {
    let taken = conn
        .call_method(
            Some(LOGIND),
            LOGIND_PATH,
            Some(MANAGER),
            "Inhibit",
            &("sleep", "Voult", "Lock the vault before sleeping", "delay"),
        )
        .await
        .and_then(|reply| reply.body().deserialize::<OwnedFd>());
    match taken {
        Ok(fd) => Some(fd),
        Err(error) => {
            LOG.warn(
                format!("cannot delay sleep; the lock may run after waking: {error}"),
                Metadata::new(),
            );
            None
        }
    }
}

/// The login sessions whose lock is ours: the one we were started in, and the
/// one that owns the display. A user service is inside none, and one started
/// from a terminal over SSH is not inside the desktop's.
async fn find_sessions(conn: &Connection) -> Vec<OwnedObjectPath> {
    let manager = |method: &'static str, id: u32| async move {
        conn.call_method(Some(LOGIND), LOGIND_PATH, Some(MANAGER), method, &id)
            .await
            .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>())
    };
    let own = manager("GetSessionByPID", std::process::id()).await.ok();
    let display = async {
        let user = manager("GetUser", rustix::process::getuid().as_raw())
            .await
            .ok()?;
        let reply = conn
            .call_method(
                Some(LOGIND),
                &user,
                Some(PROPERTIES),
                "Get",
                &("org.freedesktop.login1.User", "Display"),
            )
            .await
            .ok()?;
        let value = reply.body().deserialize::<OwnedVariant>().ok()?;
        let (id, path) = <(String, OwnedObjectPath)>::try_from(value).ok()?;
        (!id.is_empty()).then_some(path)
    };
    own.into_iter().chain(display.await).collect()
}

/// The unique name that owns `name` now.
async fn owner_of(conn: &Connection, name: &str) -> Option<String> {
    conn.call_method(
        Some(DBUS),
        "/org/freedesktop/DBus",
        Some(DBUS),
        "GetNameOwner",
        &name,
    )
    .await
    .and_then(|reply| reply.body().deserialize::<String>())
    .ok()
}

async fn logind(handle: &Handle) -> zbus::Result<()> {
    let listening = Connection::system().await?;
    // Calls have a connection of their own: a full signal queue stops zbus
    // reading, and a reply behind it would never arrive.
    let conn = Connection::system().await?;
    // Subscribe first, so nothing falls between asking and listening.
    let mut restarts = owner_changes(&listening, LOGIND).await?;
    let mut stream = signals(&listening, LOGIND, None).await?;
    let mut inhibitor = sleep_inhibitor(&conn).await;
    let mut owner = owner_of(&conn, LOGIND).await;
    let mut sessions = find_sessions(&conn).await;
    if sessions.is_empty() {
        LOG.warn(
            "no login session found; session lock is not watched",
            Metadata::new(),
        );
    }
    loop {
        let message = tokio::select! {
            // In order: a new logind is known before its signals are read.
            biased;
            Some(_) = restarts.next() => {
                owner = owner_of(&conn, LOGIND).await;
                continue;
            }
            message = stream.next() => match message {
                Some(Ok(message)) => message,
                Some(Err(_)) => continue,
                None => break,
            },
        };
        // Any user of the system bus can send a signal straight to us, and
        // zbus does not check the sender against a well-known name.
        if message.header().sender().map(|s| s.as_str()) != owner.as_deref() {
            continue;
        }
        let (interface, member, path) = describe(&message);
        let ours = sessions.iter().any(|s| s.as_str() == path);
        match (interface.as_str(), member.as_str()) {
            (MANAGER, "PrepareForSleep") => match message.body().deserialize::<bool>() {
                Ok(true) => {
                    LOG.log("locking before sleep", Metadata::new());
                    lock(&handle.commands, LockReason::Sleep).await;
                    // Closing it lets the machine sleep.
                    drop(inhibitor.take());
                }
                Ok(false) if inhibitor.is_none() => {
                    LOG.debug("awake again", Metadata::new());
                    inhibitor = sleep_inhibitor(&conn).await;
                }
                _ => {}
            },
            (MANAGER, "SessionNew" | "SessionRemoved") => sessions = find_sessions(&conn).await,
            (SESSION, "Lock") if ours => {
                LOG.log("locking with the session", Metadata::new());
                lock(&handle.commands, LockReason::ScreenLock).await;
            }
            (PROPERTIES, "PropertiesChanged") if ours => {
                type Changed = (
                    String,
                    std::collections::HashMap<String, OwnedVariant>,
                    Vec<String>,
                );
                let Ok((of, changed, _)) = message.body().deserialize::<Changed>() else {
                    continue;
                };
                let hinted = changed
                    .get("LockedHint")
                    .and_then(|v| bool::try_from(v).ok());
                if of == SESSION && hinted == Some(true) {
                    LOG.log("locking with the session", Metadata::new());
                    lock(&handle.commands, LockReason::ScreenLock).await;
                }
            }
            _ => {}
        }
    }
    Err(zbus::Error::Failure(
        "the system bus connection ended".to_owned(),
    ))
}

/// No sender is asked for: GNOME's shell sends this itself, and the service
/// that owns `org.gnome.ScreenSaver` only repeats it once something has started
/// it. Anyone on the session bus can fake it, which only locks the vault.
async fn screen_saver(handle: &Handle) -> zbus::Result<()> {
    const NAME: &str = "org.gnome.ScreenSaver";
    let conn = Connection::session().await?;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(NAME)
        .path("/org/gnome/ScreenSaver")
        .member("ActiveChanged")
        .build()?;
    let mut stream = MessageStream::for_match_rule(rule, &conn, None).await?;
    while let Some(message) = stream.next().await {
        let Ok(message) = message else { continue };
        if message.body().deserialize::<bool>().unwrap_or(false) {
            LOG.log("locking with the screen", Metadata::new());
            lock(&handle.commands, LockReason::ScreenLock).await;
        }
    }
    Err(zbus::Error::Failure(
        "the session bus connection ended".to_owned(),
    ))
}

/// The idle limit, and what every idle source needs.
struct Idle {
    handle: Handle,
    limit: watch::Receiver<Option<u32>>,
}

impl Idle {
    fn new(handle: Handle, limit: watch::Receiver<Option<u32>>) -> Self {
        Self { handle, limit }
    }

    fn timeout(&mut self) -> Option<Duration> {
        let minutes = (*self.limit.borrow_and_update())?;
        // Tests cannot wait for minutes.
        let seconds = cfg!(debug_assertions)
            .then(|| {
                std::env::var("VOULT_IDLE_SECONDS")
                    .ok()?
                    .parse::<u64>()
                    .ok()
            })
            .flatten();
        Some(Duration::from_secs(
            seconds.unwrap_or(u64::from(minutes.max(1)) * 60),
        ))
    }

    /// Waits until the watch must be set up again. The engine sends the limit
    /// when it changes and at every unlock (a watch that fired stays quiet).
    async fn changed(&mut self) {
        if self.limit.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    async fn fire(&self) {
        LOG.log("locking after being idle", Metadata::new());
        lock(&self.handle.commands, LockReason::Idle).await;
    }
}

/// Mutter on GNOME, `ext-idle-notify-v1` elsewhere, otherwise our own clock.
async fn idle(mut idle: Idle, activity: watch::Receiver<Instant>) {
    let conn = match Connection::session().await {
        Ok(conn) => Some(conn),
        Err(error) => {
            LOG.warn(format!("no session bus: {error}"), Metadata::new());
            None
        }
    };
    loop {
        if let Some(conn) = &conn
            && has_owner(conn, MUTTER).await
        {
            LOG.log("idle time comes from Mutter", Metadata::new());
            if let Err(error) = mutter(&mut idle, conn).await {
                LOG.warn(
                    format!("lost Mutter's idle monitor: {error}"),
                    Metadata::new(),
                );
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            continue;
        }
        if let Some(wayland) = wayland::IdleNotify::connect() {
            LOG.log("idle time comes from the compositor", Metadata::new());
            wayland.run(&mut idle).await;
            LOG.warn("lost the compositor's idle notifications", Metadata::new());
        } else {
            LOG.warn(
                "no system idle time; counting from the last use of Voult",
                Metadata::new(),
            );
        }
        // Ends only if Mutter appears, for a daemon that started before the shell.
        by_activity(&mut idle, activity.clone(), conn.as_ref()).await;
    }
}

async fn has_owner(conn: &Connection, name: &str) -> bool {
    conn.call_method(
        Some(DBUS),
        "/org/freedesktop/DBus",
        Some(DBUS),
        "NameHasOwner",
        &name,
    )
    .await
    .and_then(|reply| reply.body().deserialize::<bool>())
    .unwrap_or(false)
}

/// `NameOwnerChanged` of `name`.
async fn owner_changes(conn: &Connection, name: &str) -> zbus::Result<MessageStream> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(DBUS)
        .interface(DBUS)
        .member("NameOwnerChanged")
        .arg(0, name.to_owned())
        .build()?;
    MessageStream::for_match_rule(rule, conn, None).await
}

async fn add_watch(conn: &Connection, limit: Option<Duration>) -> zbus::Result<Option<u32>> {
    let Some(limit) = limit else { return Ok(None) };
    let millis = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX);
    let reply = conn
        .call_method(
            Some(MUTTER),
            MUTTER_PATH,
            Some(MUTTER),
            "AddIdleWatch",
            &millis,
        )
        .await?;
    reply.body().deserialize::<u32>().map(Some)
}

async fn mutter(idle: &mut Idle, conn: &Connection) -> zbus::Result<()> {
    let mut fired = signals(conn, MUTTER, Some(MUTTER)).await?;
    let mut owner = owner_changes(conn, MUTTER).await?;
    let mut watch = add_watch(conn, idle.timeout()).await?;
    loop {
        tokio::select! {
            message = fired.next() => {
                let Some(Ok(message)) = message else { return Err(zbus::Error::InvalidReply) };
                let (_, member, _) = describe(&message);
                if member == "WatchFired" && message.body().deserialize::<u32>().ok() == watch {
                    idle.fire().await;
                }
            }
            () = idle.changed() => {
                if let Some(old) = watch.take() {
                    let _ = conn.call_method(Some(MUTTER), MUTTER_PATH, Some(MUTTER), "RemoveWatch", &old).await;
                }
                watch = add_watch(conn, idle.timeout()).await?;
                LOG.debug("idle watch set", metadata! { "on" => watch.is_some() });
            }
            // The shell restarted: its watches are gone.
            _ = owner.next() => return Ok(()),
        }
    }
}

async fn by_activity(
    idle: &mut Idle,
    mut activity: watch::Receiver<Instant>,
    conn: Option<&Connection>,
) {
    let mut owner = match conn {
        Some(conn) => owner_changes(conn, MUTTER).await.ok(),
        None => None,
    };
    // It may have appeared before we started to listen.
    if let Some(conn) = conn
        && has_owner(conn, MUTTER).await
    {
        return;
    }
    let mut fired = false;
    // Unlocking counts as use, whoever asked for it.
    let mut since = *activity.borrow();
    loop {
        let limit = idle.timeout().filter(|_| !fired);
        let deadline = limit.map(|limit| tokio::time::Instant::from_std(since + limit));
        tokio::select! {
            () = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                idle.fire().await;
                fired = true;
            }
            Ok(()) = activity.changed() => {
                since = *activity.borrow_and_update();
                fired = false;
            }
            () = idle.changed() => {
                // A new limit counts from the last use; a fresh unlock is a use.
                since = if fired { Instant::now() } else { since };
                fired = false;
            }
            Some(_) = async {
                match &mut owner {
                    Some(owner) => owner.next().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(conn) = conn && has_owner(conn, MUTTER).await {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command as Process, Stdio};

    use super::*;

    /// A bus of this test's own, never the desktop's.
    struct Bus(Child, String);

    impl Bus {
        fn start() -> Self {
            let mut child = Process::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("dbus-daemon is needed");
            let mut address = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut address)
                .unwrap();
            Self(child, address.trim().to_owned())
        }

        async fn connect(&self) -> Connection {
            zbus::connection::Builder::address(self.1.as_str())
                .build()
                .await
                .unwrap()
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Mutter can appear between the look for it and the wait for it.
    #[tokio::test]
    async fn mutter_that_appeared_meanwhile_is_not_missed() {
        let bus = Bus::start();
        let shell = bus.connect().await;
        shell.request_name(MUTTER).await.unwrap();
        let conn = bus.connect().await;
        let (commands, _queue) = mpsc::unbounded_channel();
        let (events, _) = tokio::sync::broadcast::channel(1);
        let (_limit, limit) = watch::channel(None);
        let (_activity, activity) = watch::channel(Instant::now());
        let mut idle = Idle::new(Handle { commands, events }, limit);
        tokio::time::timeout(
            Duration::from_secs(5),
            by_activity(&mut idle, activity, Some(&conn)),
        )
        .await
        .expect("still counting by itself although Mutter is there");
    }
}
