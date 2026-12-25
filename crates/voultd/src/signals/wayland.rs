//! `ext-idle-notify-v1`, for desktops without Mutter.

use std::time::Duration;

use logger::Metadata;
use tokio::sync::mpsc;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry::WlRegistry, wl_seat::WlSeat};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};
use wayland_protocols::ext::idle_notify::v1::client::ext_idle_notification_v1::{
    Event, ExtIdleNotificationV1,
};
use wayland_protocols::ext::idle_notify::v1::client::ext_idle_notifier_v1::ExtIdleNotifierV1;

use super::{Idle, LOG};

struct State {
    idled: mpsc::UnboundedSender<()>,
}

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

wayland_client::delegate_noop!(State: ignore WlSeat);
wayland_client::delegate_noop!(State: ExtIdleNotifierV1);

impl Dispatch<ExtIdleNotificationV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ExtIdleNotificationV1,
        event: Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if matches!(event, Event::Idled) {
            let _ = state.idled.send(());
        }
    }
}

pub(super) struct IdleNotify {
    conn: Connection,
    queue: QueueHandle<State>,
    notifier: ExtIdleNotifierV1,
    seat: WlSeat,
    idled: mpsc::UnboundedReceiver<()>,
    events: Option<(EventQueue<State>, State)>,
}

impl IdleNotify {
    /// `None` without a Wayland display or without the protocol.
    pub(super) fn connect() -> Option<Self> {
        let conn = Connection::connect_to_env().ok()?;
        let (globals, events) = registry_queue_init::<State>(&conn).ok()?;
        let queue = events.handle();
        let notifier: ExtIdleNotifierV1 = globals.bind(&queue, 1..=2, ()).ok()?;
        let seat: WlSeat = globals.bind(&queue, 1..=1, ()).ok()?;
        let (idled_tx, idled) = mpsc::unbounded_channel();
        Some(Self {
            conn,
            queue,
            notifier,
            seat,
            idled,
            events: Some((events, State { idled: idled_tx })),
        })
    }

    fn watch(&self, limit: Option<Duration>) -> Option<ExtIdleNotificationV1> {
        let millis = u32::try_from(limit?.as_millis()).unwrap_or(u32::MAX);
        // Version 2 can ignore idle inhibitors: a playing video must not keep
        // the vault open.
        Some(if self.notifier.version() >= 2 {
            self.notifier
                .get_input_idle_notification(millis, &self.seat, &self.queue, ())
        } else {
            self.notifier
                .get_idle_notification(millis, &self.seat, &self.queue, ())
        })
    }

    /// Returns when the compositor goes away.
    pub(super) async fn run(mut self, idle: &mut Idle) {
        let Some((mut events, mut state)) = self.events.take() else {
            return;
        };
        let reader = std::thread::Builder::new()
            .name("idle-notify".to_owned())
            .spawn(
                move || {
                    while events.blocking_dispatch(&mut state).is_ok() {}
                },
            );
        if let Err(error) = reader {
            LOG.warn(
                format!("cannot start the idle thread: {error}"),
                Metadata::new(),
            );
            return;
        }
        let mut watch = self.watch(idle.timeout());
        loop {
            if self.conn.flush().is_err() {
                return;
            }
            tokio::select! {
                idled = self.idled.recv() => match idled {
                    Some(()) => idle.fire().await,
                    None => return,
                },
                () = idle.changed() => {
                    if let Some(old) = watch.take() {
                        old.destroy();
                    }
                    watch = self.watch(idle.timeout());
                }
            }
        }
    }
}
