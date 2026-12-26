//! `ext-data-control-v1`: lets a program without a window read and set the
//! clipboard. Mutter does not offer it.

use std::collections::HashMap;
use std::io::Read;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use wayland_client::backend::ObjectId;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry::WlRegistry, wl_seat::WlSeat};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, event_created_child};
use wayland_protocols::ext::data_control::v1::client::ext_data_control_device_v1::{
    self as device, ExtDataControlDeviceV1,
};
use wayland_protocols::ext::data_control::v1::client::ext_data_control_manager_v1::ExtDataControlManagerV1;
use wayland_protocols::ext::data_control::v1::client::ext_data_control_offer_v1::{
    self as offer, ExtDataControlOfferV1,
};
use wayland_protocols::ext::data_control::v1::client::ext_data_control_source_v1::{
    self as source, ExtDataControlSourceV1,
};
use zeroize::Zeroizing;

use super::{TEXT_TYPES, matches};

const WAIT: Duration = Duration::from_secs(2);
const MAX_TEXT: usize = 1024 * 1024;

fn said<E: std::fmt::Display>(error: E) -> String {
    format!("Wayland: {error}")
}

#[derive(Default)]
struct State {
    /// Mime types of each offer not yet replaced.
    offers: HashMap<ObjectId, Vec<String>>,
    selection: Option<ExtDataControlOfferV1>,
    replaced: bool,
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
wayland_client::delegate_noop!(State: ExtDataControlManagerV1);

impl Dispatch<ExtDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ExtDataControlDeviceV1,
        event: device::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            device::Event::Selection { id } => state.selection = id,
            device::Event::Finished => state.replaced = true,
            _ => {}
        }
    }

    event_created_child!(State, ExtDataControlDeviceV1, [
        device::EVT_DATA_OFFER_OPCODE => (ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ExtDataControlOfferV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &ExtDataControlOfferV1,
        event: offer::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let offer::Event::Offer { mime_type } = event {
            state.offers.entry(proxy.id()).or_default().push(mime_type);
        }
    }
}

impl Dispatch<ExtDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ExtDataControlSourceV1,
        event: source::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            // Closing the pipe unwritten is the empty text.
            source::Event::Send { fd, .. } => drop(fd),
            source::Event::Cancelled => state.replaced = true,
            _ => {}
        }
    }
}

/// Reads a pipe to its end, giving up after [`WAIT`].
fn read_pipe(mut pipe: std::io::PipeReader) -> Result<Zeroizing<Vec<u8>>, String> {
    rustix::fs::fcntl_setfl(&pipe, rustix::fs::OFlags::NONBLOCK).map_err(said)?;
    let mut all = Zeroizing::new(Vec::new());
    let mut piece = Zeroizing::new([0; 4096]);
    let end = Instant::now() + WAIT;
    loop {
        match pipe.read(&mut piece[..]) {
            Ok(0) => return Ok(all),
            Ok(n) => all.extend_from_slice(&piece[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(said(e)),
        }
        if Instant::now() > end || all.len() > MAX_TEXT {
            return Err("Wayland: the clipboard owner did not finish".to_owned());
        }
    }
}

/// `Ok(None)` when the compositor does not offer the protocol.
pub(super) fn clear(sha256: &[u8; 32]) -> Result<Option<bool>, String> {
    let Ok(conn) = Connection::connect_to_env() else {
        return Ok(None);
    };
    let (globals, mut queue) = registry_queue_init::<State>(&conn).map_err(said)?;
    let qh = queue.handle();
    let Ok(manager) = globals.bind::<ExtDataControlManagerV1, _, _>(&qh, 1..=1, ()) else {
        return Ok(None);
    };
    let seat: WlSeat = globals.bind(&qh, 1..=1, ()).map_err(said)?;
    let device = manager.get_data_device(&seat, &qh, ());
    let mut state = State::default();
    queue.roundtrip(&mut state).map_err(said)?;

    let Some(selection) = state.selection.clone() else {
        return Ok(Some(false));
    };
    let offered = state
        .offers
        .get(&selection.id())
        .map(Vec::as_slice)
        .unwrap_or_default();
    let Some(mime) = TEXT_TYPES.iter().find(|t| offered.iter().any(|o| o == *t)) else {
        return Ok(Some(false));
    };
    let (reader, writer) = std::io::pipe().map_err(said)?;
    selection.receive((*mime).to_owned(), writer.as_fd());
    conn.flush().map_err(said)?;
    drop(writer);
    if !matches(&read_pipe(reader)?, sha256) {
        return Ok(Some(false));
    }

    let source = manager.create_data_source(&qh, ());
    for mime in TEXT_TYPES {
        source.offer(mime.to_owned());
    }
    device.set_selection(Some(&source));
    queue.roundtrip(&mut state).map_err(said)?;
    std::thread::Builder::new()
        .name("clipboard-empty".to_owned())
        .spawn(move || while !state.replaced && queue.blocking_dispatch(&mut state).is_ok() {})
        .map_err(said)?;
    Ok(Some(true))
}
