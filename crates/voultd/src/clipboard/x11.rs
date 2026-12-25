//! The X11 `CLIPBOARD` selection.

use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ConnectionExt, CreateWindowAux, EventMask, PropMode, Property,
    SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, SelectionRequestEvent, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{COPY_DEPTH_FROM_PARENT, COPY_FROM_PARENT, CURRENT_TIME, NONE};
use zeroize::Zeroizing;

use super::{TEXT_TYPES, matches};

/// An owner that does not answer is given up on.
const WAIT: Duration = Duration::from_secs(2);
/// More than any secret, so a long transfer is not one.
const MAX_TEXT: usize = 1024 * 1024;

type Result<T> = std::result::Result<T, String>;

fn said<E: std::fmt::Display>(error: E) -> String {
    format!("X11: {error}")
}

struct Display {
    conn: RustConnection,
    window: Window,
    clipboard: Atom,
    targets: Atom,
    incr: Atom,
    /// Property the clipboard is read into, and touched to learn the time.
    property: Atom,
    text_types: Vec<Atom>,
}

impl Display {
    fn open() -> Result<Self> {
        let (conn, screen) = x11rb::connect(None).map_err(said)?;
        let atom = |name: &str| -> Result<Atom> {
            Ok(conn
                .intern_atom(false, name.as_bytes())
                .map_err(said)?
                .reply()
                .map_err(said)?
                .atom)
        };
        let (clipboard, targets, incr, property) = (
            atom("CLIPBOARD")?,
            atom("TARGETS")?,
            atom("INCR")?,
            atom("VOULT_CLIPBOARD")?,
        );
        let text_types = TEXT_TYPES
            .iter()
            .map(|name| atom(name))
            .collect::<Result<Vec<_>>>()?;
        let window = conn.generate_id().map_err(said)?;
        conn.create_window(
            COPY_DEPTH_FROM_PARENT,
            window,
            conn.setup().roots.get(screen).ok_or("X11: no screen")?.root,
            0,
            0,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            COPY_FROM_PARENT,
            &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
        )
        .map_err(said)?
        .check()
        .map_err(said)?;
        Ok(Self {
            conn,
            window,
            clipboard,
            targets,
            incr,
            property,
            text_types,
        })
    }

    /// The next event `wanted` accepts.
    fn wait<T>(&self, mut wanted: impl FnMut(&Event) -> Option<T>) -> Result<T> {
        self.conn.flush().map_err(said)?;
        let end = Instant::now() + WAIT;
        loop {
            while let Some(event) = self.conn.poll_for_event().map_err(said)? {
                if let Some(found) = wanted(&event) {
                    return Ok(found);
                }
            }
            if Instant::now() > end {
                return Err("X11: the clipboard owner did not answer".to_owned());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn take_property(&self) -> Result<(Atom, Zeroizing<Vec<u8>>)> {
        let reply = self
            .conn
            .get_property(
                true,
                self.window,
                self.property,
                AtomEnum::ANY,
                0,
                (MAX_TEXT / 4) as u32,
            )
            .map_err(said)?
            .reply()
            .map_err(said)?;
        Ok((reply.type_, Zeroizing::new(reply.value)))
    }

    /// The clipboard as `target`; `None` if the owner cannot give that.
    fn read(&self, target: Atom) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.conn
            .convert_selection(
                self.window,
                self.clipboard,
                target,
                self.property,
                CURRENT_TIME,
            )
            .map_err(said)?;
        let property = self.wait(|event| match event {
            Event::SelectionNotify(e) if e.requestor == self.window && e.target == target => {
                Some(e.property)
            }
            _ => None,
        })?;
        if property == NONE {
            return Ok(None);
        }
        let (kind, value) = self.take_property()?;
        if kind != self.incr {
            return Ok(Some(value));
        }
        // Sent in pieces: each arrives after we delete the one before, and an
        // empty one ends it.
        let mut all = Zeroizing::new(Vec::new());
        loop {
            self.wait(|event| match event {
                Event::PropertyNotify(e)
                    if e.atom == self.property && e.state == Property::NEW_VALUE =>
                {
                    Some(())
                }
                _ => None,
            })?;
            let (_, piece) = self.take_property()?;
            if piece.is_empty() {
                return Ok(Some(all));
            }
            all.extend_from_slice(&piece);
            if all.len() > MAX_TEXT {
                return Ok(None);
            }
        }
    }

    /// Becomes the owner, with a real server time as ICCCM asks.
    fn claim(&self) -> Result<()> {
        self.conn
            .change_property8(
                PropMode::APPEND,
                self.window,
                self.property,
                AtomEnum::STRING,
                &[],
            )
            .map_err(said)?;
        let time = self.wait(|event| match event {
            Event::PropertyNotify(e) if e.window == self.window => Some(e.time),
            _ => None,
        })?;
        self.conn
            .set_selection_owner(self.window, self.clipboard, time)
            .map_err(said)?;
        let owner = self
            .conn
            .get_selection_owner(self.clipboard)
            .map_err(said)?
            .reply()
            .map_err(said)?
            .owner;
        (owner == self.window)
            .then_some(())
            .ok_or_else(|| "X11: could not take the clipboard".to_owned())
    }

    /// Answers with empty text until something else is copied.
    fn serve_empty(&self) {
        loop {
            if self.conn.flush().is_err() {
                return;
            }
            match self.conn.wait_for_event() {
                Ok(Event::SelectionRequest(request)) => {
                    if self.answer(&request).is_err() {
                        return;
                    }
                }
                Ok(Event::SelectionClear(_)) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    fn answer(&self, request: &SelectionRequestEvent) -> Result<()> {
        // Old clients name no property and expect the target's name.
        let property = if request.property == NONE {
            request.target
        } else {
            request.property
        };
        let given = if request.target == self.targets {
            let mut offered = vec![self.targets];
            offered.extend(&self.text_types);
            self.conn
                .change_property32(
                    PropMode::REPLACE,
                    request.requestor,
                    property,
                    AtomEnum::ATOM,
                    &offered,
                )
                .map_err(said)?;
            property
        } else if self.text_types.contains(&request.target) {
            self.conn
                .change_property8(
                    PropMode::REPLACE,
                    request.requestor,
                    property,
                    request.target,
                    &[],
                )
                .map_err(said)?;
            property
        } else {
            NONE
        };
        let notify = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property: given,
        };
        self.conn
            .send_event(false, request.requestor, EventMask::NO_EVENT, notify)
            .map_err(said)?;
        Ok(())
    }
}

pub(super) fn clear(sha256: &[u8; 32]) -> Result<bool> {
    let display = Display::open()?;
    let owner = display
        .conn
        .get_selection_owner(display.clipboard)
        .map_err(said)?
        .reply()
        .map_err(said)?
        .owner;
    if owner == NONE {
        return Ok(false);
    }
    // The first text type the owner gives.
    let mut held = None;
    for &target in &display.text_types {
        held = display.read(target)?;
        if held.is_some() {
            break;
        }
    }
    if !held.is_some_and(|text| matches(&text, sha256)) {
        return Ok(false);
    }
    display.claim()?;
    std::thread::Builder::new()
        .name("clipboard-empty".to_owned())
        .spawn(move || display.serve_empty())
        .map_err(said)?;
    Ok(true)
}
