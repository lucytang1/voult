//! The computers in the vault: rename, remove, add.

mod removed;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::tooltip::Tooltip;
use voult_core::{ItemId, PrincipalId};
use voult_proto::Event;
use voult_proto::app::{Device, Reply, Request};

use super::common::{Follow, Opened, actions, muted, section, warning};
use crate::daemon;
use crate::theme::{self, color};
use crate::ui::{self, DialogFocus};

/// Show this login among the items.
pub enum DevicesEvent {
    Show(ItemId),
}

/// Seconds for which other computers can still find this one.
fn joinable(cx: &App) -> Option<u64> {
    let session = daemon::session(cx);
    let until = session.read(cx).status.as_ref()?.sync.joinable_until_ms?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let left = u128::from(until).checked_sub(now.as_millis())?;
    Some(u64::try_from(left.div_ceil(1000)).unwrap_or(u64::MAX))
}

enum Dialog {
    Rename {
        focus: DialogFocus,
        device: PrincipalId,
        name: Entity<InputState>,
        _sub: Subscription,
    },
    Remove {
        focus: DialogFocus,
        device: PrincipalId,
        name: String,
        added_ms: u64,
        last_seen_ms: Option<u64>,
    },
}

pub struct DevicesScreen {
    devices: Option<Vec<Device>>,
    error: Option<SharedString>,
    dialog: Option<Dialog>,
    /// A computer was just removed, by name and by when it joined: what is left
    /// to do about it.
    removed: Option<(String, u64)>,
    /// The list of what it could read: one tab stop, arrows move in it.
    readable: FocusHandle,
    readable_scroll: UniformListScrollHandle,
    selected: usize,
    /// Give the list the keyboard when it is first drawn.
    grab: bool,
    follow: Follow,
    /// Redraws the countdown of "Add a computer".
    _tick: Task<()>,
    /// "Replace recovery file", offered after a removal.
    replace: Option<Opened>,
    _subs: Vec<Subscription>,
}

impl DevicesScreen {
    pub fn new(_: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = daemon::session(cx);
        let subs = vec![
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.subscribe(&session, |this, _, event, cx| match event {
                Event::VaultChanged | Event::SyncStatus(_) => this.load(cx),
                // Someone joined, or was turned away: the request is over.
                Event::JoinRequestGone => this.load(cx),
                _ => {}
            }),
        ];
        let mut this = Self {
            devices: None,
            error: None,
            dialog: None,
            removed: None,
            readable: cx.focus_handle().tab_stop(true),
            readable_scroll: UniformListScrollHandle::new(),
            selected: 0,
            grab: false,
            follow: Follow::default(),
            _tick: cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    let alive = this.update(cx, |_, cx| {
                        let session = daemon::session(cx);
                        let status = session.read(cx).status.as_ref();
                        // Once more after it ran out, to draw the button again.
                        if status.is_some_and(|s| s.sync.joinable_until_ms.is_some()) {
                            cx.notify();
                        }
                    });
                    if alive.is_err() {
                        return;
                    }
                }
            }),
            replace: None,
            _subs: subs,
        };
        this.load(cx);
        this
    }

    fn load(&mut self, cx: &mut Context<Self>) {
        let reply = daemon::request(cx, Request::Devices);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(Reply::Devices(mut devices)) => {
                        devices.sort_by_key(|d| !d.this);
                        this.devices = Some(devices);
                        this.error = None;
                    }
                    Ok(_) => {}
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn send(
        &mut self,
        request: Request,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) {
        self.error = None;
        let reply = daemon::request(cx, request);
        cx.spawn(async move |this, cx| {
            let reply = reply.await;
            let _ = this.update(cx, |this, cx| {
                match reply {
                    Ok(_) => then(this, cx),
                    Err(e) => this.error = Some(e.message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn rename_dialog(&mut self, device: &Device, window: &mut Window, cx: &mut Context<Self>) {
        let focus = DialogFocus::open(window, cx);
        let name = ui::input_state(window, cx, "Computer name", &device.name);
        let sub = cx.subscribe_in(&name, window, |this, _, event, window, cx| match event {
            InputEvent::PressEnter { .. } => this.confirm(window, cx),
            InputEvent::Change => cx.notify(),
            _ => {}
        });
        name.focus_handle(cx).focus(window, cx);
        self.dialog = Some(Dialog::Rename {
            focus,
            device: device.id,
            name,
            _sub: sub,
        });
        cx.notify();
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.dialog.take() {
            Some(Dialog::Rename { focus, .. } | Dialog::Remove { focus, .. }) => {
                focus.close(window, cx)
            }
            None => {}
        }
        cx.notify();
    }

    fn confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match &self.dialog {
            Some(Dialog::Rename { device, name, .. }) => {
                let name = name.read(cx).value().trim().to_string();
                if name.is_empty() {
                    return;
                }
                let device = *device;
                self.send(Request::RenameDevice { device, name }, cx, |this, cx| {
                    this.load(cx)
                });
            }
            Some(Dialog::Remove {
                device,
                name,
                added_ms,
                ..
            }) => {
                let (device, removed) = (*device, (name.clone(), *added_ms));
                self.send(Request::RemoveDevice { device }, cx, |this, cx| {
                    this.removed = Some(removed);
                    this.selected = 0;
                    this.grab = true;
                    this.load(cx);
                });
            }
            None => return,
        }
        self.close(window, cx);
    }

    fn row(&self, i: usize, d: &Device, cx: &mut Context<Self>) -> Stateful<Div> {
        let name = ui::short_name(&d.name);
        let seen: SharedString = match (d.this, d.nearby, d.last_seen_ms) {
            (true, ..) => "This computer".into(),
            (_, true, _) => "Nearby now".into(),
            (_, false, Some(ms)) => format!("Last synced {}", ui::ago(ms)).into(),
            (_, false, None) => "Not synced yet".into(),
        };
        let when = d.last_seen_ms.filter(|_| !d.this).map(ui::date);
        let (rename, remove, id) = (d.clone(), name.clone(), d.id);
        let (last_seen_ms, added_ms) = (d.last_seen_ms, d.added_ms);
        // An id of its own: two computers may read the same.
        div()
            .id(("device", i))
            .flex()
            .flex_none()
            .items_center()
            .gap_3()
            .h(theme::TALL_ROW)
            .child(ui::icon("devices", color(theme::TEXT)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(
                        ui::text(name.clone())
                            .truncate()
                            .font_weight(FontWeight::MEDIUM),
                    )
                    .child(
                        muted(seen)
                            .text_size(theme::SMALL)
                            .when_some(when, |d, when| {
                                d.tooltip(move |window, cx| {
                                    Tooltip::new(when.clone()).build(window, cx)
                                })
                            }),
                    ),
            )
            .when(!d.this, |row| {
                row.child(
                    ui::button(("remove", i), "Remove…")
                        .name(format!("Remove {name}"))
                        .ghost()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.dialog = Some(Dialog::Remove {
                                focus: DialogFocus::open(window, cx),
                                device: id,
                                name: remove.clone(),
                                added_ms,
                                last_seen_ms,
                            });
                            cx.notify();
                        })),
                )
            })
            .child(
                ui::button(("rename", i), "Rename")
                    .name(format!("Rename {name}"))
                    .ghost()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.rename_dialog(&rename, window, cx)
                    })),
            )
    }

    fn add_computer(&self, cx: &mut Context<Self>) -> Div {
        let part = section("Add a computer");
        let allow = |on| {
            cx.listener(move |this: &mut Self, _: &ClickEvent, _, cx| {
                this.send(Request::AllowNearby { on }, cx, |_, _| {})
            })
        };
        match joinable(cx) {
            None => part
                .child(muted(
                    "Install Voult on the other computer and choose \"I already have Voult on \
                     another computer\". To connect over your network, allow it here first.",
                ))
                .child(
                    actions().child(
                        ui::button("add", "Add a computer")
                            .icon("plus")
                            .on_click(allow(true)),
                    ),
                ),
            Some(left) => part
                .child(ui::text(format!(
                    "This computer can be found for {}:{:02}.",
                    left / 60,
                    left % 60
                )))
                .child(muted(
                    "On the new computer, choose \"I already have Voult on another computer\", \
                     then \"Connect over this network\". You will be asked to compare a number.",
                ))
                .child(actions().child(ui::button("stop", "Stop").on_click(allow(false)))),
        }
    }

    fn dialog_view(&self, cx: &mut Context<Self>) -> Option<ui::Dialog> {
        let this = cx.weak_entity();
        let dismiss = move |window: &mut Window, cx: &mut App| {
            let _ = this.update(cx, |this, cx| this.close(window, cx));
        };
        let cancel = ui::button("cancel", "Cancel")
            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx)));
        let confirm = cx.listener(|this, _, window, cx| this.confirm(window, cx));
        let dialog = match self.dialog.as_ref()? {
            Dialog::Rename { focus, name, .. } => ui::dialog(focus, "Rename computer")
                .child(ui::text_field("Name", name))
                .action(cancel)
                .action(
                    ui::button("save", "Rename")
                        .primary()
                        .disabled(name.read(cx).value().trim().is_empty())
                        .on_click(confirm),
                ),
            Dialog::Remove {
                focus,
                name,
                last_seen_ms,
                ..
            } => ui::dialog(focus, format!("Remove {name}?"))
                .child(ui::text(
                    "It stops syncing and gets nothing new from your vault.",
                ))
                .child(ui::text(match last_seen_ms {
                    Some(ms) => format!(
                        "Last synced {}. Changes made on it since then are lost.",
                        ui::ago(*ms)
                    ),
                    None => "It has never synced. Changes made on it are lost.".into(),
                }))
                .child(warning(
                    "It keeps everything it already has. Voult then lists the passwords to \
                     change.",
                ))
                .action(cancel)
                .action(
                    ui::button("confirm", "Remove computer")
                        .danger()
                        .on_click(confirm),
                ),
        };
        Some(dialog.on_dismiss(dismiss))
    }
}

impl EventEmitter<DevicesEvent> for DevicesScreen {}

impl Render for DevicesScreen {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let root = div().size_full().bg(color(theme::GROUND));
        if let Some((name, added_ms)) = self.removed.clone() {
            return root
                .child(self.after_removal(&name, added_ms, window, cx))
                .children(self.replace.as_ref().map(Opened::view));
        }
        let mut parts = vec![div().pb_4().child(ui::heading("Devices"))];
        match (&self.devices, &self.error) {
            (None, None) => parts.push(div().child(muted("Loading…"))),
            (None, Some(why)) => parts.push(
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(ui::error_line(why.clone()))
                    .child(
                        actions().child(
                            ui::button("reload", "Try again")
                                .on_click(cx.listener(|this, _, _, cx| this.load(cx))),
                        ),
                    ),
            ),
            (Some(devices), error) => {
                let devices = devices.clone();
                parts.extend(error.clone().map(|e| div().pb_4().child(ui::error_line(e))));
                for (i, d) in devices.iter().enumerate() {
                    parts.push(div().child(self.row(i, d, cx)));
                }
                parts.push(div().pt_4().child(self.add_computer(cx)));
            }
        }
        let parts = self.follow.parts(parts, window, cx);
        root.child(
            div()
                .size_full()
                .child(
                    div()
                        .id("devices")
                        .flex()
                        .flex_col()
                        .size_full()
                        .p_6()
                        .overflow_y_scroll()
                        .track_scroll(&self.follow.scroll)
                        .children(
                            parts
                                .into_iter()
                                .map(|p| p.flex_none().max_w(theme::at(592.))),
                        ),
                )
                .vertical_scrollbar(&self.follow.scroll),
        )
        .children(self.dialog_view(cx))
    }
}
