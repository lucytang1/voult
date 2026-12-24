//! Devices and Settings.
//!
//! PLACEHOLDERS: the shell creates each with `new(window, cx)` when the vault is
//! unlocked and drops it on lock.

use gpui::*;

use crate::ui;

pub struct DevicesScreen;

impl DevicesScreen {
    pub fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self
    }
}

impl Render for DevicesScreen {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        ui::empty("Devices", "This screen is not built yet.")
    }
}

pub struct SettingsScreen;

impl SettingsScreen {
    pub fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self
    }
}

impl Render for SettingsScreen {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        ui::empty("Settings", "This screen is not built yet.")
    }
}
