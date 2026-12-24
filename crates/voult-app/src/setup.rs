//! First run: create, join or restore.
//!
//! PLACEHOLDER. Shown by the main window while there is no vault, below its
//! title bar. It stays after the vault appears as long as `wants_to_stay` is
//! true (the optional last step); call `cx.notify()` when that changes.

use gpui::*;

use crate::ui;

pub struct Setup;

impl Setup {
    pub fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self
    }

    pub fn wants_to_stay(&self) -> bool {
        false
    }
}

impl Render for Setup {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        ui::empty("Welcome to Voult", "Setting up is not built yet.")
    }
}
