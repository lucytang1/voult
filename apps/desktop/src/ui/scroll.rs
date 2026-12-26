//! A centred column that scrolls when the window is too low for it, and follows
//! the keyboard: GPUI does not scroll to what gets focus by itself. Each child
//! is one step of that scrolling.

use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::scroll::ScrollableElement as _;

use crate::settings::common::Follow;

#[derive(IntoElement)]
pub struct Column {
    id: ElementId,
    width: Rems,
    parts: Vec<AnyElement>,
}

/// `.child(..)` adds to it. `id` names its scroll position.
pub fn column(id: impl Into<ElementId>, width: Rems) -> Column {
    Column {
        id: id.into(),
        width,
        parts: Vec::new(),
    }
}

impl ParentElement for Column {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.parts.extend(elements);
    }
}

impl RenderOnce for Column {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let follow = window.use_keyed_state(self.id.clone(), cx, |_, _| Follow::default());
        let width = self.width;
        let parts: Vec<Div> = self
            .parts
            .into_iter()
            .map(|part| {
                div()
                    .flex()
                    .flex_col()
                    .flex_none()
                    .w_full()
                    .max_w(width)
                    .child(part)
            })
            .collect();
        let (parts, scroll) = follow.update(cx, |follow, cx| {
            (follow.parts(parts, window, cx), follow.scroll.clone())
        });
        // Auto margins centre it while it fits, and never cut off the top.
        let count = parts.len();
        let parts = parts.into_iter().enumerate().map(|(i, part)| {
            part.when(i == 0, |p| p.mt_auto())
                .when(i + 1 == count, |p| p.mb_auto())
        });
        div()
            .size_full()
            .child(
                div()
                    .id("column")
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_3()
                    .size_full()
                    .p_6()
                    .overflow_y_scroll()
                    .track_scroll(&scroll)
                    .children(parts),
            )
            .vertical_scrollbar(&scroll)
    }
}
