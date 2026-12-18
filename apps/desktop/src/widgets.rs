//! Reusable GPUI widgets: the app's text field (adapted from gpui's input
//! example), text/icon helpers, and shared visual primitives matching the web
//! app's Tailwind palette.

use gpui::prelude::*;
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, EventEmitter, FocusHandle, Focusable, FontWeight, GlobalElementId,
    InspectorElementId, IntoElement, KeyBinding, LayoutId, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point, Render, SharedString, Style, Svg,
    TextRun, UTF16Selection, UnderlineStyle, Window, actions, div, fill, point, px, relative, rgb,
    rgba, size, svg,
};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

pub const FONT_FAMILY: &str = "Inter";

// Palette — synced with apps/client/global.css @theme.
pub const GROUND: u32 = 0x0C0B13;
pub const SURFACE1: u32 = 0x1A1A1B;
pub const SURFACE2: u32 = 0x18191A;
pub const PANEL: u32 = 0x160D1B;
pub const HAIRLINE: u32 = 0x34343A;
pub const HAIRLINE_ACCENT: u32 = 0x352235;
pub const PRIMARY_TEXT: u32 = 0xF2F4F7;
pub const MUTED_TEXT: u32 = 0x7E8590;
pub const ACCENT: u32 = 0x3F072C;
pub const SURFACE: u32 = 0x2E1736;
pub const SURFACE_HOVER: u32 = 0x3B1D43;
pub const ACCENT_HOVER: u32 = 0x57103E;
pub const ACCENT_LINE: u32 = 0x7C2A63;
pub const ACCENT_TEXT: u32 = 0xD89AC6;
pub const ICON_TILE: u32 = 0xF4F2F5;
pub const ICON_TILE_INK: u32 = 0x252833;
/// The commented-out `--color-border-strong` in global.css (emphatic control edge).
pub const BORDER_STRONG: u32 = 0x5E3A60;
/// Legacy `bg-card` / `border-border` class names in the web app; mapped to the
/// palette roles documented beside the @theme tokens (surface1 cards, hairline).
pub const CARD: u32 = SURFACE1;
pub const BORDER: u32 = HAIRLINE;
/// Tailwind v4 palette values compiled in the web build.
pub const RED_400: u32 = 0xFF6568;
pub const RED_600: u32 = 0xE40014;
pub const RED_300: u32 = 0xFFA3A3;
pub const RED_800: u32 = 0x9F0712;
pub const RED_900: u32 = 0x82181A;
pub const GREEN_300: u32 = 0x7BF1A8;
pub const GREEN_500: u32 = 0x00C758;
pub const GREEN_900: u32 = 0x0D542B;
pub const GREEN_400: u32 = 0x4ADE80;
pub const YELLOW_400: u32 = 0xFAC800;
pub const YELLOW_500: u32 = 0xEDB200;
pub const ZINC_500: u32 = 0x71717B;
pub const ICON_MUTED: u32 = 0x9CA3AF;
pub const ICON_FAINT: u32 = 0xA1A1AA;

/// `align-self` helpers (GPUI 0.2 exposes the style field but no shorthand).
pub trait AlignSelfExt: gpui::Styled + Sized {
    fn self_start(mut self) -> Self {
        self.style().align_self = Some(gpui::AlignItems::Start);
        self
    }
    fn self_center(mut self) -> Self {
        self.style().align_self = Some(gpui::AlignItems::Center);
        self
    }
    fn self_end(mut self) -> Self {
        self.style().align_self = Some(gpui::AlignItems::End);
        self
    }
}

impl<T: gpui::Styled + Sized> AlignSelfExt for T {}

pub fn text(
    label: impl Into<SharedString>,
    size: f32,
    weight: FontWeight,
    color: u32,
) -> gpui::Div {
    div()
        .text_size(px(size))
        .font_weight(weight)
        .line_height(px((size * 1.42).max(size + 4.0)))
        .text_color(rgb(color))
        .child(label.into())
}

pub fn text_wrapped(
    label: impl Into<SharedString>,
    size: f32,
    weight: FontWeight,
    color: u32,
    line_height: f32,
) -> gpui::Div {
    div()
        .text_size(px(size))
        .font_weight(weight)
        .line_height(px(line_height))
        .text_color(rgb(color))
        .child(label.into())
}

pub fn icon(name: &str, size: f32, color: u32) -> Svg {
    svg()
        .path(format!("icons/{name}.svg"))
        .size(px(size))
        .flex_shrink_0()
        .text_color(rgb(color))
}

pub fn wordmark(height: f32) -> Svg {
    let width = height / (111.47 / 294.68);
    svg()
        .path("icons/voult-wordmark.svg")
        .w(px(width))
        .h(px(height))
        .flex_shrink_0()
        .text_color(rgb(PRIMARY_TEXT))
}

/// GPUI's `svg()` element paints an alpha mask in one colour, so the
/// multicolour Google Drive mark is embedded as a PNG and decoded as an image.
pub fn google_drive_icon(width: f32, height: f32) -> gpui::Img {
    gpui::img("icons/google-drive.png")
        .w(px(width))
        .h(px(height))
        .flex_shrink_0()
        .object_fit(gpui::ObjectFit::Contain)
}

pub fn provider_label(kind: &str, display_name: &str) -> String {
    match kind {
        "google_drive" => "Google Drive".to_string(),
        "dropbox" => "Dropbox".to_string(),
        _ => {
            if display_name.trim().is_empty() {
                "Cloud provider".to_string()
            } else {
                display_name.to_string()
            }
        }
    }
}

pub fn alpha(hex: u32, a: u8) -> gpui::Rgba {
    rgba(((hex << 8) | a as u32) as u32)
}

// --- Text input --------------------------------------------------------------

actions!(
    vault_text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        Submit,
    ]
);

pub fn text_input_bindings() -> Vec<KeyBinding> {
    vec![
        KeyBinding::new("backspace", Backspace, Some("TextInput")),
        KeyBinding::new("delete", Delete, Some("TextInput")),
        KeyBinding::new("left", Left, Some("TextInput")),
        KeyBinding::new("right", Right, Some("TextInput")),
        KeyBinding::new("shift-left", SelectLeft, Some("TextInput")),
        KeyBinding::new("shift-right", SelectRight, Some("TextInput")),
        KeyBinding::new("cmd-a", SelectAll, Some("TextInput")),
        KeyBinding::new("cmd-v", Paste, Some("TextInput")),
        KeyBinding::new("cmd-c", Copy, Some("TextInput")),
        KeyBinding::new("cmd-x", Cut, Some("TextInput")),
        KeyBinding::new("home", Home, Some("TextInput")),
        KeyBinding::new("end", End, Some("TextInput")),
        KeyBinding::new("enter", Submit, Some("TextInput")),
        KeyBinding::new("ctrl-cmd-space", ShowCharacterPalette, Some("TextInput")),
    ]
}

#[derive(Clone, Debug)]
pub enum InputEvent {
    Changed,
    Submitted,
}

pub struct TextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    masked: bool,
    plain: bool,
    font_size: f32,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<gpui::ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
}

impl EventEmitter<InputEvent> for TextInput {}

impl TextInput {
    pub fn new(cx: &mut Context<Self>, placeholder: impl Into<SharedString>, masked: bool) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: "".into(),
            placeholder: placeholder.into(),
            masked,
            plain: false,
            font_size: 14.0,
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
        }
    }

    pub fn new_plain(cx: &mut Context<Self>, placeholder: impl Into<SharedString>) -> Self {
        let mut input = Self::new(cx, placeholder, false);
        input.plain = true;
        input
    }

    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn set_text(
        &mut self,
        text: impl Into<SharedString>,
        select_all: bool,
        cx: &mut Context<Self>,
    ) {
        self.content = text.into();
        let len = self.content.len();
        if select_all {
            self.selected_range = 0..len;
            self.selection_reversed = false;
        } else {
            self.selected_range = len..len;
            self.selection_reversed = false;
        }
        self.marked_range = None;
        self.last_layout = None;
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.set_text("", false, cx);
    }

    pub fn focus_handle_of(&self) -> FocusHandle {
        self.focus_handle.clone()
    }

    fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx);
        }
    }

    fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), cx);
        } else {
            self.move_to(self.selected_range.end, cx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
        self.select_to(self.content.len(), cx);
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), cx);
    }

    fn submit(&mut self, _: &Submit, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(InputEvent::Submitted);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _cx: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text.replace('\n', " "), window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        line.closest_index_for_x(position.x - bounds.left())
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        let range = clamp_char_boundaries(&self.content, range);
        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.marked_range.take();
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let range = clamp_char_boundaries(&self.content, range);
        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        self.selected_range = new_selected_range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .map(|new_range| new_range.start + range.start..new_range.end + range.start)
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        let range = self.range_from_utf16(&range_utf16);
        let (start, end) = self.display_indices(range.start, range.end);
        Some(Bounds::from_corners(
            point(bounds.left() + last_layout.x_for_index(start), bounds.top()),
            point(
                bounds.left() + last_layout.x_for_index(end),
                bounds.bottom(),
            ),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;
        let utf8_index = last_layout.index_for_x(point.x - line_point.x)?;
        Some(self.offset_to_utf16(utf8_index))
    }
}

impl TextInput {
    /// Maps content byte offsets to indices in the rendered text (masked text
    /// substitutes one 3-byte bullet per character).
    fn display_indices(&self, start: usize, end: usize) -> (usize, usize) {
        if self.masked && !self.content.is_empty() {
            let s = self.content[..start.min(self.content.len())]
                .chars()
                .count()
                * '•'.len_utf8();
            let e = self.content[..end.min(self.content.len())].chars().count() * '•'.len_utf8();
            (s, e)
        } else {
            (start, end)
        }
    }
}

fn clamp_char_boundaries(s: &str, range: Range<usize>) -> Range<usize> {
    let mut start = range.start.min(s.len());
    let mut end = range.end.min(s.len()).max(start);
    while !s.is_char_boundary(start) {
        start = start.saturating_sub(1);
    }
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    if end < start {
        end = start;
    }
    start..end
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    line: Option<gpui::ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl IntoElement for TextElement {
    type Element = Self;
    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let content = input.content.clone();
        let masked = input.masked && !content.is_empty();
        let display_text: SharedString = if content.is_empty() {
            input.placeholder.clone()
        } else if masked {
            "•".repeat(content.chars().count()).into()
        } else {
            content.clone()
        };
        let style = window.text_style();
        let text_color = if content.is_empty() {
            rgb(MUTED_TEXT)
        } else {
            rgb(PRIMARY_TEXT)
        };
        let font_size = style.font_size.to_pixels(window.rem_size());
        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color.into(),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref() {
            let (s, e) = input.display_indices(marked_range.start, marked_range.end);
            vec![
                TextRun {
                    len: s,
                    ..run.clone()
                },
                TextRun {
                    len: e.saturating_sub(s),
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len().saturating_sub(e),
                    ..run
                },
            ]
            .into_iter()
            .filter(|run| run.len > 0)
            .collect()
        } else {
            vec![run]
        };
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        if content.is_empty() {
            return PrepaintState {
                line: Some(line),
                cursor: Some(fill(
                    Bounds::new(
                        point(bounds.left(), bounds.top()),
                        size(px(1.5), bounds.bottom() - bounds.top()),
                    ),
                    rgb(PRIMARY_TEXT),
                )),
                selection: None,
            };
        }

        let (sel_start, sel_end) =
            input.display_indices(input.selected_range.start, input.selected_range.end);
        let (cur_start, _cur_end) =
            input.display_indices(input.cursor_offset(), input.cursor_offset());
        let cursor_pos = line.x_for_index(cur_start);
        let (selection, cursor) = if input.selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_pos, bounds.top()),
                        size(px(1.5), bounds.bottom() - bounds.top()),
                    ),
                    rgb(PRIMARY_TEXT),
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(bounds.left() + line.x_for_index(sel_start), bounds.top()),
                        point(bounds.left() + line.x_for_index(sel_end), bounds.bottom()),
                    ),
                    rgba(0x7C2A6320),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection);
        }
        let line = prepaint.line.take().unwrap();
        line.paint(bounds.origin, window.line_height(), window, cx)
            .ok();
        if focus_handle.is_focused(window) {
            if let Some(cursor) = prepaint.cursor.take() {
                window.paint_quad(cursor);
            }
        }
        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
        });
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus_handle.is_focused(window);
        let mut wrapper = div()
            .flex()
            .flex_row()
            .items_center()
            .line_height(px(20.))
            .text_size(px(self.font_size))
            .font_family(FONT_FAMILY);
        if self.plain {
            wrapper = wrapper.flex_1().min_w(px(0.));
        } else {
            wrapper = wrapper
                .w_full()
                .rounded(px(8.))
                .border_1()
                .border_color(rgb(if focused { HAIRLINE_ACCENT } else { HAIRLINE }))
                .bg(rgb(SURFACE2))
                .px(px(16.))
                .py(px(12.));
        }
        wrapper
            .key_context("TextInput")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::submit))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .child(TextElement { input: cx.entity() })
    }
}

// --- Shared small visuals ----------------------------------------------------

pub fn modal_backdrop() -> gpui::Div {
    div()
        .absolute()
        .top_0()
        .left_0()
        .w_full()
        .h_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000099))
}

pub fn card_bg() -> u32 {
    CARD
}

pub fn two_panel_left() -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .justify_center()
        .bg(rgb(GROUND))
        .px(px(72.))
        .py(px(80.))
}

pub fn two_panel_right() -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .w(px(600.))
        .h_full()
        .items_center()
        .justify_center()
        .bg(rgb(PANEL))
        .p(px(48.))
}

pub fn auth_card() -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .max_w(px(400.))
        .rounded(px(20.))
        .border_1()
        .border_color(rgb(BORDER))
        .bg(rgb(CARD))
        .px(px(32.))
        .py(px(36.))
}

pub fn disabled_opacity(el: gpui::Div, disabled: bool) -> gpui::Div {
    if disabled { el.opacity(0.5) } else { el }
}
