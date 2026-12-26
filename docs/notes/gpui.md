# GPUI 0.3 notes for the real app

Pinned: `gpui`/`gpui_platform`/`gpui_platform_linux` 0.3.0, `gpui-component`/`gpui-base` 1.1.0,
`accesskit_atspi_common` 0.19.1. Paths below are relative to `~/.cargo/registry/src/*/`.
"Verified" means `check.py` exercised it on GNOME (mutter headless, Wayland, AMD radv).
"From source" means read, not run.

## Setup

- **`gpui_platform` has no windowing backend by default.** Enable `features = ["wayland"]` (and
  `"x11"` if wanted), or the app has no display (`gpui_platform-0.3.0/Cargo.toml` `[features]`;
  its dependency on `gpui_platform_linux` has `default-features = false`).
- Start: `gpui_platform::application().run(|cx| ..)`; call `gpui_component::init(cx)` first
  (`gpui-component-1.1.0/src/lib.rs:148`).
- Theme: `Theme::change(ThemeMode::Dark, None, cx)`, then edit `Theme::global_mut(cx)`
  (`gpui-component-1.1.0/src/theme/mod.rs:271`, `:419`). Set `theme.colors.ring` to the accent-text
  colour and `theme.focus_ring = true` (`src/styled.rs:270`). Widgets such as `Button` read
  `theme.tokens.*`, not only `colors`, for their variants; per-instance `.bg().border_color()` works.
- `gpui::*` exports a `test` macro. In a `#[cfg(test)]` module import names one by one, or
  `#[test]` fails with "recursion limit reached". `FluentBuilder` (`.when`) is not in `gpui::*`:
  `use gpui::prelude::FluentBuilder as _`.
- gpui and gpui-component report problems through the `log` crate. Without a logger they are silent,
  including the a11y warnings below. The real app must install `crates/logger`.

## Windows, app without windows

- `cx.open_window(options, build)` returns a **`Task`**, not a `Result`
  (`gpui-0.3.0/src/app.rs:1768`). Await it in `cx.spawn` to see errors; dropping a pending task
  cancels the window.
- The default quit mode ends the app with the last window on Linux. Use
  `.with_quit_mode(QuitMode::Explicit)` (`app.rs:296`, `:531`). Verified: `window.remove_window()`
  (`window.rs:3039`), process lives, a timer opens a new window, mutter focuses it.
- Set `app_id` in `WindowOptions` (`platform.rs:2829`); it is the Wayland app id (verified).
- Without a recent input event, `window.activate_window()` cannot take focus: the Wayland backend
  only asks for an activation token (`gpui_platform_linux-0.3.0/src/linux/wayland/window.rs:1911`).
  Open a fresh window, as plan 11.2 says (from source).
- GNOME gives no server-side decorations. The spike window has **no titlebar or close button**;
  draw one (`gpui-component-1.1.0/src/title_bar.rs:48`). The content was 480x600 for a requested
  520x640, apparently the client-side border inset added by gpui-component's `Root`
  (`src/root.rs:1016`).
- Root view: `cx.new(|cx| gpui_component::Root::new(view, window, cx))`. `Root` is
  `gpui_base::Root` and binds Tab/Shift-Tab (`gpui-base-1.1.0/src/root.rs:42`).

## Focus, tab order, keys

- A handle is a tab stop only if asked: `cx.focus_handle().tab_stop(true)`
  (`gpui-0.3.0/src/window.rs:599`). Order is element order; `tab_index` overrides.
- Attach with `.track_focus(&handle)`; initial focus `handle.focus(window, cx)` in the view's `new`.
- Keys: `actions!`, `cx.bind_keys([KeyBinding::new("down", Down, Some("ItemList"))])`, then
  `.key_context("ItemList").on_action(cx.listener(..))`. Actions run along the focused element's
  path, so an element needs both `track_focus` and `key_context`.
- `on_click` also fires for Return and Space on a focused element (verified on `Button`).
- Style with `.focus(..)` or `.focus_visible(..)` (`elements/div.rs:1341`).
- Held keys repeat at the compositor's rate (30 ms here) after its delay (500 ms).
- A selectable list: **one focus handle on the container**, not one per row; Up/Down change an index
  and call `scroll.scroll_to_item(ix, ScrollStrategy::Nearest)` (`elements/uniform_list.rs:150`).
  `uniform_list(id, count, cx.processor(..))` with `.track_scroll(&handle)` builds only visible rows
  (plus row 0 once or twice per frame for measuring, so row closures must be side-effect free).

## Accessibility (verified with AT-SPI and Orca)

- A node needs **both `.id(..)` and `.role(..)`** (`elements/div.rs:1356`). A focused element
  without them makes the screen reader announce the window.
- Name: `.aria_label(..)`. Text children are not the name of a `ListBoxOption`.
- List: container `.role(Role::ListBox).aria_label(..).aria_size_of_set(total)`; row
  `.role(Role::ListBoxOption).aria_selected(..).aria_position_in_set(ix)`.
  - `position_in_set` is **0-based**; the adapter adds 1
    (`accesskit_atspi_common-0.19.1/src/node.rs:390`). GPUI's `examples/a11y.rs` passes `i + 1`.
  - `size_of_set` is read from the **container**, not the row
    (`accesskit_consumer-0.38.0/src/node.rs:612`). Setting it only on rows exposes nothing.
  - The selected row calls `.aria_active_descendant()` (`elements/div.rs:1417`); AT-SPI then reports
    it focused and Orca reads each row. It panics in debug builds if used on the focused element
    itself, or if two rows claim it (`window/a11y.rs:260`, `:515`).
  - Only visible rows exist in the tree. Orca says "List with 14 items", not 1000. A selection
    scrolled off screen has no node, so focus falls back to the list.
- Duplicate node ids panic in debug builds and drop the node in release (`window/a11y.rs:413`).
- **Orca announces a preselected row when the window opens, before the focused field** ("Items",
  "List with 14 items", "Login 0001", then "Master password"). The list's first
  `selection-changed` makes Orca move there until the focus event arrives (seen in its debug log).
  Do not preselect a row in a list that opens without focus, or expect this.
- While Down is held, Orca lags the 30 ms repeat: it skips rows and sometimes says "not selected"
  for a row that lost selection before it was read. It is on the last row once the key is released.
- Password field: `Role::PasswordInput` maps to AT-SPI "password text". Set no `aria_value` and add
  no synthetic text runs; then there is no text interface and nothing can read the characters.
  Cost: Orca cannot tell the user how many characters are in the field.
- `gpui-component`'s `Button` already has the Button role and takes its name from `.label(..)`;
  `.accessibility_label(..)` overrides it (`src/button/button.rs:416`).
- Accessibility is only built while the session says it is wanted (`org.a11y.Status`), and turns on
  at runtime. No measurable cost here.

## Custom text input (`src/secret_field.rs`)

- Implement `EntityInputHandler` (`gpui-0.3.0/src/input.rs:26`) and register it **during paint**
  with `window.handle_input(&focus, ElementInputHandler::new(bounds, entity), cx)`
  (`window.rs:6380`). A `canvas(..)` child does that without a custom `Element`.
- Key bindings win over text input. Backspace, paste and so on are ordinary actions; `ctrl-v` is not
  automatic.
- `accepts_text_input() == false` (`input.rs:127`) disables the Wayland input method while focused
  (`wayland/window.rs:1081`), while plain keys still arrive through `replace_text_in_range`
  (`wayland/window.rs:1631`). Verified with `WAYLAND_DEBUG=1`: `zwp_text_input_v3.enable()` on
  window focus, `disable()` on the next frame. Not verified with a CJK IBus engine.
  - Otherwise GPUI enables the IM with `ContentPurpose::Normal` for every input
    (`wayland/client.rs:724`); there is no way to say "password". Worth reporting upstream.
  - A user who needs an input method to type their password cannot use it with this field.
  - Dead keys still arrive composed (verified: us+intl and de), through `wayland/client.rs:2175`; the
    preedit passed to `replace_and_mark_text_in_range` is discarded. A dead key that does not
    combine inserts its spacing accent first (`x` after dead acute gives the accent, then `x`).
  - Russian layout: Cyrillic arrives intact and Ctrl+V still fires (verified). Other shortcuts on
    non-Latin layouts were not tried.
- Return `None` from `text_for_range` so the platform cannot read the content back.
- **What cannot be wiped:** each typed character exists in GPUI's `Keystroke` strings, and pasted
  text in the Wayland clipboard buffers. `SecretField` wipes only its own buffer and the clipboard
  `String` it takes. Read the value from the field and send it on without making a `String`.

## Timers and async

- `cx.spawn(async move |cx| { cx.background_executor().timer(d).await; cx.update(..) })`
  (`executor.rs:200`). A dropped `Task` is cancelled: `.detach()` or store it.
- Blocking work (socket I/O with the daemon) goes on `cx.background_spawn`; results come back with
  `this.update(cx, ..)` from the foreground task (from source).

## Fonts

- `cx.text_system().add_fonts(vec![include_bytes!(..).into()])` (`text_system.rs:304`), then
  `.font_family("Space Mono")`. Verified with the TTF.
- The repo's Inter files are **WOFF2**, which the Linux text system cannot load. Plan 11.3 needs the
  TTF/OTF from the Inter release (same OFL licence).

## Clipboard

- Read: `cx.read_from_clipboard()`; take strings with `into_entries()` to own and wipe them
  (`platform.rs:3462`). Paste verified.
- **Clearing after 30 s or on lock can silently fail** (from source). `write_to_clipboard` does
  nothing unless one of the app's windows has keyboard or pointer focus, and needs an input serial
  (`wayland/client.rs:1484-1507`). After the user switches to the browser, or with no window, the
  clear is dropped with at most a log line. Plan 11.5 needs another route (for example the daemon
  owning the clipboard, or `wl-clipboard`-style handling); GNOME has no data-control protocol.
  Settle this before M3.

## Frame behaviour

- GPUI redraws on demand. `window.request_animation_frame()` for continuous frames.
- On the 60 Hz virtual monitor, key to painted frame was about 2 ms, also in a maximized window.
- `window.gpu_specs()` (`window.rs:7961`) reports the adapter.

## Test harness pitfalls (`scripts/test-desktop/desktop.py`)

- `Desktop.move()` slams the pointer into the top-left corner, which triggers GNOME's hot corner and
  toggles the overview every second time; input is then swallowed. `check.py` destroys
  `Main.layoutManager.hotCorners` first. The harness should do that itself.
- The first key and pointer events create the virtual devices and can be lost; send dummies.
- Orca block-buffers `--debug-file`: stop it first, then split `SPEECH OUTPUT` lines by timestamp.
