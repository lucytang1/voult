# M0 prototype 2: extension -> native host -> daemon -> unlock window

Run:

    cargo build -j6 -p spike-native --features gpui_platform/wayland   # add --release
    python3 spikes/native/check.py [--profile release] [--only idle,cold,strict]
    python3 spikes/native/check.py --deadline-ms 20 --only idle   # late-focus withdrawal
    python3 spikes/native/check.py --browser ~/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome --no-sandbox

## Results (2026-12-24, GNOME 50 headless, 1280x800)

Click until the window is focused and its open animation has finished, ms,
median / max, 20 runs each, `smart` focus. All 20/20 within 1 s.

| Build | idle | typed before | maximised | typing after click | cold |
|---|---|---|---|---|---|
| Chrome 157, release | 358 / 482 | 300 / 383 | 300 / 317 | 299 / 305 | 422 / 456 |
| Chrome 157, debug | 437 / 508 | 439 / 529 | 439 / 487 | 434 / 452 | 655 / 694 |
| Chromium 156, release | 318 / 385 | 358 / 390 | 352 / 383 | 318 / 374 | 427 / 448 |

An earlier debug run on a busier machine reached 934 ms (idle).

## Lessons

- **First frame is not "visible".** The shell then animates the window in for
  about 170 ms; a screenshot taken at first frame shows nothing. The first
  version of this check stopped there.
- **Focus is not a problem on GNOME `smart`.** A new process with no activation
  token is focused, even while the user keeps typing in Chrome.
- **`strict` focus refuses it.** The window only demands attention, so the
  11.2 notification runs for real. The window opened from that click is focused
  **only with the server's `ActivationToken`**: with `--drop-token` it is not.
  The daemon therefore needs that signal (zbus).
- **500 ms (plan 11.2) is tight.** In release, daemon spawn -> focused is
  roughly 90-200 ms. Busy debug runs miss the deadline. A late
  window is normal, so the daemon must withdraw the notification when it gets
  focus (`CloseNotification`); otherwise dead notifications pile up.
- **Notification fallback works.** gnome-shell emits `ActivationToken`, then
  `ActionInvoked`, only to the connection that sent `Notify`, which must stay
  alive. GPUI applies `XDG_ACTIVATION_TOKEN` to its first window.
- GPUI's `show_system_notification` (notify-rust) does not surface
  `ActivationToken`, so it cannot implement the fallback.
- A GPUI window cannot be opened unless `gpui_platform` has the `wayland`
  feature. Without it the process runs headless and silently shows nothing.
- **Host environment:** Chrome passes its own environment on, including
  `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY` and `DBUS_SESSION_BUS_ADDRESS`. No
  `XDG_ACTIVATION_TOKEN`. argv[1] is `chrome-extension://<id>/`.
- Host manifests in `<user-data-dir>/NativeMessagingHosts/` are honoured.
- Branded Chrome: load unpacked with CDP `Extensions.loadUnpacked` over
  `--remote-debugging-pipe --enable-unsafe-extension-debugging` (`chrome.py`).
- Playwright's Chromium needs `--no-sandbox` here (AppArmor userns limit).
- Test harness: the first injected event creates the seat's pointer, so a click
  made right then is lost; inject one before launching Chrome. `Desktop.move`
  crosses the top-left hot corner and opens the overview; disable
  `enable-hot-corners` in the private session.
- Keep draining the window's stdout even after giving up on it: closing the pipe
  makes it panic on its next `println!`.

## Not covered

The toolbar popup (an extension page in a tab was clicked), a really cold disk
cache (`cold` only drops our two binaries and the shader cache; system libraries
stay warm), which Vulkan driver GPUI picked here, a real login session,
fractional scaling, KDE.
