# voult-app design

Plan sections 11 and 5.2 to 7.5 say what the app does; this file says how it is built and how it looks. The app holds no vault: it shows what `voultd` answers and forgets it on lock. Toolkit facts and pitfalls: `docs/notes/gpui.md`.

## 1. Processes and windows

`voult-app` (main window), `voult-app --unlock`, `voult-app --prompt`. Unlock and prompt are always new processes with one new window (plan 11.2). Each prints `focused` on stdout once its window has focus. Exit codes: 0 done, 1 dismissed.

One main window at a time: the first process listens on `$XDG_RUNTIME_DIR/voult/app.sock` (0600). A second `voult-app` sends its `XDG_ACTIVATION_TOKEN` there and exits; the first one brings its window forward with that token, or opens one if it has none. The socket carries nothing else. If the daemon is not running, the app starts it (`voultd` next to the app binary, or `VOULT_DAEMON`), detached, and waits up to 5 s.

When the vault is locked, the main window shows the unlock form in place. When it locks while open, every view that held vault content is dropped, along with its strings, before the next frame.

## 2. Structure

| Module | Role |
|---|---|
| `daemon.rs` | One connection. Requests from any view as `cx`-friendly tasks, events as an entity views observe. Reconnects. Replies arriving after a lock are dropped |
| `theme.rs` | The only place with colours, sizes and type. Plan 11.3 tokens |
| `ui/` | Small shared pieces: window frame with title bar, `TextField`, `SecretField`, buttons, rows, dialog, toast, empty state, menu, and the centred column that scrolls and follows the keyboard |
| `unlock.rs`, `setup.rs`, `prompts.rs` | Unlock, first run, join and browser prompts |
| `items/` | Sidebar, list, details, editor, history, trash, merge |
| `settings/` | Settings, devices, recovery file, import, export |

Views never talk to the socket themselves and never keep a secret longer than it is visible. `SecretField` follows plan 11.4. `TextField` may use gpui-component's input (non-secret text only).

## 3. Look

Dark, quiet, dense enough to scan. The palette from plan 11.3, unchanged. One accent, used for the primary button of a view, selection and focus. No gradients, no glow, no card inside a card, no icons without meaning.

- **Type:** Inter 400/500/600. 13 px body, 12 px secondary, 15 px section titles, 20 px one title per screen. Line height 1.45. Passwords, codes and numbers to compare use tabular figures, spaced for reading aloud.
- **Space:** a 4 px grid. Rows 36 px (48 px for two lines), controls 32 px, side padding 12 px in lists and 24 px in details.
- **Structure through space and one hairline**, not boxes. Sidebar on `panel`, list on `ground`, details on `ground`. Hover is a small lift in background; selected rows use the accent fill with `text` colour and a 2 px accent-text marker at the left.
- **Text size:** the sizes above are at the desktop's factor 1. Type, spacing and control sizes are rems, so they follow its text scaling; corners and hairlines stay in px. Below 60 rem of width the list and the details take turns. At 640x480 and at 200% nothing may be cut off or out of the keyboard's reach (`scripts/test-desktop/test_keyboard.py`).
- **Corners** 6 px on controls, 10 px on windows and dialogs.
- **Focus** is always visible: 2 px ring in accent text, 2 px offset, keyboard only.
- **Motion:** at most 150 ms, opacity and position only, none when reduced motion is on.
- **Item icons:** a letter tile in a colour derived from the title, muted, 24 px. No network requests for icons.

## 4. Words

Plain and short, sentence case. Buttons say what happens ("Move to Trash", "Remove computer"). Errors say what to do next. No jargon: never epoch, frame, sync conflict, daemon, node, vault id. "Computer", "recovery file", "master password", "Trash". Dangerous actions name their consequence once, without exclamation marks. Relative times ("2 min ago") with the full date on hover.

## 5. Behaviour that is easy to get wrong

- Search is focused on open. Typing filters titles, usernames and addresses as you type; Down moves into the results; nothing is selected until then.
- `Enter` opens, `Ctrl+E` edits, `Esc` goes back one step and never discards typed text without asking. `Ctrl+C` copies the password only when no text is selected.
- Revealed secrets hide again after 30 s, on lock, and when another item is opened. Copy does not reveal.
- Copying sends `Copied` to the daemon and shows "Copied. Clears in 30 s."
- "Two versions": the detail view shows both, when and on which computer each was saved, each can be revealed and copied, and **Use this one** settles it.
- Every icon-only control has a tooltip and a name for screen readers. Every action is reachable by keyboard; dialogs trap focus and give it back.
- Lists update in place when `VaultChanged` arrives: selection, scroll position and unsaved edits survive.
- Setup: 1 name the vault and computer (sensible defaults filled in), choose the master password twice with a strength line, 2 save the recovery file (Continue stays off until it is saved), 3 done, with the browser extension and Drive/Dropbox offered as optional next steps. Closing before step 2 is finished leaves nothing behind, and says so.
- File choices use the desktop portal through GPUI. Recovery files are also accepted by drag and drop. A chooser may never answer: it does not make a form busy, choosing again drops the old request with its late answer, and Cancel or Back stay usable. GPUI reports a chooser that failed as cancelled.
- A recovery file is checked (`CheckRecoveryFile`) as soon as it is chosen, before any password is asked.
- "Take back control" lists members to keep and removed computers to count again, nothing ticked. It asks for the computer's master password, not a new one; a removed computer asks for it before it can list them.
- A warning about the vault (the file replaced by somebody else, "Take back control" undone) leads to Devices and the export. A replacement also shows Devices by itself, unless something typed or a dialog is open.
- Text that came from a vault, a browser or another computer is shown without bidirectional control characters (`voult_proto::shown`); the stored value, copy and revealed secrets and notes are as they are.
- Toasts are a polite live region, so screen readers say "Copied".

## 6. Tests

`scripts/test-desktop/test_app.py` drives the real binaries in the private GNOME session with real key and pointer events. State is checked through `voult-cli` and AT-SPI, not through screenshots; screenshots are for people. All data directories are temporary.
