# Voult Chrome extension (MV3)

A thin client of the Voult app (plan section 10). It stores no vault, does no
cryptography and talks to no server: everything is asked of the daemon through
the native host `voult-browser-host`.

```
page script <-> service worker <-> voult-browser-host <-> voultd
popup       <->
```

| Path | What |
|---|---|
| `src/background/protocol.ts` | The wire types, mirroring `crates/voult-proto` |
| `src/background/host.ts` | The native port: ids, timeouts, reconnect |
| `src/background/memory.ts` | What is remembered per tab, in memory only |
| `src/background/sw.ts` | The service worker: routing, filling, saving |
| `src/content/` | Suggestions and the save card in closed shadow roots |
| `src/popup/` | The React popup |

## Build and load

```sh
npm install && npm run build      # typecheck, bundle to dist/, check content.js
cargo build -p voult-browser-host -p voultd -p voult-app
voult-browser-host --install      # writes app.voult.host.json for installed browsers
```

Then `chrome://extensions`, Developer mode, **Load unpacked**, `apps/extension/dist`.
The `key` in `src/manifest.json` fixes the development id
`bcbfnfgpmicbchfpnaidaefpncbpcjjj`, which the host allows. Its private half was
discarded; nothing is signed with it. Browsers installed as Snap or Flatpak
packages cannot start the host.

The shortcut Ctrl+Shift+L is assigned on installation. For an unpacked build,
set it at `chrome://extensions/shortcuts`.

## Tests

```sh
npm test                                              # pure parts, node --test
python3 -B ../../scripts/test-desktop/test_extension.py   # real Chrome, private session
python3 -B ../../scripts/test-desktop/test_host.py        # the host on pipes
```

The second needs `dist/` and `target/debug/{voultd,voult-app,voult-browser-host}`.
It runs the real host and daemon in a private GNOME session, with `voult-app` for
the unlock and approval windows. Only "This computer was removed" uses
`fake_browser_daemon.py`, since that takes a second computer.

## Rules that must hold

- A page's origin is Chrome's `sender.origin`, never something the page said.
  Only top documents are served.
- A password is sent with `tabs.sendMessage(.., { documentId })`, to the
  document that was there at the click. A `ping` to that document precedes the
  request to the daemon. No `webNavigation` permission is needed for either.
- Nothing is filled on load and nothing is submitted.
- Our buttons act only on a trusted click (a pointer click must have hit them)
  while `IntersectionObserver` v2 reported them visible and uncovered, and where we
  put them, unmoved for 300 ms. Positions are set inside the shadow root.
- Suggestions and capture need a real click or key press
  (`navigator.userActivation`): a page's own `focus()` and `requestSubmit()`
  fire trusted events too, and would turn our UI into a way to test whether a
  login or a password is saved. So an autofocused field shows suggestions on the
  first click or key, not on load.
- Locking takes suggestions and save cards off every page.
- Storage holds `browserSecret` (local) and the folder filter's id (session).
  Nothing else: no titles, usernames, addresses or folder names.
- Captured passwords live in worker memory: dropped after 30 minutes, gone with
  the tab, offered after unlock if Voult was locked.
- `content.js` is one file with no imports (`scripts/check-content-iife.mjs`).
- A username, password or account longer than the daemon takes (1000, 10,000
  and 320 characters) is not sent, never cut. The content script and the worker
  both check, so no page fills the host's 1 MiB message. No title comes from a
  page.
- The popup searches the logins itself: title, username and address first, then
  SSO provider and account.

## Known limits

- **A page process that has been taken over** (a browser bug, not an ordinary
  hostile page, which cannot reach the content script) can send the messages a
  click would send. For "Use here?" that means: after asking for suggestions
  itself, it can fill a login saved for a related site (same registrable domain)
  and have the address recorded, without a click. It can also save or change
  logins for its own site. None of this can be prevented inside the page. The
  worker narrows "Use here?": only a login it listed as related to that same
  document in the last 10 minutes, once, and only while the tab is the active
  one. It never reaches logins of unrelated sites. The same process can of
  course read whatever Voult fills into its own page.

## Manual checks

`test_extension.py` covers these in Chrome: every state with its action, unlock
from a field, fill without submit, save (also after a redirect), update, "Never
for this site", "Continue with Google", lookalike, `github.io` and "Use here?"
addresses, and the clipboard clearing.

It has not been run in Chromium or Brave. With package installs of those, go
through: Quit Voult and use **Open Voult**; allow the new browser; unlock from a
username field; save a login and fill it again.
