# Voult Desktop (GPUI)

Native desktop client for Voult, built with [GPUI](https://gpui.rs/) (Zed's Rust UI
framework). It mirrors the Expo web client (`apps/client`) screen for screen — the
same palette, typography, layout, copy, and zero-knowledge protocol — while keeping
all storage and crypto native to the desktop process.

## Running

```sh
cd apps/desktop
cargo run                 # debug build
cargo run --release       # optimized build (recommended: Argon2id calibration runs faster)
```

Environment variables (all optional):

| Variable | Default | Notes |
|---|---|---|
| `VOULT_API_URL` | `http://localhost:8080/api` | Base URL of the Voult API server. |
| `VOULT_DESKTOP_DATA_DIR` | `~/.local/share/Voult/desktop` (Linux; platform data dir elsewhere) | Per-user local storage root. |
| `VOULT_ENV` | `production` | `development` disables server auto-start so you can run the server separately; `production` auto-starts it if nothing is listening on `127.0.0.1:8080`. |
| `VOULT_LOG_LEVEL` | `log` | `debug` / `log` / `warn` / `error` (`info` aliases `log`), shared with the server logger. |

`.env` files are loaded from the CWD, `apps/server/.env`, the repo root, and the
per-install data dir (`~/Library/Application Support/Voult/.env` on macOS,
`~/.local/share/Voult/.env` on Linux), keeping `VOULT_ENV`/`VOULT_LOG_LEVEL` in sync
with the server.

Linux build dependencies are the ones GPUI itself needs (clang, pkg-config, Wayland/X11
development headers, Vulkan loader/ICD, fontconfig), plus GTK 3 and
libayatana-appindicator3 for the menu-bar item.

## Menu bar and server supervision

The former standalone `launcher` crate is gone; its tray/menu-bar item now lives
inside the desktop app (`src/menu_bar.rs`, `src/env_config.rs`) and shares the same
process with the GPUI window:

- **Menu** — Start Server / Stop Server (toggles from process + port state),
  disabled status line (`Status: Not running`, `Starting…`,
  `Running · pid N · 127.0.0.1:8080`, `Crashed (reason)`, `Running elsewhere · pid N`),
  and Quit.
- **Auto-start** — in `production` (or unset `VOULT_ENV`), launching the app starts the
  server if nothing is listening on `127.0.0.1:8080`. With `VOULT_ENV=development`
  auto-start is disabled and the server is left to the developer. Unlike the old
  launcher, no browser is opened — the GPUI window is the client.
- **Server resolution** — prefers a bundled sibling `voult-server` (or
  `../Resources/voult-server` / `pass-manager`), then the dev build at
  `apps/server/target/{debug,release}/pass-manager`, then falls back to
  `cargo run --bin pass-manager` in `apps/server`.
- **Logs** — a spawned server's stdout/stderr are appended to
  `~/Library/Logs/Voult/server.log` (macOS) or
  `$XDG_STATE_HOME/voult/server.log` / `~/.local/state/voult/server.log` (Linux).
- **Lifecycle** — Quit from the menu bar or any GPUI app exit stops the spawned
  server so no orphan process is left behind. A server already listening on 8080
  is detected as "Running elsewhere" and Start is disabled.
- **Platform event loop** — on Linux the libappindicator/GTK tray runs on a dedicated
  GTK thread (GTK widgets are `!Send`) and GPUI's 500 ms main-thread watcher notices
  Quit; on macOS the tray is created on the main thread inside GPUI's `NSApplication`
  loop and polled by the same watcher. If no tray host is available on Linux, the app
  logs the error and continues without the menu bar. Tray icon is
  `assets/icons/tray.png`, marked as a template icon on macOS.

## What it does

- **Landing** — copy panel + action rail card; create a local vault or start a cloud
  backup import (provider picker from `GET /cloud/providers`, OAuth in the system
  browser, then the vault chooser).
- **Onboarding (3 steps)** — master password → vault name → mandatory recovery-file
  interstitial. The vault is prepared entirely locally (Argon2id + HKDF + AES-GCM,
  recovery secret, recovery PDF) and `POST /register` runs only after the recovery PDF
  has been saved and the checkbox ticked, exactly like the web app.
- **Recovery interstitial / rotation** — owns the recovery PDF format
  (`VOULT-RECOVERY-V1`, visible line + `/Subject`, tolerant reader) and never shows the
  key on screen.
- **Lock screen** — local password unwrap with cached lock metadata, re-authentication
  when the cookie is missing, device-key unlock for autolock/restart, and the
  "vault unavailable" switch/create variant.
- **Recovery flow (2 steps)** — pick the PDF, verify the key against the server
  challenge, choose a new master password, rewrap the credential and open the vault.
  Rule R1 (recovery envelope wraps the raw vault key) is preserved.
- **Home** — three-pane vault view: sidebar with folders/kebab menu/counts, lock & sync
  actions, search + filter pills, grouped item list with favicon tile cache, detail
  panel, add/edit/delete item modals (multi-sign-in: password and/or SSO methods with
  one-account validation), and folder create/rename/delete dialogs. Mutations go
  through the same encrypted SQLite intent log and merge/replay sync as the web client
  (`create`/`update`/`delete`/`rename`/`createFolder`/`renameFolder`/`deleteFolder`).
- **Settings** — Vault (rename + copy UUID), Extension (one-time pairing code with
  countdown), Backup (provider list, status line derived from `cloud_binding`, Back up
  now / retry / replace / disconnect, collapsed technical details, adaptive polling),
  Security (autolock timer choices, recovery-file rotation, KDF protection upgrade,
  forget device).
- **Session/lock semantics** — separate `VaultState` union (`no_vault` / `locked` /
  `unlocked` with key inline), orthogonal server-session status, daemonless
  check-on-use session sync + `lock_epoch` peer lock, selection-epoch guards on async
  work, autolock timer persisted per vault.

## Local storage

All files live under `<data dir>` (directory `0700`, files `0600` where sensitive):

| Path | Mirrors | Contents |
|---|---|---|
| `state.json` | web `localStorage` | selected vault id, lock record (`manual`/`autolock`/`peer`), last activity timestamps, autolock minutes, KDF calibration target, cached vault names, session cookie value (`vault_session`). |
| `vaults/<vaultId>/device.json` | IndexedDB `vault` stores | device id + device key (base64) + device-wrapped vault-key envelope, per vault. |
| `vaults/<vaultId>/intents.sqlite` | OPFS `voult-<vaultId>.db` | SQLite `intent` log + `client_state` (`vault_id`, `vault_version`). |
| `vaults/<vaultId>/favicons.json` + `favicons/` | IndexedDB `favicons` store | per-vault favicon cache (30-day hit / 6-hour miss TTL, max 1000 entries) with decoded image files for GPUI's image element. |

Recovery PDFs are written to the user's Downloads directory (`voult-recovery-kit.pdf`,
never overwriting an existing copy).

## Crypto parity

`src/crypto.rs` is a one-for-one port of `packages/vault-core`:

- Argon2id (RFC 9106, exact ladder `19456/2/1`, `32768/3/1`, `65536/3/1`, UTF-8 password,
  no normalization) via RustCrypto `argon2` (v1.3 = 0x13).
- HKDF-SHA256 labels `auth` / `vault-wrap-v2`, auth verifier
  `HMAC(authKey, "auth-v1||static")`.
- AES-256-GCM with 12-byte IVs; recovery envelope AAD
  `voult-env|v2|<vaultId>|recovery`.
- Recovery secret 160-bit Crockford base32 (`XXXX-XXXX-…`, no checksum, I/L→1, O→0).
- HMAC labels `recovery-verify-v1` / `recovery-proof-v1`; `recovery-wrap-v2` HKDF.
- `src/recovery_pdf.rs` produces byte-identical PDFs for the same payload/timestamp as
  the TypeScript writer and parses re-saved/compressed PDFs with `flate2`.

Unit tests pin known-answer vectors generated by `@vault/core` (auth verifier, recovery
key formatting, verifier/proof, golden PDF SHA-256).

## Testing

```sh
cd apps/desktop
cargo test            # unit tests (crypto vectors, merge/model, recovery PDF)
```

There is also an end-to-end lifecycle test against a running server:

```sh
# from the repo root, start a scratch server
cd apps/server
DATABASE_URL='sqlite:///tmp/voult-test.db?mode=rwc' VOULT_ENV=development cargo run

# then in apps/desktop
VOULT_API_URL=http://localhost:8080/api \
VOULT_DESKTOP_DATA_DIR=/tmp/voult-flow-test \
  cargo test --test server_flow -- --ignored --nocapture --test-threads=1
```

It covers register → device unlock → password unlock (wrong/right) → item create/update/
delete/folder cascade/rename sync → recovery + credential rewrap → recovery rotation →
KDF upgrade call → sign-out.

## Design parity notes

- Palette tokens are copied from `apps/client/global.css` (`--color-ground`, `surface1`,
  `surface2`, `panel`, `hairline`, `hairline-accent`, `primary-text`, `muted-text`,
  `accent`, derived `surface`, `accent-line`, `accent-text`, icon tile). The web app's
  legacy `bg-card` / `border-border` / `border-border-strong` classes have no `@theme`
  entry; they map here to the documented roles `surface1`, `hairline`, and `#5E3A60`.
- Typography is Inter (OFL 1.1) bundled as static Regular/Medium/SemiBold/Bold TTFs —
  GPUI's font system does not apply variable-font weight axes, so static instances are
  required for faithful weights. Fonts are registered from embedded bytes at startup.
- Icons are Lucide (ISC) SVGs embedded through a custom `AssetSource`. GPUI's `svg()`
  element paints a single-colour alpha mask, so the multicolour Google Drive mark is
  embedded as a 240×214 PNG and rendered with `img()`.
- The wordmark is the outlined Voult bolt + lettering SVG (font-free, mask-cut notch).
- Hover states, borders, radii, spacing, and copy strings follow the Tailwind classes in
  the Expo screens.

## Deliberate desktop adaptations

- **File picker**: recovery files are chosen with an in-app file browser modal (starts in
  Downloads, lists folders + PDFs, also accepts an absolute path) instead of the web
  `<input type="file">`; recovery PDF saving writes to Downloads directly (choosing a
  non-colliding filename). Drag-and-drop of PDFs is not implemented.
- **Cloud OAuth**: no web redirect URL exists to carry `cloud_state`/`cloud_connected`, so
  the client opens the provider auth URL in the system browser and polls
  `/cloud/vaults/pending` (pre-session import) or `/cloud/credentials` (session-bound
  enrollment) until the server has stored the token, then continues the same API calls.
- **Vault switch modal**: includes a master-password field (the web modal's copy says
  "enter its master password" but has no input; the desktop flow requires the password
  to call `/auth` as `passwordLoginFlow` does).
- **Device key at rest**: the browser keeps a non-extractable CryptoKey in IndexedDB;
  the desktop process persists the 256-bit device key as base64 in a `0600` per-vault
  `device.json` (same threat model as the browser profile).
- **Cookie**: the single `voult_session` cookie value is managed by the desktop HTTP
  client and persisted in `state.json` (`0600`) so the session survives restarts like a
  browser cookie jar.

## Module map

| File | Role |
|---|---|
| `src/main.rs`, `src/lib.rs` | binary entry; library exports |
| `src/app.rs` | root `VaultApp` entity, state machine, bootstrap, locks, session sync, autolock, menu-bar watcher/quit hook, job plumbing, file picker modal |
| `src/menu_bar.rs` | system menu-bar/tray item, server supervisor (`Start/Stop Server`, status, crash/foreign detection), quit handling |
| `src/env_config.rs` | `.env` loading, `VOULT_ENV`, logger initialization (shared with the server) |
| `src/screens.rs` | landing, create/sign-up wizard, recovery interstitial, lock, recovery flow, vault chooser |
| `src/home.rs` | three-pane home, item/folder modals, favicon cache |
| `src/settings.rs` | Settings rail + Vault/Extension/Backup/Security sections |
| `src/widgets.rs` | palette, text/icon helpers, TextInput entity (GPUI input example extended with masking + events), modal primitives |
| `src/crypto.rs` | Argon2id, HKDF, HMAC, AES-GCM, recovery primitives, KDF calibration |
| `src/recovery_pdf.rs` | recovery PDF writer + tolerant reader |
| `src/model.rs` | vault document schema/parsing, folder views, origin canonicalization, favicon URL helpers |
| `src/merge.rs` | deterministic intent replay merge |
| `src/flows.rs` | business flows (prepare/commit, unlock, recovery, rotation, sync, cloud import/enroll, intents) |
| `src/api.rs` | blocking reqwest API client with cookie handling and endpoint types |
| `src/store.rs` | `state.json`, per-vault device secrets, SQLite intent log, favicon cache, recovery PDF save |
| `src/assets.rs` | embedded icon/wordmark asset source |

## Dependencies / vendored patch

`vendor/xattr` is a byte-identical copy of `xattr 0.2.3` (from `gpui_http_client`'s
`zed-async-tar`) with one fix: Linux/Android `ENOATTR` resolves to `libc::ENODATA`,
because `libc 0.2.190+` removed the Linux `ENOATTR` alias and the registry crate no
longer compiles with a current toolchain. `Cargo.toml` patches crates.io to this copy.
Remove the patch once gpui ships a fixed `zed-async-tar`.

Other direct dependencies: `gpui`, `reqwest` (blocking, rustls), `argon2`, `aes-gcm`,
`hkdf`, `hmac`, `sha2`, `rand`, `base64`, `uuid`, `flate2`, `rusqlite` (bundled SQLite),
`chrono`, `url`, `open`, `serde`/`serde_json`, `dirs`, `unicode-segmentation`, `anyhow`,
`tray-icon` (with `gtk` feature, no `libxdo`), `image` (PNG decode for the tray icon),
`dotenvy`, and the workspace `logger` crate. On Linux, `gtk 0.18` drives the
libappindicator tray on its dedicated thread.

## Licenses

- Inter fonts: SIL Open Font License 1.1 (`assets/fonts/Inter-LICENSE.txt`).
- Lucide icons: ISC (`assets/icons/LICENSE-lucide.txt`).
- `vendor/xattr`: MIT/Apache-2.0 (licenses included in `vendor/xattr/`).
