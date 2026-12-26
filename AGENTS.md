# AGENTS.md

Voult: a local-first password manager for Linux. One daemon per computer (`voultd`) owns keys, storage, locking and sync. App, tray and browser extension are thin clients. There is no server and no account. Drive and Dropbox are an optional encrypted mailbox, never an authority.

## Layout

Cargo workspace at the root (`crates/*`, `apps/desktop`, `apps/tray`).

- `crates/voult-core`: pure logic, no I/O. Crypto, frames, graph, membership, fold, items, matching, generator, recovery file, import. Must not depend on `tokio`, `rusqlite`, `iroh`, `reqwest` or `gpui`.
- `crates/voult-store`: SQLite storage and locally sealed state.
- `crates/voult-sync`: mailbox (folder, Drive, Dropbox), sign-in, local network, join protocol.
- `crates/voult-proto`: messages between daemon and clients.
- `crates/voultd`: the daemon.
- `crates/voult-browser-host`: native messaging bridge; writes browser manifests.
- `crates/voult-cli`: developer and test tool.
- `crates/logger`: shared logger.
- `apps/desktop`: GPUI app (main, unlock and prompt windows); package and binary `voult-app`.
- `apps/tray`: tray icon; package and binary `voult-tray`.
- `apps/extension`: Chrome MV3 extension (TypeScript, React popup). See its README for its rules.
- `packaging/linux`: `.deb`, systemd user unit, signing, VM install test.
- `scripts/test-*`: end-to-end tests in Python.

Read before changing: `plans/local-first-redesign.md` (design; where a DESIGN file is more detailed, it decides), `crates/voult-core/DESIGN.md` (formats and merge/membership rules), `crates/voultd/DESIGN.md`, `crates/voult-sync/DESIGN.md`, `apps/desktop/DESIGN.md`, `docs/notes/` (GPUI, iroh, native messaging).

## Commands

Toolchain 1.100.0 is pinned in `rust-toolchain.toml` (`gpui-macros` needs it). System packages for a build: `libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libxcb1-dev libfontconfig-dev libfreetype-dev`.

What CI runs (`.github/workflows/ci.yml`; use `-p <crate>` while working):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --features voult-core/testkit -- -D warnings
cargo test --workspace --features voult-core/testkit   # poppler-utils and ghostscript, else those checks skip
# nightly, one job per test (about ten CPU hours in all): random histories must converge
VOULT_CASES=100000 VOULT_THREADS=4 cargo test --release -p voult-core --features testkit --test convergence -- edits_delivered
```

macOS CI also builds and tests `voult-core`, `voult-proto` and `voult-store`; keep them portable.

Extension (in `apps/extension`, Node 22.18+): `npm ci`, `npm run build` (typecheck, bundle, check `content.js`), `npm test`. CI runs these too. It does not run any Python test: run them yourself.

Fuzzing: `crates/voult-core/fuzz/run.sh` (needs `cargo-fuzz` and a nightly; see its README).

### End-to-end tests

Each script's docstring has its exact build line and options.

| Script | Build first | Needs |
|---|---|---|
| `scripts/test-sync/test_two_daemons.py` | debug `voultd`, `voult-cli` | Nothing else |
| `scripts/test-sync/test_mailbox.py` | the same, plus `-p voult-sync --example frames` | Nothing else |
| `scripts/test-daemon/disk.py`, `budget.py` | release `voultd`, `-p voult-store --example m2_tool` (release) | Unprivileged user namespaces |
| `scripts/test-daemon/kill.py` | release and debug `voultd` | Unprivileged user namespaces; long (1,000 kills) |
| `scripts/test-daemon/memory.py` | see docstring (a second release build with debug assertions) | QEMU with KVM |
| `scripts/test-lan/lan.py` (self test), `test_sync.py`, `test_daemon_lan.py` | `test_sync`: `-p voult-sync --example peer`; `test_daemon_lan` builds itself | QEMU x86_64; downloads Alpine once to `~/.cache/voult-test-lan` |
| `scripts/test-desktop/test_{app,items,settings,keyboard}.py` | debug `voult-app` | Headless GNOME Shell, Python GI, AT-SPI |
| `test-desktop/test_daemon.py` | debug `voultd` | The same |
| `test-desktop/test_tray.py` | debug `voultd`, `voult-tray` | Python GI, `dbus-daemon` |
| `test-desktop/test_host.py` | debug `voult-browser-host`, `voultd` | Nothing else |
| `test-desktop/test_extension.py`, `test_walkthrough.py` | those binaries, `voult-app`, extension `dist/` (walkthrough also `voult-tray`) | GNOME as above, Google Chrome, `openssl`; Orca for the `orca` walkthrough |

Package: `cargo build --release -p voultd -p voult-app -p voult-tray -p voult-browser-host`, then `packaging/linux/build-deb.sh`, then `check-deb.sh FILE.deb` (lintian and shellcheck if installed). `packaging/linux/test-vm.py OLD.deb NEW.deb path/to/voult-cli` needs QEMU with KVM. A `v<version>` tag builds, signs and drafts a release (`release-linux.yml`; its header lists the variables and secrets).

## Environment

No `.env` files are read.

- Run time: `VOULT_DATA_DIR` (default `$XDG_DATA_HOME/voult`, else `~/.local/share/voult`), `XDG_RUNTIME_DIR` (socket in `voult/`), `VOULT_LOG_LEVEL` (`debug|log|warn|error`, default `log`; `RUST_LOG` is ignored), `VOULT_APP`, `VOULT_TRAY`, `VOULT_DAEMON` (program paths; default is next to the running binary).
- Debug builds only: `VOULT_LAN=off`, `VOULT_CLOUD_URL` (point at `scripts/test-sync/fake_cloud.py`), `VOULT_IDLE_SECONDS`, `VOULT_PAUSE_AFTER_PASSWORD_COMMIT_MS`, and run-time overrides of the three ids below.
- Build time: `VOULT_GOOGLE_CLIENT_ID`, `VOULT_GOOGLE_CLIENT_SECRET`, `VOULT_DROPBOX_APP_KEY` (public; a provider without them is not offered). `VOULT_RELEASE=1` or a CI tag build fails without all three.
- Packaging: `VOULT_VERSION`, `VOULT_MAINTAINER`, `VOULT_SIGNING_KEY`, `VOULT_SIGNING_PASSPHRASE`.
- Tests: `VOULT_CASES`, `VOULT_SEED`, `VOULT_THREADS`, `VOULT_TEST_OUT`, `VOULT_BLESS` (rewrite recovery PDF test data).

## Trust boundaries (do not break)

- Only `voultd` holds keys. Clients get what is on screen. Lists never contain secrets; a secret is fetched one field at a time.
- Locking drops the root, epoch keys, signing and sealing keys, password key and all plaintext. Only the `net` key, member list and mailbox token stay in memory, so sealed frames still move. A restart starts locked.
- Nothing readable about the vault goes to disk: no titles, addresses, folder or computer names.
- Nothing is written to disk for a new vault until the recovery file is saved.
- The recovery slot is sealed to the recovery public key, never derived from the password.
- Everything from another computer or the mailbox is untrusted. The engine checks every frame. Parsers have size limits, never allocate from a claimed length and never panic.
- Every computer must compute the same result from the same frames. Frames are stored and forwarded as received, never re-encoded. Clocks never decide a conflict. `State` never depends on local data. A rule that affects a result goes in core DESIGN with a test.
- The socket checks the peer uid. The browser role has its own request type and decoder; do not give it app requests (export, devices, password).
- A page's origin is Chrome's `sender.origin`. The daemon re-checks the match before filling. Related addresses need "Use here?". Never fill on load, never submit.
- Adding a computer needs the number compared on both screens and **Allow**. No password-only restore.
- The app and `voult-cli` set `RLIMIT_CORE=1` (not 0, which apport ignores) and must stay dumpable; the daemon and the browser host are not dumpable.
- No telemetry and no requests for site icons.
- **Never log** passwords, plaintext, keys, tokens, OAuth codes, item titles, usernames, addresses or origins. Frame hashes, device tags, counts and error codes are fine.

## Gotchas

Running things:

- Never start `voultd`, `voult-tray` or `voult-app` on your own desktop without temporary `HOME`, `XDG_*` and `VOULT_DATA_DIR`. They use the real vault, and the app starts a daemon by itself.
- `voult-browser-host --install` writes into real browser profiles. A daemon run from `target/` does not.
- Release builds ignore `VOULT_LAN`: tests with release daemons must isolate the network (`daemon.isolate()`).
- `scripts/test-desktop/desktop.py` gives a private GNOME session. The first injected key or pointer event can be lost, and moving to the top-left corner triggers GNOME's hot corner.
- `.gitignore` lists `plans`: a new plan file needs `git add -f`.

GPUI (`docs/notes/gpui.md`):

- `gpui` and `gpui-component` pin each other: upgrade together. Without the `wayland` feature of `gpui_platform` no window ever appears.
- `open_window` returns a `Task`; dropping it cancels the window. A Wayland app cannot raise itself without recent input, so unlock and prompts are fresh processes.
- GPUI reports through `log`: without the logger, accessibility warnings are silent.
- A node needs both `.id()` and `.role()` to exist for screen readers. `position_in_set` is 0-based, `size_of_set` goes on the container.
- An app without focus cannot clear the clipboard. The daemon does it.
- `gpui::*` exports a `test` macro: import names one by one in test modules.

Network, browser, build:

- iroh: `presets::Minimal` with relays off (the default preset publishes addresses to third parties). Discovery is our own on `swarm-discovery`, IPv4, on listed interfaces; the stock mDNS crate fails when the LAN is not the default route. A rejected dialer still sees `connect()` succeed.
- Branded Chrome ignores `--load-extension`; tests use CDP `Extensions.loadUnpacked`.
- `content.js` must be one file with no imports. The host accepts only the ids in `ORIGINS` (`crates/voult-browser-host/src/main.rs`).
- A protocol change in `voult-proto` also goes into `apps/extension/src/background/protocol.ts` and the fakes (`fake_voultd.py`, `fake_browser_daemon.py`).
- The root `Cargo.toml` builds the crypto crates with `opt-level = 3` in dev; without it Argon2id takes many seconds.

Logging:

- `crates/logger` is the first-party API and the global `log` backend. Do not add `env_logger` or another backend. A module declares `const LOG: VoultLogger = Logger::create(VoultContext::...)`. Levels are `debug`, `log`, `warn`, `error`. Third-party debug and trace records are never written.

## Code Style

- Comment generously: explain operations and non-obvious logic, not every line. If code does something subtle (crypto steps, sync/conflict handling, SQL/Wayland quirks), say why in a comment.
- Log meaningfully: add logs for important events and state changes with correct severity levels (e.g. `error` for failures needing action, `warn` for recoverable anomalies, `log` for key lifecycle events). Don't log everything or noisy per-request details. Never log what the trust boundaries above list.

## Plans

When the user asks to "create a plan", "make a plan", "plan this", or otherwise explicitly requests a development plan:

- The plan MUST be written to a `.md` file in the repository.
- Prefer `plans/<descriptive-name>.md`.
- Create the `plans/` directory if necessary.
- Do not treat the chat response as the canonical copy of the plan.
- The Markdown file should contain the complete plan.
- Don't just transcribe the user's instructions into a plan: research the relevant code first, think through the approach, and proactively suggest alternatives or better ways to accomplish the goal (including trade-offs) before finalizing the plan.
- **Resolve every unknown before writing the file.** Once research is done, ask the user *all* remaining questions, using the `question` tool so options are easy to answer. Do not write the plan while any answer is still outstanding, and do not begin implementation with unresolved questions either.
- **No open questions in the plan doc.** Any uncertainty is settled with the user first and then recorded as a decided decision (with its rationale and the evidence that drove it), not parked as a TODO. A plan must be executable by someone who has no access to this conversation: if it needs a decision to proceed, the decision belongs in the question round, not in a trailing "Open questions" section.

### Plan Style

The taste every plan should aim for:

- Research-first: read the code and docs the plan touches (the design plan, DESIGN files, `docs/notes/`) before writing. Cite evidence as `file:line` so claims are checkable.
- Alternatives with verdicts: name the approaches considered, give each an honest trade-off, and recommend one explicitly. Rejected options stay in the plan with the reason (prevents re-litigation).
- Concrete over abstract: a files-to-touch index (new / edit / do-not-touch), exact message and format shapes, and real function/module names, never "update the daemon accordingly".
- Trust-boundary aware: state what the change must NOT break (the boundaries above) and call out new attack surface with mitigations.
- No compat baggage by default: this project has no releases. Change schemas and formats in place, no version bumps, no migrations, no legacy fallbacks, unless the user explicitly asks for backward compatibility.
- No new dependencies without justification: prefer owning small, auditable scripts over unmaintained third-party packages, especially on security-sensitive paths.
- No open questions section: every decision is settled with the user before the plan is written, then recorded in the plan as a decided choice with its rationale. Genuinely unknowable facts (an external API's undocumented limit) are stated as an explicit assumption plus the fallback the code takes when the assumption is wrong, never as a question.

### Phases

Break implementation into ordered phases (`M0` foundations/pipeline first, then feature slices, hardening/store-readiness last). Each phase states its scope plus acceptance criteria concrete enough to verify by hand (what to click, what to observe, what must fail cleanly). Phases are the agent's execution order: each one must leave the tree working.
