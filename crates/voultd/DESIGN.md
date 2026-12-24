# voultd and voult-store design

Fixes what plan sections 5, 9 and 10.1 leave open. Messages: `crates/voult-proto`.

## 1. Files

| Path | Content |
|---|---|
| `$XDG_DATA_HOME/voult/vault.db` (default `~/.local/share/voult/`, directory 0700, file 0600) | Everything below |
| `$XDG_RUNTIME_DIR/voult/daemon.sock` | Socket; `daemon.lock` next to it is `flock`ed so only one daemon runs |

`VOULT_DATA_DIR` overrides the data directory (tests, development). Logs go to stderr only.

SQLite: WAL, `synchronous=FULL`, `foreign_keys=ON`, `secure_delete=ON`. A reply that says a change is saved is sent only after the commit returned.

| Table | Columns |
|---|---|
| `frames` | `seq INTEGER PRIMARY KEY`, `hash BLOB UNIQUE`, `bytes BLOB` |
| `pending` | `hash BLOB PRIMARY KEY`, `peer TEXT`, `bytes BLOB`. At most 10,000 per peer, oldest dropped first |
| `local` | `key TEXT PRIMARY KEY`, `value BLOB`: the slots and settings below |
| `browsers` | `id TEXT PRIMARY KEY`, `secret_hash BLOB`, `name TEXT`, `approved_ms INTEGER` |

`local` keys: `vault_id`, `device_pubs`, `device_keys` (sealed), `password_slot`, `recovery_slot`, `settings`, `secret/<name>` (sealed: cloud tokens), `state/<name>` (non-secret sync state).

Nothing readable about the vault is stored: no titles, addresses, names of computers or folders. Browser names ("Chrome") and settings are plain.

## 2. Local keys

- Local root `R`: 32 random bytes, only ever in memory while unlocked.
- `device_keys` = `seal(derive(R, "device-keys"), aad = vault id, postcard(DeviceKeys))`. `secret/<name>` = `seal(derive(R, "local-secret"), aad = name, ..)`.
- Password slot: `{salt, params, sealed = seal(password_key, aad = "voult/1/password-slot" ‖ salt ‖ params, R)}`.
- Recovery slot: `hpke_seal(recovery.kem, "voult/1/recovery-slot", aad = device id, R)`. Rewritten when the current recovery key changes. It is only written to a key that the resolved membership says is current.
- Unlock: password → password slot → R → device keys → epoch keys from the log.
- Changing the password, on the computer where it happens: new salt, new R, reseal `device_keys` and every `secret/*`, new password and recovery slots, and the `PasswordSet` frame, all in one transaction.
- A `PasswordSet` from another computer that differs from the slot: re-encrypt the same R under the new key, and show `PasswordChangedElsewhere`.
- `ResetPassword`: the recovery file opens the recovery slot. Then as for changing the password.

## 3. Creating a vault

`PrepareVault` builds everything in memory and returns the PDF. `CommitSetup` creates the database under a temporary name, fills it in one transaction, syncs it, then renames it into place. Before that, nothing exists on disk, and quitting or crashing leaves nothing (a leftover temporary file is deleted at start).

## 4. Structure

- One **engine** thread owns the store and the vault, and handles requests one at a time from a channel. Argon2, SQLite and folding block only this thread.
- A Tokio runtime serves sockets, D-Bus and timers, and later sync. It talks to the engine by messages and never holds keys, except the `net` key and cloud tokens.
- `Engine` state: `NoVault { setup }`, `Locked { graph }`, `Unlocked { vault, root, .. }`, `Removed`. Lock drops everything but the graph.
- `voultd` uses a global allocator that wipes memory on free and on reallocation, so parsing buffers and temporary strings leave nothing behind. Key-holding pages are locked with `region` where practical.
- `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0` before anything else. The socket checks `SO_PEERCRED` uid. The browser role can send only `browser::Request` (separate type, separate decoder, 1 MiB limit).
- Restart always starts locked. `SIGTERM` and `Quit` lock first.

## 5. Locking

Sources: `logind` `PrepareForSleep(true)` (take a delay inhibitor so locking finishes first), logind session `Lock` and `LockedHint`, `org.gnome.ScreenSaver` `ActiveChanged(true)`, idle, `Lock`, `Quit`.

Idle: `org.gnome.Mutter.IdleMonitor` `AddIdleWatch` on GNOME; `ext-idle-notify-v1` elsewhere; otherwise time since the last request that shows user activity. A missing source is logged once and does not stop the others. A changed setting applies at once.

## 6. Unlock window

`RequestUnlock` starts `voult-app --unlock` (path: `VOULT_APP`, else next to `voultd`), a new process with a new window each time (plan 11.2), and waits for `Unlocked` or for that process to exit. One at a time: further requests wait for the same window. `BrowserRequest` and `JoinRequest` start `voult-app --prompt` the same way when no app is connected.

## 7. Browsers

`Connect { secret }`: the daemon looks up `SHA-256("voult/1/browser" ‖ secret)`. Unknown: raise `BrowserRequest`, answer `NeedsApproval`, and after approval send `BrowserApproved`. One prompt at a time, at most three refusals in 10 minutes. The secret must be at least 32 characters.
Approving needs the vault to be unlocked. Every other browser request checks approval again, so removing a browser takes effect at once.

## 8. Clipboard

Plan 11.5. `Copied { text }` keeps only a SHA-256 of the text. After the configured time, and on lock, the daemon reads the clipboard and replaces it with empty text if the hash still matches. A newer `Copied` replaces the timer. On GNOME this goes through the X11 clipboard (`x11rb`, `DISPLAY`), which mutter keeps in step with Wayland's; where the compositor offers `ext_data_control_manager_v1`, that is used first. If neither exists, log it once. The offer must not contain the secret, and must stay up long enough for the compositor's clipboard keeper to pick up the empty text.
