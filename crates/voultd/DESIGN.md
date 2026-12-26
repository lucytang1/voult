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
| `pending` | `hash BLOB PRIMARY KEY`, `peer TEXT`, `bytes BLOB`. At most 10,000 and 32 MiB per peer, oldest dropped first; the whole mailbox counts as one peer |
| `local` | `key TEXT PRIMARY KEY`, `value BLOB`: the slots and settings below |
| `browsers` | `id TEXT PRIMARY KEY`, `secret_hash BLOB`, `name TEXT`, `approved_ms INTEGER` |

`frames` also has the `noted` and `shown` marks of core DESIGN 4.8. The engine writes frames only through `engine/ledger.rs`, which holds the store and hands it out read-only: every write notes what counted and checks `state/standing` for an undone "Take back control".

`local` keys: `vault_id`, `device_pubs`, `device_keys` (sealed), `password_slot`, `recovery_slot`, `secret/<name>` (sealed: cloud tokens), `state/<name>` (settings, and non-secret sync state).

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
- A key never moves by value: every key type of `voult_core::crypto` holds its bytes in an allocation of its own, filled in place and wiped on drop.
- Handlers run in stack frames below the engine loop (`#[inline(never)]`), and after everything it runs the loop zeroes the stack under itself (`engine/stack.rs`), which no `Drop` reaches.
- `voultd` takes only `--help` and `--version`; anything else exits before the daemon does anything.
- A daemon whose `daemon.lock` has gone (the runtime directory was deleted) notices within 30 s and quits: no client can reach it, and a second one could start beside it.
- `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0` before anything else. The socket checks `SO_PEERCRED` uid. The browser role can send only `browser::Request` (separate type, separate decoder, 1 MiB limit).
- Restart always starts locked. `SIGTERM` and `Quit` lock first.

## 5. Locking

Sources: `logind` `PrepareForSleep(true)` (take a delay inhibitor so locking finishes first), logind session `Lock` and `LockedHint`, `org.gnome.ScreenSaver` `ActiveChanged(true)`, idle, `Lock`, `Quit`.

Idle: `org.gnome.Mutter.IdleMonitor` `AddIdleWatch` on GNOME; `ext-idle-notify-v1` elsewhere; otherwise time since the last request that shows user activity. A missing source is logged once and does not stop the others. A changed setting applies at once.

## 6. Unlock window

`RequestUnlock` starts `voult-app --unlock` (path: `VOULT_APP`, else next to `voultd`), a new process with a new window each time (plan 11.2), and waits for `Unlocked` or for that process to exit. One at a time: further requests wait for the same window. `BrowserRequest` and `JoinRequest` start `voult-app --prompt` the same way when no app is connected. With an app connected they are asked in its window: it answers `PromptSeen` once the question is on screen in a focused window. Without that within one second (behind another window, another workspace), the daemon raises a notification, whose click starts `--prompt` with the activation token; answering the prompt withdraws it. `PromptSeen` is not user activity.

The daemon starts `voult-tray` (`VOULT_TRAY`, else next to `voultd`) once its socket is open. The tray ends when the daemon does.

## 7. Browsers

`Connect { secret }`: the daemon looks up `SHA-256("voult/1/browser" ‖ secret)`. Unknown: raise `BrowserRequest`, answer `NeedsApproval`, and after approval send `BrowserApproved`. One prompt at a time, at most three refusals in 10 minutes. The secret must be at least 32 characters.

The prompt shows what the daemon can check itself beside what is only claimed. The name comes from the extension and is presented as a claim. The program is read from the peer: the parent of `voult-browser-host` (the daemon's own sibling), else the peer's own executable. It does not prove who is asking. Residual risk: a program of the same user can start the real browser with its own profile and extension, or control or inject into it, and the path then truthfully says it is that browser. Approval therefore rests on the user having just set up the extension, which the prompt says.
Approving needs the vault to be unlocked. `OpenApp` needs no approval and works without a vault: it is the button of "Set up Voult first" and "This computer was removed", and only shows a window. Every other browser request checks approval again, so removing a browser takes effect at once.

## 8. Clipboard

Plan 11.5. `Copied { text }` keeps only a SHA-256 of the text. After the configured time, and on lock, the daemon reads the clipboard and replaces it with empty text if the hash still matches. A newer `Copied` replaces the timer. On GNOME this goes through the X11 clipboard (`x11rb`, `DISPLAY`), which mutter keeps in step with Wayland's; where the compositor offers `ext_data_control_manager_v1`, that is used first. If neither exists, log it once. The offer must not contain the secret, and must stay up long enough for the compositor's clipboard keeper to pick up the empty text.

## 9. Export and reading it back

`"VOULTEXP" ‖ 0x01 ‖ vault id (32) ‖ u16 LE n ‖ sealed key (n bytes) ‖ body`. A random 32-byte key is sealed to the current recovery key with `hpke_seal(recovery.kem, "voult/1/export-key", aad = the first 41 bytes)`. `body` = `seal(key, aad = everything before it, JSON)`, where the JSON is `{items: [{kind, title, username, password, urls, sso, notes, folder, favicon, created_ms, modified_ms}], folders: [[id, name]]}`: current values of items not in the trash. A password with two versions at once is two items, the second ending in `(recovered copy)`. A computer that is not a member exports `Vault::salvage` of its marks, trashed items in a folder `Trash (recovered)`. A file our import would refuse for its size is not written. `.voult` needs a current recovery key (`Code::RecoveryFile` otherwise; CSV still works). The recovery file that was current at export time opens it; replacing the file later does not. The format is written and read in `voult-core/src/import/voult.rs`.

CSV export uses Chrome's columns (`name,url,username,password,note`), several addresses as lines in one field, then `type` (`login` or `note`) and `folder` (its name). Chrome reads columns by name and ignores ones it does not know (`csv_password_sequence.cc`). Sign-in methods are not in the CSV; the app says so. Values are never altered, so a field starting with `=`, `+`, `-` or `@` may be read as a formula by a spreadsheet; the app's warning says so.

Both kinds need the master password and create the file with mode 0600. An existing file is refused (`Code::Exists`) unless the request says the user confirmed replacing it (`overwrite`); then a temporary file beside it takes its place by rename, so a failure leaves the old one whole.

Both are import sources, for this vault or any other. `PreviewImport` of a `.voult` file answers `NeedsRecoveryFile` until the request carries that file's bytes; the errors tell a file that is not a recovery file, one that does not open this export, and a damaged export apart (a damaged vault id or sealed key looks like the wrong file). A file with exactly the seven CSV columns above is read as Voult's. Both go through the rules of every other source: new item ids, folders matched by name or created, the same size limits, web addresses reduced to origins. Other addresses are kept as they were saved (in another product's file they move to the notes), except those that would run code or read a file. Items alike within one of these files are all imported; only those already in the vault count as duplicates. Not carried over: creation and change times, history, the trash and folders without items.

## 10. Taking back control and the recovery file

- `TakeBackControl.history` names removed computers whose saved data counts again; this computer's old identity is always included. It is refused for a file off the root line, which can only remove. `TakeBackChoices` lists both kinds of computer; on a removed one it needs the password.
- Undone: the `Reset` that was the base no longer is and the new base does not follow it, or this computer was a member and is now neither a member nor in `removed`. `Status.take_back_undone` stays, also while locked or removed, until `DismissTakeBackUndone` or a new take back.
- `Notice::RecoveryFileReplaced { device_name, at_ms }` when the current key changes to one that another computer's rotation named.
- A restore with an older file that can only remove is refused when the file is chosen.

## 11. Syncing and joining

`src/sync.rs` runs on the Tokio runtime: the local network carrier, the mailbox loop, sign-ins and both join carriers. The engine tells it what may run (`Peers`, and `Wanted`: unlocked, the **Sync on local networks** setting, the connected mailbox, stopped) and sends it commands; it reports back with jobs on the engine thread, which also serves `voult_sync::Log`. Every decision about the vault is the engine's (`engine/{link,join,sync}.rs`).

- The mailbox connection (`secret/mailbox`: provider and refresh token or folder) stays in memory while locked. Made before a vault exists (joining, restoring), it is sealed when the vault is written.
- A removed computer stops everything and drops the connection in memory at once. The sealed copy is deleted at once, also while locked: deleting it needs no key. `StartOver` deletes the database files.
- Joining: the new computer writes nothing before `FinishJoin` has checked the password against the record in the received log; `Store::create` then puts the whole vault in place with one rename. The inviting computer stores `Add` before anything is sent, and over the mailbox uploads the log before `Welcome`.
- A request the inviter does not take on loses its carrier: at once when unlocked, at the unlock otherwise. A carrier that is cut (mailbox disconnected, **Add on this network** ended) withdraws its question. Mailbox writes and the reading of packs during a join are tried four times.
- After **Allow** the transfer goes on through a lock: the frames are public or sealed, so no key is kept for it. Before `Welcome` over the mailbox, rounds are repeated until one leaves nothing out (up to 5 minutes).
- `CancelJoin` closes the carrier, so the other computer drops its question at once.
- Restore from the mailbox: `Vault::recover`, or `take_back_control` keeping only this computer when the file is retired but may still reset.
- Debug builds only: `ConnectMailbox { folder }` followed by `MailboxCode { path }`; `VOULT_LAN=off`; `VOULT_CLOUD_URL` points both providers at `scripts/test-sync/fake_cloud.py`.
