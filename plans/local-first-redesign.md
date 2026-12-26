# Voult local-first redesign

**Status:** design agreed on 2026-12-24. Implementation in progress on `feat/local-first-redesign`; M0 results are in section 14.
**Replaces:** the localhost server + Expo web app architecture. Where this plan and `AGENTS.md`, `apps/client/architecture.md`, `apps/client/conflict-resolution.md` or `SESSION_ARCHITECTURE_PLAN.md` disagree, this plan wins.
**Scope:** daemon, storage, sync, device trust, recovery, GPUI app, tray, Chrome extension.

---

## 1. Goal

A password manager with no central authority that feels as seamless as 1Password or Proton Pass.

"No central authority" means that no server decides what is true, and no party except the user's own computers and recovery file can read the vault. It does not mean "nothing in the middle": two computers that are never online together need somewhere to leave messages. Voult uses the user's own Drive or Dropbox for that, optionally.

### 1.1 Acceptance walkthroughs

1. **First computer.** Choose a password, save the recovery file, optionally connect Drive/Dropbox, add the browser extension. No email, no ids, no codes.
2. **Second computer.** Sign in to Drive, click **Allow** on the first computer after comparing a number, type the master password. The vault is there.
3. **One lock.** Unlocking the app unlocks the extension. Locking either locks both.
4. **Signing in to a site.** Click the field, pick the account, it fills. If locked, the unlock window appears first.
5. **Forgotten password.** Open the recovery file, choose a new password. Works offline.
6. **Every computer lost.** With a mailbox: sign in, open the recovery file, choose a password.

---

## How it works, in pictures

This part explains the design in plain words. Sections 2 to 15 hold the exact rules, and they win if a picture simplifies something. The interface pictures are sketches, not final designs.

### The big change: one copy, one lock

Today the web page, the local server and the extension each keep a copy of the vault and each decide when to lock. Keeping three copies in agreement is where most of the complexity comes from.

In the new design a small background program, the **daemon** (`voultd`), is the only part that holds your vault. The app, tray icon and extension are windows onto it. Unlock once and all of them are unlocked.

![Today each computer has three copies of the vault, each with its own lock. In the new design the daemon holds the only copy.](local-first-redesign/01-today-vs-new.svg)

### How the parts connect

Every computer has a full copy of the vault and equal rights. None of them is the "main" one, and any of them works with no internet.

Computers on the same network talk directly. When they are not online together, they leave encrypted changes in your Drive or Dropbox. Drive carries the changes but cannot read them or decide which one wins.

![Each computer's daemon talks to its own app, tray and extension, directly to other computers on the same network, and through Drive or Dropbox otherwise.](local-first-redesign/02-system.svg)

*Exact rules: sections 4, 8 and 9.*

### What your password unlocks

Think of a box inside a box. Your password opens a key that exists only on this computer. That key opens the **vault key**, which all your computers share, and the vault key opens your logins.

This is why changing your password is quick: only the outer box is replaced. It is also why someone who gets into your Drive cannot try guessing your password there, because nothing in Drive is locked with it.

![The master password or recovery file opens the computer's key, which opens the vault key, which opens the vault.](local-first-redesign/03-keys.svg)

When Voult locks, the daemon forgets almost everything:

| Forgotten when locked | Kept in memory while locked |
|---|---|
| Your password and the keys made from it | The key that identifies this computer on the network |
| The vault key | The list of your computers |
| Every decrypted login | The Drive or Dropbox sign-in |

What is left can receive encrypted changes but cannot open them. So a locked computer still keeps up, and the changes appear when you unlock it. After a restart nothing is in memory, so syncing starts again at the first unlock.

*Exact rules: section 5.*

### Signing in to a site

The extension stores no logins. It asks the daemon, and it gets account names first. A password leaves the daemon only after you pick an account, and only for the site you are on.

![Filling a login in eight steps, with an unlock window in between if Voult is locked.](local-first-redesign/04-sign-in.svg)

The daemon checks the site's address a second time just before handing over the password, in case the page changed. A lookalike address gets no suggestions. A related one, such as `accounts.github.com` for a login saved on `github.com`, shows "Use here?" first.

*Exact rules: section 10.*

### Adding a second computer

Three things have to happen: sign in to Drive, click **Allow** on a computer you already use, and type your master password.

![Both computers show the same number. You compare them and click Allow on the old one, then type the master password on the new one.](local-first-redesign/05-add-computer.svg)

- **Why the number?** Someone who broke into your Drive could send a join request too. Their computer would show a different number from the one on your screen.
- **Why Allow, when there is already a password?** Allow is the real protection. Without it, a copy of the vault in Drive could be attacked by guessing passwords for years.
- **No Drive?** On the old computer choose **Devices → Add on this network**. The rest is the same.
- **Old computer gone?** Use the recovery file instead.

*Exact rules: section 7.3.*

### Syncing when the computers are never on together

A saved change goes into the mailbox as a new sealed file, and nothing in the mailbox is ever overwritten. That is why two computers can both upload without damaging each other's work. If the folder is emptied, the computers simply upload everything again.

![The laptop leaves a sealed change in the mailbox on Monday. The desktop picks it up on Tuesday while the laptop is off.](local-first-redesign/06-mailbox.svg)

*Exact rules: section 8.*

### When two computers change the same thing

Voult saves each change as a small step that remembers which step came before it, much like Git. When two computers meet, they swap the steps they are missing. Then each works out the result with the same fixed rules, so they always agree.

![Two offline password edits join up. Both computers show one password and mark the login Two versions.](local-first-redesign/07-merge.svg)

Clocks are never used to choose a winner, because one computer with a wrong clock could silently throw away your newest password. For two different passwords, Voult shows one, marks the login **Two versions**, and keeps the other so you can choose.

*Exact rules: section 6.*

### Removing a lost or stolen computer

Removing a computer replaces the vault key. Your other computers and the recovery file get the new one, and the removed computer does not. Everything saved from then on is unreadable to it.

![After removal, the laptop, desktop and recovery file hold vault key 2. The stolen laptop has only vault key 1.](local-first-redesign/08-remove-computer.svg)

No password manager can take back what a stolen computer already copied. If it was locked, the thief still has to guess your master password. If it was unlocked, change the listed passwords.

*Exact rules: sections 7.2 and 7.4.*

### When something is lost

![A decision tree: the recovery file with a computer or Drive restores the vault. Without the file you need both the password and a computer.](local-first-redesign/09-recovery.svg)

The recovery file can open your vault without the password, so keep it somewhere other than the Drive account that holds your mailbox.

*Exact rules: section 7.5.*

### What it looks like

The main window has folders on the left, logins in the middle and details on the right. It uses the current palette.

![Sketch of the main window.](local-first-redesign/10-main-window.svg)

These are the small windows you meet most often:

![Sketches of the unlock window, the join request and the extension suggestions.](local-first-redesign/11-small-windows.svg)

*Exact rules: sections 10.5 and 11.*

### Words used in the exact rules

| Word | Meaning |
|---|---|
| Daemon | The background program that holds the vault |
| Frame | One saved, signed change |
| Mailbox | The Drive or Dropbox folder where sealed changes wait |
| Pack | One mailbox file holding several frames |
| Epoch, epoch key | The period between two removals, and the vault key used during it |
| Local root | The key that exists only on one computer |
| Fold | Working out the current vault from all the frames |

---

## 2. What is wrong today

| Problem | Evidence |
|---|---|
| Two computers cannot stay in sync. The local server is the write authority; a cloud copy that moved is refused, never merged | `apps/server/src/cloud/mirror.rs:11`, `:22-29` |
| The user authenticates to their own computer. Verifiers, cookies, lock epochs, pairing codes and recovery challenges guard a database file the same user can read | `apps/server/src/endpoints/{auth,lock,pair,recovery}.rs` |
| Three replicas per computer (server, web, extension), each with its own keys, lock timer and sync logic | `apps/client/src/lib/sync/`, `apps/extension/src/background/vault.ts` |
| The master password does not protect the disk. The browser keeps the device key and the vault key it unwraps in the same IndexedDB, including while locked | `apps/client/src/lib/crypto/device-key.ts` |
| A cloud backup can be attacked by guessing, because it contains the password-wrapped vault key | `apps/server/src/cloud/package.rs:88`, `:150-193` |
| Conflict rules depend on a server serialising writes | `apps/client/conflict-resolution.md` section 5 |
| The item page shows invented metadata | `apps/client/src/app/home/index.tsx:859`, `:866`, `:873` |

---

## 3. Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | One daemon per computer owns keys, storage, locking and sync. App, tray and extension are thin clients | One unlock, one lock, one copy of the logic |
| D2 | Voult writes its own code. Deadbolt is a source of ideas, not a dependency | User decision |
| D3 | Libraries are still used for cryptographic primitives, SQLite, QUIC transport and UI widgets | Homemade primitives would make Voult less safe |
| D4 | Drive/Dropbox is an optional encrypted **mailbox**, never an authority | Solves "never online together" without a Voult server |
| D5 | The first release has no Voult-run server or relay | User decision. A relay can be added later purely for speed |
| D6 | No password-only restore on a new computer | Removes the offline-guessing target in section 2 |
| D7 | Adding a computer: cloud sign-in, compare a number and click **Allow**, type the shared password | User decision. Needs no typed code, no PAKE and no lookup server |
| D8 | All of a user's computers share one password. A change reaches the others after they unlock and sync | User decision |
| D9 | The extension needs the Voult app and stores no vault | User decision. Makes a single unlock possible |
| D10 | One vault with folders. Every record carries a `vault_id`, so more vaults can come later | Smaller first release without blocking sharing |
| D11 | Sync continues while locked | Otherwise computers must be *unlocked* at the same time |
| D12 | An edit beats a concurrent delete | An unwanted item returning is better than a lost password |
| D13 | Clocks never decide a conflict | A wrong clock could silently discard the newest password |
| D14 | Related addresses (`accounts.example.com` for `example.com`) are offered behind "Use here?" and remembered | Exact-only matching looks broken to users; silent matching is unsafe |
| D15 | No TOTP, no passkeys in this plan. Item fields are open and typed so both can be added without a format change | User decision: likely in the first public release, planned separately |
| D16 | No localhost web UI | User decision; revisit later |
| D17 | **Linux first.** Core crates are built and tested on macOS in CI, but no macOS app ships until someone can test it on a real Mac | No Mac is available. Shipping an untested password manager is not acceptable |
| D18 | Old formats, vaults and code are dropped. No migration | User decision |
| D19 | The existing colour palette stays; layout and components are redesigned | User decision |
| D20 | iCloud is not supported | No usable access from Linux |

### 3.1 Alternatives rejected

| Option | Why not |
|---|---|
| Extension as its own synced device (Deadbolt's current design) | Works without the app, but means a second password entry, a second vault copy and a second lock timer |
| Extension talks to the daemon over localhost HTTP | Any local process can take the port, and every web page can attempt requests. Native messaging has neither problem |
| Deadbolt's typed short code (SPAKE2) | More friction, needs an address lookup service, and the Rust `spake2` crate states it has never been audited |
| Password-only import from Drive | Leaves a file anyone with Drive access can guess against forever. Changing the password later does not help |
| Keep one encrypted vault file with compare-and-swap | Every simultaneous edit is a whole-file conflict. This is the current dead end |
| Automerge, Loro or another CRDT library | Our data is flat registers. A general CRDT adds a large dependency and still leaves signing, membership and key rotation to us |
| Per-author sequence numbers and version vectors | Restoring a laptop from backup reuses numbers and looks like fraud. A hash graph (section 6) makes that harmless |
| Seniority rules for removing devices | Complex, and the recovery file already gives an unambiguous authority |
| Custom on-disk file format | SQLite already gives crash safety |

---

## 4. Architecture

```
 voult-app (GPUI) ───┐
 voult-tray ─────────┤  Unix socket, one protocol
 voult-cli (dev) ────┼───────────────────────────► voultd ──► SQLite (encrypted frames)
 voult-browser-host ─┘                               │
        ▲ stdio (native messaging)                   ├──► other computers, same network (QUIC)
        │                                            └──► mailbox: Drive / Dropbox (optional)
 Chrome extension
```

| Process | Lifetime | Holds secrets? |
|---|---|---|
| `voultd` | Starts at login, locked. Runs until **Quit** | Yes, the only one that holds keys |
| `voult-app` | Runs while a window is open | Only what is on screen |
| `voult-tray` | Runs with the daemon | No |
| `voult-browser-host` | Started by Chrome, one per browser profile connection | Passes messages through; stores nothing |

**Quit** in the tray stops the daemon and therefore the extension. Closing the window does not.

### 4.1 Crates

A new Cargo workspace at the repository root.

| Crate | Contents |
|---|---|
| `crates/voult-core` | Pure logic with no I/O: crypto, frames, graph, membership, fold, items, site matching, generator, recovery file, importers |
| `crates/voult-store` | SQLite storage, local sealed state |
| `crates/voult-sync` | Mailbox trait, Drive, Dropbox, local network, join protocol |
| `crates/voult-proto` | Messages between daemon and clients |
| `crates/voultd` | The daemon |
| `apps/desktop` (`voult-app`) | GPUI app |
| `apps/tray` (`voult-tray`) | Tray icon |
| `crates/voult-browser-host` | Native messaging bridge |
| `crates/voult-cli` | Developer and test tool |
| `crates/logger` | Existing. Add a `VoultContext` enum; drop `ServerContext`/`LauncherContext` in M8 |

`voult-core` must not depend on `tokio`, `rusqlite`, `iroh`, `reqwest` or `gpui`. This keeps it testable and portable to mobile later.

### 4.2 Dependencies

Versions checked on crates.io on 2026-12-24.

| Need | Crate |
|---|---|
| Password hashing | `argon2` 0.6 |
| Encryption | `chacha20poly1305` 0.11 (XChaCha20-Poly1305) |
| Signatures | `ed25519-dalek` 3 |
| Sealing to a public key | `hpke` 0.15, default features off, `x25519` + `chacha` + `alloc` + `getrandom` |
| Hash, KDF | `sha2`, `hkdf` 0.13 |
| Memory hygiene | `zeroize`, `region` (page locking) |
| Encoding | `postcard` for frames, `serde_json` for IPC |
| Storage | `rusqlite` 0.44, bundled SQLite |
| Local network | `iroh` 1.7 (`presets::Minimal`, relays disabled), `swarm-discovery` 0.6 behind our own iroh address lookup (see M0 results) |
| HTTP | `reqwest` 0.13 |
| UI | `gpui` 0.3 + `gpui_platform` 0.3 with its `wayland` and `x11` features, `gpui-component` 1.1 (pins `gpui =0.3.0`) |
| Tray on Linux | `ksni` 0.3 (pure D-Bus; removes the GTK/libappindicator dependency of `launcher/`) |
| Desktop signals | `zbus` 6 |
| Site matching | `psl` 2.1 |
| Password strength | `zxcvbn` 3 |
| Tests | `proptest` |

GPUI and `gpui-component` must be upgraded together because the latter pins the former exactly.

**Why `iroh` when there is no relay:** it gives encrypted QUIC connections addressed by public key plus local discovery, and adding a relay later is configuration, not a rewrite. `presets::Minimal` is required: the default `presets::N0` publishes addresses to a third-party DNS service and uses third-party relays.

---

## 5. Keys

All derivations use HKDF-SHA256 with distinct labels, prefixed `voult/1/`.

| Key | What it is | Where it lives |
|---|---|---|
| **Device keys** | Three independent random keypairs: `sign` (Ed25519), `kem` (X25519), `net` (Ed25519, transport identity) | Sealed under the local root |
| **Local root** | Random 32 bytes per computer | Never stored in the clear |
| **Password slot** | Local root encrypted under the password key | SQLite |
| **Recovery slot** | Local root sealed to the recovery **public** key | SQLite. Can be created without the recovery file present |
| **Password key** | `Argon2id(password, salt)`, then HKDF | Derived on unlock; also carried encrypted in the log (5.2) |
| **Epoch key** (the "vault key" in the pictures) | Random 32 bytes that encrypts vault data. A new one is made on every removal | Sealed to each member and to the recovery public key |
| **Recovery secret** | 160 random bits, in the PDF only | The user's file. HKDF derives an Ed25519 and an X25519 keypair from it |

**Argon2id parameters:** 256 MiB, 3 passes, 4 lanes, 16-byte salt. Native code does not need the 19/32/64 MiB browser ladder in `packages/vault-core/src/kdf.ts`. Parameters are stored with the salt so they can be raised later. Readers reject anything below 64 MiB / 3 passes, so a tampered file cannot weaken them.

### 5.1 Unlock

1. Derive the password key and open the password slot to get the local root.
2. Open device keys, epoch keys and cloud tokens.
3. Decrypt and fold the log into memory.

A wrong password fails at step 1. There is no separate verifier.

### 5.2 One password across computers

The salt and parameters are shared by all of a user's computers. Changing the password writes a `PasswordSet { salt, params, password_key }` operation *inside an encrypted data frame*. When another computer is unlocked and receives it, it re-encrypts its own password slot and shows "Your Voult password was changed on *Laptop*".

- A locked computer cannot apply the change, so it still accepts the old password. The unlock error therefore says: "If you changed your password on another computer, use the old one here once."
- Two simultaneous changes resolve like any other field (6.3), with a notice on both computers.
- Changing the password also generates a new local root on that computer.
- **Exposure:** only someone who can already read the vault can read `password_key`. It never appears in the mailbox outside encrypted data.

### 5.3 What is available while locked

Locking erases the local root, epoch keys, `sign`, `kem`, the password key and all decrypted data. The daemon keeps the `net` key, the member list and cloud tokens **in memory only**, so encrypted frames still move. After a restart, sync resumes at the first unlock.

---

## 6. Change log

The vault is a set of immutable signed **frames** forming a hash graph, like git commits.

```rust
struct Frame {
    version: u8,            // 1
    vault_id: [u8; 32],     // SHA-256 of the genesis frame (all zeros in genesis itself)
    kind: FrameKind,        // Member | Data
    author: DeviceId,       // SHA-256 of the author's public keys
    parents: Vec<Hash>,     // hashes of the current heads, sorted
    depth: u64,             // 1 + max(parent.depth)
    epoch: Option<EpochId>, // Data only
    created_ms: u64,        // display only, never used for ordering
    body: Vec<u8>,          // Member: plain. Data: XChaCha20-Poly1305
    signature: [u8; 64],    // over every byte above
}
```

- A frame's hash covers its exact bytes. Frames are stored and forwarded as received, never re-encoded.
- Data bodies are padded to size buckets (256 B, then powers of two) and authenticated with the header as associated data.
- `Member` bodies are readable so a locked computer can follow membership. They contain public keys and sealed keys only. **Device names live in encrypted data.**
- `depth` is recomputed on receipt; a mismatch rejects the frame.
- A frame whose parents are missing waits in a pending table and is requested from peers.
- Limits: 1 MiB per frame, 64 parents, 10,000 pending frames per peer. Oversized input is rejected before parsing.

**Restored backups are harmless.** If a laptop is restored from last week, its next edit is simply a concurrent branch. Nothing is numbered, so nothing collides.

### 6.1 Operations

Each operation is `{ type: u16, bytes }`. Unknown types are preserved and ignored, so an older app does not destroy newer data.

| Operation | Effect |
|---|---|
| `Set { item, field, value }` | Writes one item field, including `folder` |
| `Trash { item }`, `Restore { item }`, `Purge { item }` | Item lifecycle |
| `FolderSet { folder, name }`, `FolderTrash { folder }` | Folders |
| `VaultSet { key, value }` | Vault name, mailbox hint, device names |
| `PasswordSet { .. }` | Section 5.2 |

### 6.2 Items

An item has a `type` (`login` or `note`) and named, typed fields: `text`, `secret`, `url_list`, `note`, `sso_list`. Login fields are `title`, `username`, `password`, `urls`, `sso`, `notes`, `folder`, `favicon`. The "one item = one account" and SSO rules in `packages/vault-core/src/schema.ts` carry over unchanged.

Created and modified times come from `created_ms` of real frames and replace today's invented values.

### 6.3 Merge rules

A write **supersedes** another when the other is among its ancestors. Writes with no such relation are **concurrent**.

| Case | Result |
|---|---|
| Different fields | Both kept |
| Same field | Winner: greater `depth`, then greater frame hash. The other value stays in history |
| `password`, concurrent, different values | As above, plus the item is flagged "Two versions". The next write to the field clears the flag |
| Edit vs trash | An item is trashed only if **every** write to it is an ancestor of some `Trash`. A concurrent edit therefore brings it back |
| Purge | Same rule as trash, using `Purge` |
| Same login saved twice | Both kept. The app offers to merge |
| Folder deleted | One frame holds `FolderTrash` and `Trash` for each item in it. An item concurrently moved in survives as Unfiled |

Every rule is a function of the frame *set*, not of arrival order. That is the property tests must prove.

### 6.4 No log compaction in the first release

A login edit is well under 1 KB, so heavy use is a few MB per year. The complete log stays on disk.

**Honest consequence:** "Delete permanently" removes an item from Voult everywhere, but its encrypted bytes remain in the log. The confirmation text says so, and advises changing the password if it matters.

Performance budget: 20,000 frames decrypt and fold in under 500 ms, excluding Argon2id. If that is missed, add a local cache sealed under the local root. It is not a format change.

---

## 7. Devices and trust

### 7.1 Member operations

| Operation | Signed by |
|---|---|
| `Genesis { recovery_pub, first_device, epoch }` | Recovery key |
| `Add { device_pubs, sealed_epoch_keys }` | A member, or the recovery key |
| `Remove { device, new_epoch }` | A member, or the recovery key |
| `Epoch { sealed_keys, commitment }` | A member, or the recovery key |
| `Share { epoch, sealed_key }` | A member. Gives a missing key to a device that needs it |
| `Reset { members, new_epoch }` | Recovery key only |
| `RotateRecovery { recovery_pub, epoch }` | A member, optionally co-signed by the old recovery key |

### 7.2 Rules

The exact rules, their reasons and every limit are in `crates/voult-core/DESIGN.md` sections 4 and 9. That text decides where this summary is shorter. Changes made while building are listed in 7.6.

1. An operation is valid only if its signer was a member in that operation's own ancestors, or is the current recovery key. The one exception: a recovery key that was replaced *without* its own co-signature may still sign `Reset` (7.5).
2. **Removal wins.** An `Add` signed by a device that is concurrently removed is invalid, as is everything that added device did.
3. Data from a removed device counts only if it is an ancestor of the removal. Unseen edits are ignored. The Remove dialog shows "Last synced 3 days ago" for this reason.
4. A removed device id can never return. Rejoining creates a new identity.
5. If two devices remove each other concurrently, both are out.
6. `Reset` overrides every member operation that is not its ancestor. This is how the recovery file outranks devices. It does so only for a file on the *root line*: the first file, and each one that replaced the one before it with that one's signature (7.6).
7. **Clean epoch rule.** Before writing data, a device needs an epoch whose recipients are all current members. If none exists, for example after two concurrent removals, it creates one. If several exist, the lowest epoch id is used.

**Accepted limit:** a thief who extracts keys from an *unlocked* computer can sign removals that look concurrent with their own removal and push the user's other computers out. They gain no new data. The recovery file restores control. A rule based on arrival order would stop this, but would also let honest computers disagree forever about who is a member.

### 7.3 Adding a computer

The number check follows the commit-then-reveal pattern of Bluetooth numeric comparison. `N` is the new computer and `E` an existing one.

```
N → E   Hello   { session, commitment = H("join" ‖ N_pubs ‖ N_name ‖ r_N) }
E → N   Reply   { session, vault_id, E_pubs, r_E }
N → E   Reveal  { session, N_pubs, N_name, r_N }        E checks the commitment
both            number = first 6 digits of H(entire transcript)
                E shows: "MacBook wants to join. Does it show 482 913?"  [Allow] [Don't allow]
E → N   Welcome { sealed to N_kem: genesis chain, Add frame, epoch keys, password record }
N               checks the chain, asks for the master password, only then writes to disk
```

- `N` commits before seeing `r_E`, so someone in the middle gets one blind guess per attempt: one in a million.
- `E` must be unlocked. A request that arrives while locked shows a notification and waits.
- One pending request at a time; three failures pause requests for 10 minutes. Requests expire after 10 minutes.
- The prompt always says: "Only allow this if you're setting up a computer right now."
- The master password on `N` is checked against the password record in the Welcome. This is a consistency check, not a defence: a modified client could skip it. **Allow** is the security decision.
- If `N` is abandoned after Allow, it appears under Devices and can be removed.

**Carriers.** The same messages travel in two ways:

| | Mailbox | Same network |
|---|---|---|
| Start | `N` signs in to Drive/Dropbox and finds the vault | On `E`: **Devices → Add on this network**, which makes it discoverable for 10 minutes |
| Transport | Small `join-*` files, deleted afterwards | iroh stream, `voult/join/1` |
| Speed | Both sides check every 3 s once a session starts | Immediate |

Same-network joining needs the extra click so that computers do not show prompts for everyone on a shared Wi-Fi. While waiting on the mailbox, `N` shows "Open Voult on your other computer", because opening Voult makes `E` check immediately.

### 7.4 Removing a computer

`Remove` creates a new epoch sealed to the remaining members and the recovery key, and closes open connections. The app then:

1. Lists every login that computer could read, with **Change password** links.
2. Explains that Drive must be reconnected. Google's revocation covers the whole app grant, so revoking the stolen computer's access disconnects every computer.
3. Suggests changing the master password if the computer was unlocked or someone knew the password.

### 7.5 Recovery

| Situation | Flow |
|---|---|
| Forgot password, computer available | Recovery file opens the recovery slot, then a new password. Offline |
| Lost every computer, mailbox exists | Sign in, provide the file. It opens the epoch keys and signs `Add` for this computer. The app asks whether to remove the others |
| Stolen computer is interfering | **Take back control** signs `Reset` |
| Lost the file, know the password | `RotateRecovery` from Settings |
| Lost everything, no mailbox | Not recoverable. Said plainly during setup |

**Rotating without the old file** means future epochs are no longer sealed to the old key, so an old file cannot read new data. It keeps its right to `Reset`, because otherwise a thief at an unlocked computer could rotate the user's file away. Rotating *with* the old file co-signs and retires it fully.

**The file.** The owned PDF writer/reader in `packages/vault-core/src/recovery-pdf.ts` is ported to Rust with its test vectors. The marker becomes `VOULT-RECOVERY-V2` and the payload is the recovery key plus the 32-byte vault id. The existing ordering rule stays: **no vault is written to disk until the user has saved the file.** The save screen says not to keep it in the same Drive as the mailbox, because the two together open the vault.

### 7.6 Changes made while building M1

The rules of 7.2 were attacked on paper, with a separate Python model and with random and exhaustive histories. These points changed. None weakens a promise made above without saying so.

| Change | Reason |
|---|---|
| **Every removal counts**, whatever later turns out about its signer. A dispute can shut computers out, never let one in | Judging who was "really" removed gave stolen computers a way back |
| **Root line.** A file made *without* the old one is weaker, and so is every later one: it restores a computer and removes others, but cannot undo a removal | Nobody can tell it from a file that a thief's computer planted. The app says so and advises a new vault if somebody else may have the old file |
| If two files replace the same one, the one made by a computer that did not come in through that file decides. If that does not settle it, neither is on the root line | A replaced file alone could otherwise dispute its replacement |
| A "Take back control" cannot be the starting point again if that would undo a later one that either side had seen | A thief could bring back a computer the user had never seen in the list |
| "Take back control" names the computers whose **earlier** data the user vouches for (`keep`) | An old-dated removal could otherwise make years of saved data stop counting |
| The current file is the newest one still standing. There is none if a newer one died with its computer; the app asks for a new file | An old, perhaps stolen file must not become current again by itself |
| A computer that is out exports what it last showed as a member, plus marked copies of anything else it ever showed | Otherwise a removal could leave its user with an empty export |
| `RotateRecovery` and `Add` hand over every epoch key, not only the new one | A new file or computer could not read older data |
| A restore stops when part of the log is missing from the mailbox or cannot be read, says so, and goes on only if the user then chooses **Restore what is here** | Part of a log can bring back a removed computer or a replaced recovery file, so it is never done silently. Refusing outright could lock somebody out for good, if their last computer died between two uploads |
| The Welcome is not sealed again inside the authenticated connection, and N writes nothing before its user confirms the number too | The connection is already encrypted end to end; the check has to happen on both screens |

**Accepted limits**, all in section 9 of the design file. The important ones: somebody with the *current* file and the mailbox owns the vault; a removed computer or a replaced file that still reaches the mailbox can shut computers out until the current file is used, which is why removing a stolen computer asks the user to sign it out of Drive or Dropbox; "Take back control" can be undone by a later or simultaneous one, and the app says when that happened; vouching for a computer covers only the changes that this computer had received; a removed computer that syncs only over the local network is refused there and not told why, so it stays usable with its old data until its user notices that nothing arrives.

---

## 8. Sync

Local edits always succeed immediately. Sync never blocks the UI.

### 8.1 Local network

- iroh endpoint with relays disabled, mDNS discovery, protocol `voult/sync/1`.
- The endpoint binds only to local-network addresses and is rebuilt when they change. mDNS is sent on every local interface, IPv4 only. (M0: with the defaults, discovery fails when the local network is not the default route, and some packets leave through the gateway.)
- A connection is accepted only from a current member's `net` key, checked on accept and on dial.
- Each side sends its heads. For heads the other knows, it sends everything that is not an ancestor. Duplicates are dropped by hash.
- New frames are pushed to connected peers at once.
- Setting: **Sync on local networks** (on by default). mDNS reveals to the network that a Voult device is present.

### 8.2 Mailbox

```rust
trait Mailbox {
    async fn list(&self) -> Result<Vec<RemoteFile>>;          // id, name, size
    async fn get(&self, id: &str) -> Result<Vec<u8>>;
    async fn put(&self, name: &str, bytes: &[u8]) -> Result<String>;
    async fn delete(&self, id: &str) -> Result<()>;
}
```

- Files are immutable **packs** of frames named `v1.<vault tag>.<device tag>.<random>.pack`. Nothing is ever overwritten, so there is no conflict state.
- A computer uploads any frame it holds that the mailbox lacks, whoever wrote it. If the folder is wiped, the next check uploads everything again.
- When a computer has more than 50 packs of its own, it uploads one merged pack and *then* deletes the originals. Readers treat a missing file as "list again".
- **Upload:** 2 s after the last local change. **Check:** on unlock, app focus and network change; every 60 s while the screen is unlocked; every 5 min otherwise. Back off exponentially to 15 min on errors.
- The provider sees file sizes, times and the number of devices. It cannot read or forge content. It can delay, withhold or delete.

| | Drive | Dropbox |
|---|---|---|
| Location | `appDataFolder`, scope `drive.appdata` (non-sensitive) | App folder |
| Sign-in | System browser, PKCE, `127.0.0.1` on a random port | System browser, PKCE, one of three fixed registered ports |
| Reused from | `apps/server/src/cloud/providers/google_drive/` | `apps/server/src/cloud/providers/dropbox/` |

Tokens are sealed under the local root on disk. Each computer signs in itself.

**Setup needed before M6:** a Google OAuth client of type *Desktop app* (the current one is *Web application*), with the consent screen published. In Testing status Google expires refresh tokens after 7 days, which would look like Voult randomly losing Drive.

### 8.3 Status

One line: "Synced 2 min ago", "Waiting for Drive", "Not backed up". Attention is requested only when the user can act, such as an expired sign-in.

---

## 9. Daemon

### 9.1 Socket

- `$XDG_RUNTIME_DIR/voult/daemon.sock`, directory `0700`, socket `0600`, peer uid checked.
- 4-byte length plus JSON. Clients open with `Hello { protocol, role }`, where role is `app` or `browser`. A version mismatch asks the user to restart Voult.
- Clients can subscribe to `locked`, `unlocked`, `vault_changed`, `sync_status`, `join_request`.
- Lists never contain secrets. A secret is fetched one field at a time.
- The daemon calls `PR_SET_DUMPABLE=0`, sets `RLIMIT_CORE=0`, and locks key pages in memory.
- The app and `voult-cli` see passwords too. They set `RLIMIT_CORE=1`, which also stops crash handlers such as apport (they ignore 0), and stay dumpable, because the file chooser and the daemon read their `/proc` entries.

### 9.2 Locking

Locks on: screen lock, sleep, manual lock, quit, and idle time (default 15 min; 1 min to 4 h, or never).

| Signal | Linux source |
|---|---|
| Sleep | logind `PrepareForSleep` |
| Screen lock | logind session `Lock`/`LockedHint`, `org.gnome.ScreenSaver` |
| Idle | `org.gnome.Mutter.IdleMonitor` on GNOME, `ext-idle-notify-v1` elsewhere. Fallback: time since Voult was last used |

"Never" disables only the idle timer. A restart always starts locked.

---

## 10. Browser extension

### 10.1 Connection

- The extension calls `connectNative("app.voult.host")`. Chrome starts `voult-browser-host`, which forwards to the daemon. The host is the only client allowed the `browser` role's messages.
- The host manifest lists only Voult's store id and development id. The development build gets a fixed `key` in `apps/extension/src/manifest.json`, which has none today.
- An open native port keeps the service worker alive. On disconnect it reconnects with backoff.
- Host-to-Chrome messages are limited to 1 MB, so search results are paged at 100.
- **Approval:** the extension creates a random secret per browser profile. On first contact the app asks whether a browser may use Voult. It shows the program that asked, which the daemon reads itself, and says that the name is only what the browser calls itself. The daemon stores only a hash. Approved browsers appear under Devices and can be removed.

### 10.2 Messages

| Message | Returns |
|---|---|
| `state` | `needs_approval`, `locked` or `unlocked` |
| `request_unlock` | Opens the unlock window; answers when unlocked or dismissed |
| `logins_for { origin }` | Matches without secrets, marked `exact` or `related` |
| `fill { item, origin }` | Username and password. The daemon re-checks the match |
| `link_origin { item, origin }` | Records a "Use here?" answer |
| `search { text, page }` | Items without secrets |
| `reveal { item, field }` | One secret, after a click in the popup |
| `save { .. }`, `update { .. }` | Stores a captured login |
| `generate { options }` | A password |

The page's origin comes from Chrome's sender data in the service worker, never from page content. Before filling, the tab's `documentId` is checked again.

### 10.3 Behaviour

- Never fills on page load. Never submits.
- Suggestions on field focus; generated passwords on `new-password` fields.
- Username-first sign-in pages are supported: the chosen login is remembered for that tab until the password step, the tab closes, or 5 minutes pass.
- A login submitted while locked is held in worker memory, and saving is offered after unlock. It is never written to browser storage.
- The master password is never typed in the extension or on a page.
- Copying clears the clipboard after 30 s, and the message says so.

### 10.4 Matching

`exact`: same scheme, host and port as a saved URL. `related`: same registrable domain by the Public Suffix List, private section included, so `a.github.io` and `b.github.io` are unrelated. Related logins appear under "Saved for example.com. Use here?" with both addresses shown. Everything else gets nothing. The normalisation in `packages/vault-core/src/origin.ts` is ported with its adversarial tests.

### 10.5 States

| State | Popup shows |
|---|---|
| Locked | **Unlock** |
| Host found, daemon not running | **Open Voult** (the host starts it) |
| Host missing | "Voult isn't connected to this browser" with a download link and a note about Snap and Flatpak |
| Not approved | "Approve this browser in Voult" |

### 10.6 Snap and Flatpak browsers

Sandboxed browsers often cannot start native hosts. The first release supports browsers installed as normal packages, detects Snap/Flatpak installs, and says so clearly in the app.

---

## 11. App

### 11.1 Windows

- **Main:** folders (200 px), items (320 px), details. Search is focused on open.
- **Unlock:** a small window with one password field.
- **Prompts:** join request, browser approval.

Screens: Items, Trash, Devices, Settings, first run. Settings covers locking, mailbox, password, recovery file, import, export, browsers.

| Key | Action |
|---|---|
| `Ctrl+F` | Search |
| `Ctrl+N` | New item |
| `Enter` / `Ctrl+E` | Open / edit |
| `Ctrl+C` / `Ctrl+Shift+C` | Copy password / username |
| `Ctrl+L` | Lock |

### 11.2 Focus on Wayland

A Wayland app cannot raise itself without a recent click or an activation token, and native messaging does not provide one. GNOME's default `smart` mode (`org.gnome.desktop.wm.preferences focus-new-windows`) does focus **newly created** windows. So unlock and prompt windows are always created fresh, never raised from an existing hidden window. If the window is not focused within 1 s, a system notification is shown, and withdrawn if the window is focused after all. Clicking it opens a fresh prompt with the `ActivationToken` the notification service sends; without the token, GNOME's `strict` focus mode refuses focus.

### 11.3 Visual design

Tokens come from `apps/client/global.css` and `apps/extension/src/popup/popup.css`. Contrast was measured, and leads to these rules:

| Token | Value | Rule |
|---|---|---|
| ground / panel / surface | `#0C0B13` / `#160D1B` / `#1A1A1B` | Backgrounds |
| text | `#F2F4F7` | 17.8:1 on ground |
| muted | `#7E8590` | 5.3:1 on ground, but 4.4:1 on the hover colour. Use `text` on hovered and selected rows |
| accent | `#3F072C` | Fills only: 1.2:1 against ground, so buttons also need a border |
| accent line | `#7C2A63` | Decorative borders only: 2.2:1 |
| accent text | `#D89AC6` | 8.7:1. **Focus rings**, links and selected state |
| danger / warn | `#FF8F8F` / `#E0B34E` | Always with an icon or words |

Inter is bundled from the existing font files under its OFL licence. Animations are limited to 150 ms and respect reduced motion. Every control has a role and a name for screen readers.

### 11.4 Secret input

`gpui-component`'s masked input is meant for general text and keeps an edit history. Master password and secret fields use a small Voult-owned `SecretField` built on GPUI's text input handler: no undo, no copy, no input-method suggestions, wiped on drop.

### 11.5 Clipboard

Copied secrets are cleared after 30 s if the clipboard still holds them, and on lock. The daemon does this for the app and the extension, because on Wayland a program without focus cannot change the clipboard: it uses the X11 clipboard that GNOME bridges, or `ext-data-control` where the desktop offers it. Clipboard history tools may keep a copy; Settings says so.

### 11.6 Import and export

Import: Chrome CSV, Bitwarden JSON, 1Password `.1pux` and CSV. A preview shows counts, duplicates and skipped rows before anything is written. Afterwards the app reminds the user to delete the unencrypted file. Unsupported data such as TOTP seeds is counted and reported, not silently dropped.

Export: an encrypted `.voult` file, which Voult imports again with the recovery file it was made for, and a plain CSV behind a password prompt and a warning. Neither keeps history, times, trash or empty folders; the CSV also leaves out "Continue with" sign-ins, and says so.

Not carried over from the old apps, on purpose: site icons (fetching them tells others which sites the user has; letter tiles instead) and the vault name in the extension (there is one vault).

---

## 12. Threat model

| Attacker | Outcome |
|---|---|
| Copies the disk of a locked or powered-off computer | Must guess the password against Argon2id. Sees device count and log size |
| Gets into the Drive/Dropbox account | Sees sizes and times. Cannot read, forge or guess. Can delete, withhold or add junk, which takes a bounded amount of memory and disk. Can send a join request, which shows a notification and must still pass the number check |
| Drive account **and** recovery file | Reads the vault. Stated when saving the file |
| Same network | Sees that Voult is present. Cannot connect |
| Removed computer | Keeps what it had. Gets nothing new |
| Malicious web page | Gets a login only if the user picks one for that address |
| Hijacked page process (a browser exploit) | Acts as any page of its site, which Chrome keeps in one process: gets the logins of that site's addresses and of related ones, since it can answer "Use here?" itself. Can also learn the account names and folder names the save card lists. Not other passwords |
| Compromised extension | Can request logins while unlocked. Limited to the browser role: no export, device or password changes |
| Malware running as the user while unlocked | Can read the vault. Not defended, as with other desktop password managers |
| Mailbox serves old data to a new computer | Cannot be detected with no other computer available. A computer that was already a member does detect missing history |

**Never log** passwords, plaintext, keys, tokens, item titles, usernames or origins. Logs may contain frame hashes, device tags, counts and error codes.

---

## 13. Files

**Diagrams:** `plans/local-first-redesign/*.svg` belong to this file. Update them when a rule they show changes.

**New:** every crate in 4.1 except `logger`; root `Cargo.toml` (excluding `apps/server` and `launcher` until M8); `packaging/linux/`; `.github/workflows/ci.yml`; `spikes/` during M0 only.

**Port to Rust, with tests:**

| From `packages/vault-core/src/` | To `crates/voult-core/src/` |
|---|---|
| `recovery-pdf.ts`, recovery encoding in `crypto.ts` | `recovery/` |
| `origin.ts` | `matching.rs` |
| Item, folder and SSO rules in `schema.ts` | `items/` |

**Extension:**

| Files | Change |
|---|---|
| `src/content/{banner,ui,fill,favicon,oauth}.ts` | Keep, adapt messages |
| `src/content/{content,detect}.ts` | Edit: username-first pages, sign-up fields |
| `src/background/sw.ts`, `src/lib/messaging.ts` | Edit |
| `src/background/native.ts` | New: native port |
| `src/background/vault.ts`, `src/lib/{api,deviceKey,storage}.ts` | Delete |
| `src/popup/` | Edit: remove password and server screens |
| `src/manifest.json` | Add `nativeMessaging`, `offscreen`, `clipboardWrite` and `key`. Remove the `localhost:8080` host permission |

**Do not touch before M8:** `apps/client`, `apps/server`, `launcher`, `packages/vault-core`. They stay as reference until replaced.

**Delete in M8:** those four, plus `scripts/build-release.sh`, `scripts/build-vault-core.sh`, `scripts/bundle-cloud-env.sh`, `resources/Info.plist`, the old `release.yml`, and superseded docs. Check for unported behaviour first, and rewrite `AGENTS.md` and `README.md` in the same change.

**Dropped on purpose, found by that check (2026-12-25).** The old code is in git history before the commit that removes it.

- Site icons. Fetching one tells the site, or an icon service, which logins you have. Items show a letter tile.
- An item needs only a name; it used to need a password or a sign-in method.
- A folder renamed on one computer while another deletes it comes back, like an edited item in 6.3. It used to stay deleted.
- The popup no longer names the vault: there is only one (D10).

---

## 14. Phases

![Phases M0 to M4 build a complete single-computer product. M5 to M8 add more computers and the release.](local-first-redesign/12-phases.svg)

Each phase leaves the tree working. Tests run in CI on Linux; the crates without UI also run on `macos-14`.

### M0. Prototypes

Throwaway code in `spikes/`, deleted at the end. Record the results in this file under "M0 results" before starting M1.

| Prototype | Pass | If it fails |
|---|---|---|
| GPUI: `SecretField`, 1,000-row list, Orca reading labels | Typing and scrolling are smooth; Orca announces the field and rows | Missing screen reader support: report upstream and continue. Unusable input or rendering: stop and reconsider the UI toolkit with the user |
| Extension → host → daemon → unlock window, on GNOME Wayland | Window visible and focused within 1 s of the click, 20 out of 20 times | Use the notification path in 11.2. If startup is too slow, keep `voult-app` running without a window |
| Two processes exchanging packs through Drive | Median delivery under 90 s with 60 s checks; no quota errors over an hour | Use Drive's changes feed instead of listing, then adjust intervals |
| Two computers, or a computer and a VM, over iroh with relays disabled | Found and connected within 5 s; no traffic to outside hosts in a packet capture | Replace discovery with standard DNS-SD, keeping the same protocol |

KDE Plasma is checked in a VM for the unlock window and tray.

#### M0 results

Measured 2026-12-24 on Ubuntu 26.04, GNOME 50.1, Ryzen with Radeon 740M, in a private headless GNOME session (`scripts/test-desktop`) and in two KVM guests (`scripts/test-lan`). Each result was measured again by a second agent that tried to disprove it. The prototypes are in git history at the commit "M0 prototypes"; the lessons are in `docs/notes/`.

| Prototype | Result | Numbers |
|---|---|---|
| GPUI | **Pass** | Frames 16.67 ms median, 16.97 ms p95, 18.6 ms worst while scrolling 1,000 rows with accessibility on. Key to painted frame 1.7 ms median, 2.4 ms worst. Orca's log shows it announcing "Master password, password text", rows by name, and the button, and never the typed characters |
| Extension to unlock window | **Pass**, 20 of 20 in every mode | Click to focused and fully open, Chrome 157, release: 358 ms median, 482 ms worst; from cold 422 / 456 ms |
| iroh without relays | **Pass with a changed discovery setup** | 0.87 s median, 0.96 s worst on a plain network. The published mDNS crate finds nothing when the local network is not the default route or there is no gateway. With every interface listed and IPv4 only: 0.89 s median, 0.97 s worst, no packets off the local link |
| Drive | **Not run** | Needs the Google OAuth client from section 8.2. The sync code is built against the `Mailbox` trait and a folder first |
| KDE Plasma VM | **Not run** | Left for the user |

Not verified by M0: a person looking at a real display, Orca by ear, fractional scaling, real Wi-Fi with multicast filtering.

What changed in this plan because of M0: 4.2 (discovery crate, GPUI features), 8.1 (binding and interfaces), 11.2 (1 s, activation token), 11.5 (who clears the clipboard). Also: a list must not have a selected row before it has focus, or Orca reads the list first when the window opens; the project pins Rust 1.100 because `gpui-macros` needs it.

### M1. Core

`voult-core`: crypto, frames, graph, fold, membership, items, matching, generator, recovery file.

- [x] Property test: random operations on 2 to 5 simulated devices, delivered in random order with duplicates, always give identical state. At least 100,000 cases in a nightly run, a smaller set per commit
  - 2026-12-25: 100,000 cases passed, `VOULT_CASES=100000`, `edits_delivered…` in `crates/voult-core/tests/convergence.rs`.
- [x] The same for random `Add`, `Remove`, `Epoch` and `Reset`; a removed device can never open a later epoch
  - 2026-12-25: 100,000 cases each passed for `membership_changes…` and for the three attacker tests in `tests/adversary.rs` (stolen computers, a replaced file, and both). Two of those were run as 20 pieces of 5,000 consecutive seeds.
- [x] Every row of 6.3 and every rule of 7.2 has a named test
  - 2026-12-25: checked row by row; the rules of 7.2 are `rule_1…` to `rule_7…`.
- [x] Known-answer vectors for every derivation and for frame encoding
  - 2026-12-25: the vectors are generated separately by `vectors.py` and compared in the unit tests.
- [x] Fuzz targets for frame, pack, recovery PDF and import parsing
  - 2026-12-25: nine targets, 60 seconds each, no crash.
- [x] Ported recovery PDF tests pass, including the poppler and Ghostscript checks when installed
  - 2026-12-25: 60 passed with both tools installed.

### M2. Daemon and storage

`voult-store`, `voult-proto`, `voultd`, `voult-cli`; create, unlock, lock, edit, password change, recovery on one computer.

- [x] Killing the daemon during writes, repeated 1,000 times, never loses an acknowledged edit or corrupts the store
  - 2026-12-25: 1,040 kills, nothing lost.
- [ ] Locking the screen, sleeping and going idle each lock the vault on GNOME
  - **Not verified on a real desktop.** The daemon locks on each signal sent over a private D-Bus session; a real screen lock and a real sleep are left for the user.
- [x] After locking, a memory dump taken with elevated rights contains no known test password or epoch key
  - 2026-12-25: `memory.py` passed, including after joining and restoring. The only key material left is the network identity, which 5.3 allows.
- [x] Searching the data directory for known test titles and passwords finds nothing
  - 2026-12-25: `disk.py` passed.
- [x] 20,000 frames open within the budget in 6.4
  - 2026-12-25: 317 ms against a limit of 500 ms.

### M3. App

`voult-app`, `voult-tray`: first run, items, folders, trash, history, settings, recovery, import, export.

- [x] Walkthroughs 1 and 5 pass
  - 2026-12-25: `first` and `forgotten` in `scripts/test-desktop/test_walkthrough.py`, with the real app, daemon and Chrome in a private GNOME session.
- [x] Quitting before the recovery file is saved leaves nothing on disk
  - 2026-12-25: `quit_before_saving` in `scripts/test-desktop/test_walkthrough.py`, before and after saving the PDF.
- [x] Every action works by keyboard alone; Orca can complete unlock, search and copy
  - 2026-12-25: the walkthroughs use only the keyboard; `test_keyboard.py` walks every window with Tab at three sizes (84 passed; the search field's "Clear" button is skipped by Tab, Escape clears instead). Orca was checked by its own log, not by ear: that is left for the user.
- [x] Importing a 500-item file from each supported source matches the preview
  - 2026-12-25: `import` in `scripts/test-desktop/test_walkthrough.py`.

**Usable milestone:** a complete single-computer password manager.

### M4. Extension

- [x] Walkthroughs 3 and 4 pass
  - 2026-12-25: `one_computer_one_lock` and `fill` in `scripts/test-desktop/test_extension.py`, in real Chrome.
- [x] Every state in 10.5 is reachable and shows the right message
  - 2026-12-25: `states` in `scripts/test-desktop/test_extension.py`.
- [x] Browser storage, inspected after use, holds no vault data
  - 2026-12-25: `storage` in `scripts/test-desktop/test_extension.py`.
- [x] A lookalike domain and a sibling `github.io` site get no suggestions
  - 2026-12-25: `strangers` in `scripts/test-desktop/test_extension.py`.
- [x] The manual save, update and SSO checks in `apps/extension/README.md` still pass
  - 2026-12-25: now automated as `save` and `sso` in `scripts/test-desktop/test_extension.py`.
- [ ] Tested on Chrome, Chromium and Brave installed as packages
  - **Not verified for Chromium and Brave**, which are not installed here. Chrome passes.

**Usable milestone:** daily use on one computer.

### M5. Second computer, same network

Join protocol, network carrier, live sync.

- [x] Joining works with no internet connection
  - 2026-12-25: `scripts/test-lan/test_daemon_lan.py`, two virtual computers on a network with no way out. Not verified on real Wi-Fi.
- [x] A test proxy that swaps keys produces different numbers on the two screens
  - 2026-12-25: `scripts/test-lan/test_daemon_lan.py`, "somebody in the middle", and `crates/voultd/src/sync/mitm.rs`.
- [x] An edit appears on the other computer within 2 s, including while that computer is locked and later unlocked
  - 2026-12-25: `scripts/test-lan/test_daemon_lan.py`, 1.00 s for the slowest of four.
- [x] Concurrent edits show the "Two versions" choice and settle identically
  - 2026-12-25: `scripts/test-sync/test_two_daemons.py` for settling, `scripts/test-desktop/test_items.py` for the choice.

### M6. Mailbox

Drive, then Dropbox; mailbox joining; sync status.

- [x] Walkthroughs 2 and 6 pass
  - 2026-12-25: `second` in `scripts/test-desktop/test_walkthrough.py`; every computer lost in `scripts/test-sync/test_two_daemons.py` `drive` and `restore` in `test_settings.py`. Against a stand-in for Drive and Dropbox. **The real services are not verified.**
- [x] Two computers that are never online together converge
  - 2026-12-25: `apart` in `scripts/test-sync/test_mailbox.py`.
- [x] Deleting all mailbox files heals without user action
  - 2026-12-25: `wiped` in `scripts/test-sync/test_mailbox.py`.
- [x] Interrupting every step of upload and pack merging loses nothing
  - 2026-12-25: `killed` in `scripts/test-sync/test_mailbox.py`, kill -9 at every request.
- [x] An expired sign-in shows one clear request, and local use continues
  - 2026-12-25: `expired` in `scripts/test-sync/test_mailbox.py`.

### M7. Removal and hardening

- [x] Removing a computer rotates keys; the removed one receives nothing new by either route
  - 2026-12-25: `removed` in `scripts/test-sync/test_mailbox.py` for the mailbox, `scripts/test-lan/test_daemon_lan.py` for the network (28 frames before, 28 after).
- [x] Mutual removal followed by **Take back control** restores a working vault
  - 2026-12-25: `mutual` in `scripts/test-sync/test_mailbox.py`.
- [x] A computer restored from an old backup syncs cleanly
  - 2026-12-25: `old_copy` in `scripts/test-sync/test_mailbox.py`.
- [x] A log audit finds none of the values listed in section 12
  - 2026-12-25: every end-to-end script ends with one.
- [ ] External review of the join protocol, membership rules, key handling and native messaging. Findings fixed or documented
  - **Not done.** Only an internal review by a separate agent; its five findings are fixed or listed in section 12. Until somebody outside reviews it, the release is labelled beta (section 15).

### M8. Release

- [x] Delete the old code and docs listed in section 13; rewrite `AGENTS.md` and `README.md`
  - 2026-12-25: after the check for unported behaviour. `README.md` still has `TODO-USER` marks for links, licence and contact.
- [ ] A `.deb` for Ubuntu and Debian installs the binaries, desktop entry, a systemd user service, and native host manifests for Chrome and Chromium. The app adds per-user manifests for other detected browsers
  - **Partly.** 2026-12-25: installed on Ubuntu 26.04 by `packaging/linux/test-vm.py`; the per-user manifests are covered by `test_host.py`. Not verified on Debian.
- [ ] Releases are signed and include checksums
  - **Partly.** 2026-12-25: `sign.sh` works with a throwaway key, and a changed file fails its checksum. `release-linux.yml` has not run: it needs the real signing key and a tag.
- [x] Installing, upgrading and removing on a clean Ubuntu VM works; removal leaves vault data in place and says so
  - 2026-12-25: 37 checks in `packaging/linux/test-vm.py`, upgrading while the vault was being written to.
- [ ] The macOS app begins as a separate plan once a tester with a Mac is available

---

## 15. Assumptions and fallbacks

| Assumption | If wrong |
|---|---|
| GNOME focuses newly created windows (current default, `smart`) | Notification path in 11.2 |
| Dropbox requires exact registered redirect ports | If all three ports are busy, show a code for the user to paste |
| `gpui-component` keeps pace with `gpui` | Stay on the pinned pair. Only a small set of its widgets is used, so replacing them is contained |
| An outside reviewer can be found before release | The release is labelled beta, and says it is unreviewed |
| mDNS is blocked on some networks | The mailbox still works. The app explains why the other computer was not found |
